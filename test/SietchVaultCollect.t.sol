// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {IRootContract} from "../src/interfaces/IRootContract.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {BlockingToken} from "./utils/BlockingToken.sol";
import {CallbackFeePot} from "./utils/CallbackFeePot.sol";
import {CallbackToken} from "./utils/CallbackToken.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";

/// What every token of these tests has beside the calls of ERC-20.
interface Minted {
    function mint(address to, uint256 amount) external;
}

/// Forces the ETH it is created with into an address that cannot refuse it.
contract EtherForcedIn {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// Sending deposit fees and pack payments to the fee pot (SIE-415). Every expected amount
/// is written out by hand from SIE-258, SIE-415 or ADR-101 section 10, or worked out by the
/// test from the deposit record. None is taken from the vault's code.
/// The token vault is a USDT vault with a cap of $1M, the ETH vault has a cap of 400 ETH and
/// the credit price is 4,000,000,000,000 wei. All are examples, not the values at launch.
contract SietchVaultCollectTest is Test {
    // The minimum is 1/100,000 of the cap (SIE-258 rule 3): 10,000,000 units.
    uint96 internal constant USDT_CAP = 1_000_000_000_000;
    uint96 internal constant USDT_MINIMUM = 10_000_000;
    // The minimum is 0.004 ETH.
    uint96 internal constant ETH_CAP = 400 ether;
    uint96 internal constant ETH_MINIMUM = 0.004 ether;

    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;
    // One pack is 171 credits (SIE-258 rule 11): 171 x 4,000,000,000,000 wei.
    uint96 internal constant PACK = 684_000_000_000_000;
    // The highest fee of SIE-258 rule 9, 0.15%.
    uint16 internal constant HIGHEST_FEE = 15;

    // Of 10,099,999 units at 0.15%, 10,084,849 are credited (SIE-258, "Done means"), so
    // 15,150 are the fee.
    uint96 internal constant USDT_SENT = 10_099_999;
    uint96 internal constant USDT_CREDITED = 10_084_849;
    uint96 internal constant USDT_FEE = 15_150;
    // Of 1 ETH at 0.15%, 998,500,000,000,000,000 wei are credited (SIE-258, tests for rule
    // 24), so 1,500,000,000,000,000 are the fee.
    uint96 internal constant ETH_CREDITED = 998_500_000_000_000_000;
    uint96 internal constant ETH_FEE = 1_500_000_000_000_000;

    // Where a field starts in the deposit record (ADR-101 section 6).
    uint256 internal constant DEPOSIT_NUMBER_AT = 4;
    uint256 internal constant RECEIVED_AT = 118;
    uint256 internal constant CREDITED_AT = 130;

    /// The deposits and the collections of one fuzz run.
    uint256 internal constant DEPOSITS = 6;
    uint256 internal constant COLLECTIONS = 14;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");

    /// What a refused call must leave as it was, for one deposit number.
    struct Books {
        uint256 vaultEther;
        uint256 vaultTokens;
        uint256 potEther;
        uint256 potTokens;
        uint256 callerEther;
        uint256 callerTokens;
        uint96 usersMoney;
        uint96 apartInAsset;
        uint96 apartInEth;
        uint96 packPayment;
        bool settled;
        bytes32 recordHash;
        bool locked;
    }

    /// One deposit of a fuzz run, before it is brought into range.
    struct Order {
        uint256 amountSeed;
        uint8 packs;
        uint8 fee;
    }

    /// The test's own books over one fuzz run. Deposit `place` has the number `place + 1`.
    struct Model {
        uint256 count;
        bytes[] records;
        uint256[] fees;
        uint256[] packPayments;
        bool[] settled;
        uint256 credited;
        uint256 waitingFees;
        uint256 waitingPacks;
        uint256 paidFees;
        uint256 paidPacks;
    }

    SlhDsaVerifier internal verifier;
    RootContractStandIn internal root;
    SanctionsListStandIn internal list;
    FeePotStandIn internal pot;
    MockUSDT internal usdt;
    SietchVaultHarness internal usdtVault;
    SietchVaultHarness internal ethVault;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        root = new RootContractStandIn();
        list = new SanctionsListStandIn();
        pot = new FeePotStandIn();
        usdt = new MockUSDT();
        root.setCreditPrice(CREDIT_PRICE);
        root.setDepositsOpen(true);
        vm.deal(alice, 1_000 ether);

        usdtVault = newVault(address(usdt), address(pot));
        ethVault = newVault(address(0), address(pot));
    }

    // ---- What the pot gets

    function test_a_token_vault_sends_the_fee_of_15_units_in_the_token_and_the_pack_payment_in_eth()
        public
    {
        usdtVault.setDepositFee(15);
        bytes memory record = deposited(usdtVault, 9_999, 1);
        // A second deposit, whose fee and two packs go on waiting.
        deposited(usdtVault, USDT_SENT, 2);
        root.setHighestDepositCovered(2);
        // Credited: 9,984 + 10,084,849. Fees: 15 + 15,150. Three packs.
        assertEq(usdtVault.usersMoney(), 10_094_833);
        assertMoneyApart(usdtVault, 15_165, 2_052_000_000_000_000);

        collect(usdtVault, record);

        // 0.15% of 9,999 units, rounded down, is 14, but 15 were taken (SIE-258 rule 23).
        assertEq(usdt.balanceOf(address(pot)), 15, "pot's tokens");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
        assertEq(usdtVault.usersMoney(), 10_094_833, "users' money");
        assertMoneyApart(usdtVault, 15_150, 1_368_000_000_000_000);
        assertEq(usdt.balanceOf(address(usdtVault)), 10_109_983, "vault's tokens");
        assertEq(address(usdtVault).balance, 1_368_000_000_000_000, "vault's ETH");
        assertEq(usdt.balanceOf(stranger), 0, "caller's tokens");
        assertEq(stranger.balance, 0, "caller's ETH");
    }

    function test_an_eth_vault_sends_the_fee_of_1_eth_and_the_pack_payment_in_one_transfer_of_2184000000000000_wei()
        public
    {
        ethVault.setDepositFee(15);
        bytes memory record = deposited(ethVault, 1 ether, 1);
        // A second deposit, whose fee and two packs go on waiting: 2,868,000,000,000,000.
        deposited(ethVault, 1 ether, 2);
        root.setHighestDepositCovered(2);
        assertEq(ethVault.usersMoney(), 1_997_000_000_000_000_000);
        assertMoneyApart(ethVault, 5_052_000_000_000_000, 0);

        vm.startStateDiffRecording();
        collect(ethVault, record);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();

        // A fee of 1,500,000,000,000,000 and a pack of 684,000,000,000,000 in one call.
        uint256 transfers;
        for (uint256 place = 0; place < accesses.length; ++place) {
            if (accesses[place].account != address(pot)) continue;
            assertEq(accesses[place].value, 2_184_000_000_000_000, "wei of the transfer");
            assertEq(accesses[place].data, "", "call data of the transfer");
            ++transfers;
        }
        assertEq(transfers, 1, "transfers to the pot");
        assertEq(address(pot).balance, 2_184_000_000_000_000, "pot's ETH");
        assertEq(ethVault.usersMoney(), 1_997_000_000_000_000_000, "users' money");
        assertMoneyApart(ethVault, 2_868_000_000_000_000, 0);
        assertEq(address(ethVault).balance, 1_999_868_000_000_000_000, "vault's ETH");
        assertEq(stranger.balance, 0, "caller's ETH");
    }

    // ---- Only a deposit that a finished root covers

    function test_the_deposit_with_the_highest_covered_number_is_paid_and_the_one_above_it_is_refused()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(usdtVault, USDT_SENT, 1);
        bytes memory third = deposited(ethVault, 1 ether, 1);
        bytes memory fourth = deposited(ethVault, 1 ether, 1);
        bytes memory fifth = deposited(usdtVault, USDT_SENT, 1);

        root.setHighestDepositCovered(2);
        assertRefused(usdtVault, 5, fifth, notCovered(5, 2));
        assertRefused(ethVault, 3, third, notCovered(3, 2));
        collect(usdtVault, second);
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");

        root.setHighestDepositCovered(3);
        assertRefused(ethVault, 4, fourth, notCovered(4, 3));
        collect(ethVault, third);
        // The pack of the second deposit and the fee and the pack of the third.
        assertEq(address(pot).balance, 2_868_000_000_000_000, "pot's ETH");
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
    }

    function test_while_the_highest_covered_number_is_0_every_deposit_is_refused_in_both_vaults()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);

        assertRefused(usdtVault, 1, first, notCovered(1, 0));
        assertRefused(ethVault, 2, second, notCovered(2, 0));
    }

    // ---- Once

    function test_a_second_call_for_a_deposit_with_packs_is_refused_and_no_money_moves_in_both_vaults()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        // The fees and packs of two more deposits wait in each vault, so a second payment
        // would not fail for lack of money.
        deposited(usdtVault, USDT_SENT, 1);
        deposited(usdtVault, USDT_SENT, 1);
        deposited(ethVault, 1 ether, 1);
        deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(6);

        collect(usdtVault, first);
        collect(ethVault, second);
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        // The pack of the first and the fee and the pack of the second.
        assertEq(address(pot).balance, 2_868_000_000_000_000, "pot's ETH");

        assertRefused(usdtVault, 1, first, settled(1));
        assertRefused(ethVault, 2, second, settled(2));
        assertRefused(usdtVault, 1, first, settled(1));
    }

    // The attack of SIE-258 rule 23: the stored pack payment is 0 from the start, so only
    // the mark can tell that the fee has left. Every further payment would be other
    // users' money.
    function test_a_second_call_for_a_deposit_with_a_fee_and_no_pack_is_refused_and_no_money_moves_in_both_vaults()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 0);
        bytes memory second = deposited(ethVault, 1 ether, 0);
        deposited(usdtVault, USDT_SENT, 0);
        deposited(usdtVault, USDT_SENT, 0);
        deposited(ethVault, 1 ether, 0);
        deposited(ethVault, 1 ether, 0);
        root.setHighestDepositCovered(6);
        assertEq(usdtVault.packPayment(1), 0);
        assertEq(ethVault.packPayment(2), 0);

        collect(usdtVault, first);
        collect(ethVault, second);
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 1_500_000_000_000_000, "pot's ETH");

        assertRefused(usdtVault, 1, first, settled(1));
        assertRefused(ethVault, 2, second, settled(2));
        assertEq(usdtVault.usersMoney(), 30_254_547, "users' money in USDT");
        assertEq(ethVault.usersMoney(), 2_995_500_000_000_000_000, "users' money in ETH");
        assertMoneyApart(usdtVault, 30_300, 0);
        assertMoneyApart(ethVault, 3_000_000_000_000_000, 0);
    }

    // ---- The record

    function test_a_record_with_any_one_of_its_203_bytes_changed_is_refused() public {
        usdtVault.setDepositFee(15);
        bytes memory record = deposited(usdtVault, USDT_SENT, 1);
        // With two packs: an equal deposit in the same block would have the record of the
        // first one in every byte but its number.
        deposited(usdtVault, USDT_SENT, 2);
        root.setHighestDepositCovered(2);
        Books memory books = booksOf(usdtVault, 1);
        bytes memory refusal = abi.encodeWithSelector(SietchVault.UnknownDepositRecord.selector);

        for (uint256 place = 0; place < 203; ++place) {
            bytes memory changed = bytes.concat(record);
            changed[place] = bytes1(uint8(changed[place]) ^ 0x01);
            vm.expectRevert(refusal);
            vm.prank(stranger);
            usdtVault.collectDepositFee(changed);
        }
        // The number of the vault's other deposit in place of its own.
        bytes memory renumbered = bytes.concat(record);
        assertEq(uint8(renumbered[DEPOSIT_NUMBER_AT + 7]), 1);
        renumbered[DEPOSIT_NUMBER_AT + 7] = 0x02;
        vm.expectRevert(refusal);
        vm.prank(stranger);
        usdtVault.collectDepositFee(renumbered);
        assertUnchanged(usdtVault, 1, books);
        assertFalse(usdtVault.settled(2));

        // The record as it was emitted is accepted.
        collect(usdtVault, record);
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
    }

    function test_a_record_of_202_bytes_of_204_bytes_of_11_bytes_and_an_empty_one_are_refused()
        public
    {
        ethVault.setDepositFee(15);
        bytes memory record = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(1);
        bytes memory refusal = abi.encodeWithSelector(SietchVault.UnknownDepositRecord.selector);

        assertRefused(ethVault, 1, firstBytes(record, 202), refusal);
        assertRefused(ethVault, 1, bytes.concat(record, hex"00"), refusal);
        // Too short to hold a deposit number.
        assertRefused(ethVault, 1, firstBytes(record, 11), refusal);
        assertRefused(ethVault, 1, "", refusal);
        // The deposit number and nothing behind it.
        assertRefused(ethVault, 1, firstBytes(record, 12), refusal);

        collect(ethVault, record);
        assertEq(address(pot).balance, 2_184_000_000_000_000, "pot's ETH");
    }

    function test_a_record_with_a_deposit_number_never_given_out_is_refused() public {
        usdtVault.setDepositFee(15);
        bytes memory record = deposited(usdtVault, USDT_SENT, 1);
        // The root contract may cover numbers that no vault has used yet.
        root.setHighestDepositCovered(type(uint64).max);
        bytes memory refusal = abi.encodeWithSelector(SietchVault.UnknownDepositRecord.selector);

        bytes memory next = bytes.concat(record);
        next[DEPOSIT_NUMBER_AT + 7] = 0x02;
        assertRefused(usdtVault, 2, next, refusal);

        bytes memory none = bytes.concat(record);
        none[DEPOSIT_NUMBER_AT + 7] = 0x00;
        assertRefused(usdtVault, 0, none, refusal);

        bytes memory last = bytes.concat(record);
        for (uint256 place = 0; place < 8; ++place) {
            last[DEPOSIT_NUMBER_AT + place] = 0xff;
        }
        assertRefused(usdtVault, type(uint64).max, last, refusal);
        assertFalse(usdtVault.settled(1));
    }

    function test_a_record_of_a_usdt_deposit_is_refused_by_the_eth_vault_and_the_other_way_round()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory ofUsdt = deposited(usdtVault, USDT_SENT, 1);
        bytes memory ofEth = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        bytes memory refusal = abi.encodeWithSelector(SietchVault.UnknownDepositRecord.selector);

        assertRefused(ethVault, 1, ofUsdt, refusal);
        assertRefused(usdtVault, 2, ofEth, refusal);
        assertEq(address(pot).balance, 0);
        assertEq(usdt.balanceOf(address(pot)), 0);

        // Each vault pays for its own.
        collect(usdtVault, ofUsdt);
        collect(ethVault, ofEth);
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 2_868_000_000_000_000, "pot's ETH");
    }

    // ---- An amount of 0

    function test_a_deposit_with_no_fee_and_no_pack_is_refused_and_not_marked_in_both_vaults()
        public
    {
        bytes memory first = deposited(usdtVault, USDT_MINIMUM, 0);
        bytes memory second = deposited(ethVault, ETH_MINIMUM, 0);
        // Fees of other deposits wait in both vaults.
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        deposited(usdtVault, USDT_SENT, 1);
        deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(4);
        bytes memory refusal = abi.encodeWithSelector(SietchVault.NothingToCollect.selector);

        assertRefused(usdtVault, 1, first, refusal);
        assertRefused(ethVault, 2, second, refusal);

        assertFalse(usdtVault.settled(1));
        assertFalse(ethVault.settled(2));
    }

    // A transfer of 0 could fail if the token's issuer blocks the pot, and hold up the ETH
    // of the packs although no fee is due (SIE-258 rule 23).
    function test_a_token_vault_sends_only_eth_for_a_pack_without_a_fee_and_makes_no_call_to_the_token()
        public
    {
        bytes memory record = deposited(usdtVault, USDT_MINIMUM, 1);
        root.setHighestDepositCovered(1);

        vm.startStateDiffRecording();
        collect(usdtVault, record);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();

        assertEq(touches(accesses, address(usdt)), 0, "calls to the token");
        assertEq(touches(accesses, address(pot)), 1, "calls to the pot");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
        assertEq(usdt.balanceOf(address(pot)), 0, "pot's tokens");
        assertEq(usdt.balanceOf(address(usdtVault)), 10_000_000, "vault's tokens");
        assertMoneyApart(usdtVault, 0, 0);
        assertTrue(usdtVault.settled(1));
    }

    function test_a_token_vault_sends_only_the_token_for_a_fee_without_a_pack_and_makes_no_call_to_the_pot()
        public
    {
        usdtVault.setDepositFee(15);
        bytes memory record = deposited(usdtVault, USDT_SENT, 0);
        root.setHighestDepositCovered(1);

        vm.startStateDiffRecording();
        collect(usdtVault, record);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();

        assertEq(touches(accesses, address(pot)), 0, "calls to the pot");
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 0, "pot's ETH");
        assertEq(usdt.balanceOf(address(usdtVault)), 10_084_849, "vault's tokens");
        assertMoneyApart(usdtVault, 0, 0);
        assertTrue(usdtVault.settled(1));
    }

    // ---- A pot that refuses

    function test_while_the_pot_refuses_eth_a_token_vault_changes_nothing_and_it_sends_once_when_the_pot_accepts_again()
        public
    {
        usdtVault.setDepositFee(15);
        bytes memory record = deposited(usdtVault, USDT_SENT, 1);
        root.setHighestDepositCovered(1);
        pot.setRefuses(true);

        assertEq(usdtVault.packPayment(1), 684_000_000_000_000);
        bytes memory refusal = abi.encodeWithSelector(SietchVault.FeePotRefusedEther.selector);
        assertRefused(usdtVault, 1, record, refusal);
        assertRefused(usdtVault, 1, record, refusal);
        // The fee did not stay in the pot either, and the lock is off.
        assertEq(usdt.balanceOf(address(pot)), 0, "pot's tokens");
        assertEq(usdtVault.packPayment(1), 684_000_000_000_000);
        assertFalse(usdtVault.settled(1));
        assertMoneyApart(usdtVault, 15_150, 684_000_000_000_000);
        assertFalse(root.paymentLocked());

        // Nothing else is blocked (SIE-258 rule 15).
        deposited(usdtVault, USDT_SENT, 1);
        assertEq(usdtVault.usersMoney(), 20_169_698, "users' money");

        pot.setRefuses(false);
        collect(usdtVault, record);
        assertRefused(usdtVault, 1, record, settled(1));
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
        assertMoneyApart(usdtVault, 15_150, 684_000_000_000_000);
        assertEq(usdtVault.usersMoney(), 20_169_698, "users' money");
    }

    function test_while_the_pot_refuses_eth_an_eth_vault_changes_nothing_and_it_sends_once_when_the_pot_accepts_again()
        public
    {
        ethVault.setDepositFee(15);
        bytes memory record = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(1);
        pot.setRefuses(true);

        bytes memory refusal = abi.encodeWithSelector(SietchVault.FeePotRefusedEther.selector);
        assertRefused(ethVault, 1, record, refusal);
        assertRefused(ethVault, 1, record, refusal);
        assertEq(ethVault.packPayment(1), 684_000_000_000_000);
        assertFalse(ethVault.settled(1));
        assertMoneyApart(ethVault, 2_184_000_000_000_000, 0);
        assertEq(address(ethVault).balance, 1_000_684_000_000_000_000, "vault's ETH");
        assertFalse(root.paymentLocked());

        deposited(ethVault, 1 ether, 1);
        assertEq(ethVault.usersMoney(), 1_997_000_000_000_000_000, "users' money");

        pot.setRefuses(false);
        collect(ethVault, record);
        assertRefused(ethVault, 1, record, settled(1));
        assertEq(address(pot).balance, 2_184_000_000_000_000, "pot's ETH");
        assertMoneyApart(ethVault, 2_184_000_000_000_000, 0);
        assertEq(ethVault.usersMoney(), 1_997_000_000_000_000_000, "users' money");
    }

    // ---- A token that blocks the pot

    function test_when_the_token_blocks_the_pot_the_pack_payment_of_a_deposit_without_a_fee_reaches_the_pot()
        public
    {
        BlockingToken token = new BlockingToken();
        SietchVaultHarness vault = newVault(address(token), address(pot));
        bytes memory record = deposited(vault, USDT_MINIMUM, 1);
        root.setHighestDepositCovered(1);
        token.setBlocked(address(pot));

        collect(vault, record);

        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
        assertEq(token.balanceOf(address(pot)), 0, "pot's tokens");
        assertMoneyApart(vault, 0, 0);
        assertTrue(vault.settled(1));
    }

    function test_when_the_token_blocks_the_pot_a_fee_and_its_pack_payment_wait_and_deposits_go_on()
        public
    {
        BlockingToken token = new BlockingToken();
        SietchVaultHarness vault = newVault(address(token), address(pot));
        vault.setDepositFee(15);
        bytes memory record = deposited(vault, USDT_SENT, 1);
        root.setHighestDepositCovered(1);
        token.setBlocked(address(pot));

        assertRefused(
            vault, 1, record, abi.encodeWithSelector(BlockingToken.Blocked.selector, address(pot))
        );
        assertEq(vault.packPayment(1), 684_000_000_000_000);
        assertFalse(vault.settled(1));
        assertMoneyApart(vault, 15_150, 684_000_000_000_000);
        assertEq(address(pot).balance, 0, "pot's ETH");
        assertFalse(root.paymentLocked());

        deposited(vault, USDT_SENT, 1);
        assertEq(vault.usersMoney(), 20_169_698, "users' money");

        // Once the issuer lets the pot receive again, both are sent, once.
        token.setBlocked(address(0));
        collect(vault, record);
        assertRefused(vault, 1, record, settled(1));
        assertEq(token.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
    }

    // ---- The lock of SIE-259 rule 26

    function test_the_lock_is_on_while_the_pot_receives_eth_from_either_vault_and_off_after()
        public
    {
        CallbackFeePot callingPot = new CallbackFeePot();
        SietchVaultHarness tokenVault = newVault(address(usdt), address(callingPot));
        SietchVaultHarness etherVault = newVault(address(0), address(callingPot));
        tokenVault.setDepositFee(15);
        etherVault.setDepositFee(15);
        bytes memory first = deposited(tokenVault, USDT_SENT, 1);
        bytes memory second = deposited(etherVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        bytes memory question = abi.encodeCall(IRootContract.paymentLocked, ());
        assertFalse(root.paymentLocked());

        callingPot.setCallback(address(root), 0, question);
        collect(tokenVault, first);
        assertTrue(callingPot.callbackSucceeded());
        assertEq(callingPot.callbackAnswer(), abi.encode(true), "lock during the first");
        assertFalse(root.paymentLocked());

        callingPot.setCallback(address(root), 0, question);
        collect(etherVault, second);
        assertTrue(callingPot.callbackSucceeded());
        assertEq(callingPot.callbackAnswer(), abi.encode(true), "lock during the second");
        assertFalse(root.paymentLocked());

        assertEq(address(callingPot).balance, 2_868_000_000_000_000, "pot's ETH");
    }

    function test_the_lock_is_on_while_the_token_moves_the_fee_to_the_pot_and_off_after() public {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = newVault(address(token), address(pot));
        vault.setDepositFee(15);
        bytes memory record = deposited(vault, USDT_SENT, 0);
        root.setHighestDepositCovered(1);
        token.setCallback(address(root), abi.encodeCall(IRootContract.paymentLocked, ()));

        collect(vault, record);

        assertTrue(token.calledBack());
        assertTrue(token.callbackSucceeded());
        assertEq(token.callbackAnswer(), abi.encode(true), "lock during the transfer");
        assertFalse(root.paymentLocked());
        assertEq(token.balanceOf(address(pot)), 15_150, "pot's tokens");
    }

    function test_while_another_vault_holds_the_lock_the_call_is_refused_and_nothing_changes()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        bytes memory refusal = abi.encodeWithSelector(RootContractStandIn.LockIsOn.selector);

        vm.prank(address(ethVault));
        root.lockPayments();
        assertRefused(usdtVault, 1, first, refusal);
        assertTrue(root.paymentLocked());
        vm.prank(address(ethVault));
        root.unlockPayments();

        vm.prank(address(usdtVault));
        root.lockPayments();
        assertRefused(ethVault, 2, second, refusal);
        assertTrue(root.paymentLocked());
        vm.prank(address(usdtVault));
        root.unlockPayments();

        collect(usdtVault, first);
        collect(ethVault, second);
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 2_868_000_000_000_000, "pot's ETH");
    }

    // ---- Settled before anything is sent

    function test_while_the_pot_receives_eth_the_vaults_money_apart_is_already_lower_in_both_vaults()
        public
    {
        CallbackFeePot callingPot = new CallbackFeePot();
        SietchVaultHarness tokenVault = newVault(address(usdt), address(callingPot));
        SietchVaultHarness etherVault = newVault(address(0), address(callingPot));
        tokenVault.setDepositFee(15);
        etherVault.setDepositFee(15);
        bytes memory first = deposited(tokenVault, USDT_SENT, 1);
        bytes memory second = deposited(etherVault, 1 ether, 1);
        // One more in each vault, whose fee and two packs go on waiting.
        deposited(tokenVault, USDT_SENT, 2);
        deposited(etherVault, 1 ether, 2);
        root.setHighestDepositCovered(4);
        bytes memory question = abi.encodeCall(SietchVault.moneyApart, ());

        callingPot.setCallback(address(tokenVault), 0, question);
        collect(tokenVault, first);
        assertTrue(callingPot.callbackSucceeded());
        assertEq(
            callingPot.callbackAnswer(),
            abi.encode(uint256(15_150), uint256(1_368_000_000_000_000)),
            "money apart of the token vault during the transfer"
        );

        callingPot.setCallback(address(etherVault), 0, question);
        collect(etherVault, second);
        assertTrue(callingPot.callbackSucceeded());
        assertEq(
            callingPot.callbackAnswer(),
            abi.encode(uint256(2_868_000_000_000_000), uint256(0)),
            "money apart of the ETH vault during the transfer"
        );
    }

    function test_while_the_token_moves_the_fee_to_the_pot_the_deposit_already_counts_as_settled()
        public
    {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = newVault(address(token), address(pot));
        vault.setDepositFee(15);
        bytes memory record = deposited(vault, USDT_SENT, 1);
        root.setHighestDepositCovered(1);
        token.setCallback(address(vault), abi.encodeCall(SietchVaultHarness.settled, (1)));

        collect(vault, record);

        assertTrue(token.calledBack());
        assertTrue(token.callbackSucceeded());
        assertEq(token.callbackAnswer(), abi.encode(true), "mark during the transfer");
    }

    // ---- Attacks through a pot or a token that calls back

    function test_a_pot_that_calls_collectDepositFee_again_with_the_same_record_is_refused_and_is_paid_once()
        public
    {
        (CallbackFeePot callingPot, SietchVaultHarness etherVault,) = vaultsOfACallingPot();
        bytes memory record = deposited(etherVault, 1 ether, 1);
        deposited(etherVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        bytes memory inner = abi.encodeCall(SietchVault.collectDepositFee, (record));

        assertInnerCallRefused(
            callingPot, etherVault, record, address(etherVault), 0, inner, guard()
        );

        assertEq(address(callingPot).balance, 2_184_000_000_000_000, "pot's ETH");
        assertMoneyApart(etherVault, 2_184_000_000_000_000, 0);
        assertEq(etherVault.usersMoney(), 1_997_000_000_000_000_000, "users' money");
    }

    function test_a_pot_that_calls_collectDepositFee_for_another_covered_deposit_of_the_vault_is_refused()
        public
    {
        (CallbackFeePot callingPot, SietchVaultHarness etherVault,) = vaultsOfACallingPot();
        bytes memory record = deposited(etherVault, 1 ether, 1);
        bytes memory other = deposited(etherVault, 1 ether, 2);
        root.setHighestDepositCovered(2);
        bytes memory inner = abi.encodeCall(SietchVault.collectDepositFee, (other));

        assertInnerCallRefused(
            callingPot, etherVault, record, address(etherVault), 0, inner, guard()
        );

        assertEq(address(callingPot).balance, 2_184_000_000_000_000, "pot's ETH");
        assertFalse(etherVault.settled(2));
        assertMoneyApart(etherVault, 2_868_000_000_000_000, 0);

        // The same call alone is accepted.
        assertAcceptedAlone(callingPot, address(etherVault), 0, inner);
        assertEq(address(callingPot).balance, 5_052_000_000_000_000, "pot's ETH");
    }

    function test_a_pot_that_calls_deposit_on_the_vault_that_pays_it_is_refused() public {
        (CallbackFeePot callingPot, SietchVaultHarness etherVault,) = vaultsOfACallingPot();
        bytes memory record = deposited(etherVault, 1 ether, 1);
        root.setHighestDepositCovered(1);
        vm.deal(address(callingPot), 1 ether);
        bytes memory inner = depositCall(1 ether, 0);

        assertInnerCallRefused(
            callingPot, etherVault, record, address(etherVault), 1 ether, inner, guard()
        );

        assertEq(address(callingPot).balance, 1 ether + 2_184_000_000_000_000, "pot's ETH");
        assertEq(etherVault.usersMoney(), 998_500_000_000_000_000, "users' money");

        assertAcceptedAlone(callingPot, address(etherVault), 1 ether, inner);
        assertEq(etherVault.usersMoney(), 1_997_000_000_000_000_000, "users' money");
    }

    function test_a_pot_that_calls_collectDepositFee_on_a_second_vault_of_the_root_contract_is_refused()
        public
    {
        (CallbackFeePot callingPot, SietchVaultHarness etherVault, SietchVaultHarness tokenVault) =
            vaultsOfACallingPot();
        bytes memory record = deposited(etherVault, 1 ether, 1);
        bytes memory other = deposited(tokenVault, USDT_SENT, 1);
        root.setHighestDepositCovered(2);
        bytes memory inner = abi.encodeCall(SietchVault.collectDepositFee, (other));

        assertInnerCallRefused(
            callingPot,
            etherVault,
            record,
            address(tokenVault),
            0,
            inner,
            abi.encodeWithSelector(RootContractStandIn.LockIsOn.selector)
        );

        assertEq(address(callingPot).balance, 2_184_000_000_000_000, "pot's ETH");
        assertEq(usdt.balanceOf(address(callingPot)), 0, "pot's tokens");
        assertFalse(tokenVault.settled(2));
        assertMoneyApart(tokenVault, 15_150, 684_000_000_000_000);

        assertAcceptedAlone(callingPot, address(tokenVault), 0, inner);
        assertEq(address(callingPot).balance, 2_868_000_000_000_000, "pot's ETH");
        assertEq(usdt.balanceOf(address(callingPot)), 15_150, "pot's tokens");
    }

    function test_a_pot_that_calls_deposit_on_a_second_vault_of_the_root_contract_is_refused()
        public
    {
        (CallbackFeePot callingPot, SietchVaultHarness etherVault, SietchVaultHarness tokenVault) =
            vaultsOfACallingPot();
        bytes memory record = deposited(etherVault, 1 ether, 1);
        root.setHighestDepositCovered(1);
        // The pot holds the tokens and has given the allowance, so only the lock refuses.
        usdt.mint(address(callingPot), USDT_SENT);
        vm.prank(address(callingPot));
        usdt.approve(address(tokenVault), USDT_SENT);
        bytes memory inner = depositCall(USDT_SENT, 0);

        assertInnerCallRefused(
            callingPot,
            etherVault,
            record,
            address(tokenVault),
            0,
            inner,
            abi.encodeWithSelector(SietchVault.PaymentsLocked.selector)
        );

        assertEq(address(callingPot).balance, 2_184_000_000_000_000, "pot's ETH");
        assertEq(tokenVault.usersMoney(), 0, "users' money");
        assertEq(usdt.balanceOf(address(callingPot)), 10_099_999, "pot's tokens");

        assertAcceptedAlone(callingPot, address(tokenVault), 0, inner);
        assertEq(tokenVault.usersMoney(), 10_084_849, "users' money");
    }

    function test_a_token_that_calls_collectDepositFee_during_the_transfer_to_the_pot_is_refused_by_both_vaults()
        public
    {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = newVault(address(token), address(pot));
        vault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(vault, USDT_SENT, 1);
        bytes memory second = deposited(vault, USDT_SENT, 1);
        bytes memory third = deposited(ethVault, 1 ether, 1);
        bytes memory fourth = deposited(vault, USDT_SENT, 1);
        root.setHighestDepositCovered(4);

        // Into the vault that is paying, for another covered deposit.
        token.setCallback(address(vault), abi.encodeCall(SietchVault.collectDepositFee, (second)));
        collect(vault, first);
        assertTrue(token.calledBack());
        assertFalse(token.callbackSucceeded());
        assertEq(token.callbackAnswer(), guard(), "refusal of the same vault");
        assertEq(token.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
        assertFalse(vault.settled(2));

        // Into a second vault of the same root contract.
        token.setCallback(address(ethVault), abi.encodeCall(SietchVault.collectDepositFee, (third)));
        collect(vault, fourth);
        assertFalse(token.callbackSucceeded());
        assertEq(
            token.callbackAnswer(),
            abi.encodeWithSelector(RootContractStandIn.LockIsOn.selector),
            "refusal of the second vault"
        );
        assertEq(token.balanceOf(address(pot)), 30_300, "pot's tokens");
        assertEq(address(pot).balance, 1_368_000_000_000_000, "pot's ETH");
        assertFalse(ethVault.settled(3));

        // Both inner calls alone are accepted.
        collect(vault, second);
        collect(ethVault, third);
        assertEq(token.balanceOf(address(pot)), 45_450, "pot's tokens");
        // Three packs of the token vault, and the fee and the pack of the ETH vault.
        assertEq(address(pot).balance, 4_236_000_000_000_000, "pot's ETH");
    }

    // Without the guard on `collectDepositFee`, the fee of the older deposit would leave
    // while `deposit` measures what arrived, and the new deposit would be credited less.
    function test_a_token_that_calls_collectDepositFee_during_the_transfer_of_a_deposit_is_refused_and_the_deposit_is_credited_what_arrived()
        public
    {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = newVault(address(token), address(pot));
        vault.setDepositFee(15);
        bytes memory older = deposited(vault, USDT_SENT, 1);
        root.setHighestDepositCovered(1);
        token.setCallback(address(vault), abi.encodeCall(SietchVault.collectDepositFee, (older)));

        bytes memory record = deposited(vault, USDT_SENT, 0);

        assertTrue(token.calledBack());
        assertFalse(token.callbackSucceeded());
        assertEq(token.callbackAnswer(), guard(), "refusal");
        assertEq(numberAt(record, RECEIVED_AT, 12), 10_099_999, "amount received");
        assertEq(numberAt(record, CREDITED_AT, 12), 10_084_849, "amount credited");
        assertEq(vault.usersMoney(), 20_169_698, "users' money");
        assertMoneyApart(vault, 30_300, 684_000_000_000_000);
        assertEq(token.balanceOf(address(vault)), 20_199_998, "vault's tokens");
        assertEq(token.balanceOf(address(pot)), 0, "pot's tokens");
        assertEq(address(pot).balance, 0, "pot's ETH");
        assertFalse(vault.settled(1));

        // The same inner call alone is accepted.
        collect(vault, older);
        assertEq(token.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 684_000_000_000_000, "pot's ETH");
    }

    // ---- Who may call, and when

    function test_fees_are_sent_while_deposits_are_closed_in_both_vaults() public {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        root.setDepositsOpen(false);

        collect(usdtVault, first);
        collect(ethVault, second);

        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 2_868_000_000_000_000, "pot's ETH");
    }

    function test_a_call_with_1_wei_sent_along_is_refused_by_both_vaults() public {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        vm.deal(stranger, 1);

        assertRefusedWithOneWei(usdtVault, 1, first);
        assertRefusedWithOneWei(ethVault, 2, second);

        // Without the wei both are accepted.
        collect(usdtVault, first);
        collect(ethVault, second);
        assertEq(stranger.balance, 1, "caller's ETH");
        assertEq(usdt.balanceOf(address(pot)), 15_150, "pot's tokens");
        assertEq(address(pot).balance, 2_868_000_000_000_000, "pot's ETH");
    }

    // ---- The step that settles, alone (SIE-263 will use it for refunds)

    function test_settling_gives_back_the_pack_payment_lowers_money_apart_and_moves_no_money_and_a_second_time_is_refused()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        deposited(usdtVault, USDT_SENT, 1);
        deposited(ethVault, 1 ether, 1);
        deposited(usdtVault, USDT_SENT, 2);
        deposited(ethVault, 1 ether, 2);
        Books memory usdtBooks = booksOf(usdtVault, 1);
        Books memory ethBooks = booksOf(ethVault, 2);

        assertEq(usdtVault.settle(1, USDT_FEE), 684_000_000_000_000);
        assertEq(ethVault.settle(2, ETH_FEE), 684_000_000_000_000);

        usdtBooks.apartInAsset = 15_150;
        usdtBooks.apartInEth = 1_368_000_000_000_000;
        usdtBooks.packPayment = 0;
        usdtBooks.settled = true;
        assertUnchanged(usdtVault, 1, usdtBooks);
        ethBooks.apartInAsset = 2_868_000_000_000_000;
        ethBooks.packPayment = 0;
        ethBooks.settled = true;
        assertUnchanged(ethVault, 2, ethBooks);

        vm.expectRevert(settled(1));
        usdtVault.settle(1, USDT_FEE);
        vm.expectRevert(settled(2));
        ethVault.settle(2, ETH_FEE);
        // Also with nothing left to take out.
        vm.expectRevert(settled(1));
        usdtVault.settle(1, 0);
        assertUnchanged(usdtVault, 1, usdtBooks);
        assertUnchanged(ethVault, 2, ethBooks);
    }

    function test_settling_is_refused_after_the_pot_was_paid_in_both_vaults() public {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        // Money of two more deposits waits, so only the mark can refuse.
        deposited(usdtVault, USDT_SENT, 1);
        deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(4);
        collect(usdtVault, first);
        collect(ethVault, second);
        Books memory usdtBooks = booksOf(usdtVault, 1);
        Books memory ethBooks = booksOf(ethVault, 2);

        vm.expectRevert(settled(1));
        usdtVault.settle(1, USDT_FEE);
        vm.expectRevert(settled(2));
        ethVault.settle(2, ETH_FEE);

        assertUnchanged(usdtVault, 1, usdtBooks);
        assertUnchanged(ethVault, 2, ethBooks);
    }

    function test_collectDepositFee_is_refused_after_the_deposit_was_settled_another_way_in_both_vaults()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        deposited(usdtVault, USDT_SENT, 1);
        deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(4);
        usdtVault.settle(1, USDT_FEE);
        ethVault.settle(2, ETH_FEE);

        assertRefused(usdtVault, 1, first, settled(1));
        assertRefused(ethVault, 2, second, settled(2));
        assertEq(usdt.balanceOf(address(pot)), 0, "pot's tokens");
        assertEq(address(pot).balance, 0, "pot's ETH");
    }

    // ---- The views

    function test_money_apart_of_a_usdt_vault_shows_a_waiting_fee_in_usdt_and_a_waiting_pack_in_eth_never_added_together()
        public
    {
        assertMoneyApart(usdtVault, 0, 0);
        usdtVault.setDepositFee(15);
        deposited(usdtVault, USDT_SENT, 0);
        usdtVault.setDepositFee(0);
        deposited(usdtVault, USDT_MINIMUM, 1);

        assertMoneyApart(usdtVault, 15_150, 684_000_000_000_000);
        // The view reads the vault's own two counters.
        assertEq(usdtVault.apartInAsset(), 15_150);
        assertEq(usdtVault.apartInEth(), 684_000_000_000_000);
    }

    function test_money_apart_of_an_eth_vault_shows_everything_in_the_first_amount_and_0_in_the_second()
        public
    {
        assertMoneyApart(ethVault, 0, 0);
        ethVault.setDepositFee(15);
        deposited(ethVault, 1 ether, 0);
        ethVault.setDepositFee(0);
        deposited(ethVault, ETH_MINIMUM, 1);

        assertMoneyApart(ethVault, 2_184_000_000_000_000, 0);
        assertEq(ethVault.apartInAsset(), 2_184_000_000_000_000);
        assertEq(ethVault.apartInEth(), 0);
    }

    function test_eth_forced_in_and_tokens_sent_straight_to_a_vault_do_not_change_money_apart()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        deposited(usdtVault, USDT_SENT, 1);
        deposited(ethVault, 1 ether, 1);

        new EtherForcedIn{value: 3 ether}(payable(address(usdtVault)));
        new EtherForcedIn{value: 3 ether}(payable(address(ethVault)));
        usdt.mint(bob, 5_000_000);
        vm.prank(bob);
        usdt.transfer(address(usdtVault), 5_000_000);

        assertEq(address(usdtVault).balance, 3 ether + 684_000_000_000_000);
        assertEq(address(ethVault).balance, 4 ether + 684_000_000_000_000);
        assertEq(usdt.balanceOf(address(usdtVault)), 15_099_999);
        assertMoneyApart(usdtVault, 15_150, 684_000_000_000_000);
        assertMoneyApart(ethVault, 2_184_000_000_000_000, 0);
    }

    function test_the_stored_hash_of_a_deposit_record_is_shown_for_the_vaults_own_deposit_also_after_it_is_settled_and_is_zero_for_every_other_number()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory first = deposited(usdtVault, USDT_SENT, 1);
        bytes memory second = deposited(ethVault, 1 ether, 1);
        root.setHighestDepositCovered(2);
        assertTrue(keccak256(first) != keccak256(second));

        assertEq(usdtVault.depositRecordHash(1), keccak256(first), "own deposit");
        assertEq(ethVault.depositRecordHash(2), keccak256(second), "own deposit");
        // A number that belongs to another vault. Zero never counts as a match.
        assertEq(usdtVault.depositRecordHash(2), bytes32(0), "another vault's number");
        assertEq(ethVault.depositRecordHash(1), bytes32(0), "another vault's number");
        // Numbers never given out.
        assertEq(usdtVault.depositRecordHash(0), bytes32(0), "number 0");
        assertEq(usdtVault.depositRecordHash(3), bytes32(0), "number 3");
        assertEq(usdtVault.depositRecordHash(type(uint64).max), bytes32(0), "last number");
        // The view keeps no second copy: it shows the entry of SIE-258 rule 22, in place 2.
        assertEq(
            usdtVault.depositRecordHash(1),
            vm.load(address(usdtVault), keccak256(abi.encode(uint256(1), uint256(2))))
        );

        collect(usdtVault, first);
        collect(ethVault, second);

        assertTrue(usdtVault.settled(1));
        assertEq(usdtVault.depositRecordHash(1), keccak256(first), "after settling");
        assertEq(ethVault.depositRecordHash(2), keccak256(second), "after settling");
        assertEq(usdtVault.depositRecordHash(2), bytes32(0));
    }

    // ---- Where the mark stands

    // The stored pack payment keeps its 12 bytes at the end of the place that SIE-412 gave
    // it. The mark is the byte before them. Three packs are 2,052,000,000,000,000 wei,
    // 0x074a487b144000.
    function test_place_3_holds_the_pack_payment_in_its_last_12_bytes_and_the_mark_in_the_byte_before_them()
        public
    {
        bytes memory record = deposited(usdtVault, USDT_MINIMUM, 3);
        deposited(usdtVault, USDT_MINIMUM, 1);
        root.setHighestDepositCovered(2);
        bytes32 place = keccak256(abi.encode(uint256(1), uint256(3)));
        bytes32 other = keccak256(abi.encode(uint256(2), uint256(3)));

        assertEq(
            vm.load(address(usdtVault), place),
            0x00000000000000000000000000000000000000000000000000074a487b144000
        );

        collect(usdtVault, record);

        assertEq(
            vm.load(address(usdtVault), place),
            0x0000000000000000000000000000000000000001000000000000000000000000
        );
        // One pack of 684,000,000,000,000 wei, 0x026e182906c000, and no mark.
        assertEq(
            vm.load(address(usdtVault), other),
            0x00000000000000000000000000000000000000000000000000026e182906c000
        );
    }

    // ---- The books over deposits and collections in any order

    function testFuzz_the_books_of_the_token_vault_hold_after_every_deposit_and_every_collection(
        Order[DEPOSITS] calldata orders,
        uint8[COLLECTIONS] calldata picks,
        uint8 covered
    ) public {
        depositThenCollect(usdtVault, USDT_MINIMUM, orders, picks, covered);
    }

    function testFuzz_the_books_of_the_eth_vault_hold_after_every_deposit_and_every_collection(
        Order[DEPOSITS] calldata orders,
        uint8[COLLECTIONS] calldata picks,
        uint8 covered
    ) public {
        depositThenCollect(ethVault, ETH_MINIMUM, orders, picks, covered);
    }

    function depositThenCollect(
        SietchVaultHarness vault,
        uint96 minimum,
        Order[DEPOSITS] calldata orders,
        uint8[COLLECTIONS] calldata picks,
        uint8 covered
    ) internal {
        Model memory model;
        model.records = new bytes[](DEPOSITS);
        model.fees = new uint256[](DEPOSITS);
        model.packPayments = new uint256[](DEPOSITS);
        model.settled = new bool[](DEPOSITS);

        for (uint256 place = 0; place < DEPOSITS; ++place) {
            depositAndCount(vault, minimum, orders[place], model);
            assertBooks(vault, model);
        }
        if (model.count == 0) return;

        // Some deposits stay above what the finished root covers.
        uint64 highestCovered = uint64(covered % (model.count + 1));
        root.setHighestDepositCovered(highestCovered);
        for (uint256 step = 0; step < COLLECTIONS; ++step) {
            collectAndCount(vault, model, picks[step] % model.count, highestCovered);
            assertBooks(vault, model);
        }
    }

    /// Alice sends one deposit. The amount is spread by a hash up to four times the minimum,
    /// because the fuzzer's own numbers are mostly small. A deposit that is refused, as one
    /// below the minimum without a pack is, takes no number.
    function depositAndCount(
        SietchVaultHarness vault,
        uint96 minimum,
        Order calldata order,
        Model memory model
    ) internal {
        uint96 amount = uint96(uint256(keccak256(abi.encode(order.amountSeed))) % (4 * minimum));
        uint64 packs = order.packs % 3;
        vault.setDepositFee(order.fee % (HIGHEST_FEE + 1));

        vm.recordLogs();
        (bool taken,) = sendDeposit(vault, alice, amount, packs);
        if (!taken) return;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (bytes memory record,) = abi.decode(logs[logs.length - 1].data, (bytes, address));

        uint256 place = model.count++;
        assertEq(numberAt(record, DEPOSIT_NUMBER_AT, 8), place + 1, "deposit number");
        assertEq(numberAt(record, RECEIVED_AT, 12), amount, "amount received");
        uint256 credited = numberAt(record, CREDITED_AT, 12);
        model.records[place] = record;
        // The fee is what the record says was received and not credited (SIE-258 rule 23).
        model.fees[place] = amount - credited;
        model.packPayments[place] = uint256(packs) * 171 * CREDIT_PRICE;
        model.credited += credited;
        model.waitingFees += model.fees[place];
        model.waitingPacks += model.packPayments[place];
    }

    /// A stranger asks for the fee of deposit `place`. The test's own books say whether
    /// the vault must pay or which rule must refuse.
    function collectAndCount(
        SietchVaultHarness vault,
        Model memory model,
        uint256 place,
        uint64 highestCovered
    ) internal {
        uint64 number = uint64(place + 1);
        bytes memory call = abi.encodeCall(SietchVault.collectDepositFee, (model.records[place]));
        vm.prank(stranger);
        (bool paid, bytes memory answer) = address(vault).call(call);

        if (number > highestCovered) {
            assertFalse(paid, "paid although not covered");
            assertEq(answer, notCovered(number, highestCovered), "refusal");
        } else if (model.settled[place]) {
            assertFalse(paid, "paid twice");
            assertEq(answer, settled(number), "refusal");
        } else if (model.fees[place] + model.packPayments[place] == 0) {
            assertFalse(paid, "paid nothing");
            assertEq(
                answer, abi.encodeWithSelector(SietchVault.NothingToCollect.selector), "refusal"
            );
        } else {
            assertTrue(paid, "refused");
            model.settled[place] = true;
            model.waitingFees -= model.fees[place];
            model.waitingPacks -= model.packPayments[place];
            model.paidFees += model.fees[place];
            model.paidPacks += model.packPayments[place];
        }
    }

    /// What holds after every step: the vault's balances are users' money plus money
    /// apart, the pot holds exactly what was settled, and users' money is the sum of what
    /// was credited, which never falls.
    function assertBooks(SietchVaultHarness vault, Model memory model) internal view {
        (uint96 inAsset, uint96 inEth) = vault.moneyApart();
        assertEq(vault.usersMoney(), model.credited, "users' money");

        address token = vault.token();
        if (token == address(0)) {
            assertEq(inAsset, model.waitingFees + model.waitingPacks, "money apart");
            assertEq(inEth, 0, "money apart in ETH");
            assertEq(address(vault).balance, model.credited + inAsset, "vault's ETH");
            assertEq(address(pot).balance, model.paidFees + model.paidPacks, "pot's ETH");
        } else {
            assertEq(inAsset, model.waitingFees, "money apart in the asset");
            assertEq(inEth, model.waitingPacks, "money apart in ETH");
            assertEq(
                IERC20(token).balanceOf(address(vault)), model.credited + inAsset, "vault's tokens"
            );
            assertEq(address(vault).balance, inEth, "vault's ETH");
            assertEq(IERC20(token).balanceOf(address(pot)), model.paidFees, "pot's tokens");
            assertEq(address(pot).balance, model.paidPacks, "pot's ETH");
        }
    }

    // ---- Helpers

    /// A vault of the shared root contract that pays `feePot`. For a token vault Alice gets
    /// tokens and approves the vault.
    function newVault(address token, address feePot) internal returns (SietchVaultHarness vault) {
        vault = new SietchVaultHarness(
            SietchVault.Setup({
                asset: token == address(0) ? 1 : 2,
                token: token,
                // Test networks use generations from 0x8000 up (ADR-101 section 0).
                generation: 0x8001,
                cap: token == address(0) ? ETH_CAP : USDT_CAP,
                largestQuickPayment: 1,
                largestSmallRequest: 1,
                rootContract: address(root),
                feePot: feePot,
                listContract: address(list),
                slhDsaVerifier: address(verifier),
                slhDsaVerifierCodeHash: address(verifier).codehash
            })
        );
        if (token == address(0)) return vault;
        Minted(token).mint(alice, 1_000_000_000_000);
        // A call without a look at the answer: `MockUSDT.approve` answers with no bytes.
        vm.prank(alice);
        (bool approved,) =
            token.call(abi.encodeCall(IERC20.approve, (address(vault), type(uint256).max)));
        assertTrue(approved);
    }

    /// An ETH vault and a USDT vault that both pay a pot which calls back. Both charge the
    /// highest fee.
    function vaultsOfACallingPot()
        internal
        returns (
            CallbackFeePot callingPot,
            SietchVaultHarness etherVault,
            SietchVaultHarness tokenVault
        )
    {
        callingPot = new CallbackFeePot();
        etherVault = newVault(address(0), address(callingPot));
        tokenVault = newVault(address(usdt), address(callingPot));
        etherVault.setDepositFee(15);
        tokenVault.setDepositFee(15);
    }

    function depositCall(uint96 amount, uint64 packs) internal pure returns (bytes memory) {
        return abi.encodeCall(
            SietchVault.deposit,
            (
                keccak256("key root"),
                keccak256("spend hash"),
                keccak256("randomness"),
                1,
                amount,
                packs,
                HIGHEST_FEE,
                CREDIT_PRICE
            )
        );
    }

    /// `caller` calls `deposit` with exactly the ETH of SIE-258 rule 24.
    function sendDeposit(SietchVaultHarness vault, address caller, uint96 amount, uint64 packs)
        internal
        returns (bool taken, bytes memory answer)
    {
        uint256 value = uint256(packs) * PACK;
        if (vault.token() == address(0)) value += amount;
        bytes memory call = depositCall(amount, packs);
        vm.prank(caller);
        (taken, answer) = address(vault).call{value: value}(call);
    }

    /// Alice sends a deposit that must be accepted. Returns the record of its event, which
    /// is the last thing a deposit does.
    function deposited(SietchVaultHarness vault, uint96 amount, uint64 packs)
        internal
        returns (bytes memory record)
    {
        vm.recordLogs();
        (bool taken,) = sendDeposit(vault, alice, amount, packs);
        assertTrue(taken, "deposit refused");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (record,) = abi.decode(logs[logs.length - 1].data, (bytes, address));
        assertEq(record.length, 203);
    }

    /// A stranger sends `collectDepositFee`, which must be accepted.
    function collect(SietchVaultHarness vault, bytes memory record) internal {
        vm.prank(stranger);
        vault.collectDepositFee(record);
    }

    /// A stranger sends `collectDepositFee`, which must be refused with exactly `refusal`.
    /// The balances, the counters, the lock and what is stored under `number` stay as
    /// they were.
    function assertRefused(
        SietchVaultHarness vault,
        uint64 number,
        bytes memory record,
        bytes memory refusal
    ) internal {
        Books memory books = booksOf(vault, number);

        vm.expectRevert(refusal);
        vm.prank(stranger);
        vault.collectDepositFee(record);

        assertUnchanged(vault, number, books);
    }

    /// The vault takes no ETH with this call, so it reverts without a named error.
    function assertRefusedWithOneWei(SietchVaultHarness vault, uint64 number, bytes memory record)
        internal
    {
        Books memory books = booksOf(vault, number);
        bytes memory call = abi.encodeCall(SietchVault.collectDepositFee, (record));

        vm.prank(stranger);
        (bool paid, bytes memory answer) = address(vault).call{value: 1}(call);

        assertFalse(paid, "accepted with 1 wei");
        assertEq(answer, "", "refusal");
        assertUnchanged(vault, number, books);
    }

    /// The pot makes `inner` with `value` wei while it receives the money of `record` from
    /// `outer`. The outer call is accepted and the inner one refused with `refusal`.
    function assertInnerCallRefused(
        CallbackFeePot callingPot,
        SietchVaultHarness outer,
        bytes memory record,
        address target,
        uint256 value,
        bytes memory inner,
        bytes memory refusal
    ) internal {
        callingPot.setCallback(target, value, inner);

        collect(outer, record);

        assertTrue(callingPot.calledBack(), "no inner call");
        assertFalse(callingPot.callbackSucceeded(), "inner call accepted");
        assertEq(callingPot.callbackAnswer(), refusal, "refusal of the inner call");
        assertFalse(root.paymentLocked(), "lock");
    }

    /// The call that the pot made in the middle of a payment is accepted when the pot
    /// makes it alone, so nothing but the guard or the lock refused it there.
    function assertAcceptedAlone(
        CallbackFeePot callingPot,
        address target,
        uint256 value,
        bytes memory inner
    ) internal {
        vm.prank(address(callingPot));
        (bool accepted,) = target.call{value: value}(inner);
        assertTrue(accepted, "refused alone");
    }

    function booksOf(SietchVaultHarness vault, uint64 number)
        internal
        view
        returns (Books memory books)
    {
        address token = vault.token();
        address feePot = vault.feePot();
        books.vaultEther = address(vault).balance;
        books.potEther = feePot.balance;
        books.callerEther = stranger.balance;
        if (token != address(0)) {
            books.vaultTokens = IERC20(token).balanceOf(address(vault));
            books.potTokens = IERC20(token).balanceOf(feePot);
            books.callerTokens = IERC20(token).balanceOf(stranger);
        }
        books.usersMoney = vault.usersMoney();
        (books.apartInAsset, books.apartInEth) = vault.moneyApart();
        books.packPayment = vault.packPayment(number);
        books.settled = vault.settled(number);
        books.recordHash = vault.depositRecordHash(number);
        books.locked = root.paymentLocked();
    }

    function assertUnchanged(SietchVaultHarness vault, uint64 number, Books memory books)
        internal
        view
    {
        Books memory current = booksOf(vault, number);
        assertEq(current.vaultEther, books.vaultEther, "vault's ETH");
        assertEq(current.vaultTokens, books.vaultTokens, "vault's tokens");
        assertEq(current.potEther, books.potEther, "pot's ETH");
        assertEq(current.potTokens, books.potTokens, "pot's tokens");
        assertEq(current.callerEther, books.callerEther, "caller's ETH");
        assertEq(current.callerTokens, books.callerTokens, "caller's tokens");
        assertEq(current.usersMoney, books.usersMoney, "users' money");
        assertEq(current.apartInAsset, books.apartInAsset, "money apart in the asset");
        assertEq(current.apartInEth, books.apartInEth, "money apart in ETH");
        assertEq(current.packPayment, books.packPayment, "stored pack payment");
        assertEq(current.settled, books.settled, "mark");
        assertEq(current.recordHash, books.recordHash, "stored record hash");
        assertEq(current.locked, books.locked, "lock");
    }

    function assertMoneyApart(SietchVaultHarness vault, uint256 inAsset, uint256 inEth)
        internal
        view
    {
        (uint96 shownInAsset, uint96 shownInEth) = vault.moneyApart();
        assertEq(shownInAsset, inAsset, "money apart in the asset");
        assertEq(shownInEth, inEth, "money apart in ETH");
    }

    /// How often `account` was called or asked for its code or balance in what was
    /// recorded.
    function touches(Vm.AccountAccess[] memory accesses, address account)
        internal
        pure
        returns (uint256 count)
    {
        for (uint256 place = 0; place < accesses.length; ++place) {
            if (accesses[place].account == account) ++count;
        }
    }

    function notCovered(uint64 number, uint64 highestCovered) internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(SietchVault.DepositNotCovered.selector, number, highestCovered);
    }

    function settled(uint64 number) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchVault.DepositSettled.selector, number);
    }

    /// The refusal of the guard against a call inside a call.
    function guard() internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
    }

    function firstBytes(bytes memory data, uint256 length)
        internal
        pure
        returns (bytes memory cut)
    {
        cut = new bytes(length);
        for (uint256 place = 0; place < length; ++place) {
            cut[place] = data[place];
        }
    }

    /// The number that stands big-endian in `length` bytes of `data`, from `offset` on.
    function numberAt(bytes memory data, uint256 offset, uint256 length)
        internal
        pure
        returns (uint256 number)
    {
        for (uint256 place = 0; place < length; ++place) {
            number = (number << 8) | uint8(data[offset + place]);
        }
    }
}
