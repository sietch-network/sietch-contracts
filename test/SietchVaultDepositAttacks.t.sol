// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {stdError} from "forge-std/StdError.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {IRootContract} from "../src/interfaces/IRootContract.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {CallbackToken} from "./utils/CallbackToken.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";

/// Attacks on `deposit` (SIE-505). Every expected amount is written out or worked out from
/// SIE-258 and SIE-505, never with the vault's code.
/// The token vault is a USDT vault with a cap of $1M, the ETH vault has a cap of 400 ETH and
/// the credit price is 4,000,000,000,000 wei. All are examples, not the values at launch.
contract SietchVaultDepositAttacksTest is Test {
    uint96 internal constant USDT_CAP = 1_000_000_000_000;
    uint96 internal constant ETH_CAP = 400 ether;
    // 1/100,000 of the cap (SIE-258 rule 3).
    uint96 internal constant USDT_MINIMUM = 10_000_000;
    uint96 internal constant ETH_MINIMUM = 0.004 ether;

    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;
    // One pack is 171 credits (SIE-258 rule 11): 171 x 4,000,000,000,000 wei.
    uint96 internal constant PACK = 684_000_000_000_000;
    // The highest fee of SIE-258 rule 9, 0.15%.
    uint16 internal constant HIGHEST_FEE = 15;

    // Where a field starts in the deposit record (ADR-101 section 6).
    uint256 internal constant RECEIVED_AT = 118;
    uint256 internal constant CREDITED_AT = 130;

    /// The deposits of one fuzz run.
    uint256 internal constant DEPOSITS = 8;

    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    /// What a refused deposit must leave as it was. The record hashes and pack payments are
    /// those of the last deposit number taken and of the next one.
    struct Books {
        uint256 aliceEther;
        uint256 aliceTokens;
        uint256 vaultEther;
        uint256 vaultTokens;
        uint96 usersMoney;
        uint96 apartInAsset;
        uint96 apartInEth;
        uint64 nextDepositNumber;
        bytes32 lastRecordHash;
        bytes32 nextRecordHash;
        uint96 lastPackPayment;
        uint96 nextPackPayment;
    }

    /// One deposit of a fuzz run, before it is brought into range.
    struct Order {
        uint256 amountSeed;
        uint8 packs;
        uint8 fee;
        uint8 size;
    }

    struct Deposit {
        uint96 amount;
        uint64 packs;
        uint16 fee;
    }

    /// The test's own sums over the accepted deposits of one fuzz run.
    struct Sums {
        uint256 credited;
        uint256 fees;
        uint256 packPayments;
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

        usdtVault = new SietchVaultHarness(setupOf(address(usdt), USDT_CAP));
        ethVault = new SietchVaultHarness(setupOf(address(0), ETH_CAP));

        // Enough of both for every deposit of a fuzz run.
        usdt.mint(alice, DEPOSITS * USDT_CAP / 4);
        vm.prank(alice);
        usdt.approve(address(usdtVault), type(uint256).max);
        vm.deal(alice, 1_000 ether);
    }

    // ---- Single attacks

    function test_tokens_sent_straight_to_the_vault_are_in_no_counter_and_in_no_later_deposit()
        public
    {
        usdt.mint(bob, 5_000_000);
        vm.prank(bob);
        usdt.transfer(address(usdtVault), 5_000_000);
        usdtVault.setDepositFee(15);

        // Of 10,099,999 units at 0.15%, 10,084,849 are credited (SIE-258, "Done means").
        bytes memory record = accepted(usdtVault, 10_099_999, 1);

        assertEq(numberAt(record, RECEIVED_AT, 12), 10_099_999, "amount received");
        assertEq(numberAt(record, CREDITED_AT, 12), 10_084_849, "amount credited");
        assertEq(usdtVault.usersMoney(), 10_084_849, "users' money");
        assertEq(usdtVault.apartInAsset(), 15_150, "money apart in the asset");
        assertEq(usdtVault.apartInEth(), PACK, "money apart in ETH");
        assertEq(usdt.balanceOf(address(usdtVault)), 15_099_999, "vault's tokens");
    }

    function test_a_token_that_delivers_more_than_was_asked_for_has_the_measured_amount_credited()
        public
    {
        (CallbackToken token, SietchVaultHarness vault) = callbackVault();
        token.setCallback(
            address(token), abi.encodeCall(CallbackToken.mint, (address(vault), 3_000_000))
        );

        bytes memory record = accepted(vault, 10_000_000, 0);

        assertTrue(token.callbackSucceeded());
        assertEq(numberAt(record, RECEIVED_AT, 12), 13_000_000, "amount received");
        assertEq(numberAt(record, CREDITED_AT, 12), 13_000_000, "amount credited");
        assertEq(vault.usersMoney(), 13_000_000, "users' money");
    }

    function test_while_only_the_credit_price_reverts_a_deposit_without_a_pack_is_accepted_in_both_vaults()
        public
    {
        bytes memory failure = abi.encodeWithSelector(RootContractStandIn.Refused.selector);
        vm.mockCallRevert(address(root), abi.encodeCall(IRootContract.creditPrice, ()), failure);

        assertRefused(usdtVault, USDT_MINIMUM, 1, failure);
        assertRefused(ethVault, ETH_MINIMUM, 1, failure);

        accepted(usdtVault, USDT_MINIMUM, 0);
        accepted(ethVault, ETH_MINIMUM, 0);
    }

    function test_a_deposit_during_which_the_vaults_balance_falls_by_more_than_arrives_is_refused()
        public
    {
        (CallbackToken token, SietchVaultHarness vault) = callbackVault();
        accepted(vault, 20_000_000, 1);
        // 10,000,000 units arrive and 15,000,000 leave during the same transfer.
        vm.prank(address(vault));
        token.approve(address(token), 15_000_000);
        token.setCallback(
            address(token), abi.encodeCall(IERC20.transferFrom, (address(vault), bob, 15_000_000))
        );

        // Exactly this panic: a subtraction that wraps would still be refused, as an amount
        // that is too large.
        assertRefused(vault, 10_000_000, 1, stdError.arithmeticError);
    }

    // ---- The books over a row of deposits

    function testFuzz_the_books_of_the_token_vault_hold_after_every_deposit_of_a_row(Order[DEPOSITS] calldata orders)
        public
    {
        depositInARow(usdtVault, USDT_CAP, USDT_MINIMUM, orders);
    }

    function testFuzz_the_books_of_the_eth_vault_hold_after_every_deposit_of_a_row(Order[DEPOSITS] calldata orders)
        public
    {
        depositInARow(ethVault, ETH_CAP, ETH_MINIMUM, orders);
    }

    function depositInARow(
        SietchVaultHarness vault,
        uint96 cap,
        uint96 minimum,
        Order[DEPOSITS] calldata orders
    ) internal {
        Sums memory sums;
        for (uint256 place = 0; place < DEPOSITS; ++place) {
            Deposit memory next = inRange(orders[place], cap, minimum);
            vault.setDepositFee(next.fee);
            Books memory books = booksOf(vault);

            vm.recordLogs();
            (bool taken, bytes memory answer) = send(vault, next.amount, next.packs);

            if (taken) {
                addAccepted(vault, minimum, next, books, sums);
            } else {
                assertExpectedRefusal(cap, minimum, next, books, answer);
                assertUnchanged(vault, books);
            }
            assertBooks(vault, cap, sums);
        }
    }

    /// An order whose `size` divides by 4 is near the minimum. The others are large enough
    /// that a row of them can reach the cap. The amount is spread by a hash, because the
    /// fuzzer's own numbers are mostly small: taken as they are with `bound`, more than
    /// twice as many deposits fell below the minimum.
    function inRange(Order calldata order, uint96 cap, uint96 minimum)
        internal
        pure
        returns (Deposit memory)
    {
        uint256 most = order.size % 4 == 0 ? 2 * minimum : cap / 3;
        return Deposit({
            amount: uint96(uint256(keccak256(abi.encode(order.amountSeed))) % (most + 1)),
            packs: uint64(bound(order.packs, 0, 3)),
            fee: uint16(bound(order.fee, 0, HIGHEST_FEE))
        });
    }

    /// Checks what one accepted deposit did and adds it to the test's sums.
    function addAccepted(
        SietchVaultHarness vault,
        uint96 minimum,
        Deposit memory sent,
        Books memory books,
        Sums memory sums
    ) internal {
        bytes memory record = recordOfTheLastEvent();
        uint256 credited = numberAt(record, CREDITED_AT, 12);
        uint256 packPayment = uint256(sent.packs) * 171 * CREDIT_PRICE;

        assertEq(nextDepositNumber(), books.nextDepositNumber + 1, "next deposit number");
        // These tokens take no fee of their own, so all that was sent arrives.
        assertEq(numberAt(record, RECEIVED_AT, 12), sent.amount, "amount received");
        assertRoundedDown(credited, sent);
        if (sent.packs == 0) assertGe(credited, minimum, "credited without a pack");
        assertEq(vault.packPayment(books.nextDepositNumber), packPayment, "stored pack payment");

        sums.credited += credited;
        sums.fees += sent.amount - credited;
        sums.packPayments += packPayment;
    }

    function assertExpectedRefusal(
        uint96 cap,
        uint96 minimum,
        Deposit memory sent,
        Books memory books,
        bytes memory answer
    ) internal {
        // Both errors carry two numbers of 32 bytes each.
        assertEq(answer.length, 68, "length of the refusal");
        uint256 first = numberAt(answer, 4, 32);
        uint256 second = numberAt(answer, 36, 32);

        if (bytes4(answer) == SietchVault.DepositBelowMinimum.selector) {
            assertEq(sent.packs, 0, "below the minimum with a pack");
            assertEq(second, minimum, "minimum");
            assertLt(first, minimum, "credited below the minimum");
            assertRoundedDown(first, sent);
        } else if (bytes4(answer) == SietchVault.DepositAboveCap.selector) {
            assertEq(second, cap, "cap");
            assertGt(first, cap, "users' money above the cap");
            assertRoundedDown(first - books.usersMoney, sent);
        } else {
            fail(string.concat("unexpected refusal: ", vm.toString(answer)));
        }
    }

    /// The amount credited is the amount sent less the fee, rounded down (SIE-505).
    function assertRoundedDown(uint256 credited, Deposit memory sent) internal pure {
        uint256 afterFee = uint256(sent.amount) * (10_000 - sent.fee);
        assertLe(credited * 10_000, afterFee, "credited too much");
        assertGt((credited + 1) * 10_000, afterFee, "credited too little");
    }

    /// What holds after every deposit, accepted or refused (SIE-505).
    function assertBooks(SietchVaultHarness vault, uint96 cap, Sums memory sums) internal view {
        assertEq(vault.usersMoney(), sums.credited, "users' money");
        assertLe(vault.usersMoney(), cap, "users' money above the cap");

        address token = vault.token();
        if (token == address(0)) {
            assertEq(vault.apartInAsset(), sums.fees + sums.packPayments, "money apart");
            assertEq(vault.apartInEth(), 0, "money apart in ETH");
            assertEq(address(vault).balance, sums.credited + vault.apartInAsset(), "vault's ETH");
        } else {
            assertEq(vault.apartInAsset(), sums.fees, "money apart in the asset");
            assertEq(vault.apartInEth(), sums.packPayments, "money apart in ETH");
            assertEq(
                IERC20(token).balanceOf(address(vault)),
                sums.credited + vault.apartInAsset(),
                "vault's tokens"
            );
            assertEq(address(vault).balance, vault.apartInEth(), "vault's ETH");
        }
    }

    // ---- Helpers

    /// A token vault for a token that can make a call in the middle of a transfer. Alice
    /// holds its tokens and has approved the vault.
    function callbackVault() internal returns (CallbackToken token, SietchVaultHarness vault) {
        token = new CallbackToken();
        vault = new SietchVaultHarness(setupOf(address(token), USDT_CAP));
        token.mint(alice, 100_000_000);
        vm.prank(alice);
        token.approve(address(vault), type(uint256).max);
    }

    /// Alice calls `deposit` with exactly the ETH of SIE-258 rule 24.
    function send(SietchVaultHarness vault, uint96 amount, uint64 packs)
        internal
        returns (bool taken, bytes memory answer)
    {
        uint256 value = uint256(packs) * PACK;
        if (vault.token() == address(0)) value += amount;
        bytes memory call = abi.encodeCall(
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
        vm.prank(alice);
        (taken, answer) = address(vault).call{value: value}(call);
    }

    /// Alice sends a deposit that must be accepted. Returns the record of its event.
    function accepted(SietchVaultHarness vault, uint96 amount, uint64 packs)
        internal
        returns (bytes memory)
    {
        vm.recordLogs();
        (bool taken,) = send(vault, amount, packs);
        assertTrue(taken, "refused");
        return recordOfTheLastEvent();
    }

    /// Alice sends a deposit that must be refused with exactly `refusal`.
    function assertRefused(
        SietchVaultHarness vault,
        uint96 amount,
        uint64 packs,
        bytes memory refusal
    ) internal {
        Books memory books = booksOf(vault);

        (bool taken, bytes memory answer) = send(vault, amount, packs);

        assertFalse(taken, "accepted");
        assertEq(answer, refusal, "refusal");
        assertUnchanged(vault, books);
    }

    /// The vault's event is the last thing a deposit does.
    function recordOfTheLastEvent() internal view returns (bytes memory record) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (record,) = abi.decode(logs[logs.length - 1].data, (bytes, address));
    }

    function booksOf(SietchVaultHarness vault) internal view returns (Books memory books) {
        address token = vault.token();
        books.aliceEther = alice.balance;
        books.vaultEther = address(vault).balance;
        if (token != address(0)) {
            books.aliceTokens = IERC20(token).balanceOf(alice);
            books.vaultTokens = IERC20(token).balanceOf(address(vault));
        }
        books.usersMoney = vault.usersMoney();
        books.apartInAsset = vault.apartInAsset();
        books.apartInEth = vault.apartInEth();
        books.nextDepositNumber = nextDepositNumber();
        books.lastRecordHash = vault.recordHash(books.nextDepositNumber - 1);
        books.nextRecordHash = vault.recordHash(books.nextDepositNumber);
        books.lastPackPayment = vault.packPayment(books.nextDepositNumber - 1);
        books.nextPackPayment = vault.packPayment(books.nextDepositNumber);
    }

    function assertUnchanged(SietchVaultHarness vault, Books memory books) internal view {
        assertEq(abi.encode(booksOf(vault)), abi.encode(books), "the books changed");
    }

    /// The next deposit number of the root contract's stand-in, which has no call that
    /// shows it. It stands in its storage place 0 behind two flags (1 byte each) and the
    /// credit price (12).
    function nextDepositNumber() internal view returns (uint64) {
        return uint64(uint256(vm.load(address(root), bytes32(0))) >> 112);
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

    function setupOf(address token, uint96 cap) internal view returns (SietchVault.Setup memory) {
        return SietchVault.Setup({
            asset: token == address(0) ? 1 : 2,
            token: token,
            // Test networks use generations from 0x8000 up (ADR-101 section 0).
            generation: 0x8001,
            cap: cap,
            largestQuickPayment: cap / 400,
            largestSmallRequest: cap / 1_000,
            rootContract: address(root),
            feePot: address(pot),
            listContract: address(list),
            slhDsaVerifier: address(verifier),
            slhDsaVerifierCodeHash: address(verifier).codehash
        });
    }
}
