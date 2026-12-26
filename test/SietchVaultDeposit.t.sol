// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {DepositRecord} from "../src/lib/DepositRecord.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {CallbackToken} from "./utils/CallbackToken.sol";
import {FeeOnTransferToken} from "./utils/FeeOnTransferToken.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {ShrinkingToken} from "./utils/ShrinkingToken.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";

/// Passes a call on with the ETH sent, so that the vault's direct caller is this contract
/// and not the sender of the transaction.
contract Forwarder {
    error Refused();

    function forward(address target, bytes calldata call) external payable {
        (bool accepted,) = target.call{value: msg.value}(call);
        if (!accepted) revert Refused();
    }
}

/// Forces the ETH it is created with into an address that cannot refuse it.
contract ForcedEther {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// Deposits into the vault (SIE-412). Every expected amount and byte is written out by
/// hand from SIE-258 or ADR-101, or read from the shared vectors. None is worked out with
/// the vault's or the library's code.
/// The amounts of the token vault are those of a USDT vault with a cap of $1M, and the
/// credit price is 4,000,000,000,000 wei. Both are examples, not the values at launch.
contract SietchVaultDepositTest is Test {
    // Test networks use generations from 0x8000 up (ADR-101 section 0).
    uint16 internal constant GENERATION = 0x8001;

    uint64 internal constant USDT_ASSET = 2;
    // The minimum is 1/100,000 of the cap (SIE-258 rule 3): 10,000,000 units.
    uint96 internal constant USDT_CAP = 1_000_000_000_000;

    uint64 internal constant ETH_ASSET = 1;
    // The minimum is 0.004 ETH.
    uint96 internal constant ETH_CAP = 400 ether;

    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;
    // One pack is 171 credits (SIE-258 rule 11): 171 x 4,000,000,000,000 wei.
    uint96 internal constant PACK = 684_000_000_000_000;
    // The highest fee of SIE-258 rule 9, 0.15%.
    uint16 internal constant HIGHEST_FEE = 15;

    // The note fields of the shared vectors with label 0x0101.
    bytes32 internal constant KEY_ROOT =
        0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
    bytes32 internal constant SPEND_HASH =
        0x202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f;
    bytes32 internal constant RANDOMNESS =
        0x404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f;
    uint16 internal constant KEY_INDEX = 1;

    // Where a field starts in the deposit record (ADR-101 section 6).
    uint256 internal constant DEPOSIT_NUMBER_AT = 4;
    uint256 internal constant RECEIVED_AT = 118;
    uint256 internal constant CREDITED_AT = 130;
    uint256 internal constant CREDITS_AT = 142;
    uint256 internal constant NOTE_HASH_AT = 171;

    address internal constant ALICE = address(uint160(0xA1A2A3a4A5A6A7A8a9aAabaCAdaEaFB0B1b2B3B4));
    address internal bob = makeAddr("bob");

    /// One call of `deposit` and the ETH sent with it.
    struct Sent {
        bytes32 keyRoot;
        bytes32 spendHash;
        bytes32 randomness;
        uint16 keyIndex;
        uint96 amount;
        uint64 packs;
        uint16 highestFee;
        uint96 highestCreditPrice;
        uint256 etherSent;
    }

    /// What a refused deposit must leave as it was.
    struct Books {
        uint256 callerEther;
        uint256 callerTokens;
        uint256 vaultEther;
        uint256 vaultTokens;
        uint96 usersMoney;
        uint96 apartInAsset;
        uint96 apartInEth;
        uint64 nextDepositNumber;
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

        usdtVault = new SietchVaultHarness(tokenVaultSetup(address(usdt)));
        ethVault = new SietchVaultHarness(ethVaultSetup());

        usdt.mint(ALICE, 1_000_000_000_000);
        vm.prank(ALICE);
        usdt.approve(address(usdtVault), type(uint256).max);
        vm.deal(ALICE, 1_000 ether);
    }

    // ---- The record, the event and what is stored

    function test_a_direct_deposit_emits_its_203_byte_record_then_the_caller_and_stores_the_hash_of_the_record_alone()
        public
    {
        SietchVault.Setup memory setup = tokenVaultSetup(address(usdt));
        setup.asset = 0x1112131415161718;
        SietchVaultHarness vault = new SietchVaultHarness(setup);
        vm.prank(ALICE);
        usdt.approve(address(vault), 10_099_999);
        vault.setDepositFee(15);
        root.setNextDepositNumber(0xa1b2c3d4);
        vm.roll(0x013a4b5c);
        vm.warp(0x695a6b7c);

        // Three packs cost 3 x 684,000,000,000,000 wei.
        Sent memory sent = exact(vault, 10_099_999, 3);
        sent.keyIndex = 0x0102;
        sent.highestFee = 20;
        assertEq(sent.etherSent, 2_052_000_000_000_000);
        vm.recordLogs();
        send(vault, ALICE, sent);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        // ADR-101 section 2. Of 10,099,999 units at 0.15%, 10,084,849 are credited
        // (SIE-258, "Done means").
        bytes memory note = bytes.concat(
            hex"0101",
            hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            hex"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            hex"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
            hex"0102", // key index
            hex"00000000000000000099e1f1", // amount: 10,084,849
            hex"1112131415161718", // asset
            hex"0000000000000201", // credits: 3 x 171 = 513
            hex"01" // version
        );
        assertEq(note.length, 129);
        // ADR-101 section 6.
        bytes memory record = bytes.concat(
            hex"0601",
            hex"8001", // generation
            hex"00000000a1b2c3d4", // deposit number
            hex"1112131415161718", // asset
            hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            hex"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            hex"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
            hex"0102", // key index
            hex"0000000000000000009a1d1f", // amount received: 10,099,999
            hex"00000000000000000099e1f1", // amount credited: 10,084,849
            hex"0000000000000201", // credits
            hex"01", // note version
            hex"0014", // highest fee accepted: 20
            hex"000f", // fee charged: 15
            hex"00000000013a4b5c", // block number
            hex"00000000695a6b7c", // block time
            keccak256(note)
        );
        assertEq(record.length, 203);
        // ADR-101 section 10, "Layout of `Deposited`".
        bytes memory data = bytes.concat(
            hex"0000000000000000000000000000000000000000000000000000000000000040",
            hex"000000000000000000000000a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4",
            hex"00000000000000000000000000000000000000000000000000000000000000cb",
            record,
            hex"000000000000000000000000000000000000000000"
        );
        assertEq(data.length, 320);

        // The token's event of the transfer, then the vault's.
        assertEq(logs.length, 2);
        assertEq(logs[1].emitter, address(vault));
        assertEq(logs[1].topics.length, 1);
        assertEq(logs[1].topics[0], keccak256("Deposited(bytes,address)"));
        assertEq(logs[1].data, data);

        assertEq(vault.recordHash(0xa1b2c3d4), keccak256(record));
        assertEq(vault.packPayment(0xa1b2c3d4), 2_052_000_000_000_000);
        assertEq(vault.recordHash(0xa1b2c3d3), bytes32(0));
        assertEq(vault.recordHash(0xa1b2c3d5), bytes32(0));
        assertEq(vault.packPayment(0xa1b2c3d3), 0);
        assertEq(vault.packPayment(0xa1b2c3d5), 0);
        // The hash is found by the deposit number in storage place 2 (SIE-258 rule 22),
        // the pack payment in place 3.
        assertEq(
            vm.load(address(vault), keccak256(abi.encode(uint256(0xa1b2c3d4), uint256(2)))),
            keccak256(record)
        );
        assertEq(
            vm.load(address(vault), keccak256(abi.encode(uint256(0xa1b2c3d4), uint256(3)))),
            bytes32(uint256(2_052_000_000_000_000))
        );
        assertEq(nextDepositNumber(), 0xa1b2c3d5);
    }

    function test_a_deposit_through_another_contract_names_that_contract_and_not_the_sender_of_the_transaction()
        public
    {
        Forwarder forwarder = new Forwarder();
        Sent memory sent = exact(ethVault, 1 ether, 0);
        vm.deal(bob, 1 ether);

        // Bob sends the transaction. The note belongs to whoever holds the keys behind
        // the key root, and that is neither Bob nor the contract.
        vm.recordLogs();
        vm.prank(bob, bob);
        forwarder.forward{value: 1 ether}(address(ethVault), callOf(sent));
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(ethVault));
        assertEq(logs[0].data.length, 320);
        // The caller stands at offset 32: 12 zero bytes, then the address.
        assertEq(numberAt(logs[0].data, 32, 32), uint256(uint160(address(forwarder))));
        assertTrue(address(forwarder) != bob);
        assertEq(ethVault.usersMoney(), 1 ether);
    }

    // Today's bridge gives two equal deposits in one block the same hash, because the
    // deposit number is not part of it.
    function test_two_equal_deposits_by_one_sender_in_one_block_get_two_numbers_and_two_different_records()
        public
    {
        assertEq(nextDepositNumber(), 1);
        Sent memory sent = exact(usdtVault, 10_000_000, 1);

        bytes memory first = accepted(usdtVault, sent);
        bytes memory second = accepted(usdtVault, sent);

        assertEq(numberAt(first, DEPOSIT_NUMBER_AT, 8), 1);
        assertEq(numberAt(second, DEPOSIT_NUMBER_AT, 8), 2);
        assertTrue(keccak256(first) != keccak256(second));
        assertEq(usdtVault.recordHash(1), keccak256(first));
        assertEq(usdtVault.recordHash(2), keccak256(second));
        assertEq(usdtVault.packPayment(1), 684_000_000_000_000);
        assertEq(usdtVault.packPayment(2), 684_000_000_000_000);
        assertEq(nextDepositNumber(), 3);
    }

    function test_a_deposit_of_1_usdt_with_a_pack_and_fields_that_imitate_a_note_of_1_million_has_a_note_of_1_usdt()
        public
    {
        // The randomness ends with what a note of $1M has behind its randomness: key
        // index 0, then 1,000,000,000,000 units in 12 bytes.
        Sent memory sent = exact(usdtVault, 1_000_000, 1);
        sent.randomness = 0x404142434445464748494a4b4c4d4e4f5051000000000000000000e8d4a51000;
        sent.keyIndex = 0;

        bytes memory record = accepted(usdtVault, sent);

        bytes memory note = bytes.concat(
            hex"0101",
            hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            hex"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            hex"404142434445464748494a4b4c4d4e4f5051000000000000000000e8d4a51000",
            hex"0000", // key index
            hex"0000000000000000000f4240", // amount: 1,000,000 units, $1
            hex"0000000000000002", // asset
            hex"00000000000000ab", // credits: 171
            hex"01"
        );
        assertEq(note.length, 129);
        assertEq(bytes32(numberAt(record, NOTE_HASH_AT, 32)), keccak256(note));
        assertEq(numberAt(record, CREDITED_AT, 12), 1_000_000);
        assertEq(usdtVault.usersMoney(), 1_000_000);
    }

    // ---- What is checked before money moves

    function test_a_deposit_is_refused_in_both_vaults_while_the_lock_of_the_root_contract_is_on_and_accepted_after()
        public
    {
        vm.prank(bob);
        root.lockPayments();

        bytes memory refusal = abi.encodeWithSelector(SietchVault.PaymentsLocked.selector);
        assertRefused(usdtVault, exact(usdtVault, 10_000_000, 1), refusal);
        assertRefused(ethVault, exact(ethVault, 1 ether, 1), refusal);

        vm.prank(bob);
        root.unlockPayments();

        accepted(usdtVault, exact(usdtVault, 10_000_000, 1));
        accepted(ethVault, exact(ethVault, 1 ether, 1));
    }

    function test_a_deposit_is_refused_in_both_vaults_while_deposits_are_closed() public {
        root.setDepositsOpen(false);

        bytes memory refusal = abi.encodeWithSelector(SietchVault.DepositsClosed.selector);
        assertRefused(usdtVault, exact(usdtVault, 10_000_000, 1), refusal);
        assertRefused(ethVault, exact(ethVault, 1 ether, 1), refusal);

        root.setDepositsOpen(true);

        accepted(usdtVault, exact(usdtVault, 10_000_000, 1));
        accepted(ethVault, exact(ethVault, 1 ether, 1));
    }

    function test_a_deposit_is_refused_if_the_fee_is_above_the_highest_fee_the_depositor_accepts()
        public
    {
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);
        bytes memory refusal =
            abi.encodeWithSelector(SietchVault.DepositFeeAboveHighestAccepted.selector, 15, 14);

        Sent memory sent = exact(usdtVault, 20_000_000, 0);
        sent.highestFee = 14;
        assertRefused(usdtVault, sent, refusal);
        sent.highestFee = 15;
        accepted(usdtVault, sent);

        sent = exact(ethVault, 1 ether, 0);
        sent.highestFee = 14;
        assertRefused(ethVault, sent, refusal);
        sent.highestFee = 15;
        accepted(ethVault, sent);
    }

    function test_a_deposit_with_a_pack_is_refused_if_the_credit_price_is_above_the_highest_price_the_buyer_accepts()
        public
    {
        bytes memory refusal = abi.encodeWithSelector(
            SietchVault.CreditPriceAboveHighestAccepted.selector,
            4_000_000_000_000,
            3_999_999_999_999
        );

        Sent memory sent = exact(usdtVault, 10_000_000, 1);
        sent.highestCreditPrice = 3_999_999_999_999;
        assertRefused(usdtVault, sent, refusal);
        sent.highestCreditPrice = 4_000_000_000_000;
        accepted(usdtVault, sent);

        sent = exact(ethVault, 1 ether, 1);
        sent.highestCreditPrice = 3_999_999_999_999;
        assertRefused(ethVault, sent, refusal);
        sent.highestCreditPrice = 4_000_000_000_000;
        accepted(ethVault, sent);
    }

    function test_a_deposit_without_a_pack_is_accepted_at_any_credit_price_also_with_a_highest_price_of_0()
        public
    {
        Sent memory token = exact(usdtVault, 10_000_000, 0);
        token.highestCreditPrice = 0;
        Sent memory eth = exact(ethVault, 1 ether, 0);
        eth.highestCreditPrice = 0;

        accepted(usdtVault, token);
        accepted(ethVault, eth);

        root.setCreditPrice(5_000_000_000_000);
        accepted(usdtVault, token);
        accepted(ethVault, eth);

        root.setCreditPrice(3_000_000_000_000);
        accepted(usdtVault, token);
        accepted(ethVault, eth);

        assertEq(usdtVault.usersMoney(), 30_000_000);
        assertEq(ethVault.usersMoney(), 3 ether);
    }

    // ---- Exactly the right ETH (SIE-258 rule 24)

    function test_a_token_vault_takes_a_deposit_with_one_pack_only_with_exactly_the_pack_payment()
        public
    {
        Sent memory sent = exact(usdtVault, 10_000_000, 1);

        sent.etherSent = 683_999_999_999_999;
        assertRefused(
            usdtVault,
            sent,
            abi.encodeWithSelector(
                SietchVault.WrongEtherSent.selector, 683_999_999_999_999, 684_000_000_000_000
            )
        );
        sent.etherSent = 684_000_000_000_001;
        assertRefused(
            usdtVault,
            sent,
            abi.encodeWithSelector(
                SietchVault.WrongEtherSent.selector, 684_000_000_000_001, 684_000_000_000_000
            )
        );

        sent.etherSent = 684_000_000_000_000;
        bytes memory record = accepted(usdtVault, sent);
        assertAmounts(record, 10_000_000, 10_000_000, 171);
        assertEq(usdtVault.packPayment(1), 684_000_000_000_000);
        assertEq(usdtVault.apartInEth(), 684_000_000_000_000);
        assertEq(address(usdtVault).balance, 684_000_000_000_000);
    }

    function test_a_token_vault_takes_a_deposit_without_a_pack_only_without_eth() public {
        Sent memory sent = exact(usdtVault, 10_000_000, 0);

        sent.etherSent = 1;
        assertRefused(
            usdtVault, sent, abi.encodeWithSelector(SietchVault.WrongEtherSent.selector, 1, 0)
        );

        sent.etherSent = 0;
        accepted(usdtVault, sent);
        assertEq(usdtVault.packPayment(1), 0);
        assertEq(address(usdtVault).balance, 0);
    }

    function test_an_eth_vault_takes_1_eth_and_two_packs_only_with_exactly_their_sum() public {
        // 1 ETH + 2 x 684,000,000,000,000 wei.
        Sent memory sent = exact(ethVault, 1 ether, 2);

        sent.etherSent = 1_001_367_999_999_999_999;
        assertRefused(
            ethVault,
            sent,
            abi.encodeWithSelector(
                SietchVault.WrongEtherSent.selector,
                1_001_367_999_999_999_999,
                1_001_368_000_000_000_000
            )
        );
        sent.etherSent = 1_001_368_000_000_000_001;
        assertRefused(
            ethVault,
            sent,
            abi.encodeWithSelector(
                SietchVault.WrongEtherSent.selector,
                1_001_368_000_000_000_001,
                1_001_368_000_000_000_000
            )
        );

        sent.etherSent = 1_001_368_000_000_000_000;
        bytes memory record = accepted(ethVault, sent);
        assertAmounts(record, 1 ether, 1 ether, 342);
        assertEq(ethVault.packPayment(1), 1_368_000_000_000_000);
        assertEq(address(ethVault).balance, 1_001_368_000_000_000_000);
    }

    function test_an_eth_vault_takes_a_deposit_without_a_pack_only_with_eth_equal_to_the_amount()
        public
    {
        Sent memory sent = exact(ethVault, 1 ether, 0);

        sent.etherSent = 1 ether + 1;
        assertRefused(
            ethVault,
            sent,
            abi.encodeWithSelector(SietchVault.WrongEtherSent.selector, 1 ether + 1, 1 ether)
        );
        sent.etherSent = 1 ether - 1;
        assertRefused(
            ethVault,
            sent,
            abi.encodeWithSelector(SietchVault.WrongEtherSent.selector, 1 ether - 1, 1 ether)
        );

        sent.etherSent = 1 ether;
        bytes memory record = accepted(ethVault, sent);
        assertAmounts(record, 1 ether, 1 ether, 0);
        assertEq(ethVault.packPayment(1), 0);
        assertEq(address(ethVault).balance, 1 ether);
    }

    function test_a_deposit_with_a_pack_that_lands_after_the_price_rose_is_refused_and_accepted_at_the_new_price()
        public
    {
        // 171 x 5,000,000,000,000 wei.
        assertRefusedAfterThePriceMoved(usdtVault, 5_000_000_000_000, 855_000_000_000_000);
        assertRefusedAfterThePriceMoved(ethVault, 5_000_000_000_000, 855_000_000_000_000);
    }

    function test_a_deposit_with_a_pack_that_lands_after_the_price_fell_is_refused_and_accepted_at_the_new_price()
        public
    {
        // 171 x 3,000,000,000,000 wei.
        assertRefusedAfterThePriceMoved(usdtVault, 3_000_000_000_000, 513_000_000_000_000);
        assertRefusedAfterThePriceMoved(ethVault, 3_000_000_000_000, 513_000_000_000_000);
    }

    function test_an_eth_vault_with_a_fee_of_15_records_1_eth_received_and_credits_it_less_the_fee_without_the_pack_payment()
        public
    {
        ethVault.setDepositFee(15);

        bytes memory record = accepted(ethVault, exact(ethVault, 1 ether, 1));

        // SIE-258, tests for rule 24: the pack payment is in neither amount.
        assertAmounts(record, 1_000_000_000_000_000_000, 998_500_000_000_000_000, 171);
        assertEq(ethVault.usersMoney(), 998_500_000_000_000_000);
        assertEq(ethVault.packPayment(1), 684_000_000_000_000);
        // The fee of 1,500,000,000,000,000 wei and the pack payment wait together.
        assertEq(ethVault.apartInAsset(), 2_184_000_000_000_000);
        assertEq(ethVault.apartInEth(), 0);
        assertEq(address(ethVault).balance, 1_000_684_000_000_000_000);
    }

    function test_an_eth_vault_takes_packs_only_and_stores_the_eth_sent_as_the_pack_payment()
        public
    {
        Sent memory sent = exact(ethVault, 0, 1);
        assertEq(sent.etherSent, 684_000_000_000_000);

        bytes memory record = accepted(ethVault, sent);

        assertAmounts(record, 0, 0, 171);
        // The case "note-amount-zero-with-credits" of the shared vectors has these fields.
        assertEq(
            bytes32(numberAt(record, NOTE_HASH_AT, 32)),
            0x3054982a327f5d769b0104ff516090497e01cdd64f85bda9b8833d59ce9ad3b2
        );
        assertEq(ethVault.packPayment(1), 684_000_000_000_000);
        assertEq(ethVault.usersMoney(), 0);
        assertEq(ethVault.apartInAsset(), 684_000_000_000_000);
        assertEq(address(ethVault).balance, 684_000_000_000_000);
    }

    // Mallory picks amount and packs so that their sum passes 2^96 and starts again at a
    // few wei, and pays those few wei.
    function test_an_amount_and_a_pack_payment_whose_sum_passes_2_96_are_refused_when_only_the_wei_left_over_are_sent()
        public
    {
        // 115,830,646,950,678 packs cost 79,228,162,514,263,752,000,000,000,000 wei. With
        // an amount of 585,593,543,950,341 wei the sum is 2^96 + 5.
        Sent memory sent = exact(ethVault, 585_593_543_950_341, 115_830_646_950_678);
        sent.etherSent = 5;

        assertRefused(
            ethVault,
            sent,
            abi.encodeWithSelector(
                SietchVault.WrongEtherSent.selector, 5, 79_228_162_514_264_337_593_543_950_341
            )
        );
    }

    function test_packs_whose_payment_does_not_fit_into_12_bytes_are_refused_and_the_most_that_fit_are_accepted()
        public
    {
        // 2^96 - 1 = 79,228,162,514,264,337,593,543,950,335 wei pay for 115,830,646,950,678
        // packs of 684,000,000,000,000 wei and not for one more.
        vm.deal(ALICE, 80_000_000_000 ether);
        Sent memory sent = exact(usdtVault, 0, 115_830_646_950_679);
        assertEq(sent.etherSent, 79_228_162_514_264_436_000_000_000_000);
        assertRefused(
            usdtVault,
            sent,
            abi.encodeWithSelector(
                SietchVault.PackPaymentTooLarge.selector, 79_228_162_514_264_436_000_000_000_000
            )
        );

        sent = exact(usdtVault, 0, 115_830_646_950_678);
        assertEq(sent.etherSent, 79_228_162_514_263_752_000_000_000_000);
        bytes memory record = accepted(usdtVault, sent);
        // 115,830,646,950,678 x 171.
        assertAmounts(record, 0, 0, 19_807_040_628_565_938);
        assertEq(usdtVault.packPayment(1), 79_228_162_514_263_752_000_000_000_000);
        assertEq(usdtVault.apartInEth(), 79_228_162_514_263_752_000_000_000_000);
    }

    function test_credits_that_do_not_fit_into_8_bytes_are_refused_and_the_most_that_fit_are_accepted()
        public
    {
        // 2^64 - 1 = 18,446,744,073,709,551,615 credits are 107,875,696,337,482,757 packs
        // and not one more. At 1 wei a credit their payment fits into 12 bytes easily.
        root.setCreditPrice(1);
        Sent memory sent = exact(usdtVault, 0, 107_875_696_337_482_758);
        sent.highestCreditPrice = 1;
        sent.etherSent = 18_446_744_073_709_551_618;
        assertRefused(
            usdtVault,
            sent,
            abi.encodeWithSelector(SietchVault.CreditsTooLarge.selector, 18_446_744_073_709_551_618)
        );

        sent.packs = 107_875_696_337_482_757;
        sent.etherSent = 18_446_744_073_709_551_447;
        bytes memory record = accepted(usdtVault, sent);
        assertAmounts(record, 0, 0, 18_446_744_073_709_551_447);
        assertEq(usdtVault.packPayment(1), 18_446_744_073_709_551_447);
    }

    // ---- The amount received is measured, and the fee comes off it

    function test_a_fee_of_15_on_10099999_units_credits_10084849_units() public {
        usdtVault.setDepositFee(15);

        bytes memory record = accepted(usdtVault, exact(usdtVault, 10_099_999, 0));

        assertAmounts(record, 10_099_999, 10_084_849, 0);
        assertEq(usdtVault.usersMoney(), 10_084_849);
        assertEq(usdtVault.apartInAsset(), 15_150);
        assertEq(usdtVault.apartInEth(), 0);
    }

    // The fee taken is the amount received minus the amount credited, never the rate
    // times the amount: 0.15% of 9,999 units, rounded down, is 14 (SIE-258 rule 23).
    function test_a_fee_of_15_on_9999_units_with_a_pack_keeps_15_units_apart() public {
        usdtVault.setDepositFee(15);

        bytes memory record = accepted(usdtVault, exact(usdtVault, 9_999, 1));

        assertAmounts(record, 9_999, 9_984, 171);
        assertEq(usdtVault.usersMoney(), 9_984);
        assertEq(usdtVault.apartInAsset(), 15);
        assertEq(usdtVault.apartInEth(), 684_000_000_000_000);
    }

    function test_a_token_that_keeps_1_percent_of_100_units_sent_gives_99_received_and_99_less_the_fee_credited()
        public
    {
        FeeOnTransferToken token = new FeeOnTransferToken();
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup(address(token)));
        token.mint(ALICE, 100);
        vm.prank(ALICE);
        token.approve(address(vault), 100);
        vault.setDepositFee(15);

        bytes memory record = accepted(vault, exact(vault, 100, 1));

        // 99 x 9,985 / 10,000 = 98.85.
        assertAmounts(record, 99, 98, 171);
        assertEq(vault.usersMoney(), 98);
        assertEq(vault.apartInAsset(), 1);
        assertEq(token.balanceOf(address(vault)), 99);
        assertEq(token.balanceOf(ALICE), 0);
    }

    function test_a_token_that_keeps_1_percent_of_10000000_units_sent_without_a_pack_is_refused_by_the_minimum()
        public
    {
        FeeOnTransferToken token = new FeeOnTransferToken();
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup(address(token)));
        token.mint(ALICE, 10_000_000);
        vm.prank(ALICE);
        token.approve(address(vault), 10_000_000);

        assertRefused(
            vault,
            exact(vault, 10_000_000, 0),
            abi.encodeWithSelector(SietchVault.DepositBelowMinimum.selector, 9_900_000, 10_000_000)
        );
    }

    function test_a_token_that_calls_deposit_during_the_transfer_is_refused_and_the_outer_deposit_is_credited_only_what_arrived()
        public
    {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup(address(token)));
        token.mint(ALICE, 10_000_000);
        vm.prank(ALICE);
        token.approve(address(vault), 10_000_000);
        // The token itself is the caller of the inner deposit. It holds the tokens and has
        // given the allowance, so nothing but the guard can refuse it.
        Sent memory sent = exact(vault, 10_000_000, 0);
        token.mint(address(token), 10_000_000);
        vm.prank(address(token));
        token.approve(address(vault), 10_000_000);
        token.setCallback(address(vault), callOf(sent));

        bytes memory record = accepted(vault, sent);

        assertTrue(token.calledBack());
        assertFalse(token.callbackSucceeded());
        assertEq(
            token.callbackAnswer(),
            abi.encodeWithSelector(ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector)
        );
        assertAmounts(record, 10_000_000, 10_000_000, 0);
        assertEq(numberAt(record, DEPOSIT_NUMBER_AT, 8), 1);
        assertEq(vault.usersMoney(), 10_000_000);
        assertEq(token.balanceOf(address(vault)), 10_000_000);
        assertEq(token.balanceOf(address(token)), 10_000_000);
        assertEq(nextDepositNumber(), 2);

        // The same inner call alone is accepted.
        vm.prank(address(token));
        vault.deposit(
            sent.keyRoot,
            sent.spendHash,
            sent.randomness,
            sent.keyIndex,
            sent.amount,
            sent.packs,
            sent.highestFee,
            sent.highestCreditPrice
        );
        assertEq(vault.usersMoney(), 20_000_000);
        assertEq(token.balanceOf(address(token)), 0);
    }

    function test_an_amount_received_that_does_not_fit_into_12_bytes_is_refused_and_not_cut_off()
        public
    {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup(address(token)));
        token.mint(ALICE, 10_000_000);
        vm.prank(ALICE);
        token.approve(address(vault), 10_000_000);
        // During the transfer the token mints 2^96 units to the vault. Cut off to 12
        // bytes, the amount received would be the 10,000,000 units sent.
        token.setCallback(
            address(token), abi.encodeCall(CallbackToken.mint, (address(vault), 2 ** 96))
        );

        assertRefused(
            vault,
            exact(vault, 10_000_000, 0),
            abi.encodeWithSelector(
                SietchVault.AmountReceivedTooLarge.selector, 79_228_162_514_264_337_593_553_950_336
            )
        );
    }

    function test_a_token_vault_refuses_deposits_while_its_token_balance_is_one_unit_below_its_records()
        public
    {
        ShrinkingToken token = new ShrinkingToken();
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup(address(token)));
        token.mint(ALICE, 30_000_000);
        vm.prank(ALICE);
        token.approve(address(vault), 30_000_000);
        accepted(vault, exact(vault, 10_000_000, 0));

        token.shrink(address(vault), 1);
        assertRefused(
            vault,
            exact(vault, 10_000_000, 0),
            abi.encodeWithSelector(
                SietchVault.TokenBalanceBelowRecords.selector, 9_999_999, 10_000_000
            )
        );

        // The records are met exactly again.
        token.mint(address(vault), 1);
        accepted(vault, exact(vault, 10_000_000, 0));
        assertEq(vault.usersMoney(), 20_000_000);
    }

    // The waiting fee is part of the records: a balance that still covers users' money,
    // but not all of the fee, is short.
    function test_a_token_vault_refuses_deposits_while_its_token_balance_is_short_by_less_than_the_waiting_fee()
        public
    {
        ShrinkingToken token = new ShrinkingToken();
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup(address(token)));
        token.mint(ALICE, 10_099_999);
        vm.prank(ALICE);
        token.approve(address(vault), 10_099_999);
        vault.setDepositFee(15);
        accepted(vault, exact(vault, 10_099_999, 0));
        assertEq(vault.usersMoney(), 10_084_849);
        assertEq(vault.apartInAsset(), 15_150);

        // 10,084,850 units are left: one more than users' money.
        token.shrink(address(vault), 15_149);
        assertRefused(
            vault,
            exact(vault, 0, 1),
            abi.encodeWithSelector(
                SietchVault.TokenBalanceBelowRecords.selector, 10_084_850, 10_099_999
            )
        );
    }

    // ---- The minimum (SIE-258 rule 3)

    function test_without_a_pack_and_without_a_fee_9999999_units_are_refused_and_10000000_accepted()
        public
    {
        // ADR-101 section 10, "Named errors": 4 bytes for the name, then each value
        // padded to 32, 68 bytes in all.
        bytes memory refusal = bytes.concat(
            bytes4(keccak256("DepositBelowMinimum(uint96,uint96)")),
            hex"000000000000000000000000000000000000000000000000000000000098967f",
            hex"0000000000000000000000000000000000000000000000000000000000989680"
        );
        assertEq(refusal.length, 68);
        assertRefused(usdtVault, exact(usdtVault, 9_999_999, 0), refusal);

        bytes memory record = accepted(usdtVault, exact(usdtVault, 10_000_000, 0));
        assertAmounts(record, 10_000_000, 10_000_000, 0);
    }

    function test_without_a_pack_and_with_a_fee_of_15_10015022_units_are_refused_and_10015023_accepted()
        public
    {
        usdtVault.setDepositFee(15);

        assertRefused(
            usdtVault,
            exact(usdtVault, 10_015_022, 0),
            abi.encodeWithSelector(SietchVault.DepositBelowMinimum.selector, 9_999_999, 10_000_000)
        );

        bytes memory record = accepted(usdtVault, exact(usdtVault, 10_015_023, 0));
        assertAmounts(record, 10_015_023, 10_000_000, 0);
    }

    function test_with_one_pack_1_unit_is_accepted() public {
        bytes memory record = accepted(usdtVault, exact(usdtVault, 1, 1));

        assertAmounts(record, 1, 1, 171);
        assertEq(usdtVault.usersMoney(), 1);
    }

    function test_with_one_pack_9999999_units_are_accepted() public {
        bytes memory record = accepted(usdtVault, exact(usdtVault, 9_999_999, 1));

        assertAmounts(record, 9_999_999, 9_999_999, 171);
        assertEq(usdtVault.usersMoney(), 9_999_999);
    }

    function test_packs_without_money_give_a_note_with_amount_0_and_171_credits_a_pack_and_move_no_token()
        public
    {
        vm.expectCall(address(usdt), abi.encodeWithSelector(MockUSDT.transferFrom.selector), 0);
        bytes memory record = accepted(usdtVault, exact(usdtVault, 0, 2));

        bytes memory note = bytes.concat(
            hex"0101",
            hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            hex"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            hex"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
            hex"0001", // key index
            hex"000000000000000000000000", // amount: 0
            hex"0000000000000002", // asset
            hex"0000000000000156", // credits: 2 x 171 = 342
            hex"01"
        );
        assertEq(note.length, 129);
        assertEq(bytes32(numberAt(record, NOTE_HASH_AT, 32)), keccak256(note));
        assertAmounts(record, 0, 0, 342);
        assertEq(usdtVault.usersMoney(), 0);
        assertEq(usdtVault.packPayment(1), 1_368_000_000_000_000);
        assertEq(usdt.balanceOf(address(usdtVault)), 0);
    }

    function test_a_deposit_with_no_money_and_no_pack_is_refused_by_the_minimum_in_both_vaults()
        public
    {
        assertRefused(
            usdtVault,
            exact(usdtVault, 0, 0),
            abi.encodeWithSelector(SietchVault.DepositBelowMinimum.selector, 0, 10_000_000)
        );
        assertRefused(
            ethVault,
            exact(ethVault, 0, 0),
            abi.encodeWithSelector(SietchVault.DepositBelowMinimum.selector, 0, 0.004 ether)
        );
    }

    function test_without_a_pack_an_eth_vault_with_a_cap_of_400_eth_refuses_one_wei_below_its_minimum_and_accepts_the_minimum()
        public
    {
        assertRefused(
            ethVault,
            exact(ethVault, 0.004 ether - 1, 0),
            abi.encodeWithSelector(
                SietchVault.DepositBelowMinimum.selector, 3_999_999_999_999_999, 0.004 ether
            )
        );

        accepted(ethVault, exact(ethVault, 0.004 ether, 0));
        assertEq(ethVault.usersMoney(), 0.004 ether);
    }

    function test_a_vault_with_a_cap_of_1000000000001_units_refuses_10000000_units_and_accepts_10000001()
        public
    {
        usdtVault.setCap(1_000_000_000_001);

        assertRefused(
            usdtVault,
            exact(usdtVault, 10_000_000, 0),
            abi.encodeWithSelector(SietchVault.DepositBelowMinimum.selector, 10_000_000, 10_000_001)
        );

        accepted(usdtVault, exact(usdtVault, 10_000_001, 0));
        assertEq(usdtVault.usersMoney(), 10_000_001);
    }

    // The cap is raised through the harness here, as a carried-out vote will raise it
    // (SIE-416).
    function test_after_a_raise_to_twice_the_cap_a_deposit_at_the_old_minimum_without_a_pack_is_refused()
        public
    {
        usdtVault.setCap(2_000_000_000_000);

        assertRefused(
            usdtVault,
            exact(usdtVault, 10_000_000, 0),
            abi.encodeWithSelector(SietchVault.DepositBelowMinimum.selector, 10_000_000, 20_000_000)
        );

        accepted(usdtVault, exact(usdtVault, 20_000_000, 0));
    }

    // ---- The cap (SIE-258 rule 2)

    // The first 99,999 deposits of 10,000,000 units are set through the harness, with the
    // tokens to match. The two deposits at the limit are real.
    function test_the_100000th_deposit_of_the_minimum_fills_the_vault_and_one_more_is_refused()
        public
    {
        usdtVault.setUsersMoney(999_990_000_000);
        usdt.mint(address(usdtVault), 999_990_000_000);

        accepted(usdtVault, exact(usdtVault, 10_000_000, 0));
        assertEq(usdtVault.usersMoney(), 1_000_000_000_000);

        assertRefused(
            usdtVault,
            exact(usdtVault, 10_000_000, 0),
            abi.encodeWithSelector(
                SietchVault.DepositAboveCap.selector, 1_000_010_000_000, 1_000_000_000_000
            )
        );
    }

    function test_a_token_deposit_that_would_take_users_money_one_unit_above_the_cap_is_refused()
        public
    {
        usdtVault.setUsersMoney(999_990_000_000);
        usdt.mint(address(usdtVault), 999_990_000_000);

        assertRefused(
            usdtVault,
            exact(usdtVault, 10_000_001, 0),
            abi.encodeWithSelector(
                SietchVault.DepositAboveCap.selector, 1_000_000_000_001, 1_000_000_000_000
            )
        );
    }

    function test_an_eth_vault_refuses_one_wei_above_its_cap_and_accepts_exactly_the_cap() public {
        assertRefused(
            ethVault,
            exact(ethVault, 400 ether + 1, 0),
            abi.encodeWithSelector(SietchVault.DepositAboveCap.selector, 400 ether + 1, 400 ether)
        );

        accepted(ethVault, exact(ethVault, 400 ether, 0));
        assertEq(ethVault.usersMoney(), 400 ether);

        assertRefused(
            ethVault,
            exact(ethVault, 1, 1),
            abi.encodeWithSelector(SietchVault.DepositAboveCap.selector, 400 ether + 1, 400 ether)
        );
    }

    // Only users' money counts towards the cap. The room is 10,084,849 units and
    // 10,099,999 arrive, of which the fee takes 15,150.
    function test_a_deposit_whose_credited_amount_fills_the_cap_exactly_is_accepted_with_its_fee_and_pack_on_top_and_nothing_more_fits()
        public
    {
        usdtVault.setDepositFee(15);
        usdtVault.setUsersMoney(999_989_915_151);
        usdt.mint(address(usdtVault), 999_989_915_151);

        bytes memory record = accepted(usdtVault, exact(usdtVault, 10_099_999, 1));

        assertAmounts(record, 10_099_999, 10_084_849, 171);
        assertEq(usdtVault.usersMoney(), 1_000_000_000_000);
        assertEq(usdt.balanceOf(address(usdtVault)), 1_000_000_015_150);
        assertEq(address(usdtVault).balance, 684_000_000_000_000);

        // 2 units at 0.15% credit 1 unit, and 10,015,023 units credit 10,000,000.
        assertRefused(
            usdtVault,
            exact(usdtVault, 2, 1),
            abi.encodeWithSelector(
                SietchVault.DepositAboveCap.selector, 1_000_000_000_001, 1_000_000_000_000
            )
        );
        assertRefused(
            usdtVault,
            exact(usdtVault, 10_015_023, 0),
            abi.encodeWithSelector(
                SietchVault.DepositAboveCap.selector, 1_000_010_000_000, 1_000_000_000_000
            )
        );
    }

    // ---- The books

    // Today's bridge pays the treasury inside `deposit` and fails if the treasury refuses.
    function test_deposits_with_a_fee_and_a_pack_work_in_both_vaults_while_the_fee_pot_always_reverts()
        public
    {
        pot.setRefuses(true);
        usdtVault.setDepositFee(15);
        ethVault.setDepositFee(15);

        // No call at all goes to the pot.
        vm.expectCall(address(pot), bytes(""), 0);
        accepted(usdtVault, exact(usdtVault, 10_099_999, 1));
        accepted(ethVault, exact(ethVault, 1 ether, 1));

        assertEq(usdtVault.usersMoney(), 10_084_849);
        assertEq(ethVault.usersMoney(), 998_500_000_000_000_000);
        assertEq(address(pot).balance, 0);
        assertEq(usdt.balanceOf(address(pot)), 0);
    }

    function test_after_mixed_deposits_a_token_vault_holds_users_money_and_the_fees_in_tokens_and_the_pack_payments_in_eth()
        public
    {
        usdtVault.setDepositFee(15);
        accepted(usdtVault, exact(usdtVault, 10_099_999, 0));
        accepted(usdtVault, exact(usdtVault, 9_999, 2));
        accepted(usdtVault, exact(usdtVault, 0, 1));
        usdtVault.setDepositFee(0);
        accepted(usdtVault, exact(usdtVault, 10_000_000, 0));

        // Credited: 10,084,849 + 9,984 + 0 + 10,000,000. Fees: 15,150 + 15.
        assertEq(usdtVault.usersMoney(), 20_094_833);
        assertEq(usdtVault.apartInAsset(), 15_165);
        assertEq(usdt.balanceOf(address(usdtVault)), 20_109_998);
        // Three packs.
        assertEq(usdtVault.apartInEth(), 2_052_000_000_000_000);
        assertEq(address(usdtVault).balance, 2_052_000_000_000_000);
        assertEq(usdtVault.packPayment(1), 0);
        assertEq(usdtVault.packPayment(2), 1_368_000_000_000_000);
        assertEq(usdtVault.packPayment(3), 684_000_000_000_000);
        assertEq(usdtVault.packPayment(4), 0);
    }

    function test_after_mixed_deposits_an_eth_vault_holds_users_money_and_fees_and_pack_payments_in_eth()
        public
    {
        ethVault.setDepositFee(15);
        accepted(ethVault, exact(ethVault, 1 ether, 1));
        accepted(ethVault, exact(ethVault, 0, 2));
        ethVault.setDepositFee(0);
        accepted(ethVault, exact(ethVault, 0.004 ether, 0));

        // Credited: 998,500,000,000,000,000 + 0 + 4,000,000,000,000,000.
        assertEq(ethVault.usersMoney(), 1_002_500_000_000_000_000);
        // A fee of 1,500,000,000,000,000 and three packs of 684,000,000,000,000.
        assertEq(ethVault.apartInAsset(), 3_552_000_000_000_000);
        assertEq(ethVault.apartInEth(), 0);
        assertEq(address(ethVault).balance, 1_006_052_000_000_000_000);
        assertEq(ethVault.packPayment(1), 684_000_000_000_000);
        assertEq(ethVault.packPayment(2), 1_368_000_000_000_000);
        assertEq(ethVault.packPayment(3), 0);
    }

    function test_eth_forced_into_a_token_vault_is_credited_to_nobody_and_the_next_deposit_works()
        public
    {
        accepted(usdtVault, exact(usdtVault, 10_000_000, 1));
        Books memory books = booksOf(usdtVault, ALICE);

        new ForcedEther{value: 3 ether}(payable(address(usdtVault)));

        assertEq(address(usdtVault).balance, 3 ether + 684_000_000_000_000);
        books.vaultEther += 3 ether;
        assertUnchanged(usdtVault, ALICE, books);

        bytes memory record = accepted(usdtVault, exact(usdtVault, 10_000_000, 1));
        assertAmounts(record, 10_000_000, 10_000_000, 171);
        assertEq(usdtVault.usersMoney(), 20_000_000);
        assertEq(usdtVault.apartInEth(), 1_368_000_000_000_000);
        assertEq(address(usdtVault).balance, 3 ether + 1_368_000_000_000_000);
    }

    function test_eth_forced_into_an_eth_vault_is_credited_to_nobody_and_the_next_deposit_works()
        public
    {
        accepted(ethVault, exact(ethVault, 1 ether, 1));
        Books memory books = booksOf(ethVault, ALICE);

        new ForcedEther{value: 3 ether}(payable(address(ethVault)));

        assertEq(address(ethVault).balance, 4 ether + 684_000_000_000_000);
        books.vaultEther += 3 ether;
        assertUnchanged(ethVault, ALICE, books);

        bytes memory record = accepted(ethVault, exact(ethVault, 1 ether, 1));
        assertAmounts(record, 1 ether, 1 ether, 171);
        assertEq(ethVault.usersMoney(), 2 ether);
        assertEq(ethVault.apartInAsset(), 1_368_000_000_000_000);
        assertEq(address(ethVault).balance, 5 ether + 1_368_000_000_000_000);
    }

    // ---- The note against the shared vectors

    // The shared vector file has eleven cases with label 0x0101, five of them refused.
    // Three cannot be given to the library: an amount of 2^96 does not fit its 12-byte
    // type, and a key root of 31 or of 33 bytes does not fit its 32-byte type. Versions
    // 0 and 2 fit its uint8: it writes the version it is given, and the vault only ever
    // gives DepositRecord.NOTE_VERSION.
    function test_the_note_bytes_and_hash_equal_the_six_accepted_cases_of_the_shared_vectors()
        public
        view
    {
        string memory file = vm.readFile("vectors/sietch-vectors.json");
        uint256 acceptedCases;
        uint256 refusedCases;
        for (uint256 number = 0;; ++number) {
            string memory path = string.concat(".cases[", vm.toString(number), "]");
            if (!vm.keyExistsJson(file, path)) break;
            if (!same(vm.parseJsonString(file, string.concat(path, ".label")), "0x0101")) continue;
            if (vm.keyExistsJson(file, string.concat(path, ".refused"))) {
                ++refusedCases;
                continue;
            }
            ++acceptedCases;
            string memory id = vm.parseJsonString(file, string.concat(path, ".id"));

            bytes memory note = DepositRecord.note(
                vm.parseJsonBytes32(file, string.concat(path, ".input.keyRoot")),
                vm.parseJsonBytes32(file, string.concat(path, ".input.spendSecretHash")),
                vm.parseJsonBytes32(file, string.concat(path, ".input.randomness")),
                uint16(inputNumber(file, path, "keyIndex", type(uint16).max)),
                uint96(inputNumber(file, path, "amount", type(uint96).max)),
                uint64(inputNumber(file, path, "asset", type(uint64).max)),
                uint64(inputNumber(file, path, "feeCredits", type(uint64).max)),
                uint8(inputNumber(file, path, "version", type(uint8).max))
            );

            assertEq(note, vm.parseJsonBytes(file, string.concat(path, ".bytes")), id);
            assertEq(keccak256(note), vm.parseJsonBytes32(file, string.concat(path, ".result")), id);
        }
        assertEq(acceptedCases, 6);
        assertEq(refusedCases, 5);
    }

    // ---- Helpers

    /// A deposit with the note fields of the shared vectors, the highest fee of rule 9,
    /// today's credit price as the highest one accepted, and exactly the ETH of rule 24 at
    /// that price: the pack payment, and in the ETH vault the amount too.
    function exact(SietchVaultHarness vault, uint96 amount, uint64 packs)
        internal
        view
        returns (Sent memory sent)
    {
        sent = Sent({
            keyRoot: KEY_ROOT,
            spendHash: SPEND_HASH,
            randomness: RANDOMNESS,
            keyIndex: KEY_INDEX,
            amount: amount,
            packs: packs,
            highestFee: HIGHEST_FEE,
            highestCreditPrice: CREDIT_PRICE,
            etherSent: uint256(packs) * PACK
        });
        if (vault.token() == address(0)) sent.etherSent += amount;
    }

    function callOf(Sent memory sent) internal pure returns (bytes memory) {
        return abi.encodeCall(
            SietchVault.deposit,
            (
                sent.keyRoot,
                sent.spendHash,
                sent.randomness,
                sent.keyIndex,
                sent.amount,
                sent.packs,
                sent.highestFee,
                sent.highestCreditPrice
            )
        );
    }

    function send(SietchVaultHarness vault, address caller, Sent memory sent) internal {
        vm.prank(caller);
        vault.deposit{value: sent.etherSent}(
            sent.keyRoot,
            sent.spendHash,
            sent.randomness,
            sent.keyIndex,
            sent.amount,
            sent.packs,
            sent.highestFee,
            sent.highestCreditPrice
        );
    }

    /// Alice sends a deposit that must be accepted. Returns the record of its event.
    function accepted(SietchVaultHarness vault, Sent memory sent)
        internal
        returns (bytes memory record)
    {
        vm.recordLogs();
        send(vault, ALICE, sent);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        // The event is the last thing a deposit does, and the vault's only one.
        Vm.Log memory log = logs[logs.length - 1];
        assertEq(log.emitter, address(vault));
        for (uint256 earlier = 0; earlier + 1 < logs.length; ++earlier) {
            assertTrue(logs[earlier].emitter != address(vault));
        }
        assertEq(log.topics.length, 1);
        assertEq(log.topics[0], keccak256("Deposited(bytes,address)"));
        address caller;
        (record, caller) = abi.decode(log.data, (bytes, address));
        assertEq(caller, ALICE);
        assertEq(record.length, 203);
        assertEq(
            vault.recordHash(uint64(numberAt(record, DEPOSIT_NUMBER_AT, 8))), keccak256(record)
        );
    }

    /// Alice sends a deposit that must be refused with exactly `refusal`. Her balances and
    /// the vault's, all records and the next deposit number stay as they were.
    function assertRefused(SietchVaultHarness vault, Sent memory sent, bytes memory refusal)
        internal
    {
        Books memory books = booksOf(vault, ALICE);

        vm.expectRevert(refusal);
        send(vault, ALICE, sent);

        assertUnchanged(vault, ALICE, books);
    }

    function booksOf(SietchVaultHarness vault, address caller)
        internal
        view
        returns (Books memory books)
    {
        address token = vault.token();
        books.callerEther = caller.balance;
        books.vaultEther = address(vault).balance;
        if (token != address(0)) {
            books.callerTokens = IERC20(token).balanceOf(caller);
            books.vaultTokens = IERC20(token).balanceOf(address(vault));
        }
        books.usersMoney = vault.usersMoney();
        books.apartInAsset = vault.apartInAsset();
        books.apartInEth = vault.apartInEth();
        books.nextDepositNumber = nextDepositNumber();
    }

    function assertUnchanged(SietchVaultHarness vault, address caller, Books memory books)
        internal
        view
    {
        Books memory current = booksOf(vault, caller);
        assertEq(current.callerEther, books.callerEther, "caller's ETH");
        assertEq(current.callerTokens, books.callerTokens, "caller's tokens");
        assertEq(current.vaultEther, books.vaultEther, "vault's ETH");
        assertEq(current.vaultTokens, books.vaultTokens, "vault's tokens");
        assertEq(current.usersMoney, books.usersMoney, "users' money");
        assertEq(current.apartInAsset, books.apartInAsset, "money apart in the asset");
        assertEq(current.apartInEth, books.apartInEth, "money apart in ETH");
        assertEq(current.nextDepositNumber, books.nextDepositNumber, "next deposit number");
        // Nothing stands under the number that the deposit would have got.
        assertEq(vault.recordHash(books.nextDepositNumber), bytes32(0), "record hash");
        assertEq(vault.packPayment(books.nextDepositNumber), 0, "pack payment");
    }

    /// A deposit with one pack is made for today's price, by a buyer who accepts the
    /// highest price of rule 12. It lands after the price moved, so only the ETH sent is
    /// wrong. Sent again with the pack payment at the new price, it is accepted.
    function assertRefusedAfterThePriceMoved(
        SietchVaultHarness vault,
        uint96 newPrice,
        uint256 newPackPayment
    ) internal {
        root.setCreditPrice(CREDIT_PRICE);
        Sent memory sent = exact(vault, 10_000_000, 1);
        sent.highestCreditPrice = 20_000_000_000_000;
        uint256 due = sent.etherSent - PACK + newPackPayment;

        root.setCreditPrice(newPrice);
        assertRefused(
            vault,
            sent,
            abi.encodeWithSelector(SietchVault.WrongEtherSent.selector, sent.etherSent, due)
        );

        sent.etherSent = due;
        bytes memory record = accepted(vault, sent);
        assertAmounts(record, 10_000_000, 10_000_000, 171);
        assertEq(vault.packPayment(uint64(numberAt(record, DEPOSIT_NUMBER_AT, 8))), newPackPayment);
    }

    /// The amount received, the amount credited and the credits of a deposit record.
    function assertAmounts(bytes memory record, uint256 received, uint256 credited, uint256 credits)
        internal
        pure
    {
        assertEq(numberAt(record, RECEIVED_AT, 12), received, "amount received");
        assertEq(numberAt(record, CREDITED_AT, 12), credited, "amount credited");
        assertEq(numberAt(record, CREDITS_AT, 8), credits, "credits");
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

    /// The next deposit number of the root contract's stand-in, which has no call that
    /// shows it. It stands in its storage place 0 behind two flags (1 byte each) and the
    /// credit price (12).
    function nextDepositNumber() internal view returns (uint64) {
        return uint64(uint256(vm.load(address(root), bytes32(0))) >> 112);
    }

    /// A number of a case's input. The file writes numbers as decimal text. One that is
    /// above `most` fails the test here, so no cast above cuts anything off.
    function inputNumber(string memory file, string memory path, string memory field, uint256 most)
        internal
        pure
        returns (uint256 number)
    {
        number = vm.parseUint(vm.parseJsonString(file, string.concat(path, ".input.", field)));
        assertLe(number, most, field);
    }

    function same(string memory left, string memory right) internal pure returns (bool) {
        return keccak256(bytes(left)) == keccak256(bytes(right));
    }

    function tokenVaultSetup(address token) internal view returns (SietchVault.Setup memory) {
        return SietchVault.Setup({
            asset: USDT_ASSET,
            token: token,
            generation: GENERATION,
            cap: USDT_CAP,
            largestQuickPayment: 2_500_000_000,
            largestSmallRequest: 1_000_000_000,
            rootContract: address(root),
            feePot: address(pot),
            listContract: address(list),
            slhDsaVerifier: address(verifier),
            slhDsaVerifierCodeHash: address(verifier).codehash
        });
    }

    function ethVaultSetup() internal view returns (SietchVault.Setup memory setup) {
        setup = tokenVaultSetup(address(0));
        setup.asset = ETH_ASSET;
        setup.cap = ETH_CAP;
        setup.largestQuickPayment = 1 ether;
        setup.largestSmallRequest = 0.4 ether;
    }
}
