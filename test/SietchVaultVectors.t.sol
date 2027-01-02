// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {DepositRecord} from "../src/lib/DepositRecord.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";
import {VectorCases, VectorCase} from "./utils/VectorCases.sol";

/// A list contract that answers "not listed" to one question alone, byte for byte and with
/// the same length, and reverts for every other one. `vm.expectCall` compares only the start
/// of the call data, so it would pass a question that is too long.
contract OneQuestionListStandIn {
    error AnotherQuestion();

    bytes32 internal immutable QUESTION_HASH;

    constructor(bytes memory question) {
        QUESTION_HASH = keccak256(question);
    }

    fallback() external {
        if (keccak256(msg.data) != QUESTION_HASH) revert AnotherQuestion();
        assembly ("memory-safe") {
            mstore(0x00, 0)
            return(0x00, 0x20)
        }
    }
}

/// What both contracts below deploy a vault with and vote on it with.
abstract contract VaultOverStandIns is Test {
    // 30 days of notice (SIE-258 rules 2 and 9), in seconds.
    uint256 internal constant NOTICE = 2_592_000;

    // The action codes of ADR-101 section 9 and of ADR-113 point 4.
    uint16 internal constant SET_THE_DEPOSIT_FEE = 0x0012;
    uint16 internal constant RAISE_THE_CAP = 0x001C;

    SlhDsaVerifier internal verifier;
    RootContractStandIn internal root;
    SanctionsListStandIn internal list;
    FeePotStandIn internal pot;

    function setUp() public virtual {
        verifier = new SlhDsaVerifier();
        root = new RootContractStandIn();
        list = new SanctionsListStandIn();
        pot = new FeePotStandIn();
        root.setDepositsOpen(true);
    }

    /// Test networks use generations from 0x8000 up (ADR-101 section 0).
    function setupOf(address token, uint96 cap) internal view returns (SietchVault.Setup memory) {
        return SietchVault.Setup({
            asset: 1,
            token: token,
            generation: 0x8001,
            cap: cap,
            largestQuickPayment: 0,
            largestSmallRequest: 0,
            rootContract: address(root),
            feePot: address(pot),
            listContract: address(list),
            slhDsaVerifier: address(verifier),
            slhDsaVerifierCodeHash: address(verifier).codehash
        });
    }

    /// An action `0x0508` for the vault, field by field as in the table of ADR-101 section 9:
    /// label, interface version, chain ID, contract, generation, action code, action number
    /// and end date, then the action's own value.
    function action(address vaultAddress, uint16 code, uint64 number, bytes memory value)
        internal
        view
        returns (bytes memory)
    {
        return bytes.concat(
            abi.encodePacked(bytes2(0x0508), bytes2(0x0100), block.chainid, vaultAddress),
            abi.encodePacked(uint16(0x8001), code, number, uint64(4_102_444_800)),
            value
        );
    }
}

/// What the vault writes, asks and takes, compared with the shared vectors (SIE-416). Every
/// expected byte is read from vectors/sietch-vectors.json.
contract SietchVaultVectorsTest is VaultOverStandIns, VectorCases {
    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;
    // SIE-258 rule 11.
    uint64 internal constant CREDITS_PER_PACK = 171;

    address internal constant DEPOSITOR = address(0xD1);

    /// The fields of a case's input that a deposit is made of.
    struct Input {
        uint64 asset;
        uint16 generation;
        uint64 depositNumber;
        uint96 received;
        uint96 credited;
        uint64 credits;
        uint64 packs;
        uint16 highestFee;
        uint16 feeCharged;
        uint64 blockNumber;
        uint64 blockTime;
        uint16 keyIndex;
        bytes32 keyRoot;
        bytes32 spendHash;
        bytes32 randomness;
    }

    /// What a refused call of `collectDepositFee` must leave where it is.
    struct Holdings {
        uint256 vaultTokens;
        uint256 vaultEther;
        uint256 potTokens;
        uint256 potEther;
    }

    MockUSDT internal usdt;

    function setUp() public override {
        super.setUp();
        usdt = new MockUSDT();
        root.setCreditPrice(CREDIT_PRICE);
    }

    // ---- The note 0x0101

    // Some refused cases cannot be given to the library: an amount of 2^96 does not fit its
    // 12-byte type, and a key root of 31 or of 33 bytes does not fit its 32-byte type.
    // Versions 0 and 2 fit its uint8: it writes the version it is given, and the vault only
    // ever gives DepositRecord.NOTE_VERSION.
    function test_the_vectors_give_the_note_bytes_and_hash_of_every_accepted_case() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0101");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            bytes memory note = noteOfInput(file, cases[i].at);

            assertEq(note, cases[i].hashed, cases[i].id);
            assertEq(abi.encodePacked(keccak256(note)), cases[i].result, cases[i].id);
        }
        assertGt(good, 0);
    }

    // ---- The deposit record 0x0601

    // Why no refused case can reach the vault, by its reason:
    // - length: a key root of 31 or of 33 bytes does not fit the 32-byte type of `deposit`.
    // - amount: 2^96 does not fit 12 bytes. The vault refuses to receive as much, and
    //   credits no more than it received.
    // - version: the vault always writes note version 1.
    // - deposit-number: the root contract gives the number out and has to keep it from 1 to
    //   2^32 - 1 (IRootContract). The vault does not check it.
    function test_the_vectors_deposit_records_are_what_a_deposit_emits_and_stores() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0601");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            Input memory input = inputOf(file, cases[i].at);

            (SietchVaultHarness vault, Vm.Log memory log) = depositOf(input, DEPOSITOR, DEPOSITOR);

            assertEq(recordOf(log), cases[i].hashed, cases[i].id);
            bytes32 stored = vault.depositRecordHash(input.depositNumber);
            assertEq(abi.encodePacked(stored), cases[i].result, cases[i].id);
            // The storage place that a wallet reads (SIE-258 rule 22).
            stored = vm.load(address(vault), keccak256(abi.encode(input.depositNumber, uint256(2))));
            assertEq(abi.encodePacked(stored), cases[i].result, cases[i].id);
        }
        assertGt(good, 0);
    }

    // ---- The event Deposited

    // A refused case is faulty event data for a reader to turn down. The vault only writes
    // this event.
    function test_the_vectors_deposit_event_carries_the_record_and_then_the_direct_caller() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("Deposited");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            Input memory input = inputOf(file, cases[i].at);
            address caller = vm.parseJsonAddress(file, string.concat(cases[i].at, ".input.caller"));
            bytes32 topic = vm.parseJsonBytes32(file, string.concat(cases[i].at, ".topic"));

            // Another sender of the transaction, so that it is told apart from the caller.
            (SietchVaultHarness vault, Vm.Log memory log) = depositOf(input, caller, address(0x5E));

            assertEq(log.emitter, address(vault), cases[i].id);
            assertEq(log.topics.length, 1, cases[i].id);
            assertEq(log.topics[0], topic, cases[i].id);
            assertEq(log.data, cases[i].hashed, cases[i].id);
        }
        assertGt(good, 0);
    }

    // ---- The event VoteEnded

    // Of the good cases, results 2 (cancelled) and 3 (vetoed) are left out: the vault cannot
    // send them before SIE-264, which adds both. A refused case is faulty data for a reader to
    // turn down, and the vault only writes this event.
    function test_the_vectors_a_lowered_deposit_fee_ends_its_vote_with_the_published_event()
        public
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("VoteEnded");

        uint256 compared;
        for (uint256 i; i < cases.length; ++i) {
            if (!isCarriedOut(file, cases[i])) continue;
            ++compared;
            SietchVaultHarness vault = new SietchVaultHarness(setupOf(address(0), 400 ether));
            vault.setDepositFee(15);
            bytes memory lowering = action(
                address(vault),
                SET_THE_DEPOSIT_FEE,
                actionNumberOf(file, cases[i].at),
                abi.encodePacked(uint16(5))
            );

            vm.recordLogs();
            vault.landDepositFeeVote(lowering, 0);

            // VotePassed, then VoteEnded.
            assertLastEventIsVoteEnded(file, cases[i], address(vault), 2);
        }
        assertGt(compared, 0);
    }

    function test_the_vectors_a_carried_out_raise_of_the_deposit_fee_sends_the_published_event()
        public
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("VoteEnded");

        uint256 compared;
        for (uint256 i; i < cases.length; ++i) {
            if (!isCarriedOut(file, cases[i])) continue;
            ++compared;
            SietchVaultHarness vault = new SietchVaultHarness(setupOf(address(0), 400 ether));
            uint64 actionNumber = actionNumberOf(file, cases[i].at);
            vault.landDepositFeeVote(
                action(
                    address(vault), SET_THE_DEPOSIT_FEE, actionNumber, abi.encodePacked(uint16(15))
                ),
                0
            );
            vm.warp(block.timestamp + NOTICE);

            vm.recordLogs();
            vault.carryOutVote(actionNumber);

            assertLastEventIsVoteEnded(file, cases[i], address(vault), 1);
        }
        assertGt(compared, 0);
    }

    function test_the_vectors_a_carried_out_raise_of_the_cap_sends_the_published_event() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("VoteEnded");

        uint256 compared;
        for (uint256 i; i < cases.length; ++i) {
            if (!isCarriedOut(file, cases[i])) continue;
            ++compared;
            SietchVaultHarness vault = new SietchVaultHarness(setupOf(address(0), 400 ether));
            uint64 actionNumber = actionNumberOf(file, cases[i].at);
            vault.landCapRaise(
                action(
                    address(vault), RAISE_THE_CAP, actionNumber, abi.encodePacked(uint96(600 ether))
                ),
                0
            );
            vm.warp(block.timestamp + NOTICE);

            vm.recordLogs();
            vault.carryOutVote(actionNumber);

            assertLastEventIsVoteEnded(file, cases[i], address(vault), 1);
        }
        assertGt(compared, 0);
    }

    // ---- The question isSanctioned

    function test_the_vectors_a_deposit_asks_the_list_contract_the_question_byte_for_byte() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("isSanctioned");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            address account =
                vm.parseJsonAddress(file, string.concat(cases[i].at, ".input.address"));
            SietchVaultHarness vault = vaultThatExpects(cases[i].hashed);

            depositEther(vault, account);

            assertEq(vault.usersMoney(), 1 ether, cases[i].id);
        }
        assertGt(good, 0);
    }

    // Shows that the list contract of the test above compares the question.
    function test_the_vectors_a_deposit_is_refused_by_a_list_contract_that_expects_a_faulty_question()
        public
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("isSanctioned");

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;
            address account =
                vm.parseJsonAddress(file, string.concat(cases[i].at, ".input.address"));
            SietchVaultHarness vault = vaultThatExpects(cases[i].hashed);

            vm.expectRevert(
                abi.encodeWithSelector(SietchVault.NoValidAnswerAbout.selector, account)
            );
            depositEther(vault, account);
        }
        assertGt(refused, 0);
    }

    // ---- The input of collectDepositFee

    function test_the_vectors_collect_deposit_fee_takes_the_record_of_a_deposit_and_no_faulty_one()
        public
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("collectDepositFee");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            Input memory input = inputOf(file, cases[i].at);
            (SietchVaultHarness vault, Vm.Log memory log) = depositOf(input, DEPOSITOR, DEPOSITOR);
            assertEq(recordOf(log), cases[i].hashed, cases[i].id);
            root.setHighestDepositCovered(input.depositNumber);

            assertEveryRefusedInputMovesNothing(vault, cases, input.depositNumber);

            Holdings memory before = holdingsOf(vault);
            // The vectors hold the input without Ethereum's padding: it is the record.
            vault.collectDepositFee(cases[i].hashed);

            uint256 fee = usdt.balanceOf(address(pot)) - before.potTokens;
            assertEq(fee, input.received - input.credited, cases[i].id);
            // By hand for this case: 40,000,000 received less 39,880,000 credited.
            if (keccak256(bytes(cases[i].id)) == keccak256("collect-deposit-fee")) {
                assertEq(fee, 120_000);
            }
            assertEq(
                address(pot).balance - before.potEther,
                uint256(input.credits) * CREDIT_PRICE,
                cases[i].id
            );
            assertTrue(vault.settled(input.depositNumber), cases[i].id);
        }
        assertGt(good, 0);
    }

    function assertEveryRefusedInputMovesNothing(
        SietchVaultHarness vault,
        VectorCase[] memory cases,
        uint64 depositNumber
    ) private {
        Holdings memory before = holdingsOf(vault);
        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;

            vm.expectRevert(SietchVault.UnknownDepositRecord.selector);
            vault.collectDepositFee(cases[i].hashed);

            Holdings memory current = holdingsOf(vault);
            assertEq(current.vaultTokens, before.vaultTokens, cases[i].id);
            assertEq(current.vaultEther, before.vaultEther, cases[i].id);
            assertEq(current.potTokens, before.potTokens, cases[i].id);
            assertEq(current.potEther, before.potEther, cases[i].id);
            assertFalse(vault.settled(depositNumber), cases[i].id);
        }
        assertGt(refused, 0);
    }

    // ---- Helpers

    /// Deploys a token vault and makes the deposit that the input of a case describes, as
    /// `caller` in a transaction that `sender` sends. The cap is the amount credited of the
    /// case, so the vault is filled to the unit and the minimum deposit is not above it.
    /// Returns the vault and the last event of the deposit.
    function depositOf(Input memory input, address caller, address sender)
        private
        returns (SietchVaultHarness vault, Vm.Log memory log)
    {
        SietchVault.Setup memory setup = setupOf(address(usdt), input.credited);
        setup.asset = input.asset;
        setup.generation = input.generation;
        vault = new SietchVaultHarness(setup);
        vault.setDepositFee(input.feeCharged);
        root.setNextDepositNumber(input.depositNumber);
        vm.roll(input.blockNumber);
        vm.warp(input.blockTime);

        uint256 packPayment = uint256(input.credits) * CREDIT_PRICE;
        usdt.mint(caller, input.received);
        vm.deal(caller, packPayment);
        vm.prank(caller);
        usdt.approve(address(vault), input.received);

        vm.recordLogs();
        vm.prank(caller, sender);
        vault.deposit{value: packPayment}(
            input.keyRoot,
            input.spendHash,
            input.randomness,
            input.keyIndex,
            input.received,
            input.packs,
            input.highestFee,
            CREDIT_PRICE
        );
        Vm.Log[] memory logs = vm.getRecordedLogs();
        log = logs[logs.length - 1];
    }

    /// Whether a case of `VoteEnded` is a good one with the result "carried out", which is 1.
    function isCarriedOut(string memory file, VectorCase memory vector)
        private
        pure
        returns (bool)
    {
        if (bytes(vector.refused).length != 0) return false;
        return inputNumber(file, vector.at, "voteResult", type(uint8).max) == 1;
    }

    function actionNumberOf(string memory file, string memory at) private pure returns (uint64) {
        return uint64(inputNumber(file, at, "actionNumber", type(uint64).max));
    }

    /// Takes the logs recorded so far: there are `events` of them, and the last one is the
    /// event of the case, sent by the vault.
    function assertLastEventIsVoteEnded(
        string memory file,
        VectorCase memory vector,
        address vault,
        uint256 events
    ) private view {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, events, vector.id);
        Vm.Log memory log = logs[events - 1];

        assertEq(log.emitter, vault, vector.id);
        assertEq(log.topics.length, 1, vector.id);
        bytes32 topic = vm.parseJsonBytes32(file, string.concat(vector.at, ".topic"));
        assertEq(log.topics[0], topic, vector.id);
        assertEq(log.data, vector.hashed, vector.id);
    }

    function recordOf(Vm.Log memory log) private pure returns (bytes memory record) {
        (record,) = abi.decode(log.data, (bytes, address));
    }

    /// An ETH vault whose list contract answers this one question alone.
    function vaultThatExpects(bytes memory question) private returns (SietchVaultHarness) {
        SietchVault.Setup memory setup = setupOf(address(0), 1 ether);
        setup.listContract = address(new OneQuestionListStandIn(question));
        return new SietchVaultHarness(setup);
    }

    /// `account` deposits 1 ETH in a transaction that it sends itself.
    function depositEther(SietchVaultHarness vault, address account) private {
        vm.deal(account, 1 ether);
        vm.prank(account, account);
        vault.deposit{value: 1 ether}(0, 0, 0, 0, 1 ether, 0, 0, 0);
    }

    function holdingsOf(SietchVaultHarness vault) private view returns (Holdings memory) {
        return Holdings({
            vaultTokens: usdt.balanceOf(address(vault)),
            vaultEther: address(vault).balance,
            potTokens: usdt.balanceOf(address(pot)),
            potEther: address(pot).balance
        });
    }

    function noteOfInput(string memory file, string memory at) private pure returns (bytes memory) {
        return DepositRecord.note(
            inputBytes32(file, at, "keyRoot"),
            inputBytes32(file, at, "spendSecretHash"),
            inputBytes32(file, at, "randomness"),
            uint16(inputNumber(file, at, "keyIndex", type(uint16).max)),
            uint96(inputNumber(file, at, "amount", type(uint96).max)),
            uint64(inputNumber(file, at, "asset", type(uint64).max)),
            uint64(inputNumber(file, at, "feeCredits", type(uint64).max)),
            uint8(inputNumber(file, at, "version", type(uint8).max))
        );
    }

    /// The input of a case with the fields of a deposit record. It fails for credits that are
    /// no whole number of packs.
    function inputOf(string memory file, string memory at)
        private
        pure
        returns (Input memory input)
    {
        input.asset = uint64(inputNumber(file, at, "asset", type(uint64).max));
        input.generation = uint16(inputNumber(file, at, "generation", type(uint16).max));
        input.depositNumber = uint64(inputNumber(file, at, "depositNumber", type(uint64).max));
        input.received = uint96(inputNumber(file, at, "amountReceived", type(uint96).max));
        input.credited = uint96(inputNumber(file, at, "amountCredited", type(uint96).max));
        input.credits = uint64(inputNumber(file, at, "feeCredits", type(uint64).max));
        assertEq(input.credits % CREDITS_PER_PACK, 0, "credits that are no whole packs");
        input.packs = input.credits / CREDITS_PER_PACK;
        input.highestFee = uint16(inputNumber(file, at, "highestFeeAccepted", type(uint16).max));
        input.feeCharged = uint16(inputNumber(file, at, "feeCharged", type(uint16).max));
        input.blockNumber = uint64(inputNumber(file, at, "ethereumBlockNumber", type(uint64).max));
        input.blockTime = uint64(inputNumber(file, at, "ethereumBlockTime", type(uint64).max));
        input.keyIndex = uint16(inputNumber(file, at, "keyIndex", type(uint16).max));
        input.keyRoot = inputBytes32(file, at, "keyRoot");
        input.spendHash = inputBytes32(file, at, "spendSecretHash");
        input.randomness = inputBytes32(file, at, "randomness");
    }

    /// A number of a case's input. The file writes numbers as decimal text. One that is
    /// above `most` fails the test here, so no cast above cuts anything off.
    function inputNumber(string memory file, string memory at, string memory field, uint256 most)
        private
        pure
        returns (uint256 number)
    {
        number = vm.parseUint(vm.parseJsonString(file, string.concat(at, ".input.", field)));
        assertLe(number, most, field);
    }

    function inputBytes32(string memory file, string memory at, string memory field)
        private
        pure
        returns (bytes32)
    {
        return vm.parseJsonBytes32(file, string.concat(at, ".input.", field));
    }
}

/// The fee and the cap in force, read from their storage place as a wallet reads them by a
/// storage path (SIE-258 rule 22), after real votes (SIE-416). The fee stands in the last 2
/// bytes of storage place 0 and the cap in the 12 bytes in front of it.
contract SietchVaultStoragePlacesTest is VaultOverStandIns {
    uint256 internal constant LANDED_AT = 1_800_000_000;

    SietchVaultHarness internal vault;

    function setUp() public override {
        super.setUp();
        vault = new SietchVaultHarness(setupOf(address(0), 400 ether));
        vm.warp(LANDED_AT);
    }

    function test_the_deposit_fee_in_storage_is_the_one_in_force_through_a_raise_and_a_lowering()
        public
    {
        assertFeeAndCap(0, 400 ether);

        vault.landDepositFeeVote(
            action(address(vault), SET_THE_DEPOSIT_FEE, 1, abi.encodePacked(uint16(15))), 0
        );
        assertFeeAndCap(0, 400 ether);
        vm.warp(LANDED_AT + NOTICE - 1);
        assertFeeAndCap(0, 400 ether);

        vm.warp(LANDED_AT + NOTICE);
        vault.carryOutVote(1);
        assertFeeAndCap(15, 400 ether);

        vault.landDepositFeeVote(
            action(address(vault), SET_THE_DEPOSIT_FEE, 2, abi.encodePacked(uint16(5))), 0
        );
        assertFeeAndCap(5, 400 ether);
    }

    function test_the_cap_in_storage_is_the_one_in_force_until_a_raise_is_carried_out() public {
        assertFeeAndCap(0, 400 ether);
        // A fee that is not 0, so that a raise of the cap that wrote over it would show.
        vault.landDepositFeeVote(
            action(address(vault), SET_THE_DEPOSIT_FEE, 1, abi.encodePacked(uint16(7))), 0
        );
        vm.warp(LANDED_AT + NOTICE);
        vault.carryOutVote(1);

        vault.landCapRaise(
            action(address(vault), RAISE_THE_CAP, 2, abi.encodePacked(uint96(600 ether))), 0
        );
        assertFeeAndCap(7, 400 ether);
        vm.warp(LANDED_AT + 2 * NOTICE - 1);
        assertFeeAndCap(7, 400 ether);

        vm.warp(LANDED_AT + 2 * NOTICE);
        vault.carryOutVote(2);
        assertFeeAndCap(7, 600 ether);
    }

    /// The view "terms" must say what the storage place says.
    function assertFeeAndCap(uint16 fee, uint96 cap) private view {
        uint256 place = uint256(vm.load(address(vault), bytes32(0)));
        assertEq(uint16(place), fee, "fee in storage");
        assertEq(uint96(place >> 16), cap, "cap in storage");

        (uint96 capInTerms,,, uint16 feeInTerms,,) = vault.terms();
        assertEq(feeInTerms, fee, "fee in terms");
        assertEq(capInTerms, cap, "cap in terms");
    }
}
