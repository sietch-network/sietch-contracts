// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {StateLeaves} from "../src/lib/StateLeaves.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library a call of its own, so that the readers get their leaf as
/// calldata and a test can expect a revert.
contract StateLeavesHarness {
    function slowLineLabel(bytes32 marker, bytes32 lineId) external pure returns (bytes32) {
        return StateLeaves.slowLineLabel(marker, lineId);
    }

    function requestLabel(bytes32 marker, uint64 requestNumber) external pure returns (bytes32) {
        return StateLeaves.requestLabel(marker, requestNumber);
    }

    function readSpendLabel(bytes calldata shown, bytes32 marker)
        external
        pure
        returns (bytes32 leaf, StateLeaves.Spend spend, uint64 number, bytes32 lineId)
    {
        return StateLeaves.readSpendLabel(shown, marker);
    }

    function withdrawalLineLeaf(bytes32 lineId) external pure returns (bytes32) {
        return StateLeaves.withdrawalLineLeaf(lineId);
    }

    function answerLeaf(uint64 requestNumber, uint16 queue, uint16 answer)
        external
        pure
        returns (bytes32)
    {
        return StateLeaves.answerLeaf(requestNumber, queue, answer);
    }

    function readDepositLeaf(bytes calldata shown)
        external
        pure
        returns (
            bytes32 leaf,
            StateLeaves.Deposit found,
            uint64 depositNumber,
            bytes32 noteLeaf,
            uint64 position
        )
    {
        return StateLeaves.readDepositLeaf(shown);
    }

    function gasOfReadSpendLabel(bytes calldata shown, bytes32 marker)
        external
        view
        returns (uint256)
    {
        uint256 before = gasleft();
        StateLeaves.readSpendLabel(shown, marker);
        return before - gasleft();
    }

    function gasOfReadDepositLeaf(bytes calldata shown) external view returns (uint256) {
        uint256 before = gasleft();
        StateLeaves.readDepositLeaf(shown);
        return before - gasleft();
    }
}

/// The layouts are those of ADR-101 section 2, "Leaves of the state trees". A spend label is
/// 76 bytes: label 0x0401, marker, kind (2), reference (8), line ID. A deposit leaf is 50
/// bytes: label 0x0409, deposit number (8), note leaf, position (8).
contract StateLeavesTest is Test, VectorCases {
    bytes2 internal constant SPEND = 0x0401;
    bytes2 internal constant DEPOSIT = 0x0409;
    bytes32 internal constant MARKER = keccak256("a marker");
    bytes32 internal constant LINE = keccak256("a line");
    bytes32 internal constant NOTE_LEAF = keccak256("a note leaf");

    StateLeavesHarness internal harness;

    function setUp() public {
        harness = new StateLeavesHarness();
    }

    // ---- The shared vectors

    function test_the_vectors_good_spend_labels_give_the_hash_and_every_field() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0401");

        uint256 slow;
        uint256 request;
        uint256 quick;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;

            bytes32 marker = word(file, cases[i].at, "marker");
            uint256 kind = number(file, cases[i].at, "kind");
            uint64 reference_ = number8(file, cases[i].at, "reference");
            bytes32 lineId = word(file, cases[i].at, "lineId");
            bytes32 result = bytes32(cases[i].result);

            assertEq(keccak256(cases[i].hashed), result, cases[i].id);
            if (kind == 1) {
                ++slow;
                assertSpend(cases[i].hashed, marker, StateLeaves.Spend.Normal, reference_, lineId);
                assertEq(harness.slowLineLabel(marker, lineId), result, cases[i].id);
            } else if (kind == 2) {
                ++request;
                assertSpend(cases[i].hashed, marker, StateLeaves.Spend.Request, reference_, lineId);
                assertEq(harness.requestLabel(marker, reference_), result, cases[i].id);
            } else {
                ++quick;
                assertEq(kind, 3, cases[i].id);
                assertSpend(cases[i].hashed, marker, StateLeaves.Spend.Quick, reference_, lineId);
            }
        }
        assertGt(slow, 0);
        assertGt(request, 0);
        assertGt(quick, 0);
    }

    function test_the_vectors_refused_spend_labels_are_refused_or_no_label() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0401");

        // A refused case has no bytes, so they are joined from its input. The good cases
        // show first that this gives the bytes of a case.
        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            assertEq(spendLabelOfInput(file, cases[i].at), cases[i].hashed, cases[i].id);
        }
        assertGt(good, 0);

        uint256 wrongLength;
        uint256 unknownCode;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            bytes memory shown = spendLabelOfInput(file, cases[i].at);
            bytes32 reason = keccak256(bytes(cases[i].refused));

            if (reason == keccak256("length")) {
                ++wrongLength;
                // The marker that is meant is not looked at before the length.
                assertSpendLengthRefused(shown);
            } else if (reason == keccak256("unknown-code")) {
                ++unknownCode;
                assertNoLabel(shown, word(file, cases[i].at, "marker"));
            } else {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
        }
        assertGt(wrongLength, 0);
        assertGt(unknownCode, 0);
    }

    function test_the_vectors_withdrawal_line_leaves() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0405");

        uint256 good;
        uint256 wrongLength;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) {
                ++good;
                bytes32 leaf = harness.withdrawalLineLeaf(word(file, cases[i].at, "lineId"));
                assertEq(leaf, bytes32(cases[i].result), cases[i].id);
            } else if (keccak256(bytes(cases[i].refused)) == keccak256("length")) {
                ++wrongLength;
                // The library takes the line ID as bytes32, so a value of another length
                // cannot reach it.
                assertNotEq(raw(file, cases[i].at, "lineId").length, 32, cases[i].id);
            } else {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
        }
        assertGt(good, 0);
        assertGt(wrongLength, 0);
    }

    function test_the_vectors_answer_leaves() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0407");

        uint256 good;
        uint256 queueRefused;
        uint256 answerRefused;
        for (uint256 i; i < cases.length; ++i) {
            uint64 requestNumber = number8(file, cases[i].at, "requestNumber");
            uint16 queue = SafeCast.toUint16(number(file, cases[i].at, "queue"));
            uint16 answer = SafeCast.toUint16(number(file, cases[i].at, "answer"));

            if (bytes(cases[i].refused).length == 0) {
                ++good;
                bytes32 leaf = harness.answerLeaf(requestNumber, queue, answer);
                assertEq(leaf, bytes32(cases[i].result), cases[i].id);
                continue;
            }
            if (keccak256(bytes(cases[i].refused)) != keccak256("unknown-code")) {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
            // ADR-101 section 2: queues and answers are 1 and 2.
            if (queue != 1 && queue != 2) {
                ++queueRefused;
                vm.expectRevert(abi.encodeWithSelector(StateLeaves.UnknownQueue.selector, queue));
            } else {
                ++answerRefused;
                assertTrue(answer != 1 && answer != 2, cases[i].id);
                vm.expectRevert(abi.encodeWithSelector(StateLeaves.UnknownAnswer.selector, answer));
            }
            harness.answerLeaf(requestNumber, queue, answer);
        }
        assertGt(good, 0);
        assertGt(queueRefused, 0);
        assertGt(answerRefused, 0);
    }

    function test_the_vectors_good_deposit_leaves_give_the_hash_and_every_field() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0409");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;

            assertEq(keccak256(cases[i].hashed), bytes32(cases[i].result), cases[i].id);
            assertDeposit(
                cases[i].hashed,
                StateLeaves.Deposit.Good,
                number8(file, cases[i].at, "depositNumber"),
                word(file, cases[i].at, "noteLeaf"),
                number8(file, cases[i].at, "position")
            );
        }
        assertGt(good, 0);
    }

    function test_the_vectors_refused_deposit_leaves_are_answered_for_their_reason() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0409");

        // A refused case has no bytes, so they are joined from its input. The good cases
        // show first that this gives the bytes of a case.
        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            assertEq(depositLeafOfInput(file, cases[i].at), cases[i].hashed, cases[i].id);
        }
        assertGt(good, 0);

        uint256 wrongLength;
        uint256 wrongNumber;
        uint256 wrongPosition;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            bytes memory shown = depositLeafOfInput(file, cases[i].at);
            bytes32 reason = keccak256(bytes(cases[i].refused));

            if (reason == keccak256("length")) {
                ++wrongLength;
                assertDepositLengthRefused(shown);
            } else if (reason == keccak256("deposit-number")) {
                ++wrongNumber;
                assertDeposit(shown, StateLeaves.Deposit.NoLeaf, 0, 0, 0);
            } else if (reason == keccak256("position")) {
                ++wrongPosition;
                assertDeposit(shown, StateLeaves.Deposit.PositionOutOfRange, 0, 0, 0);
            } else {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
        }
        assertGt(wrongLength, 0);
        assertGt(wrongNumber, 0);
        assertGt(wrongPosition, 0);
    }

    // ---- The leaves the contract builds

    function test_the_label_of_a_request_takes_the_highest_request_number() public view {
        assertEq(
            harness.requestLabel(MARKER, type(uint64).max),
            keccak256(spendLabel(SPEND, MARKER, 2, type(uint64).max, 0))
        );
    }

    function test_every_queue_goes_with_every_answer() public view {
        for (uint16 queue = 1; queue <= 2; ++queue) {
            for (uint16 answer = 1; answer <= 2; ++answer) {
                assertEq(
                    harness.answerLeaf(type(uint64).max, queue, answer),
                    keccak256(abi.encodePacked(bytes2(0x0407), type(uint64).max, queue, answer))
                );
            }
        }
    }

    // 257 and 258 end in the bytes of 1 and 2.
    function test_queue_257_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(StateLeaves.UnknownQueue.selector, 257));
        harness.answerLeaf(1, 257, 1);
    }

    function test_answer_258_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(StateLeaves.UnknownAnswer.selector, 258));
        harness.answerLeaf(1, 1, 258);
    }

    // ---- A shown spend label

    function test_a_normal_label_with_a_line_id() public view {
        bytes32 lineId = bytes32(type(uint256).max);
        assertSpend(
            spendLabel(SPEND, MARKER, 1, 0, lineId), MARKER, StateLeaves.Spend.Normal, 0, lineId
        );
    }

    function test_a_normal_label_without_a_line_id() public view {
        assertSpend(spendLabel(SPEND, MARKER, 1, 0, 0), MARKER, StateLeaves.Spend.Normal, 0, 0);
    }

    function test_a_request_label_with_the_highest_request_number() public view {
        assertSpend(
            spendLabel(SPEND, MARKER, 2, type(uint64).max, 0),
            MARKER,
            StateLeaves.Spend.Request,
            type(uint64).max,
            0
        );
    }

    function test_a_quick_label_with_the_highest_batch_number() public view {
        bytes32 lineId = bytes32(type(uint256).max);
        assertSpend(
            spendLabel(SPEND, MARKER, 3, type(uint64).max, lineId),
            MARKER,
            StateLeaves.Spend.Quick,
            type(uint64).max,
            lineId
        );
    }

    function test_a_label_that_starts_with_0x0402_is_no_label() public view {
        assertNoLabel(spendLabel(0x0402, MARKER, 1, 0, LINE), MARKER);
    }

    function test_a_label_that_starts_with_0x0501_is_no_label() public view {
        assertNoLabel(spendLabel(0x0501, MARKER, 1, 0, LINE), MARKER);
    }

    function test_a_label_that_names_another_marker_is_no_label() public view {
        bytes memory shown = spendLabel(SPEND, MARKER, 1, 0, LINE);
        assertNoLabel(shown, MARKER ^ bytes32(uint256(1)));
        assertNoLabel(shown, MARKER ^ bytes32(bytes1(0x80)));
    }

    function test_kind_1_with_reference_7_is_no_label() public view {
        assertNoLabel(spendLabel(SPEND, MARKER, 1, 7, LINE), MARKER);
    }

    // The low 4 bytes of this reference are zero.
    function test_kind_1_with_reference_2_to_the_32_is_no_label() public view {
        assertNoLabel(spendLabel(SPEND, MARKER, 1, 1 << 32, LINE), MARKER);
    }

    function test_kind_2_with_a_line_id_is_no_label() public view {
        assertNoLabel(spendLabel(SPEND, MARKER, 2, 7, bytes32(uint256(1))), MARKER);
        assertNoLabel(spendLabel(SPEND, MARKER, 2, 7, bytes32(bytes1(0x01))), MARKER);
    }

    function test_kind_3_without_a_line_id_is_no_label() public view {
        assertNoLabel(spendLabel(SPEND, MARKER, 3, 7, 0), MARKER);
    }

    function test_kind_9_is_no_label() public view {
        assertNoLabel(spendLabel(SPEND, MARKER, 9, 0, LINE), MARKER);
        assertNoLabel(spendLabel(SPEND, MARKER, 9, 0, 0), MARKER);
    }

    // 257 ends in the byte of kind 1.
    function test_kind_257_is_no_label() public view {
        assertNoLabel(spendLabel(SPEND, MARKER, 257, 0, LINE), MARKER);
    }

    function test_a_spend_label_of_0_bytes_is_refused() public {
        assertSpendLengthRefused("");
    }

    function test_a_spend_label_of_75_bytes_is_refused() public {
        bytes memory shown = bytes.concat(SPEND, MARKER, hex"0001", new bytes(39));
        assertEq(shown.length, 75);
        assertSpendLengthRefused(shown);
    }

    function test_a_spend_label_of_77_bytes_is_refused() public {
        bytes memory shown = bytes.concat(spendLabel(SPEND, MARKER, 1, 0, LINE), hex"00");
        assertEq(shown.length, 77);
        assertSpendLengthRefused(shown);
    }

    // Run with -vv to read the gas of reading one spend label.
    function test_gas_of_reading_one_spend_label() public view {
        bytes memory shown = spendLabel(SPEND, MARKER, 3, 1, LINE);

        console.log("gas of reading one spend label", harness.gasOfReadSpendLabel(shown, MARKER));
    }

    // ---- A shown deposit leaf

    function test_deposit_number_0_is_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(DEPOSIT, 0, NOTE_LEAF, 5));
    }

    function test_deposit_number_1_is_good() public view {
        assertDeposit(
            depositLeaf(DEPOSIT, 1, NOTE_LEAF, 5), StateLeaves.Deposit.Good, 1, NOTE_LEAF, 5
        );
    }

    function test_deposit_number_2_to_the_32_minus_1_is_good() public view {
        assertDeposit(
            depositLeaf(DEPOSIT, 4294967295, NOTE_LEAF, 5),
            StateLeaves.Deposit.Good,
            4294967295,
            NOTE_LEAF,
            5
        );
    }

    function test_deposit_number_2_to_the_32_is_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(DEPOSIT, 4294967296, NOTE_LEAF, 5));
    }

    // The low 4 bytes hold 5.
    function test_deposit_number_2_to_the_32_plus_5_is_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(DEPOSIT, 4294967301, NOTE_LEAF, 5));
    }

    function test_a_deposit_number_with_its_top_byte_set_is_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(DEPOSIT, (1 << 56) + 5, NOTE_LEAF, 5));
    }

    function test_position_2_to_the_34_minus_1_is_good() public view {
        assertDeposit(
            depositLeaf(DEPOSIT, 5, NOTE_LEAF, 17179869183),
            StateLeaves.Deposit.Good,
            5,
            NOTE_LEAF,
            17179869183
        );
    }

    function test_position_2_to_the_34_is_out_of_range() public view {
        assertDeposit(
            depositLeaf(DEPOSIT, 5, NOTE_LEAF, 17179869184),
            StateLeaves.Deposit.PositionOutOfRange,
            0,
            0,
            0
        );
    }

    function test_a_position_with_its_top_byte_set_is_out_of_range() public view {
        assertDeposit(
            depositLeaf(DEPOSIT, 5, NOTE_LEAF, 1 << 56),
            StateLeaves.Deposit.PositionOutOfRange,
            0,
            0,
            0
        );
    }

    function test_a_deposit_leaf_that_starts_with_0x040a_is_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(0x040a, 5, NOTE_LEAF, 5));
    }

    function test_a_deposit_leaf_that_starts_with_0x0509_is_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(0x0509, 5, NOTE_LEAF, 5));
    }

    // SIE-260 rule 15: case b is looked at before case c.
    function test_a_wrong_number_and_a_wrong_position_are_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(DEPOSIT, 0, NOTE_LEAF, 17179869184));
    }

    function test_a_wrong_label_and_a_wrong_position_are_no_leaf_of_a_deposit() public view {
        assertNoDepositLeaf(depositLeaf(0x040a, 5, NOTE_LEAF, 17179869184));
    }

    function test_a_deposit_leaf_of_0_bytes_is_refused() public {
        assertDepositLengthRefused("");
    }

    function test_a_deposit_leaf_of_49_bytes_is_refused() public {
        bytes memory shown = bytes.concat(DEPOSIT, bytes8(uint64(5)), NOTE_LEAF, new bytes(7));
        assertEq(shown.length, 49);
        assertDepositLengthRefused(shown);
    }

    function test_a_deposit_leaf_of_51_bytes_is_refused() public {
        bytes memory shown = bytes.concat(depositLeaf(DEPOSIT, 5, NOTE_LEAF, 5), hex"00");
        assertEq(shown.length, 51);
        assertDepositLengthRefused(shown);
    }

    // Run with -vv to read the gas of reading one deposit leaf.
    function test_gas_of_reading_one_deposit_leaf() public view {
        bytes memory shown = depositLeaf(DEPOSIT, 5, NOTE_LEAF, 5);

        console.log("gas of reading one deposit leaf", harness.gasOfReadDepositLeaf(shown));
    }

    // ---- Helpers

    function assertSpend(
        bytes memory shown,
        bytes32 marker,
        StateLeaves.Spend spend,
        uint64 expectedNumber,
        bytes32 expectedLineId
    ) private view {
        (bytes32 leaf, StateLeaves.Spend found, uint64 reference_, bytes32 lineId) =
            harness.readSpendLabel(shown, marker);

        assertEq(leaf, keccak256(shown), "leaf");
        assertEq(uint256(found), uint256(spend), "spend");
        assertEq(reference_, expectedNumber, "reference");
        assertEq(lineId, expectedLineId, "lineId");
    }

    function assertNoLabel(bytes memory shown, bytes32 marker) private view {
        assertSpend(shown, marker, StateLeaves.Spend.NoLabel, 0, 0);
    }

    function assertSpendLengthRefused(bytes memory shown) private {
        vm.expectRevert(abi.encodeWithSelector(StateLeaves.WrongLength.selector, shown.length));
        harness.readSpendLabel(shown, MARKER);
    }

    function assertDeposit(
        bytes memory shown,
        StateLeaves.Deposit expected,
        uint64 expectedNumber,
        bytes32 expectedNoteLeaf,
        uint64 expectedPosition
    ) private view {
        (
            bytes32 leaf,
            StateLeaves.Deposit found,
            uint64 depositNumber,
            bytes32 noteLeaf,
            uint64 position
        ) = harness.readDepositLeaf(shown);

        assertEq(leaf, keccak256(shown), "leaf");
        assertEq(uint256(found), uint256(expected), "found");
        assertEq(depositNumber, expectedNumber, "depositNumber");
        assertEq(noteLeaf, expectedNoteLeaf, "noteLeaf");
        assertEq(position, expectedPosition, "position");
    }

    function assertNoDepositLeaf(bytes memory shown) private view {
        assertDeposit(shown, StateLeaves.Deposit.NoLeaf, 0, 0, 0);
    }

    function assertDepositLengthRefused(bytes memory shown) private {
        vm.expectRevert(abi.encodeWithSelector(StateLeaves.WrongLength.selector, shown.length));
        harness.readDepositLeaf(shown);
    }

    function spendLabel(
        bytes2 label,
        bytes32 marker,
        uint16 kind,
        uint64 reference_,
        bytes32 lineId
    ) private pure returns (bytes memory) {
        return bytes.concat(label, marker, bytes2(kind), bytes8(reference_), lineId);
    }

    function depositLeaf(bytes2 label, uint64 depositNumber, bytes32 noteLeaf, uint64 position)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(label, bytes8(depositNumber), noteLeaf, bytes8(position));
    }

    /// A hex field goes in as the bytes that stand there, so that a field one byte short or
    /// long gives a leaf one byte short or long.
    function spendLabelOfInput(string memory file, string memory at)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            SPEND,
            raw(file, at, "marker"),
            bytes2(SafeCast.toUint16(number(file, at, "kind"))),
            bytes8(number8(file, at, "reference")),
            raw(file, at, "lineId")
        );
    }

    function depositLeafOfInput(string memory file, string memory at)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            DEPOSIT,
            bytes8(number8(file, at, "depositNumber")),
            raw(file, at, "noteLeaf"),
            bytes8(number8(file, at, "position"))
        );
    }

    function raw(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes memory)
    {
        return vm.parseJsonBytes(file, string.concat(at, ".input.", name));
    }

    function word(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes32)
    {
        return vm.parseJsonBytes32(file, string.concat(at, ".input.", name));
    }

    /// A whole number stands in the file as decimal text.
    function number(string memory file, string memory at, string memory name)
        private
        pure
        returns (uint256)
    {
        return vm.parseUint(vm.parseJsonString(file, string.concat(at, ".input.", name)));
    }

    function number8(string memory file, string memory at, string memory name)
        private
        pure
        returns (uint64)
    {
        return SafeCast.toUint64(number(file, at, name));
    }
}
