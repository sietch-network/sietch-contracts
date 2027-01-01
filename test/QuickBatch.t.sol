// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {QuickBatch} from "../src/lib/QuickBatch.sol";
import {SignedBytes} from "../src/lib/SignedBytes.sol";
import {WithdrawalLine} from "../src/lib/WithdrawalLine.sol";
import {LineCases} from "./utils/LineCases.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library a call of its own, so that it gets its bytes as calldata and
/// a test can expect its revert.
contract QuickBatchHarness {
    function read(bytes calldata message)
        external
        pure
        returns (bytes32 messageHash, QuickBatch.Fields memory fields)
    {
        return QuickBatch.read(message);
    }

    function hashOfLines(bytes calldata lines)
        external
        pure
        returns (uint256 count, bytes32 linesHash)
    {
        return QuickBatch.hashOfLines(lines);
    }

    function readLine(bytes calldata line)
        external
        pure
        returns (WithdrawalLine.Fields memory fields)
    {
        (, fields) = WithdrawalLine.read(line);
    }

    /// The hashes go back too, so that the optimizer keeps the work that is measured.
    function gasOfReadingAndHashing32Lines(bytes calldata lines)
        external
        view
        returns (uint256 used, bytes32 lineIds, bytes32 linesHash)
    {
        uint256 before = gasleft();
        for (uint256 i; i < 32; ++i) {
            (bytes32 lineId,) = WithdrawalLine.read(lines[i * 162:(i + 1) * 162]);
            lineIds ^= lineId;
        }
        (, linesHash) = QuickBatch.hashOfLines(lines);
        used = before - gasleft();
    }
}

/// The message is that of ADR-101 section 4: 190 bytes, the label 0x0502 first, then the
/// interface version at 2, the number of lines at 154 and the landing part at 188. The hash
/// of the lines is Keccak-256 over the label 0x0303 and the lines, each with its own label.
contract QuickBatchTest is Test, VectorCases, LineCases {
    bytes2 internal constant LABEL = 0x0502;
    bytes2 internal constant VERSION = 0x0100;
    bytes2 internal constant LINES_LABEL = 0x0303;

    QuickBatchHarness internal harness;

    function setUp() public {
        harness = new QuickBatchHarness();
    }

    // ---- The shared vectors of a message 0x0502

    function test_the_vectors_good_batches_give_every_field_the_hash_and_the_signed_bytes()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0502");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            (bytes memory lines, uint256 count) = linesOfInput(file, cases[i].at);

            (bytes32 messageHash, QuickBatch.Fields memory fields) = harness.read(cases[i].hashed);

            assertEq(
                abi.encode(fields),
                abi.encode(fieldsOfInput(file, cases[i].at, lines, count)),
                cases[i].id
            );
            assertEq(abi.encodePacked(messageHash), cases[i].result, cases[i].id);
            assertEq(
                SignedBytes.encode(LABEL, messageHash),
                vm.parseJsonBytes(file, string.concat(cases[i].at, ".signed")),
                cases[i].id
            );
            (uint256 counted, bytes32 linesHash) = harness.hashOfLines(lines);
            assertEq(counted, fields.numberOfLines, cases[i].id);
            assertEq(linesHash, fields.linesHash, cases[i].id);
        }
        assertGt(good, 0);
    }

    function test_the_vectors_refused_batches_are_refused_for_their_reason() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0502");

        // A refused case has no bytes, so they are joined from its input. The good cases
        // show first that this gives the bytes of a case.
        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            (bytes memory message,) = messageOfInput(file, cases[i].at);
            assertEq(message, cases[i].hashed, cases[i].id);
        }
        assertGt(good, 0);

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;
            (bytes memory message, uint256 count) = messageOfInput(file, cases[i].at);

            vm.expectRevert(errorOfReason(cases[i].refused, message, count, file, cases[i].at));
            harness.read(message);
        }
        assertGt(refused, 0);
    }

    // ---- The shared vectors of the lines 0x0303

    function test_the_vectors_good_lines_give_their_number_and_hash() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0303");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            (bytes memory lines, uint256 count) = linesOfInput(file, cases[i].at);
            assertEq(bytes.concat(LINES_LABEL, lines), cases[i].hashed, cases[i].id);

            (uint256 counted, bytes32 linesHash) = harness.hashOfLines(lines);

            assertEq(counted, count, cases[i].id);
            assertEq(abi.encodePacked(linesHash), cases[i].result, cases[i].id);
        }
        assertGt(good, 0);
    }

    function test_the_vectors_refused_lines_are_refused_for_their_reason() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0303");

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;
            (bytes memory lines, uint256 count) = linesOfInput(file, cases[i].at);
            bytes32 reason = keccak256(bytes(cases[i].refused));

            if (reason == keccak256("length")) {
                assertLinesLengthRefused(lines, lines.length);
            } else if (reason == keccak256("line-count")) {
                assertLineCountRefused(lines, count);
            } else if (reason == keccak256("share-zero")) {
                assertOnlyTheLinesWithShareZeroAreRefused(file, cases[i], lines, count);
            } else {
                revert(string.concat("no error for the reason ", cases[i].refused));
            }
        }
        assertGt(refused, 0);
    }

    // ---- The number of lines of a block

    function test_a_block_of_1_line_and_a_block_of_32_lines_are_hashed() public view {
        assertBlockHashed(new bytes(162), 1);
        assertBlockHashed(new bytes(32 * 162), 32);
    }

    function test_a_block_of_0_lines_is_refused() public {
        assertLineCountRefused("", 0);
    }

    function test_a_block_of_33_lines_is_refused() public {
        assertLineCountRefused(new bytes(33 * 162), 33);
    }

    function test_a_block_one_byte_short_of_a_line_is_refused() public {
        assertLinesLengthRefused(new bytes(161), 161);
    }

    function test_a_block_one_byte_longer_than_a_line_is_refused() public {
        assertLinesLengthRefused(new bytes(163), 163);
    }

    // ---- The message

    function test_a_batch_whose_label_differs_in_its_second_byte_is_refused() public {
        assertLabelRefused(messageWith(0x0501, VERSION, 1, 0), 0x0501);
    }

    function test_a_batch_whose_label_differs_in_its_first_byte_is_refused() public {
        assertLabelRefused(messageWith(0x0602, VERSION, 1, 0), 0x0602);
    }

    function test_a_batch_of_0_bytes_is_refused() public {
        assertLengthRefused("", 0);
    }

    function test_a_batch_of_1_line_and_a_batch_of_32_lines_are_read() public view {
        (, QuickBatch.Fields memory fields) = harness.read(messageWith(LABEL, VERSION, 1, 0));
        assertEq(fields.numberOfLines, 1);

        (, fields) = harness.read(messageWith(LABEL, VERSION, 32, 0));
        assertEq(fields.numberOfLines, 32);
    }

    function test_a_batch_of_0_lines_is_refused() public {
        assertCountRefused(0);
    }

    function test_a_batch_of_33_lines_is_refused() public {
        assertCountRefused(33);
    }

    // Its low byte alone is 1.
    function test_a_batch_of_257_lines_is_refused() public {
        assertCountRefused(257);
    }

    function test_a_landing_part_of_10000_is_read() public view {
        (, QuickBatch.Fields memory fields) = harness.read(messageWith(LABEL, VERSION, 1, 10_000));

        assertEq(fields.landingPart, 10_000);
    }

    function test_a_landing_part_of_10001_is_refused() public {
        assertLandingPartRefused(messageWith(LABEL, VERSION, 1, 10_001), 10_001);
    }

    // ---- The order of two refusals

    function test_a_wrong_length_is_refused_before_a_wrong_label() public {
        assertLengthRefused(bytes.concat(messageWith(0x0501, VERSION, 1, 0), hex"00"), 191);
    }

    function test_a_wrong_label_is_refused_before_a_wrong_version() public {
        assertLabelRefused(messageWith(0x0501, 0x000a, 1, 0), 0x0501);
    }

    function test_a_wrong_version_is_refused_before_a_wrong_line_count() public {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongInterfaceVersion.selector, 0x000a));
        harness.read(messageWith(LABEL, 0x000a, 0, 0));
    }

    function test_a_wrong_line_count_is_refused_before_a_landing_part_too_high() public {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongLineCount.selector, 33));
        harness.read(messageWith(LABEL, VERSION, 33, 10_001));
    }

    // ---- Widths

    // The numbers of the cases are small, so a reader of only their low bytes passes them.
    // The number of lines and the landing part stand at their highest accepted values.
    function test_the_numbers_of_a_batch_are_read_with_their_whole_width() public view {
        bytes memory message = new bytes(190);
        for (uint256 i; i < message.length; ++i) {
            message[i] = 0xff;
        }
        (message[0], message[1]) = (LABEL[0], LABEL[1]);
        (message[2], message[3]) = (VERSION[0], VERSION[1]);
        (message[154], message[155]) = (0x00, 0x20);
        (message[188], message[189]) = (0x27, 0x10);

        (, QuickBatch.Fields memory fields) = harness.read(message);

        assertEq(fields.chainId, type(uint256).max, "chainId");
        assertEq(fields.rootContract, address(type(uint160).max), "rootContract");
        assertEq(fields.generation, type(uint16).max, "generation");
        assertEq(fields.restartNumber, type(uint64).max, "restartNumber");
        assertEq(fields.batchNumber, type(uint64).max, "batchNumber");
        assertEq(fields.taggingBlockNumber, type(uint64).max, "taggingBlockNumber");
        assertEq(fields.deadline, type(uint64).max, "deadline");
        assertEq(fields.numberOfLines, 32, "numberOfLines");
        assertEq(fields.landingPart, 10_000, "landingPart");
    }

    // ---- Gas

    // Run with -vv to read the gas of reading 32 lines and hashing them.
    function test_32_lines_are_read_and_hashed() public view {
        bytes memory lines;
        for (uint256 i; i < 32; ++i) {
            lines = bytes.concat(lines, bytes2(0x0302), new bytes(160));
        }

        assertBlockHashed(lines, 32);

        (uint256 used,,) = harness.gasOfReadingAndHashing32Lines(lines);
        console.log("gas of reading 32 lines and hashing them", used);
    }

    // ---- Helpers

    function assertBlockHashed(bytes memory lines, uint256 count) private view {
        (uint256 counted, bytes32 linesHash) = harness.hashOfLines(lines);

        assertEq(counted, count);
        assertEq(linesHash, keccak256(bytes.concat(LINES_LABEL, lines)));
    }

    function assertLinesLengthRefused(bytes memory lines, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongLinesLength.selector, length));
        harness.hashOfLines(lines);
    }

    function assertLineCountRefused(bytes memory lines, uint256 count) private {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongLineCount.selector, count));
        harness.hashOfLines(lines);
    }

    function assertLengthRefused(bytes memory message, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongLength.selector, length));
        harness.read(message);
    }

    function assertLabelRefused(bytes memory message, bytes2 label) private {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongLabel.selector, label));
        harness.read(message);
    }

    function assertCountRefused(uint16 count) private {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.WrongLineCount.selector, count));
        harness.read(messageWith(LABEL, VERSION, count, 0));
    }

    function assertLandingPartRefused(bytes memory message, uint16 landingPart) private {
        vm.expectRevert(abi.encodeWithSelector(QuickBatch.LandingPartTooHigh.selector, landingPart));
        harness.read(message);
    }

    /// Nobody may spoil a batch for the others (SIE-262 rule 6): the hash of the lines is
    /// worked out all the same, and the amount check finds the line with the fault.
    function assertOnlyTheLinesWithShareZeroAreRefused(
        string memory file,
        VectorCase memory vector,
        bytes memory lines,
        uint256 count
    ) private view {
        assertBlockHashed(lines, count);

        uint256 faulty;
        for (uint256 i; i < count; ++i) {
            string memory object = lineObject(vector.at, i);
            WithdrawalLine.Amounts expected = WithdrawalLine.Amounts.Good;
            if (number(file, object, "share") == 0) {
                expected = WithdrawalLine.Amounts.ShareIsZero;
                ++faulty;
            }

            WithdrawalLine.Fields memory fields =
                harness.readLine(bytesOfLine(file, object, 0x0302, "withdrawalTag"));

            assertEq(uint256(WithdrawalLine.checkAmounts(fields)), uint256(expected), vector.id);
        }
        assertGt(faulty, 0, vector.id);
    }

    /// A message of 190 bytes that is zero outside the four values given.
    function messageWith(bytes2 label, bytes2 version, uint16 count, uint16 landingPart)
        private
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            label, version, new bytes(150), bytes2(count), new bytes(32), bytes2(landingPart)
        );
    }

    function errorOfReason(
        string memory reason,
        bytes memory message,
        uint256 count,
        string memory file,
        string memory at
    ) private pure returns (bytes memory) {
        bytes32 named = keccak256(bytes(reason));
        if (named == keccak256("length")) {
            return abi.encodeWithSelector(QuickBatch.WrongLength.selector, message.length);
        }
        if (named == keccak256("version")) {
            return abi.encodeWithSelector(
                QuickBatch.WrongInterfaceVersion.selector,
                uint16(bytes2(raw(file, string.concat(at, ".input"), "interfaceVersion")))
            );
        }
        if (named == keccak256("line-count")) {
            return abi.encodeWithSelector(QuickBatch.WrongLineCount.selector, count);
        }
        revert(string.concat("no error for the reason ", reason));
    }

    /// The label and then the fields of the input in the order of section 4. A case gives
    /// no number of lines and no hash of them, so both are worked out from its lines.
    function messageOfInput(string memory file, string memory at)
        private
        view
        returns (bytes memory message, uint256 count)
    {
        bytes memory lines;
        (lines, count) = linesOfInput(file, at);
        string memory object = string.concat(at, ".input");

        message = bytes.concat(LABEL, raw(file, object, "interfaceVersion"));
        message = bytes.concat(message, bytes32(number(file, object, "chainId")));
        message = bytes.concat(message, raw(file, object, "rootContract"));
        message = bytes.concat(message, number2(file, object, "generation"));
        message = bytes.concat(message, number8(file, object, "restartNumber"));
        message = bytes.concat(message, number8(file, object, "batchNumber"));
        message = bytes.concat(message, number8(file, object, "taggingBlockNumber"));
        message = bytes.concat(message, raw(file, object, "taggingBlockHash"));
        message = bytes.concat(message, number8(file, object, "deadline"));
        message = bytes.concat(message, raw(file, object, "signingSetHash"));
        message = bytes.concat(message, bytes2(SafeCast.toUint16(count)));
        message = bytes.concat(message, keccak256(bytes.concat(LINES_LABEL, lines)));
        message = bytes.concat(message, number2(file, object, "landingPart"));
    }

    function fieldsOfInput(string memory file, string memory at, bytes memory lines, uint256 count)
        private
        pure
        returns (QuickBatch.Fields memory fields)
    {
        string memory object = string.concat(at, ".input");
        fields.interfaceVersion = uint16(bytes2(raw(file, object, "interfaceVersion")));
        fields.chainId = number(file, object, "chainId");
        fields.rootContract = vm.parseJsonAddress(file, string.concat(object, ".rootContract"));
        fields.generation = SafeCast.toUint16(number(file, object, "generation"));
        fields.restartNumber = SafeCast.toUint64(number(file, object, "restartNumber"));
        fields.batchNumber = SafeCast.toUint64(number(file, object, "batchNumber"));
        fields.taggingBlockNumber = SafeCast.toUint64(number(file, object, "taggingBlockNumber"));
        fields.taggingBlockHash =
            vm.parseJsonBytes32(file, string.concat(object, ".taggingBlockHash"));
        fields.deadline = SafeCast.toUint64(number(file, object, "deadline"));
        fields.signingSetHash = vm.parseJsonBytes32(file, string.concat(object, ".signingSetHash"));
        fields.numberOfLines = SafeCast.toUint16(count);
        fields.linesHash = keccak256(bytes.concat(LINES_LABEL, lines));
        fields.landingPart = SafeCast.toUint16(number(file, object, "landingPart"));
    }

    function number2(string memory file, string memory object, string memory name)
        private
        pure
        returns (bytes2)
    {
        return bytes2(SafeCast.toUint16(number(file, object, name)));
    }

    function number8(string memory file, string memory object, string memory name)
        private
        pure
        returns (bytes8)
    {
        return bytes8(SafeCast.toUint64(number(file, object, name)));
    }
}
