// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {ActionMessage} from "../src/lib/ActionMessage.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library a call of its own, so that it gets its message as calldata
/// and a test can expect its revert.
contract ActionMessageHarness {
    function read(bytes calldata message)
        external
        pure
        returns (bytes32 actionHash, ActionMessage.Fields memory fields)
    {
        return ActionMessage.read(message);
    }

    function checkFor(
        ActionMessage.Fields memory fields,
        uint256 chainId,
        address actionContract,
        uint16 generation,
        uint256 time
    ) external pure {
        ActionMessage.checkFor(fields, chainId, actionContract, generation, time);
    }

    function marksNumber(uint16 code) external pure returns (bool) {
        return ActionMessage.marksNumber(code);
    }

    function gasOfRead(bytes calldata message) external view returns (uint256) {
        uint256 before = gasleft();
        ActionMessage.read(message);
        return before - gasleft();
    }
}

/// The layout is that of ADR-101 section 9: the label 0x0508, the interface version at 2,
/// the chain ID at 4, the contract at 36, the generation at 56, the code at 58, the action
/// number at 60, the end date at 68, and the action's own values from 76 on.
contract ActionMessageTest is Test, VectorCases {
    bytes2 internal constant LABEL = 0x0508;
    bytes2 internal constant VERSION = 0x0100;

    /// One code of ADR-101 section 9 or ADR-113 point 4: the length of its whole message,
    /// and whether a vote uses up its action number or the hash of its message.
    struct Row {
        uint16 code;
        uint256 length;
        bool marksNumber;
    }

    ActionMessageHarness internal harness;

    function setUp() public {
        harness = new ActionMessageHarness();
    }

    // ---- The shared vectors

    function test_the_vectors_good_actions_give_every_field_and_the_hash() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0508");

        Row[27] memory table = rows();
        bool[27] memory seen;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;

            (bytes32 actionHash, ActionMessage.Fields memory fields) = harness.read(cases[i].hashed);

            assertFieldsOfInput(fields, file, cases[i].at);
            assertEq(abi.encodePacked(actionHash), cases[i].result, cases[i].id);
            for (uint256 row; row < table.length; ++row) {
                if (table[row].code == fields.code) seen[row] = true;
            }
        }
        for (uint256 row; row < table.length; ++row) {
            assertTrue(seen[row], vm.toString(table[row].code));
        }
    }

    function test_the_vectors_refused_actions_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0508");

        // A refused case has no bytes, so they are joined from its input. The good cases
        // show first that this gives the bytes of a case.
        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            assertEq(messageOfInput(file, cases[i].at), cases[i].hashed, cases[i].id);
        }
        assertGt(good, 0);

        uint256 lengths;
        uint256 amounts;
        uint256 codes;
        uint256 versions;
        for (uint256 i; i < cases.length; ++i) {
            bytes32 reason = keccak256(bytes(cases[i].refused));
            if (bytes(cases[i].refused).length == 0) continue;
            if (reason == keccak256("length")) ++lengths;
            if (reason == keccak256("amount")) ++amounts;
            if (reason == keccak256("unknown-code")) ++codes;
            if (reason == keccak256("version")) ++versions;

            bytes memory message = messageOfInput(file, cases[i].at);
            vm.expectRevert(errorOfReason(cases[i].refused, message, file, cases[i].at));
            harness.read(message);
        }
        assertGt(lengths, 0);
        assertGt(amounts, 0);
        assertGt(codes, 0);
        assertGt(versions, 0);
    }

    // ---- Codes and lengths

    // Run with -vv to read the gas of reading one action.
    function test_each_of_the_27_codes_is_read_at_its_length() public view {
        Row[27] memory table = rows();
        for (uint256 i; i < table.length; ++i) {
            bytes memory message = messageOf(table[i].code, table[i].length);

            (bytes32 actionHash, ActionMessage.Fields memory fields) = harness.read(message);

            assertEq(fields.code, table[i].code);
            assertEq(actionHash, keccak256(message));
        }

        console.log("gas of reading one action of 76 bytes", harness.gasOfRead(messageOf(2, 76)));
        console.log("gas of reading one action of 144 bytes", harness.gasOfRead(messageOf(12, 144)));
    }

    function test_each_code_is_refused_at_every_other_length_from_76_to_160() public {
        Row[27] memory table = rows();
        for (uint256 i; i < table.length; ++i) {
            // A call of its own for each code, which gives back the memory of its messages.
            this.assertOtherLengthsRefused(table[i].code, table[i].length);
        }
    }

    function assertOtherLengthsRefused(uint16 code, uint256 own) external {
        for (uint256 length = 76; length <= 160; ++length) {
            if (length == own) continue;
            assertLengthRefused(messageOf(code, length), length);
        }
    }

    function test_a_message_of_75_bytes_is_refused() public {
        assertLengthRefused(cut(messageOf(0x0002, 76), 75), 75);
    }

    function test_a_message_shorter_than_its_header_is_refused() public {
        bytes memory message = messageOf(0x0002, 76);
        uint256[8] memory lengths = [uint256(0), 1, 2, 3, 4, 58, 59, 60];
        for (uint256 i; i < lengths.length; ++i) {
            assertLengthRefused(cut(message, lengths[i]), lengths[i]);
        }
    }

    function test_every_other_code_up_to_0x0200_is_unknown() public {
        for (uint256 code; code <= 0x0200; ++code) {
            if (isListed(code)) continue;
            assertCodeRefused(SafeCast.toUint16(code));
        }
    }

    function test_the_retired_code_and_the_first_free_one_are_unknown() public {
        assertCodeRefused(0x0000);
        assertCodeRefused(0x0018);
        assertCodeRefused(0x001d);
        assertCodeRefused(0xffff);
    }

    function testFuzz_any_other_code_is_unknown(uint16 code) public {
        vm.assume(!isListed(code));

        assertCodeRefused(code);
    }

    // The code tells these apart, never the length.
    function test_a_rejection_and_a_validator_change_of_108_bytes_differ_by_their_code()
        public
        view
    {
        assertPair(0x0008, 0x000f, 108);
    }

    function test_the_credit_price_and_a_cap_raise_of_88_bytes_differ_by_their_code() public view {
        assertPair(0x0013, 0x001c, 88);
    }

    // ---- Label and version

    function test_a_label_that_differs_in_its_second_byte_is_refused() public {
        assertLabelRefused(messageWith(0x0507, VERSION, 0x0002, 76), 0x0507);
    }

    function test_a_label_that_differs_in_its_first_byte_is_refused() public {
        assertLabelRefused(messageWith(0x0608, VERSION, 0x0002, 76), 0x0608);
    }

    function test_a_version_that_differs_in_its_second_byte_is_refused() public {
        assertVersionRefused(messageWith(LABEL, 0x0101, 0x0002, 76), 0x0101);
    }

    function test_a_version_that_differs_in_its_first_byte_is_refused() public {
        assertVersionRefused(messageWith(LABEL, 0x0000, 0x0002, 76), 0x0000);
    }

    // ---- The order of the refusals (SIE-581)

    function test_a_short_message_is_refused_before_a_wrong_label() public {
        assertLengthRefused(cut(messageWith(0x0507, VERSION, 0x0002, 76), 75), 75);
    }

    function test_a_wrong_label_is_refused_before_a_wrong_version() public {
        assertLabelRefused(messageWith(0x0507, 0x000a, 0x0002, 76), 0x0507);
    }

    function test_a_wrong_version_is_refused_before_an_unknown_code() public {
        assertVersionRefused(messageWith(LABEL, 0x000a, 0x0018, 76), 0x000a);
    }

    function test_an_unknown_code_is_refused_before_any_length_above_75() public {
        vm.expectRevert(abi.encodeWithSelector(ActionMessage.UnknownCode.selector, 0x0018));
        harness.read(messageOf(0x0018, 77));
    }

    // ---- The whole width of the numbers

    // The numbers of the cases are small, so a reader of only their low bytes passes them.
    function test_the_largest_values_are_read_with_their_whole_width() public view {
        bytes memory message = new bytes(76);
        for (uint256 i; i < message.length; ++i) {
            message[i] = 0xff;
        }
        (message[0], message[1]) = (LABEL[0], LABEL[1]);
        (message[2], message[3]) = (VERSION[0], VERSION[1]);
        (message[58], message[59]) = (bytes1(0x00), bytes1(0x02));

        (, ActionMessage.Fields memory fields) = harness.read(message);

        assertEq(fields.interfaceVersion, 0x0100, "interfaceVersion");
        assertEq(fields.chainId, type(uint256).max, "chainId");
        assertEq(fields.actionContract, address(type(uint160).max), "contract");
        assertEq(fields.generation, type(uint16).max, "generation");
        assertEq(fields.actionNumber, type(uint64).max, "actionNumber");
        assertEq(fields.endDate, type(uint64).max, "endDate");
    }

    // ---- Chain, contract, generation and end date

    function test_a_vote_counts_up_to_and_in_the_second_of_its_end_date() public view {
        ActionMessage.Fields memory fields = someFields();

        harness.checkFor(fields, 31337, address(0xa11ce), 7, 1_799_999_999);
        harness.checkFor(fields, 31337, address(0xa11ce), 7, 1_800_000_000);
    }

    function test_a_vote_is_refused_one_second_after_its_end_date() public {
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.Expired.selector, 1_800_000_000),
            31337,
            address(0xa11ce),
            7,
            1_800_000_001
        );
    }

    function test_a_vote_for_another_chain_is_refused() public {
        // Equal in its low 8 bytes, so that the whole 32 bytes have to be compared.
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.WrongChainId.selector, 31337),
            (1 << 255) | 31337,
            address(0xa11ce),
            7,
            1_800_000_000
        );
    }

    function test_a_vote_for_another_contract_is_refused() public {
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.WrongContract.selector, address(0xa11ce)),
            31337,
            address(uint160((1 << 159) | 0xa11ce)),
            7,
            1_800_000_000
        );
    }

    function test_a_vote_for_another_generation_is_refused() public {
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.WrongGeneration.selector, 7),
            31337,
            address(0xa11ce),
            0x0107,
            1_800_000_000
        );
    }

    function test_chain_contract_generation_and_end_date_are_compared_in_this_order() public {
        uint256 late = 1_800_000_001;
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.WrongChainId.selector, 31337),
            1,
            address(1),
            8,
            late
        );
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.WrongContract.selector, address(0xa11ce)),
            31337,
            address(1),
            8,
            late
        );
        assertNotFor(
            abi.encodeWithSelector(ActionMessage.WrongGeneration.selector, 7),
            31337,
            address(0xa11ce),
            8,
            late
        );
    }

    // ---- What a vote uses up

    function test_fifteen_codes_mark_their_number_and_twelve_the_hash() public view {
        Row[27] memory table = rows();
        uint256 numbers;
        for (uint256 i; i < table.length; ++i) {
            assertEq(
                harness.marksNumber(table[i].code), table[i].marksNumber, vm.toString(table[i].code)
            );
            if (table[i].marksNumber) ++numbers;
        }
        // ADR-113 point 4: the counts that the table above has to have.
        assertEq(numbers, 15);
        assertEq(table.length - numbers, 12);
    }

    function test_an_unknown_code_marks_nothing_and_is_refused() public {
        uint16[5] memory unknown = [uint16(0x0000), 0x0018, 0x001d, 0x0108, 0xffff];
        for (uint256 i; i < unknown.length; ++i) {
            vm.expectRevert(abi.encodeWithSelector(ActionMessage.UnknownCode.selector, unknown[i]));
            harness.marksNumber(unknown[i]);
        }
    }

    // ---- Helpers

    /// The 27 codes, copied from the two ADRs and not from the library.
    function rows() private pure returns (Row[27] memory) {
        return [
            Row(0x0001, 84, false),
            Row(0x0002, 76, false),
            Row(0x0003, 84, false),
            Row(0x0004, 76, false),
            Row(0x0005, 76, true),
            Row(0x0006, 76, false),
            Row(0x0007, 76, true),
            Row(0x0008, 108, false),
            Row(0x0009, 92, false),
            Row(0x000a, 98, true),
            Row(0x000b, 142, true),
            Row(0x000c, 144, true),
            Row(0x000d, 76, true),
            Row(0x000e, 86, false),
            Row(0x000f, 108, true),
            Row(0x0010, 76, false),
            Row(0x0011, 76, false),
            Row(0x0012, 78, true),
            Row(0x0013, 88, false),
            Row(0x0014, 128, true),
            Row(0x0015, 96, true),
            Row(0x0016, 128, true),
            Row(0x0017, 96, true),
            Row(0x0019, 97, true),
            Row(0x001a, 104, false),
            Row(0x001b, 128, true),
            Row(0x001c, 88, true)
        ];
    }

    function isListed(uint256 code) private pure returns (bool) {
        Row[27] memory table = rows();
        for (uint256 i; i < table.length; ++i) {
            if (table[i].code == code) return true;
        }
        return false;
    }

    /// A message of `length` bytes, at least 60, that is zero outside its label, version and
    /// code.
    function messageWith(bytes2 label, bytes2 version, uint16 code, uint256 length)
        private
        pure
        returns (bytes memory)
    {
        // Chain ID, contract and generation stand between version and code.
        return bytes.concat(label, version, new bytes(54), bytes2(code), new bytes(length - 60));
    }

    function messageOf(uint16 code, uint256 length) private pure returns (bytes memory) {
        return messageWith(LABEL, VERSION, code, length);
    }

    function cut(bytes memory message, uint256 length) private pure returns (bytes memory short) {
        short = new bytes(length);
        for (uint256 i; i < length; ++i) {
            short[i] = message[i];
        }
    }

    function assertLengthRefused(bytes memory message, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(ActionMessage.WrongLength.selector, length));
        harness.read(message);
    }

    function assertLabelRefused(bytes memory message, bytes2 label) private {
        vm.expectRevert(abi.encodeWithSelector(ActionMessage.WrongLabel.selector, label));
        harness.read(message);
    }

    function assertVersionRefused(bytes memory message, uint16 version) private {
        vm.expectRevert(
            abi.encodeWithSelector(ActionMessage.WrongInterfaceVersion.selector, version)
        );
        harness.read(message);
    }

    function assertCodeRefused(uint16 code) private {
        vm.expectRevert(abi.encodeWithSelector(ActionMessage.UnknownCode.selector, code));
        harness.read(messageOf(code, 76));
    }

    function assertPair(uint16 marksHash, uint16 marksNumber, uint256 length) private view {
        (bytes32 first, ActionMessage.Fields memory one) =
            harness.read(messageOf(marksHash, length));
        (bytes32 second, ActionMessage.Fields memory other) =
            harness.read(messageOf(marksNumber, length));

        assertEq(one.code, marksHash);
        assertEq(other.code, marksNumber);
        assertNotEq(first, second);
        assertFalse(harness.marksNumber(one.code));
        assertTrue(harness.marksNumber(other.code));
    }

    /// A vote for chain 31337, the contract 0xa11ce and generation 7.
    function someFields() private pure returns (ActionMessage.Fields memory) {
        return ActionMessage.Fields({
            interfaceVersion: 0x0100,
            chainId: 31337,
            actionContract: address(0xa11ce),
            generation: 7,
            code: 0x0002,
            actionNumber: 1,
            endDate: 1_800_000_000
        });
    }

    function assertNotFor(
        bytes memory error,
        uint256 chainId,
        address actionContract,
        uint16 generation,
        uint256 time
    ) private {
        ActionMessage.Fields memory fields = someFields();
        vm.expectRevert(error);
        harness.checkFor(fields, chainId, actionContract, generation, time);
    }

    function errorOfReason(
        string memory reason,
        bytes memory message,
        string memory file,
        string memory at
    ) private pure returns (bytes memory) {
        bytes32 named = keccak256(bytes(reason));
        if (named == keccak256("version")) {
            return abi.encodeWithSelector(
                ActionMessage.WrongInterfaceVersion.selector,
                uint16(bytes2(raw(file, at, "interfaceVersion")))
            );
        }
        if (named == keccak256("unknown-code")) {
            return abi.encodeWithSelector(
                ActionMessage.UnknownCode.selector, uint16(bytes2(raw(file, at, "actionCode")))
            );
        }
        // An amount of 2^96 has no place in its 12 bytes. Joined with 13, the message is one
        // byte too long for its code.
        if (named == keccak256("length") || named == keccak256("amount")) {
            // A contract of 19 or 21 bytes moves every later field, so offset 58 no longer
            // holds the code of the case. From 76 bytes on, SIE-581 refuses an unknown code
            // before it looks at the length.
            if (message.length >= 76 && raw(file, at, "contract").length != 20) {
                return abi.encodeWithSelector(
                    ActionMessage.UnknownCode.selector,
                    uint16(bytes2(bytes.concat(message[58], message[59])))
                );
            }
            return abi.encodeWithSelector(ActionMessage.WrongLength.selector, message.length);
        }
        revert(string.concat("no error for the reason ", reason));
    }

    /// The label, the fields of the input in the order of section 9, then the action's own
    /// values. A hex field goes in as the bytes that stand there, so that a field one byte
    /// short or long gives a message one byte short or long.
    function messageOfInput(string memory file, string memory at)
        private
        view
        returns (bytes memory message)
    {
        message = bytes.concat(LABEL, raw(file, at, "interfaceVersion"));
        message = bytes.concat(message, bytes32(number(file, at, "chainId")));
        message = bytes.concat(message, raw(file, at, "contract"));
        message = bytes.concat(message, number2(file, at, "generation"));
        message = bytes.concat(message, raw(file, at, "actionCode"));
        message = bytes.concat(message, number8(file, at, "actionNumber"));
        message = bytes.concat(message, number8(file, at, "endDate"));
        message = bytes.concat(message, ownValues(file, at));
    }

    /// The own values of each code in the order of the table of ADR-101 section 9 and of
    /// ADR-113 point 4. A code without own values gives nothing.
    function ownValues(string memory file, string memory at) private view returns (bytes memory) {
        uint16 code = uint16(bytes2(raw(file, at, "actionCode")));
        if (code == 0x0001) return abi.encodePacked(number8(file, at, "lengthInSeconds"));
        if (code == 0x0003) return abi.encodePacked(number8(file, at, "holdActionNumber"));
        if (code == 0x0008) {
            return bytes.concat(raw(file, at, "rootHash"), extraBytes(file, at));
        }
        if (code == 0x0009) {
            return bytes.concat(
                number8(file, at, "currentRestartNumber"), number8(file, at, "currentQuickNumber")
            );
        }
        if (code == 0x000a) {
            return
                bytes.concat(number2(file, at, "newGeneration"), raw(file, at, "newRootContract"));
        }
        if (code == 0x000b) {
            return bytes.concat(
                number2(file, at, "seat"), raw(file, at, "oldKey"), raw(file, at, "backupKey")
            );
        }
        if (code == 0x000c) {
            return bytes.concat(
                number2(file, at, "firstSeat"),
                raw(file, at, "firstNewKey"),
                number2(file, at, "secondSeat"),
                raw(file, at, "secondNewKey")
            );
        }
        if (code == 0x000e) {
            return bytes.concat(
                raw(file, at, "cancelledActionCode"), number8(file, at, "cancelledActionNumber")
            );
        }
        if (code == 0x000f) {
            return bytes.concat(raw(file, at, "newSetHash"), extraBytes(file, at));
        }
        if (code == 0x0012) return abi.encodePacked(number2(file, at, "newFee"));
        if (code == 0x0013) return amount(file, at, "weiPerCredit");
        if (code == 0x0014) {
            return bytes.concat(
                amount(file, at, "validatorWeiADay"),
                amount(file, at, "watcherWeiADay"),
                amount(file, at, "archiveWeiADay"),
                amount(file, at, "lineEWeiADay"),
                raw(file, at, "paidSeatsMap")
            );
        }
        if (code == 0x0015 || code == 0x0017) return raw(file, at, "address");
        if (code == 0x0016) {
            return bytes.concat(raw(file, at, "token"), bytes32(number(file, at, "tokenAmount")));
        }
        if (code == 0x0019) {
            return bytes.concat(
                bytes1(SafeCast.toUint8(number(file, at, "place"))), raw(file, at, "newAddress")
            );
        }
        if (code == 0x001a) {
            return bytes.concat(raw(file, at, "address"), number8(file, at, "updateNumber"));
        }
        if (code == 0x001b) {
            return bytes.concat(raw(file, at, "newOracleContract"), raw(file, at, "codeHash"));
        }
        if (code == 0x001c) return amount(file, at, "newCap");
        return "";
    }

    /// The end of an action in an old form.
    function extraBytes(string memory file, string memory at) private view returns (bytes memory) {
        if (!vm.keyExistsJson(file, string.concat(at, ".input.extraBytes"))) return "";
        return raw(file, at, "extraBytes");
    }

    /// An amount of 12 bytes, or of 13 for one that does not fit into 12.
    function amount(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes memory)
    {
        uint256 value = number(file, at, name);
        if (value <= type(uint96).max) return abi.encodePacked(SafeCast.toUint96(value));
        return abi.encodePacked(SafeCast.toUint104(value));
    }

    function assertFieldsOfInput(
        ActionMessage.Fields memory fields,
        string memory file,
        string memory at
    ) private pure {
        assertEq(
            abi.encodePacked(fields.interfaceVersion),
            raw(file, at, "interfaceVersion"),
            "interfaceVersion"
        );
        assertEq(fields.chainId, number(file, at, "chainId"), "chainId");
        assertEq(abi.encodePacked(fields.actionContract), raw(file, at, "contract"), "contract");
        assertEq(fields.generation, number(file, at, "generation"), "generation");
        assertEq(abi.encodePacked(fields.code), raw(file, at, "actionCode"), "actionCode");
        assertEq(fields.actionNumber, number(file, at, "actionNumber"), "actionNumber");
        assertEq(fields.endDate, number(file, at, "endDate"), "endDate");
    }

    function raw(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes memory)
    {
        return vm.parseJsonBytes(file, string.concat(at, ".input.", name));
    }

    /// A whole number stands in the file as decimal text.
    function number(string memory file, string memory at, string memory name)
        private
        pure
        returns (uint256)
    {
        return vm.parseUint(vm.parseJsonString(file, string.concat(at, ".input.", name)));
    }

    function number2(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes2)
    {
        return bytes2(SafeCast.toUint16(number(file, at, name)));
    }

    function number8(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes8)
    {
        return bytes8(SafeCast.toUint64(number(file, at, name)));
    }
}
