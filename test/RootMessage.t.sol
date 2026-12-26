// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {RootMessage} from "../src/lib/RootMessage.sol";
import {SignedBytes} from "../src/lib/SignedBytes.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library a call of its own, so that it gets its message as calldata
/// and a test can expect its revert.
contract RootMessageHarness {
    function read(bytes calldata message)
        external
        pure
        returns (bytes32 rootHash, RootMessage.Fields memory fields)
    {
        return RootMessage.read(message);
    }

    function gasOfRead(bytes calldata message) external view returns (uint256) {
        uint256 before = gasleft();
        RootMessage.read(message);
        return before - gasleft();
    }
}

/// The layout is that of ADR-101 section 3: 564 bytes, the label 0x0501 first, then the
/// interface version at 2 and the kind at 58.
contract RootMessageTest is Test, VectorCases {
    bytes2 internal constant LABEL = 0x0501;
    bytes2 internal constant VERSION = 0x0100;
    bytes2 internal constant NORMAL = 0x0001;

    RootMessageHarness internal harness;

    function setUp() public {
        harness = new RootMessageHarness();
    }

    // ---- The shared vectors

    function test_the_vectors_good_root_messages_give_every_field_the_hash_and_the_signed_bytes()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0501");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;

            (bytes32 rootHash, RootMessage.Fields memory fields) = harness.read(cases[i].hashed);

            assertFieldsOfInput(fields, file, cases[i].at);
            assertEq(abi.encodePacked(rootHash), cases[i].result, cases[i].id);
            assertEq(
                SignedBytes.encode(LABEL, rootHash),
                vm.parseJsonBytes(file, string.concat(cases[i].at, ".signed")),
                cases[i].id
            );
        }
        assertGt(good, 0);
    }

    function test_the_vectors_refused_root_messages_are_refused_for_their_reason() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0501");

        // A refused case has no bytes, so they are joined from its input. The good cases
        // show first that this gives the bytes of a case.
        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            assertEq(messageOfInput(file, cases[i].at), cases[i].hashed, cases[i].id);
        }
        assertGt(good, 0);

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;
            bytes memory message = messageOfInput(file, cases[i].at);

            vm.expectRevert(errorOfReason(cases[i].refused, message, file, cases[i].at));
            harness.read(message);
        }
        assertGt(refused, 0);
    }

    // ---- What no case covers

    // Run with -vv to read the gas of reading one message.
    function test_a_message_with_only_its_label_version_and_kind_set_is_not_refused() public view {
        bytes memory message = messageWith(LABEL, VERSION, NORMAL);

        harness.read(message);

        console.log("gas of reading one root message", harness.gasOfRead(message));
    }

    function test_a_label_that_differs_in_its_second_byte_is_refused() public {
        assertLabelRefused(messageWith(0x0502, VERSION, NORMAL), 0x0502);
    }

    function test_a_label_that_differs_in_its_first_byte_is_refused() public {
        assertLabelRefused(messageWith(0x0601, VERSION, NORMAL), 0x0601);
    }

    function test_a_message_of_0_bytes_is_refused() public {
        assertLengthRefused("", 0);
    }

    function test_kind_256_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(RootMessage.UnknownKind.selector, 256));
        harness.read(messageWith(LABEL, VERSION, 0x0100));
    }

    function test_a_wrong_length_is_refused_before_a_wrong_label() public {
        assertLengthRefused(bytes.concat(messageWith(0x0502, VERSION, NORMAL), hex"00"), 565);
    }

    function test_a_wrong_label_is_refused_before_a_wrong_version() public {
        assertLabelRefused(messageWith(0x0502, 0x000a, NORMAL), 0x0502);
    }

    function test_a_wrong_version_is_refused_before_an_unknown_kind() public {
        vm.expectRevert(abi.encodeWithSelector(RootMessage.WrongInterfaceVersion.selector, 0x000a));
        harness.read(messageWith(LABEL, 0x000a, 0x0005));
    }

    // The numbers of the cases are small, so a reader of only their low bytes passes them.
    function test_the_chain_id_and_the_8_byte_numbers_are_read_with_their_whole_width()
        public
        view
    {
        bytes memory message = new bytes(564);
        for (uint256 i; i < message.length; ++i) {
            message[i] = 0xff;
        }
        (message[0], message[1]) = (LABEL[0], LABEL[1]);
        (message[2], message[3]) = (VERSION[0], VERSION[1]);
        (message[58], message[59]) = (NORMAL[0], NORMAL[1]);

        (, RootMessage.Fields memory fields) = harness.read(message);

        assertEq(fields.chainId, type(uint256).max, "chainId");
        assertEq(fields.rootHeight, type(uint64).max, "rootHeight");
        assertEq(fields.restartNumber, type(uint64).max, "restartNumber");
        assertEq(fields.ethereumBlockNumber, type(uint64).max, "ethereumBlockNumber");
        assertEq(fields.ethereumBlockTime, type(uint64).max, "ethereumBlockTime");
        assertEq(fields.lastSietchBlockNumber, type(uint64).max, "lastSietchBlockNumber");
        assertEq(fields.notesInTree, type(uint64).max, "notesInTree");
        assertEq(fields.numberOfLines, type(uint64).max, "numberOfLines");
        assertEq(fields.lastNormalRequestAnswered, type(uint64).max, "lastNormalRequestAnswered");
        assertEq(fields.lastReopenedPlaceAnswered, type(uint64).max, "lastReopenedPlaceAnswered");
        assertEq(fields.highestDepositCovered, type(uint64).max, "highestDepositCovered");
        assertEq(fields.dataLength, type(uint64).max, "dataLength");
    }

    // ---- Helpers

    function assertLengthRefused(bytes memory message, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(RootMessage.WrongLength.selector, length));
        harness.read(message);
    }

    function assertLabelRefused(bytes memory message, bytes2 label) private {
        vm.expectRevert(abi.encodeWithSelector(RootMessage.WrongLabel.selector, label));
        harness.read(message);
    }

    /// A message of 564 bytes that is zero outside its label, version and kind.
    function messageWith(bytes2 label, bytes2 version, bytes2 kind)
        private
        pure
        returns (bytes memory)
    {
        // Chain ID, contract address and generation stand between version and kind.
        return bytes.concat(label, version, new bytes(54), kind, new bytes(504));
    }

    function errorOfReason(
        string memory reason,
        bytes memory message,
        string memory file,
        string memory at
    ) private pure returns (bytes memory) {
        bytes32 named = keccak256(bytes(reason));
        if (named == keccak256("length")) {
            return abi.encodeWithSelector(RootMessage.WrongLength.selector, message.length);
        }
        if (named == keccak256("version")) {
            return abi.encodeWithSelector(
                RootMessage.WrongInterfaceVersion.selector,
                uint16(bytes2(raw(file, at, "interfaceVersion")))
            );
        }
        if (named == keccak256("unknown-code")) {
            return
                abi.encodeWithSelector(RootMessage.UnknownKind.selector, number(file, at, "kind"));
        }
        revert(string.concat("no error for the reason ", reason));
    }

    /// The label and then the fields of the input in the order of section 3. A hex field
    /// goes in as the bytes that stand there, so that a field one byte short or long gives
    /// a message one byte short or long.
    function messageOfInput(string memory file, string memory at)
        private
        pure
        returns (bytes memory message)
    {
        message = bytes.concat(LABEL, raw(file, at, "interfaceVersion"));
        message = bytes.concat(message, bytes32(number(file, at, "chainId")));
        message = bytes.concat(message, raw(file, at, "rootContract"));
        message = bytes.concat(message, number2(file, at, "generation"));
        message = bytes.concat(message, number2(file, at, "kind"));
        message = bytes.concat(message, number8(file, at, "rootHeight"));
        message = bytes.concat(message, raw(file, at, "parentRootHash"));
        message = bytes.concat(message, number8(file, at, "restartNumber"));
        message = bytes.concat(message, number8(file, at, "ethereumBlockNumber"));
        message = bytes.concat(message, raw(file, at, "ethereumBlockHash"));
        message = bytes.concat(message, number8(file, at, "ethereumBlockTime"));
        message = bytes.concat(message, number8(file, at, "lastSietchBlockNumber"));
        message = bytes.concat(message, raw(file, at, "lastSietchBlockHash"));
        message = bytes.concat(message, number8(file, at, "notesInTree"));
        message = bytes.concat(message, raw(file, at, "noteTreeRoot"));
        message = bytes.concat(message, raw(file, at, "spendLabelTreeRoot"));
        message = bytes.concat(message, raw(file, at, "disputedTreeRoot"));
        message = bytes.concat(message, raw(file, at, "withdrawalLinesRoot"));
        message = bytes.concat(message, number8(file, at, "numberOfLines"));
        message = bytes.concat(message, raw(file, at, "requestAnswersRoot"));
        message = bytes.concat(message, number8(file, at, "lastNormalRequestAnswered"));
        message = bytes.concat(message, number8(file, at, "lastReopenedPlaceAnswered"));
        message = bytes.concat(message, number8(file, at, "highestDepositCovered"));
        message = bytes.concat(message, raw(file, at, "depositTreeRoot"));
        message = bytes.concat(message, raw(file, at, "dataHash"));
        message = bytes.concat(message, raw(file, at, "blobChain"));
        message = bytes.concat(message, number8(file, at, "dataLength"));
        message = bytes.concat(message, raw(file, at, "signingSetHash"));
        message = bytes.concat(message, raw(file, at, "nextSetHash"));
    }

    function assertFieldsOfInput(
        RootMessage.Fields memory fields,
        string memory file,
        string memory at
    ) private pure {
        assertEq(
            abi.encodePacked(fields.interfaceVersion),
            raw(file, at, "interfaceVersion"),
            "interfaceVersion"
        );
        assertEq(fields.chainId, number(file, at, "chainId"), "chainId");
        assertEq(
            abi.encodePacked(fields.rootContract), raw(file, at, "rootContract"), "rootContract"
        );
        assertEq(fields.generation, number(file, at, "generation"), "generation");
        assertEq(fields.kind, number(file, at, "kind"), "kind");
        assertEq(fields.rootHeight, number(file, at, "rootHeight"), "rootHeight");
        assertEq(fields.parentRootHash, word(file, at, "parentRootHash"), "parentRootHash");
        assertEq(fields.restartNumber, number(file, at, "restartNumber"), "restartNumber");
        assertEq(
            fields.ethereumBlockNumber,
            number(file, at, "ethereumBlockNumber"),
            "ethereumBlockNumber"
        );
        assertEq(fields.ethereumBlockHash, word(file, at, "ethereumBlockHash"), "ethereumBlockHash");
        assertEq(
            fields.ethereumBlockTime, number(file, at, "ethereumBlockTime"), "ethereumBlockTime"
        );
        assertEq(
            fields.lastSietchBlockNumber,
            number(file, at, "lastSietchBlockNumber"),
            "lastSietchBlockNumber"
        );
        assertEq(
            fields.lastSietchBlockHash, word(file, at, "lastSietchBlockHash"), "lastSietchBlockHash"
        );
        assertEq(fields.notesInTree, number(file, at, "notesInTree"), "notesInTree");
        assertEq(fields.noteTreeRoot, word(file, at, "noteTreeRoot"), "noteTreeRoot");
        assertEq(
            fields.spendLabelTreeRoot, word(file, at, "spendLabelTreeRoot"), "spendLabelTreeRoot"
        );
        assertEq(fields.disputedTreeRoot, word(file, at, "disputedTreeRoot"), "disputedTreeRoot");
        assertEq(
            fields.withdrawalLinesRoot, word(file, at, "withdrawalLinesRoot"), "withdrawalLinesRoot"
        );
        assertEq(fields.numberOfLines, number(file, at, "numberOfLines"), "numberOfLines");
        assertEq(
            fields.requestAnswersRoot, word(file, at, "requestAnswersRoot"), "requestAnswersRoot"
        );
        assertEq(
            fields.lastNormalRequestAnswered,
            number(file, at, "lastNormalRequestAnswered"),
            "lastNormalRequestAnswered"
        );
        assertEq(
            fields.lastReopenedPlaceAnswered,
            number(file, at, "lastReopenedPlaceAnswered"),
            "lastReopenedPlaceAnswered"
        );
        assertEq(
            fields.highestDepositCovered,
            number(file, at, "highestDepositCovered"),
            "highestDepositCovered"
        );
        assertEq(fields.depositTreeRoot, word(file, at, "depositTreeRoot"), "depositTreeRoot");
        assertEq(fields.dataHash, word(file, at, "dataHash"), "dataHash");
        assertEq(fields.blobChain, word(file, at, "blobChain"), "blobChain");
        assertEq(fields.dataLength, number(file, at, "dataLength"), "dataLength");
        assertEq(fields.signingSetHash, word(file, at, "signingSetHash"), "signingSetHash");
        assertEq(fields.nextSetHash, word(file, at, "nextSetHash"), "nextSetHash");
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
