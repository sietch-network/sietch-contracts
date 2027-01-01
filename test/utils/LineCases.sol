// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {CommonBase} from "forge-std/Base.sol";

/// @notice Joins the bytes of a withdrawal line or of its tag from the input of a shared
/// case, in the order of ADR-101 section 5. An `object` is the path of the JSON object that
/// holds the fields: the input of a case, or one entry of its list `lines`.
abstract contract LineCases is CommonBase {
    /// @param first The first hash of the input: `withdrawalTag` in a line, `oneTimeKey`
    /// in a tag. A hex field goes in as the bytes that stand there, so that a field one byte
    /// short or long gives 161 or 163 bytes.
    function bytesOfLine(
        string memory file,
        string memory object,
        bytes2 label,
        string memory first
    ) internal pure returns (bytes memory) {
        // In two parts: one list of all nine values is too deep for the stack.
        return bytes.concat(
            bytes.concat(
                label,
                raw(file, object, first),
                raw(file, object, "marker"),
                number12(file, object, "share")
            ),
            bytes.concat(
                bytes8(SafeCast.toUint64(number(file, object, "asset"))),
                raw(file, object, "receiver"),
                number12(file, object, "quickFee"),
                number12(file, object, "payoutTip"),
                raw(file, object, "changeNoteHash")
            )
        );
    }

    /// The entries of the list `lines` in the input of the case at `at`, one after the
    /// other, each with the label 0x0302.
    function linesOfInput(string memory file, string memory at)
        internal
        view
        returns (bytes memory lines, uint256 count)
    {
        while (vm.keyExistsJson(file, lineObject(at, count))) {
            bytes memory line = bytesOfLine(file, lineObject(at, count), 0x0302, "withdrawalTag");
            lines = bytes.concat(lines, line);
            ++count;
        }
    }

    function lineObject(string memory at, uint256 index) internal pure returns (string memory) {
        return string.concat(at, ".input.lines[", vm.toString(index), "]");
    }

    function raw(string memory file, string memory object, string memory name)
        internal
        pure
        returns (bytes memory)
    {
        return vm.parseJsonBytes(file, string.concat(object, ".", name));
    }

    /// A whole number stands in the file as decimal text.
    function number(string memory file, string memory object, string memory name)
        internal
        pure
        returns (uint256)
    {
        return vm.parseUint(vm.parseJsonString(file, string.concat(object, ".", name)));
    }

    function number12(string memory file, string memory object, string memory name)
        private
        pure
        returns (bytes12)
    {
        return bytes12(SafeCast.toUint96(number(file, object, name)));
    }
}
