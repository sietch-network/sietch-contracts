// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

/// @notice Reads vectors/validator-approvals.json: the seats of its sample validator set,
/// its signatures and its approvals. vectors/README.md names the parts of the file.
abstract contract ValidatorApprovals is Test {
    /// Forge gives the values of a JSON object in the alphabetical order of its keys,
    /// whatever their order in the file, so the fields of `Seat` and of `Signature` stand
    /// in that order. A whole list is then read in one call.
    struct Seat {
        bytes leanSphincsKey;
        bytes32 slhDsaKey;
    }

    struct Signature {
        string id;
        bytes label;
        bytes message;
        bytes32 messageHash;
        string seat;
        bytes signature;
    }

    /// Read value by value, because only a refused approval has `refused` and `madeFrom`.
    /// Both are empty for a good one.
    struct Approval {
        string id;
        bytes2 label;
        string messageCase;
        bytes32 messageHash;
        /// The 4-byte map: the lowest bit is seat 0.
        uint32 seats;
        /// The ids of the signatures in the order of the block.
        string[] signatures;
        string refused;
        string madeFrom;
    }

    function file() internal view returns (string memory) {
        return vm.readFile("vectors/validator-approvals.json");
    }

    function seatsOf(string memory json) internal pure returns (Seat[] memory) {
        return abi.decode(vm.parseJson(json, ".seats"), (Seat[]));
    }

    function signaturesOf(string memory json) internal pure returns (Signature[] memory) {
        return abi.decode(vm.parseJson(json, ".signatures"), (Signature[]));
    }

    function approvalsOf(string memory json) internal view returns (Approval[] memory approvals) {
        uint256 count;
        while (vm.keyExistsJson(json, approvalAt(count))) ++count;

        approvals = new Approval[](count);
        for (uint256 i; i < count; ++i) {
            string memory at = approvalAt(i);
            Approval memory approval = approvals[i];
            approval.id = vm.parseJsonString(json, string.concat(at, ".id"));
            approval.label =
                bytes2(exactly(vm.parseJsonBytes(json, string.concat(at, ".label")), 2));
            approval.messageCase = vm.parseJsonString(json, string.concat(at, ".messageCase"));
            approval.messageHash = vm.parseJsonBytes32(json, string.concat(at, ".messageHash"));
            approval.seats =
                uint32(bytes4(exactly(vm.parseJsonBytes(json, string.concat(at, ".seats")), 4)));
            approval.signatures = vm.parseJsonStringArray(json, string.concat(at, ".signatures"));

            bool refused = vm.keyExistsJson(json, string.concat(at, ".refused"));
            assertEq(vm.keyExistsJson(json, string.concat(at, ".madeFrom")), refused, at);
            if (!refused) continue;
            approval.refused = vm.parseJsonString(json, string.concat(at, ".refused"));
            approval.madeFrom = vm.parseJsonString(json, string.concat(at, ".madeFrom"));
            assertTrue(bytes(approval.refused).length != 0, at);
        }
    }

    function approvalAt(uint256 number) internal pure returns (string memory) {
        return string.concat(".approvals[", vm.toString(number), "]");
    }

    function exactly(bytes memory value, uint256 length) internal pure returns (bytes memory) {
        assertEq(value.length, length);
        return value;
    }

    function numberOf(Signature[] memory signatures, string memory id)
        internal
        pure
        returns (uint256)
    {
        for (uint256 number; number < signatures.length; ++number) {
            if (same(signatures[number].id, id)) return number;
        }
        revert(string.concat("no signature ", id));
    }

    function approvalNumber(Approval[] memory approvals, string memory id)
        internal
        pure
        returns (uint256)
    {
        for (uint256 number; number < approvals.length; ++number) {
            if (same(approvals[number].id, id)) return number;
        }
        revert(string.concat("no approval ", id));
    }

    function same(string memory one, string memory other) internal pure returns (bool) {
        return keccak256(bytes(one)) == keccak256(bytes(other));
    }
}
