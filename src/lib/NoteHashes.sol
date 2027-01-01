// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  NoteHashes
/// @notice The hashes of a note (ADR-101 section 2, "Other hashes"): Keccak-256 of the
///         label and the fields packed in the order shown there, numbers big-endian.
/// @dev    Left to the caller: checking with a path that a note leaf stands in the note
///         tree, handling an empty place, which is 32 zero bytes, and comparing the number
///         and the note leaf with its own records.
library NoteHashes {
    bytes2 internal constant NOTE_LEAF_LABEL = 0x0103;
    bytes2 internal constant MARKER_LABEL = 0x0105;
    bytes2 internal constant DEPOSIT_NOTE_NUMBER_LABEL = 0x0108;

    function noteLeaf(bytes32 noteHash, bytes32 number) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(NOTE_LEAF_LABEL, noteHash, number));
    }

    function marker(bytes32 oneTimeKey, bytes32 number) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(MARKER_LABEL, oneTimeKey, number));
    }

    /// @notice The number of a deposit note.
    function depositNoteNumber(uint16 generation, uint64 asset, uint64 depositNumber)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(DEPOSIT_NOTE_NUMBER_LABEL, generation, asset, depositNumber)
        );
    }
}
