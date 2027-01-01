// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {DepositRecord} from "./DepositRecord.sol";
import {PositionPaths} from "./PositionPaths.sol";

/// @title  NoteKey
/// @notice The seal of a one-time key (ADR-101 section 7), its key leaf (section 2), and the
///         check that the key belongs to a note (rules 5 and 6 of SIE-261). Forced requests,
///         exit claims and refunds rest on that check.
/// @dev    The calling contract owns:
///         - The generation is its own fixed value, never an input: a key shown on a test
///           network or in an old vault would open a note here.
///         - The owner in the seal is msg.sender, never an input: anybody who reads a reveal
///           could send it as its owner.
///         - Storing seals, the 3,600 seconds and who owns a key are not here.
///         - The marker, not the seal, stops a second payment. A seal is never used up,
///           because two notes with the same note hash share one.
library NoteKey {
    /// The note does not have 129 bytes.
    error WrongNoteLength(uint256 length);
    /// The first 2 bytes are not the label of a note.
    error WrongNoteLabel(bytes2 label);
    /// The last byte is not the note version.
    error WrongNoteVersion(uint8 version);
    /// The key, at the key index of the note, does not lead to the key root of the note.
    error KeyNotInNote();

    bytes2 private constant SEAL_LABEL = 0x0304;
    bytes2 private constant KEY_LEAF_LABEL = 0x0201;

    uint256 private constant NOTE_BYTES = 129;

    function sealHash(bytes32 oneTimeKey, bytes32 noteHash, address owner, bytes32 salt)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(SEAL_LABEL, oneTimeKey, noteHash, owner, salt));
    }

    function keyLeaf(uint16 generation, bytes32 oneTimeKey) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(KEY_LEAF_LABEL, generation, oneTimeKey));
    }

    /// @notice Refuses a note by the first of these that it breaks: its length, its label,
    ///         its version, the length of the path (PositionPaths.WrongPathLength), the key.
    /// @return noteHash The hash of the bytes that were checked. A hash from elsewhere could
    ///         be that of another note than the one whose key was shown.
    function checkKey(
        bytes calldata note,
        bytes32 oneTimeKey,
        uint16 generation,
        bytes calldata keyPath
    ) internal pure returns (bytes32 noteHash) {
        if (note.length != NOTE_BYTES) revert WrongNoteLength(note.length);
        bytes2 label = bytes2(note[0:2]);
        if (label != DepositRecord.NOTE_LABEL) revert WrongNoteLabel(label);
        uint8 version = uint8(note[128]);
        if (version != DepositRecord.NOTE_VERSION) revert WrongNoteVersion(version);

        bytes32 keyRoot = bytes32(note[2:34]);
        uint16 keyIndex = uint16(bytes2(note[98:100]));
        bytes32 leaf = keyLeaf(generation, oneTimeKey);
        if (PositionPaths.keyRoot(leaf, keyIndex, keyPath) != keyRoot) revert KeyNotInNote();

        return keccak256(note);
    }
}
