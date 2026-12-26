// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  DepositRecord
/// @notice The bytes of a note (ADR-101 section 2, 129 bytes) and of a deposit record
///         (section 6, 203 bytes): the fields packed in the order shown there, numbers
///         big-endian. The hash of either is the Keccak-256 of these bytes.
library DepositRecord {
    bytes2 internal constant NOTE_LABEL = 0x0101;
    bytes2 internal constant RECORD_LABEL = 0x0601;
    uint8 internal constant NOTE_VERSION = 0x01;

    /// The fields of a deposit record after its label, in the order of the record.
    struct Fields {
        uint16 generation;
        uint64 depositNumber;
        uint64 asset;
        bytes32 keyRoot;
        bytes32 spendHash;
        bytes32 randomness;
        uint16 keyIndex;
        uint96 received;
        uint96 credited;
        uint64 credits;
        uint8 noteVersion;
        uint16 highestFee;
        uint16 feeCharged;
        uint64 blockNumber;
        uint64 blockTime;
        bytes32 noteHash;
    }

    function note(
        bytes32 keyRoot,
        bytes32 spendHash,
        bytes32 randomness,
        uint16 keyIndex,
        uint96 amount,
        uint64 asset,
        uint64 credits,
        uint8 version
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            NOTE_LABEL, keyRoot, spendHash, randomness, keyIndex, amount, asset, credits, version
        );
    }

    function record(Fields memory fields) internal pure returns (bytes memory) {
        // In two parts: one list of all seventeen values is too deep for the stack.
        return bytes.concat(
            abi.encodePacked(
                RECORD_LABEL,
                fields.generation,
                fields.depositNumber,
                fields.asset,
                fields.keyRoot,
                fields.spendHash,
                fields.randomness,
                fields.keyIndex
            ),
            abi.encodePacked(
                fields.received,
                fields.credited,
                fields.credits,
                fields.noteVersion,
                fields.highestFee,
                fields.feeCharged,
                fields.blockNumber,
                fields.blockTime,
                fields.noteHash
            )
        );
    }
}
