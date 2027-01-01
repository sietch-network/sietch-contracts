// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {WithdrawalLine} from "./WithdrawalLine.sol";

/// @title  QuickBatch
/// @notice Reads a Quick batch message (ADR-101 section 4, 190 bytes): the fields packed in
///         the order of its table, numbers big-endian. It also hashes the lines of a batch,
///         given as one block of 162 bytes each.
/// @dev    Not checked here, and owned by the caller:
///         - the chain ID, the contract address, the generation, the restart number, the
///           hash of the validator set and the deadline (SIE-262 rules 2 and 4),
///         - whether the batch has landed before (SIE-262 rule 3),
///         - that the message's number of lines and hash of lines are those of the lines
///           sent (SIE-262 rule 2),
///         - the signatures (SIE-262 rule 1),
///         - the limits, the places, the payouts and the parts of a tip (SIE-259),
///         - the label and the amounts of each line: `WithdrawalLine.read` and
///           `WithdrawalLine.checkAmounts`.
///         Nor does this library look at the two-digit rule for the quick fee and the
///         payout tip: ADR-101 section 5 gives it to Sietch, and SIE-259 rule 25 does not
///         ask it of a contract.
library QuickBatch {
    /// The message is not 190 bytes.
    error WrongLength(uint256 length);
    /// The message does not start with the label of a Quick batch message.
    error WrongLabel(bytes2 label);
    /// The message has another interface version than 0x0100.
    error WrongInterfaceVersion(uint16 version);
    /// A message or a block of lines has no line or more than 32.
    error WrongLineCount(uint256 count);
    /// The landing part is above 10,000 steps of 0.01%.
    error LandingPartTooHigh(uint16 landingPart);
    /// A block of lines does not have 162 bytes for each line.
    error WrongLinesLength(uint256 length);

    uint256 internal constant LENGTH = 190;
    bytes2 internal constant LABEL = 0x0502;
    uint16 internal constant INTERFACE_VERSION = 0x0100;
    bytes2 internal constant LINES_LABEL = 0x0303;
    uint256 internal constant MOST_LINES = 32;
    uint16 internal constant MOST_LANDING_PART = 10_000;

    /// The fields of a message after its label, in the order of the message.
    struct Fields {
        uint16 interfaceVersion;
        uint256 chainId;
        address rootContract;
        uint16 generation;
        uint64 restartNumber;
        uint64 batchNumber;
        uint64 taggingBlockNumber;
        bytes32 taggingBlockHash;
        uint64 deadline;
        bytes32 signingSetHash;
        uint16 numberOfLines;
        bytes32 linesHash;
        uint16 landingPart;
    }

    /// @notice Refuses a message by the first of these that it breaks: its length, its
    ///         label, its interface version, its number of lines, its landing part.
    /// @return messageHash Keccak-256 of the message.
    function read(bytes calldata message)
        internal
        pure
        returns (bytes32 messageHash, Fields memory fields)
    {
        if (message.length != LENGTH) revert WrongLength(message.length);
        bytes2 label = bytes2(message[0:2]);
        if (label != LABEL) revert WrongLabel(label);
        fields.interfaceVersion = uint16(bytes2(message[2:4]));
        if (fields.interfaceVersion != INTERFACE_VERSION) {
            revert WrongInterfaceVersion(fields.interfaceVersion);
        }
        fields.numberOfLines = uint16(bytes2(message[154:156]));
        _checkLineCount(fields.numberOfLines);
        fields.landingPart = uint16(bytes2(message[188:190]));
        if (fields.landingPart > MOST_LANDING_PART) revert LandingPartTooHigh(fields.landingPart);

        fields.chainId = uint256(bytes32(message[4:36]));
        fields.rootContract = address(bytes20(message[36:56]));
        fields.generation = uint16(bytes2(message[56:58]));
        fields.restartNumber = uint64(bytes8(message[58:66]));
        fields.batchNumber = uint64(bytes8(message[66:74]));
        fields.taggingBlockNumber = uint64(bytes8(message[74:82]));
        fields.taggingBlockHash = bytes32(message[82:114]);
        fields.deadline = uint64(bytes8(message[114:122]));
        fields.signingSetHash = bytes32(message[122:154]);
        fields.linesHash = bytes32(message[156:188]);

        messageHash = keccak256(message);
    }

    /// @notice The number of lines in the block and their hash, label 0x0303. Refuses a
    ///         block that 162 does not divide, then one with no line or more than 32.
    function hashOfLines(bytes calldata lines)
        internal
        pure
        returns (uint256 count, bytes32 linesHash)
    {
        if (lines.length % WithdrawalLine.LENGTH != 0) revert WrongLinesLength(lines.length);
        count = lines.length / WithdrawalLine.LENGTH;
        _checkLineCount(count);

        linesHash = keccak256(abi.encodePacked(LINES_LABEL, lines));
    }

    function _checkLineCount(uint256 count) private pure {
        if (count == 0 || count > MOST_LINES) revert WrongLineCount(count);
    }
}
