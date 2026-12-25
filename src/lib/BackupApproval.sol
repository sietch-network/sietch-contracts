// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SlhDsaVerifier} from "../SlhDsaVerifier.sol";
import {SignedBytes} from "./SignedBytes.sol";
import {SlhDsaSha2128s} from "./SlhDsaSha2128s.sol";

/// @title  BackupApproval
/// @notice Counts the seats that signed a root with their SLH-DSA-SHA2-128s backup keys.
///         An approval is found by the hash of the root message. A part brings exactly 7
///         or exactly 14 seats, and the approval is complete at 14 different seats.
/// @dev    The storage is the caller's. A part that is refused reverts and stores nothing.
///
///         Not checked here, and owned by the caller:
///         - that the keys are those of the validator set with the given hash,
///         - that the restart number and the set hash are the current ones,
///         - that the verifier is the pinned SLH-DSA verifier,
///         - that the message hash is that of a root message.
library BackupApproval {
    struct Approval {
        bytes32 setHash;
        uint64 restartNumber;
        // Bit n is seat n.
        uint32 seats;
    }

    /// The seat map has one of the bits 20 to 31 set.
    error SeatAboveNineteen(bytes4 seats);
    /// The part has neither 7 nor 14 seats.
    error WrongSeatCount(uint256 count);
    /// The signature block is not 7,856 bytes for each seat of the part.
    error WrongSignaturesLength(uint256 length, uint256 expected);
    /// These seats of the part count for the approval already.
    error SeatAlreadyCounted(bytes4 seats);
    /// The seat has no key.
    error EmptySeat(uint256 seat);
    /// The verifier answered no to the signature of this seat.
    error SignatureRefused(uint256 seat);

    /// A backup approval is only ever for a root message.
    bytes2 internal constant LABEL = 0x0501;
    uint256 internal constant SEATS = 20;
    uint256 internal constant SEATS_OF_A_PART = 7;
    uint256 internal constant SEATS_TO_COMPLETE = 14;

    /// @notice Adds the seats of one part to the approval of `messageHash`.
    /// @dev    Every check comes before the first write. A revert of the verifier reverts
    ///         the part as well.
    /// @param  keys The SLH-DSA key of each seat of the active set. 32 zero bytes are an
    ///         empty seat.
    /// @param  seats The seats of this part: the lowest bit is seat 0.
    /// @param  signatures One signature of 7,856 bytes for each seat of the part, lowest
    ///         seat first, with nothing between them.
    function add(
        mapping(bytes32 messageHash => Approval) storage approvals,
        SlhDsaVerifier verifier,
        bytes32[SEATS] memory keys,
        bytes32 messageHash,
        uint64 restartNumber,
        bytes32 setHash,
        bytes4 seats,
        bytes calldata signatures
    ) internal {
        uint32 part = uint32(seats);
        if (part >> SEATS != 0) revert SeatAboveNineteen(seats);
        uint256 count = countOf(part);
        if (count != SEATS_OF_A_PART && count != SEATS_TO_COMPLETE) revert WrongSeatCount(count);
        uint256 expected = count * SlhDsaSha2128s.SIGNATURE_LENGTH;
        if (signatures.length != expected) {
            revert WrongSignaturesLength(signatures.length, expected);
        }
        Approval storage approval = approvals[messageHash];
        uint32 counted = countedSeats(approval, restartNumber, setHash);
        if (counted & part != 0) revert SeatAlreadyCounted(bytes4(counted & part));
        checkSignatures(verifier, keys, messageHash, part, signatures);

        approval.setHash = setHash;
        approval.restartNumber = restartNumber;
        approval.seats = counted | part;
    }

    /// @return True only if 14 seats count for `messageHash` under this restart number and
    ///         this set hash.
    function isComplete(
        mapping(bytes32 messageHash => Approval) storage approvals,
        bytes32 messageHash,
        uint64 restartNumber,
        bytes32 setHash
    ) internal view returns (bool) {
        uint32 counted = countedSeats(approvals[messageHash], restartNumber, setHash);
        return countOf(counted) == SEATS_TO_COMPLETE;
    }

    /// The seats that count: none of those stored under another restart number or another
    /// set hash, whether they completed the approval or not.
    function countedSeats(Approval storage approval, uint64 restartNumber, bytes32 setHash)
        private
        view
        returns (uint32)
    {
        if (approval.restartNumber != restartNumber || approval.setHash != setHash) {
            return 0;
        }
        return approval.seats;
    }

    function checkSignatures(
        SlhDsaVerifier verifier,
        bytes32[SEATS] memory keys,
        bytes32 messageHash,
        uint32 part,
        bytes calldata signatures
    ) private view {
        bytes memory signed = SignedBytes.encode(LABEL, messageHash);
        uint256 start = 0;
        for (uint256 seat = 0; seat < SEATS; ++seat) {
            if ((part >> seat) & 1 == 0) continue;
            bytes32 key = keys[seat];
            if (key == bytes32(0)) revert EmptySeat(seat);
            uint256 end = start + SlhDsaSha2128s.SIGNATURE_LENGTH;
            if (!verifier.verify(bytes.concat(key), signed, signatures[start:end])) {
                revert SignatureRefused(seat);
            }
            start = end;
        }
    }

    function countOf(uint32 seats) private pure returns (uint256 count) {
        for (; seats != 0; seats &= seats - 1) {
            ++count;
        }
    }
}
