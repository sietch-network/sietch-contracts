// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {SignedBytes} from "./SignedBytes.sol";

/// @title  ValidatorApproval
/// @notice Checks a whole approval by the active validator set: the seat map and one
///         leanSPHINCS signature of each seat that signs (ADR-101 section 9). It reverts
///         on any fault, returns nothing and stores nothing.
/// @dev    The label and the number of seats needed are fixed by the calling contract for
///         the kind of message: `0x0501` with 14 for a root, `0x0502` with 17 for a Quick
///         batch. Neither may ever come from call data.
///
///         Not checked here, and owned by the caller:
///         - that the pairs are those of the active validator set, and that this set
///           passed `ValidatorSeats.check` before it was stored (ADR-114 point 5),
///         - that the verifier is the pinned leanSPHINCS verifier,
///         - that the message hash is that of the right message.
library ValidatorApproval {
    /// The pairs are not 20 seats of 72 bytes.
    error WrongPairsLength(uint256 length);
    /// The seat map has one of the bits 20 to 31 set.
    error SeatAboveNineteen(bytes4 seats);
    /// The seat map does not have exactly the number of seats needed.
    error WrongSeatCount(uint256 count);
    /// The signature block is not 6,772 bytes for each seat needed.
    error WrongSignaturesLength(uint256 length, uint256 expected);
    /// A seat that signs has a leanSPHINCS key of 40 zero bytes.
    error EmptySeat(uint256 seat);
    /// The verifier answered no to the signature of this seat.
    error SignatureRefused(uint256 seat);

    uint256 internal constant SEATS = 20;
    /// A leanSPHINCS key of 40 bytes, then an SLH-DSA key of 32.
    uint256 internal constant PAIR_LENGTH = 72;
    uint256 internal constant SIGNATURE_LENGTH = 6772;

    /// @dev    Every check of the map and of a length comes before the first call to the
    ///         verifier. Every signature is checked, and a revert of the verifier reverts
    ///         the call.
    /// @param  pairs The 20 pairs of the active set without its label, seat 0 first.
    /// @param  label The label of the message, for the 40 signed bytes.
    /// @param  seatsNeeded The exact number of seats that must sign.
    /// @param  messageHash Keccak-256 of the full message. The caller hashes the message.
    /// @param  seats The seats that sign: the lowest bit is seat 0.
    /// @param  signatures One signature of 6,772 bytes for each seat that signs, lowest
    ///         seat first, with nothing between them.
    function check(
        ILeanSphincs verifier,
        bytes memory pairs,
        bytes2 label,
        uint256 seatsNeeded,
        bytes32 messageHash,
        bytes4 seats,
        bytes calldata signatures
    ) internal view {
        // A shorter input would let a key be read from beyond the pairs.
        if (pairs.length != SEATS * PAIR_LENGTH) revert WrongPairsLength(pairs.length);
        uint32 map = uint32(seats);
        if (map >> SEATS != 0) revert SeatAboveNineteen(seats);
        uint256 count = countOf(map);
        if (count != seatsNeeded) revert WrongSeatCount(count);
        uint256 expected = seatsNeeded * SIGNATURE_LENGTH;
        if (signatures.length != expected) {
            revert WrongSignaturesLength(signatures.length, expected);
        }
        for (uint256 seat = 0; seat < SEATS; ++seat) {
            if ((map >> seat) & 1 == 0) continue;
            (bytes32 head, bytes32 tail) = keyOf(pairs, seat);
            if ((head | tail) == 0) revert EmptySeat(seat);
        }

        checkSignatures(verifier, pairs, SignedBytes.encode(label, messageHash), map, signatures);
    }

    /// @dev `view`, although the compiler would take `pure` and says so (warning 2018): the
    ///      copied interface declares `verify` as pure, but the answer is that of the code
    ///      at the verifier's address.
    function checkSignatures(
        ILeanSphincs verifier,
        bytes memory pairs,
        bytes memory signed,
        uint32 map,
        bytes calldata signatures
    ) private view {
        uint256 start = 0;
        for (uint256 seat = 0; seat < SEATS; ++seat) {
            if ((map >> seat) & 1 == 0) continue;
            (bytes32 head, bytes32 tail) = keyOf(pairs, seat);
            // The 8 bytes of the key that `head` does not hold are the last 8 of `tail`.
            bytes memory key = abi.encodePacked(head, bytes8(uint64(uint256(tail))));
            uint256 end = start + SIGNATURE_LENGTH;
            if (!verifier.verify(key, signed, signatures[start:end])) {
                revert SignatureRefused(seat);
            }
            start = end;
        }
    }

    /// The leanSPHINCS key of a seat does not fit into one word: `head` is its first 32
    /// bytes and `tail` its last 32, which overlap and cover all 40.
    function keyOf(bytes memory pairs, uint256 seat)
        private
        pure
        returns (bytes32 head, bytes32 tail)
    {
        assembly ("memory-safe") {
            let pair := add(add(pairs, 32), mul(seat, PAIR_LENGTH))
            head := mload(pair)
            tail := mload(add(pair, 8))
        }
    }

    function countOf(uint32 map) private pure returns (uint256 count) {
        for (; map != 0; map &= map - 1) {
            ++count;
        }
    }
}
