// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  ValidatorSeats
/// @notice Refuses the pairs of keys of a validator set if a seat has exactly one zero key
///         (ADR-114), if fewer than 14 seats are filled, or if two filled seats have the
///         same key of one type (ADR-115). A key is zero only if all its bytes are zero.
///         `setHash` gives the hash of a set.
/// @dev    Not checked by `check`, and owned by the caller:
///         - that the pairs have the expected set hash.
library ValidatorSeats {
    /// The pairs are not 20 seats of 72 bytes.
    error WrongPairsLength(uint256 length);
    /// Exactly one of the two keys of this seat is zero.
    error OneZeroKey(uint256 seat);
    /// Fewer than 14 of the 20 seats are filled.
    error TooFewFilledSeats(uint256 filled);
    /// Two filled seats have the same leanSPHINCS key.
    error SameLeanSphincsKey(uint256 lowerSeat, uint256 higherSeat);
    /// Two filled seats have the same SLH-DSA key.
    error SameSlhDsaKey(uint256 lowerSeat, uint256 higherSeat);

    bytes2 internal constant SET_LABEL = 0x0503;
    uint256 internal constant SEATS = 20;
    uint256 internal constant MIN_FILLED_SEATS = 14;
    /// A leanSPHINCS key of 40 bytes, then an SLH-DSA key of 32.
    uint256 internal constant PAIR_LENGTH = 72;

    /// @param pairs The 20 pairs of the set without its label, seat 0 first.
    function check(bytes memory pairs) internal pure {
        // A shorter input would leave seats unchecked.
        if (pairs.length != SEATS * PAIR_LENGTH) revert WrongPairsLength(pairs.length);
        uint256 filled = 0;
        for (uint256 seat = 0; seat < SEATS; ++seat) {
            (bytes32 head, bytes32 tail, bytes32 slhDsa) = keysOf(pairs, seat);
            if (((head | tail) == 0) != (slhDsa == 0)) revert OneZeroKey(seat);
            if (slhDsa != 0) ++filled;
        }
        if (filled < MIN_FILLED_SEATS) revert TooFewFilledSeats(filled);

        for (uint256 lower = 0; lower < SEATS; ++lower) {
            (bytes32 head, bytes32 tail, bytes32 slhDsa) = keysOf(pairs, lower);
            // An empty seat is not compared, or two of them would count as the same key. A
            // filled seat never matches an empty one, whose keys are zero.
            if (slhDsa == 0) continue;
            for (uint256 higher = lower + 1; higher < SEATS; ++higher) {
                (bytes32 otherHead, bytes32 otherTail, bytes32 otherSlhDsa) = keysOf(pairs, higher);
                if (head == otherHead && tail == otherTail) {
                    revert SameLeanSphincsKey(lower, higher);
                }
                if (slhDsa == otherSlhDsa) revert SameSlhDsaKey(lower, higher);
            }
        }
    }

    /// @return The hash of the set: Keccak-256 of its label and the pairs.
    /// @dev    Does not call `check`: comparing the hash with that of a stored set needs no
    ///         check (ADR-114 point 5, ADR-115 point 5). A caller that stores a set does.
    /// @param pairs The 20 pairs of the set without its label, seat 0 first.
    function setHash(bytes memory pairs) internal pure returns (bytes32) {
        if (pairs.length != SEATS * PAIR_LENGTH) revert WrongPairsLength(pairs.length);
        return keccak256(abi.encodePacked(SET_LABEL, pairs));
    }

    /// The leanSPHINCS key does not fit into one word: `head` is its first 32 bytes and
    /// `tail` its last 32, which overlap and cover all 40.
    function keysOf(bytes memory pairs, uint256 seat)
        private
        pure
        returns (bytes32 head, bytes32 tail, bytes32 slhDsa)
    {
        assembly ("memory-safe") {
            let pair := add(add(pairs, 32), mul(seat, PAIR_LENGTH))
            head := mload(pair)
            tail := mload(add(pair, 8))
            slhDsa := mload(add(pair, 40))
        }
    }
}
