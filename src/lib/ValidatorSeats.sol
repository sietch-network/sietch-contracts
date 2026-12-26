// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  ValidatorSeats
/// @notice Refuses the pairs of keys of a validator set if a seat has exactly one zero key
///         (ADR-114). A key is zero only if all its bytes are zero.
/// @dev    Not checked here, and owned by the caller:
///         - that the pairs have the expected set hash,
///         - how many seats are filled,
///         - whether two seats have the same key.
library ValidatorSeats {
    /// The pairs are not 20 seats of 72 bytes.
    error WrongPairsLength(uint256 length);
    /// Exactly one of the two keys of this seat is zero.
    error OneZeroKey(uint256 seat);

    uint256 internal constant SEATS = 20;
    /// A leanSPHINCS key of 40 bytes, then an SLH-DSA key of 32.
    uint256 internal constant PAIR_LENGTH = 72;

    /// @param pairs The 20 pairs of the set without its label, seat 0 first.
    function check(bytes memory pairs) internal pure {
        // A shorter input would leave seats unchecked.
        if (pairs.length != SEATS * PAIR_LENGTH) revert WrongPairsLength(pairs.length);
        for (uint256 seat = 0; seat < SEATS; ++seat) {
            bytes32 leanSphincs;
            bytes32 slhDsa;
            assembly ("memory-safe") {
                let pair := add(add(pairs, 32), mul(seat, PAIR_LENGTH))
                // 40 bytes do not fit into one word: the first 32 and the last 32 cover them.
                leanSphincs := or(mload(pair), mload(add(pair, 8)))
                slhDsa := mload(add(pair, 40))
            }
            if ((leanSphincs == 0) != (slhDsa == 0)) revert OneZeroKey(seat);
        }
    }
}
