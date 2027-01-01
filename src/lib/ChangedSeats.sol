// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ValidatorSeats} from "./ValidatorSeats.sol";

/// @title  ChangedSeats
/// @notice Refuses a new validator set if more than 3 of its 20 seats differ from the active
///         set (SIE-265 rule 2). Seat n is compared with seat n only, and it is changed if any
///         of its 72 bytes differs, so a holder that moves to another seat changes two.
/// @dev    Not checked here, and owned by the caller:
///         - `ValidatorSeats.check` on the new set;
///         - that the active pairs are those of the stored active set;
///         - that the new set was not announced before. No changed seat is not refused here.
library ChangedSeats {
    /// More than 3 of the 20 seats differ from the active set.
    error TooManyChangedSeats(uint256 changed);

    uint256 internal constant MAX_CHANGED_SEATS = 3;

    /// @param activePairs The 20 pairs of the active set without its label, seat 0 first.
    /// @param newPairs The 20 pairs of the new set, in the same layout.
    function check(bytes memory activePairs, bytes memory newPairs) internal pure {
        uint256 pairLength = ValidatorSeats.PAIR_LENGTH;
        uint256 length = ValidatorSeats.SEATS * pairLength;
        // A shorter input would leave seats out.
        if (activePairs.length != length) {
            revert ValidatorSeats.WrongPairsLength(activePairs.length);
        }
        if (newPairs.length != length) revert ValidatorSeats.WrongPairsLength(newPairs.length);

        uint256 changed = 0;
        for (uint256 offset = 0; offset < length; offset += pairLength) {
            bool differs;
            assembly ("memory-safe") {
                differs := iszero(
                    eq(
                        keccak256(add(add(activePairs, 32), offset), pairLength),
                        keccak256(add(add(newPairs, 32), offset), pairLength)
                    )
                )
            }
            if (differs) ++changed;
        }
        if (changed > MAX_CHANGED_SEATS) revert TooManyChangedSeats(changed);
    }
}
