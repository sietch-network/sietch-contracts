// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {RootFinish} from "./RootFinish.sol";
import {VoteGroups} from "./VoteGroups.sol";

/// @title  HoldVotes
/// @notice Who may start or extend a hold, and when that hold ends (SIE-264 rule 5,
///         SIE-616). A signer is one owner seat, 0 to 6, or the watchers together, and has
///         one hold or extension in 30 days. All times are times of Ethereum blocks in
///         seconds and come in as arguments. Nothing is stored here. An end that would not
///         be later than that of the running hold is refused by `RootFinish.afterHold`,
///         with its error.
/// @dev    Not checked here, and owned by the caller:
///         - that each seat of the maps has signed, and that the same message works once,
///         - storing the time of each accepted hold and extension by signer, so by seat and
///           not by key, and the landing time of each hold by its action number. An
///           extension stores no landing time,
///         - recording the finished roots first (SIE-264 rule 18),
///         - storing nothing when a call is refused.
library HoldVotes {
    /// Not exactly one owner and no watcher, and not at least 3 watchers and no owner.
    error WrongHoldSigners(uint8 ownerSeats, uint8 watcherSeats);
    /// The signer's last hold or extension is less than 30 days old.
    error SignerActedWithin30Days(uint64 actedAt, uint64 time);
    /// A hold with this action number has landed before.
    error HoldNumberUsed(uint64 number, uint64 landedAt);
    /// No hold with the named number has landed.
    error NoHoldWithNumber(uint64 number);
    /// 12 hours or more have passed since the named hold landed.
    error NamedHoldOver(uint64 number, uint64 landedAt, uint64 time);

    /// The signer that the watchers are together. It follows the owner seats 0 to 6.
    uint8 internal constant WATCHERS = 7;
    /// 12 hours.
    uint64 internal constant HOLD_TIME = 43_200;
    /// 72 hours, from the landing of the hold that is extended.
    uint64 internal constant EXTENDED_HOLD_TIME = 259_200;
    /// 30 days.
    uint64 internal constant TIME_BETWEEN_ACTIONS = 2_592_000;

    /// @return The one signer whose 30 days a hold or an extension with these maps uses up:
    ///         an owner seat or `WATCHERS`.
    function signer(uint8 ownerSeats, uint8 watcherSeats) internal pure returns (uint8) {
        // Also refuses a bit for a seat that does not exist. It counts owners and watchers
        // together, so it speaks of the watchers alone only where no owner is in the map.
        bool threeSeats = VoteGroups.atLeastThreeSeats(ownerSeats, watcherSeats);
        // Seats of a second signer are refused: otherwise anyone who holds the signatures of
        // two signers could use up both with one call.
        if (watcherSeats == 0) {
            for (uint8 seat = 0; seat < WATCHERS; ++seat) {
                if (ownerSeats == 1 << seat) return seat;
            }
        } else if (ownerSeats == 0 && threeSeats) {
            return WATCHERS;
        }
        revert WrongHoldSigners(ownerSeats, watcherSeats);
    }

    /// @return The values of the holds after a new hold.
    /// @param actedAt The time of the signer's last hold or extension, 0 if none.
    /// @param number The action number of the new hold.
    /// @param numberLandedAt The time at which a hold with this number landed, 0 if none.
    function start(
        RootFinish.Holds memory holds,
        uint64 time,
        uint64 actedAt,
        uint64 number,
        uint64 numberLandedAt
    ) internal pure returns (RootFinish.Holds memory) {
        checkSignerIsFree(actedAt, time);
        // An extension names its hold by the number alone.
        if (numberLandedAt != 0) revert HoldNumberUsed(number, numberLandedAt);
        return RootFinish.afterHold(holds, time, time + HOLD_TIME);
    }

    /// @return The values of the holds after an extension.
    /// @param actedAt The time of the signer's last hold or extension, 0 if none.
    /// @param namedNumber The action number of the hold that is extended.
    /// @param namedLandedAt The time at which that hold landed, 0 if none has.
    function extend(
        RootFinish.Holds memory holds,
        uint64 time,
        uint64 actedAt,
        uint64 namedNumber,
        uint64 namedLandedAt
    ) internal pure returns (RootFinish.Holds memory) {
        checkSignerIsFree(actedAt, time);
        if (namedLandedAt == 0) revert NoHoldWithNumber(namedNumber);
        // An extension counts only while its hold is running. Otherwise anyone could send an
        // unsent one long afterwards and use up its signer's 30 days.
        if (time >= namedLandedAt + HOLD_TIME) {
            revert NamedHoldOver(namedNumber, namedLandedAt, time);
        }
        return RootFinish.afterHold(holds, time, namedLandedAt + EXTENDED_HOLD_TIME);
    }

    function checkSignerIsFree(uint64 actedAt, uint64 time) private pure {
        if (actedAt != 0 && time < actedAt + TIME_BETWEEN_ACTIONS) {
            revert SignerActedWithin30Days(actedAt, time);
        }
    }
}
