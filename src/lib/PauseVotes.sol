// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {VoteGroups} from "./VoteGroups.sol";

/// @title  PauseVotes
/// @notice Who may pause payouts, until when the pause lasts and how many seconds have been
///         paused (SIE-264 rules 4 and 17, ADR-120, SIE-693). At most 7 days of any 30 are
///         paused, of them at most 3 by the watchers and 4 by company owners without an
///         outsider. "Any 30 days" holds to the second: no 2,592,000 seconds in a row hold
///         more. A second that two pauses cover is charged to the one that landed first. A
///         pause runs up to its end, the end not included. All times are times of Ethereum
///         blocks in seconds and come in as arguments.
/// @dev    Each limit keeps a list of stretches of paused seconds: all pauses, those of
///         company owners and those of the watchers. A stretch that begins where the last one
///         of its list ends makes that one longer. The lists are searched by halving, so that
///         many short pauses cannot make a later one dear.
///
///         Not checked here, and owned by the caller:
///         - that each seat of the maps has signed, and that the same message works once,
///         - that the outsiders' map has exactly 3 seats,
///         - that the group given to `land` is the one `group` gives for the signed maps,
///         - that times never fall: each call and read is given the time of the current block.
///           `pausedSeconds` is not defined for a time before the last landing,
///         - that block times are far above 30 days, as those of Ethereum are. The search
///           subtracts 30 days from them, which can revert for a time below that.
library PauseVotes {
    using SafeCast for uint256;

    /// Not at least 4 owners and no watcher, and not at least 3 watchers and no owner.
    error WrongPauseSigners(uint8 ownerSeats, uint8 watcherSeats);
    /// The time of the block plus the length is not later than `start`, which is the later of
    /// that time and the end of the running pause.
    error PauseNotLater(uint64 askedEnd, uint64 start);
    /// A limit, given as its seconds in any 30 days, leaves not one second after `start`.
    /// Where the shared limit leaves none, it is the one named.
    error NoPauseSecondLeft(uint64 limit, uint64 start);

    enum Group {
        OwnersWithOutsider,
        CompanyOwners,
        Watchers
    }

    /// Paused seconds without a gap, and how many of its list were paused before them.
    struct Stretch {
        uint64 start;
        uint64 end;
        uint64 usedBefore;
    }

    struct Pauses {
        Stretch[] all;
        Stretch[] company;
        Stretch[] watchers;
    }

    /// The action code "pause payouts".
    uint16 internal constant PAUSE_PAYOUTS = 0x0001;
    /// 30 days.
    uint256 internal constant WINDOW = 2_592_000;
    /// 7, 4 and 3 days.
    uint64 internal constant SHARED_LIMIT = 604_800;
    uint64 internal constant COMPANY_LIMIT = 345_600;
    uint64 internal constant WATCHERS_LIMIT = 259_200;

    /// @return The group that pauses with these maps.
    function group(uint8 ownerSeats, uint8 watcherSeats, uint8 outsiderSeats)
        internal
        pure
        returns (Group)
    {
        // Also refuses a bit for a seat that does not exist. The move to 5 of 7 changes
        // nothing for a pause.
        bool enough =
            VoteGroups.enough(PAUSE_PAYOUTS, ownerSeats, watcherSeats, outsiderSeats, false);
        // Owners beside watchers are refused: otherwise whoever sends the call picks whose
        // days are used up.
        if (!enough || (ownerSeats != 0 && watcherSeats != 0)) {
            revert WrongPauseSigners(ownerSeats, watcherSeats);
        }
        if (watcherSeats != 0) return Group.Watchers;
        return ownerSeats & outsiderSeats != 0 ? Group.OwnersWithOutsider : Group.CompanyOwners;
    }

    /// @notice Lands a pause in a block with the given time. A refused pause stores nothing.
    /// @return The end of the pause, which the limits may put before `time + length`.
    function land(Pauses storage pauses, Group signers, uint64 time, uint64 length)
        internal
        returns (uint64)
    {
        uint64 runningEnd = lastEnd(pauses.all);
        uint64 start = runningEnd > time ? runningEnd : time;
        // In 256 bits: the length may be any 8-byte number, and is cut to the limits.
        uint256 end = uint256(time) + length;
        if (end <= start) revert PauseNotLater(end.toUint64(), start);

        end = cut(pauses.all, SHARED_LIMIT, start, end);
        bool hasOwnLimit = signers != Group.OwnersWithOutsider;
        Stretch[] storage own = signers == Group.CompanyOwners ? pauses.company : pauses.watchers;
        if (hasOwnLimit) {
            uint64 limit = signers == Group.CompanyOwners ? COMPANY_LIMIT : WATCHERS_LIMIT;
            end = cut(own, limit, start, end);
        }

        uint64 realEnd = end.toUint64();
        add(pauses.all, start, realEnd);
        if (hasOwnLimit) add(own, start, realEnd);
        return realEnd;
    }

    /// @return The end of the pause that runs at `time`, or 0.
    function pauseEnd(Pauses storage pauses, uint64 time) internal view returns (uint64) {
        uint64 end = lastEnd(pauses.all);
        return end > time ? end : 0;
    }

    /// @return The seconds before `time` in which a pause was in force, each once.
    function pausedSeconds(Pauses storage pauses, uint64 time) internal view returns (uint64) {
        uint256 count = pauses.all.length;
        if (count == 0) return 0;
        Stretch memory last = pauses.all[count - 1];
        if (time >= last.end) return usedUpToEndOf(last);
        return last.usedBefore + (time - last.start);
    }

    /// @return The earlier of `end` and the latest end that the limit of one list allows for
    ///         a pause that starts to count at `start`.
    function cut(Stretch[] storage stretches, uint64 limit, uint64 start, uint256 end)
        private
        view
        returns (uint256)
    {
        uint256 latest = latestEnd(stretches, limit, start);
        if (latest <= start) revert NoPauseSecondLeft(limit, start);
        return latest < end ? latest : end;
    }

    /// @notice The latest end e at which no 30 days in a row hold more than `limit` seconds.
    /// @dev    No stretch of the list ends after `start`. The 30 days before e hold
    ///         (e - start) + used(start) - used(e - 30 days), which never falls as e grows,
    ///         so they hold the most. With x = e - 30 days this asks for the latest x with
    ///         x - used(x) <= k: at most k seconds before x are not paused.
    function latestEnd(Stretch[] storage stretches, uint64 limit, uint64 start)
        private
        view
        returns (uint256)
    {
        uint256 count = stretches.length;
        uint256 used = count == 0 ? 0 : usedUpToEndOf(stretches[count - 1]);
        uint256 k = uint256(limit) + start - used - WINDOW;

        // Halve to the number of stretches with at most k unpaused seconds before them.
        uint256 low = 0;
        uint256 high = count;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            Stretch memory stretch = stretches[middle];
            if (stretch.start - stretch.usedBefore <= k) low = middle + 1;
            else high = middle;
        }

        // x lies past the whole of the last of them.
        uint256 x = low == 0 ? k : k + usedUpToEndOf(stretches[low - 1]);
        return x + WINDOW;
    }

    function add(Stretch[] storage stretches, uint64 start, uint64 end) private {
        uint256 count = stretches.length;
        uint64 usedBefore = 0;
        if (count != 0) {
            Stretch storage last = stretches[count - 1];
            // Joined, so that `pausedSeconds` stays right for a time before `start`: a pause
            // that lands while another runs starts to count only at the end of that one.
            if (last.end == start) {
                last.end = end;
                return;
            }
            usedBefore = usedUpToEndOf(last);
        }
        stretches.push(Stretch(start, end, usedBefore));
    }

    function lastEnd(Stretch[] storage stretches) private view returns (uint64) {
        uint256 count = stretches.length;
        return count == 0 ? 0 : stretches[count - 1].end;
    }

    function usedUpToEndOf(Stretch memory stretch) private pure returns (uint64) {
        return stretch.usedBefore + (stretch.end - stretch.start);
    }
}
