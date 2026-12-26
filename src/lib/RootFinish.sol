// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  RootFinish
/// @notice Works out in which second a landed root finishes, by ADR-116: whether a
///         confirmation still counts, the end of a wait without holds, the held seconds
///         before a time, the stored values of the holds after a hold or an extension, the
///         held seconds that the void children of a parent have used, and the finishing time
///         as things stand. All times are times of Ethereum blocks in seconds and come in
///         as arguments. Nothing is stored here.
/// @dev    Not checked here, and owned by the caller:
///         - that every call that uses a finishing time, can change a wait or voids a root
///           first records the roots whose finishing time has come (SIE-256 rule 9, SIE-264
///           rule 18). Without it case (i) of `finishingTime` gives a wrong time.
///         - the stored values themselves: that they are those of ADR-116, "What the
///           contract stores", written as its step 10 says.
///         - whether a vote may place a hold or an extension (SIE-264 rule 5).
///         - that a time is not earlier than that of an earlier block. Only a time before
///           `holdStart` is refused.
library RootFinish {
    /// The time is before the block in which the newest held stretch began.
    error TimeBeforeHoldStart(uint64 time, uint64 holdStart);
    /// A hold or an extension has to end later than the block that carries it.
    error HoldEndNotAfterItsBlock(uint64 end, uint64 time);
    /// While a hold runs, a hold or an extension has to end later than it.
    error HoldEndNotAfterRunningHold(uint64 end, uint64 holdEnd);

    /// A stretch is an unbroken run of held seconds.
    struct Holds {
        /// The time of the block in which the newest stretch began, 0 before the first hold.
        uint64 holdStart;
        /// The end of the newest stretch, 0 before the first hold. In this second it is over.
        uint64 holdEnd;
        /// The held seconds of all earlier stretches.
        uint64 heldBefore;
    }

    /// 48 hours: a confirmation counts up to and including this long after the landing.
    uint64 internal constant CONFIRMATION_TIME = 172_800;
    /// 3 days: the own wait of a root with 3 confirmations.
    uint64 internal constant CONFIRMED_WAIT = 259_200;
    /// 6 days: the own wait of a root without them, and the longest wait of any root.
    uint64 internal constant LONGEST_WAIT = 518_400;
    /// 24 hours: what the three votes add to the own wait.
    uint64 internal constant VOTES_DELAY = 86_400;
    /// 72 hours: the held seconds that roots with the same parent leave out together.
    uint64 internal constant SHARED_ROOM = 259_200;

    /// @return Whether a confirmation in a block with the time `time` counts for a root
    ///         that landed at `landedAt` (ADR-116 point 2).
    function confirmationCounts(uint64 landedAt, uint64 time) internal pure returns (bool) {
        return time <= landedAt + CONFIRMATION_TIME;
    }

    /// @return The end of the wait without holds: the landing time plus the own wait, and
    ///         never more than the landing time plus 6 days (ADR-116 point 2).
    /// @param confirmed Whether 3 confirmations counted.
    /// @param votesCounted Whether the three votes have counted.
    function waitEndWithoutHolds(uint64 landedAt, bool confirmed, bool votesCounted)
        internal
        pure
        returns (uint64)
    {
        if (!confirmed) return landedAt + LONGEST_WAIT;
        return landedAt + CONFIRMED_WAIT + (votesCounted ? VOTES_DELAY : 0);
    }

    /// @return The held seconds before `time`: `held(t)` of ADR-116.
    function held(Holds memory holds, uint64 time) internal pure returns (uint64) {
        if (time < holds.holdStart) revert TimeBeforeHoldStart(time, holds.holdStart);
        return holds.heldBefore + min(time, holds.holdEnd) - holds.holdStart;
    }

    /// @return The values of the holds after a hold or an extension in a block with the
    ///         time `time` and with the end `end` (ADR-116 step 10).
    function afterHold(Holds memory holds, uint64 time, uint64 end)
        internal
        pure
        returns (Holds memory)
    {
        if (time < holds.holdStart) revert TimeBeforeHoldStart(time, holds.holdStart);
        if (end <= time) revert HoldEndNotAfterItsBlock(end, time);
        if (time >= holds.holdEnd) {
            // No hold runs: the newest stretch is over and a new one begins.
            return Holds({
                holdStart: time,
                holdEnd: end,
                heldBefore: holds.heldBefore + holds.holdEnd - holds.holdStart
            });
        }
        // With an earlier end the sum of the held seconds would be wrong.
        if (end <= holds.holdEnd) revert HoldEndNotAfterRunningHold(end, holds.holdEnd);
        return Holds({holdStart: holds.holdStart, holdEnd: end, heldBefore: holds.heldBefore});
    }

    /// @return The held seconds that the void children of a parent have used, after one
    ///         more child became void in a block with the time `time` (ADR-116 point 3 and
    ///         step 10).
    /// @param used What the parent's earlier void children have used.
    /// @param heldAtLanding The held seconds before the landing of the child.
    function usedAfterVoid(Holds memory holds, uint64 used, uint64 heldAtLanding, uint64 time)
        internal
        pure
        returns (uint64)
    {
        return min(SHARED_ROOM, used + held(holds, time) - heldAtLanding);
    }

    /// @return The finishing time of a waiting root as things stand (ADR-116 step 9). The
    ///         root is finished in a block whose time is this time or later.
    /// @param waitEnd The root's end of the wait without holds.
    /// @param heldAtLanding The held seconds before its landing.
    /// @param parentUsed The held seconds that the void children of its parent have used.
    /// @param parentFinish The finishing time of its parent: the stored one, or the one as
    ///        things stand while the parent waits.
    function finishingTime(
        Holds memory holds,
        uint64 landedAt,
        uint64 waitEnd,
        uint64 heldAtLanding,
        uint64 parentUsed,
        uint64 parentFinish
    ) internal pure returns (uint64) {
        uint64 wait = waitEnd - landedAt;
        uint64 room = SHARED_ROOM - parentUsed;
        // Case (i): the own wait was over when the newest stretch began. The hold that began
        // it first recorded what was finished and left this root, so the parent finishes
        // later than the root's own end.
        if (
            landedAt < holds.holdStart
                && holds.holdStart - landedAt - min(room, holds.heldBefore - heldAtLanding) >= wait
        ) return parentFinish;
        // Case (ii): every held second that the root leaves out lies before its own end.
        uint64 total = holds.heldBefore + holds.holdEnd - holds.holdStart;
        uint64 ownEnd = landedAt + min(LONGEST_WAIT, wait + min(room, total - heldAtLanding));
        return ownEnd > parentFinish ? ownEnd : parentFinish;
    }

    function min(uint64 a, uint64 b) private pure returns (uint64) {
        return a < b ? a : b;
    }
}
