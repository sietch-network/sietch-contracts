// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  ValidatorChange
/// @notice The times of a validator change, by SIE-265 rules 2 to 7: the start time, the next
///         set that a root has to name, whether 4+1 can still cancel, whether a root can
///         complete the handover and when the new set takes over. All times are times of
///         Ethereum blocks in seconds and come in as arguments. Nothing is stored here.
/// @dev    Not checked here, and owned by the caller:
///         - that before it asks which next set a root must name, it has recorded the
///           finished roots and then a handover that is due (SIE-265 rule 4). After the
///           handover no change is running. Without it `nextSetToName` still gives the new set,
///           and honest roots, which then name zero, are refused.
///         - that for the takeover it gives the finishing time of the lowest finished root,
///           not void, for which `canComplete` says yes.
///         - that the two values of a change are the stored ones, and that the hash of a
///           running change is not zero.
///         - that the kind of a root is 1, 2, 3 or 4, as `RootMessage.read` leaves it.
library ValidatorChange {
    /// The start time of an approval in a block with this time does not fit its type.
    error StartTimeTooLate(uint64 approvalTime, uint64 latest);
    /// No change is running, so there is none to cancel and none that takes over.
    error NoChangeRunning();
    /// The block is not before day 18 of the change. Waiting roots may name the new set.
    error CancelTooLate(uint64 time, uint64 startTime);

    /// The two stored values of a change.
    struct Change {
        bytes32 newSetHash;
        /// 0 means that no change is running, whatever the hash is.
        uint64 startTime;
    }

    /// 25 days: from the last approval to the start time.
    uint64 internal constant NOTICE = 2_160_000;
    /// 7 days: day 18 of a change is this long before its start time.
    uint64 internal constant DAY_18_AHEAD = 604_800;
    /// 6 days: day 19 of a change is this long before its start time.
    uint64 internal constant DAY_19_AHEAD = 518_400;
    /// The kind of a repeat in a root message.
    uint16 internal constant KIND_REPEAT = 3;

    /// @return The start time of a change whose last approval landed in a block with the
    ///         time `approvalTime` (SIE-265 rule 2).
    function startTimeFor(uint64 approvalTime) internal pure returns (uint64) {
        uint64 latest = type(uint64).max - NOTICE;
        if (approvalTime > latest) revert StartTimeTooLate(approvalTime, latest);
        return approvalTime + NOTICE;
    }

    /// @return The next-set field that a root of kind 1, 2 or 4 has to name, from the stated
    ///         time of its named block (SIE-265 rule 3): the new set from day 18 of a
    ///         running change, and 32 zero bytes otherwise. Not for a repeat: it copies the
    ///         field of its parent (rule 6).
    function nextSetToName(Change memory change, uint64 ethereumBlockTime)
        internal
        pure
        returns (bytes32)
    {
        if (change.startTime == 0 || !hasReached(ethereumBlockTime, change.startTime, DAY_18_AHEAD))
        {
            return bytes32(0);
        }
        return change.newSetHash;
    }

    /// @notice Refuses unless 4+1 can still cancel the change in a block with the time
    ///         `time`: it is running and the block is before its day 18 (SIE-265 rule 7).
    function checkCancel(Change memory change, uint64 time) internal pure {
        if (change.startTime == 0) revert NoChangeRunning();
        if (hasReached(time, change.startTime, DAY_18_AHEAD)) {
            revert CancelTooLate(time, change.startTime);
        }
    }

    /// @return Whether a root can complete the handover, once it is finished (SIE-265 rules 4
    ///         and 6): a change is running, the root is no repeat, it names the new set, and it
    ///         landed on day 19 of the change or later.
    /// @param kind The root's kind, of its message.
    /// @param nextSetHash The root's next-set field.
    function canComplete(Change memory change, uint16 kind, bytes32 nextSetHash, uint64 landedAt)
        internal
        pure
        returns (bool)
    {
        return change.startTime != 0 && kind != KIND_REPEAT && nextSetHash == change.newSetHash
            && hasReached(landedAt, change.startTime, DAY_19_AHEAD);
    }

    /// @return The second from which on only the new set signs (SIE-265 rules 4 and 5): the
    ///         later of the start time and `finishTime`.
    /// @param finishTime The finishing time of the lowest finished root, not void, for which
    ///        `canComplete` says yes.
    function takeoverTime(Change memory change, uint64 finishTime) internal pure returns (uint64) {
        if (change.startTime == 0) revert NoChangeRunning();
        return finishTime > change.startTime ? finishTime : change.startTime;
    }

    /// Whether `time` is `ahead` seconds before the start time, or later. The sum is a
    /// uint256: as a uint64 it would panic near the end of the type, and `startTime - ahead`
    /// would panic for a start time below `ahead`.
    function hasReached(uint64 time, uint64 startTime, uint64 ahead) private pure returns (bool) {
        return uint256(time) + ahead >= startTime;
    }
}
