// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ActionMessage} from "./ActionMessage.sol";

/// @title  VoteTimes
/// @notice The notice of an owner action, when its vote takes effect and lapses (SIE-264
///         rule 11 and the column "Starts" in "Who can do what", SIE-266 for the fee pot).
///         Times and periods are in seconds. A vote may be carried out from the second in
///         which its notice ends until `TIME_TO_CARRY_OUT` later, both included.
/// @dev    Not checked here, and owned by the caller:
///         - whether a vote waits at all. The caller asks its stored code, because an empty
///           entry has the time 0,
///         - cancelling and vetoes,
///         - the end date,
///         - the validators' parts,
///         - that a raise of a cap is refused during a hold,
///         - `0x000F` (SIE-265) and `0x0012`, of which only a raise has a notice.
library VoteTimes {
    /// The code is known and has no notice that follows from the code alone.
    error NoNotice(uint16 code);
    /// The vote takes effect only at this time.
    error NoticeNotOver(uint64 takesEffectAt);
    /// The vote could be carried out until this time.
    error VoteLapsed(uint64 lapsesAt);

    /// How long a vote can still be carried out after its notice has ended (3 days).
    uint64 internal constant TIME_TO_CARRY_OUT = 3 days;

    /// @return The notice of a code. Every code without one reverts, because an answer of 0
    ///         would let its vote take effect at once.
    function noticeOf(uint16 code) internal pure returns (uint64) {
        // Reopen deposits, reopen Quick.
        if (code == 0x0005 || code == 0x0007) return 24 hours;
        // New generation, move to 5 of 7, sanctions oracle.
        if (code == 0x000a || code == 0x000d || code == 0x001b) return 25 days;
        // Replace an owner key.
        if (code == 0x000b) return 90 days;
        // Change watchers.
        if (code == 0x000c) return 45 days;
        // The votes of the fee pot, and a raise of a cap.
        if (
            code == 0x0014 || code == 0x0015 || code == 0x0016 || code == 0x0017 || code == 0x0019
                || code == 0x001c
        ) return 30 days;
        // An unknown code is refused as unknown.
        ActionMessage.lengthOf(code);
        revert NoNotice(code);
    }

    /// @param landedAt The time of the block in which the last approval landed.
    function timesOf(uint16 code, uint64 landedAt)
        internal
        pure
        returns (uint64 takesEffectAt, uint64 lapsesAt)
    {
        takesEffectAt = landedAt + noticeOf(code);
        lapsesAt = takesEffectAt + TIME_TO_CARRY_OUT;
    }

    /// @notice Refuses a time at which a vote may not be carried out yet, or not any more.
    /// @param time The time of the block.
    function checkInTime(uint64 takesEffectAt, uint64 time) internal pure {
        if (time < takesEffectAt) revert NoticeNotOver(takesEffectAt);
        if (hasLapsed(takesEffectAt, time)) revert VoteLapsed(takesEffectAt + TIME_TO_CARRY_OUT);
    }

    /// @notice True only after the last second in which the vote could be carried out. From
    ///         then on a place that only one vote can hold is free.
    /// @param time The time of the block.
    function hasLapsed(uint64 takesEffectAt, uint64 time) internal pure returns (bool) {
        return time > takesEffectAt + TIME_TO_CARRY_OUT;
    }
}
