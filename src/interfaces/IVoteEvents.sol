// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  IVoteEvents
/// @notice The two events of every contract that takes owner and watcher actions `0x0508`
///         (SIE-264 rule 16; ADR-101 section 10, "Events" and "Votes in events").
/// @dev    ADR-101 fixes their names and what they carry, and leaves the types to the
///         contracts. Nothing is indexed, as in the events that have a layout there.
interface IVoteEvents {
    /// @notice The last approval that an action needs is in. It comes once for a vote.
    /// @param action The action `0x0508` in full.
    /// @param ownerSeats The owner seats that signed: the lowest bit is seat 0.
    /// @param watcherSeats The watcher seats that signed: the lowest bit is seat 0.
    /// @param validatorSeats The validator seats that signed: the lowest bit is seat 0.
    /// @param takesEffectAt When the notice ends. The time of this block for an action that
    ///        works at once.
    /// @param lapsesAt 3 days after the notice ends. 0 if the action works at once or never
    ///        lapses.
    /// @param endsAt The real end of a pause, a hold or a longer hold. 0 for everything else.
    event VotePassed(
        bytes action,
        uint8 ownerSeats,
        uint8 watcherSeats,
        uint32 validatorSeats,
        uint64 takesEffectAt,
        uint64 lapsesAt,
        uint64 endsAt
    );

    /// @notice A vote with one of the codes that mark their number has ended, on the contract
    ///         that emits this. No event comes for a vote that lapses.
    /// @param actionNumber The number of the vote's action.
    /// @param result 1 carried out, 2 cancelled, 3 vetoed.
    event VoteEnded(uint64 actionNumber, uint8 result);
}
