// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {RootLanding} from "./RootLanding.sol";
import {RootMessage} from "./RootMessage.sol";

/// @title  RootRequests
/// @notice Decides whether a root answers the forced requests it has to: points 1 to 9 of
///         ADR-121 (SIE-621, SIE-256 rule 5). There are two queues: normal requests by
///         number, and reopened requests by place. Every stored value comes in as an
///         argument. Nothing is stored here.
/// @dev    Owned by the caller:
///         - that `RootLanding.check` runs too. Only it compares the two counts of a repeat.
///         - that the parent is the newest landed root that is not void.
///         - that the last number and place given out are those of the landing block.
///         - that each stored value belongs to exactly the number or place that `Requests`
///           names for it. There a is the last normal request and b the last reopened place
///           that the message answers.
///         - that numbers and places are given out upwards, so that the block and the time
///           of a higher one are never lower. Only because of that does one look at the
///           last one answered and one at the next one stand for the whole queue.
library RootRequests {
    /// The last normal request answered is below the parent's.
    error NormalRequestsBelowParent(uint64 lastNormalRequestAnswered, uint64 parentAnswered);
    /// The last reopened place answered is below the parent's.
    error ReopenedPlacesBelowParent(uint64 lastReopenedPlaceAnswered, uint64 parentAnswered);
    /// The last normal request answered is above the last number given out.
    error NormalRequestNeverGivenOut(uint64 lastNormalRequestAnswered, uint64 lastGivenOut);
    /// The last reopened place answered is above the last place given out.
    error ReopenedPlaceNeverGivenOut(uint64 lastReopenedPlaceAnswered, uint64 lastGivenOut);
    /// More normal requests are answered than one root holds.
    error TooManyNormalAnswers(uint64 answers, uint64 limit);
    /// More places are answered than the normal answers leave room for.
    error TooManyReopenedAnswers(uint64 answers, uint64 room);
    /// The last normal request answered was filed in a block after the named one.
    error NormalRequestAfterNamedBlock(uint64 requestBlock, uint64 ethereumBlockNumber);
    /// The last place answered was given out in a block after the named one.
    error ReopenedPlaceAfterNamedBlock(uint64 placeBlock, uint64 ethereumBlockNumber);
    /// A root that is not full leaves out a place given out in the named block or before.
    error DueReopenedPlaceLeftOut(uint64 nextPlaceBlock, uint64 ethereumBlockNumber);
    /// A root that is not full leaves out a normal request that was more than 24 hours old
    /// at the stated time of the named block.
    error OldNormalRequestLeftOut(uint64 nextTime, uint64 ethereumBlockTime);

    /// The values of the contract in the landing block. Whether a request or a place exists
    /// follows from the numbers and is never the caller's to say: in the four blocks and
    /// times 0 is a value like any other. None of the six is read for a repeat. A root is
    /// full when it has exactly 5,000 answers, both queues together.
    struct Requests {
        /// The last request number given out (N). 0: there is no request yet.
        uint64 lastNumberGivenOut;
        /// The last place given out in the reopened queue (P). 0: there is none yet.
        uint64 lastPlaceGivenOut;
        /// The number of the Ethereum block of the reveal of request a. Not read if the
        /// root answers no normal request.
        uint64 answeredBlock;
        /// The time of the block of the reveal of request a + 1. Not read if a is N or
        /// more, or if the root is full.
        uint64 nextTime;
        /// The number of the Ethereum block in which place b was given out. Not read if the
        /// root answers no place.
        uint64 answeredPlaceBlock;
        /// The number of the Ethereum block in which place b + 1 was given out. Not read if
        /// b is P or more, or if the root is full.
        uint64 nextPlaceBlock;
    }

    /// The most answers that one root holds, both queues together.
    uint64 internal constant MAX_ANSWERS = 5_000;
    /// 24 hours: a root that is not full answers every normal request that was older than
    /// this at the stated time of the named block.
    uint64 internal constant REQUEST_AGE = 86_400;

    /// @notice Refuses a root message that answers other requests than it may on its parent.
    ///         A repeat is let through with nothing checked: `RootLanding.check` compares
    ///         its two counts with its parent's.
    /// @dev    The order of the points makes every subtraction safe, and no stored value is
    ///         read for a number or place that does not exist.
    /// @param message The fields of the message, as `RootMessage.read` gives them.
    /// @param parentNormalAnswered The last normal request that the parent answered.
    /// @param parentPlaceAnswered The last reopened place that the parent answered.
    /// @param requests The values of the contract on the two queues.
    function check(
        RootMessage.Fields memory message,
        uint64 parentNormalAnswered,
        uint64 parentPlaceAnswered,
        Requests memory requests
    ) internal pure {
        // Point 1.
        uint16 kind = message.kind;
        if (kind < RootMessage.KIND_NORMAL || kind > RootMessage.KIND_LAST) {
            revert RootMessage.UnknownKind(kind);
        }
        if (kind == RootLanding.KIND_REPEAT) return;

        uint64 normal = message.lastNormalRequestAnswered;
        uint64 place = message.lastReopenedPlaceAnswered;

        // Point 2.
        if (normal < parentNormalAnswered) {
            revert NormalRequestsBelowParent(normal, parentNormalAnswered);
        }
        if (place < parentPlaceAnswered) {
            revert ReopenedPlacesBelowParent(place, parentPlaceAnswered);
        }
        // Point 3.
        if (normal > requests.lastNumberGivenOut) {
            revert NormalRequestNeverGivenOut(normal, requests.lastNumberGivenOut);
        }
        if (place > requests.lastPlaceGivenOut) {
            revert ReopenedPlaceNeverGivenOut(place, requests.lastPlaceGivenOut);
        }
        // Point 4. The two numbers of answers are never added: their sum can pass 2^64.
        uint64 normalAnswers = normal - parentNormalAnswered;
        uint64 reopenedAnswers = place - parentPlaceAnswered;
        if (normalAnswers > MAX_ANSWERS) revert TooManyNormalAnswers(normalAnswers, MAX_ANSWERS);
        uint64 room = MAX_ANSWERS - normalAnswers;
        if (reopenedAnswers > room) revert TooManyReopenedAnswers(reopenedAnswers, room);

        checkNamedBlock(message.ethereumBlockNumber, normalAnswers, reopenedAnswers, requests);

        // Point 6: a full root has left nothing out.
        if (reopenedAnswers == room) return;

        // Point 7.
        if (
            place < requests.lastPlaceGivenOut
                && requests.nextPlaceBlock <= message.ethereumBlockNumber
        ) {
            revert DueReopenedPlaceLeftOut(requests.nextPlaceBlock, message.ethereumBlockNumber);
        }
        // Point 8. A request from after the stated time is not old.
        if (
            normal < requests.lastNumberGivenOut && message.ethereumBlockTime > requests.nextTime
                && message.ethereumBlockTime - requests.nextTime > REQUEST_AGE
        ) revert OldNormalRequestLeftOut(requests.nextTime, message.ethereumBlockTime);
    }

    /// Point 5: nothing that is answered is from after the named block.
    function checkNamedBlock(
        uint64 namedBlock,
        uint64 normalAnswers,
        uint64 reopenedAnswers,
        Requests memory requests
    ) private pure {
        if (normalAnswers != 0 && requests.answeredBlock > namedBlock) {
            revert NormalRequestAfterNamedBlock(requests.answeredBlock, namedBlock);
        }
        if (reopenedAnswers != 0 && requests.answeredPlaceBlock > namedBlock) {
            revert ReopenedPlaceAfterNamedBlock(requests.answeredPlaceBlock, namedBlock);
        }
    }
}
