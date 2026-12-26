// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {RootFinishScene} from "./utils/RootFinishScene.sol";

/// Random runs of landings, confirmations, votes, holds, extensions, voids and recordings
/// on the stand-in. After every call the scene compares every root that stands, waiting
/// or recorded, with the second model.
contract RootFinishRunsTest is RootFinishScene {
    uint256 internal constant ROUNDS = 32;
    /// For the test that counts what the runs reach. Its runs are those of the fuzz test
    /// with seeds of its own, and as many as fit into the gas of one test.
    uint256 internal constant COUNTED_RUNS = 72;

    /// A new stretch began while the own wait of a waiting root was over: case (i).
    uint256 internal ownWaitsOverAtANewStretch;
    /// Roots whose room was used up before their own end and before their 6 days.
    uint256 internal roomsThatRanOut;
    /// Votes that counted in a block from the own end on.
    uint256 internal votesAfterAnOwnEnd;
    /// Voids of a root that has held seconds since its landing, while a hold runs.
    uint256 internal voidsDuringAHold;

    function testFuzz_the_steps_and_the_rule_agree_on_every_finishing_time_after_every_call(uint256[ROUNDS] calldata seeds)
        public
    {
        run(seeds);
    }

    function test_the_random_runs_reach_case_i_a_room_that_runs_out_votes_after_an_own_end_and_a_void_during_a_hold()
        public
    {
        for (uint256 count = 0; count < COUNTED_RUNS; ++count) {
            // A call of its own, so that the memory of one run is gone before the next.
            this.runWithSeedsOf(count);
        }

        emit log_named_uint("case (i)", ownWaitsOverAtANewStretch);
        emit log_named_uint("rooms that ran out", roomsThatRanOut);
        emit log_named_uint("votes after an own end", votesAfterAnOwnEnd);
        emit log_named_uint("voids during a hold", voidsDuringAHold);
        assertGe(ownWaitsOverAtANewStretch, 3, "case (i)");
        assertGe(roomsThatRanOut, 3, "a room that runs out");
        assertGe(votesAfterAnOwnEnd, 3, "votes after an own end");
        assertGe(voidsDuringAHold, 3, "a void during a hold");
    }

    function runWithSeedsOf(uint256 count) external {
        uint256[ROUNDS] memory seeds;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            seeds[round] = uint256(keccak256(abi.encode(count, round)));
        }
        deploy();
        run(seeds);
    }

    function run(uint256[ROUNDS] memory seeds) internal {
        at(START);
        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            uint256 choice = uint256(keccak256(abi.encode(seeds[round])));
            (uint256[] memory ownEnds, uint256[] memory times) = byRule();
            uint256 height = pick(choice >> 128, ownEnds, times);

            at(nextTime(choice, height, ownEnds, times));
            act(choice >> 32, height, ownEnds, times);
        }
        countRoomsThatRanOut();
    }

    /// One of the roots that stand, 0 if none does. In half the cases the newest waiting
    /// root whose own end is before its finishing time, if there is one. Otherwise mostly
    /// one of the newest three.
    function pick(uint256 choice, uint256[] memory ownEnds, uint256[] memory times)
        internal
        view
        returns (uint256)
    {
        uint256 among = standing.length - 1;
        if (among == 0) return 0;
        if (choice % 2 == 0) {
            for (uint256 height = among; height > 0; --height) {
                if (ownEnds[height] < times[height] && time < times[height]) {
                    return height;
                }
            }
        }
        if (among > 3 && (choice >> 1) % 4 != 0) among = 3;
        return standing.length - 1 - (choice >> 8) % among;
    }

    /// The same block, a later one, or exactly a limit or one second beside it: the end of
    /// the newest hold, the root's own end, its finishing time, 48 hours after its landing,
    /// or a second from its own end on and before its finishing time.
    function nextTime(
        uint256 choice,
        uint256 height,
        uint256[] memory ownEnds,
        uint256[] memory times
    ) internal view returns (uint256) {
        uint256 kind = choice % 16;
        uint256 size = choice >> 16;
        if (kind == 0) return time;
        if (kind == 1) return time + 1;
        if (kind <= 3) return time + size % 3600;
        if (kind <= 6) return time + size % 43_200;
        if (kind == 7) return time + size % 172_800;

        uint256 limit = 0;
        uint256 which = (choice >> 4) % 8;
        if (which == 0 && holdsByRule.length > 0) {
            limit = holdsByRule[holdsByRule.length - 1].end;
        } else if (height != 0) {
            if (which <= 2) {
                limit = ownEnds[height];
            } else if (which == 3) {
                limit = times[height];
            } else if (which <= 5) {
                limit = uint256(landed[standing[height]].landedAt) + 172_800;
            } else if (ownEnds[height] < times[height]) {
                limit = ownEnds[height] + size % (times[height] - ownEnds[height]);
            }
        }
        // One second earlier, the limit twice, one second later.
        limit = limit + ((choice >> 8) % 4 + 1) / 2;
        if (limit <= time) return time + size % 7200;
        return limit - 1;
    }

    /// Of 16 calls: 3 landings, 2 rows of confirmations, 3 times the votes, 5 holds or
    /// extensions, a void that names the root, a backup switch and a recording.
    function act(uint256 choice, uint256 height, uint256[] memory ownEnds, uint256[] memory times)
        internal
    {
        uint256 kind = choice % 16;
        uint256 size = choice >> 16;
        if (kind <= 2 || height == 0) {
            landUnlessSixteenWait(size, times);
        } else if (kind <= 4) {
            for (uint256 count = 0; count <= size % 3; ++count) {
                confirm(height);
            }
        } else if (kind <= 7) {
            if (ownEnds[height] <= time && time < times[height] && !landed[standing[height]].votes) ++votesAfterAnOwnEnd;
            votes(height);
        } else if (kind <= 12) {
            holdOrExtend(size, ownEnds, times);
        } else if (kind == 13) {
            if (
                time < times[height] && endOfTheNewestHold() > time
                    && heldByRule(holdsByRule, landed[standing[height]].landedAt, time) > 0
            ) ++voidsDuringAHold;
            voidRoot(height);
        } else if (kind == 14) {
            voidWaiting();
        } else {
            record();
        }
    }

    /// A landing, then 0 to 3 confirmations in its block, 3 in half the cases. At most 16
    /// roots wait.
    function landUnlessSixteenWait(uint256 size, uint256[] memory times) internal {
        uint256 waiting = 0;
        for (uint256 height = 1; height < times.length; ++height) {
            if (times[height] > time) ++waiting;
        }
        if (waiting == 16) return record();

        uint256 newest = land();
        uint256 confirmations = size % 6;
        for (uint256 count = 0; count < confirmations && count < 3; ++count) {
            confirm(newest);
        }
    }

    /// A hold of up to an hour, of up to 12 hours, of up to 72 or of exactly 12. While
    /// a hold runs it is an extension by that much, as the library refuses an earlier end.
    function holdOrExtend(uint256 size, uint256[] memory ownEnds, uint256[] memory times) internal {
        uint256 from = endOfTheNewestHold();
        if (from <= time) {
            from = time;
            for (uint256 height = 1; height < times.length; ++height) {
                if (ownEnds[height] <= from && from < times[height]) ++ownWaitsOverAtANewStretch;
            }
        }
        uint256 kind = size % 8;
        uint256 length = 43_200;
        if (kind == 0) length = 1 + (size >> 8) % 3600;
        else if (kind <= 2) length = 1 + (size >> 8) % 43_200;
        else if (kind <= 5) length = 1 + (size >> 8) % 259_200;
        hold(from + length);
    }

    /// Every hold ends later than the ones before it, so the newest has the latest end.
    function endOfTheNewestHold() internal view returns (uint256) {
        if (holdsByRule.length == 0) return 0;
        return holdsByRule[holdsByRule.length - 1].end;
    }

    function countRoomsThatRanOut() internal {
        (uint256[] memory ownEnds,) = byRule();
        for (uint256 height = 1; height < standing.length; ++height) {
            uint256 landedAt = landed[standing[height]].landedAt;
            if (
                ownEnds[height] < landedAt + 518_400
                    && heldByRule(holdsByRule, landedAt, ownEnds[height])
                        > roomByRule(holdsByRule, standing[height])
            ) ++roomsThatRanOut;
        }
    }
}
