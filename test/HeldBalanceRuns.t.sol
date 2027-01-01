// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {HeldBalance} from "../src/lib/HeldBalance.sol";
import {HeldBalanceHarness} from "./utils/HeldBalanceHarness.sol";
import {SlowHeldBalance} from "./utils/SlowHeldBalance.sol";

/// Random histories of users' money. Before and after every change, and at set distances
/// from the last six changes, B of the library is the B of the slow program.
contract HeldBalanceRunsTest is Test {
    using SlowHeldBalance for SlowHeldBalance.History;

    uint256 internal constant ROUNDS = 32;
    /// For the test that counts what the runs reach.
    uint256 internal constant COUNTED_RUNS = 64;
    uint64 internal constant START = 1_800_000_000;
    uint64 internal constant DAY = 86_400;

    uint256 internal fallsThatAddAPeak;
    uint256 internal fallsThatDropPeaks;
    uint256 internal fallsThatAddNoPeak;
    uint256 internal answersFromHeldNow;
    uint256 internal answersFromPeaks;
    uint256 internal questions;

    function testFuzz_the_library_and_the_slow_program_give_the_same_b(uint256[ROUNDS] calldata seeds)
        public
    {
        run(seeds);
    }

    function test_the_random_runs_reach_each_kind_of_fall_and_both_sources_of_b() public {
        for (uint256 count = 0; count < COUNTED_RUNS; ++count) {
            // A call of its own, so that the memory of one run is gone before the next.
            this.runWithSeedsOf(count);
        }

        emit log_named_uint("falls that add a peak", fallsThatAddAPeak);
        emit log_named_uint("falls that drop peaks", fallsThatDropPeaks);
        emit log_named_uint("falls that add no peak", fallsThatAddNoPeak);
        emit log_named_uint("B from held now", answersFromHeldNow);
        emit log_named_uint("B from Peaks", answersFromPeaks);
        emit log_named_uint("questions", questions);
        assertGe(fallsThatAddAPeak, 3, "a fall that adds a peak");
        assertGe(fallsThatDropPeaks, 3, "a fall that drops peaks");
        assertGe(fallsThatAddNoPeak, 3, "a fall that adds no peak");
        assertGe(answersFromHeldNow, 3, "B from held now");
        assertGe(answersFromPeaks, 3, "B from Peaks");
    }

    function runWithSeedsOf(uint256 count) external {
        uint256[ROUNDS] memory seeds;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            seeds[round] = uint256(keccak256(abi.encode(count, round)));
        }
        run(seeds);
    }

    function run(uint256[ROUNDS] memory seeds) internal {
        HeldBalanceHarness harness = new HeldBalanceHarness();
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(ROUNDS);
        uint64 time = START;
        uint96 money = 0;
        // Few amounts make equal ones and short lists, many make long lists.
        uint256 amounts = [3, 8, 64][uint256(keccak256(abi.encode(seeds[0], "amounts"))) % 3];

        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            uint256 choice = uint256(keccak256(abi.encode(seeds[round])));
            time += gap(choice);
            uint96 next = amount(choice >> 32, amounts);

            ask(harness, history, time);
            change(harness, history, time, next, next < money);
            money = next;
            ask(harness, history, time);

            for (uint256 count = 0; count < 3; ++count) {
                uint256 pick = choice >> (64 + 32 * count);
                uint64 at = history.times[history.count - 1 - pick % lastSix(history)];
                ask(harness, history, notBefore(at, distance(pick >> 8), time));
            }
        }

        for (uint256 back = 1; back <= lastSix(history); ++back) {
            for (uint256 which = 0; which < 12; ++which) {
                uint64 at = history.times[history.count - back];
                ask(harness, history, notBefore(at, distance(which), time));
            }
        }
    }

    function change(
        HeldBalanceHarness harness,
        SlowHeldBalance.History memory history,
        uint64 time,
        uint96 money,
        bool isFall
    ) internal {
        HeldBalance.Entry[] memory before = harness.peaks();
        harness.record(time, money);
        history.add(time, money);
        if (!isFall) return;

        HeldBalance.Entry[] memory peaks = harness.peaks();
        if (keccak256(abi.encode(before)) == keccak256(abi.encode(peaks))) {
            ++fallsThatAddNoPeak;
            return;
        }
        bool added = peaks[peaks.length - 1].time == time
            && (before.length == 0 || before[before.length - 1].time != time);
        if (added) ++fallsThatAddAPeak;
        if (peaks.length < before.length + (added ? 1 : 0)) ++fallsThatDropPeaks;
    }

    function ask(HeldBalanceHarness harness, SlowHeldBalance.History memory history, uint64 time)
        internal
    {
        uint96 balance = harness.highest(time);
        assertEq(balance, history.highest(time), "B");
        ++questions;

        // "Held now" is what was never left in the 24 hours that end at the question.
        uint96 heldNow = history.leastOfStretch(time - DAY, 0);
        uint96 peak = peakInReach(harness.peaks(), time);
        if (heldNow > peak) ++answersFromHeldNow;
        if (peak > heldNow) ++answersFromPeaks;
    }

    function peakInReach(HeldBalance.Entry[] memory peaks, uint64 time)
        internal
        pure
        returns (uint96)
    {
        for (uint256 place = 0; place < peaks.length; ++place) {
            if (peaks[place].time + 2_505_600 >= time) return peaks[place].level;
        }
        return 0;
    }

    function lastSix(SlowHeldBalance.History memory history) internal pure returns (uint256) {
        return history.count < 6 ? history.count : 6;
    }

    /// The question at `past` plus `after_`, or as far after `time` if that is over.
    function notBefore(uint64 past, uint64 after_, uint64 time) internal pure returns (uint64) {
        return past + after_ >= time ? past + after_ : time + after_;
    }

    /// Of 20 changes, 6 in the second of the last one, 4 one block later, 6 about a day
    /// later and 4 about a month later or more.
    function gap(uint256 choice) internal pure returns (uint64) {
        uint256 kind = choice % 20;
        if (kind < 6) return 0;
        if (kind < 10) return 12;
        if (kind < 16) return distance(2 + kind % 3);
        return distance(5 + (choice >> 8) % 7);
    }

    function distance(uint256 which) internal pure returns (uint64) {
        return [
            uint64(0),
            12,
            86_399,
            86_400,
            86_401,
            2_505_599,
            2_505_600,
            2_505_601,
            2_591_999,
            2_592_000,
            2_592_001,
            40 days
        ][which % 12];
    }

    /// Now and then the highest amount, otherwise one of `amounts` amounts from 0 up. The
    /// amount that users' money has already is drawn too, a change by 0.
    function amount(uint256 choice, uint256 amounts) internal pure returns (uint96) {
        if (choice % 32 == 0) return type(uint96).max;
        return uint96(100 * ((choice >> 8) % amounts));
    }
}
