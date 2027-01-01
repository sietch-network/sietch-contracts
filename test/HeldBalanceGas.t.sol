// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {HeldBalance} from "../src/lib/HeldBalance.sol";
import {HeldBalanceHarness} from "./utils/HeldBalanceHarness.sol";

/// B over two long lists, and one fall that drops the upper half of both. Every search then
/// ends far from both ends of its list. The bound on the storage places comes from the
/// halving of a search: a drop that clears entries, or a search that walks a list, goes far
/// beyond it at 1,000 entries. Run with `-vv` to read the gas.
///
/// The test runs in Forge's isolation mode, which the last line of this comment sets. There
/// a call that a test makes is a transaction of its own that finds every storage slot cold.
/// forge-config: default.isolate = true
contract HeldBalanceGasTest is Test {
    uint64 internal constant T0 = 1_800_000_000;
    uint64 internal constant DAY = 86_400;
    uint96 internal constant FIRST_DEPOSIT = 10_000_000;

    HeldBalanceHarness internal harness;
    bytes32[] internal touched;
    mapping(bytes32 place => bool) internal seen;

    function setUp() public {
        harness = new HeldBalanceHarness();
    }

    function test_b_and_one_fall_that_drops_5_entries_of_each_list() public {
        dropHalfOfBothLists(5, FIRST_DEPOSIT);
    }

    function test_b_and_one_fall_that_drops_500_entries_of_each_list() public {
        dropHalfOfBothLists(500, 9_995_000);
    }

    function test_b_and_one_fall_that_drops_1000_entries_of_each_list() public {
        dropHalfOfBothLists(1_000, 9_990_000);
    }

    /// What the two lists of a test hold, and the fall that drops `half` entries of each.
    struct Built {
        uint64 half;
        /// The amount of the entry of Levels that counts as "held now", and its time.
        uint96 held;
        uint64 heldSince;
        /// The amount of the first entry of Levels.
        uint96 lowest;
        uint64 fall;
    }

    /// @param expectedB B before and after the fall. With 5 it is the first peak, which is
    ///        still in reach. Otherwise it is "held now".
    function dropHalfOfBothLists(uint64 half, uint96 expectedB) internal {
        Built memory built = build(half);

        // The two lengths, two searches and the two entries that they find.
        uint256 longest = 2 * half + 1;
        vm.record();
        (uint96 balance, uint256 gasOfB) = harness.highestGas(built.fall);
        assertEq(balance, expectedB, "B before the fall");
        assertLe(placesTouched(), 2 + 2 * halvings(longest) + 2, "places read for B");

        // The two lengths, three searches, the newest level, the level found for "held
        // now", the peak that is left, the new peak and the lowered level.
        vm.record();
        uint256 gasOfFall = harness.recordGas(built.fall, built.held - 5);
        assertLe(placesTouched(), 2 + 3 * halvings(longest) + 5, "places touched by the fall");

        assertListsAfterTheFall(built);
        assertEq(harness.highest(built.fall), expectedB, "B after the fall");

        console.log("entries dropped from each list", half);
        console.log("gas of B", gasOfB);
        console.log("gas of the fall", gasOfFall);
    }

    /// Builds Peaks with `2 * half` entries and Levels with `2 * half + 1`.
    function build(uint64 half) internal returns (Built memory built) {
        built.half = half;
        // A payment of 10 a day: each records what was held, 10 less than the day before.
        harness.record(T0, FIRST_DEPOSIT);
        uint64 time = T0;
        uint96 money = FIRST_DEPOSIT;
        for (uint64 i = 0; i < 2 * half; ++i) {
            time += DAY;
            money -= 10;
            harness.record(time, money);
        }
        built.lowest = money;
        // Deposits up to "held now", a day, then as many above it that are too new to count.
        for (uint64 i = 0; i < half; ++i) {
            harness.record(++time, money += 10);
        }
        built.held = money;
        built.heldSince = time;
        time += DAY;
        for (uint64 i = 0; i < half; ++i) {
            harness.record(++time, money += 10);
        }
        built.fall = time + 12;
        assertEq(harness.levels().length, 2 * half + 1, "entries of Levels");
        assertEq(harness.peaks().length, 2 * half, "entries of Peaks");
    }

    function assertListsAfterTheFall(Built memory built) internal view {
        uint64 half = built.half;
        HeldBalance.Entry[] memory levels = harness.levels();
        assertEq(levels.length, half + 1, "entries of Levels after the fall");
        assertEq(levels[0].time, T0);
        assertEq(levels[0].level, built.lowest);
        assertEq(levels[half].time, built.heldSince);
        assertEq(levels[half].level, built.held - 5);

        HeldBalance.Entry[] memory peaks = harness.peaks();
        assertEq(peaks.length, half + 1, "entries of Peaks after the fall");
        assertEq(peaks[half - 1].level, built.held + 10);
        assertEq(peaks[half].time, built.fall);
        assertEq(peaks[half].level, built.held);
    }

    /// @return count How many entries a search that halves a list of `length` reads at most.
    function halvings(uint256 length) internal pure returns (uint256 count) {
        for (; length != 0; length /= 2) {
            ++count;
        }
    }

    /// @return The different storage places read or written since `vm.record`.
    function placesTouched() internal returns (uint256) {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(harness));
        for (uint256 i = 0; i < reads.length; ++i) {
            touch(reads[i]);
        }
        for (uint256 i = 0; i < writes.length; ++i) {
            touch(writes[i]);
        }
        uint256 places = touched.length;
        while (touched.length != 0) {
            delete seen[touched[touched.length - 1]];
            touched.pop();
        }
        return places;
    }

    function touch(bytes32 place) private {
        if (seen[place]) return;
        seen[place] = true;
        touched.push(place);
    }
}
