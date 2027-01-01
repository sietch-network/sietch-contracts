// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {HeldBalance} from "../src/lib/HeldBalance.sol";
import {HeldBalanceHarness} from "./utils/HeldBalanceHarness.sol";
import {SlowHeldBalance} from "./utils/SlowHeldBalance.sol";

/// The rows of ADR-120 point 2 and the rules of its table. One unit is one dollar where the
/// ADR says dollars. Every B is asked of the library and of the slow program.
contract HeldBalanceTest is Test {
    using SlowHeldBalance for SlowHeldBalance.History;

    uint64 internal constant T0 = 1_800_000_000;
    uint64 internal constant DAY = 86_400;

    HeldBalanceHarness internal harness;

    function setUp() public {
        harness = new HeldBalanceHarness();
    }

    function test_the_example_table_of_adr_120() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(6);
        uint64 t1 = T0 + 10 days;
        uint64 t2 = t1 + 2 days;
        uint64 t3 = t2 + 1 days;

        change(history, T0, 100_000);
        assertLevels(entries(T0, 100_000));
        assertPeaks(none());
        assertB(history, T0, 0);
        assertB(history, T0 + 86_399, 0);
        assertB(history, T0 + 86_400, 100_000);

        change(history, t1, 1_000_000);
        assertLevels(entries(T0, 100_000, t1, 1_000_000));
        assertPeaks(none());
        assertB(history, t1 + 86_399, 100_000);
        assertB(history, t1 + 86_400, 1_000_000);

        change(history, t2, 50_000);
        assertLevels(entries(T0, 50_000));
        assertPeaks(entries(t2, 1_000_000));
        assertB(history, t2, 1_000_000);
        assertB(history, t2 + 2_505_600, 1_000_000);
        assertB(history, t2 + 2_505_601, 50_000);

        change(history, t2, 60_000);
        assertLevels(entries(T0, 50_000, t2, 60_000));
        assertPeaks(entries(t2, 1_000_000));
        assertB(history, t2, 1_000_000);

        change(history, t3, 0);
        assertLevels(entries(T0, 0));
        assertPeaks(entries(t2, 1_000_000, t3, 60_000));
        assertB(history, t3, 1_000_000);
        assertB(history, t2 + 2_505_600, 1_000_000);
        assertB(history, t2 + 2_505_601, 60_000);
        assertB(history, t3 + 2_505_600, 60_000);
        assertB(history, t3 + 2_505_601, 0);

        change(history, t3 + 12, 500);
        assertLevels(entries(T0, 0, t3 + 12, 500));
        assertPeaks(entries(t2, 1_000_000, t3, 60_000));
        assertB(history, t3 + 12, 1_000_000);
        assertB(history, t2 + 2_505_600, 1_000_000);
        assertB(history, t2 + 2_505_601, 60_000);
        assertB(history, t3 + 2_505_600, 60_000);
    }

    function test_a_payment_and_then_a_deposit_of_10000_in_one_block() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        uint64 t = T0 + 10 days;
        change(history, T0, 1_000_000);

        assertB(history, t, 1_000_000);
        change(history, t, 990_000);
        assertB(history, t, 1_000_000);
        change(history, t, 1_000_000);
        assertB(history, t, 1_000_000);

        assertLevels(entries(T0, 990_000, t, 1_000_000));
        assertPeaks(entries(t, 1_000_000));
    }

    function test_a_deposit_and_then_a_payment_of_10000_in_one_block() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        uint64 t = T0 + 10 days;
        change(history, T0, 1_000_000);

        assertB(history, t, 1_000_000);
        change(history, t, 1_010_000);
        assertB(history, t, 1_000_000);
        change(history, t, 1_000_000);
        assertB(history, t, 1_000_000);

        // Case A of "Cases A and B" is this state.
        assertLevels(entries(T0, 1_000_000));
        assertPeaks(none());
    }

    function test_case_b_two_payments_in_one_block() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(5);
        uint64 t1 = T0 + 12;
        uint64 t2 = T0 + 24;
        uint64 t = t2 + DAY;
        change(history, T0, 100);
        change(history, t1, 500);
        change(history, t2, 900);

        change(history, t, 700);
        change(history, t, 300);

        assertLevels(entries(T0, 100, t1, 300));
        assertPeaks(entries(t, 900));
        assertB(history, t, 900);
    }

    function test_row_3_900000_joins_100000() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(2);
        uint64 t = T0 + 10 days;
        change(history, T0, 100_000);
        change(history, t, 1_000_000);

        assertB(history, t + 23 hours, 100_000);
        assertB(history, t + 86_399, 100_000);
        assertB(history, t + 86_400, 1_000_000);
    }

    function test_row_4_a_first_deposit() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(1);
        assertB(history, T0, 0);
        change(history, T0, 1_000_000);

        assertB(history, T0 + 86_399, 0);
        assertB(history, T0 + 86_400, 1_000_000);
    }

    function test_row_13_a_payment_one_block_after_a_large_deposit_records_no_peak() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        uint64 t = T0 + 10 days;
        change(history, T0, 100_000);
        change(history, t, 1_000_000);

        change(history, t + 12, 999_999);

        assertPeaks(none());
        assertB(history, t + 12, 100_000);
    }

    function test_row_14_the_peak_is_what_was_held_and_not_the_amount_just_before() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        uint64 t = T0 + 2 days;
        change(history, T0, 1_000_000);
        change(history, t - 1 hours, 1_010_000);

        change(history, t, 980_000);

        assertPeaks(entries(t, 1_000_000));
        assertLevels(entries(T0, 980_000));
        assertB(history, t, 1_000_000);
    }

    function test_row_15_a_fall_to_0_long_after_the_last_change() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(2);
        uint64 fall = T0 + 40 days - 2_462_400;
        uint64 asked = T0 + 40 days;
        change(history, T0, 1_000_000);

        change(history, fall, 0);

        assertB(history, asked, 1_000_000);
        assertB(history, asked + 43_200, 1_000_000);
        assertB(history, asked + 43_201, 0);
    }

    function test_an_entry_with_level_0_stays_when_a_deposit_follows() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        change(history, T0, 100);
        change(history, T0 + 12, 0);

        change(history, T0 + 24, 50);

        assertLevels(entries(T0, 0, T0 + 24, 50));
    }

    function test_two_rises_in_one_block_share_an_entry() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        change(history, T0, 100);
        change(history, T0 + 12, 200);

        change(history, T0 + 12, 300);

        assertLevels(entries(T0, 100, T0 + 12, 300));
    }

    function test_a_fall_to_held_now_adds_no_peak() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        change(history, T0, 100);
        change(history, T0 + DAY, 200);

        change(history, T0 + DAY + 12, 100);

        assertPeaks(none());
        assertLevels(entries(T0, 100));
    }

    function test_a_peak_as_high_as_held_now_is_dropped() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(4);
        uint64 first = T0 + DAY;
        uint64 second = first + 12 + DAY;
        change(history, T0, 1_000);
        change(history, first, 900);
        assertPeaks(entries(first, 1_000));
        change(history, first + 12, 1_000);

        change(history, second, 900);

        assertPeaks(entries(second, 1_000));
    }

    function test_a_higher_peak_stays_when_a_lower_one_is_added() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        change(history, T0, 1_000);
        change(history, T0 + DAY, 900);

        change(history, T0 + 2 * DAY, 800);

        assertPeaks(entries(T0 + DAY, 1_000, T0 + 2 * DAY, 900));
    }

    function test_the_same_amount_again_writes_nothing() public {
        harness.record(T0, 100);
        harness.record(T0 + DAY, 50);

        assertWritesNothing(T0 + DAY, 50);
        assertWritesNothing(T0 + 2 * DAY, 50);
    }

    function test_a_first_amount_of_0_writes_nothing() public {
        assertWritesNothing(T0, 0);
    }

    /// Entries at or above a length stay in storage. None of them may count, neither right
    /// after the drop nor after the list has grown over some of them.
    function test_entries_left_above_the_length_of_levels_change_no_answer() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(6);
        change(history, T0, 100);
        change(history, T0 + 12, 500);
        change(history, T0 + 24, 900);

        change(history, T0 + 36, 100);

        assertLevels(entries(T0, 100));
        assertB(history, T0 + 36 + DAY, 100);

        change(history, T0 + 48, 200);

        assertLevels(entries(T0, 100, T0 + 48, 200));
        assertB(history, T0 + 48 + DAY, 200);

        change(history, T0 + 60, 150);

        assertLevels(entries(T0, 100, T0 + 48, 150));
        assertB(history, T0 + 60 + DAY, 150);
    }

    function test_entries_left_above_the_length_of_peaks_change_no_answer() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(12);
        change(history, T0, 900);
        change(history, T0 + DAY, 800);
        change(history, T0 + 2 * DAY, 700);
        change(history, T0 + 3 * DAY, 600);
        assertPeaks(entries(T0 + DAY, 900, T0 + 2 * DAY, 800, T0 + 3 * DAY, 700));

        // Held now is 1,000, above all three: they are dropped.
        uint64 t = T0 + 5 * DAY;
        change(history, T0 + 4 * DAY, 1_000);
        change(history, t, 100);

        assertPeaks(entries(t, 1_000));
        assertB(history, t + 2_505_600, 1_000);
        assertB(history, t + 2_505_601, 100);

        // The list grows over the first of them.
        change(history, t + DAY, 50);

        assertPeaks(entries(t, 1_000, t + DAY, 100));
        assertB(history, t + 2_505_601, 100);
        assertB(history, t + DAY + 2_505_601, 50);
    }

    function test_the_highest_amount_of_12_bytes() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(3);
        uint96 most = type(uint96).max;
        change(history, T0, most);
        assertB(history, T0 + DAY, most);

        change(history, T0 + DAY, most - 1);

        assertLevels(entries(T0, most - 1));
        assertPeaks(entries(T0 + DAY, most));
        assertB(history, T0 + DAY, most);
    }

    /// A block time below 24 hours or 29 days occurs on no chain. It shows that no time is
    /// worked out by a subtraction that could go below 0.
    function test_times_from_0_on() public {
        SlowHeldBalance.History memory history = SlowHeldBalance.empty(2);
        assertB(history, 0, 0);
        change(history, 0, 200);
        assertB(history, 12, 0);

        change(history, DAY, 100);

        assertPeaks(entries(DAY, 200));
        assertB(history, DAY, 200);
    }

    function change(SlowHeldBalance.History memory history, uint64 time, uint96 money) internal {
        harness.record(time, money);
        history.add(time, money);
    }

    function assertB(SlowHeldBalance.History memory history, uint64 time, uint96 expected)
        internal
        view
    {
        assertEq(history.highest(time), expected, "B of the slow program");
        assertEq(harness.highest(time), expected, "B");
    }

    function assertWritesNothing(uint64 time, uint96 money) internal {
        vm.record();
        harness.record(time, money);
        (, bytes32[] memory writes) = vm.accesses(address(harness));
        assertEq(writes.length, 0, "places written");
    }

    function assertLevels(HeldBalance.Entry[] memory expected) internal view {
        assertEntries(harness.levels(), expected, "Levels");
    }

    function assertPeaks(HeldBalance.Entry[] memory expected) internal view {
        assertEntries(harness.peaks(), expected, "Peaks");
    }

    function assertEntries(
        HeldBalance.Entry[] memory actual,
        HeldBalance.Entry[] memory expected,
        string memory list
    ) internal pure {
        assertEq(actual.length, expected.length, string.concat("length of ", list));
        for (uint256 place = 0; place < expected.length; ++place) {
            assertEq(actual[place].time, expected[place].time, string.concat("time in ", list));
            assertEq(actual[place].level, expected[place].level, string.concat("level in ", list));
        }
    }

    function none() internal pure returns (HeldBalance.Entry[] memory) {
        return new HeldBalance.Entry[](0);
    }

    function entries(uint64 time, uint96 level)
        internal
        pure
        returns (HeldBalance.Entry[] memory list)
    {
        list = new HeldBalance.Entry[](1);
        list[0] = HeldBalance.Entry(time, level);
    }

    function entries(uint64 time0, uint96 level0, uint64 time1, uint96 level1)
        internal
        pure
        returns (HeldBalance.Entry[] memory list)
    {
        list = new HeldBalance.Entry[](2);
        list[0] = HeldBalance.Entry(time0, level0);
        list[1] = HeldBalance.Entry(time1, level1);
    }

    function entries(
        uint64 time0,
        uint96 level0,
        uint64 time1,
        uint96 level1,
        uint64 time2,
        uint96 level2
    ) internal pure returns (HeldBalance.Entry[] memory list) {
        list = new HeldBalance.Entry[](3);
        list[0] = HeldBalance.Entry(time0, level0);
        list[1] = HeldBalance.Entry(time1, level1);
        list[2] = HeldBalance.Entry(time2, level2);
    }
}
