// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DailyLimits} from "../src/lib/DailyLimits.sol";
import {DailyLimitsHarness} from "./utils/DailyLimitsHarness.sol";

/// The rows of SIE-694 and of ADR-120, "Examples". One unit is one dollar.
contract DailyLimitsTest is Test {
    DailyLimits.Pool internal constant SMALL = DailyLimits.Pool.Small;
    DailyLimits.Pool internal constant LARGE = DailyLimits.Pool.Large;
    DailyLimits.Side internal constant SLOW = DailyLimits.Side.Slow;
    DailyLimits.Side internal constant FORCED = DailyLimits.Side.Forced;

    /// 1 January 2027, 00:00 UTC.
    uint48 internal constant START = 1_798_761_600;

    DailyLimitsHarness internal vault;

    function setUp() public {
        vault = new DailyLimitsHarness();
    }

    function test_the_limits_of_a_balance_of_1_000_000() public view {
        assertLimits(1_000_000, [uint256(50_000), 20_000, 30_000, 3_000, 12_000]);
        assertEq(vault.limits(START, usual()).left, 50_000, "left");
        assertEq(vault.quickRoom(START, usual()), 20_000, "room of Quick");
    }

    function test_every_division_rounds_down_for_a_balance_of_199() public view {
        assertLimits(199, [uint256(9), 3, 5, 0, 2]);
    }

    function test_every_division_rounds_down_for_a_balance_of_1_234() public view {
        assertLimits(1_234, [uint256(61), 24, 37, 3, 15]);
    }

    function test_quick_and_both_pools_fill_the_limit_in_any_order() public {
        uint8[3][6] memory orders =
            [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        for (uint256 order = 0; order < orders.length; ++order) {
            vault = new DailyLimitsHarness();
            for (uint256 step = 0; step < 3; ++step) {
                payTheWholeRoom(orders[order][step]);
            }

            assertEq(vault.limits(START, usual()).left, 0, "left");
            assertEq(vault.quickRoom(START, usual()), 0, "room of Quick");
            assertEq(room(START, SMALL, FORCED, 0), 0, "room of the small pool");
            assertEq(room(START, LARGE, FORCED, 0), 0, "room of the large pool");
        }
    }

    function test_the_full_limit_is_back_after_86_400_seconds_and_not_one_earlier() public {
        vault.bookQuick(START, 20_000);
        vault.bookSide(START, SMALL, SLOW, 6_000);
        vault.bookSide(START, LARGE, SLOW, 24_000);
        // Again two minutes later: there is nothing to pay from.
        assertEq(vault.limits(START + 120, usual()).left, 0, "after two minutes");

        assertEq(vault.limits(START + 86_399, usual()).left, 0, "after 86,399 seconds");
        assertEq(vault.limits(START + 86_400, usual()).left, 50_000, "after 86,400 seconds");
    }

    function test_paid_holds_every_amount_for_86_399_seconds_and_none_after_86_400() public {
        vault.bookQuick(START, 20_000);
        vault.bookSide(START, SMALL, SLOW, 4_000);
        vault.bookSide(START, LARGE, SLOW, 6_000);

        assertPaid(START + 86_399, 20_000, [uint256(4_000), 0], [uint256(6_000), 0]);
        assertPaid(START + 86_400, 0, [uint256(0), 0], [uint256(0), 0]);
    }

    function test_while_released_m_is_all5_less_what_quick_paid_in_24_hours() public {
        vault.bookQuick(START, 20_000);
        DailyLimits.Basis memory basis = released();

        (uint256 m,,) = vault.shares(START, basis);
        assertEq(m, 30_000, "M");
        assertEq(vault.sideRoom(START, basis, LARGE, SLOW, 0), 24_000, "large debts");
        assertEq(vault.sideRoom(START, basis, SMALL, SLOW, 0), 6_000, "small debts");
        (m,,) = vault.shares(START + 86_399, basis);
        assertEq(m, 30_000, "M after 86,399 seconds");
        (m,,) = vault.shares(START + 86_400, basis);
        assertEq(m, 50_000, "M after 86,400 seconds");
    }

    function test_while_not_released_m_stays_sf3_though_quick_has_paid_nothing() public view {
        (uint256 m,,) = vault.shares(START, usual());
        assertEq(m, 30_000);
    }

    function test_a_day_after_slow_used_everything_forced_leaves_slow_what_it_waits_for() public {
        uint48 noon = START + 43_200;
        vault.bookSide(noon, SMALL, SLOW, 6_000);
        vault.bookSide(noon, LARGE, SLOW, 24_000);
        uint48 nextNoon = noon + 86_400;

        // Forced waits for 40,000 of large debts.
        assertEq(room(nextNoon, LARGE, SLOW, 40_000), 12_000, "Slow");
        assertEq(room(nextNoon, LARGE, FORCED, 0), 24_000, "Forced, Slow waits for nothing");
        assertEq(room(nextNoon, LARGE, FORCED, 12_000), 12_000, "Forced, Slow waits for 12,000");
        assertEq(room(nextNoon, LARGE, FORCED, 30_000), 12_000, "Forced, Slow waits for more");
    }

    function test_the_half_that_is_free_first_goes_to_forced_and_the_next_to_slow() public {
        uint48 ten = START + 36_000;
        uint48 sixteen = START + 57_600;
        vault.bookSide(ten, LARGE, SLOW, 12_000);
        vault.bookSide(sixteen, LARGE, SLOW, 12_000);

        assertEq(room(ten + 86_400, LARGE, SLOW, 40_000), 0, "Slow at 10:00");
        assertEq(room(ten + 86_400, LARGE, FORCED, 40_000), 12_000, "Forced at 10:00");
        vault.bookSide(ten + 86_400, LARGE, FORCED, 12_000);
        assertEq(room(sixteen + 86_400, LARGE, SLOW, 28_000), 12_000, "Slow at 16:00");
    }

    function test_left_is_at_most_the_users_money() public view {
        DailyLimits.Basis memory basis = DailyLimits.Basis(1_000_000, 10_000, false);

        assertEq(vault.limits(START, basis).left, 10_000, "left");
        assertEq(vault.sideRoom(START, basis, LARGE, SLOW, 0), 10_000, "the debt of 24,000");
        assertEq(vault.quickRoom(START, basis), 10_000, "Quick");
    }

    function test_quick_pays_nothing_until_the_payments_of_slow_and_forced_are_24_hours_old()
        public
    {
        vault.bookSide(START, SMALL, SLOW, 5_000);
        vault.bookSide(START, SMALL, FORCED, 5_000);
        vault.bookSide(START, LARGE, SLOW, 20_000);
        vault.bookSide(START, LARGE, FORCED, 20_000);

        assertEq(vault.quickRoom(START + 3_600, usual()), 0, "an hour later");
        assertEq(vault.quickRoom(START + 86_399, usual()), 0, "after 86,399 seconds");
        assertEq(vault.quickRoom(START + 86_400, usual()), 20_000, "after 86,400 seconds");
    }

    function test_quick_has_room_for_what_is_missing_to_quick2() public {
        vault.bookQuick(START, 5_000);

        assertEq(vault.quickRoom(START, usual()), 15_000);
    }

    function test_keep_is_what_the_other_side_waits_for_where_that_is_less_than_it_lacks() public {
        vault.bookSide(START, LARGE, FORCED, 2_000);

        assertEq(room(START, LARGE, SLOW, 4_000), 18_000);
    }

    function test_keep_is_what_the_other_side_lacks_where_it_waits_for_more() public {
        vault.bookSide(START, LARGE, FORCED, 2_000);

        assertEq(room(START, LARGE, SLOW, 40_000), 12_000);
    }

    function test_keep_is_0_once_the_other_side_has_had_its_half() public {
        vault.bookSide(START, LARGE, FORCED, 12_000);

        assertEq(room(START, LARGE, SLOW, 40_000), 12_000);
    }

    function test_keep_is_0_once_the_other_side_has_had_more_than_its_half() public {
        vault.bookSide(START, LARGE, FORCED, 15_000);

        assertEq(room(START, LARGE, SLOW, 40_000), 9_000);
    }

    function test_keep_counts_only_what_the_other_side_was_paid_in_this_pool() public {
        vault.bookSide(START, SMALL, FORCED, 6_000);

        assertEq(room(START, LARGE, SLOW, 40_000), 12_000);
    }

    function test_no_room_and_no_revert_where_b_has_fallen_below_what_was_paid() public {
        vault.bookQuick(START, 20_000);
        vault.bookSide(START, SMALL, SLOW, 6_000);
        vault.bookSide(START, LARGE, FORCED, 24_000);

        for (uint256 isReleased = 0; isReleased < 2; ++isReleased) {
            DailyLimits.Basis memory basis = DailyLimits.Basis(100_000, 1_000_000, isReleased == 1);
            assertEq(vault.limits(START, basis).left, 0, "left");
            assertEq(vault.quickRoom(START, basis), 0, "Quick");
            for (uint256 pool = 0; pool < 2; ++pool) {
                for (uint256 side = 0; side < 2; ++side) {
                    uint256 found = vault.sideRoom(
                        START, basis, DailyLimits.Pool(pool), DailyLimits.Side(side), 40_000
                    );
                    assertEq(found, 0, "a side");
                }
            }
        }
        (uint256 m,,) = vault.shares(START, DailyLimits.Basis(100_000, 1_000_000, true));
        assertEq(m, 0, "M while released");
    }

    function test_quick_paid_above_quick2_has_no_room_though_left_is_above_0() public {
        vault.bookQuick(START, 20_000);
        DailyLimits.Basis memory basis = DailyLimits.Basis(500_000, 1_000_000, false);

        assertEq(vault.limits(START, basis).left, 5_000, "left");
        assertEq(vault.quickRoom(START, basis), 0, "Quick");
    }

    function test_a_pool_paid_above_its_two_halves_has_no_room_though_left_is_above_0() public {
        vault.bookSide(START, LARGE, SLOW, 15_000);
        DailyLimits.Basis memory basis = DailyLimits.Basis(500_000, 1_000_000, false);

        assertEq(vault.limits(START, basis).left, 10_000, "left");
        assertEq(vault.sideRoom(START, basis, LARGE, SLOW, 0), 0, "Slow");
        assertEq(vault.sideRoom(START, basis, LARGE, FORCED, 0), 0, "Forced");
    }

    function test_payments_of_one_block_share_one_entry_in_each_list() public {
        for (uint96 count = 1; count <= 3; ++count) {
            vault.bookQuick(START, count);
            vault.bookSide(START, SMALL, SLOW, 10 * count);
            vault.bookSide(START, SMALL, FORCED, 100 * count);
            vault.bookSide(START, LARGE, SLOW, 1_000 * count);
            vault.bookSide(START, LARGE, FORCED, 10_000 * count);
        }

        assertLengths(1, 1, 1);
        assertPaid(START, 6, [uint256(60), 600], [uint256(6_000), 60_000]);
    }

    function test_an_amount_of_0_writes_nothing() public {
        vm.record();
        vault.bookQuick(START, 0);
        vault.bookSide(START, SMALL, SLOW, 0);
        vault.bookSide(START, LARGE, FORCED, 0);
        (, bytes32[] memory writes) = vm.accesses(address(vault));

        assertEq(writes.length, 0, "writes");
        assertLengths(0, 0, 0);
    }

    function test_a_total_of_slow_that_wraps_leaves_the_total_of_forced() public {
        assertWrapLeavesTheOtherHalf(SLOW, FORCED);
    }

    function test_a_total_of_forced_that_wraps_leaves_the_total_of_slow() public {
        assertWrapLeavesTheOtherHalf(FORCED, SLOW);
    }

    function test_the_total_of_quick_wraps_and_what_was_paid_stays_right() public {
        vault.setQuickTotal(START, type(uint208).max - 1);

        vault.bookQuick(START + 86_400, 3);
        vault.bookQuick(START + 86_401, 4);

        assertEq(vault.paid(START + 86_401).quick, 7);
    }

    /// Halving an interval of 1,000 entries takes at most 10 steps, as 2^10 is 1,024. A
    /// list is then read in at most 12 places: its length, one entry for each step and the
    /// newest entry. The entry found is one of those that a step has read.
    function test_a_list_of_1_000_entries_is_read_in_at_most_12_places() public {
        for (uint48 second = 0; second < 1_000; ++second) {
            vault.bookQuick(START + second, 1);
            vault.bookSide(START + second, SMALL, SLOW, 2);
            vault.bookSide(START + second, LARGE, FORCED, 3);
        }
        assertLengths(1_000, 1_000, 1_000);

        uint48[5] memory oldest = [START - 1, START, START + 500, START + 998, START + 999];
        for (uint256 count = 0; count < oldest.length; ++count) {
            vm.record();
            DailyLimits.Paid memory found = vault.paid(oldest[count] + 86_400);
            (bytes32[] memory reads,) = vm.accesses(address(vault));

            // The entries from the one after `oldest` to the last.
            uint256 counting = START + 999 - oldest[count];
            assertEq(found.quick, counting, "Quick");
            assertEq(found.pools[0][0], 2 * counting, "small pool");
            assertEq(found.pools[1][1], 3 * counting, "large pool");
            assertLe(different(reads), 3 * 12, "places read");
        }
    }

    function assertWrapLeavesTheOtherHalf(DailyLimits.Side wraps, DailyLimits.Side other) internal {
        // 256 payments of the highest amount make 2^104 - 256, and 254 units more make
        // one unit below the highest total of 13 bytes.
        for (uint256 count = 0; count < 256; ++count) {
            vault.bookSide(START, LARGE, wraps, type(uint96).max);
            vault.bookSide(START, LARGE, other, type(uint96).max);
        }
        vault.bookSide(START, LARGE, wraps, 254);
        vault.bookSide(START, LARGE, other, 254);

        vault.bookSide(START + 86_400, LARGE, wraps, 3);

        uint256[2] memory large = vault.paid(START + 86_400).pools[1];
        assertEq(large[uint256(wraps)], 3, "the half that wrapped");
        assertEq(large[uint256(other)], 0, "the other half");
        vault.bookSide(START + 86_401, LARGE, other, 5);
        large = vault.paid(START + 86_401).pools[1];
        assertEq(large[uint256(wraps)], 3, "the half that wrapped, later");
        assertEq(large[uint256(other)], 5, "the other half, as it wraps itself");
    }

    function payTheWholeRoom(uint8 route) internal {
        if (route == 0) {
            uint256 found = vault.quickRoom(START, usual());
            assertEq(found, 20_000, "room of Quick");
            vault.bookQuick(START, uint96(found));
        } else {
            DailyLimits.Pool pool = route == 1 ? SMALL : LARGE;
            uint256 found = room(START, pool, SLOW, 0);
            assertEq(found, route == 1 ? 6_000 : 24_000, "room of a pool");
            vault.bookSide(START, pool, SLOW, uint96(found));
        }
    }

    /// B and users' money 1,000,000, not released.
    function usual() internal pure returns (DailyLimits.Basis memory) {
        return DailyLimits.Basis(1_000_000, 1_000_000, false);
    }

    function released() internal pure returns (DailyLimits.Basis memory) {
        return DailyLimits.Basis(1_000_000, 1_000_000, true);
    }

    function room(uint48 time, DailyLimits.Pool pool, DailyLimits.Side side, uint256 waiting)
        internal
        view
        returns (uint256)
    {
        return vault.sideRoom(time, usual(), pool, side, waiting);
    }

    /// `expected` is all5, quick2, sf3, hs and hl.
    function assertLimits(uint256 balance, uint256[5] memory expected) internal view {
        DailyLimits.Basis memory basis = DailyLimits.Basis(balance, balance, false);
        DailyLimits.Limits memory found = vault.limits(START, basis);
        (, uint256 hs, uint256 hl) = vault.shares(START, basis);
        assertEq(found.all5, expected[0], "all5");
        assertEq(found.quick2, expected[1], "quick2");
        assertEq(found.sf3, expected[2], "sf3");
        assertEq(hs, expected[3], "hs");
        assertEq(hl, expected[4], "hl");
    }

    function assertPaid(
        uint48 time,
        uint256 quick,
        uint256[2] memory small,
        uint256[2] memory large
    ) internal view {
        DailyLimits.Paid memory found = vault.paid(time);
        assertEq(found.quick, quick, "Quick");
        assertEq(found.pools[0][0], small[0], "small pool, Slow");
        assertEq(found.pools[0][1], small[1], "small pool, forced");
        assertEq(found.pools[1][0], large[0], "large pool, Slow");
        assertEq(found.pools[1][1], large[1], "large pool, forced");
    }

    function assertLengths(uint256 quick, uint256 small, uint256 large) internal view {
        (uint256 inQuick, uint256 inSmall, uint256 inLarge) = vault.lengths();
        assertEq(inQuick, quick, "Quick");
        assertEq(inSmall, small, "small pool");
        assertEq(inLarge, large, "large pool");
    }

    function different(bytes32[] memory places) internal pure returns (uint256 count) {
        for (uint256 i = 0; i < places.length; ++i) {
            uint256 earlier = 0;
            while (places[earlier] != places[i]) ++earlier;
            if (earlier == i) ++count;
        }
    }
}
