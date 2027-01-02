// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdError} from "forge-std/StdError.sol";
import {DailyLimits} from "../src/lib/DailyLimits.sol";
import {PayoutTurn} from "../src/lib/PayoutTurn.sol";
import {PayoutTurnHarness, ReadingReceiver, RefusingReceiver} from "./utils/PayoutTurnHarness.sol";

/// The rows of SIE-697 and of ADR-120, "Examples", "What this gives" and point 8. One unit is
/// one dollar. The vault holds 1,000,000 from `DEPOSITED` on, so B is 0 until `DAY_ONE` and
/// 1,000,000 from then on: all5 is 50,000, quick2 20,000, sf3 30,000, hs 3,000 and hl 12,000.
///
/// A debt that is sent before `DAY_ONE` finds no room and gets its place. That is how a test
/// makes a place that nobody has been paid from.
contract PayoutTurnTest is Test {
    DailyLimits.Pool internal constant SMALL = DailyLimits.Pool.Small;
    DailyLimits.Pool internal constant LARGE = DailyLimits.Pool.Large;
    DailyLimits.Side internal constant SLOW = DailyLimits.Side.Slow;
    DailyLimits.Side internal constant FORCED = DailyLimits.Side.Forced;

    /// 1 January 2027, 00:00 UTC.
    uint48 internal constant DEPOSITED = 1_798_761_600;
    uint48 internal constant DAY = 86_400;
    uint48 internal constant DAY_ONE = DEPOSITED + DAY;
    uint48 internal constant DAY_TWO = DAY_ONE + DAY;

    PayoutTurnHarness internal vault;
    address internal receiver = makeAddr("receiver");
    RefusingReceiver internal refuser;

    function setUp() public {
        refuser = new RefusingReceiver();
        open(1_000_000);
    }

    // ------------------------------------------------------------------ "Examples"

    function test_row_1_quick_and_both_pools_pay_50_000_in_any_order() public {
        uint8[3][6] memory orders =
            [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        for (uint256 order = 0; order < orders.length; ++order) {
            open(1_000_000);
            for (uint256 step = 0; step < 3; ++step) {
                payTheWholeRoomOf(orders[order][step], DAY_ONE);
            }

            assertPaid(DAY_ONE, 20_000, [uint256(6_000), 0], [uint256(24_000), 0]);
            assertEq(vault.usersMoney(), 950_000, "users' money");
            // left is 0.
            assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 0, 0, 0, 0, 0]);
            assertFalse(vault.payQuick(DAY_ONE, 1), "a Quick line of one unit");
            assertEq(slow(DAY_ONE, "one more small", 1), 0, "a small debt");
            assertEq(forced(DAY_ONE, "one more large", 2_000), 0, "a large debt");
        }
    }

    function test_row_2_a_full_limit_is_back_after_86_400_seconds_and_not_one_earlier() public {
        for (uint8 route = 0; route < 3; ++route) {
            payTheWholeRoomOf(route, DAY_ONE);
        }

        // Again two minutes later.
        assertEq(slow(DAY_ONE + 120, "slow", 5_000), 0, "Slow");
        assertEq(forced(DAY_ONE + 120, "forced", 7_000), 0, "forced");
        assertFalse(vault.payQuick(DAY_ONE + 120, 1), "Quick");
        assertPlace("slow", 0, 5_000);
        assertPlace("forced", 0, 7_000);

        assertRoom(DAY_ONE + 86_399, [uint96(1_000_000), 20_000, 0, 0, 0, 0, 0]);
        // Each side leaves the other what it waits for: 24,000 - 7,000 and 24,000 - 5,000.
        assertRoom(DAY_TWO, [uint96(1_000_000), 20_000, 20_000, 6_000, 17_000, 6_000, 19_000]);

        // left is 50,000: that much is paid, and then nothing.
        assertTrue(vault.payQuick(DAY_TWO, 20_000), "Quick a day later");
        for (uint256 count = 0; count < 6; ++count) {
            assertEq(slow(DAY_TWO, key("later small", count), 1_000), 1_000, "a small debt");
        }
        assertEq(slow(DAY_TWO, "slow", 5_000), 5_000, "Slow a day later");
        assertEq(forced(DAY_TWO, "forced", 7_000), 7_000, "forced a day later");
        assertEq(slow(DAY_TWO, "the rest", 20_000), 12_000, "the rest of the large pool");
        assertEq(vault.usersMoney(), 900_000, "users' money");
        assertFalse(vault.payQuick(DAY_TWO, 1), "Quick after the second limit");
    }

    function test_row_5_after_a_rejection_m_is_all5_less_what_quick_paid() public {
        assertTrue(vault.payQuick(DAY_ONE, 20_000), "Quick");
        vault.setReleased(true);

        // M = 50,000 - 20,000 = 30,000: 6,000 for small debts and 24,000 for large ones.
        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 0, 6_000, 24_000, 6_000, 24_000]);
        assertRoom(DAY_ONE + 86_399, [uint96(1_000_000), 20_000, 0, 6_000, 24_000, 6_000, 24_000]);
        // 24 hours after the Quick payment M is 50,000.
        assertRoom(DAY_TWO, [uint96(1_000_000), 20_000, 20_000, 10_000, 40_000, 10_000, 40_000]);

        assertEq(slow(DAY_ONE, "large", 100_000), 24_000, "large debts");
        for (uint256 count = 0; count < 6; ++count) {
            assertEq(slow(DAY_ONE, key("small", count), 1_000), 1_000, "a small debt");
        }
        assertPaid(DAY_ONE, 20_000, [uint256(6_000), 0], [uint256(24_000), 0]);
    }

    function test_row_6_the_view_paid_holds_a_payment_for_86_399_seconds() public {
        assertTrue(vault.payQuick(DAY_ONE, 20_000), "Quick");
        assertEq(slow(DAY_ONE, "slow", 10_000), 10_000, "Slow");

        assertThreeAmountsPaid(DAY_ONE + 86_399, 20_000, 10_000, 0);
        assertThreeAmountsPaid(DAY_TWO, 0, 0, 0);
    }

    function test_row_7_quick_shut_without_a_release_leaves_m_at_30_000() public {
        // A hold or a closing by 2 owners: Quick pays nothing, and nothing is released.
        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 6_000, 24_000, 6_000, 24_000]);
        assertEq(slow(DAY_ONE, "large", 100_000), 24_000, "large debts");
    }

    function test_row_8_a_day_after_slow_used_everything_forced_may_use_what_slow_leaves() public {
        uint48 noon = slowUsesEverythingAndForcedShows40000();

        assertEq(forced(noon + DAY, "forced", 40_000), 24_000, "forced, Slow waits for nothing");
    }

    function test_row_8_slow_gets_its_half_back_once_it_waits_for_12_000_or_more() public {
        uint48 noon = slowUsesEverythingAndForcedShows40000();
        assertEq(slow(noon + 240, "slow", 15_000), 0, "Slow, while the pool is used up");

        assertEq(forced(noon + DAY, "forced", 40_000), 12_000, "forced");
        assertEq(slow(noon + DAY, "slow", 15_000), 12_000, "Slow");
    }

    function test_row_9_the_half_that_is_free_first_is_forceds_and_the_next_one_slows() public {
        uint48 ten = DAY_ONE + 36_000;
        uint48 sixteen = DAY_ONE + 57_600;
        assertEq(slow(ten, "first half", 12_000), 12_000, "Slow at 10:00");
        assertEq(slow(sixteen, "second half", 12_000), 12_000, "Slow at 16:00");
        assertEq(forced(sixteen + 120, "forced", 40_000), 0, "forced, while the pool is used up");

        uint96[7] memory room = vault.roomLeft(ten + DAY);
        assertEq(room[4], 0, "Slow's room at 10:00");
        assertEq(room[6], 12_000, "forced's room at 10:00");
        assertEq(forced(ten + DAY, "forced", 40_000), 12_000, "forced at 10:00");

        assertEq(vault.roomLeft(sixteen + DAY)[4], 12_000, "Slow's room at 16:00");
        assertEq(slow(sixteen + DAY, "slow", 30_000), 12_000, "Slow at 16:00");
    }

    function test_row_10_a_debt_above_the_room_is_paid_in_two_parts_24_hours_apart() public {
        assertEq(slow(DAY_ONE, "before", 9_000), 9_000, "what leaves 15,000 of room");

        assertEq(slow(DAY_ONE, "debt", 25_000), 15_000, "the first part");
        assertEq(vault.owed("debt"), 10_000, "still owed");
        assertPlace("debt", 0, 10_000);
        assertEq(slow(DAY_ONE + 1, "debt", 25_000), 0, "a second later");
        assertEq(slow(DAY_ONE + 86_399, "debt", 25_000), 0, "a second too early");
        assertEq(slow(DAY_TWO, "debt", 25_000), 10_000, "once the first part is 24 hours old");

        assertEq(vault.owed("debt"), 0, "owed at the end");
        assertEq(slow(DAY_TWO, "debt", 25_000), 0, "in the same block again");
        assertEq(slow(DAY_TWO + DAY, "debt", 25_000), 0, "a day later");
    }

    function test_row_11_mallory_gets_nothing_in_the_first_hour_of_open_room() public {
        aliceAndMalloryWaitAndMalloryFindsTheRoom();

        for (uint48 block_ = 1; block_ <= 300; ++block_) {
            assertEq(slow(DAY_TWO + 12 * block_, "mallory", 30_000), 0, "Mallory");
        }
        // 3 units pass in each block: 24,000 x 12 / 86,400 = 3.33.
        assertEq(vault.queue(LARGE, SLOW).passed, 900, "passed");
    }

    function test_row_11_alice_is_paid_24_000_and_1_000_if_she_is_first_the_next_day() public {
        uint48 nextDay = aliceIsPaid24000();

        assertEq(slow(nextDay, "alice", 25_000), 1_000, "Alice");
        assertEq(slow(nextDay, "mallory", 30_000), 23_000, "Mallory");
    }

    function test_row_11_alice_is_paid_997_if_mallory_is_first_the_next_day() public {
        uint48 nextDay = aliceIsPaid24000();

        assertEq(slow(nextDay, "mallory", 30_000), 23_003, "Mallory");
        assertEq(slow(nextDay, "alice", 25_000), 997, "Alice");

        assertEq(vault.owed("alice"), 3, "Alice is still owed");
        // Nothing is ahead of her last 3: the queue has passed the end of her place.
        assertQueuePassed(LARGE, SLOW, 55_000, 25_000);
        assertEq(slow(nextDay + DAY, "alice", 25_000), 3, "Alice, a day later");
    }

    function test_row_12_one_refused_attempt_passes_the_whole_place_at_the_head() public {
        aListedPersonHasTheHeadAnd20000IsNext();

        refused(DAY_TWO, "listed", SLOW, 100_000);

        assertQueuePassed(LARGE, SLOW, 120_000, 100_000);
        assertEq(slow(DAY_TWO, "next", 20_000), 20_000, "the next debt, in the same block");
    }

    function test_row_12_a_refusal_while_the_room_is_used_up_does_the_same() public {
        aListedPersonHasTheHeadAnd20000IsNext();

        refused(DAY_ONE + 36, "listed", SLOW, 100_000);

        assertQueuePassed(LARGE, SLOW, 120_000, 100_000);
        assertEq(slow(DAY_ONE + 86_399, "next", 20_000), 0, "before room frees up");
        assertEq(slow(DAY_TWO, "next", 20_000), 20_000, "when room frees up");
    }

    function test_row_16_three_units_pass_around_a_pause_of_three_days() public {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "head", 24_000), 0);
        // A call finds 24,000 open.
        assertEq(slow(DAY_TWO, "newer", 5_000), 0);
        assertQueue(LARGE, SLOW, [uint256(29_000), 0, 24_000, DAY_TWO]);

        // The pause starts 12 seconds later and lasts 259,200 seconds.
        vault.setPausedSeconds(259_200);
        uint48 end = DAY_TWO + 12 + 259_200;

        // 24,000 x 12 / 86,400 = 3.33.
        assertEq(slow(end, "newer", 5_000), 3, "in the second in which the pause ends");
        assertQueue(LARGE, SLOW, [uint256(29_000), 3, 23_997, DAY_TWO + 12]);
    }

    function test_row_17_a_passed_place_that_is_paid_leaves_passed_at_its_end() public {
        twoPlacesAndOpenRoom();

        assertEq(slow(DAY_TWO, "head", 24_000), 24_000, "the place that has passed");

        assertQueuePassed(LARGE, SLOW, 34_000, 24_000);
        assertPlace("behind", 24_000, 10_000);
    }

    function test_row_18_a_place_that_has_half_passed_and_is_paid_in_full_ends_at_its_end() public {
        twoPlacesAndOpenRoom();

        assertEq(slow(DAY_ONE + 43_200, "head", 24_000), 24_000, "the place at the head");

        // 12,000 had passed. Not 36,000.
        assertQueuePassed(LARGE, SLOW, 34_000, 24_000);
        assertPlace("behind", 24_000, 10_000);
    }

    function test_row_19_a_call_that_pays_nothing_stores_the_open_room_and_its_clock() public {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "unsent", 24_000), 0);
        assertQueue(LARGE, SLOW, [uint256(24_000), 0, 0, DAY_ONE + 12]);
        vault.setPausedSeconds(1_000);

        assertEq(slow(DAY_TWO, "bob", 10_000), 0, "Bob");

        assertQueue(LARGE, SLOW, [uint256(34_000), 0, 24_000, DAY_TWO - 1_000]);
        assertPlace("bob", 24_000, 10_000);
    }

    function test_row_20_the_queue_moves_at_the_smaller_room_after_quick_is_reopened() public {
        vault.setReleased(true);
        assertEq(slow(DAY_ONE, "used up", 40_000), 40_000);
        assertEq(slow(DAY_ONE + 12, "head", 50_000), 0);
        assertEq(slow(DAY_TWO, "behind", 5_000), 0);
        assertQueue(LARGE, SLOW, [uint256(55_000), 0, 40_000, DAY_TWO]);

        vault.setReleased(false);
        assertEq(vault.roomNow(DAY_TWO + 3_600, LARGE, SLOW), 24_000, "room at the second call");
        assertEq(slow(DAY_TWO + 3_600, "behind", 5_000), 0);

        assertQueuePassed(LARGE, SLOW, 55_000, 1_000);
    }

    function test_row_21_no_more_is_paid_than_the_users_money() public {
        vault.lose(DAY_ONE, 990_000);

        assertEq(slow(DAY_ONE, "debt", 24_000), 10_000, "paid");

        assertEq(vault.owed("debt"), 14_000, "still owed");
        assertEq(vault.usersMoney(), 0, "users' money");
        // A place is for at most the users' money after the call, and that is 0.
        assertPlace("debt", 0, 0);
        assertQueue(LARGE, SLOW, [uint256(0), 0, 0, 0]);
    }

    function test_open_is_the_users_money_after_the_payment_where_that_is_the_limit() public {
        assertEq(slow(DEPOSITED + 12, "unsent", 4_000), 0, "unsent");
        assertPlace("unsent", 0, 4_000);

        vault.lose(DAY_ONE, 990_000);
        assertEq(vault.usersMoney(), 10_000, "users' money after the loss");
        assertEq(forced(DAY_ONE, "forced", 3_000), 3_000, "paid");

        assertEq(vault.usersMoney(), 7_000, "users' money after the payment");
        assertPlace("unsent", 0, 4_000);
        assertQueue(LARGE, SLOW, [uint256(4_000), 0, 7_000, DAY_ONE]);
    }

    function test_row_23_bob_gets_a_place_behind_alice() public {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "alice", 24_000), 0);
        refused(DAY_TWO, "a call of the other side", FORCED, 5_000);
        assertQueue(LARGE, SLOW, [uint256(24_000), 0, 24_000, DAY_TWO]);

        assertEq(slow(DAY_TWO, "bob", 10_000), 0, "Bob");

        assertPlace("alice", 0, 24_000);
        assertPlace("bob", 24_000, 10_000);
    }

    function test_row_24_a_hundred_failures_in_one_block_pass_the_place_once() public {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "stubborn", 10_000), 0);
        assertEq(slow(DAY_ONE + 24, "behind", 5_000), 0);

        for (uint256 count = 0; count < 100; ++count) {
            fails(DAY_TWO, "stubborn", SLOW, 10_000);
            assertQueuePassed(LARGE, SLOW, 15_000, 10_000);
        }

        assertPlace("behind", 10_000, 5_000);
        assertEq(slow(DAY_TWO, "behind", 5_000), 5_000, "the debt behind");
    }

    function test_row_25_72_000_of_places_pass_in_three_days_without_a_pause_of_ours() public {
        aPlaceOf100000AndOpenRoom();

        assertEq(slow(DAY_TWO + 259_200, "newer", 5_000), 0);

        assertQueuePassed(LARGE, SLOW, 105_000, 72_000);
    }

    function test_row_25_no_place_passes_in_three_days_with_a_pause_of_ours() public {
        aPlaceOf100000AndOpenRoom();
        vault.setPausedSeconds(259_200);

        assertEq(slow(DAY_TWO + 259_200, "newer", 5_000), 0);

        assertQueuePassed(LARGE, SLOW, 105_000, 0);
    }

    function test_row_27_alice_is_paid_48_hours_after_the_first_passed_debt() public {
        uint48 first = twoPassedDebtsAndAlice(false);
        assertEq(slow(first + DAY, "passed 2", 24_000), 24_000, "the second passed debt");

        // Her place has not moved.
        assertQueuePassed(LARGE, SLOW, 72_000, 48_000);
        assertPlace("alice", 48_000, 24_000);
        assertEq(slow(first + 2 * DAY - 1, "alice", 24_000), 0, "Alice, a second earlier");
        assertEq(slow(first + 2 * DAY, "alice", 24_000), 24_000, "Alice");
    }

    function test_row_29_open_is_the_room_at_the_end_of_the_call() public {
        uint48 t = twoPassedDebtsAndAlice(true) + DAY;

        // The call at T: stored open 0, room found 24,000.
        assertQueue(LARGE, SLOW, [uint256(96_000), 48_000, 0, t - DAY]);
        assertEq(vault.roomNow(t, LARGE, SLOW), 24_000, "room found at T");
        assertEq(slow(t, "passed 2", 24_000), 24_000, "paid at T");
        assertQueue(LARGE, SLOW, [uint256(96_000), 48_000, 0, t]);

        // Mallory's call: room found 24,000, r = 0.
        assertEq(vault.roomNow(t + DAY, LARGE, SLOW), 24_000, "room found by Mallory");
        assertEq(slow(t + DAY, "mallory", 24_000), 0, "Mallory");
        assertQueue(LARGE, SLOW, [uint256(96_000), 48_000, 24_000, t + DAY]);

        assertEq(slow(t + DAY, "alice", 24_000), 24_000, "Alice");
    }

    function test_row_28_quick_pays_nothing_until_the_5_percent_of_the_others_are_a_day_old()
        public
    {
        vault.setReleased(true);
        assertEq(forced(DAY_ONE, "large", 40_000), 40_000, "the large pool");
        for (uint256 count = 0; count < 10; ++count) {
            assertEq(slow(DAY_ONE, key("small", count), 1_000), 1_000, "a small debt");
        }
        assertPaid(DAY_ONE, 0, [uint256(10_000), 0], [uint256(0), 40_000]);

        // Quick is reopened an hour later.
        vault.setReleased(false);
        assertFalse(vault.payQuick(DAY_ONE + 3_600, 1), "an hour later");
        assertFalse(vault.payQuick(DAY_ONE + 86_399, 1), "after 86,399 seconds");
        assertTrue(vault.payQuick(DAY_TWO, 20_000), "after 86,400 seconds");
    }

    function test_row_30_a_small_debt_paid_from_the_large_pool_uses_up_its_small_place() public {
        theSmallPoolIsUsedUpAndOf800IsNext();

        assertEq(slow(DAY_ONE, "of 800", 800), 800, "paid");

        assertPaid(DAY_ONE, 0, [uint256(3_000), 3_000], [uint256(800), 0]);
        assertQueuePassed(SMALL, SLOW, 4_500, 3_800);
        // The place behind starts where the queue stands: nothing is ahead of it.
        assertPlace("of 700", 3_800, 700);
        assertQueue(LARGE, SLOW, [uint256(0), 0, 0, 0]);
    }

    function test_a_refused_small_debt_that_the_large_pool_would_pay_uses_up_its_small_place()
        public
    {
        theSmallPoolIsUsedUpAndOf800IsNext();
        uint96 money = vault.usersMoney();

        fails(DAY_ONE, "of 800", SLOW, 800);

        assertEq(vault.usersMoney(), money, "users' money");
        assertEq(vault.owed("of 800"), 800, "still owed");
        assertPlace("of 800", 3_000, 800);
        assertPaid(DAY_ONE, 0, [uint256(3_000), 3_000], [uint256(0), 0]);
        assertQueuePassed(SMALL, SLOW, 4_500, 3_800);
        assertQueue(LARGE, SLOW, [uint256(0), 0, 0, 0]);
    }

    // ------------------------------------------------------------------ "What this gives"

    function test_3_000_debts_of_1_that_nobody_sends_and_a_debt_of_500() public {
        for (uint256 count = 0; count < 3_000; ++count) {
            assertEq(slow(DEPOSITED + 12, key("of 1", count), 1), 0);
        }
        assertQueue(SMALL, SLOW, [uint256(3_000), 0, 0, DEPOSITED + 12]);
        uint256 built = vm.snapshotState();

        // A pool has 500 beyond what is set aside for the older ones.
        assertEq(slow(DAY_ONE, "of 500", 500), 500, "paid at once");

        // 3,000 of small room for its side, and none for it in the large pool.
        vm.revertToState(built);
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        for (uint256 count = 0; count < 3; ++count) {
            assertEq(forced(DAY_ONE, key("forced", count), 1_000), 1_000);
        }
        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 3_000, 0, 0, 0]);
        assertEq(slow(DAY_ONE, "of 500", 500), 0, "its first call");
        uint256 called = vm.snapshotState();

        assertEq(slow(DAY_ONE + 14_400, "of 500", 500), 500, "4 hours later");

        vm.revertToState(called);
        assertEq(slow(DAY_ONE + 14_388, "of 500", 500), 499, "12 seconds earlier");
    }

    function test_a_forged_debt_of_2_96_less_1_gets_a_place_of_the_users_money() public {
        theForgedDebtIsShown();

        assertPlace("forged", 0, 976_000);
    }

    function test_the_debt_behind_the_forged_one_is_paid_on_day_42() public {
        theForgedDebtIsShown();

        assertEq(onceADay("behind", 41), 0, "paid up to day 41");
        assertEq(slow(DAY_ONE + 3_600 + 42 * DAY, "behind", 10_000), 10_000, "paid on day 42");
    }

    function test_the_debt_behind_the_forged_one_is_paid_on_day_84_if_the_other_side_waits()
        public
    {
        theForgedDebtIsShown();
        assertEq(forced(DAY_ONE, "forged on the other side", type(uint96).max), 0);

        assertEq(onceADay("behind", 82), 0, "paid up to day 82");
        slow(DAY_ONE + 3_600 + 83 * DAY, "behind", 10_000);
        assertGt(vault.owed("behind"), 0, "still owed after day 83");
        slow(DAY_ONE + 3_600 + 84 * DAY, "behind", 10_000);
        assertEq(vault.owed("behind"), 0, "still owed after day 84");
    }

    function test_a_small_debt_and_a_large_one_of_the_other_side_are_paid_the_next_day() public {
        theForgedDebtIsShown();
        assertEq(forced(DAY_ONE, "of the other side", 10_000), 0);

        assertEq(slow(DAY_TWO, "small", 1_000), 1_000, "a small debt on the same side");
        assertEq(forced(DAY_TWO, "of the other side", 10_000), 10_000, "a large one");
    }

    function test_4_800_pass_in_two_days_at_the_smaller_of_two_rooms() public {
        open(100_000);
        assertEq(slow(DEPOSITED + 12, "unsent", 10_000), 0);
        // The vault pays 2,300 that day, and the second call leaves 2,400 open.
        assertTrue(vault.payQuick(DAY_ONE, 2_000), "Quick");
        assertEq(slow(DAY_ONE, "small", 300), 300, "a small debt");
        assertQueue(LARGE, SLOW, [uint256(10_000), 0, 2_400, DAY_ONE]);

        vault.deposit(DAY_ONE, 900_000);
        assertEq(vault.roomNow(DAY_ONE + 2 * DAY, LARGE, SLOW), 23_944, "room two days later");
        slow(DAY_ONE + 2 * DAY, "newer", 5_000);

        assertQueuePassed(LARGE, SLOW, 10_000, 4_800);
    }

    function test_936_960_pass_in_40_days_in_which_nobody_touches_the_vault() public {
        theForgedDebtIsShown();
        assertEq(slow(DAY_TWO, "behind", 10_000), 0);
        assertQueue(LARGE, SLOW, [uint256(986_000), 0, 24_000, DAY_TWO]);

        // B has fallen to 976,000.
        assertEq(vault.roomNow(DAY_TWO + 40 * DAY, LARGE, SLOW), 23_424, "room 40 days later");
        assertEq(slow(DAY_TWO + 40 * DAY, "behind", 10_000), 0);

        assertQueuePassed(LARGE, SLOW, 986_000, 936_960);
    }

    function test_both_sides_count_the_same_open_room_of_5_900_for_passing() public {
        assertEq(slow(DEPOSITED + 12, "slow", 100), 0);
        assertEq(forced(DEPOSITED + 12, "forced", 100), 0);

        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 5_900, 24_000, 5_900, 24_000]);
        refused(DAY_ONE, "listed", SLOW, 700);
        assertQueue(SMALL, SLOW, [uint256(100), 0, 5_900, DAY_ONE]);
        assertQueue(SMALL, FORCED, [uint256(100), 0, 5_900, DAY_ONE]);

        // 5,900 x 1,200 / 86,400 = 81.94 on each side.
        refused(DAY_ONE + 1_200, "listed", SLOW, 700);
        assertQueuePassed(SMALL, SLOW, 100, 81);
        assertQueuePassed(SMALL, FORCED, 100, 81);
    }

    // ------------------------------------------------------------------ rounding

    function test_with_5_000_of_room_a_call_in_every_block_passes_0_and_two_calls_pass_208()
        public
    {
        assertPassedInAnHour(208_334, 5_000, 0, 208);
    }

    function test_with_7_200_of_room_both_pass_300() public {
        assertPassedInAnHour(300_000, 7_200, 300, 300);
    }

    function test_with_100_000_of_room_a_call_in_every_block_passes_3_900_and_two_pass_4_166()
        public
    {
        assertPassedInAnHour(4_166_667, 100_000, 3_900, 4_166);
    }

    // ------------------------------------------------------------------ the order of one call

    function test_the_debt_behind_an_unsent_place_is_paid_and_passed_is_12_000() public {
        bobWaitsBehindAnUnsentPlace();

        assertEq(slow(DAY_ONE + 43_200, "bob", 10_000), 10_000, "Bob");

        // Not 24,000: the 43,200 seconds pass once.
        assertQueue(LARGE, SLOW, [uint256(34_000), 12_000, 14_000, DAY_ONE + 43_200]);
        assertPlace("bob", 24_000, 10_000);
    }

    function test_a_refusing_receiver_changes_the_queue_and_nothing_else() public {
        bobWaitsBehindAnUnsentPlace();

        (bytes32[] memory places, bytes32[] memory values) =
            changedBySendingBob(address(refuser), PayoutTurnHarness.Outcome.Failed);

        // Users' money, Levels, Peaks, totals, his place and what he is owed are as
        // before, bit for bit: the two places of his queue are the only ones that differ.
        uint256 slot = vault.queueSlot(LARGE, SLOW);
        assertEq(places.length, 2, "places with another value");
        assertEq(places[0], bytes32(slot), "shown and passed");
        assertEq(values[0], bytes32(uint256(34_000) | (uint256(12_000) << 128)));
        assertEq(places[1], bytes32(slot + 1), "open and since");
        assertEq(values[1], bytes32(uint256(24_000) | (uint256(DAY_ONE + 43_200) << 96)));
        assertPlace("bob", 24_000, 10_000);
        assertEq(vault.owed("bob"), 10_000, "owed");
        assertEq(vault.usersMoney(), 1_000_000, "users' money");
    }

    function test_an_inner_call_that_runs_out_of_gas_reverts_the_whole_payout() public {
        bobWaitsBehindAnUnsentPlace();
        vault.setInnerGas(30_000);
        uint256 beforeTheCall = vm.snapshotState();

        vm.record();
        vm.expectRevert(PayoutTurnHarness.InnerCallReverted.selector);
        vault.send(DAY_ONE + 43_200, "bob", SLOW, 10_000, receiver, false);
        (, bytes32[] memory writes) = vm.accesses(address(vault));
        bytes32[] memory after_ = load(writes);

        // Step 1 had stored 12,000 in passed, and that is undone too: every place that
        // the call wrote holds what it held before.
        assertGt(writes.length, 0, "places written before the revert");
        vm.revertToState(beforeTheCall);
        assertEq(abi.encode(after_), abi.encode(load(writes)), "a stored value");
        assertQueue(LARGE, SLOW, [uint256(34_000), 0, 24_000, DAY_ONE]);
        assertPlace("bob", 24_000, 10_000);
        assertEq(vault.owed("bob"), 10_000, "owed");
        assertEq(vault.usersMoney(), 1_000_000, "users' money");
        assertPaid(DAY_ONE + 43_200, 0, [uint256(0), 0], [uint256(0), 0]);
    }

    function test_a_receiver_who_reads_the_views_while_he_is_paid_sees_them_as_after_the_call()
        public
    {
        bobWaitsBehindAnUnsentPlace();
        uint48 time = DAY_ONE + 43_200;
        ReadingReceiver reader = new ReadingReceiver(vault);
        reader.readAt(time);

        (, uint96 part) = vault.send(time, "bob", SLOW, 10_000, address(reader), false);

        assertEq(part, 10_000, "paid");
        assertEq(reader.timesPaid(), 1, "times paid");
        (uint96[7] memory room, DailyLimits.Paid memory paid) = reader.seen();
        assertEq(abi.encode(room), abi.encode(vault.roomLeft(time)), "room");
        assertEq(abi.encode(paid), abi.encode(vault.paid(time)), "paid in the last 24 hours");
        // Forced leaves Slow the 2,000 that it lacks to its half.
        assertRoom(time, [uint96(1_000_000), 20_000, 20_000, 6_000, 14_000, 6_000, 12_000]);
        assertPaid(time, 0, [uint256(0), 0], [uint256(10_000), 0]);
    }

    function test_a_refused_debt_that_is_not_at_the_head_keeps_its_place_until_it_is_reached()
        public
    {
        assertEq(slow(DEPOSITED + 12, "front", 24_000), 0);
        assertEq(slow(DEPOSITED + 12, "listed", 10_000), 0);
        assertEq(slow(DEPOSITED + 12, "behind", 5_000), 0);

        // The first refused attempt changes nothing for those behind it.
        refused(DAY_ONE, "listed", SLOW, 10_000);
        assertQueue(LARGE, SLOW, [uint256(39_000), 0, 24_000, DAY_ONE]);
        assertPlace("listed", 24_000, 10_000);
        assertPlace("behind", 34_000, 5_000);

        // A day later the queue has reached it, and the second attempt ends its place.
        refused(DAY_TWO, "listed", SLOW, 10_000);
        assertQueuePassed(LARGE, SLOW, 39_000, 34_000);
        assertEq(slow(DAY_TWO, "behind", 5_000), 5_000, "the debt behind");
    }

    // ------------------------------------------------------------------ rules 1 and 4

    function test_no_room_for_a_debt_without_a_place_gives_it_a_place_at_the_end() public {
        headOf24000AndMineOf4000();

        assertEq(slow(DAY_ONE, "newer", 4_000), 0);

        assertQueuePassed(LARGE, SLOW, 32_000, 0);
        assertPlace("newer", 28_000, 4_000);
    }

    function test_no_room_for_a_debt_whose_place_is_not_reached_leaves_place_and_passed() public {
        headOf24000AndMineOf4000();

        assertEq(slow(DAY_ONE, "mine", 4_000), 0);

        assertQueuePassed(LARGE, SLOW, 28_000, 0);
        assertPlace("mine", 24_000, 4_000);
    }

    function test_no_room_for_a_debt_whose_place_is_reached_leaves_place_and_passed() public {
        headOf24000AndMineOf4000();
        assertEq(slow(DAY_TWO, "head", 24_000), 24_000, "what uses up the room");

        assertEq(slow(DAY_TWO, "mine", 4_000), 0);

        assertQueuePassed(LARGE, SLOW, 28_000, 24_000);
        assertPlace("mine", 24_000, 4_000);
    }

    function test_a_refusal_of_a_debt_without_a_place_gives_none_and_passes_nothing() public {
        headOf24000AndMineOf4000();

        refused(DAY_ONE + 21_600, "newer", SLOW, 4_000);

        assertQueuePassed(LARGE, SLOW, 28_000, 6_000);
        assertPlace("newer", 0, 0);
    }

    function test_a_refusal_of_a_debt_whose_place_is_not_reached_passes_nothing_of_it() public {
        headOf24000AndMineOf4000();

        refused(DAY_ONE + 21_600, "mine", SLOW, 4_000);

        assertQueuePassed(LARGE, SLOW, 28_000, 6_000);
        assertPlace("mine", 24_000, 4_000);
    }

    function test_a_refusal_of_a_debt_whose_place_is_reached_passes_all_of_it() public {
        headOf24000AndMineOf4000();

        refused(DAY_TWO, "mine", SLOW, 4_000);

        assertQueuePassed(LARGE, SLOW, 28_000, 28_000);
        assertPlace("mine", 24_000, 4_000);
    }

    function test_a_failure_for_a_debt_without_a_place_gives_none_and_passes_nothing() public {
        headOf24000AndMineOf4000();

        fails(DAY_TWO, "newer", SLOW, 4_000);

        assertQueuePassed(LARGE, SLOW, 28_000, 24_000);
        assertPlace("newer", 0, 0);
    }

    function test_a_failure_for_a_debt_whose_place_is_not_reached_passes_nothing_of_it() public {
        headOf24000AndMineOf4000();

        fails(DAY_ONE + 21_600, "mine", SLOW, 4_000);

        assertQueuePassed(LARGE, SLOW, 28_000, 6_000);
        assertPlace("mine", 24_000, 4_000);
    }

    function test_a_failure_for_a_debt_whose_place_is_reached_passes_all_of_it() public {
        headOf24000AndMineOf4000();

        fails(DAY_TWO, "mine", SLOW, 4_000);

        assertQueuePassed(LARGE, SLOW, 28_000, 28_000);
        assertPlace("mine", 24_000, 4_000);
    }

    function test_a_debt_that_is_paid_in_part_with_a_place_gets_no_second_one() public {
        assertEq(slow(DEPOSITED + 12, "debt", 30_000), 0);
        assertPlace("debt", 0, 30_000);

        assertEq(slow(DAY_ONE, "debt", 30_000), 24_000, "the part");

        assertQueuePassed(LARGE, SLOW, 30_000, 24_000);
        assertPlace("debt", 0, 30_000);
    }

    function test_a_queue_in_which_nothing_waits_is_not_written() public {
        vm.record();
        assertEq(slow(DAY_ONE, "large", 5_000), 5_000, "a large debt");
        assertEq(forced(DAY_ONE, "small", 500), 500, "a small debt");
        refused(DAY_ONE, "listed", SLOW, 700);
        (, bytes32[] memory writes) = vm.accesses(address(vault));

        for (uint256 pool = 0; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                uint256 slot = vault.queueSlot(DailyLimits.Pool(pool), DailyLimits.Side(side));
                for (uint256 i = 0; i < writes.length; ++i) {
                    assertTrue(uint256(writes[i]) != slot, "shown and passed written");
                    assertTrue(uint256(writes[i]) != slot + 1, "open and since written");
                }
                assertQueue(DailyLimits.Pool(pool), DailyLimits.Side(side), [uint256(0), 0, 0, 0]);
            }
        }
    }

    function test_a_queue_whose_last_place_passes_in_a_call_gets_its_room_and_clock() public {
        assertEq(slow(DEPOSITED + 12, "head", 24_000), 0);
        refused(DAY_ONE, "a call of the other side", FORCED, 5_000);
        assertQueue(LARGE, SLOW, [uint256(24_000), 0, 24_000, DAY_ONE]);

        assertEq(slow(DAY_TWO, "head", 24_000), 24_000);

        assertQueue(LARGE, SLOW, [uint256(24_000), 24_000, 0, DAY_TWO]);
    }

    function test_a_large_debt_leaves_the_queues_of_the_small_pool_as_they_are() public {
        assertEq(slow(DEPOSITED + 12, "small", 900), 0);
        assertQueue(SMALL, SLOW, [uint256(900), 0, 0, DEPOSITED + 12]);

        assertEq(slow(DAY_TWO, "large", 5_000), 5_000);

        assertQueue(SMALL, SLOW, [uint256(900), 0, 0, DEPOSITED + 12]);
    }

    // ------------------------------------------------------------------ the pool of a small debt

    function test_a_small_debt_is_paid_from_the_pool_with_the_larger_part_and_not_from_both()
        public
    {
        assertEq(slow(DAY_ONE, "large", 23_300), 23_300);
        for (uint256 count = 0; count < 5; ++count) {
            assertEq(slow(DAY_ONE, key("small", count), 1_000), 1_000);
        }
        assertEq(slow(DAY_ONE, "of 600", 600), 600);
        // 400 are left in the small pool and 700 in the large one.
        assertPaid(DAY_ONE, 0, [uint256(5_600), 0], [uint256(23_300), 0]);

        assertEq(slow(DAY_ONE, "debt", 1_000), 700, "paid");

        assertPaid(DAY_ONE, 0, [uint256(5_600), 0], [uint256(24_000), 0]);
        // Its place is in the small queue, whichever pool pays it.
        assertPlace("debt", 0, 300);
        assertQueuePassed(SMALL, SLOW, 300, 0);
        assertQueue(LARGE, SLOW, [uint256(0), 0, 0, 0]);
    }

    function test_a_small_debt_waits_in_the_large_pool_behind_all_that_waits_on_its_side() public {
        assertEq(slow(DEPOSITED + 12, "unsent", 24_000), 0);
        for (uint256 count = 0; count < 6; ++count) {
            assertEq(forced(DAY_ONE, key("forced", count), 1_000), 1_000);
        }
        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 0, 24_000, 0, 12_000]);

        assertEq(slow(DAY_ONE, "small", 1_000), 0, "a small debt");

        assertPlace("small", 0, 1_000);
        assertQueuePassed(SMALL, SLOW, 1_000, 0);
        assertQueuePassed(LARGE, SLOW, 24_000, 0);
    }

    function test_a_small_debt_paid_from_the_large_pool_keeps_a_small_place_that_is_not_reached()
        public
    {
        vault.setLargestSmall(6_000);
        assertEq(slow(DEPOSITED + 12, "first", 6_000), 0);
        assertEq(slow(DEPOSITED + 12, "mine", 800), 0);

        assertEq(slow(DAY_ONE, "mine", 800), 800, "paid");

        assertPaid(DAY_ONE, 0, [uint256(0), 0], [uint256(800), 0]);
        assertQueuePassed(SMALL, SLOW, 6_800, 0);
        assertPlace("mine", 6_000, 800);
    }

    // ------------------------------------------------------------------ a Quick line

    function test_a_quick_line_above_the_room_is_refused_and_nothing_is_recorded() public {
        vm.record();
        assertFalse(vault.payQuick(DAY_ONE, 20_001), "one unit above the room");
        (, bytes32[] memory writes) = vm.accesses(address(vault));

        assertEq(writes.length, 0, "writes");
        assertEq(vault.usersMoney(), 1_000_000, "users' money");
    }

    function test_a_quick_line_of_the_whole_room_is_paid() public {
        assertTrue(vault.payQuick(DAY_ONE, 20_000), "the whole room");

        assertEq(vault.usersMoney(), 980_000, "users' money");
        assertPaid(DAY_ONE, 20_000, [uint256(0), 0], [uint256(0), 0]);
        assertEq(vault.highest(DAY_TWO), 1_000_000, "B a day later, from the peak");
        assertEq(vault.highest(DAY_ONE + 2_505_601), 980_000, "B once the peak is out of reach");
    }

    function test_a_quick_line_above_the_users_money_is_refused() public {
        vault.lose(DAY_ONE, 990_000);

        assertFalse(vault.payQuick(DAY_ONE, 10_001), "one unit above users' money");
        assertTrue(vault.payQuick(DAY_ONE, 10_000), "all of users' money");
    }

    function test_a_quick_line_touches_no_queue() public {
        assertEq(slow(DEPOSITED + 12, "unsent", 24_000), 0);
        assertEq(slow(DAY_ONE, "newer", 5_000), 0);
        assertQueue(LARGE, SLOW, [uint256(29_000), 0, 24_000, DAY_ONE]);

        assertTrue(vault.payQuick(DAY_ONE + 43_200, 20_000), "Quick");

        assertQueue(LARGE, SLOW, [uint256(29_000), 0, 24_000, DAY_ONE]);
    }

    // ------------------------------------------------------------------ the view

    function test_the_view_of_the_first_example_of_point_6() public {
        uint48 noon = slowUsesEverythingAndForcedShows40000();

        assertRoom(noon + DAY, [uint96(1_000_000), 20_000, 20_000, 6_000, 12_000, 6_000, 24_000]);
    }

    function test_the_view_of_the_second_example_of_point_6() public {
        uint48 noon = slowUsesEverythingAndForcedShows40000();
        assertEq(slow(noon + 240, "slow", 12_000), 0, "Slow, while the pool is used up");

        assertRoom(noon + DAY, [uint96(1_000_000), 20_000, 20_000, 6_000, 12_000, 6_000, 12_000]);
    }

    function test_the_view_is_seven_times_0_once_the_exit_is_open() public {
        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 6_000, 24_000, 6_000, 24_000]);
        vault.setExitOpen(true);

        assertRoom(DAY_ONE, [uint96(0), 0, 0, 0, 0, 0, 0]);
    }

    function test_the_view_is_not_0_during_a_pause() public {
        vault.setPausedSeconds(500);

        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 6_000, 24_000, 6_000, 24_000]);
    }

    function test_the_view_stores_nothing() public {
        aPlaceOf100000AndOpenRoom();

        vm.record();
        vault.roomLeft(DAY_TWO + 43_200);
        (, bytes32[] memory writes) = vm.accesses(address(vault));

        assertEq(writes.length, 0, "writes");
    }

    /// Forced waits for 40,000 in the large pool, and 6,000 of them have passed.
    function test_the_view_right_before_a_call_gives_the_rooms_that_the_call_pays_from() public {
        vault.setLargestSmall(6_000);
        assertEq(forced(DEPOSITED + 12, "waiting", 40_000), 0);
        refused(DAY_ONE, "a call of the other side", SLOW, 7_000);
        uint48 time = DAY_ONE + 21_600;
        uint256 before = vm.snapshotState();

        // Each debt is owed more than the room and has nothing ahead of it, so that its
        // part is the room. Slow's small debt finds no room in the large pool.
        assertEq(vault.roomLeft(time)[6], 24_000, "the view for forced, large pool");
        assertEq(forced(time, "waiting", 40_000), 24_000, "forced, large pool");
        assertEq(vault.roomLeft(time)[3], 6_000, "the view for Slow, small pool");
        assertEq(slow(time, "small", 6_000), 6_000, "Slow, small pool");
        assertPaid(time, 0, [uint256(6_000), 0], [uint256(0), 24_000]);

        // Forced's small debt waits in the large pool behind the 34,000 that are left.
        vm.revertToState(before);
        assertEq(vault.roomLeft(time)[4], 12_000, "the view for Slow, large pool");
        assertEq(slow(time, "large", 100_000), 12_000, "Slow, large pool");
        assertEq(vault.roomLeft(time)[5], 6_000, "the view for forced, small pool");
        assertEq(forced(time, "small", 6_000), 6_000, "forced, small pool");
        assertPaid(time, 0, [uint256(0), 6_000], [uint256(12_000), 0]);
    }

    function test_the_view_gives_the_room_after_gone_and_room_now_the_room_before_it() public {
        assertEq(forced(DEPOSITED + 12, "waiting", 12_000), 0);
        refused(DAY_ONE, "a call of the other side", SLOW, 7_000);
        assertQueue(LARGE, FORCED, [uint256(12_000), 0, 24_000, DAY_ONE]);
        assertQueue(LARGE, SLOW, [uint256(0), 0, 0, 0]);
        uint48 time = DAY_ONE + 21_600;

        // 24,000 x 21,600 / 86,400 = 6,000 have passed, so forced waits for 6,000.
        assertEq(vault.roomLeft(time)[4], 18_000, "the view for Slow's large pool");
        // With passed as the last call left it, forced waits for 12,000.
        assertEq(vault.roomNow(time, LARGE, SLOW), 12_000, "room now at the start of a call");

        assertEq(slow(time, "large", 100_000), 18_000, "a debt of Slow in that block");
        assertQueuePassed(LARGE, FORCED, 12_000, 6_000);
    }

    /// Both sides wait in the large pool. Slow's queue moves at its room now, 12,000, and
    /// not at the 15,000 that it has once 3,000 of forced's place have passed.
    function test_a_queue_moves_at_the_room_that_the_call_finds_at_its_start() public {
        vault.setReleased(true);
        assertEq(forced(DEPOSITED + 12, "forced", 12_000), 0);
        assertEq(slow(DEPOSITED + 12, "slow", 30_000), 0);
        assertEq(slow(DEPOSITED + 24, "behind", 50_000), 0);
        // While released a side's half is 20,000: Slow leaves forced the 12,000 that it
        // waits for, and forced leaves Slow 20,000.
        assertEq(slow(DAY_ONE, "behind", 50_000), 0);
        assertQueue(LARGE, SLOW, [uint256(80_000), 0, 28_000, DAY_ONE]);
        assertQueue(LARGE, FORCED, [uint256(12_000), 0, 20_000, DAY_ONE]);

        vault.setReleased(false);
        assertEq(slow(DAY_ONE + 21_600, "behind", 50_000), 0);

        // 12,000 x 21,600 / 86,400 = 3,000 on each side.
        assertQueuePassed(LARGE, SLOW, 80_000, 3_000);
        assertQueuePassed(LARGE, FORCED, 12_000, 3_000);
    }

    // ------------------------------------------------------------------ what is refused

    function test_step_2_after_a_call_without_room_reverts() public {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);

        vm.expectRevert(PayoutTurn.TurnIsOver.selector);
        vault.payAfterNoRoom(DAY_ONE, "debt", SLOW, 5_000);
    }

    function test_step_3_after_a_call_without_room_reverts() public {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);

        vm.expectRevert(PayoutTurn.TurnIsOver.selector);
        vault.failAfterNoRoom(DAY_ONE, "debt", SLOW, 5_000);
    }

    function test_more_paused_seconds_than_the_time_revert() public {
        vault.setPausedSeconds(uint64(DAY_ONE) + 1);

        vm.expectRevert(stdError.arithmeticError);
        vault.send(DAY_ONE, "debt", SLOW, 5_000, receiver, false);
    }

    function test_a_queue_clock_that_falls_reverts() public {
        assertEq(slow(DEPOSITED + 12, "unsent", 24_000), 0);
        assertEq(slow(DAY_ONE, "newer", 5_000), 0);
        vault.setPausedSeconds(1);

        vm.expectRevert(stdError.arithmeticError);
        vault.send(DAY_ONE, "newer", SLOW, 5_000, receiver, false);
        vm.expectRevert(stdError.arithmeticError);
        vault.roomLeft(DAY_ONE);
    }

    function test_only_the_vault_itself_makes_the_inner_call() public {
        PayoutTurn.Turn memory turn;

        vm.expectRevert(PayoutTurnHarness.NotTheVaultItself.selector);
        vault.payInside(turn, receiver);
    }

    // ------------------------------------------------------------------ scenes

    /// A new vault that holds `amount` from `DEPOSITED` on.
    function open(uint96 amount) internal {
        vault = new PayoutTurnHarness();
        vm.deal(address(vault), amount);
        vault.deposit(DEPOSITED, amount);
    }

    /// Route 0 is Quick, 1 the small pool and 2 the large pool.
    function payTheWholeRoomOf(uint8 route, uint48 time) internal {
        if (route == 0) {
            assertTrue(vault.payQuick(time, 20_000), "Quick");
        } else if (route == 1) {
            for (uint256 count = 0; count < 6; ++count) {
                assertEq(slow(time, key("small", count), 1_000), 1_000, "a small debt");
            }
        } else {
            assertEq(slow(time, "large", 24_000), 24_000, "the large pool");
        }
    }

    /// @return noon The time at which Slow used all 30,000.
    function slowUsesEverythingAndForcedShows40000() internal returns (uint48 noon) {
        noon = DAY_ONE + 43_200;
        payTheWholeRoomOf(1, noon);
        payTheWholeRoomOf(2, noon);
        assertEq(forced(noon + 120, "forced", 40_000), 0, "forced, while the pool is used up");
    }

    /// The large pool is used up at `DAY_ONE`. Alice's 25,000 and then Mallory's 30,000
    /// are sent. Mallory calls in blocks before the room opens and in the block in which
    /// it does, at `DAY_TWO`.
    function aliceAndMalloryWaitAndMalloryFindsTheRoom() internal {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "alice", 25_000), 0, "Alice");
        for (uint48 block_ = 2; block_ <= 20; ++block_) {
            assertEq(slow(DAY_ONE + 12 * block_, "mallory", 30_000), 0, "Mallory");
        }
        for (uint48 block_ = 20; block_ >= 1; --block_) {
            assertEq(slow(DAY_TWO - 12 * block_, "mallory", 30_000), 0, "Mallory");
        }
        assertEq(slow(DAY_TWO, "mallory", 30_000), 0, "Mallory, who finds the 24,000");
        assertQueue(LARGE, SLOW, [uint256(55_000), 0, 24_000, DAY_TWO]);
    }

    /// Alice is sent 12 seconds after Mallory's call found the 24,000, and Mallory goes on.
    /// @return nextDay The second from which Alice's payment no longer counts.
    function aliceIsPaid24000() internal returns (uint48 nextDay) {
        aliceAndMalloryWaitAndMalloryFindsTheRoom();
        assertEq(slow(DAY_TWO + 12, "alice", 25_000), 24_000, "Alice");
        // 3 units had passed before she was paid.
        assertQueuePassed(LARGE, SLOW, 55_000, 24_003);
        for (uint48 block_ = 2; block_ <= 300; ++block_) {
            assertEq(slow(DAY_TWO + 12 * block_, "mallory", 30_000), 0, "Mallory");
        }
        nextDay = DAY_TWO + 12 + DAY;
        assertEq(slow(nextDay - 12, "mallory", 30_000), 0, "Mallory, a block too early");
    }

    /// The large pool is used up at `DAY_ONE`, and room frees up at `DAY_TWO`.
    function aListedPersonHasTheHeadAnd20000IsNext() internal {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "listed", 100_000), 0);
        assertEq(slow(DAY_ONE + 24, "next", 20_000), 0);
        assertPlace("listed", 0, 100_000);
        assertPlace("next", 100_000, 20_000);
    }

    /// A place of 24,000 at the head, one of 10,000 behind it, and 24,000 open from
    /// `DAY_ONE` on.
    function twoPlacesAndOpenRoom() internal {
        assertEq(slow(DEPOSITED + 12, "head", 24_000), 0);
        assertEq(slow(DEPOSITED + 24, "behind", 10_000), 0);
        assertEq(slow(DAY_ONE, "behind", 10_000), 0);
        assertQueue(LARGE, SLOW, [uint256(34_000), 0, 24_000, DAY_ONE]);
    }

    /// 24,000 open from `DAY_ONE` on, the other side empty. An unsent place of 24,000 is
    /// at the head and Bob's place of 10,000 behind it.
    function bobWaitsBehindAnUnsentPlace() internal {
        assertEq(slow(DEPOSITED + 12, "unsent", 24_000), 0);
        assertEq(slow(DEPOSITED + 24, "bob", 10_000), 0);
        assertEq(slow(DAY_ONE, "bob", 10_000), 0);
        assertQueue(LARGE, SLOW, [uint256(34_000), 0, 24_000, DAY_ONE]);
        assertPlace("bob", 24_000, 10_000);
    }

    /// At `DAY_ONE` Slow's small queue stands at "of 800", with "of 700" behind it. The
    /// small pool is used up and the large pool is untouched.
    function theSmallPoolIsUsedUpAndOf800IsNext() internal {
        for (uint256 count = 0; count < 3; ++count) {
            assertEq(slow(DEPOSITED + 12, key("older", count), 1_000), 0);
        }
        assertEq(slow(DEPOSITED + 12, "of 800", 800), 0);
        assertEq(slow(DEPOSITED + 12, "of 700", 700), 0);
        assertPlace("of 800", 3_000, 800);
        assertPlace("of 700", 3_800, 700);
        // The three older debts are paid, and forced uses the rest of the small pool.
        for (uint256 count = 0; count < 3; ++count) {
            assertEq(slow(DAY_ONE, key("older", count), 1_000), 1_000);
            assertEq(forced(DAY_ONE, key("forced", count), 1_000), 1_000);
        }
        assertQueuePassed(SMALL, SLOW, 4_500, 3_000);
        assertRoom(DAY_ONE, [uint96(1_000_000), 20_000, 20_000, 0, 24_000, 0, 24_000]);
        assertPaid(DAY_ONE, 0, [uint256(3_000), 3_000], [uint256(0), 0]);
    }

    /// A call right before the three days, at `DAY_TWO`, finds 24,000 open.
    function aPlaceOf100000AndOpenRoom() internal {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE + 12, "unsent", 100_000), 0);
        assertEq(slow(DAY_TWO, "newer", 5_000), 0);
        assertQueue(LARGE, SLOW, [uint256(105_000), 0, 24_000, DAY_TWO]);
    }

    /// Two places of 24,000 pass in two days of open room, and Alice's is next. The first
    /// of the two debts is then paid.
    /// @return first The time of that payment.
    function twoPassedDebtsAndAlice(bool withMallory) internal returns (uint48 first) {
        assertEq(slow(DEPOSITED + 12, "passed 1", 24_000), 0);
        assertEq(slow(DEPOSITED + 24, "passed 2", 24_000), 0);
        assertEq(slow(DEPOSITED + 36, "alice", 24_000), 0);
        if (withMallory) assertEq(slow(DEPOSITED + 48, "mallory", 24_000), 0);
        assertEq(slow(DAY_ONE, "alice", 24_000), 0);

        first = DAY_ONE + 2 * DAY;
        assertEq(slow(first, "passed 1", 24_000), 24_000, "the first passed debt");
        assertQueuePassed(LARGE, SLOW, withMallory ? 96_000 : 72_000, 48_000);
    }

    /// The large pool is used up at `DAY_ONE`, which leaves users' money of 976,000, and
    /// the forged debt is sent once.
    function theForgedDebtIsShown() internal {
        assertEq(slow(DAY_ONE, "used up", 24_000), 24_000);
        assertEq(slow(DAY_ONE, "forged", type(uint96).max), 0);
    }

    /// A debt of 10,000 on Slow's side calls once a day, an hour after `DAY_ONE` and then
    /// every 86,400 seconds, up to day `last`.
    /// @return paid What it was paid in all these calls.
    function onceADay(bytes32 debt, uint48 last) internal returns (uint256 paid) {
        for (uint48 day = 0; day <= last; ++day) {
            paid += slow(DAY_ONE + 3_600 + day * DAY, debt, 10_000);
        }
    }

    /// An unsent place of 24,000 at the head and "mine" of 4,000 behind it. A call of the
    /// other side leaves 24,000 open at `DAY_ONE`, so 6,000 have passed 21,600 seconds
    /// later, and the queue reaches "mine" at `DAY_TWO`.
    function headOf24000AndMineOf4000() internal {
        assertEq(slow(DEPOSITED + 12, "head", 24_000), 0);
        assertEq(slow(DEPOSITED + 24, "mine", 4_000), 0);
        refused(DAY_ONE, "a call of the other side", FORCED, 5_000);
        assertQueue(LARGE, SLOW, [uint256(28_000), 0, 24_000, DAY_ONE]);
        assertPlace("mine", 24_000, 4_000);
    }

    /// A vault of `balance` has `room` in its large pool. A debt waits behind a place of
    /// the whole balance, and a call finds the room at `DAY_ONE`.
    function assertPassedInAnHour(
        uint96 balance,
        uint256 room,
        uint256 everyBlock,
        uint256 twoCalls
    ) internal {
        open(balance);
        assertEq(slow(DEPOSITED + 12, "unsent", type(uint96).max), 0);
        assertEq(slow(DAY_ONE, "newer", 5_000), 0);
        assertQueue(LARGE, SLOW, [uint256(balance) + 5_000, 0, room, DAY_ONE]);
        uint256 found = vm.snapshotState();

        assertEq(slow(DAY_ONE + 3_600, "newer", 5_000), 0);
        assertEq(vault.queue(LARGE, SLOW).passed, twoCalls, "two calls");

        vm.revertToState(found);
        for (uint48 block_ = 1; block_ <= 300; ++block_) {
            assertEq(slow(DAY_ONE + 12 * block_, "newer", 5_000), 0);
        }
        assertEq(vault.queue(LARGE, SLOW).passed, everyBlock, "a call in every block");
    }

    /// Sends Bob's debt 43,200 seconds after `DAY_ONE`.
    /// @return places The storage places of the vault that the call left with another
    ///         value, in rising order.
    /// @return values Their values after the call.
    function changedBySendingBob(address to, PayoutTurnHarness.Outcome expected)
        internal
        returns (bytes32[] memory places, bytes32[] memory values)
    {
        uint256 beforeTheCall = vm.snapshotState();
        vm.record();
        sendBob(to, expected);
        (, bytes32[] memory writes) = vm.accesses(address(vault));
        bytes32[] memory after_ = load(writes);

        vm.revertToState(beforeTheCall);
        bytes32[] memory before = load(writes);
        sendBob(to, expected);

        // Each place once, the lowest first.
        places = new bytes32[](writes.length);
        values = new bytes32[](writes.length);
        uint256 count = 0;
        for (uint256 i = 0; i < writes.length; ++i) {
            if (before[i] == after_[i]) continue;
            uint256 at = 0;
            while (at < count && uint256(places[at]) < uint256(writes[i])) ++at;
            if (at < count && places[at] == writes[i]) continue;
            for (uint256 j = count; j > at; --j) {
                places[j] = places[j - 1];
                values[j] = values[j - 1];
            }
            places[at] = writes[i];
            values[at] = after_[i];
            ++count;
        }
        assembly {
            mstore(places, count)
            mstore(values, count)
        }
    }

    function sendBob(address to, PayoutTurnHarness.Outcome expected) internal {
        (PayoutTurnHarness.Outcome outcome,) =
            vault.send(DAY_ONE + 43_200, "bob", SLOW, 10_000, to, false);
        assertEq(uint256(outcome), uint256(expected), "outcome");
    }

    // ------------------------------------------------------------------ helpers

    function slow(uint48 time, bytes32 debt, uint96 whole) internal returns (uint96) {
        return sent(time, debt, SLOW, whole);
    }

    function forced(uint48 time, bytes32 debt, uint96 whole) internal returns (uint96) {
        return sent(time, debt, FORCED, whole);
    }

    /// One payout call to a receiver who takes the money and is not listed.
    /// @return part What it paid.
    function sent(uint48 time, bytes32 debt, DailyLimits.Side side, uint96 whole)
        internal
        returns (uint96 part)
    {
        uint256 before = receiver.balance;
        PayoutTurnHarness.Outcome outcome;
        (outcome, part) = vault.send(time, debt, side, whole, receiver, false);
        assertEq(
            uint256(outcome),
            uint256(part == 0 ? PayoutTurnHarness.Outcome.NoRoom : PayoutTurnHarness.Outcome.Paid),
            "outcome"
        );
        assertEq(receiver.balance - before, part, "money sent");
    }

    /// One payout call to a receiver whom the list contract calls listed.
    function refused(uint48 time, bytes32 debt, DailyLimits.Side side, uint96 whole) internal {
        (PayoutTurnHarness.Outcome outcome, uint96 part) =
            vault.send(time, debt, side, whole, receiver, true);
        assertEq(uint256(outcome), uint256(PayoutTurnHarness.Outcome.Refused), "outcome");
        assertEq(part, 0, "paid to a listed receiver");
    }

    /// One payout call that finds room, to a receiver who refuses the money.
    function fails(uint48 time, bytes32 debt, DailyLimits.Side side, uint96 whole) internal {
        uint256 before = address(vault).balance;
        (PayoutTurnHarness.Outcome outcome, uint96 part) =
            vault.send(time, debt, side, whole, address(refuser), false);
        assertEq(uint256(outcome), uint256(PayoutTurnHarness.Outcome.Failed), "outcome");
        assertEq(part, 0, "paid to a receiver who refuses");
        assertEq(address(vault).balance, before, "money of the vault");
    }

    function key(string memory name, uint256 number) internal pure returns (bytes32) {
        return keccak256(abi.encode(name, number));
    }

    /// `expected` is shown, passed, open and since.
    function assertQueue(DailyLimits.Pool pool, DailyLimits.Side side, uint256[4] memory expected)
        internal
        view
    {
        PayoutTurn.Queue memory found = vault.queue(pool, side);
        assertEq(found.shown, expected[0], "shown");
        assertEq(found.passed, expected[1], "passed");
        assertEq(found.open, expected[2], "open");
        assertEq(found.since, expected[3], "since");
    }

    function assertQueuePassed(
        DailyLimits.Pool pool,
        DailyLimits.Side side,
        uint256 shown,
        uint256 passed
    ) internal view {
        PayoutTurn.Queue memory found = vault.queue(pool, side);
        assertEq(found.shown, shown, "shown");
        assertEq(found.passed, passed, "passed");
    }

    function assertPlace(bytes32 debt, uint256 pos, uint256 amount) internal view {
        PayoutTurn.Place memory found = vault.place(debt);
        assertEq(found.pos, pos, "pos");
        assertEq(found.amount, amount, "amount");
    }

    function assertRoom(uint48 time, uint96[7] memory expected) internal view {
        uint96[7] memory found = vault.roomLeft(time);
        assertEq(found[0], expected[0], "B");
        assertEq(found[1], expected[1], "Quick's limit");
        assertEq(found[2], expected[2], "Quick, left now");
        assertEq(found[3], expected[3], "Slow, small pool");
        assertEq(found[4], expected[4], "Slow, large pool");
        assertEq(found[5], expected[5], "forced, small pool");
        assertEq(found[6], expected[6], "forced, large pool");
    }

    /// `small` and `large` are what Slow and forced were paid from that pool.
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

    /// The three amounts of the view "Paid in the last 24 hours".
    function assertThreeAmountsPaid(uint48 time, uint256 quick, uint256 slow_, uint256 forced_)
        internal
        view
    {
        DailyLimits.Paid memory found = vault.paid(time);
        assertEq(found.quick, quick, "Quick");
        assertEq(found.pools[0][0] + found.pools[1][0], slow_, "Slow with late Quick");
        assertEq(found.pools[0][1] + found.pools[1][1], forced_, "forced");
    }

    function load(bytes32[] memory places) internal view returns (bytes32[] memory values) {
        values = new bytes32[](places.length);
        for (uint256 i = 0; i < places.length; ++i) {
            values[i] = vm.load(address(vault), places[i]);
        }
    }
}
