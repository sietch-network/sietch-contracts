// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdError} from "forge-std/StdError.sol";

import {RootFinish} from "../src/lib/RootFinish.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract RootFinishHarness {
    function confirmationCounts(uint64 landedAt, uint64 time) external pure returns (bool) {
        return RootFinish.confirmationCounts(landedAt, time);
    }

    function waitEndWithoutHolds(uint64 landedAt, bool confirmed, bool votesCounted)
        external
        pure
        returns (uint64)
    {
        return RootFinish.waitEndWithoutHolds(landedAt, confirmed, votesCounted);
    }

    function held(RootFinish.Holds memory holds, uint64 time) external pure returns (uint64) {
        return RootFinish.held(holds, time);
    }

    function afterHold(RootFinish.Holds memory holds, uint64 time, uint64 end)
        external
        pure
        returns (RootFinish.Holds memory)
    {
        return RootFinish.afterHold(holds, time, end);
    }

    function usedAfterVoid(
        RootFinish.Holds memory holds,
        uint64 used,
        uint64 heldAtLanding,
        uint64 time
    ) external pure returns (uint64) {
        return RootFinish.usedAfterVoid(holds, used, heldAtLanding, time);
    }

    function finishingTime(
        RootFinish.Holds memory holds,
        uint64 landedAt,
        uint64 waitEnd,
        uint64 heldAtLanding,
        uint64 parentUsed,
        uint64 parentFinish
    ) external pure returns (uint64) {
        return RootFinish.finishingTime(
            holds, landedAt, waitEnd, heldAtLanding, parentUsed, parentFinish
        );
    }
}

/// Each function of the library by itself, with the numbers of ADR-116: 48 hours are
/// 172,800 seconds, 3 days and 72 hours 259,200, 4 days 345,600, 6 days 518,400.
contract RootFinishTest is Test {
    uint64 internal constant LANDED = 1_800_000_000;

    RootFinishHarness internal harness;

    function setUp() public {
        harness = new RootFinishHarness();
    }

    // ---- Point 2: whether a confirmation counts

    function test_a_confirmation_in_the_block_of_the_landing_counts() public view {
        assertTrue(harness.confirmationCounts(LANDED, LANDED));
    }

    function test_a_confirmation_exactly_48_hours_after_the_landing_counts() public view {
        assertTrue(harness.confirmationCounts(LANDED, LANDED + 172_800));
    }

    function test_a_confirmation_one_second_after_the_48_hours_does_not_count() public view {
        assertFalse(harness.confirmationCounts(LANDED, LANDED + 172_801));
    }

    // ---- Point 2: the end of the wait without holds

    function test_the_wait_without_holds_ends_6_days_after_a_landing_without_3_confirmations()
        public
        view
    {
        assertEq(harness.waitEndWithoutHolds(LANDED, false, false), LANDED + 518_400);
    }

    function test_the_votes_do_not_move_the_end_of_a_wait_without_3_confirmations() public view {
        assertEq(harness.waitEndWithoutHolds(LANDED, false, true), LANDED + 518_400);
    }

    function test_the_wait_without_holds_ends_3_days_after_a_landing_with_3_confirmations()
        public
        view
    {
        assertEq(harness.waitEndWithoutHolds(LANDED, true, false), LANDED + 259_200);
    }

    function test_the_wait_without_holds_ends_4_days_after_a_landing_with_3_confirmations_and_the_votes()
        public
        view
    {
        assertEq(harness.waitEndWithoutHolds(LANDED, true, true), LANDED + 345_600);
    }

    function test_a_landing_time_that_leaves_no_6_days_is_refused_and_does_not_wrap() public {
        vm.expectRevert(stdError.arithmeticError);
        harness.waitEndWithoutHolds(type(uint64).max - 518_399, false, false);
    }

    // ---- held(t)

    function test_no_second_is_held_before_the_first_hold() public view {
        assertEq(harness.held(holds(0, 0, 0), 0), 0);
        assertEq(harness.held(holds(0, 0, 0), LANDED), 0);
    }

    function test_the_held_seconds_at_the_start_of_the_newest_stretch_are_those_of_the_earlier_ones()
        public
        view
    {
        assertEq(harness.held(holds(1000, 1600, 50), 1000), 50);
    }

    function test_a_second_of_the_newest_stretch_is_held_once_it_has_passed() public view {
        assertEq(harness.held(holds(1000, 1600, 50), 1001), 51);
        assertEq(harness.held(holds(1000, 1600, 50), 1599), 649);
    }

    function test_the_second_in_which_a_hold_ends_is_not_held() public view {
        assertEq(harness.held(holds(1000, 1600, 50), 1600), 650);
        assertEq(harness.held(holds(1000, 1600, 50), 1601), 650);
        assertEq(harness.held(holds(1000, 1600, 50), LANDED), 650);
    }

    function test_the_held_seconds_before_a_time_before_the_newest_stretch_are_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.TimeBeforeHoldStart.selector, uint64(999), uint64(1000)
            )
        );
        harness.held(holds(1000, 1600, 50), 999);
    }

    // ---- Step 10: a hold or an extension

    function test_the_first_hold_begins_the_first_stretch() public view {
        assertHolds(harness.afterHold(holds(0, 0, 0), 1000, 1600), 1000, 1600, 0);
    }

    function test_a_hold_after_the_end_of_the_last_one_begins_a_new_stretch() public view {
        assertHolds(harness.afterHold(holds(1000, 1600, 50), 2000, 2500), 2000, 2500, 650);
    }

    // Same-second cases, "Extension, End of the hold it names": no second is held twice or
    // missed. That an extension is refused there and a new hold accepted is SIE-264.
    function test_a_hold_in_the_second_in_which_the_last_one_ends_begins_a_new_stretch()
        public
        view
    {
        RootFinish.Holds memory next = harness.afterHold(holds(1000, 1600, 50), 1600, 1700);

        assertHolds(next, 1600, 1700, 650);
        // 50 earlier, 600 from 1000 on, 100 from 1600 on.
        assertEq(harness.held(next, 1700), 750);
    }

    function test_an_extension_one_second_before_the_end_of_its_hold_moves_the_end_alone()
        public
        view
    {
        RootFinish.Holds memory next = harness.afterHold(holds(1000, 1600, 50), 1599, 1700);

        assertHolds(next, 1000, 1700, 50);
        assertEq(harness.held(next, 1700), 750);
    }

    function test_a_second_hold_in_the_block_in_which_a_hold_began_moves_the_end_alone()
        public
        view
    {
        assertHolds(harness.afterHold(holds(1000, 1600, 50), 1000, 1601), 1000, 1601, 50);
    }

    function test_a_hold_that_ends_in_its_own_block_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.HoldEndNotAfterItsBlock.selector, uint64(2000), uint64(2000)
            )
        );
        harness.afterHold(holds(1000, 1600, 50), 2000, 2000);
    }

    function test_a_hold_that_ends_before_its_own_block_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.HoldEndNotAfterItsBlock.selector, uint64(1999), uint64(2000)
            )
        );
        harness.afterHold(holds(1000, 1600, 50), 2000, 1999);
    }

    function test_a_hold_that_ends_one_second_after_its_own_block_is_not_refused() public view {
        assertHolds(harness.afterHold(holds(1000, 1600, 50), 2000, 2001), 2000, 2001, 650);
    }

    function test_an_extension_to_the_end_that_its_hold_has_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.HoldEndNotAfterRunningHold.selector, uint64(1600), uint64(1600)
            )
        );
        harness.afterHold(holds(1000, 1600, 50), 1200, 1600);
    }

    function test_an_extension_to_an_earlier_end_than_its_hold_has_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.HoldEndNotAfterRunningHold.selector, uint64(1201), uint64(1600)
            )
        );
        harness.afterHold(holds(1000, 1600, 50), 1200, 1201);
    }

    function test_a_hold_in_a_block_before_the_newest_stretch_began_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.TimeBeforeHoldStart.selector, uint64(999), uint64(1000)
            )
        );
        harness.afterHold(holds(1000, 1600, 50), 999, 5000);
    }

    // ---- Point 3 and step 10: what a parent's void children have used

    function test_a_void_child_has_used_the_held_seconds_from_its_landing_to_the_second_before_its_void()
        public
        view
    {
        // 350 seconds are held before 1300, 20 of them before the landing.
        assertEq(harness.usedAfterVoid(holds(1000, 1600, 50), 0, 20, 1300), 330);
    }

    function test_what_a_void_child_has_used_is_added_to_what_the_earlier_ones_used() public view {
        assertEq(harness.usedAfterVoid(holds(1000, 1600, 50), 5, 20, 1300), 335);
    }

    function test_the_void_children_of_a_parent_have_used_72_hours_at_most() public view {
        assertEq(harness.usedAfterVoid(holds(1000, 1600, 50), 258_869, 20, 1300), 259_199);
        assertEq(harness.usedAfterVoid(holds(1000, 1600, 50), 258_870, 20, 1300), 259_200);
        assertEq(harness.usedAfterVoid(holds(1000, 1600, 50), 258_871, 20, 1300), 259_200);
        assertEq(harness.usedAfterVoid(holds(1000, 1600, 50), 259_200, 20, 1300), 259_200);
    }

    function test_a_void_in_a_block_before_the_newest_stretch_began_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                RootFinish.TimeBeforeHoldStart.selector, uint64(999), uint64(1000)
            )
        );
        harness.usedAfterVoid(holds(1000, 1600, 50), 0, 20, 999);
    }

    function test_more_held_seconds_at_a_landing_than_at_the_void_are_refused_and_do_not_wrap()
        public
    {
        vm.expectRevert(stdError.arithmeticError);
        harness.usedAfterVoid(holds(1000, 1600, 50), 0, 351, 1300);
    }

    // ---- Step 9, where no hold has a part. The rest of it is in RootFinishRows.t.sol.

    function test_without_a_hold_a_root_finishes_at_the_end_of_its_wait() public view {
        assertEq(
            harness.finishingTime(holds(0, 0, 0), LANDED, LANDED + 259_200, 0, 0, LANDED - 1),
            LANDED + 259_200
        );
    }

    function test_a_root_never_finishes_before_its_parent() public view {
        assertEq(
            harness.finishingTime(holds(0, 0, 0), LANDED, LANDED + 259_200, 0, 0, LANDED + 259_201),
            LANDED + 259_201
        );
    }

    function test_an_end_of_the_wait_before_the_landing_is_refused_and_does_not_wrap() public {
        vm.expectRevert(stdError.arithmeticError);
        harness.finishingTime(holds(0, 0, 0), LANDED, LANDED - 1, 0, 0, 1);
    }

    function test_more_than_72_hours_used_by_void_children_are_refused_and_do_not_wrap() public {
        vm.expectRevert(stdError.arithmeticError);
        harness.finishingTime(holds(0, 0, 0), LANDED, LANDED + 259_200, 0, 259_201, 1);
    }

    function holds(uint64 holdStart, uint64 holdEnd, uint64 heldBefore)
        internal
        pure
        returns (RootFinish.Holds memory)
    {
        return RootFinish.Holds({holdStart: holdStart, holdEnd: holdEnd, heldBefore: heldBefore});
    }

    function assertHolds(
        RootFinish.Holds memory got,
        uint64 holdStart,
        uint64 holdEnd,
        uint64 heldBefore
    ) internal pure {
        assertEq(got.holdStart, holdStart, "holdStart");
        assertEq(got.holdEnd, holdEnd, "holdEnd");
        assertEq(got.heldBefore, heldBefore, "heldBefore");
    }
}
