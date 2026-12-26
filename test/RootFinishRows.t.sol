// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {RootFinishScene} from "./utils/RootFinishScene.sol";

/// What the rows of ADR-116 share. Hours count from one common start, as there: `hour(84)`
/// is the time of the ADR's hour 84. Root 0 finished long before.
abstract contract RootFinishRows is RootFinishScene {
    /// A root that lands now and gets its 3 confirmations in the same block.
    function landConfirmed() internal returns (uint256 height) {
        height = land();
        confirmThrice(height);
    }

    /// Root 5 lands at hour 0 without 3 confirmations, so it finishes at hour 144. Root 6
    /// is its child, lands at the hour named and is confirmed.
    function rootFiveAndRootSix(uint256 landingOfSix) internal returns (uint256 five, uint256 six) {
        at(hour(0));
        five = land();
        at(hour(landingOfSix));
        six = landConfirmed();
    }

    /// Root 8 lands at hour 0. A hold runs from hour 10 to the hour named. Root 8 is
    /// rejected at hour 100, and its confirmed replacement lands at hour 110.
    function replacementOfRootEight(bool eightIsConfirmed, uint256 endOfFirstHold)
        internal
        returns (uint256 replacement)
    {
        at(hour(0));
        uint256 eight = eightIsConfirmed ? landConfirmed() : land();
        at(hour(10));
        hold(hour(endOfFirstHold));
        at(hour(100));
        assertTrue(voidRoot(eight));
        at(hour(110));
        replacement = landConfirmed();
    }

    /// The own end is that of the second model: the steps do not give it. The finishing
    /// time is that of the stand-in, which `compare` has found equal to the model's.
    function assertEnds(uint256 height, uint256 ownEnd, uint256 finishingTime) internal view {
        (uint256[] memory ownEnds,) = byRule();
        assertEq(ownEnds[height], ownEnd, "own end by the rule");
        assertEq(finishes(height), finishingTime, "finishing time");
    }

    function assertRecorded(uint256 height, uint256 finishingTime) internal view {
        assertGe(chain.finished(), height, "not recorded");
        assertEq(chain.finishedAt(height), finishingTime, "stored finishing time");
    }
}

/// "Worked examples" of ADR-116: every row of its three tables that gives a time, and the
/// points under "More checks" that give an hour. The expected hours are the ADR's.
contract RootFinishExamplesTest is RootFinishRows {
    // ---- Every test row of the three comments on SIE-256

    // Also the first row of "Same-second cases".
    function test_14_08_the_third_confirmation_exactly_48_hours_after_landing_gives_hour_72()
        public
    {
        at(hour(0));
        uint256 root = land();
        confirm(root);
        confirm(root);
        at(hour(48));
        confirm(root);

        assertEnds(root, hour(72), hour(72));
    }

    function test_14_08_the_third_confirmation_one_second_later_gives_hour_144() public {
        at(hour(0));
        uint256 root = land();
        confirm(root);
        confirm(root);
        at(hour(48) + 1);
        confirm(root);

        assertEnds(root, hour(144), hour(144));
    }

    function test_14_08_recording_works_in_the_block_whose_time_is_the_finishing_time() public {
        at(hour(0));
        uint256 root = landConfirmed();
        assertEnds(root, hour(72), hour(72));

        at(hour(72));
        record();

        assertRecorded(root, hour(72));
    }

    function test_14_08_a_rejection_is_too_late_in_the_block_whose_time_is_the_finishing_time()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72));
        assertFalse(voidRoot(root));

        assertEq(chain.tip(), root);
        assertRecorded(root, hour(72));
    }

    function test_14_08_at_the_own_end_of_a_root_whose_parent_waits_nothing_is_recorded_and_a_rejection_works()
        public
    {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);
        assertEnds(six, hour(96), hour(144));

        at(hour(96));
        record();
        assertEq(chain.finished(), 0);
        assertTrue(voidRoot(six));

        assertEq(chain.tip(), five);
    }

    function test_14_24_root_6_is_rejected_at_hour_97_and_root_5_stays() public {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);
        assertEnds(five, hour(144), hour(144));
        assertEnds(six, hour(96), hour(144));

        at(hour(97));
        assertTrue(voidRoot(six));

        assertEq(chain.tip(), five);
        assertEnds(five, hour(144), hour(144));
    }

    function test_14_24_at_hour_144_both_roots_are_recorded_first_and_the_rejection_of_root_6_is_too_late()
        public
    {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);

        at(hour(144));
        assertFalse(voidRoot(six));

        assertEq(chain.tip(), six);
        assertRecorded(five, hour(144));
        assertRecorded(six, hour(144));
    }

    function test_14_24_a_confirmed_root_with_a_hold_from_hour_10_to_22_finishes_at_hour_84()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(10));
        hold(hour(22));

        assertEnds(root, hour(84), hour(84));
    }

    function test_14_24_a_confirmed_root_with_a_hold_from_hour_71_to_83_finishes_at_hour_84()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(71));
        hold(hour(83));

        assertEnds(root, hour(84), hour(84));
    }

    function test_14_24_a_confirmed_root_that_lands_6_hours_into_a_hold_of_12_finishes_at_hour_84()
        public
    {
        at(hour(0));
        hold(hour(12));
        at(hour(6));
        uint256 root = landConfirmed();

        assertEnds(root, hour(84), hour(84));
    }

    function test_14_24_an_unconfirmed_root_with_a_hold_from_hour_10_to_82_finishes_at_hour_144()
        public
    {
        at(hour(0));
        uint256 root = land();
        at(hour(10));
        hold(hour(82));

        assertEnds(root, hour(144), hour(144));
    }

    function test_14_24_the_48_hours_go_on_during_a_hold_from_hour_40_to_52() public {
        at(hour(0));
        uint256 root = land();
        confirm(root);
        confirm(root);
        at(hour(40));
        hold(hour(52));
        at(hour(50));
        confirm(root);

        assertEnds(root, hour(144), hour(144));
    }

    function test_14_42_recorded_at_hour_144_during_a_hold_from_hour_130_to_202_both_roots_finish_at_hour_144()
        public
    {
        assertBothRecordedWithHour144(144);
    }

    function test_14_42_recorded_at_hour_190_during_that_hold_both_roots_finish_at_hour_144()
        public
    {
        assertBothRecordedWithHour144(190);
    }

    function test_14_42_recorded_after_that_hold_both_roots_finish_at_hour_144() public {
        assertBothRecordedWithHour144(202);
    }

    function test_14_42_the_replacement_of_a_confirmed_root_that_used_72_hours_finishes_72_hours_after_its_landing()
        public
    {
        at(hour(0));
        uint256 eight = landConfirmed();
        at(hour(10));
        hold(hour(82));
        assertEnds(eight, hour(144), hour(144));
        at(hour(100));
        assertTrue(voidRoot(eight));
        at(hour(110));
        uint256 replacement = landConfirmed();
        at(hour(120));
        hold(hour(132));

        assertEnds(replacement, hour(182), hour(182));
    }

    function test_14_42_an_unconfirmed_root_has_used_the_72_hours_that_did_not_move_it() public {
        uint256 replacement = replacementOfRootEight(false, 82);
        at(hour(120));
        hold(hour(132));

        assertEnds(replacement, hour(182), hour(182));
    }

    function test_14_42_a_room_of_12_hours_runs_out_in_the_middle_of_a_hold_of_24() public {
        uint256 replacement = replacementOfRootEight(true, 70);
        at(hour(120));
        hold(hour(144));

        assertEnds(replacement, hour(194), hour(194));
    }

    // ---- The rows of SIE-335, "Rules 7 to 10", that give a finishing time

    function test_335_3_confirmations_at_hour_47_give_hour_72() public {
        at(hour(0));
        uint256 root = land();
        at(hour(47));
        confirmThrice(root);

        assertEnds(root, hour(72), hour(72));
    }

    function test_335_the_third_confirmation_at_hour_49_gives_hour_144() public {
        at(hour(0));
        uint256 root = land();
        at(hour(47));
        confirm(root);
        confirm(root);
        at(hour(49));
        confirm(root);

        assertEnds(root, hour(144), hour(144));
    }

    function test_335_a_late_confirmation_the_votes_and_the_longest_holds_together_give_hour_144()
        public
    {
        at(hour(0));
        uint256 root = land();
        confirm(root);
        confirm(root);
        at(hour(49));
        confirm(root);
        at(hour(50));
        assertTrue(votes(root));
        at(hour(60));
        hold(hour(72));
        at(hour(70));
        hold(hour(132));

        assertEnds(root, hour(144), hour(144));
    }

    function test_335_a_child_whose_own_wait_ends_before_its_parents_finishes_with_its_parent()
        public
    {
        (, uint256 six) = rootFiveAndRootSix(24);

        at(hour(96));
        record();

        assertEq(chain.finished(), 0);
        assertEnds(six, hour(96), hour(144));
    }

    function test_335_root_5_finishes_on_day_6_and_root_6_whose_own_wait_ends_on_day_4_with_it()
        public
    {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);

        at(hour(144));
        record();

        assertRecorded(five, hour(144));
        assertRecorded(six, hour(144));
    }

    function test_335_a_hold_on_day_4_records_a_root_whose_wait_ended_on_day_3_with_hour_72()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(96));
        hold(hour(108));

        assertRecorded(root, hour(72));
    }

    function test_335_a_rejected_root_has_the_finishing_time_0_for_ever() public {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(10));
        assertTrue(voidRoot(root));

        at(hour(1000));
        record();

        assertEq(chain.finished(), 0);
        assertEq(chain.finishedAt(root), 0);
    }

    // ---- The cases of the brief

    function test_case_1_a_hold_from_hour_135_to_147_does_not_move_a_root_whose_own_wait_is_over()
        public
    {
        (, uint256 six) = rootFiveAndRootSix(60);
        at(hour(135));
        hold(hour(147));

        assertEnds(six, hour(132), hour(144));
    }

    function test_case_1_a_hold_from_hour_131_to_143_moves_the_own_end_to_hour_144() public {
        (, uint256 six) = rootFiveAndRootSix(60);
        at(hour(131));
        hold(hour(143));

        assertEnds(six, hour(144), hour(144));
    }

    function test_case_2_the_votes_at_hour_140_count_after_the_own_wait_is_over() public {
        (, uint256 six) = rootFiveAndRootSix(60);
        at(hour(140));
        assertTrue(votes(six));

        assertEnds(six, hour(156), hour(156));
    }

    function test_case_3_after_the_votes_every_held_second_since_the_landing_counts() public {
        (, uint256 six) = rootFiveAndRootSix(24);
        at(hour(97));
        hold(hour(169));
        at(hour(110));
        assertEnds(six, hour(96), hour(144));

        assertTrue(votes(six));

        assertEnds(six, hour(168), hour(168));
    }

    function test_case_4_three_holds_of_12_hours_while_root_5_waits_leave_root_6_at_hour_144()
        public
    {
        (, uint256 six) = rootFiveAndRootSix(24);
        at(hour(97));
        hold(hour(109));
        at(hour(110));
        hold(hour(122));
        at(hour(123));
        hold(hour(135));

        assertEnds(six, hour(96), hour(144));
    }

    function test_case_4_with_votes_the_older_hold_counts_as_well() public {
        (, uint256 six) = rootFiveAndRootSix(24);
        at(hour(97));
        hold(hour(109));
        at(hour(112));
        hold(hour(124));
        at(hour(115));
        assertTrue(votes(six));

        assertEnds(six, hour(144), hour(144));
    }

    function test_case_5_an_end_that_moves_after_the_landing_leaves_out_66_hours() public {
        at(hour(0));
        hold(hour(12));
        at(hour(6));
        uint256 root = landConfirmed();
        at(hour(10));
        hold(hour(72));

        assertEnds(root, hour(144), hour(144));
    }

    function test_case_6_a_replacement_that_lands_in_the_hold_leaves_out_the_32_hours_to_its_end()
        public
    {
        at(hour(0));
        uint256 eight = landConfirmed();
        at(hour(10));
        hold(hour(82));
        at(hour(40));
        assertTrue(voidRoot(eight));
        at(hour(50));
        uint256 replacement = landConfirmed();

        assertEnds(replacement, hour(154), hour(154));
    }

    // ---- More checks

    function test_votes_at_hour_20_and_the_third_confirmation_at_hour_40_give_hour_96() public {
        at(hour(0));
        uint256 root = land();
        confirm(root);
        confirm(root);
        at(hour(20));
        assertTrue(votes(root));
        at(hour(40));
        confirm(root);

        assertEnds(root, hour(96), hour(96));
    }

    function test_the_votes_on_a_root_without_3_confirmations_are_marked_and_leave_it_at_hour_144()
        public
    {
        at(hour(0));
        uint256 root = land();
        at(hour(20));
        assertTrue(votes(root));

        assertEnds(root, hour(144), hour(144));
        // Marked: they count once.
        assertFalse(votes(root));
    }

    /// Root 5 unconfirmed at hour 0, root 6 confirmed at hour 24, a hold from hour 130 to
    /// 202, and nothing called until the hour named.
    function assertBothRecordedWithHour144(uint256 hourOfTheCall) internal {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);
        at(hour(130));
        hold(hour(202));

        at(hour(hourOfTheCall));
        record();

        assertRecorded(five, hour(144));
        assertRecorded(six, hour(144));
    }
}

/// "Same-second cases" of ADR-116: every row that touches a finishing time, at the exact
/// second and one second beside it where the row names one. The first row, the third
/// confirmation at 48 hours, is the first two tests of `RootFinishExamplesTest`.
///
/// The stand-in refuses nothing by itself. Where a row says that a call is refused, the
/// test checks what the library decides for it: whether the root is finished in that block.
contract RootFinishSameSecondTest is RootFinishRows {
    // ---- New hold, at the finishing time of R

    function test_a_hold_in_the_block_of_a_finishing_time_records_the_root_first() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72));
        hold(hour(84));

        assertRecorded(root, hour(72));
    }

    function test_a_hold_one_second_before_a_finishing_time_counts() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72) - 1);
        hold(hour(84) - 1);

        assertEq(chain.finished(), 0);
        // One second of the wait is left when the hold of 12 hours is over.
        assertEnds(root, hour(84), hour(84));
    }

    // ---- New hold, at the own end of R while P waits

    function test_a_hold_in_the_block_of_an_own_end_leaves_the_root_to_finish_with_its_parent()
        public
    {
        (, uint256 six) = rootFiveAndRootSix(70);

        at(hour(142));
        hold(hour(154));

        assertEnds(six, hour(142), hour(144));
    }

    function test_a_hold_one_second_before_an_own_end_moves_it_behind_the_hold() public {
        (, uint256 six) = rootFiveAndRootSix(70);

        at(hour(142) - 1);
        hold(hour(154) - 1);

        assertEnds(six, hour(154), hour(154));
    }

    // ---- Extension, at the end of the hold it names. What the library decides is in
    //      RootFinishTest: a new stretch in that second, the old one a second earlier.

    function test_a_hold_in_the_second_in_which_a_hold_ends_holds_no_second_twice_and_misses_none()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(10));
        hold(hour(22));

        at(hour(22));
        hold(hour(34));

        assertEnds(root, hour(96), hour(96));
    }

    function test_an_extension_one_second_before_the_end_of_its_hold_holds_up_to_the_new_end()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(10));
        hold(hour(22));

        at(hour(22) - 1);
        hold(hour(34));

        assertEnds(root, hour(96), hour(96));
    }

    // ---- Extension, or a second hold, while a hold runs, at the finishing time of R

    function test_an_extension_in_the_block_of_a_finishing_time_records_the_root_first() public {
        at(hour(0));
        uint256 root = land();
        at(hour(140));
        hold(hour(152));

        // Its 6 days run out during the hold.
        at(hour(144));
        hold(hour(160));

        assertRecorded(root, hour(144));
    }

    // ---- The three votes

    function test_the_votes_in_the_block_of_a_finishing_time_are_too_late() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72));
        assertFalse(votes(root));

        assertRecorded(root, hour(72));
    }

    function test_the_votes_one_second_before_a_finishing_time_count() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72) - 1);
        assertTrue(votes(root));

        assertEq(chain.finished(), 0);
        assertEnds(root, hour(96), hour(96));
    }

    function test_the_votes_in_the_block_of_an_own_end_count_while_the_parent_waits() public {
        (, uint256 six) = rootFiveAndRootSix(60);

        at(hour(132));
        assertTrue(votes(six));

        assertEnds(six, hour(156), hour(156));
    }

    // ---- Rejection or void

    function test_a_rejection_in_the_block_of_a_finishing_time_is_too_late() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72));
        assertFalse(voidRoot(root));

        assertEq(chain.tip(), root);
        assertRecorded(root, hour(72));
    }

    function test_a_rejection_one_second_before_a_finishing_time_voids_the_root_and_all_later_ones()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(10));
        land();

        at(hour(72) - 1);
        assertTrue(voidRoot(root));

        assertEq(chain.finished(), 0);
        assertEq(chain.tip(), 0);
    }

    function test_a_rejection_in_the_block_of_an_own_end_works_while_the_parent_waits() public {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);

        at(hour(96));
        assertTrue(voidRoot(six));

        assertEq(chain.tip(), five);
    }

    function test_a_rejection_of_a_child_in_the_block_of_its_parents_finishing_time_leaves_the_parent_recorded()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(24));
        uint256 child = landConfirmed();

        at(hour(72));
        assertTrue(voidRoot(child));

        assertEq(chain.tip(), root);
        assertRecorded(root, hour(72));
    }

    function test_a_rejection_of_a_child_that_finishes_in_the_same_second_as_its_parent_is_too_late()
        public
    {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);

        at(hour(144));
        assertFalse(voidRoot(six));

        assertRecorded(five, hour(144));
        assertRecorded(six, hour(144));
    }

    function test_the_backup_switch_in_the_block_of_a_finishing_time_voids_only_the_roots_that_still_wait()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();
        at(hour(24));
        landConfirmed();
        at(hour(30));
        land();

        at(hour(72));
        voidWaiting();

        assertEq(chain.tip(), root);
        assertRecorded(root, hour(72));
    }

    function test_a_void_during_a_hold_books_the_held_seconds_before_its_block_and_leaves_that_second_to_the_replacement()
        public
    {
        at(hour(0));
        uint256 eight = landConfirmed();
        at(hour(10));
        hold(hour(82));

        at(hour(40));
        assertTrue(voidRoot(eight));
        uint256 replacement = landConfirmed();

        // 30 hours.
        assertEq(chain.used(0), 108_000);
        // A room of 42 hours, and 42 hours from its landing to the end of the hold.
        assertEnds(replacement, hour(154), hour(154));
    }

    // ---- landRoot

    function test_a_root_that_lands_in_the_second_in_which_a_hold_ends_leaves_nothing_out() public {
        at(hour(0));
        hold(hour(12));

        at(hour(12));
        uint256 root = landConfirmed();

        assertEnds(root, hour(84), hour(84));
    }

    function test_a_root_that_lands_one_second_before_a_hold_ends_leaves_out_one_second() public {
        at(hour(0));
        hold(hour(12));

        at(hour(12) - 1);
        uint256 root = landConfirmed();

        assertEnds(root, hour(12) - 1 + 259_200 + 1, hour(12) - 1 + 259_200 + 1);
    }

    function test_the_whole_hold_counts_for_a_root_that_lands_in_its_block_before_it() public {
        at(hour(5));
        uint256 root = landConfirmed();
        hold(hour(17));

        assertEnds(root, hour(89), hour(89));
    }

    function test_the_whole_hold_counts_for_a_root_that_lands_in_its_block_after_it() public {
        at(hour(5));
        hold(hour(17));
        uint256 root = landConfirmed();

        assertEnds(root, hour(89), hour(89));
    }

    // That a 17th waiting root is refused is not the library's and not tested here.
    function test_a_landing_in_the_block_of_the_oldest_finishing_time_finds_15_of_16_roots_waiting()
        public
    {
        sixteenRootsWait();

        at(hour(72));
        land();

        assertEq(chain.finished(), 1);
        assertEq(chain.tip() - chain.finished(), 16);
    }

    function test_one_second_before_the_oldest_finishing_time_all_16_roots_still_wait() public {
        sixteenRootsWait();

        at(hour(72) - 1);
        record();

        assertEq(chain.finished(), 0);
        assertEq(chain.tip() - chain.finished(), 16);
    }

    // ---- finishRoot

    function test_recording_in_the_block_of_a_finishing_time_stores_that_time() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72));
        record();

        assertRecorded(root, hour(72));
    }

    function test_recording_one_second_before_a_finishing_time_records_nothing() public {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(72) - 1);
        record();

        assertEq(chain.finished(), 0);
        assertEq(chain.finishedAt(root), 0);
    }

    function test_recording_hours_later_stores_the_finishing_time_and_never_the_time_of_the_call()
        public
    {
        at(hour(0));
        uint256 root = landConfirmed();

        at(hour(190));
        record();

        assertRecorded(root, hour(72));
    }

    function test_recording_in_the_block_of_an_own_end_records_nothing_while_the_parent_waits()
        public
    {
        (uint256 five, uint256 six) = rootFiveAndRootSix(24);

        at(hour(96));
        record();

        assertEq(chain.finished(), 0);
        assertEq(chain.finishedAt(five), 0);
        assertEq(chain.finishedAt(six), 0);
    }

    // ---- A hold runs, and R's room was used up in the second before. The room is 12
    //      hours and the hold begins at hour 120, so it is used up at hour 132.

    function test_a_hold_that_ends_one_second_before_the_room_is_used_up_is_left_out_whole()
        public
    {
        uint256 replacement = replacementOfRootEight(true, 70);
        at(hour(120));
        hold(hour(132) - 1);

        assertEnds(replacement, hour(194) - 1, hour(194) - 1);
    }

    function test_a_hold_that_ends_when_the_room_is_used_up_is_left_out_whole() public {
        uint256 replacement = replacementOfRootEight(true, 70);
        at(hour(120));
        hold(hour(132));

        assertEnds(replacement, hour(194), hour(194));
    }

    function test_the_first_held_second_after_the_room_is_used_up_counts_for_the_wait_again()
        public
    {
        uint256 replacement = replacementOfRootEight(true, 70);
        at(hour(120));
        hold(hour(132) + 1);

        assertEnds(replacement, hour(194), hour(194));
    }

    /// A confirmed root at hour 0, which finishes at hour 72, and 15 more above it.
    function sixteenRootsWait() internal {
        at(hour(0));
        landConfirmed();
        for (uint256 count = 1; count < 16; ++count) {
            at(hour(count));
            land();
        }
    }
}
