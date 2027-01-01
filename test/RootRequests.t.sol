// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {RootMessage} from "../src/lib/RootMessage.sol";
import {RootRequests} from "../src/lib/RootRequests.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract RootRequestsHarness {
    function check(
        RootMessage.Fields memory message,
        uint64 parentNormalAnswered,
        uint64 parentPlaceAnswered,
        RootRequests.Requests memory requests
    ) external pure {
        RootRequests.check(message, parentNormalAnswered, parentPlaceAnswered, requests);
    }
}

/// A message with what it is checked against.
struct Scene {
    RootMessage.Fields message;
    uint64 parentNormal;
    uint64 parentPlace;
    RootRequests.Requests requests;
}

/// Points 1 to 9 and the table "Examples" of ADR-121. E is the named block and T its time.
/// 24 hours are 86,400 seconds.
contract RootRequestsTest is Test {
    uint64 internal constant E = 24_000_000;
    uint64 internal constant T = 1_800_000_000;
    uint64 internal constant MAX = type(uint64).max;

    RootRequestsHarness internal harness;

    function setUp() public {
        harness = new RootRequestsHarness();
    }

    // ---- The table "Examples", a row or two to a test

    function test_6000_old_requests_and_a_place_of_block_e_minus_1_with_5000_answers() public view {
        Scene memory s = example(5_000, 0);
        oneDuePlaceAnd6000OldRequests(s);
        assertLands(s);
    }

    function test_6000_old_requests_and_a_place_of_block_e_minus_1_with_4999_answers() public {
        Scene memory s = example(4_999, 0);
        oneDuePlaceAnd6000OldRequests(s);
        assertRefused(s, duePlaceLeftOut(E - 1));
    }

    function test_the_same_in_a_last_root_with_5000_answers() public view {
        Scene memory s = example(5_000, 0);
        s.message.kind = 4;
        oneDuePlaceAnd6000OldRequests(s);
        assertLands(s);
    }

    function test_the_same_in_a_last_root_with_4999_answers() public {
        Scene memory s = example(4_999, 0);
        s.message.kind = 4;
        oneDuePlaceAnd6000OldRequests(s);
        assertRefused(s, duePlaceLeftOut(E - 1));
    }

    function test_the_same_on_a_parent_with_the_counts_7000_and_40() public view {
        Scene memory s = example(12_000, 40);
        s.parentNormal = 7_000;
        s.parentPlace = 40;
        s.requests.lastNumberGivenOut = 13_000;
        s.requests.lastPlaceGivenOut = 41;
        s.requests.nextTime = T - 86_401;
        s.requests.nextPlaceBlock = E - 1;
        assertLands(s);
    }

    function test_6000_places_with_4999_answered_are_refused_by_point_7() public {
        assertRefused(placesOf6000(4_999), duePlaceLeftOut(E - 1));
    }

    function test_6000_places_with_5000_answered_land() public view {
        assertLands(placesOf6000(5_000));
    }

    function test_6000_places_with_5001_answered_are_refused_by_point_4() public {
        assertRefused(placesOf6000(5_001), tooManyReopened(5_001, 5_000));
    }

    function test_6000_old_requests_with_4999_answered_are_refused_by_point_8() public {
        assertRefused(requestsOf6000(4_999), oldRequestLeftOut(T - 86_401));
    }

    function test_6000_old_requests_with_5000_answered_land() public view {
        assertLands(requestsOf6000(5_000));
    }

    function test_6000_old_requests_with_5001_answered_are_refused_by_point_4() public {
        assertRefused(requestsOf6000(5_001), tooManyNormal(5_001));
    }

    function test_3_places_and_4997_requests_answered_land() public view {
        assertLands(fivePlacesAndOldRequests(4_997, 3));
    }

    function test_2_places_and_4997_requests_answered_are_refused_by_point_7() public {
        assertRefused(fivePlacesAndOldRequests(4_997, 2), duePlaceLeftOut(E - 1));
    }

    function test_3_places_and_4998_requests_answered_are_refused_by_point_4() public {
        assertRefused(fivePlacesAndOldRequests(4_998, 3), tooManyReopened(3, 2));
    }

    function test_a_request_left_out_86400_seconds_old_lands() public view {
        Scene memory s = tenAnswered();
        s.requests.lastNumberGivenOut = 11;
        s.requests.nextTime = T - 86_400;
        assertLands(s);
    }

    function test_a_request_left_out_86401_seconds_old_is_refused() public {
        Scene memory s = tenAnswered();
        s.requests.lastNumberGivenOut = 11;
        s.requests.nextTime = T - 86_401;
        assertRefused(s, oldRequestLeftOut(T - 86_401));
    }

    function test_a_place_of_block_e_left_out_is_refused() public {
        Scene memory s = tenAnswered();
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextPlaceBlock = E;
        assertRefused(s, duePlaceLeftOut(E));
    }

    function test_a_place_of_block_e_plus_1_left_out_lands() public view {
        Scene memory s = tenAnswered();
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextPlaceBlock = E + 1;
        assertLands(s);
    }

    function test_a_place_of_block_e_answered_lands() public view {
        Scene memory s = example(10, 1);
        s.requests.lastNumberGivenOut = 10;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.answeredPlaceBlock = E;
        assertLands(s);
    }

    function test_a_place_of_block_e_plus_1_answered_is_refused() public {
        Scene memory s = example(10, 1);
        s.requests.lastNumberGivenOut = 10;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.answeredPlaceBlock = E + 1;
        assertRefused(s, placeAfterBlock(E + 1));
    }

    function test_a_request_of_block_e_answered_lands() public view {
        Scene memory s = example(11, 0);
        s.requests.lastNumberGivenOut = 11;
        s.requests.answeredBlock = E;
        assertLands(s);
    }

    function test_a_request_of_block_e_plus_1_answered_is_refused() public {
        Scene memory s = example(11, 0);
        s.requests.lastNumberGivenOut = 11;
        s.requests.answeredBlock = E + 1;
        assertRefused(s, requestAfterBlock(E + 1));
    }

    function test_a_request_of_block_e_left_out_lands() public view {
        Scene memory s = tenAnswered();
        s.requests.lastNumberGivenOut = 11;
        s.requests.nextTime = T;
        assertLands(s);
    }

    function test_10_old_and_5_young_requests_with_10_answered_land() public view {
        Scene memory s = example(10, 0);
        s.requests.lastNumberGivenOut = 15;
        assertLands(s);
    }

    function test_10_old_and_5_young_requests_with_12_answered_in_order_land() public view {
        Scene memory s = example(12, 0);
        s.requests.lastNumberGivenOut = 15;
        assertLands(s);
    }

    function test_10_old_and_5_young_requests_with_9_answered_are_refused() public {
        Scene memory s = example(9, 0);
        s.requests.lastNumberGivenOut = 15;
        s.requests.nextTime = T - 86_401;
        assertRefused(s, oldRequestLeftOut(T - 86_401));
    }

    function test_a_request_filed_after_e_and_answered_too_is_refused() public {
        Scene memory s = example(16, 0);
        s.requests.lastNumberGivenOut = 16;
        s.requests.answeredBlock = E + 1;
        assertRefused(s, requestAfterBlock(E + 1));
    }

    function test_a_request_reopened_one_hour_before_e_and_not_answered_is_refused() public {
        Scene memory s = tenAnswered();
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextPlaceBlock = E - 300;
        assertRefused(s, duePlaceLeftOut(E - 300));
    }

    function test_a_request_reopened_between_signing_and_landing_may_be_left_out() public view {
        Scene memory s = tenAnswered();
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextPlaceBlock = E + 100;
        assertLands(s);
    }

    function test_a_count_of_requests_one_below_the_parents_is_refused() public {
        Scene memory s = example(9, 5);
        s.parentNormal = 10;
        s.parentPlace = 5;
        s.requests.lastNumberGivenOut = 10;
        s.requests.lastPlaceGivenOut = 5;
        assertRefused(s, requestsBelowParent(9, 10));
    }

    function test_a_count_of_places_one_below_the_parents_is_refused() public {
        Scene memory s = example(10, 4);
        s.parentNormal = 10;
        s.parentPlace = 5;
        s.requests.lastNumberGivenOut = 10;
        s.requests.lastPlaceGivenOut = 5;
        assertRefused(s, placesBelowParent(4, 5));
    }

    function test_a_count_one_above_the_last_request_filed_is_refused() public {
        Scene memory s = example(11, 0);
        s.requests.lastNumberGivenOut = 10;
        assertRefused(s, requestNeverGivenOut(11, 10));
    }

    function test_a_count_one_above_the_last_place_given_out_is_refused() public {
        Scene memory s = example(10, 1);
        s.requests.lastNumberGivenOut = 10;
        assertRefused(s, placeNeverGivenOut(1, 0));
    }

    function test_a_root_with_nothing_open_and_the_parents_counts_lands() public view {
        assertLands(example(0, 0));
    }

    function test_5000_answers_from_a_parent_near_2_to_the_64_land() public view {
        Scene memory s = example(type(uint64).max - 1, 0);
        s.parentNormal = type(uint64).max - 5_001;
        s.requests.lastNumberGivenOut = type(uint64).max;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextTime = T - 86_401;
        s.requests.nextPlaceBlock = E - 1;
        assertLands(s);
    }

    function test_counts_of_2_to_the_64_minus_1_with_10_requests_filed_are_refused() public {
        Scene memory s = example(MAX, MAX);
        s.requests.lastNumberGivenOut = 10;
        assertRefused(s, requestNeverGivenOut(MAX, 10));
    }

    function test_a_repeat_of_root_0_is_not_checked() public view {
        Scene memory s = example(0, 0);
        s.message.kind = 3;
        s.requests.lastNumberGivenOut = 6_000;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextTime = T - 86_401;
        s.requests.nextPlaceBlock = E - 1;
        assertLands(s);
    }

    // ---- The row that SIE-335 changes on 1 January 2027

    function test_a_request_reopened_one_hour_before_e_with_4999_answers_is_refused() public {
        Scene memory s = example(4_999, 0);
        s.requests.lastNumberGivenOut = 4_999;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextPlaceBlock = E - 300;
        assertRefused(s, duePlaceLeftOut(E - 300));
    }

    function test_a_request_reopened_one_hour_before_e_with_5000_answers_lands() public view {
        Scene memory s = example(5_000, 0);
        s.requests.lastNumberGivenOut = 5_000;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextPlaceBlock = E - 300;
        assertLands(s);
    }

    // ---- The kinds

    function test_a_root_of_kind_1_2_and_4_with_nothing_wrong_lands() public view {
        assertLands(good(1));
        assertLands(good(2));
        assertLands(good(4));
    }

    function test_a_repeat_is_let_through_whatever_it_holds() public view {
        Scene memory s = good(3);
        s.message.lastNormalRequestAnswered = 0;
        s.message.lastReopenedPlaceAnswered = MAX;
        s.requests.answeredBlock = MAX;
        s.requests.answeredPlaceBlock = MAX;
        s.requests.nextTime = 0;
        s.requests.nextPlaceBlock = 0;
        assertLands(s);
    }

    function test_a_kind_that_is_none_of_the_four_is_refused_first() public {
        uint16[3] memory kinds = [0, 5, type(uint16).max];
        for (uint256 i; i < kinds.length; ++i) {
            Scene memory s = good(kinds[i]);
            s.message.lastNormalRequestAnswered = 99;
            assertRefused(s, abi.encodeWithSelector(RootMessage.UnknownKind.selector, kinds[i]));
        }
    }

    // ---- One thing wrong, in kinds 1, 2 and 4

    function test_fewer_requests_than_the_parent_are_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.message.lastNormalRequestAnswered = 99;
            assertRefused(s, requestsBelowParent(99, 100));
        }
    }

    function test_fewer_places_than_the_parent_are_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.message.lastReopenedPlaceAnswered = 19;
            assertRefused(s, placesBelowParent(19, 20));
        }
    }

    function test_a_request_that_was_never_filed_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.message.lastNormalRequestAnswered = 116;
            assertRefused(s, requestNeverGivenOut(116, 115));
        }
    }

    function test_a_place_that_was_never_given_out_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.message.lastReopenedPlaceAnswered = 26;
            assertRefused(s, placeNeverGivenOut(26, 25));
        }
    }

    function test_5001_normal_answers_are_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.message.lastNormalRequestAnswered = 5_101;
            s.message.lastReopenedPlaceAnswered = 20;
            s.requests.lastNumberGivenOut = 6_000;
            assertRefused(s, tooManyNormal(5_001));
        }
    }

    function test_more_places_than_the_requests_leave_room_for_are_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.message.lastReopenedPlaceAnswered = 5_011;
            s.requests.lastPlaceGivenOut = 6_000;
            assertRefused(s, tooManyReopened(4_991, 4_990));
        }
    }

    function test_an_answered_request_from_after_the_named_block_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.requests.answeredBlock = E + 1;
            assertRefused(s, requestAfterBlock(E + 1));
        }
    }

    function test_an_answered_place_from_after_the_named_block_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.requests.answeredPlaceBlock = E + 1;
            assertRefused(s, placeAfterBlock(E + 1));
        }
    }

    function test_a_due_place_left_out_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.requests.nextPlaceBlock = E - 1;
            assertRefused(s, duePlaceLeftOut(E - 1));
        }
    }

    function test_an_old_request_left_out_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = good(checkedKind(i));
            s.requests.nextTime = T - 86_401;
            assertRefused(s, oldRequestLeftOut(T - 86_401));
        }
    }

    // ---- 5,000 answers

    function test_4999_normal_answers_may_not_leave_an_old_request_out() public {
        assertRefused(answers(4_999, 0), oldRequestLeftOut(T - 86_401));
    }

    function test_5000_normal_answers_may_leave_an_old_request_and_a_due_place_out() public view {
        Scene memory s = answers(5_000, 0);
        s.requests.nextPlaceBlock = E - 1;
        assertLands(s);
    }

    function test_5001_normal_answers_are_too_many() public {
        assertRefused(answers(5_001, 0), tooManyNormal(5_001));
    }

    function test_4999_reopened_answers_may_not_leave_a_due_place_out() public {
        Scene memory s = answers(0, 4_999);
        s.requests.nextPlaceBlock = E - 1;
        assertRefused(s, duePlaceLeftOut(E - 1));
    }

    function test_5000_reopened_answers_may_leave_a_due_place_and_an_old_request_out() public view {
        Scene memory s = answers(0, 5_000);
        s.requests.nextPlaceBlock = E - 1;
        assertLands(s);
    }

    function test_5001_reopened_answers_are_too_many() public {
        assertRefused(answers(0, 5_001), tooManyReopened(5_001, 5_000));
    }

    function test_4999_mixed_answers_may_not_leave_an_old_request_out() public {
        assertRefused(answers(4_000, 999), oldRequestLeftOut(T - 86_401));
    }

    function test_4999_mixed_answers_may_not_leave_a_due_place_out() public {
        Scene memory s = answers(4_000, 999);
        s.requests.nextTime = T - 3_600;
        s.requests.nextPlaceBlock = E - 1;
        assertRefused(s, duePlaceLeftOut(E - 1));
    }

    function test_5000_mixed_answers_may_leave_both_out() public view {
        Scene memory s = answers(4_000, 1_000);
        s.requests.nextPlaceBlock = E - 1;
        assertLands(s);
    }

    function test_5001_mixed_answers_are_too_many() public {
        assertRefused(answers(4_000, 1_001), tooManyReopened(1_001, 1_000));
    }

    // ---- 86,400 seconds

    function test_the_next_request_86399_seconds_old_may_be_left_out() public view {
        assertLandsWithNextTime(T - 86_399);
    }

    function test_the_next_request_86400_seconds_old_may_be_left_out() public view {
        assertLandsWithNextTime(T - 86_400);
    }

    function test_the_next_request_86401_seconds_old_may_not_be_left_out() public {
        Scene memory s = good(1);
        s.requests.nextTime = T - 86_401;
        assertRefused(s, oldRequestLeftOut(T - 86_401));
    }

    function test_a_request_from_after_the_stated_time_is_not_old() public view {
        assertLandsWithNextTime(T + 1);
        assertLandsWithNextTime(MAX);
    }

    // ---- The named block

    function test_the_answered_request_may_be_of_block_e_minus_1_or_e() public view {
        Scene memory s = good(1);
        s.requests.answeredBlock = E - 1;
        assertLands(s);
        s.requests.answeredBlock = E;
        assertLands(s);
    }

    function test_the_answered_place_may_be_of_block_e_minus_1_or_e() public view {
        Scene memory s = good(1);
        s.requests.answeredPlaceBlock = E - 1;
        assertLands(s);
        s.requests.answeredPlaceBlock = E;
        assertLands(s);
    }

    function test_the_next_place_of_block_e_minus_1_or_e_must_be_answered() public {
        Scene memory s = good(1);
        s.requests.nextPlaceBlock = E - 1;
        assertRefused(s, duePlaceLeftOut(E - 1));
        s.requests.nextPlaceBlock = E;
        assertRefused(s, duePlaceLeftOut(E));
    }

    function test_the_next_place_of_block_e_plus_1_may_be_left_out() public view {
        Scene memory s = good(1);
        s.requests.nextPlaceBlock = E + 1;
        assertLands(s);
    }

    // ---- Values that the rule does not read

    function test_the_block_of_request_a_is_not_read_without_a_normal_answer() public view {
        Scene memory s = good(1);
        s.message.lastNormalRequestAnswered = 100;
        s.requests.answeredBlock = 0;
        assertLands(s);
        s.requests.answeredBlock = MAX;
        assertLands(s);
    }

    function test_the_block_of_place_b_is_not_read_without_a_reopened_answer() public view {
        Scene memory s = good(1);
        s.message.lastReopenedPlaceAnswered = 20;
        s.requests.answeredPlaceBlock = 0;
        assertLands(s);
        s.requests.answeredPlaceBlock = MAX;
        assertLands(s);
    }

    function test_the_next_time_is_not_read_when_a_is_the_last_number() public view {
        Scene memory s = good(1);
        s.requests.lastNumberGivenOut = 110;
        s.requests.nextTime = 0;
        assertLands(s);
        s.requests.nextTime = MAX;
        assertLands(s);
    }

    function test_the_next_place_block_is_not_read_when_b_is_the_last_place() public view {
        Scene memory s = good(1);
        s.requests.lastPlaceGivenOut = 23;
        s.requests.nextPlaceBlock = 0;
        assertLands(s);
        s.requests.nextPlaceBlock = MAX;
        assertLands(s);
    }

    function test_neither_next_value_is_read_in_a_full_root() public view {
        Scene memory s = good(1);
        s.message.lastNormalRequestAnswered = 5_097;
        s.requests.lastNumberGivenOut = 6_000;
        uint64[2] memory values = [0, MAX];
        for (uint256 i; i < 2; ++i) {
            for (uint256 j; j < 2; ++j) {
                s.requests.nextTime = values[i];
                s.requests.nextPlaceBlock = values[j];
                assertLands(s);
            }
        }
    }

    // ---- The order of the points

    function test_point_2_comes_before_point_3() public {
        Scene memory s = good(1);
        s.message.lastNormalRequestAnswered = 99;
        s.message.lastReopenedPlaceAnswered = 26;
        assertRefused(s, requestsBelowParent(99, 100));

        s = good(1);
        s.message.lastNormalRequestAnswered = 116;
        s.message.lastReopenedPlaceAnswered = 19;
        assertRefused(s, placesBelowParent(19, 20));
    }

    function test_point_3_comes_before_point_4() public {
        Scene memory s = good(1);
        s.message.lastNormalRequestAnswered = 5_101;
        assertRefused(s, requestNeverGivenOut(5_101, 115));

        s = good(1);
        s.message.lastReopenedPlaceAnswered = 5_021;
        assertRefused(s, placeNeverGivenOut(5_021, 25));

        s = good(1);
        s.message.lastNormalRequestAnswered = 5_101;
        s.message.lastReopenedPlaceAnswered = 26;
        s.requests.lastNumberGivenOut = 6_000;
        assertRefused(s, placeNeverGivenOut(26, 25));
    }

    function test_point_4_comes_before_point_5() public {
        Scene memory s = good(1);
        s.message.lastNormalRequestAnswered = 5_101;
        s.requests.lastNumberGivenOut = 6_000;
        s.requests.answeredBlock = E + 1;
        assertRefused(s, tooManyNormal(5_001));

        s = good(1);
        s.message.lastReopenedPlaceAnswered = 5_011;
        s.requests.lastPlaceGivenOut = 6_000;
        s.requests.answeredBlock = E + 1;
        s.requests.answeredPlaceBlock = E + 1;
        assertRefused(s, tooManyReopened(4_991, 4_990));
    }

    function test_point_5_comes_before_point_7() public {
        Scene memory s = good(1);
        s.requests.answeredBlock = E + 1;
        s.requests.nextPlaceBlock = E - 1;
        assertRefused(s, requestAfterBlock(E + 1));

        s = good(1);
        s.requests.answeredPlaceBlock = E + 1;
        s.requests.nextTime = T - 86_401;
        assertRefused(s, placeAfterBlock(E + 1));
    }

    function test_point_5_holds_in_a_full_root() public {
        Scene memory s = answers(4_000, 1_000);
        s.requests.answeredBlock = E + 1;
        assertRefused(s, requestAfterBlock(E + 1));

        s = answers(4_000, 1_000);
        s.requests.answeredPlaceBlock = E + 1;
        assertRefused(s, placeAfterBlock(E + 1));
    }

    function test_point_7_comes_before_point_8() public {
        Scene memory s = good(1);
        s.requests.nextPlaceBlock = E - 1;
        s.requests.nextTime = T - 86_401;
        assertRefused(s, duePlaceLeftOut(E - 1));
    }

    // ---- Numbers near 2^64 - 1

    function test_the_last_ten_numbers_and_places_can_be_answered() public view {
        assertLands(atTheTop(MAX));
    }

    function test_the_very_last_place_left_out_is_refused_when_due() public {
        Scene memory s = atTheTop(MAX - 1);
        s.requests.nextPlaceBlock = E - 1;
        assertRefused(s, duePlaceLeftOut(E - 1));
    }

    function test_the_very_last_request_left_out_is_refused_when_old() public {
        Scene memory s = atTheTop(MAX - 1);
        s.requests.nextTime = T - 86_401;
        assertRefused(s, oldRequestLeftOut(T - 86_401));
    }

    function test_counts_below_a_parent_at_the_top_are_refused() public {
        Scene memory s = atTheTop(MAX);
        s.parentNormal = MAX;
        s.message.lastNormalRequestAnswered = MAX - 1;
        assertRefused(s, requestsBelowParent(MAX - 1, MAX));

        s = atTheTop(MAX);
        s.parentPlace = MAX;
        s.message.lastReopenedPlaceAnswered = MAX - 1;
        assertRefused(s, placesBelowParent(MAX - 1, MAX));
    }

    function test_a_count_of_2_to_the_64_minus_1_that_was_not_given_out_is_refused() public {
        Scene memory s = atTheTop(MAX);
        s.requests.lastNumberGivenOut = MAX - 1;
        assertRefused(s, requestNeverGivenOut(MAX, MAX - 1));

        s = atTheTop(MAX);
        s.requests.lastPlaceGivenOut = MAX - 1;
        assertRefused(s, placeNeverGivenOut(MAX, MAX - 1));
    }

    function test_2_to_the_64_minus_1_answers_are_refused_without_a_panic() public {
        Scene memory s = example(MAX, 0);
        s.requests.lastNumberGivenOut = MAX;
        assertRefused(s, tooManyNormal(MAX));

        s = example(0, MAX);
        s.requests.lastPlaceGivenOut = MAX;
        assertRefused(s, tooManyReopened(MAX, 5_000));

        s = example(5_000, MAX);
        s.requests.lastNumberGivenOut = MAX;
        s.requests.lastPlaceGivenOut = MAX;
        assertRefused(s, tooManyReopened(MAX, 0));
    }

    function test_blocks_at_2_to_the_64_minus_1_are_compared_as_they_are() public {
        Scene memory s = good(1);
        s.message.ethereumBlockNumber = MAX;
        s.requests.answeredBlock = MAX;
        s.requests.answeredPlaceBlock = MAX;
        s.requests.nextPlaceBlock = MAX;
        assertRefused(
            s, abi.encodeWithSelector(RootRequests.DueReopenedPlaceLeftOut.selector, MAX, MAX)
        );
    }

    function test_times_at_2_to_the_64_minus_1_do_not_wrap() public {
        Scene memory s = good(1);
        s.message.ethereumBlockTime = MAX;
        s.requests.nextTime = MAX - 86_400;
        assertLands(s);
        s.requests.nextTime = MAX - 86_401;
        assertRefused(
            s,
            abi.encodeWithSelector(RootRequests.OldNormalRequestLeftOut.selector, MAX - 86_401, MAX)
        );
        s.message.ethereumBlockTime = MAX - 1;
        s.requests.nextTime = MAX;
        assertLands(s);
    }

    function test_a_stated_time_of_0_leaves_no_request_old() public view {
        Scene memory s = good(1);
        s.message.ethereumBlockTime = 0;
        s.requests.nextTime = 0;
        assertLands(s);
        s.requests.nextTime = MAX;
        assertLands(s);
    }

    // ---- Scenes

    /// A root of the kind on the counts 100 and 20 that answers 10 requests and 3 places.
    /// One more of each is open and neither is due, so all four stored values are read.
    function good(uint16 kind) internal pure returns (Scene memory s) {
        s = example(110, 23);
        s.message.kind = kind;
        s.parentNormal = 100;
        s.parentPlace = 20;
        s.requests.lastNumberGivenOut = 115;
        s.requests.lastPlaceGivenOut = 25;
    }

    /// A normal root on the counts 0 and 0 with these two counts. Nothing is given out. Its
    /// stored values refuse nothing.
    function example(uint64 normal, uint64 place) internal pure returns (Scene memory s) {
        s.message.kind = 1;
        s.message.ethereumBlockNumber = E;
        s.message.ethereumBlockTime = T;
        s.message.lastNormalRequestAnswered = normal;
        s.message.lastReopenedPlaceAnswered = place;
        s.requests.answeredBlock = E - 10;
        s.requests.answeredPlaceBlock = E - 10;
        s.requests.nextTime = T - 3_600;
        s.requests.nextPlaceBlock = E + 1;
    }

    /// `good` with this many normal and reopened answers, thousands open in both queues and
    /// the next request old.
    function answers(uint64 normal, uint64 reopened) internal pure returns (Scene memory s) {
        s = good(1);
        s.message.lastNormalRequestAnswered = 100 + normal;
        s.message.lastReopenedPlaceAnswered = 20 + reopened;
        s.requests.lastNumberGivenOut = 8_000;
        s.requests.lastPlaceGivenOut = 8_000;
        s.requests.nextTime = T - 86_401;
    }

    /// The last ten numbers and places below 2^64 on a parent, answered up to `count`.
    function atTheTop(uint64 count) internal pure returns (Scene memory s) {
        s = example(count, count);
        s.parentNormal = MAX - 10;
        s.parentPlace = MAX - 10;
        s.requests.lastNumberGivenOut = MAX;
        s.requests.lastPlaceGivenOut = MAX;
    }

    function tenAnswered() internal pure returns (Scene memory s) {
        s = example(10, 0);
        s.requests.lastNumberGivenOut = 10;
    }

    function oneDuePlaceAnd6000OldRequests(Scene memory s) internal pure {
        s.requests.lastNumberGivenOut = 6_000;
        s.requests.lastPlaceGivenOut = 1;
        s.requests.nextTime = T - 86_401;
        s.requests.nextPlaceBlock = E - 1;
    }

    function placesOf6000(uint64 answered) internal pure returns (Scene memory s) {
        s = example(0, answered);
        s.requests.lastPlaceGivenOut = 6_000;
        s.requests.answeredPlaceBlock = E - 1;
        s.requests.nextPlaceBlock = E - 1;
    }

    function requestsOf6000(uint64 answered) internal pure returns (Scene memory s) {
        s = example(answered, 0);
        s.requests.lastNumberGivenOut = 6_000;
        s.requests.nextTime = T - 86_401;
    }

    function fivePlacesAndOldRequests(uint64 normal, uint64 reopened)
        internal
        pure
        returns (Scene memory s)
    {
        s = requestsOf6000(normal);
        s.message.lastReopenedPlaceAnswered = reopened;
        s.requests.lastPlaceGivenOut = 5;
        s.requests.answeredPlaceBlock = E - 1;
        s.requests.nextPlaceBlock = E - 1;
    }

    function checkedKind(uint256 i) internal pure returns (uint16) {
        return [uint16(1), 2, 4][i];
    }

    function assertLandsWithNextTime(uint64 nextTime) internal view {
        Scene memory s = good(1);
        s.requests.nextTime = nextTime;
        assertLands(s);
    }

    function assertLands(Scene memory s) internal view {
        harness.check(s.message, s.parentNormal, s.parentPlace, s.requests);
    }

    function assertRefused(Scene memory s, bytes memory error) internal {
        vm.expectRevert(error);
        harness.check(s.message, s.parentNormal, s.parentPlace, s.requests);
    }

    // ---- The refusals

    function requestsBelowParent(uint64 count, uint64 parent) internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(RootRequests.NormalRequestsBelowParent.selector, count, parent);
    }

    function placesBelowParent(uint64 count, uint64 parent) internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(RootRequests.ReopenedPlacesBelowParent.selector, count, parent);
    }

    function requestNeverGivenOut(uint64 count, uint64 last) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootRequests.NormalRequestNeverGivenOut.selector, count, last);
    }

    function placeNeverGivenOut(uint64 count, uint64 last) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootRequests.ReopenedPlaceNeverGivenOut.selector, count, last);
    }

    function tooManyNormal(uint64 count) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootRequests.TooManyNormalAnswers.selector, count, 5_000);
    }

    function tooManyReopened(uint64 count, uint64 room) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootRequests.TooManyReopenedAnswers.selector, count, room);
    }

    function requestAfterBlock(uint64 blockNumber) internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(
                RootRequests.NormalRequestAfterNamedBlock.selector, blockNumber, E
            );
    }

    function placeAfterBlock(uint64 blockNumber) internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(
                RootRequests.ReopenedPlaceAfterNamedBlock.selector, blockNumber, E
            );
    }

    function duePlaceLeftOut(uint64 blockNumber) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootRequests.DueReopenedPlaceLeftOut.selector, blockNumber, E);
    }

    function oldRequestLeftOut(uint64 time) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootRequests.OldNormalRequestLeftOut.selector, time, T);
    }
}

/// Random roots, checked by the library and by a second model. The model holds both queues
/// as lists from the parent's counts to the last number and place given out, and judges
/// every request and every place in them. Blocks and times in a list never fall.
contract RootRequestsModelTest is Test {
    uint64 internal constant MAX = type(uint64).max;

    /// A queue behind the parent: entry i belongs to the number or place `parent + 1 + i`.
    struct Queue {
        uint64 parent;
        uint64 message;
        uint64[] blocks;
        /// Filled for normal requests only.
        uint64[] times;
    }

    struct Root {
        uint64 namedBlock;
        uint64 namedTime;
        Queue normal;
        Queue reopened;
    }

    /// `point` is the point of ADR-121 that refuses, or 9.
    struct Verdict {
        uint256 point;
        bool full;
        bool duePlaceLeftOut;
    }

    RootRequestsHarness internal harness;

    function setUp() public {
        harness = new RootRequestsHarness();
    }

    function testFuzz_the_library_agrees_with_a_model_that_walks_both_queues(uint256 seed)
        public
        view
    {
        this.runRoot(seed);
    }

    function test_the_drawing_reaches_every_outcome_with_fixed_seeds() public view {
        bytes4[10] memory refusals = [
            RootRequests.NormalRequestsBelowParent.selector,
            RootRequests.ReopenedPlacesBelowParent.selector,
            RootRequests.NormalRequestNeverGivenOut.selector,
            RootRequests.ReopenedPlaceNeverGivenOut.selector,
            RootRequests.TooManyNormalAnswers.selector,
            RootRequests.TooManyReopenedAnswers.selector,
            RootRequests.NormalRequestAfterNamedBlock.selector,
            RootRequests.ReopenedPlaceAfterNamedBlock.selector,
            RootRequests.DueReopenedPlaceLeftOut.selector,
            RootRequests.OldNormalRequestLeftOut.selector
        ];
        uint256[10] memory refused;
        uint256 fullWithDuePlaceLeftOut;
        uint256 acceptedNotFull;

        for (uint256 seed; seed < 200; ++seed) {
            (bytes4 selector, bool full, bool duePlaceLeftOut) = this.runRoot(seed);
            if (selector == 0) {
                if (full && duePlaceLeftOut) ++fullWithDuePlaceLeftOut;
                if (!full) ++acceptedNotFull;
            }
            for (uint256 i; i < refusals.length; ++i) {
                if (selector == refusals[i]) ++refused[i];
            }
        }

        assertGe(fullWithDuePlaceLeftOut, 3, "accepted as full with a due place left out");
        assertGe(acceptedNotFull, 3, "accepted as not full");
        for (uint256 i; i < refusals.length; ++i) {
            assertGe(refused[i], 3, vm.toString(bytes32(refusals[i])));
        }
    }

    /// A call of its own for each root, which gives the memory of its lists back.
    function runRoot(uint256 seed)
        external
        view
        returns (bytes4 selector, bool full, bool duePlaceLeftOut)
    {
        Root memory root = drawRoot(seed);
        Verdict memory expected = judge(root);
        selector = ask(root, seed);
        assertEq(pointOf(selector), expected.point, "the point that refuses");
        return (selector, expected.full, expected.duePlaceLeftOut);
    }

    // ---- The model

    function judge(Root memory root) internal pure returns (Verdict memory verdict) {
        if (
            root.normal.message < root.normal.parent || root.reopened.message < root.reopened.parent
        ) {
            verdict.point = 2;
            return verdict;
        }

        uint256 normalAnswered;
        uint256 placesAnswered;
        bool answeredFromAfter;
        bool oldRequestLeftOut;

        for (uint256 i; i < root.normal.blocks.length; ++i) {
            if (uint256(root.normal.parent) + 1 + i <= root.normal.message) {
                ++normalAnswered;
                if (root.normal.blocks[i] > root.namedBlock) answeredFromAfter = true;
            } else if (uint256(root.normal.times[i]) + 86_401 <= root.namedTime) {
                oldRequestLeftOut = true;
            }
        }
        for (uint256 i; i < root.reopened.blocks.length; ++i) {
            if (uint256(root.reopened.parent) + 1 + i <= root.reopened.message) {
                ++placesAnswered;
                if (root.reopened.blocks[i] > root.namedBlock) answeredFromAfter = true;
            } else if (root.reopened.blocks[i] <= root.namedBlock) {
                verdict.duePlaceLeftOut = true;
            }
        }
        verdict.full = normalAnswered + placesAnswered == 5_000;

        if (
            uint256(root.normal.parent) + normalAnswered < root.normal.message
                || uint256(root.reopened.parent) + placesAnswered < root.reopened.message
        ) {
            verdict.point = 3;
        } else if (normalAnswered + placesAnswered > 5_000) {
            verdict.point = 4;
        } else if (answeredFromAfter) {
            verdict.point = 5;
        } else if (!verdict.full && verdict.duePlaceLeftOut) {
            verdict.point = 7;
        } else if (!verdict.full && oldRequestLeftOut) {
            verdict.point = 8;
        } else {
            verdict.point = 9;
        }
    }

    // ---- The library

    /// Looks the four stored values up in the lists, as the contract would. Where a list has
    /// no such entry the library gets a value that it must not read.
    function ask(Root memory root, uint256 seed) internal view returns (bytes4) {
        RootMessage.Fields memory message;
        message.kind = [uint16(1), 2, 4][pick(seed, "kind") % 3];
        message.ethereumBlockNumber = root.namedBlock;
        message.ethereumBlockTime = root.namedTime;
        message.lastNormalRequestAnswered = root.normal.message;
        message.lastReopenedPlaceAnswered = root.reopened.message;

        RootRequests.Requests memory requests;
        requests.lastNumberGivenOut = root.normal.parent + uint64(root.normal.blocks.length);
        requests.lastPlaceGivenOut = root.reopened.parent + uint64(root.reopened.blocks.length);
        requests.answeredBlock = entry(root.normal, root.normal.blocks, 0, pick(seed, "junk block"));
        requests.nextTime = entry(root.normal, root.normal.times, 1, pick(seed, "junk time"));
        requests.answeredPlaceBlock =
            entry(root.reopened, root.reopened.blocks, 0, pick(seed, "junk place"));
        requests.nextPlaceBlock =
            entry(root.reopened, root.reopened.blocks, 1, pick(seed, "junk next place"));

        try harness.check(message, root.normal.parent, root.reopened.parent, requests) {
            return 0;
        } catch (bytes memory reason) {
            return bytes4(reason);
        }
    }

    /// The value of the last one answered (`after_` 0) or of the next one (`after_` 1).
    function entry(Queue memory queue, uint64[] memory values, uint256 after_, uint256 junk)
        internal
        pure
        returns (uint64)
    {
        if (queue.message >= queue.parent) {
            uint256 position = uint256(queue.message - queue.parent) + after_;
            if (position >= 1 && position <= values.length) return values[position - 1];
        }
        return [0, MAX, uint64(junk >> 8)][junk % 3];
    }

    function pointOf(bytes4 selector) internal pure returns (uint256) {
        if (selector == 0) return 9;
        if (
            selector == RootRequests.NormalRequestsBelowParent.selector
                || selector == RootRequests.ReopenedPlacesBelowParent.selector
        ) return 2;
        if (
            selector == RootRequests.NormalRequestNeverGivenOut.selector
                || selector == RootRequests.ReopenedPlaceNeverGivenOut.selector
        ) return 3;
        if (
            selector == RootRequests.TooManyNormalAnswers.selector
                || selector == RootRequests.TooManyReopenedAnswers.selector
        ) return 4;
        if (
            selector == RootRequests.NormalRequestAfterNamedBlock.selector
                || selector == RootRequests.ReopenedPlaceAfterNamedBlock.selector
        ) return 5;
        if (selector == RootRequests.DueReopenedPlaceLeftOut.selector) return 7;
        if (selector == RootRequests.OldNormalRequestLeftOut.selector) return 8;
        revert("neither accepted nor refused by a point");
    }

    // ---- The drawing

    function pick(uint256 seed, string memory what) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, what)));
    }

    /// Most roots have 4,999, 5,000 or 5,001 answers, the others at most 4.
    function drawRoot(uint256 seed) internal pure returns (Root memory root) {
        root.namedBlock = pick(seed, "block") % 4 == 0 ? MAX - 2_000 : 24_000_000;
        root.namedTime = pick(seed, "time") % 4 == 0 ? MAX - 100_000 : 1_800_000_000;

        uint256 size = pick(seed, "size") % 20;
        uint256 total = size < 6 ? 5_000 : size < 12 ? 4_999 : size < 15 ? 5_001 : size - 15;
        uint256 split = pick(seed, "split") % 4;
        uint256 places;
        if (split == 1) places = total;
        if (split == 2) places = pick(seed, "few places") % 6;
        if (split == 3) places = pick(seed, "places") % (total + 1);
        if (places > total) places = total;

        drawNormal(root, pick(seed, "normal queue"), total - places);
        drawReopened(root, pick(seed, "reopened queue"), places);
    }

    function drawNormal(Root memory root, uint256 seed, uint256 answers) internal pure {
        uint256 listed;
        uint256 answered;
        (root.normal.parent, root.normal.message, listed, answered) = drawCounts(seed, answers);

        uint64 lastBlock = drawAnsweredBlock(seed, root.namedBlock);
        root.normal.blocks = list(listed, answered, lastBlock, lastBlock);

        uint64 t = root.namedTime;
        uint64[8] memory times =
            [t - 200_000, t - 86_401, t - 86_400, t - 86_399, t - 3_600, t, t + 1, t + 50_000];
        uint64 nextTime = times[pick(seed, "next time") % 8];
        root.normal.times = list(listed, answered, nextTime, nextTime);
    }

    function drawReopened(Root memory root, uint256 seed, uint256 answers) internal pure {
        uint256 listed;
        uint256 answered;
        (root.reopened.parent, root.reopened.message, listed, answered) = drawCounts(seed, answers);

        uint64 e = root.namedBlock;
        uint64 lastBlock = drawAnsweredBlock(seed, e);
        uint64 nextBlock = [e - 1_000, e - 1, e, e + 1, e + 1_000][pick(seed, "next block") % 5];
        if (answered != 0 && nextBlock < lastBlock) nextBlock = lastBlock;
        root.reopened.blocks = list(listed, answered, lastBlock, nextBlock);
    }

    /// The parent's count, the message's count, how many entries are behind the parent and
    /// how many of them the message answers. One queue in 20 goes below its parent, one in
    /// 20 beyond the last one given out.
    function drawCounts(uint256 seed, uint256 answers)
        internal
        pure
        returns (uint64 parent, uint64 message, uint256 listed, uint256 answered)
    {
        uint256 shape = pick(seed, "shape") % 20;
        uint256 below;
        if (shape == 0) {
            below = 1 + pick(seed, "below") % 3;
            listed = pick(seed, "open") % 4;
            answers = 0;
        } else if (shape == 1 && answers != 0) {
            uint256 missing = 1 + pick(seed, "missing") % 3;
            listed = missing < answers ? answers - missing : 0;
        } else {
            listed = answers + [0, 1, 2, 5][pick(seed, "open") % 4];
        }
        answered = answers < listed ? answers : listed;

        uint256 highest = answers > listed ? answers : listed;
        uint256 start = pick(seed, "parent") % 4;
        uint256 from;
        if (start == 1) from = 1 + pick(seed, "small parent") % 1_000;
        if (start == 2) from = MAX - highest;
        if (start == 3) from = MAX - highest - 1 - pick(seed, "near the top") % 10;
        if (from < below) from = below;
        parent = uint64(from);
        message = uint64(from + answers - below);
    }

    /// Mostly not after the named block, so that the later points are reached.
    function drawAnsweredBlock(uint256 seed, uint64 e) internal pure returns (uint64) {
        uint256 drawn = pick(seed, "answered block") % 16;
        if (drawn == 0) return e + 1;
        if (drawn == 1) return e + 1_000;
        if (drawn < 6) return e;
        if (drawn < 10) return e - 1;
        return e - 1_000;
    }

    /// `length` values that never fall: the last one answered is `last`, the first one left
    /// out is `next`, and the others step away from these two.
    function list(uint256 length, uint256 answered, uint64 last, uint64 next)
        internal
        pure
        returns (uint64[] memory values)
    {
        values = new uint64[](length);
        for (uint256 i; i < answered; ++i) {
            values[i] = last - uint64((answered - 1 - i) / 7);
        }
        for (uint256 i = answered; i < length; ++i) {
            values[i] = next + uint64((i - answered) / 7);
        }
    }
}
