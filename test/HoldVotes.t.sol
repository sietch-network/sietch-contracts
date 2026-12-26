// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";

import {HoldVotes} from "../src/lib/HoldVotes.sol";
import {RootFinish} from "../src/lib/RootFinish.sol";
import {VoteGroups} from "../src/lib/VoteGroups.sol";

/// Gives the internal library calls of its own, so that a test can expect a revert.
contract HoldVotesHarness {
    function signer(uint8 ownerSeats, uint8 watcherSeats) external pure returns (uint8) {
        return HoldVotes.signer(ownerSeats, watcherSeats);
    }

    function start(
        RootFinish.Holds memory holds,
        uint64 time,
        uint64 actedAt,
        uint64 number,
        uint64 numberLandedAt
    ) external pure returns (RootFinish.Holds memory) {
        return HoldVotes.start(holds, time, actedAt, number, numberLandedAt);
    }
}

/// Stands where the caller of the library will stand: it keeps the holds, the time of each
/// signer's last action and the landing time of each hold. A refused call stores nothing.
contract HoldVotesCaller {
    RootFinish.Holds internal holds;
    mapping(uint8 signer => uint64 time) internal actedAt;
    mapping(uint64 number => uint64 time) internal landedAt;

    function hold(uint8 ownerSeats, uint8 watcherSeats, uint64 time, uint64 number) external {
        uint8 signer = HoldVotes.signer(ownerSeats, watcherSeats);
        holds = HoldVotes.start(holds, time, actedAt[signer], number, landedAt[number]);
        actedAt[signer] = time;
        landedAt[number] = time;
    }

    function extension(uint8 ownerSeats, uint8 watcherSeats, uint64 time, uint64 namedNumber)
        external
    {
        uint8 signer = HoldVotes.signer(ownerSeats, watcherSeats);
        holds = HoldVotes.extend(holds, time, actedAt[signer], namedNumber, landedAt[namedNumber]);
        actedAt[signer] = time;
    }

    function values() external view returns (RootFinish.Holds memory) {
        return holds;
    }
}

/// The rows are those of SIE-616, "Done means". 12 hours are 43,200 seconds, 72 hours
/// 259,200 and 30 days 2,592,000.
contract HoldVotesTest is Test {
    uint64 internal constant FIRST = 1_900_000_000;

    /// Owner maps of one seat each, and three watchers.
    uint8 internal constant OWNER_0 = 0x01;
    uint8 internal constant OWNER_1 = 0x02;
    uint8 internal constant OWNER_2 = 0x04;
    uint8 internal constant OWNER_3 = 0x08;
    uint8 internal constant OWNER_4 = 0x10;
    uint8 internal constant THREE_WATCHERS = 0x07;

    HoldVotesHarness internal harness;
    HoldVotesCaller internal caller;

    function setUp() public {
        harness = new HoldVotesHarness();
        caller = new HoldVotesCaller();
    }

    // ---- Who acts

    function test_each_of_the_7_owners_alone_is_its_own_signer() public view {
        assertEq(harness.signer(0x01, 0), 0);
        assertEq(harness.signer(0x02, 0), 1);
        assertEq(harness.signer(0x04, 0), 2);
        assertEq(harness.signer(0x08, 0), 3);
        assertEq(harness.signer(0x10, 0), 4);
        assertEq(harness.signer(0x20, 0), 5);
        assertEq(harness.signer(0x40, 0), 6);
    }

    function test_3_4_and_5_watchers_are_the_watchers_together() public view {
        assertEq(harness.signer(0, 0x07), 7);
        assertEq(harness.signer(0, 0x1c), 7);
        assertEq(harness.signer(0, 0x0f), 7);
        assertEq(harness.signer(0, 0x1f), 7);
    }

    function test_2_owners_are_refused() public {
        assertWrongSigners(0x03, 0);
    }

    function test_1_owner_and_1_watcher_are_refused() public {
        assertWrongSigners(0x01, 0x01);
    }

    function test_1_owner_and_3_watchers_are_refused() public {
        assertWrongSigners(0x01, 0x07);
    }

    function test_2_watchers_are_refused() public {
        assertWrongSigners(0, 0x03);
    }

    function test_nobody_is_refused() public {
        assertWrongSigners(0, 0);
    }

    function test_every_pair_of_maps_is_one_signer_or_refused() public view {
        for (uint256 owners = 0; owners < 128; ++owners) {
            for (uint256 watchers = 0; watchers < 32; ++watchers) {
                uint256 ownerCount = seatsIn(owners);
                uint256 watcherCount = seatsIn(watchers);
                bool oneSigner = (ownerCount == 1 && watcherCount == 0)
                    || (ownerCount == 0 && watcherCount >= 3);
                try harness.signer(SafeCast.toUint8(owners), SafeCast.toUint8(watchers)) returns (
                    uint8 signer
                ) {
                    assertTrue(oneSigner);
                    // An owner's signer is the number of his seat.
                    if (ownerCount == 1) assertEq(1 << signer, owners);
                    else assertEq(signer, 7);
                } catch (bytes memory reason) {
                    assertFalse(oneSigner);
                    assertEq(bytes4(reason), HoldVotes.WrongHoldSigners.selector);
                }
            }
        }
    }

    function test_bit_7_of_the_owners_map_is_refused() public {
        assertNoSuchOwnerSeat(0x81, 0);
        assertNoSuchOwnerSeat(0x80, THREE_WATCHERS);
    }

    function test_bit_5_of_the_watchers_map_is_refused() public {
        assertNoSuchWatcherSeat(0, 0x27);
        assertNoSuchWatcherSeat(OWNER_0, 0x20);
    }

    function test_bit_6_of_the_watchers_map_is_refused() public {
        assertNoSuchWatcherSeat(0, 0x47);
        assertNoSuchWatcherSeat(OWNER_0, 0x40);
    }

    function test_bit_7_of_the_watchers_map_is_refused() public {
        assertNoSuchWatcherSeat(0, 0x87);
        assertNoSuchWatcherSeat(OWNER_0, 0x80);
    }

    // ---- When a hold ends

    function test_a_hold_ends_12_hours_after_its_block() public {
        caller.hold(OWNER_0, 0, FIRST, 1);

        assertHolds(FIRST, FIRST + 43_200, 0);
    }

    function test_a_signer_without_an_earlier_action_is_free_in_the_first_30_days_too()
        public
        view
    {
        RootFinish.Holds memory holds = harness.start(RootFinish.Holds(0, 0, 0), 100, 0, 1, 0);

        assertEq(holds.holdEnd, 43_300);
    }

    // ---- One action in 30 days

    function test_an_owner_acts_again_30_days_after_a_hold_and_not_a_second_earlier() public {
        assertThirtyDaysAfter(OWNER_0, 0, false);
    }

    function test_an_owner_acts_again_30_days_after_an_extension_and_not_a_second_earlier() public {
        assertThirtyDaysAfter(OWNER_0, 0, true);
    }

    function test_the_watchers_act_again_30_days_after_a_hold_and_not_a_second_earlier() public {
        assertThirtyDaysAfter(0, THREE_WATCHERS, false);
    }

    function test_the_watchers_act_again_30_days_after_an_extension_and_not_a_second_earlier()
        public
    {
        assertThirtyDaysAfter(0, THREE_WATCHERS, true);
    }

    function test_other_watcher_seats_are_the_same_signer() public {
        caller.hold(0, THREE_WATCHERS, FIRST, 1);

        expectTooSoon(FIRST, FIRST + 2_591_999);
        caller.hold(0, 0x1c, FIRST + 2_591_999, 2);
    }

    function test_the_owner_who_started_a_hold_cannot_extend_it() public {
        caller.hold(OWNER_0, 0, at(0), 1);

        expectTooSoon(at(0), at(1));
        caller.extension(OWNER_0, 0, at(1), 1);
    }

    // ---- Action numbers

    function test_a_second_hold_with_the_number_of_a_running_one_is_refused() public {
        caller.hold(OWNER_0, 0, at(0), 7);

        vm.expectRevert(abi.encodeWithSelector(HoldVotes.HoldNumberUsed.selector, 7, at(0)));
        caller.hold(OWNER_1, 0, at(1), 7);
    }

    function test_a_second_hold_with_the_number_of_an_ended_one_is_refused() public {
        caller.hold(OWNER_0, 0, at(0), 7);

        vm.expectRevert(abi.encodeWithSelector(HoldVotes.HoldNumberUsed.selector, 7, at(0)));
        caller.hold(OWNER_1, 0, at(100), 7);
    }

    function test_an_extension_of_a_number_without_a_hold_is_refused() public {
        caller.hold(OWNER_0, 0, at(0), 1);

        vm.expectRevert(abi.encodeWithSelector(HoldVotes.NoHoldWithNumber.selector, 2));
        caller.extension(OWNER_1, 0, at(1), 2);
    }

    function test_an_extension_does_not_take_the_number_of_a_hold() public {
        caller.hold(OWNER_0, 0, at(0), 1);
        caller.extension(OWNER_1, 0, at(1), 1);

        // Past the end of the extended hold, so that the end is not what decides.
        caller.hold(OWNER_2, 0, at(80), 2);

        assertHolds(at(80), at(92), 259_200);
    }

    // ---- Holds A at hour 0 and B at hour 10

    function test_an_extension_of_the_earlier_hold_ends_72_hours_after_it() public {
        holdsAAndB();

        caller.extension(OWNER_2, 0, at(11), 1);

        assertHolds(at(0), at(72), 0);
    }

    function test_an_extension_of_the_later_hold_ends_72_hours_after_it() public {
        holdsAAndB();

        caller.extension(OWNER_2, 0, at(11), 2);

        assertHolds(at(0), at(82), 0);
    }

    function test_an_extension_one_second_before_the_12_hours_of_its_hold_counts() public {
        holdsAAndB();

        caller.extension(OWNER_2, 0, at(12) - 1, 1);

        assertHolds(at(0), at(72), 0);
    }

    function test_an_extension_12_hours_after_its_hold_is_refused_while_another_runs() public {
        holdsAAndB();

        vm.expectRevert(abi.encodeWithSelector(HoldVotes.NamedHoldOver.selector, 1, at(0), at(12)));
        caller.extension(OWNER_2, 0, at(12), 1);
    }

    function test_the_later_hold_is_still_extended_when_the_earlier_one_is_over() public {
        holdsAAndB();

        caller.extension(OWNER_2, 0, at(12), 2);

        assertHolds(at(0), at(82), 0);
    }

    function test_an_extension_one_second_before_12_hours_ends_72_hours_after_its_hold() public {
        caller.hold(OWNER_0, 0, at(0), 1);

        caller.extension(OWNER_1, 0, at(12) - 1, 1);

        assertHolds(at(0), at(72), 0);
    }

    // ---- An end that would not be later

    function test_a_new_hold_that_would_end_with_the_extended_one_is_refused() public {
        caller.hold(OWNER_0, 0, at(0), 1);
        caller.extension(OWNER_1, 0, at(1), 1);

        expectNotLater(at(72), at(72));
        caller.hold(OWNER_2, 0, at(60), 2);
    }

    function test_a_new_hold_that_ends_an_hour_after_the_extended_one_counts() public {
        caller.hold(OWNER_0, 0, at(0), 1);
        caller.extension(OWNER_1, 0, at(1), 1);

        caller.hold(OWNER_2, 0, at(61), 2);

        assertHolds(at(0), at(73), 0);
    }

    function test_a_second_extension_of_one_hold_is_refused_and_leaves_its_signer_free() public {
        caller.hold(OWNER_0, 0, at(0), 1);
        caller.extension(OWNER_1, 0, at(1), 1);

        expectNotLater(at(72), at(72));
        caller.extension(OWNER_2, 0, at(2), 1);

        caller.hold(OWNER_2, 0, at(61), 2);
        assertHolds(at(0), at(73), 0);
    }

    function test_the_later_hold_is_extended_after_the_earlier_one_was() public {
        holdsAAndB();
        caller.extension(OWNER_2, 0, at(11), 1);

        caller.extension(OWNER_3, 0, at(12), 2);

        assertHolds(at(0), at(82), 0);
    }

    function test_a_new_hold_with_2_hours_left_ends_12_hours_from_then() public {
        caller.hold(OWNER_0, 0, at(0), 1);

        caller.hold(OWNER_1, 0, at(10), 2);

        assertHolds(at(0), at(22), 0);
    }

    function test_a_new_hold_with_40_hours_left_is_refused() public {
        caller.hold(OWNER_0, 0, at(0), 1);
        caller.extension(OWNER_1, 0, at(1), 1);

        expectNotLater(at(44), at(72));
        caller.hold(OWNER_4, 0, at(32), 2);
    }

    function test_a_hold_in_the_second_in_which_the_last_one_ends_begins_a_new_stretch() public {
        caller.hold(OWNER_0, 0, at(0), 1);

        caller.hold(OWNER_1, 0, at(12), 2);

        assertHolds(at(12), at(24), 43_200);
    }

    // ---- Helpers

    function at(uint64 hour) internal pure returns (uint64) {
        return FIRST + hour * 3600;
    }

    function holdsAAndB() internal {
        caller.hold(OWNER_0, 0, at(0), 1);
        caller.hold(OWNER_1, 0, at(10), 2);
    }

    /// The signer of the maps acts at hour 1, with a hold or with an extension. Then a
    /// second action of his, as a hold and as an extension, is refused one second before 30
    /// days have passed and accepted when they have.
    function assertThirtyDaysAfter(uint8 ownerSeats, uint8 watcherSeats, bool extensionFirst)
        internal
    {
        for (uint256 second = 0; second < 2; ++second) {
            bool extensionSecond = second == 1;
            caller = new HoldVotesCaller();
            uint64 first = at(1);
            if (extensionFirst) {
                caller.hold(OWNER_3, 0, at(0), 1);
                caller.extension(ownerSeats, watcherSeats, first, 1);
            } else {
                caller.hold(ownerSeats, watcherSeats, first, 1);
            }
            uint64 again = first + 2_592_000;
            // The hold that the second action names, if it is an extension.
            if (extensionSecond) caller.hold(OWNER_4, 0, again - 3600, 2);

            expectTooSoon(first, again - 1);
            act(ownerSeats, watcherSeats, again - 1, extensionSecond);

            act(ownerSeats, watcherSeats, again, extensionSecond);
            assertEq(
                caller.values().holdEnd, extensionSecond ? again - 3600 + 259_200 : again + 43_200
            );
        }
    }

    function act(uint8 ownerSeats, uint8 watcherSeats, uint64 time, bool extension) internal {
        if (extension) caller.extension(ownerSeats, watcherSeats, time, 2);
        else caller.hold(ownerSeats, watcherSeats, time, 3);
    }

    function expectTooSoon(uint64 actedAt, uint64 time) internal {
        vm.expectRevert(
            abi.encodeWithSelector(HoldVotes.SignerActedWithin30Days.selector, actedAt, time)
        );
    }

    function expectNotLater(uint64 end, uint64 holdEnd) internal {
        vm.expectRevert(
            abi.encodeWithSelector(RootFinish.HoldEndNotAfterRunningHold.selector, end, holdEnd)
        );
    }

    function assertHolds(uint64 holdStart, uint64 holdEnd, uint64 heldBefore) internal view {
        RootFinish.Holds memory holds = caller.values();
        assertEq(holds.holdStart, holdStart, "holdStart");
        assertEq(holds.holdEnd, holdEnd, "holdEnd");
        assertEq(holds.heldBefore, heldBefore, "heldBefore");
    }

    function assertWrongSigners(uint8 ownerSeats, uint8 watcherSeats) internal {
        vm.expectRevert(
            abi.encodeWithSelector(HoldVotes.WrongHoldSigners.selector, ownerSeats, watcherSeats)
        );
        harness.signer(ownerSeats, watcherSeats);
    }

    function assertNoSuchOwnerSeat(uint8 ownerSeats, uint8 watcherSeats) internal {
        vm.expectRevert(abi.encodeWithSelector(VoteGroups.NoSuchOwnerSeat.selector, ownerSeats));
        harness.signer(ownerSeats, watcherSeats);
    }

    function assertNoSuchWatcherSeat(uint8 ownerSeats, uint8 watcherSeats) internal {
        vm.expectRevert(abi.encodeWithSelector(VoteGroups.NoSuchWatcherSeat.selector, watcherSeats));
        harness.signer(ownerSeats, watcherSeats);
    }

    function seatsIn(uint256 map) internal pure returns (uint256 seats) {
        for (uint256 seat = 0; seat < 8; ++seat) {
            if (map & (1 << seat) != 0) ++seats;
        }
    }
}

/// Random runs of holds and extensions by the 7 owners and the watchers. The second model
/// does not use the library: it keeps a list of every accepted action and works out each
/// answer and the values of the holds from that list.
contract HoldVotesRunsTest is Test {
    uint256 internal constant ROUNDS = 48;
    /// For the test that counts what the runs reach. Its runs are those of the fuzz test
    /// with seeds of its own.
    uint256 internal constant COUNTED_RUNS = 64;
    uint64 internal constant FIRST = 1_900_000_000;

    struct Accepted {
        uint8 signer;
        uint64 time;
        /// The number of a hold, or of the hold that an extension named.
        uint64 number;
        bool extension;
        uint64 end;
    }

    struct Run {
        HoldVotesCaller caller;
        Accepted[] list;
        uint256 count;
        uint64 time;
    }

    struct Step {
        uint8 signer;
        bool extension;
        uint64 number;
        uint64 time;
    }

    /// Why the list says that a step is refused, and the end that the step asks for.
    struct Answer {
        bool tooSoon;
        bool numberUsed;
        bool noHold;
        bool holdOver;
        bool notLater;
        uint64 end;
    }

    /// Refusals for one reason alone, so that each rule is seen to refuse by itself.
    uint256 internal refusedAsTooSoon;
    uint256 internal refusedForAUsedNumber;
    uint256 internal refusedForNoHold;
    uint256 internal refusedForAHoldThatIsOver;
    uint256 internal refusedForNoLaterEnd;
    /// Holds and extensions accepted while a hold runs.
    uint256 internal overlappingHolds;
    uint256 internal overlappingExtensions;

    function testFuzz_the_library_and_the_list_agree_after_every_step(uint256[ROUNDS] calldata seeds)
        public
    {
        run(seeds);
    }

    function test_the_random_runs_reach_each_refusal_and_overlapping_holds() public {
        for (uint256 count = 0; count < COUNTED_RUNS; ++count) {
            // A call of its own, so that the memory of one run is gone before the next.
            this.runWithSeedsOf(count);
        }

        emit log_named_uint("too soon", refusedAsTooSoon);
        emit log_named_uint("used number", refusedForAUsedNumber);
        emit log_named_uint("no hold", refusedForNoHold);
        emit log_named_uint("hold over", refusedForAHoldThatIsOver);
        emit log_named_uint("no later end", refusedForNoLaterEnd);
        emit log_named_uint("overlapping holds", overlappingHolds);
        emit log_named_uint("overlapping extensions", overlappingExtensions);
        assertGe(refusedAsTooSoon, 3, "too soon");
        assertGe(refusedForAUsedNumber, 3, "used number");
        assertGe(refusedForNoHold, 3, "no hold");
        assertGe(refusedForAHoldThatIsOver, 3, "hold over");
        assertGe(refusedForNoLaterEnd, 3, "no later end");
        assertGe(overlappingHolds, 3, "overlapping holds");
        assertGe(overlappingExtensions, 3, "overlapping extensions");
    }

    function runWithSeedsOf(uint256 count) external {
        uint256[ROUNDS] memory seeds;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            seeds[round] = uint256(keccak256(abi.encode(count, round)));
        }
        run(seeds);
    }

    function run(uint256[ROUNDS] memory seeds) internal {
        Run memory state = Run(new HoldVotesCaller(), new Accepted[](ROUNDS), 0, FIRST);
        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            uint256 choice = uint256(keccak256(abi.encode(seeds[round])));
            takeStep(state, nextStep(state, choice, uint64(round)));
        }
    }

    function takeStep(Run memory state, Step memory step) internal {
        Answer memory answer = byList(state, step);
        uint64 endBefore = state.caller.values().holdEnd;
        bool refused = answer.tooSoon || answer.numberUsed || answer.noHold || answer.holdOver
            || answer.notLater;

        try this.send(state.caller, step) {
            assertFalse(refused, "accepted, the list refuses it");
            if (endOfAll(state) > step.time) {
                if (step.extension) ++overlappingExtensions;
                else ++overlappingHolds;
            }
            assertNoSecondActionWithin30Days(state, step);
            state.list[state.count++] =
                Accepted(step.signer, step.time, step.number, step.extension, answer.end);
        } catch (bytes memory reason) {
            assertTrue(refused, "refused, the list accepts it");
            assertIsAReason(bytes4(reason), answer);
            countRefusal(answer);
        }
        state.time = step.time;

        RootFinish.Holds memory holds = state.caller.values();
        assertGe(holds.holdEnd, endBefore, "the end moved earlier");
        assertHoldsByList(state, holds);
    }

    /// External, so that a refusal can be caught.
    function send(HoldVotesCaller caller, Step calldata step) external {
        // Some of the maps of three or more watcher seats, all the same signer.
        uint8[4] memory watchers = [0x07, 0x1c, 0x1f, 0x15];
        uint8 ownerSeats = step.signer < 7 ? uint8(1 << step.signer) : 0;
        uint8 watcherSeats = step.signer < 7 ? 0 : watchers[step.time % 4];
        if (step.extension) {
            caller.extension(ownerSeats, watcherSeats, step.time, step.number);
        } else {
            caller.hold(ownerSeats, watcherSeats, step.time, step.number);
        }
    }

    /// A step in the same block, a later one, or exactly a limit or one second beside it.
    /// At a limit, the step is mostly the one that the limit is about.
    function nextStep(Run memory state, uint256 choice, uint64 round)
        internal
        pure
        returns (Step memory step)
    {
        step.signer = uint8((choice >> 8) % 8);
        step.extension = (choice >> 16) % 2 == 0;
        step.number = step.extension ? namedNumber(state, choice >> 24) : round;
        // One hold in four takes the number of an earlier action.
        if (!step.extension && state.count > 0 && (choice >> 40) % 4 == 0) {
            step.number = state.list[(choice >> 48) % state.count].number;
        }

        uint256 kind = choice % 16;
        uint256 size = choice >> 128;
        if (kind == 0) {
            step.time = state.time;
        } else if (kind == 1) {
            step.time = state.time + 1;
        } else if (kind <= 6) {
            step.time = state.time + uint64(size % 43_200);
        } else if (kind == 7) {
            step.time = state.time + uint64(size % 259_200);
        } else if (kind == 8) {
            step.time = state.time + uint64(size % 2_592_000);
        } else {
            step.time = atALimit(state, step, choice >> 64);
        }
    }

    function atALimit(Run memory state, Step memory step, uint256 choice)
        internal
        pure
        returns (uint64)
    {
        uint256 limit = 0;
        uint256 which = choice % 4;
        if (state.count > 0) {
            Accepted memory old = state.list[(choice >> 8) % state.count];
            uint256 runningEnd = endOfAll(state);
            if (which == 0) {
                limit = runningEnd;
            } else if (which == 1) {
                // A new hold in this second ends with the running one.
                limit = runningEnd - 43_200;
                step.extension = false;
            } else if (which == 2) {
                // The end of the 12 hours of a hold, for an extension of it.
                limit = uint256(old.time) + 43_200;
                if (!old.extension) {
                    step.extension = true;
                    step.number = old.number;
                }
            } else {
                // The end of the 30 days of the signer of an accepted action.
                limit = uint256(old.time) + 2_592_000;
                step.signer = old.signer;
            }
        }
        // One second earlier, the limit twice, one second later.
        limit = limit + ((choice >> 40) % 4 + 1) / 2;
        if (limit <= state.time) return state.time + uint64((choice >> 48) % 7200);
        return uint64(limit - 1);
    }

    /// Mostly the number of the newest hold, sometimes of an older one, sometimes one under
    /// which no hold has landed.
    function namedNumber(Run memory state, uint256 choice) internal pure returns (uint64) {
        if (state.count == 0 || choice % 8 == 0) return uint64(ROUNDS);
        uint256 index = (choice >> 3) % state.count;
        if (choice % 8 < 6) {
            index = state.count - 1;
            while (state.list[index].extension) --index;
        }
        return state.list[index].number;
    }

    function byList(Run memory state, Step memory step)
        internal
        pure
        returns (Answer memory answer)
    {
        bool found = false;
        uint64 landedAt = 0;
        for (uint256 i = 0; i < state.count; ++i) {
            Accepted memory old = state.list[i];
            if (old.signer == step.signer && step.time - old.time < 2_592_000) {
                answer.tooSoon = true;
            }
            if (!old.extension && old.number == step.number) {
                found = true;
                landedAt = old.time;
            }
        }
        if (step.extension) {
            answer.noHold = !found;
            answer.holdOver = found && step.time - landedAt >= 43_200;
            answer.end = landedAt + 259_200;
        } else {
            answer.numberUsed = found;
            answer.end = step.time + 43_200;
        }
        uint256 runningEnd = endOfAll(state);
        answer.notLater = !answer.noHold && runningEnd > step.time && answer.end <= runningEnd;
    }

    function endOfAll(Run memory state) internal pure returns (uint64 end) {
        for (uint256 i = 0; i < state.count; ++i) {
            if (state.list[i].end > end) end = state.list[i].end;
        }
    }

    /// Each accepted action holds the seconds from its block to the second before its end.
    function assertHoldsByList(Run memory state, RootFinish.Holds memory holds) internal pure {
        uint64 holdStart = 0;
        uint64 holdEnd = 0;
        uint64 held = 0;
        for (uint256 i = 0; i < state.count; ++i) {
            Accepted memory old = state.list[i];
            // No earlier action reaches past this block: a new stretch begins.
            if (old.time >= holdEnd) holdStart = old.time;
            if (old.end > holdEnd) {
                held += old.end - (old.time > holdEnd ? old.time : holdEnd);
                holdEnd = old.end;
            }
        }
        assertEq(holds.holdStart, holdStart, "holdStart");
        assertEq(holds.holdEnd, holdEnd, "holdEnd");
        assertEq(holds.heldBefore, held - (holdEnd - holdStart), "heldBefore");
    }

    function assertNoSecondActionWithin30Days(Run memory state, Step memory step) internal pure {
        for (uint256 i = 0; i < state.count; ++i) {
            if (state.list[i].signer == step.signer) {
                assertGe(step.time, state.list[i].time + 2_592_000, "two actions in 30 days");
            }
        }
    }

    function assertIsAReason(bytes4 selector, Answer memory answer) internal pure {
        bool named = (selector == HoldVotes.SignerActedWithin30Days.selector && answer.tooSoon)
            || (selector == HoldVotes.HoldNumberUsed.selector && answer.numberUsed)
            || (selector == HoldVotes.NoHoldWithNumber.selector && answer.noHold)
            || (selector == HoldVotes.NamedHoldOver.selector && answer.holdOver)
            || (selector == RootFinish.HoldEndNotAfterRunningHold.selector && answer.notLater);
        assertTrue(named, "refused for a reason that the list does not have");
    }

    function countRefusal(Answer memory answer) internal {
        uint256 reasons;
        if (answer.tooSoon) ++reasons;
        if (answer.numberUsed) ++reasons;
        if (answer.noHold) ++reasons;
        if (answer.holdOver) ++reasons;
        if (answer.notLater) ++reasons;
        if (reasons != 1) return;

        if (answer.tooSoon) ++refusedAsTooSoon;
        if (answer.numberUsed) ++refusedForAUsedNumber;
        if (answer.noHold) ++refusedForNoHold;
        if (answer.holdOver) ++refusedForAHoldThatIsOver;
        if (answer.notLater) ++refusedForNoLaterEnd;
    }
}
