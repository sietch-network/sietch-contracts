// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {PauseVotes} from "../src/lib/PauseVotes.sol";
import {VoteGroups} from "../src/lib/VoteGroups.sol";

/// Stands where the caller of the library will stand: it keeps the stored struct and works
/// out the group from the maps of each pause. The outsiders hold the owner seats 4, 5 and 6.
contract PauseVotesCaller {
    PauseVotes.Pauses internal pauses;

    function group(uint8 ownerSeats, uint8 watcherSeats) public pure returns (PauseVotes.Group) {
        return PauseVotes.group(ownerSeats, watcherSeats, 0x70);
    }

    function pause(uint8 ownerSeats, uint8 watcherSeats, uint64 time, uint64 length)
        external
        returns (uint64)
    {
        return PauseVotes.land(pauses, group(ownerSeats, watcherSeats), time, length);
    }

    function pauseEnd(uint64 time) external view returns (uint64) {
        return PauseVotes.pauseEnd(pauses, time);
    }

    function pausedSeconds(uint64 time) external view returns (uint64) {
        return PauseVotes.pausedSeconds(pauses, time);
    }

    /// Everything stored, to see that a refused pause changes nothing.
    function stored() external view returns (bytes32) {
        return keccak256(abi.encode(pauses.all, pauses.company, pauses.watchers));
    }

    function stretches() external view returns (uint256, uint256, uint256) {
        return (pauses.all.length, pauses.company.length, pauses.watchers.length);
    }
}

/// The rows are those of SIE-693, "Done means". Days are counted from the first pause.
/// 3 days are 259,200 seconds, 4 days 345,600, 7 days 604,800 and 30 days 2,592,000.
contract PauseVotesTest is Test {
    uint64 internal constant FIRST = 1_800_000_000;
    uint64 internal constant LONGEST = type(uint64).max;

    /// Owner maps: seats 0, 1, 2 and the outsider 4, and the 4 company seats.
    uint8 internal constant FOUR_PLUS_ONE = 0x17;
    uint8 internal constant COMPANY = 0x0f;
    uint8 internal constant THREE_WATCHERS = 0x07;

    PauseVotesCaller internal caller;

    function setUp() public {
        caller = new PauseVotesCaller();
    }

    // ---- Who pauses

    function test_4_owners_with_an_outsider_are_owners_with_an_outsider() public view {
        assertGroup(FOUR_PLUS_ONE, 0, PauseVotes.Group.OwnersWithOutsider);
    }

    function test_5_owners_with_an_outsider_are_owners_with_an_outsider() public view {
        assertGroup(0x1f, 0, PauseVotes.Group.OwnersWithOutsider);
    }

    function test_7_owners_are_owners_with_an_outsider() public view {
        assertGroup(0x7f, 0, PauseVotes.Group.OwnersWithOutsider);
    }

    function test_4_owners_without_an_outsider_are_company_owners() public view {
        assertGroup(COMPANY, 0, PauseVotes.Group.CompanyOwners);
    }

    function test_3_watchers_are_the_watchers() public view {
        assertGroup(0, THREE_WATCHERS, PauseVotes.Group.Watchers);
    }

    function test_5_watchers_are_the_watchers() public view {
        assertGroup(0, 0x1f, PauseVotes.Group.Watchers);
    }

    function test_3_owners_are_refused() public {
        assertWrongSigners(0x13, 0);
    }

    function test_2_watchers_are_refused() public {
        assertWrongSigners(0, 0x03);
    }

    function test_nobody_is_refused() public {
        assertWrongSigners(0, 0);
    }

    function test_4_owners_and_1_watcher_are_refused() public {
        assertWrongSigners(COMPANY, 0x01);
    }

    function test_1_owner_and_3_watchers_are_refused() public {
        assertWrongSigners(0x01, THREE_WATCHERS);
    }

    function test_every_pair_of_maps_is_one_group_or_refused() public view {
        for (uint8 owners = 0; owners < 128; ++owners) {
            for (uint8 watchers = 0; watchers < 32; ++watchers) {
                uint256 ownerCount = seatsIn(owners);
                uint256 watcherCount = seatsIn(watchers);
                bool fourOwners = ownerCount >= 4 && watcherCount == 0;
                bool threeWatchers = ownerCount == 0 && watcherCount >= 3;
                try caller.group(owners, watchers) returns (PauseVotes.Group group) {
                    assertTrue(fourOwners || threeWatchers);
                    if (threeWatchers) {
                        assertEq(uint256(group), uint256(PauseVotes.Group.Watchers));
                    } else if (owners & 0x70 != 0) {
                        assertEq(uint256(group), uint256(PauseVotes.Group.OwnersWithOutsider));
                    } else {
                        assertEq(uint256(group), uint256(PauseVotes.Group.CompanyOwners));
                    }
                } catch (bytes memory reason) {
                    assertFalse(fourOwners || threeWatchers);
                    assertEq(bytes4(reason), PauseVotes.WrongPauseSigners.selector);
                }
            }
        }
    }

    function test_bit_7_of_the_owners_map_is_refused() public {
        assertNoSuchOwnerSeat(0x8f, 0);
        assertNoSuchOwnerSeat(0x80, THREE_WATCHERS);
    }

    function test_bit_5_of_the_watchers_map_is_refused() public {
        assertNoSuchWatcherSeat(0, 0x27);
        assertNoSuchWatcherSeat(COMPANY, 0x20);
    }

    function test_bit_6_of_the_watchers_map_is_refused() public {
        assertNoSuchWatcherSeat(0, 0x47);
        assertNoSuchWatcherSeat(COMPANY, 0x40);
    }

    function test_bit_7_of_the_watchers_map_is_refused() public {
        assertNoSuchWatcherSeat(0, 0x87);
        assertNoSuchWatcherSeat(COMPANY, 0x80);
    }

    // ---- One pause

    function test_a_first_pause_of_1_second_ends_1_second_later() public {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, FIRST, 1), FIRST + 1);
    }

    function test_the_longest_length_by_4_plus_1_ends_at_day_7() public {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, FIRST, LONGEST), day(7));
    }

    function test_the_longest_length_by_the_company_ends_at_day_4() public {
        assertEq(caller.pause(COMPANY, 0, FIRST, LONGEST), day(4));
    }

    function test_the_longest_length_by_the_watchers_ends_at_day_3() public {
        assertEq(caller.pause(0, THREE_WATCHERS, FIRST, LONGEST), day(3));
    }

    function test_length_0_is_refused() public {
        expectNotLater(FIRST, FIRST);
        caller.pause(FOUR_PLUS_ONE, 0, FIRST, 0);
    }

    // ---- The limits

    function test_4_plus_1_pause_3_more_days_after_the_4_of_the_company() public {
        assertEq(caller.pause(COMPANY, 0, day(0), 4 days), day(4));

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(1), 7 days), day(7));
    }

    function test_the_company_is_refused_after_its_4_days() public {
        caller.pause(COMPANY, 0, day(0), 4 days);

        expectNoSecondLeft(345_600, day(4));
        caller.pause(COMPANY, 0, day(4), 1);
    }

    function test_the_company_is_refused_one_second_before_day_30() public {
        caller.pause(COMPANY, 0, day(0), 4 days);

        expectNoSecondLeft(345_600, day(30) - 1);
        caller.pause(COMPANY, 0, day(30) - 1, 4 days);
    }

    function test_the_company_pauses_4_days_again_at_day_30() public {
        caller.pause(COMPANY, 0, day(0), 4 days);

        assertEq(caller.pause(COMPANY, 0, day(30), 7 days), day(34));
    }

    function test_7_days_are_used_by_the_company_and_the_watchers() public {
        useAll7Days();

        expectNoSecondLeft(604_800, day(7));
        caller.pause(FOUR_PLUS_ONE, 0, day(7), 7 days);
    }

    function test_4_plus_1_are_refused_one_second_before_day_30() public {
        useAll7Days();

        expectNoSecondLeft(604_800, day(30) - 1);
        caller.pause(FOUR_PLUS_ONE, 0, day(30) - 1, 7 days);
    }

    function test_4_plus_1_pause_7_days_again_at_day_30() public {
        useAll7Days();

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(30), 7 days), day(37));
    }

    function test_the_watchers_are_refused_one_second_before_day_30() public {
        assertEq(caller.pause(0, THREE_WATCHERS, day(0), 3 days), day(3));

        expectNoSecondLeft(259_200, day(30) - 1);
        caller.pause(0, THREE_WATCHERS, day(30) - 1, 3 days);
    }

    function test_the_watchers_pause_3_days_again_at_day_30() public {
        caller.pause(0, THREE_WATCHERS, day(0), 3 days);

        assertEq(caller.pause(0, THREE_WATCHERS, day(30), 3 days), day(33));
    }

    function test_old_seconds_drop_out_during_a_pause_that_starts_at_day_30() public {
        twoPausesOfOwners();

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(30), 7 days), day(32));
    }

    function test_old_seconds_drop_out_during_a_pause_that_starts_at_day_31() public {
        twoPausesOfOwners();

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(31), 7 days), day(33));
    }

    function test_a_pause_of_another_group_stands_between_two_of_the_company() public {
        assertEq(caller.pause(COMPANY, 0, day(0), 4 days), day(4));
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(5), 7 days), day(8));

        assertEq(caller.pause(COMPANY, 0, day(30), 7 days), day(34));
    }

    function test_4_plus_1_are_refused_at_day_29_after_their_own_7_days() public {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(0), 7 days), day(7));

        expectNoSecondLeft(604_800, day(29));
        caller.pause(FOUR_PLUS_ONE, 0, day(29), 7 days);
    }

    function test_4_plus_1_pause_7_days_at_day_32_after_their_own_7_days() public {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(0), 7 days), day(7));

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(32), 7 days), day(39));
    }

    function test_the_end_for_4_plus_1_at_day_20_counts_the_company_and_the_watchers() public {
        companyThenWatchers();

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(20), 7 days), day(22));
    }

    function test_the_end_for_4_plus_1_at_day_28_counts_the_company_and_the_watchers() public {
        companyThenWatchers();

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(28), 7 days), day(32));
    }

    // ---- Overlapping pauses

    function test_the_watchers_pay_only_for_the_seconds_after_the_running_pause() public {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(0), 2 days), day(2));
        assertEq(caller.pause(0, THREE_WATCHERS, day(1), 3 days), day(4));

        // They have paid for 2 days, so 1 is left.
        assertEq(caller.pause(0, THREE_WATCHERS, day(4), 3 days), day(5));
    }

    function test_a_pause_that_would_not_end_later_uses_nothing_up() public {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(0), 7 days), day(7));
        bytes32 before = caller.stored();

        expectNotLater(day(2), day(7));
        caller.pause(0, THREE_WATCHERS, day(1), 1 days);

        assertEq(caller.stored(), before);
        assertEq(caller.pause(0, THREE_WATCHERS, day(30), 3 days), day(33));
    }

    function test_a_pause_that_would_end_with_the_running_one_is_refused() public {
        caller.pause(FOUR_PLUS_ONE, 0, day(0), 2 days);

        expectNotLater(day(2), day(2));
        caller.pause(FOUR_PLUS_ONE, 0, day(1), 1 days);
    }

    function test_a_pause_in_the_second_in_which_the_last_one_ends_lands() public {
        caller.pause(FOUR_PLUS_ONE, 0, day(0), 1 days);

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(1), 1 days), day(2));

        assertReads(day(1) - 1, day(2), 86_399);
        assertReads(day(1), day(2), 86_400);
        assertReads(day(1) + 1, day(2), 86_401);
        assertReads(day(2), 0, 172_800);
    }

    function test_two_overlapping_pauses_count_each_second_once() public {
        caller.pause(FOUR_PLUS_ONE, 0, day(0), 2 days);

        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(1), 3 days), day(4));

        // Before the end of the first one, at which the second starts to count.
        assertReads(day(1), day(4), 86_400);
        assertReads(day(1) + 1, day(4), 86_401);
        assertReads(day(3), day(4), 259_200);
        assertReads(day(4), 0, 345_600);
        assertReads(day(5), 0, 345_600);
    }

    function test_the_company_pays_only_for_the_seconds_after_the_running_pause() public {
        assertEq(caller.pause(0, THREE_WATCHERS, day(0), 3 days), day(3));
        assertEq(caller.pause(COMPANY, 0, day(1), 4 days), day(5));

        // They have paid for 2 days, so 2 are left.
        assertEq(caller.pause(COMPANY, 0, day(5), 4 days), day(7));
        assertEq(caller.pausedSeconds(day(10)), 604_800);
    }

    function test_4_plus_1_are_refused_when_they_would_end_before_the_running_watchers() public {
        assertEq(caller.pause(0, THREE_WATCHERS, day(0), 3 days), day(3));
        bytes32 before = caller.stored();

        expectNotLater(day(2), day(3));
        caller.pause(FOUR_PLUS_ONE, 0, day(1), 1 days);

        assertEq(caller.stored(), before);
    }

    function test_4_plus_1_are_refused_when_they_would_end_with_the_running_watchers() public {
        assertEq(caller.pause(0, THREE_WATCHERS, day(0), 3 days), day(3));
        bytes32 before = caller.stored();

        expectNotLater(day(3), day(3));
        caller.pause(FOUR_PLUS_ONE, 0, day(1), 2 days);

        assertEq(caller.stored(), before);
    }

    // ---- What is read

    function test_a_pause_of_3_days_is_read_up_to_its_end() public {
        caller.pause(FOUR_PLUS_ONE, 0, FIRST, 3 days);

        assertReads(FIRST, day(3), 0);
        assertReads(day(3) - 1, day(3), 259_199);
        assertReads(day(3), 0, 259_200);
        assertReads(day(4), 0, 259_200);
    }

    function test_nothing_is_paused_before_any_pause() public view {
        assertReads(FIRST, 0, 0);
    }

    function test_the_end_and_the_paused_seconds_of_one_pause() public {
        caller.pause(FOUR_PLUS_ONE, 0, FIRST, 1 days);

        assertReads(FIRST, day(1), 0);
        assertReads(day(1) - 1, day(1), 86_399);
        assertReads(day(1), 0, 86_400);
        assertReads(day(2), 0, 86_400);
    }

    // ---- Helpers

    function day(uint64 number) internal pure returns (uint64) {
        return FIRST + number * 86_400;
    }

    /// Company owners at day 0 for 4 days, then the watchers at day 4 for 3.
    function useAll7Days() internal {
        assertEq(caller.pause(COMPANY, 0, day(0), 4 days), day(4));
        assertEq(caller.pause(0, THREE_WATCHERS, day(4), 3 days), day(7));
    }

    /// 4+1 at day 0 for 2 days and at day 10 for 5.
    function twoPausesOfOwners() internal {
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(0), 2 days), day(2));
        assertEq(caller.pause(FOUR_PLUS_ONE, 0, day(10), 5 days), day(15));
    }

    /// Company owners at day 0 for 2 days, then the watchers at day 10 for 3.
    function companyThenWatchers() internal {
        assertEq(caller.pause(COMPANY, 0, day(0), 2 days), day(2));
        assertEq(caller.pause(0, THREE_WATCHERS, day(10), 3 days), day(13));
    }

    function assertReads(uint64 time, uint64 end, uint64 paused) internal view {
        assertEq(caller.pauseEnd(time), end, "end of the running pause");
        assertEq(caller.pausedSeconds(time), paused, "paused seconds");
    }

    function assertGroup(uint8 ownerSeats, uint8 watcherSeats, PauseVotes.Group group)
        internal
        view
    {
        assertEq(uint256(caller.group(ownerSeats, watcherSeats)), uint256(group));
    }

    function assertWrongSigners(uint8 ownerSeats, uint8 watcherSeats) internal {
        vm.expectRevert(
            abi.encodeWithSelector(PauseVotes.WrongPauseSigners.selector, ownerSeats, watcherSeats)
        );
        caller.group(ownerSeats, watcherSeats);
    }

    function assertNoSuchOwnerSeat(uint8 ownerSeats, uint8 watcherSeats) internal {
        vm.expectRevert(abi.encodeWithSelector(VoteGroups.NoSuchOwnerSeat.selector, ownerSeats));
        caller.group(ownerSeats, watcherSeats);
    }

    function assertNoSuchWatcherSeat(uint8 ownerSeats, uint8 watcherSeats) internal {
        vm.expectRevert(abi.encodeWithSelector(VoteGroups.NoSuchWatcherSeat.selector, watcherSeats));
        caller.group(ownerSeats, watcherSeats);
    }

    function expectNotLater(uint64 askedEnd, uint64 start) internal {
        vm.expectRevert(abi.encodeWithSelector(PauseVotes.PauseNotLater.selector, askedEnd, start));
    }

    function expectNoSecondLeft(uint64 limit, uint64 start) internal {
        vm.expectRevert(abi.encodeWithSelector(PauseVotes.NoPauseSecondLeft.selector, limit, start));
    }

    function seatsIn(uint8 map) internal pure returns (uint256 seats) {
        for (uint256 seat = 0; seat < 8; ++seat) {
            if (map & (1 << seat) != 0) ++seats;
        }
    }
}

/// Many short pauses must not make a later one dear. A walk over 1,000 stretches reads
/// 1,000 cold storage places of 2,100 gas each, more than 2,000,000 gas. The gas is that of
/// a call to the test's caller, not to the root contract.
/// forge-config: default.isolate = true
contract PauseVotesGasTest is Test {
    uint64 internal constant FIRST = 1_800_000_000;
    uint256 internal constant SHORT_PAUSES = 1000;

    PauseVotesCaller internal caller;

    function setUp() public {
        caller = new PauseVotesCaller();
    }

    function test_after_1_000_pauses_of_the_watchers_a_pause_of_7_days_lands() public {
        shortPauses(0, 0x07);
        assertStretches(1000, 0, 1000);

        // 1,000 of the 604,800 shared seconds are used, and the pause starts at 12,000.
        assertEq(caller.pause(0x17, 0, FIRST + 12_000, 7 days), FIRST + 615_800);
        assertCheap("the pause after them");
    }

    /// Both lists that are searched hold 1,000 stretches.
    function test_after_1_000_pauses_of_the_company_its_next_one_lands() public {
        shortPauses(0x0f, 0);
        assertStretches(1000, 1000, 0);

        // 1,000 of the 345,600 seconds of the company are used.
        assertEq(caller.pause(0x0f, 0, FIRST + 12_000, 7 days), FIRST + 356_600);
        assertCheap("the pause after them");
    }

    /// One pause of a second in every block of 12 seconds, so that no two are joined.
    function shortPauses(uint8 ownerSeats, uint8 watcherSeats) internal {
        caller.pause(ownerSeats, watcherSeats, FIRST, 1);
        emit log_named_uint("gas of the first pause", vm.lastFrameGas().gasTotalUsed);
        for (uint64 i = 1; i < SHORT_PAUSES; ++i) {
            caller.pause(ownerSeats, watcherSeats, FIRST + i * 12, 1);
        }
    }

    function assertCheap(string memory what) internal {
        Vm.Gas memory gas = vm.lastFrameGas();
        emit log_named_uint(what, gas.gasTotalUsed);
        assertLt(gas.gasTotalUsed, 250_000);
    }

    function assertStretches(uint256 all, uint256 company, uint256 watchers) internal view {
        (uint256 inAll, uint256 inCompany, uint256 inWatchers) = caller.stretches();
        assertEq(inAll, all, "all");
        assertEq(inCompany, company, "company");
        assertEq(inWatchers, watchers, "watchers");
    }
}

/// Random runs of pauses by all three groups. The second model does not use the library: it
/// keeps a list of every accepted pause with the seconds that it added, and adds up how many
/// of them a window of 30 days holds.
contract PauseVotesRunsTest is Test {
    uint256 internal constant ROUNDS = 48;
    /// For the test that counts what the runs reach. Its runs are those of the fuzz test
    /// with seeds of its own.
    uint256 internal constant COUNTED_RUNS = 64;
    uint64 internal constant FIRST = 1_800_000_000;
    uint64 internal constant WINDOW = 2_592_000;

    /// The groups of the list, and the maps that are none.
    uint256 internal constant WITH_OUTSIDER = 0;
    uint256 internal constant COMPANY = 1;
    uint256 internal constant WATCHERS = 2;
    uint256 internal constant NOBODY = 3;

    /// Bits that say which limits some window breaks.
    uint256 internal constant SHARED_LIMIT = 1;
    uint256 internal constant COMPANY_LIMIT = 2;
    uint256 internal constant WATCHERS_LIMIT = 4;

    /// A pause adds the seconds from `start` up to `end`.
    struct Accepted {
        uint256 group;
        uint64 start;
        uint64 end;
    }

    struct Run {
        PauseVotesCaller caller;
        Accepted[] list;
        uint256 count;
        uint64 time;
    }

    struct Step {
        uint8 ownerSeats;
        uint8 watcherSeats;
        uint64 time;
        uint64 length;
    }

    uint256 internal refusedSigners;
    uint256 internal refusedAsNotLater;
    /// Refusals and shortened ends for one limit alone, by the limit's bit.
    mapping(uint256 limit => uint256 times) internal refusedBy;
    mapping(uint256 limit => uint256 times) internal cutBy;
    /// Pauses during which a second of an earlier one leaves the window, and those of them
    /// whose end was cut short.
    uint256 internal droppedOut;
    uint256 internal droppedOutAndCut;
    uint256 internal lengthenedAnotherGroup;

    function testFuzz_the_library_and_the_list_agree_after_every_step(uint256[ROUNDS] calldata seeds)
        public
    {
        run(seeds);
    }

    function test_the_random_runs_reach_each_refusal_and_each_limit() public {
        for (uint256 count = 0; count < COUNTED_RUNS; ++count) {
            // A call of its own, so that the memory of one run is gone before the next.
            this.runWithSeedsOf(count);
        }

        assertReached(refusedSigners, "refused signers");
        assertReached(refusedAsNotLater, "not later");
        assertReached(refusedBy[SHARED_LIMIT], "refused by the shared limit");
        assertReached(refusedBy[COMPANY_LIMIT], "refused by the company's limit");
        assertReached(refusedBy[WATCHERS_LIMIT], "refused by the watchers' limit");
        assertReached(cutBy[SHARED_LIMIT], "cut by the shared limit");
        assertReached(cutBy[COMPANY_LIMIT], "cut by the company's limit");
        assertReached(cutBy[WATCHERS_LIMIT], "cut by the watchers' limit");
        assertReached(droppedOut, "an old pause drops out during the new one");
        assertReached(droppedOutAndCut, "an old pause drops out and the end is cut");
        assertReached(lengthenedAnotherGroup, "a running pause of another group made longer");
    }

    function runWithSeedsOf(uint256 count) external {
        uint256[ROUNDS] memory seeds;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            seeds[round] = uint256(keccak256(abi.encode(count, round)));
        }
        run(seeds);
    }

    function run(uint256[ROUNDS] memory seeds) internal {
        Run memory state = Run(new PauseVotesCaller(), new Accepted[](ROUNDS), 0, FIRST);
        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            takeStep(state, nextStep(state, uint256(keccak256(abi.encode(seeds[round])))));
        }
    }

    function takeStep(Run memory state, Step memory step) internal {
        bytes32 before = state.caller.stored();
        uint64 runningEnd = endOfAll(state);
        uint64 start = step.time > runningEnd ? step.time : runningEnd;

        try state.caller.pause(step.ownerSeats, step.watcherSeats, step.time, step.length) returns (
            uint64 end
        ) {
            accept(state, step, start, end);
        } catch (bytes memory reason) {
            assertEq(reason, refusal(state, step, start), "refused for another reason");
            assertEq(state.caller.stored(), before, "a refused pause changed something");
        }
        state.time = step.time;
        assertReadsByList(state);
    }

    /// The list takes the pause and checks the end that the library gave.
    function accept(Run memory state, Step memory step, uint64 start, uint64 end) internal {
        uint256 group = groupOf(step);
        uint256 asked = uint256(step.time) + step.length;
        assertTrue(group != NOBODY, "accepted from nobody");
        assertGt(end, start, "no second added");
        assertLe(end, asked, "longer than asked");

        state.list[state.count++] = Accepted(group, start, end);
        assertEq(broken(state), 0, "a window of 30 days holds too much");

        if (end < asked) {
            state.list[state.count - 1].end = end + 1;
            uint256 limits = broken(state);
            state.list[state.count - 1].end = end;
            assertTrue(limits != 0, "cut short without need");
            ++cutBy[limits];
        }
        countCases(state, step, start, end);
    }

    /// Counts two cases from the list, whose newest entry is the pause just accepted.
    function countCases(Run memory state, Step memory step, uint64 start, uint64 end) internal {
        bool drops = false;
        for (uint256 i = 0; i + 1 < state.count; ++i) {
            Accepted memory old = state.list[i];
            // A second in [start - 30 days, end - 30 days) leaves the window during the pause.
            if (old.start < end - WINDOW && old.end > start - WINDOW) drops = true;
            // Only one pause ends where the running one does.
            if (step.time < start && old.end == start && old.group != groupOf(step)) {
                ++lengthenedAnotherGroup;
            }
        }
        if (!drops) return;
        ++droppedOut;
        if (end < uint256(step.time) + step.length) ++droppedOutAndCut;
    }

    /// The error that the list expects for a pause that the library refused.
    function refusal(Run memory state, Step memory step, uint64 start)
        internal
        returns (bytes memory)
    {
        uint256 group = groupOf(step);
        if (group == NOBODY) {
            ++refusedSigners;
            return abi.encodeWithSelector(
                PauseVotes.WrongPauseSigners.selector, step.ownerSeats, step.watcherSeats
            );
        }
        uint256 asked = uint256(step.time) + step.length;
        if (asked <= start) {
            ++refusedAsNotLater;
            return abi.encodeWithSelector(PauseVotes.PauseNotLater.selector, asked, start);
        }

        state.list[state.count] = Accepted(group, start, start + 1);
        ++state.count;
        uint256 limits = broken(state);
        --state.count;
        assertTrue(limits != 0, "refused although a second is left");
        ++refusedBy[limits];

        uint64 limit = 604_800;
        if (limits & SHARED_LIMIT == 0) limit = group == COMPANY ? 345_600 : 259_200;
        return abi.encodeWithSelector(PauseVotes.NoPauseSecondLeft.selector, limit, start);
    }

    /// Which limits are broken by some window of 30 days that holds a second of the newest
    /// pause. Every other window holds what it held before. A window holds most where it ends
    /// with a pause or begins with one, so only those are added up.
    function broken(Run memory state) internal pure returns (uint256 limits) {
        uint64 newest = state.list[state.count - 1].start;
        for (uint256 i = 0; i < state.count; ++i) {
            uint64 end = state.list[i].end;
            if (end > newest) limits |= brokenBefore(state, end);
            end = state.list[i].start + WINDOW;
            if (end > newest) limits |= brokenBefore(state, end);
        }
    }

    /// Which limits the window of 30 days before `end` breaks.
    function brokenBefore(Run memory state, uint64 end) internal pure returns (uint256 limits) {
        uint64 from = end - WINDOW;
        uint256[3] memory held;
        uint256 all;
        for (uint256 i = 0; i < state.count; ++i) {
            Accepted memory old = state.list[i];
            uint64 first = old.start > from ? old.start : from;
            uint64 last = old.end < end ? old.end : end;
            if (last <= first) continue;
            all += last - first;
            held[old.group] += last - first;
        }
        if (all > 604_800) limits |= SHARED_LIMIT;
        if (held[COMPANY] > 345_600) limits |= COMPANY_LIMIT;
        if (held[WATCHERS] > 259_200) limits |= WATCHERS_LIMIT;
    }

    function endOfAll(Run memory state) internal pure returns (uint64 end) {
        for (uint256 i = 0; i < state.count; ++i) {
            if (state.list[i].end > end) end = state.list[i].end;
        }
    }

    /// Reads at the time of the step and around the end of the running pause.
    function assertReadsByList(Run memory state) internal view {
        uint64 end = endOfAll(state);
        assertReadByList(state, state.time);
        assertReadByList(state, state.time + 1);
        if (end > state.time) {
            assertReadByList(state, state.time + (end - state.time) / 2);
            assertReadByList(state, end - 1);
            assertReadByList(state, end);
            assertReadByList(state, end + 1);
        }
    }

    function assertReadByList(Run memory state, uint64 time) internal view {
        uint64 end = endOfAll(state);
        uint64 paused = 0;
        for (uint256 i = 0; i < state.count; ++i) {
            Accepted memory old = state.list[i];
            if (time <= old.start) continue;
            paused += (time < old.end ? time : old.end) - old.start;
        }
        assertEq(state.caller.pauseEnd(time), end > time ? end : 0, "end of the running pause");
        assertEq(state.caller.pausedSeconds(time), paused, "paused seconds");
    }

    /// Who the maps of a step are, by counting their seats.
    function groupOf(Step memory step) internal pure returns (uint256) {
        uint256 owners = 0;
        uint256 watchers = 0;
        for (uint256 seat = 0; seat < 7; ++seat) {
            if (step.ownerSeats & (1 << seat) != 0) ++owners;
            if (step.watcherSeats & (1 << seat) != 0) ++watchers;
        }
        if (owners >= 4 && watchers == 0) {
            return step.ownerSeats & 0x70 != 0 ? WITH_OUTSIDER : COMPANY;
        }
        return owners == 0 && watchers >= 3 ? WATCHERS : NOBODY;
    }

    function nextStep(Run memory state, uint256 choice) internal pure returns (Step memory step) {
        (step.ownerSeats, step.watcherSeats) = someMaps(choice);
        step.time = someTime(state, choice >> 32);
        step.length = someLength(state, step.time, choice >> 128);
    }

    /// Each group equally often, and now and then maps that are none.
    function someMaps(uint256 choice) internal pure returns (uint8, uint8) {
        uint8[4] memory withOutsider = [0x17, 0x1f, 0x7f, 0x78];
        uint8[4] memory watchers = [0x07, 0x1c, 0x1f, 0x15];
        uint256 which = (choice >> 8) % 4;
        if (choice % 16 == 0) {
            uint8[4] memory ownersOfNobody = [0x07, 0x00, 0x0f, 0x01];
            uint8[4] memory watchersOfNobody = [0x00, 0x03, 0x01, 0x07];
            return (ownersOfNobody[which], watchersOfNobody[which]);
        }
        uint256 group = (choice >> 16) % 3;
        if (group == WITH_OUTSIDER) return (withOutsider[which], 0);
        if (group == COMPANY) return (0x0f, 0);
        return (0, watchers[which]);
    }

    /// The same block, a later one, or a second beside or at an edge: the end of the running
    /// pause, or 30 days after an earlier pause began or ended.
    function someTime(Run memory state, uint256 choice) internal pure returns (uint64) {
        uint256 kind = choice % 16;
        uint256 size = choice >> 16;
        if (kind == 0) return state.time;
        if (kind == 1) return state.time + 1;
        if (kind <= 5) return state.time + uint64(size % 2 days);
        if (kind <= 7) return state.time + uint64(size % 35 days);
        if (state.count == 0) return state.time + uint64(size % 1 days);

        Accepted memory old = state.list[(choice >> 24) % state.count];
        uint64 edge = endOfAll(state);
        if (kind >= 10) edge = (kind <= 12 ? old.start : old.end) + WINDOW;
        edge = edge + uint64((choice >> 40) % 3) - 1;
        return edge < state.time ? state.time : edge;
    }

    /// 0 to 8 days, often a limit, a second beside it, or an end beside the running one.
    function someLength(Run memory state, uint64 time, uint256 choice)
        internal
        pure
        returns (uint64)
    {
        uint64[6] memory exact = [uint64(1), 1 days, 3 days, 4 days, 7 days, 8 days];
        uint256 kind = choice % 8;
        uint256 size = choice >> 8;
        if (kind == 0) return uint64(size % 2);
        if (kind == 1) return exact[size % 6];
        if (kind == 2) return exact[size % 5 + 1] - 1;
        uint64 end = endOfAll(state);
        if (kind == 3 && end > time) return end - time + uint64(size % 3) - 1;
        if (kind <= 5) return uint64(size % 1 days);
        return uint64(size % (8 days + 1));
    }

    function assertReached(uint256 times, string memory what) internal {
        emit log_named_uint(what, times);
        assertGe(times, 3, what);
    }
}
