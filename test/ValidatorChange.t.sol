// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {ValidatorChange} from "../src/lib/ValidatorChange.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract ValidatorChangeHarness {
    function startTimeFor(uint64 approvalTime) external pure returns (uint64) {
        return ValidatorChange.startTimeFor(approvalTime);
    }

    function nextSetToName(ValidatorChange.Change memory change, uint64 ethereumBlockTime)
        external
        pure
        returns (bytes32)
    {
        return ValidatorChange.nextSetToName(change, ethereumBlockTime);
    }

    function checkCancel(ValidatorChange.Change memory change, uint64 time) external pure {
        ValidatorChange.checkCancel(change, time);
    }

    function canComplete(
        ValidatorChange.Change memory change,
        uint16 kind,
        bytes32 nextSetHash,
        uint64 landedAt
    ) external pure returns (bool) {
        return ValidatorChange.canComplete(change, kind, nextSetHash, landedAt);
    }

    function takeoverTime(ValidatorChange.Change memory change, uint64 finishTime)
        external
        pure
        returns (uint64)
    {
        return ValidatorChange.takeoverTime(change, finishTime);
    }
}

/// The times of SIE-618, with S for the start time: 25 days are 2,160,000 seconds, day 18 is
/// S - 604,800 and day 19 is S - 518,400.
contract ValidatorChangeTest is Test {
    uint64 internal constant S = 1_800_000_000;
    bytes32 internal constant NEW_SET = keccak256("the new set");
    bytes32 internal constant THIRD_SET = keccak256("a third set");
    uint16 internal constant REPEAT = 3;

    struct Root {
        uint16 kind;
        bytes32 nextSet;
        uint64 landedAt;
        uint64 finishedAt;
    }

    ValidatorChangeHarness internal harness;

    function setUp() public {
        harness = new ValidatorChangeHarness();
    }

    // ---- Question 1: the start time

    function test_the_start_time_is_2160000_seconds_after_the_last_approval() public view {
        assertEq(harness.startTimeFor(1_800_000_000), 1_802_160_000);
    }

    function test_the_latest_approvals_whose_start_time_fits_are_accepted() public view {
        uint64 max = type(uint64).max;
        assertEq(harness.startTimeFor(max - 2_160_001), max - 1);
        assertEq(harness.startTimeFor(max - 2_160_000), max);
    }

    function test_an_approval_whose_start_time_no_longer_fits_is_refused() public {
        uint64 max = type(uint64).max;
        vm.expectRevert(
            abi.encodeWithSelector(
                ValidatorChange.StartTimeTooLate.selector, max - 2_159_999, max - 2_160_000
            )
        );
        harness.startTimeFor(max - 2_159_999);
    }

    // ---- Question 2: the next set that a named block asks for

    function test_a_named_block_before_day_18_asks_for_no_next_set() public view {
        assertEq(harness.nextSetToName(running(S), S - 604_801), bytes32(0));
    }

    function test_a_named_block_from_day_18_on_asks_for_the_new_set() public view {
        assertEq(harness.nextSetToName(running(S), S - 604_800), NEW_SET);
        assertEq(harness.nextSetToName(running(S), S - 604_799), NEW_SET);
        assertEq(harness.nextSetToName(running(S), S), NEW_SET);
        assertEq(harness.nextSetToName(running(S), S + 31_536_000), NEW_SET);
        assertEq(harness.nextSetToName(running(S), type(uint64).max), NEW_SET);
    }

    function testFuzz_no_named_block_asks_for_a_next_set_while_no_change_is_running(uint64 time)
        public
        view
    {
        assertEq(harness.nextSetToName(running(0), time), bytes32(0));
    }

    // ---- Question 3: whether 4+1 can still cancel

    function test_a_change_can_be_cancelled_one_second_before_day_18() public view {
        harness.checkCancel(running(S), S - 604_801);
    }

    function test_a_cancel_from_day_18_on_is_refused() public {
        expectCancelTooLate(S - 604_800, S);
        harness.checkCancel(running(S), S - 604_800);
        expectCancelTooLate(S - 604_799, S);
        harness.checkCancel(running(S), S - 604_799);
        expectCancelTooLate(S, S);
        harness.checkCancel(running(S), S);
        expectCancelTooLate(type(uint64).max, S);
        harness.checkCancel(running(S), type(uint64).max);
    }

    function test_there_is_nothing_to_cancel_while_no_change_is_running() public {
        vm.expectRevert(ValidatorChange.NoChangeRunning.selector);
        harness.checkCancel(running(0), 0);
        vm.expectRevert(ValidatorChange.NoChangeRunning.selector);
        harness.checkCancel(running(0), S);
    }

    // ---- In every second, 4+1 can cancel or a named block names the new set, never both

    function test_exactly_one_of_cancel_and_naming_holds_around_day_18() public view {
        assertExactlyOne(S, S - 604_801);
        assertExactlyOne(S, S - 604_800);
        assertExactlyOne(S, S - 604_799);
    }

    /// Random times almost never fall near day 18, so each run also takes a time that does.
    function testFuzz_exactly_one_of_cancel_and_naming_holds(
        uint64 startTime,
        uint64 time,
        uint8 offset
    ) public view {
        startTime = uint64(bound(startTime, 1, type(uint64).max));
        assertExactlyOne(startTime, time);
        // From 128 seconds before day 18 to 127 seconds after it, and not before second 0.
        uint256 shifted = uint256(startTime) + offset;
        assertExactlyOne(startTime, shifted < 604_928 ? 0 : uint64(shifted - 604_928));
    }

    function assertExactlyOne(uint64 startTime, uint64 time) internal view {
        bool cancels;
        try harness.checkCancel(running(startTime), time) {
            cancels = true;
        } catch (bytes memory reason) {
            assertEq(
                reason,
                abi.encodeWithSelector(ValidatorChange.CancelTooLate.selector, time, startTime)
            );
        }
        bool names = harness.nextSetToName(running(startTime), time) == NEW_SET;
        assertTrue(cancels != names, "cancel and naming are both possible or both impossible");
    }

    function expectCancelTooLate(uint64 time, uint64 startTime) internal {
        vm.expectRevert(
            abi.encodeWithSelector(ValidatorChange.CancelTooLate.selector, time, startTime)
        );
    }

    // ---- Question 4: whether a root can complete the handover. The kinds are 1 normal,
    // ---- 2 replacement, 3 repeat and 4 last.

    function test_a_root_that_landed_before_day_19_does_not_complete_the_handover() public view {
        assertFalse(harness.canComplete(running(S), 1, NEW_SET, S - 518_401));
    }

    function test_a_root_that_landed_from_day_19_on_completes_the_handover() public view {
        assertTrue(harness.canComplete(running(S), 1, NEW_SET, S - 518_400));
        assertTrue(harness.canComplete(running(S), 1, NEW_SET, S - 518_399));
        assertTrue(harness.canComplete(running(S), 1, NEW_SET, S));
        assertTrue(harness.canComplete(running(S), 1, NEW_SET, type(uint64).max));
    }

    function test_a_replacement_and_a_last_root_complete_the_handover() public view {
        assertTrue(harness.canComplete(running(S), 2, NEW_SET, S - 518_400));
        assertTrue(harness.canComplete(running(S), 4, NEW_SET, S - 518_400));
    }

    function test_a_repeat_never_completes_the_handover() public view {
        assertFalse(harness.canComplete(running(S), 3, NEW_SET, S - 518_400));
        // Day 20 and long after the start time.
        assertFalse(harness.canComplete(running(S), 3, NEW_SET, S - 432_000));
        assertFalse(harness.canComplete(running(S), 3, NEW_SET, S + 31_536_000));
    }

    function test_a_root_from_day_19_on_that_names_no_set_does_not_complete() public view {
        assertFalse(harness.canComplete(running(S), 1, bytes32(0), S - 518_400));
    }

    function test_a_root_from_day_19_on_that_names_a_third_set_does_not_complete() public view {
        assertFalse(harness.canComplete(running(S), 1, THIRD_SET, S - 518_400));
    }

    function test_no_root_completes_a_handover_while_no_change_is_running() public view {
        assertFalse(harness.canComplete(running(0), 1, NEW_SET, 0));
        assertFalse(harness.canComplete(running(0), 1, NEW_SET, S));
    }

    // ---- Question 5: when the new set takes over

    function test_a_root_that_finishes_on_day_22_lets_the_new_set_take_over_at_the_start_time()
        public
        view
    {
        assertEq(harness.takeoverTime(running(S), S - 259_200), S);
    }

    function test_a_root_that_finishes_before_or_in_the_second_of_the_start_time_keeps_it()
        public
        view
    {
        assertEq(harness.takeoverTime(running(S), S - 1), S);
        assertEq(harness.takeoverTime(running(S), S), S);
    }

    function test_a_root_that_finishes_after_the_start_time_delays_the_takeover() public view {
        assertEq(harness.takeoverTime(running(S), S + 1), S + 1);
        // Day 27 and day 34.
        assertEq(harness.takeoverTime(running(S), S + 172_800), S + 172_800);
        assertEq(harness.takeoverTime(running(S), S + 777_600), S + 777_600);
        assertEq(harness.takeoverTime(running(S), type(uint64).max), type(uint64).max);
    }

    function test_there_is_no_takeover_while_no_change_is_running() public {
        vm.expectRevert(ValidatorChange.NoChangeRunning.selector);
        harness.takeoverTime(running(0), 0);
        vm.expectRevert(ValidatorChange.NoChangeRunning.selector);
        harness.takeoverTime(running(0), S);
    }

    // ---- Start times that no real block gives

    /// Day 18 and day 19 of this change lie before second 0, so every time is past both.
    function test_a_start_time_of_1_gives_right_answers() public {
        assertDay18BeforeSecond0(1);
        assertTrue(harness.canComplete(running(1), 1, NEW_SET, 0));
    }

    /// Day 18 of this change lies before second 0, and day 19 is second 86,399.
    function test_a_start_time_of_604799_gives_right_answers() public {
        assertDay18BeforeSecond0(604_799);
        assertFalse(harness.canComplete(running(604_799), 1, NEW_SET, 86_398));
        assertTrue(harness.canComplete(running(604_799), 1, NEW_SET, 86_399));
    }

    function assertDay18BeforeSecond0(uint64 startTime) internal {
        ValidatorChange.Change memory change = running(startTime);
        assertEq(harness.nextSetToName(change, 0), NEW_SET);
        expectCancelTooLate(0, startTime);
        harness.checkCancel(change, 0);
        assertEq(harness.takeoverTime(change, 0), startTime);
    }

    // ---- Random chains of roots against a second model of SIE-265 rules 4 and 6

    function testFuzz_a_random_chain_has_the_takeover_of_the_second_model(
        uint64 startTime,
        uint256 seed
    ) public view {
        startTime = realStartTime(startTime);
        assertSameTakeover(randomChain(startTime, seed), startTime);
    }

    function testFuzz_a_chain_in_which_only_a_repeat_names_the_new_set_has_no_takeover(
        uint64 startTime,
        uint256 seed
    ) public view {
        startTime = realStartTime(startTime);
        Root[] memory chain = randomChain(startTime, seed);
        for (uint256 i; i < chain.length; ++i) {
            if (chain[i].kind != REPEAT && chain[i].nextSet == NEW_SET) {
                chain[i].nextSet = THIRD_SET;
            }
        }
        // So that one repeat names it in every chain: the highest root, which landed last.
        chain[chain.length - 1].kind = REPEAT;
        chain[chain.length - 1].nextSet = NEW_SET;

        (bool found,) = assertSameTakeover(chain, startTime);
        assertFalse(found);
    }

    /// Roots from day 19 on are repeats or name another set. Earlier ones are left as drawn.
    function testFuzz_a_chain_in_which_no_root_completes_the_handover_has_no_takeover(
        uint64 startTime,
        uint256 seed
    ) public view {
        startTime = realStartTime(startTime);
        Root[] memory chain = randomChain(startTime, seed);
        for (uint256 i; i < chain.length; ++i) {
            if (chain[i].landedAt >= startTime - 518_400 && chain[i].kind != REPEAT) {
                chain[i].nextSet = i % 2 == 0 ? bytes32(0) : THIRD_SET;
            }
        }

        (bool found,) = assertSameTakeover(chain, startTime);
        assertFalse(found);
    }

    /// Without this, chains that all give one answer would pass the comparison above.
    function test_the_random_chains_give_every_kind_of_answer() public view {
        uint256 none;
        uint256 atStartTime;
        uint256 later;
        for (uint256 seed; seed < 200; ++seed) {
            uint256 mixed = uint256(keccak256(abi.encode(seed)));
            (bool found, uint64 at) = assertSameTakeover(randomChain(S, mixed), S);
            if (!found) ++none;
            else if (at == S) ++atStartTime;
            else ++later;
        }
        assertGe(none, 20, "chains without a takeover");
        assertGe(atStartTime, 20, "takeovers at the start time");
        assertGe(later, 20, "takeovers after the start time");
    }

    /// A start time that a real approval gives, with room for the times of a chain after it.
    function realStartTime(uint64 startTime) internal pure returns (uint64) {
        return uint64(bound(startTime, 2_160_000, type(uint64).max - 31_536_000));
    }

    /// 1 to 8 roots by height, landing from shortly before day 19 on, often seconds apart. A
    /// root finishes within a second of the start time or 3 to 6 days after it landed, and
    /// never before its parent (ADR-116 point 6).
    function randomChain(uint64 startTime, uint256 seed)
        internal
        pure
        returns (Root[] memory chain)
    {
        chain = new Root[](1 + seed % 8);
        uint256 early = uint256(keccak256(abi.encode(seed, "first landing")));
        uint64 landedAt = startTime - 518_400
            - uint64(early % 4 == 0 ? (early >> 8) % 259_200 : (early >> 8) % 4);
        uint64 finishedAt;
        for (uint256 i; i < chain.length; ++i) {
            uint256 draw = uint256(keccak256(abi.encode(seed, i)));
            uint256 step = (draw >> 16) % 4;
            landedAt += uint64(step < 3 ? step : (draw >> 24) % 172_800);
            uint64 own = (draw >> 64) % 4 == 0
                ? startTime - 1 + uint64((draw >> 128) % 3)
                : landedAt + 259_200 + uint64((draw >> 128) % 259_201);
            if (own < landedAt) own = landedAt;
            if (own > finishedAt) finishedAt = own;
            uint256 names = (draw >> 8) % 4;
            chain[i] = Root({
                kind: uint16(1 + draw % 4),
                nextSet: names == 0 ? bytes32(0) : names == 1 ? THIRD_SET : NEW_SET,
                landedAt: landedAt,
                finishedAt: finishedAt
            });
        }
    }

    /// The takeover as a caller of the library finds it and as the second model does.
    function assertSameTakeover(Root[] memory chain, uint64 startTime)
        internal
        view
        returns (bool found, uint64 at)
    {
        (found, at) = takeoverByLibrary(chain, startTime);
        (bool expected, uint64 expectedAt) = takeoverBySecondModel(chain, startTime);
        assertEq(found, expected, "whether there is a takeover");
        assertEq(at, expectedAt, "the takeover");
        if (found) assertGe(at, startTime, "a takeover before the start time");
    }

    /// The lowest root that can complete the handover gives the finishing time.
    function takeoverByLibrary(Root[] memory chain, uint64 startTime)
        internal
        view
        returns (bool, uint64)
    {
        ValidatorChange.Change memory change = running(startTime);
        for (uint256 i; i < chain.length; ++i) {
            Root memory root = chain[i];
            if (harness.canComplete(change, root.kind, root.nextSet, root.landedAt)) {
                return (true, harness.takeoverTime(change, root.finishedAt));
            }
        }
        return (false, 0);
    }

    /// The words of SIE-265, without the library. Rule 4: the new set takes over on day 25, or
    /// when a finished root that landed on day 19 or later names it, if that is later. Rule 6:
    /// a repeat cannot complete a handover. "When" is the earliest such finishing time of all
    /// roots, from the lowest height up.
    function takeoverBySecondModel(Root[] memory chain, uint64 startTime)
        internal
        pure
        returns (bool found, uint64 at)
    {
        uint64 day19 = startTime - 518_400;
        for (uint256 i; i < chain.length; ++i) {
            Root memory root = chain[i];
            if (root.kind == REPEAT || root.nextSet != NEW_SET || root.landedAt < day19) continue;
            if (!found || root.finishedAt < at) at = root.finishedAt;
            found = true;
        }
        if (found && at < startTime) at = startTime;
    }

    /// A change with the hash of the new set and the start time `startTime`.
    function running(uint64 startTime) internal pure returns (ValidatorChange.Change memory) {
        return ValidatorChange.Change({newSetHash: NEW_SET, startTime: startTime});
    }
}
