// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DailyLimits} from "../src/lib/DailyLimits.sol";
import {PayoutTurn} from "../src/lib/PayoutTurn.sol";
import {PayoutTurnHarness, RefusingReceiver} from "./utils/PayoutTurnHarness.sol";
import {TurnInWords} from "./utils/TurnInWords.sol";

/// Random histories of one vault: deposits, Quick lines, debts of both sides and all sizes
/// that are sent again and again, listed receivers, receivers who refuse, pauses, changes
/// of "released" and, rarely, money that leaves outside the rules.
///
/// Every step is made in the library and in the second program, `TurnInWords`. After every
/// step both have the same seven values of the view, the same waiting, `open` and `since` in
/// each queue, and for each debt the same place, with what is left of it and what is ahead
/// of it. After every payment the limits are checked from the raw records, with B of the
/// slow program: all routes together, Quick, the pool that paid, and users' money.
contract PayoutTurnRunsTest is Test {
    using TurnInWords for TurnInWords.Vault;

    uint256 internal constant ROUNDS = 40;
    /// For the test that counts what the runs reach, with seeds of its own.
    uint256 internal constant COUNTED_RUNS = 32;
    /// 1 January 2027, 00:00 UTC.
    uint48 internal constant START = 1_798_761_600;

    struct Known {
        bytes32 key;
        uint8 side;
        uint96 whole;
    }

    struct Run {
        uint48 time;
        /// The first deposit. Amounts are drawn in proportion to it.
        uint96 base;
        uint96 largestSmall;
        uint64 paused;
        bool released;
        /// In 1 run of 4 most debts are new and small, and two of them are more than the
        /// small pool, so that small debts are paid from the large pool too.
        bool mostlySmall;
        uint256 count;
        Known[ROUNDS] debts;
        TurnInWords.Vault words;
    }

    PayoutTurnHarness internal vault;
    address internal receiver = makeAddr("receiver");
    RefusingReceiver internal refuser;

    uint256 internal payments;
    uint256 internal partPayments;
    uint256 internal placesGiven;
    uint256 internal passedByTime;
    uint256 internal refusalsReached;
    uint256 internal refusalsNotReached;
    uint256 internal failures;
    uint256 internal pausesWhileWaiting;
    uint256 internal releasedChanges;
    uint256 internal smallFromLarge;
    uint256 internal quickRefused;

    function testFuzz_random_histories_keep_the_limits_and_match_the_program_in_words(uint256[ROUNDS] calldata seeds)
        public
    {
        run(seeds);
    }

    function test_the_random_runs_reach_every_kind_of_step() public {
        for (uint256 number = 0; number < COUNTED_RUNS; ++number) {
            // A call of its own, so that the memory of one run is gone before the next.
            this.runWithSeedsOf(number);
        }

        emit log_named_uint("payments", payments);
        emit log_named_uint("payments in part", partPayments);
        emit log_named_uint("places given", placesGiven);
        emit log_named_uint("calls in which time passed a place", passedByTime);
        emit log_named_uint("refusals with a reached place", refusalsReached);
        emit log_named_uint("refusals with a place that is not reached", refusalsNotReached);
        emit log_named_uint("failures", failures);
        emit log_named_uint("pauses while something waits", pausesWhileWaiting);
        emit log_named_uint("changes of released", releasedChanges);
        emit log_named_uint("small debts paid from the large pool", smallFromLarge);
        emit log_named_uint("Quick lines refused", quickRefused);
        assertGe(partPayments, 3, "a payment in part");
        assertGe(placesGiven, 3, "a place given");
        assertGe(passedByTime, 3, "a place passed by time");
        assertGe(refusalsReached, 3, "a refusal with a reached place");
        assertGe(refusalsNotReached, 3, "a refusal with a place that is not reached");
        assertGe(failures, 3, "a failure");
        assertGe(pausesWhileWaiting, 3, "a pause while something waits");
        assertGe(releasedChanges, 3, "a change of released");
        assertGe(smallFromLarge, 3, "a small debt paid from the large pool");
        assertGe(quickRefused, 3, "a Quick line refused");
    }

    function runWithSeedsOf(uint256 number) external {
        uint256[ROUNDS] memory seeds;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            seeds[round] = uint256(keccak256(abi.encode(number, round)));
        }
        run(seeds);
    }

    function run(uint256[ROUNDS] memory seeds) internal {
        vault = new PayoutTurnHarness();
        refuser = new RefusingReceiver();
        vm.deal(address(vault), type(uint128).max);

        Run memory state;
        // The first deposit, and at most one change and one new debt in each round.
        state.words = TurnInWords.empty(ROUNDS + 1);
        uint256 choice = uint256(keccak256(abi.encode("start", seeds[0])));
        // A first deposit of any size from 2^14 to below 2^94.
        uint256 bits = 14 + choice % 80;
        state.base = uint96((uint256(1) << bits) + (choice >> 8) % (uint256(1) << bits));
        state.mostlySmall = (choice >> 208) % 4 == 0;
        // As 1,000 to 1,000,000, or as 4,000.
        state.largestSmall = state.base / (state.mostlySmall ? 250 : 1_000);
        vault.setLargestSmall(state.largestSmall);
        state.words.largestSmall = state.largestSmall;
        vault.deposit(START, state.base);
        state.words.deposit(START, state.base);
        // In 1 run of 8, B is 0 at first.
        state.time = START + ((choice >> 200) % 8 == 0 ? 80_000 : 86_400);

        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            step(state, uint256(keccak256(abi.encode(seeds[round]))));
        }
    }

    function step(Run memory state, uint256 choice) internal {
        PayoutTurn.Queue[2][2] memory before = vault.queues();
        moveTime(state, choice, before);

        uint256 kind = (choice >> 24) % 16;
        if (kind == 0) {
            deposit(state, choice >> 32);
        } else if (kind == 1) {
            state.released = !state.released;
            vault.setReleased(state.released);
            state.words.released = state.released;
            ++releasedChanges;
        } else if (kind <= 3) {
            quickLine(state, choice >> 32);
        } else if (kind == 4 && (choice >> 28) % 4 == 0) {
            uint96 amount = uint96((choice >> 32) % (uint256(vault.usersMoney()) / 2 + 1));
            vault.lose(state.time, amount);
            state.words.lose(state.time, amount);
        } else {
            sendDebt(state, choice >> 32, before);
        }
        compare(state);
    }

    /// The same block, a later one, or around 24 hours and around 29 days later. In 1 step
    /// of 8 payouts were paused for the whole time, and in 1 of 8 for half of it.
    function moveTime(Run memory state, uint256 choice, PayoutTurn.Queue[2][2] memory queues)
        internal
    {
        uint256 kind = choice % 16;
        uint256 size = (choice >> 4) % 65_536;
        uint48 gap = 86_400;
        if (kind <= 3) gap = 0;
        else if (kind <= 6) gap = 12;
        else if (kind <= 8) gap = uint48(size % 3_600);
        else if (kind <= 10) gap = uint48(size % 43_200);
        else if (kind <= 12) gap = 86_399 + uint48(size % 3);
        else if (kind == 13) gap = uint48(4 * size);
        else if (kind == 14) gap = 2_505_599 + uint48(size % 3);

        uint48 paused = 0;
        uint256 pause = (choice >> 20) % 8;
        if (pause == 0) paused = gap;
        if (pause == 1) paused = gap / 2;

        state.time += gap;
        if (paused == 0) return;
        state.paused += paused;
        vault.setPausedSeconds(state.paused);
        state.words.pausedSeconds = state.paused;
        for (uint256 pool = 0; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                if (queues[pool][side].shown != queues[pool][side].passed) {
                    ++pausesWhileWaiting;
                    return;
                }
            }
        }
    }

    function deposit(Run memory state, uint256 choice) internal {
        uint256 amount = choice % (uint256(state.base) / 2 + 1);
        uint256 most = type(uint96).max - vault.usersMoney();
        if (amount > most) amount = most;
        vault.deposit(state.time, uint96(amount));
        state.words.deposit(state.time, amount);
    }

    /// A line of the whole room of Quick in half the cases, else one below or above it.
    function quickLine(Run memory state, uint256 choice) internal {
        uint256 room = vault.roomLeft(state.time)[2];
        uint256 share = room;
        if (choice % 4 == 2) share = (choice >> 8) % (room + 1);
        if (choice % 4 == 3) share = room + 1 + (choice >> 8) % (room / 8 + 1);
        if (share > type(uint96).max) share = type(uint96).max;
        uint256 moneyBefore = vault.usersMoney();

        bool paid = vault.payQuick(state.time, uint96(share));

        assertEq(paid, state.words.payQuick(state.time, share), "a Quick line");
        assertEq(paid, share <= room, "a Quick line and the room of the view");
        if (!paid) ++quickRefused;
        else if (share != 0) checkPayment(state, 0, share, moneyBefore);
    }

    /// One payout call, in 5 of 8 cases for a debt that was sent before, and in 2 of 8 in
    /// a run of mostly small debts.
    function sendDebt(Run memory state, uint256 choice, PayoutTurn.Queue[2][2] memory before)
        internal
    {
        Known memory debt;
        if (state.count != 0 && choice % 8 < (state.mostlySmall ? 2 : 5)) {
            debt = state.debts[(choice >> 8) % state.count];
        } else {
            debt = newDebt(state, choice >> 8);
            state.debts[state.count++] = debt;
        }
        assertRooms(state, "the view right before a call");
        uint256 moneyBefore = vault.usersMoney();

        (uint96 part, TurnInWords.Sent memory sent) = sendBoth(state, debt, (choice >> 100) % 10);

        if (part != 0) {
            // No debt gets ahead of an older place that has not passed.
            assertLe(part + sent.ahead, sent.room, "paid ahead of an older place");
            checkPayment(state, 1 + 2 * sent.pool + debt.side, part, moneyBefore);
            if (state.words.owedOf(debt.key) != 0) ++partPayments;
            if (debt.whole <= state.largestSmall && sent.pool == 1) ++smallFromLarge;
        }
        if (sent.gotPlace) ++placesGiven;
        if (sent.passedByTime) ++passedByTime;
        if (sent.outcome == TurnInWords.Outcome.Failed) ++failures;
        if (sent.outcome == TurnInWords.Outcome.Refused && sent.hadPlace) {
            if (sent.reached) ++refusalsReached;
            else ++refusalsNotReached;
        }
        assertNoPlacePassed(state, debt, sent, before);
    }

    /// The call in the library and in the second program.
    /// @param who Of 10 receivers, 0 is listed and 1 refuses the money.
    function sendBoth(Run memory state, Known memory debt, uint256 who)
        internal
        returns (uint96 part, TurnInWords.Sent memory sent)
    {
        PayoutTurnHarness.Outcome outcome;
        (outcome, part) = vault.send(
            state.time,
            debt.key,
            DailyLimits.Side(debt.side),
            debt.whole,
            who == 1 ? address(refuser) : receiver,
            who == 0
        );
        sent = state.words
            .send(
                state.time,
                debt.key,
                debt.side,
                debt.whole,
                TurnInWords.Receiver(who < 2 ? who + 1 : 0)
            );
        assertEq(uint256(outcome), uint256(sent.outcome), "outcome");
        assertEq(part, sent.part, "part");
    }

    /// 3 of 8 new debts are small, 2 are large and up to a 200th of the first deposit, 1 is
    /// up to a fortieth of it, 1 up to a fifth, and 1 is the largest amount there is. In a
    /// run of mostly small debts 6 of 8 are at least half the largest small request.
    function newDebt(Run memory state, uint256 choice) internal pure returns (Known memory debt) {
        debt.key = keccak256(abi.encode("debt", state.count));
        debt.side = uint8((choice >> 4) % 2);
        uint256 size = choice % 8;
        uint256 amount = choice >> 8;
        if (state.mostlySmall && size <= 5) {
            debt.whole = uint96(state.largestSmall - amount % (state.largestSmall / 2));
        } else if (size <= 2) {
            debt.whole = uint96(1 + amount % state.largestSmall);
        } else if (size <= 4) {
            debt.whole = uint96(state.largestSmall + 1 + amount % (state.base / 200));
        } else if (size == 5) {
            debt.whole = uint96(state.largestSmall + 1 + amount % (state.base / 40));
        } else if (size == 6) {
            debt.whole = uint96(state.largestSmall + 1 + amount % (state.base / 5));
        } else {
            debt.whole = type(uint96).max;
        }
    }

    /// From the raw records alone, in the 86,400 seconds that end at this payment.
    function checkPayment(Run memory state, uint256 route, uint256 amount, uint256 moneyBefore)
        internal
    {
        uint256 b = state.words.limitsHold(state.time, route, amount, moneyBefore);
        assertEq(vault.highest(state.time), b, "B of the lists and of the slow program");
        ++payments;
    }

    /// While the queue clock stands still, in a pause or in one block, no place passes. In
    /// a queue that was last brought up to date at the clock of this call, `passed` moves
    /// only if it is the queue of a debt that is paid, refused or fails with nothing left
    /// before its place.
    function assertNoPlacePassed(
        Run memory state,
        Known memory debt,
        TurnInWords.Sent memory sent,
        PayoutTurn.Queue[2][2] memory before
    ) internal view {
        PayoutTurn.Queue[2][2] memory now_ = vault.queues();
        uint256 own = debt.whole <= state.largestSmall ? 0 : 1;
        for (uint256 pool = 0; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                if (before[pool][side].since != state.time - state.paused) continue;
                if (pool == own && side == debt.side && sent.reached) continue;
                assertEq(
                    now_[pool][side].passed,
                    before[pool][side].passed,
                    "a place passed while the clock stood still"
                );
            }
        }
    }

    function compare(Run memory state) internal view {
        assertEq(vault.usersMoney(), state.words.usersMoney, "users' money");
        assertRooms(state, "the view after a step");

        PayoutTurn.Queue[2][2] memory queues = vault.queues();
        for (uint256 pool = 0; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                PayoutTurn.Queue memory queue = queues[pool][side];
                (uint256 waiting, uint256 open, uint256 since) = state.words.lineOf(pool, side);
                assertEq(queue.shown - queue.passed, waiting, "waiting");
                assertEq(queue.open, open, "open");
                assertEq(queue.since, since, "since");
            }
        }
        comparePlaces(state, queues);
    }

    function comparePlaces(Run memory state, PayoutTurn.Queue[2][2] memory queues) internal view {
        bytes32[] memory keys = new bytes32[](state.count);
        for (uint256 i = 0; i < state.count; ++i) {
            keys[i] = state.debts[i].key;
        }
        (PayoutTurn.Place[] memory places, uint96[] memory owed) = vault.placesOf(keys);

        for (uint256 i = 0; i < state.count; ++i) {
            Known memory debt = state.debts[i];
            uint256 pool = debt.whole <= state.largestSmall ? 0 : 1;
            (bool given, uint256 left, uint256 ahead) =
                state.words.placeOf(debt.key, pool, debt.side);
            assertEq(owed[i], state.words.owedOf(debt.key), "still owed");
            assertEq(places[i].amount != 0, given, "has a place");
            if (!given) continue;

            // What is left of a place, and of the places before it, from where the
            // queue stands.
            uint256 passed = queues[pool][debt.side].passed;
            uint256 start = places[i].pos;
            uint256 end = start + places[i].amount;
            assertEq(end - clamp(passed, start, end), left, "left of a place");
            assertEq(start - clamp(passed, 0, start), ahead, "ahead of a place");
        }
    }

    function assertRooms(Run memory state, string memory when) internal view {
        uint96[7] memory found = vault.roomLeft(state.time);
        uint256[7] memory expected = state.words.roomLeft(state.time);
        for (uint256 i = 0; i < 7; ++i) {
            assertEq(found[i], expected[i], when);
        }
    }

    function clamp(uint256 value, uint256 low, uint256 high) internal pure returns (uint256) {
        if (value < low) return low;
        return value > high ? high : value;
    }
}
