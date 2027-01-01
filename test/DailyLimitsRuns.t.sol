// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {DailyLimits} from "../src/lib/DailyLimits.sol";
import {DailyLimitsHarness} from "./utils/DailyLimitsHarness.sol";

/// Random payments of at most the room, with B, users' money and "released" fixed within a
/// run. Every answer on what was paid is compared with a plain list of all payments that is
/// added up anew. After every payment the limits are checked for the 24 hours that end there.
contract DailyLimitsRunsTest is Test {
    uint256 internal constant ROUNDS = 48;
    /// For the test that counts what the runs reach, with seeds of its own.
    uint256 internal constant COUNTED_RUNS = 64;
    /// 1 January 2027, 00:00 UTC.
    uint48 internal constant START = 1_798_761_600;

    /// `route` is 0 for Quick, and else 1 + 2 x pool + side.
    struct Payment {
        uint48 time;
        uint256 route;
        uint96 amount;
    }

    struct Run {
        DailyLimits.Basis basis;
        uint48 time;
        uint256 count;
        Payment[ROUNDS] list;
    }

    DailyLimitsHarness internal vault;

    uint256 internal payments;
    uint256 internal questions;
    /// Payments after which all routes, Quick, or Slow with forced stood at their limit.
    uint256 internal atAll5;
    uint256 internal atQuick2;
    uint256 internal atM;

    function testFuzz_paid_is_the_sum_of_the_plain_list_and_no_24_hours_pass_a_limit(uint256[ROUNDS] calldata seeds)
        public
    {
        run(seeds);
    }

    function test_the_random_runs_reach_each_limit() public {
        for (uint256 count = 0; count < COUNTED_RUNS; ++count) {
            // A call of its own, so that the memory of one run is gone before the next.
            this.runWithSeedsOf(count);
        }

        emit log_named_uint("payments", payments);
        emit log_named_uint("questions", questions);
        emit log_named_uint("at all5", atAll5);
        emit log_named_uint("at quick2", atQuick2);
        emit log_named_uint("at M", atM);
        assertGe(atAll5, 20, "all5");
        assertGe(atQuick2, 20, "quick2");
        assertGe(atM, 20, "M");
    }

    function runWithSeedsOf(uint256 count) external {
        uint256[ROUNDS] memory seeds;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            seeds[round] = uint256(keccak256(abi.encode(count, round)));
        }
        run(seeds);
    }

    function run(uint256[ROUNDS] memory seeds) internal {
        vault = new DailyLimitsHarness();
        Run memory state;
        state.time = START;
        state.basis = basisOf(uint256(keccak256(abi.encode("basis", seeds[0]))));
        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            uint256 choice = uint256(keccak256(abi.encode(seeds[round])));
            state.time = nextTime(state, choice);
            pay(state, choice >> 64);

            ask(state, state.time);
            askAroundADayAfterAPayment(state, choice >> 192);
        }
    }

    /// B of any size up to 96 bits. In 1 run of 4 the vault holds less than B.
    function basisOf(uint256 choice) internal pure returns (DailyLimits.Basis memory) {
        uint256 balance = 1 + (choice >> 16) % (uint256(1) << (8 + choice % 89));
        uint256 usersMoney = (choice >> 8) % 4 == 0 ? (choice >> 128) % balance : balance;
        return DailyLimits.Basis(balance, usersMoney, (choice >> 12) % 2 == 0);
    }

    /// The same block, a later one, or exactly 24 hours after an earlier payment or one
    /// second beside that.
    function nextTime(Run memory state, uint256 choice) internal pure returns (uint48) {
        uint256 kind = choice % 16;
        uint256 size = choice >> 16;
        if (kind <= 2) return state.time;
        if (kind == 3) return state.time + 1;
        if (kind <= 6) return state.time + uint48(size % 3600);
        if (kind <= 8) return state.time + uint48(size % 43_200);
        if (kind == 9) return state.time + uint48(size % 200_000);
        if (state.count != 0) {
            uint48 limit = state.list[size % state.count].time + 86_399 + uint48((size >> 32) % 3);
            if (limit >= state.time) return limit;
        }
        return state.time + uint48(size % 7200);
    }

    /// A payment of at most the room of its route, in half the cases of all of it.
    function pay(Run memory state, uint256 choice) internal {
        uint256 route = choice % 5;
        uint256 room;
        if (route == 0) {
            room = vault.quickRoom(state.time, state.basis);
        } else {
            uint256 waiting =
                (choice >> 8) % 2 == 0 ? 0 : (choice >> 16) % (state.basis.highestBalance / 20 + 1);
            room = vault.sideRoom(state.time, state.basis, poolOf(route), sideOf(route), waiting);
        }
        uint256 amount = (choice >> 9) % 2 == 0 ? room : (choice >> 128) % (room + 1);
        if (route == 0) {
            vault.bookQuick(state.time, uint96(amount));
        } else {
            vault.bookSide(state.time, poolOf(route), sideOf(route), uint96(amount));
        }
        if (amount == 0) return;

        state.list[state.count++] = Payment(state.time, route, uint96(amount));
        ++payments;
        checkLimits(state);
    }

    /// Asks one second before, at and one second after 24 hours from a payment that still
    /// counts, if there is one. All three are times from this block on.
    function askAroundADayAfterAPayment(Run memory state, uint256 choice) internal {
        uint256 counting = 0;
        while (counting < state.count && state.list[counting].time + 86_400 <= state.time) {
            ++counting;
        }
        if (counting == state.count) return;

        uint48 paidAt = state.list[counting + choice % (state.count - counting)].time;
        ask(state, paidAt + 86_399);
        ask(state, paidAt + 86_400);
        ask(state, paidAt + 86_401);
    }

    function ask(Run memory state, uint48 time) internal {
        DailyLimits.Paid memory found = vault.paid(time);
        uint256[5] memory expected = sums(state, time);
        assertEq(found.quick, expected[0], "Quick");
        for (uint256 route = 1; route < 5; ++route) {
            assertEq(
                found.pools[uint256(poolOf(route))][uint256(sideOf(route))],
                expected[route],
                "a pool and side"
            );
        }
        ++questions;
    }

    function checkLimits(Run memory state) internal {
        uint256[5] memory paid = sums(state, state.time);
        uint256 slowAndForced = paid[1] + paid[2] + paid[3] + paid[4];
        uint256 all5 = state.basis.highestBalance * 5 / 100;
        uint256 quick2 = state.basis.highestBalance * 2 / 100;
        uint256 m = state.basis.highestBalance * 3 / 100;
        if (state.basis.released) m = paid[0] < all5 ? all5 - paid[0] : 0;

        assertLe(paid[0] + slowAndForced, all5, "all routes");
        assertLe(paid[0], quick2, "Quick");
        assertLe(slowAndForced, m, "Slow with forced");
        if (paid[0] + slowAndForced == all5) ++atAll5;
        if (paid[0] == quick2) ++atQuick2;
        if (slowAndForced == m) ++atM;
    }

    /// What the plain list says was paid in the 24 hours that end at `time`, by route.
    function sums(Run memory state, uint48 time) internal pure returns (uint256[5] memory sum) {
        for (uint256 i = 0; i < state.count; ++i) {
            Payment memory payment = state.list[i];
            if (time < payment.time + 86_400) sum[payment.route] += payment.amount;
        }
    }

    function poolOf(uint256 route) internal pure returns (DailyLimits.Pool) {
        return DailyLimits.Pool((route - 1) / 2);
    }

    function sideOf(uint256 route) internal pure returns (DailyLimits.Side) {
        return DailyLimits.Side((route - 1) % 2);
    }
}
