// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {DailyLimits} from "../src/lib/DailyLimits.sol";
import {PayoutTurnHarness} from "./utils/PayoutTurnHarness.sol";

/// One payout call, steps 1 and 2 without the vault around them, over Levels, Peaks and the
/// three lists of totals with a few entries and with 1,000 entries each. Every search then
/// ends far from both ends of its list. Four calls are measured: a large and a small debt
/// that are paid in full while nothing waits, and a large and a small debt that are paid in
/// part and get a place while every queue of the call has something waiting, 100 places in
/// each queue of their own side.
///
/// The bound on the storage places comes from the halving of the seven searches. A search
/// that walks a list, or a loop over the places of a queue, goes far beyond it. Run with
/// `-vv` to read the gas.
///
/// The test runs in Forge's isolation mode, which the last line of this comment sets. There
/// a call that a test makes is a transaction of its own that finds every storage slot cold.
/// forge-config: default.isolate = true
contract PayoutTurnGasTest is Test {
    DailyLimits.Side internal constant SLOW = DailyLimits.Side.Slow;
    DailyLimits.Side internal constant FORCED = DailyLimits.Side.Forced;

    uint48 internal constant T0 = 1_798_761_600;
    uint48 internal constant DAY = 86_400;
    uint96 internal constant FIRST_DEPOSIT = 100_000_000;

    PayoutTurnHarness internal vault;
    address internal receiver = makeAddr("receiver");
    bytes32[] internal touched;
    mapping(bytes32 place => bool) internal seen;

    /// B is the first peak, 100,000,000: a side's half of the large pool is 1,200,000.
    /// Forced waits for 1,001 there and Slow for 100,100.
    function test_one_call_with_lists_of_5_entries() public {
        measureFour(2, 2_400_000 - 1_001 - 100_100);
    }

    /// B is what was held for the last 24 hours, 100,000,000 - 30,000 + 5,000, and a
    /// side's half of the large pool is 1,199,700.
    function test_one_call_with_lists_of_1_000_entries() public {
        measureFour(500, 2_399_400 - 1_001 - 100_100);
    }

    /// @param part What the two debts that are paid in part get, both from the large pool.
    function measureFour(uint48 half, uint96 part) internal {
        uint256 longest = 2 * half + 1;

        uint48 time = build(half, false);
        uint256 built = vm.snapshotState();
        (uint256 gasOfLarge, uint256 placesOfLarge) = measure(time, "large", 2_000, 2_000);
        vm.revertToState(built);
        (uint256 gasOfSmall, uint256 placesOfSmall) = measure(time, "small", 500, 500);
        assertLe(placesOfLarge, 20 + 7 * halvings(longest), "a large debt, nothing waits");
        assertLe(placesOfSmall, 24 + 7 * halvings(longest), "a small debt, nothing waits");
        console.log("entries in the longest list", longest);
        console.log("gas, large debt paid in full, nothing waits", gasOfLarge);
        console.log("gas, small debt paid in full, nothing waits", gasOfSmall);

        time = build(half, true);
        built = vm.snapshotState();
        (gasOfLarge, placesOfLarge) = measure(time, "large", 5_000_000, part);
        assertEq(vault.place("large").amount, 5_000_000 - part, "the place of the large debt");
        vm.revertToState(built);
        // From here on a debt of 5,000,000 is a small one. Those that wait were sent
        // before.
        vault.setLargestSmall(5_000_000);
        (gasOfSmall, placesOfSmall) = measure(time, "small", 5_000_000, part);
        assertEq(vault.place("small").amount, 5_000_000 - part, "the place of the small debt");
        assertLe(placesOfLarge, 20 + 7 * halvings(longest), "a large debt, all queues wait");
        assertLe(placesOfSmall, 24 + 7 * halvings(longest), "a small debt, all queues wait");
        console.log("gas, large debt paid in part with a new place, 2 queues wait", gasOfLarge);
        console.log("gas, small debt paid in part with a new place, 4 queues wait", gasOfSmall);
    }

    /// One call of Slow's side. The places touched are at most: 4 of the harness (users'
    /// money, what the root contract answers, and two for the debt), the debt's place,
    /// two for each queue of the call, and around the seven searches 2 for B, 6 for the
    /// totals and 3 for the fall and the new entry of the totals.
    /// @return used The gas of steps 1 and 2.
    /// @return places The different storage places read or written.
    function measure(uint48 time, bytes32 debt, uint96 whole, uint96 expectedPart)
        internal
        returns (uint256 used, uint256 places)
    {
        vm.record();
        uint96 part;
        (used, part) = vault.sendForGas(time, debt, SLOW, whole);
        places = placesTouched();
        assertEq(part, expectedPart, "paid");
    }

    /// Builds Peaks and the three lists of totals with `2 * half` entries and Levels with
    /// `2 * half + 1`.
    /// @param waiting Whether debts wait in all four queues.
    /// @return The time of the call to measure, with nothing paid in its last 24 hours.
    function build(uint48 half, bool waiting) internal returns (uint48) {
        vault = new PayoutTurnHarness();
        vault.deposit(T0, FIRST_DEPOSIT);
        // B is 0 in the first 24 hours, so each of these debts gets a place.
        if (waiting) {
            for (uint256 count = 0; count < 100; ++count) {
                vault.send(T0 + 12, keccak256(abi.encode("small", count)), SLOW, 1, receiver, false);
                vault.send(
                    T0 + 12, keccak256(abi.encode("large", count)), SLOW, 1_001, receiver, false
                );
            }
            vault.send(T0 + 12, "forced and small", FORCED, 1, receiver, false);
            vault.send(T0 + 12, "forced and large", FORCED, 1_001, receiver, false);
        }

        // A payment on each route once a day: each day records a lower peak.
        uint48 time = T0;
        for (uint48 i = 0; i < 2 * half; ++i) {
            time += DAY;
            vault.book(time, 10, 10, 10);
        }
        // Deposits up to "held now", a day, then as many above it that are too new to count.
        for (uint48 i = 0; i < half; ++i) {
            vault.deposit(++time, 10);
        }
        time += DAY;
        for (uint48 i = 0; i < half; ++i) {
            vault.deposit(++time, 10);
        }

        (uint256 levels, uint256 peaks, uint256 quick, uint256 small, uint256 large) =
            vault.lengths();
        assertEq(levels, 2 * half + 1, "entries of Levels");
        assertEq(peaks, 2 * half, "entries of Peaks");
        assertEq(quick, 2 * half, "entries of the totals of Quick");
        assertEq(small, 2 * half, "entries of the totals of the small pool");
        assertEq(large, 2 * half, "entries of the totals of the large pool");
        return time + 12;
    }

    /// @return count How many entries a search that halves a list of `length` reads at most.
    function halvings(uint256 length) internal pure returns (uint256 count) {
        for (; length != 0; length /= 2) {
            ++count;
        }
    }

    /// @return The different storage places read or written since `vm.record`.
    function placesTouched() internal returns (uint256) {
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(vault));
        for (uint256 i = 0; i < reads.length; ++i) {
            touch(reads[i]);
        }
        for (uint256 i = 0; i < writes.length; ++i) {
            touch(writes[i]);
        }
        uint256 places = touched.length;
        while (touched.length != 0) {
            delete seen[touched[touched.length - 1]];
            touched.pop();
        }
        return places;
    }

    function touch(bytes32 place) private {
        if (seen[place]) return;
        seen[place] = true;
        touched.push(place);
    }
}
