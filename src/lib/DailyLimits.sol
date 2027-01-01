// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @title  DailyLimits
/// @notice What a vault paid in the last 24 hours, its limits and the room of each route, by
///         ADR-120 points 3, 4 and 8. Amounts are whole units of the vault's asset. Times are
///         times of Ethereum blocks in seconds and come in as arguments.
/// @dev    Not checked here, and owned by the caller:
///         - that a booked amount is what left users' money with one payment, and at most
///           the room of its route,
///         - B, users' money, whether Quick's 2% is released and what waits,
///         - that no payment was booked in a later block than the one a question is about.
library DailyLimits {
    using Checkpoints for Checkpoints.Trace208;

    enum Pool {
        Small,
        Large
    }

    /// `Slow` is Slow together with late Quick.
    enum Side {
        Slow,
        Forced
    }

    /// The running totals, with one entry for each block that has a payment. A value in
    /// `quick` is one total. A value in `pools`, which `Pool` indexes, holds the total of
    /// `Side.Slow` in its upper 104 bits and that of `Side.Forced` in its lower 104.
    struct Totals {
        Checkpoints.Trace208 quick;
        Checkpoints.Trace208[2] pools;
    }

    /// What was paid in the last 24 hours. `pools` is indexed by `Pool`, then by `Side`.
    struct Paid {
        uint256 quick;
        uint256[2][2] pools;
    }

    /// What the limits are worked out from.
    struct Basis {
        /// B: the highest balance held for 24 hours in the last 30 days.
        uint256 highestBalance;
        uint256 usersMoney;
        /// Whether Slow and forced may use Quick's 2%.
        bool released;
    }

    struct Limits {
        uint256 all5;
        uint256 quick2;
        uint256 sf3;
        uint256 left;
    }

    /// 24 hours.
    uint48 internal constant DAY = 86_400;

    function bookQuick(Totals storage totals, uint48 time, uint96 amount) internal {
        if (amount == 0) return;
        uint208 total = totals.quick.latest();
        // ADR-120 point 3 orders the wrap. It is safe because only the difference of two
        // totals is read, which stays exact: one day pays less than 2^92 units, and the
        // totals wrap at 2^208 and, in the pools, at 2^104.
        unchecked {
            total += amount;
        }
        totals.quick.push(time, total);
    }

    function bookSide(Totals storage totals, uint48 time, Pool pool, Side side, uint96 amount)
        internal
    {
        if (amount == 0) return;
        Checkpoints.Trace208 storage list = totals.pools[uint256(pool)];
        uint104[2] memory sides = split(list.latest());
        // As in `bookQuick`. Each half wraps at its own width, so nothing is carried into
        // the other.
        unchecked {
            sides[uint256(side)] += amount;
        }
        list.push(time, join(sides));
    }

    /// @return paid What was paid in blocks with a time above `time` - 24 hours.
    function paidInLastDay(Totals storage totals, uint48 time)
        internal
        view
        returns (Paid memory paid)
    {
        uint48 dayBefore = time - DAY;
        uint208 newest = totals.quick.latest();
        uint208 old = totals.quick.upperLookup(dayBefore);
        // A total may have wrapped between the two entries.
        unchecked {
            paid.quick = newest - old;
        }
        for (uint256 pool = 0; pool < 2; ++pool) {
            uint104[2] memory newestSides = split(totals.pools[pool].latest());
            uint104[2] memory oldSides = split(totals.pools[pool].upperLookup(dayBefore));
            for (uint256 side = 0; side < 2; ++side) {
                unchecked {
                    paid.pools[pool][side] = newestSides[side] - oldSides[side];
                }
            }
        }
    }

    function limits(Basis memory basis, Paid memory paid)
        internal
        pure
        returns (Limits memory found)
    {
        found.all5 = basis.highestBalance * 5 / 100;
        found.quick2 = basis.highestBalance * 2 / 100;
        found.sf3 = basis.highestBalance * 3 / 100;
        uint256 everything =
            paid.quick + paid.pools[0][0] + paid.pools[0][1] + paid.pools[1][0] + paid.pools[1][1];
        // Users' money too: after a loss the limits of B allow more than the vault holds.
        found.left = Math.min(basis.usersMoney, Math.saturatingSub(found.all5, everything));
    }

    function quickRoom(Basis memory basis, Paid memory paid) internal pure returns (uint256) {
        Limits memory found = limits(basis, paid);
        return Math.min(found.left, Math.saturatingSub(found.quick2, paid.quick));
    }

    /// @return m What Slow and forced may pay together in 24 hours.
    /// @return hs One side's half of the small pool.
    /// @return hl One side's half of the large pool.
    function shares(Basis memory basis, Paid memory paid)
        internal
        pure
        returns (uint256 m, uint256 hs, uint256 hl)
    {
        Limits memory found = limits(basis, paid);
        m = basis.released ? Math.saturatingSub(found.all5, paid.quick) : found.sf3;
        uint256 half = m / 2;
        hs = half / 5;
        hl = half - hs;
    }

    /// @return The room of `side` in `pool`.
    /// @param waitingOfOther What the other side has waiting in this pool.
    function sideRoom(
        Basis memory basis,
        Paid memory paid,
        Pool pool,
        Side side,
        uint256 waitingOfOther
    ) internal pure returns (uint256) {
        (, uint256 hs, uint256 hl) = shares(basis, paid);
        uint256 h = pool == Pool.Small ? hs : hl;
        uint256 paidBySide = paid.pools[uint256(pool)][uint256(side)];
        uint256 paidByOther = paid.pools[uint256(pool)][1 - uint256(side)];
        // Left free so that room which frees up goes first to the side below its half.
        uint256 keep = Math.min(Math.saturatingSub(h, paidByOther), waitingOfOther);
        return Math.min(
            limits(basis, paid).left, Math.saturatingSub(2 * h, paidBySide + paidByOther + keep)
        );
    }

    function split(uint208 value) private pure returns (uint104[2] memory) {
        return [uint104(value >> 104), uint104(value)];
    }

    function join(uint104[2] memory sides) private pure returns (uint208) {
        return (uint208(sides[0]) << 104) | sides[1];
    }
}
