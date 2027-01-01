// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {DailyLimits} from "../../src/lib/DailyLimits.sol";

/// Holds the totals that the vault will hold, and asks the library about them.
contract DailyLimitsHarness {
    using Checkpoints for Checkpoints.Trace208;

    DailyLimits.Totals internal totals;

    function bookQuick(uint48 time, uint96 amount) external {
        DailyLimits.bookQuick(totals, time, amount);
    }

    function bookSide(uint48 time, DailyLimits.Pool pool, DailyLimits.Side side, uint96 amount)
        external
    {
        DailyLimits.bookSide(totals, time, pool, side, amount);
    }

    /// Sets the running total of Quick. Amounts of 96 bits do not reach 2^208 by booking.
    function setQuickTotal(uint48 time, uint208 total) external {
        totals.quick.push(time, total);
    }

    function lengths() external view returns (uint256 quick, uint256 small, uint256 large) {
        return (totals.quick.length(), totals.pools[0].length(), totals.pools[1].length());
    }

    function paid(uint48 time) external view returns (DailyLimits.Paid memory) {
        return DailyLimits.paidInLastDay(totals, time);
    }

    function limits(uint48 time, DailyLimits.Basis memory basis)
        external
        view
        returns (DailyLimits.Limits memory)
    {
        return DailyLimits.limits(basis, DailyLimits.paidInLastDay(totals, time));
    }

    function shares(uint48 time, DailyLimits.Basis memory basis)
        external
        view
        returns (uint256 m, uint256 hs, uint256 hl)
    {
        return DailyLimits.shares(basis, DailyLimits.paidInLastDay(totals, time));
    }

    function quickRoom(uint48 time, DailyLimits.Basis memory basis)
        external
        view
        returns (uint256)
    {
        return DailyLimits.quickRoom(basis, DailyLimits.paidInLastDay(totals, time));
    }

    function sideRoom(
        uint48 time,
        DailyLimits.Basis memory basis,
        DailyLimits.Pool pool,
        DailyLimits.Side side,
        uint256 waitingOfOther
    ) external view returns (uint256) {
        DailyLimits.Paid memory found = DailyLimits.paidInLastDay(totals, time);
        return DailyLimits.sideRoom(basis, found, pool, side, waitingOfOther);
    }
}
