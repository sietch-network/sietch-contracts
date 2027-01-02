// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {DailyLimits} from "./DailyLimits.sol";
import {HeldBalance} from "./HeldBalance.sol";

/// @title  PayoutTurn
/// @notice The four queues of waiting debts of a vault, what one payout call pays, and the
///         view "Today's remaining room per route", by ADR-120 points 1, 4, 5, 6 and 8.
///         Amounts are whole units of the vault's asset. Times are times of Ethereum blocks
///         in seconds and come in as arguments.
/// @dev    The order of one payout call for a debt. The library calls no other contract.
///
///         1. Before the vault's inner call to itself: `start`. It works out `gone` for
///            the queues of this call, stores it in `passed`, and works out `part`. With
///            a listed receiver or with a `part` of 0 there is no inner call: `start` has
///            then written the outcome too, and the call is over.
///         2. In the inner call, before any money leaves: `pay`, with the `Turn` that
///            `start` gave back. It books the payment in Levels, Peaks and the totals,
///            moves `passed`, gives the place and stores `open` and `since`. The vault
///            then takes `part` off users' money and off what the debt is owed, and only
///            then sends the money. After a payment nothing of this library is called.
///         3. Only if the inner call ended with the vault's one error for the receiver's
///            own refusal: `fail`, with the same `Turn`. Step 2 is undone by the revert of
///            the inner call, and `fail` writes the outcome in the queues.
///         4. If the inner call ended in any other way, the vault reverts the whole call,
///            step 1 included.
///
///         `gone` is worked out in `start` alone. Until `pay` or `fail` has stored
///         `since`, a second `start` would let the same time pass twice. `pay` and `fail`
///         read `gone` from `passed`, where `start` has put it.
///
///         A Quick line is `payQuick`, in the inner call and before the money leaves.
///
///         Not checked here, and owned by the vault:
///         - the order above: `pay` inside the inner call and before the money, `fail`
///           after the one error and after nothing else, and one of the two after every
///           `start` that gave back a `part` above 0,
///         - that the time and the time less `pausedSeconds` never fall from one call to
///           the next,
///         - calling nothing of this library from `openExit` on, except `roomLeft` with
///           `exitOpen` set (ADR-120 point 1),
///         - users' money: the vault stores it, hands it in, and records every other
///           change of it with `HeldBalance.record` on `held`,
///         - what each debt is still owed, its side, its whole amount and its key, and
///           that a debt which is small in one call is small in every call,
///         - whether Quick's 2% is released, `pausedSeconds` and whether the receiver is
///           listed.
library PayoutTurn {
    using SafeCast for uint256;

    /// One queue in two storage places. Nothing waits while `passed` equals `shown`, and
    /// a call then leaves the queue as it is.
    struct Queue {
        /// The sum of the amounts of all places ever given.
        uint128 shown;
        /// How far the line has had its turn.
        uint128 passed;
        /// The room of this side and pool at the end of the last call that brought the
        /// queue up to date.
        uint96 open;
        /// The queue clock of that call: its time less the paused seconds.
        uint64 since;
    }

    /// From `pos` to `pos` + `amount` in the queue of its debt, in one storage place. It
    /// is never cleared and never written twice: all zero means that the debt never got
    /// a place.
    struct Place {
        uint128 pos;
        uint96 amount;
    }

    struct Ledger {
        HeldBalance.Lists held;
        DailyLimits.Totals totals;
        /// By `DailyLimits.Pool`, then by `DailyLimits.Side`.
        Queue[2][2] queues;
        mapping(bytes32 debt => Place) places;
    }

    /// What the vault knows in the block of a call.
    struct Moment {
        uint48 time;
        uint64 pausedSeconds;
        /// Whether Slow and forced may use Quick's 2%.
        bool released;
        uint96 usersMoney;
    }

    struct Debt {
        bytes32 key;
        DailyLimits.Side side;
        /// Its whole amount, which says whether it is small.
        uint96 whole;
        /// What it is still owed.
        uint96 rest;
    }

    /// What `start` found, for `pay` or `fail` in the same call.
    struct Turn {
        bytes32 key;
        DailyLimits.Side side;
        /// The pool of the debt's own queue: small for a small debt.
        DailyLimits.Pool queue;
        /// The pool that pays `part`.
        DailyLimits.Pool payer;
        /// What this call pays. 0 if the call is over.
        uint96 part;
        uint96 rest;
        uint48 time;
        /// The queue clock.
        uint64 clock;
        DailyLimits.Basis basis;
        DailyLimits.Paid paid;
        /// By pool and side: whether something waited in the queue before this call.
        bool[2][2] waited;
    }

    /// `pay` or `fail` with a `Turn` that pays nothing.
    error TurnIsOver();

    /// Step 1. A small debt brings the queues of both pools up to date, a large one those
    /// of the large pool, each time for both sides.
    /// @param largestSmall The vault's largest small request.
    /// @param refused Whether the receiver is listed.
    /// @return turn With `part` above 0: for `pay` in the inner call. Otherwise the call
    ///         is over and nothing is paid.
    function start(
        Ledger storage ledger,
        Moment memory moment,
        Debt memory debt,
        uint96 largestSmall,
        bool refused
    ) internal returns (Turn memory turn) {
        turn = look(ledger, moment);
        turn.key = debt.key;
        turn.side = debt.side;
        turn.queue = debt.whole <= largestSmall ? DailyLimits.Pool.Small : DailyLimits.Pool.Large;
        turn.rest = debt.rest;

        for (uint256 pool = uint256(turn.queue); pool < 2; ++pool) {
            bringUpToDate(ledger, turn, DailyLimits.Pool(pool));
        }

        if (refused) {
            turn.part = 0;
            usePlace(ledger, turn, type(uint96).max);
        } else if (turn.part == 0) {
            givePlace(ledger, turn, debt.rest, moment.usersMoney);
        } else {
            return turn;
        }
        storeRooms(ledger, turn);
    }

    /// Step 2. Changes `turn`.
    function pay(Ledger storage ledger, Turn memory turn) internal {
        if (turn.part == 0) revert TurnIsOver();
        uint96 money = turn.basis.usersMoney.toUint96() - turn.part;
        HeldBalance.record(ledger.held, turn.time, money);
        DailyLimits.bookSide(ledger.totals, turn.time, turn.payer, turn.side, turn.part);
        // B is the same before and after a change in the block of its time.
        turn.basis.usersMoney = money;
        turn.paid.pools[uint256(turn.payer)][uint256(turn.side)] += turn.part;

        usePlace(ledger, turn, turn.part);
        givePlace(ledger, turn, turn.rest - turn.part, money);
        storeRooms(ledger, turn);
    }

    /// Step 3.
    function fail(Ledger storage ledger, Turn memory turn) internal {
        if (turn.part == 0) revert TurnIsOver();
        usePlace(ledger, turn, type(uint96).max);
        storeRooms(ledger, turn);
    }

    /// A Quick line is paid whole or not at all, and touches no queue.
    /// @return paid Whether `share` fits and was booked. The vault then takes it off
    ///         users' money.
    function payQuick(Ledger storage ledger, uint48 time, uint96 usersMoney, uint96 share)
        internal
        returns (bool paid)
    {
        // The room of Quick is the same whether its 2% is released or not.
        DailyLimits.Basis memory basis =
            DailyLimits.Basis(HeldBalance.highest(ledger.held, time), usersMoney, false);
        DailyLimits.Paid memory found = DailyLimits.paidInLastDay(ledger.totals, time);
        if (share > DailyLimits.quickRoom(basis, found)) return false;

        HeldBalance.record(ledger.held, time, usersMoney - share);
        DailyLimits.bookQuick(ledger.totals, time, share);
        return true;
    }

    /// The view "Today's remaining room per route". It stores nothing.
    /// @return values B, Quick's limit, what Quick has left, and the rooms of Slow in the
    ///         small and in the large pool and of forced in the small and in the large
    ///         pool, as a payout call in this block would find them for `part`. Seven
    ///         times 0 once the exit is open.
    function roomLeft(Ledger storage ledger, Moment memory moment, bool exitOpen)
        internal
        view
        returns (uint96[7] memory values)
    {
        if (exitOpen) return values;
        Turn memory turn = look(ledger, moment);
        values[0] = turn.basis.highestBalance.toUint96();
        values[1] = DailyLimits.limits(turn.basis, turn.paid).quick2.toUint96();
        values[2] = DailyLimits.quickRoom(turn.basis, turn.paid).toUint96();
        for (uint256 pool = 0; pool < 2; ++pool) {
            (Queue[2] memory queues,) = upToDate(ledger, turn, DailyLimits.Pool(pool));
            uint256[2] memory rooms = roomsOf(turn.basis, turn.paid, DailyLimits.Pool(pool), queues);
            values[3 + pool] = rooms[0].toUint96();
            values[5 + pool] = rooms[1].toUint96();
        }
    }

    /// @return found `room` of ADR-120 point 4 for both sides of `pool`, with what waits
    ///         in `queues`, the two queues of that pool.
    function roomsOf(
        DailyLimits.Basis memory basis,
        DailyLimits.Paid memory paid,
        DailyLimits.Pool pool,
        Queue[2] memory queues
    ) internal pure returns (uint256[2] memory found) {
        for (uint256 side = 0; side < 2; ++side) {
            Queue memory other = queues[1 - side];
            found[side] = DailyLimits.sideRoom(
                basis, paid, pool, DailyLimits.Side(side), other.shown - other.passed
            );
        }
    }

    /// @return turn With what a call or the view reads once: the clock, B and what was
    ///         paid in the last 24 hours.
    function look(Ledger storage ledger, Moment memory moment)
        private
        view
        returns (Turn memory turn)
    {
        turn.time = moment.time;
        turn.clock = moment.time - moment.pausedSeconds;
        turn.basis = DailyLimits.Basis(
            HeldBalance.highest(ledger.held, moment.time), moment.usersMoney, moment.released
        );
        turn.paid = DailyLimits.paidInLastDay(ledger.totals, moment.time);
    }

    /// @return queues The two queues of `pool` with `gone` in `passed`. A queue moves at
    ///         the smaller of the room it was left with and the room as the queues are
    ///         stored now. Nothing is stored.
    /// @return waited Whether something waited in each.
    function upToDate(Ledger storage ledger, Turn memory turn, DailyLimits.Pool pool)
        private
        view
        returns (Queue[2] memory queues, bool[2] memory waited)
    {
        queues = ledger.queues[uint256(pool)];
        uint256[2] memory roomNow = roomsOf(turn.basis, turn.paid, pool, queues);
        for (uint256 side = 0; side < 2; ++side) {
            Queue memory queue = queues[side];
            if (queue.passed == queue.shown) continue;
            waited[side] = true;
            uint256 rate = Math.min(queue.open, roomNow[side]);
            uint256 gone = queue.passed + rate * (turn.clock - queue.since) / DailyLimits.DAY;
            queue.passed = Math.min(queue.shown, gone).toUint128();
        }
    }

    /// Step 1 for the two queues of `pool`: stores `gone` in `passed`, and makes this pool
    /// the payer if it can pay more than the pool before it.
    function bringUpToDate(Ledger storage ledger, Turn memory turn, DailyLimits.Pool pool) private {
        (Queue[2] memory queues, bool[2] memory waited) = upToDate(ledger, turn, pool);
        turn.waited[uint256(pool)] = waited;
        for (uint256 side = 0; side < 2; ++side) {
            if (waited[side]) ledger.queues[uint256(pool)][side].passed = queues[side].passed;
        }

        // Everything that waits on its side is ahead of a debt without a place here.
        Queue memory own = queues[uint256(turn.side)];
        uint256 ahead = own.shown - own.passed;
        if (pool == turn.queue) {
            Place memory place = ledger.places[turn.key];
            if (place.amount != 0) ahead = Math.saturatingSub(place.pos, own.passed);
        }
        uint256 room = roomsOf(turn.basis, turn.paid, pool, queues)[uint256(turn.side)];
        uint256 fits = Math.min(turn.rest, Math.saturatingSub(room, ahead));
        // The pool with the larger part pays, and the small one if both are equal.
        if (fits > turn.part) {
            turn.part = fits.toUint96();
            turn.payer = pool;
        }
    }

    /// Takes `taken` off the debt's place if the queue has reached it. `passed` holds
    /// `gone` when this is called.
    function usePlace(Ledger storage ledger, Turn memory turn, uint256 taken) private {
        Place memory place = ledger.places[turn.key];
        Queue storage queue = ledger.queues[uint256(turn.queue)][uint256(turn.side)];
        uint256 gone = queue.passed;
        if (place.amount == 0 || place.pos > gone) return;
        uint256 end = uint256(place.pos) + place.amount;
        queue.passed = Math.max(gone, Math.min(end, gone + taken)).toUint128();
    }

    /// Gives a debt that has none a place at the end of its queue, for what it is still
    /// owed but at most for users' money, both after this call.
    function givePlace(Ledger storage ledger, Turn memory turn, uint96 owed, uint96 money) private {
        uint96 amount = owed < money ? owed : money;
        if (amount == 0 || ledger.places[turn.key].amount != 0) return;
        Queue storage queue = ledger.queues[uint256(turn.queue)][uint256(turn.side)];
        uint128 shown = queue.shown;
        ledger.places[turn.key] = Place(shown, amount);
        queue.shown = shown + amount;
    }

    /// Stores the room at the end of the call and the clock in every queue of the call in
    /// which something waited before it or waits now.
    function storeRooms(Ledger storage ledger, Turn memory turn) private {
        for (uint256 pool = uint256(turn.queue); pool < 2; ++pool) {
            Queue[2] memory queues = ledger.queues[pool];
            uint256[2] memory rooms = roomsOf(turn.basis, turn.paid, DailyLimits.Pool(pool), queues);
            for (uint256 side = 0; side < 2; ++side) {
                if (!turn.waited[pool][side] && queues[side].passed == queues[side].shown) {
                    continue;
                }
                Queue storage queue = ledger.queues[pool][side];
                queue.open = rooms[side].toUint96();
                queue.since = turn.clock;
            }
        }
    }
}
