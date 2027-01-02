// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SlowHeldBalance} from "./SlowHeldBalance.sol";

/// The second program of SIE-697: ADR-120 points 3 to 5 from the raw records, with each
/// queue as a line of places, oldest first, and what is left of each (the paragraph "In
/// words" of point 5). It shares no code with `src/lib`: B comes from the slow program, what
/// was paid from a plain list of all payments that is added up anew, and no place has a
/// position. It is kept in memory, for one history of a vault.
library TurnInWords {
    using SlowHeldBalance for SlowHeldBalance.History;

    enum Receiver {
        Takes,
        Listed,
        Refuses
    }

    /// In the order of `PayoutTurnHarness.Outcome`.
    enum Outcome {
        Paid,
        NoRoom,
        Refused,
        Failed
    }

    /// `route` is 0 for Quick, and else 1 + 2 x pool + side.
    struct Payment {
        uint256 time;
        uint256 route;
        uint256 amount;
    }

    struct Waiting {
        bytes32 debt;
        uint256 left;
    }

    struct Line {
        Waiting[] places;
        uint256 count;
        uint256 open;
        uint256 since;
    }

    struct Vault {
        /// Every change of users' money, in its order.
        SlowHeldBalance.History changes;
        Payment[] payments;
        uint256 paid;
        /// By pool, then by side.
        Line[2][2] lines;
        bytes32[] debts;
        uint256[] owed;
        uint256 accepted;
        uint256 usersMoney;
        uint256 pausedSeconds;
        bool released;
        uint256 largestSmall;
        /// B of the slow program as it was last asked for, with the time and the number
        /// of changes it holds for.
        uint256 b;
        uint256 bAt;
        uint256 bAfter;
    }

    struct Shares {
        uint256 b;
        uint256 all5;
        uint256 quick2;
        uint256 left;
        uint256 hs;
        uint256 hl;
        uint256[5] paid;
    }

    /// What one payout call did.
    struct Sent {
        Outcome outcome;
        uint256 part;
        /// The pool that paid, and its room and what was ahead of the debt there.
        uint256 pool;
        uint256 room;
        uint256 ahead;
        bool hadPlace;
        /// Whether nothing was left before its place.
        bool reached;
        bool gotPlace;
        /// Whether time took something off a place in this call.
        bool passedByTime;
    }

    /// What a call works with.
    struct Call {
        uint256 time;
        bytes32 debt;
        uint256 side;
        uint256 rest;
        uint256 clock;
        /// The pool of the debt's own line, and the first of the pools of this call.
        uint256 first;
        /// Which of the debts it is.
        uint256 number;
        bool[2][2] waited;
    }

    /// @param steps The most steps that the history will have.
    function empty(uint256 steps) internal pure returns (Vault memory vault) {
        vault.changes = SlowHeldBalance.empty(steps);
        vault.payments = new Payment[](steps);
        vault.debts = new bytes32[](steps);
        vault.owed = new uint256[](steps);
        for (uint256 pool = 0; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                vault.lines[pool][side].places = new Waiting[](steps);
            }
        }
        vault.largestSmall = 1_000;
    }

    function deposit(Vault memory vault, uint256 time, uint256 amount) internal pure {
        vault.usersMoney += amount;
        vault.changes.add(uint64(time), uint96(vault.usersMoney));
    }

    function lose(Vault memory vault, uint256 time, uint256 amount) internal pure {
        vault.usersMoney -= amount;
        vault.changes.add(uint64(time), uint96(vault.usersMoney));
    }

    /// A Quick line is paid whole or not at all.
    function payQuick(Vault memory vault, uint256 time, uint256 share)
        internal
        pure
        returns (bool)
    {
        Shares memory shares = sharesAt(vault, time);
        if (share > min(shares.left, minus(shares.quick2, shares.paid[0]))) return false;
        pay(vault, time, 0, share);
        return true;
    }

    function send(
        Vault memory vault,
        uint256 time,
        bytes32 debt,
        uint256 side,
        uint256 whole,
        Receiver receiver
    ) internal pure returns (Sent memory sent) {
        Call memory call_;
        call_.time = time;
        call_.debt = debt;
        call_.side = side;
        call_.number = numberOf(vault, debt, whole);
        call_.rest = vault.owed[call_.number];
        call_.clock = time - vault.pausedSeconds;
        call_.first = whole <= vault.largestSmall ? 0 : 1;

        Shares memory shares = sharesAt(vault, time);
        sent.passedByTime = letTimePass(vault, call_, shares);
        findPart(vault, call_, shares, sent);
        settle(vault, call_, sent, receiver);
        noteTheRooms(vault, call_);
    }

    /// The seven values of the view: B, Quick's limit, what Quick has left, and the rooms
    /// of Slow in the small and in the large pool and of forced in the small and in the
    /// large pool, once time has taken off the lines what a call would take now.
    function roomLeft(Vault memory vault, uint256 time)
        internal
        pure
        returns (uint256[7] memory values)
    {
        Shares memory shares = sharesAt(vault, time);
        values[0] = shares.b;
        values[1] = shares.quick2;
        values[2] = min(shares.left, minus(shares.quick2, shares.paid[0]));
        for (uint256 pool = 0; pool < 2; ++pool) {
            uint256[2] memory waiting =
                [waitingIn(vault.lines[pool][0]), waitingIn(vault.lines[pool][1])];
            uint256[2] memory still;
            for (uint256 side = 0; side < 2; ++side) {
                uint256 found = roomFor(shares, pool, side, waiting[1 - side]);
                uint256 units = passing(vault, vault.lines[pool][side], time, found);
                still[side] = waiting[side] - min(waiting[side], units);
            }
            values[3 + pool] = roomFor(shares, pool, 0, still[1]);
            values[5 + pool] = roomFor(shares, pool, 1, still[0]);
        }
    }

    /// Reverts unless the limits hold in the 86,400 seconds that end at a payment of
    /// `amount` on `route` at `time`, which found users' money of `moneyBefore`.
    /// @return b B by the slow program.
    function limitsHold(
        Vault memory vault,
        uint256 time,
        uint256 route,
        uint256 amount,
        uint256 moneyBefore
    ) internal pure returns (uint256 b) {
        Shares memory shares = sharesAt(vault, time);
        uint256[5] memory paid = shares.paid;
        require(paid[0] + paid[1] + paid[2] + paid[3] + paid[4] <= shares.all5, "all routes");
        require(amount <= moneyBefore, "more than users' money");
        if (route == 0) {
            require(paid[0] <= shares.quick2, "Quick");
        } else if (route <= 2) {
            require(paid[1] + paid[2] <= 2 * shares.hs, "the small pool");
        } else {
            require(paid[3] + paid[4] <= 2 * shares.hl, "the large pool");
        }
        return shares.b;
    }

    /// @return waiting The sum of what is left of the places of a line.
    function lineOf(Vault memory vault, uint256 pool, uint256 side)
        internal
        pure
        returns (uint256 waiting, uint256 open, uint256 since)
    {
        Line memory line = vault.lines[pool][side];
        return (waitingIn(line), line.open, line.since);
    }

    /// @return given Whether the debt has a place in the line of its pool and side.
    /// @return left What is left of it.
    /// @return ahead What is left of the places before it.
    function placeOf(Vault memory vault, bytes32 debt, uint256 pool, uint256 side)
        internal
        pure
        returns (bool given, uint256 left, uint256 ahead)
    {
        Line memory line = vault.lines[pool][side];
        uint256 index;
        (given, index) = placeIn(line, debt);
        if (given) return (true, line.places[index].left, leftBefore(line, index));
    }

    /// @return What a debt that was sent before is still owed.
    function owedOf(Vault memory vault, bytes32 debt) internal pure returns (uint256) {
        for (uint256 i = 0; i < vault.accepted; ++i) {
            if (vault.debts[i] == debt) return vault.owed[i];
        }
        revert("never sent");
    }

    /// Between two calls time takes units off what is left, from the front.
    /// @return passed Whether it took any.
    function letTimePass(Vault memory vault, Call memory call_, Shares memory shares)
        private
        pure
        returns (bool passed)
    {
        // The rooms that the call finds, before anything is taken off.
        uint256[2][2] memory found;
        for (uint256 pool = call_.first; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                found[pool][side] =
                    roomFor(shares, pool, side, waitingIn(vault.lines[pool][1 - side]));
            }
        }
        for (uint256 pool = call_.first; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                Line memory line = vault.lines[pool][side];
                if (waitingIn(line) == 0) continue;
                call_.waited[pool][side] = true;
                uint256 units = passing(vault, line, call_.time, found[pool][side]);
                for (uint256 i = 0; i < line.count && units != 0; ++i) {
                    uint256 taken = min(line.places[i].left, units);
                    if (taken == 0) continue;
                    line.places[i].left -= taken;
                    units -= taken;
                    passed = true;
                }
            }
        }
    }

    /// @return The units that time takes off a line in which something waits, at the
    ///         smaller of the room that the last call left and the room `found` now.
    function passing(Vault memory vault, Line memory line, uint256 time, uint256 found)
        private
        pure
        returns (uint256)
    {
        if (waitingIn(line) == 0) return 0;
        return min(line.open, found) * (time - vault.pausedSeconds - line.since) / 86_400;
    }

    /// A small debt is paid from the pool with the larger part, and from the small one if
    /// both are equal. In the large pool everything that waits on its side is ahead of it.
    function findPart(Vault memory vault, Call memory call_, Shares memory shares, Sent memory sent)
        private
        pure
    {
        for (uint256 pool = call_.first; pool < 2; ++pool) {
            Line memory line = vault.lines[pool][call_.side];
            uint256 room =
                roomFor(shares, pool, call_.side, waitingIn(vault.lines[pool][1 - call_.side]));
            uint256 ahead = waitingIn(line);
            if (pool == call_.first) {
                (bool given, uint256 index) = placeIn(line, call_.debt);
                if (given) ahead = leftBefore(line, index);
            }
            uint256 fits = min(call_.rest, minus(room, ahead));
            if (fits > sent.part) {
                sent.part = fits;
                sent.pool = pool;
                sent.room = room;
                sent.ahead = ahead;
            }
        }
    }

    /// Pays, refuses or fails. A payment to a debt whose place has nothing left before it
    /// takes as much off its own place, a refusal or a failure all of it. A debt that is
    /// paid while something is left before its place keeps its place as it is.
    function settle(Vault memory vault, Call memory call_, Sent memory sent, Receiver receiver)
        private
        pure
    {
        Line memory own = vault.lines[call_.first][call_.side];
        (bool given, uint256 index) = placeIn(own, call_.debt);
        sent.hadPlace = given;
        sent.reached = given && leftBefore(own, index) == 0;

        if (receiver == Receiver.Listed || (sent.part != 0 && receiver == Receiver.Refuses)) {
            sent.outcome = receiver == Receiver.Listed ? Outcome.Refused : Outcome.Failed;
            sent.part = 0;
            if (sent.reached) own.places[index].left = 0;
            return;
        }
        if (sent.part == 0) {
            sent.outcome = Outcome.NoRoom;
            sent.gotPlace = standInLine(own, call_.debt, min(call_.rest, vault.usersMoney));
            return;
        }
        sent.outcome = Outcome.Paid;
        pay(vault, call_.time, 1 + 2 * sent.pool + call_.side, sent.part);
        uint256 rest = call_.rest - sent.part;
        vault.owed[call_.number] = rest;
        if (sent.reached) own.places[index].left -= min(own.places[index].left, sent.part);
        sent.gotPlace = standInLine(own, call_.debt, min(rest, vault.usersMoney));
    }

    /// A debt without a place gets one at the end of its own line.
    function standInLine(Line memory own, bytes32 debt, uint256 amount)
        private
        pure
        returns (bool)
    {
        (bool given,) = placeIn(own, debt);
        if (amount == 0 || given) return false;
        own.places[own.count++] = Waiting(debt, amount);
        return true;
    }

    /// Every line of the call in which something waited or waits now keeps the room at
    /// the end of the call and the clock.
    function noteTheRooms(Vault memory vault, Call memory call_) private pure {
        Shares memory shares = sharesAt(vault, call_.time);
        for (uint256 pool = call_.first; pool < 2; ++pool) {
            for (uint256 side = 0; side < 2; ++side) {
                Line memory line = vault.lines[pool][side];
                if (!call_.waited[pool][side] && waitingIn(line) == 0) continue;
                line.open = roomFor(shares, pool, side, waitingIn(vault.lines[pool][1 - side]));
                line.since = call_.clock;
            }
        }
    }

    function pay(Vault memory vault, uint256 time, uint256 route, uint256 amount) private pure {
        if (amount == 0) return;
        vault.payments[vault.paid++] = Payment(time, route, amount);
        vault.usersMoney -= amount;
        vault.changes.add(uint64(time), uint96(vault.usersMoney));
    }

    /// The limits of ADR-120 points 3 and 4 at `time`, from the raw records.
    function sharesAt(Vault memory vault, uint256 time)
        private
        pure
        returns (Shares memory shares)
    {
        // The slow program is asked once for a time and a number of changes.
        if (vault.bAt != time || vault.bAfter != vault.changes.count) {
            vault.b = vault.changes.highest(uint64(time));
            vault.bAt = time;
            vault.bAfter = vault.changes.count;
        }
        shares.b = vault.b;

        uint256 everything = 0;
        for (uint256 i = 0; i < vault.paid; ++i) {
            Payment memory payment = vault.payments[i];
            if (time >= payment.time + 86_400) continue;
            shares.paid[payment.route] += payment.amount;
            everything += payment.amount;
        }
        shares.all5 = shares.b * 5 / 100;
        shares.quick2 = shares.b * 2 / 100;
        shares.left = min(vault.usersMoney, minus(shares.all5, everything));
        uint256 m = vault.released ? minus(shares.all5, shares.paid[0]) : shares.b * 3 / 100;
        uint256 half = m / 2;
        shares.hs = half / 5;
        shares.hl = half - shares.hs;
    }

    /// The room of a side in a pool while the other side waits for `waitingOfOther` there.
    function roomFor(Shares memory shares, uint256 pool, uint256 side, uint256 waitingOfOther)
        private
        pure
        returns (uint256)
    {
        uint256 h = pool == 0 ? shares.hs : shares.hl;
        uint256 byThisSide = shares.paid[1 + 2 * pool + side];
        uint256 byTheOther = shares.paid[2 + 2 * pool - side];
        uint256 keep = min(minus(h, byTheOther), waitingOfOther);
        return min(shares.left, minus(2 * h, byThisSide + byTheOther + keep));
    }

    /// @return number Which of the debts `debt` is. Its first call accepts it, with its
    ///         whole amount owed.
    function numberOf(Vault memory vault, bytes32 debt, uint256 whole)
        private
        pure
        returns (uint256 number)
    {
        while (number < vault.accepted && vault.debts[number] != debt) ++number;
        if (number < vault.accepted) return number;
        vault.debts[number] = debt;
        vault.owed[number] = whole;
        ++vault.accepted;
    }

    function placeIn(Line memory line, bytes32 debt)
        private
        pure
        returns (bool given, uint256 index)
    {
        while (index < line.count && line.places[index].debt != debt) ++index;
        given = index < line.count;
    }

    function waitingIn(Line memory line) private pure returns (uint256 sum) {
        for (uint256 i = 0; i < line.count; ++i) {
            sum += line.places[i].left;
        }
    }

    function leftBefore(Line memory line, uint256 index) private pure returns (uint256 sum) {
        for (uint256 i = 0; i < index; ++i) {
            sum += line.places[i].left;
        }
    }

    function min(uint256 a, uint256 b) private pure returns (uint256) {
        return a < b ? a : b;
    }

    /// @return `a` less `b`, or 0.
    function minus(uint256 a, uint256 b) private pure returns (uint256) {
        return a > b ? a - b : 0;
    }
}
