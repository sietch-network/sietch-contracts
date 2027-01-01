// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// B by the definition of ADR-120 point 2, from every change of users' money in its order.
///
/// A stretch longer than 24 hours is never held higher than its first 24 hours, so only
/// stretches of 24 hours are tried. In a second with changes, the stretch that covers the
/// fewest amounts begins after the last change of its first second and ends before the
/// changes of its last second.
library SlowHeldBalance {
    uint64 internal constant DAY = 86_400;
    uint64 internal constant WINDOW = 2_592_000;

    struct History {
        uint64[] times;
        uint96[] money;
        uint256 count;
    }

    function empty(uint256 capacity) internal pure returns (History memory) {
        return History(new uint64[](capacity), new uint96[](capacity), 0);
    }

    /// `time` is never lower than that of the change before.
    function add(History memory history, uint64 time, uint96 money) internal pure {
        history.times[history.count] = time;
        history.money[history.count] = money;
        ++history.count;
    }

    /// @return best The greatest amount that users' money was never below during some stretch.
    function highest(History memory history, uint64 time) internal pure returns (uint96 best) {
        if (time < DAY) return 0;
        uint64 first = time < WINDOW ? 0 : time - WINDOW;
        uint64 last = time - DAY;
        best = leastOfStretch(history, first, 0);
        // The least of a stretch can change only where its first or its last second passes
        // a change.
        for (uint256 i = 0; i < history.count; ++i) {
            uint64 change = history.times[i];
            if (change >= first && change <= last) {
                best = max(best, leastOfStretch(history, change, i));
            }
            // From this start on the change lies inside the stretch.
            if (change + 1 >= first + DAY && change + 1 <= last + DAY) {
                best = max(best, leastOfStretch(history, change + 1 - DAY, i));
            }
        }
    }

    /// @return least The amount that users' money was never below from the second `start` to
    ///         the second 24 hours later.
    /// @param near Any change, to search from.
    function leastOfStretch(History memory history, uint64 start, uint256 near)
        internal
        pure
        returns (uint96 least)
    {
        uint256 i = near;
        while (i < history.count && history.times[i] <= start) ++i;
        while (i > 0 && history.times[i - 1] > start) --i;
        least = i == 0 ? 0 : history.money[i - 1];
        for (; i < history.count && history.times[i] < start + DAY; ++i) {
            if (history.money[i] < least) least = history.money[i];
        }
    }

    function max(uint96 a, uint96 b) private pure returns (uint96) {
        return a > b ? a : b;
    }
}
