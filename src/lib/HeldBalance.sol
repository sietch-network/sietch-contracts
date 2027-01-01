// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  HeldBalance
/// @notice Keeps the lists Levels and Peaks of a vault and works out B, the highest amount
///         that users' money was never below for a full 24 hours within the last 30 days
///         (ADR-120 point 2). All times are times of Ethereum blocks in seconds and come in
///         as arguments.
/// @dev    Not checked here, and owned by the caller:
///         - recording every change of users' money, in its order on Ethereum. Changes of
///           one block are not sorted or summed up.
///         - that a time is not earlier than that of the change before. The searches rely on
///           it.
///         - calling neither `record` nor `highest` from `openExit` on (ADR-120 point 1).
library HeldBalance {
    /// One storage place. In Levels: since `time` users' money was never below `level`.
    /// In Peaks: `level` was held for 24 hours until `time`.
    struct Entry {
        uint64 time;
        uint96 level;
    }

    /// The entries are those below `length`. A drop only lowers `length`: what is left at
    /// or above it is never read, and a later add writes over it.
    struct List {
        mapping(uint256 place => Entry) entries;
        uint256 length;
    }

    /// In Levels, times and levels rise from entry to entry. In Peaks, times rise and levels
    /// fall. So every search halves its list.
    struct Lists {
        List levels;
        List peaks;
    }

    /// 24 hours: how long money has to stay to count.
    uint64 internal constant HOLD_TIME = 86_400;
    /// 29 days: a stretch of 24 hours that ends this long ago began 30 days ago.
    uint64 internal constant PEAK_TIME = 2_505_600;

    /// Takes users' money after a change in a block with the time `time`. An unchanged
    /// amount writes nothing.
    function record(Lists storage lists, uint64 time, uint96 money) internal {
        List storage levels = lists.levels;
        uint256 length = levels.length;
        // Zero before the first change. Afterwards its level is users' money.
        Entry memory newest;
        if (length != 0) newest = levels.entries[length - 1];

        if (money > newest.level) {
            if (length == 0 || newest.time != time) ++length;
            levels.entries[length - 1] = Entry(time, money);
            levels.length = length;
        } else if (money < newest.level) {
            // From Levels as it stands before this fall. Afterwards no level is above
            // `money`, and no peak would ever be added.
            uint96 held = heldNow(levels, time);
            if (money < held) addPeak(lists.peaks, time, held);
            lower(levels, money);
        }
    }

    /// @return balance B at `time`, which is not earlier than the newest change. 0 if money
    ///         has not stayed for 24 hours within the last 30 days.
    function highest(Lists storage lists, uint64 time) internal view returns (uint96 balance) {
        balance = heldNow(lists.levels, time);

        // The first peak that is still in reach is the highest of those that are.
        List storage peaks = lists.peaks;
        uint256 length = peaks.length;
        uint256 low = 0;
        uint256 high = length;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            if (peaks.entries[middle].time + PEAK_TIME < time) low = middle + 1;
            else high = middle;
        }
        if (low < length) {
            uint96 peak = peaks.entries[low].level;
            if (peak > balance) balance = peak;
        }
    }

    /// @return The level of the newest entry of Levels that is at least 24 hours old, or 0.
    function heldNow(List storage levels, uint64 time) private view returns (uint96) {
        uint256 low = 0;
        uint256 high = levels.length;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            if (levels.entries[middle].time + HOLD_TIME <= time) low = middle + 1;
            else high = middle;
        }
        return low == 0 ? 0 : levels.entries[low - 1].level;
    }

    /// Drops the peaks that are not above `held` and adds one of `held` that ends at `time`,
    /// unless a higher one already ends then.
    function addPeak(List storage peaks, uint64 time, uint96 held) private {
        uint256 low = 0;
        uint256 high = peaks.length;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            if (peaks.entries[middle].level > held) low = middle + 1;
            else high = middle;
        }
        if (low == 0 || peaks.entries[low - 1].time != time) {
            peaks.entries[low] = Entry(time, held);
            ++low;
        }
        peaks.length = low;
    }

    /// Gives the first entry of Levels that is at least `money` the level `money`, keeps its
    /// time and drops all after it. `money` is below the level of the newest entry.
    function lower(List storage levels, uint96 money) private {
        uint256 low = 0;
        uint256 high = levels.length - 1;
        while (low < high) {
            uint256 middle = (low + high) / 2;
            if (levels.entries[middle].level < money) low = middle + 1;
            else high = middle;
        }
        levels.entries[low].level = money;
        levels.length = low + 1;
    }
}
