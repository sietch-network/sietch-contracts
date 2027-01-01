// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {HeldBalance} from "../../src/lib/HeldBalance.sol";

/// Holds the two lists that the vault will hold, and shows the entries below their lengths.
contract HeldBalanceHarness {
    HeldBalance.Lists internal lists;

    function record(uint64 time, uint96 money) external {
        HeldBalance.record(lists, time, money);
    }

    function highest(uint64 time) external view returns (uint96) {
        return HeldBalance.highest(lists, time);
    }

    /// @return The gas of the one call into the library.
    function recordGas(uint64 time, uint96 money) external returns (uint256) {
        uint256 before = gasleft();
        HeldBalance.record(lists, time, money);
        return before - gasleft();
    }

    /// @return balance B.
    /// @return used The gas of the one call into the library.
    function highestGas(uint64 time) external view returns (uint96 balance, uint256 used) {
        uint256 before = gasleft();
        balance = HeldBalance.highest(lists, time);
        used = before - gasleft();
    }

    function levels() external view returns (HeldBalance.Entry[] memory) {
        return entriesOf(lists.levels);
    }

    function peaks() external view returns (HeldBalance.Entry[] memory) {
        return entriesOf(lists.peaks);
    }

    function entriesOf(HeldBalance.List storage list)
        private
        view
        returns (HeldBalance.Entry[] memory entries)
    {
        entries = new HeldBalance.Entry[](list.length);
        for (uint256 place = 0; place < entries.length; ++place) {
            entries[place] = list.entries[place];
        }
    }
}
