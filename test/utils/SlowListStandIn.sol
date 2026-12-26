// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ISanctionsList} from "../../src/interfaces/ISanctionsList.sol";

/// Stands in for a list contract that lists every address and needs nearly all of the
/// 100,000 gas of the question (ADR-101 section 10) before it says so. Sent less than it
/// needs, it fails.
contract SlowListStandIn is ISanctionsList {
    /// What it spends before it answers. Getting here and answering cost a little more.
    uint256 internal constant SPENT = 99_650;

    function isSanctioned(address) external view returns (uint256) {
        // Fails here if less than `SPENT` is left.
        uint256 floor = gasleft() - SPENT;
        while (gasleft() > floor) {}
        return 1;
    }
}
