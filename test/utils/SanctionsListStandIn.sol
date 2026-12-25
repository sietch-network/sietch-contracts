// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ISanctionsList} from "../../src/interfaces/ISanctionsList.sol";

/// Stands in for the list contract. It answers 0 for every address until a test sets
/// another number for it.
contract SanctionsListStandIn is ISanctionsList {
    mapping(address => uint256) internal _answers;

    function setAnswer(address account, uint256 answer) external {
        _answers[account] = answer;
    }

    function isSanctioned(address account) external view returns (uint256) {
        return _answers[account];
    }
}
