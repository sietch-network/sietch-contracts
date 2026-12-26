// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IListViews} from "../../src/interfaces/IListViews.sol";
import {ISanctionsList} from "../../src/interfaces/ISanctionsList.sol";

/// Stands in for the list contract. It answers 0 for every address until a test sets
/// another number for it, and names the root contract that a test sets.
contract SanctionsListStandIn is ISanctionsList, IListViews {
    mapping(address => uint256) internal _answers;
    address public rootContract;

    function setAnswer(address account, uint256 answer) external {
        _answers[account] = answer;
    }

    function setRootContract(address root) external {
        rootContract = root;
    }

    function isSanctioned(address account) external view returns (uint256) {
        return _answers[account];
    }
}
