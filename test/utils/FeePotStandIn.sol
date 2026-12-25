// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// Stands in for the fee pot. It accepts ether until a test tells it to refuse.
contract FeePotStandIn {
    error Refused();

    bool internal _refuses;

    receive() external payable {
        if (_refuses) revert Refused();
    }

    function setRefuses(bool refuses) external {
        _refuses = refuses;
    }
}
