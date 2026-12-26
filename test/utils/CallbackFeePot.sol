// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// A fee pot that makes the call a test has set, once, while it receives ether, with the
/// ether the test has set. It keeps what the call answered, and accepts the ether also if
/// the call was refused.
contract CallbackFeePot {
    address internal _target;
    uint256 internal _value;
    bytes internal _data;

    bool public calledBack;
    bool public callbackSucceeded;
    bytes public callbackAnswer;

    function setCallback(address target, uint256 value, bytes calldata data) external {
        _target = target;
        _value = value;
        _data = data;
    }

    receive() external payable {
        address target = _target;
        if (target == address(0)) return;
        // Cleared first, so that ether which arrives during the call does not call again.
        delete _target;
        calledBack = true;
        (callbackSucceeded, callbackAnswer) = target.call{value: _value}(_data);
    }
}
