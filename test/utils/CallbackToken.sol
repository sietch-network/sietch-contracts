// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// A token that makes the call a test has set, once, in the middle of the next transfer:
/// after the balances have moved and before the transfer returns. It keeps what the call
/// answered, and the transfer goes on also if the call was refused.
contract CallbackToken is ERC20 {
    address internal _target;
    bytes internal _data;

    bool public calledBack;
    bool public callbackSucceeded;
    bytes public callbackAnswer;

    constructor() ERC20("Calls back", "CALL") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setCallback(address target, bytes calldata data) external {
        _target = target;
        _data = data;
    }

    function _update(address from, address to, uint256 value) internal override {
        super._update(from, to, value);

        address target = _target;
        if (target == address(0) || from == address(0) || to == address(0)) return;
        // Cleared first, so that a transfer made by the call does not call again.
        delete _target;
        calledBack = true;
        (callbackSucceeded, callbackAnswer) = target.call(_data);
    }
}
