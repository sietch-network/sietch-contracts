// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// A token whose issuer has blocked one address: every transfer to the address a test has
/// set is refused, also one of 0. That address can still send.
contract BlockingToken is ERC20 {
    error Blocked(address account);

    address internal _blocked;

    constructor() ERC20("Blocking", "BLOCK") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    /// The zero address blocks nobody.
    function setBlocked(address account) external {
        _blocked = account;
    }

    function _update(address from, address to, uint256 value) internal override {
        if (to != address(0) && to == _blocked) revert Blocked(to);
        super._update(from, to, value);
    }
}
