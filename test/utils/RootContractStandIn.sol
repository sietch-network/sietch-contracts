// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IRootContract} from "../../src/interfaces/IRootContract.sol";

/// Stands in for the root contract. A test sets its answers and can make every call of
/// the interface refuse. While its lock is on, `takeDepositNumber` and
/// `recordFinishedRoots` refuse, as the interface says. It does not check who calls.
contract RootContractStandIn is IRootContract {
    error Refused();
    error LockIsOn();
    error AlreadyLocked();
    error NotLocked();
    error NotTheLockHolder();

    bool internal _refuses;
    bool internal _depositsOpen;
    uint96 internal _creditPrice;
    uint64 internal _nextDepositNumber = 1;
    uint64 internal _highestDepositCovered;
    address internal _lockHolder;
    uint64 internal _numberOfStops;

    function setRefuses(bool refuses) external {
        _refuses = refuses;
    }

    function setDepositsOpen(bool open) external {
        _depositsOpen = open;
    }

    function setCreditPrice(uint96 price) external {
        _creditPrice = price;
    }

    function setNextDepositNumber(uint64 number) external {
        _nextDepositNumber = number;
    }

    function setHighestDepositCovered(uint64 number) external {
        _highestDepositCovered = number;
    }

    function setNumberOfStops(uint64 number) external {
        _numberOfStops = number;
    }

    function takeDepositNumber() external returns (uint64 depositNumber) {
        _refuseIfTold();
        if (_lockHolder != address(0)) revert LockIsOn();
        depositNumber = _nextDepositNumber++;
    }

    function depositsOpen() external view returns (bool) {
        _refuseIfTold();
        return _depositsOpen;
    }

    function creditPrice() external view returns (uint96) {
        _refuseIfTold();
        return _creditPrice;
    }

    function recordFinishedRoots() external view returns (uint64) {
        _refuseIfTold();
        if (_lockHolder != address(0)) revert LockIsOn();
        return _highestDepositCovered;
    }

    function numberOfStops() external view returns (uint64) {
        _refuseIfTold();
        return _numberOfStops;
    }

    function quickShareReleased() external view returns (bool) {
        _refuseIfTold();
        return false;
    }

    function paymentLocked() external view returns (bool) {
        _refuseIfTold();
        return _lockHolder != address(0);
    }

    function lockPayments() external {
        _refuseIfTold();
        if (_lockHolder != address(0)) revert AlreadyLocked();
        _lockHolder = msg.sender;
    }

    function unlockPayments() external {
        _refuseIfTold();
        if (_lockHolder == address(0)) revert NotLocked();
        if (_lockHolder != msg.sender) revert NotTheLockHolder();
        _lockHolder = address(0);
    }

    function _refuseIfTold() internal view {
        if (_refuses) revert Refused();
    }
}
