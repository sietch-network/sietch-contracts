// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SietchVault} from "../../src/SietchVault.sol";

/// Shows what the vault keeps without a view of its own, and sets the stored deposit fee
/// and the stored cap as a carried-out vote will. It checks none of the rules of such a
/// vote. It also sets users' money, so that a test can start from a vault that is nearly
/// full, and settles a deposit without sending anything, as the refund at the exit will
/// (SIE-263). `landDepositFeeVote`, `landCapRaise` and `carryOutVote` call the vault's own
/// functions for an accepted vote, as `sendVote` and `carryOut` will once they have checked
/// the vote (SIE-264). They add no check and leave none out.
contract SietchVaultHarness is SietchVault {
    constructor(Setup memory setup) SietchVault(setup) {}

    function generation() external view returns (uint16) {
        return GENERATION;
    }

    function token() external view returns (address) {
        return TOKEN;
    }

    function rootContract() external view returns (address) {
        return address(ROOT_CONTRACT);
    }

    function slhDsaVerifier() external view returns (address) {
        return SLH_DSA_VERIFIER;
    }

    function usersMoney() external view returns (uint96) {
        return _usersMoney;
    }

    function apartInAsset() external view returns (uint96) {
        return _apartInAsset;
    }

    function apartInEth() external view returns (uint96) {
        return _apartInEth;
    }

    function recordHash(uint64 depositNumber) external view returns (bytes32) {
        return _recordHashes[depositNumber];
    }

    function packPayment(uint64 depositNumber) external view returns (uint96) {
        return _packPayments[depositNumber].amount;
    }

    function settled(uint64 depositNumber) external view returns (bool) {
        return _packPayments[depositNumber].settled;
    }

    function settle(uint64 depositNumber, uint96 fee) external returns (uint96) {
        return _settle(depositNumber, fee);
    }

    function setDepositFee(uint16 fee) external {
        _depositFee = fee;
    }

    function setCap(uint96 cap) external {
        _cap = cap;
    }

    function setUsersMoney(uint96 amount) external {
        _usersMoney = amount;
    }

    function landDepositFeeVote(bytes calldata action, uint8 ownerSeats) external {
        _landDepositFeeVote(action, ownerSeats);
    }

    function landCapRaise(bytes calldata action, uint8 ownerSeats) external {
        _landCapRaise(action, ownerSeats);
    }

    function carryOutVote(uint64 actionNumber) external {
        _carryOutVote(actionNumber);
    }

    function lastCapRaiseAt() external view returns (uint64) {
        return _lastCapRaiseAt;
    }

    /// What is stored under an action number: all 0 where no vote waits.
    function waitingVote(uint64 actionNumber)
        external
        view
        returns (uint96 value, uint64 stops, uint16 code, uint64 takesEffectAt)
    {
        WaitingVote memory vote = _waitingVotes[actionNumber];
        return (vote.value, vote.stops, vote.code, _takesEffectAt[actionNumber]);
    }
}
