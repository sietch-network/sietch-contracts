// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SietchVault} from "../../src/SietchVault.sol";

/// Shows what the vault keeps without a view of its own, and sets the stored deposit fee
/// and the stored cap as a carried-out vote will. It checks none of the rules of such a
/// vote.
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

    function setDepositFee(uint16 fee) external {
        _depositFee = fee;
    }

    function setCap(uint96 cap) external {
        _cap = cap;
    }
}
