// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SietchRoot} from "../../src/SietchRoot.sol";

/// Sets the last deposit number given out and opens deposits, as 2^32 - 1 deposits and the
/// reopening vote (SIE-264) would. It also shows the two verifiers, which have no view of
/// their own.
contract SietchRootHarness is SietchRoot {
    constructor(Setup memory setup) SietchRoot(setup) {}

    function setLastDepositNumber(uint64 number) external {
        _lastDepositNumber = number;
    }

    function openDeposits() external {
        _depositsOpen = true;
    }

    function leanSphincsVerifier() external view returns (address) {
        return LEAN_SPHINCS_VERIFIER;
    }

    function slhDsaVerifier() external view returns (address) {
        return SLH_DSA_VERIFIER;
    }
}
