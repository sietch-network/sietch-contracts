// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ISietchVerifier} from "../interfaces/ISietchVerifier.sol";

/// @title MockVerifier
/// @notice Test-only verifier that accepts all proofs. Replaced by the real
///         Groth16 verifier (SIE-28) for integration and production use.
contract MockVerifier is ISietchVerifier {
    bool public shouldPass;

    constructor() {
        shouldPass = true;
    }

    function setShouldPass(bool _shouldPass) external {
        shouldPass = _shouldPass;
    }

    function verifyProof(bytes calldata, uint256[4] calldata)
        external
        view
        override
        returns (bool)
    {
        return shouldPass;
    }
}
