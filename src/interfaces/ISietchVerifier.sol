// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title ISietchVerifier
/// @notice Interface for the ZK proof verifier used by the Sietch bridge.
///         The concrete implementation is auto-generated from the Groth16/BN254
///         wrapper circuit (SIE-28). This interface allows the bridge contract
///         to be developed and tested before the verifier is ready.
interface ISietchVerifier {
    /// @notice Verify a Groth16 burn proof.
    /// @param proof  Serialised Groth16 proof bytes (pi_a, pi_b, pi_c).
    /// @param publicInputs  The four public inputs in order:
    ///        [0] nullifier
    ///        [1] merkleRoot
    ///        [2] withdrawalAmount (in wei)
    ///        [3] recipient (address packed as uint256)
    /// @return valid  True if the proof verifies against the public inputs.
    function verifyProof(bytes calldata proof, uint256[4] calldata publicInputs)
        external
        view
        returns (bool valid);
}
