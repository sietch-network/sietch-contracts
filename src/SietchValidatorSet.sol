// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/// @title  SietchValidatorSet
/// @notice On-chain mirror of the Sietch consensus validator-set's group
///         identity (BLS12-381 G2 aggregate public key) plus a monotonically
///         increasing `epoch` counter (SIE-191).
/// @dev    The bridge calls `aggPubkey()` and `epoch()` during every
///         withdrawal to verify the BLS-threshold root attestation. Rotation
///         is owner-gated: v1 starts with the deploy EOA, with the explicit
///         intention to migrate to a Safe multisig before mainnet so a single
///         compromised key cannot freeze withdrawals by rotating to a
///         garbage pubkey.
///
///         `epoch` is monotonic and must be strictly greater than the
///         previously stored one to prevent replay of a rolled-back rotation.
///         The bridge cross-checks the epoch in the attestation digest to
///         ensure attestations from a rotated-out committee can never clear
///         the verifier on the new committee.
///
///         Storage is intentionally minimal (two slots + Ownable) so this
///         contract can stay non-upgradeable -- a rotation/owner mistake is
///         recoverable by deploying a new instance and pointing the bridge at
///         it via `setValidatorSet`.
contract SietchValidatorSet is Ownable2Step {
    /// @notice EIP-2537 uncompressed G2 aggregate public key (256 bytes) of
    ///         the active consensus committee.
    bytes public aggPubkey;

    /// @notice Monotonically increasing rotation counter.
    uint256 public epoch;

    event ValidatorSetRotated(uint256 indexed oldEpoch, uint256 indexed newEpoch);

    error EpochNotMonotonic(uint256 current, uint256 proposed);
    error InvalidPubkeyLength(uint256 got);

    /// @param initialOwner   Owner key with rotation rights. v1: deploy EOA.
    /// @param initialPubkey  EIP-2537 uncompressed G2 (256 bytes) of the
    ///                       genesis validator set.
    /// @param initialEpoch   Starts at 1 by convention so the bridge can
    ///                       reject unsigned digests that fall back to 0.
    constructor(address initialOwner, bytes memory initialPubkey, uint256 initialEpoch)
        Ownable(initialOwner)
    {
        if (initialPubkey.length != 256) revert InvalidPubkeyLength(initialPubkey.length);
        aggPubkey = initialPubkey;
        epoch = initialEpoch;
        emit ValidatorSetRotated(0, initialEpoch);
    }

    /// @notice Rotate the on-chain validator set. Off-chain coordination
    ///         requirement: no validator may emit a root attestation under
    ///         the new key until this transaction has been mined and the
    ///         bridge has observed `epoch == newEpoch`. Otherwise an
    ///         attestation produced under the old key would be served to
    ///         withdrawers and rejected by the bridge.
    function rotate(bytes calldata newPubkey, uint256 newEpoch) external onlyOwner {
        if (newPubkey.length != 256) revert InvalidPubkeyLength(newPubkey.length);
        if (newEpoch <= epoch) revert EpochNotMonotonic(epoch, newEpoch);
        uint256 oldEpoch = epoch;
        aggPubkey = newPubkey;
        epoch = newEpoch;
        emit ValidatorSetRotated(oldEpoch, newEpoch);
    }
}
