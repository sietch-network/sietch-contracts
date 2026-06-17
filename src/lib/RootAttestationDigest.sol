// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  RootAttestationDigest
/// @notice Canonical message digest for the BLS-threshold root attestation that
///         backs `SietchBridge.withdraw` (SIE-191).
/// @dev    Replaces `AttestationDigest.sol` (per-request ECDSA over
///         `(nullifier, token, bridge, chainId)`). Now we bind the *whole
///         finalized state root* once, signed by the consensus quorum. The
///         digest is the message that off-chain Commonware nodes feed through
///         `bls12381::ops::sign_message` (DST `BLS_SIG_BLS12381G1_XMD:SHA-256_
///         SSWU_RO_POP_`), so this library MUST stay byte-identical with the
///         off-chain hasher in `sietch-bindings::root_attestation::digest`.
///
///         Field meanings:
///         * `domainTag`  Versioned domain separator. Picked at deploy time;
///                        defaults to `keccak256("sietch.bridge.root_attestation.v1")`.
///                        Bumped (in lockstep with `validatorSet.epoch`) when the
///                        signed-message layout itself changes -- bridge migration,
///                        not validator rotation.
///         * `bridge`     Address of the bridge instance the attestation targets.
///                        Rejects replay across deployed bridge proxies.
///         * `chainId`    Destination chain id. Rejects replay across forks.
///         * `epoch`      Validator-set epoch on `SietchValidatorSet`. Rejects
///                        attestations produced by a rotated-out committee from
///                        ever clearing the verifier on a newer set.
///         * `height`     Sietch finalized block height the root belongs to.
///                        Surfaced in events for indexers and double-checked
///                        against `epoch` boundaries during rotation.
///         * `stateRoot`  The Sietch commitment-tree root this attestation
///                        endorses. The ZK burn proof's `merkleRoot` public
///                        input must match this byte-for-byte.
library RootAttestationDigest {
    /// @notice Compile-time default domain tag, locked at SIE-191 cutover.
    /// @dev    `keccak256("sietch.bridge.root_attestation.v1")`. Exposed so
    ///         deploy scripts and off-chain signers can assert agreement with
    ///         the contract instead of hard-coding the literal twice.
    bytes32 internal constant DEFAULT_DOMAIN_TAG =
        0x76cae6103296fc1a75a9151de2e987edec325d75ec41dc9e2a5d347ccb92742f;

    /// @notice Compute the message a Commonware threshold-BLS quorum signs to
    ///         attest a finalized Sietch state root.
    function digest(
        bytes32 domainTag,
        address bridge,
        uint256 chainId,
        uint256 epoch,
        uint64 height,
        bytes32 stateRoot
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(domainTag, bridge, chainId, epoch, height, stateRoot));
    }
}
