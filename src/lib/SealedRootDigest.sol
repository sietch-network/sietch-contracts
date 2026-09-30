// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  SealedRootDigest
/// @notice Message the Sietch threshold-BLS quorum signs to attest the final
///         root of a sealed commitment tree (ADR-032). Backs
///         `SietchBridge.registerSealedRoot`.
/// @dev    Byte-identical with `sietch_bindings::sealed_root_digest`.
///         `SEAL_DOMAIN_TAG` differs from the state-root domain tag and the
///         digest binds `treeId`, so a per-block state-root attestation can
///         never be registered as a sealed root. Without that separation any
///         relayer could register an intermediate attested root of tree `t`
///         first, and the sequential registry would then block the real final
///         root forever.
library SealedRootDigest {
    /// @notice `keccak256("sietch.bridge.sealed_root.v1")`.
    bytes32 internal constant SEAL_DOMAIN_TAG =
        0x15bc97d086dda43d1ae0c91f490666598e2e328a9b423e5345fd6cb4223da976;

    function digest(
        address bridge,
        uint256 chainId,
        uint256 epoch,
        uint32 treeId,
        uint64 sealHeight,
        bytes32 sealedRoot
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(SEAL_DOMAIN_TAG, bridge, chainId, epoch, treeId, sealHeight, sealedRoot)
        );
    }
}
