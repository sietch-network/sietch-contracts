// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  SignedBytes
/// @notice The 40 bytes that a signature of either scheme, leanSPHINCS or
///         SLH-DSA-SHA2-128s, is made over: ASCII `SIETCH` (6), the label of the message
///         (2) and the Keccak-256 hash of the full message (32).
library SignedBytes {
    bytes6 internal constant PREFIX = "SIETCH";
    uint256 internal constant LENGTH = 40;

    /// @param messageHash Keccak-256 of the full message. The caller hashes the message.
    function encode(bytes2 label, bytes32 messageHash) internal pure returns (bytes memory) {
        return abi.encodePacked(PREFIX, label, messageHash);
    }
}
