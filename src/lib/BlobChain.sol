// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  BlobChain
/// @notice The blob chain of one sender and upload number (ADR-101 section 8, "Blobs"). It
///         starts at 32 zero bytes and takes one step for each blob, in their order.
library BlobChain {
    function step(bytes32 previousValue, bytes32 versionedHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes2(0x0702), previousValue, versionedHash));
    }
}
