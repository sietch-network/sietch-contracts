// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SietchRoot} from "../../src/SietchRoot.sol";

/// Sets the last deposit number given out and opens deposits, as 2^32 - 1 deposits and the
/// reopening vote (SIE-264) would, and the number of blobs of an upload. It also shows the
/// two verifiers and the blob chain, which have no view of their own.
contract SietchRootHarness is SietchRoot {
    constructor(Setup memory setup) SietchRoot(setup) {}

    function setLastDepositNumber(uint64 number) external {
        _lastDepositNumber = number;
    }

    function openDeposits() external {
        _depositsOpen = true;
    }

    /// Sets the number of blobs of a sender and upload number, as posting that many would.
    /// The running value stays.
    function setBlobCount(address sender, uint64 uploadNumber, uint64 blobs) external {
        _blobUploads[sender][uploadNumber].blobs = blobs;
    }

    function blobUpload(address sender, uint64 uploadNumber)
        external
        view
        returns (bytes32 value, uint64 blobs)
    {
        BlobUpload storage upload = _blobUploads[sender][uploadNumber];
        return (upload.value, upload.blobs);
    }

    function leanSphincsVerifier() external view returns (address) {
        return LEAN_SPHINCS_VERIFIER;
    }

    function slhDsaVerifier() external view returns (address) {
        return SLH_DSA_VERIFIER;
    }
}
