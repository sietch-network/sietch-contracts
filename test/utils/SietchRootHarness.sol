// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SietchRoot} from "../../src/SietchRoot.sol";
import {RootLanding} from "../../src/lib/RootLanding.sol";
import {RootMessage} from "../../src/lib/RootMessage.sol";

/// Sets the last deposit number given out and opens deposits, as 2^32 - 1 deposits and the
/// reopening vote (SIE-264) would, and the number of blobs of an upload. It also shows the
/// two verifiers, the blob chain and what landing stores, which have no view of their own,
/// and sets the stored values that only later parts will write.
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

    // ---- What landing stores

    function newestLandedRoot() external view returns (bytes32) {
        return _newestLandedRoot;
    }

    function rejectedAt(bytes32 rootHash) external view returns (uint64) {
        return _rejectedAt[rootHash];
    }

    function quickOpen() external view returns (bool) {
        return _quickOpen;
    }

    function repeatWaits() external view returns (bool) {
        return _repeatWaits;
    }

    function activeSet() external view returns (bytes32 hash, bytes memory pairs) {
        return (_activeSetHash, _activeSet);
    }

    function rootEntry(bytes32 rootHash) external view returns (Root memory) {
        return _roots[rootHash];
    }

    function ethereumBlockEntry(bytes32 rootHash) external view returns (EthereumBlock memory) {
        return _ethereumBlocks[rootHash];
    }

    function landedRoot(bytes32 rootHash) external view returns (LandedRoot memory) {
        return _landedRoots[rootHash];
    }

    function answered(bytes32 rootHash) external view returns (Answered memory) {
        return _answered[rootHash];
    }

    function trees(bytes32 rootHash) external view returns (Trees memory) {
        return _trees[rootHash];
    }

    function gasRecord(bytes32 rootHash) external view returns (GasRecord memory) {
        return _gasRecords[rootHash];
    }

    /// What landing compares the next root with.
    function parentOfTheNextRoot() external view returns (RootLanding.Parent memory) {
        return _parent();
    }

    // ---- What later parts write: rejection, Quick, confirmations, requests and validator
    // ---- changes

    /// Makes a root void, as `rejectRoot` (SIE-264) and `voidRoot` (SIE-260) will.
    function voidFrom(bytes32 rootHash) external {
        _voidFrom(rootHash);
    }

    /// Opens Quick, as a carried out vote `0x0007` (SIE-264) will.
    function openQuick() external {
        _quickOpen = true;
    }

    /// Sets the newest landed root that is not void, with no other effect of a void.
    function setNewestLandedRoot(bytes32 rootHash) external {
        _newestLandedRoot = rootHash;
    }

    /// Sets the end of a root's wait without holds, as its third confirmation (SIE-256 rule 7)
    /// or the three votes (SIE-264 rule 13) will.
    function setWaitEnd(bytes32 rootHash, uint64 time) external {
        _roots[rootHash].waitEndsAt = time;
    }

    function setLandedAt(bytes32 rootHash, uint64 time) external {
        _roots[rootHash].landedAt = time;
    }

    function setRestartNumber(uint64 number) external {
        _restartNumber = number;
    }

    function setAnswered(bytes32 rootHash, uint64 normal, uint64 place) external {
        _answered[rootHash] = Answered(normal, place);
    }

    function setNextSet(bytes32 rootHash, bytes32 nextSetHash) external {
        _landedRoots[rootHash].nextSetHash = nextSetHash;
    }

    function setActiveSet(bytes32 hash, bytes calldata pairs) external {
        _activeSetHash = hash;
        _activeSet = pairs;
    }

    /// Reads the message as landing does and sends the contract's own `RootLanded`.
    function sendRootLanded(bytes calldata message, uint64 time) external {
        (bytes32 rootHash,) = RootMessage.read(message);
        emit RootLanded(rootHash, message, time);
    }
}
