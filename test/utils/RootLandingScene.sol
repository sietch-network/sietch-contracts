// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";

import {SietchRoot} from "../../src/SietchRoot.sol";
import {RootLandings} from "./RootLandings.sol";
import {SanctionsListStandIn} from "./SanctionsListStandIn.sol";
import {SietchRootHarness} from "./SietchRootHarness.sol";
import {VaultStandIn} from "./VaultStandIn.sol";

/// The world of vectors/root-landings.json around a root contract: the contract at the address
/// that the signed roots name, deployed in the file's block, its three deposit numbers taken
/// through a stand-in vault, and the blobs of both roots posted by an uploader who is not the
/// one who lands them. A test builds a `Landing` of one of the two roots, changes one thing
/// and sends it.
abstract contract RootLandingScene is RootLandings {
    /// The five inputs of `landRoot`.
    struct Landing {
        bytes message;
        address uploader;
        uint64 uploadNumber;
        bytes4 seats;
        bytes signatures;
    }

    // The blobs of the published case `blob-chain-three-blobs`. Root 2 posts them in the
    // order C, A, B of `blob-chain-three-blobs-reordered`.
    bytes32 internal constant BLOB_A =
        0x015152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f;
    bytes32 internal constant BLOB_B =
        0x017172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f;
    bytes32 internal constant BLOB_C =
        0x019192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf;

    uint64 internal constant UPLOAD_1 = 7;
    uint64 internal constant UPLOAD_2 = 8;

    // Where the fields of a root message start (ADR-101 section 3).
    uint256 internal constant AT_VERSION = 2;
    uint256 internal constant AT_CHAIN_ID = 4;
    uint256 internal constant AT_ROOT_CONTRACT = 36;
    uint256 internal constant AT_GENERATION = 56;
    uint256 internal constant AT_KIND = 58;
    uint256 internal constant AT_HEIGHT = 60;
    uint256 internal constant AT_PARENT = 68;
    uint256 internal constant AT_RESTART_NUMBER = 100;
    uint256 internal constant AT_BLOCK_NUMBER = 108;
    uint256 internal constant AT_BLOCK_HASH = 116;
    uint256 internal constant AT_BLOCK_TIME = 148;
    uint256 internal constant AT_SIETCH_BLOCK = 156;
    uint256 internal constant AT_NOTE_TREE = 204;
    uint256 internal constant AT_NORMAL_ANSWERED = 372;
    uint256 internal constant AT_PLACE_ANSWERED = 380;
    uint256 internal constant AT_COVERED = 388;
    uint256 internal constant AT_BLOB_CHAIN = 460;
    uint256 internal constant AT_SIGNING_SET = 500;
    uint256 internal constant AT_NEXT_SET = 532;

    SietchRootHarness internal root;
    VaultStandIn internal vault;
    address internal uploader;

    uint64 internal deploymentTime;
    /// The 564 bytes of root 1 and root 2 and their seat maps.
    bytes internal message1;
    bytes internal message2;
    bytes4 internal seats1;
    bytes4 internal seats2;
    /// The 20 pairs of the sample set of vectors/validator-approvals.json.
    bytes internal samplePairs;

    /// Deploys the contract with this leanSPHINCS verifier and builds the world around it.
    function setUpWorld(address verifier) internal {
        string memory json = landingsFile();
        World memory world = worldOf(json);
        Root[] memory roots = rootsOf(json);
        message1 = roots[0].message;
        message2 = roots[1].message;
        seats1 = bytes4(roots[0].seats);
        seats2 = bytes4(roots[1].seats);
        Seat[] memory sample = seatsOf(file());
        bytes memory pairs;
        for (uint256 seat = 0; seat < sample.length; ++seat) {
            pairs = bytes.concat(pairs, sample[seat].leanSphincsKey, sample[seat].slhDsaKey);
        }
        samplePairs = pairs;
        deploymentTime = world.deploymentTime;
        uploader = makeAddr("uploader");

        vm.chainId(world.chainId);
        vm.roll(world.deploymentBlockNumber);
        vm.warp(world.deploymentTime);
        SanctionsListStandIn list = new SanctionsListStandIn();
        list.setRootContract(world.rootContract);
        address own = deployOwnVault(address(list), world.rootContract);
        SietchRoot.Setup memory setup = setupWith(address(list), own, world.generation, verifier);
        deployCodeTo(
            "SietchRootHarness.sol:SietchRootHarness", abi.encode(setup), world.rootContract
        );
        root = SietchRootHarness(world.rootContract);

        for (uint256 i = 0; i < world.deposits.length; ++i) {
            vm.roll(world.deposits[i].blockNumber);
            vm.warp(world.deposits[i].time);
            takeDeposit(world.deposits[i].number);
        }
        post(uploader, UPLOAD_1, chainOfRoot1());
        post(uploader, UPLOAD_2, chainOfRoot2());
    }

    /// Deploys the vault of asset 1 in the root contract's list: a stand-in, unless a test
    /// puts a real one there.
    function deployOwnVault(address list, address) internal virtual returns (address) {
        vault = new VaultStandIn(1, list);
        return address(vault);
    }

    /// Takes the next deposit number of the world through that vault.
    function takeDeposit(uint64 number) internal virtual {
        vm.prank(address(vault));
        assertEq(root.takeDepositNumber(), number);
    }

    /// What the root contract is deployed with. The SLH-DSA verifier is only pinned at
    /// deployment, so the code of the list contract stands in.
    function setupWith(address list, address own, uint16 generation, address verifier)
        internal
        view
        returns (SietchRoot.Setup memory setup)
    {
        setup.generation = generation;
        setup.creditPrice = 4_000_000_000_000;
        setup.listContract = list;
        setup.vaults = new SietchRoot.Vault[](1);
        setup.vaults[0] = SietchRoot.Vault(1, own);
        setup.firstValidatorSet = samplePairs;
        setup.leanSphincsVerifier = verifier;
        setup.leanSphincsVerifierCodeHash = verifier.codehash;
        setup.slhDsaVerifier = list;
        setup.slhDsaVerifierCodeHash = list.codehash;
    }

    // ---- The two roots

    /// The signature block that goes with root `number`, 1 or 2.
    function signaturesOfRoot(uint256 number) internal view virtual returns (bytes memory);

    function root1() internal view returns (Landing memory) {
        return Landing(message1, uploader, UPLOAD_1, seats1, signaturesOfRoot(1));
    }

    function root2() internal view returns (Landing memory) {
        return Landing(message2, uploader, UPLOAD_2, seats2, signaturesOfRoot(2));
    }

    /// Moves to a block in which `message` can name its Ethereum block: 50 blocks and 200
    /// seconds after it, with the block hash that the message has.
    function moveToLandingOf(bytes memory message) internal {
        uint64 named = uint64(uintAt(message, AT_BLOCK_NUMBER, 8));
        vm.roll(named + 50);
        vm.warp(uintAt(message, AT_BLOCK_TIME, 8) + 200);
        vm.setBlockhash(named, bytes32(uintAt(message, AT_BLOCK_HASH, 32)));
    }

    function land(Landing memory call) internal {
        root.landRoot(call.message, call.uploader, call.uploadNumber, call.seats, call.signatures);
    }

    function landRoot1() internal {
        moveToLandingOf(message1);
        land(root1());
    }

    // ---- What a call does

    /// The call reverts with `revertData`, sends no event and changes nothing that landing
    /// stores.
    function assertRefused(Landing memory call, bytes memory revertData) internal {
        assertRefused(call, 0, revertData);
    }

    function assertRefused(Landing memory call, uint256 wei_, bytes memory revertData) internal {
        bytes32 rootHash = keccak256(call.message);
        bytes memory before = stored(rootHash);
        vm.recordLogs();

        (bool accepted, bytes memory answer) = address(root).call{value: wei_}(
            abi.encodeCall(
                root.landRoot,
                (call.message, call.uploader, call.uploadNumber, call.seats, call.signatures)
            )
        );

        assertFalse(accepted, "accepted");
        assertEq(answer, revertData, "revert data");
        assertEq(vm.getRecordedLogs().length, 0, "events");
        assertEq(stored(rootHash), before, "storage");
    }

    /// The call lands and sends one event.
    function assertLands(Landing memory call) internal {
        vm.recordLogs();

        land(call);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(root));
        assertEq(root.newestLandedRoot(), keccak256(call.message));
    }

    /// Everything that landing stores, once and under `rootHash`.
    function stored(bytes32 rootHash) internal view returns (bytes memory) {
        (bytes32 setHash, bytes memory pairs) = root.activeSet();
        (bytes32 finished,) = root.newestFinishedRoot();
        return abi.encode(
            abi.encode(root.newestLandedRoot(), finished, root.restartNumber()),
            abi.encode(root.quickNumber(), root.numberOfStops(), root.quickShareReleased()),
            abi.encode(root.quickOpen(), root.repeatWaits(), root.rejectedAt(rootHash)),
            abi.encode(setHash, pairs),
            abi.encode(root.rootEntry(rootHash), root.ethereumBlockEntry(rootHash)),
            abi.encode(root.landedRoot(rootHash), root.answered(rootHash)),
            abi.encode(root.trees(rootHash), root.gasRecord(rootHash))
        );
    }

    // ---- Blobs

    function chainOfRoot1() internal pure returns (bytes32[] memory hashes) {
        hashes = new bytes32[](3);
        (hashes[0], hashes[1], hashes[2]) = (BLOB_A, BLOB_B, BLOB_C);
    }

    function chainOfRoot2() internal pure returns (bytes32[] memory hashes) {
        hashes = new bytes32[](3);
        (hashes[0], hashes[1], hashes[2]) = (BLOB_C, BLOB_A, BLOB_B);
    }

    function post(address sender, uint64 uploadNumber, bytes32[] memory hashes) internal {
        vm.blobhashes(hashes);
        vm.prank(sender);
        root.postData(uploadNumber);
    }

    // ---- The bytes of a message

    /// A copy of `message` with `value` from `offset` on.
    function changed(bytes memory message, uint256 offset, bytes memory value)
        internal
        pure
        returns (bytes memory copy)
    {
        copy = bytes.concat(message);
        for (uint256 i = 0; i < value.length; ++i) {
            copy[offset + i] = value[i];
        }
    }

    function uintAt(bytes memory message, uint256 offset, uint256 length)
        internal
        pure
        returns (uint256 value)
    {
        for (uint256 i = 0; i < length; ++i) {
            value = value << 8 | uint8(message[offset + i]);
        }
    }
}
