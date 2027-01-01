// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ValidatorApprovals} from "./ValidatorApprovals.sol";

/// @notice Reads vectors/root-landings.json: the world of two roots that can land, the roots
/// and their signatures. vectors/README.md names the parts of the file. The seats that sign
/// are those of vectors/validator-approvals.json, read with `seatsOf(file())`, and the
/// signatures have the form of that file, so `signaturesOf` reads them here too.
abstract contract RootLandings is ValidatorApprovals {
    struct Deposit {
        uint64 number;
        uint64 blockNumber;
        uint64 time;
    }

    struct World {
        uint256 chainId;
        address rootContract;
        uint16 generation;
        uint64 deploymentBlockNumber;
        uint64 deploymentTime;
        Deposit[] deposits;
    }

    /// The fields of a root message, named as in the input of a published case of 0x0501.
    struct Input {
        bytes2 interfaceVersion;
        uint256 chainId;
        address rootContract;
        uint16 generation;
        uint16 kind;
        uint64 rootHeight;
        bytes32 parentRootHash;
        uint64 restartNumber;
        uint64 ethereumBlockNumber;
        bytes32 ethereumBlockHash;
        uint64 ethereumBlockTime;
        uint64 lastSietchBlockNumber;
        bytes32 lastSietchBlockHash;
        uint64 notesInTree;
        bytes32 noteTreeRoot;
        bytes32 spendLabelTreeRoot;
        bytes32 disputedTreeRoot;
        bytes32 withdrawalLinesRoot;
        uint64 numberOfLines;
        bytes32 requestAnswersRoot;
        uint64 lastNormalRequestAnswered;
        uint64 lastReopenedPlaceAnswered;
        uint64 highestDepositCovered;
        bytes32 depositTreeRoot;
        bytes32 dataHash;
        bytes32 blobChain;
        uint64 dataLength;
        bytes32 signingSetHash;
        bytes32 nextSetHash;
    }

    struct Root {
        string id;
        Input input;
        /// The 564 bytes of the message.
        bytes message;
        bytes32 rootHash;
        /// The 4-byte map: the lowest bit is seat 0.
        uint32 seats;
        /// The ids of the signatures, lowest seat first.
        string[] signatures;
    }

    function landingsFile() internal view returns (string memory) {
        return vm.readFile("vectors/root-landings.json");
    }

    function worldOf(string memory json) internal view returns (World memory world) {
        world.chainId = vm.parseJsonUint(json, ".world.chainId");
        world.rootContract = vm.parseJsonAddress(json, ".world.rootContract");
        world.generation = uint16(numberAt(json, ".world.generation", type(uint16).max));
        world.deploymentBlockNumber = uint64At(json, ".world.deploymentBlockNumber");
        world.deploymentTime = uint64At(json, ".world.deploymentTime");

        uint256 count;
        while (vm.keyExistsJson(json, depositAt(count))) ++count;
        world.deposits = new Deposit[](count);
        for (uint256 i; i < count; ++i) {
            world.deposits[i] = Deposit({
                number: uint64At(json, string.concat(depositAt(i), ".number")),
                blockNumber: uint64At(json, string.concat(depositAt(i), ".blockNumber")),
                time: uint64At(json, string.concat(depositAt(i), ".time"))
            });
        }
    }

    function rootsOf(string memory json) internal view returns (Root[] memory roots) {
        uint256 count;
        while (vm.keyExistsJson(json, rootAt(count))) ++count;

        roots = new Root[](count);
        for (uint256 i; i < count; ++i) {
            string memory at = rootAt(i);
            Root memory root = roots[i];
            root.id = vm.parseJsonString(json, string.concat(at, ".id"));
            root.input = inputOf(json, string.concat(at, ".input"));
            root.message = exactly(vm.parseJsonBytes(json, string.concat(at, ".bytes")), 564);
            root.rootHash = vm.parseJsonBytes32(json, string.concat(at, ".rootHash"));
            root.seats =
                uint32(bytes4(exactly(vm.parseJsonBytes(json, string.concat(at, ".seats")), 4)));
            root.signatures = vm.parseJsonStringArray(json, string.concat(at, ".signatures"));
        }
    }

    function inputOf(string memory json, string memory at)
        private
        pure
        returns (Input memory input)
    {
        input.interfaceVersion = bytes2(
            exactly(vm.parseJsonBytes(json, string.concat(at, ".interfaceVersion")), 2)
        );
        input.chainId = vm.parseJsonUint(json, string.concat(at, ".chainId"));
        input.rootContract = vm.parseJsonAddress(json, string.concat(at, ".rootContract"));
        input.generation =
            uint16(numberAt(json, string.concat(at, ".generation"), type(uint16).max));
        input.kind = uint16(numberAt(json, string.concat(at, ".kind"), type(uint16).max));
        input.rootHeight = uint64At(json, string.concat(at, ".rootHeight"));
        input.parentRootHash = bytes32At(json, at, ".parentRootHash");
        input.restartNumber = uint64At(json, string.concat(at, ".restartNumber"));
        input.ethereumBlockNumber = uint64At(json, string.concat(at, ".ethereumBlockNumber"));
        input.ethereumBlockHash = bytes32At(json, at, ".ethereumBlockHash");
        input.ethereumBlockTime = uint64At(json, string.concat(at, ".ethereumBlockTime"));
        input.lastSietchBlockNumber = uint64At(json, string.concat(at, ".lastSietchBlockNumber"));
        input.lastSietchBlockHash = bytes32At(json, at, ".lastSietchBlockHash");
        input.notesInTree = uint64At(json, string.concat(at, ".notesInTree"));
        input.noteTreeRoot = bytes32At(json, at, ".noteTreeRoot");
        input.spendLabelTreeRoot = bytes32At(json, at, ".spendLabelTreeRoot");
        input.disputedTreeRoot = bytes32At(json, at, ".disputedTreeRoot");
        input.withdrawalLinesRoot = bytes32At(json, at, ".withdrawalLinesRoot");
        input.numberOfLines = uint64At(json, string.concat(at, ".numberOfLines"));
        input.requestAnswersRoot = bytes32At(json, at, ".requestAnswersRoot");
        input.lastNormalRequestAnswered =
            uint64At(json, string.concat(at, ".lastNormalRequestAnswered"));
        input.lastReopenedPlaceAnswered =
            uint64At(json, string.concat(at, ".lastReopenedPlaceAnswered"));
        input.highestDepositCovered = uint64At(json, string.concat(at, ".highestDepositCovered"));
        input.depositTreeRoot = bytes32At(json, at, ".depositTreeRoot");
        input.dataHash = bytes32At(json, at, ".dataHash");
        input.blobChain = bytes32At(json, at, ".blobChain");
        input.dataLength = uint64At(json, string.concat(at, ".dataLength"));
        input.signingSetHash = bytes32At(json, at, ".signingSetHash");
        input.nextSetHash = bytes32At(json, at, ".nextSetHash");
    }

    function rootAt(uint256 number) private pure returns (string memory) {
        return string.concat(".roots[", vm.toString(number), "]");
    }

    function depositAt(uint256 number) private pure returns (string memory) {
        return string.concat(".world.deposits[", vm.toString(number), "]");
    }

    function bytes32At(string memory json, string memory at, string memory name)
        private
        pure
        returns (bytes32)
    {
        return bytes32(exactly(vm.parseJsonBytes(json, string.concat(at, name)), 32));
    }

    function uint64At(string memory json, string memory path) private pure returns (uint64) {
        return uint64(numberAt(json, path, type(uint64).max));
    }

    /// A number above `max` would lose its upper bits in the cast of the caller.
    function numberAt(string memory json, string memory path, uint256 max)
        private
        pure
        returns (uint256 value)
    {
        value = vm.parseJsonUint(json, path);
        assertLe(value, max, path);
    }
}
