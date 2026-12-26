// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  RootMessage
/// @notice Reads a root message (ADR-101 section 3, 564 bytes): the fields packed in the
///         order of its table, numbers big-endian. The root hash is the Keccak-256 of
///         these bytes.
library RootMessage {
    /// The message is not 564 bytes.
    error WrongLength(uint256 length);
    /// The message does not start with the label of a root message.
    error WrongLabel(bytes2 label);
    /// The message has another interface version than 0x0100.
    error WrongInterfaceVersion(uint16 version);
    /// The kind is not 1 (normal), 2 (replacement), 3 (repeat) or 4 (last).
    error UnknownKind(uint16 kind);

    uint256 internal constant LENGTH = 564;
    bytes2 internal constant LABEL = 0x0501;
    uint16 internal constant INTERFACE_VERSION = 0x0100;
    uint16 internal constant KIND_NORMAL = 1;
    uint16 internal constant KIND_LAST = 4;

    /// The fields of a root message after its label, in the order of the message.
    struct Fields {
        uint16 interfaceVersion;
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

    /// @notice Refuses a message by the first of these that it breaks: its length, its
    ///         label, its interface version, its kind.
    /// @dev    Not checked here, and owned by the caller, as they need the state of the
    ///         root contract:
    ///         - the chain ID, the contract address and the generation,
    ///         - the height, the parent and the restart number,
    ///         - the Ethereum block, the counts and the blob chain,
    ///         - both set hashes,
    ///         - the zero fields of a repeat.
    function read(bytes calldata message)
        internal
        pure
        returns (bytes32 rootHash, Fields memory fields)
    {
        if (message.length != LENGTH) revert WrongLength(message.length);
        bytes2 label = bytes2(message[0:2]);
        if (label != LABEL) revert WrongLabel(label);
        fields.interfaceVersion = uint16(bytes2(message[2:4]));
        if (fields.interfaceVersion != INTERFACE_VERSION) {
            revert WrongInterfaceVersion(fields.interfaceVersion);
        }
        fields.kind = uint16(bytes2(message[58:60]));
        if (fields.kind < KIND_NORMAL || fields.kind > KIND_LAST) revert UnknownKind(fields.kind);

        fields.chainId = uint256(bytes32(message[4:36]));
        fields.rootContract = address(bytes20(message[36:56]));
        fields.generation = uint16(bytes2(message[56:58]));
        fields.rootHeight = uint64(bytes8(message[60:68]));
        fields.parentRootHash = bytes32(message[68:100]);
        fields.restartNumber = uint64(bytes8(message[100:108]));
        fields.ethereumBlockNumber = uint64(bytes8(message[108:116]));
        fields.ethereumBlockHash = bytes32(message[116:148]);
        fields.ethereumBlockTime = uint64(bytes8(message[148:156]));
        fields.lastSietchBlockNumber = uint64(bytes8(message[156:164]));
        fields.lastSietchBlockHash = bytes32(message[164:196]);
        fields.notesInTree = uint64(bytes8(message[196:204]));
        fields.noteTreeRoot = bytes32(message[204:236]);
        fields.spendLabelTreeRoot = bytes32(message[236:268]);
        fields.disputedTreeRoot = bytes32(message[268:300]);
        fields.withdrawalLinesRoot = bytes32(message[300:332]);
        fields.numberOfLines = uint64(bytes8(message[332:340]));
        fields.requestAnswersRoot = bytes32(message[340:372]);
        fields.lastNormalRequestAnswered = uint64(bytes8(message[372:380]));
        fields.lastReopenedPlaceAnswered = uint64(bytes8(message[380:388]));
        fields.highestDepositCovered = uint64(bytes8(message[388:396]));
        fields.depositTreeRoot = bytes32(message[396:428]);
        fields.dataHash = bytes32(message[428:460]);
        fields.blobChain = bytes32(message[460:492]);
        fields.dataLength = uint64(bytes8(message[492:500]));
        fields.signingSetHash = bytes32(message[500:532]);
        fields.nextSetHash = bytes32(message[532:564]);

        rootHash = keccak256(message);
    }
}
