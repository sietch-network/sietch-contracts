// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  ActionMessage
/// @notice Reads an owner or watcher action `0x0508` (ADR-101 section 9): 76 bytes that
///         every action has, then the own values of its code, numbers big-endian. The hash
///         of an action is the Keccak-256 of the whole message.
/// @dev    Not checked here, and owned by the caller:
///         - the signatures (SIE-582) and whether the seats are enough (VoteGroups),
///         - the chain ID, the contract, the generation and the end date, until `checkFor`
///           is called,
///         - the own values and their limits, such as the place in `0x0019`, owned by the
///           part that carries out the action,
///         - which codes the contract takes: each refuses the codes that are not its own,
///         - that the number or the hash is not used up yet, and using it up. A hold
///           (`0x0002`) also marks its number among the holds, which `marksNumber` does not
///           say,
///         - the validators' part of `0x000A`, `0x000F` and `0x001B`.
library ActionMessage {
    /// The message is shorter than 76 bytes, or has not the length of its code.
    error WrongLength(uint256 length);
    /// The message does not start with the label of an action.
    error WrongLabel(bytes2 label);
    /// The message has another interface version than 0x0100.
    error WrongInterfaceVersion(uint16 version);
    /// The code is none of the 27 of ADR-101 section 9 and ADR-113 point 4.
    error UnknownCode(uint16 code);
    /// The action is for another chain.
    error WrongChainId(uint256 chainId);
    /// The action is for another contract.
    error WrongContract(address actionContract);
    /// The action is for another generation.
    error WrongGeneration(uint16 generation);
    /// The end date of the action has passed.
    error Expired(uint64 endDate);

    uint256 internal constant HEADER_LENGTH = 76;
    bytes2 internal constant LABEL = 0x0508;
    uint16 internal constant INTERFACE_VERSION = 0x0100;

    /// The fields of an action after its label and before its own values, in the order of
    /// the message.
    struct Fields {
        uint16 interfaceVersion;
        uint256 chainId;
        address actionContract;
        uint16 generation;
        uint16 code;
        uint64 actionNumber;
        uint64 endDate;
    }

    /// @notice Refuses a message by the first of these that it breaks: at least 76 bytes,
    ///         its label, its interface version, its code, the length of its code.
    function read(bytes calldata message)
        internal
        pure
        returns (bytes32 actionHash, Fields memory fields)
    {
        if (message.length < HEADER_LENGTH) revert WrongLength(message.length);
        bytes2 label = bytes2(message[0:2]);
        if (label != LABEL) revert WrongLabel(label);
        fields.interfaceVersion = uint16(bytes2(message[2:4]));
        if (fields.interfaceVersion != INTERFACE_VERSION) {
            revert WrongInterfaceVersion(fields.interfaceVersion);
        }
        fields.code = uint16(bytes2(message[58:60]));
        if (message.length != lengthOf(fields.code)) revert WrongLength(message.length);

        fields.chainId = uint256(bytes32(message[4:36]));
        fields.actionContract = address(bytes20(message[36:56]));
        fields.generation = uint16(bytes2(message[56:58]));
        fields.actionNumber = uint64(bytes8(message[60:68]));
        fields.endDate = uint64(bytes8(message[68:76]));

        actionHash = keccak256(message);
    }

    /// @notice Refuses an action by the first of these that it is not for: the chain, the
    ///         contract, the generation, the time. It still counts in the second of its end
    ///         date.
    /// @param time The time of the block.
    function checkFor(
        Fields memory fields,
        uint256 chainId,
        address actionContract,
        uint16 generation,
        uint256 time
    ) internal pure {
        if (fields.chainId != chainId) revert WrongChainId(fields.chainId);
        if (fields.actionContract != actionContract) revert WrongContract(fields.actionContract);
        if (fields.generation != generation) revert WrongGeneration(fields.generation);
        if (time > fields.endDate) revert Expired(fields.endDate);
    }

    /// @notice Says what a vote with this code uses up: true for its action number, false
    ///         for the hash of its message.
    function marksNumber(uint16 code) internal pure returns (bool) {
        // Without this an unknown code would pass as one that marks its number.
        lengthOf(code);
        // The twelve codes that work at once.
        return code != 0x0001 && code != 0x0002 && code != 0x0003 && code != 0x0004
            && code != 0x0006 && code != 0x0008 && code != 0x0009 && code != 0x000e
            && code != 0x0010 && code != 0x0011 && code != 0x0013 && code != 0x001a;
    }

    /// @return The length of the whole message of a code: the 76 bytes and its own values.
    function lengthOf(uint16 code) internal pure returns (uint256) {
        if (
            code == 0x0002 || code == 0x0004 || code == 0x0005 || code == 0x0006 || code == 0x0007
                || code == 0x000d || code == 0x0010 || code == 0x0011
        ) return 76;
        if (code == 0x0012) return 78;
        if (code == 0x0001 || code == 0x0003) return 84;
        if (code == 0x000e) return 86;
        if (code == 0x0013 || code == 0x001c) return 88;
        if (code == 0x0009) return 92;
        if (code == 0x0015 || code == 0x0017) return 96;
        if (code == 0x0019) return 97;
        if (code == 0x000a) return 98;
        if (code == 0x001a) return 104;
        if (code == 0x0008 || code == 0x000f) return 108;
        if (code == 0x0014 || code == 0x0016 || code == 0x001b) return 128;
        if (code == 0x000b) return 142;
        if (code == 0x000c) return 144;
        revert UnknownCode(code);
    }
}
