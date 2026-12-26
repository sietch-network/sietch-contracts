// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  PositionPaths
/// @notice Works out the root that a leaf, its place and a path lead to, in the five trees
///         of ADR-101 section 2 whose places are numbered. A node has 4 children. At level
///         l, counted from the leaves, the child is (place >> 2l) & 3, and a path lists the
///         three siblings of each level, lowest child first, leaves first.
/// @dev    The functions compare nothing, and the caller owns two things:
///         - It compares the root with one that it trusts. A root that nobody compares
///           shows nothing.
///         - To show that something stands at a place, it works out the leaf itself. A
///           leaf taken from the outside can be zero, and a zero leaf is not refused: it
///           shows that the place is empty.
///         A place outside the tree is refused first, then a path of a wrong length, and
///         nothing is hashed before both.
library PositionPaths {
    /// The path does not have 96 bytes for each level of its tree.
    error WrongPathLength(uint256 length);
    /// The tree has no such place.
    error NoSuchPlace(uint256 place);
    /// The deposit number is 0, or 2^32 or more.
    error NoSuchDepositNumber(uint256 depositNumber);

    bytes2 private constant NOTE_NODE = 0x0104;
    bytes2 private constant KEY_NODE = 0x0202;
    bytes2 private constant WITHDRAWAL_LINE_NODE = 0x0406;
    bytes2 private constant REQUEST_ANSWER_NODE = 0x0408;
    bytes2 private constant DEPOSIT_NODE = 0x040a;

    uint256 private constant NOTE_LEVELS = 17;
    uint256 private constant KEY_LEVELS = 8;
    uint256 private constant WITHDRAWAL_LINE_LEVELS = 11;
    uint256 private constant REQUEST_ANSWER_LEVELS = 7;
    uint256 private constant DEPOSIT_LEVELS = 16;

    /// The three siblings of one level.
    uint256 private constant LEVEL_BYTES = 96;

    /// @notice A node of a tree: Keccak-256 of the label and the four children. A node
    ///         whose four children are all zero is zero (the empty rule).
    /// @param label The label of the tree's nodes.
    function node(bytes2 label, bytes32 child0, bytes32 child1, bytes32 child2, bytes32 child3)
        internal
        pure
        returns (bytes32)
    {
        if ((child0 | child1 | child2 | child3) == 0) return 0;
        return keccak256(abi.encodePacked(label, child0, child1, child2, child3));
    }

    /// @notice The root of the note tree, 17 levels, for a position from 0 to 2^34 - 1.
    function noteTreeRoot(bytes32 leaf, uint256 position, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        return _rootAt(NOTE_NODE, NOTE_LEVELS, leaf, position, path);
    }

    /// @notice The key root, 8 levels, for a key index from 0 to 65,535.
    function keyRoot(bytes32 leaf, uint256 keyIndex, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        return _rootAt(KEY_NODE, KEY_LEVELS, leaf, keyIndex, path);
    }

    /// @notice The root of the withdrawal lines of one root, 11 levels, for a position
    ///         from 0 to 4^11 - 1.
    function withdrawalLinesRoot(bytes32 leaf, uint256 position, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        return _rootAt(WITHDRAWAL_LINE_NODE, WITHDRAWAL_LINE_LEVELS, leaf, position, path);
    }

    /// @notice The root of the request answers of one root, 7 levels, for a position from
    ///         0 to 4^7 - 1.
    function requestAnswersRoot(bytes32 leaf, uint256 position, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        return _rootAt(REQUEST_ANSWER_NODE, REQUEST_ANSWER_LEVELS, leaf, position, path);
    }

    /// @notice The root of the deposit tree, 16 levels, for a deposit number from 1 to
    ///         2^32 - 1. The number is the place, and place 0 is never filled.
    function depositTreeRoot(bytes32 leaf, uint256 depositNumber, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        if (depositNumber == 0 || depositNumber >> (2 * DEPOSIT_LEVELS) != 0) {
            revert NoSuchDepositNumber(depositNumber);
        }
        return _root(DEPOSIT_NODE, DEPOSIT_LEVELS, leaf, depositNumber, path);
    }

    /// A tree of `levels` levels has the places 0 to 4^levels - 1.
    function _rootAt(
        bytes2 label,
        uint256 levels,
        bytes32 leaf,
        uint256 position,
        bytes calldata path
    ) private pure returns (bytes32) {
        if (position >> (2 * levels) != 0) revert NoSuchPlace(position);
        return _root(label, levels, leaf, position, path);
    }

    /// Only the low 2 bits per level of `place` are read, so the caller has refused a
    /// place outside the tree: p plus the size of the tree would have the path of p.
    /// @dev The loop builds each node as `node` does, in assembly: for the 17 levels of
    ///      the note tree it used 5,677 gas, and 27,962 as a loop of calls to `node`.
    function _root(bytes2 label, uint256 levels, bytes32 leaf, uint256 place, bytes calldata path)
        private
        pure
        returns (bytes32 root)
    {
        if (path.length != levels * LEVEL_BYTES) revert WrongPathLength(path.length);
        root = leaf;
        assembly ("memory-safe") {
            // The 130 bytes of a node, past the free memory pointer and not reserved.
            let hashed := mload(0x40)
            mstore(hashed, label)
            let children := add(hashed, 2)
            let end := add(path.offset, path.length)
            for { let siblings := path.offset } lt(siblings, end) { siblings := add(siblings, 96) }
            {
                // The siblings below the own child, the own child, the siblings above it.
                let own := shl(5, and(place, 3))
                place := shr(2, place)
                calldatacopy(children, siblings, own)
                mstore(add(children, own), root)
                calldatacopy(add(children, add(own, 32)), add(siblings, own), sub(96, own))
                switch or(
                    or(mload(children), mload(add(children, 32))),
                    or(mload(add(children, 64)), mload(add(children, 96)))
                )
                case 0 { root := 0 }
                default { root := keccak256(hashed, 130) }
            }
        }
    }
}
