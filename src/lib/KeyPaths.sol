// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  KeyPaths
/// @notice Works out the root that a leaf, its key and a path lead to, in the two trees of
///         ADR-101 section 2 whose places are keys: the spend labels and the disputed lines.
///         A node has 4 children and a tree has 128 levels. At level l, counted from the
///         leaves, the child is (key >> 2l) & 3, so the top 2 bits of the key choose the
///         child at the root. A path is a 48-byte map and then the siblings that are not
///         zero, 32 bytes each, leaves first and lowest child first. By ADR-112 the map is
///         one big-endian number of 384 bits, and bit 3l + k belongs to sibling k of level l.
/// @dev    The functions compare nothing, and the caller owns two things:
///         - It compares the root with one that it trusts. A root that nobody compares
///           shows nothing.
///         - To show that a key is in the tree, it works out the leaf itself. To show that
///           a key is absent, it passes zero and never a value from the outside. A zero
///           leaf is not refused.
///         A path has one valid form. Refused are, in this order: fewer bytes than the map,
///         a length other than 48 bytes + 32 for each set bit, and a set bit whose sibling
///         is 32 zero bytes. Nothing is hashed before the length is right. A sibling left
///         out with its bit clear is not refused: it is read as zero and leads to another
///         root.
library KeyPaths {
    /// The path is shorter than the 48 bytes of its map.
    error PathWithoutMap(uint256 length);
    /// The path does not have 48 bytes + 32 for each set bit of its map.
    error WrongPathLength(uint256 length);
    /// The bit of this sibling is set, and the sibling is 32 zero bytes. The siblings are
    /// numbered 3l + k, from 0 to 383.
    error ZeroSibling(uint256 sibling);

    bytes2 private constant SPEND_LABEL_NODE = 0x0402;
    bytes2 private constant DISPUTED_NODE = 0x0404;

    uint256 private constant MAP_BYTES = 48;
    /// Three for each of the 128 levels.
    uint256 private constant SIBLINGS = 384;

    /// @notice The root of the spend label tree. The key is the marker.
    function spendLabelsRoot(bytes32 leaf, bytes32 key, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        return _root(SPEND_LABEL_NODE, leaf, key, path);
    }

    /// @notice The root of the tree of disputed lines. The key is the line ID.
    function disputedLinesRoot(bytes32 leaf, bytes32 key, bytes calldata path)
        internal
        pure
        returns (bytes32)
    {
        return _root(DISPUTED_NODE, leaf, key, path);
    }

    /// @dev The loop is in assembly: for a path with 45 siblings from a filled leaf it used
    ///      48,558 gas, and 261,180 as a Solidity loop that read each bit by its number and
    ///      called `PositionPaths.node` for each level.
    function _root(bytes2 label, bytes32 leaf, bytes32 key, bytes calldata path)
        private
        pure
        returns (bytes32 root)
    {
        if (path.length < MAP_BYTES) revert PathWithoutMap(path.length);
        // The map does not fit into one word. Its last 32 bytes are the bits 0 to 255 and
        // its first 16 bytes the bits 256 to 383.
        uint256 low = uint256(bytes32(path[16:48]));
        uint256 high = uint128(bytes16(path[:16]));
        if (path.length != MAP_BYTES + 32 * (_setBits(low) + _setBits(high))) {
            revert WrongPathLength(path.length);
        }
        root = leaf;
        bytes4 zeroSibling = ZeroSibling.selector;
        assembly ("memory-safe") {
            // The 130 bytes of a node, past the free memory pointer and not reserved.
            let hashed := mload(0x40)
            mstore(hashed, label)
            let children := add(hashed, 2)
            let next := add(path.offset, MAP_BYTES)
            // `first` is the number of sibling 0 of the level. The bits of its three
            // siblings are the lowest three of `low`, which moves on by a level at the end.
            for { let first := 0 } lt(first, SIBLINGS) { first := add(first, 3) } {
                let bits := and(low, 7)
                // The empty rule. A sibling with a set bit is not zero, so the four children
                // are all zero only when the node below is zero and no bit of the level is
                // set. The node of this level is then zero too, and nothing is hashed.
                if or(bits, root) {
                    let own := and(key, 3)
                    mstore(children, 0)
                    mstore(add(children, 32), 0)
                    mstore(add(children, 64), 0)
                    mstore(add(children, 96), 0)
                    mstore(add(children, shl(5, own)), root)
                    for { let k := 0 } bits {
                        k := add(k, 1)
                        bits := shr(1, bits)
                    } {
                        if and(bits, 1) {
                            let sibling := calldataload(next)
                            next := add(next, 32)
                            if iszero(sibling) {
                                mstore(0, zeroSibling)
                                mstore(4, add(first, k))
                                revert(0, 36)
                            }
                            // Sibling k is child k if k is lower than the own child,
                            // otherwise child k + 1.
                            mstore(add(children, shl(5, add(k, iszero(lt(k, own))))), sibling)
                        }
                    }
                    root := keccak256(hashed, 130)
                }
                key := shr(2, key)
                low := or(shr(3, low), shl(253, high))
                high := shr(3, high)
            }
        }
    }

    /// How many bits of a word are set. The bits are added up side by side, in fields of 2,
    /// 4, 8 and 16 bits. The 16 fields of 16 bits add up to 256 at most, and that sum is
    /// the remainder by 2^16 - 1.
    function _setBits(uint256 word) private pure returns (uint256) {
        word -= (word >> 1) & 0x5555555555555555555555555555555555555555555555555555555555555555;
        word = (word & 0x3333333333333333333333333333333333333333333333333333333333333333)
            + ((word >> 2) & 0x3333333333333333333333333333333333333333333333333333333333333333);
        word = (word + (word >> 4))
            & 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f;
        word = (word + (word >> 8))
            & 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
        return word % 0xffff;
    }
}
