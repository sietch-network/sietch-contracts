// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {KeyPaths} from "../src/lib/KeyPaths.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library calls of its own, so that it gets a path as calldata and a
/// test can expect its revert. A tree is named here by the label of its nodes.
contract KeyPathsHarness {
    error NoTreeOfLabel(bytes2 label);

    function root(bytes2 label, bytes32 leaf, bytes32 key, bytes calldata path)
        external
        pure
        returns (bytes32)
    {
        return _treeOf(label)(leaf, key, path);
    }

    function gasOfRoot(bytes2 label, bytes32 leaf, bytes32 key, bytes calldata path)
        external
        view
        returns (uint256)
    {
        function(bytes32, bytes32, bytes calldata) pure returns (bytes32) tree = _treeOf(label);
        uint256 before = gasleft();
        tree(leaf, key, path);
        return before - gasleft();
    }

    function _treeOf(bytes2 label)
        private
        pure
        returns (function(bytes32, bytes32, bytes calldata) pure returns (bytes32))
    {
        if (label == 0x0402) return KeyPaths.spendLabelsRoot;
        if (label == 0x0404) return KeyPaths.disputedLinesRoot;
        revert NoTreeOfLabel(label);
    }
}

/// The two trees by key of ADR-101 section 2, read by ADR-112. A tree has 128 levels, from 0
/// at the leaves to 127 below the root. At level l the own child is (key >> 2l) & 3, and the
/// other three children are the siblings k = 0, 1 and 2, lowest child first. Sibling k of
/// level l is sibling 3l + k of the 384. Its bit stands in byte 47 - (3l + k) / 8 of the
/// 48-byte map, with the value 2^((3l + k) mod 8), and the path lists only the siblings that
/// are not zero, in that order.
contract KeyPathsTest is Test, VectorCases {
    /// How many cases of one tree fell into each group.
    struct Seen {
        uint256 nodes;
        uint256 roots;
        uint256 present;
        uint256 absent;
        uint256 lengths;
        uint256 changed;
        uint256 otherKeys;
        uint256 omitted;
        uint256 zeros;
        uint256 cut;
        uint256 extra;
    }

    /// A leaf, its key and its path in one tree.
    struct Shown {
        bytes2 label;
        bytes32 leaf;
        bytes32 key;
        bytes path;
    }

    /// A tree that holds these leaves and nothing else.
    struct Leaves {
        bytes2 label;
        bytes32[] keys;
        bytes32[] leaves;
    }

    bytes32 internal constant LEAF = keccak256("a leaf");
    bytes32 internal constant KEY = keccak256("a key");

    KeyPathsHarness internal harness;

    function setUp() public {
        harness = new KeyPathsHarness();
    }

    /// The node labels of the spend label tree and of the disputed tree.
    function trees() private pure returns (bytes2[2] memory) {
        return [bytes2(0x0402), 0x0404];
    }

    // ---- The shared vectors

    function test_the_vectors_of_the_spend_label_tree_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0402");

        assertCases(0x0402, file, cases);
    }

    function test_the_vectors_of_the_disputed_tree_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0404");

        assertCases(0x0404, file, cases);
    }

    // ---- What no case covers

    function test_a_path_shorter_than_its_map_is_refused() public {
        bytes2[2] memory labels = trees();
        uint256[2] memory lengths = [uint256(0), 47];
        for (uint256 t; t < labels.length; ++t) {
            for (uint256 i; i < lengths.length; ++i) {
                vm.expectRevert(
                    abi.encodeWithSelector(KeyPaths.PathWithoutMap.selector, lengths[i])
                );
                harness.root(labels[t], LEAF, KEY, new bytes(lengths[i]));
            }
        }
    }

    function test_a_zero_leaf_with_an_empty_map_gives_the_zero_root_of_an_empty_tree() public view {
        bytes2[2] memory labels = trees();
        bytes32[3] memory keys = [bytes32(0), KEY, bytes32(type(uint256).max)];
        for (uint256 t; t < labels.length; ++t) {
            for (uint256 i; i < keys.length; ++i) {
                assertEq(harness.root(labels[t], 0, keys[i], new bytes(48)), 0);
            }
        }
    }

    function test_a_filled_leaf_with_an_empty_map_gives_a_root_that_is_not_zero() public view {
        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            bytes32 root = harness.root(labels[t], LEAF, KEY, new bytes(48));

            assertEq(root, rootOver(labels[t], LEAF, KEY, 0));
            assertNotEq(root, 0);
        }
    }

    function test_a_path_one_byte_short_is_refused() public {
        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            assertLengthRefused(labels[t], shortened(pathOf(filledFrom(339)), 1));
            assertLengthRefused(labels[t], shortened(pathOf(filledFrom(0)), 1));
        }
    }

    function test_a_path_one_byte_long_is_refused() public {
        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            assertLengthRefused(labels[t], bytes.concat(new bytes(48), hex"00"));
            assertLengthRefused(labels[t], bytes.concat(pathOf(filledFrom(339)), hex"00"));
            assertLengthRefused(labels[t], bytes.concat(pathOf(filledFrom(0)), hex"00"));
        }
    }

    function test_a_path_32_bytes_short_is_refused() public {
        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            assertLengthRefused(labels[t], shortened(pathOf(filledFrom(339)), 32));
            assertLengthRefused(labels[t], shortened(pathOf(filledFrom(0)), 32));
        }
    }

    function test_a_path_32_bytes_long_is_refused() public {
        bytes2[2] memory labels = trees();
        bytes32 extra = keccak256("left over");
        for (uint256 t; t < labels.length; ++t) {
            assertLengthRefused(labels[t], bytes.concat(new bytes(48), extra));
            assertLengthRefused(labels[t], bytes.concat(pathOf(filledFrom(339)), extra));
            assertLengthRefused(labels[t], bytes.concat(pathOf(filledFrom(0)), extra));
        }
    }

    // The only bit of the map is that of sibling 0, which is sent as 32 zero bytes.
    function test_a_wrong_length_is_refused_before_a_zero_sibling() public {
        bytes memory zeroSent = pathWith(new bytes32[](384), 0);
        assertEq(zeroSent.length, 80);
        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            vm.expectRevert(abi.encodeWithSelector(KeyPaths.ZeroSibling.selector, 0));
            harness.root(labels[t], LEAF, KEY, zeroSent);

            assertLengthRefused(labels[t], shortened(zeroSent, 1));
            assertLengthRefused(labels[t], bytes.concat(zeroSent, hex"00"));
        }
    }

    // A reader that took the bit of one sibling from another place of the map would put the
    // sibling on another level or at another child, or find no bit and refuse the length.
    function test_each_sibling_alone_is_read_at_its_own_bit() public view {
        bytes2[2] memory labels = trees();
        bytes32[] memory siblings = new bytes32[](384);
        for (uint256 t; t < labels.length; ++t) {
            for (uint256 n; n < 384; ++n) {
                siblings[n] = keccak256(abi.encode("sibling", n));
                bytes memory path = pathOf(siblings);
                assertEq(path.length, 80);

                assertEq(
                    harness.root(labels[t], LEAF, KEY, path),
                    secondWay(labels[t], LEAF, KEY, siblings),
                    vm.toString(n)
                );
                siblings[n] = 0;
            }
        }
    }

    // The table of examples of ADR-112: the map of one sibling, by its level and its k.
    function test_the_four_examples_of_adr_112_are_read_as_it_writes_them() public view {
        // Level 0, k = 0: bit 0, byte 47, 0x01.
        assertExample(
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            0,
            0
        );
        // Level 2, k = 1: bit 7, byte 47, 0x80.
        assertExample(
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080",
            2,
            1
        );
        // Level 2, k = 2: bit 8, byte 46, 0x01.
        assertExample(
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100",
            2,
            2
        );
        // Level 127, k = 2: bit 383, byte 0, 0x80.
        assertExample(
            hex"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            127,
            2
        );
    }

    // Not zero are only child 1 and child 3 at level 2, and child 3 at level 127. The root
    // is written out here node by node, with each child at its place.
    function test_the_fifth_example_of_adr_112_leads_to_the_root_of_its_three_siblings()
        public
        view
    {
        bytes32 key = 0x1b000000000000000000000000000000000000000000000000000000000000e4;
        bytes32 child1 = keccak256("child 1 at level 2");
        bytes32 child3 = keccak256("child 3 at level 2");
        bytes32 top = keccak256("child 3 at level 127");
        bytes memory path = bytes.concat(
            hex"800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000180",
            child1,
            child3,
            top
        );
        assertEq(path.length, 144);

        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            // The last byte of the key, 0xe4, is 11 10 01 00: the own child is 0, 1, 2 and 3
            // on the levels 0 to 3.
            bytes32 node = hashOf(labels[t], LEAF, 0, 0, 0);
            node = hashOf(labels[t], 0, node, 0, 0);
            node = hashOf(labels[t], 0, child1, node, child3);
            node = hashOf(labels[t], 0, 0, 0, node);
            // The 30 zero bytes: the own child is 0 on the levels 4 to 123.
            for (uint256 level = 4; level < 124; ++level) {
                node = hashOf(labels[t], node, 0, 0, 0);
            }
            // The first byte, 0x1b, is 00 01 10 11: the own child is 3, 2, 1 and 0 on the
            // levels 124 to 127.
            node = hashOf(labels[t], 0, 0, 0, node);
            node = hashOf(labels[t], 0, 0, node, 0);
            node = hashOf(labels[t], 0, node, 0, 0);
            node = hashOf(labels[t], node, 0, 0, top);

            assertEq(harness.root(labels[t], LEAF, key, path), node);
        }
    }

    // The first, a middle and the last bit, and the bits on both sides of the two places
    // where a reader cuts the map: 127 and 128 in level 42, 255 and 256 in level 85. Each is
    // tried alone and in a path whose other 383 siblings are filled.
    function test_a_zero_sibling_with_its_bit_set_is_refused() public {
        bytes2[2] memory labels = trees();
        uint256[9] memory bits = [uint256(0), 126, 127, 128, 200, 255, 256, 257, 383];
        for (uint256 t; t < labels.length; ++t) {
            for (uint256 i; i < bits.length; ++i) {
                assertZeroSiblingRefused(labels[t], new bytes32[](384), bits[i]);

                bytes32[] memory filled = filledFrom(0);
                filled[bits[i]] = 0;
                assertZeroSiblingRefused(labels[t], filled, bits[i]);
            }
        }
    }

    function test_a_changed_byte_gives_another_root_in_the_spend_label_tree() public view {
        assertEveryChangeGivesAnotherRoot(0x0402);
    }

    function test_a_changed_byte_gives_another_root_in_the_disputed_tree() public view {
        assertEveryChangeGivesAnotherRoot(0x0404);
    }

    function test_the_same_leaf_key_and_path_give_different_roots_in_the_two_trees() public view {
        uint256[3] memory lowest = [uint256(384), 339, 0];
        for (uint256 i; i < lowest.length; ++i) {
            bytes memory path = pathOf(filledFrom(lowest[i]));

            assertNotEq(
                harness.root(0x0402, LEAF, KEY, path), harness.root(0x0404, LEAF, KEY, path)
            );
        }
    }

    // Run with -vv to read the gas of three paths: one with an empty map, one with all three
    // siblings on the 15 levels below the root, which are the siblings 339 to 383, and one
    // with all 384. Each is measured from a filled leaf and from a zero leaf.
    function test_an_empty_map_45_siblings_and_all_384_are_accepted() public view {
        bytes2[2] memory labels = trees();
        uint256[3] memory lowest = [uint256(384), 339, 0];
        uint256[3] memory sent = [uint256(0), 45, 384];
        for (uint256 t; t < labels.length; ++t) {
            for (uint256 i; i < lowest.length; ++i) {
                bytes32[] memory siblings = filledFrom(lowest[i]);
                bytes memory path = pathOf(siblings);
                assertEq(path.length, 48 + 32 * sent[i]);

                assertEq(
                    harness.root(labels[t], LEAF, KEY, path),
                    secondWay(labels[t], LEAF, KEY, siblings)
                );
                assertEq(
                    harness.root(labels[t], 0, KEY, path), secondWay(labels[t], 0, KEY, siblings)
                );

                console.log(
                    string.concat(
                        "gas of a path with ",
                        vm.toString(sent[i]),
                        " siblings in the tree of ",
                        vm.toString(abi.encodePacked(labels[t])),
                        ", from a filled leaf and from a zero leaf"
                    ),
                    harness.gasOfRoot(labels[t], LEAF, KEY, path),
                    harness.gasOfRoot(labels[t], 0, KEY, path)
                );
            }
        }
    }

    // Forge draws few zeros and mostly small numbers, so everything is spread by a hash.
    // One leaf in four is zero. The levels below `lowest` have no sibling, as in a tree with
    // few entries, so that the empty rule is met under a zero leaf, and from there up about
    // every second sibling is zero. With 128 the map is empty.
    function testFuzz_both_trees_give_the_root_of_a_second_way_to_work_it_out(uint256 seed)
        public
        view
    {
        bytes2 label = trees()[spread(seed, "tree") % 2];
        bytes32 key = bytes32(spread(seed, "key"));
        bytes32 leaf = spread(seed, "empty") % 4 == 0 ? bytes32(0) : bytes32(spread(seed, "leaf"));
        uint256 lowest = spread(seed, "lowest") % 129;
        bytes32[] memory siblings = new bytes32[](384);
        for (uint256 n = 3 * lowest; n < 384; ++n) {
            bytes32 drawn = keccak256(abi.encode(seed, "sibling", n));
            if (uint256(drawn) % 2 == 1) siblings[n] = drawn;
        }

        assertEq(
            harness.root(label, leaf, key, pathOf(siblings)), secondWay(label, leaf, key, siblings)
        );
    }

    // ---- The groups of the cases

    /// Every case falls into one group, and a case that fits none fails the test. Each
    /// tree has a case in every group.
    function assertCases(bytes2 label, string memory file, VectorCase[] memory cases) private {
        Seen memory seen;
        for (uint256 i; i < cases.length; ++i) {
            VectorCase memory one = cases[i];
            bool oneNode = has(file, one.at, "child0");
            bool asked = has(file, one.at, "pathOf");
            if (same(one.refused, "") && oneNode) {
                assertOneNode(label, file, one);
                ++seen.nodes;
            } else if (same(one.refused, "") && asked) {
                if (assertPath(label, file, one) == 0) ++seen.absent;
                else ++seen.present;
            } else if (
                same(one.refused, "") && has(file, one.at, "leaves") && !has(file, one.at, "nodes")
            ) {
                assertTreeOfLeaves(label, file, one);
                ++seen.roots;
            } else if (same(one.refused, "length") && oneNode) {
                assertChildOfWrongLengthRefused(label, file, one);
                ++seen.lengths;
            } else if (same(one.refused, "path") && asked) {
                assertRefusedPath(label, file, cases, one, seen);
            } else {
                revert(string.concat("no group for the case ", one.id));
            }
        }
        assertGt(seen.nodes, 0, "no good case of one node");
        assertGt(seen.roots, 0, "no good case of a tree with only its root");
        assertGt(seen.present, 0, "no path of a present key");
        assertGt(seen.absent, 0, "no path of an absent key");
        assertGt(seen.lengths, 0, "no case with a child of a wrong length");
        assertGt(seen.changed, 0, "no case with a changed sibling");
        assertGt(seen.otherKeys, 0, "no case with a path shown for another key");
        assertGt(seen.omitted, 0, "no case with a sibling left out");
        assertGt(seen.zeros, 0, "no case with a zero sibling sent");
        assertGt(seen.cut, 0, "no case with a sibling cut off");
        assertGt(seen.extra, 0, "no case with bytes left over");
    }

    /// The four children stand in the lowest node, and each of them in turn is the leaf.
    /// Above that node every sibling is zero, so the root is the published node with a node
    /// of one child over it on each of the 127 levels above.
    function assertOneNode(bytes2 label, string memory file, VectorCase memory one) private view {
        bytes32[4] memory children = [
            word(file, one.at, "child0"),
            word(file, one.at, "child1"),
            word(file, one.at, "child2"),
            word(file, one.at, "child3")
        ];
        assertEq(one.result.length, 32, one.id);
        for (uint256 own; own < 4; ++own) {
            bytes32 key = (KEY & ~bytes32(uint256(3))) | bytes32(own);
            bytes32[] memory siblings = new bytes32[](384);
            uint256 next;
            for (uint256 child; child < 4; ++child) {
                if (child != own) siblings[next++] = children[child];
            }

            assertEq(
                harness.root(label, children[own], key, pathOf(siblings)),
                rootOver(label, bytes32(one.result), key, 1),
                one.id
            );
        }
    }

    /// A case with leaves alone names a whole tree. The test builds that tree from the
    /// leaves up. The path that it makes for each leaf leads to the published root, and so
    /// does the path that it makes for a key with no leaf.
    function assertTreeOfLeaves(bytes2 label, string memory file, VectorCase memory one)
        private
        view
    {
        Leaves memory tree = leavesOf(label, file, one.at);
        assertEq(abi.encodePacked(nodeOf(tree, 128, 0)), one.result, one.id);

        for (uint256 i; i < tree.keys.length; ++i) {
            assertNotEq(tree.keys[i], KEY, one.id);
            Shown memory shown =
                Shown(label, tree.leaves[i], tree.keys[i], pathOf(siblingsIn(tree, tree.keys[i])));

            assertEq(abi.encodePacked(rootShown(shown)), one.result, one.id);
        }
        Shown memory absent = Shown(label, 0, KEY, pathOf(siblingsIn(tree, KEY)));

        assertEq(abi.encodePacked(rootShown(absent)), one.result, one.id);
    }

    /// The path of the case leads to the published root: from the leaf of the key asked,
    /// or from zero when the tree has no leaf there.
    /// @return leaf The leaf that the path starts from.
    function assertPath(bytes2 label, string memory file, VectorCase memory one)
        private
        view
        returns (bytes32 leaf)
    {
        Shown memory shown = shownIn(label, file, one);

        assertEq(abi.encodePacked(rootShown(shown)), one.result, one.id);
        return shown.leaf;
    }

    /// One child is a byte short or long. The last child of 32 bytes is the leaf, and the
    /// other three are its siblings in the lowest node, each with its bit set, so the path
    /// is a byte short or long.
    function assertChildOfWrongLengthRefused(
        bytes2 label,
        string memory file,
        VectorCase memory one
    ) private {
        bytes[4] memory children;
        uint256 wrong;
        uint256 leaf;
        for (uint256 child; child < 4; ++child) {
            children[child] =
                vm.parseJsonBytes(file, string.concat(one.at, ".input.child", vm.toString(child)));
            if (children[child].length == 32) leaf = child;
            else ++wrong;
        }
        assertEq(wrong, 1, one.id);
        // The map with the bits 0, 1 and 2.
        bytes memory path = bytes.concat(new bytes(47), hex"07");
        for (uint256 child; child < 4; ++child) {
            if (child != leaf) path = bytes.concat(path, children[child]);
        }
        assertTrue(path.length == 143 || path.length == 145, one.id);

        vm.expectRevert(abi.encodeWithSelector(KeyPaths.WrongPathLength.selector, path.length));
        harness.root(label, bytes32(children[leaf]), bytes32(leaf), path);
    }

    /// The case has no path of its own: it is the path of the good case with the same tree
    /// and the same key asked, changed as the one field of the case says. A changed sibling,
    /// another key and a sibling left out with its bit clear lead to another root. A zero
    /// sibling that is sent, a sibling cut off and bytes left over are refused.
    function assertRefusedPath(
        bytes2 label,
        string memory file,
        VectorCase[] memory cases,
        VectorCase memory one,
        Seen memory seen
    ) private {
        VectorCase memory good = goodCaseOf(file, cases, one);
        Shown memory shown = shownIn(label, file, good);
        assertEq(abi.encodePacked(rootShown(shown)), good.result, good.id);
        bytes32[] memory siblings = siblingsOf(good.path);
        string memory change = changeOf(file, one);

        if (same(change, "shownFor")) {
            shown.key = word(file, one.at, "shownFor.key");
            assertNotEq(rootShown(shown), bytes32(good.result), one.id);
            ++seen.otherKeys;
            return;
        }
        if (same(change, "extraSibling")) {
            assertLengthRefusedFor(
                shown, bytes.concat(good.path, word(file, one.at, "extraSibling.value"))
            );
            ++seen.extra;
            return;
        }
        uint256 sibling = number(file, one.at, string.concat(change, ".sibling"));
        if (same(change, "changedSibling")) {
            siblings[sibling] = word(file, one.at, "changedSibling.value");
            shown.path = pathOf(siblings);
            assertNotEq(rootShown(shown), bytes32(good.result), one.id);
            ++seen.changed;
        } else if (same(change, "omittedSibling")) {
            assertNotEq(siblings[sibling], 0, one.id);
            siblings[sibling] = 0;
            shown.path = pathOf(siblings);
            assertNotEq(rootShown(shown), bytes32(good.result), one.id);
            ++seen.omitted;
        } else if (same(change, "zeroSibling")) {
            assertEq(siblings[sibling], 0, one.id);
            shown.path = pathWith(siblings, sibling);
            vm.expectRevert(abi.encodeWithSelector(KeyPaths.ZeroSibling.selector, sibling));
            rootShown(shown);
            ++seen.zeros;
        } else {
            // cutSibling: the last sibling of the path.
            assertNotEq(siblings[sibling], 0, one.id);
            for (uint256 later = sibling + 1; later < 384; ++later) {
                assertEq(siblings[later], 0, one.id);
            }
            assertLengthRefusedFor(shown, shortened(good.path, 32));
            ++seen.cut;
        }
    }

    /// The one field of a refused case that says how its path differs from the good one.
    function changeOf(string memory file, VectorCase memory one)
        private
        view
        returns (string memory change)
    {
        string[6] memory all = [
            "changedSibling",
            "shownFor",
            "omittedSibling",
            "zeroSibling",
            "cutSibling",
            "extraSibling"
        ];
        uint256 found;
        for (uint256 i; i < all.length; ++i) {
            if (!has(file, one.at, all[i])) continue;
            change = all[i];
            ++found;
        }
        if (found != 1) revert(string.concat("no group for the case ", one.id));
    }

    // ---- What the tests without a case share

    /// The map of the example with one sibling behind it leads to the root of the tree in
    /// which only sibling k of that level is filled.
    function assertExample(bytes memory map, uint256 level, uint256 k) private view {
        assertEq(map.length, 48);
        bytes32 sibling = keccak256("a sibling");
        bytes32[] memory siblings = new bytes32[](384);
        siblings[3 * level + k] = sibling;
        bytes2[2] memory labels = trees();
        for (uint256 t; t < labels.length; ++t) {
            assertEq(
                harness.root(labels[t], LEAF, KEY, bytes.concat(map, sibling)),
                secondWay(labels[t], LEAF, KEY, siblings)
            );
        }
    }

    /// Without the bit of its zero sibling the path is accepted. With the bit, and the 32
    /// zero bytes in their place, it is refused and not read as the same path.
    function assertZeroSiblingRefused(bytes2 label, bytes32[] memory siblings, uint256 zero)
        private
    {
        assertEq(siblings[zero], 0);
        assertEq(
            harness.root(label, LEAF, KEY, pathOf(siblings)), secondWay(label, LEAF, KEY, siblings)
        );

        vm.expectRevert(abi.encodeWithSelector(KeyPaths.ZeroSibling.selector, zero));
        harness.root(label, LEAF, KEY, pathWith(siblings, zero));
    }

    /// On a path with all 384 siblings: a changed byte of the leaf, of the key and of each
    /// sibling.
    function assertEveryChangeGivesAnotherRoot(bytes2 label) private view {
        Shown memory shown = Shown(label, LEAF, KEY, pathOf(filledFrom(0)));
        bytes32 root = rootShown(shown);

        for (uint256 i; i < 32; ++i) {
            shown.leaf ^= bytes32(uint256(1)) << (8 * i);
            assertNotEq(rootShown(shown), root, "leaf");
            shown.leaf ^= bytes32(uint256(1)) << (8 * i);
        }
        for (uint256 i; i < 32; ++i) {
            shown.key ^= bytes32(uint256(1)) << (8 * i);
            assertNotEq(rootShown(shown), root, "key");
            shown.key ^= bytes32(uint256(1)) << (8 * i);
        }
        for (uint256 n; n < 384; ++n) {
            // Another byte in each sibling.
            uint256 at = 48 + 32 * n + n % 32;
            shown.path[at] ^= 0x01;
            assertNotEq(rootShown(shown), root, "sibling");
            shown.path[at] ^= 0x01;
        }
        // Every change was undone.
        assertEq(rootShown(shown), root);
    }

    function assertLengthRefused(bytes2 label, bytes memory path) private {
        assertLengthRefusedFor(Shown(label, LEAF, KEY, path), path);
    }

    function assertLengthRefusedFor(Shown memory shown, bytes memory path) private {
        vm.expectRevert(abi.encodeWithSelector(KeyPaths.WrongPathLength.selector, path.length));
        harness.root(shown.label, shown.leaf, shown.key, path);
    }

    function rootShown(Shown memory shown) private view returns (bytes32) {
        return harness.root(shown.label, shown.leaf, shown.key, shown.path);
    }

    // ---- A second way to work out a root, and the paths

    /// A node by ADR-101 section 2: Keccak-256 of the label and the four children, and zero
    /// when the four children are zero.
    function hashOf(bytes2 label, bytes32 child0, bytes32 child1, bytes32 child2, bytes32 child3)
        private
        pure
        returns (bytes32)
    {
        if (child0 == 0 && child1 == 0 && child2 == 0 && child3 == 0) return 0;
        return keccak256(abi.encodePacked(label, child0, child1, child2, child3));
    }

    /// The root by ADR-101 section 2 and ADR-112, worked out in another way than the library
    /// does: all 384 siblings stand in a list, the zero ones too, and each node is laid out
    /// child by child. `hashed` is one node, the label and then the four children. It is
    /// used again on each level, because a test calls this hundreds of times.
    function secondWay(bytes2 label, bytes32 leaf, bytes32 key, bytes32[] memory siblings)
        private
        pure
        returns (bytes32 node)
    {
        assertEq(siblings.length, 384);
        node = leaf;
        bytes memory hashed = bytes.concat(label, new bytes(128));
        for (uint256 level; level < 128; ++level) {
            uint256 own = (uint256(key) / 4 ** level) % 4;
            uint256 next = 3 * level;
            bool empty = true;
            for (uint256 child; child < 4; ++child) {
                bytes32 value = child == own ? node : siblings[next++];
                setWord(hashed, 2 + 32 * child, value);
                if (value != 0) empty = false;
            }
            node = empty ? bytes32(0) : keccak256(hashed);
        }
    }

    /// The root over `node`, which stands at `level` on the way of `key`, when every sibling
    /// from that level up is zero.
    function rootOver(bytes2 label, bytes32 node, bytes32 key, uint256 level)
        private
        pure
        returns (bytes32)
    {
        for (; level < 128; ++level) {
            bytes32[4] memory children;
            children[(uint256(key) >> (2 * level)) & 3] = node;
            node = hashOf(label, children[0], children[1], children[2], children[3]);
        }
        return node;
    }

    /// The node at `level` above the keys that start with `index` there, and zero when the
    /// tree has no leaf below it. Level 128 with index 0 is the root. It starts from the
    /// first leaf below the node and works out the nodes beside that leaf's way in the same
    /// manner. Each of them has fewer leaves below it, so this ends.
    function nodeOf(Leaves memory tree, uint256 level, uint256 index)
        private
        pure
        returns (bytes32 node)
    {
        uint256 first;
        while (first < tree.keys.length && uint256(tree.keys[first]) >> (2 * level) != index) {
            ++first;
        }
        if (first == tree.keys.length) return 0;
        node = tree.leaves[first];
        for (uint256 below; below < level; ++below) {
            uint256 own = uint256(tree.keys[first]) >> (2 * below);
            bytes32[4] memory children;
            for (uint256 child; child < 4; ++child) {
                uint256 at = own - own % 4 + child;
                children[child] = at == own ? node : nodeOf(tree, below, at);
            }
            node = hashOf(tree.label, children[0], children[1], children[2], children[3]);
        }
    }

    /// The 384 siblings of a key in the tree of these leaves, leaves first and lowest child
    /// first.
    function siblingsIn(Leaves memory tree, bytes32 key)
        private
        pure
        returns (bytes32[] memory siblings)
    {
        siblings = new bytes32[](384);
        uint256 next;
        for (uint256 level; level < 128; ++level) {
            uint256 own = uint256(key) >> (2 * level);
            for (uint256 child; child < 4; ++child) {
                uint256 at = own - own % 4 + child;
                if (at != own) siblings[next++] = nodeOf(tree, level, at);
            }
        }
    }

    /// The path of ADR-112 for the 384 siblings of a key: the map, then the siblings that
    /// are not zero.
    function pathOf(bytes32[] memory siblings) private pure returns (bytes memory) {
        return pathWith(siblings, 384);
    }

    /// As `pathOf`, but the sibling `sentAsZero`, which is zero, has its bit set and is sent
    /// as 32 zero bytes. 384 names no sibling. Sibling n has its bit in byte 47 - n / 8 of
    /// the map, with the value 2^(n mod 8).
    function pathWith(bytes32[] memory siblings, uint256 sentAsZero)
        private
        pure
        returns (bytes memory path)
    {
        assertEq(siblings.length, 384);
        uint256 sent;
        for (uint256 n; n < 384; ++n) {
            if (siblings[n] != 0 || n == sentAsZero) ++sent;
        }
        path = new bytes(48 + 32 * sent);
        uint256 next = 48;
        for (uint256 n; n < 384; ++n) {
            if (siblings[n] == 0 && n != sentAsZero) continue;
            path[47 - n / 8] |= bytes1(uint8(1 << (n % 8)));
            setWord(path, next, siblings[n]);
            next += 32;
        }
    }

    /// The 384 siblings that a good path stands for, read by the same rule.
    function siblingsOf(bytes memory path) private pure returns (bytes32[] memory siblings) {
        siblings = new bytes32[](384);
        uint256 next = 48;
        for (uint256 n; n < 384; ++n) {
            if ((uint8(path[47 - n / 8]) >> (n % 8)) & 1 == 0) continue;
            siblings[n] = wordAt(path, next);
            next += 32;
        }
        assertEq(next, path.length, "a good path has 32 bytes for each set bit");
    }

    /// 384 siblings of which those from `lowest` up are filled, no two alike, and the ones
    /// below it are zero.
    function filledFrom(uint256 lowest) private pure returns (bytes32[] memory siblings) {
        siblings = new bytes32[](384);
        for (uint256 n = lowest; n < 384; ++n) {
            siblings[n] = keccak256(abi.encode("sibling", n));
        }
    }

    function shortened(bytes memory path, uint256 by) private pure returns (bytes memory cut) {
        cut = new bytes(path.length - by);
        for (uint256 i; i < cut.length; ++i) {
            cut[i] = path[i];
        }
    }

    function spread(uint256 seed, string memory what) private pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, what)));
    }

    // ---- Reading a case

    /// The leaves of the tree of a case.
    function leavesOf(bytes2 label, string memory file, string memory at)
        private
        view
        returns (Leaves memory tree)
    {
        uint256 filled;
        while (has(file, at, string.concat("leaves[", vm.toString(filled), "]"))) ++filled;
        tree = Leaves(label, new bytes32[](filled), new bytes32[](filled));
        for (uint256 i; i < filled; ++i) {
            string memory entry = string.concat("leaves[", vm.toString(i), "]");
            tree.keys[i] = word(file, at, string.concat(entry, ".key"));
            tree.leaves[i] = word(file, at, string.concat(entry, ".leaf"));
        }
    }

    /// The key that a case asks the path of, with its leaf, zero where the tree has none,
    /// and the path of the case.
    function shownIn(bytes2 label, string memory file, VectorCase memory one)
        private
        view
        returns (Shown memory shown)
    {
        Leaves memory tree = leavesOf(label, file, one.at);
        shown = Shown(label, 0, word(file, one.at, "pathOf.key"), bytes.concat(one.path));
        for (uint256 i; i < tree.keys.length; ++i) {
            if (tree.keys[i] == shown.key) shown.leaf = tree.leaves[i];
        }
    }

    /// The good case with the leaves, the nodes and the key asked of a refused one.
    function goodCaseOf(string memory file, VectorCase[] memory cases, VectorCase memory refused)
        private
        view
        returns (VectorCase memory)
    {
        bytes32 asked = askedOf(file, refused.at);
        for (uint256 i; i < cases.length; ++i) {
            if (
                same(cases[i].refused, "") && has(file, cases[i].at, "pathOf")
                    && askedOf(file, cases[i].at) == asked
            ) return cases[i];
        }
        revert(string.concat("no good case with the tree and the key of ", refused.id));
    }

    /// Equal for two cases that hold the same tree and ask the path of the same key.
    function askedOf(string memory file, string memory at) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                vm.parseJson(file, string.concat(at, ".input.leaves")),
                has(file, at, "nodes")
                    ? vm.parseJson(file, string.concat(at, ".input.nodes"))
                    : bytes(""),
                vm.parseJson(file, string.concat(at, ".input.pathOf"))
            )
        );
    }

    function same(string memory one, string memory other) private pure returns (bool) {
        return keccak256(bytes(one)) == keccak256(bytes(other));
    }

    function has(string memory file, string memory at, string memory name)
        private
        view
        returns (bool)
    {
        return vm.keyExistsJson(file, string.concat(at, ".input.", name));
    }

    function word(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes32)
    {
        return vm.parseJsonBytes32(file, string.concat(at, ".input.", name));
    }

    /// A whole number stands in the file as decimal text.
    function number(string memory file, string memory at, string memory name)
        private
        pure
        returns (uint256)
    {
        return vm.parseUint(vm.parseJsonString(file, string.concat(at, ".input.", name)));
    }

    function wordAt(bytes memory data, uint256 start) private pure returns (bytes32 read) {
        require(start + 32 <= data.length, "no word there");
        assembly ("memory-safe") {
            read := mload(add(add(data, 32), start))
        }
    }

    function setWord(bytes memory data, uint256 start, bytes32 written) private pure {
        require(start + 32 <= data.length, "no word there");
        assembly ("memory-safe") {
            mstore(add(add(data, 32), start), written)
        }
    }
}
