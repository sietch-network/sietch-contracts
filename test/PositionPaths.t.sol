// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {PositionPaths} from "../src/lib/PositionPaths.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library calls of its own, so that it gets a path as calldata and a
/// test can expect its revert. A tree is named here by the label of its nodes.
contract PositionPathsHarness {
    error NoTreeOfLabel(bytes2 label);

    function node(bytes2 label, bytes32 child0, bytes32 child1, bytes32 child2, bytes32 child3)
        external
        pure
        returns (bytes32)
    {
        return PositionPaths.node(label, child0, child1, child2, child3);
    }

    function root(bytes2 label, bytes32 leaf, uint256 place, bytes calldata path)
        external
        pure
        returns (bytes32)
    {
        return _treeOf(label)(leaf, place, path);
    }

    function gasOfRoot(bytes2 label, bytes32 leaf, uint256 place, bytes calldata path)
        external
        view
        returns (uint256)
    {
        function(bytes32, uint256, bytes calldata) pure returns (bytes32) tree = _treeOf(label);
        uint256 before = gasleft();
        tree(leaf, place, path);
        return before - gasleft();
    }

    function _treeOf(bytes2 label)
        private
        pure
        returns (function(bytes32, uint256, bytes calldata) pure returns (bytes32))
    {
        if (label == 0x0104) return PositionPaths.noteTreeRoot;
        if (label == 0x0202) return PositionPaths.keyRoot;
        if (label == 0x0406) return PositionPaths.withdrawalLinesRoot;
        if (label == 0x0408) return PositionPaths.requestAnswersRoot;
        if (label == 0x040a) return PositionPaths.depositTreeRoot;
        revert NoTreeOfLabel(label);
    }
}

/// The trees are those of ADR-101 section 2, with the rows of the table of SIE-576. At level
/// l, counted from the leaves, the child is (place >> 2l) & 3, and a path lists three
/// siblings per level, lowest child first, leaves first.
contract PositionPathsTest is Test, VectorCases {
    /// One row of the table.
    struct Tree {
        string name;
        bytes2 label;
        uint256 levels;
        uint256 first;
        uint256 last;
        uint256 pathBytes;
        /// How a case names a place of this tree.
        string place;
    }

    /// How many cases of one tree fell into each group.
    struct Seen {
        uint256 nodes;
        uint256 roots;
        uint256 paths;
        uint256 emptyPlaces;
        uint256 lengths;
        uint256 outside;
        uint256 changed;
    }

    /// A leaf, its place and its path in one tree, and the root that they lead to.
    struct Shown {
        bytes2 label;
        bytes32 leaf;
        uint256 place;
        bytes path;
        bytes32 root;
    }

    bytes2 internal constant DEPOSIT_NODE = 0x040a;
    bytes32 internal constant LEAF = keccak256("a leaf");

    PositionPathsHarness internal harness;

    function setUp() public {
        harness = new PositionPathsHarness();
    }

    function notes() private pure returns (Tree memory) {
        return Tree("notes", 0x0104, 17, 0, 2 ** 34 - 1, 1632, "position");
    }

    function keys() private pure returns (Tree memory) {
        return Tree("keys", 0x0202, 8, 0, 65_535, 768, "position");
    }

    function lines() private pure returns (Tree memory) {
        return Tree("withdrawal lines", 0x0406, 11, 0, 4 ** 11 - 1, 1056, "position");
    }

    function answers() private pure returns (Tree memory) {
        return Tree("request answers", 0x0408, 7, 0, 4 ** 7 - 1, 672, "position");
    }

    function deposits() private pure returns (Tree memory) {
        return Tree("deposits", DEPOSIT_NODE, 16, 1, 2 ** 32 - 1, 1536, "depositNumber");
    }

    function trees() private pure returns (Tree[5] memory) {
        return [notes(), keys(), lines(), answers(), deposits()];
    }

    // ---- The shared vectors

    function test_the_vectors_of_the_note_tree_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0104");

        Seen memory seen = assertCases(notes(), file, cases);

        assertGt(seen.outside, 0, "no case with a place outside the tree");
        assertGt(seen.changed, 0, "no case with a changed path");
    }

    function test_the_vectors_of_the_key_tree_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0202");

        assertCases(keys(), file, cases);
    }

    function test_the_vectors_of_the_withdrawal_lines_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0406");

        assertCases(lines(), file, cases);
    }

    function test_the_vectors_of_the_request_answers_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0408");

        assertCases(answers(), file, cases);
    }

    function test_the_vectors_of_the_deposit_tree_give_their_results_or_are_refused() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x040a");

        Seen memory seen = assertCases(deposits(), file, cases);

        assertGt(seen.outside, 0, "no case with a deposit number outside the tree");
    }

    function test_the_vectors_every_change_to_the_filled_note_path_gives_another_root()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0104");

        assertEveryChangeGivesAnotherRoot(notes(), file, cases);
    }

    function test_the_vectors_every_change_to_the_filled_key_path_gives_another_root() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0202");

        assertEveryChangeGivesAnotherRoot(keys(), file, cases);
    }

    function test_the_vectors_every_change_to_the_filled_line_path_gives_another_root()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0406");

        assertEveryChangeGivesAnotherRoot(lines(), file, cases);
    }

    function test_the_vectors_every_change_to_the_filled_answer_path_gives_another_root()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0408");

        assertEveryChangeGivesAnotherRoot(answers(), file, cases);
    }

    function test_the_vectors_every_change_to_the_filled_deposit_path_gives_another_root()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x040a");

        assertEveryChangeGivesAnotherRoot(deposits(), file, cases);
    }

    // ---- What no case covers

    function test_the_first_place_of_each_tree_is_accepted() public view {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            bytes32[] memory siblings = filledSiblings(all[t]);

            // Deposit number 1 is child 1 of the lowest node. Every other first place is
            // child 0 there, and all of them are child 0 on every level above.
            bytes32 expected = all[t].first == 1
                ? keccak256(
                    abi.encodePacked(all[t].label, siblings[0], LEAF, siblings[1], siblings[2])
                )
                : keccak256(
                    abi.encodePacked(all[t].label, LEAF, siblings[0], siblings[1], siblings[2])
                );
            for (uint256 level = 1; level < all[t].levels; ++level) {
                expected = keccak256(
                    abi.encodePacked(
                        all[t].label,
                        expected,
                        siblings[3 * level],
                        siblings[3 * level + 1],
                        siblings[3 * level + 2]
                    )
                );
            }

            assertEq(rootOf(all[t], LEAF, all[t].first, siblings), expected, all[t].name);
        }
    }

    // Run with -vv to read the gas of one path in each tree.
    function test_the_last_place_of_each_tree_is_accepted() public view {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            bytes32[] memory siblings = filledSiblings(all[t]);

            // The last place is child 3 on every level, so its node comes after the siblings.
            bytes32 expected = LEAF;
            for (uint256 level; level < all[t].levels; ++level) {
                expected = keccak256(
                    abi.encodePacked(
                        all[t].label,
                        siblings[3 * level],
                        siblings[3 * level + 1],
                        siblings[3 * level + 2],
                        expected
                    )
                );
            }

            assertEq(rootOf(all[t], LEAF, all[t].last, siblings), expected, all[t].name);

            console.log(
                string.concat("gas of one path in the tree of ", all[t].name),
                harness.gasOfRoot(all[t].label, LEAF, all[t].last, abi.encodePacked(siblings))
            );
        }
    }

    function test_the_first_place_outside_each_tree_is_refused() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            assertPlaceRefused(all[t], LEAF, all[t].last + 1, filledPath(all[t]));
            assertPlaceRefused(all[t], LEAF, type(uint256).max, filledPath(all[t]));
        }
    }

    // A check that read only the low bits of a place would take the path of p for p plus
    // the size of the tree.
    function test_a_used_place_plus_the_size_of_the_tree_is_refused() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            bytes memory path = filledPath(all[t]);
            uint256[2] memory used = [all[t].first, all[t].last];
            uint256[3] memory added = [all[t].last + 1, 2 ** 64, 2 ** 255];
            for (uint256 u; u < used.length; ++u) {
                harness.root(all[t].label, LEAF, used[u], path);
                for (uint256 a; a < added.length; ++a) {
                    assertPlaceRefused(all[t], LEAF, used[u] + added[a], path);
                }
            }
        }
    }

    function test_deposit_number_0_is_refused() public {
        Tree memory tree = deposits();

        vm.expectRevert(abi.encodeWithSelector(PositionPaths.NoSuchDepositNumber.selector, 0));
        harness.root(tree.label, LEAF, 0, filledPath(tree));
    }

    function test_a_path_one_byte_short_is_refused() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            assertLengthRefused(all[t], all[t].pathBytes - 1);
        }
    }

    function test_a_path_one_byte_long_is_refused() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            assertLengthRefused(all[t], all[t].pathBytes + 1);
        }
    }

    function test_an_empty_path_is_refused() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            assertLengthRefused(all[t], 0);
        }
    }

    function test_a_path_one_level_short_is_refused() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            assertLengthRefused(all[t], all[t].pathBytes - 96);
        }
    }

    function test_a_place_outside_the_tree_is_refused_before_a_wrong_length() public {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            assertPlaceRefused(all[t], LEAF, all[t].last + 1, new bytes(all[t].pathBytes - 1));
        }
        assertPlaceRefused(deposits(), LEAF, 0, new bytes(deposits().pathBytes - 1));
    }

    function test_a_zero_leaf_under_zero_siblings_gives_the_zero_root_of_an_empty_tree()
        public
        view
    {
        Tree[5] memory all = trees();
        for (uint256 t; t < all.length; ++t) {
            bytes memory path = new bytes(all[t].pathBytes);

            assertEq(harness.root(all[t].label, 0, all[t].first, path), 0, all[t].name);
            assertEq(harness.root(all[t].label, 0, all[t].last, path), 0, all[t].name);
        }
    }

    // Forge draws few zeros and mostly small numbers, so the place and the choice of what
    // is empty are spread by a hash. About half of the siblings are zero then, and under a
    // zero leaf the empty rule is met.
    function testFuzz_each_tree_gives_the_root_of_a_second_way_to_work_it_out(
        uint256 which,
        bytes32 leaf,
        uint256 place,
        bytes32[51] memory given,
        uint256 choice
    ) public view {
        Tree memory tree = trees()[which % 5];
        place = bound(uint256(keccak256(abi.encode(place))), tree.first, tree.last);
        uint256 filled = uint256(keccak256(abi.encode(choice)));
        bytes32[] memory siblings = new bytes32[](3 * tree.levels);
        for (uint256 i; i < siblings.length; ++i) {
            if ((filled >> i) & 1 == 1) siblings[i] = given[i];
        }
        if (filled >> 255 == 0) leaf = 0;

        assertEq(rootOf(tree, leaf, place, siblings), secondWay(tree.label, leaf, place, siblings));
    }

    // ---- The groups of the cases

    /// Every case falls into one group, and a case that fits none fails the test. Each
    /// tree has a case in each of the first five groups.
    function assertCases(Tree memory tree, string memory file, VectorCase[] memory cases)
        private
        returns (Seen memory seen)
    {
        string memory outside = tree.label == DEPOSIT_NODE ? "deposit-number" : "position";
        for (uint256 i; i < cases.length; ++i) {
            VectorCase memory one = cases[i];
            bool oneNode = has(file, one.at, "child0");
            bool asked = has(file, one.at, "pathOf");
            if (same(one.refused, "") && oneNode) {
                assertOneNode(tree, file, one);
                ++seen.nodes;
            } else if (same(one.refused, "") && has(file, one.at, "leaves")) {
                assertRootNode(tree, one);
                ++seen.roots;
                if (asked) {
                    seen.emptyPlaces += assertPath(tree, file, one);
                    ++seen.paths;
                }
            } else if (same(one.refused, "length") && oneNode) {
                assertChildOfWrongLengthRefused(tree, file, one);
                ++seen.lengths;
            } else if (same(one.refused, outside) && asked) {
                assertPlaceOfCaseRefused(tree, file, one);
                ++seen.outside;
            } else if (same(one.refused, "path") && asked) {
                assertChangedPath(tree, file, cases, one);
                ++seen.changed;
            } else {
                revert(string.concat("no group for the case ", one.id));
            }
        }
        assertGt(seen.nodes, 0, "no good case of one node");
        assertGt(seen.roots, 0, "no good case of a tree");
        assertGt(seen.paths, 0, "no good case with a path");
        assertGt(seen.emptyPlaces, 0, "no path with an empty place beside it");
        assertGt(seen.lengths, 0, "no case with a child of a wrong length");
    }

    function assertOneNode(Tree memory tree, string memory file, VectorCase memory one)
        private
        view
    {
        bytes32 node = harness.node(
            tree.label,
            word(file, one.at, "child0"),
            word(file, one.at, "child1"),
            word(file, one.at, "child2"),
            word(file, one.at, "child3")
        );

        assertEq(abi.encodePacked(node), one.result, one.id);
    }

    /// What was hashed for the root is its label and its four children. An empty tree
    /// hashed nothing: its four children are zero.
    function assertRootNode(Tree memory tree, VectorCase memory one) private view {
        bytes32[4] memory children;
        if (one.hashed.length == 0) {
            assertEq(one.result, abi.encodePacked(bytes32(0)), one.id);
        } else {
            assertEq(one.hashed.length, 130, one.id);
            assertEq(bytes2(one.hashed), tree.label, one.id);
            for (uint256 child; child < 4; ++child) {
                children[child] = wordAt(one.hashed, 2 + 32 * child);
            }
        }

        bytes32 node = harness.node(tree.label, children[0], children[1], children[2], children[3]);

        assertEq(abi.encodePacked(node), one.result, one.id);
    }

    /// The place asked leads to the root, and so does every empty place beside its way up.
    /// @return emptyPlaces How many such places the case has.
    function assertPath(Tree memory tree, string memory file, VectorCase memory one)
        private
        view
        returns (uint256 emptyPlaces)
    {
        uint256 place = number(file, one.at, string.concat("pathOf.", tree.place));
        Shown memory asked = Shown(
            tree.label, leafAt(tree, file, one.at, place), place, one.path, bytes32(one.result)
        );

        assertEq(abi.encodePacked(rootShown(asked)), one.result, one.id);

        for (uint256 level; level < tree.levels; ++level) {
            emptyPlaces += assertEmptyPlacesBeside(tree, asked, level, one.id);
        }
    }

    /// A zero sibling on `level` stands for a part of the tree with no leaf. The lowest
    /// place in that part has a zero leaf and zero siblings below `level`. On `level` it
    /// has the node that the path asked passes there, where that path has the zero, and
    /// above it the same siblings. So it leads to the same root.
    function assertEmptyPlacesBeside(
        Tree memory tree,
        Shown memory asked,
        uint256 level,
        string memory id
    ) private view returns (uint256 found) {
        bytes32[4] memory children;
        uint256 own = (asked.place >> (2 * level)) & 3;
        uint256 next = 96 * level;
        for (uint256 child; child < 4; ++child) {
            if (child == own) {
                children[child] = secondWay(
                    tree.label, asked.leaf, asked.place, siblingsBelow(asked.path, level)
                );
            } else {
                children[child] = wordAt(asked.path, next);
                next += 32;
            }
        }
        for (uint256 empty; empty < 4; ++empty) {
            Shown memory beside = Shown(
                tree.label,
                0,
                ((asked.place >> (2 * level + 2)) * 4 + empty) << (2 * level),
                bytes.concat(asked.path),
                asked.root
            );
            if (empty == own || children[empty] != 0 || beside.place < tree.first) continue;
            for (uint256 i; i < 96 * level; ++i) {
                beside.path[i] = 0;
            }
            next = 96 * level;
            for (uint256 child; child < 4; ++child) {
                if (child == empty) continue;
                setWord(beside.path, next, children[child]);
                next += 32;
            }

            assertEq(rootShown(beside), asked.root, id);
            ++found;
        }
    }

    function siblingsBelow(bytes memory path, uint256 level)
        private
        pure
        returns (bytes32[] memory siblings)
    {
        siblings = new bytes32[](3 * level);
        for (uint256 i; i < siblings.length; ++i) {
            siblings[i] = wordAt(path, 32 * i);
        }
    }

    /// One child is a byte short or long. The last child of 32 bytes is the leaf and the
    /// other three are its siblings in the lowest node, under zero siblings, so the path
    /// has a wrong length.
    function assertChildOfWrongLengthRefused(
        Tree memory tree,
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
        bytes memory path;
        for (uint256 child; child < 4; ++child) {
            if (child != leaf) path = bytes.concat(path, children[child]);
        }
        path = bytes.concat(path, new bytes(tree.pathBytes - 96));

        vm.expectRevert(abi.encodeWithSelector(PositionPaths.WrongPathLength.selector, path.length));
        harness.root(tree.label, bytes32(children[leaf]), leaf, path);
    }

    /// The place that the case shows a path for is outside the tree.
    function assertPlaceOfCaseRefused(Tree memory tree, string memory file, VectorCase memory one)
        private
    {
        string memory shown = has(file, one.at, "shownFor") ? "shownFor." : "pathOf.";
        uint256 place = number(file, one.at, string.concat(shown, tree.place));
        assertTrue(place < tree.first || place > tree.last, one.id);

        assertPlaceRefused(tree, 0, place, new bytes(tree.pathBytes));
    }

    /// The case has no path of its own: it is the path of the good case with the same
    /// tree and the same place asked, with one sibling changed or shown for another place.
    function assertChangedPath(
        Tree memory tree,
        string memory file,
        VectorCase[] memory cases,
        VectorCase memory one
    ) private view {
        VectorCase memory good = goodCaseOf(file, cases, one);
        uint256 place = number(file, good.at, string.concat("pathOf.", tree.place));
        bytes32 leaf = leafAt(tree, file, good.at, place);
        bytes memory path = bytes.concat(good.path);
        bool changed = has(file, one.at, "changedSibling");
        bool elsewhere = has(file, one.at, "shownFor");
        if (!changed && !elsewhere) revert(string.concat("no group for the case ", one.id));
        if (changed) {
            setWord(
                path,
                32 * number(file, one.at, "changedSibling.sibling"),
                word(file, one.at, "changedSibling.value")
            );
        }
        if (elsewhere) place = number(file, one.at, string.concat("shownFor.", tree.place));

        assertNotEq(harness.root(tree.label, leaf, place, path), bytes32(good.result), one.id);
    }

    /// On the path of the case whose siblings all differ: a changed byte of the leaf or of
    /// the path, two siblings of one level swapped, and another child on one level.
    function assertEveryChangeGivesAnotherRoot(
        Tree memory tree,
        string memory file,
        VectorCase[] memory cases
    ) private view {
        VectorCase memory filled = filledPathOf(cases);
        uint256 place = number(file, filled.at, string.concat("pathOf.", tree.place));
        Shown memory shown = Shown(
            tree.label,
            leafAt(tree, file, filled.at, place),
            place,
            bytes.concat(filled.path),
            bytes32(filled.result)
        );
        assertEq(rootShown(shown), shown.root, filled.id);

        for (uint256 i; i < 32; ++i) {
            shown.leaf ^= bytes32(uint256(1)) << (8 * i);
            assertNotEq(rootShown(shown), shown.root, "leaf");
            shown.leaf ^= bytes32(uint256(1)) << (8 * i);
        }
        for (uint256 i; i < shown.path.length; ++i) {
            shown.path[i] ^= 0x01;
            assertNotEq(rootShown(shown), shown.root, "sibling");
            shown.path[i] ^= 0x01;
        }
        for (uint256 level; level < tree.levels; ++level) {
            uint256 swapped;
            for (uint256 pair; pair < 3; ++pair) {
                // The pairs 0 and 1, 0 and 2, 1 and 2 of the three siblings of a level.
                uint256 lower = 96 * level + 32 * (pair / 2);
                uint256 higher = 96 * level + 32 * (pair == 0 ? 1 : 2);
                if (!swapSiblings(shown.path, lower, higher)) continue;
                assertNotEq(rootShown(shown), shown.root, "swapped");
                swapSiblings(shown.path, lower, higher);
                ++swapped;
            }
            assertGt(swapped, 0, "a level without two siblings to swap");
            for (uint256 digit = 1; digit < 4; ++digit) {
                shown.place ^= digit << (2 * level);
                assertNotEq(rootShown(shown), shown.root, "place");
                shown.place ^= digit << (2 * level);
            }
        }
        // Every change was undone.
        assertEq(rootShown(shown), shown.root, filled.id);
    }

    function rootShown(Shown memory shown) private view returns (bytes32) {
        return harness.root(shown.label, shown.leaf, shown.place, shown.path);
    }

    /// Two zero siblings are left as they are: swapped, they are the same path. The
    /// request answers have such a pair on their top level.
    function swapSiblings(bytes memory path, uint256 one, uint256 other)
        private
        pure
        returns (bool swapped)
    {
        (bytes32 first, bytes32 second) = (wordAt(path, one), wordAt(path, other));
        if (first == 0 && second == 0) return false;
        assertNotEq(first, second, "two equal siblings");
        setWord(path, one, second);
        setWord(path, other, first);
        return true;
    }

    // ---- Helpers

    function rootOf(Tree memory tree, bytes32 leaf, uint256 place, bytes32[] memory siblings)
        private
        view
        returns (bytes32)
    {
        return harness.root(tree.label, leaf, place, abi.encodePacked(siblings));
    }

    function assertPlaceRefused(Tree memory tree, bytes32 leaf, uint256 place, bytes memory path)
        private
    {
        bytes4 named = tree.label == DEPOSIT_NODE
            ? PositionPaths.NoSuchDepositNumber.selector
            : PositionPaths.NoSuchPlace.selector;

        vm.expectRevert(abi.encodeWithSelector(named, place));
        harness.root(tree.label, leaf, place, path);
    }

    function assertLengthRefused(Tree memory tree, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(PositionPaths.WrongPathLength.selector, length));
        harness.root(tree.label, LEAF, tree.last, new bytes(length));
    }

    /// The siblings of a path of the tree, all filled and no two equal.
    function filledSiblings(Tree memory tree) private pure returns (bytes32[] memory siblings) {
        siblings = new bytes32[](3 * tree.levels);
        for (uint256 i; i < siblings.length; ++i) {
            siblings[i] = keccak256(abi.encode("sibling", i));
        }
    }

    function filledPath(Tree memory tree) private pure returns (bytes memory) {
        return abi.encodePacked(filledSiblings(tree));
    }

    /// The root by ADR-101 section 2, worked out in another way than the library does:
    /// the four children of each node are laid out in a list.
    function secondWay(bytes2 label, bytes32 leaf, uint256 place, bytes32[] memory siblings)
        private
        pure
        returns (bytes32 node)
    {
        node = leaf;
        for (uint256 level; 3 * level < siblings.length; ++level) {
            bytes32[4] memory children;
            uint256 own = (place / 4 ** level) % 4;
            uint256 next = 3 * level;
            bool empty = true;
            for (uint256 child; child < 4; ++child) {
                children[child] = child == own ? node : siblings[next++];
                if (children[child] != 0) empty = false;
            }
            node = empty ? bytes32(0) : keccak256(abi.encodePacked(label, children));
        }
    }

    /// The leaf at a place of the tree of a case: zero where `leaves` has none.
    function leafAt(Tree memory tree, string memory file, string memory at, uint256 place)
        private
        view
        returns (bytes32)
    {
        for (uint256 i;; ++i) {
            string memory entry = string.concat("leaves[", vm.toString(i), "]");
            if (!has(file, at, entry)) return 0;
            if (number(file, at, string.concat(entry, ".", tree.place)) != place) continue;
            if (has(file, at, string.concat(entry, ".leaf"))) {
                return word(file, at, string.concat(entry, ".leaf"));
            }
            return leafOfFields(tree, file, at, entry);
        }
        return 0;
    }

    /// ADR-101 section 2, "Leaves of the state trees": the label, then the fields packed,
    /// numbers big-endian. A deposit leaf 0x0409 is deposit number (8), note leaf (32),
    /// position in the note tree (8). An answer leaf 0x0407 is request number (8),
    /// queue (2), answer (2).
    function leafOfFields(
        Tree memory tree,
        string memory file,
        string memory at,
        string memory entry
    ) private pure returns (bytes32) {
        if (tree.label == DEPOSIT_NODE) {
            return keccak256(
                abi.encodePacked(
                    bytes2(0x0409),
                    SafeCast.toUint64(number(file, at, string.concat(entry, ".depositNumber"))),
                    word(file, at, string.concat(entry, ".noteLeaf")),
                    SafeCast.toUint64(number(file, at, string.concat(entry, ".position")))
                )
            );
        }
        if (tree.label == 0x0408) {
            return keccak256(
                abi.encodePacked(
                    bytes2(0x0407),
                    SafeCast.toUint64(number(file, at, string.concat(entry, ".requestNumber"))),
                    SafeCast.toUint16(number(file, at, string.concat(entry, ".queue"))),
                    SafeCast.toUint16(number(file, at, string.concat(entry, ".answer")))
                )
            );
        }
        revert(string.concat("no leaf by its fields in the tree of ", tree.name));
    }

    /// The good case with the leaves, the nodes and the place asked of a refused one.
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
        revert(string.concat("no good case with the tree and the place of ", refused.id));
    }

    /// Equal for two cases that hold the same tree and ask the path of the same place.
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

    function filledPathOf(VectorCase[] memory cases) private pure returns (VectorCase memory) {
        bytes memory end = "-path-filled";
        for (uint256 i; i < cases.length; ++i) {
            bytes memory id = bytes(cases[i].id);
            if (id.length < end.length) continue;
            uint256 start = id.length - end.length;
            uint256 equal;
            while (equal < end.length && id[start + equal] == end[equal]) ++equal;
            if (equal == end.length) return cases[i];
        }
        revert("no case whose id ends in -path-filled");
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
