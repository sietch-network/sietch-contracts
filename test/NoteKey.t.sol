// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {NoteKey} from "../src/lib/NoteKey.sol";
import {PositionPaths} from "../src/lib/PositionPaths.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library calls of its own, so that it gets a note and a path as calldata
/// and a test can expect its revert.
contract NoteKeyHarness {
    function sealHash(bytes32 oneTimeKey, bytes32 noteHash, address owner, bytes32 salt)
        external
        pure
        returns (bytes32)
    {
        return NoteKey.sealHash(oneTimeKey, noteHash, owner, salt);
    }

    function keyLeaf(uint16 generation, bytes32 oneTimeKey) external pure returns (bytes32) {
        return NoteKey.keyLeaf(generation, oneTimeKey);
    }

    function checkKey(
        bytes calldata note,
        bytes32 oneTimeKey,
        uint16 generation,
        bytes calldata keyPath
    ) external pure returns (bytes32) {
        return NoteKey.checkKey(note, oneTimeKey, generation, keyPath);
    }

    function gasOfCheck(
        bytes calldata note,
        bytes32 oneTimeKey,
        uint16 generation,
        bytes calldata keyPath
    ) external view returns (uint256) {
        uint256 before = gasleft();
        NoteKey.checkKey(note, oneTimeKey, generation, keyPath);
        return before - gasleft();
    }
}

/// The layouts are those of ADR-101 sections 2 and 7: a note of 129 bytes with its key root
/// at offset 2 and its key index at offset 98, a key leaf in a tree of 8 levels with 4
/// children a node, and a seal of 118 bytes.
contract NoteKeyTest is Test, VectorCases {
    /// The fields of a note after its label.
    struct Note {
        bytes32 keyRoot;
        bytes32 spendHash;
        bytes32 randomness;
        uint16 keyIndex;
        uint96 amount;
        uint64 asset;
        uint64 credits;
        uint8 version;
    }

    /// What one call of the check is given.
    struct Call {
        bytes note;
        bytes32 oneTimeKey;
        uint16 generation;
        bytes path;
    }

    uint16 internal constant GENERATION = 0x8000;
    uint16 internal constant BETWEEN = 0xe41b;
    bytes32 internal constant KEY = keccak256("a one-time key");

    NoteKeyHarness internal harness;

    function setUp() public {
        harness = new NoteKeyHarness();
    }

    // ---- The shared vectors

    function test_the_vectors_of_the_seal_give_their_results_or_are_refused() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0304");

        uint256 good;
        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            VectorCase memory one = cases[i];
            bytes memory oneTimeKey = input(file, one, "oneTimeKey");
            bytes memory noteHash = input(file, one, "noteHash");
            bytes memory owner = input(file, one, "owner");
            bytes memory salt = input(file, one, "salt");
            uint256 wrong = count(oneTimeKey.length != 32) + count(noteHash.length != 32)
                + count(owner.length != 20) + count(salt.length != 32);

            if (bytes(one.refused).length == 0) {
                assertEq(wrong, 0, one.id);
                assertEq(
                    bytes.concat(hex"0304", oneTimeKey, noteHash, owner, salt), one.hashed, one.id
                );
                bytes32 seal = harness.sealHash(
                    bytes32(oneTimeKey), bytes32(noteHash), address(bytes20(owner)), bytes32(salt)
                );
                assertEq(abi.encodePacked(seal), one.result, one.id);
                ++good;
            } else {
                assertEq(one.refused, "length", one.id);
                assertEq(wrong, 1, one.id);
                ++refused;
            }
        }
        assertGt(good, 0, "no good case");
        assertGt(refused, 0, "no refused case");
    }

    function test_the_vectors_of_the_key_leaf_give_their_results_or_are_refused() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0201");

        uint256 good;
        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            VectorCase memory one = cases[i];
            uint256 generation = vm.parseJsonUint(file, string.concat(one.at, ".input.generation"));
            bytes memory oneTimeKey = input(file, one, "oneTimeKey");
            uint256 wrong = count(generation > 65_535) + count(oneTimeKey.length != 32);

            if (bytes(one.refused).length == 0) {
                assertEq(wrong, 0, one.id);
                uint16 held = SafeCast.toUint16(generation);
                assertEq(bytes.concat(hex"0201", bytes2(held), oneTimeKey), one.hashed, one.id);
                bytes32 leaf = harness.keyLeaf(held, bytes32(oneTimeKey));
                assertEq(abi.encodePacked(leaf), one.result, one.id);
                ++good;
            } else {
                assertEq(one.refused, "length", one.id);
                assertEq(wrong, 1, one.id);
                ++refused;
            }
        }
        assertGt(good, 0, "no good case");
        assertGt(refused, 0, "no refused case");
    }

    // ---- A key that belongs to the note

    // Run with -vv to read the gas of one check.
    function test_a_key_at_the_first_the_last_and_a_middle_index_is_accepted() public view {
        uint16[3] memory indexes = [0, BETWEEN, 65_535];
        for (uint256 i; i < indexes.length; ++i) {
            Call memory call = callAt(KEY, GENERATION, indexes[i]);

            assertAccepted(call);
        }

        Call memory measured = callAt(KEY, GENERATION, 65_535);
        console.log(
            "gas of one check",
            harness.gasOfCheck(
                measured.note, measured.oneTimeKey, measured.generation, measured.path
            )
        );
    }

    function test_a_changed_field_outside_the_key_passes_and_gives_another_note_hash() public view {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        bytes32 hashOfNote = keccak256(call.note);
        // The first byte of the hash of the spend secret, the randomness, the amount, the
        // asset and the fee credits, and the last byte of each.
        uint8[10] memory offsets = [34, 65, 66, 97, 100, 111, 112, 119, 120, 127];
        for (uint256 i; i < offsets.length; ++i) {
            Call memory changed = copy(call);
            flip(changed.note, offsets[i]);

            bytes32 returned = check(changed);

            assertEq(returned, keccak256(changed.note));
            assertNotEq(returned, hashOfNote);
        }
    }

    // ---- A key that does not

    function test_a_note_with_another_key_index_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        // Every bit of the two bytes of the index, at offset 98.
        for (uint256 bit; bit < 16; ++bit) {
            Call memory changed = copy(call);
            changed.note[99 - bit / 8] ^= bytes1(uint8(1 << (bit % 8)));

            assertKeyRefused(changed);
        }
    }

    function test_a_leaf_of_generation_0x8000_checked_as_0x8001_is_refused() public {
        Call memory call = callAt(KEY, 0x8000, BETWEEN);
        assertAccepted(call);

        call.generation = 0x8001;

        assertKeyRefused(call);
    }

    function test_a_leaf_of_generation_1_checked_as_0x8000_is_refused() public {
        Call memory call = callAt(KEY, 1, BETWEEN);
        assertAccepted(call);

        call.generation = 0x8000;

        assertKeyRefused(call);
    }

    function test_a_key_of_another_note_with_that_notes_own_path_is_refused() public {
        Call memory first = callAt(KEY, GENERATION, BETWEEN);
        Call memory second = callAt(keccak256("another key"), GENERATION, BETWEEN);
        assertAccepted(first);
        assertAccepted(second);

        second.note = first.note;

        assertKeyRefused(second);
    }

    function test_one_changed_byte_of_the_key_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        for (uint256 i; i < 32; ++i) {
            Call memory changed = copy(call);
            changed.oneTimeKey ^= bytes32(bytes1(0x01)) >> (8 * i);

            assertKeyRefused(changed);
        }
    }

    function test_one_changed_byte_of_the_key_root_in_the_note_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        for (uint256 i = 2; i < 34; ++i) {
            Call memory changed = copy(call);
            flip(changed.note, i);

            assertKeyRefused(changed);
        }
    }

    function test_one_changed_byte_of_a_sibling_on_each_level_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        for (uint256 level; level < 8; ++level) {
            for (uint256 sibling; sibling < 3; ++sibling) {
                Call memory changed = copy(call);
                flip(changed.path, 96 * level + 32 * sibling + level);

                assertKeyRefused(changed);
            }
        }
    }

    // A place with no key has 32 zero bytes, and so has every node above only such places.
    // A check that took the empty place for the key would accept any key for such a note.
    function test_a_note_with_a_zero_key_root_and_a_zero_path_is_refused() public {
        bytes32[24] memory zeros;
        Call memory call = Call({
            note: noteBytes(noteOf(secondWay(leafOf(GENERATION, KEY), BETWEEN, zeros), BETWEEN)),
            oneTimeKey: KEY,
            generation: GENERATION,
            path: new bytes(768)
        });
        assertAccepted(call);

        call.note = noteBytes(noteOf(0, BETWEEN));

        assertKeyRefused(call);
    }

    function test_a_path_of_a_wrong_length_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        // One byte short, one byte long, one level short and empty.
        uint16[4] memory lengths = [767, 769, 672, 0];
        for (uint256 i; i < lengths.length; ++i) {
            Call memory changed = copy(call);
            changed.path = resized(call.path, lengths[i]);

            assertRefused(
                changed,
                abi.encodeWithSelector(PositionPaths.WrongPathLength.selector, uint256(lengths[i]))
            );
        }
    }

    function test_a_note_of_a_wrong_length_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        uint8[3] memory lengths = [0, 128, 130];
        for (uint256 i; i < lengths.length; ++i) {
            Call memory changed = copy(call);
            changed.note = resized(call.note, lengths[i]);

            assertRefused(
                changed,
                abi.encodeWithSelector(NoteKey.WrongNoteLength.selector, uint256(lengths[i]))
            );
        }
    }

    function test_a_note_with_another_label_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        // The first has another second byte, the second another first byte.
        bytes2[2] memory labels = [bytes2(0x0102), bytes2(0x0201)];
        for (uint256 i; i < labels.length; ++i) {
            Call memory changed = copy(call);
            changed.note[0] = labels[i][0];
            changed.note[1] = labels[i][1];

            assertRefused(
                changed, abi.encodeWithSelector(NoteKey.WrongNoteLabel.selector, labels[i])
            );
        }
    }

    function test_a_note_of_another_version_is_refused() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        assertAccepted(call);

        uint8[2] memory versions = [0, 2];
        for (uint256 i; i < versions.length; ++i) {
            Call memory changed = copy(call);
            changed.note[128] = bytes1(versions[i]);

            assertRefused(
                changed, abi.encodeWithSelector(NoteKey.WrongNoteVersion.selector, versions[i])
            );
        }
    }

    // ---- The order of the refusals

    function test_a_wrong_note_length_is_refused_before_a_wrong_label() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        call.note[1] = 0x02;
        call.note = resized(call.note, 128);

        assertRefused(call, abi.encodeWithSelector(NoteKey.WrongNoteLength.selector, 128));
    }

    function test_a_wrong_label_is_refused_before_a_wrong_version() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        call.note[1] = 0x02;
        call.note[128] = 0x02;

        assertRefused(call, abi.encodeWithSelector(NoteKey.WrongNoteLabel.selector, bytes2(0x0102)));
    }

    function test_a_wrong_version_is_refused_before_a_wrong_path_length() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        call.note[128] = 0x02;
        call.path = resized(call.path, 767);

        assertRefused(call, abi.encodeWithSelector(NoteKey.WrongNoteVersion.selector, 2));
    }

    function test_a_wrong_path_length_is_refused_before_a_key_that_is_not_in_the_note() public {
        Call memory call = callAt(KEY, GENERATION, BETWEEN);
        call.oneTimeKey = keccak256("another key");
        call.path = resized(call.path, 767);

        assertRefused(call, abi.encodeWithSelector(PositionPaths.WrongPathLength.selector, 767));
    }

    // ---- Against a second way

    function testFuzz_the_check_agrees_with_a_second_way(
        bytes32 oneTimeKey,
        uint16 generation,
        uint16 keyIndex,
        bytes32[24] memory siblings,
        Note memory note,
        uint256 change
    ) public {
        note.keyRoot = secondWay(leafOf(generation, oneTimeKey), keyIndex, siblings);
        note.keyIndex = keyIndex;
        note.version = 1;
        Call memory call = Call({
            note: noteBytes(note),
            oneTimeKey: oneTimeKey,
            generation: generation,
            path: abi.encodePacked(siblings)
        });
        assertAccepted(call);

        // One of the key, the generation and the key index becomes another value.
        uint256 which = change % 3;
        uint256 bit = change / 3;
        if (which == 0) {
            call.oneTimeKey ^= bytes32(1 << (bit % 256));
        } else if (which == 1) {
            call.generation ^= SafeCast.toUint16(1 << (bit % 16));
        } else {
            note.keyIndex ^= SafeCast.toUint16(1 << (bit % 16));
            call.note = noteBytes(note);
        }

        assertKeyRefused(call);
    }

    // ---- The seal

    function test_a_changed_byte_in_each_field_of_a_seal_gives_another_hash() public view {
        bytes32 noteHash = keccak256("a note hash");
        bytes32 salt = keccak256("a salt");
        address owner = address(bytes20(keccak256("an owner")));
        bytes32 seal = harness.sealHash(KEY, noteHash, owner, salt);

        for (uint256 i; i < 32; ++i) {
            bytes32 bit = bytes32(bytes1(0x01)) >> (8 * i);
            assertNotEq(harness.sealHash(KEY ^ bit, noteHash, owner, salt), seal, "key");
            assertNotEq(harness.sealHash(KEY, noteHash ^ bit, owner, salt), seal, "note hash");
            assertNotEq(harness.sealHash(KEY, noteHash, owner, salt ^ bit), seal, "salt");
        }
        for (uint256 i; i < 20; ++i) {
            bytes20 changed = bytes20(owner) ^ (bytes20(bytes1(0x01)) >> (8 * i));
            assertNotEq(harness.sealHash(KEY, noteHash, address(changed), salt), seal, "owner");
        }
    }

    function test_a_seal_with_key_and_note_hash_swapped_has_another_hash() public view {
        bytes32 noteHash = keccak256("a note hash");
        bytes32 salt = keccak256("a salt");
        address owner = address(bytes20(keccak256("an owner")));

        assertNotEq(
            harness.sealHash(noteHash, KEY, owner, salt),
            harness.sealHash(KEY, noteHash, owner, salt)
        );
    }

    // ---- The second way

    /// A note whose key `oneTimeKey` stands at `keyIndex`, with every sibling filled. The
    /// siblings differ between two keys.
    function callAt(bytes32 oneTimeKey, uint16 generation, uint16 keyIndex)
        private
        pure
        returns (Call memory)
    {
        bytes32[24] memory siblings;
        for (uint256 i; i < siblings.length; ++i) {
            siblings[i] = keccak256(abi.encode("sibling", oneTimeKey, i));
        }
        bytes32 keyRoot = secondWay(leafOf(generation, oneTimeKey), keyIndex, siblings);
        return Call({
            note: noteBytes(noteOf(keyRoot, keyIndex)),
            oneTimeKey: oneTimeKey,
            generation: generation,
            path: abi.encodePacked(siblings)
        });
    }

    function leafOf(uint16 generation, bytes32 oneTimeKey) private pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"0201", generation, oneTimeKey));
    }

    /// The key root, worked out apart from PositionPaths: on each level the index gives one
    /// digit to base 4, which says which child the way up is, and the three siblings take
    /// the other places in their order. There is no empty rule here, which the way up from
    /// a key leaf never needs: its own child is never zero.
    function secondWay(bytes32 leaf, uint256 keyIndex, bytes32[24] memory siblings)
        private
        pure
        returns (bytes32 node)
    {
        node = leaf;
        uint256 next;
        for (uint256 level; level < 8; ++level) {
            uint256 own = (keyIndex / 4 ** level) % 4;
            bytes32[4] memory children;
            for (uint256 child; child < 4; ++child) {
                children[child] = child == own ? node : siblings[next++];
            }
            node = keccak256(abi.encodePacked(hex"0202", children));
        }
    }

    function noteOf(bytes32 keyRoot, uint16 keyIndex) private pure returns (Note memory) {
        return Note({
            keyRoot: keyRoot,
            spendHash: keccak256("a spend hash"),
            randomness: keccak256("a randomness"),
            keyIndex: keyIndex,
            amount: 1 ether,
            asset: 1,
            credits: 171,
            version: 1
        });
    }

    function noteBytes(Note memory note) private pure returns (bytes memory packed) {
        packed = abi.encodePacked(
            hex"0101",
            note.keyRoot,
            note.spendHash,
            note.randomness,
            note.keyIndex,
            note.amount,
            note.asset,
            note.credits,
            note.version
        );
        assertEq(packed.length, 129);
    }

    // ---- Helpers

    function check(Call memory call) private view returns (bytes32) {
        return harness.checkKey(call.note, call.oneTimeKey, call.generation, call.path);
    }

    function assertAccepted(Call memory call) private view {
        assertEq(check(call), keccak256(call.note));
    }

    function assertRefused(Call memory call, bytes memory reason) private {
        vm.expectRevert(reason);
        harness.checkKey(call.note, call.oneTimeKey, call.generation, call.path);
    }

    function assertKeyRefused(Call memory call) private {
        assertRefused(call, abi.encodeWithSelector(NoteKey.KeyNotInNote.selector));
    }

    /// A copy that shares no bytes with `call`.
    function copy(Call memory call) private pure returns (Call memory) {
        return Call({
            note: bytes.concat(call.note),
            oneTimeKey: call.oneTimeKey,
            generation: call.generation,
            path: bytes.concat(call.path)
        });
    }

    function flip(bytes memory data, uint256 at) private pure {
        data[at] ^= 0x01;
    }

    /// `data` cut to `length` bytes, or with zero bytes added up to it.
    function resized(bytes memory data, uint256 length) private pure returns (bytes memory out) {
        out = new bytes(length);
        for (uint256 i; i < length && i < data.length; ++i) {
            out[i] = data[i];
        }
    }

    function input(string memory file, VectorCase memory one, string memory field)
        private
        pure
        returns (bytes memory)
    {
        return vm.parseJsonBytes(file, string.concat(one.at, ".input.", field));
    }

    function count(bool wrong) private pure returns (uint256) {
        return wrong ? 1 : 0;
    }
}
