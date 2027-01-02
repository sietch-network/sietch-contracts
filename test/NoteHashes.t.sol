// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";

import {NoteHashes} from "../src/lib/NoteHashes.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// The layouts are those of ADR-101 section 2, "Other hashes".
contract NoteHashesTest is Test, VectorCases {
    // ---- The shared vectors

    function test_the_vectors_note_leaves() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0103");

        uint256 good;
        uint256 wrongLength;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) {
                ++good;
                bytes32 leaf = NoteHashes.noteLeaf(
                    word(file, cases[i].at, "noteHash"), word(file, cases[i].at, "number")
                );
                assertEq(leaf, bytes32(cases[i].result), cases[i].id);
            } else if (keccak256(bytes(cases[i].refused)) == keccak256("length")) {
                ++wrongLength;
                assertNot32Bytes(file, cases[i], "noteHash", "number");
            } else {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
        }
        assertGt(good, 0);
        assertGt(wrongLength, 0);
    }

    function test_the_vectors_markers() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0105");

        uint256 good;
        uint256 wrongLength;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) {
                ++good;
                bytes32 marker = NoteHashes.marker(
                    word(file, cases[i].at, "oneTimeKey"), word(file, cases[i].at, "number")
                );
                assertEq(marker, bytes32(cases[i].result), cases[i].id);
            } else if (keccak256(bytes(cases[i].refused)) == keccak256("length")) {
                ++wrongLength;
                assertNot32Bytes(file, cases[i], "oneTimeKey", "number");
            } else {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
        }
        assertGt(good, 0);
        assertGt(wrongLength, 0);
    }

    function test_the_vectors_numbers_of_deposit_notes() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0108");

        uint256 good;
        uint256 wrongNumber;
        uint256 wrongAsset;
        // The library hashes and refuses nothing, so for a refused case the test shows
        // that the case has the fault its reason names.
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) {
                ++good;
                bytes32 number = NoteHashes.depositNoteNumber(
                    SafeCast.toUint16(numeric(file, cases[i].at, "generation")),
                    SafeCast.toUint64(numeric(file, cases[i].at, "asset")),
                    SafeCast.toUint64(numeric(file, cases[i].at, "depositNumber"))
                );
                assertEq(number, bytes32(cases[i].result), cases[i].id);
            } else if (keccak256(bytes(cases[i].refused)) == keccak256("deposit-number")) {
                ++wrongNumber;
                uint256 depositNumber = numeric(file, cases[i].at, "depositNumber");
                assertTrue(depositNumber == 0 || depositNumber == 1 << 32, cases[i].id);
            } else if (keccak256(bytes(cases[i].refused)) == keccak256("asset")) {
                ++wrongAsset;
                uint256 asset = numeric(file, cases[i].at, "asset");
                uint256 depositNumber = numeric(file, cases[i].at, "depositNumber");
                bool depositWithoutAsset =
                    asset == 0 && depositNumber >= 1 && depositNumber < 1 << 32;
                bool otherNumberWithAsset = asset != 0 && depositNumber > 1 << 32;
                assertTrue(depositWithoutAsset || otherNumberWithAsset, cases[i].id);
            } else {
                revert(string.concat("no answer for the reason ", cases[i].refused));
            }
        }
        assertEq(good, 8);
        assertEq(wrongNumber, 2);
        assertEq(wrongAsset, 2);
    }

    // ---- What no case covers

    function test_the_number_of_a_deposit_note_takes_its_numbers_in_their_whole_width()
        public
        pure
    {
        assertEq(
            NoteHashes.depositNoteNumber(type(uint16).max, type(uint64).max, type(uint64).max - 1),
            keccak256(
                bytes.concat(
                    bytes2(0x0108), hex"ffff", hex"ffffffffffffffff", hex"fffffffffffffffe"
                )
            )
        );
    }

    // ---- Helpers

    /// The library takes both fields as bytes32, so a value of another length cannot reach
    /// it. This shows that the case has such a value.
    function assertNot32Bytes(
        string memory file,
        VectorCase memory refused,
        string memory first,
        string memory second
    ) private pure {
        uint256 one = vm.parseJsonBytes(file, string.concat(refused.at, ".input.", first)).length;
        uint256 two = vm.parseJsonBytes(file, string.concat(refused.at, ".input.", second)).length;
        assertTrue(one != 32 || two != 32, refused.id);
    }

    function word(string memory file, string memory at, string memory name)
        private
        pure
        returns (bytes32)
    {
        return vm.parseJsonBytes32(file, string.concat(at, ".input.", name));
    }

    /// A whole number stands in the file as decimal text.
    function numeric(string memory file, string memory at, string memory name)
        private
        pure
        returns (uint256)
    {
        return vm.parseUint(vm.parseJsonString(file, string.concat(at, ".input.", name)));
    }
}
