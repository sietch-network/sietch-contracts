// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {RootLandings} from "./utils/RootLandings.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Checks vectors/root-landings.json: two whole roots that can land one after the other, each
/// signed by 14 seats of the sample set of vectors/validator-approvals.json (SIE-717).
/// vectors/SOURCES.md says how the file is made.
///
/// No code under src/ is tested or used here. The message is written out by the offsets of
/// ADR-101 section 3 and the signed bytes by section 9, and every signature is checked by the
/// copied verifier, deployed from its init code and compared with its pinned code hash.
contract RootLandingVectorsTest is RootLandings, VectorCases {
    bytes32 internal constant VERIFIER_CODE_HASH =
        0x7f4f01064748f915da5d2761162d0899c90e50e4071630be24cde7e2200375ba;

    uint256 internal constant SEATS = 20;
    uint256 internal constant SIGNATURE_LENGTH = 6772;

    ILeanSphincs internal verifier;

    function setUp() public {
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        assertEq(deployed.codehash, VERIFIER_CODE_HASH);
        verifier = ILeanSphincs(deployed);
    }

    // ---- The values of the two tables

    function test_the_file_names_the_sample_set_and_holds_the_world_of_the_two_roots() public view {
        string memory json = landingsFile();
        assertEq(vm.parseJsonString(json, ".sampleSet"), "validator-approvals.json");

        World memory world = worldOf(json);
        assertEq(world.chainId, 31337);
        assertEq(world.rootContract, 0xC0c1C2c3C4C5c6c7C8c9CAcbccCDcEcfD0d1D2d3);
        assertEq(world.generation, 32769);
        assertEq(world.deploymentBlockNumber, 21_000_000);
        assertEq(world.deploymentTime, 1_900_000_000);
        assertEq(world.deposits.length, 3);
        assertDeposit(world.deposits[0], 1, 21_000_100, 1_900_001_200);
        assertDeposit(world.deposits[1], 2, 21_000_100, 1_900_001_200);
        assertDeposit(world.deposits[2], 3, 21_014_000, 1_900_168_000);
    }

    function test_root_1_has_the_values_of_the_table() public view {
        Root[] memory roots = rootsOf(landingsFile());
        assertEq(roots.length, 2);
        assertEq(roots[0].id, "root-1");

        Input memory input = roots[0].input;
        assertSharedValues(input);
        assertEq(input.rootHeight, 1);
        assertEq(input.parentRootHash, bytes32(0));
        assertEq(input.ethereumBlockNumber, 21_014_400);
        assertEq(input.ethereumBlockTime, 1_900_172_800);
        assertEq(input.ethereumBlockHash, counting(0x70));
        assertEq(input.lastSietchBlockNumber, 1000);
        assertEq(input.notesInTree, 10);
        assertEq(input.numberOfLines, 2);
        assertEq(input.dataLength, 300_000);
        assertEq(input.highestDepositCovered, 2);
    }

    function test_root_2_has_the_values_of_the_table() public view {
        Root[] memory roots = rootsOf(landingsFile());
        assertEq(roots.length, 2);
        assertEq(roots[1].id, "root-2");

        Input memory input = roots[1].input;
        assertSharedValues(input);
        assertEq(input.rootHeight, 2);
        assertEq(input.ethereumBlockNumber, 21_021_600);
        assertEq(input.ethereumBlockTime, 1_900_259_200);
        assertEq(input.ethereumBlockHash, counting(0x90));
        assertEq(input.lastSietchBlockNumber, 2000);
        assertEq(input.notesInTree, 20);
        assertEq(input.numberOfLines, 3);
        assertEq(input.dataLength, 300_001);
        assertEq(input.highestDepositCovered, 3);
    }

    function test_the_signing_set_of_both_roots_is_the_hash_of_the_sample_set() public view {
        Seat[] memory seats = seatsOf(file());
        assertEq(seats.length, SEATS);
        bytes memory set = hex"0503";
        for (uint256 seat; seat < SEATS; ++seat) {
            set = bytes.concat(set, seats[seat].leanSphincsKey, seats[seat].slhDsaKey);
        }
        assertEq(set.length, 2 + SEATS * 72);

        Root[] memory roots = rootsOf(landingsFile());
        assertEq(roots.length, 2);
        assertEq(roots[0].input.signingSetHash, keccak256(set));
        assertEq(roots[1].input.signingSetHash, keccak256(set));
    }

    function test_the_vectors_published_cases_give_the_blob_chains() public view {
        VectorCase[] memory chains = casesOf(vm.readFile("vectors/sietch-vectors.json"), "0x0702");
        Root[] memory roots = rootsOf(landingsFile());

        assertEq(roots.length, 2);
        assertEq(
            abi.encodePacked(roots[0].input.blobChain), resultOf(chains, "blob-chain-three-blobs")
        );
        assertEq(
            abi.encodePacked(roots[1].input.blobChain),
            resultOf(chains, "blob-chain-three-blobs-reordered")
        );
    }

    function test_no_32_byte_field_stands_twice_and_each_free_one_is_a_pattern() public view {
        Root[] memory roots = rootsOf(landingsFile());
        assertEq(roots.length, 2);

        bytes32[] memory held = new bytes32[](21);
        uint256 count;
        for (uint256 i; i < roots.length; ++i) {
            Input memory input = roots[i].input;
            bytes32[8] memory free = freeFields(input);
            for (uint256 field; field < free.length; ++field) {
                assertEq(free[field], counting(uint8(free[field][0])), roots[i].id);
                held[count++] = free[field];
            }
            held[count++] = input.ethereumBlockHash;
            held[count++] = input.blobChain;
            // Root 1 has root 0 as parent, whose hash is zero.
            if (input.parentRootHash != 0) held[count++] = input.parentRootHash;
        }

        assertEq(count, held.length);
        for (uint256 i; i < count; ++i) {
            assertTrue(held[i] != 0, vm.toString(i));
            for (uint256 other; other < i; ++other) {
                assertTrue(held[i] != held[other], vm.toString(held[i]));
            }
        }
    }

    // ---- The messages

    function test_each_message_built_from_its_values_has_the_bytes_and_the_root_hash() public view {
        Root[] memory roots = rootsOf(landingsFile());

        assertEq(roots.length, 2);
        for (uint256 i; i < roots.length; ++i) {
            bytes memory built = messageOf(roots[i].input);
            assertEq(roots[i].message, built, roots[i].id);
            assertEq(roots[i].rootHash, keccak256(built), roots[i].id);
        }
    }

    function test_the_parent_of_root_2_is_the_hash_of_root_1() public view {
        Root[] memory roots = rootsOf(landingsFile());

        assertEq(roots.length, 2);
        assertEq(roots[1].input.parentRootHash, keccak256(messageOf(roots[0].input)));
    }

    // ---- The signatures

    function test_each_root_names_the_signatures_of_its_14_seats_lowest_seat_first() public view {
        string memory json = landingsFile();
        Root[] memory roots = rootsOf(json);
        Signature[] memory signatures = signaturesOf(json);

        assertEq(roots.length, 2);
        assertEq(signatures.length, 28);
        uint8[14][2] memory signers = signersOfTheRoots();
        uint256 place;
        for (uint256 i; i < roots.length; ++i) {
            uint32 map;
            assertEq(roots[i].signatures.length, 14, roots[i].id);
            for (uint256 number; number < 14; ++number) {
                uint8 seat = signers[i][number];
                map |= uint32(1) << uint32(seat);

                string memory id = string.concat(roots[i].id, "-seat-", vm.toString(seat));
                assertEq(roots[i].signatures[number], id);
                assertSignature(signatures[place++], id, seat, roots[i].input);
            }
            assertEq(roots[i].seats, map, roots[i].id);
        }
    }

    function test_each_of_the_28_signatures_is_valid_for_the_key_of_its_seat() public view {
        string memory json = landingsFile();
        Signature[] memory signatures = signaturesOf(json);
        Seat[] memory seats = seatsOf(file());

        assertEq(signatures.length, 28);
        for (uint256 i; i < signatures.length; ++i) {
            Signature memory entry = signatures[i];
            assertEq(entry.signature.length, SIGNATURE_LENGTH, entry.id);
            assertTrue(
                verifier.verify(
                    seats[vm.parseUint(entry.seat)].leanSphincsKey, entry.message, entry.signature
                ),
                entry.id
            );
        }
    }

    function test_no_signature_of_a_seat_that_signs_both_roots_is_valid_over_the_other()
        public
        view
    {
        string memory json = landingsFile();
        Signature[] memory signatures = signaturesOf(json);
        Root[] memory roots = rootsOf(json);
        Seat[] memory seats = seatsOf(file());

        assertEq(roots.length, 2);
        uint32 both = roots[0].seats & roots[1].seats;
        uint256 checked;
        for (uint256 i; i < roots.length; ++i) {
            bytes memory other = signedBytes(keccak256(messageOf(roots[1 - i].input)));
            for (uint256 place; place < roots[i].signatures.length; ++place) {
                Signature memory entry =
                    signatures[numberOf(signatures, roots[i].signatures[place])];
                uint256 seat = vm.parseUint(entry.seat);
                if (both >> seat & 1 == 0) continue;
                assertFalse(
                    verifier.verify(seats[seat].leanSphincsKey, other, entry.signature), entry.id
                );
                ++checked;
            }
        }
        // Seats 0, 1, 4, 7, 8, 9, 12, 13, 16 and 17 sign both roots.
        assertEq(checked, 20);
    }

    function assertSignature(
        Signature memory entry,
        string memory id,
        uint256 seat,
        Input memory input
    ) internal pure {
        bytes32 rootHash = keccak256(messageOf(input));
        assertEq(entry.id, id);
        assertEq(entry.seat, vm.toString(seat), id);
        assertEq(entry.label, hex"0501", id);
        assertEq(entry.messageHash, rootHash, id);
        assertEq(entry.message, signedBytes(rootHash), id);
    }

    function assertSharedValues(Input memory input) internal pure {
        assertEq(input.interfaceVersion, bytes2(0x0100));
        assertEq(input.chainId, 31337);
        assertEq(input.rootContract, 0xC0c1C2c3C4C5c6c7C8c9CAcbccCDcEcfD0d1D2d3);
        assertEq(input.generation, 32769);
        assertEq(input.kind, 1);
        assertEq(input.restartNumber, 1);
        assertEq(input.lastNormalRequestAnswered, 0);
        assertEq(input.lastReopenedPlaceAnswered, 0);
        assertEq(input.nextSetHash, bytes32(0));
    }

    function assertDeposit(Deposit memory deposit, uint64 number, uint64 blockNumber, uint64 time)
        internal
        pure
    {
        assertEq(deposit.number, number);
        assertEq(deposit.blockNumber, blockNumber);
        assertEq(deposit.time, time);
    }

    /// ADR-101 section 3: 564 bytes, each field at its offset.
    function messageOf(Input memory input) internal pure returns (bytes memory message) {
        message = new bytes(564);
        put(message, 0, hex"0501");
        put(message, 2, abi.encodePacked(input.interfaceVersion));
        put(message, 4, abi.encodePacked(input.chainId));
        put(message, 36, abi.encodePacked(input.rootContract));
        put(message, 56, abi.encodePacked(input.generation));
        put(message, 58, abi.encodePacked(input.kind));
        put(message, 60, abi.encodePacked(input.rootHeight));
        put(message, 68, abi.encodePacked(input.parentRootHash));
        put(message, 100, abi.encodePacked(input.restartNumber));
        put(message, 108, abi.encodePacked(input.ethereumBlockNumber));
        put(message, 116, abi.encodePacked(input.ethereumBlockHash));
        put(message, 148, abi.encodePacked(input.ethereumBlockTime));
        put(message, 156, abi.encodePacked(input.lastSietchBlockNumber));
        put(message, 164, abi.encodePacked(input.lastSietchBlockHash));
        put(message, 196, abi.encodePacked(input.notesInTree));
        put(message, 204, abi.encodePacked(input.noteTreeRoot));
        put(message, 236, abi.encodePacked(input.spendLabelTreeRoot));
        put(message, 268, abi.encodePacked(input.disputedTreeRoot));
        put(message, 300, abi.encodePacked(input.withdrawalLinesRoot));
        put(message, 332, abi.encodePacked(input.numberOfLines));
        put(message, 340, abi.encodePacked(input.requestAnswersRoot));
        put(message, 372, abi.encodePacked(input.lastNormalRequestAnswered));
        put(message, 380, abi.encodePacked(input.lastReopenedPlaceAnswered));
        put(message, 388, abi.encodePacked(input.highestDepositCovered));
        put(message, 396, abi.encodePacked(input.depositTreeRoot));
        put(message, 428, abi.encodePacked(input.dataHash));
        put(message, 460, abi.encodePacked(input.blobChain));
        put(message, 492, abi.encodePacked(input.dataLength));
        put(message, 500, abi.encodePacked(input.signingSetHash));
        put(message, 532, abi.encodePacked(input.nextSetHash));
    }

    function put(bytes memory into, uint256 offset, bytes memory value) internal pure {
        for (uint256 i; i < value.length; ++i) {
            into[offset + i] = value[i];
        }
    }

    /// The 40 bytes of ADR-101 section 9: ASCII `SIETCH`, the label, the root hash.
    function signedBytes(bytes32 rootHash) internal pure returns (bytes memory) {
        return abi.encodePacked("SIETCH", bytes2(0x0501), rootHash);
    }

    /// The seats that sign root 1 and root 2, as the issue lists them.
    function signersOfTheRoots() internal pure returns (uint8[14][2] memory) {
        return [
            [0, 1, 2, 4, 5, 7, 8, 9, 10, 12, 13, 15, 16, 17],
            [0, 1, 3, 4, 6, 7, 8, 9, 11, 12, 13, 14, 16, 17]
        ];
    }

    /// The fields whose values the issue leaves open.
    function freeFields(Input memory input) internal pure returns (bytes32[8] memory) {
        return [
            input.lastSietchBlockHash,
            input.noteTreeRoot,
            input.spendLabelTreeRoot,
            input.disputedTreeRoot,
            input.withdrawalLinesRoot,
            input.requestAnswersRoot,
            input.depositTreeRoot,
            input.dataHash
        ];
    }

    /// 32 bytes that count up by one from `first`, and go on from 0 after 255.
    function counting(uint8 first) internal pure returns (bytes32) {
        uint256 word;
        for (uint256 i; i < 32; ++i) {
            word = word << 8 | (uint256(first) + i) % 256;
        }
        return bytes32(word);
    }

    function resultOf(VectorCase[] memory cases, string memory id)
        internal
        pure
        returns (bytes memory)
    {
        for (uint256 i; i < cases.length; ++i) {
            if (same(cases[i].id, id)) return cases[i].result;
        }
        revert(string.concat("no published case ", id));
    }
}
