// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {NamedBlock} from "../src/lib/NamedBlock.sol";
import {NamedBlockHarness} from "./utils/NamedBlockHarness.sol";

/// The hash of the block that a root names (SIE-615, SIE-256 rule 3). The address, the
/// bytecode and the distances are written out here and taken from no library, so that a
/// mistake there does not sit on both sides. Distance is the current block number less
/// the named one.
contract NamedBlockTest is Test {
    address internal constant HISTORY = 0x0000F90827F1C53a10cb7A02335B175320002935;
    address internal constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    /// The runtime code of https://eips.ethereum.org/EIPS/eip-2935, "Bytecode": the input
    /// of its deployment transaction after the 9 bytes of the constructor.
    bytes internal constant HISTORY_CODE =
        hex"3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500";

    uint64 internal constant CURRENT = 1_000_000;

    NamedBlockHarness internal harness;

    function setUp() public {
        harness = new NamedBlockHarness();
        vm.etch(HISTORY, HISTORY_CODE);
        vm.roll(CURRENT);
    }

    // ---- The kept hash is the one given

    function test_the_right_hash_at_distance_1_goes_on() public {
        _theRightHashGoesOn(1);
    }

    function test_the_right_hash_at_distance_256_goes_on() public {
        _theRightHashGoesOn(256);
    }

    function test_the_right_hash_at_distance_257_goes_on() public {
        _theRightHashGoesOn(257);
    }

    function test_the_right_hash_at_distance_8191_goes_on() public {
        _theRightHashGoesOn(8191);
    }

    // ---- Another hash is kept

    function test_another_hash_at_distance_1_is_refused() public {
        _anotherHashIsRefused(1);
    }

    function test_another_hash_at_distance_256_is_refused() public {
        _anotherHashIsRefused(256);
    }

    function test_another_hash_at_distance_257_is_refused() public {
        _anotherHashIsRefused(257);
    }

    function test_another_hash_at_distance_8191_is_refused() public {
        _anotherHashIsRefused(8191);
    }

    function test_a_zero_hash_at_distance_1_is_refused() public {
        _aZeroHashIsRefused(1);
    }

    function test_a_zero_hash_at_distance_256_is_refused() public {
        _aZeroHashIsRefused(256);
    }

    function test_a_zero_hash_at_distance_257_is_refused() public {
        _aZeroHashIsRefused(257);
    }

    function test_a_zero_hash_at_distance_8191_is_refused() public {
        _aZeroHashIsRefused(8191);
    }

    function test_the_hash_of_a_neighbor_at_distance_1_is_refused() public {
        _theHashOfANeighborIsRefused(1);
    }

    function test_the_hash_of_a_neighbor_at_distance_256_is_refused() public {
        _theHashOfANeighborIsRefused(256);
    }

    function test_the_hash_of_a_neighbor_at_distance_257_is_refused() public {
        _theHashOfANeighborIsRefused(257);
    }

    function test_the_hash_of_a_neighbor_at_distance_8191_is_refused() public {
        _theHashOfANeighborIsRefused(8191);
    }

    // ---- No hash is kept

    function test_distance_8192_with_the_hash_that_the_block_had_is_refused() public {
        uint64 number = CURRENT - 8192;
        _mine(number);

        _expectNoHashKept(number);
        harness.check(number, _hashOf(number));
    }

    /// The block 8191 later has taken the named one's place in EIP-2935's ring.
    function test_distance_8192_with_the_hash_now_in_its_place_of_the_ring_is_refused() public {
        uint64 number = CURRENT - 8192;
        _mine(number);
        _mine(number + 8191);

        _expectNoHashKept(number);
        harness.check(number, _hashOf(number + 8191));
    }

    function test_distance_8192_with_a_zero_hash_is_refused() public {
        uint64 number = CURRENT - 8192;
        _mine(number);

        _expectNoHashKept(number);
        harness.check(number, bytes32(0));
    }

    function test_the_current_block_with_a_zero_hash_is_refused() public {
        _expectNoHashKept(CURRENT);
        harness.check(CURRENT, bytes32(0));
    }

    function test_the_current_block_with_another_hash_is_refused() public {
        _expectNoHashKept(CURRENT);
        harness.check(CURRENT, _hashOf(CURRENT));
    }

    function test_the_next_block_with_a_zero_hash_is_refused() public {
        _expectNoHashKept(CURRENT + 1);
        harness.check(CURRENT + 1, bytes32(0));
    }

    function test_the_next_block_with_another_hash_is_refused() public {
        _expectNoHashKept(CURRENT + 1);
        harness.check(CURRENT + 1, _hashOf(CURRENT + 1));
    }

    function test_the_highest_block_number_with_a_zero_hash_is_refused() public {
        _expectNoHashKept(type(uint64).max);
        harness.check(type(uint64).max, bytes32(0));
    }

    function test_the_highest_block_number_with_another_hash_is_refused() public {
        _expectNoHashKept(type(uint64).max);
        harness.check(type(uint64).max, _hashOf(type(uint64).max));
    }

    // ---- No code at EIP-2935's address

    /// Only the opcode can answer here.
    function test_without_the_history_code_distance_256_with_the_right_hash_goes_on() public {
        uint64 number = CURRENT - 256;
        _mine(number);
        vm.etch(HISTORY, "");

        harness.check(number, _hashOf(number));
    }

    function test_without_the_history_code_distance_257_with_a_zero_hash_is_refused() public {
        uint64 number = CURRENT - 257;
        _mine(number);
        vm.etch(HISTORY, "");

        _expectNoHashKept(number);
        harness.check(number, bytes32(0));
    }

    // ---- Any distance and hash

    function testFuzz_only_the_right_hash_at_a_distance_from_1_to_8191_goes_on(
        uint256 seed,
        bool right,
        bytes32 other
    ) public {
        // Twice the window, so that about half of the runs fall inside it.
        uint64 distance = uint64(bound(seed, 0, 16_382));
        uint64 number = CURRENT - distance;
        if (distance != 0) _mine(number);
        bytes32 given = right ? _hashOf(number) : other;

        if (distance == 0 || distance > 8191) {
            _expectNoHashKept(number);
        } else if (given != _hashOf(number)) {
            _expectWrongHash(number, given);
        }
        harness.check(number, given);
    }

    // ---- Helpers

    function _theRightHashGoesOn(uint64 distance) internal {
        uint64 number = CURRENT - distance;
        _mine(number);

        harness.check(number, _hashOf(number));
    }

    function _anotherHashIsRefused(uint64 distance) internal {
        uint64 number = CURRENT - distance;
        _mine(number);
        bytes32 other = keccak256("another hash");

        _expectWrongHash(number, other);
        harness.check(number, other);
    }

    function _aZeroHashIsRefused(uint64 distance) internal {
        uint64 number = CURRENT - distance;
        _mine(number);

        _expectWrongHash(number, bytes32(0));
        harness.check(number, bytes32(0));
    }

    function _theHashOfANeighborIsRefused(uint64 distance) internal {
        uint64 number = CURRENT - distance;
        _mine(number - 1);
        _mine(number);
        // At distance 1 the block after is the current one, which has no kept hash yet.
        if (distance > 1) _mine(number + 1);

        _expectWrongHash(number, _hashOf(number - 1));
        harness.check(number, _hashOf(number - 1));

        _expectWrongHash(number, _hashOf(number + 1));
        harness.check(number, _hashOf(number + 1));
    }

    /// A hash of its own for each block, so that a mix-up of two blocks shows.
    function _hashOf(uint64 number) internal pure returns (bytes32) {
        return keccak256(abi.encode("block", number));
    }

    /// Gives a past block its hash, for the opcode where it reaches and in EIP-2935's
    /// contract as Ethereum does it: the system address calls in the block after. Blocks
    /// that share a place in the ring are to be mined oldest first.
    function _mine(uint64 number) internal {
        if (CURRENT - number <= 256) vm.setBlockhash(number, _hashOf(number));

        vm.roll(number + 1);
        vm.prank(SYSTEM);
        (bool success,) = HISTORY.call(abi.encode(_hashOf(number)));
        assertTrue(success);
        vm.roll(CURRENT);
    }

    function _expectNoHashKept(uint64 number) internal {
        vm.expectRevert(abi.encodeWithSelector(NamedBlock.NoHashKept.selector, number));
    }

    function _expectWrongHash(uint64 number, bytes32 given) internal {
        vm.expectRevert(
            abi.encodeWithSelector(
                NamedBlock.WrongBlockHash.selector, number, given, _hashOf(number)
            )
        );
    }
}
