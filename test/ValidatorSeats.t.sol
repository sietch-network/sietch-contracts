// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {ValidatorSeats} from "../src/lib/ValidatorSeats.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract ValidatorSeatsHarness {
    function check(bytes memory pairs) external pure {
        ValidatorSeats.check(pairs);
    }
}

/// The rule is that of ADR-114. A set has 20 seats of 72 bytes, seat 0 first: a
/// leanSPHINCS key of 40 bytes, then an SLH-DSA key of 32.
contract ValidatorSeatsTest is Test {
    uint256 internal constant SEATS = 20;
    uint256 internal constant PAIR_LENGTH = 72;
    uint256 internal constant LEAN_SPHINCS_LENGTH = 40;
    uint256 internal constant SLH_DSA_LENGTH = 32;

    ValidatorSeatsHarness internal harness;

    function setUp() public {
        harness = new ValidatorSeatsHarness();
    }

    // Run with -vv to read the gas of the check.
    function test_20_filled_seats_are_not_refused() public view {
        bytes memory pairs = filledSeats();

        uint256 before = gasleft();
        ValidatorSeats.check(pairs);
        uint256 used = before - gasleft();

        console.log("gas of the check over 20 filled seats", used);
    }

    function test_an_empty_seat_is_not_refused() public view {
        bytes memory pairs = filledSeats();
        empty(pairs, 7);
        harness.check(pairs);
    }

    function test_an_empty_seat_0_is_not_refused() public view {
        bytes memory pairs = filledSeats();
        empty(pairs, 0);
        harness.check(pairs);
    }

    function test_an_empty_seat_19_is_not_refused() public view {
        bytes memory pairs = filledSeats();
        empty(pairs, 19);
        harness.check(pairs);
    }

    function test_20_empty_seats_are_not_refused() public view {
        harness.check(new bytes(SEATS * PAIR_LENGTH));
    }

    function test_a_seat_without_a_leansphincs_key_between_two_filled_seats_is_refused() public {
        bytes memory pairs = filledSeats();
        zeroLeanSphincs(pairs, 7);
        assertSeatRefused(pairs, 7);
    }

    function test_a_seat_without_an_slh_dsa_key_between_two_filled_seats_is_refused() public {
        bytes memory pairs = filledSeats();
        zeroSlhDsa(pairs, 7);
        assertSeatRefused(pairs, 7);
    }

    function test_seat_0_without_a_leansphincs_key_is_refused() public {
        bytes memory pairs = filledSeats();
        zeroLeanSphincs(pairs, 0);
        assertSeatRefused(pairs, 0);
    }

    function test_seat_0_without_an_slh_dsa_key_is_refused() public {
        bytes memory pairs = filledSeats();
        zeroSlhDsa(pairs, 0);
        assertSeatRefused(pairs, 0);
    }

    function test_seat_19_without_a_leansphincs_key_is_refused() public {
        bytes memory pairs = filledSeats();
        zeroLeanSphincs(pairs, 19);
        assertSeatRefused(pairs, 19);
    }

    function test_seat_19_without_an_slh_dsa_key_is_refused() public {
        bytes memory pairs = filledSeats();
        zeroSlhDsa(pairs, 19);
        assertSeatRefused(pairs, 19);
    }

    function test_of_two_faulty_seats_the_lower_one_is_named() public {
        bytes memory pairs = filledSeats();
        zeroSlhDsa(pairs, 3);
        zeroLeanSphincs(pairs, 12);
        assertSeatRefused(pairs, 3);
    }

    function test_a_leansphincs_key_with_only_its_first_byte_set_is_a_key() public view {
        assertLeanSphincsByteMakesAKey(0);
    }

    function test_a_leansphincs_key_with_only_its_last_byte_set_is_a_key() public view {
        assertLeanSphincsByteMakesAKey(39);
    }

    function test_a_leansphincs_key_with_only_byte_31_set_is_a_key() public view {
        assertLeanSphincsByteMakesAKey(31);
    }

    function test_a_leansphincs_key_with_only_byte_32_set_is_a_key() public view {
        assertLeanSphincsByteMakesAKey(32);
    }

    function test_an_slh_dsa_key_with_only_its_first_byte_set_is_a_key() public view {
        assertSlhDsaByteMakesAKey(0);
    }

    function test_an_slh_dsa_key_with_only_its_last_byte_set_is_a_key() public view {
        assertSlhDsaByteMakesAKey(31);
    }

    function test_pairs_one_byte_short_are_refused() public {
        bytes memory pairs = filledSeats();
        assembly ("memory-safe") {
            mstore(pairs, 1439)
        }
        assertLengthRefused(pairs, 1439);
    }

    function test_pairs_one_byte_long_are_refused() public {
        assertLengthRefused(bytes.concat(filledSeats(), hex"01"), 1441);
    }

    function test_no_pairs_at_all_are_refused() public {
        assertLengthRefused("", 0);
    }

    function test_pairs_with_the_label_of_the_set_in_front_are_refused() public {
        assertLengthRefused(bytes.concat(bytes2(0x0503), filledSeats()), 1442);
    }

    function assertSeatRefused(bytes memory pairs, uint256 seat) private {
        vm.expectRevert(abi.encodeWithSelector(ValidatorSeats.OneZeroKey.selector, seat));
        harness.check(pairs);
    }

    function assertLengthRefused(bytes memory pairs, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(ValidatorSeats.WrongPairsLength.selector, length));
        harness.check(pairs);
    }

    function assertLeanSphincsByteMakesAKey(uint256 offset) private view {
        bytes memory pairs = filledSeats();
        zeroLeanSphincs(pairs, 7);
        pairs[7 * PAIR_LENGTH + offset] = 0x01;
        harness.check(pairs);
    }

    function assertSlhDsaByteMakesAKey(uint256 offset) private view {
        bytes memory pairs = filledSeats();
        zeroSlhDsa(pairs, 7);
        pairs[7 * PAIR_LENGTH + LEAN_SPHINCS_LENGTH + offset] = 0x01;
        harness.check(pairs);
    }

    /// Every byte of the leanSPHINCS key of seat n is 1 + n and every byte of its SLH-DSA
    /// key is 0x81 + n: 40 different keys without a zero byte.
    function filledSeats() private pure returns (bytes memory pairs) {
        pairs = new bytes(SEATS * PAIR_LENGTH);
        for (uint256 seat = 0; seat < SEATS; ++seat) {
            uint256 start = seat * PAIR_LENGTH;
            fill(pairs, start, LEAN_SPHINCS_LENGTH, bytes1(uint8(1 + seat)));
            fill(pairs, start + LEAN_SPHINCS_LENGTH, SLH_DSA_LENGTH, bytes1(uint8(0x81 + seat)));
        }
    }

    function empty(bytes memory pairs, uint256 seat) private pure {
        zeroLeanSphincs(pairs, seat);
        zeroSlhDsa(pairs, seat);
    }

    function zeroLeanSphincs(bytes memory pairs, uint256 seat) private pure {
        fill(pairs, seat * PAIR_LENGTH, LEAN_SPHINCS_LENGTH, 0);
    }

    function zeroSlhDsa(bytes memory pairs, uint256 seat) private pure {
        fill(pairs, seat * PAIR_LENGTH + LEAN_SPHINCS_LENGTH, SLH_DSA_LENGTH, 0);
    }

    function fill(bytes memory pairs, uint256 start, uint256 length, bytes1 value) private pure {
        for (uint256 i = start; i < start + length; ++i) {
            pairs[i] = value;
        }
    }
}
