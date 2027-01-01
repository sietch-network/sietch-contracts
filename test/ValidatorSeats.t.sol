// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {ValidatorSeats} from "../src/lib/ValidatorSeats.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract ValidatorSeatsHarness {
    function check(bytes memory pairs) external pure {
        ValidatorSeats.check(pairs);
    }

    function setHash(bytes memory pairs) external pure returns (bytes32) {
        return ValidatorSeats.setHash(pairs);
    }
}

/// The rules are those of ADR-114 and ADR-115. A set has 20 seats of 72 bytes, seat 0
/// first: a leanSPHINCS key of 40 bytes, then an SLH-DSA key of 32.
contract ValidatorSeatsTest is Test, VectorCases {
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

    function test_20_empty_seats_are_refused_with_0_filled_seats() public {
        assertTooFewRefused(new bytes(SEATS * PAIR_LENGTH), 0);
    }

    function test_13_filled_seats_are_refused() public {
        bytes memory pairs = filledSeats();
        emptySeats(pairs, 13, 7);
        assertTooFewRefused(pairs, 13);
    }

    function test_14_filled_seats_after_6_empty_ones_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        emptySeats(pairs, 0, 6);
        harness.check(pairs);
    }

    function test_14_filled_seats_before_6_empty_ones_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        emptySeats(pairs, 14, 6);
        harness.check(pairs);
    }

    function test_14_filled_seats_with_6_empty_ones_in_between_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        for (uint256 seat = 1; seat <= 16; seat += 3) {
            empty(pairs, seat);
        }
        harness.check(pairs);
    }

    function test_two_empty_seats_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        empty(pairs, 4);
        empty(pairs, 11);
        harness.check(pairs);
    }

    function test_two_seats_with_the_same_leansphincs_key_are_refused() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 3, 12);
        assertSameLeanSphincsRefused(pairs, 3, 12);
    }

    function test_two_seats_with_the_same_slh_dsa_key_are_refused() public {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 3, 12);
        assertSameSlhDsaRefused(pairs, 3, 12);
    }

    function test_two_seats_with_both_keys_the_same_are_refused_for_the_leansphincs_key() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 3, 12);
        copySlhDsa(pairs, 3, 12);
        assertSameLeanSphincsRefused(pairs, 3, 12);
    }

    function test_the_same_leansphincs_key_in_seats_0_and_1_is_refused() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 0, 1);
        assertSameLeanSphincsRefused(pairs, 0, 1);
    }

    function test_the_same_leansphincs_key_in_seats_0_and_19_is_refused() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 0, 19);
        assertSameLeanSphincsRefused(pairs, 0, 19);
    }

    function test_the_same_leansphincs_key_in_seats_18_and_19_is_refused() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 18, 19);
        assertSameLeanSphincsRefused(pairs, 18, 19);
    }

    function test_the_same_slh_dsa_key_in_seats_0_and_1_is_refused() public {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 0, 1);
        assertSameSlhDsaRefused(pairs, 0, 1);
    }

    function test_the_same_slh_dsa_key_in_seats_0_and_19_is_refused() public {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 0, 19);
        assertSameSlhDsaRefused(pairs, 0, 19);
    }

    function test_the_same_slh_dsa_key_in_seats_18_and_19_is_refused() public {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 18, 19);
        assertSameSlhDsaRefused(pairs, 18, 19);
    }

    function test_of_three_seats_with_the_same_key_the_two_lowest_are_named() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 2, 9);
        copyLeanSphincs(pairs, 2, 15);
        assertSameLeanSphincsRefused(pairs, 2, 9);
    }

    function test_of_two_equal_pairs_the_one_with_the_lower_seat_is_named() public {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 3, 12);
        copyLeanSphincs(pairs, 5, 6);
        assertSameSlhDsaRefused(pairs, 3, 12);
    }

    function test_of_two_equal_pairs_from_one_seat_the_lower_other_seat_is_named() public {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 3, 7);
        copyLeanSphincs(pairs, 3, 12);
        assertSameSlhDsaRefused(pairs, 3, 7);
    }

    function test_leansphincs_keys_that_differ_only_in_their_first_byte_are_not_refused()
        public
        view
    {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 3, 12);
        pairs[12 * PAIR_LENGTH] = 0xff;
        harness.check(pairs);
    }

    function test_leansphincs_keys_that_differ_only_in_their_last_byte_are_not_refused()
        public
        view
    {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 3, 12);
        pairs[12 * PAIR_LENGTH + 39] = 0xff;
        harness.check(pairs);
    }

    function test_slh_dsa_keys_that_differ_only_in_their_first_byte_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 3, 12);
        pairs[12 * PAIR_LENGTH + LEAN_SPHINCS_LENGTH] = 0xff;
        harness.check(pairs);
    }

    function test_slh_dsa_keys_that_differ_only_in_their_last_byte_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        copySlhDsa(pairs, 3, 12);
        pairs[12 * PAIR_LENGTH + LEAN_SPHINCS_LENGTH + 31] = 0xff;
        harness.check(pairs);
    }

    // Both keys give the same value when their first 32 and last 32 bytes are joined with OR:
    // byte 8 is byte 0 of the last 32.
    function test_leansphincs_keys_with_the_same_or_of_their_words_are_not_refused() public view {
        bytes memory pairs = filledSeats();
        zeroLeanSphincs(pairs, 3);
        pairs[3 * PAIR_LENGTH + 8] = 0x01;
        zeroLeanSphincs(pairs, 12);
        pairs[12 * PAIR_LENGTH] = 0x01;
        pairs[12 * PAIR_LENGTH + 8] = 0x01;
        harness.check(pairs);
    }

    function test_an_slh_dsa_key_at_the_start_of_a_leansphincs_key_is_not_refused() public view {
        bytes memory pairs = filledSeats();
        copy(pairs, 3 * PAIR_LENGTH + LEAN_SPHINCS_LENGTH, 12 * PAIR_LENGTH, SLH_DSA_LENGTH);
        harness.check(pairs);
    }

    function test_an_slh_dsa_key_at_the_end_of_a_leansphincs_key_is_not_refused() public view {
        bytes memory pairs = filledSeats();
        copy(pairs, 3 * PAIR_LENGTH + LEAN_SPHINCS_LENGTH, 12 * PAIR_LENGTH + 8, SLH_DSA_LENGTH);
        harness.check(pairs);
    }

    function test_one_zero_key_is_refused_before_too_few_filled_seats() public {
        bytes memory pairs = filledSeats();
        emptySeats(pairs, 0, 6);
        zeroSlhDsa(pairs, 19);
        assertSeatRefused(pairs, 19);
    }

    function test_one_zero_key_is_refused_before_too_few_seats_and_a_key_used_twice() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 0, 1);
        emptySeats(pairs, 2, 6);
        zeroLeanSphincs(pairs, 19);
        assertSeatRefused(pairs, 19);
    }

    function test_too_few_filled_seats_are_refused_before_a_key_used_twice() public {
        bytes memory pairs = filledSeats();
        copyLeanSphincs(pairs, 0, 1);
        emptySeats(pairs, 13, 7);
        assertTooFewRefused(pairs, 13);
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

    // ---- The hash of a set, label 0x0503 and then the pairs

    function test_the_vectors_validator_sets_give_their_hash() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0503");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            bytes memory pairs = pairsOfInput(file, cases[i].at);

            // The joined pairs are those of the case: the hash is over its bytes.
            assertEq(bytes.concat(bytes2(0x0503), pairs), cases[i].hashed, cases[i].id);
            assertEq(abi.encodePacked(harness.setHash(pairs)), cases[i].result, cases[i].id);
        }
        assertGt(good, 0);
    }

    function test_the_vectors_refused_validator_sets_have_no_hash() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0503");

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            // A set with one zero key has a hash: the test below asks `check` for it.
            if (keccak256(bytes(cases[i].refused)) == keccak256("seat-keys")) continue;
            ++refused;
            assertEq(cases[i].refused, "length", cases[i].id);
            bytes memory pairs = pairsOfInput(file, cases[i].at);

            assertHashRefused(pairs, pairs.length);
        }
        assertGt(refused, 0);
    }

    function test_the_vectors_validator_sets_with_one_zero_key_are_refused_with_the_seat() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0503");

        uint256 zeroLeanSphincsKeys;
        uint256 zeroSlhDsaKeys;
        for (uint256 i; i < cases.length; ++i) {
            if (keccak256(bytes(cases[i].refused)) != keccak256("seat-keys")) continue;
            (uint256 seat, bool leanSphincsIsZero) =
                seatWithOneZeroKey(file, cases[i].at, cases[i].id);
            if (leanSphincsIsZero) ++zeroLeanSphincsKeys;
            else ++zeroSlhDsaKeys;

            assertSeatRefused(pairsOfInput(file, cases[i].at), seat);
        }
        assertGt(zeroLeanSphincsKeys, 0);
        assertGt(zeroSlhDsaKeys, 0);
    }

    // ADR-114 point 5 and ADR-115 point 5: comparing a hash needs no check.
    function test_pairs_that_the_check_refuses_have_a_hash() public view {
        bytes memory pairs = new bytes(SEATS * PAIR_LENGTH);

        assertEq(harness.setHash(pairs), keccak256(bytes.concat(bytes2(0x0503), pairs)));
    }

    /// The seats of a case in their order, each the leanSPHINCS key and then the SLH-DSA
    /// key, as the bytes that stand there.
    function pairsOfInput(string memory file, string memory at)
        private
        view
        returns (bytes memory pairs)
    {
        for (uint256 seat = 0;; ++seat) {
            string memory path = string.concat(at, ".input.seats[", vm.toString(seat), "]");
            if (!vm.keyExistsJson(file, path)) return pairs;
            pairs = bytes.concat(
                pairs,
                vm.parseJsonBytes(file, string.concat(path, ".leanSphincsKey")),
                vm.parseJsonBytes(file, string.concat(path, ".slhDsaKey"))
            );
        }
    }

    /// The only seat of a case with exactly one key of zeros, and which of its keys that is.
    function seatWithOneZeroKey(string memory file, string memory at, string memory id)
        private
        view
        returns (uint256 found, bool leanSphincsIsZero)
    {
        uint256 count;
        for (uint256 seat = 0;; ++seat) {
            string memory path = string.concat(at, ".input.seats[", vm.toString(seat), "]");
            if (!vm.keyExistsJson(file, path)) break;
            bool leanSphincs =
                isZero(vm.parseJsonBytes(file, string.concat(path, ".leanSphincsKey")));
            bool slhDsa = isZero(vm.parseJsonBytes(file, string.concat(path, ".slhDsaKey")));
            if (leanSphincs == slhDsa) continue;
            ++count;
            (found, leanSphincsIsZero) = (seat, leanSphincs);
        }
        assertEq(count, 1, id);
    }

    function isZero(bytes memory key) private pure returns (bool) {
        return keccak256(key) == keccak256(new bytes(key.length));
    }

    function assertHashRefused(bytes memory pairs, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(ValidatorSeats.WrongPairsLength.selector, length));
        harness.setHash(pairs);
    }

    function assertSeatRefused(bytes memory pairs, uint256 seat) private {
        vm.expectRevert(abi.encodeWithSelector(ValidatorSeats.OneZeroKey.selector, seat));
        harness.check(pairs);
    }

    function assertTooFewRefused(bytes memory pairs, uint256 filled) private {
        vm.expectRevert(abi.encodeWithSelector(ValidatorSeats.TooFewFilledSeats.selector, filled));
        harness.check(pairs);
    }

    function assertSameLeanSphincsRefused(bytes memory pairs, uint256 lower, uint256 higher)
        private
    {
        vm.expectRevert(
            abi.encodeWithSelector(ValidatorSeats.SameLeanSphincsKey.selector, lower, higher)
        );
        harness.check(pairs);
    }

    function assertSameSlhDsaRefused(bytes memory pairs, uint256 lower, uint256 higher) private {
        vm.expectRevert(
            abi.encodeWithSelector(ValidatorSeats.SameSlhDsaKey.selector, lower, higher)
        );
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

    function emptySeats(bytes memory pairs, uint256 first, uint256 count) private pure {
        for (uint256 seat = first; seat < first + count; ++seat) {
            empty(pairs, seat);
        }
    }

    function copyLeanSphincs(bytes memory pairs, uint256 from, uint256 to) private pure {
        copy(pairs, from * PAIR_LENGTH, to * PAIR_LENGTH, LEAN_SPHINCS_LENGTH);
    }

    function copySlhDsa(bytes memory pairs, uint256 from, uint256 to) private pure {
        uint256 offset = LEAN_SPHINCS_LENGTH;
        copy(pairs, from * PAIR_LENGTH + offset, to * PAIR_LENGTH + offset, SLH_DSA_LENGTH);
    }

    function copy(bytes memory pairs, uint256 from, uint256 to, uint256 length) private pure {
        for (uint256 i = 0; i < length; ++i) {
            pairs[to + i] = pairs[from + i];
        }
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
