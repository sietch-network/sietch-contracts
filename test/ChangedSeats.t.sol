// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {ChangedSeats} from "../src/lib/ChangedSeats.sol";
import {ValidatorSeats} from "../src/lib/ValidatorSeats.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract ChangedSeatsHarness {
    function check(bytes memory activePairs, bytes memory newPairs) external pure {
        ChangedSeats.check(activePairs, newPairs);
    }
}

/// SIE-265 rule 2: a change moves 3 of the 20 seats at most. A seat is 72 bytes, a
/// leanSPHINCS key of 40 and then an SLH-DSA key of 32, seat 0 first, and it is changed if
/// any of them differs.
contract ChangedSeatsTest is Test {
    ChangedSeatsHarness internal harness;

    function setUp() public {
        harness = new ChangedSeatsHarness();
    }

    // Run with -vv to read the gas of the check.
    function test_3_changed_seats_are_not_refused() public view {
        bytes memory active = filledSeats();
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 3);

        uint256 before = gasleft();
        ChangedSeats.check(active, next);
        uint256 used = before - gasleft();

        console.log("gas of the check of 3 changed seats", used);
    }

    function test_0_changed_seats_are_not_refused() public view {
        harness.check(filledSeats(), filledSeats());
    }

    function test_1_changed_seat_is_not_refused() public view {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 1);
        harness.check(filledSeats(), next);
    }

    function test_2_changed_seats_are_not_refused() public view {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 2);
        harness.check(filledSeats(), next);
    }

    function test_4_changed_seats_are_refused() public {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 4);
        assertRefused(filledSeats(), next, 4);
    }

    function test_20_changed_seats_are_refused_with_20() public {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 20);
        assertRefused(filledSeats(), next, 20);
    }

    function test_changed_seats_0_1_2_and_19_are_refused() public {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 3);
        replaceSeat(next, 19);
        assertRefused(filledSeats(), next, 4);
    }

    function test_one_byte_of_a_fourth_seat_is_refused() public {
        bytes memory active = filledSeats();
        for (uint256 fourth = 0; fourth < 20; ++fourth) {
            bytes memory next = filledSeats();
            for (uint256 i = 1; i <= 3; ++i) {
                replaceSeat(next, (fourth + i) % 20);
            }
            harness.check(active, next);

            for (uint256 offset = 0; offset < 72; ++offset) {
                uint256 at = fourth * 72 + offset;
                next[at] ^= 0x01;
                assertRefused(active, next, 4);
                next[at] ^= 0x01;
            }
        }
    }

    function test_a_fourth_seat_with_only_a_new_leansphincs_key_is_refused() public {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 3);
        harness.check(filledSeats(), next);

        fill(next, 7 * 72, 40, 0xee);
        assertRefused(filledSeats(), next, 4);
    }

    function test_a_fourth_seat_with_only_a_new_slh_dsa_key_is_refused() public {
        bytes memory next = filledSeats();
        replaceSeats(next, 0, 3);
        harness.check(filledSeats(), next);

        fill(next, 7 * 72 + 40, 32, 0xee);
        assertRefused(filledSeats(), next, 4);
    }

    function test_3_emptied_seats_are_not_refused() public view {
        bytes memory next = filledSeats();
        emptySeats(next, 5, 3);
        harness.check(filledSeats(), next);
    }

    function test_4_emptied_seats_are_refused() public {
        bytes memory next = filledSeats();
        emptySeats(next, 5, 4);
        assertRefused(filledSeats(), next, 4);
    }

    function test_3_filled_empty_seats_are_not_refused() public view {
        bytes memory active = filledSeats();
        emptySeats(active, 5, 3);
        harness.check(active, filledSeats());
    }

    function test_4_filled_empty_seats_are_refused() public {
        bytes memory active = filledSeats();
        emptySeats(active, 5, 4);
        assertRefused(active, filledSeats(), 4);
    }

    function test_a_holder_that_moves_and_1_more_seat_are_not_refused() public view {
        bytes memory next = movedHolder();
        replaceSeat(next, 11);
        harness.check(filledSeats(), next);
    }

    function test_a_holder_that_moves_and_2_more_seats_are_refused() public {
        bytes memory next = movedHolder();
        replaceSeat(next, 11);
        replaceSeat(next, 12);
        assertRefused(filledSeats(), next, 4);
    }

    function test_4_seats_that_pass_their_keys_round_are_refused() public {
        bytes memory active = filledSeats();
        bytes memory next = filledSeats();
        copySeat(active, 2, next, 6);
        copySeat(active, 6, next, 9);
        copySeat(active, 9, next, 14);
        copySeat(active, 14, next, 2);
        assertRefused(active, next, 4);
    }

    function test_an_active_set_of_1439_bytes_is_refused() public {
        assertLengthRefused(cutToOneByteShort(filledSeats()), filledSeats(), 1439);
    }

    function test_an_active_set_of_1441_bytes_is_refused() public {
        assertLengthRefused(bytes.concat(filledSeats(), hex"01"), filledSeats(), 1441);
    }

    function test_a_new_set_of_1439_bytes_is_refused() public {
        assertLengthRefused(filledSeats(), cutToOneByteShort(filledSeats()), 1439);
    }

    function test_a_new_set_of_1441_bytes_is_refused() public {
        assertLengthRefused(filledSeats(), bytes.concat(filledSeats(), hex"01"), 1441);
    }

    function test_two_sets_without_any_bytes_are_refused() public {
        assertLengthRefused("", "", 0);
    }

    // Three draws joined with AND choose 2.5 seats on average, so that both sides of the
    // limit come up often. One draw alone chooses 10 and reaches the high numbers. Only the
    // lowest 20 bits are seats.
    function testFuzz_more_than_3_chosen_seats_are_refused(
        uint24 first,
        uint24 second,
        uint24 third,
        bool few,
        uint8[20] calldata offsets
    ) public {
        uint24 chosen = few ? first & second & third : first;
        bytes memory next = filledSeats();
        uint256 expected;
        for (uint256 seat = 0; seat < 20; ++seat) {
            if ((chosen >> seat) & 1 == 0) continue;
            ++expected;
            next[seat * 72 + offsets[seat] % 72] ^= 0x01;
        }

        if (expected > 3) {
            assertRefused(filledSeats(), next, expected);
        } else {
            harness.check(filledSeats(), next);
        }
    }

    function assertRefused(bytes memory active, bytes memory next, uint256 changed) private {
        vm.expectRevert(abi.encodeWithSelector(ChangedSeats.TooManyChangedSeats.selector, changed));
        harness.check(active, next);
    }

    function assertLengthRefused(bytes memory active, bytes memory next, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(ValidatorSeats.WrongPairsLength.selector, length));
        harness.check(active, next);
    }

    /// The last byte stays in memory behind the shortened array, so a comparison that does
    /// not look at the length reads the same seats and accepts them.
    function cutToOneByteShort(bytes memory pairs) private pure returns (bytes memory) {
        assembly ("memory-safe") {
            mstore(pairs, 1439)
        }
        return pairs;
    }

    /// Every byte of the leanSPHINCS key of seat n is 1 + n and every byte of its SLH-DSA
    /// key is 0x81 + n.
    function filledSeats() private pure returns (bytes memory pairs) {
        pairs = new bytes(1440);
        for (uint256 seat = 0; seat < 20; ++seat) {
            fill(pairs, seat * 72, 40, bytes1(uint8(1 + seat)));
            fill(pairs, seat * 72 + 40, 32, bytes1(uint8(0x81 + seat)));
        }
    }

    /// Both keys of the seat get bytes that no seat of `filledSeats` has.
    function replaceSeat(bytes memory pairs, uint256 seat) private pure {
        fill(pairs, seat * 72, 40, bytes1(uint8(0x41 + seat)));
        fill(pairs, seat * 72 + 40, 32, bytes1(uint8(0xc1 + seat)));
    }

    function replaceSeats(bytes memory pairs, uint256 first, uint256 count) private pure {
        for (uint256 seat = first; seat < first + count; ++seat) {
            replaceSeat(pairs, seat);
        }
    }

    function emptySeats(bytes memory pairs, uint256 first, uint256 count) private pure {
        for (uint256 seat = first; seat < first + count; ++seat) {
            fill(pairs, seat * 72, 72, 0);
        }
    }

    /// The holder of seat 3 moves to seat 5 and seat 3 gets other keys: 2 changed seats.
    function movedHolder() private pure returns (bytes memory next) {
        next = filledSeats();
        copySeat(filledSeats(), 3, next, 5);
        replaceSeat(next, 3);
    }

    function copySeat(bytes memory from, uint256 fromSeat, bytes memory to, uint256 toSeat)
        private
        pure
    {
        for (uint256 i = 0; i < 72; ++i) {
            to[toSeat * 72 + i] = from[fromSeat * 72 + i];
        }
    }

    function fill(bytes memory pairs, uint256 start, uint256 length, bytes1 value) private pure {
        for (uint256 i = start; i < start + length; ++i) {
            pairs[i] = value;
        }
    }
}
