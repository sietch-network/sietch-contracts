// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {BackupApproval} from "../src/lib/BackupApproval.sol";
import {SignedBytes} from "../src/lib/SignedBytes.sol";
import {SlhDsaSha2128s} from "../src/lib/SlhDsaSha2128s.sol";

/// Gives the internal library a call of its own and the storage it works on. The call
/// takes what section 10 of the interface lists for `approveBackup`: message hash, seats,
/// signatures. The keys, the restart number and the set hash stand in storage, where a
/// test can change them.
contract BackupApprovalHarness {
    SlhDsaVerifier internal immutable VERIFIER;

    mapping(bytes32 messageHash => BackupApproval.Approval) internal approvals;
    bytes32[20] internal keys;
    uint64 internal restartNumber;
    bytes32 internal setHash;

    constructor(
        SlhDsaVerifier verifier,
        bytes32[20] memory keys_,
        uint64 restartNumber_,
        bytes32 setHash_
    ) {
        VERIFIER = verifier;
        keys = keys_;
        restartNumber = restartNumber_;
        setHash = setHash_;
    }

    function approveBackup(bytes32 messageHash, bytes4 seats, bytes calldata signatures) external {
        BackupApproval.add(
            approvals, VERIFIER, keys, messageHash, restartNumber, setHash, seats, signatures
        );
    }

    function isComplete(bytes32 messageHash) external view returns (bool) {
        return BackupApproval.isComplete(approvals, messageHash, restartNumber, setHash);
    }

    function approval(bytes32 messageHash) external view returns (BackupApproval.Approval memory) {
        return approvals[messageHash];
    }

    function setKey(uint256 seat, bytes32 key) external {
        keys[seat] = key;
    }

    function setRestartNumber(uint64 restartNumber_) external {
        restartNumber = restartNumber_;
    }

    function setSetHash(bytes32 setHash_) external {
        setHash = setHash_;
    }
}

/// The signatures are our own, read from vectors/backup-approval.json. vectors/SOURCES.md
/// says how that file is made. The verifier is the contract that is deployed.
///
/// Seats 0 to 13 hold the keys of the file and seats 14 to 19 are empty. A seat map is
/// written as its 4 bytes: seat 0 is `0x00000001` and seat 19 is `0x00080000`.
contract BackupApprovalTest is Test {
    // The two message hashes that the file's script signs.
    bytes32 internal constant FIRST_HASH =
        0xc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf;
    bytes32 internal constant SECOND_HASH =
        0xe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff;

    // The file holds, in this order: seats 0 to 13 over the first hash, seats 7 to 13
    // over the second hash, and seat 7 over the first hash with the label of a Quick
    // batch. `signatureAt` compares the id that an entry has there.
    uint256 internal constant SIGNED_SEATS = 14;
    uint256 internal constant SECOND_HASH_PLACE = 14;
    uint256 internal constant QUICK_BATCH_LABEL_PLACE = 21;
    uint256 internal constant ENTRIES = 22;

    uint256 internal constant SIGNATURE_LENGTH = 7856;

    bytes4 internal constant SEATS_0_TO_6 = 0x0000007f;
    bytes4 internal constant SEATS_7_TO_13 = 0x00003f80;
    bytes4 internal constant SEATS_0_TO_13 = 0x00003fff;

    uint64 internal constant RESTART_NUMBER = 1;
    bytes32 internal constant SET_HASH = keccak256("the active validator set");
    bytes32 internal constant NEXT_SET_HASH = keccak256("the next validator set");

    SlhDsaVerifier internal verifier;
    BackupApprovalHarness internal harness;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        string memory json = vectors();
        bytes32[20] memory keys;
        for (uint256 seat = 0; seat < SIGNED_SEATS; ++seat) {
            keys[seat] = keyOf(json, seat);
        }
        harness = new BackupApprovalHarness(verifier, keys, RESTART_NUMBER, SET_HASH);
    }

    function test_the_file_holds_a_good_signature_of_each_seat_for_what_its_entry_names()
        public
        view
    {
        string memory json = vectors();
        for (uint256 place = 0; place < ENTRIES; ++place) {
            uint256 seat = place < SECOND_HASH_PLACE
                ? place
                : place < QUICK_BATCH_LABEL_PLACE ? place - SECOND_HASH_PLACE + 7 : 7;
            bytes32 messageHash = place < SECOND_HASH_PLACE || place == QUICK_BATCH_LABEL_PLACE
                ? FIRST_HASH
                : SECOND_HASH;
            bytes2 label = place == QUICK_BATCH_LABEL_PLACE ? bytes2(0x0502) : bytes2(0x0501);
            // ASCII `SIETCH`, the label, the message hash.
            bytes memory signed = abi.encodePacked(hex"534945544348", label, messageHash);
            string memory at = entryPath(place);

            assertEq(vm.parseJsonUint(json, string.concat(at, ".seat")), seat, at);
            assertEq(vm.parseJsonBytes(json, string.concat(at, ".label")), bytes.concat(label), at);
            assertEq(vm.parseJsonBytes32(json, string.concat(at, ".messageHash")), messageHash, at);
            assertEq(vm.parseJsonBytes(json, string.concat(at, ".message")), signed, at);
            assertEq(vm.parseJsonBytes(json, string.concat(at, ".context")), "SIETCH", at);
            bytes memory key = vm.parseJsonBytes(json, string.concat(at, ".publicKey"));
            assertEq(key, bytes.concat(keyOf(json, seat)), at);
            bytes memory signature = vm.parseJsonBytes(json, string.concat(at, ".signature"));
            assertEq(signature.length, SIGNATURE_LENGTH, at);
            assertTrue(verifier.verify(key, signed, signature), at);
        }
        assertFalse(vm.keyExistsJson(json, entryPath(ENTRIES)));
        for (uint256 seat = 1; seat < SIGNED_SEATS; ++seat) {
            for (uint256 other = 0; other < seat; ++other) {
                assertTrue(keyOf(json, seat) != keyOf(json, other));
            }
        }
    }

    // One part of 14 seats, or two of 7

    function test_nothing_is_stored_for_a_message_hash_that_no_part_named() public view {
        assertNothingStored(FIRST_HASH);
    }

    function test_14_seats_at_once_complete_the_approval() public {
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_13, signaturesOf(SEATS_0_TO_13));

        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, SEATS_0_TO_13);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    function test_two_parts_of_7_different_seats_complete_the_approval() public {
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signaturesOf(SEATS_0_TO_6));

        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, SEATS_0_TO_6);
        assertFalse(harness.isComplete(FIRST_HASH));

        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, signaturesOf(SEATS_7_TO_13));

        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, SEATS_0_TO_13);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    // A seat that already counts

    function test_a_second_part_that_shares_one_seat_with_the_first_is_refused() public {
        landSeats0To6();
        // Seats 6 to 12. Only seat 6 counts already.
        bytes4 second = 0x00001fc0;
        bytes memory signatures = signaturesOf(second);

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.SeatAlreadyCounted.selector, bytes4(0x00000040))
        );
        harness.approveBackup(FIRST_HASH, second, signatures);

        assertSeats0To6AreAllThatCount();
    }

    function test_the_same_part_sent_twice_is_refused_the_second_time() public {
        landSeats0To6();
        bytes memory signatures = signaturesOf(SEATS_0_TO_6);

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.SeatAlreadyCounted.selector, SEATS_0_TO_6)
        );
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signatures);

        assertSeats0To6AreAllThatCount();
    }

    // 14 of the 20 seats count, so no 7 seats are left that do not.
    function test_a_complete_approval_takes_no_further_part() public {
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_13, signaturesOf(SEATS_0_TO_13));
        // Seat 0 and seat 13, each with the six seats that do not count.
        bytes4 freeSeatsAndSeat0 = 0x000fc001;
        bytes4 freeSeatsAndSeat13 = 0x000fe000;

        expectAlreadyCounted(SEATS_0_TO_6, SEATS_0_TO_6, signaturesOf(SEATS_0_TO_6));
        expectAlreadyCounted(SEATS_7_TO_13, SEATS_7_TO_13, signaturesOf(SEATS_7_TO_13));
        expectAlreadyCounted(SEATS_0_TO_13, SEATS_0_TO_13, signaturesOf(SEATS_0_TO_13));
        expectAlreadyCounted(freeSeatsAndSeat0, 0x00000001, new bytes(7 * SIGNATURE_LENGTH));
        expectAlreadyCounted(freeSeatsAndSeat13, 0x00002000, new bytes(7 * SIGNATURE_LENGTH));

        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, SEATS_0_TO_13);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    // Section 10 of the interface has this attack for `approveByValidators`.
    function test_attack_a_stranger_lands_7_signatures_mixed_from_two_waiting_parts() public {
        bytes memory firstHonest = signaturesOf(SEATS_0_TO_6);
        bytes memory secondHonest = signaturesOf(SEATS_7_TO_13);
        // Seats 0 to 3 of the first part and seats 7 to 9 of the second.
        bytes4 mixed = 0x0000038f;
        // Seats 4 to 6 and 10 to 13.
        bytes4 left = 0x00003c70;

        harness.approveBackup(FIRST_HASH, mixed, signaturesOf(mixed));

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.SeatAlreadyCounted.selector, bytes4(0x0000000f))
        );
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, firstHonest);
        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.SeatAlreadyCounted.selector, bytes4(0x00000380))
        );
        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, secondHonest);
        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, mixed);
        assertFalse(harness.isComplete(FIRST_HASH));

        harness.approveBackup(FIRST_HASH, left, signaturesOf(left));

        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, SEATS_0_TO_13);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    // A wrong signature

    function test_a_second_part_with_one_wrong_signature_is_refused() public {
        landSeats0To6();
        bytes memory good = signaturesOf(SEATS_7_TO_13);
        bytes memory wrong = bytes.concat(good);
        // One bit in the middle of the signature of seat 10, the fourth of the part.
        wrong[3 * SIGNATURE_LENGTH + SIGNATURE_LENGTH / 2] ^= 0x01;

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.SignatureRefused.selector, 10));
        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, wrong);

        assertSeats0To6AreAllThatCount();

        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, good);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    function test_two_signatures_in_swapped_order_are_refused() public {
        string memory json = vectors();
        bytes memory swapped;
        for (uint256 place = 0; place < 7; ++place) {
            // Seat 3 stands where seat 2 belongs, and seat 2 where seat 3 belongs.
            uint256 seat = place == 2 ? 3 : place == 3 ? 2 : place;
            swapped = bytes.concat(swapped, overFirstHash(json, seat));
        }

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.SignatureRefused.selector, 2));
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, swapped);

        assertNothingStored(FIRST_HASH);
    }

    // Label 0x0501 is a root and 0x0502 a Quick batch.
    function test_a_signature_with_the_label_of_a_quick_batch_is_refused() public {
        string memory json = vectors();
        bytes memory forQuickBatch =
            signatureAt(json, QUICK_BATCH_LABEL_PLACE, "first-hash-quick-batch-label-seat-7");
        assertTrue(
            verifier.verify(
                bytes.concat(keyOf(json, 7)), SignedBytes.encode(0x0502, FIRST_HASH), forQuickBatch
            )
        );
        bytes memory signatures = forQuickBatch;
        for (uint256 seat = 8; seat < 14; ++seat) {
            signatures = bytes.concat(signatures, overFirstHash(json, seat));
        }

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.SignatureRefused.selector, 7));
        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, signatures);

        assertNothingStored(FIRST_HASH);
    }

    function test_a_verifier_that_reverts_reverts_the_part() public {
        bytes memory signatures = signaturesOf(SEATS_0_TO_6);
        vm.mockCallRevert(address(2), bytes(""), bytes(""));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signatures);

        assertNothingStored(FIRST_HASH);

        vm.clearMockedCalls();
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signatures);
        assertSeats0To6AreAllThatCount();
    }

    // The number of seats

    function test_a_part_of_1_seat_is_refused() public {
        partOfTheLowestSeatsIsRefused(1, 0x00000001);
    }

    function test_a_part_of_6_seats_is_refused() public {
        partOfTheLowestSeatsIsRefused(6, 0x0000003f);
    }

    function test_a_part_of_8_seats_is_refused() public {
        partOfTheLowestSeatsIsRefused(8, 0x000000ff);
    }

    function test_a_part_of_13_seats_is_refused() public {
        partOfTheLowestSeatsIsRefused(13, 0x00001fff);
    }

    function test_a_part_of_no_seat_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(BackupApproval.WrongSeatCount.selector, 0));
        harness.approveBackup(FIRST_HASH, 0x00000000, "");

        assertNothingStored(FIRST_HASH);
    }

    function test_a_part_of_15_seats_is_refused() public {
        bytes memory signatures =
            bytes.concat(signaturesOf(SEATS_0_TO_13), new bytes(SIGNATURE_LENGTH));

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.WrongSeatCount.selector, 15));
        harness.approveBackup(FIRST_HASH, 0x00007fff, signatures);

        assertNothingStored(FIRST_HASH);
    }

    function test_a_part_of_all_20_seats_is_refused() public {
        bytes memory signatures =
            bytes.concat(signaturesOf(SEATS_0_TO_13), new bytes(6 * SIGNATURE_LENGTH));

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.WrongSeatCount.selector, 20));
        harness.approveBackup(FIRST_HASH, 0x000fffff, signatures);

        assertNothingStored(FIRST_HASH);
    }

    // The seat map

    // Seats 0 to 5 and bit 20 are 7 bits, and the block holds 7 signatures, so only the
    // bit itself can refuse.
    function test_a_map_with_bit_20_set_is_refused() public {
        bytes4 seats = 0x0010003f;
        bytes memory signatures = signaturesOf(SEATS_0_TO_6);

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.SeatAboveNineteen.selector, seats));
        harness.approveBackup(FIRST_HASH, seats, signatures);

        assertNothingStored(FIRST_HASH);
    }

    function test_a_map_with_any_one_of_the_bits_20_to_31_set_is_refused() public {
        bytes memory signatures = signaturesOf(SEATS_0_TO_6);
        uint256 tried;
        for (uint256 bit = 20; bit < 32; ++bit) {
            bytes4 seats = bytes4(uint32(0x3f | 1 << bit));

            vm.expectRevert(
                abi.encodeWithSelector(BackupApproval.SeatAboveNineteen.selector, seats)
            );
            harness.approveBackup(FIRST_HASH, seats, signatures);
            ++tried;
        }
        assertEq(tried, 12);
        assertNothingStored(FIRST_HASH);
    }

    function test_an_empty_seat_that_signs_is_refused() public {
        bytes memory signatures = signaturesOf(SEATS_0_TO_6);
        bytes32 key = keyOf(vectors(), 3);
        harness.setKey(3, bytes32(0));

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.EmptySeat.selector, 3));
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signatures);

        assertNothingStored(FIRST_HASH);

        // The same part counts once the seat holds its key again.
        harness.setKey(3, key);
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signatures);
        assertSeats0To6AreAllThatCount();
    }

    // The length of the signature block: 7 x 7,856 = 54,992 and 14 x 7,856 = 109,984.

    function test_a_signature_block_one_byte_short_is_refused() public {
        bytes memory whole = signaturesOf(SEATS_0_TO_6);
        bytes memory short = new bytes(whole.length - 1);
        for (uint256 place = 0; place < short.length; ++place) {
            short[place] = whole[place];
        }

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.WrongSignaturesLength.selector, 54991, 54992)
        );
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, short);

        assertNothingStored(FIRST_HASH);
    }

    function test_a_signature_block_one_byte_long_is_refused() public {
        bytes memory long = bytes.concat(signaturesOf(SEATS_0_TO_6), hex"00");

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.WrongSignaturesLength.selector, 54993, 54992)
        );
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, long);

        assertNothingStored(FIRST_HASH);
    }

    function test_14_seats_with_the_signatures_of_7_are_refused() public {
        bytes memory signatures = signaturesOf(SEATS_0_TO_6);

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.WrongSignaturesLength.selector, 54992, 109984)
        );
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_13, signatures);

        assertNothingStored(FIRST_HASH);
    }

    function test_7_seats_with_the_signatures_of_14_are_refused() public {
        bytes memory signatures = signaturesOf(SEATS_0_TO_13);

        vm.expectRevert(
            abi.encodeWithSelector(BackupApproval.WrongSignaturesLength.selector, 109984, 54992)
        );
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signatures);

        assertNothingStored(FIRST_HASH);
    }

    // Two message hashes

    function test_parts_for_two_message_hashes_are_never_added_together() public {
        landSeats0To6();
        bytes memory overSecond = signaturesOverSecondHashOfSeats7To13();

        harness.approveBackup(SECOND_HASH, SEATS_7_TO_13, overSecond);

        assertSeats0To6AreAllThatCount();
        assertStored(SECOND_HASH, RESTART_NUMBER, SET_HASH, SEATS_7_TO_13);
        assertFalse(harness.isComplete(SECOND_HASH));

        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, signaturesOf(SEATS_7_TO_13));

        assertTrue(harness.isComplete(FIRST_HASH));
        assertStored(SECOND_HASH, RESTART_NUMBER, SET_HASH, SEATS_7_TO_13);
        assertFalse(harness.isComplete(SECOND_HASH));
    }

    function test_signatures_over_one_message_hash_are_refused_for_another() public {
        landSeats0To6();
        bytes memory overSecond = signaturesOverSecondHashOfSeats7To13();

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.SignatureRefused.selector, 7));
        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, overSecond);

        assertSeats0To6AreAllThatCount();
        assertNothingStored(SECOND_HASH);
    }

    // Another restart number or validator set. The library takes the message hash as it
    // is given, so the same signatures stand for the same seats before and after.

    function test_a_new_restart_number_after_the_first_part_starts_from_zero() public {
        landSeats0To6();

        harness.setRestartNumber(RESTART_NUMBER + 1);

        firstPartNoLongerCounts(RESTART_NUMBER + 1, SET_HASH);
    }

    function test_a_new_restart_number_after_completion_starts_from_zero() public {
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_13, signaturesOf(SEATS_0_TO_13));
        assertTrue(harness.isComplete(FIRST_HASH));

        harness.setRestartNumber(RESTART_NUMBER + 1);

        completeApprovalNoLongerCounts(RESTART_NUMBER + 1, SET_HASH);
    }

    function test_a_new_validator_set_after_the_first_part_starts_from_zero() public {
        landSeats0To6();

        harness.setSetHash(NEXT_SET_HASH);

        firstPartNoLongerCounts(RESTART_NUMBER, NEXT_SET_HASH);
    }

    function test_a_new_validator_set_after_completion_starts_from_zero() public {
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_13, signaturesOf(SEATS_0_TO_13));
        assertTrue(harness.isComplete(FIRST_HASH));

        harness.setSetHash(NEXT_SET_HASH);

        completeApprovalNoLongerCounts(RESTART_NUMBER, NEXT_SET_HASH);
    }

    /// Seats 0 to 6 counted before the change. The second part alone is then 7 seats and
    /// not 14, and seats 0 to 6 sign again to complete.
    function firstPartNoLongerCounts(uint64 restartNumber, bytes32 setHash) internal {
        assertFalse(harness.isComplete(FIRST_HASH));

        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, signaturesOf(SEATS_7_TO_13));

        assertStored(FIRST_HASH, restartNumber, setHash, SEATS_7_TO_13);
        assertFalse(harness.isComplete(FIRST_HASH));

        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signaturesOf(SEATS_0_TO_6));

        assertStored(FIRST_HASH, restartNumber, setHash, SEATS_0_TO_13);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    /// Seats 0 to 13 counted before the change. Seats 0 to 6 sign again and are 7 seats,
    /// and seats 7 to 13 sign again to complete.
    function completeApprovalNoLongerCounts(uint64 restartNumber, bytes32 setHash) internal {
        assertFalse(harness.isComplete(FIRST_HASH));

        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signaturesOf(SEATS_0_TO_6));

        assertStored(FIRST_HASH, restartNumber, setHash, SEATS_0_TO_6);
        assertFalse(harness.isComplete(FIRST_HASH));

        harness.approveBackup(FIRST_HASH, SEATS_7_TO_13, signaturesOf(SEATS_7_TO_13));

        assertStored(FIRST_HASH, restartNumber, setHash, SEATS_0_TO_13);
        assertTrue(harness.isComplete(FIRST_HASH));
    }

    function landSeats0To6() internal {
        harness.approveBackup(FIRST_HASH, SEATS_0_TO_6, signaturesOf(SEATS_0_TO_6));
        assertSeats0To6AreAllThatCount();
    }

    /// The lowest `count` seats with a good signature each, so only the number refuses.
    function partOfTheLowestSeatsIsRefused(uint256 count, bytes4 seats) internal {
        bytes memory signatures = signaturesOf(seats);
        assertEq(signatures.length, count * SIGNATURE_LENGTH);

        vm.expectRevert(abi.encodeWithSelector(BackupApproval.WrongSeatCount.selector, count));
        harness.approveBackup(FIRST_HASH, seats, signatures);

        assertNothingStored(FIRST_HASH);
    }

    function expectAlreadyCounted(bytes4 seats, bytes4 counted, bytes memory signatures) internal {
        vm.expectRevert(abi.encodeWithSelector(BackupApproval.SeatAlreadyCounted.selector, counted));
        harness.approveBackup(FIRST_HASH, seats, signatures);
    }

    function assertSeats0To6AreAllThatCount() internal view {
        assertStored(FIRST_HASH, RESTART_NUMBER, SET_HASH, SEATS_0_TO_6);
        assertFalse(harness.isComplete(FIRST_HASH));
    }

    function assertNothingStored(bytes32 messageHash) internal view {
        assertStored(messageHash, 0, bytes32(0), 0x00000000);
        assertFalse(harness.isComplete(messageHash));
    }

    function assertStored(bytes32 messageHash, uint64 restartNumber, bytes32 setHash, bytes4 seats)
        internal
        view
    {
        BackupApproval.Approval memory stored = harness.approval(messageHash);
        assertEq(stored.restartNumber, restartNumber);
        assertEq(stored.setHash, setHash);
        assertEq(bytes4(stored.seats), seats);
    }

    /// The signatures over the first hash of the seats in the map, lowest seat first.
    function signaturesOf(bytes4 seats) internal view returns (bytes memory signatures) {
        string memory json = vectors();
        for (uint256 seat = 0; seat < SIGNED_SEATS; ++seat) {
            if (uint32(seats) >> seat & 1 == 1) {
                signatures = bytes.concat(signatures, overFirstHash(json, seat));
            }
        }
    }

    function signaturesOverSecondHashOfSeats7To13()
        internal
        view
        returns (bytes memory signatures)
    {
        string memory json = vectors();
        for (uint256 seat = 7; seat < 14; ++seat) {
            signatures = bytes.concat(
                signatures,
                signatureAt(
                    json,
                    SECOND_HASH_PLACE + seat - 7,
                    string.concat("second-hash-seat-", vm.toString(seat))
                )
            );
        }
    }

    function overFirstHash(string memory json, uint256 seat) internal pure returns (bytes memory) {
        return signatureAt(json, seat, string.concat("first-hash-seat-", vm.toString(seat)));
    }

    function signatureAt(string memory json, uint256 place, string memory id)
        internal
        pure
        returns (bytes memory)
    {
        assertEq(vm.parseJsonString(json, string.concat(entryPath(place), ".id")), id);
        return vm.parseJsonBytes(json, string.concat(entryPath(place), ".signature"));
    }

    /// The key of a seat from 0 to 13: the one of its entry over the first hash.
    function keyOf(string memory json, uint256 seat) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(json, string.concat(entryPath(seat), ".publicKey"));
    }

    function entryPath(uint256 place) internal pure returns (string memory) {
        return string.concat(".signatures[", vm.toString(place), "]");
    }

    function vectors() internal view returns (string memory) {
        return vm.readFile("vectors/backup-approval.json");
    }
}
