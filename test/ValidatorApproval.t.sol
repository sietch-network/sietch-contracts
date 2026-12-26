// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {ValidatorApproval} from "../src/lib/ValidatorApproval.sol";
import {AccessProbe} from "./BackupApprovalGas.t.sol";
import {ValidatorApprovals} from "./utils/ValidatorApprovals.sol";

/// What a call brings or the calling contract holds, apart from the verifier and the
/// number of seats needed.
struct Given {
    bytes pairs;
    bytes2 label;
    bytes32 messageHash;
    bytes4 seats;
    bytes signatures;
}

/// Gives the internal library a call of its own, so that a test can expect its revert.
/// It stands for the calling contract, so a test gives it the label and the number of
/// seats that such a contract fixes.
contract ValidatorApprovalHarness {
    function check(ILeanSphincs verifier, uint256 seatsNeeded, Given calldata given) external view {
        ValidatorApproval.check(
            verifier,
            given.pairs,
            given.label,
            seatsNeeded,
            given.messageHash,
            given.seats,
            given.signatures
        );
    }

    /// @return used The gas of the library's check alone. The pairs are in memory and the
    ///         other values on the stack before it starts.
    function gasOfCheck(ILeanSphincs verifier, uint256 seatsNeeded, Given calldata given)
        external
        view
        returns (uint256 used)
    {
        bytes memory pairs = given.pairs;
        bytes2 label = given.label;
        bytes32 messageHash = given.messageHash;
        bytes4 seats = given.seats;
        bytes calldata signatures = given.signatures;
        used = gasleft();
        ValidatorApproval.check(verifier, pairs, label, seatsNeeded, messageHash, seats, signatures);
        used -= gasleft();
    }
}

/// Stands in for the verifier and answers yes to everything.
contract YesVerifier {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// Stands in for the verifier and reverts whenever it is asked.
contract AskedVerifier {
    error VerifierAsked();

    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        revert VerifierAsked();
    }
}

/// Stands in for the verifier and answers no for one key, and yes for every other.
contract NoForOneKeyVerifier {
    bytes32 internal immutable KEY_HASH;

    constructor(bytes memory key) {
        KEY_HASH = keccak256(key);
    }

    function verify(bytes calldata key, bytes calldata, bytes calldata)
        external
        view
        returns (bool)
    {
        return keccak256(key) != KEY_HASH;
    }
}

/// The approvals, keys and signatures are those of vectors/validator-approvals.json, and
/// the numbers those of ADR-101 section 9: a root has the label `0x0501` and exactly 14
/// seats, a Quick batch `0x0502` and 17, a signature has 6,772 bytes and a seat 72. The
/// verifier is the copied one, deployed from its init code, unless a test names a
/// stand-in.
///
/// The good root approval is signed by the seats 0, 1, 2, 4, 5, 7, 8, 9, 10, 12, 13, 15,
/// 16 and 17, and the good Quick batch by all of 0 to 17 but seat 3 (SIE-552). Seats 18
/// and 19 are empty.
contract ValidatorApprovalTest is ValidatorApprovals {
    bytes32 internal constant VERIFIER_CODE_HASH =
        0x7f4f01064748f915da5d2761162d0899c90e50e4071630be24cde7e2200375ba;

    bytes2 internal constant ROOT = 0x0501;
    bytes2 internal constant QUICK_BATCH = 0x0502;
    bytes2 internal constant VALIDATOR_CHANGE = 0x0504;

    uint256 internal constant PAIR_LENGTH = 72;
    uint256 internal constant KEY_LENGTH = 40;
    uint256 internal constant SIGNATURE_LENGTH = 6772;

    uint32 internal constant SEAT_17 = 1 << 17;

    ILeanSphincs internal verifier;
    ILeanSphincs internal yes;
    ILeanSphincs internal asked;
    ValidatorApprovalHarness internal harness;

    function setUp() public {
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        assertEq(deployed.codehash, VERIFIER_CODE_HASH);
        verifier = ILeanSphincs(deployed);
        yes = ILeanSphincs(address(new YesVerifier()));
        asked = ILeanSphincs(address(new AskedVerifier()));
        harness = new ValidatorApprovalHarness();
    }

    // ---- The two good approvals of the file

    function test_the_good_root_approval_is_accepted_with_14_seats() public view {
        Given memory root = goodApproval("root");
        assertEq(root.label, ROOT);
        assertEq(root.signatures.length, 14 * SIGNATURE_LENGTH);

        harness.check(verifier, 14, root);
    }

    function test_the_good_quick_batch_approval_is_accepted_with_17_seats() public view {
        Given memory quickBatch = goodApproval("quick-batch");
        assertEq(quickBatch.label, QUICK_BATCH);
        assertEq(quickBatch.signatures.length, 17 * SIGNATURE_LENGTH);

        harness.check(verifier, 17, quickBatch);
    }

    // ---- The eleven refused approvals of the file, each with the label and the number
    // ---- of seats of its kind

    function test_the_root_approval_with_13_seats_is_refused() public {
        Given memory refused = refusedApproval("root-13-seats", "seats");

        vm.expectRevert(wrongSeatCount(13));
        harness.check(verifier, 14, refused);
    }

    function test_the_root_approval_with_15_seats_is_refused() public {
        Given memory refused = refusedApproval("root-15-seats", "seats");

        vm.expectRevert(wrongSeatCount(15));
        harness.check(verifier, 14, refused);
    }

    function test_the_quick_batch_approval_with_16_seats_is_refused() public {
        Given memory refused = refusedApproval("quick-batch-16-seats", "seats");

        vm.expectRevert(wrongSeatCount(16));
        harness.check(verifier, 17, refused);
    }

    function test_the_quick_batch_approval_with_18_seats_is_refused() public {
        Given memory refused = refusedApproval("quick-batch-18-seats", "seats");

        vm.expectRevert(wrongSeatCount(18));
        harness.check(verifier, 17, refused);
    }

    // Seats 4 and 5 stand at places 3 and 4 of the block of a root.
    function test_the_root_approval_with_two_signatures_swapped_is_refused() public {
        Given memory refused = refusedApproval("root-swapped", "signature");
        Given memory good = goodApproval("root");
        assertEq(signatureAt(refused, 3), signatureAt(good, 4));
        assertEq(signatureAt(refused, 4), signatureAt(good, 3));

        vm.expectRevert(signatureRefused(4));
        harness.check(verifier, 14, refused);
    }

    // Seats 4 and 5 stand at places 3 and 4 of the block of a Quick batch as well.
    function test_the_quick_batch_approval_with_two_signatures_swapped_is_refused() public {
        Given memory refused = refusedApproval("quick-batch-swapped", "signature");
        Given memory good = goodApproval("quick-batch");
        assertEq(signatureAt(refused, 3), signatureAt(good, 4));
        assertEq(signatureAt(refused, 4), signatureAt(good, 3));

        vm.expectRevert(signatureRefused(4));
        harness.check(verifier, 17, refused);
    }

    function test_the_root_approval_with_bit_20_is_refused() public {
        Given memory refused = refusedApproval("root-bit-20", "seats");

        vm.expectRevert(seatAboveNineteen(refused.seats));
        harness.check(verifier, 14, refused);
    }

    function test_the_quick_batch_approval_with_bit_20_is_refused() public {
        Given memory refused = refusedApproval("quick-batch-bit-20", "seats");

        vm.expectRevert(seatAboveNineteen(refused.seats));
        harness.check(verifier, 17, refused);
    }

    function test_the_root_approval_with_the_empty_seat_18_is_refused() public {
        Given memory refused = refusedApproval("root-empty-seat", "seats");

        vm.expectRevert(emptySeat(18));
        harness.check(verifier, 14, refused);
    }

    function test_the_quick_batch_approval_with_the_empty_seat_18_is_refused() public {
        Given memory refused = refusedApproval("quick-batch-empty-seat", "seats");

        vm.expectRevert(emptySeat(18));
        harness.check(verifier, 17, refused);
    }

    // A validator change needs 14 seats too, so the label is the only fault, and no
    // signature of the block is one over it.
    function test_the_root_approval_under_label_0504_is_refused() public {
        Given memory refused = refusedApproval("root-label-0504", "signature");
        assertEq(refused.label, VALIDATOR_CHANGE);

        vm.expectRevert(signatureRefused(0));
        harness.check(verifier, 14, refused);
    }

    // ---- The number of seats

    function test_the_good_root_approval_is_refused_when_17_seats_are_needed() public {
        Given memory root = goodApproval("root");

        vm.expectRevert(wrongSeatCount(14));
        harness.check(verifier, 17, root);
    }

    function test_the_good_quick_batch_approval_is_refused_when_14_seats_are_needed() public {
        Given memory quickBatch = goodApproval("quick-batch");

        vm.expectRevert(wrongSeatCount(17));
        harness.check(verifier, 14, quickBatch);
    }

    function test_no_seat_and_an_empty_block_are_refused() public {
        Given memory root = goodApproval("root");
        root.seats = 0x00000000;
        root.signatures = "";

        vm.expectRevert(wrongSeatCount(0));
        harness.check(verifier, 14, root);
    }

    // ---- The length of the signature block: 14 x 6,772 = 94,808

    function test_a_block_one_byte_short_is_refused() public {
        Given memory root = goodApproval("root");
        root.signatures = this.cut(root.signatures, 0, 94807);

        vm.expectRevert(wrongSignaturesLength(94807, 94808));
        harness.check(verifier, 14, root);
    }

    function test_a_block_one_byte_long_is_refused() public {
        Given memory root = goodApproval("root");
        root.signatures = bytes.concat(root.signatures, hex"00");

        vm.expectRevert(wrongSignaturesLength(94809, 94808));
        harness.check(verifier, 14, root);
    }

    function test_a_block_one_whole_signature_short_is_refused() public {
        Given memory root = goodApproval("root");
        root.signatures = this.cut(root.signatures, 0, 13 * SIGNATURE_LENGTH);

        vm.expectRevert(wrongSignaturesLength(88036, 94808));
        harness.check(verifier, 14, root);
    }

    function test_a_block_one_whole_signature_long_is_refused() public {
        Given memory root = goodApproval("root");
        root.signatures = bytes.concat(root.signatures, signatureAt(root, 13));

        vm.expectRevert(wrongSignaturesLength(101580, 94808));
        harness.check(verifier, 14, root);
    }

    // ---- The seat map

    // As in the file's own case, the bit takes the place of seat 17: the map keeps 14
    // bits and the block 14 signatures, so only the bit itself can refuse.
    function test_each_of_the_bits_20_to_31_in_place_of_a_signing_seat_is_refused() public {
        Given memory root = goodApproval("root");
        uint32 good = uint32(root.seats);
        assertEq(good & SEAT_17, SEAT_17);
        uint256 tried;
        for (uint256 bit = 20; bit < 32; ++bit) {
            root.seats = bytes4((good ^ SEAT_17) | uint32(uint256(1) << bit));

            vm.expectRevert(seatAboveNineteen(root.seats));
            harness.check(verifier, 14, root);
            ++tried;
        }
        assertEq(tried, 12);
    }

    // ---- The pairs: 20 x 72 = 1,440

    function test_pairs_of_1439_bytes_are_refused() public {
        Given memory root = goodApproval("root");
        root.pairs = this.cut(root.pairs, 0, 1439);

        vm.expectRevert(abi.encodeWithSelector(ValidatorApproval.WrongPairsLength.selector, 1439));
        harness.check(verifier, 14, root);
    }

    function test_pairs_of_1441_bytes_are_refused() public {
        Given memory root = goodApproval("root");
        root.pairs = bytes.concat(root.pairs, hex"00");

        vm.expectRevert(abi.encodeWithSelector(ValidatorApproval.WrongPairsLength.selector, 1441));
        harness.check(verifier, 14, root);
    }

    // ---- The signatures. No place of the block is skipped.

    function test_one_changed_byte_in_the_signature_of_the_first_signing_seat_is_refused() public {
        oneChangedByteOfTheRootIsRefused(0, 0);
    }

    // Seat 8 stands at place 6 of the 14.
    function test_one_changed_byte_in_the_signature_of_a_middle_signing_seat_is_refused() public {
        oneChangedByteOfTheRootIsRefused(6, 8);
    }

    function test_one_changed_byte_in_the_signature_of_the_last_signing_seat_is_refused() public {
        oneChangedByteOfTheRootIsRefused(13, 17);
    }

    function test_one_changed_byte_at_each_of_the_17_places_of_the_quick_batch_is_refused() public {
        Given memory quickBatch = goodApproval("quick-batch");
        for (uint256 place; place < 17; ++place) {
            // Seat 3 does not sign, so the places from 3 on hold the seats from 4 on.
            uint256 seat = place < 3 ? place : place + 1;
            uint256 changed = place * SIGNATURE_LENGTH + SIGNATURE_LENGTH / 2;
            quickBatch.signatures[changed] ^= 0x01;

            vm.expectRevert(signatureRefused(seat));
            harness.check(verifier, 17, quickBatch);

            quickBatch.signatures[changed] ^= 0x01;
        }
        // Every byte is back, so the loop refused nothing but its one change.
        harness.check(verifier, 17, quickBatch);
    }

    function test_one_signature_used_for_two_seats_is_refused() public {
        Given memory root = goodApproval("root");
        // The signature of seat 0 stands at place 1 as well, where that of seat 1 belongs.
        root.signatures = bytes.concat(
            signatureAt(root, 0),
            signatureAt(root, 0),
            this.cut(root.signatures, 2 * SIGNATURE_LENGTH, 14 * SIGNATURE_LENGTH)
        );

        vm.expectRevert(signatureRefused(1));
        harness.check(verifier, 14, root);
    }

    function test_the_good_approval_over_another_message_hash_is_refused() public {
        Given memory root = goodApproval("root");
        root.messageHash ^= bytes32(uint256(1));

        vm.expectRevert(signatureRefused(0));
        harness.check(verifier, 14, root);
    }

    function test_the_key_of_one_signing_seat_replaced_by_that_of_another_is_refused() public {
        Given memory root = goodApproval("root");
        setKey(root.pairs, 5, keyOf(root.pairs, 4));

        vm.expectRevert(signatureRefused(5));
        harness.check(verifier, 14, root);
    }

    // ---- What the verifier answers

    function test_a_verifier_that_reverts_reverts_the_call() public {
        Given memory root = goodApproval("root");

        vm.expectRevert(AskedVerifier.VerifierAsked.selector);
        harness.check(asked, 14, root);
    }

    function test_a_verifier_that_answers_no_for_the_last_signing_seat_only_reverts_the_call()
        public
    {
        Given memory root = goodApproval("root");
        ILeanSphincs noForSeat17 = noFor(keyOf(root.pairs, 17));

        vm.expectRevert(signatureRefused(17));
        harness.check(noForSeat17, 14, root);
    }

    // The control of the test above: the same stand-in refuses nothing of the approval
    // when its one key is that of seat 3, which does not sign.
    function test_a_verifier_that_answers_no_for_a_seat_that_does_not_sign_refuses_nothing()
        public
    {
        Given memory root = goodApproval("root");
        ILeanSphincs noForSeat3 = noFor(keyOf(root.pairs, 3));

        harness.check(noForSeat3, 14, root);
    }

    function test_an_address_without_code_as_the_verifier_reverts_the_call() public {
        Given memory root = goodApproval("root");
        ILeanSphincs noCode = ILeanSphincs(makeAddr("no verifier"));

        vm.expectRevert();
        harness.check(noCode, 14, root);
    }

    // ---- Every check of the map and of a length comes before the first question to the
    // ---- verifier. The stand-in reverts with `VerifierAsked` when it is asked, as the
    // ---- test of a verifier that reverts shows, so each of these would end with that
    // ---- error instead of its own.

    function test_the_verifier_is_not_asked_about_pairs_of_a_wrong_length() public {
        Given memory root = goodApproval("root");
        root.pairs = bytes.concat(root.pairs, hex"00");

        vm.expectRevert(abi.encodeWithSelector(ValidatorApproval.WrongPairsLength.selector, 1441));
        harness.check(asked, 14, root);
    }

    function test_the_verifier_is_not_asked_about_a_map_with_bit_20() public {
        Given memory refused = refusedApproval("root-bit-20", "seats");

        vm.expectRevert(seatAboveNineteen(refused.seats));
        harness.check(asked, 14, refused);
    }

    function test_the_verifier_is_not_asked_about_a_wrong_number_of_seats() public {
        Given memory refused = refusedApproval("root-13-seats", "seats");

        vm.expectRevert(wrongSeatCount(13));
        harness.check(asked, 14, refused);
    }

    function test_the_verifier_is_not_asked_about_a_block_of_a_wrong_length() public {
        Given memory root = goodApproval("root");
        root.signatures = bytes.concat(root.signatures, hex"00");

        vm.expectRevert(wrongSignaturesLength(94809, 94808));
        harness.check(asked, 14, root);
    }

    // Seat 18 is the highest of the map, and 13 seats with a key sign below it.
    function test_the_verifier_is_not_asked_about_a_map_with_an_empty_seat() public {
        Given memory refused = refusedApproval("root-empty-seat", "seats");

        vm.expectRevert(emptySeat(18));
        harness.check(asked, 14, refused);
    }

    // ---- An empty seat is one whose leanSPHINCS key is 40 zero bytes. The stand-in says
    // ---- yes to every signature, so only that rule can refuse here.

    function test_a_signing_seat_with_a_lean_sphincs_key_of_40_zero_bytes_is_empty() public {
        Given memory root = goodApproval("root");
        // The SLH-DSA key of the seat stays as it is.
        setKey(root.pairs, 17, new bytes(KEY_LENGTH));

        vm.expectRevert(emptySeat(17));
        harness.check(yes, 14, root);
    }

    function test_a_key_with_one_byte_that_is_not_zero_in_its_first_32_is_not_an_empty_seat()
        public
        view
    {
        oneByteMakesAKey(0, 32);
    }

    function test_a_key_with_one_byte_that_is_not_zero_in_its_last_8_is_not_an_empty_seat()
        public
        view
    {
        oneByteMakesAKey(32, 40);
    }

    // ---- Gas. Run with -vv to read the numbers.

    // EIP-2929: the first access to an account costs 2,600 gas and a later one 100.
    function test_a_call_that_a_test_measures_finds_the_verifier_cold() public {
        AccessProbe probe = new AccessProbe();

        (uint256 first, uint256 second) = probe.touchAccountTwice(address(verifier));

        assertEq(first - second, 2600 - 100);
    }

    function test_the_gas_of_the_check_of_a_root_approval_with_14_signatures() public view {
        Given memory root = goodApproval("root");

        uint256 used = harness.gasOfCheck(verifier, 14, root);

        console.log("gas of the check of a root approval, 14 signatures", used);
    }

    function test_the_gas_of_the_check_of_a_quick_batch_approval_with_17_signatures() public view {
        Given memory quickBatch = goodApproval("quick-batch");

        uint256 used = harness.gasOfCheck(verifier, 17, quickBatch);

        console.log("gas of the check of a Quick batch approval, 17 signatures", used);
    }

    // ---- Helpers

    function oneChangedByteOfTheRootIsRefused(uint256 place, uint256 seat) internal {
        Given memory root = goodApproval("root");
        root.signatures[place * SIGNATURE_LENGTH + SIGNATURE_LENGTH / 2] ^= 0x01;

        vm.expectRevert(signatureRefused(seat));
        harness.check(verifier, 14, root);
    }

    /// Seat 17 signs with a key that is zero but for one byte, for each place of that
    /// byte from `from` up to `to`.
    function oneByteMakesAKey(uint256 from, uint256 to) internal view {
        Given memory root = goodApproval("root");
        uint256 tried;
        for (uint256 place = from; place < to; ++place) {
            bytes memory key = new bytes(KEY_LENGTH);
            key[place] = 0x01;
            setKey(root.pairs, 17, key);

            harness.check(yes, 14, root);
            ++tried;
        }
        assertEq(tried, to - from);
    }

    function goodApproval(string memory id) internal view returns (Given memory given) {
        string memory refused;
        (given, refused) = approvalOf(id);
        assertEq(refused, "", id);
    }

    /// @param reason Why the file refuses it: `seats` or `signature`.
    function refusedApproval(string memory id, string memory reason)
        internal
        view
        returns (Given memory given)
    {
        string memory refused;
        (given, refused) = approvalOf(id);
        assertEq(refused, reason, id);
    }

    /// One approval of the file as a call brings it: the 20 pairs of the sample set and
    /// the signatures as one block, in the order in which the approval lists them.
    function approvalOf(string memory id)
        internal
        view
        returns (Given memory given, string memory refused)
    {
        string memory json = file();
        Approval[] memory approvals = approvalsOf(json);
        Approval memory approval = approvals[approvalNumber(approvals, id)];
        Seat[] memory seats = seatsOf(json);
        Signature[] memory signatures = signaturesOf(json);

        assertEq(seats.length, 20);
        for (uint256 seat; seat < seats.length; ++seat) {
            assertEq(seats[seat].leanSphincsKey.length, KEY_LENGTH);
            given.pairs =
                bytes.concat(given.pairs, seats[seat].leanSphincsKey, seats[seat].slhDsaKey);
        }
        given.label = approval.label;
        given.messageHash = approval.messageHash;
        given.seats = bytes4(approval.seats);
        for (uint256 place; place < approval.signatures.length; ++place) {
            uint256 number = numberOf(signatures, approval.signatures[place]);
            assertEq(signatures[number].signature.length, SIGNATURE_LENGTH);
            given.signatures = bytes.concat(given.signatures, signatures[number].signature);
        }
        refused = approval.refused;
    }

    function signatureAt(Given memory given, uint256 place) internal view returns (bytes memory) {
        return this.cut(given.signatures, place * SIGNATURE_LENGTH, (place + 1) * SIGNATURE_LENGTH);
    }

    function keyOf(bytes memory pairs, uint256 seat) internal view returns (bytes memory) {
        return this.cut(pairs, seat * PAIR_LENGTH, seat * PAIR_LENGTH + KEY_LENGTH);
    }

    function setKey(bytes memory pairs, uint256 seat, bytes memory key) internal pure {
        assertEq(key.length, KEY_LENGTH);
        for (uint256 place; place < KEY_LENGTH; ++place) {
            pairs[seat * PAIR_LENGTH + place] = key[place];
        }
    }

    function noFor(bytes memory key) internal returns (ILeanSphincs) {
        return ILeanSphincs(address(new NoForOneKeyVerifier(key)));
    }

    /// The bytes from `start` up to `end`. A call of its own, to slice them as call data.
    function cut(bytes calldata data, uint256 start, uint256 end)
        external
        pure
        returns (bytes memory)
    {
        return data[start:end];
    }

    function wrongSeatCount(uint256 count) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ValidatorApproval.WrongSeatCount.selector, count);
    }

    function wrongSignaturesLength(uint256 length, uint256 expected)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(
            ValidatorApproval.WrongSignaturesLength.selector, length, expected
        );
    }

    function seatAboveNineteen(bytes4 seats) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ValidatorApproval.SeatAboveNineteen.selector, seats);
    }

    function emptySeat(uint256 seat) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ValidatorApproval.EmptySeat.selector, seat);
    }

    function signatureRefused(uint256 seat) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ValidatorApproval.SignatureRefused.selector, seat);
    }
}
