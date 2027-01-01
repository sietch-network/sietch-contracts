// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {SlhDsaSha2128s} from "../src/lib/SlhDsaSha2128s.sol";
import {VoteSignatures} from "../src/lib/VoteSignatures.sol";

/// Gives the internal library a call of its own. The keys stand in storage, where a test
/// can change them, and the verifier is the one the harness was made with.
contract VoteSignaturesHarness {
    SlhDsaVerifier internal immutable VERIFIER;

    bytes32[7] internal ownerKeys;
    bytes32[5] internal watcherKeys;

    constructor(
        SlhDsaVerifier verifier,
        bytes32[7] memory ownerKeys_,
        bytes32[5] memory watcherKeys_
    ) {
        VERIFIER = verifier;
        ownerKeys = ownerKeys_;
        watcherKeys = watcherKeys_;
    }

    function check(
        bytes2 label,
        bytes32 messageHash,
        bytes1 owners,
        bytes1 watchers,
        bytes calldata signatures
    ) external view {
        VoteSignatures.check(
            VERIFIER, ownerKeys, watcherKeys, label, messageHash, owners, watchers, signatures
        );
    }

    function setOwnerKey(uint256 seat, bytes32 key) external {
        ownerKeys[seat] = key;
    }

    function setWatcherKey(uint256 seat, bytes32 key) external {
        watcherKeys[seat] = key;
    }
}

/// Stands in for the verifier and reverts whenever it is asked. A call that is refused
/// with another error was refused before the first signature.
contract RevertingVerifier {
    error Asked();

    function verify(bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        revert Asked();
    }
}

/// Stands in for the verifier: no to one key and yes to every other, whatever is signed.
contract RefusesOneKeyVerifier {
    bytes32 internal immutable REFUSED;

    constructor(bytes32 refused) {
        REFUSED = refused;
    }

    function verify(bytes calldata pk, bytes calldata, bytes calldata)
        external
        view
        returns (bool)
    {
        return bytes32(pk) != REFUSED;
    }
}

/// THE KEYS ARE TEST KEYS, AND THE LABEL IS NOT THAT OF A VOTE.
///
/// The signatures are those of vectors/backup-approval.json, which were made for the backup
/// approval of a root. vectors/SOURCES.md says how that file is made. They are over the
/// label of a root, 0x0501, and not over 0x0508, an owner and watcher action, or 0x0507, a
/// watcher's confirmation. The library takes the label as an argument and has no label of
/// its own, so these signatures test the same code and no new ones were made. The calls
/// that use the library pass 0x0507 or 0x0508 and test that themselves.
///
/// The 7 owners have the keys of the file's seats 0 to 6 and the 5 watchers those of its
/// seats 7 to 11. So owner 0 and watcher 0 have different keys, and the file's seats 12
/// and 13 hold no seat here. A map is written as its byte: seat 0 is `0x01`.
///
/// `harness` asks the verifier that is deployed. `unasked` has the same keys and a
/// verifier that reverts when it is asked.
contract VoteSignaturesTest is Test {
    // The two message hashes that the file's script signs.
    bytes32 internal constant FIRST_HASH =
        0xc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf;
    bytes32 internal constant SECOND_HASH =
        0xe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff;

    // The label that the file's signatures are over: a root, not a vote.
    bytes2 internal constant LABEL_OF_THE_FILE = 0x0501;
    bytes2 internal constant QUICK_BATCH_LABEL = 0x0502;

    // The file holds, in this order: seats 0 to 13 over the first hash, seats 7 to 13
    // over the second hash, and seat 7 over the first hash with the label of a Quick
    // batch. `signatureAt` compares the id that an entry has there.
    uint256 internal constant WATCHER_0_PLACE = 7;
    uint256 internal constant NO_SEAT_PLACE = 12;
    uint256 internal constant SECOND_HASH_PLACE = 14;
    uint256 internal constant QUICK_BATCH_LABEL_PLACE = 21;

    uint256 internal constant OWNER_SEATS = 7;
    uint256 internal constant WATCHER_SEATS = 5;
    uint256 internal constant SIGNATURE_LENGTH = 7856;

    bytes1 internal constant NOBODY = 0x00;
    bytes1 internal constant SEAT_0 = 0x01;
    bytes1 internal constant ALL_OWNERS = 0x7f;
    bytes1 internal constant ALL_WATCHERS = 0x1f;

    SlhDsaVerifier internal verifier;
    VoteSignaturesHarness internal harness;
    VoteSignaturesHarness internal unasked;

    bytes32[7] internal ownerKeys;
    bytes32[5] internal watcherKeys;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        string memory json = vectors();
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            ownerKeys[seat] = keyAt(json, seat);
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            watcherKeys[seat] = keyAt(json, WATCHER_0_PLACE + seat);
        }
        harness = new VoteSignaturesHarness(verifier, ownerKeys, watcherKeys);
        unasked = harnessWith(address(new RevertingVerifier()));
    }

    function test_the_12_seats_have_12_different_keys_and_none_is_zero() public view {
        bytes32[12] memory keys;
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            keys[seat] = ownerKeys[seat];
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            keys[OWNER_SEATS + seat] = watcherKeys[seat];
        }
        for (uint256 place = 0; place < keys.length; ++place) {
            assertTrue(keys[place] != bytes32(0));
            for (uint256 other = 0; other < place; ++other) {
                assertTrue(keys[place] != keys[other]);
            }
        }
    }

    // Accepted

    // The call that the refusal tests start from and change in one thing.
    function test_owner_0_and_watcher_0_together_are_accepted() public view {
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, ofOwner0AndWatcher0());
    }

    function test_each_of_the_7_owner_seats_alone_is_accepted() public view {
        string memory json = vectors();
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            harness.check(LABEL_OF_THE_FILE, FIRST_HASH, mapOf(seat), NOBODY, ofOwner(json, seat));
        }
    }

    function test_each_of_the_5_watcher_seats_alone_is_accepted() public view {
        string memory json = vectors();
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, mapOf(seat), ofWatcher(json, seat));
        }
    }

    // Owners 1, 3 and 6, then watchers 0 and 4: owners first, each lowest seat first.
    function test_several_owners_and_watchers_together_are_accepted() public view {
        string memory json = vectors();
        bytes memory signatures = bytes.concat(
            ofOwner(json, 1),
            ofOwner(json, 3),
            ofOwner(json, 6),
            ofWatcher(json, 0),
            ofWatcher(json, 4)
        );

        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, 0x4a, 0x11, signatures);
    }

    function test_all_12_seats_at_once_are_accepted() public view {
        harness.check(
            LABEL_OF_THE_FILE,
            FIRST_HASH,
            ALL_OWNERS,
            ALL_WATCHERS,
            signaturesOf(ALL_OWNERS, ALL_WATCHERS)
        );
    }

    // Owner 0 and watcher 0 have the same seat number and two different keys.
    function test_a_seat_is_checked_with_the_key_of_its_own_list() public {
        string memory json = vectors();
        bytes memory ofOwner0 = ofOwner(json, 0);
        bytes memory ofWatcher0 = ofWatcher(json, 0);
        assertTrue(ownerKeys[0] != watcherKeys[0]);

        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, NOBODY, ofOwner0);
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, SEAT_0, ofWatcher0);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, NOBODY, ofWatcher0);
        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, SEAT_0, ofOwner0);
    }

    // The maps. Owners have the seats 0 to 6 and watchers the seats 0 to 4.

    function test_bit_7_of_the_owners_map_is_refused() public {
        bytes1 owners = SEAT_0 | 0x80;
        bytes memory reason =
            abi.encodeWithSelector(VoteSignatures.OwnerSeatAboveSix.selector, owners);

        expectRefusedUnasked(owners, SEAT_0, ofOwner0AndWatcher0(), reason);
        // With a signature for each of the three bits, only the bit itself can refuse.
        expectRefusedUnasked(owners, SEAT_0, oneSignatureMore(), reason);
    }

    function test_bit_5_of_the_watchers_map_is_refused() public {
        watchersMapWithOneBitMoreIsRefused(5);
    }

    function test_bit_6_of_the_watchers_map_is_refused() public {
        watchersMapWithOneBitMoreIsRefused(6);
    }

    function test_bit_7_of_the_watchers_map_is_refused() public {
        watchersMapWithOneBitMoreIsRefused(7);
    }

    function test_no_seat_in_either_map_is_refused() public {
        bytes memory reason = abi.encodeWithSelector(VoteSignatures.NoSeat.selector);

        expectRefusedUnasked(NOBODY, NOBODY, ofOwner0AndWatcher0(), reason);
        // No seat and no signature: the length fits, so only this rule can refuse.
        expectRefusedUnasked(NOBODY, NOBODY, "", reason);
    }

    // The length of the signature block: 2 x 7,856 = 15,712 for owner 0 and watcher 0.

    function test_a_signature_block_one_byte_short_is_refused() public {
        bytes memory whole = ofOwner0AndWatcher0();
        bytes memory short = new bytes(whole.length - 1);
        for (uint256 place = 0; place < short.length; ++place) {
            short[place] = whole[place];
        }

        expectRefusedUnasked(SEAT_0, SEAT_0, short, wrongLength(15711, 15712));
    }

    function test_a_signature_block_one_byte_long_is_refused() public {
        bytes memory long = bytes.concat(ofOwner0AndWatcher0(), hex"00");

        expectRefusedUnasked(SEAT_0, SEAT_0, long, wrongLength(15713, 15712));
    }

    function test_a_signature_block_one_signature_short_is_refused() public {
        bytes memory short = ofOwner(vectors(), 0);

        expectRefusedUnasked(SEAT_0, SEAT_0, short, wrongLength(7856, 15712));
    }

    // The third signature is a good one of watcher 1, who is not in the map.
    function test_a_signature_block_one_signature_long_is_refused() public {
        expectRefusedUnasked(SEAT_0, SEAT_0, oneSignatureMore(), wrongLength(23568, 15712));
    }

    // A seat without a key

    function test_an_empty_owner_seat_that_signs_is_refused() public {
        harness.setOwnerKey(0, bytes32(0));
        unasked.setOwnerKey(0, bytes32(0));

        expectRefusedUnasked(
            SEAT_0,
            SEAT_0,
            ofOwner0AndWatcher0(),
            abi.encodeWithSelector(VoteSignatures.EmptyOwnerSeat.selector, 0)
        );
    }

    // Owner 0 stands before watcher 0 in the block and has its key. With `unasked`, a
    // check that asked about owner 0 before it looked at watcher 0's key would revert
    // with the stand-in's error.
    function test_an_empty_watcher_seat_that_signs_is_refused() public {
        harness.setWatcherKey(0, bytes32(0));
        unasked.setWatcherKey(0, bytes32(0));

        expectRefusedUnasked(
            SEAT_0,
            SEAT_0,
            ofOwner0AndWatcher0(),
            abi.encodeWithSelector(VoteSignatures.EmptyWatcherSeat.selector, 0)
        );
    }

    // The same among the owners and among the watchers: the highest seat is the empty one.
    function test_an_empty_seat_is_refused_before_a_lower_seat_of_its_list_is_asked_about() public {
        harness.check(
            LABEL_OF_THE_FILE, FIRST_HASH, ALL_OWNERS, NOBODY, signaturesOf(ALL_OWNERS, NOBODY)
        );
        harness.check(
            LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, ALL_WATCHERS, signaturesOf(NOBODY, ALL_WATCHERS)
        );
        harness.setOwnerKey(6, bytes32(0));
        unasked.setOwnerKey(6, bytes32(0));
        harness.setWatcherKey(4, bytes32(0));
        unasked.setWatcherKey(4, bytes32(0));

        expectRefusedUnasked(
            ALL_OWNERS,
            NOBODY,
            signaturesOf(ALL_OWNERS, NOBODY),
            abi.encodeWithSelector(VoteSignatures.EmptyOwnerSeat.selector, 6)
        );
        expectRefusedUnasked(
            NOBODY,
            ALL_WATCHERS,
            signaturesOf(NOBODY, ALL_WATCHERS),
            abi.encodeWithSelector(VoteSignatures.EmptyWatcherSeat.selector, 4)
        );
    }

    function test_an_empty_seat_that_does_not_sign_refuses_nothing() public {
        for (uint256 seat = 1; seat < OWNER_SEATS; ++seat) {
            harness.setOwnerKey(seat, bytes32(0));
        }
        for (uint256 seat = 1; seat < WATCHER_SEATS; ++seat) {
            harness.setWatcherKey(seat, bytes32(0));
        }

        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, ofOwner0AndWatcher0());
    }

    // One signature that is not valid

    function test_a_changed_signature_of_an_owner_is_refused() public {
        bytes memory signatures = ofOwner0AndWatcher0();
        // One bit in the middle of the signature of owner 0.
        signatures[SIGNATURE_LENGTH / 2] ^= 0x01;

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, signatures);
    }

    function test_a_changed_signature_of_a_watcher_is_refused() public {
        bytes memory signatures = ofOwner0AndWatcher0();
        // One bit in the middle of the signature of watcher 0.
        signatures[SIGNATURE_LENGTH + SIGNATURE_LENGTH / 2] ^= 0x01;

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, signatures);
    }

    // Owners 0 to 3 are 4 good signatures, which is enough for many votes. The fifth
    // signature, of owner 4, is the wrong one, and without it the call is accepted.
    function test_one_wrong_signature_is_refused_also_if_the_others_would_be_enough() public {
        bytes memory four = signaturesOf(0x0f, NOBODY);
        bytes memory five = signaturesOf(0x1f, NOBODY);
        five[4 * SIGNATURE_LENGTH + SIGNATURE_LENGTH / 2] ^= 0x01;

        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, 0x0f, NOBODY, four);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 4));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, 0x1f, NOBODY, five);
    }

    // The order of the block

    function test_two_owners_in_swapped_order_are_refused() public {
        string memory json = vectors();
        // Owners 1 and 2.
        bytes1 owners = 0x06;

        harness.check(
            LABEL_OF_THE_FILE,
            FIRST_HASH,
            owners,
            NOBODY,
            bytes.concat(ofOwner(json, 1), ofOwner(json, 2))
        );

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 1));
        harness.check(
            LABEL_OF_THE_FILE,
            FIRST_HASH,
            owners,
            NOBODY,
            bytes.concat(ofOwner(json, 2), ofOwner(json, 1))
        );
    }

    function test_two_watchers_in_swapped_order_are_refused() public {
        string memory json = vectors();
        // Watchers 2 and 3.
        bytes1 watchers = 0x0c;

        harness.check(
            LABEL_OF_THE_FILE,
            FIRST_HASH,
            NOBODY,
            watchers,
            bytes.concat(ofWatcher(json, 2), ofWatcher(json, 3))
        );

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 2));
        harness.check(
            LABEL_OF_THE_FILE,
            FIRST_HASH,
            NOBODY,
            watchers,
            bytes.concat(ofWatcher(json, 3), ofWatcher(json, 2))
        );
    }

    function test_watchers_before_owners_are_refused() public {
        string memory json = vectors();
        bytes memory watcherFirst = bytes.concat(ofWatcher(json, 0), ofOwner(json, 0));

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, watcherFirst);
    }

    // The 5 good signatures of owners 0 to 4, accepted under the owners' map.
    function test_signatures_of_owners_shown_under_the_watchers_map_are_refused() public {
        bytes memory ofOwners = signaturesOf(ALL_WATCHERS, NOBODY);

        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, ALL_WATCHERS, NOBODY, ofOwners);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, ALL_WATCHERS, ofOwners);
    }

    function test_a_signature_of_a_key_without_a_seat_is_refused() public {
        string memory json = vectors();
        bytes memory stranger = signatureAt(json, NO_SEAT_PLACE, "first-hash-seat-12");
        assertTrue(
            verifier.verify(
                bytes.concat(keyAt(json, NO_SEAT_PLACE)),
                abi.encodePacked("SIETCH", LABEL_OF_THE_FILE, FIRST_HASH),
                stranger
            )
        );

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, NOBODY, stranger);
        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, SEAT_0, stranger);
    }

    // Another message hash, another label

    // The file's seat 7 is watcher 0.
    function test_a_signature_over_another_message_hash_is_refused() public {
        bytes memory overSecond = signatureAt(vectors(), SECOND_HASH_PLACE, "second-hash-seat-7");

        harness.check(LABEL_OF_THE_FILE, SECOND_HASH, NOBODY, SEAT_0, overSecond);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, SEAT_0, overSecond);
    }

    function test_a_signature_over_another_label_is_refused() public {
        string memory json = vectors();
        bytes memory overQuickBatchLabel =
            signatureAt(json, QUICK_BATCH_LABEL_PLACE, "first-hash-quick-batch-label-seat-7");
        bytes memory overLabelOfTheFile = ofWatcher(json, 0);

        harness.check(QUICK_BATCH_LABEL, FIRST_HASH, NOBODY, SEAT_0, overQuickBatchLabel);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, NOBODY, SEAT_0, overQuickBatchLabel);
        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 0));
        harness.check(QUICK_BATCH_LABEL, FIRST_HASH, NOBODY, SEAT_0, overLabelOfTheFile);
    }

    // A verifier that says no for one seat. The stand-ins look at the key alone, so the
    // block is 12 signatures of zero bytes.

    function test_a_verifier_that_says_yes_for_all_12_seats_accepts() public {
        VoteSignaturesHarness yes = harnessThatRefuses(keyAt(vectors(), NO_SEAT_PLACE));

        yes.check(LABEL_OF_THE_FILE, FIRST_HASH, ALL_OWNERS, ALL_WATCHERS, twelveEmptySignatures());
    }

    function test_a_verifier_that_says_no_only_for_the_first_seat_refuses() public {
        VoteSignaturesHarness noForOwner0 = harnessThatRefuses(ownerKeys[0]);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, 0));
        noForOwner0.check(
            LABEL_OF_THE_FILE, FIRST_HASH, ALL_OWNERS, ALL_WATCHERS, twelveEmptySignatures()
        );
    }

    function test_a_verifier_that_says_no_only_for_the_last_seat_refuses() public {
        VoteSignaturesHarness noForWatcher4 = harnessThatRefuses(watcherKeys[4]);

        vm.expectRevert(abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, 4));
        noForWatcher4.check(
            LABEL_OF_THE_FILE, FIRST_HASH, ALL_OWNERS, ALL_WATCHERS, twelveEmptySignatures()
        );
    }

    function test_a_verifier_that_says_no_for_any_one_of_the_12_seats_refuses() public {
        bytes memory signatures = twelveEmptySignatures();
        uint256 tried;
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            VoteSignaturesHarness noForOne = harnessThatRefuses(ownerKeys[seat]);

            vm.expectRevert(
                abi.encodeWithSelector(VoteSignatures.OwnerSignatureRefused.selector, seat)
            );
            noForOne.check(LABEL_OF_THE_FILE, FIRST_HASH, ALL_OWNERS, ALL_WATCHERS, signatures);
            ++tried;
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            VoteSignaturesHarness noForOne = harnessThatRefuses(watcherKeys[seat]);

            vm.expectRevert(
                abi.encodeWithSelector(VoteSignatures.WatcherSignatureRefused.selector, seat)
            );
            noForOne.check(LABEL_OF_THE_FILE, FIRST_HASH, ALL_OWNERS, ALL_WATCHERS, signatures);
            ++tried;
        }
        assertEq(tried, 12);
    }

    // A verifier that reverts. Its error comes through: it is neither the answer no,
    // which has an error of the library, nor the answer yes.

    function test_a_verifier_that_reverts_reverts_the_call() public {
        vm.expectRevert(RevertingVerifier.Asked.selector);
        unasked.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, ofOwner0AndWatcher0());
    }

    function test_the_deployed_verifier_without_its_hash_reverts_the_call() public {
        bytes memory signatures = ofOwner0AndWatcher0();
        vm.mockCallRevert(address(2), bytes(""), bytes(""));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, signatures);

        vm.clearMockedCalls();
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, SEAT_0, SEAT_0, signatures);
    }

    /// Refused with `reason` where the deployed verifier is asked, and with the same
    /// reason where the verifier reverts when it is asked: so it was not asked.
    function expectRefusedUnasked(
        bytes1 owners,
        bytes1 watchers,
        bytes memory signatures,
        bytes memory reason
    ) internal {
        vm.expectRevert(reason);
        harness.check(LABEL_OF_THE_FILE, FIRST_HASH, owners, watchers, signatures);
        vm.expectRevert(reason);
        unasked.check(LABEL_OF_THE_FILE, FIRST_HASH, owners, watchers, signatures);
    }

    function watchersMapWithOneBitMoreIsRefused(uint256 bit) internal {
        bytes1 watchers = SEAT_0 | mapOf(bit);
        bytes memory reason =
            abi.encodeWithSelector(VoteSignatures.WatcherSeatAboveFour.selector, watchers);

        expectRefusedUnasked(SEAT_0, watchers, ofOwner0AndWatcher0(), reason);
        // With a signature for each of the three bits, only the bit itself can refuse.
        expectRefusedUnasked(SEAT_0, watchers, oneSignatureMore(), reason);
    }

    function wrongLength(uint256 length, uint256 expected) internal pure returns (bytes memory) {
        return
            abi.encodeWithSelector(VoteSignatures.WrongSignaturesLength.selector, length, expected);
    }

    function harnessWith(address standIn) internal returns (VoteSignaturesHarness) {
        return new VoteSignaturesHarness(SlhDsaVerifier(standIn), ownerKeys, watcherKeys);
    }

    function harnessThatRefuses(bytes32 key) internal returns (VoteSignaturesHarness) {
        return harnessWith(address(new RefusesOneKeyVerifier(key)));
    }

    function twelveEmptySignatures() internal pure returns (bytes memory) {
        return new bytes(12 * SIGNATURE_LENGTH);
    }

    function mapOf(uint256 seat) internal pure returns (bytes1) {
        return bytes1(uint8(1 << seat));
    }

    function ofOwner0AndWatcher0() internal view returns (bytes memory) {
        string memory json = vectors();
        return bytes.concat(ofOwner(json, 0), ofWatcher(json, 0));
    }

    /// The good signatures of owner 0, watcher 0 and watcher 1.
    function oneSignatureMore() internal view returns (bytes memory) {
        return bytes.concat(ofOwner0AndWatcher0(), ofWatcher(vectors(), 1));
    }

    /// The signatures over the first hash of the seats in the two maps: owners first,
    /// then watchers, each lowest seat first.
    function signaturesOf(bytes1 owners, bytes1 watchers)
        internal
        view
        returns (bytes memory signatures)
    {
        string memory json = vectors();
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            if (uint8(owners) >> seat & 1 == 1) {
                signatures = bytes.concat(signatures, ofOwner(json, seat));
            }
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            if (uint8(watchers) >> seat & 1 == 1) {
                signatures = bytes.concat(signatures, ofWatcher(json, seat));
            }
        }
    }

    /// The signature of an owner's seat over the first hash.
    function ofOwner(string memory json, uint256 seat) internal pure returns (bytes memory) {
        return signatureAt(json, seat, string.concat("first-hash-seat-", vm.toString(seat)));
    }

    /// The signature of a watcher's seat over the first hash.
    function ofWatcher(string memory json, uint256 seat) internal pure returns (bytes memory) {
        uint256 place = WATCHER_0_PLACE + seat;
        return signatureAt(json, place, string.concat("first-hash-seat-", vm.toString(place)));
    }

    function signatureAt(string memory json, uint256 place, string memory id)
        internal
        pure
        returns (bytes memory)
    {
        assertEq(vm.parseJsonString(json, string.concat(entryPath(place), ".id")), id);
        return vm.parseJsonBytes(json, string.concat(entryPath(place), ".signature"));
    }

    /// The key of one of the file's seats 0 to 13: that of its entry over the first hash.
    function keyAt(string memory json, uint256 place) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(json, string.concat(entryPath(place), ".publicKey"));
    }

    function entryPath(uint256 place) internal pure returns (string memory) {
        return string.concat(".signatures[", vm.toString(place), "]");
    }

    function vectors() internal view returns (string memory) {
        return vm.readFile("vectors/backup-approval.json");
    }
}
