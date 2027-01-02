// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";

import {SietchRoot} from "../src/SietchRoot.sol";
import {IRootContract} from "../src/interfaces/IRootContract.sol";
import {NamedBlock} from "../src/lib/NamedBlock.sol";
import {RootLanding} from "../src/lib/RootLanding.sol";
import {RootFinishingScene} from "./SietchRootFinishing.t.sol";
import {NamedBlockHarness} from "./utils/NamedBlockHarness.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {VaultStandIn} from "./utils/VaultStandIn.sol";
import {YesVerifier} from "./ValidatorApproval.t.sol";

/// The roots of these tests, made void through the harness, with the replacement and the
/// repeat that land afterwards. A repeat is the parent's message with the fields that SIE-256
/// rule 13 leaves to it changed.
abstract contract RootVoidScene is RootFinishingScene {
    uint16 internal constant NORMAL = 1;
    uint16 internal constant REPLACEMENT = 2;
    uint16 internal constant REPEAT = 3;
    uint64 internal constant DAY = 86_400;

    // Where the fields start that a repeat has zero (ADR-101 section 3).
    uint256 internal constant AT_LINES_ROOT = 300;
    uint256 internal constant AT_LINES = 332;
    uint256 internal constant AT_ANSWERS_ROOT = 340;
    uint256 internal constant AT_DATA_HASH = 428;
    uint256 internal constant AT_DATA_LENGTH = 492;

    address internal verifier;

    function setUp() public {
        verifier = address(new YesVerifier());
        setUpWorld(verifier);
    }

    // ---- Landing after a void

    /// Like `childAt`, of this kind and with the current restart number.
    function rootOn(uint16 kind, bytes32 parent, uint64 height, uint256 time)
        internal
        returns (Landing memory call)
    {
        call = childAt(parent, height, time);
        call.message = changed(call.message, AT_KIND, abi.encodePacked(kind));
        call.message =
            changed(call.message, AT_RESTART_NUMBER, abi.encodePacked(root.restartNumber()));
    }

    function landOn(uint16 kind, bytes32 parent, uint64 height, uint256 time)
        internal
        returns (bytes memory message)
    {
        Landing memory call = rootOn(kind, parent, height, time);
        land(call);
        return call.message;
    }

    function asRepeat(bytes memory message) internal view returns (bytes memory copy) {
        copy = changed(message, AT_KIND, abi.encodePacked(REPEAT));
        copy = changed(copy, AT_RESTART_NUMBER, abi.encodePacked(root.restartNumber()));
        copy = changed(copy, AT_LINES_ROOT, abi.encode(bytes32(0)));
        copy = changed(copy, AT_LINES, abi.encodePacked(uint64(0)));
        copy = changed(copy, AT_ANSWERS_ROOT, abi.encode(bytes32(0)));
        copy = changed(copy, AT_DATA_HASH, abi.encode(bytes32(0)));
        copy = changed(copy, AT_BLOB_CHAIN, abi.encode(bytes32(0)));
        copy = changed(copy, AT_DATA_LENGTH, abi.encodePacked(uint64(0)));
    }

    /// Moves to `time` and builds the repeat of the root with `parentMessage`, sent with an
    /// uploader and an upload number under which nothing was posted.
    function repeatOf(bytes memory parentMessage, uint256 time)
        internal
        returns (Landing memory call)
    {
        bytes memory message = asRepeat(parentMessage);
        message = changed(message, AT_HEIGHT, abi.encodePacked(heightOf(parentMessage) + 1));
        message = changed(message, AT_PARENT, abi.encode(keccak256(parentMessage)));
        vm.warp(time);
        return unposted(message);
    }

    function unposted(bytes memory message) internal returns (Landing memory) {
        return Landing(message, makeAddr("never posted"), 99, seats1, signaturesOfRoot(1));
    }

    function landRepeatOf(bytes memory parentMessage, uint256 time)
        internal
        returns (bytes memory message)
    {
        Landing memory call = repeatOf(parentMessage, time);
        land(call);
        return call.message;
    }

    function heightOf(bytes memory message) internal pure returns (uint64) {
        return uint64(uintAt(message, AT_HEIGHT, 8));
    }

    function voidAt(bytes32 rootHash, uint256 time) internal {
        vm.warp(time);
        root.voidFrom(rootHash);
    }

    /// Lands a normal root on the root with `parentMessage` an hour from now and makes it void
    /// an hour later.
    function rejectAChildOf(bytes memory parentMessage) internal returns (uint64 rejectedAt) {
        uint256 start = vm.getBlockTimestamp();
        bytes memory child =
            landOn(NORMAL, keccak256(parentMessage), heightOf(parentMessage) + 1, start + HOUR);
        rejectedAt = uint64(start + 2 * HOUR);
        voidAt(keccak256(child), rejectedAt);
    }

    /// Root 1 waits, and a root on it was made void.
    function rejectAChildOfRoot1() internal returns (uint64 rejectedAt) {
        landFirst();
        return rejectAChildOf(message1);
    }
}

/// Making a root void (SIE-745, SIE-256 rules 11 to 13).
/// forge-config: default.isolate = true
contract SietchRootVoidTest is RootVoidScene {
    // ---- The step

    function test_the_named_root_and_all_later_ones_are_void_and_the_ones_below_stay() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start + HOUR);
        bytes32 third = landChild(second, 3, start + 2 * HOUR);

        voidAt(second, start + 3 * HOUR);

        assertEq(root.newestLandedRoot(), first);
        assertState(second, SietchRoot.State.Void, start + HOUR, 0, 0);
        assertState(third, SietchRoot.State.Void, start + 2 * HOUR, 0, 0);
        assertState(first, SietchRoot.State.Waits, start, start + SIX_DAYS, 0);
        vm.warp(start + 30 days);
        root.recordFinishedRoots();
        assertF(first, 1);
        assertEq(root.rootEntry(first).finishedAt, start + SIX_DAYS);
        assertEq(root.rootEntry(second).finishedAt, 0);
        assertEq(root.rootEntry(third).finishedAt, 0);
    }

    function test_at_deployment_both_numbers_are_1_and_nothing_is_open_or_released() public view {
        assertNumbers(1, 1, 0, false);
        assertFalse(root.quickOpen());
        assertFalse(root.repeatWaits());
    }

    function test_a_void_raises_both_numbers_and_the_stops_and_releases_the_quick_share() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        assertNumbers(1, 1, 0, false);
        vm.recordLogs();

        voidAt(hash, landedAt + HOUR);

        assertEq(vm.getRecordedLogs().length, 0);
        assertNumbers(2, 2, 1, true);
        assertTrue(IRootContract(address(root)).quickShareReleased());
        assertEq(root.rejectedAt(bytes32(0)), landedAt + HOUR);
    }

    function test_a_void_shuts_an_open_quick_and_raises_the_quick_number() public {
        (bytes32 hash,) = landFirst();
        root.openQuick();

        root.voidFrom(hash);

        assertFalse(root.quickOpen());
        assertEq(root.quickNumber(), 2);
    }

    function test_a_void_leaves_a_shut_quick_shut_and_raises_the_quick_number() public {
        (bytes32 hash,) = landFirst();

        root.voidFrom(hash);

        assertFalse(root.quickOpen());
        assertEq(root.quickNumber(), 2);
    }

    // ---- Only a waiting root

    function test_a_root_that_never_landed_is_not_made_void() public {
        landFirst();

        assertNotWaiting(keccak256("never landed"));
    }

    function test_a_void_root_is_not_made_void_again() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start);
        root.voidFrom(second);

        assertNotWaiting(second);
    }

    function test_a_root_that_stood_on_a_void_root_is_not_made_void() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start);
        bytes32 third = landChild(second, 3, start);
        root.voidFrom(second);

        assertNotWaiting(third);
    }

    function test_root_0_is_not_made_void() public {
        landFirst();

        assertNotWaiting(bytes32(0));
    }

    function test_a_root_that_is_recorded_as_finished_is_not_made_void() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);
        root.recordFinishedRoots();

        assertNotWaiting(hash);
    }

    function test_a_root_is_not_made_void_in_the_second_of_its_finishing_time() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);

        assertNotWaiting(hash);

        assertEq(root.rootEntry(hash).finishedAt, 0);
        assertF(bytes32(0), 0);
    }

    function test_a_root_is_made_void_one_second_before_its_finishing_time() public {
        (bytes32 hash, uint64 landedAt) = landFirst();

        voidAt(hash, landedAt + SIX_DAYS - 1);

        assertState(hash, SietchRoot.State.Void, landedAt, 0, 0);
    }

    function test_a_finished_parent_is_recorded_before_its_waiting_child_is_made_void() public {
        (bytes32 parent, uint64 start) = landFirst();
        bytes32 child = landChild(parent, 2, start + 24 * HOUR);
        vm.warp(start + SIX_DAYS);
        vm.recordLogs();

        root.voidFrom(child);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertFinishedEvent(logs[0], parent, 1);
        assertF(parent, 1);
        assertEq(root.newestLandedRoot(), parent);
        assertState(child, SietchRoot.State.Void, start + 24 * HOUR, 0, 0);
    }

    /// The replacement has the height of root 2, and root 3 stood above it.
    function test_a_root_on_a_void_root_is_refused_after_a_replacement_landed() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start);
        bytes32 third = landChild(second, 3, start);
        voidAt(second, start + HOUR);
        bytes32 replacement = keccak256(landOn(REPLACEMENT, first, 2, start + 2 * HOUR));

        assertNotWaiting(third);

        assertEq(root.newestLandedRoot(), replacement);
        assertState(
            replacement, SietchRoot.State.Waits, start + 2 * HOUR, start + 2 * HOUR + SIX_DAYS, 0
        );
    }

    function test_root_3_and_then_root_2_are_made_void() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start);
        bytes32 third = landChild(second, 3, start);

        root.voidFrom(third);
        root.voidFrom(second);

        assertNumbers(3, 3, 2, true);
        assertEq(root.newestLandedRoot(), first);
    }

    function test_the_views_answer_while_the_lock_is_on() public {
        (bytes32 hash,) = landFirst();
        root.voidFrom(hash);
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](5);
        calls[0] = to(abi.encodeCall(root.lockPayments, ()));
        calls[1] = to(abi.encodeCall(root.restartNumber, ()));
        calls[2] = to(abi.encodeCall(root.quickNumber, ()));
        calls[3] = to(abi.encodeCall(root.quickShareReleased, ()));
        calls[4] = to(abi.encodeCall(root.unlockPayments, ()));

        VaultStandIn.Result[] memory results = vault.run(calls);

        assertTrue(results[0].accepted);
        assertEq(results[1].answer, abi.encode(uint64(2)));
        assertEq(results[2].answer, abi.encode(uint64(2)));
        assertEq(results[3].answer, abi.encode(true));
    }

    // ---- The replacement

    function test_a_replacement_lands_86_399_seconds_after_the_rejection() public {
        uint64 rejectedAt = rejectAChildOfRoot1();

        assertLands(rootOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + DAY - 1));
    }

    function test_a_replacement_is_refused_86_400_seconds_after_the_rejection() public {
        uint64 rejectedAt = rejectAChildOfRoot1();

        assertRefused(
            rootOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + DAY),
            abi.encodeWithSelector(
                RootLanding.ReplacementTooLate.selector, rejectedAt + DAY, rejectedAt
            )
        );
    }

    function test_a_replacement_with_the_old_restart_number_is_refused() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        Landing memory call = rootOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + HOUR);
        call.message = changed(call.message, AT_RESTART_NUMBER, abi.encodePacked(uint64(1)));

        assertRefused(
            call,
            abi.encodeWithSelector(RootLanding.WrongRestartNumber.selector, uint64(1), uint64(2))
        );
    }

    function test_a_normal_root_on_the_parent_is_refused_2_hours_after_the_rejection() public {
        assertNoNormalRoot(2 * HOUR);
    }

    function test_a_normal_root_on_the_parent_is_refused_25_hours_after_the_rejection() public {
        assertNoNormalRoot(25 * HOUR);
    }

    function test_a_normal_root_lands_on_the_replacement() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes memory replacement = landOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + HOUR);

        assertLands(rootOn(NORMAL, keccak256(replacement), 3, rejectedAt + 2 * HOUR));
    }

    function test_a_replacement_without_posted_data_is_refused() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        Landing memory call = rootOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + HOUR);
        call.message = changed(call.message, AT_BLOB_CHAIN, abi.encode(bytes32(0)));
        call.uploadNumber = 99;

        assertRefused(call, abi.encodeWithSelector(SietchRoot.NoBlobChain.selector));
    }

    function test_a_replacement_with_a_wrong_hash_of_the_named_block_is_refused() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        Landing memory call = rootOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + HOUR);
        bytes32 kept = bytes32(uintAt(call.message, AT_BLOCK_HASH, 32));
        bytes32 wrong = keccak256("another block");
        call.message = changed(call.message, AT_BLOCK_HASH, abi.encode(wrong));

        assertRefused(
            call,
            abi.encodeWithSelector(
                NamedBlock.WrongBlockHash.selector, uint64(21_120_000), wrong, kept
            )
        );
    }

    /// The second replacement lands 43 hours after the first rejection.
    function test_a_void_replacement_gets_another_one_within_24_hours_of_the_newer_rejection()
        public
    {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes memory replacement =
            landOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + 10 * HOUR);
        uint64 newer = rejectedAt + 20 * HOUR;
        voidAt(keccak256(replacement), newer);

        assertEq(root.rejectedAt(keccak256(message1)), newer);
        assertLands(rootOn(REPLACEMENT, keccak256(message1), 2, newer + 23 * HOUR));
    }

    function test_the_first_of_16_waiting_roots_is_made_void_and_a_replacement_lands() public {
        (bytes32[] memory hashes, uint64[] memory times) = landSixteen(60);
        voidAt(hashes[0], times[15] + HOUR);

        assertLands(rootOn(REPLACEMENT, bytes32(0), 1, times[15] + 2 * HOUR));
    }

    function test_the_last_of_16_waiting_roots_is_made_void_and_a_replacement_lands() public {
        (bytes32[] memory hashes, uint64[] memory times) = landSixteen(60);
        voidAt(hashes[15], times[15] + HOUR);

        assertLands(rootOn(REPLACEMENT, hashes[14], 16, times[15] + 2 * HOUR));
    }

    function test_the_last_of_16_waiting_roots_is_made_void_and_a_repeat_lands() public {
        (bytes32[] memory hashes, uint64[] memory times) = landSixteen(60);
        bytes memory fifteenth = childAt(hashes[13], 15, times[14]).message;
        assertEq(keccak256(fifteenth), hashes[14]);
        voidAt(hashes[15], times[15] + HOUR);

        assertLands(repeatOf(fifteenth, times[15] + 26 * HOUR));
    }

    // ---- The repeat

    function test_a_repeat_is_refused_86_399_seconds_after_the_rejection() public {
        uint64 rejectedAt = rejectAChildOfRoot1();

        assertRefused(
            repeatOf(message1, rejectedAt + DAY - 1),
            abi.encodeWithSelector(
                RootLanding.RepeatTooEarly.selector, rejectedAt + DAY - 1, rejectedAt
            )
        );
    }

    function test_a_repeat_lands_86_400_seconds_after_the_rejection() public {
        uint64 rejectedAt = rejectAChildOfRoot1();

        assertLands(repeatOf(message1, rejectedAt + DAY));

        assertTrue(root.repeatWaits());
    }

    function test_a_repeat_lands_without_blobs_and_with_a_named_block_that_is_not_kept() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        uint64 number = uint64(uintAt(message1, AT_BLOCK_NUMBER, 8));
        bytes32 blockHash = bytes32(uintAt(message1, AT_BLOCK_HASH, 32));
        Landing memory call = repeatOf(message1, rejectedAt + DAY);
        vm.roll(number + 8192);
        NamedBlockHarness namedBlock = new NamedBlockHarness();
        vm.expectRevert(abi.encodeWithSelector(NamedBlock.NoHashKept.selector, number));
        namedBlock.check(number, blockHash);
        (bytes32 posted,) = root.blobUpload(call.uploader, call.uploadNumber);
        assertEq(posted, bytes32(0));

        assertLands(call);
    }

    function test_a_repeat_of_root_0_lands_long_after_the_deployment() public {
        assertLands(repeatOfRoot0(rejectAChildOfRoot0()));
    }

    function test_a_repeat_of_root_0_with_another_block_number_is_refused() public {
        Landing memory call = repeatOfRoot0(rejectAChildOfRoot0());
        uint64 number = uint64(uintAt(call.message, AT_BLOCK_NUMBER, 8));
        call.message = changed(call.message, AT_BLOCK_NUMBER, abi.encodePacked(number - 1));

        assertRefused(
            call,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockNumberDiffers.selector, number - 1, number
            )
        );
    }

    function test_a_repeat_of_root_0_with_another_block_hash_is_refused() public {
        Landing memory call = repeatOfRoot0(rejectAChildOfRoot0());
        bytes32 kept = bytes32(uintAt(call.message, AT_BLOCK_HASH, 32));
        bytes32 other = keccak256("another block");
        call.message = changed(call.message, AT_BLOCK_HASH, abi.encode(other));

        assertRefused(
            call, abi.encodeWithSelector(RootLanding.RepeatBlockHashDiffers.selector, other, kept)
        );
    }

    /// Root 1 covers deposit 2, and deposit 3 stays open.
    function test_a_repeat_lands_with_a_block_5_days_old_and_an_old_deposit_open() public {
        (, uint64 landedAt) = landFirst();
        rejectAChildOf(message1);

        assertLands(repeatOf(message1, landedAt + 5 days));
    }

    function test_a_repeat_with_a_false_time_of_the_named_block_lands() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        Landing memory call = repeatOf(message1, rejectedAt + DAY);
        call.message = changed(call.message, AT_BLOCK_TIME, abi.encodePacked(rejectedAt + 30 days));

        assertLands(call);
    }

    function test_a_repeat_with_a_lower_highest_deposit_is_refused() public {
        assertRepeatRefused(
            AT_COVERED,
            abi.encodePacked(uint64(1)),
            abi.encodeWithSelector(RootLanding.RepeatDepositsDiffer.selector, uint64(1), uint64(2))
        );
    }

    function test_a_repeat_with_a_higher_highest_deposit_is_refused() public {
        assertRepeatRefused(
            AT_COVERED,
            abi.encodePacked(uint64(3)),
            abi.encodeWithSelector(RootLanding.RepeatDepositsDiffer.selector, uint64(3), uint64(2))
        );
    }

    function test_a_repeat_with_another_count_of_normal_requests_is_refused() public {
        assertRepeatRefused(
            AT_NORMAL_ANSWERED,
            abi.encodePacked(uint64(1)),
            abi.encodeWithSelector(
                RootLanding.RepeatNormalRequestDiffers.selector, uint64(1), uint64(0)
            )
        );
    }

    function test_a_repeat_with_another_count_of_reopened_places_is_refused() public {
        assertRepeatRefused(
            AT_PLACE_ANSWERED,
            abi.encodePacked(uint64(1)),
            abi.encodeWithSelector(
                RootLanding.RepeatReopenedPlaceDiffers.selector, uint64(1), uint64(0)
            )
        );
    }

    function test_a_repeat_with_another_next_set_field_is_refused() public {
        bytes32 other = keccak256("a next set");
        assertRepeatRefused(
            AT_NEXT_SET,
            abi.encode(other),
            abi.encodeWithSelector(RootLanding.RepeatNextSetDiffers.selector, other, bytes32(0))
        );
    }

    function test_a_repeat_with_a_lines_root_is_refused() public {
        bytes32 value = keccak256("lines");
        assertRepeatRefused(
            AT_LINES_ROOT,
            abi.encode(value),
            abi.encodeWithSelector(RootLanding.RepeatLinesRootNotZero.selector, value)
        );
    }

    function test_a_repeat_with_a_number_of_lines_is_refused() public {
        assertRepeatRefused(
            AT_LINES,
            abi.encodePacked(uint64(1)),
            abi.encodeWithSelector(RootLanding.RepeatNumberOfLinesNotZero.selector, uint64(1))
        );
    }

    function test_a_repeat_with_an_answers_root_is_refused() public {
        bytes32 value = keccak256("answers");
        assertRepeatRefused(
            AT_ANSWERS_ROOT,
            abi.encode(value),
            abi.encodeWithSelector(RootLanding.RepeatAnswersRootNotZero.selector, value)
        );
    }

    function test_a_repeat_with_a_data_hash_is_refused() public {
        bytes32 value = keccak256("data");
        assertRepeatRefused(
            AT_DATA_HASH,
            abi.encode(value),
            abi.encodeWithSelector(RootLanding.RepeatDataHashNotZero.selector, value)
        );
    }

    function test_a_repeat_with_a_blob_chain_is_refused() public {
        bytes32 value = bytes32(uintAt(message1, AT_BLOB_CHAIN, 32));
        assertRepeatRefused(
            AT_BLOB_CHAIN,
            abi.encode(value),
            abi.encodeWithSelector(RootLanding.RepeatBlobChainNotZero.selector, value)
        );
    }

    function test_a_repeat_with_a_data_length_is_refused() public {
        assertRepeatRefused(
            AT_DATA_LENGTH,
            abi.encodePacked(uint64(1)),
            abi.encodeWithSelector(RootLanding.RepeatDataLengthNotZero.selector, uint64(1))
        );
    }

    function test_a_repeat_with_a_sietch_block_below_its_parent_is_refused() public {
        uint64 parents = uint64(uintAt(message1, AT_SIETCH_BLOCK, 8));
        assertRepeatRefused(
            AT_SIETCH_BLOCK,
            abi.encodePacked(parents - 1),
            abi.encodeWithSelector(
                RootLanding.SietchBlockBelowParent.selector, parents - 1, parents
            )
        );
    }

    function test_a_repeat_is_signed_by_the_active_set_also_if_its_parent_was_not() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes32 older = bytes32(uintAt(message1, AT_SIGNING_SET, 32));
        bytes32 active = keccak256("the set of today");
        root.setActiveSet(active, samplePairs);
        Landing memory call = repeatOf(message1, rejectedAt + DAY);

        assertRefused(
            call, abi.encodeWithSelector(RootLanding.WrongSigningSet.selector, older, active)
        );
        call.message = changed(call.message, AT_SIGNING_SET, abi.encode(active));
        assertLands(call);
    }

    function test_a_repeat_is_refused_17_days_after_f_landed() public {
        (, uint64 landedAt) = landFirst();
        rejectAChildOf(message1);
        uint64 due = landedAt + 17 days;

        assertRefused(
            repeatOf(message1, due),
            abi.encodeWithSelector(SietchRoot.ExitDue.selector, due, landedAt)
        );
    }

    function test_a_repeat_stores_its_message_with_the_answered_counts_of_its_parent() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes32 parent = keccak256(message1);
        bytes32 nextSet = keccak256("a next set");
        root.setAnswered(parent, 5, 7);
        root.setNextSet(parent, nextSet);
        Landing memory call = repeatOf(message1, rejectedAt + DAY);
        call.message = changed(call.message, AT_NORMAL_ANSWERED, abi.encodePacked(uint64(5)));
        call.message = changed(call.message, AT_PLACE_ANSWERED, abi.encodePacked(uint64(7)));
        call.message = changed(call.message, AT_NEXT_SET, abi.encode(nextSet));

        assertLands(call);

        bytes32 hash = keccak256(call.message);
        uint64 landedAt = rejectedAt + DAY;
        assertEq(
            abi.encode(root.rootEntry(hash)),
            abi.encode(SietchRoot.Root(2, landedAt, landedAt + SIX_DAYS, 0))
        );
        assertEq(
            abi.encode(root.ethereumBlockEntry(hash)),
            abi.encode(
                uint64(uintAt(message1, AT_BLOCK_NUMBER, 8)),
                bytes32(uintAt(message1, AT_BLOCK_HASH, 32))
            )
        );
        assertEq(
            abi.encode(root.landedRoot(hash)),
            abi.encode(
                SietchRoot.LandedRoot({
                    parentRootHash: parent,
                    ethereumBlockTime: uint64(uintAt(message1, AT_BLOCK_TIME, 8)),
                    lastSietchBlockNumber: uint64(uintAt(message1, AT_SIETCH_BLOCK, 8)),
                    highestDepositCovered: 2,
                    kind: REPEAT,
                    nextSetHash: nextSet
                })
            )
        );
        assertEq(abi.encode(root.answered(hash)), abi.encode(uint64(5), uint64(7)));
        assertEq(
            abi.encode(root.trees(hash)),
            abi.encode(
                SietchRoot.Trees({
                    noteTreeRoot: bytes32(uintAt(message1, AT_NOTE_TREE, 32)),
                    spendLabelTreeRoot: bytes32(uintAt(message1, AT_NOTE_TREE + 32, 32)),
                    disputedTreeRoot: bytes32(uintAt(message1, AT_NOTE_TREE + 64, 32)),
                    withdrawalLinesRoot: bytes32(0),
                    requestAnswersRoot: bytes32(0),
                    depositTreeRoot: bytes32(uintAt(message1, 396, 32)),
                    numberOfLines: 0
                })
            )
        );
    }

    // ---- A repeat after a repeat

    function test_no_second_repeat_while_the_first_one_waits() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes memory repeat = landRepeatOf(message1, rejectedAt + DAY);
        uint64 again = rejectAChildOf(repeat);

        assertNoSecondRepeat(repeat, again);
    }

    function test_no_second_repeat_after_only_the_first_one_has_finished() public {
        bytes memory repeat = landRepeatOfRecordedRoot1();
        vm.warp(vm.getBlockTimestamp() + SIX_DAYS);
        root.finishRoot(keccak256(repeat));
        uint64 again = rejectAChildOf(repeat);

        assertNoSecondRepeat(repeat, again);
    }

    function test_a_second_repeat_lands_after_a_normal_root_on_the_first_one_finished() public {
        bytes memory repeat = landRepeatOfRecordedRoot1();
        bytes memory child = landOn(NORMAL, keccak256(repeat), 3, vm.getBlockTimestamp() + HOUR);
        vm.warp(vm.getBlockTimestamp() + SIX_DAYS);
        root.finishRoot(keccak256(child));
        uint64 again = rejectAChildOf(child);

        assertLands(repeatOf(child, again + DAY));
    }

    function test_a_second_repeat_lands_after_a_replacement_on_the_first_one_finished() public {
        bytes memory repeat = landRepeatOfRecordedRoot1();
        uint64 rejectedAt = rejectAChildOf(repeat);
        bytes memory replacement = landOn(REPLACEMENT, keccak256(repeat), 3, rejectedAt + HOUR);
        vm.warp(rejectedAt + HOUR + SIX_DAYS);
        root.finishRoot(keccak256(replacement));
        uint64 again = rejectAChildOf(replacement);

        assertLands(repeatOf(replacement, again + DAY));
    }

    /// Root 8 landed before its repeat and finishes after it.
    function test_a_repeat_of_the_repeat_names_the_ethereum_block_of_root_8() public {
        (bytes32 parent, uint64 start) = landFirst();
        for (uint64 height = 2; height < 8; ++height) {
            parent = landChild(parent, height, start + height * 60);
        }
        uint64 landedAt = start + 8 * 60;
        Landing memory eighth = childAt(parent, 8, landedAt);
        land(eighth);
        uint64 rejectedAt = rejectAChildOf(eighth.message);
        bytes memory repeat = landRepeatOf(eighth.message, rejectedAt + DAY);
        vm.warp(landedAt + SIX_DAYS);
        root.finishRoot(keccak256(eighth.message));
        uint64 again = rejectAChildOf(repeat);

        Landing memory call = repeatOf(repeat, again + DAY);
        Landing memory other = repeatOf(repeat, again + DAY);
        other.message =
            changed(other.message, AT_BLOCK_NUMBER, abi.encodePacked(uint64(21_120_001)));
        assertRefused(
            other,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockNumberDiffers.selector,
                uint64(21_120_001),
                uint64(21_120_000)
            )
        );
        // This call is in the second in which the first repeat finishes, and records it too.
        land(call);
        assertEq(root.newestLandedRoot(), keccak256(call.message));
    }

    function test_a_root_that_finished_before_the_first_repeat_does_not_end_the_wait() public {
        bytes memory repeat = landRepeatOfRecordedRoot1();
        uint64 again = rejectAChildOf(repeat);

        assertNoSecondRepeat(repeat, again);
    }

    function test_the_landing_of_a_repeat_that_records_root_1_leaves_the_repeat_waiting() public {
        (bytes32 first, uint64 start) = landFirst();
        rejectAChildOf(message1);
        Landing memory call = repeatOf(message1, start + SIX_DAYS);
        vm.recordLogs();

        land(call);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertFinishedEvent(logs[0], first, 1);
        assertTrue(root.repeatWaits());
        uint64 again = rejectAChildOf(call.message);
        assertNoSecondRepeat(call.message, again);
    }

    function test_no_second_repeat_after_the_first_one_was_made_void() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes memory repeat = landRepeatOf(message1, rejectedAt + DAY);
        uint64 again = rejectedAt + DAY + HOUR;
        voidAt(keccak256(repeat), again);

        assertNoSecondRepeat(message1, again);
    }

    function test_a_replacement_lands_after_the_first_repeat_was_made_void() public {
        uint64 rejectedAt = rejectAChildOfRoot1();
        bytes memory repeat = landRepeatOf(message1, rejectedAt + DAY);
        uint64 again = rejectedAt + DAY + HOUR;
        voidAt(keccak256(repeat), again);

        assertLands(rootOn(REPLACEMENT, keccak256(message1), 2, again + HOUR));
    }

    // ---- The gas. Run with `-vv` to read it.

    function test_the_gas_of_landing_a_repeat() public {
        uint64 rejectedAt = rejectAChildOfRoot1();

        gasOfLanding(repeatOf(message1, rejectedAt + DAY), "landRoot of a repeat");
    }

    function test_the_gas_of_landing_a_replacement() public {
        uint64 rejectedAt = rejectAChildOfRoot1();

        gasOfLanding(
            rootOn(REPLACEMENT, keccak256(message1), 2, rejectedAt + HOUR),
            "landRoot of a replacement"
        );
    }

    /// Through the harness, as no call of the contract itself reaches the step yet.
    function test_the_gas_of_a_void_that_records_15_roots() public {
        (bytes32[] memory hashes, uint64[] memory times) = landSixteen(60);
        vm.warp(times[14] + SIX_DAYS);

        root.voidFrom(hashes[15]);
        uint256 total = vm.lastFrameGas().gasTotalUsed;

        assertF(hashes[14], 15);
        assertState(hashes[15], SietchRoot.State.Void, times[15], 0, 0);
        console.log("_voidFrom that records 15 roots, whole transaction", total);
        assertLt(total, 16_777_216);
    }

    // ---- Helpers

    /// A call of its own, so that the compiler cannot reuse the answer across `vm.roll`.
    function keptHash(uint256 number) external view returns (bytes32) {
        return blockhash(number);
    }

    function to(bytes memory data) internal view returns (VaultStandIn.Call memory) {
        return VaultStandIn.Call(address(root), 0, data);
    }

    function assertNumbers(uint64 restart, uint64 quick, uint64 stops, bool released)
        internal
        view
    {
        assertEq(root.restartNumber(), restart, "restart number");
        assertEq(root.quickNumber(), quick, "Quick number");
        assertEq(root.numberOfStops(), stops, "number of stops");
        assertEq(root.quickShareReleased(), released, "Quick's share released");
    }

    /// The step refuses `named`, sends no event and changes nothing. Quick is open, so that
    /// shutting it would show.
    function assertNotWaiting(bytes32 named) internal {
        root.openQuick();
        bytes32 newest = root.newestLandedRoot();
        bytes memory before = abi.encode(stored(named), stored(newest));
        vm.recordLogs();

        vm.expectRevert(abi.encodeWithSelector(SietchRoot.RootNotWaiting.selector, named));
        root.voidFrom(named);

        assertEq(vm.getRecordedLogs().length, 0, "events");
        assertEq(abi.encode(stored(named), stored(newest)), before, "storage");
    }

    function assertNoNormalRoot(uint64 later) internal {
        uint64 rejectedAt = rejectAChildOfRoot1();

        assertRefused(
            rootOn(NORMAL, keccak256(message1), 2, rejectedAt + later),
            abi.encodeWithSelector(RootLanding.NormalAfterRejection.selector, rejectedAt)
        );
    }

    /// A repeat of root 1 with only this changed is refused.
    function assertRepeatRefused(uint256 offset, bytes memory value, bytes memory revertData)
        internal
    {
        uint64 rejectedAt = rejectAChildOfRoot1();
        Landing memory call = repeatOf(message1, rejectedAt + DAY);
        call.message = changed(call.message, offset, value);

        assertRefused(call, revertData);
    }

    function assertNoSecondRepeat(bytes memory parentMessage, uint64 rejectedAt) internal {
        assertRefused(
            repeatOf(parentMessage, rejectedAt + DAY),
            abi.encodeWithSelector(RootLanding.RepeatWhileRepeatWaits.selector)
        );
    }

    /// Root 1 is recorded as finished before the repeat of it lands.
    function landRepeatOfRecordedRoot1() internal returns (bytes memory repeat) {
        (bytes32 first, uint64 start) = landFirst();
        vm.warp(start + SIX_DAYS);
        root.finishRoot(first);
        uint64 rejectedAt = rejectAChildOf(message1);
        return landRepeatOf(message1, rejectedAt + DAY);
    }

    /// Root 1 on root 0 is made void.
    function rejectAChildOfRoot0() internal returns (uint64 rejectedAt) {
        (bytes32 hash, uint64 landedAt) = landFirst();
        rejectedAt = landedAt + HOUR;
        voidAt(hash, rejectedAt);
    }

    /// A repeat of root 0 names the block before the deployment. It lands 8,193 blocks after
    /// that block.
    function repeatOfRoot0(uint64 rejectedAt) internal returns (Landing memory) {
        uint64 deploymentBlock = worldOf(landingsFile()).deploymentBlockNumber;
        vm.roll(deploymentBlock);
        bytes32 kept = this.keptHash(deploymentBlock - 1);
        vm.roll(deploymentBlock + 8192);
        vm.warp(rejectedAt + DAY);
        bytes memory message = asRepeat(message1);
        message = changed(message, AT_BLOCK_NUMBER, abi.encodePacked(deploymentBlock - 1));
        message = changed(message, AT_BLOCK_HASH, abi.encode(kept));
        message = changed(message, AT_BLOCK_TIME, abi.encodePacked(deploymentTime - 12));
        message = changed(message, AT_COVERED, abi.encodePacked(uint64(0)));
        return unposted(message);
    }

    /// Lands through the contract itself, not the harness, over the storage of the world.
    function gasOfLanding(Landing memory call, string memory name) internal {
        SietchRoot.Setup memory setup =
            setupWith(root.listContract(), address(vault), 0x8001, verifier);
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(makeAddr("whoever tells the list contract"));
        SanctionsListStandIn(setup.listContract).setRootContract(next);
        vm.etch(address(root), address(new SietchRoot(setup)).code);
        bytes memory data = abi.encodeCall(
            root.landRoot,
            (call.message, call.uploader, call.uploadNumber, call.seats, call.signatures)
        );

        (bool accepted,) = address(root).call(data);
        uint256 total = vm.lastFrameGas().gasTotalUsed;

        assertTrue(accepted);
        console.log(name, "with the stand-in verifier, whole transaction", total);
        assertLt(total, 16_777_216);
    }

    function assertF(bytes32 rootHash, uint64 height) internal view {
        (bytes32 finished, uint64 finishedHeight) = root.newestFinishedRoot();
        assertEq(finished, rootHash, "F");
        assertEq(finishedHeight, height, "height of F");
    }

    function assertState(
        bytes32 rootHash,
        SietchRoot.State state,
        uint64 landedAt,
        uint64 waitEndsAt,
        uint64 finishedAt
    ) internal view {
        (SietchRoot.State found, uint64 landed, uint64 ends, uint64 finished) =
            root.rootState(rootHash);
        assertEq(uint8(found), uint8(state), "state");
        assertEq(landed, landedAt, "landing time");
        assertEq(ends, waitEndsAt, "end of the wait");
        assertEq(finished, finishedAt, "stored finishing time");
    }

    function assertFinishedEvent(Vm.Log memory log, bytes32 rootHash, uint64 height) internal view {
        assertEq(log.emitter, address(root));
        assertEq(log.topics.length, 1);
        assertEq(log.topics[0], keccak256("RootFinished(bytes32,uint64)"));
        assertEq(log.data, abi.encodePacked(rootHash, uint256(height)));
    }
}
