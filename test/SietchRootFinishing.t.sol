// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";

import {SietchRoot} from "../src/SietchRoot.sol";
import {SietchVault} from "../src/SietchVault.sol";
import {RootLanding} from "../src/lib/RootLanding.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootLandingScene} from "./utils/RootLandingScene.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";
import {VaultStandIn} from "./utils/VaultStandIn.sol";
import {YesVerifier} from "./ValidatorApproval.t.sol";

/// The roots of these tests, with a stand-in for the verifier. No hold and no confirmation
/// exists, so by ADR-116 a root finishes at the later of its landing + 518,400 and the
/// finishing time of its parent.
abstract contract RootFinishingScene is RootLandingScene {
    uint64 internal constant SIX_DAYS = 518_400;
    uint64 internal constant HOUR = 3600;

    function signaturesOfRoot(uint256) internal pure override returns (bytes memory) {
        return new bytes(14 * 6772);
    }

    /// Lands root 1 on root 0 and returns its hash and landing time.
    function landFirst() internal returns (bytes32 rootHash, uint64 landedAt) {
        landRoot1();
        return (keccak256(message1), uint64(vm.getBlockTimestamp()));
    }

    /// Moves to the block at `time` and builds a root on `parent` that can land there. It has
    /// the values of root 1, names an Ethereum block 200 seconds before and covers all three
    /// deposits.
    function childAt(bytes32 parent, uint64 height, uint256 time)
        internal
        returns (Landing memory call)
    {
        call = root1();
        bytes memory message = changed(message1, AT_HEIGHT, abi.encodePacked(height));
        message = changed(message, AT_PARENT, abi.encode(parent));
        message = changed(message, AT_BLOCK_TIME, abi.encodePacked(uint64(time - 200)));
        message = changed(message, AT_BLOCK_NUMBER, abi.encodePacked(uint64(21_120_000)));
        call.message = changed(message, AT_COVERED, abi.encodePacked(uint64(3)));
        moveToLandingOf(call.message);
    }

    function landChild(bytes32 parent, uint64 height, uint256 time) internal returns (bytes32) {
        Landing memory call = childAt(parent, height, time);
        land(call);
        return keccak256(call.message);
    }

    /// Lands root 1 and then roots on it up to height 16, each `apart` seconds after the one
    /// before it. `hashes[i]` and `times[i]` are those of the root at height i + 1.
    function landSixteen(uint64 apart)
        internal
        returns (bytes32[] memory hashes, uint64[] memory times)
    {
        hashes = new bytes32[](16);
        times = new uint64[](16);
        (hashes[0], times[0]) = landFirst();
        for (uint64 i = 1; i < 16; ++i) {
            times[i] = times[0] + i * apart;
            hashes[i] = landChild(hashes[i - 1], i + 1, times[i]);
        }
    }
}

/// `recordFinishedRoots`, `finishRoot`, recording inside `landRoot` and the two views
/// (SIE-728).
/// forge-config: default.isolate = true
contract SietchRootFinishingTest is RootFinishingScene {
    /// 17 days in seconds.
    uint64 internal constant EXIT_TIME = 1_468_800;
    /// The most gas of one transaction (EIP-7825).
    uint256 internal constant TRANSACTION_GAS_LIMIT = 16_777_216;

    address internal verifier;

    function setUp() public {
        verifier = address(new YesVerifier());
        setUpWorld(verifier);
    }

    // ---- When a root is recorded

    function test_a_root_is_not_recorded_518_399_seconds_after_it_landed() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS - 1);
        bytes memory before = stored(hash);
        vm.recordLogs();

        assertEq(root.recordFinishedRoots(), 0);

        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(stored(hash), before);
        assertF(bytes32(0), 0);
    }

    /// Root 1 covers deposit 2.
    function test_a_root_is_recorded_518_400_seconds_after_it_landed() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);

        assertEq(root.recordFinishedRoots(), 2);

        assertF(hash, 1);
        assertEq(root.rootEntry(hash).finishedAt, landedAt + SIX_DAYS);
    }

    function test_the_stored_time_is_the_finishing_time_also_100_days_later() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + 100 days);

        root.recordFinishedRoots();

        assertEq(root.rootEntry(hash).finishedAt, landedAt + SIX_DAYS);
    }

    function test_finish_root_is_refused_one_second_early_and_works_at_the_finishing_time() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS - 1);

        assertFinishRefused(hash, hash);

        vm.warp(landedAt + SIX_DAYS);
        vm.prank(makeAddr("anyone"));
        root.finishRoot(hash);

        assertF(hash, 1);
        assertEq(root.rootEntry(hash).finishedAt, landedAt + SIX_DAYS);
    }

    /// ADR-122 point 1: 64 bytes of data and one topic.
    function test_the_event_of_a_recorded_root_has_the_64_bytes_of_adr_122() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);
        vm.recordLogs();

        root.recordFinishedRoots();

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertFinishedEvent(logs[0], hash, 1);
        assertEq(logs[0].data.length, 64);
    }

    /// Nothing else that is stored for a root changes when it is recorded.
    function test_recording_changes_only_the_finishing_time_and_f() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        SietchRoot.Root memory entry = root.rootEntry(hash);
        bytes memory before = otherValues(hash);
        vm.warp(landedAt + SIX_DAYS);

        root.recordFinishedRoots();

        entry.finishedAt = landedAt + SIX_DAYS;
        assertEq(abi.encode(root.rootEntry(hash)), abi.encode(entry));
        assertEq(otherValues(hash), before);
        assertEq(root.newestLandedRoot(), hash);
    }

    // ---- A root and its parent

    /// The child lands 24 hours after its parent, and its own wait ends at hour 96.
    function test_a_child_whose_own_wait_is_over_finishes_with_its_parent() public {
        (bytes32 parent, uint64 start) = landFirst();
        bytes32 child = landChild(parent, 2, start + 24 * HOUR);
        root.setWaitEnd(child, start + 96 * HOUR);

        vm.warp(start + 96 * HOUR);
        assertFinishRefused(child, parent);
        assertState(child, SietchRoot.State.Waits, start + 24 * HOUR, start + 144 * HOUR, 0);
        vm.warp(start + 143 * HOUR);
        assertFinishRefused(child, parent);

        vm.warp(start + 144 * HOUR);
        vm.recordLogs();
        root.finishRoot(child);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertFinishedEvent(logs[0], parent, 1);
        assertFinishedEvent(logs[1], child, 2);
        assertEq(root.rootEntry(parent).finishedAt, start + 144 * HOUR);
        assertEq(root.rootEntry(child).finishedAt, start + 144 * HOUR);
        assertF(child, 2);
    }

    function test_finish_root_of_a_waiting_child_does_not_record_its_finished_parent() public {
        (bytes32 parent, uint64 start) = landFirst();
        bytes32 child = landChild(parent, 2, start + 24 * HOUR);
        vm.warp(start + SIX_DAYS);

        assertFinishRefused(child, parent);
        root.finishRoot(parent);

        assertF(parent, 1);
        assertEq(root.rootEntry(child).finishedAt, 0);
    }

    // ---- Void roots. Rejection is not built, so the harness sets the newest landed root back.

    function test_a_void_root_is_never_recorded() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        root.setNewestLandedRoot(bytes32(0));
        vm.warp(landedAt + SIX_DAYS);
        bytes memory before = stored(hash);

        assertFinishRefused(hash, hash);
        vm.recordLogs();
        assertEq(root.recordFinishedRoots(), 0);
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(stored(hash), before);

        Landing memory onTheVoidRoot = childAt(hash, 2, landedAt + SIX_DAYS);
        assertRefused(
            onTheVoidRoot,
            abi.encodeWithSelector(RootLanding.WrongParent.selector, hash, bytes32(0))
        );
        // A landing on root 0 sends `RootLanded` alone.
        assertLands(childAt(bytes32(0), 1, landedAt + SIX_DAYS));

        assertEq(root.rootEntry(hash).finishedAt, 0);
        assertF(bytes32(0), 0);
    }

    /// Two void roots, and one replacement at the height of the first of them.
    function test_only_the_replacement_of_a_void_root_at_the_same_height_is_recorded() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start);
        root.setNewestLandedRoot(bytes32(0));
        bytes32 replacement = landChild(bytes32(0), 1, start + HOUR);
        vm.warp(start + HOUR + SIX_DAYS);
        vm.recordLogs();

        root.recordFinishedRoots();

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertFinishedEvent(logs[0], replacement, 1);
        assertF(replacement, 1);
        assertEq(root.rootEntry(first).finishedAt, 0);
        assertEq(root.rootEntry(second).finishedAt, 0);
        assertFinishRefused(first, first);
        assertFinishRefused(second, second);
    }

    // ---- `finishRoot` for other roots

    function test_finish_root_of_a_hash_that_never_landed_is_refused() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);

        assertFinishRefused(keccak256("never landed"), hash);
    }

    function test_finish_root_of_root_0_and_of_a_recorded_root_changes_nothing() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);
        root.finishRoot(hash);
        bytes memory before = abi.encode(stored(hash), stored(bytes32(0)));
        vm.recordLogs();

        root.finishRoot(bytes32(0));
        root.finishRoot(hash);

        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(abi.encode(stored(hash), stored(bytes32(0))), before);
    }

    // ---- 16 roots

    function test_16_finished_roots_are_recorded_oldest_first_in_one_call() public {
        (bytes32[] memory hashes, uint64[] memory times) = landSixteen(60);
        vm.warp(times[15] + SIX_DAYS);
        vm.recordLogs();

        root.recordFinishedRoots();

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 16);
        for (uint256 i = 0; i < 16; ++i) {
            assertFinishedEvent(logs[i], hashes[i], uint64(i + 1));
            assertEq(root.rootEntry(hashes[i]).finishedAt, times[i] + SIX_DAYS);
        }
        assertF(hashes[15], 16);
    }

    function test_a_17th_root_lands_in_the_second_in_which_the_oldest_of_16_finishes() public {
        (bytes32 oldest, uint64 start) = landFirst();
        bytes32 last = oldest;
        for (uint64 height = 2; height <= 16; ++height) {
            last = landChild(last, height, start + HOUR);
        }

        Landing memory early = childAt(last, 17, start + SIX_DAYS - 1);
        assertRefused(
            early,
            abi.encodeWithSelector(RootLanding.TooManyWaitingRoots.selector, uint64(17), uint64(0))
        );
        assertEq(root.rootEntry(oldest).finishedAt, 0);

        Landing memory call = childAt(last, 17, start + SIX_DAYS);
        vm.recordLogs();
        land(call);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertFinishedEvent(logs[0], oldest, 1);
        assertEq(logs[1].topics[0], keccak256("RootLanded(bytes32,bytes,uint64)"));
        assertEq(root.newestLandedRoot(), keccak256(call.message));
        assertF(oldest, 1);
    }

    // ---- Recording inside `landRoot`

    function test_a_landing_that_is_refused_after_recording_records_nothing() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        Landing memory call = childAt(hash, 2, landedAt + SIX_DAYS);
        call.uploadNumber = 99;
        bytes memory before = stored(hash);

        assertRefused(
            call,
            abi.encodeWithSelector(
                SietchRoot.WrongBlobChain.selector,
                bytes32(uintAt(call.message, AT_BLOB_CHAIN, 32)),
                bytes32(0)
            )
        );

        assertEq(stored(hash), before);
        assertF(bytes32(0), 0);
    }

    /// F is root 1 once it is recorded, and the 17 days count from its landing.
    function test_a_root_lands_17_days_after_the_deployment_once_root_1_has_finished() public {
        (bytes32 hash,) = landFirst();
        Landing memory call = childAt(hash, 2, deploymentTime + EXIT_TIME);
        vm.recordLogs();

        land(call);

        assertEq(vm.getRecordedLogs().length, 2);
        assertF(hash, 1);
    }

    function test_a_root_is_refused_17_days_after_a_finished_and_unrecorded_root_1_landed() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        uint64 due = landedAt + EXIT_TIME;
        Landing memory call = childAt(hash, 2, due);
        bytes memory before = stored(hash);

        assertRefused(call, abi.encodeWithSelector(SietchRoot.ExitDue.selector, due, landedAt));

        assertEq(stored(hash), before);
        // One second earlier it lands, after root 1 is recorded.
        Landing memory early = childAt(hash, 2, due - 1);
        land(early);
        assertEq(root.newestLandedRoot(), keccak256(early.message));
        assertF(hash, 1);
    }

    // ---- The views

    function test_at_deployment_f_is_root_0_and_root_0_is_finished() public view {
        assertF(bytes32(0), 0);
        assertState(
            bytes32(0), SietchRoot.State.Finished, deploymentTime, deploymentTime, deploymentTime
        );
    }

    function test_the_state_of_a_hash_that_never_landed_is_all_0() public view {
        assertState(keccak256("never landed"), SietchRoot.State.NeverLanded, 0, 0, 0);
    }

    function test_the_state_of_a_root_before_and_from_its_finishing_time_and_once_recorded()
        public
    {
        (bytes32 hash, uint64 landedAt) = landFirst();
        uint64 finish = landedAt + SIX_DAYS;

        assertState(hash, SietchRoot.State.Waits, landedAt, finish, 0);
        vm.warp(finish - 1);
        assertState(hash, SietchRoot.State.Waits, landedAt, finish, 0);
        vm.warp(finish);
        assertState(hash, SietchRoot.State.Finished, landedAt, finish, 0);
        // The view records nothing.
        assertF(bytes32(0), 0);

        root.recordFinishedRoots();
        vm.warp(finish + 100 days);
        assertState(hash, SietchRoot.State.Finished, landedAt, finish, finish);
    }

    function test_the_state_of_an_unrecorded_child_counts_the_wait_of_its_parent() public {
        (bytes32 parent, uint64 start) = landFirst();
        bytes32 child = landChild(parent, 2, start + 24 * HOUR);
        bytes32 grandchild = landChild(child, 3, start + 25 * HOUR);
        // Both own waits end before the parent's.
        root.setWaitEnd(child, start + 96 * HOUR);
        root.setWaitEnd(grandchild, start + 97 * HOUR);
        uint64 finish = start + 144 * HOUR;

        vm.warp(finish - 1);
        assertState(grandchild, SietchRoot.State.Waits, start + 25 * HOUR, finish, 0);
        vm.warp(finish);
        assertState(grandchild, SietchRoot.State.Finished, start + 25 * HOUR, finish, 0);
    }

    function test_the_state_of_a_void_root_is_void_before_and_after_its_wait() public {
        (bytes32 first, uint64 start) = landFirst();
        bytes32 second = landChild(first, 2, start);
        root.setNewestLandedRoot(bytes32(0));

        assertState(first, SietchRoot.State.Void, start, 0, 0);

        bytes32 replacement = landChild(bytes32(0), 1, start + HOUR);
        assertState(first, SietchRoot.State.Void, start, 0, 0);
        assertState(second, SietchRoot.State.Void, start, 0, 0);
        assertState(replacement, SietchRoot.State.Waits, start + HOUR, start + HOUR + SIX_DAYS, 0);
        vm.warp(start + HOUR + SIX_DAYS);
        root.recordFinishedRoots();
        assertState(first, SietchRoot.State.Void, start, 0, 0);
    }

    function test_a_finished_root_is_unchanged_20_roots_later() public {
        (bytes32 first, uint64 start) = landFirst();
        SietchRoot.Root memory entry = root.rootEntry(first);
        bytes memory before = otherValues(first);
        bytes32 last = first;
        // 12 hours apart, so each landing from the 13th root on records one root.
        for (uint64 height = 2; height <= 21; ++height) {
            last = landChild(last, height, start + (height - 1) * 12 * HOUR);
        }
        root.recordFinishedRoots();

        assertState(first, SietchRoot.State.Finished, start, start + SIX_DAYS, start + SIX_DAYS);
        entry.finishedAt = start + SIX_DAYS;
        assertEq(abi.encode(root.rootEntry(first)), abi.encode(entry));
        assertEq(otherValues(first), before);
        // Roots 1 to 9 landed 6 days or more before the block of root 21.
        (, uint64 finishedHeight) = root.newestFinishedRoot();
        assertEq(finishedHeight, 9);
    }

    function test_newest_finished_root_is_f_as_last_recorded() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);

        assertF(bytes32(0), 0);
        root.recordFinishedRoots();
        assertF(hash, 1);
    }

    // ---- The lock and ETH

    function test_while_the_lock_is_on_nothing_is_recorded_and_both_views_answer() public {
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](6);
        calls[0] = to(abi.encodeCall(root.lockPayments, ()));
        calls[1] = to(abi.encodeCall(root.finishRoot, (bytes32(0))));
        calls[2] = to(abi.encodeCall(root.recordFinishedRoots, ()));
        calls[3] = to(abi.encodeCall(root.newestFinishedRoot, ()));
        calls[4] = to(abi.encodeCall(root.rootState, (bytes32(0))));
        calls[5] = to(abi.encodeCall(root.unlockPayments, ()));

        VaultStandIn.Result[] memory results = vault.run(calls);

        bytes memory locked = abi.encodeWithSelector(SietchRoot.PaymentsLocked.selector);
        assertFalse(results[1].accepted);
        assertEq(results[1].answer, locked);
        assertFalse(results[2].accepted);
        assertEq(results[2].answer, locked);
        assertTrue(results[3].accepted);
        assertEq(results[3].answer, abi.encode(bytes32(0), uint64(0)));
        assertTrue(results[4].accepted);
        assertEq(
            results[4].answer, abi.encode(uint8(2), deploymentTime, deploymentTime, deploymentTime)
        );
    }

    function test_1_wei_sent_to_finish_root_is_refused() public {
        bytes memory call = abi.encodeCall(root.finishRoot, (bytes32(0)));
        vm.deal(address(this), 1);

        (bool accepted, bytes memory answer) = address(root).call{value: 1}(call);

        // A function that is not payable reverts with no data.
        assertFalse(accepted);
        assertEq(answer, "");
        (accepted,) = address(root).call(call);
        assertTrue(accepted);
    }

    // ---- The gas. Run with `-vv` to read it.

    function test_the_gas_of_a_transaction_that_records_16_roots() public {
        (, uint64[] memory times) = landSixteen(0);
        vm.warp(times[15] + SIX_DAYS);
        useTheContractItself();

        (bool accepted,) = address(root).call(abi.encodeCall(root.recordFinishedRoots, ()));
        uint256 total = vm.lastFrameGas().gasTotalUsed;

        assertTrue(accepted);
        (, uint64 height) = root.newestFinishedRoot();
        assertEq(height, 16);
        console.log("recording 16 roots, whole transaction", total);
        assertLt(total, TRANSACTION_GAS_LIMIT);
    }

    function test_the_gas_of_a_landing_that_records_16_roots() public {
        (bytes32[] memory hashes, uint64[] memory times) = landSixteen(0);
        Landing memory call = childAt(hashes[15], 17, times[15] + SIX_DAYS);
        useTheContractItself();
        bytes memory data = abi.encodeCall(
            root.landRoot,
            (call.message, call.uploader, call.uploadNumber, call.seats, call.signatures)
        );

        (bool accepted,) = address(root).call(data);
        uint256 total = vm.lastFrameGas().gasTotalUsed;

        assertTrue(accepted);
        (, uint64 height) = root.newestFinishedRoot();
        assertEq(height, 16);
        console.log("landRoot that records 16 roots, stand-in verifier", total);
        assertLt(total, TRANSACTION_GAS_LIMIT);
    }

    // ---- Helpers

    /// Puts the code of the contract itself, not of the harness, at the address that the roots
    /// name, over the storage of the world, so that the gas is that of the contract.
    function useTheContractItself() internal {
        SietchRoot.Setup memory setup =
            setupWith(root.listContract(), address(vault), 0x8001, verifier);
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(makeAddr("whoever tells the list contract"));
        SanctionsListStandIn(setup.listContract).setRootContract(next);
        vm.etch(address(root), address(new SietchRoot(setup)).code);
    }

    function to(bytes memory data) internal view returns (VaultStandIn.Call memory) {
        return VaultStandIn.Call(address(root), 0, data);
    }

    /// What is stored for a root beside its `Root`.
    function otherValues(bytes32 rootHash) internal view returns (bytes memory) {
        return abi.encode(
            abi.encode(root.ethereumBlockEntry(rootHash), root.landedRoot(rootHash)),
            abi.encode(root.answered(rootHash), root.trees(rootHash), root.gasRecord(rootHash))
        );
    }

    /// `finishRoot(named)` is refused and leaves F and the entry of `other` as they were.
    function assertFinishRefused(bytes32 named, bytes32 other) internal {
        bytes memory before = abi.encode(stored(named), stored(other));

        vm.expectRevert(abi.encodeWithSelector(SietchRoot.RootNotFinished.selector, named));
        root.finishRoot(named);

        assertEq(abi.encode(stored(named), stored(other)), before);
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

/// `collectDepositFee` of a real ETH vault against the real root contract. The three deposits
/// of the world are made in that vault, and root 1 covers numbers 1 and 2.
/// forge-config: default.isolate = true
contract SietchRootFinishingVaultTest is RootFinishingScene {
    /// 0.1% of a deposit of 1 ether, at a deposit fee of 10 steps of 0.01%.
    uint256 internal constant FEE = 0.001 ether;

    SietchVaultHarness internal ethVault;
    FeePotStandIn internal pot;
    mapping(uint64 number => bytes) internal records;

    function setUp() public {
        pot = new FeePotStandIn();
        setUpWorld(address(new YesVerifier()));
    }

    function deployOwnVault(address list, address rootContract)
        internal
        override
        returns (address)
    {
        ethVault = new SietchVaultHarness(
            SietchVault.Setup({
                asset: 1,
                token: address(0),
                generation: 0x8001,
                cap: 400 ether,
                largestQuickPayment: 1 ether,
                largestSmallRequest: 0.4 ether,
                rootContract: rootContract,
                feePot: address(pot),
                listContract: list,
                slhDsaVerifier: list,
                slhDsaVerifierCodeHash: list.codehash
            })
        );
        ethVault.setDepositFee(10);
        return address(ethVault);
    }

    function takeDeposit(uint64 number) internal override {
        root.openDeposits();
        vm.recordLogs();
        ethVault.deposit{value: 1 ether}(bytes32(0), bytes32(0), bytes32(0), 0, 1 ether, 0, 10, 0);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (records[number],) = abi.decode(logs[logs.length - 1].data, (bytes, address));
    }

    function test_the_fee_of_a_deposit_that_a_waiting_root_covers_is_not_collected() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS - 1);

        assertNotCovered(2, 0);

        assertEq(root.rootEntry(hash).finishedAt, 0);
    }

    function test_the_pot_gets_the_fee_once_from_the_second_in_which_the_root_finishes() public {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);

        ethVault.collectDepositFee(records[2]);

        assertEq(address(pot).balance, FEE);
        assertEq(root.rootEntry(hash).finishedAt, landedAt + SIX_DAYS);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.DepositSettled.selector, uint64(2)));
        ethVault.collectDepositFee(records[2]);
        assertEq(address(pot).balance, FEE);
    }

    function test_the_fee_of_a_deposit_that_the_finished_root_does_not_cover_is_not_collected()
        public
    {
        (bytes32 hash, uint64 landedAt) = landFirst();
        vm.warp(landedAt + SIX_DAYS);

        assertNotCovered(3, 2);

        // The call recorded root 1 and was then refused.
        assertEq(root.rootEntry(hash).finishedAt, 0);
        (bytes32 finished,) = root.newestFinishedRoot();
        assertEq(finished, bytes32(0));
    }

    function assertNotCovered(uint64 number, uint64 highestDepositCovered) internal {
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchVault.DepositNotCovered.selector, number, highestDepositCovered
            )
        );
        ethVault.collectDepositFee(records[number]);
        assertEq(address(pot).balance, 0);
    }
}
