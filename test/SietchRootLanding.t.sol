// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";

import {SietchRoot} from "../src/SietchRoot.sol";
import {NamedBlock} from "../src/lib/NamedBlock.sol";
import {RootLanding} from "../src/lib/RootLanding.sol";
import {RootMessage} from "../src/lib/RootMessage.sol";
import {RootRequests} from "../src/lib/RootRequests.sol";
import {ValidatorApproval} from "../src/lib/ValidatorApproval.sol";
import {RootLandingScene} from "./utils/RootLandingScene.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {VaultStandIn} from "./utils/VaultStandIn.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";
import {YesVerifier} from "./ValidatorApproval.t.sol";

/// Calls a target inside a transaction and measures the gas of that call.
contract GasProbe {
    function gasOf(address target, bytes calldata data) external returns (uint256 used) {
        bytes memory copied = data;
        uint256 before = gasleft();
        (bool accepted,) = target.call(copied);
        used = before - gasleft();
        require(accepted, "refused");
    }
}

/// `landRoot` of the root contract (SIE-718) with the real leanSPHINCS verifier: the two
/// signed roots of vectors/root-landings.json. The expected values are those of that file.
/// The lock stands in transient storage and the gas is that of a whole transaction, so these
/// tests need every call of a test to be a transaction of its own.
/// forge-config: default.isolate = true
contract SietchRootLandingSignedTest is RootLandingScene {
    uint256 internal constant SIGNATURE_LENGTH = 6772;
    /// The most gas of one transaction (EIP-7825).
    uint256 internal constant TRANSACTION_GAS_LIMIT = 16_777_216;

    address internal verifier;

    function setUp() public {
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        assertEq(
            deployed.codehash, 0x7f4f01064748f915da5d2761162d0899c90e50e4071630be24cde7e2200375ba
        );
        verifier = deployed;
        setUpWorld(deployed);
    }

    function signaturesOfRoot(uint256 number) internal view override returns (bytes memory block_) {
        string memory json = landingsFile();
        string[] memory ids = vm.parseJsonStringArray(
            json, string.concat(".roots[", vm.toString(number - 1), "].signatures")
        );
        Signature[] memory signatures = signaturesOf(json);
        assertEq(ids.length, 14);
        for (uint256 i = 0; i < ids.length; ++i) {
            block_ = bytes.concat(block_, signatures[numberOf(signatures, ids[i])].signature);
        }
    }

    // ---- Both land

    function test_root_1_and_root_2_land_one_after_the_other_and_every_stored_value_is_that_of_the_message()
        public
    {
        Root[] memory roots = rootsOf(landingsFile());
        address first = makeAddr("first lander");
        address second = makeAddr("second lander");

        moveToLandingOf(message1);
        uint64 firstLandedAt = uint64(vm.getBlockTimestamp());
        vm.fee(20 gwei);
        vm.txGasPrice(23 gwei);
        vm.prank(first);
        land(root1());

        assertNewest(roots[0].rootHash);
        assertStoredAsInTheMessage(roots[0].input, roots[0].rootHash, firstLandedAt);
        assertGasRecord(roots[0].rootHash, first, 20 gwei, 1 gwei);

        moveToLandingOf(message2);
        uint64 secondLandedAt = uint64(vm.getBlockTimestamp());
        vm.fee(7 gwei);
        vm.txGasPrice(7.5 gwei);
        vm.prank(second);
        land(root2());

        assertNewest(roots[1].rootHash);
        assertStoredAsInTheMessage(roots[1].input, roots[1].rootHash, secondLandedAt);
        assertGasRecord(roots[1].rootHash, second, 7 gwei, 0.5 gwei);
        // Nothing of root 1 changed.
        assertStoredAsInTheMessage(roots[0].input, roots[0].rootHash, firstLandedAt);
        assertGasRecord(roots[0].rootHash, first, 20 gwei, 1 gwei);
    }

    /// ADR-118 point 1: 704 bytes of data and one topic.
    function test_the_event_of_root_1_has_the_704_bytes_of_adr_118() public {
        Root memory expected = rootsOf(landingsFile())[0];
        moveToLandingOf(message1);
        vm.recordLogs();

        land(root1());

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(root));
        assertEq(logs[0].topics.length, 1);
        assertEq(logs[0].topics[0], keccak256("RootLanded(bytes32,bytes,uint64)"));
        assertEq(logs[0].data.length, 704);
        assertEq(
            logs[0].data,
            abi.encodePacked(
                expected.rootHash, // 0: root hash
                uint256(96), // 32: where the message starts
                bytes24(0),
                uint64(1_900_173_000), // 64: time
                uint256(564), // 96: length of the message
                expected.message, // 128
                bytes12(0) // 692
            )
        );
    }

    // ---- Signatures and seats

    function test_root_1_with_one_signature_of_root_2_is_refused() public {
        Landing memory good = root1();
        bytes memory others = signaturesOfRoot(2);
        // The sixth signature of both blocks is that of seat 7.
        bytes memory mixed = bytes.concat(good.signatures);
        for (uint256 i = 5 * SIGNATURE_LENGTH; i < 6 * SIGNATURE_LENGTH; ++i) {
            mixed[i] = others[i];
        }
        Landing memory call = copyOf(good);
        call.signatures = mixed;
        moveToLandingOf(message1);

        assertRefused(call, signatureRefused(7));
        assertLands(good);
    }

    function test_root_1_with_the_seats_and_signatures_of_root_2_is_refused() public {
        Landing memory good = root1();
        Landing memory call = copyOf(good);
        call.seats = seats2;
        call.signatures = signaturesOfRoot(2);
        moveToLandingOf(message1);

        assertRefused(call, signatureRefused(0));
        assertLands(good);
    }

    function test_13_seats_are_refused() public {
        Landing memory good = root1();
        Landing memory call = copyOf(good);
        // Without seat 17, the highest that signs root 1.
        call.seats = bytes4(uint32(good.seats) ^ uint32(1 << 17));
        bytes memory shorter = bytes.concat(good.signatures);
        assembly ("memory-safe") {
            mstore(shorter, mul(13, 6772))
        }
        call.signatures = shorter;
        moveToLandingOf(message1);

        assertRefused(
            call, abi.encodeWithSelector(ValidatorApproval.WrongSeatCount.selector, uint256(13))
        );
        assertLands(good);
    }

    function test_15_seats_are_refused() public {
        Landing memory good = root1();
        Landing memory call = copyOf(good);
        // With seat 3, which signs root 2 only.
        call.seats = bytes4(uint32(good.seats) | uint32(1 << 3));
        call.signatures = bytes.concat(good.signatures, new bytes(SIGNATURE_LENGTH));
        moveToLandingOf(message1);

        assertRefused(
            call, abi.encodeWithSelector(ValidatorApproval.WrongSeatCount.selector, uint256(15))
        );
        assertLands(good);
    }

    function test_an_empty_seat_is_refused() public {
        Landing memory good = root1();
        Landing memory call = copyOf(good);
        // Seat 18 is empty in the sample set. It takes the place of seat 17.
        call.seats = bytes4(uint32(good.seats) ^ uint32(1 << 17) ^ uint32(1 << 18));
        moveToLandingOf(message1);

        assertRefused(
            call, abi.encodeWithSelector(ValidatorApproval.EmptySeat.selector, uint256(18))
        );
        assertLands(good);
    }

    function test_the_signatures_are_checked_with_the_pairs_that_are_stored() public {
        Landing memory good = root1();
        moveToLandingOf(message1);
        (bytes32 hash, bytes memory pairs) = root.activeSet();
        bytes memory swapped = bytes.concat(pairs);
        for (uint256 i = 0; i < 72; ++i) {
            (swapped[72 + i], swapped[2 * 72 + i]) = (pairs[2 * 72 + i], pairs[72 + i]);
        }
        root.setActiveSet(hash, swapped);

        // Seat 1 signs root 1, and its key is now that of seat 2.
        assertRefused(good, signatureRefused(1));
        root.setActiveSet(hash, pairs);
        assertLands(good);
    }

    // ---- One byte changed in each field

    function test_one_byte_changed_in_each_field_of_root_1_is_refused() public {
        Landing memory good = root1();
        moveToLandingOf(message1);
        // The label and the 29 fields, by where each ends (ADR-101 section 3).
        uint16[30] memory ends = [
            uint16(2),
            4,
            36,
            56,
            58,
            60,
            68,
            100,
            108,
            116,
            148,
            156,
            164,
            196,
            204,
            236,
            268,
            300,
            332,
            340,
            372,
            380,
            388,
            396,
            428,
            460,
            492,
            500,
            532,
            564
        ];
        bytes[30] memory expected = refusalsByField();

        for (uint256 field = 0; field < ends.length; ++field) {
            uint256 last = ends[field] - 1;
            Landing memory call = copyOf(good);
            call.message =
                changed(good.message, last, abi.encodePacked(good.message[last] ^ bytes1(0x01)));

            assertRefused(call, expected[field]);
        }
        assertLands(good);
    }

    /// What refuses root 1 with the last byte of each field changed in its lowest bit. Where
    /// the contract has nothing to compare a field with, only the signatures can refuse.
    function refusalsByField() internal view returns (bytes[30] memory expected) {
        Input memory input = rootsOf(landingsFile())[0].input;
        bytes32 kept = input.ethereumBlockHash;
        for (uint256 field = 0; field < expected.length; ++field) {
            expected[field] = signatureRefused(0);
        }
        expected[0] = abi.encodeWithSelector(RootMessage.WrongLabel.selector, bytes2(0x0500));
        expected[1] =
            abi.encodeWithSelector(RootMessage.WrongInterfaceVersion.selector, uint16(0x0101));
        expected[2] = abi.encodeWithSelector(RootLanding.WrongChainId.selector, 31336, 31337);
        expected[3] = abi.encodeWithSelector(
            RootLanding.WrongRootContract.selector,
            address(uint160(input.rootContract) ^ 1),
            input.rootContract
        );
        expected[4] = abi.encodeWithSelector(
            RootLanding.WrongGeneration.selector, uint16(0x8000), uint16(0x8001)
        );
        expected[5] = abi.encodeWithSelector(RootMessage.UnknownKind.selector, uint16(0));
        expected[6] = abi.encodeWithSelector(RootLanding.WrongHeight.selector, uint64(0), uint64(0));
        expected[7] = abi.encodeWithSelector(
            RootLanding.WrongParent.selector, bytes32(uint256(1)), bytes32(0)
        );
        expected[8] =
            abi.encodeWithSelector(RootLanding.WrongRestartNumber.selector, uint64(0), uint64(1));
        // Block 21,014,401: the test EVM keeps some hash for it, another than the message has.
        expected[9] = abi.encodeWithSelector(
            NamedBlock.WrongBlockHash.selector,
            input.ethereumBlockNumber + 1,
            kept,
            blockhash(input.ethereumBlockNumber + 1)
        );
        expected[10] = abi.encodeWithSelector(
            NamedBlock.WrongBlockHash.selector,
            input.ethereumBlockNumber,
            kept ^ bytes32(uint256(1)),
            kept
        );
        expected[21] = abi.encodeWithSelector(
            RootRequests.NormalRequestNeverGivenOut.selector, uint64(1), uint64(0)
        );
        expected[22] = abi.encodeWithSelector(
            RootRequests.ReopenedPlaceNeverGivenOut.selector, uint64(1), uint64(0)
        );
        expected[26] = abi.encodeWithSelector(
            SietchRoot.WrongBlobChain.selector,
            input.blobChain ^ bytes32(uint256(1)),
            input.blobChain
        );
        expected[28] = abi.encodeWithSelector(
            RootLanding.WrongSigningSet.selector,
            input.signingSetHash ^ bytes32(uint256(1)),
            input.signingSetHash
        );
        expected[29] = abi.encodeWithSelector(
            RootLanding.WrongNextSet.selector, bytes32(uint256(1)), bytes32(0)
        );
    }

    // ---- The gas. Run with `-vv` to read it.

    /// The contract itself and not the harness: its code takes the harness's place at the
    /// address that the signed roots name, over the storage of the world. The whole gas is that
    /// of a transaction with the 21,000 and the call data, or the least that EIP-7623 charges
    /// for the call data if that is more. So the execution is not what is left of it: it is
    /// measured around a call from another contract, with the 2,600 of that call.
    function test_the_gas_of_landing_root_1_with_its_14_signatures_and_of_the_deployment() public {
        Landing memory call = root1();
        SietchRoot.Setup memory setup =
            setupWith(root.listContract(), address(vault), 0x8001, verifier);
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(makeAddr("whoever tells the list contract"));
        SanctionsListStandIn(setup.listContract).setRootContract(next);
        SietchRoot plain = new SietchRoot(setup);
        console.log("deployment", vm.lastFrameGas().gasTotalUsed);
        vm.etch(address(root), address(plain).code);
        moveToLandingOf(message1);
        bytes memory data = abi.encodeCall(
            root.landRoot,
            (call.message, call.uploader, call.uploadNumber, call.seats, call.signatures)
        );
        GasProbe probe = new GasProbe();
        uint256 before = vm.snapshotState();
        uint256 execution = probe.gasOf(address(root), data);
        vm.revertToState(before);

        (bool accepted,) = address(root).call(data);

        uint256 total = vm.lastFrameGas().gasTotalUsed;
        assertTrue(accepted);
        console.log("landRoot, whole transaction", total);
        console.log("landRoot, execution alone", execution);
        console.log("landRoot, bytes of call data", data.length);
        assertLe(total, TRANSACTION_GAS_LIMIT);
        assertLe(execution, TRANSACTION_GAS_LIMIT);
    }

    function signatureRefused(uint256 seat) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ValidatorApproval.SignatureRefused.selector, seat);
    }

    function copyOf(Landing memory call) internal pure returns (Landing memory) {
        return Landing(call.message, call.uploader, call.uploadNumber, call.seats, call.signatures);
    }

    function assertNewest(bytes32 rootHash) internal view {
        assertEq(root.newestLandedRoot(), rootHash, "newest landed root");
        (bytes32 finished,) = root.newestFinishedRoot();
        assertEq(finished, bytes32(0), "F");
        assertEq(root.restartNumber(), 1, "restart number");
    }

    function assertStoredAsInTheMessage(Input memory input, bytes32 rootHash, uint64 landedAt)
        internal
        view
    {
        assertEq(
            abi.encode(root.rootEntry(rootHash)),
            abi.encode(SietchRoot.Root(input.rootHeight, landedAt, landedAt + 518_400, 0)),
            "root"
        );
        assertEq(
            abi.encode(root.ethereumBlockEntry(rootHash)),
            abi.encode(input.ethereumBlockNumber, input.ethereumBlockHash),
            "Ethereum block"
        );
        assertEq(
            abi.encode(root.landedRoot(rootHash)),
            abi.encode(
                SietchRoot.LandedRoot({
                    parentRootHash: input.parentRootHash,
                    ethereumBlockTime: input.ethereumBlockTime,
                    lastSietchBlockNumber: input.lastSietchBlockNumber,
                    highestDepositCovered: input.highestDepositCovered,
                    kind: input.kind,
                    nextSetHash: input.nextSetHash
                })
            ),
            "landed root"
        );
        assertEq(
            abi.encode(root.answered(rootHash)),
            abi.encode(input.lastNormalRequestAnswered, input.lastReopenedPlaceAnswered),
            "answered"
        );
        assertEq(
            abi.encode(root.trees(rootHash)),
            abi.encode(
                SietchRoot.Trees({
                    noteTreeRoot: input.noteTreeRoot,
                    spendLabelTreeRoot: input.spendLabelTreeRoot,
                    disputedTreeRoot: input.disputedTreeRoot,
                    withdrawalLinesRoot: input.withdrawalLinesRoot,
                    requestAnswersRoot: input.requestAnswersRoot,
                    depositTreeRoot: input.depositTreeRoot,
                    numberOfLines: input.numberOfLines
                })
            ),
            "trees"
        );
    }

    function assertGasRecord(bytes32 rootHash, address sender, uint256 baseFee, uint256 tip)
        internal
        view
    {
        SietchRoot.GasRecord memory record = root.gasRecord(rootHash);
        assertEq(record.sender, sender, "sender");
        assertEq(record.baseFee, baseFee, "base fee");
        assertEq(record.tip, tip, "tip");
    }
}

/// `landRoot` with a stand-in for the verifier, which says yes to every signature, so that
/// only the check that a test names can refuse. Every call that is refused differs in one
/// thing from a call that lands.
/// forge-config: default.isolate = true
contract SietchRootLandingTest is RootLandingScene, VectorCases {
    /// 17 days in seconds.
    uint256 internal constant EXIT_TIME = 1_468_800;

    function setUp() public {
        setUpWorld(address(new YesVerifier()));
    }

    function signaturesOfRoot(uint256) internal pure override returns (bytes memory) {
        return new bytes(14 * 6772);
    }

    // ---- What the deployment stores

    function test_the_deployment_stores_root_0_twice_restart_number_1_and_the_first_set()
        public
        view
    {
        assertEq(root.newestLandedRoot(), bytes32(0));
        (bytes32 finished,) = root.newestFinishedRoot();
        assertEq(finished, bytes32(0));
        assertEq(root.restartNumber(), 1);
        (bytes32 hash, bytes memory pairs) = root.activeSet();
        assertEq(hash, keccak256(abi.encodePacked(bytes2(0x0503), samplePairs)));
        assertEq(pairs.length, 1440);
        assertEq(pairs, samplePairs);
    }

    function test_anyone_lands_a_root() public {
        moveToLandingOf(message1);
        vm.prank(makeAddr("anyone"));

        assertLands(root1());
    }

    // ---- The message (RootMessage)

    function test_a_message_of_563_bytes_is_refused() public {
        bytes memory shorter = bytes.concat(message1);
        assembly ("memory-safe") {
            mstore(shorter, 563)
        }

        assertMessageRefused(
            shorter, abi.encodeWithSelector(RootMessage.WrongLength.selector, uint256(563))
        );
    }

    function test_another_label_is_refused() public {
        assertMessageRefused(
            changed(message1, 0, hex"0502"),
            abi.encodeWithSelector(RootMessage.WrongLabel.selector, bytes2(0x0502))
        );
    }

    function test_another_interface_version_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_VERSION, hex"0200"),
            abi.encodeWithSelector(RootMessage.WrongInterfaceVersion.selector, uint16(0x0200))
        );
    }

    function test_kind_5_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_KIND, hex"0005"),
            abi.encodeWithSelector(RootMessage.UnknownKind.selector, uint16(5))
        );
    }

    // ---- The contract's own values (RootLanding)

    function test_another_chain_id_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_CHAIN_ID, abi.encode(1)),
            abi.encodeWithSelector(RootLanding.WrongChainId.selector, 1, 31337)
        );
    }

    function test_another_root_contract_is_refused() public {
        address other = makeAddr("another root contract");

        assertMessageRefused(
            changed(message1, AT_ROOT_CONTRACT, abi.encodePacked(other)),
            abi.encodeWithSelector(RootLanding.WrongRootContract.selector, other, address(root))
        );
    }

    function test_another_generation_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_GENERATION, hex"8002"),
            abi.encodeWithSelector(
                RootLanding.WrongGeneration.selector, uint16(0x8002), uint16(0x8001)
            )
        );
    }

    function test_another_parent_is_refused() public {
        bytes32 other = keccak256("another parent");

        assertMessageRefused(
            changed(message1, AT_PARENT, abi.encode(other)),
            abi.encodeWithSelector(RootLanding.WrongParent.selector, other, bytes32(0))
        );
    }

    function test_height_2_on_root_0_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_HEIGHT, abi.encodePacked(uint64(2))),
            abi.encodeWithSelector(RootLanding.WrongHeight.selector, uint64(2), uint64(0))
        );
    }

    function test_the_height_is_compared_with_that_of_the_parent() public {
        landRoot1();
        moveToLandingOf(message2);
        Landing memory call = root2();
        call.message = changed(message2, AT_HEIGHT, abi.encodePacked(uint64(3)));

        assertRefused(
            call, abi.encodeWithSelector(RootLanding.WrongHeight.selector, uint64(3), uint64(1))
        );
        assertLands(root2());
    }

    function test_another_restart_number_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_RESTART_NUMBER, abi.encodePacked(uint64(2))),
            abi.encodeWithSelector(RootLanding.WrongRestartNumber.selector, uint64(2), uint64(1))
        );
    }

    function test_the_restart_number_is_compared_with_the_stored_one() public {
        root.setRestartNumber(5);
        moveToLandingOf(message1);

        assertRefused(
            root1(),
            abi.encodeWithSelector(RootLanding.WrongRestartNumber.selector, uint64(1), uint64(5))
        );
        Landing memory call = root1();
        call.message = changed(message1, AT_RESTART_NUMBER, abi.encodePacked(uint64(5)));
        assertLands(call);
    }

    function test_another_signing_set_is_refused() public {
        bytes32 other = keccak256("another set");

        assertMessageRefused(
            changed(message1, AT_SIGNING_SET, abi.encode(other)),
            abi.encodeWithSelector(
                RootLanding.WrongSigningSet.selector,
                other,
                bytes32(uintAt(message1, AT_SIGNING_SET, 32))
            )
        );
    }

    function test_the_signing_set_is_compared_with_the_stored_hash() public {
        bytes32 other = keccak256("the set after a handover");
        root.setActiveSet(other, samplePairs);
        moveToLandingOf(message1);

        assertRefused(
            root1(),
            abi.encodeWithSelector(
                RootLanding.WrongSigningSet.selector,
                bytes32(uintAt(message1, AT_SIGNING_SET, 32)),
                other
            )
        );
        Landing memory call = root1();
        call.message = changed(message1, AT_SIGNING_SET, abi.encode(other));
        assertLands(call);
    }

    /// Root 1 names the Sietch block 1,000.
    function test_a_sietch_block_below_that_of_the_parent_is_refused() public {
        landRoot1();
        moveToLandingOf(message2);
        Landing memory call = root2();
        call.message = changed(message2, AT_SIETCH_BLOCK, abi.encodePacked(uint64(999)));

        assertRefused(
            call,
            abi.encodeWithSelector(
                RootLanding.SietchBlockBelowParent.selector, uint64(999), uint64(1000)
            )
        );
        call.message = changed(message2, AT_SIETCH_BLOCK, abi.encodePacked(uint64(1000)));
        assertLands(call);
    }

    function test_root_1_sent_twice_is_refused_the_second_time() public {
        landRoot1();

        assertRefused(
            root1(),
            abi.encodeWithSelector(
                RootLanding.WrongParent.selector, bytes32(0), keccak256(message1)
            )
        );
    }

    function test_a_second_root_on_root_0_is_refused_after_root_1_landed() public {
        Landing memory other = root1();
        other.message = changed(message1, AT_NOTE_TREE, abi.encode(keccak256("another tree")));
        uint256 before = vm.snapshotState();
        moveToLandingOf(other.message);
        assertLands(other);
        vm.revertToState(before);
        landRoot1();

        assertRefused(
            other,
            abi.encodeWithSelector(
                RootLanding.WrongParent.selector, bytes32(0), keccak256(message1)
            )
        );
    }

    // ---- At most 16 roots wait

    function test_16_roots_land_one_on_the_other_and_a_17th_is_refused() public {
        bytes memory last = landChain(16);

        assertRefused(
            childOf(last, 17),
            abi.encodeWithSelector(RootLanding.TooManyWaitingRoots.selector, uint64(17), uint64(0))
        );
    }

    /// Root 1 lands an hour before the others, so that it alone finishes: F is then at
    /// height 1.
    function test_with_root_1_as_f_a_17th_root_lands_and_an_18th_is_refused() public {
        landRoot1();
        uint256 finished = vm.getBlockTimestamp() + 518_400;
        vm.warp(vm.getBlockTimestamp() + 3600);
        bytes memory last = message1;
        for (uint64 next = 2; next <= 16; ++next) {
            Landing memory call = childOf(last, next);
            assertLands(call);
            last = call.message;
        }
        vm.warp(finished);
        root.recordFinishedRoots();

        Landing memory seventeenth = laterChildOf(last, 17, finished);
        assertLands(seventeenth);

        assertRefused(
            laterChildOf(seventeenth.message, 18, finished),
            abi.encodeWithSelector(RootLanding.TooManyWaitingRoots.selector, uint64(18), uint64(1))
        );
    }

    // ---- Kinds 2, 3 and 4, until the parts that let them in are built

    function test_a_replacement_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_KIND, hex"0002"),
            abi.encodeWithSelector(RootLanding.ReplacementWithoutRejection.selector)
        );
    }

    function test_a_repeat_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_KIND, hex"0003"),
            abi.encodeWithSelector(RootLanding.RepeatWithoutRejection.selector)
        );
    }

    function test_a_last_root_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_KIND, hex"0004"),
            abi.encodeWithSelector(RootLanding.LastWithoutClosing.selector)
        );
    }

    // ---- The stated time of the named block

    function test_a_block_time_after_the_landing_is_refused() public {
        moveToLandingOf(message1);
        uint64 now_ = uint64(vm.getBlockTimestamp());
        Landing memory call = root1();
        call.message = changed(message1, AT_BLOCK_TIME, abi.encodePacked(now_ + 1));

        assertRefused(
            call, abi.encodeWithSelector(RootLanding.BlockTimeAfterLanding.selector, now_ + 1, now_)
        );
        assertLands(root1());
    }

    function test_a_block_time_more_than_6_hours_before_the_landing_is_refused() public {
        moveToLandingOf(message1);
        uint64 now_ = uint64(vm.getBlockTimestamp());
        Landing memory call = root1();
        call.message = changed(message1, AT_BLOCK_TIME, abi.encodePacked(now_ - 21_601));

        assertRefused(
            call, abi.encodeWithSelector(RootLanding.BlockTimeTooOld.selector, now_ - 21_601, now_)
        );
        call.message = changed(message1, AT_BLOCK_TIME, abi.encodePacked(now_ - 21_600));
        assertLands(call);
    }

    // ---- Deposits. Numbers 1 and 2 were made in block 21,000,100 at 1,900,001,200, number 3
    // in block 21,014,000 at 1,900,168,000. Root 1 covers 2.

    function test_a_deposit_that_was_never_given_out_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_COVERED, abi.encodePacked(uint64(4))), neverGivenOut(4)
        );
    }

    /// No number follows 2^64 - 1, and none is worked out.
    function test_2_to_the_64_less_1_as_highest_deposit_is_refused_as_never_given_out() public {
        assertMessageRefused(
            changed(message1, AT_COVERED, abi.encodePacked(type(uint64).max)),
            neverGivenOut(type(uint64).max)
        );
    }

    function test_a_covered_deposit_made_after_the_named_block_is_refused() public {
        bytes memory covering3 = changed(message1, AT_COVERED, abi.encodePacked(uint64(3)));
        Landing memory call = root1();
        call.message = changed(covering3, AT_BLOCK_NUMBER, abi.encodePacked(uint64(21_013_999)));
        moveToLandingOf(call.message);

        assertRefused(
            call,
            abi.encodeWithSelector(
                RootLanding.DepositAfterNamedBlock.selector, uint64(21_014_000), uint64(21_013_999)
            )
        );
        call.message = changed(covering3, AT_BLOCK_NUMBER, abi.encodePacked(uint64(21_014_000)));
        moveToLandingOf(call.message);
        assertLands(call);
    }

    function test_a_left_out_deposit_older_than_24_hours_is_refused() public {
        Landing memory call = root1();
        call.message = changed(message1, AT_BLOCK_TIME, abi.encodePacked(uint64(1_900_254_401)));
        moveToLandingOf(call.message);

        assertRefused(call, oldDepositLeftOut(1_900_168_000, 1_900_254_401));
        call.message = changed(message1, AT_BLOCK_TIME, abi.encodePacked(uint64(1_900_254_400)));
        moveToLandingOf(call.message);
        assertLands(call);
    }

    function test_covering_no_deposit_while_number_1_is_old_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_COVERED, abi.encodePacked(uint64(0))),
            oldDepositLeftOut(1_900_001_200, 1_900_172_800)
        );
    }

    function test_covering_fewer_deposits_than_the_parent_is_refused() public {
        landRoot1();
        moveToLandingOf(message2);
        Landing memory call = root2();
        call.message = changed(message2, AT_COVERED, abi.encodePacked(uint64(1)));

        assertRefused(
            call,
            abi.encodeWithSelector(RootLanding.DepositsBelowParent.selector, uint64(1), uint64(2))
        );
        assertLands(root2());
    }

    function test_a_next_validator_set_is_refused_while_no_change_waits() public {
        bytes32 next = keccak256("a next set");

        assertMessageRefused(
            changed(message1, AT_NEXT_SET, abi.encode(next)),
            abi.encodeWithSelector(RootLanding.WrongNextSet.selector, next, bytes32(0))
        );
    }

    // ---- Forced requests, of which none can be given out yet

    function test_an_answered_normal_request_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_NORMAL_ANSWERED, abi.encodePacked(uint64(1))),
            abi.encodeWithSelector(
                RootRequests.NormalRequestNeverGivenOut.selector, uint64(1), uint64(0)
            )
        );
    }

    function test_an_answered_reopened_place_is_refused() public {
        assertMessageRefused(
            changed(message1, AT_PLACE_ANSWERED, abi.encodePacked(uint64(1))),
            abi.encodeWithSelector(
                RootRequests.ReopenedPlaceNeverGivenOut.selector, uint64(1), uint64(0)
            )
        );
    }

    function test_each_answered_count_is_compared_with_the_same_one_of_the_parent() public {
        root.setAnswered(bytes32(0), 5, 7);
        moveToLandingOf(message1);
        Landing memory call = root1();

        assertRefused(
            call,
            abi.encodeWithSelector(
                RootRequests.NormalRequestsBelowParent.selector, uint64(0), uint64(5)
            )
        );
        call.message = changed(message1, AT_NORMAL_ANSWERED, abi.encodePacked(uint64(5)));
        assertRefused(
            call,
            abi.encodeWithSelector(
                RootRequests.ReopenedPlacesBelowParent.selector, uint64(0), uint64(7)
            )
        );
        root.setAnswered(bytes32(0), 0, 0);
        assertLands(root1());
    }

    /// The Ethereum block, the next set and the counts of the parent are compared only with a
    /// repeat, which can't land yet. So they are read as landing gets them.
    function test_the_parent_of_the_next_root_has_the_values_stored_for_root_1() public {
        landRoot1();
        root.setAnswered(keccak256(message1), 5, 7);
        root.setNextSet(keccak256(message1), keccak256("a next set"));
        Input memory input = rootsOf(landingsFile())[0].input;

        assertEq(
            abi.encode(root.parentOfTheNextRoot()),
            abi.encode(
                RootLanding.Parent({
                    rootHash: keccak256(message1),
                    height: input.rootHeight,
                    rejectedAt: 0,
                    lastSietchBlockNumber: input.lastSietchBlockNumber,
                    ethereumBlockNumber: input.ethereumBlockNumber,
                    ethereumBlockHash: input.ethereumBlockHash,
                    highestDepositCovered: input.highestDepositCovered,
                    lastNormalRequestAnswered: 5,
                    lastReopenedPlaceAnswered: 7,
                    nextSetHash: keccak256("a next set")
                })
            )
        );
    }

    // ---- The hash of the named block

    function test_another_hash_than_ethereum_keeps_is_refused() public {
        moveToLandingOf(message1);
        bytes32 wrong = keccak256("another hash");
        Landing memory call = root1();
        call.message = changed(message1, AT_BLOCK_HASH, abi.encode(wrong));

        assertRefused(
            call,
            abi.encodeWithSelector(
                NamedBlock.WrongBlockHash.selector,
                uint64(21_014_400),
                wrong,
                bytes32(uintAt(message1, AT_BLOCK_HASH, 32))
            )
        );
        assertLands(root1());
    }

    function test_a_named_block_without_a_hash_is_refused() public {
        moveToLandingOf(message1);
        uint64 own = uint64(vm.getBlockNumber());
        Landing memory call = root1();
        call.message = changed(message1, AT_BLOCK_NUMBER, abi.encodePacked(own));

        assertRefused(call, abi.encodeWithSelector(NamedBlock.NoHashKept.selector, own));
        assertLands(root1());
    }

    // ---- The blobs

    function test_the_vectors_the_blobs_posted_here_are_those_of_the_published_chains()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0702");
        bytes32[][2] memory posted = [chainOfRoot1(), chainOfRoot2()];
        string[2] memory ids = ["blob-chain-three-blobs", "blob-chain-three-blobs-reordered"];
        bytes[2] memory messages = [message1, message2];
        uint256 found;

        for (uint256 i = 0; i < cases.length; ++i) {
            for (uint256 number = 0; number < 2; ++number) {
                if (keccak256(bytes(cases[i].id)) != keccak256(bytes(ids[number]))) continue;
                for (uint256 blob = 0; blob < 3; ++blob) {
                    string memory path = string.concat(
                        cases[i].at, ".input.blobs[", vm.toString(blob), "].versionedHash"
                    );
                    assertEq(posted[number][blob], vm.parseJsonBytes32(file, path), ids[number]);
                }
                assertEq(
                    cases[i].result,
                    abi.encodePacked(uintAt(messages[number], AT_BLOB_CHAIN, 32)),
                    ids[number]
                );
                ++found;
            }
        }
        assertEq(found, 2);
    }

    /// A pair that never posted has the value zero, which a message could name.
    function test_a_root_without_data_is_refused_and_lands_with_one_blob() public {
        moveToLandingOf(message1);
        Landing memory call = root1();
        call.message = changed(message1, AT_BLOB_CHAIN, abi.encode(0));
        call.uploadNumber = 99;

        assertRefused(call, abi.encodeWithSelector(SietchRoot.NoBlobChain.selector));

        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = BLOB_A;
        post(uploader, 99, blobs);
        call.message = changed(message1, AT_BLOB_CHAIN, abi.encode(chainOf(blobs)));
        assertLands(call);
    }

    function test_the_upload_of_another_uploader_is_refused() public {
        Landing memory call = root1();
        call.uploader = makeAddr("somebody else");

        assertUploadRefused(call, bytes32(0));
    }

    function test_an_upload_number_without_blobs_is_refused() public {
        Landing memory call = root1();
        call.uploadNumber = 99;

        assertUploadRefused(call, bytes32(0));
    }

    function test_another_upload_of_the_same_uploader_is_refused() public {
        Landing memory call = root1();
        call.uploadNumber = UPLOAD_2;

        assertUploadRefused(call, chainOf(chainOfRoot2()));
    }

    function test_an_upload_with_one_blob_missing_is_refused() public {
        bytes32[] memory blobs = new bytes32[](2);
        (blobs[0], blobs[1]) = (BLOB_A, BLOB_C);

        assertBlobsRefused(blobs);
    }

    function test_an_upload_with_one_blob_twice_is_refused() public {
        bytes32[] memory blobs = new bytes32[](4);
        (blobs[0], blobs[1], blobs[2], blobs[3]) = (BLOB_A, BLOB_B, BLOB_B, BLOB_C);

        assertBlobsRefused(blobs);
    }

    function test_an_upload_in_another_order_is_refused() public {
        bytes32[] memory blobs = new bytes32[](3);
        (blobs[0], blobs[1], blobs[2]) = (BLOB_B, BLOB_A, BLOB_C);

        assertBlobsRefused(blobs);
    }

    function test_a_stranger_posting_under_the_same_upload_number_does_not_stop_root_1() public {
        address stranger = makeAddr("stranger");
        bytes32[] memory blobs = chainOfRoot1();
        bytes32[] memory one = new bytes32[](1);
        for (uint256 i = 0; i < blobs.length; ++i) {
            one[0] = keccak256(abi.encode("of the stranger", i));
            post(stranger, 20, one);
            one[0] = blobs[i];
            post(uploader, 20, one);
        }
        one[0] = keccak256("of the stranger, once more");
        post(stranger, 20, one);
        Landing memory call = root1();
        call.uploadNumber = 20;
        moveToLandingOf(message1);

        assertLands(call);
    }

    // ---- The exit is not due (ADR-123 section 1)

    function test_a_root_lands_1_468_799_seconds_after_the_deployment() public {
        Landing memory call = rootAt(message1, deploymentTime + EXIT_TIME - 1);

        assertLands(call);
    }

    function test_a_root_is_refused_1_468_800_seconds_after_the_deployment() public {
        uint256 due = deploymentTime + EXIT_TIME;

        assertRefused(rootAt(message1, due), exitDue(due, deploymentTime));
    }

    /// Root 1 lands less than 6 days before the 17 days are over, so it still waits then.
    function test_the_17_days_count_from_the_landing_of_f_and_not_of_the_parent() public {
        uint256 due = deploymentTime + EXIT_TIME;
        Landing memory first = rootAt(message1, due - 518_399);
        assertLands(first);
        bytes memory second = changed(message2, AT_PARENT, abi.encode(keccak256(first.message)));

        assertRefused(rootAt(second, due), exitDue(due, deploymentTime));
        assertLands(rootAt(second, due - 1));
    }

    function test_with_root_1_as_f_the_17_days_count_from_its_landing() public {
        landRoot1();
        uint64 landedAt = uint64(vm.getBlockTimestamp());
        vm.warp(landedAt + 518_400);
        root.recordFinishedRoots();
        uint256 due = landedAt + EXIT_TIME;

        assertRefused(rootAt(message2, due), exitDue(due, landedAt));
        assertLands(rootAt(message2, due - 1));
    }

    function test_the_exit_time_is_added_without_overflow() public {
        root.setLandedAt(bytes32(0), type(uint64).max);
        moveToLandingOf(message1);

        assertLands(root1());
    }

    // ---- The lock, ETH and the gas record

    function test_while_the_lock_is_on_no_root_lands() public {
        Landing memory good = root1();
        moveToLandingOf(message1);
        VaultStandIn.Call memory landCall = VaultStandIn.Call(
            address(root),
            0,
            abi.encodeCall(
                root.landRoot,
                (good.message, good.uploader, good.uploadNumber, good.seats, good.signatures)
            )
        );
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](4);
        calls[0] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.lockPayments, ()));
        calls[1] = landCall;
        calls[2] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.unlockPayments, ()));
        calls[3] = landCall;
        vm.recordLogs();

        VaultStandIn.Result[] memory results = vault.run(calls);

        assertFalse(results[1].accepted);
        assertEq(results[1].answer, abi.encodeWithSelector(SietchRoot.PaymentsLocked.selector));
        assertTrue(results[3].accepted);
        // The refused call sent no event.
        assertEq(vm.getRecordedLogs().length, 1);
    }

    function test_1_wei_is_refused() public {
        moveToLandingOf(message1);
        vm.deal(address(this), 1);

        // A function that is not payable reverts with no data.
        assertRefused(root1(), 1, "");
        assertLands(root1());
        assertEq(address(root).balance, 0);
    }

    function test_a_tip_of_3_gwei_is_stored_as_1_gwei() public {
        assertTipStored(20 gwei, 23 gwei, 1 gwei);
    }

    function test_a_tip_of_half_a_gwei_is_stored_as_paid() public {
        assertTipStored(20 gwei, 20.5 gwei, 0.5 gwei);
    }

    /// Only a simulated call can have a gas price below the base fee.
    function test_a_gas_price_below_the_base_fee_is_stored_as_tip_0() public {
        assertTipStored(20 gwei, 19 gwei, 0);
    }

    // ---- The published cases of the event

    function test_the_vectors_root_landed_events_come_out_of_the_declaration() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("RootLanded");
        uint256 good;

        for (uint256 i = 0; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            // The 564 bytes of the message start at offset 128 of the event data.
            bytes memory message = new bytes(564);
            for (uint256 at = 0; at < 564; ++at) {
                message[at] = cases[i].hashed[128 + at];
            }
            uint64 time = uint64(vm.parseJsonUint(file, string.concat(cases[i].at, ".input.time")));
            vm.recordLogs();

            root.sendRootLanded(message, time);

            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertEq(logs.length, 1, cases[i].id);
            assertEq(logs[0].topics.length, 1, cases[i].id);
            assertEq(
                logs[0].topics[0],
                vm.parseJsonBytes32(file, string.concat(cases[i].at, ".topic")),
                cases[i].id
            );
            assertEq(logs[0].data, cases[i].hashed, cases[i].id);
            ++good;
        }
        assertEq(good, 2);
    }

    // ---- Helpers

    /// Root 1 with this message is refused, and unchanged it lands in the same block.
    function assertMessageRefused(bytes memory message, bytes memory revertData) internal {
        moveToLandingOf(message1);
        Landing memory call = root1();
        call.message = message;

        assertRefused(call, revertData);
        assertLands(root1());
    }

    /// Root 1 with this upload is refused, and unchanged it lands.
    function assertUploadRefused(Landing memory call, bytes32 posted) internal {
        moveToLandingOf(message1);

        assertRefused(
            call,
            abi.encodeWithSelector(
                SietchRoot.WrongBlobChain.selector,
                bytes32(uintAt(message1, AT_BLOB_CHAIN, 32)),
                posted
            )
        );
        assertLands(root1());
    }

    function assertBlobsRefused(bytes32[] memory blobs) internal {
        post(uploader, 10, blobs);
        Landing memory call = root1();
        call.uploadNumber = 10;

        assertUploadRefused(call, chainOf(blobs));
    }

    /// The chain as ADR-101 section 8 writes it, so that the library is not its own judge.
    function chainOf(bytes32[] memory hashes) internal pure returns (bytes32 value) {
        for (uint256 i = 0; i < hashes.length; ++i) {
            value = keccak256(abi.encodePacked(bytes2(0x0702), value, hashes[i]));
        }
    }

    /// Lands root 1 and then roots on it up to `height`, all in one block.
    function landChain(uint64 height) internal returns (bytes memory last) {
        landRoot1();
        last = message1;
        for (uint64 next = 2; next <= height; ++next) {
            Landing memory call = childOf(last, next);
            assertLands(call);
            last = call.message;
        }
    }

    /// A root on `parent` with the values of root 1 and the blobs that it posted.
    function childOf(bytes memory parent, uint64 height) internal view returns (Landing memory) {
        Landing memory call = root1();
        bytes memory message = changed(message1, AT_HEIGHT, abi.encodePacked(height));
        call.message = changed(message, AT_PARENT, abi.encode(keccak256(parent)));
        return call;
    }

    /// Like `childOf`, as it can land at `time`.
    function laterChildOf(bytes memory parent, uint64 height, uint256 time)
        internal
        returns (Landing memory call)
    {
        call = childOf(parent, height);
        bytes memory moved =
            changed(call.message, AT_BLOCK_TIME, abi.encodePacked(uint64(time - 200)));
        moved = changed(moved, AT_BLOCK_NUMBER, abi.encodePacked(uint64(21_120_000)));
        call.message = changed(moved, AT_COVERED, abi.encodePacked(uint64(3)));
        moveToLandingOf(call.message);
    }

    /// The root of `message` as it can land at `time`, with an Ethereum block of that time
    /// and all three deposits covered.
    function rootAt(bytes memory message, uint256 time) internal returns (Landing memory call) {
        // The height tells the two roots apart, also where another field was changed.
        call = uintAt(message, AT_HEIGHT, 8) == 1 ? root1() : root2();
        bytes memory moved = changed(message, AT_BLOCK_TIME, abi.encodePacked(uint64(time - 200)));
        moved = changed(moved, AT_BLOCK_NUMBER, abi.encodePacked(uint64(21_120_000)));
        call.message = changed(moved, AT_COVERED, abi.encodePacked(uint64(3)));
        moveToLandingOf(call.message);
    }

    function assertTipStored(uint256 baseFee, uint256 gasPrice, uint256 tip) internal {
        address sender = makeAddr("lander");
        moveToLandingOf(message1);
        vm.fee(baseFee);
        vm.txGasPrice(gasPrice);
        vm.prank(sender);

        land(root1());

        SietchRoot.GasRecord memory record = root.gasRecord(keccak256(message1));
        assertEq(record.sender, sender);
        assertEq(record.baseFee, baseFee);
        assertEq(record.tip, tip);
    }

    function neverGivenOut(uint64 covered) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(RootLanding.DepositNeverGivenOut.selector, covered, uint64(3));
    }

    function oldDepositLeftOut(uint64 nextTime, uint64 blockTime)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodeWithSelector(RootLanding.OldDepositLeftOut.selector, nextTime, blockTime);
    }

    function exitDue(uint256 time, uint64 finishedLandedAt) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchRoot.ExitDue.selector, time, finishedLandedAt);
    }
}
