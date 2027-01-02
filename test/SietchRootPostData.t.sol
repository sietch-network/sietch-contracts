// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";

import {SietchRoot} from "../src/SietchRoot.sol";
import {BlobChain} from "../src/lib/BlobChain.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchRootHarness} from "./utils/SietchRootHarness.sol";
import {VaultStandIn} from "./utils/VaultStandIn.sol";
import {VectorCases, VectorCase} from "./utils/VectorCases.sol";

/// `postData` of the root contract (SIE-710): the blob chain of one sender and upload number
/// (ADR-101 section 8, "Blobs") and the event `DataPosted` (ADR-122). The shared cases of
/// 0x0702 that are refused have a versioned hash of 31 and of 33 bytes, which does not fit
/// into bytes32, so no call can pass one on.
/// The lock stands in transient storage and the gas is that of a whole transaction, so these
/// tests need every call of a test to be a transaction of its own.
/// forge-config: default.isolate = true
contract SietchRootPostDataTest is Test, VectorCases {
    uint64 internal constant UPLOAD = 7;
    /// 1 GiB per root, in blobs of 126,976 bytes (SIE-256 rule 6).
    uint64 internal constant HIGHEST_BLOB_COUNT = 8457;

    SietchRootHarness internal root;
    VaultStandIn internal vault;

    function setUp() public {
        SietchRoot.Setup memory setup = setupForTheNextDeployment();
        root = new SietchRootHarness(setup);
        vault = VaultStandIn(setup.vaults[0].vault);
    }

    /// What a root contract with one stand-in vault is deployed with, by the next deployment
    /// of this contract. The verifiers are only pinned at deployment and `postData` calls
    /// neither, so the code of the list contract stands in for both.
    function setupForTheNextDeployment() internal returns (SietchRoot.Setup memory setup) {
        SanctionsListStandIn list = new SanctionsListStandIn();
        VaultStandIn own = new VaultStandIn(1, address(list));
        setup.generation = 0x8001;
        setup.creditPrice = 4_000_000_000_000;
        setup.listContract = address(list);
        setup.vaults = new SietchRoot.Vault[](1);
        setup.vaults[0] = SietchRoot.Vault(1, address(own));
        for (uint256 seat = 0; seat < 20; ++seat) {
            setup.firstValidatorSet = abi.encodePacked(
                setup.firstValidatorSet,
                keccak256(abi.encode("leanSPHINCS", seat)),
                bytes8(keccak256(abi.encode("leanSPHINCS end", seat))),
                keccak256(abi.encode("SLH-DSA", seat))
            );
        }
        setup.leanSphincsVerifier = address(list);
        setup.leanSphincsVerifierCodeHash = address(list).codehash;
        setup.slhDsaVerifier = address(list);
        setup.slhDsaVerifierCodeHash = address(list).codehash;
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        // Another account makes the call: one of this contract would use up that address.
        vm.prank(makeAddr("whoever tells the list contract"));
        list.setRootContract(next);
    }

    // ---- The shared cases

    function test_the_vectors_single_steps_of_the_blob_chain_come_out_of_the_library() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0702");
        uint256 steps;
        for (uint256 i = 0; i < cases.length; ++i) {
            string memory previous = string.concat(cases[i].at, ".input.previousValue");
            if (bytes(cases[i].refused).length != 0 || !vm.keyExistsJson(file, previous)) continue;
            bytes32 value = BlobChain.step(
                vm.parseJsonBytes32(file, previous),
                vm.parseJsonBytes32(file, string.concat(cases[i].at, ".input.versionedHash"))
            );
            assertEq(abi.encodePacked(value), cases[i].result, cases[i].id);
            ++steps;
        }
        assertEq(steps, 2);
    }

    function test_the_vectors_chains_posted_in_one_call_give_the_published_value() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0702");
        uint256 chains;
        for (uint256 i = 0; i < cases.length; ++i) {
            bytes32[] memory hashes = publishedBlobs(file, cases[i].at);
            if (hashes.length == 0) continue;
            uint64 uploadNumber = uint64(i);

            post(uploadNumber, hashes);

            assertUpload(address(this), uploadNumber, published(cases[i]), uint64(hashes.length));
            ++chains;
        }
        assertEq(chains, 2);
    }

    function test_the_vectors_chains_posted_one_blob_a_call_give_the_published_value() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0702");
        uint256 chains;
        for (uint256 i = 0; i < cases.length; ++i) {
            bytes32[] memory hashes = publishedBlobs(file, cases[i].at);
            if (hashes.length == 0) continue;
            uint64 uploadNumber = uint64(i);

            for (uint256 blob = 0; blob < hashes.length; ++blob) {
                post(uploadNumber, only(hashes[blob]));
            }

            assertUpload(address(this), uploadNumber, published(cases[i]), uint64(hashes.length));
            ++chains;
        }
        assertEq(chains, 2);
    }

    // ---- What goes into a value

    function test_two_blobs_in_the_other_order_give_another_value() public {
        post(1, two(versionedHash(1), versionedHash(2)));
        post(2, two(versionedHash(2), versionedHash(1)));

        assertNotEq(valueOf(address(this), 1), valueOf(address(this), 2));
    }

    function test_a_blob_left_out_gives_another_value() public {
        post(1, hashesFrom(1, 3));
        post(2, two(versionedHash(1), versionedHash(3)));

        assertNotEq(valueOf(address(this), 1), valueOf(address(this), 2));
    }

    function test_a_blob_posted_twice_gives_another_value() public {
        post(1, two(versionedHash(1), versionedHash(2)));
        post(2, two(versionedHash(1), versionedHash(2)));
        post(2, only(versionedHash(2)));

        assertNotEq(valueOf(address(this), 1), valueOf(address(this), 2));
    }

    function test_more_than_6_blobs_in_one_transaction_are_all_counted() public {
        post(UPLOAD, hashesFrom(1, 9));

        assertUpload(address(this), UPLOAD, chainOf(hashesFrom(1, 9)), 9);
    }

    // ---- Whose value it is

    function test_another_sender_with_the_same_upload_number_changes_nothing_of_the_first() public {
        post(UPLOAD, only(versionedHash(1)));
        address other = makeAddr("another uploader");

        postAs(other, UPLOAD, only(versionedHash(2)));

        assertUpload(address(this), UPLOAD, chainOf(only(versionedHash(1))), 1);
        assertUpload(other, UPLOAD, chainOf(only(versionedHash(2))), 1);
    }

    function test_another_upload_number_of_the_same_sender_starts_at_32_zero_bytes() public {
        post(UPLOAD, only(versionedHash(1)));

        post(UPLOAD + 1, only(versionedHash(2)));

        assertUpload(address(this), UPLOAD, chainOf(only(versionedHash(1))), 1);
        assertUpload(address(this), UPLOAD + 1, chainOf(only(versionedHash(2))), 1);
    }

    function test_the_upload_numbers_0_and_2_to_the_64_less_1_are_accepted() public {
        post(0, only(versionedHash(1)));
        post(type(uint64).max, only(versionedHash(2)));

        assertUpload(address(this), 0, chainOf(only(versionedHash(1))), 1);
        assertUpload(address(this), type(uint64).max, chainOf(only(versionedHash(2))), 1);
    }

    function test_a_stranger_posting_under_the_same_upload_number_cannot_change_the_chain() public {
        address stranger = makeAddr("stranger");

        postAs(stranger, UPLOAD, only(versionedHash(10)));
        post(UPLOAD, only(versionedHash(1)));
        postAs(stranger, UPLOAD, only(versionedHash(1)));
        post(UPLOAD, two(versionedHash(2), versionedHash(3)));
        postAs(stranger, UPLOAD, only(versionedHash(11)));

        assertUpload(address(this), UPLOAD, chainOf(hashesFrom(1, 3)), 3);
    }

    // ---- What is refused

    function test_a_call_without_a_blob_is_refused() public {
        assertRefused(0, new bytes32[](0), abi.encodeWithSelector(SietchRoot.NoBlob.selector));
    }

    function test_a_call_without_a_blob_after_one_with_blobs_is_refused() public {
        post(UPLOAD, only(versionedHash(1)));

        assertRefused(0, new bytes32[](0), abi.encodeWithSelector(SietchRoot.NoBlob.selector));
    }

    function test_the_8457th_blob_of_a_sender_and_upload_number_is_accepted() public {
        post(UPLOAD, only(versionedHash(1)));
        root.setBlobCount(address(this), UPLOAD, HIGHEST_BLOB_COUNT - 1);

        post(UPLOAD, only(versionedHash(2)));

        assertUpload(
            address(this),
            UPLOAD,
            chainOf(two(versionedHash(1), versionedHash(2))),
            HIGHEST_BLOB_COUNT
        );
    }

    function test_two_blobs_that_would_make_8458_are_refused_as_a_whole() public {
        post(UPLOAD, only(versionedHash(1)));
        root.setBlobCount(address(this), UPLOAD, HIGHEST_BLOB_COUNT - 1);

        assertRefused(0, two(versionedHash(2), versionedHash(3)), tooManyBlobs(8458));
    }

    function test_while_the_lock_is_on_nobody_posts_data() public {
        address stranger = address(new VaultStandIn(1, address(0)));
        vm.blobhashes(only(versionedHash(1)));
        VaultStandIn.Call memory postCall =
            VaultStandIn.Call(address(root), 0, abi.encodeCall(root.postData, (UPLOAD)));
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](5);
        calls[0] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.lockPayments, ()));
        calls[1] = postCall;
        VaultStandIn.Call[] memory theirs = new VaultStandIn.Call[](1);
        theirs[0] = postCall;
        calls[2] = VaultStandIn.Call(stranger, 0, abi.encodeCall(VaultStandIn.run, (theirs)));
        calls[3] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.unlockPayments, ()));
        calls[4] = postCall;

        vm.recordLogs();
        VaultStandIn.Result[] memory results = vault.run(calls);

        bytes memory locked = abi.encodeWithSelector(SietchRoot.PaymentsLocked.selector);
        assertTrue(results[0].accepted);
        assertFalse(results[1].accepted);
        assertEq(results[1].answer, locked);
        VaultStandIn.Result memory strangers =
            abi.decode(results[2].answer, (VaultStandIn.Result[]))[0];
        assertFalse(strangers.accepted);
        assertEq(strangers.answer, locked);
        assertTrue(results[3].accepted);
        assertTrue(results[4].accepted);
        // The refused calls added nothing and sent no event.
        assertEq(vm.getRecordedLogs().length, 1);
        assertUpload(address(vault), UPLOAD, chainOf(only(versionedHash(1))), 1);
        assertUpload(stranger, UPLOAD, bytes32(0), 0);
    }

    function test_1_wei_is_refused_where_the_same_call_without_it_is_accepted() public {
        post(UPLOAD, only(versionedHash(1)));
        vm.deal(address(this), 1);

        // A function that is not payable reverts with no data.
        assertRefused(1, only(versionedHash(2)), "");
        post(UPLOAD, only(versionedHash(2)));

        assertUpload(address(this), UPLOAD, chainOf(two(versionedHash(1), versionedHash(2))), 2);
        assertEq(address(root).balance, 0);
        assertEq(address(this).balance, 1);
    }

    // ---- The event (ADR-122 point 1)

    function test_the_event_data_of_1_blob_has_160_bytes_in_the_layout_of_adr_122() public {
        bytes32 first = versionedHash(1);

        assertDataPosted(
            only(first),
            abi.encodePacked(
                bytes12(0),
                address(this), // 0: uploader
                bytes24(0),
                uint64(0x0102030405060708), // 32: upload number
                bytes31(0),
                uint8(96), // 64: where the hashes start
                bytes31(0),
                uint8(1), // 96: number of hashes
                first // 128
            ),
            160
        );
    }

    function test_the_event_data_of_6_blobs_has_320_bytes_in_the_layout_of_adr_122() public {
        bytes32[] memory hashes = hashesFrom(1, 6);

        assertDataPosted(
            hashes,
            abi.encodePacked(
                abi.encodePacked(
                    bytes12(0),
                    address(this), // 0: uploader
                    bytes24(0),
                    uint64(0x0102030405060708), // 32: upload number
                    bytes31(0),
                    uint8(96), // 64: where the hashes start
                    bytes31(0),
                    uint8(6) // 96: number of hashes
                ),
                versionedHash(1), // 128
                versionedHash(2), // 160
                versionedHash(3), // 192
                versionedHash(4), // 224
                versionedHash(5), // 256
                versionedHash(6) // 288
            ),
            320
        );
    }

    // ---- The gas. Run with `-vv` to read it.

    /// The whole gas of a transaction with the 21,000 and the call data, of the contract
    /// itself and not of the harness. The price of the blobs is not in it: Ethereum charges it
    /// apart, as blob gas.
    function test_the_gas_of_a_first_and_a_later_call_with_1_and_6_blobs() public {
        SietchRoot plain = new SietchRoot(setupForTheNextDeployment());

        logGas(plain, "first call, 1 blob", 1, 1);
        logGas(plain, "later call, 1 blob", 1, 1);
        logGas(plain, "first call, 6 blobs", 2, 6);
        logGas(plain, "later call, 6 blobs", 2, 6);
    }

    function logGas(SietchRoot target, string memory label, uint64 uploadNumber, uint256 blobs)
        internal
    {
        vm.blobhashes(hashesFrom(1, blobs));
        target.postData(uploadNumber);
        console.log(label, vm.lastFrameGas().gasTotalUsed);
    }

    // ---- Calls

    /// A transaction of this contract with these blobs.
    function post(uint64 uploadNumber, bytes32[] memory hashes) internal {
        vm.blobhashes(hashes);
        root.postData(uploadNumber);
    }

    function postAs(address sender, uint64 uploadNumber, bytes32[] memory hashes) internal {
        vm.blobhashes(hashes);
        vm.prank(sender);
        root.postData(uploadNumber);
    }

    /// A call of this contract under `UPLOAD` that reverts with `revertData`, sends no event
    /// and leaves its value and count as they were.
    function assertRefused(uint256 wei_, bytes32[] memory hashes, bytes memory revertData)
        internal
    {
        (bytes32 value, uint64 blobs) = root.blobUpload(address(this), UPLOAD);
        vm.blobhashes(hashes);
        vm.recordLogs();

        (bool accepted, bytes memory answer) =
            address(root).call{value: wei_}(abi.encodeCall(root.postData, (UPLOAD)));

        assertFalse(accepted);
        assertEq(answer, revertData);
        assertEq(vm.getRecordedLogs().length, 0);
        assertUpload(address(this), UPLOAD, value, blobs);
    }

    function assertDataPosted(bytes32[] memory hashes, bytes memory data, uint256 length) internal {
        vm.recordLogs();

        post(0x0102030405060708, hashes);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(root));
        assertEq(logs[0].topics.length, 1);
        assertEq(logs[0].topics[0], keccak256("DataPosted(address,uint64,bytes32[])"));
        assertEq(logs[0].data.length, length);
        assertEq(logs[0].data, data);
    }

    function assertUpload(address sender, uint64 uploadNumber, bytes32 value, uint64 blobs)
        internal
        view
    {
        (bytes32 storedValue, uint64 storedBlobs) = root.blobUpload(sender, uploadNumber);
        assertEq(storedValue, value);
        assertEq(storedBlobs, blobs);
    }

    function valueOf(address sender, uint64 uploadNumber) internal view returns (bytes32 value) {
        (value,) = root.blobUpload(sender, uploadNumber);
    }

    function tooManyBlobs(uint256 blobs) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(
            SietchRoot.TooManyBlobs.selector, blobs, uint256(HIGHEST_BLOB_COUNT)
        );
    }

    // ---- Blobs and their chain

    /// A versioned hash starts with the byte 0x01.
    function versionedHash(uint256 number) internal pure returns (bytes32) {
        return bytes32((uint256(1) << 248) | number);
    }

    /// `count` hashes with the numbers from `first` up.
    function hashesFrom(uint256 first, uint256 count)
        internal
        pure
        returns (bytes32[] memory hashes)
    {
        hashes = new bytes32[](count);
        for (uint256 i = 0; i < count; ++i) {
            hashes[i] = versionedHash(first + i);
        }
    }

    function only(bytes32 first) internal pure returns (bytes32[] memory hashes) {
        hashes = new bytes32[](1);
        hashes[0] = first;
    }

    function two(bytes32 first, bytes32 second) internal pure returns (bytes32[] memory hashes) {
        hashes = new bytes32[](2);
        hashes[0] = first;
        hashes[1] = second;
    }

    /// The chain as ADR-101 section 8 writes it, so that the library is not its own judge.
    function chainOf(bytes32[] memory hashes) internal pure returns (bytes32 value) {
        for (uint256 i = 0; i < hashes.length; ++i) {
            value = keccak256(abi.encodePacked(bytes2(0x0702), value, hashes[i]));
        }
    }

    function published(VectorCase memory one) internal pure returns (bytes32) {
        assertEq(one.result.length, 32, one.id);
        return bytes32(one.result);
    }

    /// The blobs of a good chain case, and none for any other case.
    function publishedBlobs(string memory file, string memory at)
        internal
        view
        returns (bytes32[] memory hashes)
    {
        uint256 count;
        while (vm.keyExistsJson(file, blobPath(at, count))) ++count;
        hashes = new bytes32[](count);
        for (uint256 i = 0; i < count; ++i) {
            hashes[i] = vm.parseJsonBytes32(file, string.concat(blobPath(at, i), ".versionedHash"));
        }
    }

    function blobPath(string memory at, uint256 number) internal pure returns (string memory) {
        return string.concat(at, ".input.blobs[", vm.toString(number), "]");
    }
}
