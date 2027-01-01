// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";
import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {SignedBytes} from "../src/lib/SignedBytes.sol";
import {BackupApprovalHarness} from "./BackupApproval.t.sol";

/// Stands in for the two calls that carry leanSPHINCS signatures, with the inputs that
/// section 10 of the interface lists for them. It hashes what the call would hash, reads
/// each signing seat's key from its own storage and checks every signature on the
/// verifier. Nothing else of the landing is here.
///
/// One signature stands at every seat: the entry `lean-sphincs` of
/// vectors/own-signatures.json, with its key at all 20 seats. Its message hash belongs to
/// no message, so the hashes of the inputs are worked out for their cost and returned,
/// and the signatures are checked over the hash and the label of the file, for a Quick
/// batch as well.
contract LeanSphincsLandingHarness {
    error SignatureRefused(uint256 seat);
    error WrongSignaturesLength();

    uint256 internal constant SIGNATURE_LENGTH = 6772;

    ILeanSphincs internal immutable VERIFIER;
    bytes32 internal immutable SIGNED_HASH;

    bytes[20] internal keys;

    constructor(ILeanSphincs verifier, bytes32 signedHash, bytes memory key) {
        VERIFIER = verifier;
        SIGNED_HASH = signedHash;
        for (uint256 seat = 0; seat < keys.length; ++seat) {
            keys[seat] = key;
        }
    }

    /// @param message The root message, 564 bytes.
    function landRoot(
        bytes calldata message,
        address,
        uint64,
        bytes4 seats,
        bytes calldata signatures
    ) external view returns (bytes32 rootHash) {
        rootHash = keccak256(message);
        check(seats, signatures);
    }

    /// @param message The Quick batch message, 190 bytes.
    /// @param lines The lines, 162 bytes each. Their hash has the label 0x0303 first.
    function landQuick(
        bytes calldata message,
        bytes calldata lines,
        bytes4 seats,
        bytes calldata signatures
    ) external view returns (bytes32 batchHash, bytes32 linesHash) {
        batchHash = keccak256(message);
        linesHash = keccak256(abi.encodePacked(bytes2(0x0303), lines));
        check(seats, signatures);
    }

    function check(bytes4 seats, bytes calldata signatures) private view {
        bytes memory signed = SignedBytes.encode(0x0501, SIGNED_HASH);
        uint256 start = 0;
        for (uint256 seat = 0; seat < keys.length; ++seat) {
            if (uint32(seats) >> seat & 1 == 0) continue;
            uint256 end = start + SIGNATURE_LENGTH;
            if (!VERIFIER.verify(keys[seat], signed, signatures[start:end])) {
                revert SignatureRefused(seat);
            }
            start = end;
        }
        if (start != signatures.length) revert WrongSignaturesLength();
    }
}

/// Measures what the first and the second access to an account and to a storage slot cost
/// inside one call. Both are measured by the same code, so the difference is that of the
/// two prices.
contract AccessProbe {
    uint256 internal stored = 1;

    function touchAccountTwice(address target)
        external
        view
        returns (uint256 first, uint256 second)
    {
        assembly ("memory-safe") {
            for { let turn := 0 } lt(turn, 2) { turn := add(turn, 1) } {
                let before := gas()
                let size := extcodesize(target)
                mstore(mul(turn, 0x20), sub(before, gas()))
                if iszero(size) { revert(0, 0) }
            }
            first := mload(0x00)
            second := mload(0x20)
        }
    }

    function readSlotTwice() external view returns (uint256 first, uint256 second) {
        assembly ("memory-safe") {
            for { let turn := 0 } lt(turn, 2) { turn := add(turn, 1) } {
                let before := gas()
                let value := sload(stored.slot)
                mstore(mul(turn, 0x20), sub(before, gas()))
                if iszero(value) { revert(0, 0) }
            }
            first := mload(0x00)
            second := mload(0x20)
        }
    }
}

/// The gas of whole approvals, for SIE-257 rule 12. The landing logic is not built, so
/// each number is a lower bound. Run with `-vv` to read the numbers.
///
/// The whole gas of a transaction is 21,000 + max(standard call data + execution, floor):
/// - standard call data: 4 gas for a zero byte and 16 for any other,
/// - floor of EIP-7623, in force: 10 and 40,
/// - floor of EIP-7976, in Last Call and not in force: 64 for every byte.
///
/// The tests run in Forge's isolation mode, which the last line of this comment sets.
/// There a call that a test makes with `call` is a transaction of its own: the accounts
/// and the storage it reaches are cold, and `vm.lastFrameGas` gives the gas of the whole
/// transaction, as the EVM of the test works it out with the floor of EIP-7623. A
/// `staticcall` is no transaction: it starts as cold, and its gas is execution alone.
/// The first two tests show this, and fail without the isolation mode.
///
/// So the whole gas of today is measured. The execution gas is measured as a static call
/// where the call writes nothing, and is otherwise what is left of the whole gas. The
/// whole gas with the floor of EIP-7976 is worked out from the execution gas.
/// forge-config: default.isolate = true
contract BackupApprovalGasTest is Test {
    struct Cost {
        uint256 callDataBytes;
        uint256 standardCallData;
        uint256 floorOfEip7623;
        uint256 execution;
        uint256 withFloorOfEip7623;
        uint256 withFloorOfEip7976;
    }

    // SIE-257 rule 12.
    uint256 internal constant CALL_DATA_LIMIT = 131072;
    uint256 internal constant GAS_LIMIT = 16777216;

    bytes32 internal constant FIRST_HASH =
        0xc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf;
    bytes4 internal constant SEATS_0_TO_6 = 0x0000007f;
    bytes4 internal constant SEATS_0_TO_13 = 0x00003fff;
    bytes4 internal constant SEATS_0_TO_16 = 0x0001ffff;

    SlhDsaVerifier internal slhDsa;
    BackupApprovalHarness internal backup;
    ILeanSphincs internal leanSphincs;
    LeanSphincsLandingHarness internal landing;
    AccessProbe internal probe;

    function setUp() public {
        slhDsa = new SlhDsaVerifier();
        string memory json = vm.readFile("vectors/backup-approval.json");
        bytes32[20] memory keys;
        for (uint256 seat = 0; seat < 14; ++seat) {
            keys[seat] = vm.parseJsonBytes32(json, string.concat(entryPath(seat), ".publicKey"));
        }
        backup = new BackupApprovalHarness(slhDsa, keys, 1, keccak256("the active validator set"));

        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(deployed != address(0), "leanSPHINCS not deployed");
        leanSphincs = ILeanSphincs(deployed);
        string memory own = vm.readFile("vectors/own-signatures.json");
        assertEq(vm.parseJsonString(own, ".signatures[0].id"), "lean-sphincs");
        landing = new LeanSphincsLandingHarness(
            leanSphincs,
            vm.parseJsonBytes32(own, ".signatures[0].messageHash"),
            vm.parseJsonBytes(own, ".signatures[0].publicKey")
        );

        probe = new AccessProbe();
    }

    // EIP-2929: the first access to an account costs 2,600 gas and to a storage slot
    // 2,100, a later one 100.
    function test_a_measured_call_finds_what_setUp_deployed_and_stored_cold() public {
        bytes memory touch = abi.encodeCall(AccessProbe.touchAccountTwice, (address(slhDsa)));
        bytes memory read = abi.encodeCall(AccessProbe.readSlotTwice, ());

        (bool answered, bytes memory answer) = address(probe).call(touch);
        assertTrue(answered);
        assertFirstCostsMoreBy(answer, 2600 - 100);
        (answered, answer) = address(probe).call(read);
        assertTrue(answered);
        assertFirstCostsMoreBy(answer, 2100 - 100);

        // The calls above made both warm, had they not been transactions of their own.
        (answered, answer) = address(probe).staticcall(touch);
        assertTrue(answered);
        assertFirstCostsMoreBy(answer, 2600 - 100);
        (answered, answer) = address(probe).staticcall(read);
        assertTrue(answered);
        assertFirstCostsMoreBy(answer, 2100 - 100);
    }

    // One check of one SLH-DSA signature, sent to the verifier itself: far above the
    // floor, so the whole gas is the first side of the max.
    function test_the_whole_gas_of_a_call_is_21000_its_call_data_and_its_execution() public {
        string memory json = vm.readFile("vectors/backup-approval.json");
        bytes memory callData = abi.encodeCall(
            SlhDsaVerifier.verify,
            (
                vm.parseJsonBytes(json, ".signatures[0].publicKey"),
                vm.parseJsonBytes(json, ".signatures[0].message"),
                vm.parseJsonBytes(json, ".signatures[0].signature")
            )
        );

        (Cost memory cost, bytes memory answer) = sendAsTransaction(address(slhDsa), callData);
        uint256 execution = gasOfAStaticCall(address(slhDsa), callData);

        assertTrue(abi.decode(answer, (bool)));
        assertGt(cost.standardCallData + execution, cost.floorOfEip7623);
        assertEq(cost.withFloorOfEip7623, 21000 + cost.standardCallData + execution);
    }

    // The call data is the selector (4), five words of 32 bytes for the arguments, and
    // for the message and the signatures a word with the length and the bytes filled up
    // to whole words: 4 + 160 + (32 + 576) + (32 + 94,816) = 95,620.
    function test_14_lean_sphincs_signatures_for_a_root_fit_in_one_transaction() public {
        bytes memory message = filled(564);
        bytes memory callData = abi.encodeCall(
            LeanSphincsLandingHarness.landRoot,
            (
                message,
                address(0x1111111111111111111111111111111111111111),
                1,
                SEATS_0_TO_13,
                leanSphincsSignatures(14)
            )
        );

        (Cost memory cost, bytes memory answer) = sendAsTransaction(address(landing), callData);
        withExecution(cost, gasOfAStaticCall(address(landing), callData));

        assertEq(abi.decode(answer, (bytes32)), keccak256(message));
        assertEq(cost.callDataBytes, 95620);
        report("14 leanSPHINCS signatures for a root", cost);
        assertBelowTheLimits(cost);
    }

    // 4 + 128 + (32 + 192) + (32 + 5,184) + (32 + 115,136) = 120,740.
    function test_17_lean_sphincs_signatures_and_32_lines_fit_in_one_transaction() public {
        bytes memory message = filled(190);
        bytes memory lines = filled(32 * 162);
        bytes memory labelAndLines = bytes.concat(hex"0303", lines);
        assertEq(labelAndLines.length, 2 + 32 * 162);
        bytes memory callData = abi.encodeCall(
            LeanSphincsLandingHarness.landQuick,
            (message, lines, SEATS_0_TO_16, leanSphincsSignatures(17))
        );

        (Cost memory cost, bytes memory answer) = sendAsTransaction(address(landing), callData);
        withExecution(cost, gasOfAStaticCall(address(landing), callData));

        (bytes32 batchHash, bytes32 linesHash) = abi.decode(answer, (bytes32, bytes32));
        assertEq(batchHash, keccak256(message));
        assertEq(linesHash, keccak256(labelAndLines));
        assertEq(cost.callDataBytes, 120740);
        report("17 leanSPHINCS signatures and 32 lines for a Quick batch", cost);
        assertBelowTheLimits(cost);
    }

    // 4 + 96 + (32 + 55,008) = 55,140.
    function test_7_slh_dsa_signatures_fit_in_one_transaction() public {
        bytes memory callData = abi.encodeCall(
            BackupApprovalHarness.approveBackup, (FIRST_HASH, SEATS_0_TO_6, slhDsaSignatures(7))
        );

        (Cost memory cost,) = sendAsTransaction(address(backup), callData);
        withExecution(cost, executionAboveTheFloor(cost));

        assertEq(bytes4(backup.approval(FIRST_HASH).seats), SEATS_0_TO_6);
        assertEq(cost.callDataBytes, 55140);
        report("7 SLH-DSA signatures, half a backup approval", cost);
        assertBelowTheLimits(cost);
    }

    // 4 + 96 + (32 + 109,984) = 110,116. Only measured: SIE-257 expects it to be over the
    // gas limit, and the approval then comes in two parts.
    function test_14_slh_dsa_signatures_in_one_transaction_are_measured() public {
        bytes memory callData = abi.encodeCall(
            BackupApprovalHarness.approveBackup, (FIRST_HASH, SEATS_0_TO_13, slhDsaSignatures(14))
        );

        (Cost memory cost,) = sendAsTransaction(address(backup), callData);
        withExecution(cost, executionAboveTheFloor(cost));

        assertTrue(backup.isComplete(FIRST_HASH));
        assertEq(cost.callDataBytes, 110116);
        report("14 SLH-DSA signatures, a whole backup approval", cost);
    }

    // The harness of the leanSPHINCS calls is only worth measuring if it checks.

    function test_the_measured_root_call_refuses_one_changed_signature() public {
        bytes memory signatures = leanSphincsSignatures(14);
        signatures[13 * 6772 + 3386] ^= 0x01;

        vm.expectRevert(
            abi.encodeWithSelector(LeanSphincsLandingHarness.SignatureRefused.selector, 13)
        );
        landing.landRoot(filled(564), address(0), 1, SEATS_0_TO_13, signatures);
    }

    function test_the_measured_quick_call_refuses_one_changed_signature() public {
        bytes memory signatures = leanSphincsSignatures(17);
        signatures[16 * 6772 + 3386] ^= 0x01;

        vm.expectRevert(
            abi.encodeWithSelector(LeanSphincsLandingHarness.SignatureRefused.selector, 16)
        );
        landing.landQuick(filled(190), filled(32 * 162), SEATS_0_TO_16, signatures);
    }

    function test_the_measured_root_call_refuses_a_signature_too_many() public {
        bytes memory signatures = leanSphincsSignatures(15);

        vm.expectRevert(LeanSphincsLandingHarness.WrongSignaturesLength.selector);
        landing.landRoot(filled(564), address(0), 1, SEATS_0_TO_13, signatures);
    }

    /// Everything of the cost but the execution gas, which `withExecution` adds.
    function sendAsTransaction(address target, bytes memory callData)
        internal
        returns (Cost memory cost, bytes memory answer)
    {
        uint256 zeroBytes = 0;
        for (uint256 place = 0; place < callData.length; ++place) {
            if (callData[place] == 0) ++zeroBytes;
        }
        uint256 otherBytes = callData.length - zeroBytes;

        bool answered;
        (answered, answer) = target.call(callData);
        Vm.Gas memory gas = vm.lastFrameGas();

        assertTrue(answered, "the measured call reverted");
        assertEq(gas.gasRefunded, 0);
        cost.callDataBytes = callData.length;
        cost.standardCallData = 4 * zeroBytes + 16 * otherBytes;
        cost.floorOfEip7623 = 10 * zeroBytes + 40 * otherBytes;
        cost.withFloorOfEip7623 = gas.gasTotalUsed;
    }

    /// For a call that changes nothing.
    function gasOfAStaticCall(address target, bytes memory callData)
        internal
        view
        returns (uint256)
    {
        (bool answered,) = target.staticcall(callData);
        Vm.Gas memory gas = vm.lastFrameGas();

        assertTrue(answered, "the static call reverted");
        return gas.gasTotalUsed;
    }

    /// For a call that writes, which cannot be made as a static call: above the floor,
    /// what is not the 21,000 and the call data is execution.
    function executionAboveTheFloor(Cost memory cost) internal pure returns (uint256) {
        assertGt(cost.withFloorOfEip7623, 21000 + cost.floorOfEip7623);
        return cost.withFloorOfEip7623 - 21000 - cost.standardCallData;
    }

    function withExecution(Cost memory cost, uint256 execution) internal pure {
        uint256 standard = cost.standardCallData + execution;
        assertEq(cost.withFloorOfEip7623, 21000 + max(standard, cost.floorOfEip7623));
        cost.execution = execution;
        cost.withFloorOfEip7976 = 21000 + max(standard, 64 * cost.callDataBytes);
    }

    function assertBelowTheLimits(Cost memory cost) internal pure {
        assertLt(cost.callDataBytes, CALL_DATA_LIMIT);
        assertLt(cost.withFloorOfEip7623, GAS_LIMIT);
        assertLt(cost.withFloorOfEip7976, GAS_LIMIT);
    }

    function assertFirstCostsMoreBy(bytes memory answer, uint256 difference) internal pure {
        (uint256 first, uint256 second) = abi.decode(answer, (uint256, uint256));
        assertEq(first - second, difference);
    }

    function report(string memory row, Cost memory cost) internal pure {
        console.log(row);
        console.log("  call data bytes            ", cost.callDataBytes);
        console.log("  standard call data gas     ", cost.standardCallData);
        console.log("  execution gas              ", cost.execution);
        console.log("  floor of EIP-7623          ", cost.floorOfEip7623);
        console.log("  floor of EIP-7976          ", 64 * cost.callDataBytes);
        console.log("  whole gas, EIP-7623        ", cost.withFloorOfEip7623);
        console.log("  whole gas, EIP-7976        ", cost.withFloorOfEip7976);
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }

    /// A message or lines of the real length. No byte is zero, which is the dearest call
    /// data there is.
    function filled(uint256 length) internal pure returns (bytes memory message) {
        message = new bytes(length);
        for (uint256 place = 0; place < length; ++place) {
            message[place] = 0x5a;
        }
    }

    function leanSphincsSignatures(uint256 count) internal view returns (bytes memory block_) {
        bytes memory signature = vm.parseJsonBytes(
            vm.readFile("vectors/own-signatures.json"), ".signatures[0].signature"
        );
        for (uint256 seat = 0; seat < count; ++seat) {
            block_ = bytes.concat(block_, signature);
        }
    }

    /// The signatures of seats 0 to `count` - 1 over the first hash, each seat's own.
    function slhDsaSignatures(uint256 count) internal view returns (bytes memory block_) {
        string memory json = vm.readFile("vectors/backup-approval.json");
        for (uint256 seat = 0; seat < count; ++seat) {
            block_ = bytes.concat(
                block_, vm.parseJsonBytes(json, string.concat(entryPath(seat), ".signature"))
            );
        }
    }

    function entryPath(uint256 place) internal pure returns (string memory) {
        return string.concat(".signatures[", vm.toString(place), "]");
    }
}
