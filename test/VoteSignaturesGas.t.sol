// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";

import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {VoteSignaturesHarness} from "./VoteSignatures.t.sol";

/// The gas of whole checks of owner and watcher signatures, for SIE-582. Run with `-vv` to
/// read the numbers.
///
/// Each number is a lower bound for the call that will carry a vote. The harness reads
/// the 12 keys from its storage and checks the signatures, and nothing else of a vote is
/// here: it takes the message hash where the call takes the message, and it writes
/// nothing.
///
/// It is measured as in test/BackupApprovalGas.t.sol, whose comment explains the method
/// and whose first two tests show that it holds. In Forge's isolation mode, which the
/// last line of this comment sets, a `call` that a test makes is a transaction of its own
/// and `vm.lastCallGas` gives its whole gas: 21,000 + max(standard call data + execution,
/// floor of EIP-7623). A `staticcall` gives the execution gas alone. The whole gas with
/// the floor of EIP-7976, which is not in force, is worked out from the execution gas.
///
/// THE KEYS ARE TEST KEYS, AND THE LABEL IS NOT THAT OF A VOTE: test/VoteSignatures.t.sol
/// says why. The signatures are those of vectors/backup-approval.json over the label of a
/// root, 0x0501. The owners have the keys of its seats 0 to 6 and the watchers those of
/// its seats 7 to 11. The gas of one signature depends on its bytes, so other keys or
/// another message give other numbers.
/// forge-config: default.isolate = true
contract VoteSignaturesGasTest is Test {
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
    bytes2 internal constant LABEL_OF_THE_FILE = 0x0501;

    uint256 internal constant OWNER_SEATS = 7;
    uint256 internal constant WATCHER_SEATS = 5;

    VoteSignaturesHarness internal harness;

    function setUp() public {
        string memory json = vm.readFile("vectors/backup-approval.json");
        bytes32[7] memory ownerKeys;
        bytes32[5] memory watcherKeys;
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            ownerKeys[seat] = keyAt(json, seat);
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            watcherKeys[seat] = keyAt(json, OWNER_SEATS + seat);
        }
        harness = new VoteSignaturesHarness(new SlhDsaVerifier(), ownerKeys, watcherKeys);
    }

    // The call data is the selector (4), five words of 32 bytes for the arguments, and for
    // the signatures a word with the length and the bytes filled up to whole words.

    // One owner, as for a hold: 4 + 160 + (32 + 7,872) = 8,068.
    function test_1_signature_is_measured() public {
        Cost memory cost = measure(0x01, 0x00);

        assertEq(cost.callDataBytes, 8068);
        report("1 signature: owner 0", cost);
        assertBelowTheLimits(cost);
    }

    // 4 owners, as for a pause: 4 + 160 + (32 + 31,424) = 31,620.
    function test_4_signatures_are_measured() public {
        Cost memory cost = measure(0x0f, 0x00);

        assertEq(cost.callDataBytes, 31620);
        report("4 signatures: owners 0 to 3", cost);
        assertBelowTheLimits(cost);
    }

    // 3 owners and 3 watchers, the largest group of SIE-264: 4 + 160 + (32 + 47,136) =
    // 47,332.
    function test_6_signatures_are_measured() public {
        Cost memory cost = measure(0x07, 0x07);

        assertEq(cost.callDataBytes, 47332);
        report("6 signatures: owners 0 to 2, watchers 0 to 2", cost);
        assertBelowTheLimits(cost);
    }

    // 4 + 160 + (32 + 70,720) = 70,916.
    function test_9_signatures_stay_below_the_gas_limit() public {
        Cost memory cost = measure(0x7f, 0x03);

        assertEq(cost.callDataBytes, 70916);
        report("9 signatures: owners 0 to 6, watchers 0 and 1", cost);
        assertBelowTheLimits(cost);
    }

    // The same number with other signatures.
    function test_9_signatures_of_other_seats_stay_below_the_gas_limit() public {
        Cost memory cost = measure(0x0f, 0x1f);

        assertEq(cost.callDataBytes, 70916);
        report("9 signatures: owners 0 to 3, watchers 0 to 4", cost);
        assertBelowTheLimits(cost);
    }

    // 4 + 160 + (32 + 78,560) = 78,756. So 9 is the largest number that fits, and all 12
    // seats at once do not.
    function test_10_signatures_are_above_the_gas_limit() public {
        Cost memory cost = measure(0x7f, 0x07);

        assertEq(cost.callDataBytes, 78756);
        report("10 signatures: owners 0 to 6, watchers 0 to 2", cost);
        assertGt(cost.withFloorOfEip7623, GAS_LIMIT);
        assertGt(cost.withFloorOfEip7976, GAS_LIMIT);
    }

    /// Sends the check of these seats as a transaction, and once more as a static call
    /// for its execution gas.
    function measure(bytes1 owners, bytes1 watchers) internal returns (Cost memory cost) {
        bytes memory callData = abi.encodeCall(
            VoteSignaturesHarness.check,
            (LABEL_OF_THE_FILE, FIRST_HASH, owners, watchers, signaturesOf(owners, watchers))
        );
        uint256 zeroBytes = 0;
        for (uint256 place = 0; place < callData.length; ++place) {
            if (callData[place] == 0) ++zeroBytes;
        }
        uint256 otherBytes = callData.length - zeroBytes;
        cost.callDataBytes = callData.length;
        cost.standardCallData = 4 * zeroBytes + 16 * otherBytes;
        cost.floorOfEip7623 = 10 * zeroBytes + 40 * otherBytes;

        (bool accepted,) = address(harness).call(callData);
        Vm.Gas memory gas = vm.lastCallGas();
        assertTrue(accepted, "the measured call reverted");
        assertEq(gas.gasRefunded, 0);
        cost.withFloorOfEip7623 = gas.gasTotalUsed;

        (accepted,) = address(harness).staticcall(callData);
        gas = vm.lastCallGas();
        assertTrue(accepted, "the static call reverted");
        cost.execution = gas.gasTotalUsed;

        uint256 standard = cost.standardCallData + cost.execution;
        assertEq(cost.withFloorOfEip7623, 21000 + max(standard, cost.floorOfEip7623));
        cost.withFloorOfEip7976 = 21000 + max(standard, 64 * cost.callDataBytes);
    }

    function assertBelowTheLimits(Cost memory cost) internal pure {
        assertLt(cost.callDataBytes, CALL_DATA_LIMIT);
        assertLt(cost.withFloorOfEip7623, GAS_LIMIT);
        assertLt(cost.withFloorOfEip7976, GAS_LIMIT);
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

    /// The signatures over the first hash of the seats in the two maps: owners first,
    /// then watchers, each lowest seat first.
    function signaturesOf(bytes1 owners, bytes1 watchers)
        internal
        view
        returns (bytes memory signatures)
    {
        string memory json = vm.readFile("vectors/backup-approval.json");
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            if (uint8(owners) >> seat & 1 == 1) {
                signatures = bytes.concat(signatures, signatureAt(json, seat));
            }
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            if (uint8(watchers) >> seat & 1 == 1) {
                signatures = bytes.concat(signatures, signatureAt(json, OWNER_SEATS + seat));
            }
        }
    }

    function signatureAt(string memory json, uint256 place) internal pure returns (bytes memory) {
        return vm.parseJsonBytes(json, string.concat(entryPath(place), ".signature"));
    }

    function keyAt(string memory json, uint256 place) internal pure returns (bytes32) {
        return vm.parseJsonBytes32(json, string.concat(entryPath(place), ".publicKey"));
    }

    function entryPath(uint256 place) internal pure returns (string memory) {
        return string.concat(".signatures[", vm.toString(place), "]");
    }
}
