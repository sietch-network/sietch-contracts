// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Checks vectors/validator-approvals.json: our own whole approvals of a root and of a
/// Quick batch by one sample validator set, signed with leanSPHINCS, and their refused
/// forms (SIE-552). vectors/SOURCES.md says how the file is made.
///
/// No code under src/ is tested or used here. The signed bytes and the rules of a seat
/// map are written out from ADR-101 section 9, and every signature is checked by the
/// copied verifier, deployed from its init code and compared with its pinned code hash.
contract ValidatorApprovalVectorsTest is Test, VectorCases {
    /// Forge gives the values of a JSON object in the alphabetical order of its keys,
    /// whatever their order in the file, so the fields of `Seat` and of `Signature` stand
    /// in that order. A whole list is then read in one call.
    struct Seat {
        bytes leanSphincsKey;
        bytes32 slhDsaKey;
    }

    struct Signature {
        string id;
        bytes label;
        bytes message;
        bytes32 messageHash;
        string seat;
        bytes signature;
    }

    /// Read value by value, because only a refused approval has `refused` and `madeFrom`.
    /// Both are empty for a good one.
    struct Approval {
        string id;
        bytes2 label;
        string messageCase;
        bytes32 messageHash;
        /// The 4-byte map: the lowest bit is seat 0.
        uint32 seats;
        /// The ids of the signatures in the order of the block.
        string[] signatures;
        string refused;
        string madeFrom;
    }

    bytes32 internal constant VERIFIER_CODE_HASH =
        0x7f4f01064748f915da5d2761162d0899c90e50e4071630be24cde7e2200375ba;

    bytes2 internal constant ROOT = 0x0501;
    bytes2 internal constant QUICK_BATCH = 0x0502;
    bytes2 internal constant VALIDATOR_CHANGE = 0x0504;

    uint256 internal constant SEATS = 20;
    uint256 internal constant FILLED_SEATS = 18;
    uint256 internal constant SIGNATURE_LENGTH = 6772;

    uint32 internal constant SEAT_3 = 1 << 3;
    uint32 internal constant SEAT_17 = 1 << 17;
    uint32 internal constant SEAT_18 = 1 << 18;
    uint32 internal constant BIT_20 = 1 << 20;

    // The four rules that refuse a whole approval, one bit each, for `faultsOf`.
    uint256 internal constant SEAT_COUNT = 1;
    uint256 internal constant BIT_ABOVE_19 = 2;
    uint256 internal constant EMPTY_SEAT = 4;
    uint256 internal constant SIGNATURE = 8;

    ILeanSphincs internal verifier;

    function setUp() public {
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        assertEq(deployed.codehash, VERIFIER_CODE_HASH);
        verifier = ILeanSphincs(deployed);
    }

    // ---- The signatures

    function test_each_of_the_33_signatures_is_valid_for_the_key_of_its_seat() public view {
        string memory json = file();
        Seat[] memory seats = seatsOf(json);
        Signature[] memory signatures = signaturesOf(json);

        assertEq(signatures.length, 33);
        for (uint256 i; i < signatures.length; ++i) {
            Signature memory entry = signatures[i];
            assertEq(entry.message, signedBytes(labelOf(entry), entry.messageHash), entry.id);
            assertEq(entry.signature.length, SIGNATURE_LENGTH, entry.id);
            assertTrue(
                verifier.verify(keyOf(seats, entry), entry.message, entry.signature), entry.id
            );
        }
    }

    function test_no_signature_is_valid_under_the_other_label_of_the_two() public view {
        string memory json = file();
        Seat[] memory seats = seatsOf(json);
        Signature[] memory signatures = signaturesOf(json);

        assertEq(signatures.length, 33);
        for (uint256 i; i < signatures.length; ++i) {
            Signature memory entry = signatures[i];
            bytes2 label = labelOf(entry);
            assertTrue(label == ROOT || label == QUICK_BATCH, entry.id);
            bytes memory signed = signedBytes(label == ROOT ? QUICK_BATCH : ROOT, entry.messageHash);
            assertFalse(verifier.verify(keyOf(seats, entry), signed, entry.signature), entry.id);
        }
    }

    function test_the_signatures_stand_once_each_those_of_the_root_first_in_the_order_of_their_seats()
        public
        view
    {
        string memory json = file();
        Signature[] memory signatures = signaturesOf(json);
        Approval[] memory approvals = approvalsOf(json);

        // 15 over the root: its 14 seats and seat 3, which the approval of 15 seats adds.
        // 18 over the Quick batch: every filled seat, seat 3 for the approval of 18.
        assertEq(signatures.length, 33);
        uint256 place;
        for (uint256 seat; seat < FILLED_SEATS; ++seat) {
            if ((rootSeats() | SEAT_3) >> seat & 1 == 0) continue;
            assertEntry(signatures[place++], "root", seat, ROOT, approvals[0].messageHash);
        }
        assertEq(place, 15);
        for (uint256 seat; seat < FILLED_SEATS; ++seat) {
            assertEntry(
                signatures[place++], "quick-batch", seat, QUICK_BATCH, approvals[1].messageHash
            );
        }
        assertEq(place, 33);

        for (uint256 i = 1; i < signatures.length; ++i) {
            for (uint256 other; other < i; ++other) {
                assertTrue(
                    keccak256(signatures[i].signature) != keccak256(signatures[other].signature),
                    signatures[i].id
                );
            }
        }
    }

    // ---- The message hashes

    function test_the_vectors_published_cases_give_the_message_hashes_and_the_signed_bytes()
        public
        view
    {
        string memory published = vm.readFile("vectors/sietch-vectors.json");
        VectorCase[] memory roots = casesOf(published, "0x0501");
        VectorCase[] memory quickBatches = casesOf(published, "0x0502");
        string memory json = file();
        Signature[] memory signatures = signaturesOf(json);
        Approval[] memory approvals = approvalsOf(json);

        bool[] memory compared = new bool[](signatures.length);
        for (uint256 i; i < approvals.length; ++i) {
            Approval memory approval = approvals[i];
            (bool isRoot, VectorCase memory named) =
                caseOf(roots, quickBatches, approval.messageCase);
            assertEq(abi.encodePacked(approval.messageHash), named.result, approval.id);
            // A refused approval may show the hash under another label: that is its fault.
            if (bytes(approval.refused).length == 0) {
                assertEq(approval.label, isRoot ? ROOT : QUICK_BATCH, approval.id);
            }

            bytes memory signed = vm.parseJsonBytes(published, string.concat(named.at, ".signed"));
            for (uint256 place; place < approval.signatures.length; ++place) {
                uint256 number = numberOf(signatures, approval.signatures[place]);
                assertEq(signatures[number].message, signed, approval.id);
                assertEq(signatures[number].messageHash, approval.messageHash, approval.id);
                compared[number] = true;
            }
        }
        for (uint256 number; number < compared.length; ++number) {
            assertTrue(compared[number], signatures[number].id);
        }
        assertEq(compared.length, 33);
    }

    // ---- The seats

    function test_seats_0_to_17_hold_both_keys_seats_18_and_19_none_and_no_key_stands_twice()
        public
        view
    {
        Seat[] memory seats = seatsOf(file());

        assertEq(seats.length, SEATS);
        for (uint256 seat; seat < SEATS; ++seat) {
            string memory name = vm.toString(seat);
            assertEq(seats[seat].leanSphincsKey.length, 40, name);
            assertEq(isZero(seats[seat].leanSphincsKey), seat >= FILLED_SEATS, name);
            assertEq(seats[seat].slhDsaKey == 0, seat >= FILLED_SEATS, name);
        }
        for (uint256 seat = 1; seat < FILLED_SEATS; ++seat) {
            for (uint256 other; other < seat; ++other) {
                string memory name = vm.toString(seat);
                assertTrue(
                    keccak256(seats[seat].leanSphincsKey) != keccak256(seats[other].leanSphincsKey),
                    name
                );
                assertTrue(seats[seat].slhDsaKey != seats[other].slhDsaKey, name);
            }
        }
    }

    function test_the_slh_dsa_keys_of_seats_0_to_13_are_those_of_the_backup_approval() public view {
        Seat[] memory seats = seatsOf(file());
        string memory backup = vm.readFile("vectors/backup-approval.json");

        // The first 14 entries of that file are seats 0 to 13, each with its key.
        for (uint256 seat; seat < 14; ++seat) {
            string memory at = string.concat(".signatures[", vm.toString(seat), "]");
            assertEq(vm.parseJsonUint(backup, string.concat(at, ".seat")), seat, at);
            assertEq(
                seats[seat].slhDsaKey,
                vm.parseJsonBytes32(backup, string.concat(at, ".publicKey")),
                at
            );
        }
    }

    // ---- The approvals

    function test_the_approvals_stand_in_the_order_of_the_issue_with_its_seats() public view {
        Approval[] memory approvals = approvalsOf(file());
        uint32 root = rootSeats();
        uint32 quickBatch = quickBatchSeats();

        assertEq(approvals.length, 13);
        assertApproval(approvals[0], "root", ROOT, "root-normal", "", "");
        assertApproval(approvals[1], "quick-batch", QUICK_BATCH, "quick-batch-2", "", "");
        assertApproval(approvals[2], "root-13-seats", ROOT, "root-normal", "seats", "root");
        assertApproval(approvals[3], "root-15-seats", ROOT, "root-normal", "seats", "root");
        assertApproval(
            approvals[4],
            "quick-batch-16-seats",
            QUICK_BATCH,
            "quick-batch-2",
            "seats",
            "quick-batch"
        );
        assertApproval(
            approvals[5],
            "quick-batch-18-seats",
            QUICK_BATCH,
            "quick-batch-2",
            "seats",
            "quick-batch"
        );
        assertApproval(approvals[6], "root-swapped", ROOT, "root-normal", "signature", "root");
        assertApproval(
            approvals[7],
            "quick-batch-swapped",
            QUICK_BATCH,
            "quick-batch-2",
            "signature",
            "quick-batch"
        );
        assertApproval(approvals[8], "root-bit-20", ROOT, "root-normal", "seats", "root");
        assertApproval(
            approvals[9], "quick-batch-bit-20", QUICK_BATCH, "quick-batch-2", "seats", "quick-batch"
        );
        assertApproval(approvals[10], "root-empty-seat", ROOT, "root-normal", "seats", "root");
        assertApproval(
            approvals[11],
            "quick-batch-empty-seat",
            QUICK_BATCH,
            "quick-batch-2",
            "seats",
            "quick-batch"
        );
        assertApproval(
            approvals[12], "root-label-0504", VALIDATOR_CHANGE, "root-normal", "signature", "root"
        );

        assertEq(approvals[0].seats, root);
        assertEq(approvals[1].seats, quickBatch);
        // The issue does not say which seat is left out.
        assertEq(bits(approvals[2].seats), 13);
        assertEq(approvals[2].seats & ~root, 0);
        assertEq(approvals[3].seats, root | SEAT_3);
        assertEq(bits(approvals[4].seats), 16);
        assertEq(approvals[4].seats & ~quickBatch, 0);
        assertEq(approvals[5].seats, quickBatch | SEAT_3);
        assertEq(approvals[6].seats, root);
        assertEq(approvals[7].seats, quickBatch);
        assertEq(approvals[8].seats, root ^ SEAT_17 ^ BIT_20);
        assertEq(approvals[9].seats, quickBatch ^ SEAT_17 ^ BIT_20);
        assertEq(approvals[10].seats, root ^ SEAT_17 ^ SEAT_18);
        assertEq(approvals[11].seats, quickBatch ^ SEAT_17 ^ SEAT_18);
        assertEq(approvals[12].seats, root);
    }

    function test_the_two_good_approvals_have_their_signatures_lowest_seat_first_and_no_fault()
        public
        view
    {
        string memory json = file();
        Seat[] memory seats = seatsOf(json);
        Signature[] memory signatures = signaturesOf(json);
        Approval[] memory approvals = approvalsOf(json);

        uint256 good;
        for (uint256 i; i < approvals.length; ++i) {
            Approval memory approval = approvals[i];
            if (bytes(approval.refused).length != 0) continue;
            ++good;

            uint256 place;
            for (uint256 seat; seat < SEATS; ++seat) {
                if (approval.seats >> seat & 1 == 0) continue;
                assertEq(
                    approval.signatures[place++],
                    string.concat(approval.id, "-seat-", vm.toString(seat)),
                    approval.id
                );
            }
            assertEq(place, approval.signatures.length, approval.id);
            assertEq(faultsOf(seats, signatures, approval), 0, approval.id);
        }
        assertEq(good, 2);
    }

    function test_each_refused_approval_has_exactly_the_one_fault_that_its_reason_names()
        public
        view
    {
        string memory json = file();
        Seat[] memory seats = seatsOf(json);
        Signature[] memory signatures = signaturesOf(json);
        Approval[] memory approvals = approvalsOf(json);

        uint256 refusedOnes;
        for (uint256 i; i < approvals.length; ++i) {
            Approval memory refused = approvals[i];
            if (bytes(refused.refused).length == 0) continue;
            ++refusedOnes;

            uint256 fault = faultsOf(seats, signatures, refused);
            assertEq(refused.refused, fault == SIGNATURE ? "signature" : "seats", refused.id);

            // The test above shows that an approval without a reason has no fault.
            Approval memory good = approvals[approvalNumber(approvals, refused.madeFrom)];
            assertEq(good.refused, "", refused.id);
            assertEq(refused.messageCase, good.messageCase, refused.id);
            assertEq(refused.messageHash, good.messageHash, refused.id);
            assertOnlyTheFaultDiffers(fault, refused, good);
        }
        assertEq(refusedOnes, 11);
    }

    /// Which of the four rules an approval breaks, from its own values, the keys of the
    /// seats and the verifier: `SEAT_COUNT`, `BIT_ABOVE_19`, `EMPTY_SEAT` and `SIGNATURE`,
    /// one bit each.
    function faultsOf(Seat[] memory seats, Signature[] memory signatures, Approval memory approval)
        internal
        view
        returns (uint256 faults)
    {
        // A block holds one signature for each bit of its map, in a refused approval too:
        // none of them has a block of a wrong length as a second fault.
        assertEq(approval.signatures.length, bits(approval.seats), approval.id);

        if (bits(approval.seats) != seatsNeeded(approval.label)) faults |= SEAT_COUNT;
        if (approval.seats >> SEATS != 0) faults |= BIT_ABOVE_19;

        bytes memory signed = signedBytes(approval.label, approval.messageHash);
        uint256 place;
        for (uint256 bit; bit < 32; ++bit) {
            if (approval.seats >> bit & 1 == 0) continue;
            uint256 number = numberOf(signatures, approval.signatures[place++]);
            // A signature is wrong for a key. A bit from 20 on names no seat, and an empty
            // seat holds no key, so nothing is there to check the signature of that place
            // with: the map is refused, and the reason of such a case is `seats` alone.
            // Every other place of the same block is still checked with the key of its
            // seat, so the case has no wrong signature beside its map.
            if (bit >= SEATS) continue;
            if (isZero(seats[bit].leanSphincsKey)) {
                faults |= EMPTY_SEAT;
                continue;
            }
            if (!verifier.verify(seats[bit].leanSphincsKey, signed, signatures[number].signature)) {
                faults |= SIGNATURE;
            }
        }
    }

    /// What a refused approval differs in from the good one it is made from, for each of
    /// the four faults. It fails for an approval with no fault or with more than one.
    function assertOnlyTheFaultDiffers(uint256 fault, Approval memory refused, Approval memory good)
        internal
        pure
    {
        bool sameLabel = refused.label == good.label;
        bool sameBlock =
            keccak256(abi.encode(refused.signatures)) == keccak256(abi.encode(good.signatures));
        uint32 changedBits = refused.seats ^ good.seats;

        if (fault == SEAT_COUNT) {
            // One seat more or one less. `faultsOf` found no wrong signature, so the block
            // follows the map: it gained or lost the signature of that seat at its place.
            assertTrue(sameLabel, refused.id);
            assertEq(bits(changedBits), 1, refused.id);
        } else if (fault == BIT_ABOVE_19 || fault == EMPTY_SEAT) {
            // One seat of the good map gave its bit away, and the block is unchanged.
            assertTrue(sameLabel && sameBlock, refused.id);
            assertEq(bits(changedBits), 2, refused.id);
            assertEq(bits(changedBits & good.seats), 1, refused.id);
        } else if (fault == SIGNATURE && sameLabel) {
            assertEq(changedBits, 0, refused.id);
            assertTwoAreSwapped(refused.signatures, good.signatures, refused.id);
        } else if (fault == SIGNATURE) {
            // Another label alone: the signatures are good ones, made for the label of the
            // good approval.
            assertEq(changedBits, 0, refused.id);
            assertTrue(sameBlock, refused.id);
        } else {
            revert(string.concat(refused.id, ": not exactly one fault"));
        }
    }

    function assertTwoAreSwapped(string[] memory given, string[] memory good, string memory id)
        internal
        pure
    {
        assertEq(given.length, good.length, id);
        uint256 differing;
        uint256 first;
        uint256 second;
        for (uint256 place; place < good.length; ++place) {
            if (same(given[place], good[place])) continue;
            if (differing == 0) first = place;
            else second = place;
            ++differing;
        }
        assertEq(differing, 2, id);
        assertEq(given[first], good[second], id);
        assertEq(given[second], good[first], id);
    }

    function assertApproval(
        Approval memory approval,
        string memory id,
        bytes2 label,
        string memory messageCase,
        string memory refused,
        string memory madeFrom
    ) internal pure {
        assertEq(approval.id, id);
        assertEq(approval.label, label, id);
        assertEq(approval.messageCase, messageCase, id);
        assertEq(approval.refused, refused, id);
        assertEq(approval.madeFrom, madeFrom, id);
    }

    function assertEntry(
        Signature memory entry,
        string memory approval,
        uint256 seat,
        bytes2 label,
        bytes32 messageHash
    ) internal pure {
        string memory id = string.concat(approval, "-seat-", vm.toString(seat));
        assertEq(entry.id, id);
        assertEq(entry.seat, vm.toString(seat), id);
        assertEq(entry.label, abi.encodePacked(label), id);
        assertEq(entry.messageHash, messageHash, id);
    }

    /// ADR-101 section 9: exactly 14 seats for a root, 17 for a Quick batch, and 14
    /// validators for a validator change.
    function seatsNeeded(bytes2 label) internal pure returns (uint256) {
        if (label == ROOT || label == VALIDATOR_CHANGE) return 14;
        if (label == QUICK_BATCH) return 17;
        revert("no number of seats for this label");
    }

    /// The 40 bytes of ADR-101 section 9: ASCII `SIETCH`, the label, the message hash.
    function signedBytes(bytes2 label, bytes32 messageHash) internal pure returns (bytes memory) {
        return abi.encodePacked("SIETCH", label, messageHash);
    }

    /// The seats that sign the good root approval, as the issue lists them.
    function rootSeats() internal pure returns (uint32 map) {
        uint8[14] memory signers = [0, 1, 2, 4, 5, 7, 8, 9, 10, 12, 13, 15, 16, 17];
        for (uint256 i; i < signers.length; ++i) {
            map |= uint32(1) << signers[i];
        }
    }

    /// All of the seats 0 to 17 but seat 3.
    function quickBatchSeats() internal pure returns (uint32 map) {
        for (uint32 seat; seat < FILLED_SEATS; ++seat) {
            if (seat != 3) map |= uint32(1) << seat;
        }
    }

    function bits(uint32 map) internal pure returns (uint256 count) {
        for (; map != 0; map >>= 1) {
            count += map & 1;
        }
    }

    function isZero(bytes memory value) internal pure returns (bool) {
        return keccak256(value) == keccak256(new bytes(value.length));
    }

    function same(string memory one, string memory other) internal pure returns (bool) {
        return keccak256(bytes(one)) == keccak256(bytes(other));
    }

    function labelOf(Signature memory entry) internal pure returns (bytes2) {
        assertEq(entry.label.length, 2, entry.id);
        return bytes2(entry.label);
    }

    function keyOf(Seat[] memory seats, Signature memory entry)
        internal
        pure
        returns (bytes memory)
    {
        return seats[vm.parseUint(entry.seat)].leanSphincsKey;
    }

    function numberOf(Signature[] memory signatures, string memory id)
        internal
        pure
        returns (uint256)
    {
        for (uint256 number; number < signatures.length; ++number) {
            if (same(signatures[number].id, id)) return number;
        }
        revert(string.concat("no signature ", id));
    }

    function approvalNumber(Approval[] memory approvals, string memory id)
        internal
        pure
        returns (uint256)
    {
        for (uint256 number; number < approvals.length; ++number) {
            if (same(approvals[number].id, id)) return number;
        }
        revert(string.concat("no approval ", id));
    }

    /// The published case with this id, and whether it is one of a root. It is looked for
    /// among the cases of a root and of a Quick batch.
    function caseOf(VectorCase[] memory roots, VectorCase[] memory quickBatches, string memory id)
        internal
        pure
        returns (bool isRoot, VectorCase memory)
    {
        for (uint256 i; i < roots.length; ++i) {
            if (same(roots[i].id, id)) return (true, roots[i]);
        }
        for (uint256 i; i < quickBatches.length; ++i) {
            if (same(quickBatches[i].id, id)) return (false, quickBatches[i]);
        }
        revert(string.concat("no published case ", id));
    }

    function file() internal view returns (string memory) {
        return vm.readFile("vectors/validator-approvals.json");
    }

    function seatsOf(string memory json) internal pure returns (Seat[] memory) {
        return abi.decode(vm.parseJson(json, ".seats"), (Seat[]));
    }

    function signaturesOf(string memory json) internal pure returns (Signature[] memory) {
        return abi.decode(vm.parseJson(json, ".signatures"), (Signature[]));
    }

    function approvalsOf(string memory json) internal view returns (Approval[] memory approvals) {
        uint256 count;
        while (vm.keyExistsJson(json, approvalAt(count))) ++count;

        approvals = new Approval[](count);
        for (uint256 i; i < count; ++i) {
            string memory at = approvalAt(i);
            Approval memory approval = approvals[i];
            approval.id = vm.parseJsonString(json, string.concat(at, ".id"));
            approval.label =
                bytes2(exactly(vm.parseJsonBytes(json, string.concat(at, ".label")), 2));
            approval.messageCase = vm.parseJsonString(json, string.concat(at, ".messageCase"));
            approval.messageHash = vm.parseJsonBytes32(json, string.concat(at, ".messageHash"));
            approval.seats =
                uint32(bytes4(exactly(vm.parseJsonBytes(json, string.concat(at, ".seats")), 4)));
            approval.signatures = vm.parseJsonStringArray(json, string.concat(at, ".signatures"));

            bool refused = vm.keyExistsJson(json, string.concat(at, ".refused"));
            assertEq(vm.keyExistsJson(json, string.concat(at, ".madeFrom")), refused, at);
            if (!refused) continue;
            approval.refused = vm.parseJsonString(json, string.concat(at, ".refused"));
            approval.madeFrom = vm.parseJsonString(json, string.concat(at, ".madeFrom"));
            assertTrue(bytes(approval.refused).length != 0, at);
        }
    }

    function approvalAt(uint256 number) internal pure returns (string memory) {
        return string.concat(".approvals[", vm.toString(number), "]");
    }

    function exactly(bytes memory value, uint256 length) internal pure returns (bytes memory) {
        assertEq(value.length, length);
        return value;
    }
}
