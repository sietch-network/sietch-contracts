// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";

/// Checks vectors/reserve-entries.json: our own whole entries of the SIETCH reserves, each
/// a message, a map of 1 byte and the SLH-DSA signatures behind it, and their refused
/// forms (SIE-558). vectors/SOURCES.md says how the file is made.
///
/// The signed bytes and the rules of an entry are written out from ADR-113 point 3, and
/// every signature is checked by the deployed SLH-DSA verifier. No contract reads these
/// messages, so nothing else under src/ is used. tools/vectors/test_reserve_entries.py
/// compares the messages with the published cases and with both vector programs.
contract ReserveEntryVectorsTest is Test {
    /// Forge gives the values of a JSON object in the alphabetical order of its keys,
    /// whatever their order in the file, so the fields of `Key`, `Reserve` and `Signature`
    /// stand in that order. A whole list is then read in one call.
    struct Key {
        string id;
        bytes32 slhDsaKey;
    }

    struct Reserve {
        /// The ids of its keys, place 0 first.
        string[] keys;
        string m;
        string n;
        string reserve;
    }

    struct Signature {
        string id;
        string key;
        bytes label;
        bytes message;
        bytes32 messageHash;
        bytes signature;
    }

    /// Read value by value, because only a refused entry has `refused`, `failure` and
    /// `madeFrom`. All three are empty for a good one.
    struct Entry {
        string id;
        string reserve;
        bytes2 label;
        bytes32 messageHash;
        /// The bytes of the message, for a list of new keys: those are the file's own
        /// messages. Empty for a payment, which is a published case.
        bytes message;
        /// The map of 1 byte: the lowest bit is place 0.
        uint256 map;
        /// The ids of the signatures in the order of the block.
        string[] signatures;
        string refused;
        string failure;
        string madeFrom;
    }

    struct File {
        string json;
        Reserve[] reserves;
        Key[] keys;
        Signature[] signatures;
        Entry[] entries;
    }

    bytes2 internal constant PAYMENT = 0x050f;
    bytes2 internal constant NEW_KEYS = 0x0510;
    bytes2 internal constant FEE_RATE = 0x0511;

    uint256 internal constant SIGNATURE_LENGTH = 7856;
    /// A list of new keys: the common head, then the number of keys, then the keys.
    uint256 internal constant HEAD = 88;
    uint256 internal constant KEY_LENGTH = 32;

    // The rules that refuse a whole entry, one bit each, for `faultsOf`.
    uint256 internal constant SIGNER_COUNT = 1;
    uint256 internal constant BIT_FROM_N_ON = 2;
    uint256 internal constant KEY_COUNT = 4;
    uint256 internal constant SIGNATURE = 8;
    uint256 internal constant LENGTH = 16;

    SlhDsaVerifier internal verifier;

    function setUp() public {
        verifier = new SlhDsaVerifier();
    }

    // ---- The signatures

    function test_each_of_the_32_signatures_is_valid_for_its_key_over_its_signed_bytes()
        public
        view
    {
        File memory file = load();

        assertEq(file.signatures.length, 32);
        for (uint256 i; i < file.signatures.length; ++i) {
            Signature memory entry = file.signatures[i];
            assertEq(entry.message, signedBytes(labelOf(entry), entry.messageHash), entry.id);
            assertEq(entry.signature.length, SIGNATURE_LENGTH, entry.id);
            assertTrue(
                verifier.verify(keyOf(file, entry.key), entry.message, entry.signature), entry.id
            );
        }
    }

    function test_no_signature_is_valid_under_another_of_the_three_labels() public view {
        File memory file = load();
        bytes2[3] memory labels = [PAYMENT, NEW_KEYS, FEE_RATE];

        assertEq(file.signatures.length, 32);
        for (uint256 i; i < file.signatures.length; ++i) {
            Signature memory entry = file.signatures[i];
            bytes memory key = keyOf(file, entry.key);
            uint256 others;
            for (uint256 number; number < labels.length; ++number) {
                if (labels[number] == labelOf(entry)) continue;
                bytes memory signed = signedBytes(labels[number], entry.messageHash);
                assertFalse(verifier.verify(key, signed, entry.signature), entry.id);
                ++others;
            }
            assertEq(others, 2, entry.id);
        }
    }

    // ---- The entries

    function test_the_four_good_entries_have_no_fault() public view {
        File memory file = load();

        uint256 good;
        for (uint256 i; i < file.entries.length; ++i) {
            Entry memory entry = file.entries[i];
            if (bytes(entry.refused).length != 0) continue;
            ++good;
            assertEq(faultsOf(file, entry), 0, entry.id);
        }
        assertEq(good, 4);
    }

    function test_each_refused_entry_has_exactly_the_one_fault_that_its_reason_names() public view {
        File memory file = load();

        uint256 refusedOnes;
        for (uint256 i; i < file.entries.length; ++i) {
            Entry memory refused = file.entries[i];
            if (bytes(refused.refused).length == 0) continue;
            ++refusedOnes;

            uint256 fault = faultsOf(file, refused);
            (string memory reason, string memory failure) = namesOf(fault, refused.id);
            assertEq(refused.refused, reason, refused.id);
            assertEq(refused.failure, failure, refused.id);

            // The test above shows that an entry without a reason has no fault.
            Entry memory good = entryOf(file, refused.madeFrom);
            assertEq(good.refused, "", refused.id);
            assertEq(refused.reserve, good.reserve, refused.id);
            assertEq(refused.label, good.label, refused.id);
            assertOnlyTheFaultDiffers(file, fault, refused, good);
        }
        assertEq(refusedOnes, 11);
    }

    /// Which rules of ADR-113 point 3 an entry breaks, from its own values, the M, N and
    /// keys of its reserve and the verifier, one bit each.
    function faultsOf(File memory file, Entry memory entry) internal view returns (uint256 faults) {
        Reserve memory reserve = reserveOf(file, entry.reserve);
        uint256 n = vm.parseUint(reserve.n);
        assertEq(reserve.keys.length, n, entry.id);
        uint256 newKeys = newKeysOf(entry);

        // "Number of keys. It must equal the N of this reserve."
        if (entry.label == NEW_KEYS && newKeys != n) faults |= KEY_COUNT;
        // "In a valid message bits from N on are zero and exactly M bits are set."
        if (bits(entry.map) != vm.parseUint(reserve.m)) faults |= SIGNER_COUNT;
        if (entry.map >> n != 0) faults |= BIT_FROM_N_ON;
        // One signature for each set bit and, for new keys, one for each key that the
        // message names. With another number the bytes do not fit: the entry cannot be
        // decoded, and no signature of it has a place to be checked at.
        if (entry.signatures.length != bits(entry.map) + newKeys) return faults | LENGTH;

        bytes memory signed = signedBytes(entry.label, entry.messageHash);
        uint256 place;
        for (uint256 bit; bit < 8; ++bit) {
            if (entry.map >> bit & 1 == 0) continue;
            string memory id = entry.signatures[place++];
            // A bit from N on names no key, so nothing is there to check the signature of
            // that place with: the map is refused, and the reason of such a case is `seats`
            // alone. Every other place is still checked with the key of its place.
            if (bit >= n) continue;
            if (!valid(file, keyOf(file, reserve.keys[bit]), signed, id)) faults |= SIGNATURE;
        }
        // "A new-keys message has N more signatures behind those, one by each new key, in
        // the order of the list in the message. They sign the same 40 bytes."
        for (uint256 number; number < newKeys; ++number) {
            bytes memory key = slice(entry.message, HEAD + 1 + KEY_LENGTH * number, KEY_LENGTH);
            if (!valid(file, key, signed, entry.signatures[place++])) faults |= SIGNATURE;
        }
    }

    /// The `refused` and the `failure` of an entry with this one fault. It fails for an
    /// entry with no fault or with more than one.
    function namesOf(uint256 fault, string memory id)
        internal
        pure
        returns (string memory, string memory)
    {
        if (fault == SIGNER_COUNT || fault == BIT_FROM_N_ON) return ("seats", "invalid");
        if (fault == SIGNATURE) return ("signature", "invalid");
        if (fault == KEY_COUNT) return ("key-count", "invalid");
        if (fault == LENGTH) return ("length", "undecodable");
        revert(string.concat(id, ": not exactly one fault"));
    }

    /// What a refused entry differs in from the good one it is made from, for the one fault
    /// that `namesOf` took. Both have the same reserve and the same label.
    function assertOnlyTheFaultDiffers(
        File memory file,
        uint256 fault,
        Entry memory refused,
        Entry memory good
    ) internal pure {
        bool sameBlock = keccak256(abi.encode(refused.signatures))
            == keccak256(abi.encode(good.signatures));
        uint256 changedBits = refused.map ^ good.map;

        if (fault == KEY_COUNT) {
            // Another list of keys behind the same head, and the shorter of the two lists
            // starts the longer one. `faultsOf` found every signature good.
            assertEq(changedBits, 0, refused.id);
            uint256 fewer =
                newKeysOf(refused) < newKeysOf(good) ? newKeysOf(refused) : newKeysOf(good);
            assertEq(slice(refused.message, 0, HEAD), slice(good.message, 0, HEAD), refused.id);
            assertEq(
                slice(refused.message, HEAD + 1, KEY_LENGTH * fewer),
                slice(good.message, HEAD + 1, KEY_LENGTH * fewer),
                refused.id
            );
            return;
        }

        // Every other fault leaves the message as it is.
        assertEq(refused.messageHash, good.messageHash, refused.id);
        if (fault == SIGNER_COUNT) {
            // One signer more or one less. `faultsOf` found no wrong signature, so the
            // block follows the map: it gained or lost the signature of that place.
            assertEq(bits(changedBits), 1, refused.id);
        } else if (fault == BIT_FROM_N_ON) {
            // One place of the good map gave its bit away, and the block is unchanged.
            assertTrue(sameBlock, refused.id);
            assertEq(bits(changedBits), 2, refused.id);
            assertEq(bits(changedBits & good.map), 1, refused.id);
        } else if (fault == SIGNATURE) {
            assertEq(changedBits, 0, refused.id);
            assertTwoAreSwappedOrOneHasAnotherLabel(file, refused, good);
        } else {
            // `LENGTH`, the one fault that is left: the block of the good entry without its
            // last signature, or with one more behind it.
            assertEq(changedBits, 0, refused.id);
            uint256 held = refused.signatures.length;
            uint256 wanted = good.signatures.length;
            assertTrue(held + 1 == wanted || held == wanted + 1, refused.id);
            for (uint256 place; place < held && place < wanted; ++place) {
                assertEq(refused.signatures[place], good.signatures[place], refused.id);
            }
        }
    }

    /// Two signatures of the good block have changed places, or one of them gave way to
    /// one of the same key over the same hash under another of the three labels.
    function assertTwoAreSwappedOrOneHasAnotherLabel(
        File memory file,
        Entry memory refused,
        Entry memory good
    ) internal pure {
        assertEq(refused.signatures.length, good.signatures.length, refused.id);
        uint256 differing;
        uint256 first;
        uint256 second;
        for (uint256 place; place < good.signatures.length; ++place) {
            if (same(refused.signatures[place], good.signatures[place])) continue;
            if (differing == 0) first = place;
            else second = place;
            ++differing;
        }
        if (differing == 2) {
            assertEq(refused.signatures[first], good.signatures[second], refused.id);
            assertEq(refused.signatures[second], good.signatures[first], refused.id);
            return;
        }
        assertEq(differing, 1, refused.id);
        Signature memory shown = signatureOf(file, refused.signatures[first]);
        Signature memory replaced = signatureOf(file, good.signatures[first]);
        assertEq(shown.key, replaced.key, refused.id);
        assertEq(shown.messageHash, replaced.messageHash, refused.id);
        assertEq(labelOf(replaced), good.label, refused.id);
        bytes2 other = labelOf(shown);
        assertTrue(other != good.label, refused.id);
        assertTrue(other == PAYMENT || other == NEW_KEYS || other == FEE_RATE, refused.id);
    }

    /// The number of keys that a list of new keys names at offset 88, and 0 for a payment.
    /// The bytes of a list must have the hash that the entry names.
    function newKeysOf(Entry memory entry) internal pure returns (uint256 count) {
        if (entry.label == PAYMENT) {
            assertEq(entry.message.length, 0, entry.id);
            return 0;
        }
        assertEq(entry.label, NEW_KEYS, entry.id);
        assertEq(keccak256(entry.message), entry.messageHash, entry.id);
        assertEq(bytes2(entry.message), NEW_KEYS, entry.id);
        count = uint8(entry.message[HEAD]);
        assertEq(entry.message.length, HEAD + 1 + KEY_LENGTH * count, entry.id);
    }

    function valid(File memory file, bytes memory key, bytes memory signed, string memory id)
        internal
        view
        returns (bool)
    {
        return verifier.verify(key, signed, signatureOf(file, id).signature);
    }

    /// The 40 bytes of ADR-101 section 9: ASCII `SIETCH`, the label, the message hash.
    function signedBytes(bytes2 label, bytes32 messageHash) internal pure returns (bytes memory) {
        return abi.encodePacked("SIETCH", label, messageHash);
    }

    function bits(uint256 map) internal pure returns (uint256 count) {
        for (; map != 0; map >>= 1) {
            count += map & 1;
        }
    }

    function slice(bytes memory value, uint256 start, uint256 length)
        internal
        pure
        returns (bytes memory part)
    {
        part = new bytes(length);
        for (uint256 i; i < length; ++i) {
            part[i] = value[start + i];
        }
    }

    function same(string memory one, string memory other) internal pure returns (bool) {
        return keccak256(bytes(one)) == keccak256(bytes(other));
    }

    function labelOf(Signature memory entry) internal pure returns (bytes2) {
        assertEq(entry.label.length, 2, entry.id);
        return bytes2(entry.label);
    }

    function keyOf(File memory file, string memory id) internal pure returns (bytes memory) {
        for (uint256 number; number < file.keys.length; ++number) {
            if (same(file.keys[number].id, id)) {
                return abi.encodePacked(file.keys[number].slhDsaKey);
            }
        }
        revert(string.concat("no key ", id));
    }

    function reserveOf(File memory file, string memory reserve)
        internal
        pure
        returns (Reserve memory)
    {
        for (uint256 number; number < file.reserves.length; ++number) {
            if (same(file.reserves[number].reserve, reserve)) return file.reserves[number];
        }
        revert(string.concat("no reserve ", reserve));
    }

    function signatureOf(File memory file, string memory id)
        internal
        pure
        returns (Signature memory)
    {
        for (uint256 number; number < file.signatures.length; ++number) {
            if (same(file.signatures[number].id, id)) return file.signatures[number];
        }
        revert(string.concat("no signature ", id));
    }

    function entryOf(File memory file, string memory id) internal pure returns (Entry memory) {
        for (uint256 number; number < file.entries.length; ++number) {
            if (same(file.entries[number].id, id)) return file.entries[number];
        }
        revert(string.concat("no entry ", id));
    }

    function load() internal view returns (File memory file) {
        file.json = vm.readFile("vectors/reserve-entries.json");
        file.reserves = abi.decode(vm.parseJson(file.json, ".reserves"), (Reserve[]));
        file.keys = abi.decode(vm.parseJson(file.json, ".keys"), (Key[]));
        file.signatures = abi.decode(vm.parseJson(file.json, ".signatures"), (Signature[]));

        uint256 count;
        while (vm.keyExistsJson(file.json, entryAt(count, ""))) ++count;
        file.entries = new Entry[](count);
        for (uint256 i; i < count; ++i) {
            file.entries[i] = entryAtPlace(file.json, i);
        }
    }

    function entryAtPlace(string memory json, uint256 number)
        internal
        view
        returns (Entry memory entry)
    {
        entry.id = vm.parseJsonString(json, entryAt(number, ".id"));
        entry.reserve = vm.parseJsonString(json, entryAt(number, ".reserve"));
        entry.label = bytes2(exactly(vm.parseJsonBytes(json, entryAt(number, ".label")), 2));
        entry.messageHash = vm.parseJsonBytes32(json, entryAt(number, ".messageHash"));
        entry.map = uint8(bytes1(exactly(vm.parseJsonBytes(json, entryAt(number, ".map")), 1)));
        entry.signatures = vm.parseJsonStringArray(json, entryAt(number, ".signatures"));

        // An entry names a published case in `messageCase`, or in `message` one of the
        // messages of this file.
        bool own = vm.keyExistsJson(json, entryAt(number, ".message"));
        assertEq(vm.keyExistsJson(json, entryAt(number, ".messageCase")), !own, entry.id);
        if (own) {
            entry.message = ownMessage(json, vm.parseJsonString(json, entryAt(number, ".message")));
        }

        bool refused = vm.keyExistsJson(json, entryAt(number, ".refused"));
        assertEq(vm.keyExistsJson(json, entryAt(number, ".failure")), refused, entry.id);
        assertEq(vm.keyExistsJson(json, entryAt(number, ".madeFrom")), refused, entry.id);
        if (!refused) return entry;
        entry.refused = vm.parseJsonString(json, entryAt(number, ".refused"));
        entry.failure = vm.parseJsonString(json, entryAt(number, ".failure"));
        entry.madeFrom = vm.parseJsonString(json, entryAt(number, ".madeFrom"));
        assertTrue(bytes(entry.refused).length != 0, entry.id);
    }

    function ownMessage(string memory json, string memory id) internal view returns (bytes memory) {
        for (uint256 number; vm.keyExistsJson(json, messageAt(number, "")); ++number) {
            if (same(vm.parseJsonString(json, messageAt(number, ".id")), id)) {
                return vm.parseJsonBytes(json, messageAt(number, ".bytes"));
            }
        }
        revert(string.concat("no message ", id));
    }

    function entryAt(uint256 number, string memory field) internal pure returns (string memory) {
        return string.concat(".entries[", vm.toString(number), "]", field);
    }

    function messageAt(uint256 number, string memory field) internal pure returns (string memory) {
        return string.concat(".messages[", vm.toString(number), "]", field);
    }

    function exactly(bytes memory value, uint256 length) internal pure returns (bytes memory) {
        assertEq(value.length, length);
        return value;
    }
}
