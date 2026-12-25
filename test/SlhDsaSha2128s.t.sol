// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {SlhDsaSha2128s} from "../src/lib/SlhDsaSha2128s.sol";

/// Gives the internal library a call of its own, so that a test can limit its gas and
/// expect its revert.
contract SlhDsaSha2128sHarness {
    function verify(
        bytes calldata publicKey,
        bytes memory context,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool) {
        return SlhDsaSha2128s.verify(publicKey, context, message, signature);
    }

    function verifyInternal(
        bytes calldata publicKey,
        bytes memory message,
        bytes calldata signature
    ) external view returns (bool) {
        return SlhDsaSha2128s.verifyInternal(publicKey, message, signature);
    }
}

/// The expected results are NIST's, read from vectors/nist-slh-dsa-sha2-128s.json.
/// vectors/SOURCES.md says where that file comes from.
contract SlhDsaSha2128sTest is Test {
    struct Case {
        uint256 number;
        bool accepted;
        bytes publicKey;
        bytes context;
        bytes message;
        bytes signature;
    }

    // The place of each of NIST's groups in the file. A test that reads a group first
    // compares the number NIST gave it.
    uint256 internal constant PURE = 0;
    uint256 internal constant PRE_HASH = 1;
    uint256 internal constant INTERNAL = 2;

    SlhDsaSha2128sHarness internal harness;

    function setUp() public {
        harness = new SlhDsaSha2128sHarness();
    }

    function test_nists_cases_for_the_pure_interface_get_nists_results() public view {
        string memory json = vectors();
        assertEq(groupNumber(json, PURE), 19);
        uint256 cases = countCases(json, PURE);
        uint256 accepted;
        for (uint256 place = 0; place < cases; ++place) {
            Case memory c = loadCase(json, PURE, place);
            assertEq(verify(c), c.accepted, vm.toString(c.number));
            if (c.accepted) ++accepted;
        }
        assertEq(cases, 14);
        assertEq(accepted, 2);
    }

    function test_nists_cases_for_the_internal_interface_get_nists_results() public view {
        string memory json = vectors();
        assertEq(groupNumber(json, INTERNAL), 31);
        uint256 cases = countCases(json, INTERNAL);
        uint256 accepted;
        for (uint256 place = 0; place < cases; ++place) {
            Case memory c = loadCase(json, INTERNAL, place);
            assertEq(
                harness.verifyInternal(c.publicKey, c.message, c.signature),
                c.accepted,
                vm.toString(c.number)
            );
            if (c.accepted) ++accepted;
        }
        assertEq(cases, 14);
        assertEq(accepted, 2);
    }

    function test_nists_good_pre_hash_cases_are_refused_as_pure_signatures() public view {
        string memory json = vectors();
        assertEq(groupNumber(json, PRE_HASH), 20);
        Case memory first = loadCase(json, PRE_HASH, 4);
        Case memory second = loadCase(json, PRE_HASH, 6);
        assertEq(first.number, 271);
        assertEq(second.number, 273);
        assertTrue(first.accepted);
        assertTrue(second.accepted);

        assertFalse(verify(first));
        assertFalse(verify(second));
    }

    // Case 258 with one bit changed in one byte, for every byte of the key, the context,
    // the message and the signature: 32 + 216 + 762 + 7,856 = 8,866 checks. One test stops
    // at about 1.07 billion gas, so the message takes two tests and the signature 16.

    function test_case_258_with_a_changed_key_byte_is_refused() public view {
        Case memory good = goodCase();
        assertEq(refusedChanges(good, good.publicKey, 0, good.publicKey.length), 32);
    }

    function test_case_258_with_a_changed_context_byte_is_refused() public view {
        Case memory good = goodCase();
        assertEq(refusedChanges(good, good.context, 0, good.context.length), 216);
    }

    function test_case_258_with_a_changed_message_byte_is_refused_part_1_of_2() public view {
        changedMessageBytesAreRefused(0);
    }

    function test_case_258_with_a_changed_message_byte_is_refused_part_2_of_2() public view {
        changedMessageBytesAreRefused(1);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_01_of_16() public view {
        changedSignatureBytesAreRefused(0);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_02_of_16() public view {
        changedSignatureBytesAreRefused(1);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_03_of_16() public view {
        changedSignatureBytesAreRefused(2);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_04_of_16() public view {
        changedSignatureBytesAreRefused(3);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_05_of_16() public view {
        changedSignatureBytesAreRefused(4);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_06_of_16() public view {
        changedSignatureBytesAreRefused(5);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_07_of_16() public view {
        changedSignatureBytesAreRefused(6);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_08_of_16() public view {
        changedSignatureBytesAreRefused(7);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_09_of_16() public view {
        changedSignatureBytesAreRefused(8);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_10_of_16() public view {
        changedSignatureBytesAreRefused(9);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_11_of_16() public view {
        changedSignatureBytesAreRefused(10);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_12_of_16() public view {
        changedSignatureBytesAreRefused(11);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_13_of_16() public view {
        changedSignatureBytesAreRefused(12);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_14_of_16() public view {
        changedSignatureBytesAreRefused(13);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_15_of_16() public view {
        changedSignatureBytesAreRefused(14);
    }

    function test_case_258_with_a_changed_signature_byte_is_refused_part_16_of_16() public view {
        changedSignatureBytesAreRefused(15);
    }

    function test_case_258_with_an_empty_context_is_refused() public view {
        Case memory good = goodCase();
        good.context = "";

        assertFalse(verify(good));
    }

    function test_case_258_with_one_context_byte_more_is_refused() public view {
        Case memory good = goodCase();
        good.context = abi.encodePacked(good.context, hex"00");
        assertEq(good.context.length, 217);

        assertFalse(verify(good));
    }

    function test_case_258_with_one_context_byte_less_is_refused() public view {
        Case memory good = goodCase();
        bytes memory context = good.context;
        assembly ("memory-safe") {
            mstore(context, sub(mload(context), 1))
        }
        assertEq(good.context.length, 215);

        assertFalse(verify(good));
    }

    // A call with too little gas makes the precompile fail. Such a failure must never
    // turn into the answer yes.

    function test_case_258_is_not_accepted_with_less_gas_than_it_needs() public view {
        Case memory good = goodCase();
        uint256 need = smallestAcceptedGas(good);

        for (uint256 part = 0; part < 64; ++part) {
            assertFalse(acceptedWith(good, need * part / 64), vm.toString(part));
        }
        assertFalse(acceptedWith(good, need - 1));
        assertTrue(acceptedWith(good, need));
    }

    function test_case_254_is_not_accepted_with_any_gas() public view {
        Case memory good = goodCase();
        Case memory bad = loadCase(vectors(), PURE, 1);
        assertEq(bad.number, 254);
        assertFalse(bad.accepted);
        assertEq(bad.signature.length, 7856);
        uint256 before = gasleft();
        verify(good);
        uint256 spent = before - gasleft();

        // From no gas to twice what the good case took.
        for (uint256 part = 0; part <= 128; ++part) {
            assertFalse(acceptedWith(bad, spent * part / 64), vm.toString(part));
        }
        // At the top of that range the check ran to its end and said no.
        assertFalse(
            harness.verify{gas: 2 * spent}(bad.publicKey, bad.context, bad.message, bad.signature)
        );
    }

    // The tests of the lengths and of the root run with a SHA-256 that gives every question
    // the same answer. Every root then comes out as the first 16 bytes of that answer, so
    // with a key that ends in them a signature of any content is accepted, and only the
    // rule under test can still refuse. Each test first shows that the right key and the
    // right lengths are accepted.
    // The last of the 16 bytes is zero: a key cut short by it is not refused for its root.
    // Bytes 21 to 29 are zero as well. They are the tree and leaf index when the answer is
    // the digest of the message, so both are 0.

    bytes32 internal constant ANSWER =
        hex"5d1e0c47a93b62f8840b7e2c91d3a600f1e2d3c4b50000000000000000003d2e";
    bytes16 internal constant SEED_FOR_ANSWER = hex"0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    bytes internal constant KEY_FOR_ANSWER =
        hex"0f1e2d3c4b5a69788796a5b4c3d2e1f05d1e0c47a93b62f8840b7e2c91d3a600";

    function test_a_key_of_31_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);
        bytes memory shorter = hex"0f1e2d3c4b5a69788796a5b4c3d2e1f05d1e0c47a93b62f8840b7e2c91d3a6";
        assertEq(shorter.length, 31);

        assertTrue(harness.verify(KEY_FOR_ANSWER, "context", "message", signature));
        assertFalse(harness.verify(shorter, "context", "message", signature));
    }

    function test_a_key_of_33_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);
        bytes memory longer = abi.encodePacked(KEY_FOR_ANSWER, hex"00");
        assertEq(longer.length, 33);

        assertTrue(harness.verify(KEY_FOR_ANSWER, "context", "message", signature));
        assertFalse(harness.verify(longer, "context", "message", signature));
    }

    function test_a_signature_of_0_bytes_is_refused() public {
        answerEveryHashAlike();

        assertTrue(harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856)));
        assertFalse(harness.verify(KEY_FOR_ANSWER, "context", "message", ""));
    }

    function test_a_signature_of_7855_bytes_is_refused() public {
        answerEveryHashAlike();

        assertTrue(harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856)));
        assertFalse(harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7855)));
    }

    function test_a_signature_of_7857_bytes_is_refused() public {
        answerEveryHashAlike();

        assertTrue(harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856)));
        assertFalse(harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7857)));
    }

    function test_a_context_of_256_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);

        assertTrue(harness.verify(KEY_FOR_ANSWER, new bytes(255), "message", signature));
        assertFalse(harness.verify(KEY_FOR_ANSWER, new bytes(256), "message", signature));
    }

    function test_a_root_that_differs_from_the_key_in_one_bit_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);
        bytes memory key = KEY_FOR_ANSWER;
        assertTrue(harness.verify(key, "context", "message", signature));

        uint256 tried;
        for (uint256 bit = 0; bit < 128; ++bit) {
            bytes1 mask = bytes1(uint8(1 << (bit % 8)));
            key[16 + bit / 8] ^= mask;
            assertFalse(harness.verify(key, "context", "message", signature));
            key[16 + bit / 8] ^= mask;
            ++tried;
        }
        assertEq(tried, 128);
    }

    // The library calls the precompile from two places: one for the hash chains and one
    // for every other hash. In each test below the precompile goes wrong in one of the two
    // only. The hashes before it get ANSWER and the hashes after it are real, so without
    // the check under test the call ends with an answer and not with the error.
    //
    // First the place for every other hash, at the digest of the message.

    function test_a_precompile_failing_at_the_first_hash_reverts_even_if_it_answers_with_32_bytes()
        public
    {
        vm.mockCallRevert(address(2), messageDigestInput(), abi.encode(ANSWER));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856));
    }

    function test_a_precompile_that_answers_with_nothing_at_the_first_hash_reverts() public {
        vm.mockCall(address(2), messageDigestInput(), bytes(""));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856));
    }

    function test_a_precompile_that_answers_with_31_bytes_at_the_first_hash_reverts() public {
        vm.mockCall(address(2), messageDigestInput(), abi.encodePacked(bytes31(ANSWER)));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856));
    }

    // Then the place for the hash chains, at the first step of the first chain.

    function test_a_precompile_failing_in_a_chain_reverts_even_if_it_answers_with_32_bytes()
        public
    {
        answerAlikeBeforeTheFirstChain();
        vm.mockCallRevert(address(2), firstChainInput(), abi.encode(ANSWER));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856));
    }

    function test_a_precompile_that_answers_with_nothing_in_a_chain_reverts() public {
        answerAlikeBeforeTheFirstChain();
        vm.mockCall(address(2), firstChainInput(), bytes(""));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856));
    }

    function test_a_precompile_that_answers_with_31_bytes_in_a_chain_reverts() public {
        answerAlikeBeforeTheFirstChain();
        vm.mockCall(address(2), firstChainInput(), abi.encodePacked(bytes31(ANSWER)));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        harness.verify(KEY_FOR_ANSWER, "context", "message", new bytes(7856));
    }

    function answerEveryHashAlike() internal {
        vm.mockCall(address(2), bytes(""), abi.encode(ANSWER));
    }

    /// Gives ANSWER to the hashes that come before the first hash chain: the two of the
    /// message digest, and those of FORS, with address types 3 and 4.
    function answerAlikeBeforeTheFirstChain() internal {
        bytes memory answer = abi.encode(ANSWER);
        vm.mockCall(address(2), messageDigestInput(), answer);
        vm.mockCall(address(2), addressedInput(3), answer);
        vm.mockCall(address(2), addressedInput(4), answer);
    }

    // The three functions below give the start of a hash input when the key is
    // KEY_FOR_ANSWER, the signature is all zeros and the digest of the message is ANSWER.

    /// The start of both hashes of the message digest: R, then PK.seed.
    function messageDigestInput() internal pure returns (bytes memory) {
        return abi.encodePacked(bytes16(0), SEED_FOR_ANSWER);
    }

    /// The start of every input of F in the chains of the first WOTS+ key: address type 0.
    function firstChainInput() internal pure returns (bytes memory) {
        return addressedInput(0);
    }

    /// The start of a hash input of FIPS 205, section 11.2.1, up to the type of its
    /// address: PK.seed, 48 zero bytes, layer 0, tree 0, the type.
    function addressedInput(uint8 addressType) internal pure returns (bytes memory) {
        return abi.encodePacked(SEED_FOR_ANSWER, new bytes(48), bytes9(0), addressType);
    }

    function verify(Case memory c) internal view returns (bool) {
        return harness.verify(c.publicKey, c.context, c.message, c.signature);
    }

    /// Whether the check says yes when it is called with this much gas. A revert, for
    /// lack of gas or with the named error, is not a yes.
    function acceptedWith(Case memory c, uint256 gasLimit) internal view returns (bool) {
        try harness.verify{gas: gasLimit}(c.publicKey, c.context, c.message, c.signature) returns (
            bool accepted
        ) {
            return accepted;
        } catch {
            return false;
        }
    }

    /// The smallest amount of gas with which the check of an accepted case says yes.
    function smallestAcceptedGas(Case memory c) internal view returns (uint256 enough) {
        uint256 before = gasleft();
        verify(c);
        enough = 2 * (before - gasleft());
        assertTrue(acceptedWith(c, enough));
        uint256 tooLittle = 0;
        while (enough - tooLittle > 1) {
            uint256 middle = (enough + tooLittle) / 2;
            if (acceptedWith(c, middle)) enough = middle;
            else tooLittle = middle;
        }
    }

    /// NIST's case 258, a signature it accepts, after showing that the check accepts it.
    function goodCase() internal view returns (Case memory good) {
        good = loadCase(vectors(), PURE, 5);
        assertEq(good.number, 258);
        assertTrue(good.accepted);
        assertTrue(verify(good));
    }

    /// Changes one bit in each byte of `part` from place `from` up to `to` in turn, and
    /// expects a refusal each time. `part` is one of the byte strings of `good`, so the
    /// check sees the change, and no copy is made: memory would grow with every check.
    /// Returns how many changes were tried.
    function refusedChanges(Case memory good, bytes memory part, uint256 from, uint256 to)
        internal
        view
        returns (uint256 tried)
    {
        for (uint256 place = from; place < to; ++place) {
            bytes1 bit = bytes1(uint8(1 << (place % 8)));
            part[place] ^= bit;
            assertFalse(verify(good));
            part[place] ^= bit;
            ++tried;
        }
    }

    function changedMessageBytesAreRefused(uint256 part) internal view {
        Case memory good = goodCase();
        assertEq(good.message.length, 2 * 381);
        assertEq(refusedChanges(good, good.message, part * 381, (part + 1) * 381), 381);
    }

    function changedSignatureBytesAreRefused(uint256 part) internal view {
        Case memory good = goodCase();
        assertEq(good.signature.length, 16 * 491);
        assertEq(refusedChanges(good, good.signature, part * 491, (part + 1) * 491), 491);
    }

    function vectors() internal view returns (string memory) {
        return vm.readFile("vectors/nist-slh-dsa-sha2-128s.json");
    }

    function groupNumber(string memory json, uint256 group) internal pure returns (uint256) {
        return vm.parseUint(
            vm.parseJsonString(json, string.concat(".testGroups[", vm.toString(group), "].tgId"))
        );
    }

    function casePath(uint256 group, uint256 place) internal pure returns (string memory) {
        return
            string.concat(".testGroups[", vm.toString(group), "].tests[", vm.toString(place), "]");
    }

    function countCases(string memory json, uint256 group) internal view returns (uint256 cases) {
        while (vm.keyExistsJson(json, casePath(group, cases))) {
            ++cases;
        }
    }

    function loadCase(string memory json, uint256 group, uint256 place)
        internal
        pure
        returns (Case memory c)
    {
        string memory path = casePath(group, place);
        c.number = vm.parseUint(vm.parseJsonString(json, string.concat(path, ".tcId")));
        string memory result = vm.parseJsonString(json, string.concat(path, ".testPassed"));
        c.accepted = keccak256(bytes(result)) == keccak256("true");
        assertTrue(
            c.accepted || keccak256(bytes(result)) == keccak256("false"),
            "testPassed is neither true nor false"
        );
        c.publicKey = vm.parseJsonBytes(json, string.concat(path, ".pk"));
        c.message = vm.parseJsonBytes(json, string.concat(path, ".message"));
        c.signature = vm.parseJsonBytes(json, string.concat(path, ".signature"));
        // A case for the internal interface has no context.
        if (group != INTERNAL) {
            c.context = vm.parseJsonBytes(json, string.concat(path, ".context"));
        }
    }
}
