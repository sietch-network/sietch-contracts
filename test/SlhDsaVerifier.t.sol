// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {PinnedCode} from "../src/lib/PinnedCode.sol";
import {SignedBytes} from "../src/lib/SignedBytes.sol";
import {SlhDsaSha2128s} from "../src/lib/SlhDsaSha2128s.sol";
import {PinnedCodeHarness} from "./LeanSphincsVerifier.t.sol";
import {SlhDsaSha2128sHarness} from "./SlhDsaSha2128s.t.sol";

/// The signatures are our own, read from vectors/own-signatures.json. vectors/SOURCES.md
/// says how that file is made. Both verifiers are the code that is deployed.
contract SlhDsaVerifierTest is Test {
    struct Signed {
        bytes publicKey;
        bytes context;
        bytes2 label;
        bytes32 messageHash;
        bytes message;
        bytes signature;
    }

    // The place of each signature in the file. `load` compares the id it has there.
    uint256 internal constant LEAN_SPHINCS = 0;
    uint256 internal constant SLH_DSA = 1;
    uint256 internal constant OTHER_CONTEXT = 2;
    uint256 internal constant EMPTY_CONTEXT = 3;
    uint256 internal constant PRE_HASH = 4;

    SlhDsaVerifier internal verifier;
    ILeanSphincs internal leanSphincs;
    SlhDsaSha2128sHarness internal harness;
    PinnedCodeHarness internal pinned;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(deployed != address(0), "leanSPHINCS not deployed");
        leanSphincs = ILeanSphincs(deployed);
        harness = new SlhDsaSha2128sHarness();
        pinned = new PinnedCodeHarness();
    }

    function test_the_signed_bytes_of_each_label_and_hash_in_the_file_are_its_message()
        public
        view
    {
        string[5] memory ids = [
            "lean-sphincs",
            "slh-dsa-context-sietch",
            "slh-dsa-context-other",
            "slh-dsa-context-empty",
            "slh-dsa-pre-hash-sha-256"
        ];
        for (uint256 place = 0; place < ids.length; ++place) {
            Signed memory signed = load(place, ids[place]);
            assertEq(signed.label, bytes2(0x0501), ids[place]);
            assertEq(signed.message.length, 40, ids[place]);
            assertEq(SignedBytes.encode(signed.label, signed.messageHash), signed.message);
        }
        assertFalse(vm.keyExistsJson(vectors(), entryPath(ids.length)));
    }

    function test_own_slh_dsa_signature_is_accepted() public view {
        Signed memory signed = load(SLH_DSA, "slh-dsa-context-sietch");
        assertEq(signed.context, "SIETCH");

        assertTrue(verifier.verify(signed.publicKey, signed.message, signed.signature));
    }

    function test_own_lean_sphincs_signature_is_accepted() public view {
        Signed memory signed = load(LEAN_SPHINCS, "lean-sphincs");

        assertTrue(leanSphincs.verify(signed.publicKey, signed.message, signed.signature));
    }

    // A signature made another way is first shown to be a good one of its kind: the
    // library accepts it with its own context, or as the message of its mode. Only then
    // does the refusal by the contract say something.

    function test_a_signature_with_another_context_is_refused() public view {
        Signed memory good = load(SLH_DSA, "slh-dsa-context-sietch");
        Signed memory other = load(OTHER_CONTEXT, "slh-dsa-context-other");
        assertEq(other.publicKey, good.publicKey);
        assertEq(other.message, good.message);
        assertEq(other.context, "sietch");
        assertTrue(harness.verify(other.publicKey, other.context, other.message, other.signature));

        assertFalse(verifier.verify(other.publicKey, other.message, other.signature));
    }

    function test_a_signature_with_an_empty_context_is_refused() public view {
        Signed memory good = load(SLH_DSA, "slh-dsa-context-sietch");
        Signed memory empty = load(EMPTY_CONTEXT, "slh-dsa-context-empty");
        assertEq(empty.publicKey, good.publicKey);
        assertEq(empty.message, good.message);
        assertEq(empty.context.length, 0);
        assertTrue(harness.verify(empty.publicKey, "", empty.message, empty.signature));

        assertFalse(verifier.verify(empty.publicKey, empty.message, empty.signature));
    }

    function test_a_signature_in_pre_hash_mode_is_refused() public view {
        Signed memory good = load(SLH_DSA, "slh-dsa-context-sietch");
        Signed memory preHash = load(PRE_HASH, "slh-dsa-pre-hash-sha-256");
        assertEq(preHash.publicKey, good.publicKey);
        assertEq(preHash.message, good.message);
        assertEq(preHash.context, "SIETCH");
        // FIPS 205, algorithm 25, for SHA-256: 1, the length of the context, the context,
        // the OID of SHA-256 and the SHA-256 of the message.
        bytes memory encoded = abi.encodePacked(
            hex"01", hex"06", "SIETCH", hex"0609608648016503040201", sha256(preHash.message)
        );
        assertTrue(harness.verifyInternal(preHash.publicKey, encoded, preHash.signature));

        assertFalse(verifier.verify(preHash.publicKey, preHash.message, preHash.signature));
    }

    // Label 0x0501 is a root and 0x0502 a Quick batch.

    function test_own_slh_dsa_signature_for_a_root_is_refused_for_a_quick_batch() public view {
        Signed memory signed = ownSlhDsa();
        bytes memory shown = quickBatchWithTheHashOf(signed);

        assertFalse(verifier.verify(signed.publicKey, shown, signed.signature));
    }

    function test_own_lean_sphincs_signature_for_a_root_is_refused_for_a_quick_batch() public view {
        Signed memory signed = ownLeanSphincs();
        bytes memory shown = quickBatchWithTheHashOf(signed);

        assertFalse(leanSphincs.verify(signed.publicKey, shown, signed.signature));
    }

    function test_own_slh_dsa_signature_with_a_changed_message_byte_is_refused() public view {
        Signed memory signed = ownSlhDsa();
        uint256 tried;
        for (uint256 place = 0; place < signed.message.length; ++place) {
            bytes1 bit = bytes1(uint8(1 << (place % 8)));
            signed.message[place] ^= bit;
            assertFalse(verifier.verify(signed.publicKey, signed.message, signed.signature));
            signed.message[place] ^= bit;
            ++tried;
        }
        assertEq(tried, 40);
    }

    function test_own_lean_sphincs_signature_with_a_changed_message_byte_is_refused() public view {
        Signed memory signed = ownLeanSphincs();
        uint256 tried;
        for (uint256 place = 0; place < signed.message.length; ++place) {
            bytes1 bit = bytes1(uint8(1 << (place % 8)));
            signed.message[place] ^= bit;
            assertFalse(leanSphincs.verify(signed.publicKey, signed.message, signed.signature));
            signed.message[place] ^= bit;
            ++tried;
        }
        assertEq(tried, 40);
    }

    // The tests of the SLH-DSA lengths run with the SHA-256 of test/SlhDsaSha2128s.t.sol,
    // which gives every question the answer below. That file says why a signature of any
    // content is then accepted with this key, so that only the length can still refuse.
    // Each test first shows that the right lengths are accepted.

    bytes32 internal constant ANSWER =
        hex"5d1e0c47a93b62f8840b7e2c91d3a600f1e2d3c4b50000000000000000003d2e";
    bytes internal constant KEY_FOR_ANSWER =
        hex"0f1e2d3c4b5a69788796a5b4c3d2e1f05d1e0c47a93b62f8840b7e2c91d3a600";

    function test_a_message_of_39_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);

        assertTrue(verifier.verify(KEY_FOR_ANSWER, new bytes(40), signature));
        assertFalse(verifier.verify(KEY_FOR_ANSWER, new bytes(39), signature));
    }

    function test_a_message_of_41_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);

        assertTrue(verifier.verify(KEY_FOR_ANSWER, new bytes(40), signature));
        assertFalse(verifier.verify(KEY_FOR_ANSWER, new bytes(41), signature));
    }

    function test_a_key_of_31_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);
        bytes memory shorter = withoutTheLastByte(KEY_FOR_ANSWER);
        assertEq(shorter.length, 31);

        assertTrue(verifier.verify(KEY_FOR_ANSWER, new bytes(40), signature));
        assertFalse(verifier.verify(shorter, new bytes(40), signature));
    }

    function test_a_key_of_33_bytes_is_refused() public {
        answerEveryHashAlike();
        bytes memory signature = new bytes(7856);
        bytes memory longer = abi.encodePacked(KEY_FOR_ANSWER, hex"00");
        assertEq(longer.length, 33);

        assertTrue(verifier.verify(KEY_FOR_ANSWER, new bytes(40), signature));
        assertFalse(verifier.verify(longer, new bytes(40), signature));
    }

    function test_a_signature_of_7855_bytes_is_refused() public {
        answerEveryHashAlike();

        assertTrue(verifier.verify(KEY_FOR_ANSWER, new bytes(40), new bytes(7856)));
        assertFalse(verifier.verify(KEY_FOR_ANSWER, new bytes(40), new bytes(7855)));
    }

    function test_a_signature_of_7857_bytes_is_refused() public {
        answerEveryHashAlike();

        assertTrue(verifier.verify(KEY_FOR_ANSWER, new bytes(40), new bytes(7856)));
        assertFalse(verifier.verify(KEY_FOR_ANSWER, new bytes(40), new bytes(7857)));
    }

    // leanSPHINCS reverts on a wrong length. test/LeanSphincsVerifier.t.sol has the
    // lengths of the signature.

    function test_lean_sphincs_reverts_on_a_key_one_byte_short() public {
        Signed memory signed = ownLeanSphincs();
        bytes memory shorter = withoutTheLastByte(signed.publicKey);
        assertEq(shorter.length, 39);

        vm.expectRevert();
        leanSphincs.verify(shorter, signed.message, signed.signature);
    }

    function test_lean_sphincs_reverts_on_a_key_one_byte_long() public {
        Signed memory signed = ownLeanSphincs();
        bytes memory longer = abi.encodePacked(signed.publicKey, hex"00");
        assertEq(longer.length, 41);

        vm.expectRevert();
        leanSphincs.verify(longer, signed.message, signed.signature);
    }

    function test_lean_sphincs_reverts_on_a_message_one_byte_short() public {
        Signed memory signed = ownLeanSphincs();
        bytes memory shorter = withoutTheLastByte(signed.message);
        assertEq(shorter.length, 39);

        vm.expectRevert();
        leanSphincs.verify(signed.publicKey, shorter, signed.signature);
    }

    function test_lean_sphincs_reverts_on_a_message_one_byte_long() public {
        Signed memory signed = ownLeanSphincs();
        bytes memory longer = abi.encodePacked(signed.message, hex"00");
        assertEq(longer.length, 41);

        vm.expectRevert();
        leanSphincs.verify(signed.publicKey, longer, signed.signature);
    }

    function test_a_failing_precompile_reverts_and_is_not_a_refusal() public {
        Signed memory signed = ownSlhDsa();
        vm.mockCallRevert(address(2), bytes(""), bytes(""));

        vm.expectRevert(SlhDsaSha2128s.Sha256PrecompileFailed.selector);
        verifier.verify(signed.publicKey, signed.message, signed.signature);
    }

    // Whoever deploys a root contract or a vault gives this hash as an input (SIE-256
    // comment of 26 December 2026, 02:52 UTC). The compiler's metadata hash is part of the
    // code, so a change to the source text, also to a comment, or to a setting fails here.
    // The remappings are such a setting. `foundry.toml` lets Forge add none of its own: those
    // of 1.8.6-dev held the folder of the checkout, and no value could be pinned.
    function test_the_deployed_verifier_has_the_pinned_code_hash() public view {
        assertEq(
            address(verifier).codehash,
            0x93913366416085eda5ba83df99feeea546044c57f6a3885b8d35fa39de328d44
        );
    }

    // The code hash depends on the compiler settings and on the source text, so it is
    // read from the deployed contract.

    function test_pinned_code_accepts_another_deployment_of_the_verifier() public {
        address second = address(new SlhDsaVerifier());
        assertTrue(second != address(verifier));

        pinned.check(second, address(verifier).codehash);
    }

    function test_pinned_code_refuses_the_verifier_with_another_code_hash() public {
        address target = address(verifier);
        bytes32 expected = address(leanSphincs).codehash;

        vm.expectRevert(
            abi.encodeWithSelector(
                PinnedCode.WrongCodeHash.selector, target, target.codehash, expected
            )
        );
        pinned.check(target, expected);
    }

    function test_pinned_code_refuses_other_code_in_place_of_the_verifier() public {
        address other = address(leanSphincs);
        bytes32 expected = address(verifier).codehash;

        vm.expectRevert(
            abi.encodeWithSelector(
                PinnedCode.WrongCodeHash.selector, other, other.codehash, expected
            )
        );
        pinned.check(other, expected);
    }

    // The compiler lists the library's error in the ABI of the contract that can revert
    // with it, so the ABI has two entries.
    function test_the_abi_is_the_view_function_verify_and_the_error_of_the_precompile()
        public
        view
    {
        string memory artifact = vm.readFile("out/SlhDsaVerifier.sol/SlhDsaVerifier.json");
        uint256 functions;
        uint256 errors;
        uint256 entries;
        for (; vm.keyExistsJson(artifact, abiPath(entries, "")); ++entries) {
            string memory kind = vm.parseJsonString(artifact, abiPath(entries, ".type"));
            string memory name = vm.parseJsonString(artifact, abiPath(entries, ".name"));
            if (keccak256(bytes(kind)) == keccak256("function")) {
                assertEq(name, "verify");
                assertEq(vm.parseJsonString(artifact, abiPath(entries, ".stateMutability")), "view");
                ++functions;
            } else {
                assertEq(kind, "error");
                assertEq(name, "Sha256PrecompileFailed");
                ++errors;
            }
        }
        assertEq(functions, 1);
        assertEq(errors, 1);
        assertEq(entries, 2);
        // The selector of the leanSPHINCS verifier.
        assertEq(SlhDsaVerifier.verify.selector, bytes4(0xde8f50a1));
        assertEq(SlhDsaVerifier.verify.selector, ILeanSphincs.verify.selector);
    }

    function test_the_storage_layout_is_empty() public view {
        string memory artifact = vm.readFile("out/SlhDsaVerifier.sol/SlhDsaVerifier.json");

        assertTrue(vm.keyExistsJson(artifact, ".storageLayout.storage"));
        assertFalse(vm.keyExistsJson(artifact, ".storageLayout.storage[0]"));
    }

    function test_a_call_with_ether_is_refused() public {
        Signed memory signed = ownSlhDsa();
        bytes memory call = abi.encodeCall(
            SlhDsaVerifier.verify, (signed.publicKey, signed.message, signed.signature)
        );
        (bool answered, bytes memory answer) = address(verifier).call(call);
        assertTrue(answered);
        assertTrue(abi.decode(answer, (bool)));

        (answered,) = address(verifier).call{value: 1}(call);

        assertFalse(answered);
        assertEq(address(verifier).balance, 0);
    }

    function test_a_call_with_empty_data_is_refused() public {
        (bool answered,) = address(verifier).call("");

        assertFalse(answered);
    }

    function test_a_call_with_an_unknown_selector_is_refused() public {
        Signed memory signed = ownSlhDsa();
        bytes memory call = abi.encodeCall(
            SlhDsaVerifier.verify, (signed.publicKey, signed.message, signed.signature)
        );
        // The right arguments behind a selector that differs in one bit.
        call[3] ^= 0x01;

        (bool answered,) = address(verifier).call(call);

        assertFalse(answered);
    }

    function answerEveryHashAlike() internal {
        vm.mockCall(address(2), bytes(""), abi.encode(ANSWER));
    }

    /// Our SLH-DSA signature, after showing that the contract accepts it.
    function ownSlhDsa() internal view returns (Signed memory signed) {
        signed = load(SLH_DSA, "slh-dsa-context-sietch");
        assertTrue(verifier.verify(signed.publicKey, signed.message, signed.signature));
    }

    /// Our leanSPHINCS signature, after showing that its verifier accepts it.
    function ownLeanSphincs() internal view returns (Signed memory signed) {
        signed = load(LEAN_SPHINCS, "lean-sphincs");
        assertTrue(leanSphincs.verify(signed.publicKey, signed.message, signed.signature));
    }

    /// The signed bytes of a Quick batch with the message hash of `signed`: its own
    /// message with the second byte of the label changed.
    function quickBatchWithTheHashOf(Signed memory signed)
        internal
        pure
        returns (bytes memory shown)
    {
        assertEq(signed.label, bytes2(0x0501));
        shown = SignedBytes.encode(0x0502, signed.messageHash);
        bytes memory changed = bytes.concat(signed.message);
        changed[7] = 0x02;
        assertEq(shown, changed);
    }

    function withoutTheLastByte(bytes memory whole) internal pure returns (bytes memory part) {
        part = new bytes(whole.length - 1);
        for (uint256 place = 0; place < part.length; ++place) {
            part[place] = whole[place];
        }
    }

    function vectors() internal view returns (string memory) {
        return vm.readFile("vectors/own-signatures.json");
    }

    function abiPath(uint256 entry, string memory field) internal pure returns (string memory) {
        return string.concat(".abi[", vm.toString(entry), "]", field);
    }

    function entryPath(uint256 place) internal pure returns (string memory) {
        return string.concat(".signatures[", vm.toString(place), "]");
    }

    function load(uint256 place, string memory id) internal view returns (Signed memory signed) {
        string memory json = vectors();
        string memory path = entryPath(place);
        assertEq(vm.parseJsonString(json, string.concat(path, ".id")), id);
        signed.publicKey = vm.parseJsonBytes(json, string.concat(path, ".publicKey"));
        bytes memory label = vm.parseJsonBytes(json, string.concat(path, ".label"));
        assertEq(label.length, 2);
        signed.label = bytes2(label);
        signed.messageHash = vm.parseJsonBytes32(json, string.concat(path, ".messageHash"));
        signed.message = vm.parseJsonBytes(json, string.concat(path, ".message"));
        signed.signature = vm.parseJsonBytes(json, string.concat(path, ".signature"));
        // leanSPHINCS has its context built in.
        if (place != LEAN_SPHINCS) {
            signed.context = vm.parseJsonBytes(json, string.concat(path, ".context"));
        }
    }
}
