// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchValidatorSet} from "../src/SietchValidatorSet.sol";
import {RootAttestationDigest} from "../src/lib/RootAttestationDigest.sol";
import {BlsVerifier} from "../src/lib/BlsVerifier.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";
import {BlsAttestationFixture} from "./utils/BlsAttestationFixture.sol";

/// @dev External wrapper around the internal `BlsVerifier.verify` so the
///      Foundry test harness can pass `calldata` slices to the library.
contract BlsVerifierHarness {
    function verify(bytes32 message, bytes calldata signature, bytes memory pubkey)
        external
        view
        returns (bool)
    {
        return BlsVerifier.verify(message, signature, pubkey);
    }
}

/// @title  SietchBridgeBlsAttestationTest
/// @notice Behaviour pinning for the SIE-191 BLS-attested withdraw path.
///         Real BLS aggregate signatures cannot be produced inside Solidity,
///         so this suite covers everything *around* the pairing precompile:
///
///         - The attestation digest layout is keccak-stable across calls.
///         - The bridge rejects mismatched epochs before doing the precompile
///           call (cheap fast-fail; saves ~70k gas under load).
///         - The validator-set rotation contract enforces strict monotonicity.
///         - The bridge revert with `InvalidAttestation` when the BLS check
///           fails (we wire a placeholder pubkey, so any non-trivial sig will
///           be rejected).
///
///         End-to-end happy-path BLS verification lives in the Rust
///         differential test harness (`sietch-bindings::root_attestation::
///         tests::pairing_check_matches_commonware`) because we need real
///         Commonware crypto to generate the inputs.
contract SietchBridgeBlsAttestationTest is Test {
    SietchBridge internal bridge;
    SietchValidatorSet internal validatorSet;
    MockVerifier internal verifier;

    address internal owner = makeAddr("owner");
    address internal treasury = makeAddr("treasury");
    address internal recipient = makeAddr("recipient");

    bytes internal placeholderPubkey;

    function setUp() public {
        verifier = new MockVerifier();
        placeholderPubkey = new bytes(256);
        validatorSet = new SietchValidatorSet(owner, placeholderPubkey, 1);

        SietchBridge impl = new SietchBridge();
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (owner, address(verifier), treasury, address(validatorSet), 0.002 ether)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        bridge = SietchBridge(payable(address(proxy)));
    }

    function test_initial_state_after_deploy() public view {
        assertEq(address(bridge.validatorSet()), address(validatorSet));
        assertEq(bridge.domainTag(), RootAttestationDigest.DEFAULT_DOMAIN_TAG);
        assertEq(validatorSet.epoch(), 1);
        assertEq(validatorSet.aggPubkey().length, 256);
    }

    function test_digest_is_deterministic() public view {
        bytes32 root = keccak256("some-root");
        bytes32 d1 = RootAttestationDigest.digest(
            RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(bridge), block.chainid, 7, 123, root
        );
        bytes32 d2 = RootAttestationDigest.digest(
            RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(bridge), block.chainid, 7, 123, root
        );
        assertEq(d1, d2, "digest must be deterministic");
    }

    function test_digest_changes_with_each_field() public view {
        bytes32 root = keccak256("r");
        bytes32 base = RootAttestationDigest.digest(
            RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(bridge), block.chainid, 1, 1, root
        );
        // Each component must be load-bearing.
        assertNotEq(
            base,
            RootAttestationDigest.digest(
                bytes32(uint256(1)), address(bridge), block.chainid, 1, 1, root
            ),
            "domainTag is load-bearing"
        );
        assertNotEq(
            base,
            RootAttestationDigest.digest(
                RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(0xdEaD), block.chainid, 1, 1, root
            ),
            "bridge is load-bearing"
        );
        assertNotEq(
            base,
            RootAttestationDigest.digest(
                RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(bridge), 999, 1, 1, root
            ),
            "chainId is load-bearing"
        );
        assertNotEq(
            base,
            RootAttestationDigest.digest(
                RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(bridge), block.chainid, 2, 1, root
            ),
            "epoch is load-bearing"
        );
        assertNotEq(
            base,
            RootAttestationDigest.digest(
                RootAttestationDigest.DEFAULT_DOMAIN_TAG, address(bridge), block.chainid, 1, 2, root
            ),
            "height is load-bearing"
        );
        assertNotEq(
            base,
            RootAttestationDigest.digest(
                RootAttestationDigest.DEFAULT_DOMAIN_TAG,
                address(bridge),
                block.chainid,
                1,
                1,
                bytes32(0)
            ),
            "stateRoot is load-bearing"
        );
    }

    function test_withdraw_rejects_mismatched_epoch() public {
        uint256[4] memory pi =
            [uint256(1), uint256(uint256(keccak256("root"))), 1 ether, uint256(uint160(recipient))];
        // Sig length is enforced before pairing check, so any 128-byte buffer
        // is enough to push past the length gate and reach the epoch check.
        bytes memory sig = new bytes(128);
        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.EpochMismatch.selector, uint256(1), uint256(7))
        );
        // direct-withdraw-ok: the call must revert on the epoch check.
        bridge.withdraw(hex"deadbeef", pi, address(0), uint64(42), 7, sig);
    }

    function test_withdraw_rejects_zero_root() public {
        uint256[4] memory pi = [uint256(1), uint256(0), 1 ether, uint256(uint160(recipient))];
        bytes memory sig = new bytes(128);
        vm.expectRevert(SietchBridge.ZeroRoot.selector);
        // direct-withdraw-ok: the call must revert on a zero root.
        bridge.withdraw(hex"deadbeef", pi, address(0), uint64(42), 1, sig);
    }

    function test_withdraw_rejects_invalid_signature_length() public {
        uint256[4] memory pi =
            [uint256(1), uint256(uint256(keccak256("root"))), 1 ether, uint256(uint160(recipient))];
        bytes memory shortSig = new bytes(64);
        vm.expectRevert();
        // direct-withdraw-ok: the call must revert on a short signature.
        bridge.withdraw(hex"deadbeef", pi, address(0), uint64(42), 1, shortSig);
    }

    function test_validator_set_rotate_requires_monotonic_epoch() public {
        bytes memory newKey = new bytes(256);
        vm.prank(owner);
        validatorSet.rotate(newKey, 2);
        assertEq(validatorSet.epoch(), 2);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SietchValidatorSet.EpochNotMonotonic.selector, 2, 2));
        validatorSet.rotate(newKey, 2);

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SietchValidatorSet.EpochNotMonotonic.selector, 2, 1));
        validatorSet.rotate(newKey, 1);
    }

    function test_validator_set_rotate_owner_only() public {
        bytes memory newKey = new bytes(256);
        vm.prank(makeAddr("intruder"));
        vm.expectRevert();
        validatorSet.rotate(newKey, 5);
    }

    function test_validator_set_rejects_wrong_pubkey_length() public {
        bytes memory shortKey = new bytes(128);
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(SietchValidatorSet.InvalidPubkeyLength.selector, 128)
        );
        validatorSet.rotate(shortKey, 5);
    }

    /// @notice End-to-end smoke test for the EIP-2537 pairing path using a
    ///         real Commonware-generated keypair and signature. The vector
    ///         lives in `test/utils/BlsAttestationFixture.sol` and is
    ///         regenerated by the Rust test
    ///         `sietch-node::gen_keys::tests::print_bls_fixture_for_solidity`.
    /// @dev    Earlier tests in this file deliberately use a placeholder
    ///         pubkey so any non-trivial sig is rejected. This test wires up
    ///         a *real* committee key against the same digest and asserts the
    ///         precompile-backed verifier returns `true` -- the only test in
    ///         this suite that exercises hash-to-curve + pairing end-to-end
    ///         inside Solidity. Failure here means either the on-chain
    ///         hash-to-curve drifted from RFC 9380 (DST mismatch, padding
    ///         bug) or the off-chain decompression that produces fixture
    ///         hex disagrees with EIP-2537's `c0 || c1` ordering.
    function test_bls_verifier_accepts_real_aggregate_signature() public {
        SietchValidatorSet realSet =
            new SietchValidatorSet(owner, BlsAttestationFixture.AGG_PUBKEY, 1);
        assertEq(realSet.aggPubkey(), BlsAttestationFixture.AGG_PUBKEY, "pubkey stored intact");

        BlsVerifierHarness harness = new BlsVerifierHarness();
        bool ok = harness.verify(
            BlsAttestationFixture.MESSAGE,
            BlsAttestationFixture.AGG_SIG,
            BlsAttestationFixture.AGG_PUBKEY
        );
        assertTrue(ok, "BlsVerifier must accept the fixture aggregate signature");
    }

    /// @notice Negative control: flipping a single bit in the fixture
    ///         signature must drop the pairing result to `false`. If this
    ///         starts passing alongside the positive test the verifier is
    ///         degenerately accepting everything -- not a hypothetical, the
    ///         EIP-2537 pairing precompile has returned `1` on malformed
    ///         input on at least one historical client.
    function test_bls_verifier_rejects_tampered_signature() public {
        BlsVerifierHarness harness = new BlsVerifierHarness();
        bytes memory tampered = BlsAttestationFixture.AGG_SIG;
        // Flip the last byte of the Y coordinate (well inside the field,
        // well away from the leading zero pad, so the point fails the
        // pairing check rather than the encoding check).
        tampered[tampered.length - 1] = bytes1(uint8(tampered[tampered.length - 1]) ^ 0x01);

        // The precompile may either return 0 (valid encoding, wrong point)
        // or revert if the perturbed bytes happen to drop the point off the
        // curve / out of the subgroup. Both outcomes are acceptable failures.
        try harness.verify(
            BlsAttestationFixture.MESSAGE, tampered, BlsAttestationFixture.AGG_PUBKEY
        ) returns (
            bool ok
        ) {
            assertFalse(ok, "tampered signature must not verify");
        } catch {
            // Precompile rejected the malformed encoding -- also a pass.
        }
    }

    function test_set_validator_set_owner_only() public {
        SietchValidatorSet other = new SietchValidatorSet(owner, placeholderPubkey, 9);
        vm.prank(makeAddr("intruder"));
        vm.expectRevert();
        bridge.setValidatorSet(address(other));

        vm.prank(owner);
        bridge.setValidatorSet(address(other));
        assertEq(address(bridge.validatorSet()), address(other));
    }
}
