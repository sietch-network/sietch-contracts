// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
// Imported so the artifact `deployCodeTo` loads is always compiled.
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchValidatorSet} from "../src/SietchValidatorSet.sol";
import {SealedRootDigest} from "../src/lib/SealedRootDigest.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";
import {SealedRootFixture} from "./utils/SealedRootFixture.sol";

/// @title  SietchBridgeSealedRootTest
/// @notice ADR-032 sealed-root registry and the sealed withdraw path, against
///         real BLS signatures. The proxy is deployed at the fixture bridge
///         address so both fixtures' digests bind to it.
contract SietchBridgeSealedRootTest is Test {
    SietchBridge internal bridge;
    SietchValidatorSet internal validatorSet;

    address internal owner = makeAddr("owner");
    address internal treasury = makeAddr("treasury");
    address internal recipient = makeAddr("recipient");

    function setUp() public {
        vm.chainId(31_337);
        MockVerifier verifier = new MockVerifier();
        validatorSet = new SietchValidatorSet(owner, SealedRootFixture.AGG_PUBKEY, 1);

        SietchBridge impl = new SietchBridge();
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (owner, address(verifier), treasury, address(validatorSet), 0.002 ether)
        );
        deployCodeTo(
            "ERC1967Proxy.sol:ERC1967Proxy",
            abi.encode(address(impl), initData),
            SealedRootFixture.BRIDGE
        );
        assertGt(address(SealedRootFixture.BRIDGE).code.length, 0, type(ERC1967Proxy).name);
        bridge = SietchBridge(payable(SealedRootFixture.BRIDGE));

        vm.deal(address(this), 100 ether);
        bridge.deposit{value: 10 ether}(bytes32(uint256(1)));
    }

    function _registerTree0() internal {
        bridge.registerSealedRoot(
            SealedRootFixture.TREE0_ID,
            SealedRootFixture.TREE0_ROOT,
            SealedRootFixture.TREE0_HEIGHT,
            SealedRootFixture.EPOCH,
            SealedRootFixture.TREE0_SIG
        );
    }

    function _inputs(uint256 nullifier, bytes32 root) internal view returns (uint256[4] memory) {
        return [nullifier, uint256(root), 1 ether, uint256(uint160(recipient))];
    }

    function test_digest_matches_rust_vector() public pure {
        assertEq(
            SealedRootDigest.digest(
                SealedRootFixture.BRIDGE,
                31_337,
                SealedRootFixture.EPOCH,
                SealedRootFixture.TREE0_ID,
                SealedRootFixture.TREE0_HEIGHT,
                SealedRootFixture.TREE0_ROOT
            ),
            SealedRootFixture.TREE0_DIGEST
        );
    }

    function test_register_in_order() public {
        vm.expectEmit(true, true, false, true, address(bridge));
        emit SietchBridge.SealedRootRegistered(
            0, SealedRootFixture.TREE0_ROOT, SealedRootFixture.TREE0_HEIGHT, 1
        );
        _registerTree0();
        bridge.registerSealedRoot(
            SealedRootFixture.TREE1_ID,
            SealedRootFixture.TREE1_ROOT,
            SealedRootFixture.TREE1_HEIGHT,
            SealedRootFixture.EPOCH,
            SealedRootFixture.TREE1_SIG
        );
        assertEq(bridge.sealedTreeCount(), 2);
        assertEq(bridge.sealedRoots(SealedRootFixture.TREE0_ROOT), 1);
        assertEq(bridge.sealedRoots(SealedRootFixture.TREE1_ROOT), 2);
    }

    function test_register_rejects_bad_signature() public {
        vm.expectRevert(SietchBridge.InvalidAttestation.selector);
        bridge.registerSealedRoot(
            SealedRootFixture.TREE0_ID,
            SealedRootFixture.TREE0_ROOT,
            SealedRootFixture.TREE0_HEIGHT,
            SealedRootFixture.EPOCH,
            SealedRootFixture.TREE1_SIG
        );
    }

    /// A per-block state-root attestation must not register as a sealed root.
    function test_register_rejects_state_root_attestation() public {
        vm.expectRevert(SietchBridge.InvalidAttestation.selector);
        bridge.registerSealedRoot(
            0,
            SealedRootFixture.ATTESTED_ROOT,
            SealedRootFixture.ATTESTED_HEIGHT,
            1,
            SealedRootFixture.ATTESTED_SIG
        );
    }

    function test_register_rejects_out_of_order_tree() public {
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.SealedTreeOutOfOrder.selector, 0, 1));
        bridge.registerSealedRoot(
            SealedRootFixture.TREE1_ID,
            SealedRootFixture.TREE1_ROOT,
            SealedRootFixture.TREE1_HEIGHT,
            SealedRootFixture.EPOCH,
            SealedRootFixture.TREE1_SIG
        );
    }

    function test_register_rejects_reregistration() public {
        _registerTree0();
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchBridge.SealedRootAlreadyRegistered.selector, SealedRootFixture.TREE0_ROOT
            )
        );
        _registerTree0();
    }

    function test_register_rejects_stale_epoch() public {
        vm.prank(owner);
        validatorSet.rotate(SealedRootFixture.AGG_PUBKEY, 2);
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.EpochMismatch.selector, 2, 1));
        _registerTree0();
    }

    function test_register_rejects_zero_root() public {
        vm.expectRevert(SietchBridge.ZeroRoot.selector);
        bridge.registerSealedRoot(0, bytes32(0), 1, 1, SealedRootFixture.TREE0_SIG);
    }

    /// Sealed roots stay spendable after rotation and never move the public
    /// root or the escape-hatch clock.
    function test_sealed_withdraw_after_rotation() public {
        _registerTree0();
        vm.prank(owner);
        validatorSet.rotate(new bytes(256), 2);

        uint256 lastUpdate = bridge.lastStateRootUpdate();
        vm.warp(block.timestamp + 1 days);
        uint256 before = recipient.balance;
        // direct-withdraw-ok: sealed path ignores the attestation arguments.
        bridge.withdraw(hex"", _inputs(7, SealedRootFixture.TREE0_ROOT), address(0), 0, 0, hex"");

        assertEq(recipient.balance, before + 1 ether);
        assertTrue(bridge.nullifiers(bytes32(uint256(7))));
        assertEq(bridge.stateRoot(), bytes32(0));
        assertEq(bridge.lastStateRootUpdate(), lastUpdate);
    }

    function test_unregistered_root_still_requires_attestation() public {
        vm.expectRevert(SietchBridge.InvalidAttestation.selector);
        // direct-withdraw-ok: asserting the attested path still gates unknown roots.
        bridge.withdraw(
            hex"", _inputs(7, SealedRootFixture.TREE1_ROOT), address(0), 1, 1, new bytes(128)
        );
    }

    function test_nullifier_is_shared_across_sealed_and_attested_paths() public {
        _registerTree0();
        // direct-withdraw-ok: sealed spend.
        bridge.withdraw(hex"", _inputs(9, SealedRootFixture.TREE0_ROOT), address(0), 0, 0, hex"");

        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.NullifierAlreadySpent.selector, bytes32(uint256(9)))
        );
        // direct-withdraw-ok: attested re-spend of the same nullifier.
        bridge.withdraw(
            hex"",
            _inputs(9, SealedRootFixture.ATTESTED_ROOT),
            address(0),
            SealedRootFixture.ATTESTED_HEIGHT,
            1,
            SealedRootFixture.ATTESTED_SIG
        );
    }

    function test_gas_withdraw_sealed() public {
        _registerTree0();
        // direct-withdraw-ok: gas snapshot of the sealed path.
        bridge.withdraw(hex"", _inputs(11, SealedRootFixture.TREE0_ROOT), address(0), 0, 0, hex"");
    }

    function test_gas_withdraw_attested() public {
        // direct-withdraw-ok: gas snapshot of the attested path.
        bridge.withdraw(
            hex"",
            _inputs(11, SealedRootFixture.ATTESTED_ROOT),
            address(0),
            SealedRootFixture.ATTESTED_HEIGHT,
            1,
            SealedRootFixture.ATTESTED_SIG
        );
        assertEq(bridge.stateRoot(), SealedRootFixture.ATTESTED_ROOT);
    }
}
