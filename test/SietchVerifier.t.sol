// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SietchVerifier} from "../src/SietchVerifier.sol";

/// @notice Unit tests for the SietchVerifier wrapper contract.
/// These test the wrapper logic only — not real ZK proof verification.
/// Real proof verification is tested in the E2E Go integration test.
contract SietchVerifierTest is Test {
    /// @notice A mock inner verifier that always succeeds (returns without reverting).
    function _deployAlwaysSucceed() internal returns (address) {
        // Minimal bytecode: STOP (0x00) — returns successfully on any input.
        // Deploy: PUSH1 0x01, PUSH1 0x00, RETURN  (runtime = 0x00)
        bytes memory initcode = hex"60016000f3"; // deploys 0x00 as runtime
        address addr;
        assembly {
            addr := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(addr != address(0), "deploy failed");
        return addr;
    }

    /// @notice A mock inner verifier that always reverts.
    function _deployAlwaysRevert() internal returns (address) {
        address addr = address(0xBEEF);
        // REVERT opcode (0xfd) as the entire runtime bytecode.
        vm.etch(addr, hex"fd");
        return addr;
    }

    function test_constructorRejectsZeroAddress() public {
        vm.expectRevert(SietchVerifier.ZeroVerifierAddress.selector);
        new SietchVerifier(address(0));
    }

    function test_verifyProofDelegatesToInner() public {
        address inner = _deployAlwaysSucceed();
        SietchVerifier wrapper = new SietchVerifier(inner);

        uint256[4] memory pi = [uint256(1), uint256(2), uint256(3), uint256(4)];
        bool result = wrapper.verifyProof(hex"deadbeef", pi);
        assertTrue(result, "wrapper should return true when inner succeeds");
    }

    function test_verifyProofReturnsFalseOnRevert() public {
        address inner = _deployAlwaysRevert();
        SietchVerifier wrapper = new SietchVerifier(inner);

        uint256[4] memory pi = [uint256(1), uint256(2), uint256(3), uint256(4)];
        bool result = wrapper.verifyProof(hex"deadbeef", pi);
        assertFalse(result, "wrapper should return false when inner reverts");
    }

    function test_innerVerifierIsImmutable() public {
        address inner = _deployAlwaysSucceed();
        SietchVerifier wrapper = new SietchVerifier(inner);
        assertEq(wrapper.INNER_VERIFIER(), inner);
    }
}
