// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";

import {PinnedCode} from "../src/lib/PinnedCode.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract PinnedCodeHarness {
    function check(address target, bytes32 expectedHash) external view {
        PinnedCode.check(target, expectedHash);
    }

    function checkOwnCode(address target) external view {
        PinnedCode.checkOwnCode(target);
    }
}

contract LeanSphincsVerifierTest is Test {
    bytes32 internal constant VERIFIER_CODE_HASH =
        0x7f4f01064748f915da5d2761162d0899c90e50e4071630be24cde7e2200375ba;

    ILeanSphincs internal verifier;
    PinnedCodeHarness internal pinned;

    function setUp() public {
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(deployed != address(0), "verifier not deployed");
        verifier = ILeanSphincs(deployed);
        pinned = new PinnedCodeHarness();
    }

    function test_deployed_verifier_has_the_pinned_code_hash() public view {
        assertEq(address(verifier).codehash, VERIFIER_CODE_HASH);
        assertEq(LeanSphincs.RUNTIME_CODEHASH, VERIFIER_CODE_HASH);
    }

    function test_pinned_code_accepts_the_expected_code() public view {
        pinned.check(address(verifier), VERIFIER_CODE_HASH);
    }

    // Where code is missing or delegated, the address's own code hash is passed: the hash
    // comparison alone would accept it, so only the rule under test can refuse.

    function test_pinned_code_refuses_an_address_that_never_existed() public {
        address target = makeAddr("never existed");
        bytes32 ownHash = target.codehash;

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.NoCode.selector, target));
        pinned.check(target, ownHash);
    }

    function test_pinned_code_refuses_an_account_that_only_holds_ether() public {
        address target = makeAddr("holds ether");
        vm.deal(target, 1 ether);
        bytes32 ownHash = target.codehash;

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.NoCode.selector, target));
        pinned.check(target, ownHash);
    }

    function test_pinned_code_refuses_a_delegated_account() public {
        address account = delegatedAccount();
        bytes32 ownHash = keccak256(account.code);

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.DelegatedAccount.selector, account));
        pinned.check(account, ownHash);
    }

    function test_pinned_code_refuses_another_code_hash() public {
        address target = address(pinned);

        vm.expectRevert(
            abi.encodeWithSelector(
                PinnedCode.WrongCodeHash.selector, target, target.codehash, VERIFIER_CODE_HASH
            )
        );
        pinned.check(target, VERIFIER_CODE_HASH);
    }

    function test_pinned_code_names_missing_code_before_a_wrong_hash() public {
        address target = makeAddr("never existed");

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.NoCode.selector, target));
        pinned.check(target, VERIFIER_CODE_HASH);
    }

    function test_pinned_code_names_a_delegation_before_a_wrong_hash() public {
        address account = delegatedAccount();

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.DelegatedAccount.selector, account));
        pinned.check(account, VERIFIER_CODE_HASH);
    }

    function test_pinned_code_accepts_23_bytes_with_another_prefix() public {
        // Differs from a delegation in the third byte only.
        address target = deployRaw(abi.encodePacked(hex"ef0101", address(verifier)));
        assertEq(target.code.length, 23);

        pinned.check(target, target.codehash);
    }

    function test_pinned_code_accepts_the_delegation_prefix_with_another_length() public {
        address shorter = deployRaw(abi.encodePacked(hex"ef0100", bytes19(0)));
        address longer = deployRaw(abi.encodePacked(hex"ef0100", address(verifier), hex"00"));
        assertEq(shorter.code.length, 22);
        assertEq(longer.code.length, 24);

        pinned.check(shorter, shorter.codehash);
        pinned.check(longer, longer.codehash);
    }

    // `checkOwnCode` is the part of `check` for an address whose code hash nobody can know in
    // advance (SIE-256 rule 23).

    function test_the_own_code_check_accepts_deployed_code_whatever_its_hash() public view {
        pinned.checkOwnCode(address(verifier));
        pinned.checkOwnCode(address(pinned));
    }

    function test_the_own_code_check_refuses_an_address_that_never_existed() public {
        address target = makeAddr("never existed");

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.NoCode.selector, target));
        pinned.checkOwnCode(target);
    }

    function test_the_own_code_check_refuses_an_account_that_only_holds_ether() public {
        address target = makeAddr("holds ether");
        vm.deal(target, 1 ether);

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.NoCode.selector, target));
        pinned.checkOwnCode(target);
    }

    function test_the_own_code_check_refuses_a_delegated_account() public {
        address account = delegatedAccount();

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.DelegatedAccount.selector, account));
        pinned.checkOwnCode(account);
    }

    function test_verifier_returns_false_for_a_signature_of_zeros() public view {
        assertFalse(verifier.verify(new bytes(40), new bytes(40), new bytes(6772)));
    }

    function test_verifier_reverts_on_a_signature_one_byte_short() public {
        vm.expectRevert();
        verifier.verify(new bytes(40), new bytes(40), new bytes(6771));
    }

    function test_verifier_reverts_on_a_signature_one_byte_long() public {
        vm.expectRevert();
        verifier.verify(new bytes(40), new bytes(40), new bytes(6773));
    }

    /// Deploys exactly these bytes as code. The test EVM refuses to `etch` a near miss
    /// of a delegation, and London forbids new code that starts with 0xef (EIP-3541),
    /// so the deployment runs under Berlin.
    function deployRaw(bytes memory runtime) internal returns (address deployed) {
        require(runtime.length < 256, "length needs more than one byte");
        uint8 length = uint8(runtime.length);
        // CODECOPY the bytes behind these 12 and RETURN them.
        bytes memory initcode =
            abi.encodePacked(hex"60", length, hex"600c60003960", length, hex"6000f3", runtime);
        string memory evmVersion = vm.getEvmVersion();
        vm.setEvmVersion("berlin");
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        vm.setEvmVersion(evmVersion);
        require(deployed != address(0), "code not deployed");
    }

    /// A normal account that signed a real EIP-7702 delegation to the verifier.
    function delegatedAccount() internal returns (address account) {
        uint256 key;
        (account, key) = makeAddrAndKey("delegated");
        vm.signAndAttachDelegation(address(verifier), key);
        assertEq(account.code, abi.encodePacked(hex"ef0100", address(verifier)));
    }
}
