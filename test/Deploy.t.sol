// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";
import {DeployScript} from "../script/Deploy.s.sol";

// forge-lint: disable-start(unsafe-cheatcode)
contract DeployScriptTest is Test {
    uint256 internal constant DEPLOYER_KEY =
        0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    /// Set every env var the deploy script reads. Must be called at the top
    /// of every test -- vm.setEnv mutates the host process across tests.
    function _env() internal {
        address deployerAddr = vm.addr(DEPLOYER_KEY);
        vm.deal(deployerAddr, 100 ether);

        vm.setEnv("PRIVATE_KEY", vm.toString(DEPLOYER_KEY));
        vm.setEnv("VERIFIER_BYTECODE", vm.toString(type(MockVerifier).creationCode));
        vm.setEnv("OWNER_ADDRESS", vm.toString(deployerAddr));
        vm.setEnv("TREASURY_ADDRESS", vm.toString(deployerAddr));
        vm.setEnv("EXIT_RESERVE_PER_DEPOSIT", vm.toString(uint256(0.002 ether)));
        // SIE-191: leave VALIDATOR_AGG_PUBKEY unset so the deploy script seeds
        // the placeholder (256 zero bytes). Real withdraws would revert until
        // the operator rotates a real key in via `SietchValidatorSet.rotate`.
        vm.setEnv("VALIDATOR_AGG_PUBKEY", "");
        vm.setEnv("VALIDATOR_INITIAL_EPOCH", "1");
    }

    function test_FullDeploySucceeds() public {
        _env();
        (new DeployScript()).run();
    }

    function test_ZeroExitReserve() public {
        _env();
        vm.setEnv("EXIT_RESERVE_PER_DEPOSIT", "0");
        (new DeployScript()).run();
    }

    function test_CustomExitReserve() public {
        _env();
        vm.setEnv("EXIT_RESERVE_PER_DEPOSIT", vm.toString(uint256(0.005 ether)));
        (new DeployScript()).run();
    }

    function test_CustomOwnerAndTreasury() public {
        _env();
        address customOwner = makeAddr("customOwner");
        address customTreasury = makeAddr("customTreasury");
        vm.setEnv("OWNER_ADDRESS", vm.toString(customOwner));
        vm.setEnv("TREASURY_ADDRESS", vm.toString(customTreasury));
        (new DeployScript()).run();
    }
}
// forge-lint: disable-end(unsafe-cheatcode)
