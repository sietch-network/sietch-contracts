// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";
import {DeployScript} from "../script/Deploy.s.sol";

// forge-lint: disable-start(unsafe-cheatcode)
contract DeployScriptTest is Test {
    uint256 internal constant DEPLOYER_KEY =
        0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    /// Set every env var the deploy script reads, so that no case inherits one.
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

    function _runAndCheck(string memory name, address owner, address treasury, uint256 reserve)
        internal
    {
        address deployer = vm.addr(DEPLOYER_KEY);
        // The proxy is the script's fifth creation.
        uint64 proxyNonce = vm.getNonce(deployer) + 4;
        (new DeployScript()).run();
        address proxy = vm.computeCreateAddress(deployer, proxyNonce);
        assertGt(proxy.code.length, 0, string.concat(name, ": no code at proxy address"));

        SietchBridge bridge = SietchBridge(payable(proxy));
        assertEq(bridge.owner(), owner, string.concat(name, ": bridge owner"));
        assertEq(bridge.treasury(), treasury, string.concat(name, ": bridge treasury"));
        assertEq(
            bridge.exitReservePerDeposit(), reserve, string.concat(name, ": bridge exit reserve")
        );
        assertEq(bridge.validatorSet().owner(), owner, string.concat(name, ": validator set owner"));
    }

    // vm.setEnv is process-wide and Forge runs the tests of one contract in
    // parallel. Split into separate tests, one case can deploy with another's
    // settings, so all cases stay in this one function.
    function test_FullDeploySucceeds() public {
        address deployer = vm.addr(DEPLOYER_KEY);

        _env();
        _runAndCheck("default", deployer, deployer, 0.002 ether);

        _env();
        vm.setEnv("EXIT_RESERVE_PER_DEPOSIT", "0");
        _runAndCheck("zero reserve", deployer, deployer, 0);

        _env();
        vm.setEnv("EXIT_RESERVE_PER_DEPOSIT", vm.toString(uint256(0.005 ether)));
        _runAndCheck("custom reserve", deployer, deployer, 0.005 ether);

        _env();
        address customOwner = makeAddr("customOwner");
        address customTreasury = makeAddr("customTreasury");
        vm.setEnv("OWNER_ADDRESS", vm.toString(customOwner));
        vm.setEnv("TREASURY_ADDRESS", vm.toString(customTreasury));
        _runAndCheck("custom owner and treasury", customOwner, customTreasury, 0.002 ether);
    }
}
// forge-lint: disable-end(unsafe-cheatcode)
