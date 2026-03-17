// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchVerifier} from "../src/SietchVerifier.sol";

/// @notice Deploy the Sietch bridge with a real ZK verifier.
///
/// `VERIFIER_BYTECODE` must be set to the hex-encoded deployment bytecode
/// produced by `gen_evm_verifier` (from the `sietch-circuits` crate).
/// The script reverts if the variable is absent or empty — MockVerifier
/// is never deployed in any environment.
///
/// Usage:
///   # From sietch-core/, generate the verifier bytecode first:
///   cargo run -p sietch-circuits --features evm-verifier --bin gen_evm_verifier \
///       -- --out-dir ./verifier
///
///   # Then deploy (devnet example):
///   source deploy/.env.devnet
///   VERIFIER_BYTECODE=$(cat verifier/BurnVerifier.bin) \
///     forge script script/Deploy.s.sol:DeployScript \
///       --rpc-url $ETH_RPC_URL --broadcast --skip-simulation
contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        // VERIFIER_BYTECODE is mandatory — no fallback, no MockVerifier.
        string memory hexBytecode = vm.envString("VERIFIER_BYTECODE");
        require(
            bytes(hexBytecode).length > 0,
            "VERIFIER_BYTECODE is not set. Generate it with gen_evm_verifier before deploying."
        );

        vm.startBroadcast(deployerKey);

        bytes memory bytecode = vm.parseBytes(hexBytecode);
        address innerVerifier;
        assembly {
            innerVerifier := create(0, add(bytecode, 0x20), mload(bytecode))
        }
        require(innerVerifier != address(0), "inner verifier deployment failed");
        console.log("Inner verifier deployed at:", innerVerifier);

        SietchVerifier wrapper = new SietchVerifier(innerVerifier);
        address verifierAddr = address(wrapper);
        console.log("SietchVerifier (wrapper) deployed at:", verifierAddr);

        SietchBridge implementation = new SietchBridge();
        console.log("SietchBridge implementation:", address(implementation));

        // 0.002 ETH exit reserve per deposit — enough to cover one withdraw() call at normal gas.
        // Set to 0 for networks where gas is free (e.g. devnet with --gas-price 0).
        uint256 exitReservePerDeposit = 0.002 ether;

        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize, (deployer, verifierAddr, deployer, deployer, exitReservePerDeposit)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        console.log("SietchBridge proxy:", address(proxy));

        vm.stopBroadcast();
    }
}
