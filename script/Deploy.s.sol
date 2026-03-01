// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchVerifier} from "../src/SietchVerifier.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";

/// @notice Deploy the Sietch bridge to a local Anvil devnet.
///
/// By default deploys the MockVerifier for fast iteration. Set the
/// environment variable `VERIFIER_BYTECODE` to a hex-encoded bytecode
/// string (from `gen_evm_verifier`) to deploy the real ZK verifier.
///
/// Examples:
///   # Mock verifier (default, fast):
///   PRIVATE_KEY=0x... forge script script/Deploy.s.sol:DeployScript --broadcast
///
///   # Real verifier:
///   PRIVATE_KEY=0x... VERIFIER_BYTECODE=$(cat verifier/BurnVerifier.bin) \
///     forge script script/Deploy.s.sol:DeployScript --broadcast
contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        vm.startBroadcast(deployerKey);

        address verifierAddr;

        // Check if real verifier bytecode is provided
        try vm.envString("VERIFIER_BYTECODE") returns (string memory hexBytecode) {
            if (bytes(hexBytecode).length > 0) {
                bytes memory bytecode = vm.parseBytes(hexBytecode);
                address innerVerifier;
                assembly {
                    innerVerifier := create(0, add(bytecode, 0x20), mload(bytecode))
                }
                require(innerVerifier != address(0), "inner verifier deployment failed");
                console.log("Inner verifier deployed at:", innerVerifier);

                SietchVerifier wrapper = new SietchVerifier(innerVerifier);
                verifierAddr = address(wrapper);
                console.log("SietchVerifier (wrapper) deployed at:", verifierAddr);
            } else {
                verifierAddr = address(new MockVerifier());
                console.log("MockVerifier deployed at:", verifierAddr);
            }
        } catch {
            MockVerifier mock = new MockVerifier();
            verifierAddr = address(mock);
            console.log("MockVerifier deployed at:", verifierAddr);
        }

        SietchBridge implementation = new SietchBridge();
        console.log("SietchBridge implementation:", address(implementation));

        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize, (deployer, verifierAddr, deployer, deployer)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        console.log("SietchBridge proxy:", address(proxy));

        vm.stopBroadcast();
    }
}
