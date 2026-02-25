// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";

/// @notice Deploy the Sietch bridge to a local Anvil devnet.
///         Uses the mock verifier — replace with real Groth16 verifier for testnet.
contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        vm.startBroadcast(deployerKey);

        MockVerifier verifier = new MockVerifier();
        console.log("MockVerifier deployed at:", address(verifier));

        SietchBridge implementation = new SietchBridge();
        console.log("SietchBridge implementation:", address(implementation));

        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize, (deployer, address(verifier), deployer, deployer)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        console.log("SietchBridge proxy:", address(proxy));

        vm.stopBroadcast();
    }
}
