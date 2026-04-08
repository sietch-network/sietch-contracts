// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchVerifier} from "../src/SietchVerifier.sol";

/// @notice Deploy inner ZK verifier bytecode, `SietchVerifier`, `SietchBridge` implementation, and UUPS proxy.
contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        string memory hexBytecode = vm.envString("VERIFIER_BYTECODE");
        require(
            bytes(hexBytecode).length > 0,
            "VERIFIER_BYTECODE is not set. Generate it with gen_evm_verifier before deploying."
        );

        address[] memory extraRelayers = _parseRelayers(vm.envOr("EXTRA_RELAYERS", string("")));
        uint256 relayFundAmount = vm.envOr("RELAY_FUND_AMOUNT", uint256(0));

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

        uint256 exitReservePerDeposit = 0.002 ether;

        address[] memory initialRelayers = new address[](1 + extraRelayers.length);
        initialRelayers[0] = deployer;
        for (uint256 i = 0; i < extraRelayers.length; i++) {
            initialRelayers[i + 1] = extraRelayers[i];
        }

        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (deployer, verifierAddr, deployer, initialRelayers, exitReservePerDeposit)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        console.log("SietchBridge proxy:", address(proxy));

        if (relayFundAmount > 0) {
            for (uint256 i = 0; i < extraRelayers.length; i++) {
                payable(extraRelayers[i]).transfer(relayFundAmount);
                console.log("Funded relay key:", extraRelayers[i]);
            }
        }

        if (extraRelayers.length > 0) {
            console.log("Authorized relayers (total):", initialRelayers.length);
        }

        vm.stopBroadcast();
    }

    function _parseRelayers(string memory csv) internal pure returns (address[] memory) {
        if (bytes(csv).length == 0) {
            return new address[](0);
        }

        bytes memory b = bytes(csv);
        uint256 count = 1;
        for (uint256 i = 0; i < b.length; i++) {
            // forge-lint: disable-next-line(unsafe-typecast)
            if (b[i] == bytes1(",")) count++;
        }

        address[] memory result = new address[](count);
        uint256 idx = 0;
        uint256 start = 0;

        for (uint256 i = 0; i <= b.length; i++) {
            // forge-lint: disable-next-line(unsafe-typecast)
            if (i == b.length || b[i] == bytes1(",")) {
                bytes memory part = new bytes(i - start);
                for (uint256 j = start; j < i; j++) {
                    part[j - start] = b[j];
                }
                result[idx++] = vm.parseAddress(_trim(string(part)));
                start = i + 1;
            }
        }

        return result;
    }

    function _trim(string memory s) internal pure returns (string memory) {
        bytes memory b = bytes(s);
        uint256 lo = 0;
        uint256 hi = b.length;
        while (lo < hi && (b[lo] == 0x20 || b[lo] == 0x09)) lo++;
        while (hi > lo && (b[hi - 1] == 0x20 || b[hi - 1] == 0x09)) hi--;
        bytes memory out = new bytes(hi - lo);
        for (uint256 i = lo; i < hi; i++) {
            out[i - lo] = b[i];
        }
        return string(out);
    }
}
