// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchVerifier} from "../src/SietchVerifier.sol";

/// @notice Deploy the Sietch bridge with a real ZK verifier.
///
/// Required environment variables:
///   PRIVATE_KEY          - deployer private key (hex, 0x-prefixed)
///   VERIFIER_BYTECODE    - hex bytecode from gen_evm_verifier
///
/// Optional environment variables:
///   EXTRA_RELAYERS       - comma-separated list of relay addresses to
///                          authorize in addition to the deployer, e.g.:
///                          "0x71bE63f3384f5fb98995898A86B02Fb2426c5788"
///                          These addresses are added to the bridge relayer
///                          set at deploy time, eliminating the manual
///                          `cast send addRelayer` step after deployment.
///   RELAY_FUND_AMOUNT    - wei to transfer to each EXTRA_RELAYER address
///                          from the deployer at deploy time (default: 0).
///                          Set to 1000000000000000000 (1 ETH) for devnet.
///
/// Usage (devnet, from sietch-contracts/ — 2 validators):
///   source ../sietch-core/deploy/archive/.env.devnet
///   (deprecated reference profile; use your own env or secrets in production)
///   export EXTRA_RELAYERS="0x71bE63f3384f5fb98995898A86B02Fb2426c5788"
///   export RELAY_FUND_AMOUNT=1000000000000000000
///   VERIFIER_BYTECODE=$(cat ../sietch-core/verifier/BurnVerifier.bin) \
///     forge script script/Deploy.s.sol:DeployScript \
///       --rpc-url $ETH_RPC_URL --broadcast --skip-simulation
contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        // VERIFIER_BYTECODE is mandatory -- no fallback, no MockVerifier.
        string memory hexBytecode = vm.envString("VERIFIER_BYTECODE");
        require(
            bytes(hexBytecode).length > 0,
            "VERIFIER_BYTECODE is not set. Generate it with gen_evm_verifier before deploying."
        );

        // Optional: additional relayer addresses (comma-separated).
        address[] memory extraRelayers = _parseRelayers(vm.envOr("EXTRA_RELAYERS", string("")));

        // Optional: fund each extra relayer with this many wei (default 0).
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

        // 0.002 ETH exit reserve per deposit -- enough to cover one withdraw() call at normal gas.
        // Set to 0 for networks where gas is free (e.g. devnet with --gas-price 0).
        uint256 exitReservePerDeposit = 0.002 ether;

        // Build the initial relayer set: deployer + any extras.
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

        // Fund extra relay keys so they can pay gas immediately.
        // This is necessary on devnet because Anvil only pre-funds accounts #0-#9.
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

    /// Parse a comma-separated address list from an env string.
    /// Returns an empty array when the input is blank.
    function _parseRelayers(string memory csv) internal pure returns (address[] memory) {
        if (bytes(csv).length == 0) {
            return new address[](0);
        }

        // Count commas to size the output array.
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
                // Extract the slice [start, i) and trim whitespace.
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

    /// Strip leading and trailing ASCII whitespace / spaces.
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
