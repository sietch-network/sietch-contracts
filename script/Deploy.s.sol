// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {SietchValidatorSet} from "../src/SietchValidatorSet.sol";
import {SietchVerifier} from "../src/SietchVerifier.sol";

/// @notice Deploy inner ZK verifier bytecode, `SietchVerifier`, `SietchBridge`
///         implementation, and UUPS proxy. See `script/notes.md` for env vars.
contract DeployScript is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        string memory hexBytecode = vm.envString("VERIFIER_BYTECODE");
        require(
            bytes(hexBytecode).length > 0,
            "VERIFIER_BYTECODE is not set. Generate it with gen_evm_verifier before deploying."
        );

        address owner = vm.envOr("OWNER_ADDRESS", deployer);
        address treasuryAddr = vm.envOr("TREASURY_ADDRESS", deployer);
        uint256 exitReservePerDeposit = vm.envOr("EXIT_RESERVE_PER_DEPOSIT", uint256(0.002 ether));

        // SIE-191: the bridge consumes a 256-byte EIP-2537 uncompressed G2
        // aggregate pubkey from `SietchValidatorSet`. Operators inject the
        // genesis-committee key via VALIDATOR_AGG_PUBKEY (0x-prefixed hex).
        // For local fixtures we accept an all-zero placeholder so `forge test`
        // can deploy without the off-chain crypto pipeline; that placeholder
        // will fail every real withdraw via `BlsVerifier.verify` since the
        // pairing check rejects the infinity point. Tests that exercise
        // withdraws must set a real key.
        bytes memory aggPubkey = vm.envOr("VALIDATOR_AGG_PUBKEY", bytes(""));
        if (aggPubkey.length == 0) {
            aggPubkey = new bytes(256);
            console.log("VALIDATOR_AGG_PUBKEY unset -- seeding placeholder; withdraws will revert");
        }
        require(aggPubkey.length == 256, "VALIDATOR_AGG_PUBKEY must be 256 bytes (uncompressed G2)");
        uint256 initialEpoch = vm.envOr("VALIDATOR_INITIAL_EPOCH", uint256(1));

        vm.startBroadcast(deployerKey);

        bytes memory bytecode = vm.parseBytes(hexBytecode);
        address innerVerifier;
        assembly {
            innerVerifier := create(0, add(bytecode, 0x20), mload(bytecode))
        }
        require(innerVerifier != address(0), "inner verifier deployment failed");
        require(innerVerifier.code.length > 0, "inner verifier has no runtime bytecode");
        console.log("Inner verifier deployed at:", innerVerifier);

        SietchVerifier wrapper = new SietchVerifier(innerVerifier);
        address verifierAddr = address(wrapper);
        console.log("SietchVerifier (wrapper) deployed at:", verifierAddr);

        SietchValidatorSet validatorSet = new SietchValidatorSet(owner, aggPubkey, initialEpoch);
        console.log("SietchValidatorSet:", address(validatorSet));

        SietchBridge implementation = new SietchBridge();
        console.log("SietchBridge implementation:", address(implementation));

        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (owner, verifierAddr, treasuryAddr, address(validatorSet), exitReservePerDeposit)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        console.log("SietchBridge proxy:", address(proxy));

        if (owner != deployer) {
            console.log("Owner (separate from deployer):", owner);
        }
        if (treasuryAddr != deployer) {
            console.log("Treasury (separate from deployer):", treasuryAddr);
        }

        vm.stopBroadcast();
    }
}
