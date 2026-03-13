// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";

/// @dev Handler that drives randomised deposit/withdraw sequences while
///      tracking ghost variables for invariant assertions.
contract BridgeHandler is Test {
    SietchBridge public bridge;
    address public rootUpdater;

    uint256 public ghost_depositSum;
    uint256 public ghost_withdrawnSum;

    uint256 internal _nullifierNonce;
    uint256 internal _rootNonce;

    bytes32 internal constant HANDLER_OWNER =
        0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b;

    bytes32 internal _lastRoot;

    constructor(SietchBridge _bridge, address _rootUpdater) {
        bridge = _bridge;
        rootUpdater = _rootUpdater;
        _lastRoot = keccak256("initial_root");
        vm.prank(rootUpdater);
        bridge.updateStateRoot(_lastRoot);
    }

    function deposit(uint256 amount) external {
        amount = bound(amount, 1, 10 ether);
        vm.deal(address(this), address(this).balance + amount);
        bridge.deposit{value: amount}(HANDLER_OWNER);
        ghost_depositSum += amount;

        _lastRoot = keccak256(abi.encodePacked("root_", _rootNonce++));
        vm.prank(rootUpdater);
        bridge.updateStateRoot(_lastRoot);
    }

    function withdraw(uint256 amount) external {
        uint256 bal = address(bridge).balance;
        if (bal == 0) return;
        amount = bound(amount, 1, bal);

        bytes32 nullifier = keccak256(abi.encodePacked(_nullifierNonce++));
        bridge.withdraw(hex"deadbeef", nullifier, _lastRoot, amount, address(this));
        ghost_withdrawnSum += amount;
    }

    receive() external payable {}
}

contract SietchBridgeInvariantTest is Test {
    SietchBridge public bridge;
    MockVerifier public verifier;
    BridgeHandler public handler;

    function setUp() public {
        verifier = new MockVerifier();

        address rootUpdater = makeAddr("rootUpdater");
        SietchBridge implementation = new SietchBridge();
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (makeAddr("owner"), address(verifier), makeAddr("treasury"), rootUpdater)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        bridge = SietchBridge(payable(address(proxy)));

        handler = new BridgeHandler(bridge, rootUpdater);
        targetContract(address(handler));
    }

    /// @notice Bridge balance must always equal total deposits minus total
    ///         withdrawals (payout + fee both leave the bridge).
    function invariant_bridge_balance_equals_deposits_minus_withdrawals() public view {
        assertEq(
            address(bridge).balance,
            handler.ghost_depositSum() - handler.ghost_withdrawnSum()
        );
    }
}
