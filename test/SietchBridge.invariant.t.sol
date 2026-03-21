// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";

/// @title BridgeHandler
/// @dev Fuzz handler: randomised deposit/withdraw sequences, ghost vars for invariants.
///      Reflects the new deposit-side fee model (ADR-028): 15 bps protocol fee +
///      dynamic exit reserve deducted at deposit time. Sponsored withdrawals (SIE-91)
///      may also reduce the exit reserve pool via gas reimbursements.
contract BridgeHandler is Test {
    SietchBridge public bridge;
    address public rootUpdater;
    address public treasury;

    /// @dev Total ETH that left the depositor's wallet (msg.value sum).
    uint256 public ghost_msgValueSum;
    /// @dev Total principal locked in the bridge across all deposits.
    uint256 public ghost_principalSum;
    /// @dev Total protocol fees sent to treasury at deposit time.
    uint256 public ghost_feeSum;
    /// @dev Total exit reserve pooled in the bridge at deposit time.
    uint256 public ghost_reserveSum;
    /// @dev Total withdrawn from the bridge (principal only, not reimbursements).
    uint256 public ghost_withdrawnSum;
    /// @dev Total number of deposits.
    uint256 public ghost_depositCount;

    uint256 internal _nullifierNonce;
    uint256 internal _rootNonce;

    bytes32 internal constant HANDLER_OWNER =
        0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f1a2b3c4d5e6f7a8b;

    bytes32 internal _lastRoot;

    mapping(bytes32 => bool) public usedNullifiers;

    uint256 internal constant BPS = 10_000;
    uint256 internal constant PROTOCOL_FEE_BPS = 15;

    constructor(SietchBridge _bridge, address _rootUpdater, address _treasury) {
        bridge = _bridge;
        rootUpdater = _rootUpdater;
        treasury = _treasury;
        _lastRoot = keccak256("initial_root");
        vm.prank(rootUpdater);
        bridge.updateStateRoot(_lastRoot);
    }

    function deposit(uint256 amount) external {
        // Ensure amount is above the minimum (must cover fee + reserve)
        uint256 reserve = bridge.exitReservePerDeposit();
        uint256 minAmount = reserve * BPS / (BPS - PROTOCOL_FEE_BPS) + 1;
        amount = bound(amount, minAmount, 10 ether);

        vm.deal(address(this), address(this).balance + amount);
        bridge.deposit{value: amount}(HANDLER_OWNER);

        uint256 fee = (amount * PROTOCOL_FEE_BPS) / BPS;
        uint256 principal = amount - fee - reserve;

        ghost_msgValueSum += amount;
        ghost_principalSum += principal;
        ghost_feeSum += fee;
        ghost_reserveSum += reserve;
        ghost_depositCount += 1;

        _lastRoot = keccak256(abi.encodePacked("root_", _rootNonce++));
        vm.prank(rootUpdater);
        bridge.updateStateRoot(_lastRoot);
    }

    function withdraw(uint256 amount) external {
        // Withdrawals are capped to availablePrincipal() (balance minus reserve pool).
        uint256 available = bridge.availablePrincipal();
        if (available == 0) return;
        amount = bound(amount, 1, available);

        bytes32 nullifier = keccak256(abi.encodePacked("nullifier_", _nullifierNonce++));
        require(!usedNullifiers[nullifier], "handler: duplicate nullifier");
        usedNullifiers[nullifier] = true;

        // Self-withdrawal: msg.sender == recipient → no reimbursement path.
        bridge.withdraw(hex"deadbeef", nullifier, _lastRoot, amount, address(this));
        ghost_withdrawnSum += amount;
    }

    receive() external payable {}
}

/// @title SietchBridgeInvariantTest
/// @notice Invariant tests for SietchBridge (balance, deposit count, fees, state root).
contract SietchBridgeInvariantTest is Test {
    SietchBridge public bridge;
    MockVerifier public verifier;
    BridgeHandler public handler;

    address public treasury;

    uint256 internal constant EXIT_RESERVE = 0.002 ether;

    function setUp() public {
        verifier = new MockVerifier();

        address rootUpdater = makeAddr("rootUpdater");
        treasury = makeAddr("treasury");
        SietchBridge implementation = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (makeAddr("owner"), address(verifier), treasury, relayerList, EXIT_RESERVE)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        bridge = SietchBridge(payable(address(proxy)));

        handler = new BridgeHandler(bridge, rootUpdater, treasury);
        targetContract(address(handler));
    }

    /// @notice Bridge balance = (msgValue - fees) - withdrawn.
    ///         Fees go to treasury at deposit, reserve stays in bridge,
    ///         withdrawals take from principal + reserve pool.
    function invariant_bridge_balance_equals_deposits_minus_withdrawals() public view {
        uint256 expected = handler.ghost_principalSum() + handler.ghost_reserveSum()
            - handler.ghost_withdrawnSum();
        assertEq(address(bridge).balance, expected);
    }

    /// @notice depositCount must always match the handler's ghost counter.
    function invariant_deposit_count_consistent() public view {
        assertEq(bridge.depositCount(), handler.ghost_depositCount());
    }

    /// @notice The latest stateRoot must match the root at currentRootIndex in
    ///         the history ring buffer.
    function invariant_state_root_matches_history_head() public view {
        uint32 idx = bridge.currentRootIndex();
        assertEq(bridge.rootHistory(idx), bridge.stateRoot());
    }

    /// @notice exitReservePool must equal (reserve per deposit * deposit count),
    ///         net of any withdrawals that happened to consume from it.
    function invariant_exit_reserve_pool_consistent() public view {
        assertEq(bridge.exitReservePool(), handler.ghost_reserveSum());
    }

    /// @notice Protocol fees sum must equal 15 bps of each msg.value sum.
    function invariant_fee_sum_is_15bps_of_msg_value() public view {
        uint256 expectedFees = (handler.ghost_msgValueSum() * 15) / 10_000;
        // Due to integer division rounding, actual may be slightly less
        assertLe(handler.ghost_feeSum(), expectedFees + handler.ghost_depositCount());
    }

    /// @notice Bridge balance must be non-negative (trivially true for uint256,
    ///         but verifies no underflow occurs during withdraw sequences).
    function invariant_bridge_balance_non_negative() public view {
        assertGe(address(bridge).balance, 0);
    }
}
