// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {
    OwnableUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {SietchBridge} from "../src/SietchBridge.sol";
import {MockVerifier} from "../src/mocks/MockVerifier.sol";

/// @dev Attempts reentrancy via withdraw -> receive -> withdraw.
contract ReentrancyAttacker {
    SietchBridge public bridge;
    bytes32 public nullifier2;
    bytes32 public root;
    uint256 public amount;
    bool public attacked;

    constructor(SietchBridge _bridge) {
        bridge = _bridge;
    }

    function attack(bytes32 _nullifier1, bytes32 _nullifier2, bytes32 _root, uint256 _amount)
        external
    {
        nullifier2 = _nullifier2;
        root = _root;
        amount = _amount;
        bridge.withdraw(hex"deadbeef", _nullifier1, _root, _amount, address(this));
    }

    receive() external payable {
        if (!attacked) {
            attacked = true;
            bridge.withdraw(hex"deadbeef", nullifier2, root, amount, address(this));
        }
    }
}

/// @dev Contract that reverts on receive - used to test treasury failure.
contract RevertingReceiver {
    receive() external payable {
        revert("no");
    }
}

/// @title SietchBridgeTest
/// @notice Unit and fuzz tests for SietchBridge.
contract SietchBridgeTest is Test {
    SietchBridge public bridge;
    MockVerifier public verifier;

    address public owner = makeAddr("owner");
    address public treasury = makeAddr("treasury");
    address public rootUpdater = makeAddr("rootUpdater");
    address public alice = makeAddr("alice");
    address public bob = makeAddr("bob");

    uint256 public constant EXIT_RESERVE = 0.002 ether;
    uint256 public constant PROTOCOL_FEE_BPS = 15;
    uint256 public constant BPS = 10_000;

    bytes32 internal constant ALICE_OWNER =
        0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b;
    bytes32 internal constant BOB_OWNER =
        0x2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c;

    function setUp() public {
        verifier = new MockVerifier();

        SietchBridge implementation = new SietchBridge();
        address[] memory initialRelayers = new address[](1);
        initialRelayers[0] = rootUpdater;
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize,
            (owner, address(verifier), treasury, initialRelayers, EXIT_RESERVE)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        bridge = SietchBridge(payable(address(proxy)));

        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    /* Helpers */

    function _principal(uint256 msgValue) internal view returns (uint256) {
        uint256 fee = (msgValue * PROTOCOL_FEE_BPS) / BPS;
        uint256 reserve = bridge.exitReservePerDeposit();
        return msgValue - fee - reserve;
    }

    /* Deposit */

    function test_deposit_locks_principal() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        // Bridge holds: principal + exitReservePool (protocol fee went to treasury)
        uint256 fee = (2 ether * PROTOCOL_FEE_BPS) / BPS;
        uint256 expected = 2 ether - fee;
        assertEq(address(bridge).balance, expected);
    }

    function test_deposit_sends_fee_to_treasury() public {
        uint256 treasuryBefore = treasury.balance;
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        uint256 fee = (2 ether * PROTOCOL_FEE_BPS) / BPS;
        assertEq(treasury.balance, treasuryBefore + fee);
    }

    function test_deposit_accumulates_exit_reserve_pool() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);
        assertEq(bridge.exitReservePool(), EXIT_RESERVE);

        vm.prank(bob);
        bridge.deposit{value: 2 ether}(BOB_OWNER);
        assertEq(bridge.exitReservePool(), EXIT_RESERVE * 2);
    }

    function test_deposit_emits_event() public {
        uint256 principal = _principal(2 ether);
        uint256 protocolFee = (2 ether * PROTOCOL_FEE_BPS) / BPS;
        vm.expectEmit(true, false, false, false);
        emit SietchBridge.Deposit(
            alice, principal, bytes32(0), ALICE_OWNER, protocolFee, EXIT_RESERVE
        );
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);
    }

    function test_deposit_emits_sietch_owner() public {
        vm.recordLogs();
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        Vm.Log[] memory entries = vm.getRecordedLogs();
        // Two events: treasury call emits nothing extra; one Deposit event
        // Note: protocolFee > 0 causes a native ETH transfer but no extra log
        assertEq(entries.length, 1);
        (uint256 principal,, bytes32 emittedOwner,,) =
            abi.decode(entries[0].data, (uint256, bytes32, bytes32, uint256, uint256));
        assertEq(principal, _principal(2 ether));
        assertEq(emittedOwner, ALICE_OWNER);
    }

    function test_deposit_zero_value_reverts() public {
        vm.prank(alice);
        vm.expectRevert(SietchBridge.ZeroDeposit.selector);
        bridge.deposit{value: 0}(ALICE_OWNER);
    }

    function test_deposit_zero_owner_reverts() public {
        vm.prank(alice);
        vm.expectRevert(SietchBridge.ZeroOwner.selector);
        bridge.deposit{value: 1 ether}(bytes32(0));
    }

    function test_deposit_too_small_reverts() public {
        // Value smaller than reserve alone must revert
        vm.prank(alice);
        vm.expectRevert(SietchBridge.DepositTooSmall.selector);
        bridge.deposit{value: EXIT_RESERVE - 1}(ALICE_OWNER);
    }

    function test_deposit_minimum_viable() public {
        // Exactly the reserve amount: fee on reserve = 0 (rounds down), so principal = 0.
        // Actually fee = reserve * 15 / 10000 which rounds down to 0 for small values.
        // The check is: msg.value >= protocolFee + reserve. With reserve = 0.002 ether:
        // fee = 0.002 ether * 15 / 10000 = 3000000000000 (non-zero). So minimum is higher.
        uint256 reserve = EXIT_RESERVE;
        // Minimum value such that fee + reserve <= value:
        // value * 15 / 10000 + reserve <= value => reserve <= value * (1 - 15/10000)
        // value >= reserve * 10000 / 9985
        uint256 minValue = reserve * BPS / (BPS - PROTOCOL_FEE_BPS) + 1;
        vm.deal(alice, minValue);
        vm.prank(alice);
        bridge.deposit{value: minValue}(ALICE_OWNER);
    }

    function test_multiple_deposits_accumulate_reserves() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        vm.prank(bob);
        bridge.deposit{value: 5 ether}(BOB_OWNER);

        assertEq(bridge.exitReservePool(), EXIT_RESERVE * 2);
    }

    function test_deposit_records_stored_with_principal() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        (address depositor, uint256 amount, bytes32 sietchOwner, bool claimed) =
            bridge.depositRecords(0);
        assertEq(depositor, alice);
        assertEq(amount, _principal(3 ether));
        assertEq(sietchOwner, ALICE_OWNER);
        assertFalse(claimed);
        assertEq(bridge.depositCount(), 1);
    }

    function test_deposit_records_sequential_indices() public {
        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);

        vm.prank(bob);
        bridge.deposit{value: 2 ether}(BOB_OWNER);

        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        assertEq(bridge.depositCount(), 3);

        (address d0,, bytes32 o0,) = bridge.depositRecords(0);
        (address d1,, bytes32 o1,) = bridge.depositRecords(1);
        (address d2, uint256 a2, bytes32 o2,) = bridge.depositRecords(2);

        assertEq(d0, alice);
        assertEq(o0, ALICE_OWNER);
        assertEq(d1, bob);
        assertEq(o1, BOB_OWNER);
        assertEq(d2, alice);
        assertEq(a2, _principal(3 ether));
        assertEq(o2, ALICE_OWNER);
    }

    function test_deposit_different_owners_stored_correctly() public {
        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);

        vm.prank(bob);
        bridge.deposit{value: 2 ether}(BOB_OWNER);

        (,, bytes32 storedAlice,) = bridge.depositRecords(0);
        (,, bytes32 storedBob,) = bridge.depositRecords(1);

        assertEq(storedAlice, ALICE_OWNER);
        assertEq(storedBob, BOB_OWNER);
        assertNotEq(storedAlice, storedBob);
    }

    function testFuzz_deposit_any_amount(uint256 amount) public {
        // Minimum: must cover reserve + fee on value
        // fee = amount * 15 / 10000; need amount >= fee + reserve
        // => amount >= EXIT_RESERVE * 10000 / 9985 (approx)
        uint256 minAmount = EXIT_RESERVE * BPS / (BPS - PROTOCOL_FEE_BPS) + 1;
        amount = bound(amount, minAmount, 10_000 ether);
        vm.deal(alice, amount);
        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);

        uint256 fee = (amount * PROTOCOL_FEE_BPS) / BPS;
        uint256 expectedBalance = amount - fee;
        assertEq(address(bridge).balance, expectedBalance);
    }

    function test_deposit_one_eth_yields_expected_principal() public {
        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);

        // 1 ETH: fee = 0.0015 ETH, reserve = 0.002 ETH, principal = 0.9965 ETH
        uint256 expected = 1 ether - (1 ether * 15 / 10_000) - EXIT_RESERVE;
        (, uint256 storedAmount,,) = bridge.depositRecords(0);
        assertEq(storedAmount, expected);
    }

    /* Withdrawal */

    function _setRoot(bytes32 root) internal {
        vm.prank(rootUpdater);
        bridge.updateStateRoot(root);
    }

    function _fundBridge(uint256 amount) internal {
        // Fund the bridge directly (simulating accumulated deposits)
        vm.deal(address(bridge), amount);
    }

    function test_withdraw_valid_proof_full_amount_to_recipient() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 nullifier = keccak256("nullifier_1");
        bytes32 root = keccak256("root");
        _setRoot(root);

        uint256 principal = _principal(2 ether);
        uint256 bobBefore = bob.balance;
        uint256 treasuryBefore = treasury.balance;

        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);

        // Full amount to recipient - no withdrawal fee
        assertEq(bob.balance, bobBefore + principal);
        // Treasury gets no additional fee on withdrawal
        assertEq(treasury.balance, treasuryBefore);
    }

    function test_withdraw_invalid_proof_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);
        verifier.setShouldPass(false);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(SietchBridge.InvalidProof.selector);
        bridge.withdraw(hex"deadbeef", nullifier, root, 1 ether, bob);
    }

    function test_withdraw_duplicate_nullifier_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 4 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        bridge.withdraw(hex"deadbeef", nullifier, root, 1 ether, bob);

        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.NullifierAlreadySpent.selector, nullifier)
        );
        bridge.withdraw(hex"deadbeef", nullifier, root, 1 ether, bob);
    }

    function test_withdraw_exceeds_balance_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        // Available principal = balance - exitReservePool (not raw balance).
        uint256 available = bridge.availablePrincipal();

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchBridge.WithdrawalExceedsBalance.selector, 5 ether, available
            )
        );
        bridge.withdraw(hex"deadbeef", nullifier, root, 5 ether, bob);
    }

    function test_withdraw_emits_zero_fee() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        uint256 principal = _principal(2 ether);

        vm.expectEmit(true, false, true, true);
        emit SietchBridge.Withdrawal(nullifier, principal, bob, 0);
        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);
    }

    function test_withdraw_unknown_root_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 unknownRoot = keccak256("unknown");
        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.UnknownRoot.selector, unknownRoot));
        bridge.withdraw(hex"deadbeef", nullifier, unknownRoot, 1 ether, bob);
    }

    function test_withdraw_zero_root_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.UnknownRoot.selector, bytes32(0)));
        bridge.withdraw(hex"deadbeef", nullifier, bytes32(0), 1 ether, bob);
    }

    function test_withdraw_zero_recipient_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        bridge.withdraw(hex"deadbeef", nullifier, root, 1 ether, address(0));
    }

    function test_withdraw_with_historic_root() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 oldRoot = keccak256("root_old");
        _setRoot(oldRoot);

        for (uint256 i = 1; i <= 10; i++) {
            _setRoot(keccak256(abi.encodePacked("root_", i)));
        }

        bytes32 nullifier = keccak256("nullifier_1");
        uint256 bobBefore = bob.balance;
        uint256 principal = _principal(2 ether);
        bridge.withdraw(hex"deadbeef", nullifier, oldRoot, principal, bob);

        assertEq(bob.balance, bobBefore + principal);
    }

    function test_withdraw_evicted_root_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 oldRoot = keccak256("root_old");
        _setRoot(oldRoot);
        // oldRoot lands at ring slot 1 (index advances from 0 to 1).

        // Teleport currentRootIndex to ROOT_HISTORY_SIZE - 1 so the next two
        // writes target slots 0 then 1, overwriting oldRoot's slot and evicting
        // it from the knownRoots mapping - without iterating 30 000 times.
        // `currentRootIndex` is at implementation slot 9 + ROOT_HISTORY_SIZE = 30009.
        uint32 histSize = bridge.ROOT_HISTORY_SIZE();
        uint256 currentIndexSlot = 9 + uint256(histSize);
        vm.store(address(bridge), bytes32(currentIndexSlot), bytes32(uint256(histSize - 1)));

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("evict_pre_wrap"));

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("evict_final"));

        assertFalse(bridge.isKnownRoot(oldRoot));

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.UnknownRoot.selector, oldRoot));
        bridge.withdraw(hex"deadbeef", nullifier, oldRoot, 1 ether, bob);
    }

    function test_withdraw_reverting_treasury_does_not_block_withdrawal() public {
        // Deposit first (with the working treasury), then switch treasury to a reverting one.
        // Withdrawal no longer sends fees to treasury, so a reverting treasury
        // must NOT block withdrawals.
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        RevertingReceiver badTreasury = new RevertingReceiver();
        vm.prank(owner);
        bridge.setTreasury(address(badTreasury));

        bytes32 nullifier = keccak256("nullifier_1");
        uint256 principal = _principal(2 ether);
        uint256 bobBefore = bob.balance;

        // Should succeed - no fee transfer to treasury on withdrawal
        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);
        assertEq(bob.balance, bobBefore + principal);
    }

    function testFuzz_withdraw_full_amount_to_recipient(uint256 amount) public {
        uint256 minAmount = EXIT_RESERVE * BPS / (BPS - PROTOCOL_FEE_BPS) + 1;
        amount = bound(amount, minAmount, 50 ether);

        vm.deal(alice, amount);
        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);

        bytes32 root = keccak256(abi.encodePacked("fuzz_root", amount));
        _setRoot(root);

        bytes32 nullifier = keccak256(abi.encodePacked("fuzz_withdraw", amount));
        uint256 principal = _principal(amount);
        uint256 recipientBefore = bob.balance;
        uint256 treasuryBefore = treasury.balance;

        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);

        // Full principal to recipient, nothing extra to treasury
        assertEq(bob.balance - recipientBefore, principal);
        assertEq(treasury.balance, treasuryBefore);
    }

    /* Reentrancy */

    function test_reentrancy_withdraw_reverts() public {
        ReentrancyAttacker attacker = new ReentrancyAttacker(bridge);
        vm.deal(alice, 4 ether);

        vm.prank(alice);
        bridge.deposit{value: 4 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier1 = keccak256("null_1");
        bytes32 nullifier2 = keccak256("null_2");

        vm.expectRevert();
        attacker.attack(nullifier1, nullifier2, root, 1 ether);
    }

    /* Exit reserve */

    function test_set_exit_reserve_rate() public {
        uint256 newRate = 0.005 ether;
        vm.prank(owner);
        bridge.setExitReserveRate(newRate);
        assertEq(bridge.exitReservePerDeposit(), newRate);
    }

    function test_set_exit_reserve_rate_emits_event() public {
        uint256 newRate = 0.005 ether;
        vm.prank(owner);
        vm.expectEmit(false, false, false, true);
        emit SietchBridge.ExitReserveRateUpdated(EXIT_RESERVE, newRate);
        bridge.setExitReserveRate(newRate);
    }

    function test_set_exit_reserve_rate_zero_disables_reserve() public {
        vm.prank(owner);
        bridge.setExitReserveRate(0);
        assertEq(bridge.exitReservePerDeposit(), 0);

        // Deposit should work with reserve = 0
        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);
        assertEq(bridge.exitReservePool(), 0);

        uint256 fee = (1 ether * PROTOCOL_FEE_BPS) / BPS;
        uint256 expectedBalance = 1 ether - fee;
        assertEq(address(bridge).balance, expectedBalance);
    }

    function test_set_exit_reserve_rate_non_owner_reverts() public {
        vm.prank(alice);
        vm.expectRevert();
        bridge.setExitReserveRate(0.005 ether);
    }

    /* Pause */

    function test_pause_blocks_withdrawals() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        vm.prank(owner);
        bridge.pause();

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert();
        bridge.withdraw(hex"deadbeef", nullifier, root, 1 ether, bob);
    }

    function test_pause_allows_deposits() public {
        vm.prank(owner);
        bridge.pause();

        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);
        // Bridge holds principal + reserve (fee went to treasury)
        uint256 fee = (1 ether * PROTOCOL_FEE_BPS) / BPS;
        assertEq(address(bridge).balance, 1 ether - fee);
    }

    function test_unpause_restores_withdrawals() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        vm.prank(owner);
        bridge.pause();
        vm.prank(owner);
        bridge.unpause();

        bytes32 nullifier = keccak256("nullifier_1");
        uint256 principal = _principal(2 ether);
        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);
    }

    function test_only_owner_can_pause() public {
        vm.prank(alice);
        vm.expectRevert();
        bridge.pause();
    }

    function test_only_owner_can_unpause() public {
        vm.prank(owner);
        bridge.pause();

        vm.prank(alice);
        vm.expectRevert();
        bridge.unpause();
    }

    /* Escape hatch */

    function test_escape_hatch_not_active_initially() public view {
        assertFalse(bridge.escapeHatchActive());
    }

    function test_escape_hatch_activates_after_delay() public {
        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("root"));

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);
        assertTrue(bridge.escapeHatchActive());
    }

    function test_escape_hatch_not_active_before_delay() public {
        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("root"));

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY());
        assertFalse(bridge.escapeHatchActive());
    }

    function test_escape_hatch_resets_on_state_root_update() public {
        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("root"));

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);
        assertTrue(bridge.escapeHatchActive());

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("root2"));
        assertFalse(bridge.escapeHatchActive());
    }

    function test_emergency_withdraw_returns_principal() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        uint256 principal = _principal(5 ether);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);

        // Returns principal only - protocol fee and reserve are non-refundable
        assertEq(alice.balance, aliceBefore + principal);
    }

    function test_emergency_withdraw_emits_event() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        uint256 principal = _principal(5 ether);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit SietchBridge.EmergencyWithdrawal(alice, principal, 0);
        bridge.emergencyWithdraw(0);
    }

    function test_emergency_withdraw_rejects_before_delay() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.prank(alice);
        vm.expectRevert(SietchBridge.EscapeHatchNotActive.selector);
        bridge.emergencyWithdraw(0);
    }

    function test_emergency_withdraw_rejects_double_claim() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        vm.prank(alice);
        bridge.emergencyWithdraw(0);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.DepositAlreadyClaimed.selector, 0));
        bridge.emergencyWithdraw(0);
    }

    function test_emergency_withdraw_rejects_wrong_sender() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        vm.prank(bob);
        vm.expectRevert(SietchBridge.Unauthorized.selector);
        bridge.emergencyWithdraw(0);
    }

    function test_emergency_withdraw_rejects_invalid_index() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.InvalidDepositIndex.selector, 99));
        bridge.emergencyWithdraw(99);
    }

    function test_emergency_withdraw_multiple_deposits() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);
        vm.prank(alice);
        bridge.deposit{value: 7 ether}(ALICE_OWNER);

        uint256 principal0 = _principal(3 ether);
        uint256 principal1 = _principal(7 ether);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;

        vm.prank(alice);
        bridge.emergencyWithdraw(0);
        vm.prank(alice);
        bridge.emergencyWithdraw(1);

        assertEq(alice.balance, aliceBefore + principal0 + principal1);
    }

    function test_emergency_withdraw_works_when_paused() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        uint256 principal = _principal(5 ether);

        vm.prank(owner);
        bridge.pause();

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);
        assertEq(alice.balance, aliceBefore + principal);
    }

    function testFuzz_emergency_returns_exact_principal(uint256 amount) public {
        uint256 minAmount = EXIT_RESERVE * BPS / (BPS - PROTOCOL_FEE_BPS) + 1;
        amount = bound(amount, minAmount, 10_000 ether);
        vm.deal(alice, amount);

        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);

        uint256 principal = _principal(amount);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);
        assertEq(alice.balance, aliceBefore + principal);
    }

    /* State root */

    function test_update_state_root() public {
        bytes32 newRoot = keccak256("new_root");
        vm.prank(rootUpdater);
        bridge.updateStateRoot(newRoot);
        assertEq(bridge.stateRoot(), newRoot);
    }

    function test_update_state_root_unauthorized() public {
        vm.prank(alice);
        vm.expectRevert(SietchBridge.Unauthorized.selector);
        bridge.updateStateRoot(keccak256("bad"));
    }

    function test_update_state_root_zero_reverts() public {
        vm.prank(rootUpdater);
        vm.expectRevert(SietchBridge.ZeroRoot.selector);
        bridge.updateStateRoot(bytes32(0));
    }

    function test_update_state_root_emits_event() public {
        bytes32 newRoot = keccak256("new_root");
        vm.prank(rootUpdater);
        vm.expectEmit(true, true, false, false);
        emit SietchBridge.StateRootUpdated(bytes32(0), newRoot);
        bridge.updateStateRoot(newRoot);
    }

    function test_update_state_root_tracks_timestamp() public {
        uint256 t = block.timestamp;
        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("root"));
        assertEq(bridge.lastStateRootUpdate(), t);
    }

    function test_is_known_root_current() public {
        bytes32 root = keccak256("root");
        _setRoot(root);
        assertTrue(bridge.isKnownRoot(root));
    }

    function test_is_known_root_zero_returns_false() public view {
        assertFalse(bridge.isKnownRoot(bytes32(0)));
    }

    function test_is_known_root_unknown_returns_false() public view {
        assertFalse(bridge.isKnownRoot(keccak256("never_posted")));
    }

    function test_root_history_retains_recent_roots() public {
        bytes32[5] memory roots;
        for (uint256 i = 0; i < 5; i++) {
            roots[i] = keccak256(abi.encodePacked("root_", i));
            _setRoot(roots[i]);
        }
        for (uint256 i = 0; i < 5; i++) {
            assertTrue(bridge.isKnownRoot(roots[i]));
        }
    }

    function test_root_history_evicts_after_capacity() public {
        bytes32 firstRoot = keccak256("first");
        _setRoot(firstRoot);
        // firstRoot was written at ring slot 1 (currentRootIndex advanced 0 → 1).

        // Teleport currentRootIndex to ROOT_HISTORY_SIZE - 1 so the next two
        // writes target slots 0 then 1, overwriting oldRoot's slot and evicting
        // it from the knownRoots mapping - without iterating the full 30 000 ring entries in-test.
        // `currentRootIndex` lives at implementation storage slot 30009
        // (= 9 + ROOT_HISTORY_SIZE), which maps directly to the proxy storage.
        uint32 histSize = bridge.ROOT_HISTORY_SIZE();
        uint256 currentIndexSlot = 9 + uint256(histSize); // slot 30009
        vm.store(address(bridge), bytes32(currentIndexSlot), bytes32(uint256(histSize - 1)));
        assertEq(bridge.currentRootIndex(), histSize - 1);

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("pre_wrap")); // targets slot 0

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("evicts_first")); // targets slot 1 → evicts firstRoot

        assertFalse(bridge.isKnownRoot(firstRoot));
    }

    function test_known_roots_mapping_populated_on_update() public {
        bytes32 root = keccak256("mapping_root");
        _setRoot(root);
        assertTrue(bridge.knownRoots(root));
    }

    function test_known_roots_mapping_evicted_after_wrap() public {
        bytes32 firstRoot = keccak256("first_mapping");
        _setRoot(firstRoot);
        assertTrue(bridge.knownRoots(firstRoot));

        // Same teleport strategy as test_root_history_evicts_after_capacity.
        uint32 histSize = bridge.ROOT_HISTORY_SIZE();
        uint256 currentIndexSlot = 9 + uint256(histSize);
        vm.store(address(bridge), bytes32(currentIndexSlot), bytes32(uint256(histSize - 1)));

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("mapping_pre_wrap"));

        vm.prank(rootUpdater);
        bridge.updateStateRoot(keccak256("mapping_evicts_first"));

        assertFalse(bridge.knownRoots(firstRoot));
    }

    function test_state_root_matches_current_root_history_entry() public {
        bytes32 root = keccak256("root");
        _setRoot(root);

        uint32 idx = bridge.currentRootIndex();
        assertEq(bridge.rootHistory(idx), bridge.stateRoot());
    }

    /* Admin */

    function test_set_treasury() public {
        address newTreasury = makeAddr("newTreasury");
        vm.prank(owner);
        bridge.setTreasury(newTreasury);
        assertEq(bridge.treasury(), newTreasury);
    }

    function test_set_treasury_zero_reverts() public {
        vm.prank(owner);
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        bridge.setTreasury(address(0));
    }

    function test_set_treasury_non_owner_reverts() public {
        vm.prank(alice);
        vm.expectRevert();
        bridge.setTreasury(makeAddr("x"));
    }

    function test_set_treasury_emits_event() public {
        address newTreasury = makeAddr("newTreasury");
        vm.prank(owner);
        vm.expectEmit(true, true, false, false);
        emit SietchBridge.TreasuryUpdated(treasury, newTreasury);
        bridge.setTreasury(newTreasury);
    }

    function test_set_root_updater() public {
        address newUpdater = makeAddr("newUpdater");
        vm.prank(owner);
        bridge.addRelayer(newUpdater);
        assertTrue(bridge.isRelayer(newUpdater));
    }

    function test_set_root_updater_zero_reverts() public {
        vm.prank(owner);
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        bridge.addRelayer(address(0));
    }

    function test_set_root_updater_non_owner_reverts() public {
        vm.prank(alice);
        vm.expectRevert();
        bridge.addRelayer(makeAddr("x"));
    }

    function test_set_root_updater_emits_event() public {
        address newUpdater = makeAddr("newUpdater");
        vm.prank(owner);
        vm.expectEmit(true, false, false, false);
        emit SietchBridge.RelayerAdded(newUpdater);
        bridge.addRelayer(newUpdater);
    }

    function test_remove_relayer() public {
        vm.prank(owner);
        bridge.removeRelayer(rootUpdater);
        assertFalse(bridge.isRelayer(rootUpdater));
    }

    function test_remove_relayer_not_found_reverts() public {
        address stranger = makeAddr("stranger");
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.RelayerNotFound.selector, stranger));
        bridge.removeRelayer(stranger);
    }

    function test_remove_relayer_emits_event() public {
        vm.prank(owner);
        vm.expectEmit(true, false, false, false);
        emit SietchBridge.RelayerRemoved(rootUpdater);
        bridge.removeRelayer(rootUpdater);
    }

    function test_multiple_relayers_can_update_root() public {
        address relayer2 = makeAddr("relayer2");
        vm.prank(owner);
        bridge.addRelayer(relayer2);

        bytes32 root1 = keccak256("root_from_relayer1");
        vm.prank(rootUpdater);
        bridge.updateStateRoot(root1);
        assertEq(bridge.stateRoot(), root1);

        bytes32 root2 = keccak256("root_from_relayer2");
        vm.prank(relayer2);
        bridge.updateStateRoot(root2);
        assertEq(bridge.stateRoot(), root2);
    }

    function test_relayers_view_returns_all() public {
        address relayer2 = makeAddr("relayerB");
        vm.prank(owner);
        bridge.addRelayer(relayer2);

        address[] memory list = bridge.relayers();
        assertEq(list.length, 2);
    }

    function test_add_duplicate_relayer_reverts() public {
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.RelayerAlreadyExists.selector, rootUpdater)
        );
        bridge.addRelayer(rootUpdater);
    }

    /* Ownership (Ownable2Step) */

    function test_ownership_two_step_transfer() public {
        address newOwner = makeAddr("newOwner");

        vm.prank(owner);
        bridge.transferOwnership(newOwner);
        assertEq(bridge.owner(), owner);
        assertEq(bridge.pendingOwner(), newOwner);

        vm.prank(newOwner);
        bridge.acceptOwnership();
        assertEq(bridge.owner(), newOwner);
        assertEq(bridge.pendingOwner(), address(0));
    }

    function test_ownership_accept_rejects_non_pending() public {
        address newOwner = makeAddr("newOwner");
        vm.prank(owner);
        bridge.transferOwnership(newOwner);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, alice)
        );
        bridge.acceptOwnership();
    }

    function test_ownership_non_owner_cannot_transfer() public {
        vm.prank(alice);
        vm.expectRevert();
        bridge.transferOwnership(bob);
    }

    /* Initialize */

    function test_cannot_initialize_twice() public {
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        vm.expectRevert();
        bridge.initialize(owner, address(verifier), treasury, relayerList, EXIT_RESERVE);
    }

    function test_initialize_zero_owner_reverts() public {
        SietchBridge impl = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize,
                (address(0), address(verifier), treasury, relayerList, EXIT_RESERVE)
            )
        );
    }

    function test_initialize_zero_verifier_reverts() public {
        SietchBridge impl = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (owner, address(0), treasury, relayerList, EXIT_RESERVE)
            )
        );
    }

    function test_initialize_zero_treasury_reverts() public {
        SietchBridge impl = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize,
                (owner, address(verifier), address(0), relayerList, EXIT_RESERVE)
            )
        );
    }

    function test_initialize_zero_root_updater_reverts() public {
        SietchBridge impl = new SietchBridge();
        address[] memory empty = new address[](0);
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (owner, address(verifier), treasury, empty, EXIT_RESERVE)
            )
        );
    }

    function test_initialize_duplicate_relayer_reverts() public {
        SietchBridge impl = new SietchBridge();
        address[] memory dupes = new address[](2);
        dupes[0] = rootUpdater;
        dupes[1] = rootUpdater;
        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.RelayerAlreadyExists.selector, rootUpdater)
        );
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (owner, address(verifier), treasury, dupes, EXIT_RESERVE)
            )
        );
    }

    function test_initialize_sets_exit_reserve_per_deposit() public {
        SietchBridge impl = new SietchBridge();
        uint256 customReserve = 0.005 ether;
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize,
                (owner, address(verifier), treasury, relayerList, customReserve)
            )
        );
        SietchBridge b = SietchBridge(payable(address(proxy)));
        assertEq(b.exitReservePerDeposit(), customReserve);
    }

    function test_initialize_emits_verifier_set() public {
        SietchBridge impl = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        vm.expectEmit(true, false, false, false);
        emit SietchBridge.VerifierSet(address(verifier));
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize,
                (owner, address(verifier), treasury, relayerList, EXIT_RESERVE)
            )
        );
    }

    function test_implementation_cannot_be_initialized() public {
        SietchBridge impl = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        vm.expectRevert();
        impl.initialize(owner, address(verifier), treasury, relayerList, EXIT_RESERVE);
    }

    /* UUPS upgrade */

    function test_upgrade_by_owner() public {
        SietchBridge newImpl = new SietchBridge();
        vm.prank(owner);
        bridge.upgradeToAndCall(address(newImpl), "");
    }

    function test_upgrade_by_non_owner_reverts() public {
        SietchBridge newImpl = new SietchBridge();
        vm.prank(alice);
        vm.expectRevert();
        bridge.upgradeToAndCall(address(newImpl), "");
    }

    function test_upgrade_preserves_state() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        vm.prank(rootUpdater);
        bridge.updateStateRoot(root);

        SietchBridge newImpl = new SietchBridge();
        vm.prank(owner);
        bridge.upgradeToAndCall(address(newImpl), "");

        uint256 fee = (5 ether * PROTOCOL_FEE_BPS) / BPS;
        assertEq(address(bridge).balance, 5 ether - fee);
        assertEq(bridge.stateRoot(), root);
        assertEq(bridge.depositCount(), 1);
        assertEq(bridge.exitReservePerDeposit(), EXIT_RESERVE);

        (,, bytes32 storedOwner,) = bridge.depositRecords(0);
        assertEq(storedOwner, ALICE_OWNER);
    }

    /* SIE-91: Exit reserve accounting and sponsor reimbursement */

    // Helper: deposit and set a root, return principal locked.
    function _depositAndSetRoot(
        address depositor,
        uint256 msgValue,
        bytes32 sietchOwner,
        bytes32 root
    ) internal returns (uint256 principal) {
        vm.prank(depositor);
        bridge.deposit{value: msgValue}(sietchOwner);
        _setRoot(root);
        principal = _principal(msgValue);
    }

    function test_withdraw_balance_invariant_excludes_reserve() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        uint256 principal = _principal(2 ether);

        // Attempting to withdraw more than availablePrincipal() must revert.
        // availablePrincipal = bridge.balance - exitReservePool
        uint256 available = bridge.availablePrincipal();
        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchBridge.WithdrawalExceedsBalance.selector, available + 1, available
            )
        );
        bridge.withdraw(hex"deadbeef", nullifier, root, available + 1, bob);

        // Exact principal must succeed.
        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);
    }

    function test_withdraw_cannot_drain_reserve_pool() public {
        // Deposit twice so the reserve pool has 2 × EXIT_RESERVE.
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);
        vm.prank(bob);
        bridge.deposit{value: 2 ether}(BOB_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        // Total principal across both deposits.
        uint256 totalPrincipal = _principal(2 ether) + _principal(2 ether);
        bytes32 nullifier = keccak256("drain_attempt");

        // Trying to withdraw totalPrincipal + 1 should revert.
        uint256 available = bridge.availablePrincipal();
        assertEq(available, totalPrincipal);
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchBridge.WithdrawalExceedsBalance.selector, totalPrincipal + 1, totalPrincipal
            )
        );
        bridge.withdraw(hex"deadbeef", nullifier, root, totalPrincipal + 1, bob);

        // exitReservePool must be untouched.
        assertEq(bridge.exitReservePool(), EXIT_RESERVE * 2);
    }

    function test_sponsored_withdraw_reimburses_sponsor() public {
        // Fund the bridge with a real deposit.
        uint256 principal = _depositAndSetRoot(alice, 5 ether, ALICE_OWNER, keccak256("root"));

        address sponsor = makeAddr("sponsor");
        vm.deal(sponsor, 1 ether); // gas money

        // Use a non-zero gas price so reimbursement is non-trivial.
        vm.txGasPrice(10 gwei);

        uint256 sponsorBefore = sponsor.balance;
        uint256 poolBefore = bridge.exitReservePool();

        bytes32 nullifier = keccak256("sponsored_nullifier");
        vm.prank(sponsor);
        bridge.withdraw(hex"deadbeef", nullifier, keccak256("root"), principal, bob);

        // Sponsor should have received some reimbursement.
        assertGt(sponsor.balance, sponsorBefore);
        // Reserve pool must have decreased by the reimbursement amount.
        uint256 poolAfter = bridge.exitReservePool();
        assertLt(poolAfter, poolBefore);
        // totalReimbursed must track it.
        assertEq(bridge.totalReimbursed(), poolBefore - poolAfter);
    }

    function test_sponsored_withdraw_emits_sponsor_reimbursed_event() public {
        uint256 principal = _depositAndSetRoot(alice, 5 ether, ALICE_OWNER, keccak256("root2"));

        address sponsor = makeAddr("sponsor2");
        vm.deal(sponsor, 1 ether);

        // Non-zero gas price so reimbursement amount > 0.
        vm.txGasPrice(10 gwei);

        bytes32 nullifier = keccak256("sponsored_nullifier_2");
        vm.recordLogs();
        vm.prank(sponsor);
        bridge.withdraw(hex"deadbeef", nullifier, keccak256("root2"), principal, bob);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        // Find the SponsorReimbursed event (topic0 = keccak256("SponsorReimbursed(address,uint256,uint256)"))
        bytes32 sponsorReimbursedSig = keccak256("SponsorReimbursed(address,uint256,uint256)");
        bool found;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == sponsorReimbursedSig) {
                found = true;
                address emittedSponsor = address(uint160(uint256(logs[i].topics[1])));
                assertEq(emittedSponsor, sponsor);
                (uint256 reimbursed, uint256 gasCost) = abi.decode(logs[i].data, (uint256, uint256));
                // Both gasCost and reimbursement must be positive (non-zero gas price).
                assertGt(gasCost, 0);
                assertGt(reimbursed, 0);
                assertLe(reimbursed, gasCost);
                break;
            }
        }
        assertTrue(found, "SponsorReimbursed event not emitted");
    }

    function test_self_withdraw_no_reimbursement() public {
        // When msg.sender == recipient, no reimbursement should occur.
        uint256 principal = _depositAndSetRoot(alice, 5 ether, ALICE_OWNER, keccak256("self_root"));

        uint256 poolBefore = bridge.exitReservePool();
        uint256 reimbursedBefore = bridge.totalReimbursed();

        bytes32 nullifier = keccak256("self_nullifier");
        // alice withdraws to herself
        vm.prank(alice);
        bridge.withdraw(hex"deadbeef", nullifier, keccak256("self_root"), principal, alice);

        assertEq(bridge.exitReservePool(), poolBefore);
        assertEq(bridge.totalReimbursed(), reimbursedBefore);
    }

    function test_self_withdraw_no_sponsor_event() public {
        uint256 principal = _depositAndSetRoot(alice, 5 ether, ALICE_OWNER, keccak256("self_root2"));

        bytes32 nullifier = keccak256("self_nullifier2");
        vm.recordLogs();
        vm.prank(alice);
        bridge.withdraw(hex"deadbeef", nullifier, keccak256("self_root2"), principal, alice);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 sponsorReimbursedSig = keccak256("SponsorReimbursed(address,uint256,uint256)");
        for (uint256 i = 0; i < logs.length; i++) {
            assertNotEq(logs[i].topics[0], sponsorReimbursedSig, "Unexpected SponsorReimbursed");
        }
    }

    function test_sponsor_reimbursement_capped_at_pool() public {
        // Deploy a fresh bridge with exitReservePerDeposit = 0 so the pool stays at zero.
        SietchBridge freshImpl = new SietchBridge();
        address[] memory relayerList = new address[](1);
        relayerList[0] = rootUpdater;
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize, (owner, address(verifier), treasury, relayerList, 0)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(freshImpl), initData);
        SietchBridge noReserveBridge = SietchBridge(payable(address(proxy)));

        vm.deal(alice, 5 ether);
        vm.prank(alice);
        noReserveBridge.deposit{value: 5 ether}(ALICE_OWNER);

        bytes32 root = keccak256("no_reserve_root");
        vm.prank(rootUpdater);
        noReserveBridge.updateStateRoot(root);

        assertEq(noReserveBridge.exitReservePool(), 0);

        address sponsor = makeAddr("sponsor3");
        vm.deal(sponsor, 1 ether);

        // With 0 reserve, fee = 5 ether * 15 / 10000; principal = 5 ether - fee.
        uint256 fee = (5 ether * PROTOCOL_FEE_BPS) / BPS;
        uint256 noReservePrincipal = 5 ether - fee;

        bytes32 nullifier = keccak256("no_reserve_nullifier");
        uint256 sponsorBefore = sponsor.balance;

        vm.prank(sponsor);
        noReserveBridge.withdraw(hex"deadbeef", nullifier, root, noReservePrincipal, bob);

        // Pool was zero: sponsor gets nothing but call succeeds.
        assertEq(sponsor.balance, sponsorBefore);
        assertEq(noReserveBridge.totalReimbursed(), 0);
    }

    function test_top_up_reserve_increases_pool() public {
        uint256 poolBefore = bridge.exitReservePool();
        uint256 topUp = 1 ether;

        vm.deal(alice, topUp);
        vm.prank(alice);
        bridge.topUpReserve{value: topUp}();

        assertEq(bridge.exitReservePool(), poolBefore + topUp);
    }

    function test_top_up_reserve_emits_event() public {
        uint256 topUp = 0.5 ether;
        vm.deal(alice, topUp);
        vm.prank(alice);
        vm.expectEmit(true, false, false, true);
        emit SietchBridge.ReserveTopUp(alice, topUp);
        bridge.topUpReserve{value: topUp}();
    }

    function test_top_up_reserve_callable_by_anyone() public {
        address stranger = makeAddr("stranger");
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        bridge.topUpReserve{value: 0.1 ether}();
        assertGt(bridge.exitReservePool(), 0);
    }

    function test_available_principal_equals_balance_minus_pool() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        uint256 expected = address(bridge).balance - bridge.exitReservePool();
        assertEq(bridge.availablePrincipal(), expected);
    }

    function test_reserve_health_returns_correct_values() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        (uint256 pool, uint256 perDeposit, uint256 reimbursed) = bridge.reserveHealth();
        assertEq(pool, bridge.exitReservePool());
        assertEq(perDeposit, bridge.exitReservePerDeposit());
        assertEq(reimbursed, bridge.totalReimbursed());
    }

    function test_total_protocol_fees_tracked() public {
        uint256 fee1 = (2 ether * PROTOCOL_FEE_BPS) / BPS;
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);
        assertEq(bridge.totalProtocolFees(), fee1);

        uint256 fee2 = (3 ether * PROTOCOL_FEE_BPS) / BPS;
        vm.prank(bob);
        bridge.deposit{value: 3 ether}(BOB_OWNER);
        assertEq(bridge.totalProtocolFees(), fee1 + fee2);
    }

    function test_balance_invariant_after_top_up_and_withdraw() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        // Top up the reserve to ensure balance >= pool always.
        vm.deal(owner, 1 ether);
        vm.prank(owner);
        bridge.topUpReserve{value: 1 ether}();

        bytes32 root = keccak256("inv_root");
        _setRoot(root);

        uint256 principal = _principal(5 ether);
        bytes32 nullifier = keccak256("inv_nullifier");
        bridge.withdraw(hex"deadbeef", nullifier, root, principal, bob);

        // After withdrawal the balance invariant must still hold.
        assertGe(address(bridge).balance, bridge.exitReservePool());
    }

    function testFuzz_reserve_pool_never_exceeds_balance(uint256 amount) public {
        uint256 minAmount = EXIT_RESERVE * BPS / (BPS - PROTOCOL_FEE_BPS) + 1;
        amount = bound(amount, minAmount, 50 ether);

        vm.deal(alice, amount);
        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);

        assertLe(bridge.exitReservePool(), address(bridge).balance);
    }
}
