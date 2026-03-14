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

/// @dev Contract that reverts on receive — used to test treasury failure.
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

    bytes32 internal constant ALICE_OWNER =
        0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b;
    bytes32 internal constant BOB_OWNER =
        0x2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c;

    function setUp() public {
        verifier = new MockVerifier();

        SietchBridge implementation = new SietchBridge();
        bytes memory initData = abi.encodeCall(
            SietchBridge.initialize, (owner, address(verifier), treasury, rootUpdater)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementation), initData);
        bridge = SietchBridge(payable(address(proxy)));

        vm.deal(alice, 100 ether);
        vm.deal(bob, 100 ether);
    }

    /* Deposit */

    function test_deposit_locks_eth() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        assertEq(address(bridge).balance, 2 ether);
    }

    function test_deposit_emits_event() public {
        vm.prank(alice);
        vm.expectEmit(true, false, false, false);
        emit SietchBridge.Deposit(alice, 2 ether, bytes32(0), ALICE_OWNER);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);
    }

    function test_deposit_emits_sietch_owner() public {
        vm.recordLogs();
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        Vm.Log[] memory entries = vm.getRecordedLogs();
        assertEq(entries.length, 1);
        (uint256 amount,, bytes32 emittedOwner) =
            abi.decode(entries[0].data, (uint256, bytes32, bytes32));
        assertEq(amount, 2 ether);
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

    function test_multiple_deposits() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        vm.prank(bob);
        bridge.deposit{value: 5 ether}(BOB_OWNER);

        assertEq(address(bridge).balance, 8 ether);
    }

    function test_deposit_records_stored() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);

        (address depositor, uint256 amount, bytes32 sietchOwner, bool claimed) =
            bridge.depositRecords(0);
        assertEq(depositor, alice);
        assertEq(amount, 3 ether);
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
        assertEq(a2, 3 ether);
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
        amount = bound(amount, 1, 10_000 ether);
        vm.deal(alice, amount);
        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);
        assertEq(address(bridge).balance, amount);
    }

    /* Withdrawal */

    function _setRoot(bytes32 root) internal {
        vm.prank(rootUpdater);
        bridge.updateStateRoot(root);
    }

    function test_withdraw_valid_proof() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 nullifier = keccak256("nullifier_1");
        bytes32 root = keccak256("root");
        _setRoot(root);

        uint256 bobBefore = bob.balance;
        uint256 treasuryBefore = treasury.balance;

        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);

        uint256 fee = bridge.calculateFee(2 ether);
        assertEq(bob.balance, bobBefore + 2 ether - fee);
        assertEq(treasury.balance, treasuryBefore + fee);
    }

    function test_withdraw_invalid_proof_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);
        verifier.setShouldPass(false);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(SietchBridge.InvalidProof.selector);
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);
    }

    function test_withdraw_duplicate_nullifier_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 4 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);

        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.NullifierAlreadySpent.selector, nullifier)
        );
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);
    }

    function test_withdraw_exceeds_balance_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(
            abi.encodeWithSelector(SietchBridge.WithdrawalExceedsBalance.selector, 5 ether, 1 ether)
        );
        bridge.withdraw(hex"deadbeef", nullifier, root, 5 ether, bob);
    }

    function test_withdraw_fee_to_treasury() public {
        vm.prank(alice);
        bridge.deposit{value: 10 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        uint256 treasuryBefore = treasury.balance;

        bridge.withdraw(hex"deadbeef", nullifier, root, 10 ether, bob);

        uint256 fee = bridge.calculateFee(10 ether);
        assertGt(fee, 0);
        assertEq(treasury.balance, treasuryBefore + fee);
    }

    function test_withdraw_unknown_root_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 unknownRoot = keccak256("unknown");
        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.UnknownRoot.selector, unknownRoot));
        bridge.withdraw(hex"deadbeef", nullifier, unknownRoot, 2 ether, bob);
    }

    function test_withdraw_zero_root_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.UnknownRoot.selector, bytes32(0)));
        bridge.withdraw(hex"deadbeef", nullifier, bytes32(0), 2 ether, bob);
    }

    function test_withdraw_zero_recipient_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, address(0));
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
        bridge.withdraw(hex"deadbeef", nullifier, oldRoot, 2 ether, bob);

        uint256 fee = bridge.calculateFee(2 ether);
        assertEq(bob.balance, bobBefore + 2 ether - fee);
    }

    function test_withdraw_evicted_root_reverts() public {
        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 oldRoot = keccak256("root_old");
        _setRoot(oldRoot);

        uint32 histSize = bridge.ROOT_HISTORY_SIZE();
        for (uint256 i = 1; i <= histSize; i++) {
            _setRoot(keccak256(abi.encodePacked("evict_", i)));
        }

        assertFalse(bridge.isKnownRoot(oldRoot));

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(abi.encodeWithSelector(SietchBridge.UnknownRoot.selector, oldRoot));
        bridge.withdraw(hex"deadbeef", nullifier, oldRoot, 2 ether, bob);
    }

    function test_withdraw_reverting_treasury_blocks_withdrawal() public {
        RevertingReceiver badTreasury = new RevertingReceiver();
        vm.prank(owner);
        bridge.setTreasury(address(badTreasury));

        vm.prank(alice);
        bridge.deposit{value: 2 ether}(ALICE_OWNER);

        bytes32 root = keccak256("root");
        _setRoot(root);

        bytes32 nullifier = keccak256("nullifier_1");
        vm.expectRevert(SietchBridge.TransferFailed.selector);
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);
    }

    function testFuzz_withdraw_amount_plus_fee_equals_input(uint256 amount) public {
        amount = bound(amount, 1, 50 ether);

        vm.deal(alice, amount);
        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);

        bytes32 root = keccak256(abi.encodePacked("fuzz_root", amount));
        _setRoot(root);

        bytes32 nullifier = keccak256(abi.encodePacked("fuzz_withdraw", amount));
        uint256 recipientBefore = bob.balance;
        uint256 treasuryBefore = treasury.balance;

        bridge.withdraw(hex"deadbeef", nullifier, root, amount, bob);

        uint256 recipientGain = bob.balance - recipientBefore;
        uint256 treasuryGain = treasury.balance - treasuryBefore;
        assertEq(recipientGain + treasuryGain, amount);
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
        attacker.attack(nullifier1, nullifier2, root, 2 ether);
    }

    /* Fee schedule */

    function test_fee_tiers_all_brackets() public view {
        assertEq(bridge.calculateFee(1 ether), 0.005 ether);
        assertEq(bridge.calculateFee(2 ether), 0.01 ether);

        assertEq(bridge.calculateFee(5 ether), 0.02 ether);
        assertEq(bridge.calculateFee(10 ether), 0.04 ether);

        assertEq(bridge.calculateFee(25 ether), 0.075 ether);
        assertEq(bridge.calculateFee(50 ether), 0.15 ether);

        assertEq(bridge.calculateFee(100 ether), 0.2 ether);
        assertEq(bridge.calculateFee(500 ether), 1 ether);

        assertEq(bridge.calculateFee(1000 ether), 1.5 ether);
    }

    function test_fee_calculation_precision() public view {
        assertEq(bridge.calculateFee(2 ether), 0.01 ether);
        assertEq(bridge.calculateFee(10 ether), 0.04 ether);
        assertEq(bridge.calculateFee(50 ether), 0.15 ether);
        assertEq(bridge.calculateFee(500 ether), 1 ether);

        uint256 aboveTier1 = 2 ether + 1;
        uint256 aboveTier2 = 10 ether + 1;
        uint256 aboveTier3 = 50 ether + 1;
        uint256 aboveTier4 = 500 ether + 1;
        assertEq(bridge.calculateFee(aboveTier1), aboveTier1 * 40 / 10_000);
        assertEq(bridge.calculateFee(aboveTier2), aboveTier2 * 30 / 10_000);
        assertEq(bridge.calculateFee(aboveTier3), aboveTier3 * 20 / 10_000);
        assertEq(bridge.calculateFee(aboveTier4), aboveTier4 * 15 / 10_000);

        uint256 belowTier1 = 2 ether - 1;
        uint256 belowTier2 = 10 ether - 1;
        uint256 belowTier3 = 50 ether - 1;
        uint256 belowTier4 = 500 ether - 1;
        assertEq(bridge.calculateFee(belowTier1), belowTier1 * 50 / 10_000);
        assertEq(bridge.calculateFee(belowTier2), belowTier2 * 40 / 10_000);
        assertEq(bridge.calculateFee(belowTier3), belowTier3 * 30 / 10_000);
        assertEq(bridge.calculateFee(belowTier4), belowTier4 * 20 / 10_000);

        assertEq(bridge.calculateFee(1), 0);
    }

    function test_fee_zero_amount_returns_zero() public view {
        assertEq(bridge.calculateFee(0), 0);
    }

    function testFuzz_fee_rate_bounded(uint256 amount) public view {
        vm.assume(amount > 0 && amount < type(uint128).max);
        uint256 fee = bridge.calculateFee(amount);
        assertLe(fee, (amount * 50) / 10_000);
    }

    function testFuzz_fee_always_less_than_amount(uint256 amount) public view {
        amount = bound(amount, 1, type(uint128).max);
        uint256 fee = bridge.calculateFee(amount);
        assertLt(fee, amount);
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
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);
    }

    function test_pause_allows_deposits() public {
        vm.prank(owner);
        bridge.pause();

        vm.prank(alice);
        bridge.deposit{value: 1 ether}(ALICE_OWNER);
        assertEq(address(bridge).balance, 1 ether);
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
        bridge.withdraw(hex"deadbeef", nullifier, root, 2 ether, bob);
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

    function test_emergency_withdraw() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);

        assertEq(alice.balance, aliceBefore + 5 ether);
    }

    function test_emergency_withdraw_emits_event() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        vm.prank(alice);
        vm.expectEmit(true, true, false, true);
        emit SietchBridge.EmergencyWithdrawal(alice, 5 ether, 0);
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

    function test_emergency_withdraw_no_fee() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);

        assertEq(alice.balance, aliceBefore + 5 ether);
    }

    function test_emergency_withdraw_multiple_deposits() public {
        vm.prank(alice);
        bridge.deposit{value: 3 ether}(ALICE_OWNER);
        vm.prank(alice);
        bridge.deposit{value: 7 ether}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;

        vm.prank(alice);
        bridge.emergencyWithdraw(0);
        vm.prank(alice);
        bridge.emergencyWithdraw(1);

        assertEq(alice.balance, aliceBefore + 10 ether);
    }

    function test_emergency_withdraw_works_when_paused() public {
        vm.prank(alice);
        bridge.deposit{value: 5 ether}(ALICE_OWNER);

        vm.prank(owner);
        bridge.pause();

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);
        assertEq(alice.balance, aliceBefore + 5 ether);
    }

    function testFuzz_emergency_returns_exact_deposit(uint256 amount) public {
        amount = bound(amount, 1, 10_000 ether);
        vm.deal(alice, amount);

        vm.prank(alice);
        bridge.deposit{value: amount}(ALICE_OWNER);

        vm.warp(block.timestamp + bridge.ESCAPE_HATCH_DELAY() + 1);

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        bridge.emergencyWithdraw(0);
        assertEq(alice.balance, aliceBefore + amount);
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

        uint32 histSize = bridge.ROOT_HISTORY_SIZE();
        for (uint256 i = 0; i < histSize; i++) {
            _setRoot(keccak256(abi.encodePacked("fill_", i)));
        }

        assertFalse(bridge.isKnownRoot(firstRoot));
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
        bridge.setStateRootUpdater(newUpdater);
        assertEq(bridge.stateRootUpdater(), newUpdater);
    }

    function test_set_root_updater_zero_reverts() public {
        vm.prank(owner);
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        bridge.setStateRootUpdater(address(0));
    }

    function test_set_root_updater_non_owner_reverts() public {
        vm.prank(alice);
        vm.expectRevert();
        bridge.setStateRootUpdater(makeAddr("x"));
    }

    function test_set_root_updater_emits_event() public {
        address newUpdater = makeAddr("newUpdater");
        vm.prank(owner);
        vm.expectEmit(true, true, false, false);
        emit SietchBridge.StateRootUpdaterUpdated(rootUpdater, newUpdater);
        bridge.setStateRootUpdater(newUpdater);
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
        vm.expectRevert();
        bridge.initialize(owner, address(verifier), treasury, rootUpdater);
    }

    function test_initialize_zero_owner_reverts() public {
        SietchBridge impl = new SietchBridge();
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (address(0), address(verifier), treasury, rootUpdater)
            )
        );
    }

    function test_initialize_zero_verifier_reverts() public {
        SietchBridge impl = new SietchBridge();
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(SietchBridge.initialize, (owner, address(0), treasury, rootUpdater))
        );
    }

    function test_initialize_zero_treasury_reverts() public {
        SietchBridge impl = new SietchBridge();
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (owner, address(verifier), address(0), rootUpdater)
            )
        );
    }

    function test_initialize_zero_root_updater_reverts() public {
        SietchBridge impl = new SietchBridge();
        vm.expectRevert(SietchBridge.ZeroAddress.selector);
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (owner, address(verifier), treasury, address(0))
            )
        );
    }

    function test_initialize_emits_verifier_set() public {
        SietchBridge impl = new SietchBridge();
        vm.expectEmit(true, false, false, false);
        emit SietchBridge.VerifierSet(address(verifier));
        new ERC1967Proxy(
            address(impl),
            abi.encodeCall(
                SietchBridge.initialize, (owner, address(verifier), treasury, rootUpdater)
            )
        );
    }

    function test_implementation_cannot_be_initialized() public {
        SietchBridge impl = new SietchBridge();
        vm.expectRevert();
        impl.initialize(owner, address(verifier), treasury, rootUpdater);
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

        assertEq(address(bridge).balance, 5 ether);
        assertEq(bridge.stateRoot(), root);
        assertEq(bridge.depositCount(), 1);

        (,, bytes32 storedOwner,) = bridge.depositRecords(0);
        assertEq(storedOwner, ALICE_OWNER);
    }
}
