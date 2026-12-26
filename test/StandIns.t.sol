// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {IRootContract} from "../src/interfaces/IRootContract.sol";
import {ISanctionsList} from "../src/interfaces/ISanctionsList.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {BlockingToken} from "./utils/BlockingToken.sol";
import {CallbackFeePot} from "./utils/CallbackFeePot.sol";
import {CallbackToken} from "./utils/CallbackToken.sol";
import {FeeOnTransferToken} from "./utils/FeeOnTransferToken.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {OddListStandIn} from "./utils/OddListStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {ShrinkingToken} from "./utils/ShrinkingToken.sol";
import {SlowListStandIn} from "./utils/SlowListStandIn.sol";
import {VaultStandIn} from "./utils/VaultStandIn.sol";

/// Called by the token and by the fee pot that call back. It counts the calls and can
/// refuse.
contract CallbackTarget {
    error NotNow();

    uint256 public calls;

    function ping(uint256 number) external returns (uint256) {
        ++calls;
        return number + 1;
    }

    /// Like `ping`, and it takes ether.
    function pay(uint256 number) external payable returns (uint256) {
        ++calls;
        return number + 1;
    }

    function refuse() external pure {
        revert NotNow();
    }
}

/// Each stand-in does what its name says, because the tests of the vault rely on it.
contract StandInsTest is Test {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function test_the_root_contract_gives_the_answers_a_test_sets() public {
        RootContractStandIn standIn = new RootContractStandIn();
        IRootContract root = standIn;

        assertFalse(root.depositsOpen());
        assertEq(root.creditPrice(), 0);
        assertEq(root.recordFinishedRoots(), 0);
        assertEq(root.numberOfStops(), 0);
        assertEq(root.takeDepositNumber(), 1);
        assertEq(root.takeDepositNumber(), 2);

        standIn.setDepositsOpen(true);
        standIn.setCreditPrice(4_000_000_000_000);
        standIn.setHighestDepositCovered(41);
        standIn.setNumberOfStops(18_446_744_073_709_551_615);
        standIn.setNextDepositNumber(4_294_967_295);

        assertTrue(root.depositsOpen());
        assertEq(root.creditPrice(), 4_000_000_000_000);
        assertEq(root.recordFinishedRoots(), 41);
        assertEq(root.numberOfStops(), 18_446_744_073_709_551_615);
        assertEq(root.takeDepositNumber(), 4_294_967_295);
    }

    function test_the_root_contract_keeps_the_lock_for_the_one_that_set_it() public {
        RootContractStandIn root = new RootContractStandIn();
        assertFalse(root.paymentLocked());

        vm.expectRevert(RootContractStandIn.NotLocked.selector);
        root.unlockPayments();

        vm.prank(alice);
        root.lockPayments();
        assertTrue(root.paymentLocked());

        vm.expectRevert(RootContractStandIn.AlreadyLocked.selector);
        vm.prank(bob);
        root.lockPayments();

        vm.expectRevert(RootContractStandIn.NotTheLockHolder.selector);
        vm.prank(bob);
        root.unlockPayments();

        vm.prank(alice);
        root.unlockPayments();
        assertFalse(root.paymentLocked());
    }

    function test_the_root_contract_refuses_every_call_when_told_to() public {
        RootContractStandIn root = new RootContractStandIn();
        root.setRefuses(true);

        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.takeDepositNumber();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.depositsOpen();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.creditPrice();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.recordFinishedRoots();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.numberOfStops();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.paymentLocked();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.lockPayments();
        vm.expectRevert(RootContractStandIn.Refused.selector);
        root.unlockPayments();

        root.setRefuses(false);
        assertEq(root.takeDepositNumber(), 1);
    }

    // The interface says of both calls that they revert while the lock is on. A vault
    // that sets the lock first would pass with a stand-in that answers anyway, and fail
    // with the real root contract.

    function test_the_root_contract_refuses_to_record_finished_roots_while_its_lock_is_on() public {
        RootContractStandIn root = new RootContractStandIn();
        root.setHighestDepositCovered(41);
        vm.prank(alice);
        root.lockPayments();

        vm.expectRevert(RootContractStandIn.LockIsOn.selector);
        root.recordFinishedRoots();
        // Also for the one that holds the lock.
        vm.expectRevert(RootContractStandIn.LockIsOn.selector);
        vm.prank(alice);
        root.recordFinishedRoots();

        vm.prank(alice);
        root.unlockPayments();
        assertEq(root.recordFinishedRoots(), 41);
    }

    function test_the_root_contract_refuses_to_give_out_a_deposit_number_while_its_lock_is_on()
        public
    {
        RootContractStandIn root = new RootContractStandIn();
        vm.prank(alice);
        root.lockPayments();

        vm.expectRevert(RootContractStandIn.LockIsOn.selector);
        root.takeDepositNumber();
        vm.expectRevert(RootContractStandIn.LockIsOn.selector);
        vm.prank(alice);
        root.takeDepositNumber();

        // No number was used up by the refused calls.
        vm.prank(alice);
        root.unlockPayments();
        assertEq(root.takeDepositNumber(), 1);
    }

    function test_the_list_contract_answers_with_the_number_set_for_an_address() public {
        SanctionsListStandIn standIn = new SanctionsListStandIn();
        ISanctionsList list = standIn;
        assertEq(list.isSanctioned(alice), 0);

        standIn.setAnswer(alice, 1);
        assertEq(list.isSanctioned(alice), 1);
        assertEq(list.isSanctioned(bob), 0);

        // An interface that declared a bool would revert here instead of reading 2.
        standIn.setAnswer(alice, 2);
        assertEq(list.isSanctioned(alice), 2);
    }

    function test_the_list_contract_names_the_root_contract_that_a_test_sets() public {
        SanctionsListStandIn list = new SanctionsListStandIn();
        assertEq(list.rootContract(), address(0));

        list.setRootContract(alice);

        assertEq(list.rootContract(), alice);
    }

    function test_the_vault_stand_in_shows_the_asset_and_list_contract_it_is_given() public {
        VaultStandIn vault = new VaultStandIn(7, alice);

        assertEq(vault.asset(), 7);
        assertEq(vault.listContract(), alice);
    }

    function test_the_vault_stand_in_makes_its_calls_in_order_itself_and_goes_on_after_a_refused_one()
        public
    {
        VaultStandIn vault = new VaultStandIn(7, alice);
        RootContractStandIn root = new RootContractStandIn();
        CallbackTarget target = new CallbackTarget();
        vm.deal(address(vault), 1);
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](5);
        calls[0] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.lockPayments, ()));
        calls[1] = VaultStandIn.Call(address(target), 0, abi.encodeCall(target.refuse, ()));
        calls[2] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.paymentLocked, ()));
        // Only the holder of the lock can lift it, so the calls come from the stand-in.
        calls[3] = VaultStandIn.Call(address(root), 0, abi.encodeCall(root.unlockPayments, ()));
        calls[4] = VaultStandIn.Call(address(target), 1, abi.encodeCall(target.pay, (41)));

        VaultStandIn.Result[] memory results = vault.run(calls);

        assertEq(results.length, 5);
        assertTrue(results[0].accepted);
        assertFalse(results[1].accepted);
        assertEq(results[1].answer, abi.encodeWithSelector(CallbackTarget.NotNow.selector));
        assertEq(results[2].answer, abi.encode(true));
        assertTrue(results[3].accepted);
        assertEq(results[4].answer, abi.encode(uint256(42)));
        assertEq(address(target).balance, 1);
    }

    function test_the_odd_list_contract_answers_or_reverts_with_the_bytes_a_test_sets() public {
        OddListStandIn list = new OddListStandIn();
        bytes memory question = abi.encodeCall(ISanctionsList.isSanctioned, (alice));

        (bool answered, bytes memory answer) = address(list).staticcall(question);
        assertTrue(answered);
        assertEq(answer, "");

        list.answerWith(hex"0102030405");
        (answered, answer) = address(list).staticcall(question);
        assertTrue(answered);
        assertEq(answer, hex"0102030405");

        list.revertWith(hex"0a0b0c");
        (answered, answer) = address(list).staticcall(question);
        assertFalse(answered);
        assertEq(answer, hex"0a0b0c");
    }

    function test_the_odd_list_contract_answers_100000_zero_bytes_within_the_gas_of_the_question()
        public
    {
        OddListStandIn list = new OddListStandIn();
        list.answerWithZeros(100_000);

        (bool answered, bytes memory answer) = address(list).staticcall{gas: 100_000}(
            abi.encodeCall(ISanctionsList.isSanctioned, (alice))
        );

        assertTrue(answered);
        assertEq(answer.length, 100_000);
        assertEq(keccak256(answer), keccak256(new bytes(100_000)));
    }

    function test_the_odd_list_contract_uses_up_all_the_gas_it_is_sent() public {
        OddListStandIn list = new OddListStandIn();
        list.useUpGas();
        bytes memory question = abi.encodeCall(ISanctionsList.isSanctioned, (alice));

        uint256 before = gasleft();
        (bool answered, bytes memory answer) = address(list).staticcall{gas: 100_000}(question);
        uint256 used = before - gasleft();

        assertFalse(answered);
        assertEq(answer, "");
        assertGe(used, 100_000);
    }

    function test_the_slow_list_contract_answers_1_with_100000_gas_and_fails_with_50_less() public {
        SlowListStandIn list = new SlowListStandIn();
        bytes memory question = abi.encodeCall(ISanctionsList.isSanctioned, (alice));

        (bool answered, bytes memory answer) = address(list).staticcall{gas: 100_000}(question);
        assertTrue(answered);
        assertEq(answer, bytes.concat(bytes32(uint256(1))));

        (answered,) = address(list).staticcall{gas: 99_950}(question);
        assertFalse(answered);
    }

    function test_the_fee_pot_accepts_ether_until_it_is_told_to_refuse() public {
        FeePotStandIn pot = new FeePotStandIn();

        (bool accepted,) = address(pot).call{value: 3}("");
        assertTrue(accepted);
        assertEq(address(pot).balance, 3);

        pot.setRefuses(true);
        (accepted,) = address(pot).call{value: 1}("");
        assertFalse(accepted);
        assertEq(address(pot).balance, 3);

        pot.setRefuses(false);
        (accepted,) = address(pot).call{value: 1}("");
        assertTrue(accepted);
        assertEq(address(pot).balance, 4);
    }

    function test_the_calling_fee_pot_calls_once_with_the_ether_set_while_it_receives_ether()
        public
    {
        CallbackFeePot pot = new CallbackFeePot();
        CallbackTarget target = new CallbackTarget();
        vm.deal(address(pot), 10);
        pot.setCallback(address(target), 4, abi.encodeCall(CallbackTarget.pay, (7)));
        assertFalse(pot.calledBack());

        (bool accepted,) = address(pot).call{value: 3}("");

        assertTrue(accepted);
        assertEq(target.calls(), 1);
        assertTrue(pot.calledBack());
        assertTrue(pot.callbackSucceeded());
        assertEq(abi.decode(pot.callbackAnswer(), (uint256)), 8);
        assertEq(address(pot).balance, 9);
        assertEq(address(target).balance, 4);

        (accepted,) = address(pot).call{value: 1}("");
        assertTrue(accepted);
        assertEq(target.calls(), 1);
        assertEq(address(pot).balance, 10);
    }

    function test_the_calling_fee_pot_keeps_the_refusal_of_its_call_and_still_accepts_the_ether()
        public
    {
        CallbackFeePot pot = new CallbackFeePot();
        CallbackTarget target = new CallbackTarget();
        pot.setCallback(address(target), 0, abi.encodeCall(CallbackTarget.refuse, ()));

        (bool accepted,) = address(pot).call{value: 3}("");

        assertTrue(accepted);
        assertTrue(pot.calledBack());
        assertFalse(pot.callbackSucceeded());
        assertEq(pot.callbackAnswer(), abi.encodeWithSelector(CallbackTarget.NotNow.selector));
        assertEq(address(pot).balance, 3);
    }

    function test_the_calling_fee_pot_accepts_ether_without_a_call_when_none_is_set() public {
        CallbackFeePot pot = new CallbackFeePot();

        (bool accepted,) = address(pot).call{value: 3}("");

        assertTrue(accepted);
        assertFalse(pot.calledBack());
        assertEq(address(pot).balance, 3);
    }

    function test_the_normal_token_moves_exactly_the_amount_sent() public {
        MockUSDT token = new MockUSDT();
        token.mint(alice, 100);

        vm.prank(alice);
        token.transfer(bob, 60);
        assertEq(token.balanceOf(alice), 40);
        assertEq(token.balanceOf(bob), 60);

        vm.prank(alice);
        token.approve(address(this), 40);
        token.transferFrom(alice, bob, 40);
        assertEq(token.balanceOf(alice), 0);
        assertEq(token.balanceOf(bob), 100);
    }

    function test_the_token_with_a_transfer_fee_keeps_one_percent() public {
        FeeOnTransferToken token = new FeeOnTransferToken();
        token.mint(alice, 300);
        assertEq(token.balanceOf(alice), 300);

        vm.prank(alice);
        token.transfer(bob, 100);
        assertEq(token.balanceOf(alice), 200);
        assertEq(token.balanceOf(bob), 99);

        vm.prank(alice);
        token.approve(address(this), 200);
        token.transferFrom(alice, bob, 200);
        assertEq(token.balanceOf(alice), 0);
        assertEq(token.balanceOf(bob), 99 + 198);

        // The fee is rounded down: of 99 units nothing is kept.
        vm.prank(bob);
        token.transfer(alice, 99);
        assertEq(token.balanceOf(alice), 99);
    }

    function test_the_shrinking_token_lowers_a_balance_without_a_transfer() public {
        ShrinkingToken token = new ShrinkingToken();
        token.mint(alice, 100);

        vm.prank(alice);
        token.transfer(bob, 100);
        assertEq(token.balanceOf(bob), 100);

        token.shrink(bob, 30);
        assertEq(token.balanceOf(bob), 70);
        assertEq(token.balanceOf(alice), 0);
    }

    function test_the_blocking_token_refuses_every_transfer_to_the_blocked_address_also_of_0()
        public
    {
        BlockingToken token = new BlockingToken();
        token.mint(alice, 100);
        vm.prank(alice);
        token.approve(address(this), 100);

        vm.prank(alice);
        token.transfer(bob, 10);
        assertEq(token.balanceOf(bob), 10);

        token.setBlocked(bob);

        bytes memory refusal = abi.encodeWithSelector(BlockingToken.Blocked.selector, bob);
        vm.expectRevert(refusal);
        vm.prank(alice);
        token.transfer(bob, 10);
        vm.expectRevert(refusal);
        vm.prank(alice);
        token.transfer(bob, 0);
        vm.expectRevert(refusal);
        token.transferFrom(alice, bob, 10);
        assertEq(token.balanceOf(bob), 10);
        assertEq(token.balanceOf(alice), 90);

        // Only transfers to it are refused: it still sends, and others still receive.
        vm.prank(bob);
        token.transfer(alice, 4);
        assertEq(token.balanceOf(bob), 6);
        assertEq(token.balanceOf(alice), 94);

        token.setBlocked(address(0));
        vm.prank(alice);
        token.transfer(bob, 10);
        assertEq(token.balanceOf(bob), 16);
    }

    function test_the_calling_token_calls_back_once_during_a_transfer() public {
        CallbackToken token = new CallbackToken();
        CallbackTarget target = new CallbackTarget();
        token.mint(alice, 100);
        token.setCallback(address(target), abi.encodeCall(CallbackTarget.ping, (7)));
        assertFalse(token.calledBack());

        vm.prank(alice);
        token.transfer(bob, 60);

        assertEq(target.calls(), 1);
        assertTrue(token.calledBack());
        assertTrue(token.callbackSucceeded());
        assertEq(abi.decode(token.callbackAnswer(), (uint256)), 8);
        assertEq(token.balanceOf(bob), 60);

        vm.prank(alice);
        token.transfer(bob, 40);
        assertEq(target.calls(), 1);
        assertEq(token.balanceOf(bob), 100);
    }

    function test_the_calling_token_keeps_the_refusal_of_its_call_and_still_transfers() public {
        CallbackToken token = new CallbackToken();
        CallbackTarget target = new CallbackTarget();
        token.mint(alice, 100);
        token.setCallback(address(target), abi.encodeCall(CallbackTarget.refuse, ()));

        vm.prank(alice);
        token.approve(address(this), 100);
        token.transferFrom(alice, bob, 100);

        assertTrue(token.calledBack());
        assertFalse(token.callbackSucceeded());
        assertEq(token.callbackAnswer(), abi.encodeWithSelector(CallbackTarget.NotNow.selector));
        assertEq(token.balanceOf(bob), 100);
    }
}
