// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {ISanctionsList} from "../src/interfaces/ISanctionsList.sol";
import {SanctionsQuestion} from "../src/lib/SanctionsQuestion.sol";
import {OddListStandIn} from "./utils/OddListStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SanctionsQuestionHarness} from "./utils/SanctionsQuestionHarness.sol";
import {SlowListStandIn} from "./utils/SlowListStandIn.sol";

/// Measures what a question costs the contract that asks it.
contract Meter {
    /// The gas that one call of `ask` uses, less the gas of the same question sent from
    /// here without copying a byte of the answer. Harness and list contract are called once
    /// before, so that neither measurement pays for a first access.
    function ownGasOfAsking(SanctionsQuestionHarness harness, address list, address account)
        external
        view
        returns (uint256)
    {
        bytes memory question = abi.encodeCall(ISanctionsList.isSanctioned, (account));
        harness.ask(list, account);

        uint256 before = gasleft();
        harness.ask(list, account);
        uint256 all = before - gasleft();

        uint256 ofTheQuestion;
        assembly ("memory-safe") {
            let left := gas()
            pop(staticcall(100000, list, add(question, 0x20), mload(question), 0, 0))
            ofTheQuestion := sub(left, gas())
        }
        return all - ofTheQuestion;
    }
}

/// The question to the list contract (SIE-414). Every expected value is from ADR-101
/// section 10, "The question", or from SIE-259 rule 29. None is worked out with the library.
contract SanctionsQuestionTest is Test {
    address internal constant ALICE = address(uint160(0xA1A2A3a4A5A6A7A8a9aAabaCAdaEaFB0B1b2B3B4));
    address internal bob = makeAddr("bob");

    SanctionsQuestionHarness internal harness;
    SanctionsListStandIn internal list;
    OddListStandIn internal odd;
    SlowListStandIn internal slow;

    /// The list contracts are deployed here and not in a test: an address that a test
    /// deploys is already warm there, and a first call to a cold one costs 2,500 gas more.
    function setUp() public {
        harness = new SanctionsQuestionHarness();
        list = new SanctionsListStandIn();
        odd = new OddListStandIn();
        slow = new SlowListStandIn();
    }

    // ---- The three answers

    // An answer that nobody set must never read as "not listed".
    function test_no_valid_answer_is_the_first_of_the_three_answers() public pure {
        SanctionsQuestion.Answer unset;
        assertTrue(unset == SanctionsQuestion.Answer.NoValidAnswer);
        assertEq(uint256(SanctionsQuestion.Answer.NoValidAnswer), 0);
        assertEq(uint256(type(SanctionsQuestion.Answer).max), 2);
    }

    function test_32_bytes_that_hold_0_are_the_answer_not_listed() public {
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NotListed);

        // The answer is the one for the address asked about.
        list.setAnswer(bob, 1);
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NotListed);
    }

    function test_32_bytes_that_hold_1_are_the_answer_listed() public {
        list.setAnswer(ALICE, 1);

        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.Listed);
        assertAnswer(address(list), bob, SanctionsQuestion.Answer.NotListed);
    }

    function test_32_bytes_that_hold_2_are_no_valid_answer() public {
        list.setAnswer(ALICE, 2);

        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    // The whole number counts, not its last byte or its last bit.
    function test_32_bytes_that_end_like_0_or_1_and_hold_another_number_are_no_valid_answer()
        public
    {
        list.setAnswer(ALICE, 256);
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        list.setAnswer(ALICE, 257);
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        list.setAnswer(ALICE, 3);
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        list.setAnswer(ALICE, (1 << 255) | 1);
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        list.setAnswer(ALICE, type(uint256).max);
        assertAnswer(address(list), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    // ---- Answers of another length

    function test_an_answer_of_0_bytes_is_no_valid_answer() public {
        odd.answerWith("");

        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    // One byte short of the number 0, and one byte short of the number 1.
    function test_an_answer_of_31_bytes_is_no_valid_answer() public {
        odd.answerWith(new bytes(31));
        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        odd.answerWith(bytes.concat(new bytes(30), hex"01"));
        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    // The first 32 bytes alone would be the number 0, then the number 1.
    function test_an_answer_of_33_bytes_is_no_valid_answer() public {
        odd.answerWith(new bytes(33));
        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        odd.answerWith(bytes.concat(bytes32(uint256(1)), hex"00"));
        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    function test_an_answer_of_64_bytes_is_no_valid_answer() public {
        odd.answerWith(bytes.concat(bytes32(0), bytes32(uint256(1))));
        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);

        odd.answerWith(bytes.concat(bytes32(uint256(1)), bytes32(0)));
        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    // A copy of 100,000 bytes costs 3 gas for each of its 3,125 words and more for the
    // memory they need. Both answers are refused for their length on the same path, so the
    // contract that asks spends the same gas itself on either.
    function test_an_answer_of_100000_bytes_is_no_valid_answer_and_costs_the_asking_contract_no_more_than_one_of_64_bytes()
        public
    {
        OddListStandIn short = new OddListStandIn();
        short.answerWithZeros(64);
        odd.answerWithZeros(100_000);
        Meter meter = new Meter();

        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
        assertEq(
            meter.ownGasOfAsking(harness, address(odd), ALICE),
            meter.ownGasOfAsking(harness, address(short), ALICE)
        );
    }

    // ---- Failures

    function test_a_list_contract_that_reverts_gives_no_valid_answer() public {
        odd.revertWith("");

        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    function test_a_list_contract_that_reverts_with_32_bytes_that_hold_0_gives_no_valid_answer()
        public
    {
        odd.revertWith(bytes.concat(bytes32(0)));

        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    function test_a_list_contract_that_reverts_with_32_bytes_that_hold_1_gives_no_valid_answer()
        public
    {
        odd.revertWith(bytes.concat(bytes32(uint256(1))));

        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    function test_a_list_contract_that_uses_up_its_gas_gives_no_valid_answer() public {
        odd.useUpGas();

        assertAnswer(address(odd), ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    function test_a_list_contract_without_code_gives_no_valid_answer() public {
        address empty = makeAddr("no code");
        assertEq(empty.code.length, 0);

        assertAnswer(empty, ALICE, SanctionsQuestion.Answer.NoValidAnswer);
    }

    // ---- The call and its gas

    function test_the_question_is_the_36_bytes_of_the_adr_sent_once_with_exactly_100000_gas()
        public
    {
        // The first 4 bytes of Keccak-256 of `isSanctioned(address)`, 12 zero bytes, then
        // the address.
        bytes memory question =
            hex"df592f7d000000000000000000000000a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4";
        assertEq(question.length, 36);

        // Far more gas is left here than the 100,000 that go with the question.
        vm.expectCall(address(list), 0, 100_000, question, 1);
        vm.expectCall(address(list), "", 1);
        harness.ask{gas: 5_000_000}(address(list), ALICE);
    }

    // A caller that goes ahead on "no valid answer" must never get it for a listed
    // address because too little gas was sent (SIE-259 rule 29).
    function test_a_listed_address_asked_about_with_each_gas_amount_from_100000_to_111000_is_listed_or_the_call_reverts()
        public
    {
        list.setAnswer(ALICE, 1);

        assertListedOrRevertedForEachGasAmount(address(list));
    }

    function test_a_listed_address_is_listed_or_the_call_reverts_also_if_the_list_contract_needs_nearly_all_its_gas()
        public
        view
    {
        assertListedOrRevertedForEachGasAmount(address(slow));
    }

    // ---- Helpers

    function assertAnswer(address listContract, address account, SanctionsQuestion.Answer expected)
        internal
        view
    {
        assertEq(uint256(harness.ask(listContract, account)), uint256(expected));
    }

    /// Asks about Alice, whom `listContract` lists, once with each gas amount. From the
    /// gas sent, the harness spends a little before the library looks at what is left, so
    /// the row starts with too little and ends with enough. The first question that is
    /// asked finds the list contract cold, with just enough gas left.
    function assertListedOrRevertedForEachGasAmount(address listContract) internal view {
        uint256 listed;
        uint256 reverted;
        uint256 mostLeftAtARevert;
        for (uint256 gasSent = 100_000; gasSent < 111_000; ++gasSent) {
            // A call of its own, so that this row's memory does not grow with every answer.
            (bool answered, uint256 gasLeft) = this.listedOrReverted(listContract, gasSent);
            if (answered) {
                ++listed;
            } else {
                ++reverted;
                if (gasLeft > mostLeftAtARevert) mostLeftAtARevert = gasLeft;
            }
        }
        assertGt(listed, 0, "never answered");
        assertGt(reverted, 0, "never reverted");
        // The limit is exactly 110,000: with one gas less the call reverts.
        assertEq(mostLeftAtARevert, 109_999, "most gas left at a revert");
    }

    /// Asks about Alice with `gasSent` and fails unless the answer is "listed" or the call
    /// reverted with the named error. Returns which it was, and the gas left that the error
    /// names.
    function listedOrReverted(address listContract, uint256 gasSent)
        external
        view
        returns (bool answered, uint256 gasLeft)
    {
        bytes memory answer;
        (answered, answer) = address(harness).staticcall{gas: gasSent}(
            abi.encodeCall(SanctionsQuestionHarness.ask, (listContract, ALICE))
        );
        if (answered) {
            assertEq(answer.length, 32, "length of the answer");
            assertEq(uint256(bytes32(answer)), uint256(SanctionsQuestion.Answer.Listed), "answer");
            return (true, 0);
        }
        // The name and two numbers of 32 bytes each. A call that ran out of gas would have
        // answered with no bytes.
        assertEq(answer.length, 68, "length of the refusal");
        assertEq(bytes4(answer), SanctionsQuestion.TooLittleGasForQuestion.selector, "refusal");
        uint256 gasNeeded;
        assembly ("memory-safe") {
            gasLeft := mload(add(answer, 0x24))
            gasNeeded := mload(add(answer, 0x44))
        }
        assertEq(gasNeeded, 110_000, "gas needed");
        assertLt(gasLeft, 110_000, "gas left at a revert");
    }
}
