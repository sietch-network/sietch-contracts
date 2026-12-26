// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// @notice Tests of the helper alone. They are tests of no label (SIE-232 rule 22): no
/// contract code works anything out here, so tools/vectors/label_tests.py leaves this one
/// file out when it looks for the labels that have a test.
contract VectorCasesTest is Test, VectorCases {
    // Two labels, with the cases of the first around the case of the second: a good case
    // with a path, a refused one, and a good one without bytes.
    string internal constant MADE_UP = '{"counts":{"0x0101":"3","0x0102":"1"},"cases":['
        '{"id":"first","label":"0x0101","input":{"amount":"7"},'
        '"bytes":"0x01010007","result":"0x1111","path":"0x222222"},'
        '{"id":"other","label":"0x0102","input":{"amount":"5"},"bytes":"0x01020005","result":"0x33"},'
        '{"id":"second","label":"0x0101","input":{"amount":"8"},"refused":"length"},'
        '{"id":"third","label":"0x0101","input":{"amount":"9"},"result":"0x44"}' "]}";

    // ---- Made-up files

    function test_a_label_with_cases_gives_exactly_those_cases_in_their_order() public view {
        VectorCase[] memory cases = casesOf(MADE_UP, "0x0101");

        assertEq(cases.length, 3);
        assertEq(cases[0].id, "first");
        assertEq(cases[1].id, "second");
        assertEq(cases[2].id, "third");

        cases = casesOf(MADE_UP, "0x0102");

        assertEq(cases.length, 1);
        assertEq(cases[0].id, "other");
    }

    function test_a_good_case_gives_its_bytes_its_result_and_its_path() public view {
        VectorCase memory good = casesOf(MADE_UP, "0x0101")[0];

        assertEq(good.hashed, hex"01010007");
        assertEq(good.result, hex"1111");
        assertEq(good.path, hex"222222");
        assertEq(good.refused, "");
    }

    function test_a_refused_case_gives_its_reason_and_nothing_else() public view {
        VectorCase memory refused = casesOf(MADE_UP, "0x0101")[1];

        assertEq(refused.refused, "length");
        assertEq(refused.hashed, "");
        assertEq(refused.result, "");
        assertEq(refused.path, "");
    }

    function test_a_good_case_without_bytes_and_path_gives_its_result_alone() public view {
        VectorCase memory good = casesOf(MADE_UP, "0x0101")[2];

        assertEq(good.result, hex"44");
        assertEq(good.hashed, "");
        assertEq(good.path, "");
        assertEq(good.refused, "");
    }

    function test_the_input_of_a_case_is_read_at_its_place_in_the_file() public view {
        VectorCase[] memory cases = casesOf(MADE_UP, "0x0101");

        assertEq(cases[0].at, ".cases[0]");
        assertEq(cases[1].at, ".cases[2]");
        assertEq(cases[2].at, ".cases[3]");
        assertEq(vm.parseJsonString(MADE_UP, string.concat(cases[1].at, ".input.amount")), "8");
    }

    function test_a_label_without_a_case_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(NoCaseOfLabel.selector, "0x0103"));
        this.read(MADE_UP, "0x0103");
    }

    function test_a_label_that_only_starts_like_one_with_cases_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(NoCaseOfLabel.selector, "0x01"));
        this.read(MADE_UP, "0x01");
    }

    function test_a_file_without_a_case_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(NoCaseOfLabel.selector, "0x0101"));
        this.read('{"counts":{},"cases":[]}', "0x0101");
    }

    // ---- The committed file

    // The number of cases is taken from the file's own counts: later issues add cases.
    function test_the_committed_file_gives_as_many_cases_of_a_label_as_its_counts_name()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0101");

        assertGt(cases.length, 0);
        assertEq(cases.length, vm.parseUint(vm.parseJsonString(file, ".counts.0x0101")));
        // Hashes, because a failure would print both texts in full.
        assertEq(
            keccak256(bytes(file)), keccak256(bytes(vm.readFile("vectors/sietch-vectors.json")))
        );
    }

    function test_every_case_from_the_committed_file_is_one_of_the_label_and_stands_once()
        public
        view
    {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0101");

        assertGt(cases.length, 0);
        for (uint256 i; i < cases.length; ++i) {
            string memory at = cases[i].at;
            assertEq(vm.parseJsonString(file, string.concat(at, ".label")), "0x0101", at);
            assertEq(vm.parseJsonString(file, string.concat(at, ".id")), cases[i].id, at);
            // A good case has a result and a refused one a reason, never both.
            assertTrue((cases[i].result.length == 0) != (bytes(cases[i].refused).length == 0), at);
            for (uint256 earlier; earlier < i; ++earlier) {
                assertNotEq(cases[earlier].at, at);
            }
        }
    }

    function test_a_label_without_a_case_in_the_committed_file_reverts() public {
        // ADR-101 section 1: 0x0000 is never used.
        vm.expectRevert(abi.encodeWithSelector(NoCaseOfLabel.selector, "0x0000"));
        this.readCommitted("0x0000");
    }

    /// @dev External so that a test can expect its revert.
    function read(string calldata file, string calldata label) external view {
        casesOf(file, label);
    }

    /// @dev External so that a test can expect its revert.
    function readCommitted(string calldata label) external view {
        vectorCases(label);
    }
}

/// @dev A contract of its own: one function more in the contract above changes the gas that
/// .gas-snapshot holds for its tests.
contract VectorCasesOfANameTest is Test, VectorCases {
    // A name in place of a label number: a good case, and a refused one with its faulty bytes.
    string internal constant MADE_UP_NAME = '{"counts":{"payExit":"2"},"cases":['
        '{"id":"whole","label":"payExit","input":{"marker":"0x07"},"bytes":"0x0a0b0c"},'
        '{"id":"short","label":"payExit","input":{"marker":"0x07","missingBytes":"1"},'
        '"bytes":"0x0a0b","refused":"length"}' "]}";

    function test_a_good_case_of_a_name_gives_its_bytes_alone() public view {
        VectorCase memory good = casesOf(MADE_UP_NAME, "payExit")[0];

        assertEq(good.id, "whole");
        assertEq(good.hashed, hex"0a0b0c");
        assertEq(good.result, "");
        assertEq(good.refused, "");
    }

    function test_a_refused_case_of_a_name_gives_its_bytes_and_its_reason() public view {
        VectorCase memory refused = casesOf(MADE_UP_NAME, "payExit")[1];

        assertEq(refused.id, "short");
        assertEq(refused.hashed, hex"0a0b");
        assertEq(refused.result, "");
        assertEq(refused.refused, "length");
    }
}
