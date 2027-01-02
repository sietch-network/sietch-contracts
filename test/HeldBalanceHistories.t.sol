// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {HeldBalance} from "../src/lib/HeldBalance.sol";
import {HeldBalanceHarness} from "./utils/HeldBalanceHarness.sol";

/// Runs the histories of vectors/held-balance-histories.json through the library. The file
/// follows ADR-120 and not the library, and core tests against it too.
contract HeldBalanceHistoriesTest is Test {
    struct HistoryStep {
        uint256 time;
        string kind;
        uint256 amount;
        uint256 usersMoney;
        HeldBalance.Entry[] levels;
        HeldBalance.Entry[] peaks;
        uint256 b;
    }

    /// The structs of one step, so that one call reads all steps of a history: a call for
    /// each value would parse the whole file each time. Forge looks these names up among all
    /// structs of the project and stops if two have one, so neither is `Step` or `Entry`.
    string internal constant STEP_TYPES = "HistoryStep(uint256 time,string kind,uint256 amount,uint256 usersMoney,HistoryEntry[] levels,HistoryEntry[] peaks,uint256 b)"
        "HistoryEntry(uint64 time,uint96 level)";

    function test_every_history_gives_the_lists_users_money_and_b_of_each_step() public {
        this.follow(vm.readFile("vectors/held-balance-histories.json"));
    }

    function test_a_file_without_a_history_does_not_pass() public {
        vm.expectRevert(bytes("no history in the file: 0 <= 0"));
        this.follow('{"histories": []}');
    }

    function follow(string calldata json) external {
        uint256 count = 0;
        // One array of all histories with their steps is too deep for the compiler's stack.
        while (vm.keyExistsJson(json, historyAt(count))) {
            followOne(json, historyAt(count));
            ++count;
        }
        assertGt(count, 0, "no history in the file");
    }

    function historyAt(uint256 number) private pure returns (string memory) {
        return string.concat(".histories[", vm.toString(number), "]");
    }

    function followOne(string calldata json, string memory history) private {
        string memory name = vm.parseJsonString(json, string.concat(history, ".name"));
        HistoryStep[] memory steps = abi.decode(
            vm.parseJsonTypeArray(json, string.concat(history, ".steps"), STEP_TYPES),
            (HistoryStep[])
        );
        HeldBalanceHarness harness = new HeldBalanceHarness();
        uint256 money = 0;
        for (uint256 i = 0; i < steps.length; ++i) {
            string memory at = string.concat(name, ", step ", vm.toString(i));
            money = takeStep(harness, steps[i], money, at);
        }
    }

    /// Takes one step and compares everything that the file holds after it.
    /// @return Users' money after the step.
    function takeStep(
        HeldBalanceHarness harness,
        HistoryStep memory step,
        uint256 money,
        string memory at
    ) private returns (uint256) {
        assertLe(step.time, type(uint64).max, at);
        uint64 time = uint64(step.time);

        bytes32 kind = keccak256(bytes(step.kind));
        if (kind == keccak256("question")) {
            assertEq(step.amount, 0, at);
        } else {
            if (kind == keccak256("deposit")) {
                money += step.amount;
            } else {
                assertEq(step.kind, "payment", at);
                money -= step.amount;
            }
            assertLe(money, type(uint96).max, at);
            harness.record(time, uint96(money));
        }

        assertEq(step.usersMoney, money, string.concat(at, ": users' money"));
        HeldBalance.Entry[] memory levels = harness.levels();
        assertEntries(levels, step.levels, string.concat(at, ": Levels"));
        // The library keeps users' money as the level of the newest entry.
        uint256 kept = levels.length == 0 ? 0 : levels[levels.length - 1].level;
        assertEq(kept, money, string.concat(at, ": users' money in Levels"));
        assertEntries(harness.peaks(), step.peaks, string.concat(at, ": Peaks"));
        assertEq(harness.highest(time), step.b, string.concat(at, ": B"));
        return money;
    }

    function assertEntries(
        HeldBalance.Entry[] memory actual,
        HeldBalance.Entry[] memory expected,
        string memory list
    ) private pure {
        assertEq(actual.length, expected.length, string.concat(list, ", length"));
        for (uint256 place = 0; place < actual.length; ++place) {
            assertEq(actual[place].time, expected[place].time, string.concat(list, ", time"));
            assertEq(actual[place].level, expected[place].level, string.concat(list, ", level"));
        }
    }
}
