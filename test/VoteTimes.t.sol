// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test, stdError} from "forge-std/Test.sol";

import {ActionMessage} from "../src/lib/ActionMessage.sol";
import {VoteTimes} from "../src/lib/VoteTimes.sol";

/// The library is internal, so its refusals need a call of their own.
contract VoteTimesHarness {
    function noticeOf(uint16 code) external pure returns (uint64) {
        return VoteTimes.noticeOf(code);
    }

    function timesOf(uint16 code, uint64 landedAt) external pure returns (uint64, uint64) {
        return VoteTimes.timesOf(code, landedAt);
    }

    function checkInTime(uint64 takesEffectAt, uint64 time) external pure {
        VoteTimes.checkInTime(takesEffectAt, time);
    }

    function hasLapsed(uint64 takesEffectAt, uint64 time) external pure returns (bool) {
        return VoteTimes.hasLapsed(takesEffectAt, time);
    }
}

/// The table of codes and seconds is that of SIE-617, from SIE-264 "Who can do what" and
/// rule 11, and SIE-266 rules 9, 11, 16 and 19.
contract VoteTimesTest is Test {
    /// The time of the block in which the last approval landed.
    uint64 internal constant LANDED_AT = 1_800_000_000;

    struct Notice {
        uint16 code;
        uint64 seconds_;
    }

    VoteTimesHarness internal harness;

    function setUp() public {
        harness = new VoteTimesHarness();
    }

    // ---- The two times of a vote

    function test_each_code_with_a_notice_takes_effect_and_lapses_as_in_the_table() public view {
        Notice[13] memory rows = table();
        for (uint256 i; i < rows.length; ++i) {
            Notice memory row = rows[i];
            (uint64 takesEffectAt, uint64 lapsesAt) = harness.timesOf(row.code, LANDED_AT);
            string memory name = vm.toString(row.code);
            assertEq(harness.noticeOf(row.code), row.seconds_, name);
            assertEq(takesEffectAt, LANDED_AT + row.seconds_, name);
            assertEq(lapsesAt, LANDED_AT + row.seconds_ + 259_200, name);
        }
    }

    // ---- The codes without a notice

    function test_the_codes_that_work_at_once_are_refused() public {
        uint16[12] memory codes = [
            uint16(0x0001),
            0x0002,
            0x0003,
            0x0004,
            0x0006,
            0x0008,
            0x0009,
            0x000e,
            0x0010,
            0x0011,
            0x0013,
            0x001a
        ];
        for (uint256 i; i < codes.length; ++i) {
            assertRefused(codes[i], VoteTimes.NoNotice.selector);
        }
    }

    function test_the_validator_change_is_refused() public {
        assertRefused(0x000f, VoteTimes.NoNotice.selector);
    }

    function test_the_deposit_fee_is_refused() public {
        assertRefused(0x0012, VoteTimes.NoNotice.selector);
    }

    function test_an_unknown_code_is_refused_as_unknown() public {
        uint16[4] memory codes = [uint16(0x0000), 0x0018, 0x001d, 0xffff];
        for (uint256 i; i < codes.length; ++i) {
            assertRefused(codes[i], ActionMessage.UnknownCode.selector);
        }
    }

    function test_of_all_65536_codes_exactly_the_13_of_the_table_have_a_notice() public {
        Notice[13] memory rows = table();
        uint256 next;
        // One buffer for all calls: a new one for each would use most of the test's gas.
        bytes memory data = abi.encodeCall(harness.noticeOf, (0));
        for (uint256 code; code <= type(uint16).max; ++code) {
            // The argument stands behind the 4 bytes of the selector.
            assembly ("memory-safe") {
                mstore(add(data, 36), code)
            }
            (bool has,) = address(harness).staticcall(data);
            // The table is in the order of the codes.
            bool listed = next < rows.length && rows[next].code == code;
            if (has != listed) fail(vm.toString(code));
            if (listed) ++next;
        }
        assertEq(next, 13);
    }

    // ---- Both ends of the time to carry out

    function test_one_second_before_the_notice_ends_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(VoteTimes.NoticeNotOver.selector, LANDED_AT));
        harness.checkInTime(LANDED_AT, LANDED_AT - 1);
        assertFalse(harness.hasLapsed(LANDED_AT, LANDED_AT - 1));
    }

    function test_the_second_in_which_the_notice_ends_is_in_time() public view {
        harness.checkInTime(LANDED_AT, LANDED_AT);
        assertFalse(harness.hasLapsed(LANDED_AT, LANDED_AT));
    }

    function test_3_days_after_the_notice_is_in_time_and_not_lapsed() public view {
        harness.checkInTime(LANDED_AT, LANDED_AT + 259_200);
        assertFalse(harness.hasLapsed(LANDED_AT, LANDED_AT + 259_200));
    }

    function test_one_second_after_the_3_days_is_refused_and_lapsed() public {
        vm.expectRevert(abi.encodeWithSelector(VoteTimes.VoteLapsed.selector, LANDED_AT + 259_200));
        harness.checkInTime(LANDED_AT, LANDED_AT + 259_201);
        assertTrue(harness.hasLapsed(LANDED_AT, LANDED_AT + 259_201));
    }

    // ---- Sums that do not fit

    function test_a_landing_time_whose_notice_does_not_fit_reverts() public {
        // 0x0005 has 86,400 seconds of notice.
        vm.expectRevert(stdError.arithmeticError);
        harness.timesOf(0x0005, type(uint64).max - 86_399);
    }

    function test_a_landing_time_whose_lapse_does_not_fit_reverts() public {
        // The latest landing time whose two sums fit, and one second later.
        uint64 last = type(uint64).max - 86_400 - 259_200;
        (, uint64 lapsesAt) = harness.timesOf(0x0005, last);
        assertEq(lapsesAt, type(uint64).max);

        vm.expectRevert(stdError.arithmeticError);
        harness.timesOf(0x0005, last + 1);
    }

    function test_a_notice_end_whose_lapse_does_not_fit_reverts_in_both_questions() public {
        uint64 takesEffectAt = type(uint64).max - 259_199;
        vm.expectRevert(stdError.arithmeticError);
        harness.checkInTime(takesEffectAt, takesEffectAt);
        vm.expectRevert(stdError.arithmeticError);
        harness.hasLapsed(takesEffectAt, takesEffectAt);
    }

    // ---- Random codes and times

    function testFuzz_a_vote_is_in_time_exactly_in_the_259201_seconds(
        uint256 row,
        uint64 landedAt,
        uint64 anyTime,
        uint256 offset
    ) public view {
        Notice memory picked = table()[bound(row, 0, 12)];
        // The longest notice, the 3 days and one second more still fit after it.
        landedAt = uint64(bound(landedAt, 0, type(uint64).max - 8_035_201));
        (uint64 takesEffectAt,) = harness.timesOf(picked.code, landedAt);
        assertEq(takesEffectAt, landedAt + picked.seconds_);

        assertInTimeOrNot(takesEffectAt, anyTime);
        assertInTimeOrNot(takesEffectAt, takesEffectAt - 1);
        assertInTimeOrNot(takesEffectAt, takesEffectAt);
        assertInTimeOrNot(takesEffectAt, takesEffectAt + uint64(bound(offset, 0, 259_200)));
        assertInTimeOrNot(takesEffectAt, takesEffectAt + 259_200);
        assertInTimeOrNot(takesEffectAt, takesEffectAt + 259_201);
    }

    function assertInTimeOrNot(uint64 takesEffectAt, uint64 time) private view {
        bool expected = time >= takesEffectAt && time - takesEffectAt <= 259_200;
        bool inTime = true;
        try harness.checkInTime(takesEffectAt, time) {}
        catch {
            inTime = false;
        }
        bool lapsed = harness.hasLapsed(takesEffectAt, time);
        assertEq(inTime, expected, "in time");
        assertFalse(inTime && lapsed, "in time and lapsed");
        if (time >= takesEffectAt) assertTrue(inTime || lapsed, "neither");
    }

    function assertRefused(uint16 code, bytes4 refusal) private {
        bytes memory error = abi.encodeWithSelector(refusal, code);
        vm.expectRevert(error);
        harness.noticeOf(code);
        vm.expectRevert(error);
        harness.timesOf(code, LANDED_AT);
    }

    /// In the order of the codes.
    function table() private pure returns (Notice[13] memory) {
        return [
            Notice(0x0005, 86_400),
            Notice(0x0007, 86_400),
            Notice(0x000a, 2_160_000),
            Notice(0x000b, 7_776_000),
            Notice(0x000c, 3_888_000),
            Notice(0x000d, 2_160_000),
            Notice(0x0014, 2_592_000),
            Notice(0x0015, 2_592_000),
            Notice(0x0016, 2_592_000),
            Notice(0x0017, 2_592_000),
            Notice(0x0019, 2_592_000),
            Notice(0x001b, 2_160_000),
            Notice(0x001c, 2_592_000)
        ];
    }
}
