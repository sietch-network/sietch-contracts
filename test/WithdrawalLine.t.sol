// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {WithdrawalLine} from "../src/lib/WithdrawalLine.sol";
import {LineCases} from "./utils/LineCases.sol";
import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

/// Gives the internal library a call of its own, so that it gets its line as calldata and a
/// test can expect its revert.
contract WithdrawalLineHarness {
    function read(bytes calldata line)
        external
        pure
        returns (bytes32 lineId, WithdrawalLine.Fields memory fields)
    {
        return WithdrawalLine.read(line);
    }

    /// The line ID goes back too, so that the optimizer keeps the work that is measured.
    function gasOfRead(bytes calldata line) external view returns (uint256 used, bytes32 lineId) {
        uint256 before = gasleft();
        (lineId,) = WithdrawalLine.read(line);
        used = before - gasleft();
    }
}

/// The layout is that of ADR-101 section 5: 162 bytes, the label first (0x0302 for a line,
/// 0x0301 for its tag), then the withdrawal tag or the one-time key at 2, the marker at 34,
/// the share at 66, the asset at 78, the receiver at 86, the quick fee at 106, the payout
/// tip at 118 and the change note hash at 130.
contract WithdrawalLineTest is Test, VectorCases, LineCases {
    bytes2 internal constant LINE_LABEL = 0x0302;
    bytes2 internal constant TAG_LABEL = 0x0301;
    uint96 internal constant HIGHEST_AMOUNT = 2 ** 96 - 1;

    WithdrawalLineHarness internal harness;

    function setUp() public {
        harness = new WithdrawalLineHarness();
    }

    // ---- The shared vectors of a line 0x0302

    function test_the_vectors_good_lines_give_every_field_and_the_line_id() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0302");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            WithdrawalLine.Fields memory expected =
                fieldsOfInput(file, string.concat(cases[i].at, ".input"));

            (bytes32 lineId, WithdrawalLine.Fields memory fields) = harness.read(cases[i].hashed);

            assertEq(abi.encode(fields), abi.encode(expected), cases[i].id);
            assertEq(abi.encodePacked(lineId), cases[i].result, cases[i].id);
            assertEq(
                abi.encodePacked(WithdrawalLine.lineIdOf(expected)), cases[i].result, cases[i].id
            );
            assertAmounts(fields, WithdrawalLine.Amounts.Good, cases[i].id);
        }
        assertGt(good, 0);
    }

    function test_the_vectors_refused_lines_are_refused_for_their_reason() public {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0302");

        // A refused case has no bytes, so they are joined from its input. The good cases
        // show first that this gives the bytes of a case.
        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            string memory object = string.concat(cases[i].at, ".input");
            assertEq(
                bytesOfLine(file, object, LINE_LABEL, "withdrawalTag"), cases[i].hashed, cases[i].id
            );
        }
        assertGt(good, 0);

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;
            string memory object = string.concat(cases[i].at, ".input");
            bytes32 reason = keccak256(bytes(cases[i].refused));

            // The share of this case is 2^96. It does not fit its 12 bytes, so no line
            // holds it and it cannot reach the library.
            if (reason == keccak256("amount")) {
                assertGt(number(file, object, "share"), HIGHEST_AMOUNT, cases[i].id);
                continue;
            }

            bytes memory line = bytesOfLine(file, object, LINE_LABEL, "withdrawalTag");
            if (reason == keccak256("length")) {
                assertLengthRefused(line, line.length);
                continue;
            }

            (, WithdrawalLine.Fields memory fields) = harness.read(line);
            assertAmounts(fields, amountsOfReason(cases[i].refused), cases[i].id);
        }
        assertGt(refused, 0);
    }

    // ---- The shared vectors of a tag 0x0301

    // The fields handed in have a tag of zero, so only the key argument can give the hash.
    function test_the_vectors_good_tags_are_the_hash_of_the_line_with_the_key_in_it() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0301");

        uint256 good;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length != 0) continue;
            ++good;
            string memory object = string.concat(cases[i].at, ".input");
            assertEq(
                bytesOfLine(file, object, TAG_LABEL, "oneTimeKey"), cases[i].hashed, cases[i].id
            );
            WithdrawalLine.Fields memory fields = fieldsOfTagInput(file, object);

            bytes32 tag = WithdrawalLine.withdrawalTagOf(
                fields, vm.parseJsonBytes32(file, string.concat(object, ".oneTimeKey"))
            );

            assertEq(abi.encodePacked(tag), cases[i].result, cases[i].id);
            assertAmounts(fields, WithdrawalLine.Amounts.Good, cases[i].id);
        }
        assertGt(good, 0);
    }

    // The library reads no tag: it works one out. So a refused tag is one whose fields the
    // amount check refuses, or one that cannot be handed to the library.
    function test_the_vectors_refused_tags_are_refused_for_their_reason() public view {
        (string memory file, VectorCase[] memory cases) = vectorCases("0x0301");

        uint256 refused;
        for (uint256 i; i < cases.length; ++i) {
            if (bytes(cases[i].refused).length == 0) continue;
            ++refused;
            string memory object = string.concat(cases[i].at, ".input");
            bytes32 reason = keccak256(bytes(cases[i].refused));

            // The share of this case is 2^96, which does not fit its 12 bytes.
            if (reason == keccak256("amount")) {
                assertGt(number(file, object, "share"), HIGHEST_AMOUNT, cases[i].id);
                continue;
            }
            // The key of these cases is 31 or 33 bytes, which does not fit the 32-byte
            // type of `withdrawalTagOf`.
            if (reason == keccak256("length")) {
                assertNotEq(raw(file, object, "oneTimeKey").length, 32, cases[i].id);
                continue;
            }

            WithdrawalLine.Fields memory fields = fieldsOfTagInput(file, object);
            assertAmounts(fields, amountsOfReason(cases[i].refused), cases[i].id);
            // No refusal: the tag of such fields is still the hash of its bytes.
            bytes32 tag = WithdrawalLine.withdrawalTagOf(
                fields, vm.parseJsonBytes32(file, string.concat(object, ".oneTimeKey"))
            );
            assertEq(tag, keccak256(bytesOfLine(file, object, TAG_LABEL, "oneTimeKey")));
        }
        assertGt(refused, 0);
    }

    // ---- The amounts

    function test_a_quick_fee_and_tip_equal_to_the_share_are_good() public pure {
        assertAmounts(amounts(100, 60, 40), WithdrawalLine.Amounts.Good, "equal");
    }

    function test_a_quick_fee_and_tip_one_unit_above_the_share_are_above_it() public pure {
        assertAmounts(amounts(100, 60, 41), WithdrawalLine.Amounts.FeesAboveShare, "one above");
    }

    // In 12 bytes both sums wrap to less than the share: to 0 and to 1.
    function test_a_quick_fee_and_tip_whose_sum_passes_2_to_96_are_above_the_share() public pure {
        assertAmounts(
            amounts(1, 2 ** 95, 2 ** 95), WithdrawalLine.Amounts.FeesAboveShare, "sum of 2^96"
        );
        assertAmounts(
            amounts(1000, HIGHEST_AMOUNT, 2),
            WithdrawalLine.Amounts.FeesAboveShare,
            "sum of 2^96 + 1"
        );
    }

    function test_a_share_of_0_with_no_quick_fee_and_no_tip_is_zero() public pure {
        assertAmounts(amounts(0, 0, 0), WithdrawalLine.Amounts.ShareIsZero, "share 0");
    }

    function test_a_share_of_1_with_no_quick_fee_and_no_tip_is_good() public pure {
        assertAmounts(amounts(1, 0, 0), WithdrawalLine.Amounts.Good, "share 1");
    }

    function test_a_share_of_0_is_named_before_a_quick_fee_above_it() public pure {
        assertAmounts(amounts(0, 1, 0), WithdrawalLine.Amounts.ShareIsZero, "two faults");
    }

    function test_an_answer_that_nobody_set_is_not_good() public pure {
        WithdrawalLine.Amounts unset;

        assertTrue(unset != WithdrawalLine.Amounts.Good);
    }

    // ---- The length and the label

    function test_a_line_whose_label_differs_in_its_second_byte_is_refused() public {
        assertLabelRefused(lineWith(0x0301), 0x0301);
    }

    function test_a_line_whose_label_differs_in_its_first_byte_is_refused() public {
        assertLabelRefused(lineWith(0x0202), 0x0202);
    }

    function test_a_line_of_0_bytes_is_refused() public {
        assertLengthRefused("", 0);
    }

    function test_a_wrong_length_is_refused_before_a_wrong_label() public {
        assertLengthRefused(bytes.concat(lineWith(0x0301), hex"00"), 163);
    }

    // ---- Widths

    // The numbers of the cases are small, so a reader of only their low bytes passes them.
    function test_the_numbers_of_a_line_are_read_with_their_whole_width() public view {
        bytes memory line = new bytes(162);
        for (uint256 i; i < line.length; ++i) {
            line[i] = 0xff;
        }
        (line[0], line[1]) = (LINE_LABEL[0], LINE_LABEL[1]);

        (, WithdrawalLine.Fields memory fields) = harness.read(line);

        assertEq(fields.share, HIGHEST_AMOUNT, "share");
        assertEq(fields.asset, type(uint64).max, "asset");
        assertEq(fields.receiver, address(type(uint160).max), "receiver");
        assertEq(fields.quickFee, HIGHEST_AMOUNT, "quickFee");
        assertEq(fields.payoutTip, HIGHEST_AMOUNT, "payoutTip");
    }

    // ---- Gas

    // Run with -vv to read the gas of reading one line.
    function test_a_line_with_only_its_label_set_is_not_refused() public view {
        bytes memory line = lineWith(LINE_LABEL);

        harness.read(line);

        (uint256 used,) = harness.gasOfRead(line);
        console.log("gas of reading one withdrawal line", used);
    }

    // ---- Helpers

    function assertLengthRefused(bytes memory line, uint256 length) private {
        vm.expectRevert(abi.encodeWithSelector(WithdrawalLine.WrongLength.selector, length));
        harness.read(line);
    }

    function assertLabelRefused(bytes memory line, bytes2 label) private {
        vm.expectRevert(abi.encodeWithSelector(WithdrawalLine.WrongLabel.selector, label));
        harness.read(line);
    }

    function assertAmounts(
        WithdrawalLine.Fields memory fields,
        WithdrawalLine.Amounts expected,
        string memory message
    ) private pure {
        assertEq(uint256(WithdrawalLine.checkAmounts(fields)), uint256(expected), message);
    }

    /// A line of 162 bytes that is zero outside its label.
    function lineWith(bytes2 label) private pure returns (bytes memory) {
        return bytes.concat(label, new bytes(160));
    }

    function amounts(uint96 share, uint96 quickFee, uint96 payoutTip)
        private
        pure
        returns (WithdrawalLine.Fields memory fields)
    {
        fields.share = share;
        fields.quickFee = quickFee;
        fields.payoutTip = payoutTip;
    }

    /// What the amount check says for a reason of the shared cases. The two-digit rule is
    /// Sietch's alone (ADR-101 section 5, SIE-259 rule 25), so a contract takes the fields
    /// of a `digits` case as good.
    function amountsOfReason(string memory reason) private pure returns (WithdrawalLine.Amounts) {
        bytes32 named = keccak256(bytes(reason));
        if (named == keccak256("share-zero")) return WithdrawalLine.Amounts.ShareIsZero;
        if (named == keccak256("fee-above-share")) return WithdrawalLine.Amounts.FeesAboveShare;
        if (named == keccak256("digits")) return WithdrawalLine.Amounts.Good;
        revert(string.concat("no answer for the reason ", reason));
    }

    function fieldsOfInput(string memory file, string memory object)
        private
        pure
        returns (WithdrawalLine.Fields memory fields)
    {
        fields = fieldsOfTagInput(file, object);
        fields.withdrawalTag = vm.parseJsonBytes32(file, string.concat(object, ".withdrawalTag"));
    }

    /// The fields that a line and its tag share. The withdrawal tag stays zero.
    function fieldsOfTagInput(string memory file, string memory object)
        private
        pure
        returns (WithdrawalLine.Fields memory fields)
    {
        fields.marker = vm.parseJsonBytes32(file, string.concat(object, ".marker"));
        fields.share = SafeCast.toUint96(number(file, object, "share"));
        fields.asset = SafeCast.toUint64(number(file, object, "asset"));
        fields.receiver = vm.parseJsonAddress(file, string.concat(object, ".receiver"));
        fields.quickFee = SafeCast.toUint96(number(file, object, "quickFee"));
        fields.payoutTip = SafeCast.toUint96(number(file, object, "payoutTip"));
        fields.changeNoteHash = vm.parseJsonBytes32(file, string.concat(object, ".changeNoteHash"));
    }
}
