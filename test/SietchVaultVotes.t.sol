// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";

/// What the vault does when an accepted vote on the deposit fee or on the cap lands, and when
/// it is carried out (SIE-542). The harness calls the vault's internal functions, as
/// `sendVote` and `carryOut` will (SIE-264). Every time, limit and event value is written out
/// from ADR-101, ADR-113, SIE-258 or SIE-542, never read from the vault's code.
/// The token vault is a USDT vault with a cap of $20M and the ETH vault has a cap of 400 ETH.
/// Forge starts at block time 1, so "day 30" of a vote that lands first is second 2,592,001.
contract SietchVaultVotesTest is Test {
    // 30 days of notice (SIE-258 rules 2 and 9), the 3 days after it (SIE-264 rule 11) and
    // the time between two raises of a cap (ADR-113 point 5), in seconds.
    uint64 internal constant NOTICE = 2_592_000;
    uint64 internal constant THREE_DAYS = 259_200;
    uint64 internal constant BETWEEN_RAISES = 7_776_000;
    uint64 internal constant DAY = 86_400;

    // $20M, $30M, $40M and $80M in the 6 decimals of USDT.
    uint96 internal constant USDT_20M = 20_000_000_000_000;
    uint96 internal constant USDT_30M = 30_000_000_000_000;
    uint96 internal constant USDT_40M = 40_000_000_000_000;
    uint96 internal constant USDT_80M = 80_000_000_000_000;
    uint96 internal constant ETH_CAP = 400 ether;

    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;

    // Test networks use generations from 0x8000 up (ADR-101 section 0).
    uint16 internal constant GENERATION = 0x8001;
    // The action codes of ADR-101 section 9 and of ADR-113 point 4.
    uint16 internal constant SET_THE_DEPOSIT_FEE = 0x0012;
    uint16 internal constant RAISE_THE_CAP = 0x001C;
    // 1 January 2100. Nothing here reads it.
    uint64 internal constant END_DATE = 4_102_444_800;
    // Owner seats 0, 1, 3 and 4. Nothing here counts them.
    uint8 internal constant SEATS = 0x1b;

    // Where a field starts in the deposit record (ADR-101 section 6).
    uint256 internal constant CREDITED_AT = 130;
    uint256 internal constant FEE_CHARGED_AT = 153;

    /// The rounds of one fuzz run.
    uint256 internal constant ROUNDS = 12;

    /// What the test wrote down about a vote that landed.
    struct Landed {
        bool raisesCap;
        // Carried out, or in force at once: it must never work again.
        bool ended;
        uint96 value;
        uint64 at;
    }

    /// The test's own books of one fuzz run.
    struct Books {
        uint64 time;
        uint16 fee;
        uint96 cap;
        bool open;
        uint64 stops;
        bool stopped;
        uint64 lastStopAt;
        bool raised;
        uint64 lastRaiseAt;
        // The action numbers given out so far: 1 to this.
        uint64 numbers;
    }

    address internal alice = makeAddr("alice");

    SlhDsaVerifier internal verifier;
    RootContractStandIn internal root;
    SanctionsListStandIn internal list;
    FeePotStandIn internal pot;
    MockUSDT internal usdt;
    SietchVaultHarness internal usdtVault;
    SietchVaultHarness internal ethVault;

    mapping(uint64 actionNumber => Landed) internal landed;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        root = new RootContractStandIn();
        list = new SanctionsListStandIn();
        pot = new FeePotStandIn();
        usdt = new MockUSDT();
        root.setCreditPrice(CREDIT_PRICE);
        root.setDepositsOpen(true);

        usdtVault = new SietchVaultHarness(setupOf(address(usdt), USDT_20M));
        ethVault = new SietchVaultHarness(setupOf(address(0), ETH_CAP));

        usdt.mint(alice, USDT_20M);
        vm.prank(alice);
        usdt.approve(address(usdtVault), type(uint256).max);
        vm.deal(alice, 1_000 ether);
    }

    // ---- The deposit fee: its limit, and when it is in force

    function test_a_vote_for_a_fee_of_15_lands_and_is_in_force_once_carried_out_after_30_days()
        public
    {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);
        assertEq(feeOf(usdtVault), 0);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(feeOf(usdtVault), 15);
    }

    function test_a_vote_for_a_fee_of_16_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(SietchVault.DepositFeeTooHigh.selector, 16, 15));
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 16), SEATS);

        assertEq(feeOf(usdtVault), 0);
    }

    function test_a_vote_for_the_largest_fee_that_2_bytes_hold_is_refused() public {
        vm.expectRevert(abi.encodeWithSelector(SietchVault.DepositFeeTooHigh.selector, 65_535, 15));
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 65_535), SEATS);
    }

    function test_a_deposit_pays_the_old_fee_one_second_before_a_raise_is_carried_out_and_the_new_fee_after_it()
        public
    {
        usdtVault.setDepositFee(5);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);

        vm.warp(1 + NOTICE - 1);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoticeNotOver.selector, 1 + NOTICE));
        usdtVault.carryOutVote(1);
        // 0.05% of 100,000,000,000 units is 50,000,000.
        bytes memory record = accepted(usdtVault, 100_000_000_000, 15);
        assertEq(numberAt(record, FEE_CHARGED_AT, 2), 5, "fee charged before");
        assertEq(numberAt(record, CREDITED_AT, 12), 99_950_000_000, "credited before");

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);
        // 0.15% of 100,000,000,000 units is 150,000,000.
        record = accepted(usdtVault, 100_000_000_000, 15);
        assertEq(numberAt(record, FEE_CHARGED_AT, 2), 15, "fee charged after");
        assertEq(numberAt(record, CREDITED_AT, 12), 99_850_000_000, "credited after");
    }

    function test_a_deposit_whose_highest_fee_is_below_a_raised_fee_is_refused_and_moves_no_money()
        public
    {
        usdtVault.setDepositFee(5);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);
        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);
        uint256 aliceTokens = usdt.balanceOf(alice);

        (bool taken, bytes memory answer) = deposit(usdtVault, 100_000_000_000, 14);

        assertFalse(taken);
        assertEq(
            answer,
            abi.encodeWithSelector(SietchVault.DepositFeeAboveHighestAccepted.selector, 15, 14)
        );
        assertEq(usdt.balanceOf(alice), aliceTokens);
        assertEq(usdt.balanceOf(address(usdtVault)), 0);
        assertEq(usdtVault.usersMoney(), 0);
    }

    function test_a_lowered_fee_is_in_force_at_once_and_nothing_waits_under_its_number() public {
        usdtVault.setDepositFee(15);

        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 4), SEATS);

        assertEq(feeOf(usdtVault), 4);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoWaitingVote.selector, 1));
        usdtVault.carryOutVote(1);
    }

    function test_a_vote_for_the_fee_in_force_works_at_once_and_nothing_waits_under_its_number()
        public
    {
        usdtVault.setDepositFee(7);

        vm.recordLogs();
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 7), SEATS);

        assertEq(vm.getRecordedLogs().length, 2);
        assertEq(feeOf(usdtVault), 7);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoWaitingVote.selector, 1));
        usdtVault.carryOutVote(1);
    }

    function test_a_raise_of_the_fee_by_one_step_waits() public {
        usdtVault.setDepositFee(7);

        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 8), SEATS);

        assertEq(feeOf(usdtVault), 7);
        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);
        assertEq(feeOf(usdtVault), 8);
    }

    function test_a_raise_of_the_fee_is_carried_out_3_days_after_its_notice_ended() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);

        vm.warp(1 + NOTICE + THREE_DAYS);
        usdtVault.carryOutVote(1);

        assertEq(feeOf(usdtVault), 15);
    }

    function test_a_raise_of_the_fee_has_lapsed_one_second_after_those_3_days() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);

        vm.warp(1 + NOTICE + THREE_DAYS + 1);
        vm.expectRevert(
            abi.encodeWithSelector(SietchVault.VoteLapsed.selector, 1 + NOTICE + THREE_DAYS)
        );
        usdtVault.carryOutVote(1);

        assertEq(feeOf(usdtVault), 0);
    }

    function test_a_raise_of_the_fee_lands_and_is_carried_out_while_deposits_are_closed() public {
        root.setDepositsOpen(false);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(feeOf(usdtVault), 15);
    }

    function test_a_stop_does_not_end_a_waiting_raise_of_the_fee() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);
        vm.warp(1 + 5 * DAY);
        root.setNumberOfStops(1);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(feeOf(usdtVault), 15);
    }

    // A root contract that refuses every call shows that a vote on the fee asks it nothing.
    function test_no_vote_on_the_fee_asks_the_root_contract_anything() public {
        usdtVault.setDepositFee(9);
        root.setRefuses(true);

        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 4), SEATS);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 2, 12), SEATS);
        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(2);

        root.setRefuses(false);
        assertEq(feeOf(usdtVault), 12);
    }

    function test_two_raises_of_the_fee_wait_at_once_each_under_its_number() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 7, 10), SEATS);
        vm.warp(1 + DAY);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 3, 12), SEATS);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(7);
        assertEq(feeOf(usdtVault), 10);
        vm.expectRevert(
            abi.encodeWithSelector(SietchVault.NoticeNotOver.selector, 1 + DAY + NOTICE)
        );
        usdtVault.carryOutVote(3);

        vm.warp(1 + DAY + NOTICE);
        usdtVault.carryOutVote(3);
        assertEq(feeOf(usdtVault), 12);
    }

    function test_a_raise_of_the_fee_that_was_carried_out_does_not_work_a_second_time() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 10), SEATS);
        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 2, 3), SEATS);
        assertEq(feeOf(usdtVault), 3);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoWaitingVote.selector, 1));
        usdtVault.carryOutVote(1);

        assertEq(feeOf(usdtVault), 3);
    }

    // ---- The length of the action. Each of these would land if only its length were right:
    // the fee is 0, and the cap is $40M also when its 11 bytes are filled up with a zero.

    function test_a_vote_on_the_fee_of_77_bytes_is_refused() public {
        usdtVault.setDepositFee(9);
        bytes memory action = abi.encodePacked(head(usdtVault, SET_THE_DEPOSIT_FEE, 1), uint8(0));
        assertEq(action.length, 77);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.WrongActionLength.selector, 77, 78));
        usdtVault.landDepositFeeVote(action, SEATS);
    }

    function test_a_vote_on_the_fee_of_79_bytes_is_refused() public {
        usdtVault.setDepositFee(9);
        bytes memory action = abi.encodePacked(feeAction(usdtVault, 1, 0), uint8(0));
        assertEq(action.length, 79);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.WrongActionLength.selector, 79, 78));
        usdtVault.landDepositFeeVote(action, SEATS);
    }

    function test_a_raise_of_the_cap_of_87_bytes_is_refused() public {
        bytes memory action =
            abi.encodePacked(head(usdtVault, RAISE_THE_CAP, 1), hex"000000000000246139ca80");
        assertEq(action.length, 87);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.WrongActionLength.selector, 87, 88));
        usdtVault.landCapRaise(action, SEATS);
    }

    function test_a_raise_of_the_cap_of_89_bytes_is_refused() public {
        bytes memory action = abi.encodePacked(capAction(usdtVault, 1, USDT_40M), uint8(0));
        assertEq(action.length, 89);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.WrongActionLength.selector, 89, 88));
        usdtVault.landCapRaise(action, SEATS);
    }

    // ---- A raise of the cap: what lands

    function test_a_raise_to_exactly_twice_the_cap_lands() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        assertEq(capOf(usdtVault), USDT_20M);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_40M);
    }

    function test_a_raise_to_one_unit_more_than_twice_the_cap_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchVault.CapMoreThanDoubled.selector, 40_000_000_000_001, USDT_20M
            )
        );
        usdtVault.landCapRaise(capAction(usdtVault, 1, 40_000_000_000_001), SEATS);
    }

    function test_a_raise_to_the_cap_in_force_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(SietchVault.CapNotRaised.selector, USDT_20M, USDT_20M)
        );
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_20M), SEATS);
    }

    function test_a_raise_to_a_lower_cap_is_refused() public {
        vm.expectRevert(
            abi.encodeWithSelector(SietchVault.CapNotRaised.selector, 19_999_999_999_999, USDT_20M)
        );
        usdtVault.landCapRaise(capAction(usdtVault, 1, 19_999_999_999_999), SEATS);
    }

    function test_a_raise_by_one_unit_lands() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, 20_000_000_000_001), SEATS);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), 20_000_000_000_001);
    }

    function test_a_raise_does_not_land_while_deposits_are_not_open() public {
        root.setDepositsOpen(false);

        vm.expectRevert(SietchVault.DepositsNotOpen.selector);
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
    }

    // 2^95 is 39,614,081,257,132,168,796,771,975,168 and 2^96 - 1 is the largest cap that 12
    // bytes hold. The number of stops is the largest that 8 bytes hold.
    function test_a_cap_of_2_to_the_95_is_raised_to_the_largest_cap_that_12_bytes_hold() public {
        SietchVaultHarness vault =
            new SietchVaultHarness(setupOf(address(usdt), 39_614_081_257_132_168_796_771_975_168));
        root.setNumberOfStops(18_446_744_073_709_551_615);

        vault.landCapRaise(capAction(vault, 1, 79_228_162_514_264_337_593_543_950_335), SEATS);
        vm.warp(1 + NOTICE);
        vault.carryOutVote(1);

        assertEq(capOf(vault), 79_228_162_514_264_337_593_543_950_335);
    }

    // Twice 2^96 - 2 does not fit into 12 bytes. Cut off there it would be 2^96 - 4, below the
    // new cap.
    function test_twice_a_cap_of_2_to_the_96_less_2_does_not_wrap() public {
        SietchVaultHarness vault =
            new SietchVaultHarness(setupOf(address(usdt), 79_228_162_514_264_337_593_543_950_334));

        vault.landCapRaise(capAction(vault, 1, 79_228_162_514_264_337_593_543_950_335), SEATS);
        vm.warp(1 + NOTICE);
        vault.carryOutVote(1);

        assertEq(capOf(vault), 79_228_162_514_264_337_593_543_950_335);
    }

    function test_a_vault_with_the_largest_cap_refuses_a_vote_for_it_as_not_raised() public {
        SietchVaultHarness vault =
            new SietchVaultHarness(setupOf(address(usdt), 79_228_162_514_264_337_593_543_950_335));

        vm.expectRevert(
            abi.encodeWithSelector(
                SietchVault.CapNotRaised.selector,
                79_228_162_514_264_337_593_543_950_335,
                79_228_162_514_264_337_593_543_950_335
            )
        );
        vault.landCapRaise(capAction(vault, 1, 79_228_162_514_264_337_593_543_950_335), SEATS);
    }

    // ---- A raise of the cap: when it is carried out

    // At block time 1 the stored time of the last raise is 0. Compared like a real time, it
    // would refuse this raise until second 7,776,000.
    function test_the_first_raise_of_a_vault_works_after_its_30_days() public {
        assertEq(block.timestamp, 1);
        assertEq(usdtVault.lastCapRaiseAt(), 0);
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_40M);
        assertEq(usdtVault.lastCapRaiseAt(), 1 + NOTICE);
    }

    function test_a_raise_is_refused_one_second_before_the_end_of_its_30_days() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);

        vm.warp(1 + NOTICE - 1);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoticeNotOver.selector, 1 + NOTICE));
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_20M);
    }

    function test_a_raise_is_carried_out_3_days_after_its_notice_ended() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);

        vm.warp(1 + NOTICE + THREE_DAYS);
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_40M);
    }

    function test_a_raise_has_lapsed_one_second_after_those_3_days() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);

        vm.warp(1 + NOTICE + THREE_DAYS + 1);
        vm.expectRevert(
            abi.encodeWithSelector(SietchVault.VoteLapsed.selector, 1 + NOTICE + THREE_DAYS)
        );
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_20M);
    }

    function test_a_second_raise_is_refused_one_second_before_7776000_seconds_after_the_first()
        public
    {
        uint64 first = carryOutAFirstRaise();
        // It lands so that its own notice ends in that second.
        vm.warp(first + BETWEEN_RAISES - 1 - NOTICE);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_80M), SEATS);

        vm.warp(first + BETWEEN_RAISES - 1);
        vm.expectRevert(
            abi.encodeWithSelector(SietchVault.CapRaiseTooEarly.selector, first + BETWEEN_RAISES)
        );
        usdtVault.carryOutVote(2);

        assertEq(capOf(usdtVault), USDT_40M);
    }

    function test_a_second_raise_works_exactly_7776000_seconds_after_the_first() public {
        uint64 first = carryOutAFirstRaise();
        vm.warp(first + BETWEEN_RAISES - 1 - NOTICE);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_80M), SEATS);

        vm.warp(first + BETWEEN_RAISES);
        usdtVault.carryOutVote(2);

        assertEq(capOf(usdtVault), USDT_80M);
        assertEq(usdtVault.lastCapRaiseAt(), first + BETWEEN_RAISES);
    }

    function test_a_raise_sent_60_days_after_the_last_one_was_carried_out_lands_and_works_on_day_90()
        public
    {
        uint64 first = carryOutAFirstRaise();

        vm.warp(first + 60 * DAY);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_80M), SEATS);
        assertEq(capOf(usdtVault), USDT_40M);

        vm.warp(first + 90 * DAY);
        usdtVault.carryOutVote(2);
        assertEq(capOf(usdtVault), USDT_80M);
    }

    function test_a_raise_is_not_carried_out_while_deposits_are_not_open() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        vm.warp(1 + NOTICE);
        root.setDepositsOpen(false);

        vm.expectRevert(SietchVault.DepositsNotOpen.selector);
        usdtVault.carryOutVote(1);
        assertEq(capOf(usdtVault), USDT_20M);

        // Nothing else stood in its way.
        root.setDepositsOpen(true);
        usdtVault.carryOutVote(1);
        assertEq(capOf(usdtVault), USDT_40M);
    }

    function test_a_raise_stopped_on_day_5_is_refused_on_day_30_although_deposits_are_open_again()
        public
    {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        // Two owners close deposits, which is a stop.
        vm.warp(1 + 5 * DAY);
        root.setDepositsOpen(false);
        root.setNumberOfStops(1);
        vm.warp(1 + 10 * DAY);
        root.setDepositsOpen(true);

        vm.warp(1 + NOTICE);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.CapRaiseStopped.selector, 0, 1));
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_20M);
    }

    // One saved number of stops for the vault would let raise A through: B would write the
    // new number over the one of A.
    function test_a_raise_that_a_stop_ended_is_refused_on_its_day_30_also_after_another_raise_landed()
        public
    {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        vm.warp(1 + 5 * DAY);
        root.setNumberOfStops(1);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_30M), SEATS);

        vm.warp(1 + NOTICE);
        vm.expectRevert(abi.encodeWithSelector(SietchVault.CapRaiseStopped.selector, 0, 1));
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_20M);
    }

    function test_a_raise_that_landed_after_the_stop_of_another_works_on_its_own_day_30() public {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        vm.warp(1 + 5 * DAY);
        root.setNumberOfStops(1);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_30M), SEATS);

        vm.warp(1 + 5 * DAY + NOTICE);
        usdtVault.carryOutVote(2);

        assertEq(capOf(usdtVault), USDT_30M);
    }

    function test_of_raises_to_40M_and_30M_that_wait_the_second_is_too_early_once_the_first_is_carried_out()
        public
    {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        vm.warp(1 + DAY);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_30M), SEATS);
        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);
        assertEq(capOf(usdtVault), USDT_40M);

        // Day 31, on which the notice of the second one ends.
        vm.warp(1 + DAY + NOTICE);
        vm.expectRevert(
            abi.encodeWithSelector(
                SietchVault.CapRaiseTooEarly.selector, 1 + NOTICE + BETWEEN_RAISES
            )
        );
        usdtVault.carryOutVote(2);

        assertEq(capOf(usdtVault), USDT_40M);
    }

    function test_a_raise_that_lands_in_the_block_of_a_stop_after_it_works_after_30_days() public {
        root.setNumberOfStops(1);
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_40M);
    }

    // An empty entry holds 0 stops, and the root contract counts 0 too. At block time 1 no
    // other rule refuses an empty entry.
    function test_a_number_that_never_landed_is_refused_and_leaves_the_cap_and_the_fee() public {
        usdtVault.setDepositFee(7);
        assertEq(root.numberOfStops(), 0);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoWaitingVote.selector, 9));
        usdtVault.carryOutVote(9);

        assertEq(capOf(usdtVault), USDT_20M);
        assertEq(feeOf(usdtVault), 7);
    }

    function test_a_raise_that_was_carried_out_does_not_work_a_second_time() public {
        usdtVault.setDepositFee(7);
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(1);
        assertEq(root.numberOfStops(), 0);

        vm.expectRevert(abi.encodeWithSelector(SietchVault.NoWaitingVote.selector, 1));
        usdtVault.carryOutVote(1);

        assertEq(capOf(usdtVault), USDT_40M);
        assertEq(feeOf(usdtVault), 7);
    }

    // ---- What is stored for a waiting vote

    function test_a_waiting_raise_holds_its_cap_the_number_of_stops_at_its_landing_and_the_end_of_its_notice()
        public
    {
        root.setNumberOfStops(3);
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        root.setNumberOfStops(4);

        assertStored(usdtVault, 1, USDT_40M, 3, RAISE_THE_CAP, 1 + NOTICE);
    }

    function test_a_waiting_raise_of_the_fee_holds_its_fee_and_the_end_of_its_notice() public {
        root.setNumberOfStops(3);
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);

        assertStored(usdtVault, 1, 15, 0, SET_THE_DEPOSIT_FEE, 1 + NOTICE);
    }

    function test_a_vote_that_was_carried_out_leaves_nothing_stored_under_its_number() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 15), SEATS);
        usdtVault.landCapRaise(capAction(usdtVault, 2, USDT_40M), SEATS);
        vm.warp(1 + NOTICE);

        usdtVault.carryOutVote(1);
        usdtVault.carryOutVote(2);

        assertStored(usdtVault, 1, 0, 0, 0, 0);
        assertStored(usdtVault, 2, 0, 0, 0, 0);
    }

    function test_a_fee_that_is_in_force_at_once_leaves_nothing_stored_under_its_number() public {
        usdtVault.setDepositFee(15);

        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 4), SEATS);

        assertStored(usdtVault, 1, 0, 0, 0, 0);
    }

    // ---- What a raise changes for deposits and for the views

    // 1/100,000 of $20M is 200,000,000 units, and of $40M it is 400,000,000.
    function test_a_deposit_of_the_old_minimum_without_a_pack_is_refused_after_a_raise_to_twice_the_cap()
        public
    {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        vm.warp(1 + NOTICE);
        accepted(usdtVault, 200_000_000, 0);
        usdtVault.carryOutVote(1);
        uint256 aliceTokens = usdt.balanceOf(alice);

        (bool taken, bytes memory answer) = deposit(usdtVault, 200_000_000, 0);

        assertFalse(taken);
        assertEq(
            answer,
            abi.encodeWithSelector(
                SietchVault.DepositBelowMinimum.selector, 200_000_000, 400_000_000
            )
        );
        assertEq(usdt.balanceOf(alice), aliceTokens);
        assertEq(usdt.balanceOf(address(usdtVault)), 200_000_000);
        assertEq(usdtVault.usersMoney(), 200_000_000);
    }

    function test_terms_shows_the_fee_the_cap_and_the_minimum_in_force_after_each_kind_of_vote()
        public
    {
        usdtVault.setDepositFee(9);
        assertUsdtTerms(USDT_20M, 9, 200_000_000);

        // A lowered fee, at once.
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 4), SEATS);
        assertUsdtTerms(USDT_20M, 4, 200_000_000);

        // A raise of the fee and a raise of the cap that wait.
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 2, 12), SEATS);
        assertUsdtTerms(USDT_20M, 4, 200_000_000);
        usdtVault.landCapRaise(capAction(usdtVault, 3, 30_000_000_000_001), SEATS);
        assertUsdtTerms(USDT_20M, 4, 200_000_000);

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(2);
        assertUsdtTerms(USDT_20M, 12, 200_000_000);
        // 1/100,000 of 30,000,000,000,001 units, rounded up.
        usdtVault.carryOutVote(3);
        assertUsdtTerms(30_000_000_000_001, 12, 300_000_001);
    }

    function test_the_list_contract_is_the_deployed_one_when_each_vote_lands_and_after_it_is_carried_out()
        public
    {
        usdtVault.setDepositFee(9);
        assertEq(usdtVault.listContract(), address(list));

        usdtVault.landDepositFeeVote(feeAction(usdtVault, 1, 4), SEATS);
        assertEq(usdtVault.listContract(), address(list));
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 2, 12), SEATS);
        assertEq(usdtVault.listContract(), address(list));
        usdtVault.landCapRaise(capAction(usdtVault, 3, USDT_40M), SEATS);
        assertEq(usdtVault.listContract(), address(list));

        vm.warp(1 + NOTICE);
        usdtVault.carryOutVote(2);
        assertEq(usdtVault.listContract(), address(list));
        usdtVault.carryOutVote(3);
        assertEq(usdtVault.listContract(), address(list));
    }

    // ---- The events

    function test_a_raise_of_the_fee_emits_VotePassed_with_its_30_days_and_3_days_when_it_lands()
        public
    {
        vm.warp(1_800_000_000);
        bytes memory action = feeAction(usdtVault, 6, 15);

        vm.recordLogs();
        usdtVault.landDepositFeeVote(action, 0x5d);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertVotePassed(logs[0], usdtVault, action, 0x5d, 1_802_592_000, 1_802_851_200);
    }

    function test_a_raise_of_the_fee_emits_VoteEnded_with_result_1_when_it_is_carried_out() public {
        usdtVault.landDepositFeeVote(feeAction(usdtVault, 6, 15), SEATS);
        vm.warp(1 + NOTICE);

        vm.recordLogs();
        usdtVault.carryOutVote(6);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertVoteEnded(logs[0], usdtVault, 6);
    }

    function test_a_lowered_fee_emits_VotePassed_with_the_block_time_and_0_then_VoteEnded() public {
        usdtVault.setDepositFee(15);
        vm.warp(1_800_000_000);
        bytes memory action = feeAction(usdtVault, 6, 4);

        vm.recordLogs();
        usdtVault.landDepositFeeVote(action, SEATS);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertVotePassed(logs[0], usdtVault, action, SEATS, 1_800_000_000, 0);
        assertVoteEnded(logs[1], usdtVault, 6);
    }

    function test_a_raise_of_the_cap_emits_VotePassed_when_it_lands_and_VoteEnded_when_it_is_carried_out()
        public
    {
        vm.warp(1_800_000_000);
        bytes memory action = capAction(usdtVault, 6, USDT_40M);

        vm.recordLogs();
        usdtVault.landCapRaise(action, 0x5d);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertVotePassed(logs[0], usdtVault, action, 0x5d, 1_802_592_000, 1_802_851_200);

        vm.warp(1_802_592_000);
        vm.recordLogs();
        usdtVault.carryOutVote(6);

        logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertVoteEnded(logs[0], usdtVault, 6);
    }

    // The two actions below are written out byte by byte, with a head that is for another
    // chain and another contract: landing reads only the number at offset 60 and the value at
    // offset 76, and SIE-264 checks the rest. The data of each event is written out word by
    // word.

    function test_the_events_of_a_raise_of_the_cap_are_these_bytes() public {
        bytes memory action = hex"0508" hex"0100"
            hex"1111111111111111111111111111111111111111111111111111111111111111"
            hex"2222222222222222222222222222222222222222" hex"8001" hex"001c" hex"0102030405060708"
            hex"a1a2a3a4a5a6a7a8" hex"000000000000246139ca8000";
        assertEq(action.length, 88);
        vm.warp(1_800_000_000);

        vm.recordLogs();
        usdtVault.landCapRaise(action, 0x1b);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(usdtVault));
        assertEq(logs[0].topics.length, 1);
        assertEq(
            logs[0].topics[0],
            keccak256("VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)")
        );
        assertEq(
            logs[0].data,
            bytes.concat(
                // Where the action stands: behind these seven words.
                bytes32(uint256(224)),
                // Owner seats, watcher seats, validator seats.
                bytes32(uint256(0x1b)),
                bytes32(0),
                bytes32(0),
                // Takes effect at: 1,800,000,000 + 2,592,000. Lapses at: 259,200 later.
                bytes32(uint256(1_802_592_000)),
                bytes32(uint256(1_802_851_200)),
                // Ends at.
                bytes32(0),
                // The action: its length, its bytes, and zeros up to a whole word.
                bytes32(uint256(88)),
                action,
                bytes8(0)
            )
        );

        // 0x0102030405060708 is 72,623,859,790,382,856.
        vm.warp(1_802_592_000);
        vm.recordLogs();
        usdtVault.carryOutVote(72_623_859_790_382_856);

        logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(usdtVault));
        assertEq(logs[0].topics.length, 1);
        assertEq(logs[0].topics[0], keccak256("VoteEnded(uint64,uint8)"));
        assertEq(
            logs[0].data,
            hex"0000000000000000000000000000000000000000000000000102030405060708"
            hex"0000000000000000000000000000000000000000000000000000000000000001"
        );
        // 0x246139ca8000 is 40,000,000,000,000.
        assertEq(capOf(usdtVault), USDT_40M);
    }

    function test_the_events_of_a_lowered_fee_are_these_bytes() public {
        usdtVault.setDepositFee(15);
        bytes memory action = hex"0508" hex"0100"
            hex"1111111111111111111111111111111111111111111111111111111111111111"
            hex"2222222222222222222222222222222222222222" hex"8001" hex"0012" hex"0102030405060708"
            hex"a1a2a3a4a5a6a7a8" hex"000e";
        assertEq(action.length, 78);
        vm.warp(1_800_000_000);

        vm.recordLogs();
        usdtVault.landDepositFeeVote(action, 0x1b);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertEq(logs[0].emitter, address(usdtVault));
        assertEq(logs[0].topics.length, 1);
        assertEq(
            logs[0].topics[0],
            keccak256("VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)")
        );
        assertEq(
            logs[0].data,
            bytes.concat(
                bytes32(uint256(224)),
                bytes32(uint256(0x1b)),
                bytes32(0),
                bytes32(0),
                // Takes effect at the block time. Lapses at: 0, because it works at once.
                bytes32(uint256(1_800_000_000)),
                bytes32(0),
                bytes32(0),
                bytes32(uint256(78)),
                action,
                bytes18(0)
            )
        );
        assertEq(logs[1].emitter, address(usdtVault));
        assertEq(logs[1].topics.length, 1);
        assertEq(logs[1].topics[0], keccak256("VoteEnded(uint64,uint8)"));
        assertEq(
            logs[1].data,
            hex"0000000000000000000000000000000000000000000000000102030405060708"
            hex"0000000000000000000000000000000000000000000000000000000000000001"
        );
        assertEq(feeOf(usdtVault), 14);
    }

    // ---- The ETH vault

    function test_the_eth_vault_lands_and_carries_out_a_vote_on_the_fee_and_a_raise_of_its_cap()
        public
    {
        vm.warp(1_800_000_000);
        bytes memory fee = feeAction(ethVault, 1, 15);
        bytes memory cap = capAction(ethVault, 2, 800 ether);

        vm.recordLogs();
        ethVault.landDepositFeeVote(fee, SEATS);
        ethVault.landCapRaise(cap, SEATS);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertVotePassed(logs[0], ethVault, fee, SEATS, 1_802_592_000, 1_802_851_200);
        assertVotePassed(logs[1], ethVault, cap, SEATS, 1_802_592_000, 1_802_851_200);
        (uint96 capBefore,,, uint16 feeBefore,,) = ethVault.terms();
        assertEq(capBefore, 400 ether);
        assertEq(feeBefore, 0);

        vm.warp(1_802_592_000);
        vm.recordLogs();
        ethVault.carryOutVote(1);
        ethVault.carryOutVote(2);

        logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertVoteEnded(logs[0], ethVault, 1);
        assertVoteEnded(logs[1], ethVault, 2);
        (uint96 capAfter,,, uint16 feeAfter,, uint96 minimum) = ethVault.terms();
        assertEq(capAfter, 800 ether);
        assertEq(feeAfter, 15);
        // 800 ether / 100,000.
        assertEq(minimum, 0.008 ether);
        // The votes of the ETH vault are its own.
        assertEq(capOf(usdtVault), USDT_20M);
        assertEq(feeOf(usdtVault), 0);

        // 0.15% of 1 ETH is 0.0015 ETH.
        bytes memory record = accepted(ethVault, 1 ether, 15);
        assertEq(numberAt(record, FEE_CHARGED_AT, 2), 15);
        assertEq(numberAt(record, CREDITED_AT, 12), 0.9985 ether);
    }

    // ---- A random row of landings, stops, closings, waits and carryings out

    /// The test keeps its own books: when each vote landed, when the last stop came, when
    /// the last raise came into force and whether deposits are open. It never works out
    /// whether the vault should refuse a call. It looks at what the vault did and checks the
    /// limits of SIE-542 against the books.
    function testFuzz_a_random_row_of_votes_stops_closings_waits_and_carryings_out_keeps_every_limit(uint256[ROUNDS] calldata seeds)
        public
    {
        Books memory books;
        books.time = 1;
        books.cap = USDT_20M;
        books.open = true;
        for (uint256 round = 0; round < ROUNDS; ++round) {
            // Spread by a hash, because the fuzzer's own numbers are mostly small.
            uint256 choice = uint256(keccak256(abi.encode(seeds[round])));
            bool disturbFirst = (choice >> 40) % 2 == 0;

            if (disturbFirst) disturb(books, (choice >> 8) % 16);
            uint64 landedNow = sendAVote(books, choice % 4, choice >> 48);
            assertLimits(books, landedNow, 0);
            if (!disturbFirst) disturb(books, (choice >> 8) % 16);
            assertLimits(books, 0, 0);

            wait(books, (choice >> 16) % 8);
            uint64 carried = carryOutAVote(books, (choice >> 24) % 4, choice >> 48);
            assertLimits(books, 0, carried);
        }
    }

    /// Sends no vote, a vote on the fee or a raise of the cap, and writes down the one that
    /// lands. Returns its number, or 0.
    function sendAVote(Books memory books, uint256 kind, uint256 size)
        internal
        returns (uint64 number)
    {
        if (kind == 0) return 0;
        number = ++books.numbers;
        Landed memory vote;
        vote.at = books.time;
        bytes memory call;
        if (kind == 1) {
            // 0 to 18 steps.
            vote.value = uint96(size % 19);
            call = abi.encodeCall(
                SietchVaultHarness.landDepositFeeVote,
                (feeAction(usdtVault, number, uint16(vote.value)), SEATS)
            );
        } else {
            // 0.90 to 2.19 times the cap of the books.
            vote.raisesCap = true;
            vote.value = uint96(uint256(books.cap) * (90 + size % 130) / 100);
            call = abi.encodeCall(
                SietchVaultHarness.landCapRaise, (capAction(usdtVault, number, vote.value), SEATS)
            );
        }
        vm.recordLogs();
        (bool lands,) = address(usdtVault).call(call);
        if (!lands) return 0;
        // A vote that works at once says so with a second event.
        vote.ended = vm.getRecordedLogs().length == 2;
        landed[number] = vote;
    }

    /// A stop, a stop that closes deposits, a closing, an opening, or nothing.
    function disturb(Books memory books, uint256 kind) internal {
        if (kind <= 1) {
            root.setNumberOfStops(++books.stops);
            books.stopped = true;
            books.lastStopAt = books.time;
        }
        if (kind == 1 || kind == 2) {
            root.setDepositsOpen(false);
            books.open = false;
        } else if (kind >= 3 && kind <= 8) {
            root.setDepositsOpen(true);
            books.open = true;
        }
    }

    function wait(Books memory books, uint256 kind) internal {
        uint64[8] memory waits = [
            uint64(1),
            DAY,
            NOTICE - 1,
            NOTICE,
            NOTICE,
            NOTICE + THREE_DAYS,
            NOTICE + THREE_DAYS + 1,
            60 * DAY
        ];
        books.time += waits[kind];
        vm.warp(books.time);
    }

    /// Tries to carry out no vote, the newest one, or any number up to one that was never
    /// given out. Returns the number if the vault carried it out, or 0.
    function carryOutAVote(Books memory books, uint256 kind, uint256 pick)
        internal
        returns (uint64 number)
    {
        if (kind == 0) return 0;
        number = kind == 3 ? uint64(1 + pick % (books.numbers + 1)) : books.numbers;
        (bool works,) =
            address(usdtVault).call(abi.encodeCall(SietchVaultHarness.carryOutVote, (number)));
        if (!works) return 0;

        Landed storage vote = landed[number];
        assertTrue(vote.at != 0, "a number that never landed was carried out");
        assertFalse(vote.ended, "a vote worked twice");
        assertGe(books.time - vote.at, NOTICE, "carried out before the end of its notice");
        assertLe(books.time - vote.at, NOTICE + THREE_DAYS, "carried out after it had lapsed");
        vote.ended = true;
    }

    /// Compares the fee and the cap in force with the books, and brings the books up to date.
    /// `landedNow` and `carried` are the numbers of the vote that just landed and of the one
    /// that was just carried out, or 0.
    function assertLimits(Books memory books, uint64 landedNow, uint64 carried) internal view {
        (uint96 cap,,, uint16 fee,,) = usdtVault.terms();
        Landed memory vote = landed[carried];

        assertLe(fee, 15, "the fee passed 15");
        assertGe(cap, books.cap, "the cap fell");
        if (cap != books.cap) {
            assertTrue(vote.raisesCap, "the cap changed without a raise that was carried out");
            assertEq(cap, vote.value, "not the cap of the vote");
            assertLe(cap, 2 * uint256(books.cap), "the cap more than doubled");
            assertTrue(books.open, "raised while deposits were not open");
            if (books.stopped) {
                assertGe(books.time - books.lastStopAt, NOTICE, "raised too soon after a stop");
            }
            if (books.raised) {
                assertGe(books.time - books.lastRaiseAt, BETWEEN_RAISES, "two raises too close");
            }
            books.raised = true;
            books.lastRaiseAt = books.time;
            books.cap = cap;
        } else {
            assertFalse(vote.raisesCap, "a raise was carried out and the cap did not change");
        }
        if (fee > books.fee) {
            assertTrue(carried != 0 && !vote.raisesCap, "the fee rose without 30 days of notice");
            assertEq(fee, vote.value, "not the fee of the vote");
        } else if (fee < books.fee) {
            if (carried == 0) vote = landed[landedNow];
            assertTrue(vote.at != 0 && !vote.raisesCap, "the fee fell without a vote on it");
            assertEq(fee, vote.value, "not the fee of the vote");
        }
        books.fee = fee;
    }

    // ---- Helpers

    /// The first raise of the USDT vault, to $40M: it lands at block time 1 and is carried
    /// out in the second in which its notice ends. Returns that time.
    function carryOutAFirstRaise() internal returns (uint64 carriedOutAt) {
        usdtVault.landCapRaise(capAction(usdtVault, 1, USDT_40M), SEATS);
        carriedOutAt = 1 + NOTICE;
        vm.warp(carriedOutAt);
        usdtVault.carryOutVote(1);
        assertEq(capOf(usdtVault), USDT_40M);
    }

    /// The first 76 bytes of an action `0x0508` for `vault`, field by field as in the table
    /// of ADR-101 section 9.
    function head(SietchVaultHarness vault, uint16 code, uint64 number)
        internal
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            // Label and interface version.
            bytes2(0x0508),
            bytes2(0x0100),
            // Chain ID, 32 bytes.
            block.chainid,
            // The contract the action is for.
            address(vault),
            GENERATION,
            code,
            number,
            END_DATE
        );
    }

    /// "Set the deposit fee": the new fee in steps of 0.01%, 2 bytes at offset 76.
    function feeAction(SietchVaultHarness vault, uint64 number, uint16 fee)
        internal
        view
        returns (bytes memory action)
    {
        action = abi.encodePacked(head(vault, SET_THE_DEPOSIT_FEE, number), fee);
        assertEq(action.length, 78);
    }

    /// "Raise the cap of a vault": the new cap, 12 bytes at offset 76.
    function capAction(SietchVaultHarness vault, uint64 number, uint96 cap)
        internal
        view
        returns (bytes memory action)
    {
        action = abi.encodePacked(head(vault, RAISE_THE_CAP, number), cap);
        assertEq(action.length, 88);
    }

    /// Here watcher seats, validator seats and "ends at" are always 0.
    function assertVotePassed(
        Vm.Log memory log,
        SietchVaultHarness vault,
        bytes memory action,
        uint8 ownerSeats,
        uint64 takesEffectAt,
        uint64 lapsesAt
    ) internal pure {
        assertEq(log.emitter, address(vault), "emitter");
        assertEq(log.topics.length, 1, "topics");
        assertEq(
            log.topics[0],
            keccak256("VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)"),
            "first topic"
        );
        assertEq(
            log.data,
            abi.encode(action, ownerSeats, uint8(0), uint32(0), takesEffectAt, lapsesAt, uint64(0)),
            "data"
        );
    }

    /// Result 1: carried out.
    function assertVoteEnded(Vm.Log memory log, SietchVaultHarness vault, uint64 actionNumber)
        internal
        pure
    {
        assertEq(log.emitter, address(vault), "emitter");
        assertEq(log.topics.length, 1, "topics");
        assertEq(log.topics[0], keccak256("VoteEnded(uint64,uint8)"), "first topic");
        assertEq(log.data, abi.encode(actionNumber, uint8(1)), "data");
    }

    /// What the vault keeps under an action number.
    function assertStored(
        SietchVaultHarness vault,
        uint64 actionNumber,
        uint96 value,
        uint64 stops,
        uint16 code,
        uint64 takesEffectAt
    ) internal view {
        (uint96 storedValue, uint64 storedStops, uint16 storedCode, uint64 storedTime) =
            vault.waitingVote(actionNumber);
        assertEq(storedValue, value, "value");
        assertEq(storedStops, stops, "stops");
        assertEq(storedCode, code, "code");
        assertEq(storedTime, takesEffectAt, "takes effect at");
    }

    /// The six terms of the USDT vault: three that votes change, and three that nothing here
    /// changes.
    function assertUsdtTerms(uint96 cap, uint16 fee, uint96 minimum) internal view {
        (
            uint96 shownCap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        ) = usdtVault.terms();
        assertEq(shownCap, cap, "cap");
        assertEq(depositFee, fee, "deposit fee");
        assertEq(minimumDeposit, minimum, "minimum deposit");
        assertEq(largestQuickPayment, 50_000_000_000, "largest Quick payment");
        assertEq(largestSmallRequest, 20_000_000_000, "largest small request");
        assertEq(creditPrice, CREDIT_PRICE, "credit price");
    }

    function capOf(SietchVaultHarness vault) internal view returns (uint96 cap) {
        (cap,,,,,) = vault.terms();
    }

    function feeOf(SietchVaultHarness vault) internal view returns (uint16 fee) {
        (,,, fee,,) = vault.terms();
    }

    /// Alice deposits `amount` without a pack. In the ETH vault she sends it as ETH.
    function deposit(SietchVaultHarness vault, uint96 amount, uint16 highestFee)
        internal
        returns (bool taken, bytes memory answer)
    {
        bytes memory call = abi.encodeCall(
            SietchVault.deposit,
            (
                keccak256("key root"),
                keccak256("spend hash"),
                keccak256("randomness"),
                1,
                amount,
                0,
                highestFee,
                0
            )
        );
        uint256 value = vault.token() == address(0) ? amount : 0;
        vm.prank(alice);
        (taken, answer) = address(vault).call{value: value}(call);
    }

    /// A deposit that must be accepted. Returns the record of its event, which is the last
    /// thing a deposit emits.
    function accepted(SietchVaultHarness vault, uint96 amount, uint16 highestFee)
        internal
        returns (bytes memory record)
    {
        vm.recordLogs();
        (bool taken,) = deposit(vault, amount, highestFee);
        assertTrue(taken, "refused");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (record,) = abi.decode(logs[logs.length - 1].data, (bytes, address));
    }

    /// The number that stands big-endian in `length` bytes of `data`, from `offset` on.
    function numberAt(bytes memory data, uint256 offset, uint256 length)
        internal
        pure
        returns (uint256 number)
    {
        for (uint256 place = 0; place < length; ++place) {
            number = (number << 8) | uint8(data[offset + place]);
        }
    }

    function setupOf(address token, uint96 cap) internal view returns (SietchVault.Setup memory) {
        return SietchVault.Setup({
            asset: token == address(0) ? 1 : 2,
            token: token,
            generation: GENERATION,
            cap: cap,
            largestQuickPayment: cap / 400,
            largestSmallRequest: cap / 1_000,
            rootContract: address(root),
            feePot: address(pot),
            listContract: address(list),
            slhDsaVerifier: address(verifier),
            slhDsaVerifierCodeHash: address(verifier).codehash
        });
    }
}
