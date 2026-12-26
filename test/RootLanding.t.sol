// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {RootLanding} from "../src/lib/RootLanding.sol";
import {RootMessage} from "../src/lib/RootMessage.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract RootLandingHarness {
    function check(
        RootMessage.Fields memory message,
        RootLanding.Parent memory parent,
        RootLanding.Current memory current,
        RootLanding.Deposits memory deposits,
        uint64 time
    ) external pure {
        RootLanding.check(message, parent, current, deposits, time);
    }
}

/// The tables of SIE-579, with their limits as numbers of seconds: 6 hours are 21,600,
/// 24 hours 86,400, 36 days 3,110,400 and 38 days 3,283,200.
contract RootLandingTest is Test {
    /// A message with what it lands on.
    struct Scene {
        RootMessage.Fields message;
        RootLanding.Parent parent;
        RootLanding.Current current;
        RootLanding.Deposits deposits;
        uint64 time;
    }

    /// The time of the landing block.
    uint64 internal constant TIME = 1_800_000_000;

    RootLandingHarness internal harness;

    function setUp() public {
        harness = new RootLandingHarness();
    }

    // ---- A good message of each kind

    function test_a_normal_root_lands_on_a_parent_without_a_rejection() public view {
        assertLands(normal());
    }

    function test_a_replacement_lands_one_hour_after_a_rejection() public view {
        assertLands(replacement());
    }

    function test_a_repeat_lands_25_hours_after_a_rejection() public view {
        assertLands(repeat());
    }

    function test_a_last_root_lands_on_day_37_of_a_closing() public view {
        assertLands(last());
    }

    function test_a_last_root_lands_on_day_40_one_hour_after_a_rejection() public view {
        assertLands(lastAfterDay38());
    }

    // ---- For every kind

    function test_another_chain_id_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.chainId = 2;
            assertRefused(s, abi.encodeWithSelector(RootLanding.WrongChainId.selector, 2, 1));
        }
    }

    function test_another_contract_address_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.rootContract = address(0x5137C5);
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongRootContract.selector, address(0x5137C5), address(0x5137C4)
                )
            );
        }
    }

    function test_another_generation_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.generation = 4;
            assertRefused(s, abi.encodeWithSelector(RootLanding.WrongGeneration.selector, 4, 3));
        }
    }

    function test_another_parent_than_the_newest_landed_root_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.parentRootHash = keccak256("an older root");
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongParent.selector,
                    keccak256("an older root"),
                    keccak256("parent")
                )
            );
        }
    }

    function test_the_height_of_the_parent_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.rootHeight = 41;
            assertRefused(s, abi.encodeWithSelector(RootLanding.WrongHeight.selector, 41, 41));
        }
    }

    function test_the_height_of_the_parent_plus_2_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.rootHeight = 43;
            assertRefused(s, abi.encodeWithSelector(RootLanding.WrongHeight.selector, 43, 41));
        }
    }

    function test_a_height_of_f_plus_16_lands_in_every_kind() public view {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.current.finishedHeight = 26;
            assertLands(s);
        }
    }

    function test_a_height_of_f_plus_17_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.current.finishedHeight = 25;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.TooManyWaitingRoots.selector, 42, 25)
            );
        }
    }

    function test_another_restart_number_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.restartNumber = 5;
            assertRefused(s, abi.encodeWithSelector(RootLanding.WrongRestartNumber.selector, 5, 6));
        }
    }

    function test_another_signing_set_than_the_active_one_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.signingSetHash = keccak256("an older set");
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongSigningSet.selector,
                    keccak256("an older set"),
                    keccak256("active set")
                )
            );
        }
    }

    function test_a_last_sietch_block_below_the_parents_is_refused_in_every_kind() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.lastSietchBlockNumber = 8_999;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.SietchBlockBelowParent.selector, 8_999, 9_000)
            );
        }
    }

    function test_the_last_sietch_block_of_the_parent_lands_in_every_kind() public view {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.lastSietchBlockNumber = 9_000;
            assertLands(s);
        }
    }

    // ---- Which kind may land: 1 normal

    function test_a_normal_root_two_hours_after_a_rejection_is_refused() public {
        Scene memory s = normal();
        s.parent.rejectedAt = TIME - 7_200;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.NormalAfterRejection.selector, TIME - 7_200)
        );
    }

    function test_a_normal_root_30_hours_after_a_rejection_is_refused() public {
        Scene memory s = normal();
        s.parent.rejectedAt = TIME - 108_000;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.NormalAfterRejection.selector, TIME - 108_000)
        );
    }

    function test_a_normal_root_lands_in_the_block_in_which_a_closing_starts() public view {
        Scene memory s = normal();
        s.current.closingStart = TIME;
        assertLands(s);
    }

    function test_a_normal_root_lands_one_second_before_day_36() public view {
        Scene memory s = normal();
        s.current.closingStart = TIME - 3_110_399;
        assertLands(s);
    }

    function test_a_normal_root_exactly_on_day_36_is_refused() public {
        assertRefusedFromDay36(normal(), 3_110_400);
    }

    function test_a_normal_root_one_second_after_day_36_is_refused() public {
        assertRefusedFromDay36(normal(), 3_110_401);
    }

    // ---- Which kind may land: 2 replacement

    function test_a_replacement_without_a_rejection_is_refused() public {
        Scene memory s = replacement();
        s.parent.rejectedAt = 0;
        assertRefused(s, abi.encodeWithSelector(RootLanding.ReplacementWithoutRejection.selector));
    }

    function test_a_replacement_lands_one_second_before_the_24_hours_end() public view {
        Scene memory s = replacement();
        s.parent.rejectedAt = TIME - 86_399;
        assertLands(s);
    }

    function test_a_replacement_exactly_24_hours_after_the_rejection_is_refused() public {
        Scene memory s = replacement();
        s.parent.rejectedAt = TIME - 86_400;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.ReplacementTooLate.selector, TIME, TIME - 86_400)
        );
    }

    function test_a_replacement_24_hours_and_one_second_after_the_rejection_is_refused() public {
        Scene memory s = replacement();
        s.parent.rejectedAt = TIME - 86_401;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.ReplacementTooLate.selector, TIME, TIME - 86_401)
        );
    }

    function test_a_replacement_lands_in_the_block_of_the_rejection() public view {
        Scene memory s = replacement();
        s.parent.rejectedAt = TIME;
        assertLands(s);
    }

    function test_a_replacement_lands_one_second_before_day_36() public view {
        Scene memory s = replacement();
        s.current.closingStart = TIME - 3_110_399;
        assertLands(s);
    }

    function test_a_replacement_exactly_on_day_36_is_refused() public {
        assertRefusedFromDay36(replacement(), 3_110_400);
    }

    function test_a_replacement_one_second_after_day_36_is_refused() public {
        assertRefusedFromDay36(replacement(), 3_110_401);
    }

    // ---- Which kind may land: 3 repeat

    function test_a_repeat_without_a_rejection_is_refused() public {
        Scene memory s = repeat();
        s.parent.rejectedAt = 0;
        assertRefused(s, abi.encodeWithSelector(RootLanding.RepeatWithoutRejection.selector));
    }

    function test_a_repeat_one_second_before_the_24_hours_end_is_refused() public {
        Scene memory s = repeat();
        s.parent.rejectedAt = TIME - 86_399;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.RepeatTooEarly.selector, TIME, TIME - 86_399)
        );
    }

    function test_a_repeat_lands_exactly_24_hours_after_the_rejection() public view {
        Scene memory s = repeat();
        s.parent.rejectedAt = TIME - 86_400;
        assertLands(s);
    }

    function test_a_repeat_lands_24_hours_and_one_second_after_the_rejection() public view {
        Scene memory s = repeat();
        s.parent.rejectedAt = TIME - 86_401;
        assertLands(s);
    }

    function test_a_repeat_lands_one_second_before_day_36() public view {
        Scene memory s = repeat();
        s.current.closingStart = TIME - 3_110_399;
        assertLands(s);
    }

    function test_a_repeat_exactly_on_day_36_is_refused() public {
        assertRefusedFromDay36(repeat(), 3_110_400);
    }

    function test_a_repeat_one_second_after_day_36_is_refused() public {
        assertRefusedFromDay36(repeat(), 3_110_401);
    }

    function test_a_repeat_is_refused_while_an_earlier_one_waits_and_lands_once_none_does() public {
        Scene memory s = repeat();
        s.current.repeatWaits = true;
        assertRefused(s, abi.encodeWithSelector(RootLanding.RepeatWhileRepeatWaits.selector));

        // A root that is no repeat has finished, and the caller says so.
        s.current.repeatWaits = false;
        assertLands(s);
    }

    function test_the_other_kinds_land_while_an_earlier_repeat_still_waits() public view {
        Scene memory s = normal();
        s.current.repeatWaits = true;
        assertLands(s);
        s = replacement();
        s.current.repeatWaits = true;
        assertLands(s);
        s = last();
        s.current.repeatWaits = true;
        assertLands(s);
    }

    // ---- Which kind may land: 4 last

    function test_a_last_root_without_a_closing_is_refused() public {
        Scene memory s = last();
        s.current.closingStart = 0;
        assertRefused(s, abi.encodeWithSelector(RootLanding.LastWithoutClosing.selector));
    }

    function test_a_last_root_on_day_35_is_refused_also_30_hours_after_a_rejection() public {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_024_000;
        s.parent.rejectedAt = TIME - 108_000;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.LastBeforeDay36.selector, TIME, TIME - 3_024_000)
        );
    }

    function test_a_last_root_one_second_before_day_36_is_refused() public {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_110_399;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.LastBeforeDay36.selector, TIME, TIME - 3_110_399)
        );
    }

    function test_a_last_root_lands_exactly_on_day_36() public view {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_110_400;
        assertLands(s);
    }

    function test_a_last_root_lands_one_second_after_day_36() public view {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_110_401;
        assertLands(s);
    }

    function test_a_last_root_lands_on_day_37_whatever_happened_before() public view {
        Scene memory s = last();
        s.parent.rejectedAt = TIME - 108_000;
        assertLands(s);
        s.parent.rejectedAt = TIME - 3_600;
        assertLands(s);
    }

    function test_a_last_root_lands_one_second_before_day_38() public view {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_283_199;
        assertLands(s);
    }

    function test_a_last_root_lands_exactly_on_day_38() public view {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_283_200;
        assertLands(s);
    }

    function test_a_last_root_one_second_after_day_38_is_refused() public {
        Scene memory s = last();
        s.current.closingStart = TIME - 3_283_201;
        assertRefused(
            s,
            abi.encodeWithSelector(RootLanding.LastAfterDay38.selector, TIME, TIME - 3_283_201, 0)
        );
    }

    function test_after_day_38_a_last_root_lands_one_second_before_the_24_hours_end() public view {
        Scene memory s = lastAfterDay38();
        s.parent.rejectedAt = TIME - 86_399;
        assertLands(s);
    }

    function test_after_day_38_a_last_root_exactly_24_hours_after_the_rejection_is_refused()
        public
    {
        Scene memory s = lastAfterDay38();
        s.parent.rejectedAt = TIME - 86_400;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.LastAfterDay38.selector, TIME, TIME - 3_456_000, TIME - 86_400
            )
        );
    }

    function test_after_day_38_a_last_root_24_hours_and_one_second_after_the_rejection_is_refused()
        public
    {
        Scene memory s = lastAfterDay38();
        s.parent.rejectedAt = TIME - 86_401;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.LastAfterDay38.selector, TIME, TIME - 3_456_000, TIME - 86_401
            )
        );
    }

    // The row of SIE-335 on a backup switch on day 40 of a closing: the switch writes the
    // same stored time as a rejection.
    function test_a_last_root_lands_23_hours_after_a_switch_on_day_40_and_not_25_hours_after_it()
        public
    {
        Scene memory s = last();
        s.parent.rejectedAt = TIME - 82_800;
        s.current.closingStart = TIME - 82_800 - 3_456_000;
        assertLands(s);

        s.parent.rejectedAt = TIME - 90_000;
        s.current.closingStart = TIME - 90_000 - 3_456_000;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.LastAfterDay38.selector, TIME, TIME - 90_000 - 3_456_000, TIME - 90_000
            )
        );
    }

    // ---- A kind that is none of the four

    function test_a_kind_that_is_none_of_the_four_is_refused_where_each_of_them_lands() public {
        uint16[4] memory unknown = [uint16(0), 5, 0x0101, type(uint16).max];
        for (uint256 i; i < unknown.length; ++i) {
            for (uint16 kind = 1; kind <= 4; ++kind) {
                Scene memory s = sceneOf(kind);
                s.message.kind = unknown[i];
                assertRefused(
                    s, abi.encodeWithSelector(RootMessage.UnknownKind.selector, unknown[i])
                );
            }
            Scene memory late = lastAfterDay38();
            late.message.kind = unknown[i];
            assertRefused(
                late, abi.encodeWithSelector(RootMessage.UnknownKind.selector, unknown[i])
            );
        }
    }

    // ---- Kinds 1, 2 and 4: the stated block time

    function test_a_block_time_equal_to_the_landing_lands_in_kinds_1_2_and_4() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = TIME;
            assertLands(s);
        }
    }

    function test_a_block_time_one_second_after_the_landing_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = TIME + 1;
            assertRefused(
                s,
                abi.encodeWithSelector(RootLanding.BlockTimeAfterLanding.selector, TIME + 1, TIME)
            );
        }
    }

    function test_a_block_one_second_less_than_6_hours_old_lands_in_kinds_1_2_and_4() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = TIME - 21_599;
            assertLands(s);
        }
    }

    function test_a_block_exactly_6_hours_old_lands_in_kinds_1_2_and_4() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = TIME - 21_600;
            assertLands(s);
        }
    }

    function test_a_block_6_hours_and_one_second_old_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = TIME - 21_601;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.BlockTimeTooOld.selector, TIME - 21_601, TIME)
            );
        }
    }

    // ---- Kinds 1, 2 and 4: deposits

    function test_fewer_deposits_than_the_parent_covers_are_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.highestDepositCovered = 69;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.DepositsBelowParent.selector, 69, 70)
            );
        }
    }

    function test_the_deposits_of_the_parent_and_no_more_land_in_kinds_1_2_and_4() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.highestDepositCovered = 70;
            assertLands(s);
        }
    }

    function test_a_deposit_number_that_was_never_given_out_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.highestDepositCovered = 91;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.DepositNeverGivenOut.selector, 91, 90)
            );
        }
    }

    function test_the_last_deposit_given_out_lands_and_no_next_one_is_asked_for() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.highestDepositCovered = 90;
            // There is no deposit 91. A time of 0 would be far too old if it were read.
            s.deposits.nextTime = 0;
            assertLands(s);
        }
    }

    function test_a_deposit_from_the_block_after_the_named_one_is_refused_in_kinds_1_2_and_4()
        public
    {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.deposits.coveredBlock = 24_000_101;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.DepositAfterNamedBlock.selector, 24_000_101, 24_000_100
                )
            );
        }
    }

    function test_a_deposit_from_the_named_block_lands_in_kinds_1_2_and_4() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.deposits.coveredBlock = 24_000_100;
            assertLands(s);
        }
    }

    function test_a_root_that_covers_no_deposit_lands_and_no_block_is_asked_for() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.parent.highestDepositCovered = 0;
            s.message.highestDepositCovered = 0;
            // Deposit 0 does not exist. This block would be after the named one if it were read.
            s.deposits.coveredBlock = 24_000_101;
            assertLands(s);
        }
    }

    function test_a_root_lands_before_the_first_deposit() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.parent.highestDepositCovered = 0;
            s.message.highestDepositCovered = 0;
            s.deposits.lastGivenOut = 0;
            s.deposits.coveredBlock = 0;
            s.deposits.nextTime = 0;
            assertLands(s);
        }
    }

    function test_a_next_deposit_one_second_less_than_24_hours_old_at_the_block_time_lands()
        public
        view
    {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.deposits.nextTime = TIME - 3_600 - 86_399;
            assertLands(s);
        }
    }

    // It is older than 24 hours at the landing, an hour later: only the block time counts.
    function test_a_next_deposit_exactly_24_hours_old_at_the_block_time_lands() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.deposits.nextTime = TIME - 3_600 - 86_400;
            assertLands(s);
        }
    }

    function test_a_next_deposit_24_hours_and_one_second_old_at_the_block_time_is_refused() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.deposits.nextTime = TIME - 3_600 - 86_401;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.OldDepositLeftOut.selector, TIME - 3_600 - 86_401, TIME - 3_600
                )
            );
        }
    }

    function test_a_next_deposit_made_after_the_named_block_lands() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.deposits.nextTime = TIME - 60;
            assertLands(s);
        }
    }

    // ---- Kinds 1, 2 and 4: the next set

    function test_another_next_set_than_the_one_given_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.nextSetHash = keccak256("another set");
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongNextSet.selector,
                    keccak256("another set"),
                    keccak256("next set")
                )
            );
        }
    }

    function test_the_next_set_of_the_parent_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.nextSetHash = keccak256("next set of the parent");
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongNextSet.selector,
                    keccak256("next set of the parent"),
                    keccak256("next set")
                )
            );
        }
    }

    function test_no_next_set_where_one_is_given_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.nextSetHash = 0;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongNextSet.selector, bytes32(0), keccak256("next set")
                )
            );
        }
    }

    function test_a_next_set_where_none_is_given_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.current.nextSetHash = 0;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.WrongNextSet.selector, keccak256("next set"), bytes32(0)
                )
            );
        }
    }

    function test_no_next_set_where_none_is_given_lands_in_kinds_1_2_and_4() public view {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.current.nextSetHash = 0;
            s.message.nextSetHash = 0;
            assertLands(s);
        }
    }

    // ---- Kind 3: what a repeat copies from its parent

    function test_a_repeat_with_a_higher_ethereum_block_number_than_its_parents_is_refused()
        public
    {
        Scene memory s = repeat();
        s.message.ethereumBlockNumber = 24_000_001;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockNumberDiffers.selector, 24_000_001, 24_000_000
            )
        );
    }

    function test_a_repeat_with_a_lower_ethereum_block_number_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.ethereumBlockNumber = 23_999_999;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockNumberDiffers.selector, 23_999_999, 24_000_000
            )
        );
    }

    function test_a_repeat_with_another_ethereum_block_hash_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.ethereumBlockHash = keccak256("named block");
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockHashDiffers.selector,
                keccak256("named block"),
                keccak256("block of the parent")
            )
        );
    }

    function test_a_repeat_with_a_lower_highest_deposit_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.highestDepositCovered = 69;
        assertRefused(s, abi.encodeWithSelector(RootLanding.RepeatDepositsDiffer.selector, 69, 70));
    }

    // Number 71 was given out and is old enough, so another kind would have to cover it.
    function test_a_repeat_with_a_higher_highest_deposit_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.highestDepositCovered = 71;
        assertRefused(s, abi.encodeWithSelector(RootLanding.RepeatDepositsDiffer.selector, 71, 70));
    }

    function test_a_repeat_with_the_highest_deposit_number_there_is_is_refused() public {
        Scene memory s = repeat();
        s.message.highestDepositCovered = 4_294_967_295;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.RepeatDepositsDiffer.selector, 4_294_967_295, 70)
        );
    }

    function test_a_repeat_with_another_last_normal_request_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.lastNormalRequestAnswered = 31;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.RepeatNormalRequestDiffers.selector, 31, 30)
        );
    }

    function test_a_repeat_with_another_last_reopened_place_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.lastReopenedPlaceAnswered = 5;
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.RepeatReopenedPlaceDiffers.selector, 5, 4)
        );
    }

    function test_a_repeat_with_another_next_set_than_its_parents_is_refused() public {
        Scene memory s = repeat();
        s.message.nextSetHash = keccak256("another set");
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatNextSetDiffers.selector,
                keccak256("another set"),
                keccak256("next set of the parent")
            )
        );
    }

    // The next set that every other kind has to name now is not the parent's.
    function test_a_repeat_with_the_next_set_of_the_other_kinds_is_refused() public {
        Scene memory s = repeat();
        s.message.nextSetHash = keccak256("next set");
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatNextSetDiffers.selector,
                keccak256("next set"),
                keccak256("next set of the parent")
            )
        );
    }

    function test_a_repeat_with_no_next_set_lands_on_a_parent_with_none() public view {
        Scene memory s = repeat();
        s.parent.nextSetHash = 0;
        s.message.nextSetHash = 0;
        assertLands(s);
    }

    // ---- Kind 3: what is zero in a repeat

    function test_a_repeat_with_a_lines_root_is_refused() public {
        Scene memory s = repeat();
        s.message.withdrawalLinesRoot = keccak256("lines");
        assertRefused(
            s,
            abi.encodeWithSelector(RootLanding.RepeatLinesRootNotZero.selector, keccak256("lines"))
        );
    }

    function test_a_repeat_with_a_number_of_lines_is_refused() public {
        Scene memory s = repeat();
        s.message.numberOfLines = 1;
        assertRefused(s, abi.encodeWithSelector(RootLanding.RepeatNumberOfLinesNotZero.selector, 1));
    }

    function test_a_repeat_with_an_answers_root_is_refused() public {
        Scene memory s = repeat();
        s.message.requestAnswersRoot = keccak256("answers");
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatAnswersRootNotZero.selector, keccak256("answers")
            )
        );
    }

    function test_a_repeat_with_a_data_hash_is_refused() public {
        Scene memory s = repeat();
        s.message.dataHash = keccak256("data");
        assertRefused(
            s, abi.encodeWithSelector(RootLanding.RepeatDataHashNotZero.selector, keccak256("data"))
        );
    }

    function test_a_repeat_with_a_blob_chain_is_refused() public {
        Scene memory s = repeat();
        s.message.blobChain = keccak256("blob chain");
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatBlobChainNotZero.selector, keccak256("blob chain")
            )
        );
    }

    function test_a_repeat_with_a_data_length_is_refused() public {
        Scene memory s = repeat();
        s.message.dataLength = 1;
        assertRefused(s, abi.encodeWithSelector(RootLanding.RepeatDataLengthNotZero.selector, 1));
    }

    // ---- Kind 3: what is not compared in a repeat

    function test_a_repeat_with_a_block_time_after_the_landing_lands() public view {
        Scene memory s = repeat();
        s.message.ethereumBlockTime = TIME + 1;
        assertLands(s);
    }

    function test_a_repeat_with_a_block_time_of_0_lands() public view {
        Scene memory s = repeat();
        s.message.ethereumBlockTime = 0;
        assertLands(s);
    }

    function test_a_repeat_with_the_highest_block_time_there_is_lands() public view {
        Scene memory s = repeat();
        s.message.ethereumBlockTime = type(uint64).max;
        assertLands(s);
    }

    // Deposit 71 was made 600,000 seconds before the landing and is still not covered.
    function test_a_repeat_whose_block_is_3_days_old_lands_with_an_old_deposit_open() public view {
        Scene memory s = repeat();
        s.message.ethereumBlockTime = TIME - 259_200;
        assertLands(s);
    }

    function test_a_repeat_whose_block_is_5_days_old_lands_with_an_old_deposit_open() public view {
        Scene memory s = repeat();
        s.message.ethereumBlockTime = TIME - 432_000;
        assertLands(s);
    }

    function test_a_repeat_lands_whatever_block_its_highest_deposit_is_said_to_stand_in()
        public
        view
    {
        Scene memory s = repeat();
        s.deposits.coveredBlock = 24_000_001;
        assertLands(s);
    }

    // ---- Kind 3: a repeat of root 0

    function test_a_repeat_of_root_0_lands_28_hours_after_the_backup_switch() public view {
        assertLands(repeatOfRoot0());
    }

    function test_a_repeat_of_root_0_with_another_block_number_is_refused() public {
        Scene memory s = repeatOfRoot0();
        s.message.ethereumBlockNumber = 23_990_000;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockNumberDiffers.selector, 23_990_000, 23_989_999
            )
        );
    }

    function test_a_repeat_of_root_0_with_another_block_hash_is_refused() public {
        Scene memory s = repeatOfRoot0();
        s.message.ethereumBlockHash = keccak256("block of the deployment");
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.RepeatBlockHashDiffers.selector,
                keccak256("block of the deployment"),
                keccak256("block before the deployment")
            )
        );
    }

    // ---- The highest values that fit into a field

    function test_the_highest_height_there_is_is_refused_on_a_parent_of_height_41() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.message.rootHeight = type(uint64).max;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.WrongHeight.selector, type(uint64).max, 41)
            );
        }
    }

    // The parent's height + 1 does not fit into 8 bytes. It is not 0.
    function test_height_0_is_refused_on_a_parent_of_the_highest_height_there_is() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.parent.height = type(uint64).max;
            s.current.finishedHeight = type(uint64).max;
            s.message.rootHeight = 0;
            assertRefused(
                s, abi.encodeWithSelector(RootLanding.WrongHeight.selector, 0, type(uint64).max)
            );
        }
    }

    function test_the_highest_height_there_is_lands_on_its_parent_up_to_f_plus_16() public {
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory s = sceneOf(kind);
            s.parent.height = type(uint64).max - 1;
            s.message.rootHeight = type(uint64).max;

            // F's height + 16 does not fit into 8 bytes.
            s.current.finishedHeight = type(uint64).max - 1;
            assertLands(s);
            s.current.finishedHeight = type(uint64).max - 16;
            assertLands(s);
            s.current.finishedHeight = type(uint64).max - 17;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.TooManyWaitingRoots.selector,
                    type(uint64).max,
                    type(uint64).max - 17
                )
            );
        }
    }

    function test_the_highest_block_time_there_is_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = type(uint64).max;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.BlockTimeAfterLanding.selector, type(uint64).max, TIME
                )
            );
        }
    }

    function test_a_block_time_of_0_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.ethereumBlockTime = 0;
            assertRefused(s, abi.encodeWithSelector(RootLanding.BlockTimeTooOld.selector, 0, TIME));
        }
    }

    function test_the_highest_deposit_number_that_fits_is_refused_in_kinds_1_2_and_4() public {
        for (uint256 i; i < 3; ++i) {
            Scene memory s = noRepeat(i);
            s.message.highestDepositCovered = type(uint64).max;
            assertRefused(
                s,
                abi.encodeWithSelector(
                    RootLanding.DepositNeverGivenOut.selector, type(uint64).max, 90
                )
            );
        }
    }

    // Here a limit added to a block time, a deposit time, a rejection or a start does not
    // fit into 8 bytes.
    function test_each_good_message_lands_in_a_block_with_the_highest_time_there_is() public view {
        assertLands(atTheHighestTime(normal()));
        assertLands(atTheHighestTime(replacement()));
        assertLands(atTheHighestTime(repeat()));
        assertLands(atTheHighestTime(last()));
        assertLands(atTheHighestTime(lastAfterDay38()));
    }

    // Day 36 of this closing is after the highest time there is.
    function test_a_normal_root_lands_at_the_highest_time_there_is_one_day_into_a_closing()
        public
        view
    {
        Scene memory s = atTheHighestTime(normal());
        s.current.closingStart = type(uint64).max - 86_400;
        assertLands(s);
    }

    function test_the_limits_hold_in_a_block_with_the_highest_time_there_is() public {
        Scene memory s = atTheHighestTime(normal());
        s.message.ethereumBlockTime = type(uint64).max - 21_601;
        s.deposits.nextTime = type(uint64).max;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.BlockTimeTooOld.selector, type(uint64).max - 21_601, type(uint64).max
            )
        );

        s = atTheHighestTime(normal());
        s.deposits.nextTime = type(uint64).max - 3_600 - 86_401;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.OldDepositLeftOut.selector,
                type(uint64).max - 3_600 - 86_401,
                type(uint64).max - 3_600
            )
        );

        s = atTheHighestTime(replacement());
        s.parent.rejectedAt = type(uint64).max - 86_400;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.ReplacementTooLate.selector, type(uint64).max, type(uint64).max - 86_400
            )
        );

        s = atTheHighestTime(normal());
        s.current.closingStart = type(uint64).max - 3_110_400;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.NotLastFromDay36.selector,
                1,
                type(uint64).max,
                type(uint64).max - 3_110_400
            )
        );

        s = atTheHighestTime(last());
        s.current.closingStart = type(uint64).max - 3_283_201;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.LastAfterDay38.selector,
                type(uint64).max,
                type(uint64).max - 3_283_201,
                0
            )
        );
    }

    // ---- Kinds 1, 2 and 3 together

    /// What lands is worked out here from the table "Which kind may land" of SIE-579, for
    /// a random parent, landing time, rejection and closing.
    function testFuzz_each_kind_lands_as_the_table_says_and_at_most_one_of_kinds_1_2_and_3(
        uint256 seed,
        uint16 otherKind
    ) public view {
        Scene memory s = normal();
        s.time = uint64(bound(drawn(seed, "time"), 4_000_000, type(uint64).max));
        s.parent.rejectedAt = timeBefore(drawn(seed, "rejection"), s.time, 86_400, 86_400);
        s.current.closingStart = timeBefore(drawn(seed, "closing"), s.time, 3_110_400, 3_283_200);
        s.current.repeatWaits = drawn(seed, "repeat waits") % 4 == 0;

        s.parent.rootHash = bytes32(drawn(seed, "root hash"));
        s.parent.height = uint64(bound(drawn(seed, "height"), 0, type(uint64).max - 1));
        s.parent.lastSietchBlockNumber = uint64(drawn(seed, "Sietch block"));
        s.parent.ethereumBlockNumber = uint64(drawn(seed, "block number"));
        s.parent.ethereumBlockHash = bytes32(drawn(seed, "block hash"));
        s.parent.highestDepositCovered = uint64(bound(drawn(seed, "deposit"), 0, 4_294_967_295));
        s.parent.lastNormalRequestAnswered = uint64(drawn(seed, "normal request"));
        s.parent.lastReopenedPlaceAnswered = uint64(drawn(seed, "reopened place"));
        s.parent.nextSetHash =
            drawn(seed, "has next set") % 2 == 0 ? bytes32(0) : bytes32(drawn(seed, "next set"));
        uint64 waiting = uint64(drawn(seed, "waiting") % 16);
        s.current.finishedHeight = s.parent.height < waiting ? 0 : s.parent.height - waiting;

        bool rejected = s.parent.rejectedAt != 0;
        uint256 sinceRejection = uint256(s.time) - s.parent.rejectedAt;
        bool closing = s.current.closingStart != 0;
        uint256 sinceStart = uint256(s.time) - s.current.closingStart;
        bool beforeDay36 = !closing || sinceStart < 3_110_400;

        bool[5] memory expected;
        expected[1] = !rejected && beforeDay36;
        expected[2] = rejected && sinceRejection < 86_400 && beforeDay36;
        expected[3] = rejected && sinceRejection >= 86_400 && beforeDay36 && !s.current.repeatWaits;
        expected[4] = closing && sinceStart >= 3_110_400
            && (sinceStart <= 3_283_200 || (rejected && sinceRejection < 86_400));

        uint256 landedOf123;
        for (uint16 kind = 1; kind <= 4; ++kind) {
            bool landed = lands(goodOn(s, kind));
            assertEq(landed, expected[kind], vm.toString(kind));
            if (landed && kind != 4) ++landedOf123;
        }
        assertLe(landedOf123, 1, "more than one of the kinds 1, 2 and 3");
        if (closing && sinceStart >= 3_110_400) {
            assertEq(landedOf123, 0, "a kind other than 4 from day 36 on");
        }

        if (otherKind >= 1 && otherKind <= 4) otherKind += 4;
        for (uint16 kind = 1; kind <= 4; ++kind) {
            Scene memory other = goodOn(s, kind);
            other.message.kind = otherKind;
            assertFalse(lands(other), "a kind that is none of the four");
        }
    }

    // ---- Scenes

    function drawn(uint256 seed, string memory name) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, name)));
    }

    /// A time at or before `time`, or 0 for none: in 3 of 8 draws one second before, at
    /// or one second after one of the two limits, counted back from `time`.
    function timeBefore(uint256 draw, uint64 time, uint256 limit, uint256 otherLimit)
        internal
        pure
        returns (uint64)
    {
        uint256 way = draw % 8;
        uint256 rest = draw >> 8;
        uint256 since;
        if (way < 2) return 0;
        if (way < 5) since = (rest % 2 == 0 ? limit : otherLimit) + (rest >> 1) % 3 - 1;
        else if (way < 7) since = rest % 4_000_000;
        else since = rest % time;
        return uint64(time - since);
    }

    /// A message of this kind that breaks no rule but, maybe, those on which kind may
    /// land, on the parent and at the time of `from`.
    function goodOn(Scene memory from, uint16 kind) internal pure returns (Scene memory s) {
        s = kind == 3 ? repeat() : normal();
        s.time = from.time;
        s.parent = from.parent;
        s.current.finishedHeight = from.current.finishedHeight;
        s.current.closingStart = from.current.closingStart;
        s.current.repeatWaits = from.current.repeatWaits;

        s.message.kind = kind;
        s.message.rootHeight = s.parent.height + 1;
        s.message.parentRootHash = s.parent.rootHash;
        s.message.lastSietchBlockNumber = s.parent.lastSietchBlockNumber;
        s.message.highestDepositCovered = s.parent.highestDepositCovered;
        if (kind == 3) {
            s.message.ethereumBlockNumber = s.parent.ethereumBlockNumber;
            s.message.ethereumBlockHash = s.parent.ethereumBlockHash;
            s.message.lastNormalRequestAnswered = s.parent.lastNormalRequestAnswered;
            s.message.lastReopenedPlaceAnswered = s.parent.lastReopenedPlaceAnswered;
            s.message.nextSetHash = s.parent.nextSetHash;
        } else {
            s.message.ethereumBlockTime = s.time;
            // No deposit after the parent's: none is left out, and none is too new.
            s.deposits.lastGivenOut = s.parent.highestDepositCovered;
            s.deposits.coveredBlock = 0;
        }
    }

    /// Whether the message lands. A refusal has to be a named error, not a panic.
    function lands(Scene memory s) internal view returns (bool) {
        try harness.check(s.message, s.parent, s.current, s.deposits, s.time) {
            return true;
        } catch (bytes memory refusal) {
            assertGe(refusal.length, 4, "a refusal without a name");
            assertNotEq(bytes4(refusal), bytes4(keccak256("Panic(uint256)")), "a panic");
            return false;
        }
    }

    /// The same scene with every time moved so that it lands at the highest time that fits
    /// into 8 bytes. A time of 0 stays: it says that there is none.
    function atTheHighestTime(Scene memory s) internal pure returns (Scene memory) {
        uint64 later = type(uint64).max - s.time;
        s.time += later;
        s.message.ethereumBlockTime += later;
        s.deposits.nextTime += later;
        if (s.parent.rejectedAt != 0) s.parent.rejectedAt += later;
        if (s.current.closingStart != 0) s.current.closingStart += later;
        return s;
    }

    /// A repeat of root 0, 28 hours after the backup switch: the first root of all. Root 0
    /// has the hash of 32 zero bytes, height 0, empty counts and the block before the
    /// deployment (SIE-256 rule 16).
    function repeatOfRoot0() internal pure returns (Scene memory s) {
        s = repeat();
        s.parent.rootHash = 0;
        s.parent.height = 0;
        s.parent.rejectedAt = TIME - 100_800;
        s.parent.lastSietchBlockNumber = 0;
        s.parent.ethereumBlockNumber = 23_989_999;
        s.parent.ethereumBlockHash = keccak256("block before the deployment");
        s.parent.highestDepositCovered = 0;
        s.parent.lastNormalRequestAnswered = 0;
        s.parent.lastReopenedPlaceAnswered = 0;
        s.parent.nextSetHash = 0;
        s.current.finishedHeight = 0;

        s.message.rootHeight = 1;
        s.message.parentRootHash = 0;
        s.message.ethereumBlockNumber = 23_989_999;
        s.message.ethereumBlockHash = keccak256("block before the deployment");
        s.message.ethereumBlockTime = TIME - 100_812;
        s.message.lastSietchBlockNumber = 0;
        s.message.highestDepositCovered = 0;
        s.message.lastNormalRequestAnswered = 0;
        s.message.lastReopenedPlaceAnswered = 0;
        s.message.nextSetHash = 0;
    }

    /// A scene of kind 1, 2 or 4, for 0, 1 or 2.
    function noRepeat(uint256 i) internal pure returns (Scene memory) {
        if (i == 0) return normal();
        if (i == 1) return replacement();
        if (i == 2) return last();
        revert("no such scene");
    }

    /// The scene with a closing that started `sinceStart` seconds before the landing, in
    /// which a root that is not the last one is refused.
    function assertRefusedFromDay36(Scene memory s, uint64 sinceStart) internal {
        s.current.closingStart = TIME - sinceStart;
        assertRefused(
            s,
            abi.encodeWithSelector(
                RootLanding.NotLastFromDay36.selector, s.message.kind, TIME, TIME - sinceStart
            )
        );
    }

    function assertLands(Scene memory s) internal view {
        harness.check(s.message, s.parent, s.current, s.deposits, s.time);
    }

    function assertRefused(Scene memory s, bytes memory refusal) internal {
        vm.expectRevert(refusal);
        harness.check(s.message, s.parent, s.current, s.deposits, s.time);
    }

    function sceneOf(uint16 kind) internal pure returns (Scene memory) {
        if (kind == 1) return normal();
        if (kind == 2) return replacement();
        if (kind == 3) return repeat();
        if (kind == 4) return last();
        revert("no scene for this kind");
    }

    /// A normal root of height 42 that lands. Its named block is one hour old, it covers
    /// the deposits up to number 75 of 90, and deposit 76 was 80,000 seconds old then.
    function normal() internal pure returns (Scene memory s) {
        s.time = TIME;

        s.parent.rootHash = keccak256("parent");
        s.parent.height = 41;
        s.parent.lastSietchBlockNumber = 9_000;
        s.parent.ethereumBlockNumber = 24_000_000;
        s.parent.ethereumBlockHash = keccak256("block of the parent");
        s.parent.highestDepositCovered = 70;
        s.parent.lastNormalRequestAnswered = 30;
        s.parent.lastReopenedPlaceAnswered = 4;
        s.parent.nextSetHash = keccak256("next set of the parent");

        s.current.chainId = 1;
        s.current.rootContract = address(0x5137C4);
        s.current.generation = 3;
        s.current.restartNumber = 6;
        s.current.activeSetHash = keccak256("active set");
        s.current.finishedHeight = 38;
        s.current.nextSetHash = keccak256("next set");

        s.deposits.lastGivenOut = 90;
        s.deposits.coveredBlock = 24_000_090;
        s.deposits.nextTime = TIME - 3_600 - 80_000;

        s.message.interfaceVersion = 0x0100;
        s.message.chainId = 1;
        s.message.rootContract = address(0x5137C4);
        s.message.generation = 3;
        s.message.kind = 1;
        s.message.rootHeight = 42;
        s.message.parentRootHash = keccak256("parent");
        s.message.restartNumber = 6;
        s.message.ethereumBlockNumber = 24_000_100;
        s.message.ethereumBlockHash = keccak256("named block");
        s.message.ethereumBlockTime = TIME - 3_600;
        s.message.lastSietchBlockNumber = 9_500;
        s.message.lastSietchBlockHash = keccak256("last Sietch block");
        s.message.notesInTree = 1_000;
        s.message.noteTreeRoot = keccak256("notes");
        s.message.spendLabelTreeRoot = keccak256("spend labels");
        s.message.disputedTreeRoot = keccak256("disputed");
        s.message.withdrawalLinesRoot = keccak256("lines");
        s.message.numberOfLines = 12;
        s.message.requestAnswersRoot = keccak256("answers");
        s.message.lastNormalRequestAnswered = 35;
        s.message.lastReopenedPlaceAnswered = 5;
        s.message.highestDepositCovered = 75;
        s.message.depositTreeRoot = keccak256("deposits");
        s.message.dataHash = keccak256("data");
        s.message.blobChain = keccak256("blob chain");
        s.message.dataLength = 4_096;
        s.message.signingSetHash = keccak256("active set");
        s.message.nextSetHash = keccak256("next set");
    }

    /// The same root as a replacement, one hour after a child of the parent was rejected.
    function replacement() internal pure returns (Scene memory s) {
        s = normal();
        s.message.kind = 2;
        s.parent.rejectedAt = TIME - 3_600;
    }

    /// A repeat of the parent, 25 hours after a child of it was rejected. The block it
    /// names is 48 hours old, and deposit 71 is older still.
    function repeat() internal pure returns (Scene memory s) {
        s = normal();
        s.parent.rejectedAt = TIME - 90_000;
        s.deposits.coveredBlock = 23_999_000;
        s.deposits.nextTime = TIME - 600_000;

        s.message.kind = 3;
        s.message.ethereumBlockNumber = 24_000_000;
        s.message.ethereumBlockHash = keccak256("block of the parent");
        s.message.ethereumBlockTime = TIME - 172_800;
        s.message.lastSietchBlockNumber = 9_000;
        s.message.withdrawalLinesRoot = 0;
        s.message.numberOfLines = 0;
        s.message.requestAnswersRoot = 0;
        s.message.lastNormalRequestAnswered = 30;
        s.message.lastReopenedPlaceAnswered = 4;
        s.message.highestDepositCovered = 70;
        s.message.dataHash = 0;
        s.message.blobChain = 0;
        s.message.dataLength = 0;
        s.message.nextSetHash = keccak256("next set of the parent");
    }

    /// The same root as the last one, on day 37 of a closing.
    function last() internal pure returns (Scene memory s) {
        s = normal();
        s.message.kind = 4;
        s.current.closingStart = TIME - 3_196_800;
    }

    /// The last root on day 40 of a closing, one hour after a child of the parent was
    /// rejected.
    function lastAfterDay38() internal pure returns (Scene memory s) {
        s = normal();
        s.message.kind = 4;
        s.current.closingStart = TIME - 3_456_000;
        s.parent.rejectedAt = TIME - 3_600;
    }
}
