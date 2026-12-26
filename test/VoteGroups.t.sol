// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {Test} from "forge-std/Test.sol";
import {console} from "forge-std/console.sol";

import {ActionMessage} from "../src/lib/ActionMessage.sol";
import {VoteGroups} from "../src/lib/VoteGroups.sol";

/// Gives the internal library a call of its own, so that a test can expect its revert.
contract VoteGroupsHarness {
    function enough(
        uint16 code,
        uint8 ownerSeats,
        uint8 watcherSeats,
        uint8 outsiderSeats,
        bool movedToFive
    ) external pure returns (bool) {
        return VoteGroups.enough(code, ownerSeats, watcherSeats, outsiderSeats, movedToFive);
    }

    function atLeastThreeSeats(uint8 ownerSeats, uint8 watcherSeats) external pure returns (bool) {
        return VoteGroups.atLeastThreeSeats(ownerSeats, watcherSeats);
    }

    function gasOfEnough(
        uint16 code,
        uint8 ownerSeats,
        uint8 watcherSeats,
        uint8 outsiderSeats,
        bool movedToFive
    ) external view returns (uint256) {
        uint256 before = gasleft();
        VoteGroups.enough(code, ownerSeats, watcherSeats, outsiderSeats, movedToFive);
        return before - gasleft();
    }
}

/// The table of seats is that of SIE-581, from SIE-264 "Who can do what" and rules 10 and
/// 13. There are 7 owners, 3 of them outsiders, and 5 watchers.
contract VoteGroupsTest is Test {
    /// The outsiders of these tests hold the owner seats 4, 5 and 6, the company the seats
    /// 0 to 3. Which seats are the outsiders' is fixed at deployment.
    uint8 internal constant OUTSIDERS = 0x70;

    /// Exactly enough seats of one group of the table: how many company owners, outsiders
    /// and watchers sign.
    struct Signers {
        uint16 code;
        uint8 company;
        uint8 outsiders;
        uint8 watchers;
    }

    /// The least that a group of the table asks for.
    struct Least {
        uint256 owners;
        uint256 outsiders;
        uint256 company;
        uint256 watchers;
    }

    VoteGroupsHarness internal harness;

    function setUp() public {
        harness = new VoteGroupsHarness();
    }

    // ---- Each group of the table

    function test_each_group_is_enough_and_one_seat_fewer_is_not_before_the_move() public view {
        assertExactly(groupsOfEveryMove(), false);
        assertExactly(groupsBeforeTheMove(), false);
    }

    function test_each_group_is_enough_and_one_seat_fewer_is_not_after_the_move() public view {
        assertExactly(groupsOfEveryMove(), true);
        assertExactly(groupsAfterTheMove(), true);
    }

    // ---- What is never enough

    function test_the_4_company_owners_alone_are_never_enough_for_a_4_plus_1_code() public view {
        uint16[20] memory codes = [
            uint16(0x0005),
            0x0007,
            0x0008,
            0x0009,
            0x000a,
            0x000b,
            0x000c,
            0x000e,
            0x000f,
            0x0010,
            0x0011,
            0x0012,
            0x0013,
            0x0014,
            0x0015,
            0x0016,
            0x0017,
            0x0019,
            0x001b,
            0x001c
        ];
        for (uint256 i; i < codes.length; ++i) {
            assertFalse(harness.enough(codes[i], 0x0f, 0, OUTSIDERS, false), vm.toString(codes[i]));
            assertFalse(harness.enough(codes[i], 0x0f, 0, OUTSIDERS, true), vm.toString(codes[i]));
        }
    }

    function test_a_single_seat_is_enough_only_for_an_owner_who_holds_or_extends() public view {
        uint16[27] memory codes = allCodes();
        for (uint256 i; i < codes.length; ++i) {
            bool holds = codes[i] == 0x0002 || codes[i] == 0x0003;
            for (uint256 moved; moved < 2; ++moved) {
                for (uint256 seat; seat < 7; ++seat) {
                    assertEq(
                        harness.enough(codes[i], bit(seat), 0, OUTSIDERS, moved == 1),
                        holds,
                        vm.toString(codes[i])
                    );
                }
                for (uint256 seat; seat < 5; ++seat) {
                    assertFalse(
                        harness.enough(codes[i], 0, bit(seat), OUTSIDERS, moved == 1),
                        vm.toString(codes[i])
                    );
                }
            }
        }
    }

    function test_2_company_owners_1_outsider_and_3_watchers_do_not_reject() public view {
        // Owner seats 0, 1 and 4, watcher seats 0 to 2.
        assertFalse(harness.enough(0x0008, 0x13, 0x07, OUTSIDERS, false));
        assertFalse(harness.enough(0x0009, 0x13, 0x07, OUTSIDERS, false));
    }

    // ---- The outsiders' seats come from the caller

    function test_who_is_an_outsider_is_taken_from_the_map_given() public view {
        // Owner seats 0 to 3, and 4 watchers for nothing.
        assertFalse(harness.enough(0x000b, 0x0f, 0, 0x70, false));
        assertTrue(harness.enough(0x000b, 0x0f, 0, 0x07, false));
        assertTrue(harness.enough(0x000b, 0x0f, 0, 0x15, false));
        // Owner seats 0 and 2 are two outsiders of the map 0x15, seats 1 and 3 are not.
        assertTrue(harness.enough(0x0008, 0x05, 0x07, 0x15, false));
        assertFalse(harness.enough(0x0008, 0x0a, 0x07, 0x15, false));
    }

    // ---- Every pair of maps, against a second reading of the table

    function test_every_pair_of_maps_answers_as_the_table_before_the_move() public pure {
        assertEveryPair(false);
    }

    function test_every_pair_of_maps_answers_as_the_table_after_the_move() public pure {
        assertEveryPair(true);
    }

    // ---- Rule 13

    function test_3_seats_of_owners_and_watchers_together_are_three() public view {
        assertTrue(harness.atLeastThreeSeats(0x07, 0x00));
        assertTrue(harness.atLeastThreeSeats(0x03, 0x01));
        assertTrue(harness.atLeastThreeSeats(0x01, 0x03));
        assertTrue(harness.atLeastThreeSeats(0x00, 0x07));
    }

    function test_2_seats_of_owners_and_watchers_together_are_not_three() public view {
        assertFalse(harness.atLeastThreeSeats(0x03, 0x00));
        assertFalse(harness.atLeastThreeSeats(0x01, 0x01));
        assertFalse(harness.atLeastThreeSeats(0x00, 0x03));
        assertFalse(harness.atLeastThreeSeats(0x00, 0x00));
    }

    function test_every_pair_of_maps_has_three_seats_or_not() public pure {
        for (uint256 owners; owners < 128; ++owners) {
            for (uint256 watchers; watchers < 32; ++watchers) {
                assertEq(
                    VoteGroups.atLeastThreeSeats(
                        SafeCast.toUint8(owners), SafeCast.toUint8(watchers)
                    ),
                    seatsIn(owners) + seatsIn(watchers) >= 3
                );
            }
        }
    }

    // ---- Seats that do not exist

    function test_bit_7_of_the_owners_map_is_refused() public {
        assertOwnerMapRefused(0x80, 0);
        // With enough seats beside it, so that only the bit is wrong.
        assertOwnerMapRefused(0xff, 0x1f);
    }

    function test_bit_5_of_the_watchers_map_is_refused() public {
        assertWatcherMapRefused(0, 0x20);
        assertWatcherMapRefused(0x7f, 0x3f);
    }

    function test_bit_6_of_the_watchers_map_is_refused() public {
        assertWatcherMapRefused(0, 0x40);
        assertWatcherMapRefused(0x7f, 0x5f);
    }

    function test_bit_7_of_the_watchers_map_is_refused() public {
        assertWatcherMapRefused(0, 0x80);
        assertWatcherMapRefused(0x7f, 0x9f);
    }

    // ---- Unknown codes

    function test_an_unknown_code_is_never_enough() public {
        uint16[6] memory unknown = [uint16(0x0000), 0x0018, 0x001d, 0x0102, 0x0108, 0xffff];
        for (uint256 i; i < unknown.length; ++i) {
            assertCodeRefused(unknown[i], false);
            assertCodeRefused(unknown[i], true);
        }
    }

    function testFuzz_any_other_code_is_never_enough(uint16 code, bool movedToFive) public {
        uint16[27] memory codes = allCodes();
        for (uint256 i; i < codes.length; ++i) {
            vm.assume(code != codes[i]);
        }

        assertCodeRefused(code, movedToFive);
    }

    // ---- Gas

    // Run with -vv to read the gas of one group question.
    function test_the_gas_of_one_group_question_is_shown() public view {
        console.log("gas of one question, 0x0001", harness.gasOfEnough(1, 0x0f, 0, 0x70, false));
        console.log(
            "gas of one question, 0x001c, all seats",
            harness.gasOfEnough(0x001c, 0x7f, 0x1f, 0x70, false)
        );
    }

    // ---- The table

    /// The groups that are the same before and after the move to 5 of 7.
    function groupsOfEveryMove() private pure returns (Signers[] memory) {
        return list(
            [
                Signers(0x0001, 4, 0, 0),
                Signers(0x0001, 1, 3, 0),
                Signers(0x0001, 0, 0, 3),
                Signers(0x0002, 1, 0, 0),
                Signers(0x0002, 0, 1, 0),
                Signers(0x0002, 0, 0, 3),
                Signers(0x0003, 1, 0, 0),
                Signers(0x0003, 0, 1, 0),
                Signers(0x0003, 0, 0, 3),
                Signers(0x0004, 2, 0, 0),
                Signers(0x0004, 0, 2, 0),
                Signers(0x0006, 2, 0, 0),
                Signers(0x0006, 1, 1, 0),
                Signers(0x0008, 3, 1, 0),
                Signers(0x0008, 0, 2, 3),
                Signers(0x0008, 3, 0, 3),
                Signers(0x0009, 3, 1, 0),
                Signers(0x0009, 0, 2, 3),
                Signers(0x0009, 3, 0, 3),
                Signers(0x000b, 3, 1, 0),
                Signers(0x000b, 1, 3, 0),
                Signers(0x000d, 4, 1, 0),
                Signers(0x000d, 2, 3, 0),
                Signers(0x000e, 3, 1, 0),
                Signers(0x0010, 3, 1, 0),
                Signers(0x0011, 3, 1, 0),
                Signers(0x0012, 3, 1, 0),
                Signers(0x0013, 3, 1, 0),
                Signers(0x0014, 3, 1, 0),
                Signers(0x0015, 3, 1, 0),
                Signers(0x0016, 3, 1, 0),
                Signers(0x0017, 3, 1, 0),
                Signers(0x0019, 3, 1, 0),
                Signers(0x001a, 2, 2, 0),
                Signers(0x001a, 0, 2, 3),
                Signers(0x001b, 3, 1, 0)
            ]
        );
    }

    function groupsBeforeTheMove() private pure returns (Signers[] memory) {
        return list6(
            [
                Signers(0x0005, 3, 1, 0),
                Signers(0x0007, 3, 1, 0),
                Signers(0x000a, 3, 1, 0),
                Signers(0x000c, 3, 1, 0),
                Signers(0x000f, 3, 1, 0),
                Signers(0x001c, 3, 1, 0)
            ]
        );
    }

    /// 5 owners, who always have at least one outsider among them.
    function groupsAfterTheMove() private pure returns (Signers[] memory) {
        return list6(
            [
                Signers(0x0005, 4, 1, 0),
                Signers(0x0007, 4, 1, 0),
                Signers(0x000a, 4, 1, 0),
                Signers(0x000c, 4, 1, 0),
                Signers(0x000f, 4, 1, 0),
                Signers(0x001c, 4, 1, 0)
            ]
        );
    }

    function list(Signers[36] memory rows) private pure returns (Signers[] memory all) {
        all = new Signers[](rows.length);
        for (uint256 i; i < rows.length; ++i) {
            all[i] = rows[i];
        }
    }

    function list6(Signers[6] memory rows) private pure returns (Signers[] memory all) {
        all = new Signers[](rows.length);
        for (uint256 i; i < rows.length; ++i) {
            all[i] = rows[i];
        }
    }

    /// The same table as the least that each group asks for, for the walk over all maps.
    function leastOf(uint16 code, bool movedToFive) private pure returns (Least[] memory groups) {
        Least memory fourPlusOne = Least({owners: 4, outsiders: 1, company: 0, watchers: 0});
        Least memory threeWatchers = Least({owners: 0, outsiders: 0, company: 0, watchers: 3});

        if (code == 0x0001) return two(Least(4, 0, 0, 0), threeWatchers);
        if (code == 0x0002 || code == 0x0003) return two(Least(1, 0, 0, 0), threeWatchers);
        if (code == 0x0004 || code == 0x0006) return one(Least(2, 0, 0, 0));
        if (code == 0x0008 || code == 0x0009) {
            groups = new Least[](3);
            groups[0] = fourPlusOne;
            groups[1] = Least({owners: 0, outsiders: 2, company: 0, watchers: 3});
            groups[2] = Least({owners: 0, outsiders: 0, company: 3, watchers: 3});
            return groups;
        }
        if (code == 0x000d) return one(Least(5, 0, 0, 0));
        if (code == 0x001a) {
            return two(Least(4, 2, 0, 0), Least(0, 2, 0, 3));
        }
        bool moves = code == 0x0005 || code == 0x0007 || code == 0x000a || code == 0x000c
            || code == 0x000f || code == 0x001c;
        if (moves && movedToFive) return one(Least(5, 0, 0, 0));
        return one(fourPlusOne);
    }

    function one(Least memory first) private pure returns (Least[] memory groups) {
        groups = new Least[](1);
        groups[0] = first;
    }

    function two(Least memory first, Least memory second)
        private
        pure
        returns (Least[] memory groups)
    {
        groups = new Least[](2);
        groups[0] = first;
        groups[1] = second;
    }

    function allCodes() private pure returns (uint16[27] memory) {
        return [
            uint16(0x0001),
            0x0002,
            0x0003,
            0x0004,
            0x0005,
            0x0006,
            0x0007,
            0x0008,
            0x0009,
            0x000a,
            0x000b,
            0x000c,
            0x000d,
            0x000e,
            0x000f,
            0x0010,
            0x0011,
            0x0012,
            0x0013,
            0x0014,
            0x0015,
            0x0016,
            0x0017,
            0x0019,
            0x001a,
            0x001b,
            0x001c
        ];
    }

    // ---- Helpers

    /// Each row is enough, and is not without any one of its seats.
    function assertExactly(Signers[] memory rows, bool movedToFive) private view {
        for (uint256 i; i < rows.length; ++i) {
            uint16 code = rows[i].code;
            // The company's seats from 0 on, the outsiders' from 4 on.
            uint256 owners = lowest(rows[i].company) | (lowest(rows[i].outsiders) << 4);
            uint256 watchers = lowest(rows[i].watchers);

            assertTrue(ask(code, owners, watchers, movedToFive), vm.toString(code));
            for (uint256 seat; seat < 7; ++seat) {
                if (owners & (1 << seat) == 0) continue;
                assertFalse(
                    ask(code, owners ^ (1 << seat), watchers, movedToFive), vm.toString(code)
                );
            }
            for (uint256 seat; seat < 5; ++seat) {
                if (watchers & (1 << seat) == 0) continue;
                assertFalse(
                    ask(code, owners, watchers ^ (1 << seat), movedToFive), vm.toString(code)
                );
            }
        }
    }

    function ask(uint16 code, uint256 owners, uint256 watchers, bool movedToFive)
        private
        view
        returns (bool)
    {
        return harness.enough(
            code, SafeCast.toUint8(owners), SafeCast.toUint8(watchers), OUTSIDERS, movedToFive
        );
    }

    function assertEveryPair(bool movedToFive) private pure {
        uint16[27] memory codes = allCodes();
        for (uint256 i; i < codes.length; ++i) {
            Least[] memory groups = leastOf(codes[i], movedToFive);
            for (uint256 owners; owners < 128; ++owners) {
                uint256 company = seatsIn(owners & 0x0f);
                uint256 outsiders = seatsIn(owners & 0x70);
                for (uint256 watchers; watchers < 32; ++watchers) {
                    bool expected = meetsOne(
                        groups, company + outsiders, outsiders, company, seatsIn(watchers)
                    );
                    bool answered = VoteGroups.enough(
                        codes[i],
                        SafeCast.toUint8(owners),
                        SafeCast.toUint8(watchers),
                        OUTSIDERS,
                        movedToFive
                    );
                    if (answered != expected) {
                        assertEq(
                            answered,
                            expected,
                            string.concat(
                                vm.toString(codes[i]),
                                " owners ",
                                vm.toString(owners),
                                " watchers ",
                                vm.toString(watchers)
                            )
                        );
                    }
                }
            }
        }
    }

    function meetsOne(
        Least[] memory groups,
        uint256 owners,
        uint256 outsiders,
        uint256 company,
        uint256 watchers
    ) private pure returns (bool) {
        for (uint256 i; i < groups.length; ++i) {
            Least memory least = groups[i];
            if (
                owners >= least.owners && outsiders >= least.outsiders && company >= least.company
                    && watchers >= least.watchers
            ) return true;
        }
        return false;
    }

    /// Counted seat by seat.
    function seatsIn(uint256 map) private pure returns (uint256 seats) {
        for (uint256 seat; seat < 8; ++seat) {
            if (map & (1 << seat) != 0) ++seats;
        }
    }

    /// The map of the seats 0 to `count` - 1.
    function lowest(uint256 count) private pure returns (uint256) {
        return (1 << count) - 1;
    }

    function bit(uint256 seat) private pure returns (uint8) {
        return SafeCast.toUint8(1 << seat);
    }

    function assertOwnerMapRefused(uint8 owners, uint8 watchers) private {
        bytes memory error = abi.encodeWithSelector(VoteGroups.NoSuchOwnerSeat.selector, owners);
        vm.expectRevert(error);
        harness.enough(0x0002, owners, watchers, OUTSIDERS, false);
        vm.expectRevert(error);
        harness.atLeastThreeSeats(owners, watchers);
    }

    function assertWatcherMapRefused(uint8 owners, uint8 watchers) private {
        bytes memory error = abi.encodeWithSelector(VoteGroups.NoSuchWatcherSeat.selector, watchers);
        vm.expectRevert(error);
        harness.enough(0x0002, owners, watchers, OUTSIDERS, false);
        vm.expectRevert(error);
        harness.atLeastThreeSeats(owners, watchers);
    }

    function assertCodeRefused(uint16 code, bool movedToFive) private {
        vm.expectRevert(abi.encodeWithSelector(ActionMessage.UnknownCode.selector, code));
        harness.enough(code, 0x7f, 0x1f, OUTSIDERS, movedToFive);
    }
}
