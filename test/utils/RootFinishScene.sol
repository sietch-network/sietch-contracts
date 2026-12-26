// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {RootChainStandIn} from "./RootChainStandIn.sol";

/// A chain of roots on the stand-in, and beside it a second model of ADR-116 that is
/// written from points 1 to 8 of "The rule" alone. The model keeps what happened: every
/// hold with its block time and its end, and every root with its landing, its parent, its
/// confirmations, its votes and its void. It keeps no sum and no result, and works every
/// finishing time out anew from the landing on, walking the whole list of holds. It uses
/// neither the library nor steps 9 and 10 nor a value that they store.
///
/// Every call below goes to the stand-in and to the model, and the two are compared after
/// it for every root that stands.
abstract contract RootFinishScene is Test {
    struct HoldByRule {
        /// The time of the block that carried the hold or the extension.
        uint64 from;
        uint64 end;
    }

    struct RootByRule {
        uint64 landedAt;
        uint64 voidedAt;
        /// The place of its parent in `landed`.
        uint32 parent;
        /// The confirmations in blocks with a time of at most 48 hours after its landing.
        uint8 confirmations;
        bool votes;
        bool isVoid;
    }

    /// Hour 0 of the examples of ADR-116.
    uint256 internal constant START = 1_800_000_000;

    RootChainStandIn internal chain;
    /// The time of the block, as `at` has set it. The tests never read it from the block.
    uint256 internal time;

    uint256 internal deployedAt;
    HoldByRule[] internal holdsByRule;
    /// Every root that landed, root 0 first.
    RootByRule[] internal landed;
    /// By height, the place in `landed` of the root that stands there.
    uint256[] internal standing;

    function setUp() public virtual {
        deploy();
    }

    /// A new stand-in and an empty model. Root 0 is finished at the deployment, in second 1.
    function deploy() internal {
        at(1);
        chain = new RootChainStandIn();
        deployedAt = time;
        delete holdsByRule;
        delete landed;
        delete standing;
        landed.push();
        standing.push(0);
    }

    function at(uint256 blockTime) internal {
        time = blockTime;
        vm.warp(blockTime);
    }

    // ---- The calls

    function land() internal returns (uint256 height) {
        chain.land();

        uint256 parent = standing[standing.length - 1];
        height = standing.length;
        standing.push(landed.length);
        landed.push();
        landed[standing[height]].landedAt = uint64(time);
        landed[standing[height]].parent = uint32(parent);
        compare();
    }

    function confirm(uint256 height) internal {
        chain.confirm(height);

        // Point 2.
        RootByRule storage root = landed[standing[height]];
        if (time <= uint256(root.landedAt) + 172_800 && root.confirmations < 3) {
            ++root.confirmations;
        }
        compare();
    }

    /// The three votes. They count once, in a block before the root's finishing time.
    function votes(uint256 height) internal returns (bool counted) {
        (, uint256[] memory times) = byRule();
        RootByRule storage root = landed[standing[height]];
        bool count = time < times[height] && !root.votes;

        counted = chain.votes(height);

        assertEq(counted, count, "whether the votes count");
        if (count) root.votes = true;
        compare();
    }

    function hold(uint256 end) internal {
        chain.hold(uint64(end));

        // Point 1.
        holdsByRule.push(HoldByRule({from: uint64(time), end: uint64(end)}));
        compare();
    }

    /// A rejection or a void that names the root. It comes too late in a block with the
    /// root's finishing time.
    function voidRoot(uint256 height) internal returns (bool voided) {
        (, uint256[] memory times) = byRule();
        bool works = time < times[height];

        voided = chain.voidRoot(height);

        assertEq(voided, works, "whether the root is void");
        if (works) voidByRule(height);
        compare();
    }

    /// The backup switch. Void from the lowest root that is not finished at this time.
    function voidWaiting() internal {
        (, uint256[] memory times) = byRule();
        uint256 height = 1;
        while (height < standing.length && times[height] <= time) ++height;

        chain.voidWaiting();

        if (height < standing.length) voidByRule(height);
        compare();
    }

    function record() internal {
        chain.record();
        compare();
    }

    // ---- For the tests

    /// The time of an hour of the examples.
    function hour(uint256 count) internal pure returns (uint256) {
        return START + count * 3600;
    }

    function confirmThrice(uint256 height) internal {
        confirm(height);
        confirm(height);
        confirm(height);
    }

    /// The finishing time of the root as things stand.
    function finishes(uint256 height) internal view returns (uint256) {
        return chain.finishingTimes()[height];
    }

    /// After a call in a block with the time `time`: by the rule a root that stands is recorded if
    /// and only if its finishing time has come, with that time, and a root that waits has
    /// the same finishing time as things stand. No root finishes before its parent or
    /// later than 6 days after its landing.
    function compare() internal view {
        (, uint256[] memory rule) = byRule();
        uint64[] memory steps = chain.finishingTimes();
        uint256 recorded = chain.finished();

        assertEq(steps.length, rule.length, "roots that stand");
        assertEq(steps[0], deployedAt, "root 0");
        for (uint256 height = 1; height < rule.length; ++height) {
            assertEq(steps[height], rule[height], "finishing time");
            assertEq(height <= recorded, rule[height] <= time, "recorded");
            assertGe(steps[height], steps[height - 1], "finishes before its parent");
            uint256 landedAt = landed[standing[height]].landedAt;
            assertLe(
                steps[height], landedAt + 518_400, "finishes later than 6 days after its landing"
            );
        }
    }

    // ---- The rule, points 1 to 8

    /// Points 5 and 6 for every root that stands, by height.
    function byRule() internal view returns (uint256[] memory ownEnds, uint256[] memory times) {
        ownEnds = new uint256[](standing.length);
        times = new uint256[](standing.length);
        // Root 0 has the time of the deployment.
        times[0] = deployedAt;
        // Read once, for every walk below.
        HoldByRule[] memory holds = holdsByRule;
        for (uint256 height = 1; height < standing.length; ++height) {
            ownEnds[height] = ownEndByRule(holds, standing[height]);
            // Point 6: the later of its own end and its parent's finishing time.
            times[height] =
                ownEnds[height] > times[height - 1] ? ownEnds[height] : times[height - 1];
        }
    }

    /// Point 1: how many of the seconds `from` to `to` - 1 are held. A second that two
    /// holds cover is held once: the holds are in the order of their blocks, so what a
    /// hold adds begins where the ones before it have reached.
    function heldByRule(HoldByRule[] memory holds, uint256 from, uint256 to)
        internal
        pure
        returns (uint256 seconds_)
    {
        uint256 reached = from;
        for (uint256 place = 0; place < holds.length; ++place) {
            (uint256 begin, uint256 end) = (holds[place].from, holds[place].end);
            if (begin < reached) begin = reached;
            if (end > to) end = to;
            if (end > begin) {
                seconds_ += end - begin;
                reached = end;
            }
        }
    }

    /// Point 2.
    function ownWaitByRule(uint256 place) internal view returns (uint256 wait) {
        wait = landed[place].confirmations >= 3 ? 259_200 : 518_400;
        if (landed[place].votes) wait += 86_400;
    }

    /// Point 3: 72 hours minus the held seconds that the void children of the same parent
    /// have used, each from its landing to the second before its void. A root that became
    /// void with a root below it has a void parent, which no standing root has.
    function roomByRule(HoldByRule[] memory holds, uint256 place) internal view returns (uint256) {
        uint256 used = 0;
        for (uint256 other = 1; other < landed.length; ++other) {
            RootByRule storage child = landed[other];
            if (child.isVoid && child.parent == landed[place].parent) {
                used += heldByRule(holds, child.landedAt, child.voidedAt);
            }
        }
        return used < 259_200 ? 259_200 - used : 0;
    }

    /// Points 4 and 5: the first second in which the counted time has reached the own
    /// wait, and 6 days after the landing if that is earlier. The counted time never
    /// falls from one second to the next, so the first such second is found by halving. It
    /// is at most the time since the landing, so no second before landing + wait is tried.
    function ownEndByRule(HoldByRule[] memory holds, uint256 place)
        internal
        view
        returns (uint256)
    {
        uint256 landedAt = landed[place].landedAt;
        uint256 wait = ownWaitByRule(place);
        uint256 room = roomByRule(holds, place);

        uint256 high = landedAt + 518_400;
        uint256 low = wait < 518_400 ? landedAt + wait : high;
        while (low < high) {
            uint256 tried = (low + high) / 2;
            uint256 leftOut = heldByRule(holds, landedAt, tried);
            if (leftOut > room) leftOut = room;
            if (tried - landedAt - leftOut >= wait) high = tried;
            else low = tried + 1;
        }
        return low;
    }

    function voidByRule(uint256 height) private {
        while (standing.length > height) {
            RootByRule storage root = landed[standing[standing.length - 1]];
            root.isVoid = true;
            root.voidedAt = uint64(time);
            standing.pop();
        }
    }
}
