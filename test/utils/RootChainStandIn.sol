// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {RootFinish} from "../../src/lib/RootFinish.sol";

/// Stands in for the waiting and finishing of the root contract. It keeps the values of
/// ADR-116, "What the contract stores", and follows its step 10 call by call with the
/// library. It is not the root contract: it has no message, no signature, no seat, no event,
/// no limit on who may call or on how long a hold is, and no limit of 16 waiting roots.
///
/// A root is named by its height. Root 0 is finished at the deployment. The parent of a
/// root is the root one lower, so the parent itself is not stored. A void root is taken off
/// the top, and its replacement gets its height.
contract RootChainStandIn {
    struct Root {
        uint64 landedAt;
        /// The end of its wait without holds.
        uint64 waitEnd;
        /// 0 until the root is recorded.
        uint64 finishedAt;
        uint64 heldAtLanding;
        /// As a parent: the held seconds that its void children have used. The four times
        /// fill a slot, so this and what follows are in a second one.
        uint64 used;
        /// The confirmations that counted, 3 at most. Each call is another seat.
        uint8 confirmations;
        bool votesCounted;
    }

    RootFinish.Holds internal holds;
    mapping(uint256 height => Root) internal roots;
    /// The height of the newest recorded root.
    uint256 public finished;
    /// The height of the newest root that is not void.
    uint256 public tip;

    constructor() {
        roots[0].finishedAt = uint64(block.timestamp);
    }

    /// The first row of step 10: from the oldest waiting root upwards, stores the
    /// finishing time while it has come.
    function record() public {
        RootFinish.Holds memory current = holds;
        uint256 height = finished;
        uint64 parentFinish = roots[height].finishedAt;
        while (height < tip) {
            uint64 finish = finishingTime(current, height + 1, parentFinish);
            if (finish > block.timestamp) break;
            ++height;
            roots[height].finishedAt = finish;
            parentFinish = finish;
        }
        finished = height;
    }

    function land() external {
        record();
        uint64 time = uint64(block.timestamp);
        Root storage root = roots[++tip];
        root.landedAt = time;
        root.waitEnd = RootFinish.waitEndWithoutHolds(time, false, false);
        root.finishedAt = 0;
        root.heldAtLanding = RootFinish.held(holds, time);
        root.used = 0;
        root.confirmations = 0;
        root.votesCounted = false;
    }

    /// One confirmation of a seat that has not confirmed this root.
    function confirm(uint256 height) external {
        record();
        Root storage root = roots[height];
        if (!waits(height) || root.confirmations == 3) return;
        if (!RootFinish.confirmationCounts(root.landedAt, uint64(block.timestamp))) return;
        if (++root.confirmations == 3) {
            root.waitEnd = RootFinish.waitEndWithoutHolds(root.landedAt, true, root.votesCounted);
        }
    }

    /// The three votes.
    /// @return counted False if they come too late or have counted before.
    function votes(uint256 height) external returns (bool counted) {
        record();
        Root storage root = roots[height];
        if (!waits(height) || root.votesCounted) return false;
        root.votesCounted = true;
        root.waitEnd = RootFinish.waitEndWithoutHolds(root.landedAt, root.confirmations == 3, true);
        return true;
    }

    /// A hold or an extension with the end `end`.
    function hold(uint64 end) external {
        record();
        holds = RootFinish.afterHold(holds, uint64(block.timestamp), end);
    }

    /// A rejection or a void by path that names the root.
    /// @return voided False if the root is finished or does not stand.
    function voidRoot(uint256 height) external returns (bool voided) {
        record();
        if (!waits(height)) return false;
        book(height);
        return true;
    }

    /// The backup switch: the roots that still wait are void.
    function voidWaiting() external {
        record();
        if (finished < tip) book(finished + 1);
    }

    /// The finishing times as things stand of the roots 0 to `tip`: the stored one of a
    /// recorded root, and step 9 for a waiting one.
    function finishingTimes() external view returns (uint64[] memory times) {
        RootFinish.Holds memory current = holds;
        times = new uint64[](tip + 1);
        for (uint256 height = 0; height <= tip; ++height) {
            times[height] = height <= finished
                ? roots[height].finishedAt
                : finishingTime(current, height, times[height - 1]);
        }
    }

    /// The stored finishing time.
    function finishedAt(uint256 height) external view returns (uint64) {
        return roots[height].finishedAt;
    }

    function used(uint256 height) external view returns (uint64) {
        return roots[height].used;
    }

    function waits(uint256 height) internal view returns (bool) {
        return finished < height && height <= tip;
    }

    function finishingTime(RootFinish.Holds memory current, uint256 height, uint64 parentFinish)
        internal
        view
        returns (uint64)
    {
        Root storage root = roots[height];
        return RootFinish.finishingTime(
            current,
            root.landedAt,
            root.waitEnd,
            root.heldAtLanding,
            roots[height - 1].used,
            parentFinish
        );
    }

    /// The last row of step 10, for the root that is named or the oldest waiting one.
    function book(uint256 height) internal {
        Root storage parent = roots[height - 1];
        parent.used = RootFinish.usedAfterVoid(
            holds, parent.used, roots[height].heldAtLanding, uint64(block.timestamp)
        );
        tip = height - 1;
    }
}
