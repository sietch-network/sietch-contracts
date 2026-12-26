// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ActionMessage} from "./ActionMessage.sol";

/// @title  VoteGroups
/// @notice Says whether the seats of a vote are enough for the code of its action (SIE-264
///         "Who can do what", rules 10 and 13). There are 7 owners, seats 0 to 6, and 5
///         watchers, seats 0 to 4. In a map the lowest bit is seat 0. 4+1 is 4 owners with
///         at least one outsider among them. "Enough" means at least: more seats, or seats
///         of a group that the code does not name, take nothing away.
/// @dev    Not checked here, and owned by the caller:
///         - that each seat of a map has signed (SIE-582),
///         - that the outsiders' map has exactly 3 seats. It is fixed at deployment,
///         - whether the move to 5 of 7 has happened,
///         - which codes the contract takes,
///         - the limits on one signer, such as that the owner who extends a hold is a second
///           one, and one hold or extension in 30 days,
///         - the validators' part of `0x000A`, `0x000F` and `0x001B`.
library VoteGroups {
    /// The owners' map has a bit for a seat that does not exist.
    error NoSuchOwnerSeat(uint8 ownerSeats);
    /// The watchers' map has a bit for a seat that does not exist.
    error NoSuchWatcherSeat(uint8 watcherSeats);

    uint8 internal constant ALL_OWNER_SEATS = 0x7f;
    uint8 internal constant ALL_WATCHER_SEATS = 0x1f;

    /// @param outsiderSeats The owner seats that are held by outsiders.
    /// @param movedToFive Whether the move to 5 of 7 has happened.
    /// @return Whether the seats are enough. An unknown code reverts.
    function enough(
        uint16 code,
        uint8 ownerSeats,
        uint8 watcherSeats,
        uint8 outsiderSeats,
        bool movedToFive
    ) internal pure returns (bool) {
        checkSeats(ownerSeats, watcherSeats);
        uint256 owners = count(ownerSeats);
        uint256 outsiders = count(ownerSeats & outsiderSeats);
        uint256 watchers = count(watcherSeats);
        bool fourPlusOne = owners >= 4 && outsiders >= 1;

        // Pause payouts.
        if (code == 0x0001) return owners >= 4 || watchers >= 3;
        // Start and extend a hold.
        if (code == 0x0002 || code == 0x0003) return owners >= 1 || watchers >= 3;
        // Close deposits, close Quick.
        if (code == 0x0004 || code == 0x0006) return owners >= 2;
        // Reject a root, reject Quick alone.
        if (code == 0x0008 || code == 0x0009) {
            uint256 company = owners - outsiders;
            return fourPlusOne || (watchers >= 3 && (outsiders >= 2 || company >= 3));
        }
        // Move to 5 of 7.
        if (code == 0x000d) return owners >= 5;
        // Remove a false entry from the sanctions list: 2 outsiders, and 2 more owners or
        // 3 watchers.
        if (code == 0x001a) return outsiders >= 2 && (owners >= 4 || watchers >= 3);
        // The codes that need 5 owners after the move. Any 5 have an outsider among them.
        if (
            code == 0x0005 || code == 0x0007 || code == 0x000a || code == 0x000c || code == 0x000f
                || code == 0x001c
        ) return movedToFive ? owners >= 5 : fourPlusOne;
        // 4+1, also after the move.
        if (
            code == 0x000b || code == 0x000e || code == 0x0010 || code == 0x0011 || code == 0x0012
                || code == 0x0013 || code == 0x0014 || code == 0x0015 || code == 0x0016
                || code == 0x0017 || code == 0x0019 || code == 0x001b
        ) return fourPlusOne;
        revert ActionMessage.UnknownCode(code);
    }

    /// @return Whether at least 3 different seats voted, owners and watchers counted
    ///         together (rule 13).
    function atLeastThreeSeats(uint8 ownerSeats, uint8 watcherSeats) internal pure returns (bool) {
        checkSeats(ownerSeats, watcherSeats);
        return count(ownerSeats) + count(watcherSeats) >= 3;
    }

    function checkSeats(uint8 ownerSeats, uint8 watcherSeats) private pure {
        if (ownerSeats > ALL_OWNER_SEATS) revert NoSuchOwnerSeat(ownerSeats);
        if (watcherSeats > ALL_WATCHER_SEATS) revert NoSuchWatcherSeat(watcherSeats);
    }

    function count(uint8 map) private pure returns (uint256 seats) {
        for (; map != 0; map >>= 1) {
            seats += map & 1;
        }
    }
}
