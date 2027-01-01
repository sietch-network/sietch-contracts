// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SlhDsaVerifier} from "../SlhDsaVerifier.sol";
import {SignedBytes} from "./SignedBytes.sol";
import {SlhDsaSha2128s} from "./SlhDsaSha2128s.sol";

/// @title  VoteSignatures
/// @notice Checks that every owner and watcher seat named in the two seat maps signed a
///         message with its SLH-DSA-SHA2-128s key.
/// @dev    It stores nothing and returns nothing: a call that comes back was accepted.
///
///         Not checked here:
///         - that the keys are the current ones of the seats: the caller, which stores them,
///         - that no key stands in two seats: whoever stores or changes a key refuses that,
///         - that the verifier is the pinned SLH-DSA verifier: the caller,
///         - that the label is that of the message and the hash that of the full message:
///           the caller, which reads the message,
///         - that the seats are enough for the action: the caller, with what SIE-581 builds.
library VoteSignatures {
    /// Bit 7 of the owners' map is set. Owners have the seats 0 to 6.
    error OwnerSeatAboveSix(bytes1 owners);
    /// One of the bits 5 to 7 of the watchers' map is set. Watchers have the seats 0 to 4.
    error WatcherSeatAboveFour(bytes1 watchers);
    /// Neither map names a seat.
    error NoSeat();
    /// The signature block is not 7,856 bytes for each seat of the two maps.
    error WrongSignaturesLength(uint256 length, uint256 expected);
    /// The owner's seat has no key.
    error EmptyOwnerSeat(uint256 seat);
    /// The watcher's seat has no key.
    error EmptyWatcherSeat(uint256 seat);
    /// The verifier answered no to the signature of this owner's seat.
    error OwnerSignatureRefused(uint256 seat);
    /// The verifier answered no to the signature of this watcher's seat.
    error WatcherSignatureRefused(uint256 seat);

    uint256 internal constant OWNER_SEATS = 7;
    uint256 internal constant WATCHER_SEATS = 5;

    /// @notice Reverts unless every seat of the two maps has a valid signature over the 40
    ///         signed bytes of `label` and `messageHash`.
    /// @dev    The maps, the length of the block and the keys are checked before the
    ///         verifier is asked for the first time. A revert of the verifier reverts the
    ///         call as well.
    /// @param  ownerKeys The SLH-DSA key of each owner's seat. 32 zero bytes are an empty
    ///         seat, which can never sign.
    /// @param  watcherKeys The same for each watcher's seat.
    /// @param  messageHash Keccak-256 of the full message. The caller hashes the message.
    /// @param  owners The owners' seats that signed: the lowest bit is seat 0.
    /// @param  watchers The watchers' seats that signed: the lowest bit is seat 0.
    /// @param  signatures One signature of 7,856 bytes for each seat of the two maps, with
    ///         nothing between them: the owners first, then the watchers, each lowest seat
    ///         first.
    function check(
        SlhDsaVerifier verifier,
        bytes32[OWNER_SEATS] memory ownerKeys,
        bytes32[WATCHER_SEATS] memory watcherKeys,
        bytes2 label,
        bytes32 messageHash,
        bytes1 owners,
        bytes1 watchers,
        bytes calldata signatures
    ) internal view {
        if (uint8(owners) >> OWNER_SEATS != 0) revert OwnerSeatAboveSix(owners);
        if (uint8(watchers) >> WATCHER_SEATS != 0) revert WatcherSeatAboveFour(watchers);
        if ((owners | watchers) == 0) revert NoSeat();
        {
            uint256 expected = (countOf(uint8(owners)) + countOf(uint8(watchers)))
                * SlhDsaSha2128s.SIGNATURE_LENGTH;
            if (signatures.length != expected) {
                revert WrongSignaturesLength(signatures.length, expected);
            }
        }
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            if ((uint8(owners) >> seat) & 1 == 1 && ownerKeys[seat] == bytes32(0)) {
                revert EmptyOwnerSeat(seat);
            }
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            if ((uint8(watchers) >> seat) & 1 == 1 && watcherKeys[seat] == bytes32(0)) {
                revert EmptyWatcherSeat(seat);
            }
        }

        bytes memory signed = SignedBytes.encode(label, messageHash);
        uint256 start = 0;
        for (uint256 seat = 0; seat < OWNER_SEATS; ++seat) {
            if ((uint8(owners) >> seat) & 1 == 0) continue;
            uint256 end = start + SlhDsaSha2128s.SIGNATURE_LENGTH;
            if (!verifier.verify(bytes.concat(ownerKeys[seat]), signed, signatures[start:end])) {
                revert OwnerSignatureRefused(seat);
            }
            start = end;
        }
        for (uint256 seat = 0; seat < WATCHER_SEATS; ++seat) {
            if ((uint8(watchers) >> seat) & 1 == 0) continue;
            uint256 end = start + SlhDsaSha2128s.SIGNATURE_LENGTH;
            if (!verifier.verify(bytes.concat(watcherKeys[seat]), signed, signatures[start:end])) {
                revert WatcherSignatureRefused(seat);
            }
            start = end;
        }
    }

    function countOf(uint8 seats) private pure returns (uint256 count) {
        for (; seats != 0; seats &= seats - 1) {
            ++count;
        }
    }
}
