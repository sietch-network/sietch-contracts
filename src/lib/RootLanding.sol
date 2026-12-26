// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {RootMessage} from "./RootMessage.sol";

/// @title  RootLanding
/// @notice Decides whether a root message may land on its parent (SIE-579: SIE-256 rules
///         2, 4 and 13, and the block time of rule 3). All times are times of Ethereum
///         blocks in seconds. Every stored value and the time of the landing block come
///         in as arguments. Nothing is stored here.
/// @dev    Not checked here, and owned by the caller:
///         - the length, the label and the interface version of the message, which
///           `RootMessage.read` refuses.
///         - the seat map and the signatures (SIE-549).
///         - that the hash of the named Ethereum block is the one Ethereum keeps (SIE-256
///           rule 3). In a repeat the hash is compared here with the parent's.
///         - requests (SIE-256 rule 5). Only a repeat has its two counts compared here,
///           with the parent's.
///         - the blob chain (SIE-256 rule 6). Only that a repeat has none is checked here.
///         - that the roots whose finishing time has come were recorded first (SIE-256
///           rule 9), so that `finishedHeight` is that of F in the landing block.
///         - the stored values themselves: that they are those of the newest landed root
///           that is not void, of the contract and of the two deposits, as the structs
///           say, and that the next set given is the one of SIE-265.
///         What the watchers or a path check in a message (ADR-101 section 3) is not
///         checked here either.
library RootLanding {
    /// The message names another chain than this one.
    error WrongChainId(uint256 chainId, uint256 expected);
    /// The message names another root contract than this one.
    error WrongRootContract(address rootContract, address expected);
    /// The message names another generation than this one.
    error WrongGeneration(uint16 generation, uint16 expected);
    /// The parent of the message is not the newest landed root that is not void.
    error WrongParent(bytes32 parentRootHash, bytes32 expected);
    /// The height is not the parent's + 1.
    error WrongHeight(uint64 rootHeight, uint64 parentHeight);
    /// The height is more than 16 above that of the newest finished root.
    error TooManyWaitingRoots(uint64 rootHeight, uint64 finishedHeight);
    /// The message has another restart number than the current one.
    error WrongRestartNumber(uint64 restartNumber, uint64 expected);
    /// The signing set of the message is not the active set.
    error WrongSigningSet(bytes32 signingSetHash, bytes32 expected);
    /// The last Sietch block number is below the parent's.
    error SietchBlockBelowParent(uint64 lastSietchBlockNumber, uint64 parentNumber);

    /// A normal root on a parent with a rejection, a void or the backup switch.
    error NormalAfterRejection(uint64 rejectedAt);
    /// A replacement on a parent without a rejection, a void or the backup switch.
    error ReplacementWithoutRejection();
    /// A replacement 24 hours or more after the rejection.
    error ReplacementTooLate(uint64 time, uint64 rejectedAt);
    /// A repeat on a parent without a rejection, a void or the backup switch.
    error RepeatWithoutRejection();
    /// A repeat less than 24 hours after the rejection.
    error RepeatTooEarly(uint64 time, uint64 rejectedAt);
    /// A repeat while an earlier one still waits for a root that is no repeat to finish.
    error RepeatWhileRepeatWaits();
    /// A normal root, a replacement or a repeat on or after day 36 of a closing.
    error NotLastFromDay36(uint16 kind, uint64 time, uint64 closingStart);
    /// A last root while no closing runs.
    error LastWithoutClosing();
    /// A last root before day 36 of the closing.
    error LastBeforeDay36(uint64 time, uint64 closingStart);
    /// A last root after day 38 of the closing, and not less than 24 hours after a
    /// rejection.
    error LastAfterDay38(uint64 time, uint64 closingStart, uint64 rejectedAt);

    /// The stated time of the named Ethereum block is after the landing.
    error BlockTimeAfterLanding(uint64 ethereumBlockTime, uint64 time);
    /// The stated time of the named Ethereum block is more than 6 hours before the landing.
    error BlockTimeTooOld(uint64 ethereumBlockTime, uint64 time);
    /// The highest deposit covered is below the parent's.
    error DepositsBelowParent(uint64 highestDepositCovered, uint64 parentCovered);
    /// The highest deposit covered is above the last number given out.
    error DepositNeverGivenOut(uint64 highestDepositCovered, uint64 lastGivenOut);
    /// The highest deposit covered was made in an Ethereum block after the named one.
    error DepositAfterNamedBlock(uint64 coveredBlock, uint64 ethereumBlockNumber);
    /// The deposit after the highest one covered was more than 24 hours old at the stated
    /// time of the named block.
    error OldDepositLeftOut(uint64 nextTime, uint64 ethereumBlockTime);
    /// The next-set field is not the one that a root with this named block has to name.
    error WrongNextSet(bytes32 nextSetHash, bytes32 expected);

    /// A repeat names another Ethereum block number than its parent.
    error RepeatBlockNumberDiffers(uint64 ethereumBlockNumber, uint64 parentNumber);
    /// A repeat names another Ethereum block hash than its parent.
    error RepeatBlockHashDiffers(bytes32 ethereumBlockHash, bytes32 parentHash);
    /// A repeat has another highest deposit covered than its parent.
    error RepeatDepositsDiffer(uint64 highestDepositCovered, uint64 parentCovered);
    /// A repeat has another last normal request answered than its parent.
    error RepeatNormalRequestDiffers(uint64 lastNormalRequestAnswered, uint64 parentAnswered);
    /// A repeat has another last reopened place answered than its parent.
    error RepeatReopenedPlaceDiffers(uint64 lastReopenedPlaceAnswered, uint64 parentAnswered);
    /// A repeat has another next-set field than its parent.
    error RepeatNextSetDiffers(bytes32 nextSetHash, bytes32 parentNextSetHash);
    /// A repeat has a withdrawal lines root.
    error RepeatLinesRootNotZero(bytes32 withdrawalLinesRoot);
    /// A repeat has a number of lines.
    error RepeatNumberOfLinesNotZero(uint64 numberOfLines);
    /// A repeat has a request answers root.
    error RepeatAnswersRootNotZero(bytes32 requestAnswersRoot);
    /// A repeat has a data hash.
    error RepeatDataHashNotZero(bytes32 dataHash);
    /// A repeat has a blob chain.
    error RepeatBlobChainNotZero(bytes32 blobChain);
    /// A repeat has a data length.
    error RepeatDataLengthNotZero(uint64 dataLength);

    /// The stored values of the parent: the newest landed root that is not void. Only in
    /// `rejectedAt` does 0 say that something is missing. In every other field 0 is
    /// compared as the value it is.
    struct Parent {
        /// Its root hash. 32 zero bytes are the hash of root 0 (SIE-256 rule 16).
        bytes32 rootHash;
        /// Its height. 0 is that of root 0.
        uint64 height;
        /// The time of the newest rejection or void of a child of this root, or of the
        /// backup switch if that came later. 0: there was none.
        uint64 rejectedAt;
        /// The last Sietch block number of its message. 0 is that of root 0.
        uint64 lastSietchBlockNumber;
        /// The number of the Ethereum block that its message names. For root 0 the block
        /// before the deployment.
        uint64 ethereumBlockNumber;
        /// The hash of that block.
        bytes32 ethereumBlockHash;
        /// The highest deposit number that it covers. 0: it covers no deposit, as root 0.
        uint64 highestDepositCovered;
        /// The last normal request that it answered. 0: it answered none, as root 0.
        uint64 lastNormalRequestAnswered;
        /// The last place in the reopened queue that it answered. 0: none, as root 0.
        uint64 lastReopenedPlaceAnswered;
        /// The next-set field of its message. 32 zero bytes: it names no next set.
        bytes32 nextSetHash;
    }

    /// The values of the contract in the landing block. Only in `closingStart` does 0 say
    /// that something is missing. In every other field 0 is compared as the value it is.
    struct Current {
        /// The chain ID of this chain.
        uint256 chainId;
        /// The address of the root contract.
        address rootContract;
        /// The generation given at deployment.
        uint16 generation;
        /// The current restart number. It starts at 1 (SIE-256 rule 11).
        uint64 restartNumber;
        /// The hash of the active validator set.
        bytes32 activeSetHash;
        /// The height of F, the newest finished root, after the roots whose finishing
        /// time has come were recorded. 0: F is root 0.
        uint64 finishedHeight;
        /// The time of the block in which the closing started. 0: no closing runs.
        uint64 closingStart;
        /// Whether an earlier repeat still waits for a root that is not a repeat to
        /// finish.
        bool repeatWaits;
        /// What a root that is no repeat has to name as its next set, for the stated time
        /// of the block that the message names (SIE-265 rules 2 and 3). 32 zero bytes:
        /// it has to name none.
        bytes32 nextSetHash;
    }

    /// The values on deposits. Which two deposits they belong to follows from the highest
    /// deposit covered of the message, so the caller reads them after the message. Whether
    /// one of the two exists follows from the numbers and is never the caller's to say: in
    /// `coveredBlock` and `nextTime` 0 is a block number and a time like any other.
    struct Deposits {
        /// The last deposit number given out. 0: there is no deposit yet.
        uint64 lastGivenOut;
        /// The number of the Ethereum block in which the highest deposit covered of the
        /// message was made. Not read if the message covers 0, which has no block.
        uint64 coveredBlock;
        /// The time of the block in which the deposit after it was made. Not read if the
        /// message covers the last number given out or more, as there is no next deposit
        /// then.
        uint64 nextTime;
    }

    uint16 internal constant KIND_REPLACEMENT = 2;
    uint16 internal constant KIND_REPEAT = 3;

    // The limits are 256 bits wide, so that no sum with a height or a time of 64 bits wraps.

    /// At most this many roots wait at a time (SIE-256 rule 2).
    uint256 internal constant MAX_WAITING_ROOTS = 16;
    /// 24 hours: a replacement lands less than this long after the rejection, a repeat
    /// from then on.
    uint256 internal constant REPLACEMENT_TIME = 86_400;
    /// Day 36 of a closing, in seconds after its start: from then on only the last root
    /// lands.
    uint256 internal constant DAY_36 = 3_110_400;
    /// Day 38 of a closing: the last root lands up to and including this second.
    uint256 internal constant DAY_38 = 3_283_200;
    /// 6 hours: the stated time of the named block is at most this long before the landing.
    uint256 internal constant MAX_BLOCK_AGE = 21_600;
    /// 24 hours: a root covers every deposit that was older than this at the stated time
    /// of the named block.
    uint256 internal constant DEPOSIT_AGE = 86_400;

    /// @notice Refuses a root message that may not land on its parent in a block with the
    ///         time `time`. Every check that belongs to the kind of the message is made:
    ///         those for every kind, the table "Which kind may land", and then those of a
    ///         repeat or those of the three other kinds.
    /// @dev    `RootMessage.read` lets no kind through that is none of the four. One that
    ///         comes in all the same is refused here before anything else.
    /// @param message The fields of the message, as `RootMessage.read` gives them.
    /// @param parent The stored values of the newest landed root that is not void.
    /// @param current The values of the contract in the landing block.
    /// @param deposits The values on the two deposits that the message points at.
    /// @param time The time of the landing block.
    function check(
        RootMessage.Fields memory message,
        Parent memory parent,
        Current memory current,
        Deposits memory deposits,
        uint64 time
    ) internal pure {
        uint16 kind = message.kind;
        if (kind < RootMessage.KIND_NORMAL || kind > RootMessage.KIND_LAST) {
            revert RootMessage.UnknownKind(kind);
        }
        checkEveryKind(message, parent, current);
        checkKindMayLand(kind, parent.rejectedAt, current, time);
        if (kind == KIND_REPEAT) {
            checkRepeat(message, parent);
        } else {
            checkBlockTime(message.ethereumBlockTime, time);
            checkDeposits(message, parent.highestDepositCovered, deposits);
            if (message.nextSetHash != current.nextSetHash) {
                revert WrongNextSet(message.nextSetHash, current.nextSetHash);
            }
        }
    }

    function checkEveryKind(
        RootMessage.Fields memory message,
        Parent memory parent,
        Current memory current
    ) private pure {
        if (message.chainId != current.chainId) {
            revert WrongChainId(message.chainId, current.chainId);
        }
        if (message.rootContract != current.rootContract) {
            revert WrongRootContract(message.rootContract, current.rootContract);
        }
        if (message.generation != current.generation) {
            revert WrongGeneration(message.generation, current.generation);
        }
        if (message.parentRootHash != parent.rootHash) {
            revert WrongParent(message.parentRootHash, parent.rootHash);
        }
        if (message.rootHeight != uint256(parent.height) + 1) {
            revert WrongHeight(message.rootHeight, parent.height);
        }
        if (message.rootHeight > uint256(current.finishedHeight) + MAX_WAITING_ROOTS) {
            revert TooManyWaitingRoots(message.rootHeight, current.finishedHeight);
        }
        if (message.restartNumber != current.restartNumber) {
            revert WrongRestartNumber(message.restartNumber, current.restartNumber);
        }
        if (message.signingSetHash != current.activeSetHash) {
            revert WrongSigningSet(message.signingSetHash, current.activeSetHash);
        }
        if (message.lastSietchBlockNumber < parent.lastSietchBlockNumber) {
            revert SietchBlockBelowParent(
                message.lastSietchBlockNumber, parent.lastSietchBlockNumber
            );
        }
    }

    /// The table "Which kind may land" of SIE-579.
    function checkKindMayLand(uint16 kind, uint64 rejectedAt, Current memory current, uint64 time)
        private
        pure
    {
        uint64 closingStart = current.closingStart;
        bool fromDay36 = closingStart != 0 && time >= uint256(closingStart) + DAY_36;
        bool replacementTime = rejectedAt != 0 && time < uint256(rejectedAt) + REPLACEMENT_TIME;

        if (kind == RootMessage.KIND_LAST) {
            if (closingStart == 0) revert LastWithoutClosing();
            if (!fromDay36) revert LastBeforeDay36(time, closingStart);
            if (time > uint256(closingStart) + DAY_38 && !replacementTime) {
                revert LastAfterDay38(time, closingStart, rejectedAt);
            }
            return;
        }
        if (fromDay36) revert NotLastFromDay36(kind, time, closingStart);
        if (kind == RootMessage.KIND_NORMAL) {
            if (rejectedAt != 0) revert NormalAfterRejection(rejectedAt);
        } else if (kind == KIND_REPLACEMENT) {
            if (rejectedAt == 0) revert ReplacementWithoutRejection();
            if (!replacementTime) revert ReplacementTooLate(time, rejectedAt);
        } else {
            // A repeat: `check` has refused every kind that is none of the four.
            if (rejectedAt == 0) revert RepeatWithoutRejection();
            if (replacementTime) revert RepeatTooEarly(time, rejectedAt);
            if (current.repeatWaits) revert RepeatWhileRepeatWaits();
        }
    }

    function checkBlockTime(uint64 ethereumBlockTime, uint64 time) private pure {
        if (ethereumBlockTime > time) revert BlockTimeAfterLanding(ethereumBlockTime, time);
        if (uint256(ethereumBlockTime) + MAX_BLOCK_AGE < time) {
            revert BlockTimeTooOld(ethereumBlockTime, time);
        }
    }

    /// SIE-256 rule 4. The last number given out is the highest that a root can cover.
    function checkDeposits(
        RootMessage.Fields memory message,
        uint64 parentCovered,
        Deposits memory deposits
    ) private pure {
        uint64 covered = message.highestDepositCovered;
        if (covered < parentCovered) revert DepositsBelowParent(covered, parentCovered);
        if (covered > deposits.lastGivenOut) {
            revert DepositNeverGivenOut(covered, deposits.lastGivenOut);
        }
        if (covered != 0 && deposits.coveredBlock > message.ethereumBlockNumber) {
            revert DepositAfterNamedBlock(deposits.coveredBlock, message.ethereumBlockNumber);
        }
        if (
            covered < deposits.lastGivenOut
                && uint256(deposits.nextTime) + DEPOSIT_AGE < message.ethereumBlockTime
        ) revert OldDepositLeftOut(deposits.nextTime, message.ethereumBlockTime);
    }

    /// SIE-256 rule 13: what a repeat copies from its parent, and what is zero in it. Its
    /// block time is not compared.
    function checkRepeat(RootMessage.Fields memory message, Parent memory parent) private pure {
        if (message.ethereumBlockNumber != parent.ethereumBlockNumber) {
            revert RepeatBlockNumberDiffers(message.ethereumBlockNumber, parent.ethereumBlockNumber);
        }
        if (message.ethereumBlockHash != parent.ethereumBlockHash) {
            revert RepeatBlockHashDiffers(message.ethereumBlockHash, parent.ethereumBlockHash);
        }
        if (message.highestDepositCovered != parent.highestDepositCovered) {
            revert RepeatDepositsDiffer(message.highestDepositCovered, parent.highestDepositCovered);
        }
        if (message.lastNormalRequestAnswered != parent.lastNormalRequestAnswered) {
            revert RepeatNormalRequestDiffers(
                message.lastNormalRequestAnswered, parent.lastNormalRequestAnswered
            );
        }
        if (message.lastReopenedPlaceAnswered != parent.lastReopenedPlaceAnswered) {
            revert RepeatReopenedPlaceDiffers(
                message.lastReopenedPlaceAnswered, parent.lastReopenedPlaceAnswered
            );
        }
        if (message.nextSetHash != parent.nextSetHash) {
            revert RepeatNextSetDiffers(message.nextSetHash, parent.nextSetHash);
        }
        if (message.withdrawalLinesRoot != 0) {
            revert RepeatLinesRootNotZero(message.withdrawalLinesRoot);
        }
        if (message.numberOfLines != 0) revert RepeatNumberOfLinesNotZero(message.numberOfLines);
        if (message.requestAnswersRoot != 0) {
            revert RepeatAnswersRootNotZero(message.requestAnswersRoot);
        }
        if (message.dataHash != 0) revert RepeatDataHashNotZero(message.dataHash);
        if (message.blobChain != 0) revert RepeatBlobChainNotZero(message.blobChain);
        if (message.dataLength != 0) revert RepeatDataLengthNotZero(message.dataLength);
    }
}
