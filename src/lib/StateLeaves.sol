// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  StateLeaves
/// @notice Builds and reads the leaves of the state trees (ADR-101 section 2): the fields
///         packed in the order of its table, numbers big-endian. The leaf hash is the
///         Keccak-256 of these bytes.
/// @dev    A strange value in a shown leaf is an answer and never a revert (SIE-260 rule
///         12): with a revert, a root that holds such a leaf could not be voided.
///
///         Left to the caller:
///         - checking with a path that the leaf stands in the tree of that root,
///         - an empty place, which is 32 zero bytes: nothing is shown for it,
///         - comparing number, reference, line ID and note leaf with its own records.
library StateLeaves {
    /// The bytes shown are not as long as the leaf that is read.
    error WrongLength(uint256 length);
    /// The queue is not 1 (normal) or 2 (reopened).
    error UnknownQueue(uint16 queue);
    /// The answer is not 1 (pay) or 2 (spent).
    error UnknownAnswer(uint16 answer);

    bytes2 internal constant SPEND_LABEL = 0x0401;
    bytes2 internal constant WITHDRAWAL_LINE_LABEL = 0x0405;
    bytes2 internal constant ANSWER_LABEL = 0x0407;
    bytes2 internal constant DEPOSIT_LABEL = 0x0409;

    uint256 internal constant SPEND_LENGTH = 76;
    uint256 internal constant DEPOSIT_LENGTH = 50;

    uint16 internal constant KIND_NORMAL = 1;
    uint16 internal constant KIND_REQUEST = 2;
    uint16 internal constant KIND_QUICK = 3;

    uint16 internal constant QUEUE_NORMAL = 1;
    uint16 internal constant QUEUE_REOPENED = 2;
    uint16 internal constant ANSWER_PAY = 1;
    uint16 internal constant ANSWER_SPENT = 2;

    uint64 internal constant LAST_DEPOSIT_NUMBER = type(uint32).max;
    /// A position in the note tree is below this.
    uint64 internal constant NOTE_POSITIONS = 1 << 34;

    /// What a shown spend label says. The first is what an unset value holds.
    enum Spend {
        NoLabel,
        Normal,
        Request,
        Quick
    }

    /// What a shown deposit leaf is. The first is what an unset value holds.
    enum Deposit {
        NoLeaf,
        PositionOutOfRange,
        Good
    }

    /// @notice The leaf of the spend label of a Slow line.
    function slowLineLabel(bytes32 marker, bytes32 lineId) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(SPEND_LABEL, marker, KIND_NORMAL, uint64(0), lineId));
    }

    /// @notice The leaf of the spend label of a request.
    function requestLabel(bytes32 marker, uint64 requestNumber) internal pure returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(SPEND_LABEL, marker, KIND_REQUEST, requestNumber, bytes32(0))
            );
    }

    /// @notice Reads what is shown as the spend label of `marker`. Only a wrong length
    ///         reverts.
    /// @return leaf       The hash of the bytes shown, also where they are no label.
    /// @return spend      `NoLabel` for another label number, another marker, or a kind,
    ///                    reference and line ID that are none of the three forms.
    /// @return reference_ The request or batch number. Zero for `NoLabel`.
    /// @return lineId     Zero for `NoLabel`.
    function readSpendLabel(bytes calldata shown, bytes32 marker)
        internal
        pure
        returns (bytes32 leaf, Spend spend, uint64 reference_, bytes32 lineId)
    {
        if (shown.length != SPEND_LENGTH) revert WrongLength(shown.length);
        leaf = keccak256(shown);
        if (bytes2(shown[0:2]) != SPEND_LABEL || bytes32(shown[2:34]) != marker) {
            return (leaf, Spend.NoLabel, 0, 0);
        }

        uint16 kind = uint16(bytes2(shown[34:36]));
        uint64 shownReference = uint64(bytes8(shown[36:44]));
        bytes32 shownLineId = bytes32(shown[44:76]);
        if (kind == KIND_NORMAL && shownReference == 0) {
            spend = Spend.Normal;
        } else if (kind == KIND_REQUEST && shownLineId == 0) {
            spend = Spend.Request;
        } else if (kind == KIND_QUICK && shownLineId != 0) {
            spend = Spend.Quick;
        } else {
            return (leaf, Spend.NoLabel, 0, 0);
        }
        reference_ = shownReference;
        lineId = shownLineId;
    }

    /// @notice The leaf of a withdrawal line.
    function withdrawalLineLeaf(bytes32 lineId) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(WITHDRAWAL_LINE_LABEL, lineId));
    }

    /// @notice The leaf of the answer to a request.
    function answerLeaf(uint64 requestNumber, uint16 queue, uint16 answer)
        internal
        pure
        returns (bytes32)
    {
        if (queue != QUEUE_NORMAL && queue != QUEUE_REOPENED) revert UnknownQueue(queue);
        if (answer != ANSWER_PAY && answer != ANSWER_SPENT) revert UnknownAnswer(answer);
        return keccak256(abi.encodePacked(ANSWER_LABEL, requestNumber, queue, answer));
    }

    /// @notice Reads what is shown as a deposit leaf. Only a wrong length reverts.
    /// @return leaf          The hash of the bytes shown, also where they are not good.
    /// @return found         `NoLeaf` for another label number or a deposit number outside
    ///                       1 to 2^32 - 1. Otherwise `PositionOutOfRange` for a position
    ///                       of 2^34 or more (SIE-260 rule 15, cases b and c).
    /// @return depositNumber Zero unless `Good`, as are the two below.
    /// @return noteLeaf
    /// @return position
    function readDepositLeaf(bytes calldata shown)
        internal
        pure
        returns (
            bytes32 leaf,
            Deposit found,
            uint64 depositNumber,
            bytes32 noteLeaf,
            uint64 position
        )
    {
        if (shown.length != DEPOSIT_LENGTH) revert WrongLength(shown.length);
        leaf = keccak256(shown);
        uint64 shownNumber = uint64(bytes8(shown[2:10]));
        if (
            bytes2(shown[0:2]) != DEPOSIT_LABEL || shownNumber == 0
                || shownNumber > LAST_DEPOSIT_NUMBER
        ) {
            return (leaf, Deposit.NoLeaf, 0, 0, 0);
        }

        uint64 shownPosition = uint64(bytes8(shown[42:50]));
        if (shownPosition >= NOTE_POSITIONS) {
            return (leaf, Deposit.PositionOutOfRange, 0, 0, 0);
        }
        return (leaf, Deposit.Good, shownNumber, bytes32(shown[10:42]), shownPosition);
    }
}
