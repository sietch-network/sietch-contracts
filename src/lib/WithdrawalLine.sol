// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  WithdrawalLine
/// @notice Reads and hashes a withdrawal line (ADR-101 section 5, 162 bytes): the label,
///         then the fields packed in the order of its table, numbers big-endian. The line
///         ID is the Keccak-256 of these bytes, label 0x0302. The withdrawal tag is the
///         Keccak-256 of the same bytes with the label 0x0301 and the note's one-time key
///         in the place of the tag.
/// @dev    Not checked here:
///         - the two-digit rule for the quick fee and the payout tip. This library does
///           not look at it: ADR-101 section 5 gives it to Sietch, and SIE-259 rule 25
///           asks a contract only for what `checkAmounts` answers,
///         - the asset against the vault, the marker's places and its spend label
///           (SIE-259 rules 9 and 12 to 15), owned by the caller,
///         - that the line is in a root: the paths (SIE-576, SIE-577),
///         - a quick fee of 0, which means never Quick (SIE-262 rule 6), the limits, the
///           payout and the parts of a tip (SIE-259), owned by the caller,
///         - that the line of a forced request has no quick fee, tip or change note
///           (SIE-260), owned by whoever builds it.
library WithdrawalLine {
    /// The line is not 162 bytes.
    error WrongLength(uint256 length);
    /// The line does not start with the label of a withdrawal line.
    error WrongLabel(bytes2 label);

    uint256 internal constant LENGTH = 162;
    bytes2 internal constant LABEL = 0x0302;
    bytes2 internal constant TAG_LABEL = 0x0301;

    /// The fields of a line after its label, in the order of the line.
    struct Fields {
        bytes32 withdrawalTag;
        bytes32 marker;
        uint96 share;
        uint64 asset;
        address receiver;
        uint96 quickFee;
        uint96 payoutTip;
        bytes32 changeNoteHash;
    }

    /// `Good` does not stand first, so that an answer nobody set never reads as good.
    enum Amounts {
        ShareIsZero,
        FeesAboveShare,
        Good
    }

    /// @notice Refuses a line for its length first, then for its label. It does not check
    ///         the amounts: see `checkAmounts`.
    function read(bytes calldata line)
        internal
        pure
        returns (bytes32 lineId, Fields memory fields)
    {
        if (line.length != LENGTH) {
            revert WrongLength(line.length);
        }
        bytes2 label = bytes2(line[0:2]);
        if (label != LABEL) revert WrongLabel(label);
        fields.withdrawalTag = bytes32(line[2:34]);
        fields.marker = bytes32(line[34:66]);
        fields.share = uint96(bytes12(line[66:78]));
        fields.asset = uint64(bytes8(line[78:86]));
        fields.receiver = address(bytes20(line[86:106]));
        fields.quickFee = uint96(bytes12(line[106:118]));
        fields.payoutTip = uint96(bytes12(line[118:130]));
        fields.changeNoteHash = bytes32(line[130:162]);

        lineId = keccak256(line);
    }

    /// @notice Answers and never reverts, because the callers differ in what follows: a
    ///         line with a fault can be refused alone or left out of a batch whose other
    ///         lines still land (SIE-262 rule 6). A share of 0 is named first.
    /// @dev    The sum is worked out in 32 bytes: in 12 bytes it could pass 2^96 and wrap
    ///         to less than the share.
    function checkAmounts(Fields memory fields) internal pure returns (Amounts) {
        if (fields.share == 0) return Amounts.ShareIsZero;
        if (uint256(fields.quickFee) + fields.payoutTip > fields.share) {
            return Amounts.FeesAboveShare;
        }
        return Amounts.Good;
    }

    /// @notice The line ID of a line that the caller holds as fields, as the contract does
    ///         for a forced request (SIE-260 rule 7).
    function lineIdOf(Fields memory fields) internal pure returns (bytes32) {
        return _hash(LABEL, fields.withdrawalTag, fields);
    }

    /// @notice The withdrawal tag of a line with these fields under this one-time key
    ///         (SIE-260 rule 4). `fields.withdrawalTag` is not used.
    function withdrawalTagOf(Fields memory fields, bytes32 oneTimeKey)
        internal
        pure
        returns (bytes32)
    {
        return _hash(TAG_LABEL, oneTimeKey, fields);
    }

    function _hash(bytes2 label, bytes32 firstHash, Fields memory fields)
        private
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                label,
                firstHash,
                fields.marker,
                fields.share,
                fields.asset,
                fields.receiver,
                fields.quickFee,
                fields.payoutTip,
                fields.changeNoteHash
            )
        );
    }
}
