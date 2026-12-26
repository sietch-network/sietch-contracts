// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ISanctionsList} from "../interfaces/ISanctionsList.sol";

/// Asks the list contract whether an address is sanctioned (ADR-101 section 10, "The
/// question"). It only reports. Whoever asks decides what follows from an answer: a deposit
/// is refused without a valid one, a payout goes ahead (SIE-259 rule 29).
library SanctionsQuestion {
    /// `NoValidAnswer` stands first, so that an answer nobody set never reads as "not
    /// listed".
    enum Answer {
        NoValidAnswer,
        NotListed,
        Listed
    }

    uint256 internal constant GAS_SENT = 100_000;

    /// What must be left before the question: `GAS_SENT`, the cost of the call itself and
    /// the 1/64 that Ethereum keeps back (EIP-150). With less, the list contract could get
    /// less than `GAS_SENT` and fail for it, and a listed address would have no valid
    /// answer.
    uint256 internal constant GAS_NEEDED = 110_000;

    error TooLittleGasForQuestion(uint256 gasLeft, uint256 gasNeeded);

    /// @dev Reverts if less than `GAS_NEEDED` gas is left, and for nothing that the list
    ///      contract does or answers.
    function ask(address list, address account) internal view returns (Answer) {
        bytes memory question = abi.encodeCall(ISanctionsList.isSanctioned, (account));
        bool answered;
        uint256 length;
        uint256 word;

        // Nothing but the call stands between this check and the question.
        uint256 gasLeft = gasleft();
        if (gasLeft < GAS_NEEDED) revert TooLittleGasForQuestion(gasLeft, GAS_NEEDED);
        // Only the first 32 bytes are copied, into scratch space: a plain `staticcall` would
        // copy the whole answer, and its length is the list contract's choice.
        assembly ("memory-safe") {
            answered := staticcall(GAS_SENT, list, add(question, 0x20), mload(question), 0x00, 0x20)
            length := returndatasize()
            word := mload(0x00)
        }

        if (!answered || length != 32) return Answer.NoValidAnswer;
        if (word == 0) return Answer.NotListed;
        if (word == 1) return Answer.Listed;
        return Answer.NoValidAnswer;
    }
}
