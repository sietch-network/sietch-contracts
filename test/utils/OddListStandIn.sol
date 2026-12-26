// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// Stands in for a list contract that does not keep to the question (ADR-101 section 10).
/// Whatever it is asked, it does the one thing a test has set: it answers with the bytes
/// given, reverts with them, answers with a number of zero bytes, or uses up all the gas it
/// was sent. Until a test sets one, it answers with no bytes.
contract OddListStandIn {
    enum Does {
        Answer,
        Revert,
        AnswerZeros,
        UseUpGas
    }

    Does internal _does;
    bytes internal _data;
    uint256 internal _zeros;

    function answerWith(bytes calldata data) external {
        _does = Does.Answer;
        _data = data;
    }

    function revertWith(bytes calldata data) external {
        _does = Does.Revert;
        _data = data;
    }

    /// For an answer that is too long to keep in storage.
    function answerWithZeros(uint256 length) external {
        _does = Does.AnswerZeros;
        _zeros = length;
    }

    function useUpGas() external {
        _does = Does.UseUpGas;
    }

    fallback() external {
        Does does = _does;
        if (does == Does.UseUpGas) {
            assembly {
                invalid()
            }
        }
        bytes memory data = does == Does.AnswerZeros ? new bytes(_zeros) : _data;
        if (does == Does.Revert) {
            assembly {
                revert(add(data, 0x20), mload(data))
            }
        }
        assembly {
            return(add(data, 0x20), mload(data))
        }
    }
}
