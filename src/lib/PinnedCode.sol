// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// Refuses an address that does not hold exactly the code with the expected hash.
library PinnedCode {
    error NoCode(address target);
    error DelegatedAccount(address target);
    error WrongCodeHash(address target, bytes32 actual, bytes32 expected);

    function check(address target, bytes32 expectedHash) internal view {
        checkOwnCode(target);

        bytes32 actual = target.codehash;
        if (actual != expectedHash) revert WrongCodeHash(target, actual, expectedHash);
    }

    /// Refuses an address without code of its own. For a contract whose code hash cannot be
    /// known in advance.
    function checkOwnCode(address target) internal view {
        uint256 length = target.code.length;
        if (length == 0) revert NoCode(target);

        // EIP-7702: whoever holds the key of such an account can point it at other code
        // at any time, so a check made once would not hold. Refused even if the hash fits.
        if (length == 23 && bytes3(target.code) == 0xef0100) revert DelegatedAccount(target);
    }
}
