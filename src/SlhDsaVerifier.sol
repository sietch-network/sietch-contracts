// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SignedBytes} from "./lib/SignedBytes.sol";
import {SlhDsaSha2128s} from "./lib/SlhDsaSha2128s.sol";

/// @title  SlhDsaVerifier
/// @notice Answers whether one SLH-DSA-SHA2-128s signature over 40 signed bytes is valid,
///         in pure mode with the context `SIETCH`.
/// @dev    The call has the form of the leanSPHINCS verifier's, with the same selector.
///         It is `view` and not `pure`, because SHA-256 is a precompile.
///         The contract has no storage, no owner and no payable function.
contract SlhDsaVerifier {
    bytes internal constant CONTEXT = "SIETCH";

    /// @dev    Reverts with `SlhDsaSha2128s.Sha256PrecompileFailed` when a hash cannot be
    ///         computed. Too little gas does this as well, so it is never the answer "no".
    /// @param  pk The public key, 32 bytes.
    /// @param  message The signed bytes, 40 bytes: see `SignedBytes`.
    /// @param  sig The signature, 7,856 bytes.
    /// @return True only for a signature of `pk` over `message`. Another length of the
    ///         key, the message or the signature gives false.
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig)
        external
        view
        returns (bool)
    {
        if (message.length != SignedBytes.LENGTH) return false;
        // The library refuses a key or a signature of another length.
        return SlhDsaSha2128s.verify(pk, CONTEXT, message, sig);
    }
}
