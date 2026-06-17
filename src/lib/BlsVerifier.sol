// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  BlsVerifier
/// @notice Verifies a BLS12-381 signature in the `MinSig` configuration
///         (signature in G1 = 96 bytes compressed / 128 bytes uncompressed,
///         pubkey in G2 = 192 bytes compressed / 256 bytes uncompressed) using
///         the EIP-2537 precompiles available since Pectra (mainnet
///         2025-05-07).
///
/// @dev    Pairing identity used for verification:
///
///             e(sig, -G2_GENERATOR) * e(H(m), pubkey) == 1   (target group)
///
///         which is equivalent to `e(sig, G2_GENERATOR) == e(H(m), pubkey)`,
///         the canonical MinSig signature equation. We pass the negation of
///         the G2 generator so the whole check folds into a single
///         `BLS12_PAIRING_CHECK` call (~70k gas total) instead of two
///         `pairing()` calls and an equality compare.
///
///         Inputs are EIP-2537 *uncompressed* point encodings (big-endian,
///         each Fp coordinate padded to 64 bytes). Off-chain Commonware
///         keys/signatures are stored compressed; the off-chain bridge to
///         this verifier (sietch-bindings) is responsible for decompressing
///         before submitting calldata.
///
///         Hash-to-curve follows RFC 9380 with DST
///         `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_` to match Commonware
///         (`commonware_cryptography::bls12381::primitives::group::G1_MESSAGE`).
///         We embed the DST in the contract because changing it requires a
///         coordinated upgrade across validators *and* bridge.
library BlsVerifier {
    /* EIP-2537 precompile addresses (Pectra final). Hard-coded inline in
       every staticcall below because Solidity's inline assembly only accepts
       direct number constants for the precompile address argument. */
    // 0x0b -- BLS12_G1ADD
    // 0x0f -- BLS12_PAIRING_CHECK
    // 0x10 -- BLS12_MAP_FP_TO_G1
    // 0x05 -- MODEXP (used in expand_message_xmd field reduction)

    /* Domain separation tag for hash-to-curve in MinSig (G1 message scheme).
       Matches commonware-cryptography G1_MESSAGE. */
    bytes internal constant HASH_TO_CURVE_DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_POP_";

    /* Negated G2 generator in EIP-2537 uncompressed encoding (256 bytes).

       G2 generator (per EIP-2537 §"Curve parameters"):
         X.c0 = 0x024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8
         X.c1 = 0x13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e
         Y.c0 = 0x0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801
         Y.c1 = 0x0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be

       Negation of a G2 point flips Y -> p - Y (component-wise on Fp2 since
       Y2 = X3+B has Y appearing only quadratically, so (-Y)^2 = Y^2).

       p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab

       p - Y.c0 = 0x0d1b3cc1f8e21fa3df9df3a47a8c1cb91e8f6f74e8b9e1bb8dde22cd1cb9de2c8e85bb33b4dabd779dec1ae15daca7d72
                  + corresponding diff. We hard-code the precomputed values
                  below; a Rust differential test in `sietch-bindings`
                  asserts these match `(-G2::generator()).encode()` so a
                  drift fails at unit-test time rather than on devnet. */
    bytes internal constant NEG_G2_GENERATOR = hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
        hex"000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa"
        hex"0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed";

    /// @notice Verify a MinSig BLS aggregate signature over `message`.
    /// @param message    32-byte keccak digest from `RootAttestationDigest`.
    /// @param signature  EIP-2537 uncompressed G1 point (128 bytes).
    /// @param pubkey     EIP-2537 uncompressed G2 point (256 bytes).
    /// @return ok true if the signature is valid, false otherwise. Reverts on
    ///         malformed point inputs (precompile-level errors) so the caller
    ///         sees the failure mode loud and clear instead of a generic
    ///         "false" that obscures whether the signer was wrong or the
    ///         encoding was wrong.
    function verify(bytes32 message, bytes calldata signature, bytes memory pubkey)
        internal
        view
        returns (bool ok)
    {
        if (signature.length != 128) revert InvalidSignatureLength(signature.length);
        if (pubkey.length != 256) revert InvalidPubkeyLength(pubkey.length);

        bytes memory hm = hashToG1(abi.encode(message));

        // Layout pairing-check input: (G1, G2) pairs. We check
        //   e(sig, -G2_gen) * e(H(m), pubkey) == 1
        // Pairs:
        //   pair0: G1=sig (128B), G2=NEG_G2_GENERATOR (256B)
        //   pair1: G1=hm  (128B), G2=pubkey           (256B)
        // Total input = 2 * 384 = 768 bytes.
        bytes memory input = new bytes(768);
        // sig
        for (uint256 i = 0; i < 128; ++i) {
            input[i] = signature[i];
        }
        // -G2 generator
        bytes memory negG2 = NEG_G2_GENERATOR;
        for (uint256 i = 0; i < 256; ++i) {
            input[128 + i] = negG2[i];
        }
        // H(m)
        for (uint256 i = 0; i < 128; ++i) {
            input[384 + i] = hm[i];
        }
        // pubkey
        for (uint256 i = 0; i < 256; ++i) {
            input[512 + i] = pubkey[i];
        }

        bytes32[1] memory out;
        bool success;
        assembly {
            success := staticcall(gas(), 0x0f, add(input, 0x20), 768, out, 0x20)
        }
        if (!success) revert PairingPrecompileFailed();
        // Result is right-aligned uint256 in `out[0]`: 1 == valid.
        ok = (uint256(out[0]) == 1);
    }

    /* ---------------------------- Hash to G1 ---------------------------- */

    /// @notice Hash an arbitrary-length message to a G1 point per RFC 9380
    ///         using `expand_message_xmd` over SHA-256 and the SSWU map.
    ///         Encoded as EIP-2537 uncompressed G1 (128 bytes).
    /// @dev    The MAP_FP_TO_G1 precompile already clears the cofactor, so the
    ///         flow is: hash_to_field(2) -> map twice -> G1ADD.
    function hashToG1(bytes memory message) internal view returns (bytes memory) {
        // 2 field elements, 64 bytes each = 128 bytes from expand_message_xmd.
        bytes memory uniform = expandMsgXmd(message, 128);

        bytes memory u0Fp = _modField(_slice64(uniform, 0));
        bytes memory u1Fp = _modField(_slice64(uniform, 64));

        bytes memory q0 = _mapFpToG1(u0Fp);
        bytes memory q1 = _mapFpToG1(u1Fp);

        return _g1Add(q0, q1);
    }

    /// @notice RFC 9380 §5.3.1 expand_message_xmd over SHA-256.
    /// @param  message      Bytes to expand.
    /// @param  lenInBytes   Total uniform-output length (multiple of 32 here).
    function expandMsgXmd(bytes memory message, uint256 lenInBytes)
        internal
        pure
        returns (bytes memory)
    {
        require(lenInBytes <= 8160, "len too large for XMD/SHA-256"); // ell <= 255
        require(HASH_TO_CURVE_DST.length <= 255, "DST too long");

        uint256 ell = (lenInBytes + 31) / 32; // ceil(L/32) for SHA-256 output 32B
        bytes memory dstPrime =
            abi.encodePacked(HASH_TO_CURVE_DST, bytes1(uint8(HASH_TO_CURVE_DST.length)));

        // msg_prime = Z_pad(64) || msg || I2OSP(lenInBytes,2) || I2OSP(0,1) || dstPrime
        bytes memory msgPrime = abi.encodePacked(
            new bytes(64), message, bytes2(uint16(lenInBytes)), bytes1(0x00), dstPrime
        );

        bytes32 b0 = sha256(msgPrime);
        bytes32 b1 = sha256(abi.encodePacked(b0, bytes1(0x01), dstPrime));

        bytes memory uniform = new bytes(ell * 32);
        assembly {
            mstore(add(uniform, 0x20), b1)
        }

        bytes32 prev = b1;
        for (uint256 i = 2; i <= ell; ++i) {
            bytes32 xored = b0 ^ prev;
            bytes32 bi = sha256(abi.encodePacked(xored, bytes1(uint8(i)), dstPrime));
            assembly {
                mstore(add(uniform, add(0x20, mul(sub(i, 1), 0x20))), bi)
            }
            prev = bi;
        }

        // Caller asked for `lenInBytes`. Truncate any pad caused by ell rounding.
        if (uniform.length != lenInBytes) {
            assembly {
                mstore(uniform, lenInBytes)
            }
        }
        return uniform;
    }

    /* --------------------------- Helpers --------------------------- */

    function _slice64(bytes memory src, uint256 offset) private pure returns (bytes memory out) {
        out = new bytes(64);
        for (uint256 i = 0; i < 64; ++i) {
            out[i] = src[offset + i];
        }
    }

    /// Reduce a 64-byte big-endian integer modulo the BLS12-381 base field
    /// modulus p, returning a 64-byte EIP-2537 Fp encoding (top 16 bytes = 0).
    function _modField(bytes memory wide) private view returns (bytes memory) {
        require(wide.length == 64, "wide must be 64");
        // p = 0x000...001a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab (padded to 64B)
        bytes memory input = abi.encodePacked(
            uint256(64),
            uint256(32),
            uint256(64),
            wide,
            uint256(1),
            // 64-byte big-endian p
            hex"000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"
        );
        bytes memory out = new bytes(64);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x05, add(input, 0x20), mload(input), add(out, 0x20), 64)
        }
        if (!ok) revert ModexpPrecompileFailed();
        return out;
    }

    function _mapFpToG1(bytes memory fp) private view returns (bytes memory) {
        require(fp.length == 64, "fp must be 64");
        bytes memory out = new bytes(128);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x10, add(fp, 0x20), 64, add(out, 0x20), 128)
        }
        if (!ok) revert MapFpPrecompileFailed();
        return out;
    }

    function _g1Add(bytes memory a, bytes memory b) private view returns (bytes memory) {
        require(a.length == 128 && b.length == 128, "g1 must be 128");
        bytes memory input = new bytes(256);
        for (uint256 i = 0; i < 128; ++i) {
            input[i] = a[i];
            input[128 + i] = b[i];
        }
        bytes memory out = new bytes(128);
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x0b, add(input, 0x20), 256, add(out, 0x20), 128)
        }
        if (!ok) revert G1AddPrecompileFailed();
        return out;
    }

    /* ----------------------------- Errors ----------------------------- */

    error InvalidSignatureLength(uint256 got);
    error InvalidPubkeyLength(uint256 got);
    error PairingPrecompileFailed();
    error ModexpPrecompileFailed();
    error MapFpPrecompileFailed();
    error G1AddPrecompileFailed();
}
