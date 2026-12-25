// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  SlhDsaSha2128s
/// @notice Checks one SLH-DSA-SHA2-128s signature in pure mode, as FIPS 205 specifies it.
/// @dev    Each function names the algorithm of FIPS 205 it follows, and comments give its
///         line numbers. SHA-256 is the precompile at address 2.
///
///         An n-byte value is a `bytes16`. A compressed address, ADRSc of section 11.2, is
///         the low 22 bytes of a `uint256`, built with the shifts named below.
library SlhDsaSha2128s {
    /// The SHA-256 precompile failed or did not answer with 32 bytes. Too little gas does
    /// this as well, so it is an error and never the answer "no".
    error Sha256PrecompileFailed();

    // Table 2, row SLH-DSA-SHA2-128s.
    uint256 internal constant N = 16;
    uint256 internal constant H = 63;
    uint256 internal constant D = 7;
    uint256 internal constant A = 12;
    uint256 internal constant K = 14;
    uint256 internal constant W = 16;

    // h' of table 2, and len1, len2 and len of equations 5.2 to 5.4 for lg w = 4.
    uint256 internal constant H_PRIME = H / D;
    uint256 internal constant LEN_1 = 2 * N;
    uint256 internal constant LEN_2 = 3;
    uint256 internal constant LEN = LEN_1 + LEN_2;

    uint256 internal constant PUBLIC_KEY_LENGTH = 2 * N;
    uint256 internal constant FORS_SIGNATURE_LENGTH = K * (1 + A) * N;
    uint256 internal constant XMSS_SIGNATURE_LENGTH = (LEN + H_PRIME) * N;
    uint256 internal constant SIGNATURE_LENGTH =
        N + FORS_SIGNATURE_LENGTH + D * XMSS_SIGNATURE_LENGTH;
    uint256 internal constant MAX_CONTEXT_LENGTH = 255;

    // Algorithm 20, lines 9 to 13, cuts the digest of the message into ceil(k * a / 8) = 21
    // bytes, ceil((h - h') / 8) = 7 bytes and ceil(h' / 8) = 2 bytes. These are the bits
    // to the right of each piece in the 32 bytes that SHA-256 gives.
    uint256 private constant MD_SHIFT = 256 - 8 * 21;
    uint256 private constant TREE_INDEX_SHIFT = MD_SHIFT - 8 * 7;
    uint256 private constant LEAF_INDEX_SHIFT = TREE_INDEX_SHIFT - 8 * 2;

    // Address types of section 4.2.
    uint256 private constant WOTS_HASH = 0;
    uint256 private constant WOTS_PK = 1;
    uint256 private constant TREE = 2;
    uint256 private constant FORS_TREE = 3;
    uint256 private constant FORS_ROOTS = 4;

    // Figure 18: layer address (1 byte), tree address (8), type (1), then three words of 4
    // bytes. These are the bits to the right of each field. The last word, the hash
    // address or the tree index, has none.
    uint256 private constant LAYER = 168;
    uint256 private constant TREE_ADDRESS = 104;
    uint256 private constant TYPE = 96;
    uint256 private constant KEY_PAIR = 64;
    uint256 private constant CHAIN = 32;
    uint256 private constant TREE_HEIGHT = 32;

    // A hash input of section 11.2.1 is PK.seed, 48 zero bytes, the 22 bytes of ADRSc and
    // the message M. ADRSc is written as the low end of a whole word, which starts 10
    // bytes earlier. The input of F has one value as M. INPUT_SIZE holds the longest
    // input, with len values as M, and the 16 bytes that writing the last value as a
    // whole word adds.
    uint256 private constant ADRS_WORD_OFFSET = 54;
    uint256 private constant M_OFFSET = 86;
    uint256 private constant F_INPUT_LENGTH = 102;
    uint256 private constant INPUT_SIZE = 672;

    /// @notice Algorithm 24, slh_verify.
    /// @dev    Reverts with `Sha256PrecompileFailed` when a hash cannot be computed.
    /// @return True only for a signature of `publicKey` over `message` with `context`.
    ///         A context of more than 255 bytes, a key that is not 32 bytes long and a
    ///         signature that is not 7,856 bytes long give false.
    function verify(
        bytes calldata publicKey,
        bytes memory context,
        bytes calldata message,
        bytes calldata signature
    ) internal view returns (bool) {
        // Lines 1 to 3.
        if (context.length > MAX_CONTEXT_LENGTH) return false;
        // Line 4: M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M. The length is at most
        // 255, so it fits its byte.
        return verifyInternal(
            publicKey,
            abi.encodePacked(uint8(0), uint8(context.length), context, message),
            signature
        );
    }

    /// @notice Algorithm 20, slh_verify_internal: checks a signature over a message that
    ///         already carries its mode and context.
    /// @dev    Only `verify` and tests may call this. It knows no context, so a caller
    ///         would accept a signature made for any context or for the pre-hash mode.
    ///         A key that is not 32 bytes long and a signature that is not 7,856 bytes
    ///         long give false. Both lengths are checked here and not in `verify`,
    ///         because this is where the key and the signature are read.
    function verifyInternal(
        bytes calldata publicKey,
        bytes memory message,
        bytes calldata signature
    ) internal view returns (bool) {
        // The standard takes a key of the right length as given. Here it is a rule.
        if (publicKey.length != PUBLIC_KEY_LENGTH) return false;
        // Lines 1 to 3.
        if (signature.length != SIGNATURE_LENGTH) return false;

        // Lines 8 to 13.
        uint256 digest = _hMsg(signature[:N], publicKey, message);
        uint256 idxTree = (digest >> TREE_INDEX_SHIFT) & (2 ** (H - H_PRIME) - 1);
        uint256 idxLeaf = (digest >> LEAF_INDEX_SHIFT) & (2 ** H_PRIME - 1);

        // Lines 14 to 17.
        uint256 inputs = _newInputs(bytes16(publicKey[:N]));
        bytes16 pkFors = _forsPkFromSig(
            inputs,
            signature[N:N + FORS_SIGNATURE_LENGTH],
            digest >> MD_SHIFT,
            (idxTree << TREE_ADDRESS) | (idxLeaf << KEY_PAIR)
        );
        // Line 18. The comparison with PK.root is the end of algorithm 13.
        return _htRoot(inputs, pkFors, signature[N + FORS_SIGNATURE_LENGTH:], idxTree, idxLeaf)
            == bytes16(publicKey[N:]);
    }

    /// H_msg of section 11.2.1, as a number of 32 bytes of which the first m = 30 count.
    /// MGF1 of RFC 8017 gives up to 32 bytes from one SHA-256 over its seed and a counter
    /// of four zero bytes. `publicKey` is PK.seed || PK.root. `r` has 16 bytes and
    /// `publicKey` 32, so the message is the only part of a hash input whose length varies.
    function _hMsg(bytes calldata r, bytes calldata publicKey, bytes memory message)
        private
        view
        returns (uint256)
    {
        bytes32 inner = _sha256(abi.encodePacked(r, publicKey, message));
        return uint256(_sha256(abi.encodePacked(r, publicKey[:N], inner, uint32(0))));
    }

    /// Algorithm 17, fors_pkFromSig. `adrs` holds the tree address and the key pair address.
    function _forsPkFromSig(uint256 inputs, bytes calldata sigFors, uint256 md, uint256 adrs)
        private
        view
        returns (bytes16)
    {
        uint256 treeAdrs = adrs | (FORS_TREE << TYPE);
        for (uint256 i = 0; i < K; ++i) {
            // Line 1, base_2b(md, a, k): the i-th a bits of md, counted from its start.
            uint256 index = (md >> (A * (K - 1 - i))) & (2 ** A - 1);
            bytes16 root = _forsRoot(
                inputs, sigFors[i * (1 + A) * N:(i + 1) * (1 + A) * N], treeAdrs, (i << A) + index
            );
            _setValue(inputs, i, root);
        }
        // Lines 21 to 24.
        return _t(inputs, adrs | (FORS_ROOTS << TYPE), K);
    }

    /// Lines 3 to 19 of algorithm 17 for one tree. `sig` is the private key value of the
    /// tree and then its authentication path, `leaf` the tree index of that value.
    function _forsRoot(uint256 inputs, bytes calldata sig, uint256 adrs, uint256 leaf)
        private
        view
        returns (bytes16)
    {
        // Lines 4 to 6. The tree height of a leaf is 0.
        bytes16 node = _f(inputs, adrs | leaf, bytes16(sig[:N]));
        return _treeRoot(inputs, node, sig[N:], adrs, leaf);
    }

    /// Lines 1 to 12 of algorithm 13, ht_verify: the root that the caller compares with
    /// PK.root.
    function _htRoot(
        uint256 inputs,
        bytes16 m,
        bytes calldata sigHt,
        uint256 idxTree,
        uint256 idxLeaf
    ) private view returns (bytes16 node) {
        node = m;
        for (uint256 j = 0; j < D; ++j) {
            // Lines 6 and 7 come before every layer but the first.
            if (j > 0) {
                idxLeaf = idxTree & (2 ** H_PRIME - 1);
                idxTree >>= H_PRIME;
            }
            node = _xmssPkFromSig(
                inputs,
                idxLeaf,
                sigHt[j * XMSS_SIGNATURE_LENGTH:(j + 1) * XMSS_SIGNATURE_LENGTH],
                node,
                (j << LAYER) | (idxTree << TREE_ADDRESS)
            );
        }
    }

    /// Algorithm 11, xmss_pkFromSig. `adrs` holds the layer address and the tree address.
    function _xmssPkFromSig(
        uint256 inputs,
        uint256 idx,
        bytes calldata sigXmss,
        bytes16 m,
        uint256 adrs
    ) private view returns (bytes16) {
        // Lines 1 to 5. The type WOTS_HASH is 0.
        bytes16 node = _wotsPkFromSig(
            inputs, sigXmss[:LEN * N], m, adrs | (WOTS_HASH << TYPE) | (idx << KEY_PAIR)
        );
        // Lines 6 to 18.
        return _treeRoot(inputs, node, sigXmss[LEN * N:], adrs | (TREE << TYPE), idx);
    }

    /// Algorithm 8, wots_pkFromSig. `adrs` holds the layer, tree and key pair addresses.
    function _wotsPkFromSig(uint256 inputs, bytes calldata sig, bytes16 m, uint256 adrs)
        private
        view
        returns (bytes16)
    {
        uint256 digits = _wotsDigits(m);
        // Lines 8 to 11.
        for (uint256 i = 0; i < LEN; ++i) {
            uint256 digit = (digits >> (4 * (LEN - 1 - i))) & (W - 1);
            _setValue(
                inputs,
                i,
                _chain(
                    inputs,
                    bytes16(sig[i * N:(i + 1) * N]),
                    digit,
                    W - 1 - digit,
                    adrs | (i << CHAIN)
                )
            );
        }
        // Lines 12 to 15.
        return _t(inputs, adrs | (WOTS_PK << TYPE), LEN);
    }

    /// Lines 1 to 7 of algorithm 8: the len digits in base w of a message and its
    /// checksum, the first one highest. For lg w = 4 the message is its own 2n digits,
    /// and the checksum, at most len1 * (w - 1) = 480, is the three digits behind them.
    function _wotsDigits(bytes16 m) private pure returns (uint256 digits) {
        digits = uint128(m);
        uint256 csum = 0;
        for (uint256 i = 0; i < LEN_1; ++i) {
            csum += W - 1 - ((digits >> (4 * i)) & (W - 1));
        }
        digits = (digits << (4 * LEN_2)) | csum;
    }

    /// Algorithm 5, chain. `adrs` holds everything but the hash address.
    ///
    /// Nine of ten hashes of a check are made here, so the loop is assembly and calls the
    /// precompile itself: it writes the input of F as `_f` does and checks the answer as
    /// `_sha256` does.
    function _chain(uint256 inputs, bytes16 x, uint256 i, uint256 s, uint256 adrs)
        private
        view
        returns (bytes16 tmp)
    {
        bool answered = true;
        assembly ("memory-safe") {
            let input := add(inputs, INPUT_SIZE)
            tmp := x
            for {
                let j := i
                let end := add(i, s)
            } lt(j, end) { j := add(j, 1) } {
                mstore(add(input, ADRS_WORD_OFFSET), or(adrs, j))
                mstore(add(input, M_OFFSET), tmp)
                answered := staticcall(gas(), 0x02, input, F_INPUT_LENGTH, 0x00, 0x20)
                answered := and(answered, eq(returndatasize(), 0x20))
                if iszero(answered) { break }
                // Trunc_n: the first 16 of the 32 bytes.
                tmp := shl(128, shr(128, mload(0x00)))
            }
        }
        if (!answered) revert Sha256PrecompileFailed();
    }

    /// Lines 8 to 18 of algorithm 11, and the same lines of algorithm 17: from a node and
    /// its authentication path to the root of the tree. `adrs` holds everything but the
    /// tree height and the tree index, and `index` is the tree index of `node`.
    ///
    /// Both algorithms ask whether floor(idx / 2^k) is even, and that is whether the tree
    /// index at height k is even: in algorithm 17 the tree index also counts the trees to
    /// the left, i * 2^(a - k) nodes, an even number at every height below a.
    function _treeRoot(
        uint256 inputs,
        bytes16 node,
        bytes calldata auth,
        uint256 adrs,
        uint256 index
    ) private view returns (bytes16) {
        uint256 height = auth.length / N;
        for (uint256 k = 0; k < height; ++k) {
            bytes16 sibling = bytes16(auth[k * N:(k + 1) * N]);
            // Lines 9, 11 and 14: the parent is one higher, at half the index, rounded down.
            uint256 parent = adrs | ((k + 1) << TREE_HEIGHT) | (index >> (k + 1));
            node = (index >> k) & 1 == 0
                ? _h(inputs, parent, node, sibling)
                : _h(inputs, parent, sibling, node);
        }
        return node;
    }

    /// Memory for two hash inputs, each with PK.seed and its 48 zero bytes in place: at
    /// `inputs` the one of T_l, and INPUT_SIZE further the one of F and H.
    function _newInputs(bytes16 pkSeed) private pure returns (uint256 inputs) {
        bytes memory zeros = new bytes(2 * INPUT_SIZE);
        assembly ("memory-safe") {
            inputs := add(zeros, 0x20)
            // Assembly may not rely on the 16 low bytes of a bytes16 being zero, and
            // here they are the first of the 48 zero bytes.
            let seed := shl(128, shr(128, pkSeed))
            mstore(inputs, seed)
            mstore(add(inputs, INPUT_SIZE), seed)
        }
    }

    /// Puts the i-th n-byte value of the message of T_l in place.
    function _setValue(uint256 inputs, uint256 i, bytes16 value) private pure {
        assembly ("memory-safe") {
            mstore(add(inputs, add(M_OFFSET, mul(i, N))), value)
        }
    }

    // F, H and T_l of section 11.2.1 are all
    // Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M)). Each function below
    // writes ADRSc as a word whose 10 high bytes are zero and fall on the last of the 48
    // zero bytes. A value of M is written as a whole word too: its 16 low bytes fall
    // where the next value is written after it, or behind the end of the input.

    /// T_l over the first `count` values put in place.
    function _t(uint256 inputs, uint256 adrs, uint256 count) private view returns (bytes16) {
        assembly ("memory-safe") {
            mstore(add(inputs, ADRS_WORD_OFFSET), adrs)
        }
        return bytes16(_sha256(inputs, M_OFFSET + count * N));
    }

    /// F.
    function _f(uint256 inputs, uint256 adrs, bytes16 m1) private view returns (bytes16) {
        uint256 input;
        assembly ("memory-safe") {
            input := add(inputs, INPUT_SIZE)
            mstore(add(input, ADRS_WORD_OFFSET), adrs)
            mstore(add(input, M_OFFSET), m1)
        }
        return bytes16(_sha256(input, F_INPUT_LENGTH));
    }

    /// H over `left || right`.
    function _h(uint256 inputs, uint256 adrs, bytes16 left, bytes16 right)
        private
        view
        returns (bytes16)
    {
        uint256 input;
        assembly ("memory-safe") {
            input := add(inputs, INPUT_SIZE)
            mstore(add(input, ADRS_WORD_OFFSET), adrs)
            mstore(add(input, M_OFFSET), left)
            mstore(add(input, add(M_OFFSET, N)), right)
        }
        return bytes16(_sha256(input, M_OFFSET + 2 * N));
    }

    function _sha256(bytes memory data) private view returns (bytes32) {
        uint256 start;
        assembly ("memory-safe") {
            start := add(data, 0x20)
        }
        return _sha256(start, data.length);
    }

    /// SHA-256 of `length` bytes of memory from `start`.
    function _sha256(uint256 start, uint256 length) private view returns (bytes32 digest) {
        bool answered;
        assembly ("memory-safe") {
            answered := staticcall(gas(), 0x02, start, length, 0x00, 0x20)
            // On a line of its own: Yul evaluates the arguments of a call from the right,
            // so within one expression the size would be read before the call is made.
            answered := and(answered, eq(returndatasize(), 0x20))
            // A call that failed or answered short left the word at 0 as it was, or
            // wrote something that is no digest. It is read only after a full answer.
            if answered { digest := mload(0x00) }
        }
        if (!answered) revert Sha256PrecompileFailed();
    }
}
