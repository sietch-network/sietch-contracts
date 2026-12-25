// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {SignedBytes} from "../src/lib/SignedBytes.sol";

/// The expected bytes are written out by hand. ASCII `SIETCH` is 53 49 45 54 43 48.
contract SignedBytesTest is Test {
    function test_the_signed_bytes_are_the_prefix_the_label_and_the_hash() public pure {
        bytes memory signed = SignedBytes.encode(
            0x0501, 0xa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
        );

        assertEq(
            signed,
            hex"534945544348" hex"0501"
            hex"a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        );
        assertEq(signed.length, 40);
        assertEq(SignedBytes.LENGTH, 40);
    }

    function test_another_label_and_hash_give_their_own_signed_bytes() public pure {
        bytes memory signed = SignedBytes.encode(
            0x0c02, 0x1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100
        );

        assertEq(
            signed,
            hex"534945544348" hex"0c02"
            hex"1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
        );
    }
}
