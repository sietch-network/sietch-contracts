// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {NamedBlock} from "../../src/lib/NamedBlock.sol";

/// Makes the internal library callable, so that a test can expect its errors.
contract NamedBlockHarness {
    function check(uint64 number, bytes32 blockHash) external view {
        NamedBlock.check(number, blockHash);
    }
}
