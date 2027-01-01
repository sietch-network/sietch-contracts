// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Blockhash} from "@openzeppelin/contracts/utils/Blockhash.sol";

/// @title  NamedBlock
/// @notice Refuses an Ethereum block number and hash unless Ethereum keeps exactly that
///         hash for that number (SIE-256 rule 3).
/// @dev    The caller decides which roots come here: a repeat, kind 3, is not checked here
///         (SIE-256 rule 13). The block's stated time is checked elsewhere (SIE-579).
library NamedBlock {
    /// Ethereum keeps no hash for this number: the current or a later block, or one too old.
    /// Past the last 256 blocks, where EIP-2935's contract is asked, a question that got too
    /// little gas or found no contract ends here too.
    error NoHashKept(uint64 number);
    /// Ethereum keeps another hash for this number.
    error WrongBlockHash(uint64 number, bytes32 given, bytes32 kept);

    function check(uint64 number, bytes32 blockHash) internal view {
        bytes32 kept = Blockhash.blockHash(number);
        // Before the comparison: "nothing kept" reads as zero, so a zero hash for a block
        // that does not exist yet would equal it.
        if (kept == bytes32(0)) revert NoHashKept(number);
        if (kept != blockHash) revert WrongBlockHash(number, blockHash, kept);
    }
}
