// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  ISanctionsList
/// @notice The one question to the list contract (ADR-101 section 10, "The question").
interface ISanctionsList {
    /// @return 0 for an address that is not listed, 1 for a listed one. It is a number
    ///         and not a bool, so that a caller can tell any other answer apart from 1.
    function isSanctioned(address account) external view returns (uint256);
}
