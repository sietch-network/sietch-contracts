// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  IListViews
/// @notice The view of the list contract that the root contract's constructor reads (ADR-101
///         section 10, "Views"). It stands apart from `ISanctionsList`, whose callers ask
///         one question only.
interface IListViews {
    /// @notice The root contract given to the list contract at its deployment.
    function rootContract() external view returns (address);
}
