// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  IVaultViews
/// @notice The views of a vault that the root contract's constructor reads (SIE-256 rule 23,
///         ADR-101 section 10, "Views").
interface IVaultViews {
    /// @notice The asset number given at deployment.
    function asset() external view returns (uint64);

    /// @notice The list contract given at deployment.
    function listContract() external view returns (address);
}
