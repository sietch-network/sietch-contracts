// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Script, console2} from "forge-std/Script.sol";

/// @title  SnapshotStorage
/// @notice Regenerates `test/snapshots/storage-layout.json` from the current
///         `SietchBridge` build by shelling out to `forge inspect SietchBridge
///         storage-layout --json`. Pair with `test/SietchBridgeStorageLayout.t.sol`
///         which asserts the live layout matches the committed snapshot.
/// @dev    The script uses `vm.ffi`, which is opt-in. Run with the `--ffi`
///         flag and a fresh build:
///
///         ```bash
///         forge build
///         forge script script/SnapshotStorage.s.sol --ffi
///         ```
///
///         The snapshot must only be regenerated when a UUPS storage-layout
///         change is intentional and is reviewed alongside the migration ADR
///         (PROSE_contract_fixes.md §4.7, H4).
contract SnapshotStorage is Script {
    /// @notice Path of the committed snapshot, relative to the project root.
    string internal constant SNAPSHOT_PATH = "test/snapshots/storage-layout.json";

    function run() external {
        string[] memory cmd = new string[](5);
        cmd[0] = "forge";
        cmd[1] = "inspect";
        cmd[2] = "SietchBridge";
        cmd[3] = "storage-layout";
        cmd[4] = "--json";

        bytes memory output = vm.ffi(cmd);
        require(output.length > 0, "SnapshotStorage: forge inspect returned empty output");

        string memory json = string(output);
        vm.writeFile(SNAPSHOT_PATH, json);

        console2.log("Wrote storage-layout snapshot:", SNAPSHOT_PATH);
        console2.log("Bytes:", output.length);
    }
}
