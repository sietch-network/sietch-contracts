// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";

import {RootChainStandIn} from "./utils/RootChainStandIn.sol";

/// The gas of recording 16 finished roots with the steps of ADR-116. If it did not fit
/// into one transaction, ADR-116 would have to be replaced. Run with `-vv` to read it.
///
/// The number is that of the stand-in, which emits no event and does no landing work: the
/// real call will cost more. It reads one slot of each root with its four times and one of
/// each parent, and writes the finishing time into the first.
///
/// The test runs in Forge's isolation mode, which the last line of this comment sets. There
/// a call that a test makes with `call` is a transaction of its own that finds every
/// storage slot cold, and `vm.lastFrameGas` gives its whole gas with the 21,000.
/// forge-config: default.isolate = true
contract RootFinishGasTest is Test {
    uint256 internal constant START = 1_800_000_000;
    /// What a transaction of 16,777,216 gas has left beside the 3,826,780 of the 14
    /// signatures of `landRoot` (SIE-257), rounded down.
    uint256 internal constant GAS_BESIDE_14_SIGNATURES = 12_900_000;

    function test_recording_16_finished_roots_in_one_transaction_fits_beside_14_signatures()
        public
    {
        RootChainStandIn chain = new RootChainStandIn();
        // An earlier stretch, so that no sum is 0.
        vm.warp(START);
        chain.hold(uint64(START + 3600));
        for (uint256 height = 1; height <= 16; ++height) {
            vm.warp(START + 7200 + height);
            chain.land();
            chain.confirm(height);
            chain.confirm(height);
            chain.confirm(height);
        }
        // Every root landed before this stretch began and its own wait is not over then: the
        // longest path of step 9, on which case (i) is worked out and case (ii) is taken.
        vm.warp(START + 10_800);
        chain.hold(uint64(START + 10_800 + 43_200));

        // The finishing time of the newest: 3 days and the 12 hours after its landing.
        vm.warp(START + 7200 + 16 + 259_200 + 43_200);
        assertEq(chain.finished(), 0);
        (bool recorded,) = address(chain).call(abi.encodeCall(RootChainStandIn.record, ()));
        Vm.Gas memory gas = vm.lastFrameGas();

        assertTrue(recorded);
        assertEq(chain.finished(), 16);
        assertEq(chain.finishedAt(1), START + 7200 + 1 + 259_200 + 43_200);
        assertEq(chain.finishedAt(16), START + 7200 + 16 + 259_200 + 43_200);
        console.log(
            "whole gas of recording 16 finished roots, no event and no landing work",
            gas.gasTotalUsed
        );
        assertLt(gas.gasTotalUsed, GAS_BESIDE_14_SIGNATURES);
    }
}
