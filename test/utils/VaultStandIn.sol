// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// Stands in for a vault in the root contract's list. It shows the asset and the list
/// contract that it is given. `run` makes several calls inside one call, so that a test can
/// see what holds within one transaction: every call that a Forge test makes itself is a
/// transaction of its own. A stand-in that is not in the list is a stranger that can do the
/// same.
contract VaultStandIn {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct Result {
        bool accepted;
        bytes answer;
    }

    uint64 public asset;
    address public listContract;

    constructor(uint64 asset_, address listContract_) {
        asset = asset_;
        listContract = listContract_;
    }

    /// Makes the calls in order, with this contract as their caller. A refused call does not
    /// stop the ones after it.
    function run(Call[] calldata calls) external returns (Result[] memory results) {
        results = new Result[](calls.length);
        for (uint256 place = 0; place < calls.length; ++place) {
            (results[place].accepted, results[place].answer) =
                calls[place].target.call{value: calls[place].value}(calls[place].data);
        }
    }
}
