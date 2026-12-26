// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {SanctionsQuestion} from "../../src/lib/SanctionsQuestion.sol";

/// Makes the internal library callable, so that a test can ask with a gas amount of its
/// choice.
contract SanctionsQuestionHarness {
    function ask(address list, address account) external view returns (SanctionsQuestion.Answer) {
        return SanctionsQuestion.ask(list, account);
    }
}
