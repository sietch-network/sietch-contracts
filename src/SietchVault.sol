// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IRootContract} from "./interfaces/IRootContract.sol";
import {PinnedCode} from "./lib/PinnedCode.sol";

/// @title  SietchVault
/// @notice Holds one asset of one generation (SIE-258). One contract for token vaults and
///         the ETH vault: the token address decides.
/// @dev    This is the frame only: what is fixed at deployment, the two stored values (the
///         deposit fee and the cap), and the views. Nothing here changes a stored value
///         after deployment: the votes that do come with SIE-416. It takes no deposit and
///         no ETH yet, and it must not be deployed before it asks the list contract about
///         depositors (SIE-414).
///         It has no owner, no proxy, no upgrade, no payable function, no receive, no
///         fallback and no call that runs several calls in one.
contract SietchVault {
    /// What the constructor is given. All of it is fixed at deployment except `cap`, which
    /// is only the start value of the stored cap. Amounts are in the asset's smallest unit.
    struct Setup {
        // The asset number, as at offset 12 of the deposit record.
        uint64 asset;
        // The ERC-20 token. The zero address makes this the ETH vault.
        address token;
        uint16 generation;
        // The cap at the start (SIE-258 rule 2).
        uint96 cap;
        uint96 largestQuickPayment;
        uint96 largestSmallRequest;
        // Deployed after the vaults, so the constructor only keeps the address.
        address rootContract;
        address feePot;
        address listContract;
        address slhDsaVerifier;
        bytes32 slhDsaVerifierCodeHash;
    }

    /// The minimum deposit is one such part of the cap in force (SIE-258 rule 3).
    uint96 internal constant CAP_PARTS = 100_000;

    uint64 internal immutable ASSET;
    address internal immutable TOKEN;
    uint16 internal immutable GENERATION;
    uint96 internal immutable LARGEST_QUICK_PAYMENT;
    uint96 internal immutable LARGEST_SMALL_REQUEST;
    IRootContract internal immutable ROOT_CONTRACT;
    address internal immutable FEE_POT;
    address internal immutable LIST_CONTRACT;
    address internal immutable SLH_DSA_VERIFIER;

    /// The deposit fee in force, in steps of 0.01%: 0 at launch (SIE-258 rule 9). It stands
    /// in ordinary storage and not in the code, because a wallet reads it by a storage
    /// path (SIE-258 rule 22).
    uint16 internal _depositFee = 0;

    /// The cap in force: the most of users' money that the vault holds, in the asset's
    /// smallest unit. What the constructor writes is only the start value. It stands in
    /// ordinary storage and not in the code, because a vote can raise it (SIE-258 rule 2)
    /// and a wallet reads it by a storage path (SIE-258 rule 22).
    uint96 internal _cap;

    /// @dev Reverts with an error of `PinnedCode` unless the verifier holds exactly the
    ///      code with the expected hash.
    constructor(Setup memory setup) {
        PinnedCode.check(setup.slhDsaVerifier, setup.slhDsaVerifierCodeHash);

        ASSET = setup.asset;
        TOKEN = setup.token;
        GENERATION = setup.generation;
        LARGEST_QUICK_PAYMENT = setup.largestQuickPayment;
        LARGEST_SMALL_REQUEST = setup.largestSmallRequest;
        ROOT_CONTRACT = IRootContract(setup.rootContract);
        FEE_POT = setup.feePot;
        LIST_CONTRACT = setup.listContract;
        SLH_DSA_VERIFIER = setup.slhDsaVerifier;

        _cap = setup.cap;
    }

    /// @notice The asset number given at deployment.
    function asset() external view returns (uint64) {
        return ASSET;
    }

    /// @notice The list contract given at deployment.
    function listContract() external view returns (address) {
        return LIST_CONTRACT;
    }

    /// @notice The fee pot given at deployment.
    function feePot() external view returns (address) {
        return FEE_POT;
    }

    /// @notice The terms of this vault, in the order of ADR-101 section 10, "Views".
    /// @dev    Reverts while the root contract cannot be asked for the credit price.
    /// @return cap The cap in force: the most of users' money that the vault holds.
    /// @return largestQuickPayment The most that one Quick payment pays.
    /// @return largestSmallRequest The largest request that counts as small.
    /// @return depositFee The fee in force, in steps of 0.01%.
    /// @return creditPrice Wei for one credit, read from the root contract at this call.
    /// @return minimumDeposit The least that a deposit without a pack must credit, worked
    ///         out from the cap in force at this call.
    function terms()
        external
        view
        returns (
            uint96 cap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        )
    {
        return (
            _cap,
            LARGEST_QUICK_PAYMENT,
            LARGEST_SMALL_REQUEST,
            _depositFee,
            ROOT_CONTRACT.creditPrice(),
            _minimumDeposit()
        );
    }

    /// The least that a deposit without a pack must credit: one part in `CAP_PARTS` of the
    /// cap in force, rounded up to a whole unit (SIE-258 rule 3). It is worked out at each
    /// use and never stored.
    function _minimumDeposit() internal view returns (uint96 minimumDeposit) {
        uint96 cap = _cap;
        minimumDeposit = cap / CAP_PARTS;
        if (cap % CAP_PARTS != 0) ++minimumDeposit;
    }
}
