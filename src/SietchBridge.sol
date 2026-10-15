// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {
    Ownable2StepUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {
    PausableUpgradeable
} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {EnumerableSet} from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ISietchVerifier} from "./interfaces/ISietchVerifier.sol";
import {BlsVerifier} from "./lib/BlsVerifier.sol";
import {RootAttestationDigest} from "./lib/RootAttestationDigest.sol";
import {SealedRootDigest} from "./lib/SealedRootDigest.sol";
import {SietchValidatorSet} from "./SietchValidatorSet.sol";

/// @title SietchBridge
/// @notice Ethereum-side bridge for the Sietch privacy network.
///         Locks ETH or whitelisted ERC-20 on deposit, releases the same asset
///         on a valid ZK burn proof plus a BLS-threshold root attestation
///         signed by the Sietch consensus committee (SIE-191).
/// @dev    UUPS-upgradeable (ADR-002). Deposit-side fee for ETH: 15 bps protocol
///         fee plus a dynamic absolute exit reserve (ADR-028). ERC-20 deposits
///         carry no exit reserve in v1 (USDT is a test fixture).
///         Emergency pause (ADR-015). The escape hatch opens when
///         `lastStateRootUpdate` is older than `ESCAPE_HATCH_DELAY`. That
///         clock is set in `initialize` and moves only when an attested
///         `withdraw` succeeds. A sealed-root withdraw does not move it, and
///         `SietchValidatorSet.rotate` does not move it. The hatch covers
///         ETH deposit records only. ERC-20 reclamation is out of scope for v1.
///
///         **SIE-191 cutover note**: the per-request M-of-N ECDSA relayer
///         attestation, the bridge-side root ring (`isKnownRoot`), and the
///         singleton state-root relayer thread are all gone. Each withdrawal
///         carries a single BLS aggregate signature over
///         `keccak256(domainTag, bridge, chainId, epoch, height, stateRoot)`,
///         verified directly via the EIP-2537 pairing precompile against the
///         pubkey held in `validatorSet`. Censorship now equals refusing to
///         finalize a Sietch block, which is loud and slashable.
contract SietchBridge is
    UUPSUpgradeable,
    Ownable2StepUpgradeable,
    PausableUpgradeable,
    ReentrancyGuard
{
    using EnumerableSet for EnumerableSet.AddressSet;
    using SafeERC20 for IERC20;

    /* Events */

    /// @notice Token-tagged deposit event (ADR-030). For native ETH, `token` is address(0).
    /// @dev    `sietchOwner` is the depositor's Sietch owner public key (BN254 scalar).
    ///         It is already part of the calldata for both `deposit` and `depositERC20`,
    ///         so emitting it adds no privacy leak versus tx introspection. Watchers
    ///         and indexers consume it to mint shielded notes uniformly across assets.
    event Deposit(
        address indexed token,
        address indexed depositor,
        uint256 amount,
        bytes32 commitment,
        bytes32 sietchOwner,
        uint256 nonce
    );

    /// @notice Token-tagged withdrawal event (ADR-030). For native ETH, `token` is address(0).
    event Withdrawal(
        address indexed token, address indexed recipient, uint256 amount, bytes32 nullifier
    );

    event AssetListed(address indexed token, uint256 indexed assetIndex);
    event AssetDelisted(address indexed token, uint256 indexed assetIndex);

    event EmergencyWithdrawal(
        address indexed depositor, uint256 amount, uint256 indexed depositIndex
    );
    event TreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
    event VerifierSet(address indexed verifier);
    event ValidatorSetUpdated(address indexed oldSet, address indexed newSet);
    event ExitReserveRateUpdated(uint256 oldRate, uint256 newRate);
    event SponsorReimbursed(address indexed sponsor, uint256 reimbursed, uint256 gasCost);
    event ReserveTopUp(address indexed sender, uint256 amount);
    /// @notice Emitted on every successful withdrawal so explorers can
    ///         reconstruct (height, epoch, stateRoot) without re-decoding
    ///         calldata. Replaces the v1 `StateRootUpdated` indexer feed.
    event RootAttested(uint256 indexed epoch, uint64 indexed height, bytes32 indexed stateRoot);
    /// @notice The final root of sealed Sietch commitment tree `treeId` is
    ///         now a permanent withdraw anchor (ADR-032).
    event SealedRootRegistered(
        uint32 indexed treeId, bytes32 indexed root, uint64 sealHeight, uint256 epoch
    );

    /* Errors */

    error ZeroDeposit();
    error ZeroOwner();
    error ZeroRoot();
    error InvalidProof();
    error NullifierAlreadySpent(bytes32 nullifier);
    error WithdrawalExceedsBalance(uint256 requested, uint256 available);
    error TransferFailed();
    error ZeroAddress();
    error Unauthorized();
    error EscapeHatchNotActive();
    error DepositAlreadyClaimed(uint256 index);
    error InvalidDepositIndex(uint256 index);
    error DepositTooSmall();
    error AssetNotWhitelisted(address token);
    error AssetIndexConflict(uint256 idx, address existing, address proposed);
    error TokenResolutionInvalid();
    error InvalidAttestation();
    error EpochMismatch(uint256 expected, uint256 got);
    error SealedTreeOutOfOrder(uint32 expected, uint32 got);
    error SealedRootAlreadyRegistered(bytes32 root);

    /* Types */

    struct DepositRecord {
        address depositor;
        uint256 amount;
        bytes32 sietchOwner;
        bool emergencyClaimed;
    }

    /// @notice 15 bps (0.15%) protocol fee charged on every ETH deposit.
    uint256 public constant PROTOCOL_FEE_BPS = 15;
    uint256 public constant BPS = 10_000;

    /// @notice Indices `[0, RESERVED_PROTOCOL_RANGE)` are reserved for protocol-controlled
    ///         assets (ADR-030 §3). Listing into the reserved range is owner-only.
    uint256 public constant RESERVED_PROTOCOL_RANGE = 16;

    ISietchVerifier public verifier;
    address public treasury;
    /// @notice Legacy v1 relayer set. Retained as a sealed storage slot post
    ///         SIE-191 cutover so the upgrade does not corrupt downstream
    ///         storage layout. **Not read** by the new withdraw path.
    EnumerableSet.AddressSet internal _relayers;
    /// @notice Highest finalized state root the bridge has accepted via a
    ///         BLS-attested withdrawal. Maintained as an event-feed shortcut
    ///         for explorers; the consensus-of-truth is the validator set.
    bytes32 public stateRoot;
    mapping(bytes32 => bool) public nullifiers;

    mapping(uint256 => DepositRecord) public depositRecords;
    uint256 public depositCount;
    /// @notice Wall-clock of the last state-root advance (any successful
    ///         withdrawal updates this) -- gates the escape hatch.
    uint256 public lastStateRootUpdate;

    /// @notice Pre-SIE-191 root ring buffer, sealed but kept to preserve
    ///         storage layout. Renamed to `_legacy*` so any caller that still
    ///         tries to read these slots gets a clear "not used" signal in
    ///         the ABI.
    bytes32[30_000] internal _legacyRootHistory;
    uint32 internal _legacyCurrentRootIndex;
    mapping(bytes32 => bool) internal _legacyKnownRoots;

    uint256 public exitReservePool;
    uint256 public exitReservePerDeposit;
    uint256 public totalReimbursed;
    uint256 public totalProtocolFees;

    uint256 public constant ESCAPE_HATCH_DELAY = 7 days;

    /* Multi-asset registry storage (ADR-030, appended in v2). */

    /// @notice Asset registry: token address -> protocol asset index. address(0) -> 1 (ETH).
    mapping(address => uint256) public assetIndex;
    /// @notice Reverse registry: asset index -> token address.
    mapping(uint256 => address) public assetByIndex;
    /// @notice Whitelist of tokens currently accepted for deposit. Withdrawal
    ///         remains possible for delisted tokens so existing notes stay spendable.
    mapping(address => bool) public assetWhitelist;
    /// @notice Per-deposit token tag, keyed by `bytes32(uint256(nonce))`.
    mapping(bytes32 => address) public depositToken;
    /// @notice Per-burn token tag, keyed by nullifier. Set on withdraw before transfer (CEI).
    mapping(bytes32 => address) public nullifierToken;
    /// @notice Sealed v1 relayer mapping. Retained for storage layout only.
    mapping(address => bool) internal _legacyIsRelayer;
    /// @notice Sealed v1 threshold/count. Retained for storage layout only.
    uint256 internal _legacyRelayerThreshold;
    uint256 internal _legacyRelayerCount;

    /* SIE-191 BLS attestation context. */

    /// @notice Validator-set mirror used to verify the BLS root attestation.
    SietchValidatorSet public validatorSet;

    /// @notice Domain tag stored at deploy time. Defaults to
    ///         `RootAttestationDigest.DEFAULT_DOMAIN_TAG`. Bumped only when
    ///         the digest layout itself changes.
    bytes32 public domainTag;

    /* ADR-032 sealed-tree registry. */

    /// @notice Final root of a sealed Sietch commitment tree -> `treeId + 1`
    ///         (0 = not registered). A registered root is a withdraw anchor
    ///         forever, independent of the validator-set epoch.
    mapping(bytes32 => uint256) public sealedRoots;
    /// @notice Number of registered sealed trees; the next registration must
    ///         carry this `treeId`.
    uint32 public sealedTreeCount;

    /// @dev Reduced to keep the post-SIE-191 storage layout aligned with the
    ///      pre-cutover snapshot tests. Slots consumed since: `validatorSet`,
    ///      `domainTag`, `sealedRoots`, `sealedTreeCount`.
    uint256[32] private _gap;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address _owner,
        address _verifier,
        address _treasury,
        address _validatorSet,
        uint256 _exitReservePerDeposit
    ) external initializer {
        if (
            _owner == address(0) || _verifier == address(0) || _treasury == address(0)
                || _validatorSet == address(0)
        ) {
            revert ZeroAddress();
        }

        __Ownable_init(_owner);
        __Ownable2Step_init();
        __Pausable_init();

        verifier = ISietchVerifier(_verifier);
        treasury = _treasury;
        validatorSet = SietchValidatorSet(_validatorSet);
        domainTag = RootAttestationDigest.DEFAULT_DOMAIN_TAG;
        lastStateRootUpdate = block.timestamp;
        exitReservePerDeposit = _exitReservePerDeposit;

        assetIndex[address(0)] = 1;
        assetByIndex[1] = address(0);
        assetWhitelist[address(0)] = true;
        emit AssetListed(address(0), 1);

        emit VerifierSet(_verifier);
        emit ValidatorSetUpdated(address(0), _validatorSet);
    }

    /// @notice Deposit ETH into the bridge. Deducts a 15 bps protocol fee
    ///         (sent to treasury) and an absolute exit reserve (pooled in this
    ///         contract). The watcher uses the emitted `amount` (post-fee, post-reserve
    ///         principal) plus the indexed `token = address(0)` to mint a pETH note.
    /// @param  sietchOwner  The depositor's Sietch owner public key.
    function deposit(bytes32 sietchOwner) external payable {
        if (msg.value == 0) revert ZeroDeposit();
        if (sietchOwner == bytes32(0)) revert ZeroOwner();

        uint256 protocolFee = (msg.value * PROTOCOL_FEE_BPS) / BPS;
        uint256 reserve = exitReservePerDeposit;
        if (msg.value < protocolFee + reserve) revert DepositTooSmall();

        uint256 principal = msg.value - protocolFee - reserve;

        totalProtocolFees += protocolFee;
        exitReservePool += reserve;

        bytes32 commitment;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, shl(96, caller()))
            mstore(add(ptr, 20), principal)
            mstore(add(ptr, 52), number())
            mstore(add(ptr, 84), timestamp())
            commitment := keccak256(ptr, 116)
        }

        uint256 index = depositCount++;
        depositRecords[index] = DepositRecord({
            depositor: msg.sender,
            amount: principal,
            sietchOwner: sietchOwner,
            emergencyClaimed: false
        });
        depositToken[bytes32(index)] = address(0);

        emit Deposit(address(0), msg.sender, principal, commitment, sietchOwner, index);

        if (protocolFee > 0) {
            (bool feeOk,) = treasury.call{value: protocolFee}("");
            if (!feeOk) revert TransferFailed();
        }
    }

    /// @notice Deposit a whitelisted ERC-20 into the bridge. The user must have
    ///         pre-computed the Sietch commitment client-side (poseidon over
    ///         asset_id, owner, value, blinding). v1 charges no protocol fee
    ///         and reserves no gas for ERC-20 deposits; the bridge only escrows
    ///         the principal.
    /// @dev    USDT-style tokens that omit the bool return value are tolerated
    ///         through `SafeERC20`. CEI: bookkeeping precedes the external call;
    ///         `nonReentrant` guards against tokens with malicious callbacks.
    /// @param  token        Listed ERC-20 token address.
    /// @param  amount       Number of token base units to lock.
    /// @param  commitment   Off-chain-computed Sietch commitment.
    /// @param  sietchOwner  Depositor's Sietch owner public key (BN254 scalar).
    ///                      Emitted in the `Deposit` event so the watcher can
    ///                      reconstruct the shielded note without an extra RPC.
    function depositERC20(address token, uint256 amount, bytes32 commitment, bytes32 sietchOwner)
        external
        nonReentrant
    {
        if (token == address(0)) revert AssetNotWhitelisted(token);
        if (!assetWhitelist[token]) revert AssetNotWhitelisted(token);
        if (amount == 0) revert ZeroDeposit();
        if (commitment == bytes32(0)) revert ZeroOwner();
        if (sietchOwner == bytes32(0)) revert ZeroOwner();

        uint256 index = depositCount++;
        depositToken[bytes32(index)] = token;

        emit Deposit(token, msg.sender, amount, commitment, sietchOwner, index);

        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
    }

    /// @notice Register the final root of sealed Sietch tree `treeId`
    ///         (ADR-032). Permissionless: any relayer may submit the quorum
    ///         signature. Trees register in order, with no gaps.
    /// @param  treeId      Must equal `sealedTreeCount`.
    /// @param  root        Final root of the sealed tree (big-endian, as in
    ///                     the burn proof's `merkleRoot`).
    /// @param  sealHeight  Sietch height of the block that sealed the tree.
    /// @param  epoch       Validator-set epoch of the signature; must equal
    ///                     `validatorSet.epoch()`.
    /// @param  blsAggSig   EIP-2537 G1 aggregate over `SealedRootDigest.digest(...)`.
    function registerSealedRoot(
        uint32 treeId,
        bytes32 root,
        uint64 sealHeight,
        uint256 epoch,
        bytes calldata blsAggSig
    ) external {
        if (root == bytes32(0)) revert ZeroRoot();
        if (sealedRoots[root] != 0) revert SealedRootAlreadyRegistered(root);
        uint32 expected = sealedTreeCount;
        if (treeId != expected) revert SealedTreeOutOfOrder(expected, treeId);

        SietchValidatorSet vs = validatorSet;
        uint256 currentEpoch = vs.epoch();
        if (currentEpoch != epoch) revert EpochMismatch(currentEpoch, epoch);
        bytes32 message =
            SealedRootDigest.digest(address(this), block.chainid, epoch, treeId, sealHeight, root);
        if (!BlsVerifier.verify(message, blsAggSig, vs.aggPubkey())) {
            revert InvalidAttestation();
        }

        sealedRoots[root] = uint256(treeId) + 1;
        sealedTreeCount = expected + 1;
        emit SealedRootRegistered(treeId, root, sealHeight, epoch);
    }

    /// @notice Withdraw ETH or ERC-20 by presenting a valid ZK burn proof and
    ///         a BLS-threshold root attestation over the Sietch state root the
    ///         proof was built against (SIE-191).
    /// @dev    ADR-032: if `merkleRoot` is a registered sealed root, the
    ///         attestation arguments are ignored and no pairing runs. That
    ///         path leaves `stateRoot` and `lastStateRootUpdate` untouched, so
    ///         the public root never moves backwards and sealed withdrawals do
    ///         not reset the escape-hatch clock.
    /// @dev    Sponsored ETH withdrawals (caller != recipient) reimburse gas
    ///         from the reserve pool; ERC-20 withdrawals carry no reimbursement
    ///         in v1. ERC-20 token transfers always use `SafeERC20.safeTransfer`.
    /// @param  proof         Halo2 burn proof bytes.
    /// @param  publicInputs  `[nullifier, merkleRoot, amount, recipient]` (I2: arity unchanged).
    /// @param  token         User-asserted asset; `address(0)` denotes native ETH.
    /// @param  height        Sietch finalized block height the attestation binds to.
    /// @param  epoch         Validator-set epoch the attestation was produced under.
    ///                       Must equal `validatorSet.epoch()` at execution time.
    /// @param  blsAggSig     EIP-2537 uncompressed G1 BLS aggregate signature
    ///                       (128 bytes) over the canonical
    ///                       `RootAttestationDigest.digest(...)`.
    function withdraw(
        bytes calldata proof,
        uint256[4] calldata publicInputs,
        address token,
        uint64 height,
        uint256 epoch,
        bytes calldata blsAggSig
    ) external nonReentrant whenNotPaused {
        uint256 gasStart = gasleft();

        bytes32 nullifier = bytes32(publicInputs[0]);
        bytes32 merkleRoot = bytes32(publicInputs[1]);
        uint256 amount = publicInputs[2];
        address recipient = address(uint160(publicInputs[3]));

        if (recipient == address(0)) revert ZeroAddress();
        if (merkleRoot == bytes32(0)) revert ZeroRoot();
        if (nullifiers[nullifier]) revert NullifierAlreadySpent(nullifier);

        if (token != address(0) && assetIndex[token] == 0) {
            revert TokenResolutionInvalid();
        }

        bool sealedAnchor = sealedRoots[merkleRoot] != 0;
        if (!sealedAnchor) _verifyRootAttestation(merkleRoot, height, epoch, blsAggSig);

        if (token == address(0)) {
            uint256 principal = address(this).balance - exitReservePool;
            if (amount > principal) revert WithdrawalExceedsBalance(amount, principal);
        } else {
            uint256 bal = IERC20(token).balanceOf(address(this));
            if (amount > bal) revert WithdrawalExceedsBalance(amount, bal);
        }

        if (!verifier.verifyProof(proof, publicInputs)) revert InvalidProof();

        nullifiers[nullifier] = true;
        nullifierToken[nullifier] = token;
        if (!sealedAnchor) {
            stateRoot = merkleRoot;
            lastStateRootUpdate = block.timestamp;
            emit RootAttested(epoch, height, merkleRoot);
        }

        uint256 reimbursement = 0;
        uint256 gasCost = 0;
        if (token == address(0) && msg.sender != recipient) {
            uint256 gasUsed = gasStart - gasleft() + 50_000;
            gasCost = gasUsed * tx.gasprice;
            uint256 pool = exitReservePool;
            reimbursement = gasCost < pool ? gasCost : pool;
            if (reimbursement > 0) {
                exitReservePool = pool - reimbursement;
                totalReimbursed += reimbursement;
            }
        }

        if (token == address(0)) {
            (bool payoutOk,) = recipient.call{value: amount}("");
            if (!payoutOk) revert TransferFailed();

            if (msg.sender != recipient) {
                if (reimbursement > 0) {
                    (bool reimburseOk,) = msg.sender.call{value: reimbursement}("");
                    if (!reimburseOk) revert TransferFailed();
                }
                emit SponsorReimbursed(msg.sender, reimbursement, gasCost);
            }
        } else {
            IERC20(token).safeTransfer(recipient, amount);
        }

        emit Withdrawal(token, recipient, amount, nullifier);
    }

    /// @notice Pull the current validator-set committee key & epoch and run the
    ///         EIP-2537 pairing check over the attestation digest.
    /// @dev    Out-of-band requirement: validators MUST stop emitting
    ///         attestations under the *old* key the moment a `rotate(...)` tx
    ///         lands. Attestations served under the wrong epoch fail here
    ///         loudly with `EpochMismatch` rather than wasting gas on the
    ///         pairing precompile.
    function _verifyRootAttestation(
        bytes32 root,
        uint64 height,
        uint256 epoch,
        bytes calldata blsAggSig
    ) internal view {
        SietchValidatorSet vs = validatorSet;
        uint256 currentEpoch = vs.epoch();
        if (currentEpoch != epoch) revert EpochMismatch(currentEpoch, epoch);

        bytes32 message = RootAttestationDigest.digest(
            domainTag, address(this), block.chainid, epoch, height, root
        );

        bytes memory pubkey = vs.aggPubkey();
        if (!BlsVerifier.verify(message, blsAggSig, pubkey)) {
            revert InvalidAttestation();
        }
    }

    /// @notice True once `ESCAPE_HATCH_DELAY` has passed since the last
    ///         attested withdrawal. `lastStateRootUpdate == 0` keeps the
    ///         hatch closed. Validator-set rotation does not reset the clock.
    // slither-disable-next-line incorrect-equality,timestamp
    function escapeHatchActive() public view returns (bool) {
        if (lastStateRootUpdate == 0) return false;
        return block.timestamp > lastStateRootUpdate + ESCAPE_HATCH_DELAY;
    }

    /// @notice Emergency ETH withdrawal using the original deposit record.
    ///         ERC-20 deposits do not populate `depositRecords` in v1 and
    ///         therefore cannot be reclaimed through this path.
    function emergencyWithdraw(uint256 depositIndex) external nonReentrant {
        if (!escapeHatchActive()) revert EscapeHatchNotActive();
        if (depositIndex >= depositCount) revert InvalidDepositIndex(depositIndex);

        DepositRecord storage record = depositRecords[depositIndex];
        if (record.emergencyClaimed) revert DepositAlreadyClaimed(depositIndex);
        if (record.depositor != msg.sender) revert Unauthorized();

        record.emergencyClaimed = true;

        if (record.amount > address(this).balance) {
            revert WithdrawalExceedsBalance(record.amount, address(this).balance);
        }

        (bool ok,) = msg.sender.call{value: record.amount}("");
        if (!ok) revert TransferFailed();

        emit EmergencyWithdrawal(msg.sender, record.amount, depositIndex);
    }

    function topUpReserve() external payable {
        exitReservePool += msg.value;
        emit ReserveTopUp(msg.sender, msg.value);
    }

    function availablePrincipal() external view returns (uint256) {
        return address(this).balance - exitReservePool;
    }

    function reserveHealth()
        external
        view
        returns (uint256 pool, uint256 perDeposit, uint256 reimbursed)
    {
        return (exitReservePool, exitReservePerDeposit, totalReimbursed);
    }

    function setExitReserveRate(uint256 _newRate) external onlyOwner {
        uint256 old = exitReservePerDeposit;
        exitReservePerDeposit = _newRate;
        emit ExitReserveRateUpdated(old, _newRate);
    }

    /// @notice Owner-only: point the bridge at a freshly-deployed
    ///         `SietchValidatorSet` after a hard committee migration. Routine
    ///         epoch bumps go through `validatorSet.rotate` directly; this
    ///         setter is reserved for cases where the validator-set contract
    ///         itself is replaced (e.g. owner-rotation to a multisig).
    function setValidatorSet(address _validatorSet) external onlyOwner {
        if (_validatorSet == address(0)) revert ZeroAddress();
        address old = address(validatorSet);
        validatorSet = SietchValidatorSet(_validatorSet);
        emit ValidatorSetUpdated(old, _validatorSet);
    }

    function setTreasury(address _treasury) external onlyOwner {
        if (_treasury == address(0)) revert ZeroAddress();
        address old = treasury;
        treasury = _treasury;
        emit TreasuryUpdated(old, _treasury);
    }

    /* Asset registry admin */

    /// @notice List a token under a chosen asset index. Indices below
    ///         `RESERVED_PROTOCOL_RANGE` are owner-gated for protocol-controlled
    ///         assets (ADR-030 §3). Idempotent re-listing of the same token is
    ///         allowed; collisions onto a different token revert.
    function setAsset(address token, uint256 indexHint) external onlyOwner {
        if (indexHint == 0) revert AssetIndexConflict(0, address(0), token);

        address existing = assetByIndex[indexHint];
        if (existing != address(0) && existing != token) {
            revert AssetIndexConflict(indexHint, existing, token);
        }

        uint256 prev = assetIndex[token];
        if (prev != 0 && prev != indexHint) {
            revert AssetIndexConflict(prev, token, token);
        }

        assetIndex[token] = indexHint;
        assetByIndex[indexHint] = token;
        assetWhitelist[token] = true;
        emit AssetListed(token, indexHint);
    }

    /// @notice Delist a token from the deposit whitelist. Existing notes for the
    ///         token remain spendable (withdraw path stays open) so users are
    ///         never trapped by a delisting.
    function delistAsset(address token) external onlyOwner {
        if (!assetWhitelist[token]) revert AssetNotWhitelisted(token);
        assetWhitelist[token] = false;
        emit AssetDelisted(token, assetIndex[token]);
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}
}
