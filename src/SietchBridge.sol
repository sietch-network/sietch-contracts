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
import {ISietchVerifier} from "./interfaces/ISietchVerifier.sol";

/// @title SietchBridge
/// @notice Ethereum-side bridge for the Sietch privacy network.
///         Locks ETH on deposit, releases ETH on valid ZK burn-proof withdrawal.
/// @dev    UUPS-upgradeable (ADR-002). Deposit-side fee: 15 bps protocol fee
///         plus a dynamic absolute exit reserve (ADR-028).
///         Emergency pause (ADR-015). Escape hatch activates automatically if the
///         state root is not updated within ESCAPE_HATCH_DELAY.
contract SietchBridge is
    UUPSUpgradeable,
    Ownable2StepUpgradeable,
    PausableUpgradeable,
    ReentrancyGuard
{
    using EnumerableSet for EnumerableSet.AddressSet;

    /* Events */

    event Deposit(
        address indexed depositor,
        uint256 principal,
        bytes32 commitment,
        bytes32 sietchOwner,
        uint256 protocolFee,
        uint256 exitReserve
    );
    event Withdrawal(
        bytes32 indexed nullifier, uint256 amount, address indexed recipient, uint256 fee
    );
    event EmergencyWithdrawal(
        address indexed depositor, uint256 amount, uint256 indexed depositIndex
    );
    event StateRootUpdated(bytes32 indexed oldRoot, bytes32 indexed newRoot);
    event TreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
    event RelayerAdded(address indexed relayer);
    event RelayerRemoved(address indexed relayer);
    event VerifierSet(address indexed verifier);
    event ExitReserveRateUpdated(uint256 oldRate, uint256 newRate);
    event SponsorReimbursed(address indexed sponsor, uint256 reimbursed, uint256 gasCost);
    event ReserveTopUp(address indexed sender, uint256 amount);

    /* Errors */

    error ZeroDeposit();
    error ZeroOwner();
    error ZeroRoot();
    error InvalidProof();
    error UnknownRoot(bytes32 root);
    error NullifierAlreadySpent(bytes32 nullifier);
    error WithdrawalExceedsBalance(uint256 requested, uint256 available);
    error TransferFailed();
    error ZeroAddress();
    error Unauthorized();
    error RelayerAlreadyExists(address relayer);
    error RelayerNotFound(address relayer);
    error EscapeHatchNotActive();
    error DepositAlreadyClaimed(uint256 index);
    error InvalidDepositIndex(uint256 index);
    error DepositTooSmall();

    /* Types */

    struct DepositRecord {
        address depositor;
        uint256 amount;
        bytes32 sietchOwner;
        bool emergencyClaimed;
    }

    /// @notice Number of historical roots retained in the ring buffer.
    ///         Raised from 1 000 to 30 000: at O(1) mapping lookup the history
    ///         depth costs nothing extra per withdraw(), so we can afford a much
    ///         wider window to tolerate proof-generation latency under high
    ///         concurrent-mint load on mainnet.
    uint32 public constant ROOT_HISTORY_SIZE = 30_000;

    /// @notice 15 bps (0.15%) protocol fee charged on every deposit.
    uint256 public constant PROTOCOL_FEE_BPS = 15;
    uint256 public constant BPS = 10_000;

    ISietchVerifier public verifier;
    address public treasury;
    /// @notice Set of addresses authorised to call `updateStateRoot`.
    ///         Replaces the former single `stateRootUpdater` address, allowing
    ///         multiple independent validator-relayers to submit roots without
    ///         sharing a private key or fighting over nonces.
    EnumerableSet.AddressSet internal _relayers;
    bytes32 public stateRoot;
    mapping(bytes32 => bool) public nullifiers;

    mapping(uint256 => DepositRecord) public depositRecords;
    uint256 public depositCount;
    uint256 public lastStateRootUpdate;

    /// @notice Ring buffer of recent Merkle state roots used for eviction
    ///         tracking only - sized to ROOT_HISTORY_SIZE so we know which
    ///         root to delete from `knownRoots` when the buffer wraps around.
    bytes32[ROOT_HISTORY_SIZE] public rootHistory;
    uint32 public currentRootIndex;

    /// @notice O(1) set of valid Merkle roots. A root is present here iff it
    ///         is within the last ROOT_HISTORY_SIZE updates. Populated by
    ///         `updateStateRoot` and evicted when the ring buffer wraps.
    mapping(bytes32 => bool) public knownRoots;

    /// @notice Pooled gas reserve balance accumulated from deposits.
    uint256 public exitReservePool;

    /// @notice Per-deposit absolute exit reserve in wei (governance-settable).
    ///         Set to 0 to disable pre-funding (useful when gas is free, e.g. devnet).
    uint256 public exitReservePerDeposit;

    /// @notice Cumulative gas reimbursed to sponsors over the lifetime of the contract.
    uint256 public totalReimbursed;

    /// @notice Cumulative protocol fees collected at deposit time.
    uint256 public totalProtocolFees;

    uint256 public constant ESCAPE_HATCH_DELAY = 7 days;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address _owner,
        address _verifier,
        address _treasury,
        address[] calldata _initialRelayers,
        uint256 _exitReservePerDeposit
    ) external initializer {
        if (_owner == address(0) || _verifier == address(0) || _treasury == address(0)) {
            revert ZeroAddress();
        }
        if (_initialRelayers.length == 0) revert ZeroAddress();

        __Ownable_init(_owner);
        __Ownable2Step_init();
        __Pausable_init();

        verifier = ISietchVerifier(_verifier);
        treasury = _treasury;
        lastStateRootUpdate = block.timestamp;
        exitReservePerDeposit = _exitReservePerDeposit;

        for (uint256 i = 0; i < _initialRelayers.length; i++) {
            if (_initialRelayers[i] == address(0)) revert ZeroAddress();
            if (!_relayers.add(_initialRelayers[i])) {
                revert RelayerAlreadyExists(_initialRelayers[i]);
            }
            emit RelayerAdded(_initialRelayers[i]);
        }

        emit VerifierSet(_verifier);
    }

    /// @notice Deposit ETH into the bridge. Deducts a 15 bps protocol fee
    ///         (sent to treasury) and an absolute exit reserve (pooled in this
    ///         contract). The watcher uses the emitted `principal` to determine
    ///         how much pETH to mint.
    /// @dev    Deposits are allowed even when the contract is paused so users
    ///         can still enter the system during an emergency.
    /// @param  sietchOwner  The depositor's Sietch owner public key (BN254 scalar
    ///                      field element). The watcher uses this to mint the pETH
    ///                      note with the correct owner, preserving privacy by
    ///                      avoiding any link between the ETH address and the
    ///                      Sietch identity.
    function deposit(bytes32 sietchOwner) external payable {
        if (msg.value == 0) revert ZeroDeposit();
        if (sietchOwner == bytes32(0)) revert ZeroOwner();

        uint256 protocolFee = (msg.value * PROTOCOL_FEE_BPS) / BPS;
        uint256 reserve = exitReservePerDeposit;
        if (msg.value < protocolFee + reserve) revert DepositTooSmall();

        uint256 principal = msg.value - protocolFee - reserve;

        // Effects before interactions (CEI).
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

        emit Deposit(msg.sender, principal, commitment, sietchOwner, protocolFee, reserve);

        // Interaction: send protocol fee to treasury after all state is settled.
        if (protocolFee > 0) {
            (bool feeOk,) = treasury.call{value: protocolFee}("");
            if (!feeOk) revert TransferFailed();
        }
    }

    /// @notice Withdraw ETH by presenting a valid ZK burn proof.
    /// @dev    When `msg.sender != recipient` (sponsored withdrawal), the caller is
    ///         reimbursed for gas from the exit reserve pool. Reimbursement is capped
    ///         at the available pool; the sponsor is never blocked if the pool is empty.
    ///         Gas measurement follows the same pattern as OZ MinimalForwarder / ERC-2771,
    ///         with a fixed 50 000 gas buffer for the tail of the function (ETH transfer +
    ///         event). Calibrate the buffer via `forge snapshot` if needed.
    /// @param proof          Groth16 proof bytes.
    /// @param nullifier      Burn nullifier (prevents double-spend).
    /// @param merkleRoot     The Merkle root the proof was generated against.
    ///                       Must be present in the root history ring buffer.
    /// @param amount         Withdrawal amount in wei.
    /// @param recipient      ETH address to receive funds.
    function withdraw(
        bytes calldata proof,
        bytes32 nullifier,
        bytes32 merkleRoot,
        uint256 amount,
        address recipient
    ) external nonReentrant whenNotPaused {
        uint256 gasStart = gasleft();

        if (recipient == address(0)) revert ZeroAddress();
        if (nullifiers[nullifier]) revert NullifierAlreadySpent(nullifier);
        if (!isKnownRoot(merkleRoot)) revert UnknownRoot(merkleRoot);

        uint256 principal = address(this).balance - exitReservePool;
        if (amount > principal) {
            revert WithdrawalExceedsBalance(amount, principal);
        }

        uint256[4] memory publicInputs =
            [uint256(nullifier), uint256(merkleRoot), amount, uint256(uint160(recipient))];

        if (!verifier.verifyProof(proof, publicInputs)) revert InvalidProof();

        // Effects: all state mutations before any external call (CEI).
        nullifiers[nullifier] = true;

        uint256 reimbursement = 0;
        uint256 gasCost = 0;
        if (msg.sender != recipient) {
            uint256 gasUsed = gasStart - gasleft() + 50_000;
            gasCost = gasUsed * tx.gasprice;
            uint256 pool = exitReservePool;
            reimbursement = gasCost < pool ? gasCost : pool;
            if (reimbursement > 0) {
                exitReservePool = pool - reimbursement;
                totalReimbursed += reimbursement;
            }
        }

        // Interactions: external calls after state is settled.
        (bool payoutOk,) = recipient.call{value: amount}("");
        if (!payoutOk) revert TransferFailed();

        if (msg.sender != recipient) {
            if (reimbursement > 0) {
                (bool reimburseOk,) = msg.sender.call{value: reimbursement}("");
                if (!reimburseOk) revert TransferFailed();
            }
            emit SponsorReimbursed(msg.sender, reimbursement, gasCost);
        }

        emit Withdrawal(nullifier, amount, recipient, 0);
    }

    /// @notice Returns true when the escape hatch is active. Activates
    ///         automatically if the state root has not been updated within
    ///         ESCAPE_HATCH_DELAY, signalling potential ZK soundness failure.
    // slither-disable-next-line incorrect-equality,timestamp
    function escapeHatchActive() public view returns (bool) {
        if (lastStateRootUpdate == 0) return false;
        return block.timestamp > lastStateRootUpdate + ESCAPE_HATCH_DELAY;
    }

    /// @notice Emergency withdrawal using original deposit record. Available
    ///         only when the escape hatch is active. No fee is charged.
    ///         Returns the principal (protocol fee and reserve are non-refundable).
    /// @param depositIndex  Index of the deposit to reclaim.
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

    /// @notice Add ETH to the exit reserve pool directly.
    ///         Callable by anyone - treasury, governance, or direct funding.
    function topUpReserve() external payable {
        exitReservePool += msg.value;
        emit ReserveTopUp(msg.sender, msg.value);
    }

    /// @notice ETH available for withdrawal (total balance minus the exit reserve pool).
    function availablePrincipal() external view returns (uint256) {
        return address(this).balance - exitReservePool;
    }

    /// @notice Snapshot of exit reserve accounting for monitoring.
    /// @return pool        Current pooled reserve balance.
    /// @return perDeposit  Per-deposit reserve rate.
    /// @return reimbursed  Cumulative gas reimbursed to sponsors.
    function reserveHealth()
        external
        view
        returns (uint256 pool, uint256 perDeposit, uint256 reimbursed)
    {
        return (exitReservePool, exitReservePerDeposit, totalReimbursed);
    }

    /// @notice Update the per-deposit exit reserve rate.
    /// @param _newRate  New absolute reserve amount in wei. Set to 0 to disable.
    function setExitReserveRate(uint256 _newRate) external onlyOwner {
        uint256 old = exitReservePerDeposit;
        exitReservePerDeposit = _newRate;
        emit ExitReserveRateUpdated(old, _newRate);
    }

    /// @notice Update the Sietch Merkle state root. Called by any authorised
    ///         relayer after each finalized Sietch block. Multiple relayers can
    ///         submit independently using distinct Ethereum keys - no nonce
    ///         conflicts, no single point of failure.
    ///         Each new root is added to the `knownRoots` mapping (O(1) lookup)
    ///         and pushed into the ring buffer. When the buffer wraps, the
    ///         evicted slot is deleted from the mapping to bound storage growth.
    function updateStateRoot(bytes32 _newRoot) external {
        if (!_relayers.contains(msg.sender)) revert Unauthorized();
        if (_newRoot == bytes32(0)) revert ZeroRoot();
        bytes32 old = stateRoot;
        stateRoot = _newRoot;
        lastStateRootUpdate = block.timestamp;

        uint32 newIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        currentRootIndex = newIndex;

        // Evict the root that is about to be overwritten before clobbering the slot.
        bytes32 evicted = rootHistory[newIndex];
        if (evicted != bytes32(0)) {
            delete knownRoots[evicted];
        }

        rootHistory[newIndex] = _newRoot;
        knownRoots[_newRoot] = true;

        emit StateRootUpdated(old, _newRoot);
    }

    /// @notice Check whether a root exists in the recent history.
    ///         O(1) - single mapping lookup, constant gas regardless of history depth.
    /// @param _root  The Merkle root to look up.
    /// @return       True if the root is within the last ROOT_HISTORY_SIZE updates.
    function isKnownRoot(bytes32 _root) public view returns (bool) {
        if (_root == bytes32(0)) return false;
        return knownRoots[_root];
    }

    /// @notice Replace the fee treasury address.
    /// @param _treasury  New treasury address (must not be zero).
    function setTreasury(address _treasury) external onlyOwner {
        if (_treasury == address(0)) revert ZeroAddress();
        address old = treasury;
        treasury = _treasury;
        emit TreasuryUpdated(old, _treasury);
    }

    /// @notice Add an address to the authorised relayer set.
    /// @param _relayer  Address to authorise (must not be zero or already present).
    function addRelayer(address _relayer) external onlyOwner {
        if (_relayer == address(0)) revert ZeroAddress();
        if (!_relayers.add(_relayer)) revert RelayerAlreadyExists(_relayer);
        emit RelayerAdded(_relayer);
    }

    /// @notice Remove an address from the authorised relayer set.
    /// @param _relayer  Address to de-authorise (must currently be in the set).
    function removeRelayer(address _relayer) external onlyOwner {
        if (!_relayers.remove(_relayer)) revert RelayerNotFound(_relayer);
        emit RelayerRemoved(_relayer);
    }

    /// @notice Returns true if `_relayer` is currently authorised to submit roots.
    function isRelayer(address _relayer) external view returns (bool) {
        return _relayers.contains(_relayer);
    }

    /// @notice Returns the full list of currently authorised relayer addresses.
    function relayers() external view returns (address[] memory) {
        return _relayers.values();
    }

    /// @notice Pause withdrawals. Deposits remain open.
    function pause() external onlyOwner {
        _pause();
    }

    /// @notice Unpause withdrawals.
    function unpause() external onlyOwner {
        _unpause();
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}

    uint256[44] private _gap;
}
