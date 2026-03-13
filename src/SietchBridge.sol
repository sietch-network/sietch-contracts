// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {
    OwnableUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {
    PausableUpgradeable
} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ISietchVerifier} from "./interfaces/ISietchVerifier.sol";

/// @title SietchBridge
/// @notice Ethereum-side bridge for the Sietch privacy network.
///         Locks ETH on deposit, releases ETH on valid ZK burn-proof withdrawal.
/// @dev    UUPS-upgradeable (ADR-002). Tiered withdrawal fees (ADR-018).
///         Emergency pause (ADR-015). Escape hatch activates automatically if the
///         state root is not updated within ESCAPE_HATCH_DELAY.
contract SietchBridge is
    UUPSUpgradeable,
    OwnableUpgradeable,
    PausableUpgradeable,
    ReentrancyGuard
{
    // ── Events ──────────────────────────────────────────────────────────

    event Deposit(
        address indexed depositor, uint256 amount, bytes32 commitment, bytes32 sietchOwner
    );
    event Withdrawal(
        bytes32 indexed nullifier, uint256 amount, address indexed recipient, uint256 fee
    );
    event EmergencyWithdrawal(
        address indexed depositor, uint256 amount, uint256 indexed depositIndex
    );
    event StateRootUpdated(bytes32 indexed oldRoot, bytes32 indexed newRoot);
    event TreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);
    event StateRootUpdaterUpdated(address indexed oldUpdater, address indexed newUpdater);

    // ── Errors ──────────────────────────────────────────────────────────

    error ZeroDeposit();
    error ZeroOwner();
    error InvalidProof();
    error UnknownRoot(bytes32 root);
    error NullifierAlreadySpent(bytes32 nullifier);
    error WithdrawalExceedsBalance(uint256 requested, uint256 available);
    error TransferFailed();
    error ZeroAddress();
    error Unauthorized();
    error EscapeHatchNotActive();
    error DepositAlreadyClaimed(uint256 index);
    error InvalidDepositIndex(uint256 index);

    // ── Types ───────────────────────────────────────────────────────────

    struct DepositRecord {
        address depositor;
        uint256 amount;
        bytes32 sietchOwner;
        bool emergencyClaimed;
    }

    // ── Constants ───────────────────────────────────────────────────────

    uint32 public constant ROOT_HISTORY_SIZE = 100;

    // ── State ───────────────────────────────────────────────────────────

    ISietchVerifier public verifier;
    address public treasury;
    address public stateRootUpdater;
    bytes32 public stateRoot;
    mapping(bytes32 => bool) public nullifiers;

    mapping(uint256 => DepositRecord) public depositRecords;
    uint256 public depositCount;
    uint256 public lastStateRootUpdate;

    /// @notice Ring buffer of recent Merkle state roots. Withdrawals may
    ///         reference any root in this history, eliminating the race
    ///         between proof generation and on-chain submission.
    bytes32[ROOT_HISTORY_SIZE] public rootHistory;
    uint32 public currentRootIndex;

    // ── Fee constants ───────────────────────────────────────────────────

    uint256 private constant BPS = 10_000;
    uint256 private constant TIER_1_MAX = 2 ether;
    uint256 private constant TIER_2_MAX = 10 ether;
    uint256 private constant TIER_3_MAX = 50 ether;
    uint256 private constant TIER_4_MAX = 500 ether;
    uint256 private constant RATE_TIER_1 = 50; // 0.50%
    uint256 private constant RATE_TIER_2 = 40; // 0.40%
    uint256 private constant RATE_TIER_3 = 30; // 0.30%
    uint256 private constant RATE_TIER_4 = 20; // 0.20%
    uint256 private constant RATE_TIER_5 = 15; // 0.15%

    uint256 public constant ESCAPE_HATCH_DELAY = 7 days;

    // ── Initializer (replaces constructor for UUPS) ─────────────────────

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        address _owner,
        address _verifier,
        address _treasury,
        address _stateRootUpdater
    ) external initializer {
        if (_verifier == address(0) || _treasury == address(0) || _stateRootUpdater == address(0)) {
            revert ZeroAddress();
        }

        __Ownable_init(_owner);
        __Pausable_init();
        verifier = ISietchVerifier(_verifier);
        treasury = _treasury;
        stateRootUpdater = _stateRootUpdater;
        lastStateRootUpdate = block.timestamp;
    }

    // ── Deposit ─────────────────────────────────────────────────────────

    /// @notice Deposit ETH into the bridge. The watcher picks up the event
    ///         and mints pETH on the Sietch chain.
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

        bytes32 commitment =
            keccak256(abi.encodePacked(msg.sender, msg.value, block.number, block.timestamp));

        uint256 index = depositCount++;
        depositRecords[index] = DepositRecord({
            depositor: msg.sender,
            amount: msg.value,
            sietchOwner: sietchOwner,
            emergencyClaimed: false
        });

        emit Deposit(msg.sender, msg.value, commitment, sietchOwner);
    }

    // ── Withdrawal ──────────────────────────────────────────────────────

    /// @notice Withdraw ETH by presenting a valid ZK burn proof.
    /// @param proof          Groth16 proof bytes.
    /// @param nullifier      Burn nullifier (prevents double-spend).
    /// @param merkleRoot     The Merkle root the proof was generated against.
    ///                       Must be present in the root history ring buffer.
    /// @param amount         Withdrawal amount in wei (before fee).
    /// @param recipient      ETH address to receive funds.
    function withdraw(
        bytes calldata proof,
        bytes32 nullifier,
        bytes32 merkleRoot,
        uint256 amount,
        address recipient
    ) external nonReentrant whenNotPaused {
        if (nullifiers[nullifier]) revert NullifierAlreadySpent(nullifier);
        if (!isKnownRoot(merkleRoot)) revert UnknownRoot(merkleRoot);
        if (amount > address(this).balance) {
            revert WithdrawalExceedsBalance(amount, address(this).balance);
        }

        uint256[4] memory publicInputs =
            [uint256(nullifier), uint256(merkleRoot), amount, uint256(uint160(recipient))];

        if (!verifier.verifyProof(proof, publicInputs)) revert InvalidProof();

        nullifiers[nullifier] = true;

        uint256 fee = calculateFee(amount);
        uint256 payout = amount - fee;

        (bool payoutOk,) = recipient.call{value: payout}("");
        if (!payoutOk) revert TransferFailed();

        if (fee > 0) {
            (bool feeOk,) = treasury.call{value: fee}("");
            if (!feeOk) revert TransferFailed();
        }

        emit Withdrawal(nullifier, amount, recipient, fee);
    }

    // ── Escape hatch (ADR-015) ──────────────────────────────────────────

    /// @notice Returns true when the escape hatch is active. Activates
    ///         automatically if the state root has not been updated within
    ///         ESCAPE_HATCH_DELAY, signalling potential ZK soundness failure.
    function escapeHatchActive() public view returns (bool) {
        if (lastStateRootUpdate == 0) return false;
        return block.timestamp > lastStateRootUpdate + ESCAPE_HATCH_DELAY;
    }

    /// @notice Emergency withdrawal using original deposit record. Available
    ///         only when the escape hatch is active. No fee is charged.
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

    // ── Fee calculation (ADR-018) ───────────────────────────────────────

    /// @notice Calculate the tiered withdrawal fee for a given amount.
    /// @param amount  Withdrawal amount in wei.
    /// @return fee    Fee in wei.
    function calculateFee(uint256 amount) public pure returns (uint256 fee) {
        uint256 rate;
        if (amount <= TIER_1_MAX) {
            rate = RATE_TIER_1;
        } else if (amount <= TIER_2_MAX) {
            rate = RATE_TIER_2;
        } else if (amount <= TIER_3_MAX) {
            rate = RATE_TIER_3;
        } else if (amount <= TIER_4_MAX) {
            rate = RATE_TIER_4;
        } else {
            rate = RATE_TIER_5;
        }
        fee = (amount * rate) / BPS;
    }

    // ── State root management ───────────────────────────────────────────

    /// @notice Update the Sietch Merkle state root. Called by the authorized
    ///         updater (validator set or relayer) after each finalized block.
    ///         Each new root is pushed into a ring buffer so that withdrawals
    ///         can reference any of the last ROOT_HISTORY_SIZE roots.
    function updateStateRoot(bytes32 _newRoot) external {
        if (msg.sender != stateRootUpdater) revert Unauthorized();
        bytes32 old = stateRoot;
        stateRoot = _newRoot;
        lastStateRootUpdate = block.timestamp;

        uint32 newIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        currentRootIndex = newIndex;
        rootHistory[newIndex] = _newRoot;

        emit StateRootUpdated(old, _newRoot);
    }

    /// @notice Check whether a root exists in the recent history.
    /// @param _root  The Merkle root to look up.
    /// @return       True if the root is in the ring buffer.
    function isKnownRoot(bytes32 _root) public view returns (bool) {
        if (_root == bytes32(0)) return false;
        uint32 i = currentRootIndex;
        do {
            if (rootHistory[i] == _root) return true;
            if (i == 0) {
                i = ROOT_HISTORY_SIZE;
            }
            i--;
        } while (i != currentRootIndex);
        return false;
    }

    // ── Admin ───────────────────────────────────────────────────────────

    function setTreasury(address _treasury) external onlyOwner {
        if (_treasury == address(0)) revert ZeroAddress();
        address old = treasury;
        treasury = _treasury;
        emit TreasuryUpdated(old, _treasury);
    }

    function setStateRootUpdater(address _updater) external onlyOwner {
        if (_updater == address(0)) revert ZeroAddress();
        address old = stateRootUpdater;
        stateRootUpdater = _updater;
        emit StateRootUpdaterUpdated(old, _updater);
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }

    // ── UUPS upgrade authorization ──────────────────────────────────────

    function _authorizeUpgrade(address) internal override onlyOwner {}

    // ── Receive ─────────────────────────────────────────────────────────

    receive() external payable {}
}
