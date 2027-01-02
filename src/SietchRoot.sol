// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {ILeanSphincs} from "lean-sphincs/ILeanSphincs.sol";

import {IListViews} from "./interfaces/IListViews.sol";
import {IRootContract} from "./interfaces/IRootContract.sol";
import {IVaultViews} from "./interfaces/IVaultViews.sol";
import {BlobChain} from "./lib/BlobChain.sol";
import {NamedBlock} from "./lib/NamedBlock.sol";
import {PinnedCode} from "./lib/PinnedCode.sol";
import {RootFinish} from "./lib/RootFinish.sol";
import {RootLanding} from "./lib/RootLanding.sol";
import {RootMessage} from "./lib/RootMessage.sol";
import {RootRequests} from "./lib/RootRequests.sol";
import {ValidatorApproval} from "./lib/ValidatorApproval.sol";
import {ValidatorSeats} from "./lib/ValidatorSeats.sol";

/// @title  SietchRoot
/// @notice The root contract of one generation (SIE-256). All vaults of the generation trust
///         it. It has no owner, no proxy, no upgrade, no receive, no fallback, no payable
///         function and no call that adds or changes a vault, the list contract or a
///         verifier.
/// @dev    So far the frame (SIE-548), which is the deployment and its checks, root 0, the
///         deposit numbers, the lock during payments and four fixed views, the posting of
///         data as blobs (SIE-710), the landing of a root (SIE-718), the recording of
///         finished roots with the views of F and of a root's state (SIE-728), and what
///         making a root void does, with the replacement and the repeat that may land
///         afterwards (SIE-745). No call of this contract makes a root void yet, so only a
///         normal root can land.
///
///         Not built yet, and owned by:
///         - confirmations, backup approvals, and the views of a finished root's trees and
///           of the active validator set: SIE-256,
///         - the paid list and Quick lines: SIE-259 and SIE-262,
///         - forced requests and voiding by path: SIE-260,
///         - keys: SIE-261,
///         - the exit: SIE-263,
///         - votes, holds and the rejection of a root: SIE-264. Until then deposits stay
///           closed, and the credit price does not change,
///         - validator change, closing and the backup switch: SIE-265.
///
///         Not checked by the constructor:
///         - whether a vault names this root contract and this generation, because no view
///           shows it. A vault that names another root contract gets no deposit number here,
///         - whether the vault list holds any vault.
contract SietchRoot is IRootContract {
    /// One vault of the generation and its asset number.
    struct Vault {
        uint64 asset;
        address vault;
    }

    /// What the constructor is given.
    struct Setup {
        uint16 generation;
        // Wei for one credit (SIE-258 rule 12).
        uint96 creditPrice;
        // Deployed first, and it already names the address of this contract.
        address listContract;
        // Lowest asset first.
        Vault[] vaults;
        // The 20 pairs of the first validator set, without the label of a set.
        bytes firstValidatorSet;
        address leanSphincsVerifier;
        bytes32 leanSphincsVerifierCodeHash;
        address slhDsaVerifier;
        bytes32 slhDsaVerifierCodeHash;
    }

    /// One root, in one storage place. A wallet reads it by a storage path (SIE-333).
    struct Root {
        uint64 height;
        uint64 landedAt;
        // Without holds.
        uint64 waitEndsAt;
        // 0 as long as the root is not recorded as finished.
        uint64 finishedAt;
    }

    /// The Ethereum block that a root names (SIE-256 rules 13 and 16).
    struct EthereumBlock {
        uint64 number;
        bytes32 blockHash;
    }

    /// The Ethereum block of a deposit and its time, in one storage place.
    struct DepositBlock {
        uint64 number;
        uint64 time;
    }

    /// The blob chain of one sender and upload number.
    struct BlobUpload {
        bytes32 value;
        uint64 blobs;
    }

    /// What a later call compares with a landed root (SIE-256 rule 13), beside its `Root`,
    /// its Ethereum block and its answered counts.
    struct LandedRoot {
        bytes32 parentRootHash;
        // The stated time of the named block: `voidRoot` compares it and gets no message.
        uint64 ethereumBlockTime;
        uint64 lastSietchBlockNumber;
        uint64 highestDepositCovered;
        uint16 kind;
        bytes32 nextSetHash;
    }

    /// The two answered counts of a root, in one storage place of their own (SIE-333).
    struct Answered {
        uint64 lastNormalRequest;
        uint64 lastReopenedPlace;
    }

    /// What the view "Trees of a finished root" and `voidRoot` need.
    struct Trees {
        bytes32 noteTreeRoot;
        bytes32 spendLabelTreeRoot;
        bytes32 disputedTreeRoot;
        bytes32 withdrawalLinesRoot;
        bytes32 requestAnswersRoot;
        bytes32 depositTreeRoot;
        uint64 numberOfLines;
    }

    /// What the fee pot refunds a landing from (SIE-256 rule 19, SIE-266), in one place.
    struct GasRecord {
        address sender;
        uint64 baseFee;
        // Per gas, at most 1 gwei.
        uint32 tip;
    }

    /// The states of a root, as `rootState` returns them.
    enum State {
        NeverLanded,
        Waits,
        Finished,
        Void
    }

    /// The bounds of the credit price, 0.000001 and 0.00002 ETH (SIE-258 rule 12).
    uint96 internal constant LOWEST_CREDIT_PRICE = 1_000_000_000_000;
    uint96 internal constant HIGHEST_CREDIT_PRICE = 20_000_000_000_000;

    /// The seats that sign a root, under the label `0x0501` (ADR-101 section 9).
    uint256 internal constant ROOT_SEATS = 14;
    /// 17 days: from this long after the landing of F on, the exit is due (ADR-123).
    uint256 internal constant EXIT_TIME = 1_468_800;
    /// The most tip per gas that the gas record keeps (SIE-256 rule 19).
    uint256 internal constant HIGHEST_TIP = 1 gwei;

    /// A deposit number is the deposit's place in a tree of which a path reads 32 bits
    /// (SIE-256 rule 15).
    uint64 internal constant HIGHEST_DEPOSIT_NUMBER = type(uint32).max;

    /// The most blobs of one sender and upload number: 1 GiB per root in blobs of 126,976
    /// bytes (SIE-256 rule 6, ADR-101 section 8). No chain is longer, so landing has no
    /// second check to make.
    uint256 internal constant HIGHEST_BLOB_COUNT = 8457;

    /// The hash of root 0.
    bytes32 internal constant ROOT_0 = bytes32(0);

    uint16 internal immutable GENERATION;
    address internal immutable LIST_CONTRACT;
    address internal immutable LEAN_SPHINCS_VERIFIER;
    address internal immutable SLH_DSA_VERIFIER;
    bytes32 internal immutable FIRST_VALIDATOR_SET_HASH;

    // What a wallet reads stands in ordinary storage and never in the code (SIE-333).

    /// Wei for one credit, for all vaults.
    uint96 internal _creditPrice;
    /// The last deposit number given out, 0 before the first one.
    uint64 internal _lastDepositNumber;
    /// The number of stops (ADR-113 point 5).
    uint64 internal _numberOfStops = 0;
    bool internal _depositsOpen = false;

    mapping(bytes32 rootHash => Root) internal _roots;
    mapping(bytes32 rootHash => EthereumBlock) internal _ethereumBlocks;

    Vault[] internal _vaults;
    mapping(address => bool) internal _isOwnVault;
    /// What landing compares under SIE-256 rule 4. Nothing changes an entry once it is written.
    mapping(uint64 depositNumber => DepositBlock) internal _depositBlocks;
    mapping(address sender => mapping(uint64 uploadNumber => BlobUpload)) internal _blobUploads;

    /// The hash of the newest landed root that is not void.
    bytes32 internal _newestLandedRoot = ROOT_0;
    /// F as last recorded.
    bytes32 internal _newestFinishedRoot = ROOT_0;
    /// SIE-256 rule 11.
    uint64 internal _restartNumber = 1;
    /// The active validator set: its hash and its 20 pairs, with which signatures are checked.
    bytes32 internal _activeSetHash;
    bytes internal _activeSet;

    // What landing stores for a root, beside `_roots` and `_ethereumBlocks`.
    mapping(bytes32 rootHash => LandedRoot) internal _landedRoots;
    mapping(bytes32 rootHash => Answered) internal _answered;
    mapping(bytes32 rootHash => Trees) internal _trees;
    mapping(bytes32 rootHash => GasRecord) internal _gasRecords;

    /// The time of the newest rejection or void of a child of a root (SIE-256 rules 12 and
    /// 13), 0 if there was none. SIE-265 will also write it at the backup switch.
    mapping(bytes32 rootHash => uint64) internal _rejectedAt;
    /// SIE-259 rule 17.
    uint64 internal _quickNumber = 1;
    /// SIE-256 rule 16: Quick starts shut.
    bool internal _quickOpen = false;
    /// `quickShareReleased` of ADR-120.
    bool internal _quickShareReleased = false;
    /// A repeat has landed, and since then no root that is no repeat was recorded as
    /// finished (SIE-256 rule 13).
    bool internal _repeatWaits = false;

    /// The vault that holds the lock during payments, or zero. A vault sets and lifts the
    /// lock within one transaction. In transient storage a lock that is not lifted ends with
    /// its transaction, where in ordinary storage it would freeze all funds for ever.
    address internal transient _lockHolder;

    /// The price is below `lowest` or above `highest`.
    error CreditPriceOutOfBounds(uint96 price, uint96 lowest, uint96 highest);
    /// `named` is what the list contract names, and it is not this contract.
    error ListNamesAnotherRootContract(address named);
    /// The asset is not above the one before it in the vault list.
    error AssetsNotRising(uint64 previous, uint64 asset);
    error VaultNamesAnotherListContract(address vault, address named);
    error VaultHasAnotherAsset(address vault, uint64 asset, uint64 listed);
    /// The caller is not a vault of the list.
    error NotOwnVault(address caller);
    /// The lock is on: a vault of the generation is sending money.
    error PaymentsLocked();
    error PaymentsNotLocked();
    /// Only the vault that set the lock lifts it.
    error NotTheLockHolder(address caller);
    /// 2^32 - 1 has been given out.
    error NoDepositNumberLeft();
    /// The transaction of a `postData` call has no blob.
    error NoBlob();
    /// `blobs` is what the sender and upload number would have, and it is above `highest`.
    error TooManyBlobs(uint256 blobs, uint256 highest);

    /// The blob chain of a root that is no repeat is zero, as if it had no data.
    error NoBlobChain();
    /// The blob chain of the message is not that of the uploader and upload number.
    error WrongBlobChain(bytes32 blobChain, bytes32 posted);
    /// F landed 17 days or more before this block, so the exit is due (ADR-123).
    error ExitDue(uint64 time, uint64 finishedLandedAt);
    /// The finishing time of the named root has not come, the root is void or it never landed.
    error RootNotFinished(bytes32 rootHash);
    /// Only a waiting root can be made void: this one never landed, is void or is finished.
    error RootNotWaiting(bytes32 rootHash);

    /// The layout is that of ADR-118 point 1.
    event RootLanded(bytes32 rootHash, bytes message, uint64 time);
    /// The layout is that of ADR-122 point 1.
    event DataPosted(address uploader, uint64 uploadNumber, bytes32[] versionedHashes);
    /// The layout is that of ADR-122 point 1.
    event RootFinished(bytes32 rootHash, uint64 height);

    modifier onlyOwnVault() {
        if (!_isOwnVault[msg.sender]) revert NotOwnVault(msg.sender);
        _;
    }

    modifier whileNotLocked() {
        if (_lockHolder != address(0)) revert PaymentsLocked();
        _;
    }

    /// @dev Also reverts with an error of `PinnedCode` or `ValidatorSeats`, and with no data
    ///      of its own if a view that it reads gives no valid answer.
    constructor(Setup memory setup) {
        if (setup.creditPrice < LOWEST_CREDIT_PRICE || setup.creditPrice > HIGHEST_CREDIT_PRICE) {
            revert CreditPriceOutOfBounds(
                setup.creditPrice, LOWEST_CREDIT_PRICE, HIGHEST_CREDIT_PRICE
            );
        }
        PinnedCode.check(setup.leanSphincsVerifier, setup.leanSphincsVerifierCodeHash);
        PinnedCode.check(setup.slhDsaVerifier, setup.slhDsaVerifierCodeHash);
        PinnedCode.checkOwnCode(setup.listContract);
        address named = IListViews(setup.listContract).rootContract();
        if (named != address(this)) revert ListNamesAnotherRootContract(named);
        _addVaults(setup.vaults, setup.listContract);
        ValidatorSeats.check(setup.firstValidatorSet);

        GENERATION = setup.generation;
        LIST_CONTRACT = setup.listContract;
        LEAN_SPHINCS_VERIFIER = setup.leanSphincsVerifier;
        SLH_DSA_VERIFIER = setup.slhDsaVerifier;
        bytes32 firstSet = ValidatorSeats.setHash(setup.firstValidatorSet);
        FIRST_VALIDATOR_SET_HASH = firstSet;
        _activeSetHash = firstSet;
        _activeSet = setup.firstValidatorSet;
        _creditPrice = setup.creditPrice;

        // Root 0 counts as landed and finished now (SIE-256 rule 16). Times and block
        // numbers fit into 8 bytes for longer than Ethereum can run.
        uint64 deployedAt = uint64(block.timestamp);
        _roots[ROOT_0] =
            Root({height: 0, landedAt: deployedAt, waitEndsAt: deployedAt, finishedAt: deployedAt});
        _ethereumBlocks[ROOT_0] = EthereumBlock({
            number: uint64(block.number - 1), blockHash: blockhash(block.number - 1)
        });
    }

    /// @inheritdoc IRootContract
    function takeDepositNumber()
        external
        onlyOwnVault
        whileNotLocked
        returns (uint64 depositNumber)
    {
        depositNumber = _lastDepositNumber + 1;
        if (depositNumber > HIGHEST_DEPOSIT_NUMBER) revert NoDepositNumberLeft();
        _lastDepositNumber = depositNumber;
        _depositBlocks[depositNumber] =
            DepositBlock({number: uint64(block.number), time: uint64(block.timestamp)});
    }

    /// @notice Adds the blobs of this transaction, in their order, to the blob chain of the
    ///         caller and `uploadNumber` (SIE-256 rule 6).
    function postData(uint64 uploadNumber) external whileNotLocked {
        // No fixed limit of 6: Ethereum can raise it, and this contract cannot change.
        uint256 count;
        while (blobhash(count) != 0) ++count;
        if (count == 0) revert NoBlob();

        BlobUpload storage upload = _blobUploads[msg.sender][uploadNumber];
        uint256 total = upload.blobs + count;
        if (total > HIGHEST_BLOB_COUNT) revert TooManyBlobs(total, HIGHEST_BLOB_COUNT);

        bytes32[] memory versionedHashes = new bytes32[](count);
        bytes32 value = upload.value;
        for (uint256 i = 0; i < count; ++i) {
            versionedHashes[i] = blobhash(i);
            value = BlobChain.step(value, versionedHashes[i]);
        }
        upload.value = value;
        upload.blobs = uint64(total);
        emit DataPosted(msg.sender, uploadNumber, versionedHashes);
    }

    /// @notice Lands a root on the newest landed root (SIE-256 rules 1 to 6 and 13). Anyone
    ///         may call it. It first records the finished roots. Nothing of the new root is
    ///         stored before every check has passed, and a refused call records nothing.
    /// @dev    Also reverts with an error of `RootMessage`, `RootLanding`, `RootRequests`,
    ///         `NamedBlock` or `ValidatorApproval`.
    /// @param message The root message of 564 bytes (ADR-101 section 3).
    /// @param uploader Who posted the data of the root, not necessarily the caller.
    /// @param uploadNumber The number under which the uploader posted it.
    /// @param seats The seats that sign: the lowest bit is seat 0.
    /// @param signatures One leanSPHINCS signature of each seat that signs, lowest first.
    function landRoot(
        bytes calldata message,
        address uploader,
        uint64 uploadNumber,
        bytes4 seats,
        bytes calldata signatures
    ) external whileNotLocked {
        (bytes32 rootHash, RootMessage.Fields memory root) = RootMessage.read(message);
        // Before every check against F or the parent (SIE-256 rule 9).
        _recordFinishedRoots();
        // A time fits into 8 bytes for longer than Ethereum can run.
        uint64 time = uint64(block.timestamp);
        _checkAgainstParent(root, time);
        // A repeat has no data and names the block of its parent (SIE-256 rule 13).
        if (root.kind != RootLanding.KIND_REPEAT) {
            NamedBlock.check(root.ethereumBlockNumber, root.ethereumBlockHash);
            _checkBlobChain(root.blobChain, uploader, uploadNumber);
        }
        _checkExitNotDue(time);
        // SIE-256 rule 14: once the backup switch of SIE-265 is on, a complete backup
        // approval is also asked for here. There is no switch yet.
        // The signatures last, as the dearest check.
        ValidatorApproval.check(
            ILeanSphincs(LEAN_SPHINCS_VERIFIER),
            _activeSet,
            RootMessage.LABEL,
            ROOT_SEATS,
            rootHash,
            seats,
            signatures
        );
        _store(rootHash, root, time);
        emit RootLanded(rootHash, message, time);
    }

    /// @inheritdoc IRootContract
    function depositsOpen() external view returns (bool) {
        return _depositsOpen;
    }

    /// @inheritdoc IRootContract
    function creditPrice() external view returns (uint96) {
        return _creditPrice;
    }

    /// @inheritdoc IRootContract
    function recordFinishedRoots() external whileNotLocked returns (uint64) {
        _recordFinishedRoots();
        return _landedRoots[_newestFinishedRoot].highestDepositCovered;
    }

    /// @notice Records every root whose finishing time has come, not only the named one
    ///         (SIE-256 rule 9). Anyone may call it. It reverts, and records nothing, if the
    ///         named root has no stored finishing time then.
    function finishRoot(bytes32 rootHash) external whileNotLocked {
        _recordFinishedRoots();
        if (_roots[rootHash].finishedAt == 0) revert RootNotFinished(rootHash);
    }

    /// @notice F, the newest finished root, as last recorded.
    function newestFinishedRoot() external view returns (bytes32 rootHash, uint64 height) {
        rootHash = _newestFinishedRoot;
        height = _roots[rootHash].height;
    }

    /// @notice The state of a root (SIE-256 rule 20). It records nothing, and it also answers
    ///         for a root whose finishing time has come and that nobody has recorded.
    /// @return state Whether the root never landed, waits, is finished or is void.
    /// @return landedAt Its landing time, 0 if it never landed.
    /// @return waitEndsAt Its finishing time as things stand, with that of its parent
    ///         (ADR-116 point 11). 0 for a void root and one that never landed.
    /// @return finishedAt Its stored finishing time, 0 as long as it is not recorded.
    function rootState(bytes32 rootHash)
        external
        view
        returns (State state, uint64 landedAt, uint64 waitEndsAt, uint64 finishedAt)
    {
        Root storage entry = _roots[rootHash];
        landedAt = entry.landedAt;
        if (landedAt == 0) return (State.NeverLanded, 0, 0, 0);
        finishedAt = entry.finishedAt;
        if (finishedAt != 0) return (State.Finished, landedAt, finishedAt, finishedAt);

        (bytes32[] memory hashes, uint256 count) = _waitingRoots();
        uint64 finish = _roots[_newestFinishedRoot].finishedAt;
        while (count != 0) {
            bytes32 waiting = hashes[--count];
            finish = _finishingTime(waiting, finish);
            if (waiting == rootHash) {
                state = finish <= block.timestamp ? State.Finished : State.Waits;
                return (state, landedAt, finish, 0);
            }
        }
        return (State.Void, landedAt, 0, 0);
    }

    /// @inheritdoc IRootContract
    function numberOfStops() external view returns (uint64) {
        return _numberOfStops;
    }

    /// @notice The restart number (SIE-256 rule 11). It starts at 1.
    function restartNumber() external view returns (uint64) {
        return _restartNumber;
    }

    /// @notice The Quick number (SIE-259 rule 17). It starts at 1.
    function quickNumber() external view returns (uint64) {
        return _quickNumber;
    }

    /// @inheritdoc IRootContract
    function quickShareReleased() external view returns (bool) {
        return _quickShareReleased;
    }

    /// @inheritdoc IRootContract
    function paymentLocked() external view returns (bool) {
        return _lockHolder != address(0);
    }

    /// @inheritdoc IRootContract
    function lockPayments() external onlyOwnVault whileNotLocked {
        _lockHolder = msg.sender;
    }

    /// @inheritdoc IRootContract
    function unlockPayments() external {
        address holder = _lockHolder;
        if (holder == address(0)) revert PaymentsNotLocked();
        if (msg.sender != holder) revert NotTheLockHolder(msg.sender);
        _lockHolder = address(0);
    }

    /// @notice The generation given at deployment.
    function generation() external view returns (uint16) {
        return GENERATION;
    }

    /// @notice The asset and address of each vault, lowest asset first.
    function vaultList() external view returns (Vault[] memory) {
        return _vaults;
    }

    /// @notice The hash of the validator set given at deployment: Keccak-256 of the label
    ///         `0x0503` and its pairs. It never changes (SIE-256 rule 20).
    function firstValidatorSet() external view returns (bytes32) {
        return FIRST_VALIDATOR_SET_HASH;
    }

    /// @notice The list contract given at deployment.
    function listContract() external view returns (address) {
        return LIST_CONTRACT;
    }

    /// Records the finished roots, oldest first, up to the first one that is not finished
    /// (ADR-116 step 10, first row).
    function _recordFinishedRoots() private {
        (bytes32[] memory hashes, uint256 count) = _waitingRoots();
        uint64 parentFinish = _roots[_newestFinishedRoot].finishedAt;
        while (count != 0) {
            bytes32 rootHash = hashes[--count];
            uint64 finish = _finishingTime(rootHash, parentFinish);
            if (finish > block.timestamp) return;
            _roots[rootHash].finishedAt = finish;
            _newestFinishedRoot = rootHash;
            // SIE-256 rule 13, also for a root that landed before the repeat.
            if (_landedRoots[rootHash].kind != RootLanding.KIND_REPEAT) _repeatWaits = false;
            emit RootFinished(rootHash, _roots[rootHash].height);
            parentFinish = finish;
        }
    }

    /// Makes a waiting root and every root above it void (SIE-256 rule 11). It records the
    /// finished roots first (rule 9). A root that does not wait is refused: otherwise the
    /// rejection or the void of a root could be sent again, and the honest replacement would
    /// be void with it. No call reaches it yet: `rejectRoot` (SIE-264) and `voidRoot`
    /// (SIE-260) will, and send their own events.
    function _voidFrom(bytes32 rootHash) internal {
        _recordFinishedRoots();
        if (!_waits(rootHash)) revert RootNotWaiting(rootHash);
        bytes32 parent = _landedRoots[rootHash].parentRootHash;
        _newestLandedRoot = parent;
        // A time fits into 8 bytes for longer than Ethereum can run.
        _rejectedAt[parent] = uint64(block.timestamp);
        ++_restartNumber;
        ++_quickNumber;
        ++_numberOfStops;
        _quickOpen = false;
        _quickShareReleased = true;
    }

    /// Whether the root is on the chain of `_waitingRoots`. Its stored finishing time cannot
    /// tell: a void root and one that never landed have 0 too.
    function _waits(bytes32 rootHash) private view returns (bool) {
        (bytes32[] memory hashes, uint256 count) = _waitingRoots();
        while (count != 0) {
            if (hashes[--count] == rootHash) return true;
        }
        return false;
    }

    /// The roots that wait, newest first: the chain of parents from the newest landed root
    /// that is not void down to F. A void root is not on it. The parents are followed by
    /// hash, as a replacement has the height of the root that it replaces.
    function _waitingRoots() private view returns (bytes32[] memory hashes, uint256 count) {
        hashes = new bytes32[](RootLanding.MAX_WAITING_ROOTS);
        bytes32 finished = _newestFinishedRoot;
        bytes32 rootHash = _newestLandedRoot;
        while (rootHash != finished) {
            hashes[count++] = rootHash;
            rootHash = _landedRoots[rootHash].parentRootHash;
        }
    }

    /// The finishing time of a waiting root as things stand (ADR-116 step 9).
    function _finishingTime(bytes32 rootHash, uint64 parentFinish) private view returns (uint64) {
        // Not built yet, all zero: no hold runs or ran, and no void child has used a held
        // second. SIE-264 stores the holds and `heldAtLanding`. The change that lets the
        // first hold in also makes `_voidFrom` book `used`, the held seconds that a void
        // root has used.
        RootFinish.Holds memory holds;
        uint64 heldAtLanding = 0;
        uint64 used = 0;
        Root storage entry = _roots[rootHash];
        return RootFinish.finishingTime(
            holds, entry.landedAt, entry.waitEndsAt, heldAtLanding, used, parentFinish
        );
    }

    /// SIE-256 rules 2, 4, 5 and 13: the message against its parent, the contract's own
    /// values, its deposits and its requests.
    function _checkAgainstParent(RootMessage.Fields memory root, uint64 time) private view {
        RootLanding.Parent memory parent = _parent();
        RootLanding.check(root, parent, _current(), _deposits(root.highestDepositCovered), time);
        // Not built yet: all 0 until SIE-260, as nothing gives out a request or a reopened
        // place.
        RootRequests.Requests memory requests;
        RootRequests.check(
            root, parent.lastNormalRequestAnswered, parent.lastReopenedPlaceAnswered, requests
        );
    }

    /// The stored values of the newest landed root that is not void. Internal, so that a
    /// test can read them.
    function _parent() internal view returns (RootLanding.Parent memory parent) {
        bytes32 rootHash = _newestLandedRoot;
        LandedRoot storage landed = _landedRoots[rootHash];
        EthereumBlock storage named = _ethereumBlocks[rootHash];
        Answered storage answered = _answered[rootHash];
        parent.rootHash = rootHash;
        parent.height = _roots[rootHash].height;
        parent.rejectedAt = _rejectedAt[rootHash];
        parent.lastSietchBlockNumber = landed.lastSietchBlockNumber;
        parent.ethereumBlockNumber = named.number;
        parent.ethereumBlockHash = named.blockHash;
        parent.highestDepositCovered = landed.highestDepositCovered;
        parent.lastNormalRequestAnswered = answered.lastNormalRequest;
        parent.lastReopenedPlaceAnswered = answered.lastReopenedPlace;
        parent.nextSetHash = landed.nextSetHash;
    }

    /// The values of the contract in this block.
    function _current() private view returns (RootLanding.Current memory current) {
        current.chainId = block.chainid;
        current.rootContract = address(this);
        current.generation = GENERATION;
        current.restartNumber = _restartNumber;
        current.activeSetHash = _activeSetHash;
        current.finishedHeight = _roots[_newestFinishedRoot].height;
        current.repeatWaits = _repeatWaits;
        // Not built yet, each stays as if nothing had happened:
        // SIE-265: no closing runs. Once one can, the exit is also due when F is the last
        // root of a closing (ADR-123 section 1), which `_checkExitNotDue` then has to refuse.
        current.closingStart = 0;
        // SIE-265: no validator change waits, so a root names no next set.
        current.nextSetHash = bytes32(0);
    }

    /// The values on the two deposits that a message covering `covered` points at. An entry is
    /// read only for a number that was given out, and `covered + 1` is worked out only below
    /// the last one, so that 2^64 - 1 does not overflow.
    function _deposits(uint64 covered) private view returns (RootLanding.Deposits memory deposits) {
        uint64 lastGivenOut = _lastDepositNumber;
        deposits.lastGivenOut = lastGivenOut;
        if (covered != 0 && covered <= lastGivenOut) {
            deposits.coveredBlock = _depositBlocks[covered].number;
        }
        if (covered < lastGivenOut) deposits.nextTime = _depositBlocks[covered + 1].time;
    }

    /// SIE-256 rule 6. A sender and upload number that never posted have the value zero, so
    /// without the first check a root without any data would pass the second one.
    function _checkBlobChain(bytes32 blobChain, address uploader, uint64 uploadNumber)
        private
        view
    {
        if (blobChain == 0) revert NoBlobChain();
        bytes32 posted = _blobUploads[uploader][uploadNumber].value;
        if (blobChain != posted) revert WrongBlobChain(blobChain, posted);
    }

    /// ADR-123 section 1: from the time on at which the exit is due no root lands. Root 0 has
    /// the time of the deployment, from which the first 17 days count (SIE-256 rule 16).
    function _checkExitNotDue(uint64 time) private view {
        uint64 finishedLandedAt = _roots[_newestFinishedRoot].landedAt;
        if (time >= uint256(finishedLandedAt) + EXIT_TIME) {
            revert ExitDue(time, finishedLandedAt);
        }
    }

    /// Stores a root that passed every check, as the newest landed root.
    function _store(bytes32 rootHash, RootMessage.Fields memory root, uint64 landedAt) private {
        // SIE-264 also stores here the held seconds before this landing, `heldAtLanding` of
        // ADR-116. No hold exists yet.
        _roots[rootHash] = Root({
            height: root.rootHeight,
            landedAt: landedAt,
            // Without confirmations (SIE-256 rule 7) and votes (SIE-264), which are not built
            // yet: 6 days.
            waitEndsAt: RootFinish.waitEndWithoutHolds(landedAt, false, false),
            finishedAt: 0
        });
        _ethereumBlocks[rootHash] =
            EthereumBlock({number: root.ethereumBlockNumber, blockHash: root.ethereumBlockHash});
        _landedRoots[rootHash] = LandedRoot({
            parentRootHash: root.parentRootHash,
            ethereumBlockTime: root.ethereumBlockTime,
            lastSietchBlockNumber: root.lastSietchBlockNumber,
            highestDepositCovered: root.highestDepositCovered,
            kind: root.kind,
            nextSetHash: root.nextSetHash
        });
        _answered[rootHash] =
            Answered(root.lastNormalRequestAnswered, root.lastReopenedPlaceAnswered);
        _trees[rootHash] = Trees({
            noteTreeRoot: root.noteTreeRoot,
            spendLabelTreeRoot: root.spendLabelTreeRoot,
            disputedTreeRoot: root.disputedTreeRoot,
            withdrawalLinesRoot: root.withdrawalLinesRoot,
            requestAnswersRoot: root.requestAnswersRoot,
            depositTreeRoot: root.depositTreeRoot,
            numberOfLines: root.numberOfLines
        });
        _gasRecords[rootHash] = _gasRecord();
        _newestLandedRoot = rootHash;
        // After the recording of this call, which may clear it (SIE-256 rule 13).
        if (root.kind == RootLanding.KIND_REPEAT) _repeatWaits = true;
    }

    /// The sender and the price of the gas of this call.
    function _gasRecord() private view returns (GasRecord memory) {
        // The gas price is below the base fee only in a simulated call.
        uint256 tip = tx.gasprice > block.basefee ? tx.gasprice - block.basefee : 0;
        if (tip > HIGHEST_TIP) tip = HIGHEST_TIP;
        // The tip is at most 1 gwei, which fits into 4 bytes. The base fee fits into 8: 2^64
        // wei is over 18 ETH for one gas, and a landing takes millions of them.
        return GasRecord({sender: msg.sender, baseFee: uint64(block.basefee), tip: uint32(tip)});
    }

    /// Stores the vault list. The whole deployment fails unless each asset is above the one
    /// before it, so that none stands twice, and each vault has code of its own, names this
    /// list contract and has the asset that the list says (SIE-256 rule 23).
    function _addVaults(Vault[] memory vaults, address list) private {
        for (uint256 place = 0; place < vaults.length; ++place) {
            Vault memory entry = vaults[place];
            if (place != 0 && entry.asset <= vaults[place - 1].asset) {
                revert AssetsNotRising(vaults[place - 1].asset, entry.asset);
            }
            PinnedCode.checkOwnCode(entry.vault);
            address named = IVaultViews(entry.vault).listContract();
            if (named != list) revert VaultNamesAnotherListContract(entry.vault, named);
            uint64 asset = IVaultViews(entry.vault).asset();
            if (asset != entry.asset) revert VaultHasAnotherAsset(entry.vault, asset, entry.asset);
            _vaults.push(entry);
            _isOwnVault[entry.vault] = true;
        }
    }
}
