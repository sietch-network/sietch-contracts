// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IListViews} from "./interfaces/IListViews.sol";
import {IRootContract} from "./interfaces/IRootContract.sol";
import {IVaultViews} from "./interfaces/IVaultViews.sol";
import {BlobChain} from "./lib/BlobChain.sol";
import {PinnedCode} from "./lib/PinnedCode.sol";
import {ValidatorSeats} from "./lib/ValidatorSeats.sol";

/// @title  SietchRoot
/// @notice The root contract of one generation (SIE-256). All vaults of the generation trust
///         it. It has no owner, no proxy, no upgrade, no receive, no fallback, no payable
///         function and no call that adds or changes a vault, the list contract or a
///         verifier.
/// @dev    So far the frame (SIE-548), which is the deployment and its checks, root 0, the
///         deposit numbers, the lock during payments and four fixed views, and the posting
///         of data as blobs (SIE-710).
///
///         Not built yet, and owned by:
///         - landing, with the comparison of a root's blob chain, waiting and finishing,
///           rejection, replacement, repeat, backup approvals, the gas record, and the
///           storage and views of the newest roots, the restart number and the active
///           validator set: SIE-256. The check of the 14 signatures of a root: SIE-549,
///         - the paid list and the Quick number: SIE-259 and SIE-262,
///         - forced requests and voiding by path: SIE-260,
///         - keys: SIE-261,
///         - the exit: SIE-263,
///         - votes: SIE-264. Until then deposits stay closed, and neither the credit price
///           nor the number of stops changes,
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

    /// The bounds of the credit price, 0.000001 and 0.00002 ETH (SIE-258 rule 12).
    uint96 internal constant LOWEST_CREDIT_PRICE = 1_000_000_000_000;
    uint96 internal constant HIGHEST_CREDIT_PRICE = 20_000_000_000_000;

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

    /// The layout is that of ADR-122 point 1.
    event DataPosted(address uploader, uint64 uploadNumber, bytes32[] versionedHashes);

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
        FIRST_VALIDATOR_SET_HASH = ValidatorSeats.setHash(setup.firstValidatorSet);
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

    /// @inheritdoc IRootContract
    function depositsOpen() external view returns (bool) {
        return _depositsOpen;
    }

    /// @inheritdoc IRootContract
    function creditPrice() external view returns (uint96) {
        return _creditPrice;
    }

    /// @inheritdoc IRootContract
    /// @dev Nothing can land yet, so F is root 0, no root is recorded and the call is
    ///      `view`. Landing and finishing extend it.
    function recordFinishedRoots() external view whileNotLocked returns (uint64) {
        return 0;
    }

    /// @inheritdoc IRootContract
    function numberOfStops() external view returns (uint64) {
        return _numberOfStops;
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
