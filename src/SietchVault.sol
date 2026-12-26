// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";

import {IRootContract} from "./interfaces/IRootContract.sol";
import {IVoteEvents} from "./interfaces/IVoteEvents.sol";
import {DepositRecord} from "./lib/DepositRecord.sol";
import {PinnedCode} from "./lib/PinnedCode.sol";
import {SanctionsQuestion} from "./lib/SanctionsQuestion.sol";

/// @title  SietchVault
/// @notice Holds one asset of one generation (SIE-258). One contract for token vaults and
///         the ETH vault: the token address decides.
/// @dev    What is fixed at deployment, the stored values, the views, `deposit` and
///         `collectDepositFee`. Deposit fees and pack payments are counted apart from
///         users' money and stay in the vault until a finished root covers their deposit.
///         Then `collectDepositFee` sends them to the fee pot, once.
///         It has no owner, no proxy, no upgrade, no receive, no fallback and no call that
///         runs several calls in one. `deposit` is its only payable function.
///
///         It also holds what an accepted vote on the deposit fee or on the cap does when
///         it lands and when it is carried out (SIE-542): the internal functions
///         `_landDepositFeeVote`, `_landCapRaise` and `_carryOutVote`. No call reaches
///         them yet: `sendVote` and `carryOut` come with SIE-264, and until then nothing
///         changes the deposit fee or the cap after deployment.
///
///         Not checked in those three functions, and owned by their callers (SIE-264):
///         - the head of the action: label, interface version, chain ID, contract,
///           generation, action code and end date,
///         - the signatures and the seats, and that they are enough for the action,
///         - that an action number is used only once: a vote that lands is stored under
///           its number without a look at what stands there, so a second one with the
///           same number would replace the first,
///         - the guard against a call from inside another call (`nonReentrant`),
///         - the refusal while the root contract's lock is on.
///         Cancelling a waiting vote (`0x000E`) is SIE-264 too: no function here does it.
contract SietchVault is ReentrancyGuardTransient, IVoteEvents {
    using SafeERC20 for IERC20;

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

    /// A pack is this many fee credits (SIE-258 rule 11).
    uint256 internal constant CREDITS_PER_PACK = 171;

    /// The deposit fee is in steps of 0.01%: this many steps are the whole amount.
    uint256 internal constant FEE_STEPS = 10_000;

    /// The bytes of a deposit record, and where its deposit number (8 bytes), its amount
    /// received and its amount credited (12 bytes each) start (ADR-101 section 6).
    uint256 internal constant RECORD_LENGTH = 203;
    uint256 internal constant RECORD_NUMBER_AT = 4;
    uint256 internal constant RECORD_RECEIVED_AT = 118;
    uint256 internal constant RECORD_CREDITED_AT = 130;

    /// Where the action number (8 bytes) and the action's own value start in an action
    /// `0x0508` (ADR-101 section 9).
    uint256 internal constant ACTION_NUMBER_AT = 60;
    uint256 internal constant ACTION_VALUE_AT = 76;

    /// The two actions that a vault takes, with the bytes of the whole action: "set the
    /// deposit fee" with a fee of 2 bytes (ADR-101 section 9), and "raise the cap of a
    /// vault" with a cap of 12 bytes (ADR-113 point 4).
    uint16 internal constant FEE_CODE = 0x0012;
    uint256 internal constant FEE_ACTION_LENGTH = 78;
    uint16 internal constant CAP_CODE = 0x001C;
    uint256 internal constant CAP_ACTION_LENGTH = 88;

    /// The deposit fee is never above 0.15% (SIE-258 rule 9).
    uint16 internal constant HIGHEST_DEPOSIT_FEE = 15;

    /// A raise of the fee or of the cap is carried out from the end of this notice on
    /// (SIE-258 rules 2 and 9), until `TIME_TO_CARRY_OUT` later, both seconds included
    /// (SIE-264 rule 11).
    uint64 internal constant NOTICE = 30 days;
    uint64 internal constant TIME_TO_CARRY_OUT = 3 days;

    /// At least this long, 7,776,000 seconds, lies between the block in which one raise of
    /// the cap is carried out and the block in which the next one is (ADR-113 point 5).
    uint64 internal constant BETWEEN_CAP_RAISES = 90 days;

    /// The result "carried out" in `VoteEnded`.
    uint8 internal constant CARRIED_OUT = 1;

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

    /// Users' money: the sum of the amounts credited. Only this counts towards the cap
    /// (SIE-258 rule 14).
    uint96 internal _usersMoney;

    /// Money apart from users' money, in the vault's asset: the deposit fees taken. In the
    /// ETH vault the pack payments too.
    uint96 internal _apartInAsset;

    /// Money apart from users' money, in ETH: the pack payments of a token vault. Always 0
    /// in the ETH vault.
    uint96 internal _apartInEth;

    /// The Keccak-256 hash of each deposit's record of 203 bytes, by deposit number
    /// (SIE-258 rules 16 and 22).
    mapping(uint64 depositNumber => bytes32) internal _recordHashes;

    /// What a deposit paid for its packs, in wei, and whether the deposit is settled: its
    /// fee and pack payment have left the vault, or were taken out of money apart to leave
    /// it (SIE-258 rule 23). A stored amount of 0 does not say that: a deposit without
    /// packs has it from the start.
    struct PackPayment {
        uint96 amount;
        bool settled;
    }

    /// The pack payment of each deposit and its mark "settled", by deposit number. The
    /// amount stands in the last 12 bytes of the place and the mark in the byte before
    /// them.
    mapping(uint64 depositNumber => PackPayment) internal _packPayments;

    /// The time of the block in which the last raise of the cap was carried out. 0 until
    /// the first one is, and 0 is never compared (ADR-113 point 5).
    uint64 internal _lastCapRaiseAt;

    /// A vote that has landed and waits for the end of its notice: a raise of the deposit
    /// fee, or a raise of the cap.
    struct WaitingVote {
        // The new fee in steps of 0.01%, or the new cap in the asset's smallest unit.
        uint96 value;
        // For a raise of the cap: the root contract's number of stops when this raise
        // landed. One saved number for each raise, never one for the vault (ADR-113
        // point 5).
        uint64 stops;
        // `FEE_CODE` or `CAP_CODE`. 0 only where nothing waits.
        uint16 code;
    }

    /// The waiting votes, by action number. An entry is deleted when its vote is carried
    /// out. One that has lapsed or was stopped stays and can never be carried out.
    mapping(uint64 actionNumber => WaitingVote) internal _waitingVotes;

    /// The end of the notice of each waiting vote, by action number. It stands apart from
    /// `WaitingVote` on purpose: Slither follows a stored entry as a whole, so with a time
    /// in the entry it takes the cap for a value worked out from the block time and
    /// reports the `%` of the minimum deposit as a weak random number (weak-prng, high).
    mapping(uint64 actionNumber => uint64) internal _takesEffectAt;

    /// @notice A deposit was taken (ADR-101 section 10, "Layout of `Deposited`").
    /// @param record The deposit record of ADR-101 section 6, 203 bytes.
    /// @param caller The direct caller of `deposit`. It is not part of the record.
    event Deposited(bytes record, address caller);

    /// The root contract's lock is on: a vault of the generation is sending money.
    error PaymentsLocked();
    error DepositsClosed();
    error DepositFeeAboveHighestAccepted(uint16 fee, uint16 highestFee);
    error CreditPriceAboveHighestAccepted(uint96 price, uint96 highestCreditPrice);
    /// The credits of the packs do not fit into 8 bytes.
    error CreditsTooLarge(uint256 credits);
    /// The pack payment does not fit into 12 bytes.
    error PackPaymentTooLarge(uint256 packPayment);
    /// `expected` is the pack payment, and in the ETH vault the amount named too.
    error WrongEtherSent(uint256 sent, uint256 expected);
    /// The token balance is below users' money plus the fees taken (SIE-258 rule 7).
    error TokenBalanceBelowRecords(uint256 balance, uint256 records);
    /// The amount that arrived does not fit into 12 bytes.
    error AmountReceivedTooLarge(uint256 received);
    /// No pack, and the amount credited is below the minimum (ADR-101 section 10).
    error DepositBelowMinimum(uint96 credited, uint96 minimum);
    /// `usersMoney` is what users' money would be with this deposit.
    error DepositAboveCap(uint256 usersMoney, uint96 cap);
    /// The list contract answers that the direct caller or the sender of the transaction is
    /// sanctioned (SIE-258 rule 19).
    error AddressListed(address account);
    /// The list contract gave no valid answer about the direct caller or the sender of the
    /// transaction (SIE-258 rule 20).
    error NoValidAnswerAbout(address account);
    /// The record does not have 203 bytes, or its hash is not the one that this vault stored
    /// under the deposit number in it.
    error UnknownDepositRecord();
    /// No finished root covers the deposit yet.
    error DepositNotCovered(uint64 depositNumber, uint64 highestDepositCovered);
    /// The deposit is settled already: its fee and pack payment leave the vault only once.
    error DepositSettled(uint64 depositNumber);
    /// The deposit paid no fee and no pack.
    error NothingToCollect();
    error FeePotRefusedEther();
    /// The action does not have the bytes of its code: 78 for the deposit fee, 88 for the
    /// cap.
    error WrongActionLength(uint256 length, uint256 expected);
    /// The vote names a deposit fee above the highest one (SIE-258 rule 9).
    error DepositFeeTooHigh(uint16 fee, uint16 highest);
    // The next five are the errors of a raise of the cap, as ADR-113 point 5 names them.

    /// The new cap is not above the cap in force.
    error CapNotRaised(uint96 newCap, uint96 capInForce);
    /// The new cap is above twice the cap in force.
    error CapMoreThanDoubled(uint96 newCap, uint96 capInForce);
    /// Less than 7,776,000 seconds have passed since the last raise was carried out.
    /// `earliest` is that time + 7,776,000.
    error CapRaiseTooEarly(uint64 earliest);
    /// The root contract does not call deposits open.
    error DepositsNotOpen();
    /// The number of stops is not the one saved with this raise when it landed.
    error CapRaiseStopped(uint64 stopsAtLanding, uint64 stopsNow);
    /// No vote waits under the action number: none that had to wait landed with it, or it
    /// was carried out.
    error NoWaitingVote(uint64 actionNumber);
    /// The notice of the vote ends at `takesEffectAt`, which is later than this block.
    error NoticeNotOver(uint64 takesEffectAt);
    /// The vote was not carried out within 3 days after its notice ended: `lapsedAfter` was
    /// the last second for it.
    error VoteLapsed(uint64 lapsedAfter);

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

    /// @notice Takes a deposit for the note that the first four inputs describe. Anyone may
    ///         deposit for anyone (SIE-258 rule 3).
    /// @dev    The ETH sent must be exactly the pack payment, and in the ETH vault the
    ///         amount too (SIE-258 rule 24). A token vault takes `amount` from the caller,
    ///         who has approved it. What is credited is worked out from what arrived, never
    ///         from `amount`.
    ///         Refused unless the list contract answers "not listed" about the direct caller
    ///         and about the sender of the transaction (SIE-258 rules 19 and 20).
    /// @param keyRoot The note's key root.
    /// @param spendHash The hash of the note's spend secret.
    /// @param randomness The note's randomness.
    /// @param keyIndex The note's key index.
    /// @param amount What the caller sends, in the asset's smallest unit.
    /// @param packs How many packs of fee credits the caller buys, paid in ETH.
    /// @param highestFee The highest deposit fee the caller accepts, in steps of 0.01%.
    /// @param highestCreditPrice The highest price of one credit the caller accepts, in
    ///        wei. It is not compared without a pack.
    function deposit(
        bytes32 keyRoot,
        bytes32 spendHash,
        bytes32 randomness,
        uint16 keyIndex,
        uint96 amount,
        uint64 packs,
        uint16 highestFee,
        uint96 highestCreditPrice
    ) external payable nonReentrant {
        if (ROOT_CONTRACT.paymentLocked()) revert PaymentsLocked();
        if (!ROOT_CONTRACT.depositsOpen()) revert DepositsClosed();
        uint16 fee = _depositFee;
        if (fee > highestFee) revert DepositFeeAboveHighestAccepted(fee, highestFee);
        (uint64 credits, uint96 packPayment) = _priceOfPacks(packs, highestCreditPrice);

        // The direct caller, then the sender of the transaction, also when they are one
        // address (SIE-258 rule 19). Nobody else is asked about and nobody is exempt.
        // Asked last before the money moves: from here to the transfer the vault only reads,
        // so nothing can change the list in between.
        _refuseUnlessNotListed(msg.sender);
        _refuseUnlessNotListed(tx.origin);
        uint96 received = _take(amount, packPayment);

        // Rounded down (SIE-258 rule 4). It is not above `received`, so it fits.
        uint96 credited = uint96(uint256(received) * (FEE_STEPS - fee) / FEE_STEPS);
        if (packs == 0) {
            uint96 minimum = _minimumDeposit();
            if (credited < minimum) revert DepositBelowMinimum(credited, minimum);
        }
        {
            uint256 usersMoney = uint256(_usersMoney) + credited;
            uint96 cap = _cap;
            if (usersMoney > cap) revert DepositAboveCap(usersMoney, cap);
        }

        DepositRecord.Fields memory fields;
        fields.generation = GENERATION;
        fields.depositNumber = ROOT_CONTRACT.takeDepositNumber();
        fields.asset = ASSET;
        fields.keyRoot = keyRoot;
        fields.spendHash = spendHash;
        fields.randomness = randomness;
        fields.keyIndex = keyIndex;
        fields.received = received;
        fields.credited = credited;
        fields.credits = credits;
        fields.noteVersion = DepositRecord.NOTE_VERSION;
        fields.highestFee = highestFee;
        fields.feeCharged = fee;
        // Both fit into 8 bytes for longer than Ethereum can run.
        fields.blockNumber = uint64(block.number);
        fields.blockTime = uint64(block.timestamp);
        fields.noteHash = keccak256(
            DepositRecord.note(
                fields.keyRoot,
                fields.spendHash,
                fields.randomness,
                fields.keyIndex,
                fields.credited,
                fields.asset,
                fields.credits,
                fields.noteVersion
            )
        );
        _book(fields, packPayment);
    }

    /// @notice Sends the fee and the pack payment of one deposit to the fee pot, once a
    ///         finished root covers the deposit (SIE-258 rules 14 and 23). Anyone may call
    ///         it, and the caller gets nothing.
    /// @dev    It refuses in the order of ADR-101 section 10. The fee is the amount received
    ///         minus the amount credited, from the record, never worked out from the rate.
    ///         The deposit is settled before anything is sent, and the root contract's
    ///         lock is on while money is sent (SIE-259 rule 26). If the pot refuses the
    ///         ETH, or the token the transfer, the whole call reverts and anyone can try
    ///         again later. An amount of 0 is not sent.
    /// @param record The deposit record of ADR-101 section 6, 203 bytes, as `Deposited`
    ///        carried it.
    function collectDepositFee(bytes calldata record) external nonReentrant {
        if (record.length != RECORD_LENGTH) revert UnknownDepositRecord();
        uint64 depositNumber = uint64(bytes8(record[RECORD_NUMBER_AT:RECORD_NUMBER_AT + 8]));
        if (keccak256(record) != _recordHashes[depositNumber]) revert UnknownDepositRecord();

        // Asked before the lock is set: the root contract refuses this call while it is on.
        uint64 highestDepositCovered = ROOT_CONTRACT.recordFinishedRoots();
        if (depositNumber > highestDepositCovered) {
            revert DepositNotCovered(depositNumber, highestDepositCovered);
        }

        uint96 fee = uint96(bytes12(record[RECORD_RECEIVED_AT:RECORD_RECEIVED_AT + 12]))
            - uint96(bytes12(record[RECORD_CREDITED_AT:RECORD_CREDITED_AT + 12]));
        uint96 packPayment = _settle(depositNumber, fee);
        // After settling, because a revert undoes it.
        if (fee == 0 && packPayment == 0) revert NothingToCollect();

        ROOT_CONTRACT.lockPayments();
        uint256 etherForPot = packPayment;
        if (TOKEN == address(0)) {
            etherForPot += fee;
        } else if (fee != 0) {
            IERC20(TOKEN).safeTransfer(FEE_POT, fee);
        }
        if (etherForPot != 0) {
            (bool accepted,) = FEE_POT.call{value: etherForPot}("");
            if (!accepted) revert FeePotRefusedEther();
        }
        ROOT_CONTRACT.unlockPayments();
    }

    /// @notice Money apart from users' money (SIE-258 rule 17): what waits in the vault for
    ///         the fee pot or for a refund. The two amounts are never added together.
    /// @return inAsset In the vault's asset: the deposit fees. In the ETH vault the pack
    ///         payments too.
    /// @return inEth In ETH: the pack payments of a token vault. Always 0 in the ETH vault.
    function moneyApart() external view returns (uint96 inAsset, uint96 inEth) {
        return (_apartInAsset, _apartInEth);
    }

    /// @notice The hash that this vault stored under a deposit number: that of the deposit's
    ///         record of 203 bytes. Zero if the vault took no deposit with this number. It
    ///         stays after the deposit is settled.
    function depositRecordHash(uint64 depositNumber) external view returns (bytes32) {
        return _recordHashes[depositNumber];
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

    /// The credits of `packs` packs and what they cost at the root contract's price now
    /// (SIE-258 rules 11, 13 and 23). Without a pack nobody is asked for the price.
    function _priceOfPacks(uint64 packs, uint96 highestCreditPrice)
        private
        view
        returns (uint64, uint96)
    {
        if (packs == 0) return (0, 0);
        uint96 price = ROOT_CONTRACT.creditPrice();
        if (price > highestCreditPrice) {
            revert CreditPriceAboveHighestAccepted(price, highestCreditPrice);
        }
        uint256 credits = uint256(packs) * CREDITS_PER_PACK;
        if (credits > type(uint64).max) revert CreditsTooLarge(credits);
        uint256 packPayment = credits * price;
        if (packPayment > type(uint96).max) revert PackPaymentTooLarge(packPayment);
        return (uint64(credits), uint96(packPayment));
    }

    /// Asks the list contract about `account` and refuses unless it answers "not listed"
    /// (SIE-258 rule 20). Reverts with an error of `SanctionsQuestion` if too little gas is
    /// left to ask.
    function _refuseUnlessNotListed(address account) private view {
        SanctionsQuestion.Answer answer = SanctionsQuestion.ask(LIST_CONTRACT, account);
        if (answer == SanctionsQuestion.Answer.Listed) revert AddressListed(account);
        if (answer != SanctionsQuestion.Answer.NotListed) revert NoValidAnswerAbout(account);
    }

    /// Checks the ETH sent, takes the tokens of a token vault and returns what arrived for
    /// the depositor (SIE-258 rules 4, 7 and 24). It never reads the vault's ETH balance,
    /// so ETH that was forced in counts for nobody.
    function _take(uint96 amount, uint96 packPayment) private returns (uint96) {
        uint256 received;
        if (TOKEN == address(0)) {
            uint256 expected = uint256(amount) + packPayment;
            if (msg.value != expected) revert WrongEtherSent(msg.value, expected);
            received = msg.value - packPayment;
        } else {
            if (msg.value != packPayment) revert WrongEtherSent(msg.value, packPayment);
            IERC20 token = IERC20(TOKEN);
            uint256 balance = token.balanceOf(address(this));
            uint256 records = uint256(_usersMoney) + _apartInAsset;
            if (balance < records) revert TokenBalanceBelowRecords(balance, records);
            // With an amount of 0 nothing is taken and nothing arrives: some tokens refuse a
            // transfer of 0, which would stop deposits of packs alone.
            if (amount != 0) {
                token.safeTransferFrom(msg.sender, address(this), amount);
                received = token.balanceOf(address(this)) - balance;
            }
        }
        if (received > type(uint96).max) revert AmountReceivedTooLarge(received);
        return uint96(received);
    }

    /// Settles a deposit: marks it, clears its stored pack payment and takes `fee` and the
    /// pack payment out of money apart, as `_book` put them in (SIE-258 rule 23). It sends
    /// nothing: whoever calls it sends both sums, or reverts. The mark is checked here and
    /// nowhere else, so the pot and a refund can never both be paid for one deposit.
    /// @param fee The deposit's fee: amount received minus amount credited, from its record.
    /// @return packPayment What the deposit paid for its packs, in wei.
    function _settle(uint64 depositNumber, uint96 fee) internal returns (uint96 packPayment) {
        PackPayment storage stored = _packPayments[depositNumber];
        if (stored.settled) revert DepositSettled(depositNumber);
        packPayment = stored.amount;
        stored.settled = true;
        stored.amount = 0;
        if (TOKEN == address(0)) {
            _apartInAsset -= fee + packPayment;
        } else {
            _apartInAsset -= fee;
            _apartInEth -= packPayment;
        }
    }

    /// Counts a deposit, stores the hash of its record and its pack payment under its
    /// number, and emits the record. The fee taken is the amount received minus the amount
    /// credited (SIE-258 rule 23).
    function _book(DepositRecord.Fields memory fields, uint96 packPayment) private {
        uint96 feeTaken = fields.received - fields.credited;
        _usersMoney += fields.credited;
        if (TOKEN == address(0)) {
            _apartInAsset += feeTaken + packPayment;
        } else {
            _apartInAsset += feeTaken;
            _apartInEth += packPayment;
        }
        bytes memory record = DepositRecord.record(fields);
        _recordHashes[fields.depositNumber] = keccak256(record);
        _packPayments[fields.depositNumber].amount = packPayment;
        emit Deposited(record, msg.sender);
    }

    /// An accepted vote on the deposit fee lands (SIE-258 rule 9). A fee above the one in
    /// force waits for its notice and is put in force by `_carryOutVote`. Any other fee is
    /// in force at once, and `VoteEnded` follows `VotePassed` in the same call: readers keep
    /// a vote with this code by its number until `VoteEnded` comes.
    /// The root contract is not asked: closed deposits and stops concern only the cap.
    /// @dev   The caller owns what the head of this contract lists as not checked here.
    /// @param action The action `0x0508` with code `0x0012`, 78 bytes. The action number
    ///        and the new fee are read from it, so the event and the stored fee cannot
    ///        differ.
    /// @param ownerSeats The owner seats that signed, for the event.
    function _landDepositFeeVote(bytes calldata action, uint8 ownerSeats) internal {
        if (action.length != FEE_ACTION_LENGTH) {
            revert WrongActionLength(action.length, FEE_ACTION_LENGTH);
        }
        uint64 actionNumber = _actionNumber(action);
        uint16 newFee = uint16(bytes2(action[ACTION_VALUE_AT:FEE_ACTION_LENGTH]));
        if (newFee > HIGHEST_DEPOSIT_FEE) revert DepositFeeTooHigh(newFee, HIGHEST_DEPOSIT_FEE);

        if (newFee > _depositFee) {
            uint64 takesEffectAt = uint64(block.timestamp) + NOTICE;
            _waitingVotes[actionNumber] = WaitingVote({value: newFee, stops: 0, code: FEE_CODE});
            _takesEffectAt[actionNumber] = takesEffectAt;
            emit VotePassed(
                action, ownerSeats, 0, 0, takesEffectAt, takesEffectAt + TIME_TO_CARRY_OUT, 0
            );
        } else {
            _depositFee = newFee;
            emit VotePassed(action, ownerSeats, 0, 0, uint64(block.timestamp), 0, 0);
            emit VoteEnded(actionNumber, CARRIED_OUT);
        }
    }

    /// An accepted raise of the cap lands (SIE-258 rule 2, ADR-113 points 4 and 5). It
    /// always waits for its notice. The root contract's number of stops is saved with this
    /// raise. Whether another raise came too short a time ago is asked only when this one
    /// is carried out.
    /// @dev   The caller owns what the head of this contract lists as not checked here.
    /// @param action The action `0x0508` with code `0x001C`, 88 bytes. The action number
    ///        and the new cap are read from it, so the event and the stored cap cannot
    ///        differ.
    /// @param ownerSeats The owner seats that signed, for the event.
    function _landCapRaise(bytes calldata action, uint8 ownerSeats) internal {
        if (action.length != CAP_ACTION_LENGTH) {
            revert WrongActionLength(action.length, CAP_ACTION_LENGTH);
        }
        uint64 actionNumber = _actionNumber(action);
        uint96 newCap = uint96(bytes12(action[ACTION_VALUE_AT:CAP_ACTION_LENGTH]));
        uint96 capInForce = _cap;
        if (newCap <= capInForce) revert CapNotRaised(newCap, capInForce);
        // Twice the cap is worked out in 32 bytes: in 12 it could wrap.
        if (newCap > 2 * uint256(capInForce)) revert CapMoreThanDoubled(newCap, capInForce);
        if (!ROOT_CONTRACT.depositsOpen()) revert DepositsNotOpen();

        uint64 takesEffectAt = uint64(block.timestamp) + NOTICE;
        _waitingVotes[actionNumber] =
            WaitingVote({value: newCap, stops: ROOT_CONTRACT.numberOfStops(), code: CAP_CODE});
        _takesEffectAt[actionNumber] = takesEffectAt;
        emit VotePassed(
            action, ownerSeats, 0, 0, takesEffectAt, takesEffectAt + TIME_TO_CARRY_OUT, 0
        );
    }

    /// Carries out the vote that waits under `actionNumber`: from the second in which its
    /// notice ends until `TIME_TO_CARRY_OUT` later, both included, and only once, because
    /// its entry is deleted.
    /// A raise of the cap also needs open deposits, the number of stops that was saved with
    /// it, and `BETWEEN_CAP_RAISES` since the last raise was carried out (ADR-113 point 5).
    /// Its new cap is not compared with the cap in force again. A raise of the fee needs
    /// none of the three, and the root contract is not asked.
    /// Whether a vote waits is told by its stored code, never by its number of stops: an
    /// empty entry holds 0 stops, which is what the root contract counts at the start.
    /// @dev   The caller owns what the head of this contract lists as not checked here.
    function _carryOutVote(uint64 actionNumber) internal {
        WaitingVote memory vote = _waitingVotes[actionNumber];
        if (vote.code == 0) revert NoWaitingVote(actionNumber);
        uint64 takesEffectAt = _takesEffectAt[actionNumber];
        if (block.timestamp < takesEffectAt) revert NoticeNotOver(takesEffectAt);
        uint64 lapsedAfter = takesEffectAt + TIME_TO_CARRY_OUT;
        if (block.timestamp > lapsedAfter) revert VoteLapsed(lapsedAfter);

        if (vote.code == CAP_CODE) {
            if (!ROOT_CONTRACT.depositsOpen()) revert DepositsNotOpen();
            uint64 stopsNow = ROOT_CONTRACT.numberOfStops();
            if (stopsNow != vote.stops) revert CapRaiseStopped(vote.stops, stopsNow);
            uint64 lastRaiseAt = _lastCapRaiseAt;
            if (lastRaiseAt != 0) {
                uint64 earliest = lastRaiseAt + BETWEEN_CAP_RAISES;
                if (block.timestamp < earliest) revert CapRaiseTooEarly(earliest);
            }
            _cap = vote.value;
            // It fits into 8 bytes for longer than Ethereum can run.
            _lastCapRaiseAt = uint64(block.timestamp);
        } else {
            // A fee was stored, which is at most `HIGHEST_DEPOSIT_FEE`.
            _depositFee = uint16(vote.value);
        }
        delete _waitingVotes[actionNumber];
        delete _takesEffectAt[actionNumber];
        emit VoteEnded(actionNumber, CARRIED_OUT);
    }

    /// The action number of an action `0x0508` that is at least 68 bytes long.
    function _actionNumber(bytes calldata action) private pure returns (uint64) {
        return uint64(bytes8(action[ACTION_NUMBER_AT:ACTION_NUMBER_AT + 8]));
    }
}
