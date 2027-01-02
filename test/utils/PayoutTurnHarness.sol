// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Checkpoints} from "@openzeppelin/contracts/utils/structs/Checkpoints.sol";
import {DailyLimits} from "../../src/lib/DailyLimits.sol";
import {HeldBalance} from "../../src/lib/HeldBalance.sol";
import {PayoutTurn} from "../../src/lib/PayoutTurn.sol";

/// Stands where the vault will stand. It holds the storage of the library, users' money and
/// what each debt is still owed, makes the inner call to itself, and sends ETH in it. What
/// the root contract and the terms will answer is set by the test. Times come in as
/// arguments.
contract PayoutTurnHarness {
    using Checkpoints for Checkpoints.Trace208;

    enum Outcome {
        Paid,
        NoRoom,
        Refused,
        Failed
    }

    /// The one error with which the inner call ends when the receiver refuses the money.
    error ReceiverRefused();
    error NotTheVaultItself();
    error InnerCallReverted();

    PayoutTurn.Ledger internal ledger;
    uint96 public usersMoney;
    mapping(bytes32 debt => uint96) public owed;
    mapping(bytes32 debt => bool) internal accepted;

    uint64 public pausedSeconds;
    bool public released;
    bool public exitOpen;
    uint96 public largestSmall = 1_000;
    /// The gas that the inner call gets, or 0 for all that is left.
    uint256 public innerGas;

    function deposit(uint48 time, uint96 amount) external {
        usersMoney += amount;
        HeldBalance.record(ledger.held, time, usersMoney);
    }

    /// Money that leaves outside the rules, as in row 21 of ADR-120.
    function lose(uint48 time, uint96 amount) external {
        usersMoney -= amount;
        HeldBalance.record(ledger.held, time, usersMoney);
    }

    /// Payments booked without a debt, to make long lists.
    function book(uint48 time, uint96 quick, uint96 small, uint96 large) external {
        DailyLimits.bookQuick(ledger.totals, time, quick);
        DailyLimits.bookSide(
            ledger.totals, time, DailyLimits.Pool.Small, DailyLimits.Side.Slow, small
        );
        DailyLimits.bookSide(
            ledger.totals, time, DailyLimits.Pool.Large, DailyLimits.Side.Slow, large
        );
        usersMoney -= quick + small + large;
        HeldBalance.record(ledger.held, time, usersMoney);
    }

    function setPausedSeconds(uint64 seconds_) external {
        pausedSeconds = seconds_;
    }

    function setReleased(bool isReleased) external {
        released = isReleased;
    }

    function setExitOpen(bool isOpen) external {
        exitOpen = isOpen;
    }

    function setLargestSmall(uint96 amount) external {
        largestSmall = amount;
    }

    function setInnerGas(uint256 gas_) external {
        innerGas = gas_;
    }

    /// One payout call for a debt. Its first call accepts it, with its whole amount owed.
    /// @param listed Whether the list contract calls the receiver listed.
    function send(
        uint48 time,
        bytes32 key,
        DailyLimits.Side side,
        uint96 whole,
        address receiver,
        bool listed
    ) external returns (Outcome outcome, uint96 part) {
        PayoutTurn.Turn memory turn = PayoutTurn.start(
            ledger, momentAt(time), debtOf(key, side, whole), largestSmall, listed
        );
        if (turn.part == 0) return (listed ? Outcome.Refused : Outcome.NoRoom, 0);

        try this.payInside{gas: innerGas == 0 ? gasleft() : innerGas}(turn, receiver) {
            return (Outcome.Paid, turn.part);
        } catch (bytes memory reason) {
            if (keccak256(reason) != keccak256(abi.encodeWithSelector(ReceiverRefused.selector))) {
                revert InnerCallReverted();
            }
            PayoutTurn.fail(ledger, turn);
            return (Outcome.Failed, 0);
        }
    }

    /// The inner call: everything is written, then the money is sent.
    function payInside(PayoutTurn.Turn calldata turn, address receiver) external {
        if (msg.sender != address(this)) revert NotTheVaultItself();
        PayoutTurn.pay(ledger, turn);
        usersMoney -= turn.part;
        owed[turn.key] -= turn.part;
        (bool sent,) = receiver.call{value: turn.part}("");
        if (!sent) revert ReceiverRefused();
    }

    function payQuick(uint48 time, uint96 share) external returns (bool fits) {
        fits = PayoutTurn.payQuick(ledger, time, usersMoney, share);
        if (fits) usersMoney -= share;
    }

    /// Steps 1 and 2 of a call with nothing between them, and no money sent.
    /// @return used The gas of the calls into the library.
    function sendForGas(uint48 time, bytes32 key, DailyLimits.Side side, uint96 whole)
        external
        returns (uint256 used, uint96 part)
    {
        PayoutTurn.Moment memory moment = momentAt(time);
        PayoutTurn.Debt memory debt = debtOf(key, side, whole);
        uint256 before = gasleft();
        PayoutTurn.Turn memory turn = PayoutTurn.start(ledger, moment, debt, largestSmall, false);
        if (turn.part != 0) PayoutTurn.pay(ledger, turn);
        used = before - gasleft();
        part = turn.part;
        usersMoney -= part;
        owed[key] -= part;
    }

    /// A second step 2 or 3 with the `Turn` that a call without room gave back.
    function payAfterNoRoom(uint48 time, bytes32 key, DailyLimits.Side side, uint96 whole)
        external
    {
        PayoutTurn.pay(ledger, overTurn(time, key, side, whole));
    }

    function failAfterNoRoom(uint48 time, bytes32 key, DailyLimits.Side side, uint96 whole)
        external
    {
        PayoutTurn.fail(ledger, overTurn(time, key, side, whole));
    }

    function roomLeft(uint48 time) external view returns (uint96[7] memory) {
        return PayoutTurn.roomLeft(ledger, momentAt(time), exitOpen);
    }

    /// `room` of ADR-120 point 4 from the queues as they are stored, which is "room now" at
    /// the start of a call at `time`.
    function roomNow(uint48 time, DailyLimits.Pool pool, DailyLimits.Side side)
        external
        view
        returns (uint256)
    {
        DailyLimits.Basis memory basis =
            DailyLimits.Basis(HeldBalance.highest(ledger.held, time), usersMoney, released);
        DailyLimits.Paid memory found = DailyLimits.paidInLastDay(ledger.totals, time);
        return PayoutTurn.roomsOf(basis, found, pool, ledger.queues[uint256(pool)])[uint256(side)];
    }

    function paid(uint48 time) external view returns (DailyLimits.Paid memory) {
        return DailyLimits.paidInLastDay(ledger.totals, time);
    }

    function highest(uint48 time) external view returns (uint96) {
        return HeldBalance.highest(ledger.held, time);
    }

    function queue(DailyLimits.Pool pool, DailyLimits.Side side)
        external
        view
        returns (PayoutTurn.Queue memory)
    {
        return ledger.queues[uint256(pool)][uint256(side)];
    }

    function queues() external view returns (PayoutTurn.Queue[2][2] memory) {
        return ledger.queues;
    }

    /// @return places The place of each debt.
    /// @return stillOwed What each is still owed.
    function placesOf(bytes32[] calldata keys)
        external
        view
        returns (PayoutTurn.Place[] memory places, uint96[] memory stillOwed)
    {
        places = new PayoutTurn.Place[](keys.length);
        stillOwed = new uint96[](keys.length);
        for (uint256 i = 0; i < keys.length; ++i) {
            places[i] = ledger.places[keys[i]];
            stillOwed[i] = owed[keys[i]];
        }
    }

    /// @return slot The first of the two storage places of a queue.
    function queueSlot(DailyLimits.Pool pool, DailyLimits.Side side)
        external
        view
        returns (uint256 slot)
    {
        PayoutTurn.Queue storage found = ledger.queues[uint256(pool)][uint256(side)];
        assembly {
            slot := found.slot
        }
    }

    function place(bytes32 key) external view returns (PayoutTurn.Place memory) {
        return ledger.places[key];
    }

    function lengths()
        external
        view
        returns (uint256 levels, uint256 peaks, uint256 quick, uint256 small, uint256 large)
    {
        return (
            ledger.held.levels.length,
            ledger.held.peaks.length,
            ledger.totals.quick.length(),
            ledger.totals.pools[0].length(),
            ledger.totals.pools[1].length()
        );
    }

    function momentAt(uint48 time) private view returns (PayoutTurn.Moment memory) {
        return PayoutTurn.Moment(time, pausedSeconds, released, usersMoney);
    }

    function debtOf(bytes32 key, DailyLimits.Side side, uint96 whole)
        private
        returns (PayoutTurn.Debt memory)
    {
        if (!accepted[key]) {
            accepted[key] = true;
            owed[key] = whole;
        }
        return PayoutTurn.Debt(key, side, whole, owed[key]);
    }

    function overTurn(uint48 time, bytes32 key, DailyLimits.Side side, uint96 whole)
        private
        returns (PayoutTurn.Turn memory turn)
    {
        turn = PayoutTurn.start(
            ledger, momentAt(time), debtOf(key, side, whole), largestSmall, false
        );
        require(turn.part == 0, "the call found room");
    }
}

/// Takes the money and reads both views while it is paid.
contract ReadingReceiver {
    PayoutTurnHarness internal immutable VAULT;
    uint48 internal time;

    uint96[7] internal room;
    DailyLimits.Paid internal paid;
    uint256 public timesPaid;

    constructor(PayoutTurnHarness vault) {
        VAULT = vault;
    }

    /// The time of the block in which it will be paid.
    function readAt(uint48 time_) external {
        time = time_;
    }

    receive() external payable {
        room = VAULT.roomLeft(time);
        paid = VAULT.paid(time);
        ++timesPaid;
    }

    function seen() external view returns (uint96[7] memory, DailyLimits.Paid memory) {
        return (room, paid);
    }
}

/// Refuses the money while it is told to.
contract RefusingReceiver {
    bool public refuses = true;

    function setRefuses(bool value) external {
        refuses = value;
    }

    receive() external payable {
        require(!refuses, "no");
    }
}
