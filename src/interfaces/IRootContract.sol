// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

/// @title  IRootContract
/// @notice What a vault needs from the root contract of its generation (SIE-256). These
///         calls stay between our own contracts, so ADR-101 gives them no layout.
/// @dev    "Own vault" means a vault in the root contract's list, which is fixed at its
///         deployment. "The lock" is the lock during payments of SIE-259 rule 26.
interface IRootContract {
    /// @notice Gives out the next deposit number: one count for all vaults of the
    ///         generation, first 1, last 2^32 - 1 (SIE-256 rule 15).
    /// @dev    Only an own vault may call it. It reverts for any other caller, once
    ///         2^32 - 1 has been given out, and while the lock is on. The vault asks
    ///         `depositsOpen` itself before it takes a number.
    function takeDepositNumber() external returns (uint64 depositNumber);

    /// @notice Whether a vault may take a deposit now (SIE-258 rule 8).
    /// @dev    Anyone may ask, and it does not revert. False from deployment until the
    ///         reopening vote is carried out, while a hold is active, after a vote to
    ///         close deposits, after a shutdown vote or the backup switch, and once the
    ///         exit is open.
    function depositsOpen() external view returns (bool);

    /// @notice The price of one fee credit now, in wei (SIE-258 rule 12).
    /// @dev    Anyone may ask, and it does not revert. All vaults of the generation use
    ///         this one price, and no vault keeps a copy.
    function creditPrice() external view returns (uint96);

    /// @notice Records every root whose finishing time has come, oldest first, as
    ///         `finishRoot` does (SIE-256 rule 9). Then it returns the highest deposit
    ///         number that F, the newest finished root, covers.
    /// @dev    Anyone may call it. It reverts while the lock is on. The answer is 0 while
    ///         F is root 0. F covers a deposit whose number is not above the answer. A
    ///         vault call that needs F calls this first, so it never reads an F that is
    ///         out of date.
    function recordFinishedRoots() external returns (uint64 highestDepositCovered);

    /// @notice The number of stops (ADR-113 point 5). It starts at 0 and only rises.
    /// @dev    Anyone may ask, and it does not revert. It rises by exactly 1 with each of
    ///         these, and with nothing else: a rejection of a root (`0x0008`), a void by
    ///         path (`voidRoot`), a vote to close deposits (`0x0004`), also while they are
    ///         closed already, a shutdown vote (`0x0010`) and the backup switch (`0x0011`).
    ///         A vault keeps the number with each raise of its cap that lands, and refuses
    ///         to carry the raise out once the number has changed.
    function numberOfStops() external view returns (uint64);

    /// @notice Whether Slow and forced payouts may use Quick's 2% of the daily limit
    ///         (ADR-120).
    /// @dev    Anyone may ask, and it does not revert. False at deployment. It turns true
    ///         with a rejection of a root (`0x0008`), a void by path (`voidRoot`), a
    ///         rejection of Quick alone (`0x0009`), a shutdown vote (`0x0010`) and the backup
    ///         switch (`0x0011`), also if Quick was shut already. Only a reopening of Quick
    ///         (`0x0007`) that is carried out turns it false.
    function quickShareReleased() external view returns (bool);

    /// @notice Whether the lock is on: a vault of the generation is sending money.
    /// @dev    Anyone may ask, and it does not revert. While the answer is true, every
    ///         call that changes anything in the root contract or in a vault of the
    ///         generation reverts.
    function paymentLocked() external view returns (bool);

    /// @notice Sets the lock. A vault calls it right before it sends money.
    /// @dev    Only an own vault may call it (SIE-256 rule 18). It reverts for any other
    ///         caller, and while the lock is on.
    function lockPayments() external;

    /// @notice Lifts the lock. The vault calls it once the money is sent.
    /// @dev    Only the vault that set the lock may call it. It reverts for any other
    ///         caller, and while the lock is not on.
    function unlockPayments() external;
}
