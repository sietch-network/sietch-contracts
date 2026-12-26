// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {ISanctionsList} from "../src/interfaces/ISanctionsList.sol";
import {SanctionsQuestion} from "../src/lib/SanctionsQuestion.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {CallbackToken} from "./utils/CallbackToken.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {OddListStandIn} from "./utils/OddListStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";

/// Passes a call on with the ETH sent and hands back a refusal as it came. The vault's
/// direct caller is then this contract and not the sender of the transaction.
contract Relay {
    function pass(address target, bytes calldata call) external payable {
        (bool accepted, bytes memory answer) = target.call{value: msg.value}(call);
        if (!accepted) {
            assembly {
                revert(add(answer, 0x20), mload(answer))
            }
        }
    }
}

/// A list contract that counts its questions, which a read-only call does not allow.
contract CountingList {
    uint256 public questions;

    function isSanctioned(address) external returns (uint256) {
        ++questions;
        return 0;
    }
}

/// `deposit` and the sanctions list (SIE-414): SIE-258 rules 19 and 20 with the rows of its
/// "Done means", and ADR-101 section 10, "The question". The answers of the library alone
/// are tested in SanctionsQuestion.t.sol.
/// The token vault is a USDT vault with a cap of $1M, the ETH vault has a cap of 400 ETH and
/// the credit price is 4,000,000,000,000 wei. All are examples, not the values at launch.
contract SietchVaultSanctionsTest is Test {
    uint96 internal constant USDT_CAP = 1_000_000_000_000;
    uint96 internal constant ETH_CAP = 400 ether;

    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;
    // One pack is 171 credits (SIE-258 rule 11): 171 x 4,000,000,000,000 wei.
    uint96 internal constant PACK = 684_000_000_000_000;

    // Above the minimum of 1/100,000 of the cap (SIE-258 rule 3): 10,000,000 units and
    // 0.004 ETH.
    uint96 internal constant USDT_AMOUNT = 25_000_000;
    uint96 internal constant ETH_AMOUNT = 1 ether;

    address internal alice = makeAddr("alice");
    // On the list from the start.
    address internal mallory = makeAddr("mallory");

    /// What a refused deposit must leave as it was.
    struct Books {
        uint256 senderEther;
        uint256 senderTokens;
        uint256 vaultEther;
        uint256 vaultTokens;
        uint96 usersMoney;
        uint96 apartInAsset;
        uint96 apartInEth;
        uint64 nextDepositNumber;
        bytes32 nextRecordHash;
        uint96 nextPackPayment;
    }

    SlhDsaVerifier internal verifier;
    RootContractStandIn internal root;
    SanctionsListStandIn internal list;
    FeePotStandIn internal pot;
    MockUSDT internal usdt;
    SietchVaultHarness internal usdtVault;
    SietchVaultHarness internal ethVault;
    Relay internal relay;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        root = new RootContractStandIn();
        list = new SanctionsListStandIn();
        pot = new FeePotStandIn();
        usdt = new MockUSDT();
        relay = new Relay();
        root.setCreditPrice(CREDIT_PRICE);
        root.setDepositsOpen(true);
        list.setAnswer(mallory, 1);

        usdtVault = vaultWith(address(list), address(usdt));
        ethVault = vaultWith(address(list), address(0));

        usdt.mint(alice, 1_000_000_000);
        usdt.mint(mallory, 1_000_000_000);
        vm.deal(alice, 100 ether);
        vm.deal(mallory, 100 ether);
    }

    // ---- Who is refused (SIE-258 rule 19)

    function test_a_listed_address_that_calls_deposit_directly_with_money_is_refused_in_both_vaults()
        public
    {
        assertRefused(usdtVault, mallory, address(0), USDT_AMOUNT, 0, listed(mallory));
        assertRefused(ethVault, mallory, address(0), ETH_AMOUNT, 0, listed(mallory));

        // Only the list refused them.
        list.setAnswer(mallory, 0);
        assertAccepted(usdtVault, mallory, address(0), USDT_AMOUNT, 0);
        assertAccepted(ethVault, mallory, address(0), ETH_AMOUNT, 0);
    }

    function test_a_listed_address_that_calls_deposit_directly_with_packs_only_is_refused_in_both_vaults()
        public
    {
        assertRefused(usdtVault, mallory, address(0), 0, 2, listed(mallory));
        assertRefused(ethVault, mallory, address(0), 0, 2, listed(mallory));

        list.setAnswer(mallory, 0);
        assertAccepted(usdtVault, mallory, address(0), 0, 2);
        assertAccepted(ethVault, mallory, address(0), 0, 2);
    }

    function test_a_listed_person_who_sends_the_transaction_through_a_clean_contract_is_refused()
        public
    {
        assertEq(list.isSanctioned(address(relay)), 0);

        assertRefused(ethVault, mallory, address(relay), ETH_AMOUNT, 1, listed(mallory));

        assertAccepted(ethVault, alice, address(relay), ETH_AMOUNT, 1);
    }

    function test_a_listed_contract_that_calls_deposit_for_a_clean_sender_is_refused() public {
        list.setAnswer(address(relay), 1);

        assertRefused(ethVault, alice, address(relay), ETH_AMOUNT, 1, listed(address(relay)));

        list.setAnswer(address(relay), 0);
        assertAccepted(ethVault, alice, address(relay), ETH_AMOUNT, 1);
    }

    function test_a_listed_caller_is_named_before_a_listed_sender() public {
        list.setAnswer(address(relay), 1);

        assertRefused(ethVault, mallory, address(relay), ETH_AMOUNT, 0, listed(address(relay)));
    }

    function test_the_first_deposit_once_deposits_are_open_is_refused_for_an_address_on_the_first_list_and_accepted_for_a_clean_one()
        public
    {
        // Mallory has been on the list since before the vaults were deployed.
        root.setDepositsOpen(false);
        bytes memory closed = abi.encodeWithSelector(SietchVault.DepositsClosed.selector);
        assertRefused(usdtVault, mallory, address(0), USDT_AMOUNT, 0, closed);
        assertRefused(usdtVault, alice, address(0), USDT_AMOUNT, 0, closed);
        root.setDepositsOpen(true);

        assertRefused(usdtVault, mallory, address(0), USDT_AMOUNT, 0, listed(mallory));
        assertEq(nextDepositNumber(), 1);

        assertAccepted(usdtVault, alice, address(0), USDT_AMOUNT, 0);
        assertTrue(usdtVault.recordHash(1) != bytes32(0));
        assertEq(nextDepositNumber(), 2);
    }

    function test_a_token_that_takes_the_caller_off_the_list_during_the_transfer_does_not_get_the_deposit_accepted()
        public
    {
        CallbackToken token = new CallbackToken();
        SietchVaultHarness vault = vaultWith(address(list), address(token));
        token.mint(mallory, USDT_AMOUNT);
        token.setCallback(
            address(list), abi.encodeCall(SanctionsListStandIn.setAnswer, (mallory, 0))
        );

        assertRefused(vault, mallory, address(0), USDT_AMOUNT, 0, listed(mallory));
        assertEq(list.isSanctioned(mallory), 1);

        // The token does take her off the list as soon as one of her transfers runs.
        vm.prank(mallory);
        token.transfer(mallory, 1);
        assertTrue(token.callbackSucceeded());
        assertEq(list.isSanctioned(mallory), 0);
    }

    // ---- Who is asked about (SIE-258 rule 19)

    function test_a_direct_deposit_of_tokens_asks_about_the_one_address_twice() public {
        assertAcceptedAfterTwoQuestions(usdtVault, address(0), USDT_AMOUNT, 0);
    }

    function test_a_direct_deposit_of_packs_only_into_the_token_vault_asks_about_the_one_address_twice()
        public
    {
        assertAcceptedAfterTwoQuestions(usdtVault, address(0), 0, 1);
    }

    function test_a_direct_deposit_of_eth_asks_about_the_one_address_twice() public {
        assertAcceptedAfterTwoQuestions(ethVault, address(0), ETH_AMOUNT, 0);
    }

    function test_a_direct_deposit_of_packs_only_into_the_eth_vault_asks_about_the_one_address_twice()
        public
    {
        assertAcceptedAfterTwoQuestions(ethVault, address(0), 0, 1);
    }

    function test_a_deposit_through_a_contract_asks_about_that_contract_and_about_the_sender_once_each()
        public
    {
        assertAcceptedAfterTwoQuestions(ethVault, address(relay), ETH_AMOUNT, 0);
    }

    function test_a_deposit_of_packs_only_through_a_contract_asks_about_that_contract_and_about_the_sender_once_each()
        public
    {
        assertAcceptedAfterTwoQuestions(ethVault, address(relay), 0, 1);
    }

    // One wrong entry for one of them would otherwise stop everybody's deposits.
    function test_deposits_by_clean_callers_are_accepted_while_the_vaults_the_root_contract_the_fee_pot_and_the_token_are_listed()
        public
    {
        list.setAnswer(address(usdtVault), 1);
        list.setAnswer(address(ethVault), 1);
        list.setAnswer(address(root), 1);
        list.setAnswer(address(pot), 1);
        list.setAnswer(address(usdt), 1);

        // Two questions for each of the three deposits, and none about anybody else.
        vm.expectCall(address(list), question(alice), 5);
        vm.expectCall(address(list), question(address(relay)), 1);
        vm.expectCall(address(list), "", 6);
        assertAccepted(usdtVault, alice, address(0), USDT_AMOUNT, 1);
        assertAccepted(ethVault, alice, address(0), ETH_AMOUNT, 1);
        assertAccepted(ethVault, alice, address(relay), ETH_AMOUNT, 1);
    }

    // An exempt address would be a way around the check.
    function test_the_vaults_the_root_contract_the_fee_pot_and_the_token_are_refused_as_callers_while_they_are_listed()
        public
    {
        address[5] memory parties =
            [address(usdtVault), address(ethVault), address(root), address(pot), address(usdt)];
        for (uint256 place = 0; place < parties.length; ++place) {
            list.setAnswer(parties[place], 1);
            vm.deal(parties[place], ETH_AMOUNT);

            assertRefused(
                ethVault, parties[place], address(0), ETH_AMOUNT, 0, listed(parties[place])
            );
        }
    }

    // ---- Answers of the list contract (SIE-258 rule 20)

    function test_a_deposit_is_refused_if_the_list_contract_reverts() public {
        OddListStandIn odd = new OddListStandIn();
        odd.revertWith("");

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_reverts_with_32_bytes_that_hold_0()
        public
    {
        OddListStandIn odd = new OddListStandIn();
        odd.revertWith(bytes.concat(bytes32(0)));

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_reverts_with_32_bytes_that_hold_1()
        public
    {
        OddListStandIn odd = new OddListStandIn();
        odd.revertWith(bytes.concat(bytes32(uint256(1))));

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_uses_up_its_gas() public {
        OddListStandIn odd = new OddListStandIn();
        odd.useUpGas();

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_has_no_code() public {
        address empty = makeAddr("no code");
        assertEq(empty.code.length, 0);

        assertRefusedWithoutAValidAnswer(empty);
    }

    function test_a_deposit_is_refused_if_the_list_contract_answers_with_0_bytes() public {
        OddListStandIn odd = new OddListStandIn();
        odd.answerWith("");

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_answers_with_31_bytes() public {
        OddListStandIn odd = new OddListStandIn();
        odd.answerWith(new bytes(31));

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    // The first 32 bytes alone would be the number 0, "not listed".
    function test_a_deposit_is_refused_if_the_list_contract_answers_with_33_bytes() public {
        OddListStandIn odd = new OddListStandIn();
        odd.answerWith(new bytes(33));

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_answers_with_64_bytes() public {
        OddListStandIn odd = new OddListStandIn();
        odd.answerWith(new bytes(64));

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_answers_with_100000_bytes() public {
        OddListStandIn odd = new OddListStandIn();
        odd.answerWithZeros(100_000);

        assertRefusedWithoutAValidAnswer(address(odd));
    }

    function test_a_deposit_is_refused_if_the_list_contract_answers_with_the_number_2_for_the_caller()
        public
    {
        list.setAnswer(alice, 2);

        assertRefused(usdtVault, alice, address(0), USDT_AMOUNT, 1, noValidAnswer(alice));
        assertRefused(ethVault, alice, address(0), ETH_AMOUNT, 1, noValidAnswer(alice));

        list.setAnswer(alice, 0);
        assertAccepted(usdtVault, alice, address(0), USDT_AMOUNT, 1);
        assertAccepted(ethVault, alice, address(0), ETH_AMOUNT, 1);
    }

    function test_a_deposit_is_refused_if_the_list_contract_answers_with_the_number_2_for_the_sender()
        public
    {
        list.setAnswer(alice, 2);

        assertRefused(ethVault, alice, address(relay), ETH_AMOUNT, 1, noValidAnswer(alice));
    }

    function test_a_deposit_is_refused_if_the_list_contract_writes_when_it_is_asked() public {
        CountingList counting = new CountingList();

        assertRefusedWithoutAValidAnswer(address(counting));
        assertEq(counting.questions(), 0);
    }

    // ---- Too little gas for the question (SIE-258 rule 20, SIE-259 rule 29)

    function test_a_deposit_by_a_listed_caller_with_too_little_gas_for_the_question_reverts_as_a_whole()
        public
    {
        assertRevertsWithTooLittleGas(mallory);

        assertRefused(usdtVault, mallory, address(0), USDT_AMOUNT, 0, listed(mallory));
    }

    function test_a_deposit_by_a_clean_caller_with_too_little_gas_for_the_question_reverts_as_a_whole()
        public
    {
        assertRevertsWithTooLittleGas(alice);

        assertAccepted(usdtVault, alice, address(0), USDT_AMOUNT, 0);
    }

    // ---- Helpers

    /// Alice deposits, directly or through `passesOn`. The list contract is asked exactly
    /// twice, each time with the 100,000 gas of ADR-101 section 10: about the vault's
    /// direct caller and about the sender of the transaction.
    function assertAcceptedAfterTwoQuestions(
        SietchVaultHarness vault,
        address passesOn,
        uint96 amount,
        uint64 packs
    ) internal {
        if (passesOn == address(0)) {
            vm.expectCall(address(list), 0, 100_000, question(alice), 2);
        } else {
            vm.expectCall(address(list), 0, 100_000, question(passesOn), 1);
            vm.expectCall(address(list), 0, 100_000, question(alice), 1);
        }
        // Every call to the list contract, whatever it asks.
        vm.expectCall(address(list), "", 2);

        assertAccepted(vault, alice, passesOn, amount, packs);
    }

    /// With `listContract` as the list contract of both vaults, a deposit by Alice is
    /// refused for want of a valid answer about her.
    function assertRefusedWithoutAValidAnswer(address listContract) internal {
        SietchVaultHarness tokenVault = vaultWith(listContract, address(usdt));
        SietchVaultHarness etherVault = vaultWith(listContract, address(0));

        assertRefused(tokenVault, alice, address(0), USDT_AMOUNT, 1, noValidAnswer(alice));
        assertRefused(etherVault, alice, address(0), ETH_AMOUNT, 1, noValidAnswer(alice));
    }

    /// `sender` calls the token vault with all the gas that must be left before the first
    /// question. Some of it is spent by then, so the call must revert with the named error
    /// and leave everything as it was.
    function assertRevertsWithTooLittleGas(address sender) internal {
        Books memory books = booksOf(usdtVault, sender);
        bytes memory call = depositCall(USDT_AMOUNT, 0);

        vm.prank(sender, sender);
        (bool taken, bytes memory answer) = address(usdtVault).call{gas: 110_000}(call);

        assertFalse(taken, "accepted");
        // The name and two numbers of 32 bytes each. A call that ran out of gas would have
        // answered with no bytes.
        assertEq(answer.length, 68, "length of the refusal");
        assertEq(bytes4(answer), SanctionsQuestion.TooLittleGasForQuestion.selector, "refusal");
        uint256 gasLeft;
        uint256 gasNeeded;
        assembly ("memory-safe") {
            gasLeft := mload(add(answer, 0x24))
            gasNeeded := mload(add(answer, 0x44))
        }
        assertEq(gasNeeded, 110_000, "gas needed");
        assertLt(gasLeft, 110_000, "gas left");
        assertEq(abi.encode(booksOf(usdtVault, sender)), abi.encode(books), "the books changed");
    }

    /// `sender` sends a transaction with a deposit and exactly the ETH of SIE-258 rule 24:
    /// straight to the vault, or to `passesOn`, which is then the vault's direct caller.
    function send(
        SietchVaultHarness vault,
        address sender,
        address passesOn,
        uint96 amount,
        uint64 packs
    ) internal returns (bool taken, bytes memory answer) {
        uint256 value = uint256(packs) * PACK;
        if (vault.token() == address(0)) value += amount;
        bytes memory call = depositCall(amount, packs);

        vm.prank(sender, sender);
        if (passesOn == address(0)) {
            (taken, answer) = address(vault).call{value: value}(call);
        } else {
            (taken, answer) =
                passesOn.call{value: value}(abi.encodeCall(Relay.pass, (address(vault), call)));
        }
    }

    /// The deposit must be refused with exactly `refusal`. The sender's balances and the
    /// vault's, the books and the next deposit number stay as they were.
    function assertRefused(
        SietchVaultHarness vault,
        address sender,
        address passesOn,
        uint96 amount,
        uint64 packs,
        bytes memory refusal
    ) internal {
        Books memory books = booksOf(vault, sender);

        (bool taken, bytes memory answer) = send(vault, sender, passesOn, amount, packs);

        assertFalse(taken, "accepted");
        assertEq(answer, refusal, "refusal");
        assertEq(abi.encode(booksOf(vault, sender)), abi.encode(books), "the books changed");
    }

    /// The deposit must be accepted: it gets the next deposit number, its amount is
    /// credited in full at the fee of 0 and its event names the vault's direct caller.
    function assertAccepted(
        SietchVaultHarness vault,
        address sender,
        address passesOn,
        uint96 amount,
        uint64 packs
    ) internal {
        Books memory books = booksOf(vault, sender);

        vm.recordLogs();
        (bool taken,) = send(vault, sender, passesOn, amount, packs);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertTrue(taken, "refused");
        assertEq(nextDepositNumber(), books.nextDepositNumber + 1, "next deposit number");
        assertEq(vault.usersMoney(), uint256(books.usersMoney) + amount, "users' money");
        assertTrue(vault.recordHash(books.nextDepositNumber) != bytes32(0), "record hash");
        // The vault's event is the last thing a deposit does.
        (, address caller) = abi.decode(logs[logs.length - 1].data, (bytes, address));
        assertEq(caller, passesOn == address(0) ? sender : passesOn, "caller in the event");
    }

    function booksOf(SietchVaultHarness vault, address sender)
        internal
        view
        returns (Books memory books)
    {
        address token = vault.token();
        books.senderEther = sender.balance;
        books.vaultEther = address(vault).balance;
        if (token != address(0)) {
            books.senderTokens = IERC20(token).balanceOf(sender);
            books.vaultTokens = IERC20(token).balanceOf(address(vault));
        }
        books.usersMoney = vault.usersMoney();
        books.apartInAsset = vault.apartInAsset();
        books.apartInEth = vault.apartInEth();
        books.nextDepositNumber = nextDepositNumber();
        books.nextRecordHash = vault.recordHash(books.nextDepositNumber);
        books.nextPackPayment = vault.packPayment(books.nextDepositNumber);
    }

    /// The next deposit number of the root contract's stand-in, which has no call that
    /// shows it. It stands in its storage place 0 behind two flags (1 byte each) and the
    /// credit price (12).
    function nextDepositNumber() internal view returns (uint64) {
        return uint64(uint256(vm.load(address(root), bytes32(0))) >> 112);
    }

    function depositCall(uint96 amount, uint64 packs) internal pure returns (bytes memory) {
        return abi.encodeCall(
            SietchVault.deposit,
            (
                keccak256("key root"),
                keccak256("spend hash"),
                keccak256("randomness"),
                1,
                amount,
                packs,
                15,
                CREDIT_PRICE
            )
        );
    }

    function question(address account) internal pure returns (bytes memory) {
        return abi.encodeCall(ISanctionsList.isSanctioned, (account));
    }

    function listed(address account) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchVault.AddressListed.selector, account);
    }

    function noValidAnswer(address account) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchVault.NoValidAnswerAbout.selector, account);
    }

    /// A vault of `token`, or the ETH vault for the zero address, that asks `listContract`.
    /// Alice and Mallory have approved it for their tokens.
    function vaultWith(address listContract, address token)
        internal
        returns (SietchVaultHarness vault)
    {
        vault = new SietchVaultHarness(
            SietchVault.Setup({
                asset: token == address(0) ? 1 : 2,
                token: token,
                // Test networks use generations from 0x8000 up (ADR-101 section 0).
                generation: 0x8001,
                cap: token == address(0) ? ETH_CAP : USDT_CAP,
                largestQuickPayment: 1,
                largestSmallRequest: 1,
                rootContract: address(root),
                feePot: address(pot),
                listContract: listContract,
                slhDsaVerifier: address(verifier),
                slhDsaVerifierCodeHash: address(verifier).codehash
            })
        );
        if (token == address(0)) return vault;
        // USDT answers an approval with no bytes, so the answer is not read.
        bytes memory approval = abi.encodeCall(IERC20.approve, (address(vault), type(uint256).max));
        vm.prank(alice);
        (bool aliceApproved,) = token.call(approval);
        vm.prank(mallory);
        (bool malloryApproved,) = token.call(approval);
        assertTrue(aliceApproved && malloryApproved);
    }
}
