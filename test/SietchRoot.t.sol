// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {SietchRoot} from "../src/SietchRoot.sol";
import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {IRootContract} from "../src/interfaces/IRootContract.sol";
import {PinnedCode} from "../src/lib/PinnedCode.sol";
import {ValidatorSeats} from "../src/lib/ValidatorSeats.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchRootHarness} from "./utils/SietchRootHarness.sol";
import {VaultStandIn} from "./utils/VaultStandIn.sol";

/// The frame of the root contract (SIE-548): what its constructor refuses, root 0, the
/// deposit numbers, the lock during payments and the four fixed views. The vaults of a
/// deployment are two real ones, ETH and USDT, unless a test says otherwise.
/// The lock stands in transient storage, so these tests need every call of a test to be a
/// transaction of its own.
/// forge-config: default.isolate = true
contract SietchRootTest is Test {
    // Test networks use generations from 0x8000 up (ADR-101 section 0).
    uint16 internal constant GENERATION = 0x8001;

    uint64 internal constant ETH_ASSET = 1;
    uint64 internal constant USDT_ASSET = 2;

    // Wei for one credit, inside the bounds of SIE-258 rule 12.
    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;

    // The selector of no function of the root contract.
    bytes internal constant UNKNOWN_CALL = hex"deadbeef";

    // What Solidity's decoder reverts with: no data.
    bytes internal constant DECODER_REFUSAL = "";

    SlhDsaVerifier internal slhDsa;
    address internal leanSphincs;
    MockUSDT internal usdt;
    FeePotStandIn internal pot;

    function setUp() public {
        slhDsa = new SlhDsaVerifier();
        bytes memory initcode =
            vm.parseBytes(vm.readFile("vendor/lean-sphincs/bytecode/leansphincs_initcode.hex"));
        address deployed;
        assembly {
            deployed := create(0, add(initcode, 0x20), mload(initcode))
        }
        require(deployed != address(0), "leanSPHINCS not deployed");
        leanSphincs = deployed;
        usdt = new MockUSDT();
        pot = new FeePotStandIn();
    }

    // ---- The deployment

    function test_the_deployment_after_the_list_contract_and_two_vaults_shows_the_values_given()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        address expected = SanctionsListStandIn(setup.listContract).rootContract();

        SietchRoot root = new SietchRoot(setup);

        assertEq(address(root), expected);
        assertEq(root.generation(), GENERATION);
        assertEq(root.listContract(), setup.listContract);
        assertEq(root.firstValidatorSet(), setHash(setup.firstValidatorSet));
        SietchRoot.Vault[] memory vaults = root.vaultList();
        assertEq(vaults.length, 2);
        assertEq(vaults[0].asset, ETH_ASSET);
        assertEq(vaults[0].vault, setup.vaults[0].vault);
        assertEq(vaults[1].asset, USDT_ASSET);
        assertEq(vaults[1].vault, setup.vaults[1].vault);
    }

    function test_the_two_verifiers_given_at_deployment_are_kept() public {
        SietchRootHarness root = new SietchRootHarness(validSetup());

        assertEq(root.leanSphincsVerifier(), leanSphincs);
        assertEq(root.slhDsaVerifier(), address(slhDsa));
    }

    function test_one_other_transaction_of_the_deploying_account_before_it_fails_the_deployment()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        address named = SanctionsListStandIn(setup.listContract).rootContract();

        // Uses up the address that the list contract names.
        new FeePotStandIn();

        refused(
            setup, abi.encodeWithSelector(SietchRoot.ListNamesAnotherRootContract.selector, named)
        );
    }

    // ---- The credit price (SIE-258 rule 12): 0.000001 to 0.00002 ETH

    function test_a_credit_price_of_0_000001_eth_is_accepted() public {
        assertAcceptedCreditPrice(1_000_000_000_000);
    }

    function test_a_credit_price_of_0_00002_eth_is_accepted() public {
        assertAcceptedCreditPrice(20_000_000_000_000);
    }

    function test_a_credit_price_one_wei_below_0_000001_eth_is_refused() public {
        assertRefusedCreditPrice(999_999_999_999);
    }

    function test_a_credit_price_one_wei_above_0_00002_eth_is_refused() public {
        assertRefusedCreditPrice(20_000_000_000_001);
    }

    // ---- The two verifiers. Where an address has no code, its own code hash is the
    // expected one, so that only the missing code can refuse.

    function test_a_leansphincs_verifier_without_code_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.leanSphincsVerifier = makeAddr("no code");
        setup.leanSphincsVerifierCodeHash = setup.leanSphincsVerifier.codehash;

        refused(setup, abi.encodeWithSelector(PinnedCode.NoCode.selector, makeAddr("no code")));
    }

    function test_an_slh_dsa_verifier_without_code_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.slhDsaVerifier = makeAddr("no code");
        setup.slhDsaVerifierCodeHash = setup.slhDsaVerifier.codehash;

        refused(setup, abi.encodeWithSelector(PinnedCode.NoCode.selector, makeAddr("no code")));
    }

    function test_other_code_in_place_of_the_leansphincs_verifier_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.leanSphincsVerifier = address(usdt);

        refused(setup, wrongCodeHash(address(usdt), leanSphincs.codehash));
    }

    function test_other_code_in_place_of_the_slh_dsa_verifier_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.slhDsaVerifier = address(usdt);

        refused(setup, wrongCodeHash(address(usdt), address(slhDsa).codehash));
    }

    function test_the_leansphincs_verifier_with_the_code_hash_of_the_other_one_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.leanSphincsVerifierCodeHash = address(slhDsa).codehash;

        refused(setup, wrongCodeHash(leanSphincs, address(slhDsa).codehash));
    }

    function test_the_slh_dsa_verifier_with_the_code_hash_of_the_other_one_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.slhDsaVerifierCodeHash = leanSphincs.codehash;

        refused(setup, wrongCodeHash(address(slhDsa), leanSphincs.codehash));
    }

    // ---- The list contract (SIE-256 rule 23). The vaults name the same bad address, so that
    // only the check of the list contract itself can refuse.

    function test_a_list_contract_without_code_is_refused() public {
        address list = makeAddr("no list contract");
        SietchRoot.Setup memory setup = setupWith(list);

        refused(setup, abi.encodeWithSelector(PinnedCode.NoCode.selector, list));
    }

    function test_a_list_contract_that_is_a_delegated_account_is_refused() public {
        address code = address(new SanctionsListStandIn());
        (address account, uint256 key) = makeAddrAndKey("delegated list contract");
        vm.signAndAttachDelegation(code, key);
        assertEq(account.code, abi.encodePacked(hex"ef0100", code));
        SietchRoot.Setup memory setup = setupWith(account);
        // The account names the right root contract, from its own storage.
        nameNextDeployment(account);
        assertEq(
            SanctionsListStandIn(account).rootContract(),
            vm.computeCreateAddress(address(this), vm.getNonce(address(this)))
        );

        refused(setup, abi.encodeWithSelector(PinnedCode.DelegatedAccount.selector, account));
    }

    function test_a_list_contract_that_names_another_root_contract_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        address other = makeAddr("another root contract");
        SanctionsListStandIn(setup.listContract).setRootContract(other);

        refused(
            setup, abi.encodeWithSelector(SietchRoot.ListNamesAnotherRootContract.selector, other)
        );
    }

    function test_a_list_contract_whose_view_reverts_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.mockCallRevert(setup.listContract, rootContractCall(), "no answer");

        refused(setup, "no answer");
    }

    function test_a_list_contract_whose_view_returns_31_bytes_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.mockCall(setup.listContract, rootContractCall(), abi.encodePacked(uint248(1)));

        refused(setup, DECODER_REFUSAL);
    }

    function test_a_list_contract_whose_view_returns_a_bit_above_the_160_of_an_address_is_refused()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        address named = SanctionsListStandIn(setup.listContract).rootContract();
        // The right address in its 160 bits, so that cutting the rest off would accept it.
        vm.mockCall(setup.listContract, rootContractCall(), withBit160(named));

        refused(setup, DECODER_REFUSAL);
    }

    // ---- The vaults (SIE-256 rule 23). The bad vault is the second one, unless named.

    function test_a_vault_without_code_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.vaults[1].vault = makeAddr("no vault");

        refused(setup, abi.encodeWithSelector(PinnedCode.NoCode.selector, makeAddr("no vault")));
    }

    function test_a_vault_that_is_a_delegated_account_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        address code = setup.vaults[1].vault;
        (address account, uint256 key) = makeAddrAndKey("delegated vault");
        vm.signAndAttachDelegation(code, key);
        assertEq(account.code, abi.encodePacked(hex"ef0100", code));
        // The asset and the list contract are in the vault's code, so the account shows both.
        assertEq(SietchVault(account).asset(), USDT_ASSET);
        assertEq(SietchVault(account).listContract(), setup.listContract);
        setup.vaults[1].vault = account;
        nameNextDeployment(setup.listContract);

        refused(setup, abi.encodeWithSelector(PinnedCode.DelegatedAccount.selector, account));
    }

    function test_a_vault_with_another_list_contract_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        address other = address(new SanctionsListStandIn());
        address vault = address(deployVault(USDT_ASSET, address(usdt), address(0), other));
        setup.vaults[1].vault = vault;
        nameNextDeployment(setup.listContract);

        refused(
            setup,
            abi.encodeWithSelector(SietchRoot.VaultNamesAnotherListContract.selector, vault, other)
        );
    }

    function test_a_vault_with_another_asset_than_the_list_says_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.vaults[1].asset = 3;

        refused(setup, anotherAsset(setup.vaults[1].vault, USDT_ASSET, 3));
    }

    function test_a_first_vault_with_another_asset_than_the_list_says_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.vaults[0].asset = 0;

        refused(setup, anotherAsset(setup.vaults[0].vault, ETH_ASSET, 0));
    }

    function test_a_vault_whose_asset_view_reverts_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.mockCallRevert(setup.vaults[1].vault, assetCall(), "no answer");

        refused(setup, "no answer");
    }

    function test_a_vault_whose_asset_view_returns_31_bytes_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.mockCall(setup.vaults[1].vault, assetCall(), abi.encodePacked(uint248(USDT_ASSET)));

        refused(setup, DECODER_REFUSAL);
    }

    function test_a_vault_whose_asset_view_returns_2_to_the_64_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.mockCall(setup.vaults[1].vault, assetCall(), abi.encode(uint256(1) << 64));

        refused(setup, DECODER_REFUSAL);
    }

    function test_a_vault_whose_list_contract_view_returns_a_bit_above_the_160_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.mockCall(
            setup.vaults[1].vault,
            abi.encodeCall(SietchVault.listContract, ()),
            withBit160(setup.listContract)
        );

        refused(setup, DECODER_REFUSAL);
    }

    // ---- One asset stands once, and the assets rise (SIE-256 rule 23). Every vault below
    // has the asset that the list says.

    function test_the_same_asset_twice_side_by_side_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        address second =
            address(deployVault(USDT_ASSET, address(usdt), address(0), setup.listContract));
        setup.vaults = threeOf(setup.vaults[0], setup.vaults[1], USDT_ASSET, second);
        nameNextDeployment(setup.listContract);

        refused(setup, notRising(USDT_ASSET, USDT_ASSET));
    }

    function test_the_same_asset_twice_with_another_between_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        address second = address(deployVault(ETH_ASSET, address(0), address(0), setup.listContract));
        setup.vaults = threeOf(setup.vaults[0], setup.vaults[1], ETH_ASSET, second);
        nameNextDeployment(setup.listContract);

        refused(setup, notRising(USDT_ASSET, ETH_ASSET));
    }

    function test_assets_in_falling_order_are_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        (setup.vaults[0], setup.vaults[1]) = (setup.vaults[1], setup.vaults[0]);

        refused(setup, notRising(USDT_ASSET, ETH_ASSET));
    }

    function test_an_asset_below_the_one_before_it_and_above_the_first_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        address third = address(deployVault(3, address(usdt), address(0), setup.listContract));
        setup.vaults =
            threeOf(setup.vaults[0], SietchRoot.Vault(3, third), USDT_ASSET, setup.vaults[1].vault);
        nameNextDeployment(setup.listContract);

        refused(setup, notRising(3, USDT_ASSET));
    }

    // ---- The first validator set (SIE-256 rule 20, ADR-114 and ADR-115)

    function test_a_first_set_with_14_filled_and_6_empty_seats_is_accepted() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.firstValidatorSet = pairsWithFilledSeats(14);

        SietchRoot root = new SietchRoot(setup);

        assertEq(root.firstValidatorSet(), setHash(setup.firstValidatorSet));
    }

    function test_a_first_set_with_13_filled_seats_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.firstValidatorSet = pairsWithFilledSeats(13);

        refused(setup, abi.encodeWithSelector(ValidatorSeats.TooFewFilledSeats.selector, 13));
    }

    function test_a_first_set_with_a_seat_without_its_leansphincs_key_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        // Bytes 0 to 39 of seat 5.
        zero(setup.firstValidatorSet, 5 * 72, 40);

        refused(setup, abi.encodeWithSelector(ValidatorSeats.OneZeroKey.selector, 5));
    }

    function test_a_first_set_with_a_seat_without_its_slh_dsa_key_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        // Bytes 40 to 71 of seat 5.
        zero(setup.firstValidatorSet, 5 * 72 + 40, 32);

        refused(setup, abi.encodeWithSelector(ValidatorSeats.OneZeroKey.selector, 5));
    }

    function test_a_first_set_with_the_same_leansphincs_key_twice_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        copy(setup.firstValidatorSet, 2 * 72, 7 * 72, 40);

        refused(setup, abi.encodeWithSelector(ValidatorSeats.SameLeanSphincsKey.selector, 2, 7));
    }

    function test_a_first_set_with_the_same_slh_dsa_key_twice_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        copy(setup.firstValidatorSet, 2 * 72 + 40, 7 * 72 + 40, 32);

        refused(setup, abi.encodeWithSelector(ValidatorSeats.SameSlhDsaKey.selector, 2, 7));
    }

    function test_a_first_set_of_1439_bytes_is_refused() public {
        SietchRoot.Setup memory setup = validSetup();
        bytes memory pairs = setup.firstValidatorSet;
        assembly {
            mstore(pairs, 1439)
        }

        refused(setup, abi.encodeWithSelector(ValidatorSeats.WrongPairsLength.selector, 1439));
    }

    // ---- Root 0 (SIE-256 rule 16) and the other stored values

    function test_root_0_holds_height_0_and_the_time_of_the_deployment_three_times_in_one_place()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        vm.warp(1_893_456_000);

        SietchRoot root = new SietchRoot(setup);

        // Under the hash of 32 zero bytes. From the last byte up: height 0, landing time,
        // end of the wait and finishing time, 8 bytes each. 1,893,456,000 is 0x70dbd880.
        bytes32 place = keccak256(abi.encode(bytes32(0), uint256(1)));
        assertEq(
            vm.load(address(root), place),
            0x0000000070dbd8800000000070dbd8800000000070dbd8800000000000000000
        );
    }

    function test_root_0_holds_the_number_and_hash_of_the_block_before_the_deployment() public {
        SietchRoot.Setup memory setup = validSetup();
        vm.roll(20_000_000);
        bytes32 before = keccak256("the block before the deployment");
        vm.setBlockhash(19_999_999, before);

        SietchRoot root = new SietchRoot(setup);

        uint256 place = uint256(keccak256(abi.encode(bytes32(0), uint256(2))));
        assertEq(vm.load(address(root), bytes32(place)), bytes32(uint256(19_999_999)));
        assertEq(vm.load(address(root), bytes32(place + 1)), before);
    }

    function test_after_the_deployment_deposits_are_closed_and_nothing_is_counted() public {
        IRootContract root = new SietchRoot(validSetup());

        assertFalse(root.depositsOpen());
        assertEq(root.creditPrice(), CREDIT_PRICE);
        assertEq(root.numberOfStops(), 0);
        assertFalse(root.paymentLocked());
        // F is root 0, which covers no deposit.
        assertEq(root.recordFinishedRoots(), 0);
    }

    function test_the_credit_price_stands_in_the_last_12_bytes_of_storage_place_0() public {
        SietchRoot root = new SietchRoot(validSetup());

        // 4,000,000,000,000 is 0x3a352944000. No number given out, no stop, deposits closed.
        assertEq(
            vm.load(address(root), bytes32(0)),
            0x000000000000000000000000000000000000000000000000000003a352944000
        );
    }

    // ---- Deposit numbers (SIE-256 rule 15)

    function test_two_own_vaults_in_turn_get_the_numbers_1_2_3_and_4() public {
        SietchRoot.Setup memory setup = validSetup();
        SietchRoot root = new SietchRoot(setup);

        for (uint64 number = 1; number <= 4; ++number) {
            vm.prank(setup.vaults[(number - 1) % 2].vault);
            assertEq(root.takeDepositNumber(), number);
        }
    }

    function test_the_deposit_number_2_to_the_32_minus_1_is_given_out_and_the_next_is_refused()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        SietchRootHarness root = new SietchRootHarness(setup);
        root.setLastDepositNumber(4_294_967_294);

        vm.prank(setup.vaults[0].vault);
        assertEq(root.takeDepositNumber(), 4_294_967_295);

        vm.expectRevert(SietchRoot.NoDepositNumberLeft.selector);
        vm.prank(setup.vaults[0].vault);
        root.takeDepositNumber();
        vm.expectRevert(SietchRoot.NoDepositNumberLeft.selector);
        vm.prank(setup.vaults[1].vault);
        root.takeDepositNumber();
    }

    function test_no_deposit_number_for_a_stranger_the_list_contract_or_the_deployer() public {
        SietchRoot.Setup memory setup = validSetup();
        SietchRoot root = new SietchRoot(setup);
        address[3] memory callers = [makeAddr("stranger"), setup.listContract, address(this)];

        for (uint256 place = 0; place < callers.length; ++place) {
            vm.expectRevert(notOwnVault(callers[place]));
            vm.prank(callers[place]);
            root.takeDepositNumber();
        }

        // No number was used up.
        vm.prank(setup.vaults[0].vault);
        assertEq(root.takeDepositNumber(), 1);
    }

    // ---- The Ethereum block and time of a deposit number (SIE-256 rule 4)

    function test_each_deposit_number_keeps_its_own_block_and_time_when_later_ones_are_given_out()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        SietchRoot root = new SietchRoot(setup);

        vm.roll(21_000_000);
        vm.warp(1_900_000_000);
        vm.prank(setup.vaults[0].vault);
        root.takeDepositNumber();
        vm.roll(21_000_007);
        vm.warp(1_900_000_090);
        vm.prank(setup.vaults[1].vault);
        root.takeDepositNumber();

        assertEq(depositEntry(root, 1), blockAndTime(21_000_000, 1_900_000_000), "number 1");
        assertEq(depositEntry(root, 2), blockAndTime(21_000_007, 1_900_000_090), "number 2");

        vm.roll(21_000_500);
        vm.warp(1_900_006_000);
        vm.prank(setup.vaults[0].vault);
        root.takeDepositNumber();

        assertEq(depositEntry(root, 1), blockAndTime(21_000_000, 1_900_000_000), "1 changed");
        assertEq(depositEntry(root, 2), blockAndTime(21_000_007, 1_900_000_090), "2 changed");
        assertEq(depositEntry(root, 3), blockAndTime(21_000_500, 1_900_006_000), "number 3");
    }

    function test_two_deposit_numbers_of_one_transaction_keep_the_same_block_and_time() public {
        (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB) = rootWithStandIns();
        VaultStandIn.Call memory take = to(root, abi.encodeCall(root.takeDepositNumber, ()));
        vm.roll(21_000_000);
        vm.warp(1_900_000_000);

        VaultStandIn.Result[] memory results = vaultA.run(two(take, through(vaultB, one(take))));

        assertEq(results[0].answer, abi.encode(uint64(1)));
        assertEq(nested(results[1])[0].answer, abi.encode(uint64(2)));
        assertEq(depositEntry(root, 1), blockAndTime(21_000_000, 1_900_000_000));
        assertEq(depositEntry(root, 2), blockAndTime(21_000_000, 1_900_000_000));
    }

    function test_the_deposit_number_2_to_the_32_minus_1_keeps_its_block_and_time_and_2_to_the_32_none()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        SietchRootHarness root = new SietchRootHarness(setup);
        root.setLastDepositNumber(4_294_967_294);
        vm.roll(21_000_000);
        vm.warp(1_900_000_000);
        vm.prank(setup.vaults[0].vault);
        root.takeDepositNumber();

        vm.roll(21_000_007);
        vm.warp(1_900_000_090);
        vm.expectRevert(SietchRoot.NoDepositNumberLeft.selector);
        vm.prank(setup.vaults[0].vault);
        root.takeDepositNumber();

        assertEq(depositEntry(root, 4_294_967_295), blockAndTime(21_000_000, 1_900_000_000));
        assertEq(depositEntry(root, 4_294_967_296), bytes32(0));
    }

    function test_a_strangers_refused_call_keeps_no_block_and_time() public {
        SietchRoot.Setup memory setup = validSetup();
        SietchRoot root = new SietchRoot(setup);
        vm.roll(21_000_000);
        vm.warp(1_900_000_000);

        vm.expectRevert(notOwnVault(makeAddr("stranger")));
        vm.prank(makeAddr("stranger"));
        root.takeDepositNumber();

        assertEq(depositEntry(root, 1), bytes32(0));

        vm.roll(21_000_007);
        vm.warp(1_900_000_090);
        vm.prank(setup.vaults[0].vault);
        assertEq(root.takeDepositNumber(), 1);
        assertEq(depositEntry(root, 1), blockAndTime(21_000_007, 1_900_000_090));
    }

    function test_a_call_refused_while_the_lock_is_on_keeps_no_block_and_time() public {
        (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB) = rootWithStandIns();
        VaultStandIn.Call memory take = to(root, abi.encodeCall(root.takeDepositNumber, ()));
        vm.roll(21_000_000);
        vm.warp(1_900_000_000);

        VaultStandIn.Result[] memory results =
            vaultA.run(two(to(root, abi.encodeCall(root.lockPayments, ())), take));

        assertRefused(results[1], paymentsLocked());
        assertEq(depositEntry(root, 1), bytes32(0));

        vm.roll(21_000_007);
        vm.warp(1_900_000_090);
        results = vaultB.run(one(take));
        assertEq(results[0].answer, abi.encode(uint64(1)));
        assertEq(depositEntry(root, 1), blockAndTime(21_000_007, 1_900_000_090));
    }

    // ---- The lock during payments (SIE-256 rule 18)

    function test_a_stranger_can_neither_set_nor_lift_the_lock() public {
        (SietchRoot root, VaultStandIn vaultA,) = rootWithStandIns();
        VaultStandIn stranger = new VaultStandIn(ETH_ASSET, address(0));

        vm.expectRevert(notOwnVault(address(this)));
        root.lockPayments();
        vm.expectRevert(SietchRoot.PaymentsNotLocked.selector);
        root.unlockPayments();

        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](3);
        calls[0] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[1] = through(
            stranger,
            two(
                to(root, abi.encodeCall(root.unlockPayments, ())),
                to(root, abi.encodeCall(root.lockPayments, ()))
            )
        );
        calls[2] = to(root, abi.encodeCall(root.paymentLocked, ()));
        VaultStandIn.Result[] memory results = vaultA.run(calls);

        assertAccepted(results[0]);
        VaultStandIn.Result[] memory strangers = nested(results[1]);
        assertRefused(strangers[0], notTheLockHolder(address(stranger)));
        assertRefused(strangers[1], notOwnVault(address(stranger)));
        assertEq(results[2].answer, abi.encode(true));
    }

    function test_a_second_lock_is_refused_also_for_the_vault_that_holds_it() public {
        (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB) = rootWithStandIns();
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](3);
        calls[0] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[1] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[2] = through(vaultB, one(to(root, abi.encodeCall(root.lockPayments, ()))));

        VaultStandIn.Result[] memory results = vaultA.run(calls);

        assertAccepted(results[0]);
        assertRefused(results[1], paymentsLocked());
        assertRefused(nested(results[2])[0], paymentsLocked());
    }

    function test_only_the_vault_that_set_the_lock_lifts_it() public {
        (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB) = rootWithStandIns();
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](5);
        calls[0] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[1] = through(vaultB, one(to(root, abi.encodeCall(root.unlockPayments, ()))));
        calls[2] = to(root, abi.encodeCall(root.paymentLocked, ()));
        calls[3] = to(root, abi.encodeCall(root.unlockPayments, ()));
        calls[4] = to(root, abi.encodeCall(root.paymentLocked, ()));

        VaultStandIn.Result[] memory results = vaultA.run(calls);

        assertAccepted(results[0]);
        assertRefused(nested(results[1])[0], notTheLockHolder(address(vaultB)));
        assertEq(results[2].answer, abi.encode(true));
        assertAccepted(results[3]);
        assertEq(results[4].answer, abi.encode(false));
    }

    function test_lifting_the_lock_while_it_is_off_is_refused() public {
        (SietchRoot root, VaultStandIn vaultA,) = rootWithStandIns();
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](4);
        calls[0] = to(root, abi.encodeCall(root.unlockPayments, ()));
        calls[1] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[2] = to(root, abi.encodeCall(root.unlockPayments, ()));
        calls[3] = to(root, abi.encodeCall(root.unlockPayments, ()));

        VaultStandIn.Result[] memory results = vaultA.run(calls);

        assertRefused(results[0], abi.encodeWithSelector(SietchRoot.PaymentsNotLocked.selector));
        assertAccepted(results[1]);
        assertAccepted(results[2]);
        assertRefused(results[3], abi.encodeWithSelector(SietchRoot.PaymentsNotLocked.selector));
    }

    function test_while_the_lock_is_on_no_root_is_recorded_and_no_deposit_number_given_out()
        public
    {
        (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB) = rootWithStandIns();
        VaultStandIn stranger = new VaultStandIn(ETH_ASSET, address(0));
        VaultStandIn.Call memory record = to(root, abi.encodeCall(root.recordFinishedRoots, ()));
        VaultStandIn.Call memory take = to(root, abi.encodeCall(root.takeDepositNumber, ()));
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](8);
        calls[0] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[1] = to(root, abi.encodeCall(root.paymentLocked, ()));
        calls[2] = record;
        calls[3] = take;
        calls[4] = through(vaultB, two(record, take));
        calls[5] = through(stranger, two(record, take));
        calls[6] = to(root, abi.encodeCall(root.unlockPayments, ()));
        calls[7] = take;

        VaultStandIn.Result[] memory results = vaultA.run(calls);

        assertAccepted(results[0]);
        assertEq(results[1].answer, abi.encode(true));
        assertRefused(results[2], paymentsLocked());
        assertRefused(results[3], paymentsLocked());
        assertRefused(nested(results[4])[0], paymentsLocked());
        assertRefused(nested(results[4])[1], paymentsLocked());
        assertRefused(nested(results[5])[0], paymentsLocked());
        assertRefused(nested(results[5])[1], notOwnVault(address(stranger)));
        assertAccepted(results[6]);
        // The refused calls used up no number.
        assertEq(results[7].answer, abi.encode(uint64(1)));
    }

    function test_a_lock_that_its_transaction_did_not_lift_is_off_in_the_next_one() public {
        (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB) = rootWithStandIns();
        VaultStandIn.Result[] memory results =
            vaultA.run(one(to(root, abi.encodeCall(root.lockPayments, ()))));
        assertAccepted(results[0]);

        assertFalse(root.paymentLocked());
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](4);
        calls[0] = to(root, abi.encodeCall(root.paymentLocked, ()));
        calls[1] = to(root, abi.encodeCall(root.takeDepositNumber, ()));
        calls[2] = to(root, abi.encodeCall(root.lockPayments, ()));
        calls[3] = to(root, abi.encodeCall(root.unlockPayments, ()));
        results = vaultB.run(calls);

        assertEq(results[0].answer, abi.encode(false));
        assertEq(results[1].answer, abi.encode(uint64(1)));
        assertAccepted(results[2]);
        assertAccepted(results[3]);
    }

    // ---- With the real vaults

    function test_a_deposit_right_after_the_deployment_is_refused_as_closed() public {
        SietchRoot.Setup memory setup = validSetup();
        new SietchRoot(setup);
        SietchVault vault = SietchVault(setup.vaults[0].vault);

        vm.expectRevert(SietchVault.DepositsClosed.selector);
        vault.deposit{value: 1 ether}(bytes32(0), bytes32(0), bytes32(0), 0, 1 ether, 0, 0, 0);
    }

    function test_deposits_into_the_two_vaults_in_turn_get_the_numbers_1_2_and_3() public {
        SietchRoot.Setup memory setup = validSetup();
        SietchRootHarness root = new SietchRootHarness(setup);
        root.openDeposits();
        SietchVault ethVault = SietchVault(setup.vaults[0].vault);
        SietchVault usdtVault = SietchVault(setup.vaults[1].vault);
        usdt.mint(address(this), 10_000_000);
        usdt.approve(address(usdtVault), 10_000_000);

        vm.recordLogs();
        ethVault.deposit{value: 1 ether}(bytes32(0), bytes32(0), bytes32(0), 0, 1 ether, 0, 0, 0);
        usdtVault.deposit(bytes32(0), bytes32(0), bytes32(0), 0, 10_000_000, 0, 0, 0);
        ethVault.deposit{value: 1 ether}(bytes32(0), bytes32(0), bytes32(0), 0, 1 ether, 0, 0, 0);

        uint64[] memory numbers = depositNumbers(vm.getRecordedLogs());
        assertEq(numbers.length, 3);
        assertEq(numbers[0], 1);
        assertEq(numbers[1], 2);
        assertEq(numbers[2], 3);
    }

    function test_deposits_into_the_two_vaults_keep_their_blocks_and_times_under_their_numbers()
        public
    {
        SietchRoot.Setup memory setup = validSetup();
        SietchRootHarness root = new SietchRootHarness(setup);
        root.openDeposits();
        SietchVault ethVault = SietchVault(setup.vaults[0].vault);
        SietchVault usdtVault = SietchVault(setup.vaults[1].vault);
        usdt.mint(address(this), 10_000_000);
        usdt.approve(address(usdtVault), 10_000_000);

        vm.roll(21_000_000);
        vm.warp(1_900_000_000);
        ethVault.deposit{value: 1 ether}(bytes32(0), bytes32(0), bytes32(0), 0, 1 ether, 0, 0, 0);
        vm.roll(21_000_007);
        vm.warp(1_900_000_090);
        usdtVault.deposit(bytes32(0), bytes32(0), bytes32(0), 0, 10_000_000, 0, 0, 0);

        assertEq(depositEntry(root, 1), blockAndTime(21_000_000, 1_900_000_000));
        assertEq(depositEntry(root, 2), blockAndTime(21_000_007, 1_900_000_090));
    }

    function test_the_terms_of_both_vaults_show_the_credit_price_of_the_root_contract() public {
        SietchRoot.Setup memory setup = validSetup();
        setup.creditPrice = 7_000_000_000_000;
        new SietchRoot(setup);

        for (uint256 place = 0; place < 2; ++place) {
            (,,,, uint96 creditPrice,) = SietchVault(setup.vaults[place].vault).terms();
            assertEq(creditPrice, 7_000_000_000_000);
        }
    }

    // ---- Nothing takes ETH, and the lists of what there is

    function test_every_function_refuses_1_wei() public {
        (SietchRoot root, VaultStandIn vaultA,) = rootWithStandIns();
        vm.deal(address(vaultA), 1);
        bytes[10] memory answered = [
            abi.encodeCall(root.generation, ()),
            abi.encodeCall(root.vaultList, ()),
            abi.encodeCall(root.firstValidatorSet, ()),
            abi.encodeCall(root.listContract, ()),
            abi.encodeCall(root.depositsOpen, ()),
            abi.encodeCall(root.creditPrice, ()),
            abi.encodeCall(root.numberOfStops, ()),
            abi.encodeCall(root.paymentLocked, ()),
            abi.encodeCall(root.recordFinishedRoots, ()),
            abi.encodeCall(root.takeDepositNumber, ())
        ];
        // Each call once without ether, to show that it is accepted, and once with 1 wei.
        VaultStandIn.Call[] memory calls = new VaultStandIn.Call[](2 * answered.length + 4);
        for (uint256 place = 0; place < answered.length; ++place) {
            calls[2 * place] = to(root, answered[place]);
            calls[2 * place + 1] = VaultStandIn.Call(address(root), 1, answered[place]);
        }
        uint256 next = 2 * answered.length;
        bytes memory lock = abi.encodeCall(root.lockPayments, ());
        bytes memory unlock = abi.encodeCall(root.unlockPayments, ());
        calls[next] = VaultStandIn.Call(address(root), 1, lock);
        calls[next + 1] = to(root, lock);
        calls[next + 2] = VaultStandIn.Call(address(root), 1, unlock);
        calls[next + 3] = to(root, unlock);

        VaultStandIn.Result[] memory results = vaultA.run(calls);

        for (uint256 place = 0; place < answered.length; ++place) {
            assertAccepted(results[2 * place]);
            assertRefused(results[2 * place + 1], "");
        }
        assertRefused(results[next], "");
        assertAccepted(results[next + 1]);
        assertRefused(results[next + 2], "");
        assertAccepted(results[next + 3]);
        assertEq(address(root).balance, 0);
        assertEq(address(vaultA).balance, 1);
    }

    function test_empty_call_data_is_refused_with_and_without_1_wei() public {
        assertRefusesCall(address(new SietchRoot(validSetup())), "");
    }

    function test_unknown_call_data_is_refused_with_and_without_1_wei() public {
        assertRefusesCall(address(new SietchRoot(validSetup())), UNKNOWN_CALL);
    }

    // A list of what is allowed, so that anything added to the ABI fails here: an owner, an
    // upgrade, a receive, a payable function, a call that adds or changes a vault, the list
    // contract or a verifier.
    function test_the_abi_is_the_calls_of_the_vaults_the_views_post_data_land_root_finish_root_three_events_and_a_closed_list_of_errors()
        public
        view
    {
        string memory artifact = vm.readFile("out/SietchRoot.sol/SietchRoot.json");
        uint256 functions;
        uint256 errors;
        uint256 events;
        uint256 constructors;
        uint256 entries;
        bytes32[] memory seen = new bytes32[](85);
        for (; vm.keyExistsJson(artifact, abiPath(entries, "")); ++entries) {
            string memory kind = vm.parseJsonString(artifact, abiPath(entries, ".type"));
            if (same(kind, "constructor")) {
                assertEq(mutability(artifact, entries), "nonpayable");
                assertEq(
                    parameters(artifact, abiPath(entries, ".inputs")),
                    "tuple setup(uint16 generation;uint96 creditPrice;address listContract;"
                    "tuple[] vaults(uint64 asset;address vault;);bytes firstValidatorSet;"
                    "address leanSphincsVerifier;bytes32 leanSphincsVerifierCodeHash;"
                    "address slhDsaVerifier;bytes32 slhDsaVerifierCodeHash;);"
                );
                ++constructors;
                continue;
            }
            // A receive or a fallback has no name and fails here.
            string memory name = vm.parseJsonString(artifact, abiPath(entries, ".name"));
            string memory inputs = types(artifact, entries, ".inputs[");
            if (same(kind, "function")) {
                assertEq(mutability(artifact, entries), allowedMutability(name), name);
                // No function but `postData`, `landRoot`, `finishRoot` and `rootState` takes an
                // input.
                assertEq(inputs, allowedInputTypes(name), name);
                assertEq(types(artifact, entries, ".outputs["), allowedOutputTypes(name), name);
                if (same(name, "vaultList")) {
                    assertEq(
                        parameters(artifact, abiPath(entries, ".outputs")),
                        "tuple[] (uint64 asset;address vault;);"
                    );
                }
                ++functions;
            } else if (same(kind, "event")) {
                assertEq(inputs, allowedEventTypes(name), name);
                assertFalse(vm.parseJsonBool(artifact, abiPath(entries, ".anonymous")), "anonymous");
                for (uint256 place = 0;; ++place) {
                    string memory at = string.concat(".inputs[", vm.toString(place), "]");
                    if (!vm.keyExistsJson(artifact, abiPath(entries, at))) break;
                    string memory input = string.concat(at, ".indexed");
                    assertFalse(vm.parseJsonBool(artifact, abiPath(entries, input)), input);
                }
                ++events;
            } else {
                assertEq(kind, "error", name);
                assertEq(inputs, allowedErrorTypes(name), name);
                seen[errors] = keccak256(abi.encode(name, inputs));
                ++errors;
            }
        }
        // No two entries of one kind have the same name and types, but for the one error that
        // two libraries declare. So these counts and the lists below allow exactly one ABI.
        assertOnlyTwice(seen, keccak256(abi.encode("WrongPairsLength", "uint256;")));
        assertEq(functions, 20);
        assertEq(errors, 85);
        assertEq(events, 3);
        assertEq(constructors, 1);
        assertEq(entries, 109);
    }

    // Nothing may move one of these entries or add one without saying so. The lock is not
    // among them: it stands in transient storage.
    function test_the_storage_layout_is_place_0_the_roots_and_blocks_vaults_deposit_blocks_and_uploads()
        public
        view
    {
        string memory artifact = vm.readFile("out/SietchRoot.sol/SietchRoot.json");

        assertStored(artifact, 0, "_creditPrice", "0", 0, "t_uint96");
        assertStored(artifact, 1, "_lastDepositNumber", "0", 12, "t_uint64");
        assertStored(artifact, 2, "_numberOfStops", "0", 20, "t_uint64");
        assertStored(artifact, 3, "_depositsOpen", "0", 28, "t_bool");

        // The name of a struct's type holds a number of the compiler that changes from
        // build to build. So the name is only followed, and what it stands for is compared.
        string memory value = mappedStruct(artifact, 4, "_roots", "1", "t_bytes32", "32");
        assertMember(artifact, value, 0, "height", "0", 0, "t_uint64");
        assertMember(artifact, value, 1, "landedAt", "0", 8, "t_uint64");
        assertMember(artifact, value, 2, "waitEndsAt", "0", 16, "t_uint64");
        assertMember(artifact, value, 3, "finishedAt", "0", 24, "t_uint64");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[4]")));

        value = mappedStruct(artifact, 5, "_ethereumBlocks", "2", "t_bytes32", "64");
        assertMember(artifact, value, 0, "number", "0", 0, "t_uint64");
        assertMember(artifact, value, 1, "blockHash", "1", 0, "t_bytes32");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[2]")));

        string memory entry = ".storageLayout.storage[6]";
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".label")), "_vaults");
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".slot")), "3");
        assertEq(vm.parseJsonUint(artifact, string.concat(entry, ".offset")), 0);
        string memory list = typePath(artifact, string.concat(entry, ".type"));
        assertEq(vm.parseJsonString(artifact, string.concat(list, ".encoding")), "dynamic_array");
        value = typePath(artifact, string.concat(list, ".base"));
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".numberOfBytes")), "32");
        assertMember(artifact, value, 0, "asset", "0", 0, "t_uint64");
        assertMember(artifact, value, 1, "vault", "0", 8, "t_address");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[2]")));

        assertStored(artifact, 7, "_isOwnVault", "4", 0, "t_mapping(t_address,t_bool)");

        value = mappedStruct(artifact, 8, "_depositBlocks", "5", "t_uint64", "32");
        assertMember(artifact, value, 0, "number", "0", 0, "t_uint64");
        assertMember(artifact, value, 1, "time", "0", 8, "t_uint64");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[2]")));

        entry = ".storageLayout.storage[9]";
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".label")), "_blobUploads");
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".slot")), "6");
        assertEq(vm.parseJsonUint(artifact, string.concat(entry, ".offset")), 0);
        string memory bySender = typePath(artifact, string.concat(entry, ".type"));
        assertEq(vm.parseJsonString(artifact, string.concat(bySender, ".encoding")), "mapping");
        assertEq(vm.parseJsonString(artifact, string.concat(bySender, ".key")), "t_address");
        string memory byNumber = typePath(artifact, string.concat(bySender, ".value"));
        assertEq(vm.parseJsonString(artifact, string.concat(byNumber, ".encoding")), "mapping");
        assertEq(vm.parseJsonString(artifact, string.concat(byNumber, ".key")), "t_uint64");
        value = typePath(artifact, string.concat(byNumber, ".value"));
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".encoding")), "inplace");
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".numberOfBytes")), "64");
        assertMember(artifact, value, 0, "value", "0", 0, "t_bytes32");
        assertMember(artifact, value, 1, "blobs", "1", 0, "t_uint64");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[2]")));

        assertStored(artifact, 10, "_newestLandedRoot", "7", 0, "t_bytes32");
        assertStored(artifact, 11, "_newestFinishedRoot", "8", 0, "t_bytes32");
        assertStored(artifact, 12, "_restartNumber", "9", 0, "t_uint64");
        assertStored(artifact, 13, "_activeSetHash", "10", 0, "t_bytes32");
        assertStored(artifact, 14, "_activeSet", "11", 0, "t_bytes_storage");

        value = mappedStruct(artifact, 15, "_landedRoots", "12", "t_bytes32", "96");
        assertMember(artifact, value, 0, "parentRootHash", "0", 0, "t_bytes32");
        assertMember(artifact, value, 1, "ethereumBlockTime", "1", 0, "t_uint64");
        assertMember(artifact, value, 2, "lastSietchBlockNumber", "1", 8, "t_uint64");
        assertMember(artifact, value, 3, "highestDepositCovered", "1", 16, "t_uint64");
        assertMember(artifact, value, 4, "kind", "1", 24, "t_uint16");
        assertMember(artifact, value, 5, "nextSetHash", "2", 0, "t_bytes32");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[6]")));

        value = mappedStruct(artifact, 16, "_answered", "13", "t_bytes32", "32");
        assertMember(artifact, value, 0, "lastNormalRequest", "0", 0, "t_uint64");
        assertMember(artifact, value, 1, "lastReopenedPlace", "0", 8, "t_uint64");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[2]")));

        value = mappedStruct(artifact, 17, "_trees", "14", "t_bytes32", "224");
        assertMember(artifact, value, 0, "noteTreeRoot", "0", 0, "t_bytes32");
        assertMember(artifact, value, 1, "spendLabelTreeRoot", "1", 0, "t_bytes32");
        assertMember(artifact, value, 2, "disputedTreeRoot", "2", 0, "t_bytes32");
        assertMember(artifact, value, 3, "withdrawalLinesRoot", "3", 0, "t_bytes32");
        assertMember(artifact, value, 4, "requestAnswersRoot", "4", 0, "t_bytes32");
        assertMember(artifact, value, 5, "depositTreeRoot", "5", 0, "t_bytes32");
        assertMember(artifact, value, 6, "numberOfLines", "6", 0, "t_uint64");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[7]")));

        value = mappedStruct(artifact, 18, "_gasRecords", "15", "t_bytes32", "32");
        assertMember(artifact, value, 0, "sender", "0", 0, "t_address");
        assertMember(artifact, value, 1, "baseFee", "0", 20, "t_uint64");
        assertMember(artifact, value, 2, "tip", "0", 28, "t_uint32");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[3]")));

        assertStored(artifact, 19, "_rejectedAt", "16", 0, "t_mapping(t_bytes32,t_uint64)");
        assertStored(artifact, 20, "_quickNumber", "17", 0, "t_uint64");
        assertStored(artifact, 21, "_quickOpen", "17", 8, "t_bool");
        assertStored(artifact, 22, "_quickShareReleased", "17", 9, "t_bool");
        assertStored(artifact, 23, "_repeatWaits", "17", 10, "t_bool");

        assertFalse(vm.keyExistsJson(artifact, ".storageLayout.storage[24]"));
    }

    // ---- What a deployment is given

    /// A list contract and two real vaults that name the address of the next deployment but
    /// two, which is that of the root contract, and everything else that the constructor
    /// accepts. A test that deploys anything more calls `nameNextDeployment` again.
    function validSetup() internal returns (SietchRoot.Setup memory) {
        return setupWith(address(new SanctionsListStandIn()));
    }

    /// Like `validSetup`, with `list` as the list contract of the vaults and of the setup. An
    /// address without code cannot be told the root contract.
    function setupWith(address list) internal returns (SietchRoot.Setup memory setup) {
        address future = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        setup.generation = GENERATION;
        setup.creditPrice = CREDIT_PRICE;
        setup.listContract = list;
        setup.vaults = new SietchRoot.Vault[](2);
        setup.vaults[0] =
            SietchRoot.Vault(ETH_ASSET, address(deployVault(ETH_ASSET, address(0), future, list)));
        setup.vaults[1] = SietchRoot.Vault(
            USDT_ASSET, address(deployVault(USDT_ASSET, address(usdt), future, list))
        );
        setup.firstValidatorSet = pairsWithFilledSeats(20);
        setup.leanSphincsVerifier = leanSphincs;
        setup.leanSphincsVerifierCodeHash = leanSphincs.codehash;
        setup.slhDsaVerifier = address(slhDsa);
        setup.slhDsaVerifierCodeHash = address(slhDsa).codehash;
        if (list.code.length != 0) nameNextDeployment(list);
    }

    /// A USDT vault with a cap of $1M, or an ETH vault with a cap of 400 ETH.
    function deployVault(uint64 asset, address token, address rootContract, address list)
        internal
        returns (SietchVault)
    {
        bool ether_ = token == address(0);
        return new SietchVault(
            SietchVault.Setup({
                asset: asset,
                token: token,
                generation: GENERATION,
                cap: ether_ ? 400 ether : 1_000_000_000_000,
                largestQuickPayment: ether_ ? 1 ether : 2_500_000_000,
                largestSmallRequest: ether_ ? 0.4 ether : 1_000_000_000,
                rootContract: rootContract,
                feePot: address(pot),
                listContract: list,
                slhDsaVerifier: address(slhDsa),
                slhDsaVerifierCodeHash: address(slhDsa).codehash
            })
        );
    }

    /// Tells the list contract that the root contract is the next contract this one deploys.
    /// Another account makes the call: a call that this contract makes itself uses up the
    /// next of its addresses.
    function nameNextDeployment(address list) internal {
        address next = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.prank(makeAddr("whoever tells the list contract"));
        SanctionsListStandIn(list).setRootContract(next);
    }

    /// A root contract whose two own vaults are stand-ins that can make several calls.
    function rootWithStandIns()
        internal
        returns (SietchRoot root, VaultStandIn vaultA, VaultStandIn vaultB)
    {
        SietchRoot.Setup memory setup = validSetup();
        vaultA = new VaultStandIn(ETH_ASSET, setup.listContract);
        vaultB = new VaultStandIn(USDT_ASSET, setup.listContract);
        setup.vaults[0].vault = address(vaultA);
        setup.vaults[1].vault = address(vaultB);
        nameNextDeployment(setup.listContract);
        root = new SietchRoot(setup);
    }

    function threeOf(
        SietchRoot.Vault memory first,
        SietchRoot.Vault memory second,
        uint64 thirdAsset,
        address third
    ) internal pure returns (SietchRoot.Vault[] memory vaults) {
        vaults = new SietchRoot.Vault[](3);
        vaults[0] = first;
        vaults[1] = second;
        vaults[2] = SietchRoot.Vault(thirdAsset, third);
    }

    /// 20 pairs of a leanSPHINCS key of 40 bytes and an SLH-DSA key of 32, all different in
    /// the first `filled` seats and all zero in the others.
    function pairsWithFilledSeats(uint256 filled) internal pure returns (bytes memory pairs) {
        for (uint256 seat = 0; seat < 20; ++seat) {
            if (seat < filled) {
                pairs = abi.encodePacked(
                    pairs,
                    keccak256(abi.encode("leanSPHINCS", seat)),
                    bytes8(keccak256(abi.encode("leanSPHINCS end", seat))),
                    keccak256(abi.encode("SLH-DSA", seat))
                );
            } else {
                pairs = abi.encodePacked(pairs, new bytes(72));
            }
        }
        assertEq(pairs.length, 1440);
    }

    /// The hash of a validator set: Keccak-256 of the label 0x0503 and the pairs.
    function setHash(bytes memory pairs) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes2(0x0503), pairs));
    }

    function zero(bytes memory data, uint256 from, uint256 length) internal pure {
        for (uint256 place = from; place < from + length; ++place) {
            data[place] = 0;
        }
    }

    function copy(bytes memory data, uint256 from, uint256 to_, uint256 length) internal pure {
        for (uint256 place = 0; place < length; ++place) {
            data[to_ + place] = data[from + place];
        }
    }

    // ---- What a deployment does

    function refused(SietchRoot.Setup memory setup, bytes memory revertData) internal {
        vm.expectRevert(revertData);
        new SietchRoot(setup);
    }

    function assertAcceptedCreditPrice(uint96 price) internal {
        SietchRoot.Setup memory setup = validSetup();
        setup.creditPrice = price;

        SietchRoot root = new SietchRoot(setup);

        assertEq(root.creditPrice(), price);
    }

    function assertRefusedCreditPrice(uint96 price) internal {
        SietchRoot.Setup memory setup = validSetup();
        setup.creditPrice = price;

        refused(
            setup,
            abi.encodeWithSelector(
                SietchRoot.CreditPriceOutOfBounds.selector,
                price,
                1_000_000_000_000,
                20_000_000_000_000
            )
        );
    }

    function wrongCodeHash(address target, bytes32 expected) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            PinnedCode.WrongCodeHash.selector, target, target.codehash, expected
        );
    }

    function anotherAsset(address vault, uint64 actual, uint64 listed)
        internal
        pure
        returns (bytes memory)
    {
        return
            abi.encodeWithSelector(SietchRoot.VaultHasAnotherAsset.selector, vault, actual, listed);
    }

    function notRising(uint64 previous, uint64 asset) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchRoot.AssetsNotRising.selector, previous, asset);
    }

    function rootContractCall() internal pure returns (bytes memory) {
        return abi.encodeWithSignature("rootContract()");
    }

    function assetCall() internal pure returns (bytes memory) {
        return abi.encodeCall(SietchVault.asset, ());
    }

    /// The word of an address with one bit set above its 160.
    function withBit160(address account) internal pure returns (bytes memory) {
        return abi.encode(uint256(uint160(account)) | (uint256(1) << 160));
    }

    // ---- The storage of a deposit number

    /// The storage place of a deposit number: the mapping stands in place 5.
    function depositEntry(SietchRoot root, uint64 number) internal view returns (bytes32) {
        return vm.load(address(root), keccak256(abi.encode(number, uint256(5))));
    }

    /// The block number in the last 8 bytes, the time in the 8 before them, all else zero.
    function blockAndTime(uint64 blockNumber, uint64 time) internal pure returns (bytes32) {
        return bytes32((uint256(time) << 64) | blockNumber);
    }

    // ---- Calls inside one transaction

    function to(SietchRoot root, bytes memory data)
        internal
        pure
        returns (VaultStandIn.Call memory)
    {
        return VaultStandIn.Call(address(root), 0, data);
    }

    function through(VaultStandIn caller, VaultStandIn.Call[] memory calls)
        internal
        pure
        returns (VaultStandIn.Call memory)
    {
        return VaultStandIn.Call(address(caller), 0, abi.encodeCall(VaultStandIn.run, (calls)));
    }

    function one(VaultStandIn.Call memory first)
        internal
        pure
        returns (VaultStandIn.Call[] memory calls)
    {
        calls = new VaultStandIn.Call[](1);
        calls[0] = first;
    }

    function two(VaultStandIn.Call memory first, VaultStandIn.Call memory second)
        internal
        pure
        returns (VaultStandIn.Call[] memory calls)
    {
        calls = new VaultStandIn.Call[](2);
        calls[0] = first;
        calls[1] = second;
    }

    function nested(VaultStandIn.Result memory result)
        internal
        pure
        returns (VaultStandIn.Result[] memory)
    {
        assertTrue(result.accepted);
        return abi.decode(result.answer, (VaultStandIn.Result[]));
    }

    function assertAccepted(VaultStandIn.Result memory result) internal pure {
        assertTrue(result.accepted);
    }

    function assertRefused(VaultStandIn.Result memory result, bytes memory revertData)
        internal
        pure
    {
        assertFalse(result.accepted);
        assertEq(result.answer, revertData);
    }

    function notOwnVault(address caller) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchRoot.NotOwnVault.selector, caller);
    }

    function notTheLockHolder(address caller) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchRoot.NotTheLockHolder.selector, caller);
    }

    function paymentsLocked() internal pure returns (bytes memory) {
        return abi.encodeWithSelector(SietchRoot.PaymentsLocked.selector);
    }

    function assertRefusesCall(address target, bytes memory call) internal {
        uint256 before = address(this).balance;

        (bool answered,) = target.call(call);
        assertFalse(answered);
        (answered,) = target.call{value: 1}(call);

        assertFalse(answered);
        assertEq(target.balance, 0);
        assertEq(address(this).balance, before);
    }

    /// The deposit numbers in the records of the `Deposited` events, in their order.
    function depositNumbers(Vm.Log[] memory logs) internal pure returns (uint64[] memory numbers) {
        uint256 count;
        uint64[] memory found = new uint64[](logs.length);
        for (uint256 place = 0; place < logs.length; ++place) {
            if (logs[place].topics[0] != SietchVault.Deposited.selector) continue;
            (bytes memory record,) = abi.decode(logs[place].data, (bytes, address));
            // The number stands in the 8 bytes from offset 4 (ADR-101 section 6).
            bytes32 word;
            assembly {
                word := mload(add(record, 36))
            }
            found[count++] = uint64(bytes8(word));
        }
        numbers = new uint64[](count);
        for (uint256 place = 0; place < count; ++place) {
            numbers[place] = found[place];
        }
    }

    // ---- Reading the build file

    /// The types of the inputs or the outputs of an entry in the ABI, each followed by a
    /// semicolon. `side` is `.inputs[` or `.outputs[`.
    function types(string memory artifact, uint256 entry, string memory side)
        internal
        view
        returns (string memory found)
    {
        for (uint256 place = 0;; ++place) {
            string memory value = string.concat(abiPath(entry, side), vm.toString(place), "]");
            if (!vm.keyExistsJson(artifact, value)) return found;
            found = string.concat(
                found, vm.parseJsonString(artifact, string.concat(value, ".type")), ";"
            );
        }
    }

    /// Like `types`, with the name of each value and, behind a tuple, its parts in brackets.
    function parameters(string memory artifact, string memory list)
        internal
        view
        returns (string memory found)
    {
        for (uint256 place = 0;; ++place) {
            string memory value = string.concat(list, "[", vm.toString(place), "]");
            if (!vm.keyExistsJson(artifact, value)) return found;
            found = string.concat(
                found,
                vm.parseJsonString(artifact, string.concat(value, ".type")),
                " ",
                vm.parseJsonString(artifact, string.concat(value, ".name"))
            );
            string memory parts = string.concat(value, ".components");
            if (vm.keyExistsJson(artifact, parts)) {
                found = string.concat(found, "(", parameters(artifact, parts), ")");
            }
            found = string.concat(found, ";");
        }
    }

    /// `twice` stands two times in `seen` and every other entry once.
    function assertOnlyTwice(bytes32[] memory seen, bytes32 twice) internal pure {
        uint256 doubles;
        for (uint256 i = 0; i < seen.length; ++i) {
            for (uint256 other = 0; other < i; ++other) {
                if (seen[i] != seen[other]) continue;
                assertEq(seen[i], twice);
                ++doubles;
            }
        }
        assertEq(doubles, 1);
    }

    /// The calls that change something.
    function allowedMutability(string memory name) internal pure returns (string memory) {
        if (same(name, "takeDepositNumber")) return "nonpayable";
        if (same(name, "lockPayments")) return "nonpayable";
        if (same(name, "unlockPayments")) return "nonpayable";
        if (same(name, "postData")) return "nonpayable";
        if (same(name, "landRoot")) return "nonpayable";
        if (same(name, "recordFinishedRoots")) return "nonpayable";
        if (same(name, "finishRoot")) return "nonpayable";
        return "view";
    }

    /// The inputs of `postData`, `landRoot`, `finishRoot` and `rootState`. No other function
    /// has any.
    function allowedInputTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "postData")) return "uint64;";
        if (same(name, "landRoot")) return "bytes;address;uint64;bytes4;bytes;";
        if (same(name, "finishRoot")) return "bytes32;";
        if (same(name, "rootState")) return "bytes32;";
        return "";
    }

    /// The three events of the contract. Any other name gives a text that no event has.
    function allowedEventTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "DataPosted")) return "address;uint64;bytes32[];";
        if (same(name, "RootLanded")) return "bytes32;bytes;uint64;";
        if (same(name, "RootFinished")) return "bytes32;uint64;";
        return "not allowed";
    }

    /// The calls of `IRootContract`, the views of ADR-101 section 10, "Views", `postData`,
    /// `landRoot` and `finishRoot`. Any other name gives a text that no function has.
    function allowedOutputTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "takeDepositNumber")) return "uint64;";
        if (same(name, "depositsOpen")) return "bool;";
        if (same(name, "creditPrice")) return "uint96;";
        if (same(name, "recordFinishedRoots")) return "uint64;";
        if (same(name, "numberOfStops")) return "uint64;";
        if (same(name, "paymentLocked")) return "bool;";
        if (same(name, "lockPayments")) return "";
        if (same(name, "unlockPayments")) return "";
        if (same(name, "generation")) return "uint16;";
        if (same(name, "vaultList")) return "tuple[];";
        if (same(name, "firstValidatorSet")) return "bytes32;";
        if (same(name, "listContract")) return "address;";
        if (same(name, "postData")) return "";
        if (same(name, "landRoot")) return "";
        if (same(name, "finishRoot")) return "";
        if (same(name, "newestFinishedRoot")) return "bytes32;uint64;";
        if (same(name, "rootState")) return "uint8;uint64;uint64;uint64;";
        if (same(name, "restartNumber")) return "uint64;";
        if (same(name, "quickNumber")) return "uint64;";
        if (same(name, "quickShareReleased")) return "bool;";
        return "not allowed";
    }

    /// The errors of the pinned code, of the check of the validator seats, of the other
    /// checks of the constructor and of the calls, with those of the libraries that landing
    /// joins. Any other name gives a text that no error
    /// has.
    function allowedErrorTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "NoCode")) return "address;";
        if (same(name, "DelegatedAccount")) return "address;";
        if (same(name, "WrongCodeHash")) return "address;bytes32;bytes32;";
        if (same(name, "WrongPairsLength")) return "uint256;";
        if (same(name, "OneZeroKey")) return "uint256;";
        if (same(name, "TooFewFilledSeats")) return "uint256;";
        if (same(name, "SameLeanSphincsKey")) return "uint256;uint256;";
        if (same(name, "SameSlhDsaKey")) return "uint256;uint256;";
        if (same(name, "CreditPriceOutOfBounds")) return "uint96;uint96;uint96;";
        if (same(name, "ListNamesAnotherRootContract")) return "address;";
        if (same(name, "AssetsNotRising")) return "uint64;uint64;";
        if (same(name, "VaultNamesAnotherListContract")) return "address;address;";
        if (same(name, "VaultHasAnotherAsset")) return "address;uint64;uint64;";
        if (same(name, "NotOwnVault")) return "address;";
        if (same(name, "PaymentsLocked")) return "";
        if (same(name, "PaymentsNotLocked")) return "";
        if (same(name, "NotTheLockHolder")) return "address;";
        if (same(name, "NoDepositNumberLeft")) return "";
        if (same(name, "NoBlob")) return "";
        if (same(name, "TooManyBlobs")) return "uint256;uint256;";
        if (same(name, "BlockTimeAfterLanding")) return "uint64;uint64;";
        if (same(name, "BlockTimeTooOld")) return "uint64;uint64;";
        if (same(name, "DepositAfterNamedBlock")) return "uint64;uint64;";
        if (same(name, "DepositNeverGivenOut")) return "uint64;uint64;";
        if (same(name, "DepositsBelowParent")) return "uint64;uint64;";
        if (same(name, "DueReopenedPlaceLeftOut")) return "uint64;uint64;";
        if (same(name, "EmptySeat")) return "uint256;";
        if (same(name, "ExitDue")) return "uint64;uint64;";
        if (same(name, "LastAfterDay38")) return "uint64;uint64;uint64;";
        if (same(name, "LastBeforeDay36")) return "uint64;uint64;";
        if (same(name, "LastWithoutClosing")) return "";
        if (same(name, "NoBlobChain")) return "";
        if (same(name, "NoHashKept")) return "uint64;";
        if (same(name, "NormalAfterRejection")) return "uint64;";
        if (same(name, "NormalRequestAfterNamedBlock")) return "uint64;uint64;";
        if (same(name, "NormalRequestNeverGivenOut")) return "uint64;uint64;";
        if (same(name, "NormalRequestsBelowParent")) return "uint64;uint64;";
        if (same(name, "NotLastFromDay36")) return "uint16;uint64;uint64;";
        if (same(name, "OldDepositLeftOut")) return "uint64;uint64;";
        if (same(name, "OldNormalRequestLeftOut")) return "uint64;uint64;";
        if (same(name, "ReopenedPlaceAfterNamedBlock")) return "uint64;uint64;";
        if (same(name, "ReopenedPlaceNeverGivenOut")) return "uint64;uint64;";
        if (same(name, "ReopenedPlacesBelowParent")) return "uint64;uint64;";
        if (same(name, "RepeatAnswersRootNotZero")) return "bytes32;";
        if (same(name, "RepeatBlobChainNotZero")) return "bytes32;";
        if (same(name, "RepeatBlockHashDiffers")) return "bytes32;bytes32;";
        if (same(name, "RepeatBlockNumberDiffers")) return "uint64;uint64;";
        if (same(name, "RepeatDataHashNotZero")) return "bytes32;";
        if (same(name, "RepeatDataLengthNotZero")) return "uint64;";
        if (same(name, "RepeatDepositsDiffer")) return "uint64;uint64;";
        if (same(name, "RepeatLinesRootNotZero")) return "bytes32;";
        if (same(name, "RepeatNextSetDiffers")) return "bytes32;bytes32;";
        if (same(name, "RepeatNormalRequestDiffers")) return "uint64;uint64;";
        if (same(name, "RepeatNumberOfLinesNotZero")) return "uint64;";
        if (same(name, "RepeatReopenedPlaceDiffers")) return "uint64;uint64;";
        if (same(name, "RepeatTooEarly")) return "uint64;uint64;";
        if (same(name, "RepeatWhileRepeatWaits")) return "";
        if (same(name, "RepeatWithoutRejection")) return "";
        if (same(name, "ReplacementTooLate")) return "uint64;uint64;";
        if (same(name, "ReplacementWithoutRejection")) return "";
        if (same(name, "RootNotFinished")) return "bytes32;";
        if (same(name, "RootNotWaiting")) return "bytes32;";
        if (same(name, "SeatAboveNineteen")) return "bytes4;";
        if (same(name, "SietchBlockBelowParent")) return "uint64;uint64;";
        if (same(name, "SignatureRefused")) return "uint256;";
        if (same(name, "TooManyNormalAnswers")) return "uint64;uint64;";
        if (same(name, "TooManyReopenedAnswers")) return "uint64;uint64;";
        if (same(name, "TooManyWaitingRoots")) return "uint64;uint64;";
        if (same(name, "UnknownKind")) return "uint16;";
        if (same(name, "WrongBlobChain")) return "bytes32;bytes32;";
        if (same(name, "WrongBlockHash")) return "uint64;bytes32;bytes32;";
        if (same(name, "WrongChainId")) return "uint256;uint256;";
        if (same(name, "WrongGeneration")) return "uint16;uint16;";
        if (same(name, "WrongHeight")) return "uint64;uint64;";
        if (same(name, "WrongInterfaceVersion")) return "uint16;";
        if (same(name, "WrongLabel")) return "bytes2;";
        if (same(name, "WrongLength")) return "uint256;";
        if (same(name, "WrongNextSet")) return "bytes32;bytes32;";
        if (same(name, "WrongParent")) return "bytes32;bytes32;";
        if (same(name, "WrongRestartNumber")) return "uint64;uint64;";
        if (same(name, "WrongRootContract")) return "address;address;";
        if (same(name, "WrongSeatCount")) return "uint256;";
        if (same(name, "WrongSignaturesLength")) return "uint256;uint256;";
        if (same(name, "WrongSigningSet")) return "bytes32;bytes32;";
        return "not allowed";
    }

    function assertStored(
        string memory artifact,
        uint256 entry,
        string memory label,
        string memory slot,
        uint256 offset,
        string memory kind
    ) internal pure {
        string memory path = string.concat(".storageLayout.storage[", vm.toString(entry), "]");
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".label")), label);
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".slot")), slot, label);
        assertEq(vm.parseJsonUint(artifact, string.concat(path, ".offset")), offset, label);
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".type")), kind, label);
    }

    /// Checks that entry `entry` is a mapping from `key` to a struct of `size` bytes, and
    /// returns where the layout describes that struct.
    function mappedStruct(
        string memory artifact,
        uint256 entry,
        string memory label,
        string memory slot,
        string memory key,
        string memory size
    ) internal pure returns (string memory value) {
        string memory path = string.concat(".storageLayout.storage[", vm.toString(entry), "]");
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".label")), label);
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".slot")), slot, label);
        assertEq(vm.parseJsonUint(artifact, string.concat(path, ".offset")), 0, label);
        string memory map = typePath(artifact, string.concat(path, ".type"));
        assertEq(vm.parseJsonString(artifact, string.concat(map, ".encoding")), "mapping", label);
        assertEq(vm.parseJsonString(artifact, string.concat(map, ".key")), key, label);
        value = typePath(artifact, string.concat(map, ".value"));
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".encoding")), "inplace");
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".numberOfBytes")), size);
    }

    /// Where the storage layout describes the type whose name stands at `path`.
    function typePath(string memory artifact, string memory path)
        internal
        pure
        returns (string memory)
    {
        return string.concat(".storageLayout.types['", vm.parseJsonString(artifact, path), "']");
    }

    function assertMember(
        string memory artifact,
        string memory structType,
        uint256 member,
        string memory label,
        string memory slot,
        uint256 offset,
        string memory kind
    ) internal pure {
        string memory path = string.concat(structType, ".members[", vm.toString(member), "]");
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".label")), label);
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".slot")), slot, label);
        assertEq(vm.parseJsonUint(artifact, string.concat(path, ".offset")), offset, label);
        assertEq(vm.parseJsonString(artifact, string.concat(path, ".type")), kind, label);
    }

    function mutability(string memory artifact, uint256 entry)
        internal
        pure
        returns (string memory)
    {
        return vm.parseJsonString(artifact, abiPath(entry, ".stateMutability"));
    }

    function abiPath(uint256 entry, string memory field) internal pure returns (string memory) {
        return string.concat(".abi[", vm.toString(entry), "]", field);
    }

    function same(string memory left, string memory right) internal pure returns (bool) {
        return keccak256(bytes(left)) == keccak256(bytes(right));
    }
}
