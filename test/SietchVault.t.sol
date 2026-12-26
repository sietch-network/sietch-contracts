// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {SietchVault} from "../src/SietchVault.sol";
import {SlhDsaVerifier} from "../src/SlhDsaVerifier.sol";
import {ISanctionsList} from "../src/interfaces/ISanctionsList.sol";
import {PinnedCode} from "../src/lib/PinnedCode.sol";
import {MockUSDT} from "../src/mocks/MockUSDT.sol";
import {FeePotStandIn} from "./utils/FeePotStandIn.sol";
import {RootContractStandIn} from "./utils/RootContractStandIn.sol";
import {SanctionsListStandIn} from "./utils/SanctionsListStandIn.sol";
import {SietchVaultHarness} from "./utils/SietchVaultHarness.sol";

/// The frame of the vault (SIE-407): what is fixed at deployment, what is stored and what
/// its views show. The amounts of the token vault are those of a USDT vault that starts
/// with a cap of $1M. That is an example, not the cap at launch.
contract SietchVaultTest is Test {
    // Test networks use generations from 0x8000 up (ADR-101 section 0).
    uint16 internal constant GENERATION = 0x8001;

    uint64 internal constant USDT_ASSET = 2;
    uint96 internal constant USDT_CAP = 1_000_000_000_000;
    uint96 internal constant USDT_LARGEST_QUICK_PAYMENT = 2_500_000_000;
    uint96 internal constant USDT_LARGEST_SMALL_REQUEST = 1_000_000_000;
    // SIE-407: a cap of 1,000,000,000,000 units gives a minimum of 10,000,000.
    uint96 internal constant USDT_MINIMUM = 10_000_000;

    uint64 internal constant ETH_ASSET = 1;
    uint96 internal constant ETH_CAP = 400 ether;
    uint96 internal constant ETH_LARGEST_QUICK_PAYMENT = 1 ether;
    uint96 internal constant ETH_LARGEST_SMALL_REQUEST = 0.4 ether;

    // Wei for one credit, inside the bounds of SIE-258 rule 12.
    uint96 internal constant CREDIT_PRICE = 4_000_000_000_000;

    // The selector of no function of the vault.
    bytes internal constant UNKNOWN_CALL = hex"deadbeef";

    SlhDsaVerifier internal verifier;
    RootContractStandIn internal root;
    SanctionsListStandIn internal list;
    FeePotStandIn internal pot;
    MockUSDT internal usdt;

    function setUp() public {
        verifier = new SlhDsaVerifier();
        root = new RootContractStandIn();
        list = new SanctionsListStandIn();
        pot = new FeePotStandIn();
        usdt = new MockUSDT();
        root.setCreditPrice(CREDIT_PRICE);
    }

    function test_a_token_vault_shows_the_asset_list_contract_and_fee_pot_of_its_deployment()
        public
    {
        SietchVault vault = new SietchVault(tokenVaultSetup());

        assertEq(vault.asset(), USDT_ASSET);
        assertEq(vault.listContract(), address(list));
        assertEq(vault.feePot(), address(pot));
    }

    function test_an_eth_vault_shows_the_asset_list_contract_and_fee_pot_of_its_deployment()
        public
    {
        SietchVault vault = new SietchVault(ethVaultSetup());

        assertEq(vault.asset(), ETH_ASSET);
        assertEq(vault.listContract(), address(list));
        assertEq(vault.feePot(), address(pot));
    }

    function test_a_token_vault_keeps_its_generation_token_root_contract_and_verifier() public {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());

        assertEq(vault.generation(), GENERATION);
        assertEq(vault.token(), address(usdt));
        assertEq(vault.rootContract(), address(root));
        assertEq(vault.slhDsaVerifier(), address(verifier));
    }

    function test_an_eth_vault_keeps_the_zero_address_as_its_token() public {
        SietchVaultHarness vault = new SietchVaultHarness(ethVaultSetup());

        assertEq(vault.token(), address(0));
        assertEq(vault.generation(), GENERATION);
        assertEq(vault.rootContract(), address(root));
        assertEq(vault.slhDsaVerifier(), address(verifier));
    }

    function test_terms_shows_the_deployed_values_a_fee_of_0_and_the_root_contracts_price() public {
        SietchVault vault = new SietchVault(tokenVaultSetup());

        (
            uint96 cap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        ) = vault.terms();

        assertEq(cap, USDT_CAP);
        assertEq(largestQuickPayment, USDT_LARGEST_QUICK_PAYMENT);
        assertEq(largestSmallRequest, USDT_LARGEST_SMALL_REQUEST);
        assertEq(depositFee, 0);
        assertEq(creditPrice, CREDIT_PRICE);
        assertEq(minimumDeposit, USDT_MINIMUM);
    }

    function test_terms_of_an_eth_vault_shows_its_own_values() public {
        SietchVault vault = new SietchVault(ethVaultSetup());

        (
            uint96 cap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        ) = vault.terms();

        assertEq(cap, ETH_CAP);
        assertEq(largestQuickPayment, ETH_LARGEST_QUICK_PAYMENT);
        assertEq(largestSmallRequest, ETH_LARGEST_SMALL_REQUEST);
        assertEq(depositFee, 0);
        assertEq(creditPrice, CREDIT_PRICE);
        // 400 ether / 100,000.
        assertEq(minimumDeposit, 0.004 ether);
    }

    function test_terms_shows_a_new_credit_price_as_soon_as_the_root_contract_has_it() public {
        SietchVault vault = new SietchVault(tokenVaultSetup());
        (,,,, uint96 before,) = vault.terms();
        assertEq(before, CREDIT_PRICE);

        root.setCreditPrice(5_000_000_000_000);

        (
            uint96 cap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        ) = vault.terms();
        assertEq(creditPrice, 5_000_000_000_000);
        assertEq(cap, USDT_CAP);
        assertEq(largestQuickPayment, USDT_LARGEST_QUICK_PAYMENT);
        assertEq(largestSmallRequest, USDT_LARGEST_SMALL_REQUEST);
        assertEq(depositFee, 0);
        assertEq(minimumDeposit, USDT_MINIMUM);
    }

    function test_terms_shows_the_stored_deposit_fee() public {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());

        vault.setDepositFee(15);

        (
            uint96 cap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        ) = vault.terms();
        assertEq(depositFee, 15);
        assertEq(cap, USDT_CAP);
        assertEq(largestQuickPayment, USDT_LARGEST_QUICK_PAYMENT);
        assertEq(largestSmallRequest, USDT_LARGEST_SMALL_REQUEST);
        assertEq(creditPrice, CREDIT_PRICE);
        assertEq(minimumDeposit, USDT_MINIMUM);
    }

    // The cap is raised through the harness here, as a carried-out vote will raise it
    // (SIE-416).

    function test_terms_shows_a_raised_cap_and_its_minimum_and_keeps_the_other_four_values()
        public
    {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());
        (uint96 startCap,,,,, uint96 startMinimum) = vault.terms();
        assertEq(startCap, USDT_CAP);
        assertEq(startMinimum, USDT_MINIMUM);

        vault.setCap(2_000_000_000_000);

        (
            uint96 cap,
            uint96 largestQuickPayment,
            uint96 largestSmallRequest,
            uint16 depositFee,
            uint96 creditPrice,
            uint96 minimumDeposit
        ) = vault.terms();
        assertEq(cap, 2_000_000_000_000);
        // 2,000,000,000,000 / 100,000.
        assertEq(minimumDeposit, 20_000_000);
        assertEq(largestQuickPayment, USDT_LARGEST_QUICK_PAYMENT);
        assertEq(largestSmallRequest, USDT_LARGEST_SMALL_REQUEST);
        assertEq(depositFee, 0);
        assertEq(creditPrice, CREDIT_PRICE);
    }

    function test_the_minimum_of_a_cap_raised_to_1000000000001_units_is_rounded_up() public {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());

        vault.setCap(1_000_000_000_001);

        (uint96 cap,,,,, uint96 minimumDeposit) = vault.terms();
        assertEq(cap, 1_000_000_000_001);
        assertEq(minimumDeposit, 10_000_001);
    }

    // The minimum is 1/100,000 of the cap in force, rounded up to a whole unit (SIE-258
    // rule 3). Each expected value is worked out by hand from that rule.

    function test_the_minimum_of_the_two_caps_in_the_issue() public {
        assertEq(minimumFor(1_000_000_000_000), 10_000_000);
        assertEq(minimumFor(1_000_000_000_001), 10_000_001);
    }

    function test_the_minimum_of_a_start_cap_of_20_million_usdt_is_200_usdt() public {
        // $20M and $200 in the 6 decimals of USDT.
        assertEq(minimumFor(20_000_000_000_000), 200_000_000);
    }

    function test_the_minimum_of_a_cap_of_100000_units_is_1_and_of_one_unit_more_is_2() public {
        assertEq(minimumFor(100_000), 1);
        assertEq(minimumFor(100_001), 2);
    }

    function test_the_minimum_of_a_cap_of_1_unit_is_1() public {
        assertEq(minimumFor(1), 1);
    }

    function test_the_minimum_of_the_largest_cap_that_12_bytes_hold() public {
        // 2^96 - 1 = 100,000 x 792,281,625,142,643,375,935,439 + 50,335.
        assertEq(type(uint96).max, 79_228_162_514_264_337_593_543_950_335);
        assertEq(minimumFor(type(uint96).max), 792_281_625_142_643_375_935_440);
    }

    function minimumFor(uint96 cap) internal returns (uint96 minimumDeposit) {
        SietchVault.Setup memory setup = tokenVaultSetup();
        setup.cap = cap;
        SietchVault vault = new SietchVault(setup);
        uint96 shownCap;
        (shownCap,,,,, minimumDeposit) = vault.terms();
        assertEq(shownCap, cap);
    }

    // Where the verifier has no code or is a delegated account, the address's own code
    // hash is the expected one: the comparison of hashes alone would accept it, so only
    // the rule under test can refuse the deployment.

    function test_deployment_fails_if_the_verifier_has_no_code() public {
        SietchVault.Setup memory setup = tokenVaultSetup();
        setup.slhDsaVerifier = makeAddr("no code");
        setup.slhDsaVerifierCodeHash = setup.slhDsaVerifier.codehash;

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.NoCode.selector, setup.slhDsaVerifier));
        new SietchVault(setup);
    }

    function test_deployment_fails_if_the_verifier_has_another_code_hash() public {
        SietchVault.Setup memory setup = tokenVaultSetup();
        // Code that is deployed, but not the verifier's.
        setup.slhDsaVerifier = address(usdt);

        vm.expectRevert(
            abi.encodeWithSelector(
                PinnedCode.WrongCodeHash.selector,
                address(usdt),
                address(usdt).codehash,
                address(verifier).codehash
            )
        );
        new SietchVault(setup);
    }

    function test_deployment_fails_if_the_verifier_is_a_normal_account_that_points_to_code()
        public
    {
        // A normal account that signed a real EIP-7702 delegation to the verifier.
        (address account, uint256 key) = makeAddrAndKey("delegated");
        vm.signAndAttachDelegation(address(verifier), key);
        assertEq(account.code, abi.encodePacked(hex"ef0100", address(verifier)));
        SietchVault.Setup memory setup = tokenVaultSetup();
        setup.slhDsaVerifier = account;
        setup.slhDsaVerifierCodeHash = keccak256(account.code);

        vm.expectRevert(abi.encodeWithSelector(PinnedCode.DelegatedAccount.selector, account));
        new SietchVault(setup);
    }

    function test_deployment_works_before_the_root_contract_has_code() public {
        // The root contract is deployed last, at an address that is known before.
        address future = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        assertEq(future.code.length, 0);
        SietchVault.Setup memory setup = tokenVaultSetup();
        setup.rootContract = future;

        SietchVaultHarness vault = new SietchVaultHarness(setup);

        assertEq(vault.rootContract(), future);
        assertEq(vault.asset(), USDT_ASSET);
        // No price is made up while nobody can be asked for it.
        vm.expectRevert();
        vault.terms();

        RootContractStandIn late = new RootContractStandIn();
        assertEq(address(late), future);
        late.setCreditPrice(7_000_000_000_000);

        (uint96 cap,,,, uint96 creditPrice,) = vault.terms();
        assertEq(cap, USDT_CAP);
        assertEq(creditPrice, 7_000_000_000_000);
    }

    // ETH comes in only through calls that book it (SIE-258 rule 24): `deposit` alone.
    // `collectDepositFee` sent with ETH is in the tests of SIE-415.

    function test_a_token_vault_refuses_1_wei_with_empty_call_data() public {
        assertRefusesOneWei(address(new SietchVault(tokenVaultSetup())), "");
    }

    function test_an_eth_vault_refuses_1_wei_with_empty_call_data() public {
        assertRefusesOneWei(address(new SietchVault(ethVaultSetup())), "");
    }

    function test_a_token_vault_refuses_1_wei_with_unknown_call_data() public {
        assertRefusesOneWei(address(new SietchVault(tokenVaultSetup())), UNKNOWN_CALL);
    }

    function test_an_eth_vault_refuses_1_wei_with_unknown_call_data() public {
        assertRefusesOneWei(address(new SietchVault(ethVaultSetup())), UNKNOWN_CALL);
    }

    function test_each_view_of_both_vaults_refuses_1_wei() public {
        address[2] memory vaults = [
            address(new SietchVault(tokenVaultSetup())), address(new SietchVault(ethVaultSetup()))
        ];
        bytes[6] memory views = [
            abi.encodeCall(SietchVault.asset, ()),
            abi.encodeCall(SietchVault.listContract, ()),
            abi.encodeCall(SietchVault.feePot, ()),
            abi.encodeCall(SietchVault.terms, ()),
            abi.encodeCall(SietchVault.moneyApart, ()),
            abi.encodeCall(SietchVault.depositRecordHash, (1))
        ];
        for (uint256 vault = 0; vault < vaults.length; ++vault) {
            for (uint256 number = 0; number < views.length; ++number) {
                bytes memory call = views[number];
                (bool answered,) = vaults[vault].call(call);
                assertTrue(answered);

                assertRefusesOneWei(vaults[vault], call);
            }
        }
    }

    // A list of what is allowed, so that anything added to the ABI fails here: an owner,
    // an upgrade, a sweep, a call that runs several calls, a second way to take ETH.
    // The votes on the deposit fee and on the cap (SIE-542) add two events and ten errors,
    // and no function: nothing outside the vault can reach them before SIE-264.
    function test_the_abi_is_six_views_deposit_collectDepositFee_three_events_the_constructor_and_a_closed_list_of_errors()
        public
        view
    {
        string memory artifact = vm.readFile("out/SietchVault.sol/SietchVault.json");
        uint256 functions;
        uint256 events;
        uint256 errors;
        uint256 constructors;
        uint256 entries;
        for (; vm.keyExistsJson(artifact, abiPath(entries, "")); ++entries) {
            string memory kind = vm.parseJsonString(artifact, abiPath(entries, ".type"));
            if (same(kind, "constructor")) {
                assertEq(mutability(artifact, entries), "nonpayable");
                ++constructors;
                continue;
            }
            // A receive or a fallback has no name and fails here.
            string memory name = vm.parseJsonString(artifact, abiPath(entries, ".name"));
            string memory inputs = types(artifact, entries, ".inputs[");
            if (same(kind, "function")) {
                assertEq(mutability(artifact, entries), allowedMutability(name), name);
                assertEq(inputs, allowedInputTypes(name), name);
                assertEq(types(artifact, entries, ".outputs["), allowedOutputTypes(name), name);
                ++functions;
            } else if (same(kind, "event")) {
                assertEq(inputs, allowedEventTypes(name), name);
                for (uint256 place = 0;; ++place) {
                    string memory value =
                        string.concat(abiPath(entries, ".inputs["), vm.toString(place), "]");
                    if (!vm.keyExistsJson(artifact, value)) break;
                    assertFalse(vm.parseJsonBool(artifact, string.concat(value, ".indexed")), name);
                }
                assertFalse(vm.parseJsonBool(artifact, abiPath(entries, ".anonymous")), name);
                ++events;
            } else {
                assertEq(kind, "error");
                assertEq(inputs, allowedErrorTypes(name), name);
                ++errors;
            }
        }
        // No two entries of one kind have the same name and types, so these counts and the
        // lists below allow exactly one ABI.
        assertEq(functions, 8);
        assertEq(events, 3);
        assertEq(errors, 34);
        assertEq(constructors, 1);
        assertEq(entries, 46);
    }

    // Nothing may move one of these entries or add one without saying so. The fee and the
    // cap stand where SIE-407 put them, and SIE-412 added the five entries behind them.
    // SIE-415 put the mark "settled" behind the 12 bytes of the pack payment, in the same
    // place. SIE-542 added the last three behind them: the time of the last raise of the
    // cap, the waiting votes, and the end of each one's notice. A waiting vote fills two
    // places, one in each of the two mappings.
    function test_the_storage_layout_is_the_seven_entries_of_the_frame_and_the_deposits_and_the_three_of_the_votes()
        public
        view
    {
        string memory artifact = vm.readFile("out/SietchVault.sol/SietchVault.json");

        assertStored(artifact, 0, "_depositFee", "0", 0, "t_uint16");
        assertStored(artifact, 1, "_cap", "0", 2, "t_uint96");
        assertStored(artifact, 2, "_usersMoney", "0", 14, "t_uint96");
        assertStored(artifact, 3, "_apartInAsset", "1", 0, "t_uint96");
        assertStored(artifact, 4, "_apartInEth", "1", 12, "t_uint96");
        assertStored(artifact, 5, "_recordHashes", "2", 0, "t_mapping(t_uint64,t_bytes32)");

        // The name of a struct's type holds a number of the compiler that changes from
        // build to build. So the name is only followed, and what it stands for is compared.
        string memory entry = ".storageLayout.storage[6]";
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".label")), "_packPayments");
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".slot")), "3");
        assertEq(vm.parseJsonUint(artifact, string.concat(entry, ".offset")), 0);
        string memory map = typePath(artifact, string.concat(entry, ".type"));
        assertEq(vm.parseJsonString(artifact, string.concat(map, ".encoding")), "mapping");
        assertEq(vm.parseJsonString(artifact, string.concat(map, ".key")), "t_uint64");
        string memory value = typePath(artifact, string.concat(map, ".value"));
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".encoding")), "inplace");
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".numberOfBytes")), "32");
        assertMember(artifact, value, 0, "amount", "0", 0, "t_uint96");
        assertMember(artifact, value, 1, "settled", "0", 12, "t_bool");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[2]")));

        assertStored(artifact, 7, "_lastCapRaiseAt", "4", 0, "t_uint64");

        entry = ".storageLayout.storage[8]";
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".label")), "_waitingVotes");
        assertEq(vm.parseJsonString(artifact, string.concat(entry, ".slot")), "5");
        assertEq(vm.parseJsonUint(artifact, string.concat(entry, ".offset")), 0);
        map = typePath(artifact, string.concat(entry, ".type"));
        assertEq(vm.parseJsonString(artifact, string.concat(map, ".encoding")), "mapping");
        assertEq(vm.parseJsonString(artifact, string.concat(map, ".key")), "t_uint64");
        value = typePath(artifact, string.concat(map, ".value"));
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".encoding")), "inplace");
        assertEq(vm.parseJsonString(artifact, string.concat(value, ".numberOfBytes")), "32");
        assertMember(artifact, value, 0, "value", "0", 0, "t_uint96");
        assertMember(artifact, value, 1, "stops", "0", 12, "t_uint64");
        assertMember(artifact, value, 2, "code", "0", 20, "t_uint16");
        assertFalse(vm.keyExistsJson(artifact, string.concat(value, ".members[3]")));

        assertStored(artifact, 9, "_takesEffectAt", "6", 0, "t_mapping(t_uint64,t_uint64)");

        assertFalse(vm.keyExistsJson(artifact, ".storageLayout.storage[10]"));
    }

    // What a wallet reads by a storage path (SIE-258 rule 22). Each raw place is written
    // out by hand: 18 bytes of zero, then the cap in 12 bytes, then the fee in the last 2
    // bytes. A cap of 1,000,000,000,000 units is 0xe8d4a51000.

    function test_the_deposit_fee_is_read_from_the_last_2_bytes_of_storage_place_0() public {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());
        assertEq(
            vm.load(address(vault), bytes32(0)),
            0x00000000000000000000000000000000000000000000000000e8d4a510000000
        );

        vault.setDepositFee(15);
        assertEq(
            vm.load(address(vault), bytes32(0)),
            0x00000000000000000000000000000000000000000000000000e8d4a51000000f
        );

        // Only the last 2 bytes differ from the place above.
        vm.store(
            address(vault),
            bytes32(0),
            0x00000000000000000000000000000000000000000000000000e8d4a510000007
        );
        (uint96 cap,,, uint16 depositFee,,) = vault.terms();
        assertEq(depositFee, 7);
        assertEq(cap, USDT_CAP);
    }

    function test_the_largest_deposit_fee_fills_its_2_bytes_and_leaves_the_cap() public {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());

        vault.setDepositFee(type(uint16).max);

        assertEq(
            vm.load(address(vault), bytes32(0)),
            0x00000000000000000000000000000000000000000000000000e8d4a51000ffff
        );
        (uint96 cap,,, uint16 depositFee,, uint96 minimumDeposit) = vault.terms();
        assertEq(depositFee, 65_535);
        assertEq(cap, USDT_CAP);
        assertEq(minimumDeposit, USDT_MINIMUM);
    }

    function test_the_largest_cap_fills_its_12_bytes_and_leaves_the_deposit_fee() public {
        SietchVaultHarness vault = new SietchVaultHarness(tokenVaultSetup());
        vault.setDepositFee(15);

        vault.setCap(type(uint96).max);

        assertEq(
            vm.load(address(vault), bytes32(0)),
            0x000000000000000000000000000000000000ffffffffffffffffffffffff000f
        );
        (uint96 cap,,, uint16 depositFee,, uint96 minimumDeposit) = vault.terms();
        assertEq(cap, 79_228_162_514_264_337_593_543_950_335);
        assertEq(depositFee, 15);
        // 2^96 - 1 = 100,000 x 792,281,625,142,643,375,935,439 + 50,335.
        assertEq(minimumDeposit, 792_281_625_142_643_375_935_440);
    }

    function test_the_selector_of_the_question_is_the_start_of_the_keccak_256_of_its_text()
        public
        pure
    {
        assertEq(ISanctionsList.isSanctioned.selector, bytes4(keccak256("isSanctioned(address)")));
        assertEq(ISanctionsList.isSanctioned.selector, bytes4(0xdf592f7d));
    }

    function assertRefusesOneWei(address vault, bytes memory call) internal {
        uint256 before = address(this).balance;
        assertGe(before, 1);

        (bool answered,) = vault.call{value: 1}(call);

        assertFalse(answered);
        assertEq(vault.balance, 0);
        assertEq(address(this).balance, before);
    }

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

    /// Only `deposit` takes ETH. `collectDepositFee` changes the vault and takes none.
    function allowedMutability(string memory name) internal pure returns (string memory) {
        if (same(name, "deposit")) return "payable";
        if (same(name, "collectDepositFee")) return "nonpayable";
        return "view";
    }

    /// The inputs of `deposit` in the order of ADR-101, section 10, "Vault", the deposit
    /// record of `collectDepositFee` and the deposit number of the view "stored hash of a
    /// deposit record". No other view takes an input.
    function allowedInputTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "deposit")) {
            return "bytes32;bytes32;bytes32;uint16;uint96;uint64;uint16;uint96;";
        }
        if (same(name, "collectDepositFee")) return "bytes;";
        if (same(name, "depositRecordHash")) return "uint64;";
        return "";
    }

    /// The names and sizes of ADR-101, section 10, "Views". `deposit` and
    /// `collectDepositFee` return nothing. Any other name gives a text that no function
    /// has.
    function allowedOutputTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "asset")) return "uint64;";
        if (same(name, "listContract")) return "address;";
        if (same(name, "feePot")) return "address;";
        if (same(name, "terms")) return "uint96;uint96;uint96;uint16;uint96;uint96;";
        if (same(name, "moneyApart")) return "uint96;uint96;";
        if (same(name, "depositRecordHash")) return "bytes32;";
        if (same(name, "deposit")) return "";
        if (same(name, "collectDepositFee")) return "";
        return "not allowed";
    }

    /// `Deposited` as in ADR-101 section 10, and the two events of a vote with the types of
    /// SIE-542, in the order in which ADR-101 lists what they carry. Any other name gives a
    /// text that no event has.
    function allowedEventTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "Deposited")) return "bytes;address;";
        if (same(name, "VotePassed")) return "bytes;uint8;uint8;uint32;uint64;uint64;uint64;";
        if (same(name, "VoteEnded")) return "uint64;uint8;";
        return "not allowed";
    }

    /// The errors of the pinned code, of the two OpenZeppelin parts and of `deposit`, three
    /// of them for the sanctions list (SIE-414), five of `collectDepositFee` (SIE-415), and
    /// the last ten of the votes on the deposit fee and on the cap (SIE-542): five of them
    /// are those of ADR-113 point 5. Any other name gives a text that no error has.
    function allowedErrorTypes(string memory name) internal pure returns (string memory) {
        if (same(name, "NoCode")) return "address;";
        if (same(name, "DelegatedAccount")) return "address;";
        if (same(name, "WrongCodeHash")) return "address;bytes32;bytes32;";
        if (same(name, "ReentrancyGuardReentrantCall")) return "";
        if (same(name, "SafeERC20FailedOperation")) return "address;";
        if (same(name, "PaymentsLocked")) return "";
        if (same(name, "DepositsClosed")) return "";
        if (same(name, "DepositFeeAboveHighestAccepted")) return "uint16;uint16;";
        if (same(name, "CreditPriceAboveHighestAccepted")) return "uint96;uint96;";
        if (same(name, "CreditsTooLarge")) return "uint256;";
        if (same(name, "PackPaymentTooLarge")) return "uint256;";
        if (same(name, "WrongEtherSent")) return "uint256;uint256;";
        if (same(name, "TokenBalanceBelowRecords")) return "uint256;uint256;";
        if (same(name, "AmountReceivedTooLarge")) return "uint256;";
        if (same(name, "DepositBelowMinimum")) return "uint96;uint96;";
        if (same(name, "DepositAboveCap")) return "uint256;uint96;";
        if (same(name, "AddressListed")) return "address;";
        if (same(name, "NoValidAnswerAbout")) return "address;";
        if (same(name, "TooLittleGasForQuestion")) return "uint256;uint256;";
        if (same(name, "UnknownDepositRecord")) return "";
        if (same(name, "DepositNotCovered")) return "uint64;uint64;";
        if (same(name, "DepositSettled")) return "uint64;";
        if (same(name, "NothingToCollect")) return "";
        if (same(name, "FeePotRefusedEther")) return "";
        if (same(name, "WrongActionLength")) return "uint256;uint256;";
        if (same(name, "DepositFeeTooHigh")) return "uint16;uint16;";
        if (same(name, "CapNotRaised")) return "uint96;uint96;";
        if (same(name, "CapMoreThanDoubled")) return "uint96;uint96;";
        if (same(name, "CapRaiseTooEarly")) return "uint64;";
        if (same(name, "DepositsNotOpen")) return "";
        if (same(name, "CapRaiseStopped")) return "uint64;uint64;";
        if (same(name, "NoWaitingVote")) return "uint64;";
        if (same(name, "NoticeNotOver")) return "uint64;";
        if (same(name, "VoteLapsed")) return "uint64;";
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

    function tokenVaultSetup() internal view returns (SietchVault.Setup memory) {
        return SietchVault.Setup({
            asset: USDT_ASSET,
            token: address(usdt),
            generation: GENERATION,
            cap: USDT_CAP,
            largestQuickPayment: USDT_LARGEST_QUICK_PAYMENT,
            largestSmallRequest: USDT_LARGEST_SMALL_REQUEST,
            rootContract: address(root),
            feePot: address(pot),
            listContract: address(list),
            slhDsaVerifier: address(verifier),
            slhDsaVerifierCodeHash: address(verifier).codehash
        });
    }

    function ethVaultSetup() internal view returns (SietchVault.Setup memory setup) {
        setup = tokenVaultSetup();
        setup.asset = ETH_ASSET;
        setup.token = address(0);
        setup.cap = ETH_CAP;
        setup.largestQuickPayment = ETH_LARGEST_QUICK_PAYMENT;
        setup.largestSmallRequest = ETH_LARGEST_SMALL_REQUEST;
    }
}
