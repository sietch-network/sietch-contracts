// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

/// @notice Only counts the cases of the shared vector file. It is no test of any label
/// (SIE-232 rule 22): nothing here works out a hash or reads a field of a case.
contract VectorsTest is Test {
    error NoCases();
    error CountDiffers(string label);
    error LabelNotInCounts(string label);
    error LabelWithoutCase(string label);

    function test_the_vectors_committed_file_has_the_counts_it_names() public view {
        this.count(vm.readFile("vectors/sietch-vectors.json"));
    }

    function test_madeUpCountsThatFit() public view {
        this.count(_text('{"0x0101":"2","0x0102":"1"}', "0x0101 0x0102 0x0101"));
    }

    function test_noCaseAtAll() public {
        vm.expectRevert(NoCases.selector);
        this.count(_text("{}", ""));
    }

    function test_aCountThatDiffers() public {
        vm.expectRevert(abi.encodeWithSelector(CountDiffers.selector, "0x0102"));
        this.count(_text('{"0x0101":"1","0x0102":"2"}', "0x0101 0x0102"));
    }

    function test_aLabelThatCountsLacks() public {
        vm.expectRevert(abi.encodeWithSelector(LabelNotInCounts.selector, "0x0102"));
        this.count(_text('{"0x0101":"1"}', "0x0101 0x0102"));
    }

    function test_aLabelInCountsWithoutACase() public {
        vm.expectRevert(abi.encodeWithSelector(LabelWithoutCase.selector, "0x0102"));
        this.count(_text('{"0x0101":"1","0x0102":"0"}', "0x0101"));
    }

    /// @dev External so that a test can expect its revert.
    function count(string calldata json) external view {
        string[] memory labels = vm.parseJsonKeys(json, ".counts");
        uint256[] memory found = new uint256[](labels.length);
        uint256 cases;
        for (;; ++cases) {
            string memory path = string.concat(".cases[", vm.toString(cases), "]");
            if (!vm.keyExistsJson(json, path)) break;
            string memory label = vm.parseJsonString(json, string.concat(path, ".label"));
            ++found[_indexOf(labels, label)];
        }
        if (cases == 0) revert NoCases();
        for (uint256 i; i < labels.length; ++i) {
            if (found[i] == 0) revert LabelWithoutCase(labels[i]);
            string memory named = vm.parseJsonString(json, string.concat(".counts.", labels[i]));
            if (vm.parseUint(named) != found[i]) revert CountDiffers(labels[i]);
        }
    }

    function _indexOf(string[] memory labels, string memory label) private pure returns (uint256) {
        for (uint256 i; i < labels.length; ++i) {
            if (keccak256(bytes(labels[i])) == keccak256(bytes(label))) return i;
        }
        revert LabelNotInCounts(label);
    }

    /// @dev A vector file with these counts and one case for each label of `labels`.
    function _text(string memory counts, string memory labels)
        private
        pure
        returns (string memory)
    {
        string[] memory listed = vm.split(labels, " ");
        string memory cases;
        for (uint256 i; i < listed.length && bytes(labels).length != 0; ++i) {
            cases = string.concat(cases, i == 0 ? "" : ",", '{"label":"', listed[i], '"}');
        }
        return string.concat('{"counts":', counts, ',"cases":[', cases, "]}");
    }
}
