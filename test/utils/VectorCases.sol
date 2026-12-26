// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.28;

import {CommonBase} from "forge-std/Base.sol";

/// @notice One case of the shared vector file. A value that the case does not have is
/// empty: a good case has no reason, and a refused case of a label number has nothing but
/// its reason.
struct VectorCase {
    string id;
    /// Where the case stands in the file: `string.concat(at, ".input.keyRoot")` is the
    /// path of one field of its input.
    string at;
    /// The `bytes` of the case: everything that was hashed, label included. For a name they
    /// are the event data, the question or the input of the call, which nobody hashed as
    /// such, and a refused case has its faulty bytes here beside the reason.
    bytes hashed;
    /// Empty for a name.
    bytes result;
    bytes path;
    string refused;
}

/// @notice The one way in which a test of a label reads its cases (SIE-232 rule 22).
/// A label is a number such as "0x0101" or one of the fourteen names of vectors/README.md, such
/// as "payExit". tools/vectors/label_tests.py counts it as tested when a file under test/
/// calls `vectorCases` with it as a literal, so a call takes nothing else.
abstract contract VectorCases is CommonBase {
    error NoCaseOfLabel(string label);

    /// @notice The cases of one label in vectors/sietch-vectors.json, in the file's order.
    /// It reverts for a label without a case, so that no test passes on nothing.
    /// @return file The text of the file, in which a test reads the input of a case.
    function vectorCases(string memory label)
        internal
        view
        returns (string memory file, VectorCase[] memory cases)
    {
        file = vm.readFile("vectors/sietch-vectors.json");
        cases = casesOf(file, label);
    }

    /// @dev Apart from `vectorCases` for the helper's own tests, which read made-up files.
    /// A test of a label calls `vectorCases`: the check does not count a call of this.
    function casesOf(string memory file, string memory label)
        internal
        view
        returns (VectorCase[] memory cases)
    {
        uint256 all;
        while (vm.keyExistsJson(file, _at(all))) ++all;

        uint256[] memory own = new uint256[](all);
        uint256 found;
        for (uint256 number; number < all; ++number) {
            string memory named = vm.parseJsonString(file, string.concat(_at(number), ".label"));
            if (keccak256(bytes(named)) == keccak256(bytes(label))) own[found++] = number;
        }
        if (found == 0) revert NoCaseOfLabel(label);

        cases = new VectorCase[](found);
        for (uint256 i; i < found; ++i) {
            string memory at = _at(own[i]);
            cases[i].at = at;
            cases[i].id = vm.parseJsonString(file, string.concat(at, ".id"));
            cases[i].hashed = _bytes(file, string.concat(at, ".bytes"));
            cases[i].result = _bytes(file, string.concat(at, ".result"));
            cases[i].path = _bytes(file, string.concat(at, ".path"));
            string memory refused = string.concat(at, ".refused");
            if (vm.keyExistsJson(file, refused)) {
                cases[i].refused = vm.parseJsonString(file, refused);
            }
        }
    }

    function _at(uint256 number) private pure returns (string memory) {
        return string.concat(".cases[", vm.toString(number), "]");
    }

    function _bytes(string memory file, string memory value) private view returns (bytes memory) {
        if (!vm.keyExistsJson(file, value)) return "";
        return vm.parseJsonBytes(file, value);
    }
}
