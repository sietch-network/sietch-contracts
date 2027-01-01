import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import label_tests


CHECK = Path(__file__).resolve().parent / "label_tests.py"
ROOT = CHECK.parents[2]

LIST = "test/untested-labels.json"
LABELS = "vectors/labels.json"
NO_LITERAL = "vectorCases is not called with one label as a literal string"
# The thirty-two names of vectors/README.md, typed here and not imported from check.py, so that a
# name that is missing from the check is seen.
NAMES = (
    "Deposited",
    "RootRejected",
    "RootVoided",
    "RootDelayed",
    "PayoutRefused",
    "ExitEntry",
    "isSanctioned",
    "refundDeposit",
    "payExit",
    "collectDepositFee",
    "RootLanded",
    "RootConfirmed",
    "VotePassed",
    "BackupSwitched",
    "QuickLanded",
    "Paid",
    "ForcedRevealed",
    "ExitRevealed",
    "RequestReopened",
    "ValidatorChangeScheduled",
    "ClosingStarted",
    "DataPosted",
    "RootFinished",
    "QuickRejected",
    "PaymentFailed",
    "Sealed",
    "KeyTakenOver",
    "VoteEnded",
    "ExitOpened",
    "PayAddressSet",
    "ListCreated",
    "ListUpdated",
)


def solidity(*lines: str) -> str:
    """A made-up Solidity file. The first of `lines` is its line 3."""
    head = ["// SPDX-License-Identifier: BUSL-1.1", "pragma solidity ^0.8.28;"]
    return "\n".join([*head, *lines, ""])


def reading(*names: str) -> str:
    """A made-up Solidity file that reads the cases of each of `names`."""
    return solidity(*(f'cases = vectorCases("{name}");' for name in names))


class Made(unittest.TestCase):
    """A made-up tree: 0x0101 and the thirty-two names have a test, 0x0108 is under "not yet",
    0x050f under "never"."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.labels = ["0x0101", "0x0108", "0x050f"]
        self.listed = {
            "not yet": {"0x0108": "SIE-260"},
            "never": {"0x050f": "No contract knows this label."},
        }
        # Path to text or bytes. It may replace the two JSON files, and None leaves one out.
        self.files = {
            "test/Note.t.sol": solidity('cases = vectorCases("0x0101");'),
            "test/Names.t.sol": reading(*NAMES),
        }

    def write(self):
        labels = [
            {"number": number, "name": "Made up", "hash": "keccak256", "length": None}
            for number in self.labels
        ]
        files = {LABELS: json.dumps(labels), LIST: json.dumps(self.listed), **self.files}
        for name, content in files.items():
            if content is None:
                continue
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                path.write_bytes(content)
            else:
                path.write_text(content, encoding="utf-8")

    def found(self, mainnet: bool = False) -> list[str]:
        self.write()
        return label_tests.problems(self.root, mainnet)

    def assert_only(self, message: str):
        self.assertEqual(self.found(), [message])


class TheMadeUpTree(Made):
    def test_passes(self):
        self.assertEqual(self.found(), [])


class TableOfTheIssue(Made):
    def test_a_label_neither_tested_nor_on_the_list(self):
        self.labels.append("0x0102")
        self.assert_only("label 0x0102 has no test and does not stand on the list")

    def test_a_label_tested_and_under_not_yet(self):
        self.listed["not yet"]["0x0101"] = "SIE-416"
        self.assert_only("label 0x0101 has a test and stands on the list")

    def test_a_label_tested_and_under_never(self):
        self.listed["never"]["0x0101"] = "No contract knows this label."
        self.assert_only("label 0x0101 has a test and stands on the list")

    def test_a_label_under_never_that_is_a_constant_in_src(self):
        self.files["src/lib/Reserve.sol"] = solidity(
            "library Reserve {", "    bytes2 internal constant LABEL = 0x050f;", "}"
        )
        self.assert_only(
            'label 0x050f is under "never", but src/lib/Reserve.sol:4 has it as a constant'
        )

    def test_the_same_constant_only_in_tools_vectors_or_test(self):
        constant = solidity("bytes2 constant LABEL = 0x050f;")
        self.files["tools/vectors/a/table.py"] = "LABELS = {0x050f: 198}\n"
        self.files["tools/vectors/Reserve.sol"] = constant
        self.files["test/Reserve.t.sol"] = constant
        self.assertEqual(self.found(), [])

    def test_a_label_under_not_yet_that_is_not_in_labels_json(self):
        self.listed["not yet"]["0x0999"] = "SIE-260"
        self.assert_only("label 0x0999 stands on the list, but is not in vectors/labels.json")

    def test_a_label_under_never_that_is_not_in_labels_json(self):
        self.listed["never"]["0x0999"] = "No contract knows this label."
        self.assert_only("label 0x0999 stands on the list, but is not in vectors/labels.json")

    def test_an_entry_under_not_yet_without_an_issue(self):
        for issue in ("", "later", "SIE-", "SIE-0", "sie-260", "SIE-260 or later", None, 260):
            with self.subTest(issue=issue):
                self.listed["not yet"]["0x0108"] = issue
                self.assert_only('label 0x0108 is under "not yet" without an issue such as SIE-123')

    def test_the_command_for_mainnet_with_a_label_under_not_yet(self):
        self.assertEqual(
            self.found(mainnet=True), ['label 0x0108 is still under "not yet", for SIE-260']
        )

    def test_the_command_for_mainnet_with_none_under_not_yet(self):
        del self.listed["not yet"]["0x0108"]
        self.files["test/Number.t.sol"] = solidity('cases = vectorCases("0x0108");')
        self.assertEqual(self.found(mainnet=True), [])

    def test_the_ordinary_check_with_a_label_under_not_yet_that_has_an_issue(self):
        self.assertEqual(self.found(mainnet=False), [])


class ConstantsInSrc(Made):
    def test_upper_case(self):
        self.files["src/Reserve.sol"] = solidity("bytes2 constant LABEL = 0x050F;")
        self.assert_only(
            'label 0x050f is under "never", but src/Reserve.sol:3 has it as a constant'
        )

    def test_in_a_comment(self):
        self.files["src/Reserve.sol"] = solidity(
            "// 0x050f is the payment from a reserve.",
            "/// @dev 0x050f",
            "/* 0x050f",
            "   0x050f */",
            "contract Reserve {}",
        )
        self.assertEqual(self.found(), [])

    def test_a_longer_number_that_starts_with_the_label(self):
        self.files["src/Reserve.sol"] = solidity("bytes4 constant OTHER = 0x050f0000;")
        self.assertEqual(self.found(), [])

    def test_a_label_under_not_yet(self):
        self.files["src/Number.sol"] = solidity("bytes2 constant LABEL = 0x0108;")
        self.assertEqual(self.found(), [])

    def test_a_tested_label(self):
        self.files["src/Note.sol"] = solidity("bytes2 constant LABEL = 0x0101;")
        self.assertEqual(self.found(), [])

    def assert_each_is_found(self, *literals: str):
        for literal in literals:
            with self.subTest(literal=literal):
                self.files["src/Reserve.sol"] = solidity(f"bytes2 constant LABEL = {literal};")
                self.assert_only(
                    'label 0x050f is under "never", but src/Reserve.sol:3 has it as a constant'
                )

    def test_a_hex_string(self):
        self.assert_each_is_found('hex"050f"', "hex'050f'", 'hex"050F"', "hex'050F'")

    def test_a_number_with_an_underscore(self):
        self.assert_each_is_found("0x05_0f", "0x05_0F")

    def test_a_hex_string_with_an_underscore(self):
        self.assert_each_is_found('hex"05_0f"', "hex'05_0f'", 'hex"05_0F"')

    def test_a_longer_hex_string_that_holds_the_label(self):
        for literal in ('hex"050f00"', 'hex"00050f"', 'hex"00050f00"', 'hex"00_05_0f_00"'):
            with self.subTest(literal=literal):
                self.files["src/Reserve.sol"] = solidity(f"bytes constant OTHER = {literal};")
                self.assertEqual(self.found(), [])

    def test_an_ordinary_string(self):
        self.files["src/Reserve.sol"] = solidity(
            'string constant DOUBLE = "050f";', "string constant SINGLE = '05_0f';"
        )
        self.assertEqual(self.found(), [])

    def test_a_hex_string_in_a_comment(self):
        self.files["src/Reserve.sol"] = solidity(
            '// hex"050f"', '/// @dev hex"050f"', '/* hex"050f"', '   hex"050f" */'
        )
        self.assertEqual(self.found(), [])

    def test_a_hex_string_only_in_tools_vectors_or_test(self):
        constant = solidity('bytes2 constant LABEL = hex"050f";')
        self.files["tools/vectors/a/table.py"] = "LABELS = {'hex\"050f\"': 198}\n"
        self.files["tools/vectors/Reserve.sol"] = constant
        self.files["test/Reserve.t.sol"] = constant
        self.assertEqual(self.found(), [])

    def test_names_that_hold_the_label(self):
        self.files["src/Reserve.sol"] = solidity(
            "bytes2 constant _0x050f = 0x0108;", "bytes2 constant x_0x050f = _0x050f;"
        )
        self.assertEqual(self.found(), [])


class Calls(Made):
    """0x0102 is on no list, so it passes only where its call counts."""

    UNTESTED = "label 0x0102 has no test and does not stand on the list"

    def setUp(self):
        super().setUp()
        self.labels.append("0x0102")

    def test_a_call_in_another_file_counts(self):
        self.files["test/Secret.t.sol"] = solidity('cases = vectorCases("0x0102");')
        self.assertEqual(self.found(), [])

    def test_a_call_in_a_folder_below_test_counts(self):
        self.files["test/notes/Secret.t.sol"] = solidity('cases = vectorCases("0x0102");')
        self.assertEqual(self.found(), [])

    def test_a_call_with_single_quotes_counts(self):
        self.files["test/Secret.t.sol"] = solidity("cases = vectorCases('0x0102');")
        self.assertEqual(self.found(), [])

    def test_a_call_over_several_lines_counts(self):
        self.files["test/Secret.t.sol"] = solidity(
            "cases = vectorCases(", "    // The spend secret.", '    "0x0102"', ");"
        )
        self.assertEqual(self.found(), [])

    def test_a_call_in_a_comment(self):
        self.files["test/Secret.t.sol"] = solidity(
            '// cases = vectorCases("0x0102");',
            '/// cases = vectorCases("0x0102");',
            '/* cases = vectorCases("0x0102");',
            '   cases = vectorCases("0x0102"); */',
        )
        self.assert_only(self.UNTESTED)

    def test_a_call_text_inside_a_string(self):
        self.files["test/Secret.t.sol"] = solidity(
            'string memory double = "vectorCases(\\"0x0102\\")";',
            "string memory single = 'vectorCases(\"0x0102\")';",
        )
        self.assert_only(self.UNTESTED)

    def test_a_call_outside_test(self):
        call = solidity('cases = vectorCases("0x0102");')
        self.files["script/Secret.s.sol"] = call
        self.files["src/Secret.sol"] = call
        self.files["tools/vectors/Secret.t.sol"] = call
        self.assert_only(self.UNTESTED)

    def test_a_call_in_a_file_that_is_not_solidity(self):
        self.files["test/Secret.t.sol.txt"] = solidity('cases = vectorCases("0x0102");')
        self.assert_only(self.UNTESTED)

    def test_a_call_with_a_variable(self):
        self.files["test/Secret.t.sol"] = solidity(
            'string memory label = "0x0102";', "cases = vectorCases(label);"
        )
        self.assertEqual(self.found(), [f"test/Secret.t.sol:4: {NO_LITERAL}", self.UNTESTED])

    def test_a_call_with_more_than_one_literal(self):
        for argument in (
            '"0x01" "02"',
            'string.concat("0x01", "02")',
            '"0x0102", "0x0101"',
            '("0x0102")',
            'unicode"0x0102"',
            "",
        ):
            with self.subTest(argument=argument):
                self.files["test/Secret.t.sol"] = solidity(f"cases = vectorCases({argument});")
                self.assertEqual(
                    self.found(), [f"test/Secret.t.sol:3: {NO_LITERAL}", self.UNTESTED]
                )

    def test_the_name_without_a_call(self):
        for line in ("read = vectorCases;", "read = vectorCases"):
            with self.subTest(line=line):
                self.files["test/Secret.t.sol"] = solidity("", line)
                self.assertEqual(
                    self.found(), [f"test/Secret.t.sol:4: {NO_LITERAL}", self.UNTESTED]
                )

    def test_a_literal_that_is_no_label(self):
        for literal in ("0x0103", "0x0102 ", "0X0102", "0102"):
            with self.subTest(literal=literal):
                self.files["test/Secret.t.sol"] = solidity(f'cases = vectorCases("{literal}");')
                self.assertEqual(
                    self.found(),
                    [
                        f'test/Secret.t.sol:3: vectorCases is called with "{literal}", '
                        "which is not in vectors/labels.json",
                        self.UNTESTED,
                    ],
                )

    def test_a_label_in_upper_case(self):
        self.labels.append("0x050a")
        self.listed["never"]["0x050a"] = "Retired."
        self.files["test/Retired.t.sol"] = solidity('cases = vectorCases("0x050A");')
        self.files["test/Secret.t.sol"] = solidity('cases = vectorCases("0x0102");')
        self.assert_only(
            'test/Retired.t.sol:3: vectorCases is called with "0x050A", '
            "which is not in vectors/labels.json"
        )

    def test_the_declaration_of_the_helper_is_no_call(self):
        self.files["test/utils/VectorCases.sol"] = solidity(
            "function vectorCases(string memory label) internal view returns (bytes memory) {}"
        )
        self.assert_only(self.UNTESTED)

    def test_another_name_that_holds_the_helpers_name(self):
        self.files["test/Secret.t.sol"] = solidity(
            "cases = myvectorCases(label);", "cases = vectorCasesOf(label);"
        )
        self.assert_only(self.UNTESTED)


class TheThirtyTwoNames(Made):
    def without_a_call_of(self, name: str):
        self.files["test/Names.t.sol"] = reading(*(other for other in NAMES if other != name))

    def test_each_neither_tested_nor_on_the_list(self):
        del self.files["test/Names.t.sol"]
        self.assertCountEqual(
            self.found(),
            [f"label {name} has no test and does not stand on the list" for name in NAMES],
        )

    def test_one_neither_tested_nor_on_the_list(self):
        self.without_a_call_of("Deposited")
        self.assert_only("label Deposited has no test and does not stand on the list")

    def test_one_tested_and_under_not_yet(self):
        self.listed["not yet"]["Deposited"] = "SIE-416"
        self.assert_only("label Deposited has a test and stands on the list")

    def test_all_tested_and_none_on_the_list(self):
        self.assertEqual(self.found(), [])

    def test_one_under_not_yet_and_not_tested(self):
        self.without_a_call_of("payExit")
        self.listed["not yet"]["payExit"] = "SIE-351"
        self.assertEqual(self.found(), [])

    def test_a_literal_that_is_close_to_a_name(self):
        self.without_a_call_of("RootRejected")
        for literal in ("rootRejected", "rootrejected", "RootRejected "):
            with self.subTest(literal=literal):
                self.files["test/Close.t.sol"] = reading(literal)
                self.assertEqual(
                    self.found(),
                    [
                        f'test/Close.t.sol:3: vectorCases is called with "{literal}", '
                        "which is not in vectors/labels.json",
                        "label RootRejected has no test and does not stand on the list",
                    ],
                )

    def test_the_command_for_mainnet_with_a_name_under_not_yet(self):
        self.without_a_call_of("ExitEntry")
        self.listed["not yet"]["ExitEntry"] = "SIE-263"
        self.assertEqual(
            self.found(mainnet=True),
            [
                'label 0x0108 is still under "not yet", for SIE-260',
                'label ExitEntry is still under "not yet", for SIE-263',
            ],
        )

    def test_a_name_under_never(self):
        self.without_a_call_of("isSanctioned")
        self.listed["never"]["isSanctioned"] = "No contract knows this name."
        self.assert_only(
            'label isSanctioned is under "never", but a contract reads or writes every name'
        )


class TheHelpersOwnTests(Made):
    OWN = solidity('cases = vectorCases("0x0108");', "cases = vectorCases(label);")

    def test_are_left_out(self):
        self.files["test/VectorCases.t.sol"] = self.OWN
        self.assertEqual(self.found(), [])

    def test_the_same_calls_in_any_other_file_count(self):
        for name in ("test/utils/VectorCases.t.sol", "test/VectorCases.sol", "test/Other.t.sol"):
            with self.subTest(name=name):
                self.setUp()
                self.files[name] = self.OWN
                self.assertEqual(
                    self.found(),
                    [f"{name}:4: {NO_LITERAL}", "label 0x0108 has a test and stands on the list"],
                )


class TheList(Made):
    def test_is_missing(self):
        self.files[LIST] = None
        self.assert_only(f"{LIST}: cannot be read (FileNotFoundError)")

    def test_is_not_json(self):
        self.files[LIST] = '{"not yet": {}, "never": {}'
        self.assert_only(f"{LIST}: cannot be read (JSONDecodeError)")

    def test_is_not_utf_8(self):
        self.files[LIST] = b'{"not yet": {}, "never": {"0x050f": "\xff"}}'
        self.assert_only(f"{LIST}: cannot be read (UnicodeDecodeError)")

    def test_is_no_object(self):
        for document in ([], ["not yet", "never"], "never", None):
            with self.subTest(document=document):
                self.listed = document
                self.assert_only(f'{LIST}: the keys must be "not yet" and "never"')

    def test_has_an_unknown_key(self):
        self.listed["later"] = {}
        self.assert_only(f'{LIST}: the keys must be "not yet" and "never"')

    def test_lacks_a_heading(self):
        for heading in ("not yet", "never"):
            with self.subTest(heading=heading):
                self.setUp()
                del self.listed[heading]
                self.assert_only(f'{LIST}: the keys must be "not yet" and "never"')

    def test_has_a_heading_twice(self):
        self.files[LIST] = '{"not yet": {}, "never": {}, "never": {"0x050f": "Unknown."}}'
        self.assert_only(f"{LIST}: duplicate key 'never'")

    def test_has_a_label_twice_under_one_heading(self):
        self.files[LIST] = (
            '{"not yet": {"0x0108": "SIE-260", "0x0108": "SIE-263"},'
            ' "never": {"0x050f": "Unknown."}}'
        )
        self.assert_only(f"{LIST}: duplicate key '0x0108'")

    def test_has_a_label_under_both_headings(self):
        self.listed["never"]["0x0108"] = "No contract knows this label."
        self.assert_only("label 0x0108 stands under both headings")

    def test_has_a_heading_that_is_no_object(self):
        for heading in ("not yet", "never"):
            for entries in (["0x0108"], "0x0108", None):
                with self.subTest(heading=heading, entries=entries):
                    self.setUp()
                    self.listed[heading] = entries
                    self.assert_only(f'{LIST}: "{heading}" is not an object from label to text')

    def test_has_an_entry_under_never_without_a_reason(self):
        for reason in ("", " \n", None, 7, ["No contract knows this label."]):
            with self.subTest(reason=reason):
                self.listed["never"]["0x050f"] = reason
                self.assert_only('label 0x050f is under "never" without a reason')


class OtherFiles(Made):
    def test_labels_json_is_missing(self):
        self.files[LABELS] = None
        self.assert_only(f"{LABELS}: cannot be read (FileNotFoundError)")

    def test_labels_json_has_another_form(self):
        for labels in ({"0x0101": "Note"}, ["0x0101"], [{"name": "Note"}], [{"number": 257}]):
            with self.subTest(labels=labels):
                self.files[LABELS] = json.dumps(labels)
                self.assert_only(f"{LABELS}: not a list of labels, each with its number")

    def test_a_solidity_file_that_is_not_utf_8(self):
        for name in ("test/Broken.t.sol", "src/Broken.sol"):
            with self.subTest(name=name):
                self.setUp()
                self.files[name] = b"// \xff\n"
                self.assert_only(f"{name}: cannot be read (UnicodeDecodeError)")

    def test_a_comment_without_an_end(self):
        for name in ("test/Broken.t.sol", "src/Broken.sol"):
            with self.subTest(name=name):
                self.setUp()
                self.files[name] = solidity("", "/* no end", 'cases = vectorCases("0x0108");')
                self.assert_only(f"{name}:4: cannot tell where this comment or string ends")

    def test_a_string_without_an_end(self):
        for name in ("test/Broken.t.sol", "src/Broken.sol"):
            with self.subTest(name=name):
                self.setUp()
                self.files[name] = solidity(
                    'string constant OPEN = "no end;', 'cases = vectorCases("0x0108");'
                )
                self.assert_only(f"{name}:3: cannot tell where this comment or string ends")


class TheCommand(Made):
    def run_main(self, arguments: list[str]) -> tuple[int, str]:
        self.write()
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            status = label_tests.main(arguments, self.root)
        return status, printed.getvalue()

    def test_passes_and_prints_nothing(self):
        self.assertEqual(self.run_main([]), (0, ""))

    def test_prints_each_problem_and_fails(self):
        self.labels += ["0x0102", "0x0103"]
        self.assertEqual(
            self.run_main([]),
            (
                1,
                "label 0x0102 has no test and does not stand on the list\n"
                "label 0x0103 has no test and does not stand on the list\n",
            ),
        )

    def test_refuses_a_file_it_cannot_read_without_a_traceback(self):
        self.files[LIST] = "not JSON"
        self.assertEqual(self.run_main([]), (1, f"{LIST}: cannot be read (JSONDecodeError)\n"))

    def test_mainnet_fails_for_a_label_under_not_yet(self):
        self.assertEqual(
            self.run_main(["--mainnet"]),
            (1, 'label 0x0108 is still under "not yet", for SIE-260\n'),
        )

    def test_any_other_argument_is_refused(self):
        for arguments in (
            ["--write"],
            [str(self.root)],
            ["--mainnet", "--mainnet"],
            ["--mainnet", str(self.root)],
            [""],
        ):
            with self.subTest(arguments=arguments):
                ran = subprocess.run(
                    [sys.executable, "-B", str(CHECK), *arguments],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    (ran.returncode, ran.stdout, ran.stderr),
                    (2, "", "usage: label_tests.py [--mainnet]\n"),
                )


class TheRealTree(unittest.TestCase):
    def run_check(self, *arguments: str, **options) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", str(CHECK), *arguments],
            capture_output=True,
            text=True,
            check=False,
            **options,
        )

    def test_passes_the_ordinary_check(self):
        ran = self.run_check()
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr), (0, "", ""))

    def test_passes_where_no_other_program_can_be_started(self):
        ran = self.run_check(env={"PATH": ""})
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr), (0, "", ""))

    def test_fails_the_check_for_mainnet_and_names_each_label_under_not_yet(self):
        not_yet = json.loads((ROOT / LIST).read_text(encoding="utf-8"))["not yet"]
        ran = self.run_check("--mainnet")
        wanted = [
            f'label {label} is still under "not yet", for {issue}'
            for label, issue in not_yet.items()
        ]
        self.assertEqual(ran.stderr.splitlines(), wanted)
        self.assertEqual(ran.returncode, 1 if wanted else 0)
        self.assertEqual(ran.stdout, "")


if __name__ == "__main__":
    unittest.main()
