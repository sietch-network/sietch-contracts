#!/usr/bin/env python3
"""Tests of tools/vectors/nist-slh-dsa.py, each on a small made-up source file.

Nothing is downloaded. The script runs as a process of its own: its name is
not one Python can import, and an import would leave a __pycache__ folder.
"""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent / "nist-slh-dsa.py"

PRIVATE_KEY = "5EC2E7" * 8
RANDOMNESS = "2A4D0B" * 4


def case(number: int, with_context: bool) -> dict:
    made = {
        "tcId": number,
        "testPassed": number % 5 == 0,
        "deferred": False,
        "sk": PRIVATE_KEY,
        "pk": f"AB{number:04X}CD",
        "additionalRandomness": RANDOMNESS,
        "message": f"0E{number:04X}",
        "hashAlg": "none",
        "signature": f"F1{number:04X}9A",
        "reason": f"reason of case {number}",
    }
    if with_context:
        made["context"] = "" if number % 2 else f"C0{number:04X}"
    return made


def group(tg_id: int, parameter_set: str, interface: str, pre_hash: str, first: int) -> dict:
    return {
        "tgId": tg_id,
        "testType": "AFT",
        "parameterSet": parameter_set,
        "signatureInterface": interface,
        "preHash": pre_hash,
        "tests": [case(first + i, interface == "external") for i in range(14)],
    }


def source() -> dict:
    """The three wanted groups between groups of other parameter sets."""
    return {
        "vsId": 1,
        "algorithm": "SLH-DSA",
        "mode": "sigVer",
        "revision": "FIPS205",
        "isSample": True,
        "testGroups": [
            group(1, "SLH-DSA-SHA2-128f", "external", "pure", 1),
            group(19, "SLH-DSA-SHA2-128s", "external", "pure", 253),
            group(20, "SLH-DSA-SHA2-128s", "external", "preHash", 267),
            group(25, "SLH-DSA-SHAKE-128s", "external", "pure", 337),
            group(31, "SLH-DSA-SHA2-128s", "internal", "none", 421),
            group(34, "SLH-DSA-SHAKE-128s", "internal", "none", 463),
        ],
    }


def wanted(made: dict, tg_id: int) -> dict:
    return next(g for g in made["testGroups"] if g["tgId"] == tg_id)


def leaves(value: object) -> list:
    if isinstance(value, dict):
        return [leaf for item in value.values() for leaf in leaves(item)]
    if isinstance(value, list):
        return [leaf for item in value for leaf in leaves(item)]
    return [value]


class NistSlhDsaTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "source.json"
        self.output = Path(temp.name) / "output.json"

    def run_script(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *arguments],
            capture_output=True,
            text=True,
            check=False,
        )

    def extract(self, made: dict) -> subprocess.CompletedProcess:
        self.source.write_text(json.dumps(made))
        return self.run_script(str(self.source), str(self.output))

    def extracted(self, made: dict) -> dict:
        result = self.extract(made)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.output.read_text())

    def expect_refusal(self, made: dict, message: str) -> None:
        """The script fails with exactly this message and writes no file."""
        result = self.extract(made)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.splitlines(), [f"error: {message}"])
        self.assertFalse(self.output.exists())

    def test_the_three_groups_are_written_in_a_fixed_order(self) -> None:
        written = self.extracted(source())

        self.assertEqual(list(written), ["testGroups"])
        self.assertEqual([g["tgId"] for g in written["testGroups"]], ["19", "20", "31"])
        for written_group in written["testGroups"]:
            self.assertEqual(list(written_group), ["tgId", "tests"])
            self.assertEqual(len(written_group["tests"]), 14)

    def test_a_group_that_differs_in_the_interface_only_is_not_taken(self) -> None:
        made = source()
        made["testGroups"].append(group(40, "SLH-DSA-SHA2-128s", "internal", "pure", 700))
        written = self.extracted(made)

        self.assertEqual([g["tgId"] for g in written["testGroups"]], ["19", "20", "31"])

    def test_a_case_with_a_context_is_written_in_the_agreed_form(self) -> None:
        written = self.extracted(source())

        self.assertEqual(
            written["testGroups"][0]["tests"][1],
            {
                "tcId": "254",
                "testPassed": "false",
                "reason": "reason of case 254",
                "pk": "0xab00fecd",
                "message": "0x0e00fe",
                "context": "0xc000fe",
                "signature": "0xf100fe9a",
            },
        )

    def test_an_accepted_case_and_an_empty_context_are_written_as_text(self) -> None:
        written = self.extracted(source())

        accepted = written["testGroups"][0]["tests"][2]
        self.assertEqual(accepted["tcId"], "255")
        self.assertEqual(accepted["testPassed"], "true")
        self.assertEqual(accepted["context"], "0x")

    def test_a_case_of_the_internal_interface_has_no_context(self) -> None:
        written = self.extracted(source())

        self.assertEqual(
            written["testGroups"][2]["tests"][0],
            {
                "tcId": "421",
                "testPassed": "false",
                "reason": "reason of case 421",
                "pk": "0xab01a5cd",
                "message": "0x0e01a5",
                "signature": "0xf101a59a",
            },
        )

    def test_every_value_is_text_and_every_byte_string_lower_case_hex(self) -> None:
        written = self.extracted(source())

        self.assertEqual({type(leaf) for leaf in leaves(written)}, {str})
        for written_group in written["testGroups"]:
            self.assertRegex(written_group["tgId"], r"\A[1-9][0-9]*\Z")
            for test in written_group["tests"]:
                self.assertRegex(test["tcId"], r"\A[1-9][0-9]*\Z")
                self.assertIn(test["testPassed"], ("true", "false"))
                for name in ("pk", "message", "context", "signature"):
                    if name in test:
                        self.assertRegex(test[name], r"\A0x([0-9a-f]{2})*\Z")

    def test_the_private_key_and_the_randomness_never_reach_the_output(self) -> None:
        self.extracted(source())

        text = self.output.read_text().lower()
        self.assertIn("0xab00fecd", text)
        for secret in (PRIVATE_KEY, RANDOMNESS, '"sk"', "additionalRandomness"):
            self.assertNotIn(secret.lower(), text)

    def test_the_same_input_gives_the_same_bytes(self) -> None:
        self.extracted(source())
        first = self.output.read_bytes()
        self.output.unlink()
        self.extracted(source())

        self.assertEqual(self.output.read_bytes(), first)
        self.assertTrue(first.endswith(b"\n"))

    def test_a_missing_group_is_refused(self) -> None:
        made = source()
        made["testGroups"].remove(wanted(made, 20))

        self.expect_refusal(made, "no group for SLH-DSA-SHA2-128s, external, preHash")

    def test_a_group_that_stands_twice_is_refused(self) -> None:
        made = source()
        made["testGroups"].append(group(99, "SLH-DSA-SHA2-128s", "internal", "none", 600))

        self.expect_refusal(made, "2 groups for SLH-DSA-SHA2-128s, internal, none")

    def test_a_group_with_another_number_is_refused(self) -> None:
        made = source()
        wanted(made, 19)["tgId"] = 21

        self.expect_refusal(
            made, "the group for SLH-DSA-SHA2-128s, external, pure has tgId 21, not 19"
        )

    def test_a_group_with_13_cases_is_refused(self) -> None:
        made = source()
        wanted(made, 31)["tests"].pop()

        self.expect_refusal(made, "group 31 has 13 cases, not 14")

    def test_a_group_with_15_cases_is_refused(self) -> None:
        made = source()
        wanted(made, 19)["tests"].append(case(900, True))

        self.expect_refusal(made, "group 19 has 15 cases, not 14")

    def test_a_case_without_a_needed_field_is_refused(self) -> None:
        for tg_id, number, name in (
            (19, 253, "tcId"),
            (19, 253, "testPassed"),
            (19, 254, "reason"),
            (19, 255, "pk"),
            (20, 267, "message"),
            (20, 268, "context"),
            (31, 421, "signature"),
        ):
            with self.subTest(name=name):
                made = source()
                position = number - wanted(made, tg_id)["tests"][0]["tcId"]
                del wanted(made, tg_id)["tests"][position][name]

                self.expect_refusal(
                    made, f"group {tg_id}, case at place {position}: no field {name}"
                )

    def test_a_field_of_the_wrong_kind_is_refused(self) -> None:
        for name, value in (
            ("tcId", "253"),
            ("tcId", True),
            ("testPassed", "false"),
            ("testPassed", 0),
            ("reason", 7),
            ("pk", "ABC"),
            ("message", "0xAB"),
            ("context", "AB CD"),
            ("signature", 12),
        ):
            with self.subTest(name=name, value=value):
                made = source()
                wanted(made, 19)["tests"][0][name] = value

                self.expect_refusal(
                    made, f"group 19, case at place 0: field {name} is not as expected"
                )

    def test_a_source_that_is_not_json_is_refused(self) -> None:
        self.source.write_text("{")
        result = self.run_script(str(self.source), str(self.output))

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.splitlines(), [f"error: {self.source} is not JSON"])
        self.assertFalse(self.output.exists())

    def test_a_group_without_cases_is_refused(self) -> None:
        made = source()
        del wanted(made, 20)["tests"]

        self.expect_refusal(made, "group 20 has 0 cases, not 14")

    def test_a_case_that_is_not_an_object_is_refused(self) -> None:
        made = source()
        wanted(made, 31)["tests"][3] = "case"

        self.expect_refusal(made, "group 31, case at place 3: no field tcId")

    def test_a_source_without_a_list_of_groups_is_refused(self) -> None:
        for made in ([], {"algorithm": "SLH-DSA"}, {"testGroups": {}}, {"testGroups": [None]}):
            with self.subTest(made=made):
                self.expect_refusal(made, "the source has no list of groups testGroups")

    def test_an_output_that_cannot_be_written_is_refused(self) -> None:
        self.output = self.output.parent / "missing" / "output.json"

        self.expect_refusal(source(), f"cannot write {self.output}")

    def test_a_source_that_cannot_be_read_is_refused(self) -> None:
        result = self.run_script(str(self.source), str(self.output))

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.splitlines(), [f"error: cannot read {self.source}"])
        self.assertFalse(self.output.exists())

    def test_another_number_of_arguments_is_refused(self) -> None:
        self.source.write_text(json.dumps(source()))
        for arguments in ([], [str(self.source)], [str(self.source), str(self.output), "more"]):
            with self.subTest(arguments=len(arguments)):
                result = self.run_script(*arguments)

                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(
                    result.stderr.splitlines(), ["usage: nist-slh-dsa.py <source> <output>"]
                )
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
