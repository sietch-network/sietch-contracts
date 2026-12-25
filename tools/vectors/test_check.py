import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import check


CHECK = Path(__file__).resolve().parent / "check.py"


def label(number: str, length: str | None) -> dict:
    return {"number": number, "name": "Made up", "hash": "keccak256", "length": length}


def made_up_labels() -> list:
    return [
        label("0x0101", "4"),
        label("0x0108", "20"),  # on the list of labels without a hex field
        label("0x0109", None),
        label("0x0501", "564"),  # on the list of later rounds
    ]


def made_up_inputs() -> dict:
    return {
        "interfaceVersion": "0x0100",
        "cases": [
            {"id": "a", "label": "0x0101", "input": {"keyRoot": "0x0011", "keyIndex": "0"}},
            {
                "id": "b",
                "label": "0x0101",
                "input": {"keyRoot": "0x00", "keyIndex": "0"},
                "refused": "length",
            },
            {
                "id": "c",
                "label": "0x0101",
                "input": {"keyRoot": "0x001122", "keyIndex": "0"},
                "refused": "length",
            },
            {"id": "d", "label": "0x0108", "input": {"generation": "32768", "asset": "1"}},
            {"id": "e", "label": "0x0109", "input": {"marker": "0x22"}},
        ],
    }


class Made(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.labels = made_up_labels()
        self.inputs = made_up_inputs()

    def case(self, identifier: str) -> dict:
        return next(case for case in self.inputs["cases"] if case["id"] == identifier)

    def write(self):
        (self.folder / "labels.json").write_text(json.dumps(self.labels))
        (self.folder / "inputs.json").write_text(json.dumps(self.inputs))

    def found(self) -> list[str]:
        self.write()
        return check.problems(self.folder)

    def assert_only(self, message: str):
        self.assertEqual(self.found(), [message])


class TheMadeUpFiles(Made):
    def test_pass(self):
        self.assertEqual(self.found(), [])


class TableOfTheIssue(Made):
    def test_a_number_written_as_a_json_number(self):
        self.case("a")["input"]["keyIndex"] = 0
        self.assert_only("case a: field keyIndex is not decimal text")

    def test_upper_case_hex(self):
        self.case("e")["input"]["marker"] = "0xAB"
        self.assert_only("case e: field marker is not 0x and lower-case hex bytes")

    def test_hex_without_0x(self):
        # Digits only, so it would pass as a number if the field name did not say hex.
        self.case("e")["input"]["marker"] = "22"
        self.assert_only("case e: field marker is not 0x and lower-case hex bytes")

    def test_an_unknown_refusal_reason(self):
        self.case("e")["refused"] = "too-long"
        self.inputs["cases"].append(
            {"id": "f", "label": "0x0109", "input": {"marker": "0x22"}}
        )
        self.assert_only("case e: unknown refusal reason 'too-long'")

    def test_an_id_used_twice(self):
        self.case("e")["id"] = "d"
        self.assert_only("case d: the id is used twice")

    def test_a_label_without_a_case(self):
        self.labels.append(label("0x0102", None))
        self.assert_only("label 0x0102 has no good case")

    def test_a_label_on_the_later_round_list_that_has_a_case(self):
        self.inputs["cases"].append(
            {"id": "f", "label": "0x0501", "input": {"marker": "0x22"}}
        )
        self.assert_only("label 0x0501 has a case, take it off the later-round list")

    def test_a_fixed_length_without_its_two_refused_cases(self):
        del self.inputs["cases"][1:3]
        self.assertEqual(
            self.found(),
            [
                "label 0x0101 has no refused case that is one byte too short",
                "label 0x0101 has no refused case that is one byte too long",
            ],
        )

    def test_a_chain_id_other_than_31337(self):
        self.case("e")["input"]["chainId"] = "1"
        self.assert_only("case e: chainId 1 is not 31337")

    def test_a_generation_below_0x8000(self):
        self.case("d")["input"]["generation"] = "32767"
        self.assert_only("case d: generation 32767 is below 32768")


class TheCommittedFiles(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(check.problems(check.VECTORS), [])

    def test_pass_as_the_program_is_run(self):
        result = subprocess.run(
            [sys.executable, "-B", str(CHECK)], capture_output=True, text=True
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))


class TheProgram(Made):
    def run_check(self) -> subprocess.CompletedProcess:
        self.write()
        return subprocess.run(
            [sys.executable, "-B", str(CHECK), str(self.folder)],
            capture_output=True,
            text=True,
        )

    def test_exits_0_on_files_that_pass(self):
        result = self.run_check()
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_exits_1_and_names_the_problem(self):
        self.case("e")["id"] = "d"
        result = self.run_check()
        self.assertEqual(
            (result.returncode, result.stderr), (1, "case d: the id is used twice\n")
        )


class Files(Made):
    def assert_unreadable(self, name: str, error: str):
        self.assertEqual(
            check.problems(self.folder), [f"{name}: cannot be read ({error})"]
        )

    def test_a_missing_labels_file(self):
        self.write()
        (self.folder / "labels.json").unlink()
        self.assert_unreadable("labels.json", "FileNotFoundError")

    def test_a_missing_inputs_file(self):
        self.write()
        (self.folder / "inputs.json").unlink()
        self.assert_unreadable("inputs.json", "FileNotFoundError")

    def test_a_file_that_cannot_be_opened(self):
        self.write()
        (self.folder / "inputs.json").unlink()
        (self.folder / "inputs.json").mkdir()
        self.assert_unreadable("inputs.json", "IsADirectoryError")

    def test_a_file_that_is_not_json(self):
        self.write()
        (self.folder / "inputs.json").write_text("{")
        self.assert_unreadable("inputs.json", "JSONDecodeError")

    def test_a_file_that_is_not_utf_8(self):
        self.write()
        (self.folder / "inputs.json").write_bytes(b"\xff")
        self.assert_unreadable("inputs.json", "UnicodeDecodeError")

    def test_a_duplicate_json_key(self):
        self.write()
        text = (self.folder / "inputs.json").read_text()
        (self.folder / "inputs.json").write_text(
            text.replace('"id": "a"', '"id": "a", "id": "a"')
        )
        self.assertEqual(
            check.problems(self.folder), ["inputs.json: duplicate key 'id'"]
        )


class Labels(Made):
    def test_not_a_list(self):
        self.labels = {}
        self.assert_only("labels.json: not a list")

    def test_an_entry_with_other_keys(self):
        self.labels[2]["layout"] = "x"
        self.assert_only(
            "labels.json: entry 2: the keys must be number, name, hash, length"
        )

    def test_a_number_in_another_form(self):
        self.labels[2]["number"] = "0x030A"
        self.assert_only(
            "labels.json: entry 2: number is not 0x and four lower-case hex digits"
        )

    def test_a_name_that_is_not_text(self):
        self.labels[2]["name"] = None
        self.assert_only("labels.json: label 0x0109: name is not text")

    def test_another_hash_function(self):
        self.labels[2]["hash"] = "sha256"
        self.assert_only(
            "labels.json: label 0x0109: hash must be keccak256 or shake256"
        )

    def test_a_length_as_a_json_number(self):
        self.labels[0]["length"] = 4
        self.assert_only("labels.json: label 0x0101: length is not decimal text or null")

    def test_a_length_as_a_boolean(self):
        self.labels[2]["length"] = False
        self.assert_only("labels.json: label 0x0109: length is not decimal text or null")

    def test_a_label_number_twice(self):
        self.labels.append(label("0x0109", None))
        self.assert_only("labels.json: label 0x0109 stands twice")


class Inputs(Made):
    def test_another_key_beside_the_cases(self):
        self.inputs["note"] = "x"
        self.assert_only("inputs.json: the keys must be interfaceVersion, cases")

    def test_another_interface_version(self):
        self.inputs["interfaceVersion"] = "0x000a"
        self.assert_only("inputs.json: interfaceVersion must be 0x0100")

    def test_zero_cases(self):
        self.inputs["cases"] = []
        self.assert_only("inputs.json: no cases")

    def test_cases_that_are_not_a_list(self):
        self.inputs["cases"] = {"a": "b"}
        self.assert_only("inputs.json: no cases")


class Cases(Made):
    def test_a_case_without_an_id(self):
        del self.case("e")["id"]
        self.assert_only("case number 4: no id")

    def test_an_id_that_is_not_text(self):
        self.case("e")["id"] = 5
        self.assert_only("case number 4: no id")

    def test_a_case_that_is_not_an_object(self):
        self.inputs["cases"].append("f")
        self.assert_only("case number 5: no id")

    def test_a_case_without_a_label(self):
        del self.case("e")["label"]
        self.assert_only("case e: the key label is missing")

    def test_a_case_without_an_input(self):
        del self.case("e")["input"]
        self.assert_only("case e: the key input is missing")

    def test_a_misspelled_key(self):
        self.case("e")["refuse"] = "length"
        self.assert_only("case e: unknown key refuse")

    def test_bytes_in_a_case(self):
        self.case("e")["bytes"] = "0x22"
        self.assert_only("case e: bytes is not allowed in inputs.json")

    def test_result_in_a_case(self):
        self.case("e")["result"] = "0x22"
        self.assert_only("case e: result is not allowed in inputs.json")

    def test_bytes_in_an_input(self):
        self.case("e")["input"]["bytes"] = "0x22"
        self.assert_only("case e: bytes is not allowed in inputs.json")

    def test_result_deep_in_an_input(self):
        self.case("e")["input"]["leaves"] = [{"result": "0x22"}]
        self.assert_only("case e: result is not allowed in inputs.json")

    def test_a_label_that_labels_json_does_not_have(self):
        self.inputs["cases"].append(
            {"id": "f", "label": "0x9999", "input": {"marker": "0x22"}}
        )
        self.assert_only("case f: label '0x9999' is not in labels.json")

    def test_a_label_that_is_not_text(self):
        self.inputs["cases"].append(
            {"id": "f", "label": [], "input": {"marker": "0x22"}}
        )
        self.assert_only("case f: label [] is not in labels.json")

    def test_a_refusal_reason_that_is_not_text(self):
        self.case("b")["refused"] = None
        self.assert_only("case b: unknown refusal reason None")

    def test_an_input_that_is_not_an_object(self):
        self.case("e")["input"] = "0x22"
        self.inputs["cases"].append(
            {"id": "f", "label": "0x0109", "input": {"marker": "0x22"}}
        )
        self.assert_only("case e: input is not an object")


class Fields(Made):
    def put(self, field: str, value):
        self.case("e")["input"][field] = value

    def test_an_unknown_field(self):
        # A misspelled generation would slip past the generation rule.
        self.put("genration", "1")
        self.assert_only("case e: unknown field genration")

    def test_hex_with_half_a_byte(self):
        self.put("marker", "0x222")
        self.assert_only("case e: field marker is not 0x and lower-case hex bytes")

    def test_a_number_with_a_leading_zero(self):
        self.put("keyIndex", "01")
        self.assert_only("case e: field keyIndex is not decimal text")

    def test_a_boolean_where_a_number_is_expected(self):
        self.put("keyIndex", True)
        self.assert_only("case e: field keyIndex is not decimal text")

    def test_null_where_a_number_is_expected(self):
        self.put("keyIndex", None)
        self.assert_only("case e: field keyIndex is not decimal text")

    def test_a_json_number_deep_in_an_input(self):
        self.put("leaves", [{"position": 1}])
        self.assert_only("case e: field position is not decimal text")

    def test_a_list_field_that_holds_text(self):
        self.put("leaves", ["0x22"])
        self.assert_only("case e: field leaves is not an object or a list of objects")


class ForbiddenValues(Made):
    def test_the_sample_chain_id_passes(self):
        self.case("e")["input"]["chainId"] = "31337"
        self.assertEqual(self.found(), [])

    def test_a_case_that_names_the_chain_id_it_tests_passes(self):
        self.case("e")["input"]["chainId"] = "1"
        self.case("e")["forbidden"] = {"chainId": "1"}
        self.assertEqual(self.found(), [])

    def test_a_case_that_names_the_generation_it_tests_passes(self):
        self.case("d")["input"]["generation"] = "1"
        self.case("d")["forbidden"] = {"generation": "1"}
        self.assertEqual(self.found(), [])

    def test_only_the_named_value_is_allowed(self):
        self.case("d")["input"]["generation"] = "2"
        self.case("d")["forbidden"] = {"generation": "1"}
        self.assert_only("case d: generation 2 is below 32768")

    def test_only_the_named_field_is_allowed(self):
        self.case("d")["input"]["generation"] = "1"
        self.case("d")["forbidden"] = {"chainId": "1"}
        self.assert_only("case d: generation 1 is below 32768")

    def test_a_generation_deep_in_an_input(self):
        self.case("e")["input"]["leaves"] = [{"generation": "1"}]
        self.assert_only("case e: generation 1 is below 32768")

    def test_forbidden_naming_another_field(self):
        self.case("e")["forbidden"] = {"marker": "0x22"}
        self.assert_only(
            "case e: forbidden must name chainId or generation with a value"
        )

    def test_forbidden_that_is_not_an_object(self):
        self.case("e")["forbidden"] = "1"
        self.assert_only(
            "case e: forbidden must name chainId or generation with a value"
        )


class Coverage(Made):
    def test_a_label_with_refused_cases_only(self):
        self.case("e")["refused"] = "order"
        self.assert_only("label 0x0109 has no good case")

    def test_only_the_short_case(self):
        del self.inputs["cases"][2]
        self.assert_only("label 0x0101 has no refused case that is one byte too long")

    def test_only_the_long_case(self):
        del self.inputs["cases"][1]
        self.assert_only("label 0x0101 has no refused case that is one byte too short")

    def test_two_bytes_shorter_does_not_count(self):
        self.case("b")["input"]["keyRoot"] = "0x"
        self.assert_only("label 0x0101 has no refused case that is one byte too short")

    def test_a_case_that_changes_a_second_field_does_not_count(self):
        self.case("b")["input"]["keyIndex"] = "1"
        self.assert_only("label 0x0101 has no refused case that is one byte too short")

    def test_a_case_with_one_field_less_does_not_count(self):
        del self.case("b")["input"]["keyIndex"]
        self.assert_only("label 0x0101 has no refused case that is one byte too short")

    def test_a_number_that_is_shorter_does_not_count(self):
        # Two digits less read as "one byte" if the field name is not looked at.
        self.case("a")["input"]["keyIndex"] = "100"
        self.case("c")["input"]["keyIndex"] = "100"
        self.case("b")["input"] = {"keyRoot": "0x0011", "keyIndex": "1"}
        self.assert_only("label 0x0101 has no refused case that is one byte too short")

    def test_another_refusal_reason_does_not_count(self):
        self.case("b")["refused"] = "amount"
        self.assert_only("label 0x0101 has no refused case that is one byte too short")

    def test_a_label_without_a_hex_field_with_a_case_that_has_one(self):
        self.case("d")["input"]["marker"] = "0x22"
        self.assert_only(
            "label 0x0108 is on the no-hex list, but case d has a hex field"
        )


if __name__ == "__main__":
    unittest.main()
