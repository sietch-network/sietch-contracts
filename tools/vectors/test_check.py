import copy
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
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
        label("0x0807", "564"),  # on the list of later rounds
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
                "madeFrom": "a",
            },
            {
                "id": "c",
                "label": "0x0101",
                "input": {"keyRoot": "0x001122", "keyIndex": "0"},
                "refused": "length",
                "madeFrom": "a",
            },
            {"id": "d", "label": "0x0108", "input": {"generation": "32768", "asset": "2"}},
            {"id": "e", "label": "0x0109", "input": {"marker": "0x22"}},
        ],
    }


def vectors_for(inputs: dict) -> dict:
    """The published file that belongs to made-up inputs, with made-up results.

    It also takes broken inputs, which the check refuses before it reads this file.
    """
    listed = inputs.get("cases")
    cases = []
    for given in listed if isinstance(listed, list) else []:
        if not isinstance(given, dict):
            continue
        case = {key: given[key] for key in ("id", "label", "input") if key in given}
        if "refused" in given:
            case["refused"] = given["refused"]
            if "failure" in given:
                case["failure"] = given["failure"]
        else:
            case["result"] = "0x00"
        cases.append(case)
    counts = Counter(str(case.get("label")) for case in cases)
    return {
        "interfaceVersion": "0x0100",
        "counts": {number: str(counts[number]) for number in sorted(counts)},
        "cases": cases,
    }


# SIE-533, table "Form": the names that stand in `label` in place of a number.
NAMES = [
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
]
# ADR-122 point 2: the results of `VoteEnded`.
VOTE_RESULTS = ["1", "2", "3"]
MADE_UP_ADDRESS = "0x" + "33" * 20
MADE_UP_LISTS = {
    "ListCreated": {"addresses": [{"address": MADE_UP_ADDRESS}]},
    "ListUpdated": {"additions": [{"address": MADE_UP_ADDRESS}], "removals": []},
}
# SIE-610, comment of 26 December 2026: the seven fields that every action has and the six
# own fields of `VotePassed`, here with made-up values of which no two are equal.
VOTE_PASSED_FIELDS = {
    "interfaceVersion": "0x0100",
    "chainId": "31337",
    "contract": "0xa0a1",
    "generation": "32768",
    "actionCode": "0x0002",
    "actionNumber": "11",
    "endDate": "12",
    "ownerSeats": "0x04",
    "watcherSeats": "0x11",
    "validatorSeats": "0x00000000",
    "takesEffectAt": "13",
    "lapsesAt": "14",
    "endsAt": "15",
}
# ADR-101 section 10: the route codes of `PayoutRefused` and the kinds of `payExit`.
ROUTES = ["1", "2", "3", "4", "5", "6"]
ENTRY_KINDS = ["2", "3", "4", "5", "6"]


def made_up_named_cases() -> list:
    """What the check asks of the thirty-two names: of each a good case, the same with one
    byte missing and with one byte more, a good case of each route, a line in QuickLanded,
    and the three of each kind of payExit, kind 5 with a claim record (`kind` 2) and a
    request record (`kind` 1), a good case of each result of VoteEnded, and an address in
    each list event."""
    cases = []

    def add(identifier: str, name: str, lengths: bool = True, **fields: str):
        good = {"marker": "0x22", **fields}
        cases.append({"id": identifier, "label": name, "input": good})
        faults = {"short": {"missingBytes": "1"}, "long": {"extraBytes": "0xff"}}
        for word, fault in faults.items() if lengths else ():
            cases.append(
                {
                    "id": f"{identifier}-{word}",
                    "label": name,
                    "input": {**good, **fault},
                    "refused": "length",
                    "madeFrom": identifier,
                }
            )

    for name in NAMES:
        if name in ("PayoutRefused", "Paid"):
            for route in ROUTES:
                add(f"{name}-{route}", name, lengths=route == "1", route=route)
        elif name == "payExit":
            for kind in ("2", "3", "4", "6"):
                add(f"{name}-{kind}", name, entryKind=kind)
            add(f"{name}-5-claim", name, entryKind="5", kind="2")
            add(f"{name}-5-request", name, lengths=False, entryKind="5", kind="1")
        elif name == "VotePassed":
            add(name, name, **VOTE_PASSED_FIELDS)
        elif name == "QuickLanded":
            add(name, name, lines=[{"share": "1"}])
        elif name == "VoteEnded":
            for result in VOTE_RESULTS:
                add(f"{name}-{result}", name, lengths=result == "1", voteResult=result)
        elif name in MADE_UP_LISTS:
            add(name, name, **MADE_UP_LISTS[name])
        else:
            add(name, name)
    return cases


class Made(unittest.TestCase):
    # None: the file that belongs to the inputs.
    vectors = None

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.labels = made_up_labels()
        self.inputs = made_up_inputs()
        # None: there is no inputs-next.json.
        self.next = None
        # None: there is no inputs-round-2b.json.
        self.round = None
        # The cases of the names, which the check asks of every folder. They wait in
        # inputs-events-calls.json, so inputs.json keeps its five cases. None: no such file.
        self.events = {"interfaceVersion": "0x0100", "cases": made_up_named_cases()}
        # None: there is no inputs-reserves.json.
        self.reserves = None
        # None: there is no inputs-blob-chain.json.
        self.blob_chain = None

    def case(self, identifier: str) -> dict:
        return next(case for case in self.inputs["cases"] if case["id"] == identifier)

    def write(self):
        (self.folder / "labels.json").write_text(json.dumps(self.labels))
        (self.folder / "inputs.json").write_text(json.dumps(self.inputs))
        vectors = vectors_for(self.inputs) if self.vectors is None else self.vectors
        (self.folder / "sietch-vectors.json").write_text(json.dumps(vectors))
        if self.next is not None:
            (self.folder / "inputs-next.json").write_text(json.dumps(self.next))
        if self.round is not None:
            (self.folder / "inputs-round-2b.json").write_text(json.dumps(self.round))
        if self.events is not None:
            (self.folder / "inputs-events-calls.json").write_text(json.dumps(self.events))
        if self.reserves is not None:
            (self.folder / "inputs-reserves.json").write_text(json.dumps(self.reserves))
        if self.blob_chain is not None:
            (self.folder / "inputs-blob-chain.json").write_text(json.dumps(self.blob_chain))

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
            {"id": "f", "label": "0x0807", "input": {"marker": "0x22"}}
        )
        self.assert_only("label 0x0807 has a case, take it off the later-round list")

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

    def test_signed_in_a_case(self):
        self.case("e")["signed"] = "0x22"
        self.assert_only("case e: signed is not allowed in inputs.json")

    def test_signed_in_an_input(self):
        self.case("e")["input"]["signed"] = "0x22"
        self.assert_only("case e: signed is not allowed in inputs.json")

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

    def test_a_new_generation_of_32767(self):
        self.case("d")["input"]["newGeneration"] = "32767"
        self.assert_only("case d: newGeneration 32767 is below 32768")

    def test_a_new_generation_of_32768_passes(self):
        # Another generation beside it: two equal numbers would be refused for another rule.
        self.case("d")["input"].update(generation="32769", newGeneration="32768")
        self.assertEqual(self.found(), [])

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


class LengthInAList(Made):
    """The one hex field of a length case may stand in one object of a list."""

    SHORT = "label 0x0101 has no refused case that is one byte too short"
    LONG = "label 0x0101 has no refused case that is one byte too long"

    def setUp(self):
        super().setUp()
        seats = [
            {"leanSphincsKey": "0x0011", "slhDsaKey": "0x2233", "asset": "100"},
            {"leanSphincsKey": "0x4455", "slhDsaKey": "0x6677", "asset": "200"},
        ]
        for identifier in ("a", "b", "c"):
            self.case(identifier)["input"] = {"seats": copy.deepcopy(seats)}
        self.seats("b")[1]["slhDsaKey"] = "0x66"
        self.seats("c")[0]["leanSphincsKey"] = "0x001122"

    def seats(self, identifier: str) -> list:
        return self.case(identifier)["input"]["seats"]

    def test_one_changed_field_in_one_object_counts(self):
        self.assertEqual(self.found(), [])

    def test_two_changed_fields_in_one_object_do_not_count(self):
        self.seats("b")[1]["leanSphincsKey"] = "0x4466"
        self.assert_only(self.SHORT)

    def test_two_changed_objects_do_not_count(self):
        self.seats("b")[0]["slhDsaKey"] = "0x2244"
        self.assert_only(self.SHORT)

    def test_two_objects_each_one_byte_off_do_not_count(self):
        self.seats("c")[1]["slhDsaKey"] = "0x667788"
        self.assert_only(self.LONG)

    def test_an_added_object_beside_the_changed_one_does_not_count(self):
        self.seats("b").append({"slhDsaKey": "0x88"})
        self.assert_only(self.SHORT)

    def test_a_number_that_is_shorter_in_an_object_does_not_count(self):
        # Two digits less read as "one byte" if the field name is not looked at.
        self.case("b")["input"] = copy.deepcopy(self.case("a")["input"])
        self.seats("b")[0]["asset"] = "1"
        self.assert_only(self.SHORT)


class NewLists(Made):
    """`lines` and `seats` hold objects whose names are checked like any other."""

    def test_an_unknown_field_in_an_object_of_them(self):
        for name in ("lines", "seats"):
            with self.subTest(name):
                self.case("e")["input"] = {name: [{"marker": "0x22"}]}
                self.assertEqual(self.found(), [])
                self.case("e")["input"][name][0]["shar"] = "1"
                self.assert_only("case e: unknown field shar")


# The labels of round 2a. A later round does not add to the cases broken below.
BRIDGE_LABELS = frozenset(
    """
    0x0301 0x0302 0x0303 0x0304
    0x0501 0x0502 0x0503 0x0504 0x0505 0x0506 0x0507 0x0509
    0x0601 0x0602
    """.split()
)


class TheCommittedBridgeCases(unittest.TestCase):
    """The committed files, copied, with one thing broken in the bridge messages."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name) / "vectors"
        shutil.copytree(check.VECTORS, self.folder)
        self.inputs = json.loads((self.folder / "inputs.json").read_text())
        self.bridge = [c for c in self.inputs["cases"] if c["label"] in BRIDGE_LABELS]

    def found(self, document: dict) -> list[str]:
        (self.folder / "inputs.json").write_text(json.dumps(document))
        return check.problems(self.folder)

    def good(self, field: str) -> list[dict]:
        cases = [
            case
            for case in self.bridge
            if "refused" not in case and field in case["input"]
        ]
        self.assertTrue(cases, field)
        return cases

    def assert_refused(self, identifier: str, change, message: str):
        document = copy.deepcopy(self.inputs)
        change(next(c for c in document["cases"] if c["id"] == identifier)["input"])
        self.assertEqual(self.found(document), [f"case {identifier}: {message}"])

    def test_a_generation_below_0x8000(self):
        for field in ("generation", "newGeneration"):
            for case in self.good(field):
                with self.subTest(case["id"], field=field):
                    self.assert_refused(
                        case["id"],
                        lambda fields: fields.update({field: "32767"}),
                        f"{field} 32767 is below 32768",
                    )

    def test_another_chain_id(self):
        for case in self.good("chainId"):
            with self.subTest(case["id"]):
                self.assert_refused(
                    case["id"],
                    lambda fields: fields.update(chainId="1"),
                    "chainId 1 is not 31337",
                )

    def test_both_inside_the_lists(self):
        for name in ("lines", "seats"):
            identifier = self.good(name)[0]["id"]
            for field, value, message in (
                ("generation", "32767", "generation 32767 is below 32768"),
                ("chainId", "1", "chainId 1 is not 31337"),
            ):
                with self.subTest(name, field=field):
                    self.assert_refused(
                        identifier,
                        lambda fields: fields[name][0].update({field: value}),
                        message,
                    )

    def test_without_a_length_case_of_the_validator_set(self):
        good = {c["id"]: c["input"] for c in self.good("seats")}
        keys = ("leanSphincsKey", "slhDsaKey")

        def size(seats: list) -> int:
            return sum(len(seat[key]) for seat in seats for key in keys)

        lengths = [
            case
            for case in self.bridge
            if case["label"] == "0x0503" and case.get("refused") == "length"
        ]
        self.assertEqual(len(lengths), 2)
        for case in lengths:
            before = size(good[case["madeFrom"]]["seats"])
            word = "short" if size(case["input"]["seats"]) < before else "long"
            with self.subTest(case["id"]):
                document = copy.deepcopy(self.inputs)
                document["cases"].remove(case)
                self.assertEqual(
                    self.found(document),
                    [f"label 0x0503 has no refused case that is one byte too {word}"],
                )


class MadeFrom(Made):
    def refuse(self, fields: dict):
        """Another refused case of 0x0101, so the two length cases stay as they are."""
        self.inputs["cases"].append(
            {
                "id": "f",
                "label": "0x0101",
                "input": fields,
                "refused": "amount",
                "madeFrom": "a",
            }
        )

    def test_a_refused_case_without_it(self):
        del self.case("b")["madeFrom"]
        self.assert_only("case b: the key madeFrom is missing")

    def test_an_id_that_no_case_has(self):
        self.case("b")["madeFrom"] = "z"
        self.assert_only("case b: madeFrom names 'z', which is no case")

    def test_a_case_that_is_refused_itself(self):
        self.case("b")["madeFrom"] = "c"
        self.assert_only("case b: madeFrom names 'c', which is refused")

    def test_a_case_with_another_label(self):
        # The same input as case a, so only the label is wrong.
        self.labels.append(label("0x0102", None))
        self.inputs["cases"].append(
            {"id": "g", "label": "0x0102", "input": dict(self.case("a")["input"])}
        )
        self.case("b")["madeFrom"] = "g"
        self.assert_only("case b: madeFrom names 'g', which has another label")

    def test_a_value_that_is_not_text(self):
        self.case("b")["madeFrom"] = ["a"]
        self.assert_only("case b: madeFrom is not text")

    def test_a_good_case_with_it(self):
        self.case("a")["madeFrom"] = "a"
        self.assert_only("case a: only a refused case has madeFrom")

    def test_two_changed_fields(self):
        self.refuse({"keyRoot": "0x0022", "keyIndex": "1"})
        self.assert_only("case f: the input is not that of 'a' with one change")

    def test_no_changed_field(self):
        self.refuse(dict(self.case("a")["input"]))
        self.assert_only("case f: the input is not that of 'a' with one change")

    def test_one_added_field_passes(self):
        self.refuse({**self.case("a")["input"], "amount": "7"})
        self.assertEqual(self.found(), [])

    def test_a_missing_field_beside_one_change(self):
        self.refuse({"keyRoot": "0x0022"})
        self.assert_only("case f: the input is not that of 'a' with one change")


class MadeFromInATree(Made):
    WRONG = "case u: the input is not that of 't' with one change"

    def setUp(self):
        super().setUp()
        self.good = {
            "leaves": [
                {"position": "1", "leaf": "0x22"},
                {"position": "2", "leaf": "0x33"},
            ],
            "pathOf": {"position": "1"},
        }
        self.wrong = copy.deepcopy(self.good)

    def found(self) -> list[str]:
        self.inputs["cases"] += [
            {"id": "t", "label": "0x0109", "input": self.good},
            {
                "id": "u",
                "label": "0x0109",
                "input": self.wrong,
                "refused": "position",
                "madeFrom": "t",
            },
        ]
        return super().found()

    def move(self):
        self.wrong["leaves"][0]["position"] = "5"
        self.wrong["pathOf"]["position"] = "5"

    def test_a_place_replaced_in_leaves_and_path_of_passes(self):
        self.move()
        self.assertEqual(self.found(), [])

    def test_a_place_replaced_in_path_of_only_passes(self):
        self.wrong["pathOf"]["position"] = "5"
        self.assertEqual(self.found(), [])

    def test_a_place_replaced_in_leaves_only(self):
        self.wrong["leaves"][0]["position"] = "5"
        self.assert_only(self.WRONG)

    def test_a_second_change_in_leaves(self):
        self.move()
        self.wrong["leaves"][1]["leaf"] = "0x44"
        self.assert_only(self.WRONG)

    def test_leaves_in_another_order(self):
        self.move()
        self.wrong["leaves"].reverse()
        self.assert_only(self.WRONG)

    def test_a_change_beside_the_replaced_place(self):
        self.move()
        self.wrong["shownFor"] = {"position": "2"}
        self.assert_only(self.WRONG)

    def test_a_path_of_that_the_good_case_does_not_have(self):
        del self.good["pathOf"]
        self.move()
        self.assert_only(self.WRONG)

    def test_a_path_of_that_names_another_kind_of_place(self):
        self.wrong["leaves"][0]["position"] = "5"
        self.wrong["pathOf"] = {"depositNumber": "5"}
        self.assert_only(self.WRONG)

    def test_a_path_of_with_two_places(self):
        self.good["pathOf"]["depositNumber"] = "1"
        self.wrong["pathOf"]["depositNumber"] = "1"
        self.move()
        self.assert_only(self.WRONG)

    def test_a_path_of_that_is_a_list(self):
        self.good["pathOf"] = [{"position": "1"}]
        self.wrong["pathOf"] = [{"position": "5"}]
        self.wrong["leaves"][0]["position"] = "5"
        self.assert_only(self.WRONG)

    def test_leaves_that_are_not_a_list(self):
        self.good["leaves"] = {"position": "1"}
        self.wrong["leaves"] = {"position": "5"}
        self.wrong["pathOf"]["position"] = "5"
        self.assert_only(self.WRONG)


class PublishedFile(Made):
    """sietch-vectors.json beside made-up inputs that pass."""

    def setUp(self):
        super().setUp()
        self.vectors = copy.deepcopy(vectors_for(self.inputs))

    def published(self, identifier: str) -> dict:
        return next(c for c in self.vectors["cases"] if c["id"] == identifier)

    def assert_file(self, *messages: str):
        self.assertEqual(self.found(), [f"sietch-vectors.json: {m}" for m in messages])

    def assert_text(self, text: str, message: str):
        self.write()
        (self.folder / "sietch-vectors.json").write_text(text)
        self.assertEqual(check.problems(self.folder), [f"sietch-vectors.json: {message}"])

    def test_the_file_that_belongs_to_the_inputs_passes(self):
        self.assertEqual(self.found(), [])

    def test_the_inputs_can_be_checked_without_it(self):
        self.write()
        (self.folder / "sietch-vectors.json").unlink()
        self.assertEqual(check.input_problems(self.folder), [])

    def test_a_missing_file(self):
        self.write()
        (self.folder / "sietch-vectors.json").unlink()
        self.assertEqual(
            check.problems(self.folder),
            ["sietch-vectors.json: cannot be read (FileNotFoundError)"],
        )

    def test_a_file_that_is_not_json(self):
        self.assert_text("{", "cannot be read (JSONDecodeError)")

    def test_a_duplicate_json_key(self):
        text = json.dumps(self.vectors).replace('"id": "a"', '"id": "a", "id": "a"')
        self.assert_text(text, "duplicate key 'id'")

    def test_not_an_object(self):
        self.vectors = []
        self.assert_file("the keys must be interfaceVersion, counts, cases")

    def test_another_key(self):
        self.vectors["note"] = "x"
        self.assert_file("the keys must be interfaceVersion, counts, cases")

    def test_another_interface_version(self):
        self.vectors["interfaceVersion"] = "0x0101"
        self.assert_file("interfaceVersion must be 0x0100")

    def test_cases_that_are_not_a_list(self):
        self.vectors["cases"] = {}
        self.assert_file("cases is not a list")

    def test_counts_that_are_not_an_object(self):
        self.vectors["counts"] = []
        self.assert_file("counts is not an object")

    def test_a_wrong_count(self):
        self.vectors["counts"]["0x0101"] = "4"
        self.assert_file("counts: the number for label 0x0101 is wrong")

    def test_a_count_as_a_json_number(self):
        self.vectors["counts"]["0x0101"] = 3
        self.assert_file("counts: the number for label 0x0101 is wrong")

    def test_a_label_without_its_count(self):
        del self.vectors["counts"]["0x0109"]
        self.assert_file("counts: the number for label 0x0109 is wrong")

    def test_a_count_of_a_label_without_a_case(self):
        self.vectors["counts"]["0x0801"] = "0"
        self.assert_file("counts: the number for label 0x0801 is wrong")

    def test_a_case_of_the_inputs_that_is_missing(self):
        del self.vectors["cases"][4]
        self.assert_file("case e: is missing")

    def test_a_case_that_the_inputs_do_not_have(self):
        self.vectors["cases"].append({"id": "z", "label": "0x0109", "input": {}})
        self.assert_file("case number 5: is not in inputs.json")

    def test_a_case_that_is_not_an_object(self):
        self.vectors["cases"].append("z")
        self.assert_file("case number 5: is not in inputs.json")

    def test_cases_in_another_order(self):
        cases = self.vectors["cases"]
        cases[3], cases[4] = cases[4], cases[3]
        self.assert_file("case e: is not in its place")

    def test_a_case_that_stands_twice(self):
        self.vectors["cases"].append(dict(self.published("a")))
        self.assert_file("case a: is not in its place")

    def test_another_label(self):
        self.published("e")["label"] = "0x0101"
        self.assert_file("case e: field label is not that of inputs.json")

    def test_another_input(self):
        self.published("e")["input"] = {"marker": "0x23"}
        self.assert_file("case e: field input is not that of inputs.json")

    def test_another_refusal_reason(self):
        self.published("b")["refused"] = "amount"
        self.assert_file("case b: field refused is not that of inputs.json")

    def test_a_refused_case_without_its_reason(self):
        del self.published("b")["refused"]
        self.assert_file("case b: field refused is not that of inputs.json")

    def test_a_good_case_with_a_reason(self):
        self.published("e")["refused"] = "length"
        self.assert_file("case e: field refused is not that of inputs.json")

    def test_a_good_case_with_null_as_its_reason(self):
        self.published("e")["refused"] = None
        self.assert_file("case e: field refused is not that of inputs.json")


class EqualValues(Made):
    NUMBERS = "label 0x0109 has no good case with all its number fields different"
    HEX = "label 0x0109 has no good case with all its hex fields different"

    def good(self, identifier: str, fields: dict):
        self.inputs["cases"].append(
            {"id": identifier, "label": "0x0109", "input": fields}
        )

    def test_two_equal_numbers(self):
        self.case("e")["input"] = {"asset": "7", "amount": "7"}
        self.assert_only(self.NUMBERS)

    def test_two_equal_hex_values(self):
        self.case("e")["input"] = {"marker": "0x22", "leaf": "0x22"}
        self.assert_only(self.HEX)

    def test_one_good_case_with_all_different_is_enough(self):
        self.case("e")["input"] = {"marker": "0x22", "leaf": "0x22"}
        self.good("f", {"marker": "0x22", "leaf": "0x33"})
        self.assertEqual(self.found(), [])

    def test_numbers_and_hex_are_asked_separately(self):
        self.case("e")["input"] = {
            "asset": "7",
            "amount": "8",
            "marker": "0x22",
            "leaf": "0x22",
        }
        self.good("f", {"asset": "7", "amount": "7", "marker": "0x22", "leaf": "0x33"})
        self.assertEqual(self.found(), [])

    def test_a_case_without_the_fields_does_not_count(self):
        # A tree case has no hex field at the top, so no two of its values are equal.
        self.case("e")["input"] = {"child0": "0x22", "child1": "0x22"}
        self.good("f", {"leaves": []})
        self.assert_only(self.HEX)

    def test_a_refused_case_does_not_count(self):
        self.case("e")["input"] = {"marker": "0x22", "leaf": "0x22"}
        self.inputs["cases"].append(
            {
                "id": "f",
                "label": "0x0109",
                "input": {"marker": "0x22", "leaf": "0x33"},
                "refused": "order",
                "madeFrom": "e",
            }
        )
        self.assert_only(self.HEX)


class NextFile(Made):
    """inputs-next.json beside made-up files that pass."""

    def new_cases(self, *cases):
        self.next = {"interfaceVersion": "0x0100", "cases": list(cases)}

    def good(self, identifier: str = "f", number: str = "0x0109") -> dict:
        return {"id": identifier, "label": number, "input": {"marker": "0x22"}}

    def test_without_it(self):
        self.assertEqual(self.found(), [])
        self.assertFalse((self.folder / "inputs-next.json").exists())

    def test_with_one_good_case(self):
        self.new_cases(self.good())
        self.assertEqual(self.found(), [])

    def test_an_id_that_stands_in_both_files(self):
        self.new_cases(self.good("e"))
        self.assert_only("case e: the id is used twice")

    def test_a_refused_case_made_from_one_of_inputs_json(self):
        self.new_cases(
            {
                "id": "f",
                "label": "0x0109",
                "input": {"marker": "0x23"},
                "refused": "order",
                "madeFrom": "e",
            }
        )
        self.assertEqual(self.found(), [])

    def test_a_refused_case_of_inputs_json_made_from_one_of_the_new_file(self):
        self.new_cases(self.good())
        self.inputs["cases"].append(
            {
                "id": "g",
                "label": "0x0109",
                "input": {"marker": "0x23"},
                "refused": "order",
                "madeFrom": "f",
            }
        )
        self.assertEqual(self.found(), [])

    def test_a_refused_case_with_two_changes(self):
        self.new_cases(
            {
                "id": "f",
                "label": "0x0109",
                "input": {"marker": "0x23", "keyIndex": "1"},
                "refused": "order",
                "madeFrom": "e",
            }
        )
        self.assert_only("case f: the input is not that of 'e' with one change")

    def test_a_label_whose_only_case_stands_in_it(self):
        self.labels.append(label("0x0102", None))
        self.new_cases(self.good("f", "0x0102"))
        self.assertEqual(self.found(), [])

    def test_equal_values_in_it(self):
        self.labels.append(label("0x0102", None))
        self.new_cases(
            {"id": "f", "label": "0x0102", "input": {"asset": "7", "amount": "7"}}
        )
        self.assert_only(
            "label 0x0102 has no good case with all its number fields different"
        )

    def test_a_label_on_the_later_round_list(self):
        self.new_cases(self.good("f", "0x0807"))
        self.assert_only("label 0x0807 has a case, take it off the later-round list")

    def test_bytes_and_result_in_a_case(self):
        for name in ("bytes", "result", "signed"):
            with self.subTest(name):
                self.new_cases({**self.good(), name: "0x22"})
                self.assert_only(f"case f: {name} is not allowed in inputs-next.json")

    def test_bytes_and_result_in_an_input(self):
        for name in ("bytes", "result", "signed"):
            with self.subTest(name):
                self.new_cases({**self.good(), "input": {name: "0x22"}})
                self.assert_only(f"case f: {name} is not allowed in inputs-next.json")

    def test_a_case_without_an_id(self):
        self.new_cases({"label": "0x0109", "input": {"marker": "0x22"}})
        self.assert_only("inputs-next.json: case number 0: no id")

    def test_its_cases_are_not_asked_for_in_the_published_file(self):
        self.new_cases(self.good())
        self.assertEqual(self.found(), [])
        published = json.loads((self.folder / "sietch-vectors.json").read_text())
        self.assertNotIn("f", [case["id"] for case in published["cases"]])

    def test_its_case_in_the_published_file(self):
        self.new_cases(self.good())
        self.vectors = vectors_for(
            {"cases": self.inputs["cases"] + self.next["cases"]}
        )
        self.assertIn(
            "sietch-vectors.json: case number 5: is not in inputs.json", self.found()
        )


class NextFileForm(Made):
    """A file that is there and cannot be taken. The message names it and not inputs.json."""

    def setUp(self):
        super().setUp()
        self.next = {
            "interfaceVersion": "0x0100",
            "cases": [{"id": "f", "label": "0x0109", "input": {"marker": "0x22"}}],
        }

    def assert_replaced(self, data: bytes, message: str):
        self.write()
        (self.folder / "inputs-next.json").write_bytes(data)
        self.assertEqual(
            check.problems(self.folder), [f"inputs-next.json: {message}"]
        )

    def test_a_file_that_cannot_be_opened(self):
        self.next = None
        self.write()
        (self.folder / "inputs-next.json").mkdir()
        self.assertEqual(
            check.problems(self.folder),
            ["inputs-next.json: cannot be read (IsADirectoryError)"],
        )

    def test_a_link_that_leads_nowhere(self):
        self.next = None
        self.write()
        (self.folder / "inputs-next.json").symlink_to(self.folder / "gone")
        self.assertEqual(
            check.problems(self.folder),
            ["inputs-next.json: cannot be read (FileNotFoundError)"],
        )

    def test_not_json(self):
        self.assert_replaced(b"{", "cannot be read (JSONDecodeError)")

    def test_a_duplicate_json_key(self):
        text = json.dumps(self.next).replace('"id": "f"', '"id": "f", "id": "f"')
        self.assert_replaced(text.encode(), "duplicate key 'id'")

    def test_another_key_beside_the_cases(self):
        self.next["note"] = "x"
        self.assert_only("inputs-next.json: the keys must be interfaceVersion, cases")

    def test_another_interface_version(self):
        self.next["interfaceVersion"] = "0x000a"
        self.assert_only("inputs-next.json: interfaceVersion must be 0x0100")

    def test_zero_cases(self):
        self.next["cases"] = []
        self.assert_only("inputs-next.json: no cases")


class RoundFile(Made):
    """inputs-round-2b.json, the waiting file that no test of a program reads."""

    NAME = "inputs-round-2b.json"

    def good(self, identifier: str = "f", number: str = "0x0109") -> dict:
        return {"id": identifier, "label": number, "input": {"marker": "0x22"}}

    def refused(self, identifier: str, origin: str, fields: dict) -> dict:
        return {
            "id": identifier,
            "label": "0x0109",
            "input": fields,
            "refused": "order",
            "madeFrom": origin,
        }

    def new_cases(self, *cases) -> dict:
        """Puts these cases and no other into the file, and gives its document."""
        self.round = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.round

    def next_cases(self, *cases):
        self.next = {"interfaceVersion": "0x0100", "cases": list(cases)}

    def assert_replaced(self, data: bytes, message: str):
        self.write()
        (self.folder / self.NAME).write_bytes(data)
        self.assertEqual(check.problems(self.folder), [f"{self.NAME}: {message}"])

    def test_with_one_good_case(self):
        self.new_cases(self.good())
        self.assertEqual(self.found(), [])

    def test_an_id_that_stands_in_inputs_json_too(self):
        self.new_cases(self.good("e"))
        self.assert_only("case e: the id is used twice")

    def test_an_id_that_stands_in_the_other_waiting_file_too(self):
        self.next_cases(self.good("f"))
        self.new_cases(self.good("f"))
        self.assert_only("case f: the id is used twice")

    def test_beside_the_other_waiting_file(self):
        self.next_cases(self.good("f"))
        self.new_cases(self.refused("g", "f", {"marker": "0x23"}))
        self.assertEqual(self.found(), [])

    def test_a_refused_case_with_two_changes(self):
        self.new_cases(self.refused("f", "e", {"marker": "0x23", "keyIndex": "1"}))
        self.assert_only("case f: the input is not that of 'e' with one change")

    def test_a_label_whose_only_case_stands_in_it(self):
        self.labels.append(label("0x0102", None))
        self.assert_only("label 0x0102 has no good case")
        self.new_cases(self.good("f", "0x0102"))
        self.assertEqual(self.found(), [])

    def test_a_label_on_the_later_round_list(self):
        self.new_cases(self.good("f", "0x0807"))
        self.assert_only("label 0x0807 has a case, take it off the later-round list")

    def test_expected_values_in_a_case(self):
        for name in ("bytes", "result", "signed"):
            with self.subTest(name):
                self.new_cases({**self.good(), name: "0x22"})
                self.assert_only(f"case f: {name} is not allowed in {self.NAME}")

    def test_a_case_without_an_id(self):
        self.new_cases({"label": "0x0109", "input": {"marker": "0x22"}})
        self.assert_only(f"{self.NAME}: case number 0: no id")

    def test_its_case_in_the_published_file(self):
        document = self.new_cases(self.good())
        self.vectors = vectors_for({"cases": self.inputs["cases"] + document["cases"]})
        self.assertIn(
            "sietch-vectors.json: case number 5: is not in inputs.json", self.found()
        )

    def test_a_link_that_leads_nowhere(self):
        self.write()
        (self.folder / self.NAME).symlink_to(self.folder / "gone")
        self.assertEqual(
            check.problems(self.folder),
            [f"{self.NAME}: cannot be read (FileNotFoundError)"],
        )

    def test_not_json(self):
        self.assert_replaced(b"{", "cannot be read (JSONDecodeError)")

    def test_another_key_beside_the_cases(self):
        self.new_cases(self.good())["note"] = "x"
        self.assert_only(f"{self.NAME}: the keys must be interfaceVersion, cases")

    def test_another_interface_version(self):
        self.new_cases(self.good())["interfaceVersion"] = "0x000a"
        self.assert_only(f"{self.NAME}: interfaceVersion must be 0x0100")

    def test_zero_cases(self):
        self.new_cases()
        self.assert_only(f"{self.NAME}: no cases")


class EventsAndCallsFile(RoundFile):
    """inputs-events-calls.json, with every test that the other waiting file has."""

    NAME = "inputs-events-calls.json"

    def setUp(self):
        super().setUp()
        # The cases of the names wait in the other file here, so that this one holds
        # only what a test puts into it.
        self.round, self.events = self.events, None

    def new_cases(self, *cases) -> dict:
        self.events = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.events


class ReservesFile(RoundFile):
    """inputs-reserves.json, with every test that the other waiting files have."""

    NAME = "inputs-reserves.json"

    def new_cases(self, *cases) -> dict:
        self.reserves = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.reserves


class StrictEventsFile(RoundFile):
    """inputs-strict-events.json, with every test that the other waiting files have."""

    NAME = "inputs-strict-events.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.strict = None

    def new_cases(self, *cases) -> dict:
        self.strict = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.strict

    def write(self):
        super().write()
        if self.strict is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.strict))


class RootVoteEventsFile(RoundFile):
    """inputs-root-vote-events.json, with every test that the other waiting files have."""

    NAME = "inputs-root-vote-events.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.root_vote = None

    def new_cases(self, *cases) -> dict:
        self.root_vote = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.root_vote

    def write(self):
        super().write()
        if self.root_vote is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.root_vote))


class BlobChainFile(RoundFile):
    """inputs-blob-chain.json, with every test that the other waiting files have."""

    NAME = "inputs-blob-chain.json"

    def new_cases(self, *cases) -> dict:
        self.blob_chain = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.blob_chain


class PaymentEventsFile(RoundFile):
    """inputs-payment-events.json, with every test that the other waiting files have."""

    NAME = "inputs-payment-events.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.payment = None

    def new_cases(self, *cases) -> dict:
        self.payment = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.payment

    def write(self):
        super().write()
        if self.payment is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.payment))


class KeyPathFields(Made):
    """The fields that change the path of a tree by key."""

    FIELDS = {
        "omittedSibling": {"sibling": "1"},
        "zeroSibling": {"sibling": "2"},
        "cutSibling": {"sibling": "3"},
        "extraSibling": {"value": "0x44"},
    }

    def tree(self, number: str = "0x0402"):
        """A good case t with a path and a refused case u made from it, still without the field."""
        self.labels = made_up_labels() + [label(number, None)]
        self.inputs = made_up_inputs()
        good = {"leaves": [{"key": "0x22", "leaf": "0x33"}], "pathOf": {"key": "0x22"}}
        self.inputs["cases"] += [
            {"id": "t", "label": number, "input": good},
            {
                "id": "u",
                "label": number,
                "input": copy.deepcopy(good),
                "refused": "path",
                "madeFrom": "t",
            },
        ]

    def misplaced(self, field: str) -> str:
        return (
            f"case u: field {field} is only for a case refused as path, "
            "with pathOf, in a tree by key"
        )

    def test_in_a_proper_case(self):
        for number in ("0x0402", "0x0404"):
            for field, held in self.FIELDS.items():
                with self.subTest(field, label=number):
                    self.tree(number)
                    self.case("u")["input"][field] = held
                    self.assertEqual(self.found(), [])

    def test_with_a_further_key(self):
        for field, held in self.FIELDS.items():
            [key] = held
            with self.subTest(field):
                self.tree()
                self.case("u")["input"][field] = {"sibling": "1", "value": "0x44"}
                self.assert_only(f"case u: field {field} must hold {key} and nothing else")

    def test_with_its_key_missing(self):
        for field, held in self.FIELDS.items():
            [key] = held
            with self.subTest(field):
                self.tree()
                self.case("u")["input"][field] = {}
                self.assert_only(f"case u: field {field} must hold {key} and nothing else")

    def test_with_a_list_in_place_of_the_object(self):
        for field, held in self.FIELDS.items():
            [key] = held
            with self.subTest(field):
                self.tree()
                self.case("u")["input"][field] = [held]
                self.assert_only(f"case u: field {field} must hold {key} and nothing else")

    def test_with_a_value_in_another_form(self):
        for field, held in self.FIELDS.items():
            [key] = held
            with self.subTest(field):
                self.tree()
                self.case("u")["input"][field] = {key: "01"}
                self.assertRegex(self.found()[0], f"^case u: field {key} is not ")

    def test_in_a_good_case(self):
        for field, held in self.FIELDS.items():
            with self.subTest(field):
                self.tree()
                self.case("u")["input"]["shownFor"] = {"key": "0x23"}
                fields = {**self.case("t")["input"], field: held}
                self.inputs["cases"].append(
                    {"id": "v", "label": "0x0402", "input": fields}
                )
                self.assert_only(self.misplaced(field).replace("case u:", "case v:"))

    def test_with_another_reason(self):
        for field, held in self.FIELDS.items():
            with self.subTest(field):
                self.tree()
                self.case("u")["input"][field] = held
                self.case("u")["refused"] = "order"
                self.assert_only(self.misplaced(field))

    def test_without_path_of(self):
        for field, held in self.FIELDS.items():
            with self.subTest(field):
                self.tree()
                del self.case("t")["input"]["pathOf"]
                del self.case("u")["input"]["pathOf"]
                self.case("u")["input"][field] = held
                self.assert_only(self.misplaced(field))

    def test_in_a_tree_by_place(self):
        for field, held in self.FIELDS.items():
            with self.subTest(field):
                self.tree("0x0104")
                self.case("u")["input"][field] = held
                self.assert_only(self.misplaced(field))

    def test_below_the_top_of_the_input(self):
        for field, held in self.FIELDS.items():
            with self.subTest(field):
                self.tree()
                self.case("u")["input"]["pathOf"] = {"key": "0x22", field: held}
                self.assert_only(
                    f"case u: field {field} does not stand at the top of the input"
                )


# ADR-101 section 9 with ADR-113 point 4: 0x0001 to 0x0017 and 0x0019 to 0x001c.
ACTION_CODES = [f"0x{code:04x}" for code in range(0x0001, 0x001D) if code != 0x0018]


class ActionCodes(Made):
    """Label 0x0508 is one layout for each of the 27 action codes."""

    def setUp(self):
        super().setUp()
        self.labels.append(label("0x0508", None))
        for code in ACTION_CODES:
            self.put(code)

    def put(self, code: str, **own: str):
        """A good case of the code with its short and its long case, in place of those it had."""
        good = {"actionCode": code, "contract": "0xa0a1", **own}
        self.remove(code, f"{code}-short", f"{code}-long")
        self.inputs["cases"].append({"id": code, "label": "0x0508", "input": good})
        for word, contract in (("short", "0xa0"), ("long", "0xa0a1a2")):
            self.inputs["cases"].append(
                {
                    "id": f"{code}-{word}",
                    "label": "0x0508",
                    "input": {**good, "contract": contract},
                    "refused": "length",
                    "madeFrom": code,
                }
            )

    def remove(self, *identifiers: str):
        self.inputs["cases"] = [
            case for case in self.inputs["cases"] if case["id"] not in identifiers
        ]

    def test_there_are_27_codes(self):
        self.assertEqual(len(ACTION_CODES), 27)
        self.assertNotIn("0x0018", ACTION_CODES)

    def test_a_case_of_every_code_passes(self):
        self.assertEqual(self.found(), [])

    def test_a_code_without_a_good_case(self):
        for code in ACTION_CODES:
            with self.subTest(code):
                self.setUp()
                self.remove(code, f"{code}-short", f"{code}-long")
                self.assert_only(f"label 0x0508 with action code {code} has no good case")

    def test_a_code_with_refused_cases_only(self):
        self.remove("0x0003")
        self.assert_only("label 0x0508 with action code 0x0003 has no good case")

    def test_a_code_without_its_short_case(self):
        self.remove("0x001c-short")
        self.assert_only(
            "label 0x0508 with action code 0x001c has no refused case that is one byte too short"
        )

    def test_a_code_without_its_long_case(self):
        self.remove("0x0001-long")
        self.assert_only(
            "label 0x0508 with action code 0x0001 has no refused case that is one byte too long"
        )

    def test_a_good_case_with_a_code_outside_the_list(self):
        for code in ("0x0000", "0x0018", "0x001d"):
            with self.subTest(code):
                self.remove("z")
                self.inputs["cases"].append(
                    {
                        "id": "z",
                        "label": "0x0508",
                        "input": {"actionCode": code, "contract": "0xa0a1"},
                    }
                )
                self.assert_only(
                    "case z: a good case of label 0x0508 has an action code of the list, "
                    f"not {code!r}"
                )

    def test_a_good_case_without_a_code(self):
        self.inputs["cases"].append(
            {"id": "z", "label": "0x0508", "input": {"contract": "0xa0a1"}}
        )
        self.assert_only(
            "case z: a good case of label 0x0508 has an action code of the list, not None"
        )

    def test_a_refused_case_with_a_code_outside_the_list_passes(self):
        self.inputs["cases"].append(
            {
                "id": "z",
                "label": "0x0508",
                "input": {"actionCode": "0x0018", "contract": "0xa0a1"},
                "refused": "unknown-code",
                "madeFrom": "0x0002",
            }
        )
        self.assertEqual(self.found(), [])

    def test_two_equal_numbers_inside_one_code(self):
        self.put("0x0009", asset="7", amount="7")
        self.assert_only(
            "label 0x0508 with action code 0x0009 has no good case "
            "with all its number fields different"
        )

    def test_two_equal_hex_values_inside_one_code(self):
        self.put("0x0008", marker="0xa0a1")
        self.assert_only(
            "label 0x0508 with action code 0x0008 has no good case "
            "with all its hex fields different"
        )

    def test_two_codes_with_different_fields_pass(self):
        # No case has all four numbers, and 7 stands in both codes.
        self.put("0x0009", asset="7", keyIndex="8")
        self.put("0x000e", amount="7", level="9")
        self.assertEqual(self.found(), [])

    def test_an_action_code_that_is_shorter_does_not_count(self):
        self.case("0x0009-short")["input"] = {"actionCode": "0x00", "contract": "0xa0a1"}
        self.assert_only(
            "label 0x0508 with action code 0x0009 has no refused case that is one byte too short"
        )

    def test_an_action_code_that_is_longer_does_not_count(self):
        self.case("0x0009-long")["input"] = {"actionCode": "0x000900", "contract": "0xa0a1"}
        self.assert_only(
            "label 0x0508 with action code 0x0009 has no refused case that is one byte too long"
        )


class LengthCasesOfAVaryingLength(Made):
    """Four labels need a short and a long case although their length varies."""

    LABELS = ("0x0303", "0x050d", "0x050e", "0xff03")

    def add(self, number: str, good: dict, short: dict, long: dict):
        """Label `number` with a good case v and its two length cases, beside the made-up files."""
        self.labels = made_up_labels() + [label(number, None)]
        self.inputs = made_up_inputs()
        self.inputs["cases"].append({"id": "v", "label": number, "input": good})
        for word, fields in (("short", short), ("long", long)):
            self.inputs["cases"].append(
                {
                    "id": f"v-{word}",
                    "label": number,
                    "input": fields,
                    "refused": "length",
                    "madeFrom": "v",
                }
            )

    def add_plain(self, number: str):
        self.add(number, {"marker": "0x0011"}, {"marker": "0x00"}, {"marker": "0x001122"})

    def remove(self, identifier: str):
        self.inputs["cases"].remove(self.case(identifier))

    def test_with_both_cases(self):
        for number in self.LABELS:
            with self.subTest(number):
                self.add_plain(number)
                self.assertEqual(self.found(), [])

    def test_without_the_short_case(self):
        for number in self.LABELS:
            with self.subTest(number):
                self.add_plain(number)
                self.remove("v-short")
                self.assert_only(
                    f"label {number} has no refused case that is one byte too short"
                )

    def test_without_the_long_case(self):
        for number in self.LABELS:
            with self.subTest(number):
                self.add_plain(number)
                self.remove("v-long")
                self.assert_only(
                    f"label {number} has no refused case that is one byte too long"
                )

    def test_another_label_of_a_varying_length_needs_neither(self):
        self.labels.append(label("0x0102", None))
        self.inputs["cases"].append(
            {"id": "v", "label": "0x0102", "input": {"marker": "0x0011"}}
        )
        self.assertEqual(self.found(), [])

    def test_one_entry_of_a_list_of_addresses_counts(self):
        def entries(second: str) -> dict:
            return {"addresses": [{"address": "0x0011"}, {"address": second}]}

        self.add("0x050d", entries("0x2233"), entries("0x22"), entries("0x223344"))
        self.assertEqual(self.found(), [])

    def test_a_network_name_that_is_shorter_or_longer_does_not_count(self):
        # A name of another length is a good message, so it is no wrong length.
        def named(name: str, key: str = "0x0011") -> dict:
            return {"networkName": name, "slhDsaKey": key}

        for word, name, key in (("short", "0x41", "0x00"), ("long", "0x414243", "0x001122")):
            with self.subTest(word):
                self.add(
                    "0xff03",
                    named("0x4142"),
                    named("0x4142", "0x00"),
                    named("0x4142", "0x001122"),
                )
                self.assertEqual(self.found(), [])
                self.case(f"v-{word}")["input"] = named(name)
                self.assert_only(
                    f"label 0xff03 has no refused case that is one byte too {word}"
                )


class TheCommittedCasesOfRound2b(unittest.TestCase):
    """The cases of round 2b, while they wait and once they stand in inputs.json."""

    LABELS = (
        "0x0508",
        "0x050b",
        "0x050c",
        "0x050d",
        "0x050e",
        "0xff01",
        "0xff02",
        "0xff03",
    )

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-round-2b.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.good = [case for case in cases if "refused" not in case]

    def test_every_action_code_has_a_good_case(self):
        codes = {
            case["input"]["actionCode"] for case in self.good if case["label"] == "0x0508"
        }
        self.assertEqual(sorted(codes), ACTION_CODES)

    def test_every_label_of_the_round_has_a_good_case(self):
        labels = {case["label"] for case in self.good}
        for number in self.LABELS:
            with self.subTest(number):
                self.assertIn(number, labels)


class Named(Made):
    """The made-up cases of the names, in the file where they wait."""

    def named(self, identifier: str) -> dict:
        return next(case for case in self.events["cases"] if case["id"] == identifier)

    def remove(self, *identifiers: str):
        self.events["cases"] = [
            case for case in self.events["cases"] if case["id"] not in identifiers
        ]

    def put(self, identifier: str, **fields: str):
        """Fields in a good case and in the refused cases made from it."""
        for case in self.events["cases"]:
            if identifier in (case["id"], case.get("madeFrom")):
                case["input"].update(fields)

    def refuse(self, origin: str, reason: str, **change):
        """A refused case z: the input of `origin` with `change`."""
        good = self.named(origin)
        self.events["cases"].append(
            {
                "id": "z",
                "label": good["label"],
                "input": {**good["input"], **change},
                "refused": reason,
                "madeFrom": origin,
            }
        )


class Names(Named):
    """A label is a number of labels.json or one of the thirty-two names."""

    def add(self, name: str):
        fields = {"marker": "0x23"}
        if name == "payExit":
            fields["entryKind"] = "2"
        elif name == "VotePassed":
            fields.update(VOTE_PASSED_FIELDS)
        elif name == "QuickLanded":
            fields["lines"] = [{"share": "1"}]
        elif name == "VoteEnded":
            fields["voteResult"] = "1"
        fields.update(MADE_UP_LISTS.get(name, {}))
        self.inputs["cases"].append({"id": "z", "label": name, "input": fields})

    def test_the_names_of_the_check_are_those_of_the_issue(self):
        self.assertEqual(len(NAMES), 32)
        self.assertEqual(sorted(check.NAMES), sorted(NAMES))

    def test_a_case_of_each_name_passes_in_inputs_json(self):
        for name in NAMES:
            with self.subTest(name):
                self.setUp()
                self.add(name)
                self.assertEqual(self.found(), [])

    def test_a_misspelled_name(self):
        for name in ("Deposit", "RootReject", "isSanctionned", "payExits", "Deposited ", "Payed"):
            with self.subTest(name):
                self.setUp()
                self.add(name)
                self.assert_only(f"case z: label {name!r} is not in labels.json")

    def test_a_name_in_other_upper_or_lower_case(self):
        for name in NAMES:
            for other in {name.lower(), name.upper(), name.swapcase()} - {name}:
                with self.subTest(other):
                    self.setUp()
                    self.add(other)
                    self.assert_only(f"case z: label {other!r} is not in labels.json")

    def test_a_name_in_labels_json(self):
        for name in NAMES:
            with self.subTest(name):
                self.labels = made_up_labels() + [label(name, None)]
                self.assert_only(
                    "labels.json: entry 4: number is not 0x and four lower-case hex digits"
                )


class CoverageOfNames(Named):
    """Each name needs a good case, one with a byte missing and one with a byte more.
    payExit needs them for each kind."""

    # What the check calls each layout, and the id of its good case with the two length cases.
    LAYOUTS = {
        **{
            name: name
            for name in NAMES
            if name not in ("PayoutRefused", "Paid", "payExit", "VoteEnded")
        },
        "VoteEnded": "VoteEnded-1",
        "PayoutRefused": "PayoutRefused-1",
        "Paid": "Paid-1",
        "payExit with entry kind 2": "payExit-2",
        "payExit with entry kind 3": "payExit-3",
        "payExit with entry kind 4": "payExit-4",
        "payExit with entry kind 5": "payExit-5-claim",
        "payExit with entry kind 6": "payExit-6",
    }

    def test_there_are_thirty_six_layouts(self):
        self.assertEqual(len(self.LAYOUTS), 31 + len(ENTRY_KINDS))

    def test_a_name_without_a_case(self):
        for name in NAMES:
            if name == "payExit":
                continue
            with self.subTest(name):
                self.setUp()
                self.remove(*(c["id"] for c in self.events["cases"] if c["label"] == name))
                self.assert_only(f"{name} has no good case")

    def test_a_kind_of_pay_exit_without_a_case(self):
        for kind in ENTRY_KINDS:
            with self.subTest(kind):
                self.setUp()
                self.remove(
                    *(
                        case["id"]
                        for case in self.events["cases"]
                        if case["input"].get("entryKind") == kind
                    )
                )
                self.assert_only(f"payExit with entry kind {kind} has no good case")

    def test_with_refused_cases_only(self):
        self.remove("Deposited")
        self.assert_only("Deposited has no good case")

    def test_without_the_case_with_a_byte_missing(self):
        for layout, identifier in self.LAYOUTS.items():
            with self.subTest(layout):
                self.setUp()
                self.remove(f"{identifier}-short")
                self.assert_only(f"{layout} has no refused case with one byte missing")

    def test_without_the_case_with_a_byte_more(self):
        for layout, identifier in self.LAYOUTS.items():
            with self.subTest(layout):
                self.setUp()
                self.remove(f"{identifier}-long")
                self.assert_only(f"{layout} has no refused case with one byte more")

    def test_two_bytes_missing_do_not_count(self):
        self.named("Deposited-short")["input"]["missingBytes"] = "2"
        self.assert_only("Deposited has no refused case with one byte missing")

    def test_two_bytes_more_do_not_count(self):
        self.named("Deposited-long")["input"]["extraBytes"] = "0xffff"
        self.assert_only("Deposited has no refused case with one byte more")

    def test_a_case_that_changes_a_second_field_does_not_count(self):
        for word, lack in (("short", "missing"), ("long", "more")):
            with self.subTest(word):
                self.setUp()
                self.named(f"Deposited-{word}")["input"]["marker"] = "0x23"
                self.assert_only(f"Deposited has no refused case with one byte {lack}")

    def test_a_length_case_of_another_kind_does_not_count(self):
        self.named("payExit-3-short")["input"]["entryKind"] = "2"
        self.assert_only(
            "payExit with entry kind 3 has no refused case with one byte missing"
        )

    def test_a_route_without_a_good_case(self):
        for route in ROUTES:
            with self.subTest(route):
                self.setUp()
                if route == "1":
                    # Its two length cases stay made from it, so only the route is missing.
                    self.put("PayoutRefused-1", route="2")
                else:
                    self.remove(f"PayoutRefused-{route}")
                self.assert_only(f"PayoutRefused has no good case of route {route}")

    def test_a_refused_case_of_a_route_does_not_count(self):
        self.remove("PayoutRefused-3")
        self.refuse("PayoutRefused-1", "length", route="3", missingBytes="1")
        self.assert_only("PayoutRefused has no good case of route 3")

    def test_kind_5_without_a_request_record(self):
        self.remove("payExit-5-request")
        self.assert_only(
            "payExit with entry kind 5 has no good case with a request record"
        )

    def test_kind_5_without_a_claim_record(self):
        self.put("payExit-5-claim", kind="1")
        self.assert_only("payExit with entry kind 5 has no good case with a claim record")

    def test_a_record_in_another_kind_does_not_count(self):
        self.remove("payExit-5-request")
        self.put("payExit-4", kind="1")
        self.assert_only(
            "payExit with entry kind 5 has no good case with a request record"
        )


class EqualValuesOfNames(Named):
    """A good case with all its fields different is asked of each name, and of each kind
    of payExit."""

    def test_two_equal_numbers(self):
        for layout, identifier in CoverageOfNames.LAYOUTS.items():
            # VotePassed is asked over a typed list, so it has a test of its own.
            if layout == "VotePassed":
                continue
            with self.subTest(layout):
                self.setUp()
                self.put(identifier, asset="7", amount="7")
                self.assert_only(
                    f"{layout} has no good case with all its number fields different"
                )

    def test_two_equal_hex_values(self):
        for layout, identifier in CoverageOfNames.LAYOUTS.items():
            # VotePassed is asked over a typed list, so it has a test of its own.
            if layout == "VotePassed":
                continue
            with self.subTest(layout):
                self.setUp()
                self.put(identifier, leaf="0x22")
                self.assert_only(
                    f"{layout} has no good case with all its hex fields different"
                )

    def test_a_number_equal_to_the_entry_kind(self):
        self.put("payExit-4", asset="4")
        self.assert_only(
            "payExit with entry kind 4 has no good case with all its number fields different"
        )

    def test_the_same_number_in_two_kinds_passes(self):
        self.put("payExit-2", asset="3")
        self.put("payExit-3", asset="2")
        self.assertEqual(self.found(), [])


class VotePassedCases(Named):
    """A good VotePassed has an action code of the list, and its values are asked over the
    fields that every action has and its own."""

    def lacks(self, kind: str) -> str:
        return f"VotePassed has no good case with all its {kind} fields different"

    def test_two_equal_numbers(self):
        self.put("VotePassed", lapsesAt="13")
        self.assert_only(self.lacks("number"))

    def test_two_equal_hex_values(self):
        self.put("VotePassed", watcherSeats="0x04")
        self.assert_only(self.lacks("hex"))

    def test_two_times_that_are_equal_in_every_good_case(self):
        self.put("VotePassed", endsAt="13")
        self.events["cases"].append(
            {
                "id": "z",
                "label": "VotePassed",
                "input": {**VOTE_PASSED_FIELDS, "takesEffectAt": "16", "endsAt": "16"},
            }
        )
        self.assert_only(self.lacks("number"))

    def test_an_own_value_of_an_action_may_equal_another_value(self):
        self.put("VotePassed", newCap="31337", rootHash="0x04")
        self.assertEqual(self.found(), [])

    def test_a_field_that_no_good_case_has(self):
        for name, value in VOTE_PASSED_FIELDS.items():
            # Without a code the case is refused before its values are asked.
            if name == "actionCode":
                continue
            with self.subTest(name):
                self.setUp()
                for case in self.events["cases"]:
                    if case["label"] == "VotePassed":
                        del case["input"][name]
                self.assert_only(self.lacks("hex" if value.startswith("0x") else "number"))

    def test_a_good_case_with_a_code_outside_the_list(self):
        for code in ("0x0000", "0x0018", "0x001d"):
            with self.subTest(code):
                self.setUp()
                self.put("VotePassed", actionCode=code)
                self.assert_only(
                    "case VotePassed: a good case of VotePassed has an action code of the "
                    f"list, not {code!r}"
                )

    def test_a_good_case_without_a_code(self):
        del self.named("VotePassed")["input"]["actionCode"]
        self.assertIn(
            "case VotePassed: a good case of VotePassed has an action code of the list, "
            "not None",
            self.found(),
        )

    def test_a_refused_case_with_a_code_outside_the_list(self):
        self.refuse("VotePassed", "unknown-code", changedByte={"offset": "315", "value": "0x18"})
        self.assertEqual(self.found(), [])


class EntryKinds(Named):
    """payExit is one layout for each kind of exit entry, 2 to 6."""

    def test_the_kinds_of_the_check_are_those_of_the_adr(self):
        self.assertEqual(list(check.ENTRY_KINDS), ENTRY_KINDS)

    def test_a_good_case_with_a_kind_outside_the_list(self):
        for kind in ("0", "1", "7"):
            with self.subTest(kind):
                self.setUp()
                self.events["cases"].append(
                    {
                        "id": "z",
                        "label": "payExit",
                        "input": {"entryKind": kind, "marker": "0x22"},
                    }
                )
                self.assert_only(
                    f"case z: a good case of payExit has an entry kind of the list, not {kind!r}"
                )

    def test_a_good_case_without_a_kind(self):
        self.events["cases"].append(
            {"id": "z", "label": "payExit", "input": {"marker": "0x22"}}
        )
        self.assert_only(
            "case z: a good case of payExit has an entry kind of the list, not None"
        )


class FaultFields(Named):
    """The four fields that name the fault of a refused case of a name."""

    # Each with a value, its reason and the good case it is put into.
    FAULTS = {
        "extraBytes": ("0xff", "length", "Deposited"),
        "missingBytes": ("1", "length", "Deposited"),
        "recordLength": ("202", "length", "Deposited"),
        "changedByte": ({"offset": "31", "value": "0x01"}, "padding", "RootRejected"),
    }
    ONLY_IN_A_NAME = ("missingBytes", "recordLength", "changedByte")
    ONE = (
        "case z: a refused case of a name has exactly one of "
        "extraBytes, missingBytes, recordLength, changedByte"
    )

    def test_each_in_a_proper_case(self):
        for field, (value, reason, origin) in self.FAULTS.items():
            with self.subTest(field):
                self.setUp()
                self.refuse(origin, reason, **{field: value})
                self.assertEqual(self.found(), [])

    def test_in_a_case_of_a_label_number(self):
        for field in self.ONLY_IN_A_NAME:
            for identifier in ("a", "b"):
                with self.subTest(field, case=identifier):
                    self.setUp()
                    self.case(identifier)["input"][field] = self.FAULTS[field][0]
                    self.assert_only(
                        f"case {identifier}: field {field} is only for a case of a name"
                    )

    def test_the_reason_padding_in_a_case_of_a_label_number(self):
        self.case("b")["refused"] = "padding"
        self.assert_only("case b: the reason padding is only for a case of a name")

    def test_extra_bytes_in_a_case_of_a_label_number_are_as_they_were(self):
        # No byte, and a reason other than length: both are refused in a case of a name.
        self.inputs["cases"].append(
            {
                "id": "f",
                "label": "0x0101",
                "input": {**self.case("a")["input"], "extraBytes": "0x"},
                "refused": "order",
                "madeFrom": "a",
            }
        )
        self.assertEqual(self.found(), [])

    def test_in_a_good_case_of_a_name(self):
        for field, (value, _, origin) in self.FAULTS.items():
            with self.subTest(field):
                self.setUp()
                self.named(origin)["input"][field] = value
                self.assert_only(
                    f"case {origin}: field {field} is only for a refused case"
                )

    def test_record_length_in_another_name(self):
        for name in NAMES:
            if name in ("Deposited", "PayoutRefused", "Paid", "payExit"):
                continue
            with self.subTest(name):
                self.setUp()
                origin = "VoteEnded-1" if name == "VoteEnded" else name
                self.refuse(origin, "length", recordLength="202")
                self.assert_only("case z: field recordLength is only for Deposited")

    def test_two_in_one_case(self):
        self.refuse("Deposited", "length", missingBytes="1", extraBytes="0xff")
        self.assert_only(self.ONE)

    def test_a_refused_case_without_one(self):
        # A marker that is one byte shorter is the fault of a label number.
        self.refuse("Deposited", "length", marker="0x")
        self.assert_only(self.ONE)

    def test_with_the_reason_of_the_other_faults(self):
        for field, (value, reason, origin) in self.FAULTS.items():
            other = "padding" if reason == "length" else "length"
            with self.subTest(field):
                self.setUp()
                self.refuse(origin, other, **{field: value})
                self.assert_only(
                    f"case z: field {field} goes with the reason {reason}, not {other!r}"
                )

    def test_with_a_reason_of_no_fault_field(self):
        self.refuse("Deposited", "order", missingBytes="1")
        self.assert_only(
            "case z: field missingBytes goes with the reason length, not 'order'"
        )

    def test_no_byte_missing(self):
        self.refuse("Deposited", "length", missingBytes="0")
        self.assert_only("case z: field missingBytes is not at least 1")

    def test_a_number_in_another_form(self):
        for field in ("missingBytes", "recordLength"):
            for value in (1, "01", "0x01"):
                with self.subTest(field, value=value):
                    self.setUp()
                    self.refuse("Deposited", "length", **{field: value})
                    self.assert_only(f"case z: field {field} is not decimal text")

    def test_extra_bytes_without_a_byte(self):
        self.refuse("Deposited", "length", extraBytes="0x")
        self.assert_only("case z: field extraBytes holds no byte")

    def test_below_the_top_of_the_input(self):
        for field in self.ONLY_IN_A_NAME:
            with self.subTest(field):
                self.setUp()
                self.refuse("Deposited", "length", leaves=[{field: self.FAULTS[field][0]}])
                self.assert_only(
                    f"case z: field {field} does not stand at the top of the input"
                )


class ChangedByte(Named):
    """`changedByte` holds the offset of one byte and its new value."""

    HOLDS = "case z: field changedByte must hold offset and value and nothing else"
    VALUE = "case z: field value of changedByte is not one byte as lower-case hex"

    def change(self, held):
        self.refuse("RootRejected", "padding", changedByte=held)

    def test_with_a_further_key(self):
        self.change({"offset": "31", "value": "0x01", "sibling": "1"})
        self.assert_only(self.HOLDS)

    def test_without_its_offset(self):
        self.change({"value": "0x01"})
        self.assert_only(self.HOLDS)

    def test_without_its_value(self):
        self.change({"offset": "31"})
        self.assert_only(self.HOLDS)

    def test_with_a_list_in_place_of_the_object(self):
        self.change([{"offset": "31", "value": "0x01"}])
        self.assert_only(self.HOLDS)

    def test_with_text_in_place_of_the_object(self):
        self.change("0x01")
        self.assert_only(self.HOLDS)

    def test_an_offset_in_another_form(self):
        for offset in (31, "031", "0x1f", None):
            with self.subTest(offset):
                self.setUp()
                self.change({"offset": offset, "value": "0x01"})
                self.assert_only("case z: field offset is not decimal text")

    def test_a_value_that_is_not_one_byte(self):
        for value in ("0x", "0x0101", "0x1", "01", "0xAB", 1):
            with self.subTest(value):
                self.setUp()
                self.change({"offset": "31", "value": value})
                self.assert_only(self.VALUE)

    def test_the_value_of_a_padding_byte(self):
        self.change({"offset": "31", "value": "0x00"})
        self.assert_only(
            "case z: field value of changedByte is 0x00, which a padding byte has already"
        )

    def test_an_offset_outside_it(self):
        for fields in ({"offset": "31"}, {"leaves": [{"offset": "31"}]}):
            with self.subTest(fields):
                self.setUp()
                self.named("RootRejected")["input"].update(fields)
                self.assert_only("case RootRejected: unknown field offset")


# SIE-572, "Check": the reasons that `changedByte` goes with, for each event and the question.
BYTE_REASONS = {
    "Deposited": ("padding", "unknown-code", "version"),
    "RootRejected": ("padding",),
    "RootVoided": ("padding",),
    "RootDelayed": ("padding",),
    "PayoutRefused": ("padding", "unknown-code"),
    "ExitEntry": ("padding", "unknown-code"),
    "isSanctioned": ("padding", "unknown-code"),
}


class ChangedByteReasons(Named):
    """Which names and reasons `changedByte` goes with, and when its value may be zero."""

    CALL = "case z: field changedByte is not for a case of a call"

    def change(self, origin: str, reason: str, value: str = "0x01"):
        self.refuse(origin, reason, changedByte={"offset": "31", "value": value})

    def origin(self, name: str) -> str:
        return "PayoutRefused-1" if name == "PayoutRefused" else name

    def test_each_allowed_pair(self):
        for name, reasons in BYTE_REASONS.items():
            for reason in reasons:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(self.origin(name), reason)
                    self.assertEqual(self.found(), [])

    def test_every_other_pair(self):
        for name, reasons in BYTE_REASONS.items():
            for reason in ("padding", "unknown-code", "version", "length"):
                if reason in reasons:
                    continue
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(self.origin(name), reason)
                    self.assert_only(
                        "case z: field changedByte goes with the reason "
                        f"{' or '.join(reasons)}, not {reason!r}"
                    )

    def test_in_a_case_of_refund_deposit(self):
        self.change("refundDeposit", "padding")
        self.assert_only(self.CALL)

    def test_in_a_case_of_pay_exit(self):
        self.change("payExit-2", "padding")
        self.assert_only(self.CALL)

    def test_in_a_case_of_collect_deposit_fee(self):
        self.change("collectDepositFee", "padding")
        self.assert_only(self.CALL)

    def test_the_value_0x00_with_the_reason_padding(self):
        for name in BYTE_REASONS:
            with self.subTest(name):
                self.setUp()
                self.change(self.origin(name), "padding", "0x00")
                self.assert_only(
                    "case z: field value of changedByte is 0x00, "
                    "which a padding byte has already"
                )

    def test_the_value_0x00_with_the_other_reasons(self):
        for name, reasons in BYTE_REASONS.items():
            for reason in set(reasons) - {"padding"}:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(self.origin(name), reason, "0x00")
                    self.assertEqual(self.found(), [])


# SIE-610, "Check": the reasons that `changedByte` goes with, for the four events of ADR-118.
ROOT_VOTE_BYTE_REASONS = {
    "RootLanded": ("padding", "length", "root-hash"),
    "RootConfirmed": ("padding",),
    "VotePassed": ("padding", "length", "seats", "unknown-code", "version"),
    "BackupSwitched": ("padding",),
}
ALL_BYTE_REASONS = (
    "padding",
    "length",
    "seats",
    "unknown-code",
    "version",
    "root-hash",
    "line-count",
    "set-hash",
    "state-hash",
)
# SIE-637, "Check": the reasons that `changedByte` goes with, for the seven events of ADR-119.
PAYMENT_BYTE_REASONS = {
    "QuickLanded": ("padding", "length", "line-count"),
    "Paid": ("padding", "unknown-code"),
    "ForcedRevealed": ("padding", "length", "unknown-code"),
    "ExitRevealed": ("padding", "length", "unknown-code"),
    "RequestReopened": ("padding",),
    "ValidatorChangeScheduled": ("padding", "length", "set-hash"),
    "ClosingStarted": ("padding",),
}
# SIE-684, "Check": the reasons that `changedByte` goes with, for the eleven events of ADR-122.
LAST_BYTE_REASONS = {
    "DataPosted": ("padding", "length"),
    "RootFinished": ("padding",),
    "QuickRejected": ("padding",),
    "PaymentFailed": ("padding",),
    "Sealed": ("padding",),
    "KeyTakenOver": ("padding",),
    "VoteEnded": ("padding", "unknown-code"),
    "ExitOpened": ("padding",),
    "PayAddressSet": ("padding",),
    "ListCreated": ("padding", "length", "state-hash"),
    "ListUpdated": ("padding", "length", "state-hash"),
}


class RootAndVoteChangedByteReasons(Named):
    def change(self, origin: str, reason: str, value: str = "0x01"):
        self.refuse(origin, reason, changedByte={"offset": "31", "value": value})

    def test_each_allowed_pair(self):
        for name, reasons in ROOT_VOTE_BYTE_REASONS.items():
            for reason in reasons:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(name, reason)
                    self.assertEqual(self.found(), [])

    def test_every_other_pair(self):
        table = {
            **BYTE_REASONS,
            **ROOT_VOTE_BYTE_REASONS,
            **PAYMENT_BYTE_REASONS,
            **LAST_BYTE_REASONS,
        }
        only_for = {
            "root-hash": "RootLanded",
            "set-hash": "ValidatorChangeScheduled",
            "state-hash": "ListCreated or ListUpdated",
        }
        origins = {"PayoutRefused": "PayoutRefused-1", "Paid": "Paid-1", "VoteEnded": "VoteEnded-1"}
        for name, reasons in table.items():
            for reason in ALL_BYTE_REASONS:
                if reason in reasons:
                    continue
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(origins.get(name, name), reason)
                    message = (
                        f"case z: the reason {reason} is only for a case of {only_for[reason]}"
                        if reason in only_for
                        else "case z: field changedByte goes with the reason "
                        f"{' or '.join(reasons)}, not {reason!r}"
                    )
                    self.assert_only(message)

    def test_the_value_0x00_with_the_reason_padding(self):
        for name in ROOT_VOTE_BYTE_REASONS:
            with self.subTest(name):
                self.setUp()
                self.change(name, "padding", "0x00")
                self.assert_only(
                    "case z: field value of changedByte is 0x00, "
                    "which a padding byte has already"
                )

    def test_the_value_0x00_with_the_other_reasons(self):
        for name, reasons in ROOT_VOTE_BYTE_REASONS.items():
            for reason in set(reasons) - {"padding"}:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(name, reason, "0x00")
                    self.assertEqual(self.found(), [])

    def test_root_hash_in_a_case_of_a_label_number(self):
        self.case("b")["refused"] = "root-hash"
        self.assert_only("case b: the reason root-hash is only for a case of RootLanded")

    def test_root_hash_with_another_fault(self):
        self.refuse("RootLanded", "root-hash", missingBytes="1")
        self.assert_only(
            "case z: field missingBytes goes with the reason length, not 'root-hash'"
        )


class PaymentEventChangedByteReasons(Named):
    def change(self, name: str, reason: str, value: str = "0x01"):
        origin = "Paid-1" if name == "Paid" else name
        self.refuse(origin, reason, changedByte={"offset": "31", "value": value})

    def test_each_allowed_pair(self):
        for name, reasons in PAYMENT_BYTE_REASONS.items():
            for reason in reasons:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(name, reason)
                    self.assertEqual(self.found(), [])

    def test_the_value_0x00_with_the_reason_padding(self):
        for name in PAYMENT_BYTE_REASONS:
            with self.subTest(name):
                self.setUp()
                self.change(name, "padding", "0x00")
                self.assert_only(
                    "case z: field value of changedByte is 0x00, "
                    "which a padding byte has already"
                )

    def test_the_value_0x00_with_the_other_reasons(self):
        for name, reasons in PAYMENT_BYTE_REASONS.items():
            for reason in set(reasons) - {"padding"}:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(name, reason, "0x00")
                    self.assertEqual(self.found(), [])

    def test_set_hash_in_a_case_of_a_label_number(self):
        self.case("b")["refused"] = "set-hash"
        self.assert_only(
            "case b: the reason set-hash is only for a case of ValidatorChangeScheduled"
        )

    def test_set_hash_with_another_fault(self):
        self.refuse("ValidatorChangeScheduled", "set-hash", missingBytes="1")
        self.assert_only(
            "case z: field missingBytes goes with the reason length, not 'set-hash'"
        )


class PaidRoutes(Named):
    def test_a_route_without_a_good_case(self):
        for route in ROUTES:
            with self.subTest(route):
                self.setUp()
                if route == "1":
                    # Its two length cases stay made from it, so only the route is missing.
                    self.put("Paid-1", route="2")
                else:
                    self.remove(f"Paid-{route}")
                self.assert_only(f"Paid has no good case of route {route}")

    def test_a_refused_case_of_a_route_does_not_count(self):
        self.remove("Paid-3")
        self.refuse("Paid-1", "length", route="3", missingBytes="1")
        self.assert_only("Paid has no good case of route 3")


# A made-up line of a batch. The check counts the lines and reads nothing else in them.
MADE_UP_LINE = {"share": "2"}


class LinesOfAGoodQuickLanded(Named):
    MESSAGE = "case QuickLanded: a good case of QuickLanded has 1 to 32 lines"

    def test_1_and_32_pass(self):
        for number in (1, 32):
            with self.subTest(number):
                self.setUp()
                self.put("QuickLanded", lines=[MADE_UP_LINE] * number)
                self.assertEqual(self.found(), [])

    def test_0_and_33_fail(self):
        for number in (0, 33):
            with self.subTest(number):
                self.setUp()
                self.put("QuickLanded", lines=[MADE_UP_LINE] * number)
                self.assert_only(self.MESSAGE)

    def test_an_object_in_place_of_the_list(self):
        self.put("QuickLanded", lines=MADE_UP_LINE)
        self.assert_only(self.MESSAGE)

    def test_without_lines(self):
        for case in self.events["cases"]:
            if case["label"] == "QuickLanded":
                del case["input"]["lines"]
        self.assert_only(self.MESSAGE)


class WrongNumberOfLines(Named):
    """The one refused case of a name without a fault field: `lines` itself is the change."""

    def without_fault(self, lines, reason: str = "line-count", origin: str = "QuickLanded"):
        self.refuse(origin, reason, lines=lines)

    def test_0_and_33_lines_pass(self):
        for number in (0, 33):
            with self.subTest(number):
                self.setUp()
                self.without_fault([MADE_UP_LINE] * number)
                self.assertEqual(self.found(), [])

    def test_1_and_32_lines_fail(self):
        for number in (1, 32):
            with self.subTest(number):
                self.setUp()
                self.without_fault([MADE_UP_LINE] * number)
                self.assert_only(FaultFields.ONE)

    def test_33_lines_with_a_fault_field(self):
        self.refuse(
            "QuickLanded",
            "line-count",
            lines=[MADE_UP_LINE] * 33,
            changedByte={"offset": "319", "value": "0x02"},
        )
        self.assert_only("case z: the input is not that of 'QuickLanded' with one change")

    def test_33_lines_do_not_free_a_fault_field_from_its_reason(self):
        self.refuse("QuickLanded", "line-count", lines=[MADE_UP_LINE] * 33, missingBytes="1")
        self.assert_only(
            "case z: field missingBytes goes with the reason length, not 'line-count'"
        )

    def test_an_object_in_place_of_the_list(self):
        self.without_fault({})
        self.assert_only(FaultFields.ONE)

    def test_without_lines(self):
        self.events["cases"].append(
            {
                "id": "z",
                "label": "QuickLanded",
                "input": {"marker": "0x22"},
                "refused": "line-count",
                "madeFrom": "QuickLanded",
            }
        )
        self.assert_only(FaultFields.ONE)

    def test_every_other_name(self):
        origins = {
            "PayoutRefused": "PayoutRefused-1",
            "Paid": "Paid-1",
            "payExit": "payExit-2",
            "VoteEnded": "VoteEnded-1",
        }
        for name in NAMES:
            if name == "QuickLanded":
                continue
            with self.subTest(name):
                self.setUp()
                self.without_fault([], origin=origins.get(name, name))
                self.assert_only(FaultFields.ONE)

    def test_every_other_reason(self):
        for reason in ("length", "padding", "unknown-code", "order"):
            with self.subTest(reason):
                self.setUp()
                self.without_fault([], reason)
                self.assert_only(FaultFields.ONE)


# SIE-637, "Good cases". `QuickLanded` takes these fields of a published batch, unchanged
# except where the table says otherwise.
BATCH_FIELDS = (
    "restartNumber",
    "batchNumber",
    "taggingBlockNumber",
    "taggingBlockHash",
    "lines",
)


def pattern(start: int, length: int) -> str:
    """`length` bytes that count up from `start`, as hex."""
    return "0x" + bytes(range(start, start + length)).hex()


# The id, the published case, the landing time, the landing part, the Quick number and the
# map of the lines left out. Each has the same lander.
QUICK_LANDED_CASES = [
    ("quick-landed-1", "quick-batch-1", "1798003200", "0", "3", "0x00000000"),
    ("quick-landed-32", "quick-batch-32", "1798010400", "2500", "4", "0x80000001"),
    ("quick-landed-31", "quick-batch-32", "1798014000", "7500", "6", "0x00008000"),
]
# The id, route, amount sent, quick fee, tip, lander's part and amount still owed.
PAID_CASES = [
    ("paid-quick", "1", "995000000", "4000000", "1000000", "3000000", "0"),
    ("paid-slow-first", "2", "14994000000", "0", "6000000", "0", "10000000000"),
    ("paid-slow-second", "2", "9996000000", "0", "4000000", "0", "0"),
    ("paid-late-quick", "3", "999000000", "0", "1000000", "0", "0"),
    ("paid-forced", "4", "2500000000", "0", "0", "0", "7500000000"),
    ("paid-exit-claim", "5", "5000000", "0", "0", "0", "0"),
    ("paid-deposit-refund", "6", "25000000000000000000", "0", "0", "0", "0"),
]
# SIE-637, "Refused cases": the changed bytes of each case that others are made from, each
# as offset, value and reason. The first row of a name also has its two length cases.
RECORD_EVENT_BYTES = [
    *((offset, "0x01", "padding") for offset in (0, 32, 62, 289, 319)),
    (31, "0x21", "padding"),
    (63, "0xe0", "length"),
]
PAYMENT_CHANGED_BYTES = {
    ("QuickLanded", "quick-landed-1"): [
        *(
            (offset, "0x01", "padding")
            for offset in (
                (0, 23, 32, 55, 64, 87, 128, 160, 183, 192, 203, 224, 253, 256, 279)
                + (288, 315, 514, 543)
            )
        ),
        (159, "0x41", "padding"),
        (320, "0x01", "length"),
        (351, "0xa3", "length"),
        (316, "0x80", "line-count"),
        (319, "0x02", "line-count"),
    ],
    ("QuickLanded", "quick-landed-31"): [(316, "0x80", "line-count")],
    ("Paid", "paid-quick"): [
        *(
            (offset, "0x01", "padding")
            for offset in (64, 94, 96, 115, 128, 147, 160, 179, 192, 203, 224, 243, 256, 275)
        ),
        (95, "0x00", "unknown-code"),
        (95, "0x07", "unknown-code"),
    ],
    ("ForcedRevealed", "forced-revealed"): [
        *RECORD_EVENT_BYTES,
        (68, "0x02", "unknown-code"),
        (68, "0x00", "unknown-code"),
    ],
    ("ExitRevealed", "exit-revealed"): [
        *RECORD_EVENT_BYTES,
        (68, "0x01", "unknown-code"),
        (68, "0x00", "unknown-code"),
    ],
    ("RequestReopened", "request-reopened"): [
        (offset, "0x01", "padding") for offset in (0, 23, 32, 55)
    ],
    ("ValidatorChangeScheduled", "validator-change-scheduled"): [
        *((offset, "0x01", "set-hash") for offset in (0, 31, 1567)),
        *((offset, "0x01", "padding") for offset in (32, 64, 87, 96, 125)),
        (63, "0x61", "padding"),
        (126, "0x04", "length"),
        (127, "0xa1", "length"),
    ],
    ("ClosingStarted", "closing-started"): [
        (offset, "0x01", "padding") for offset in (0, 23)
    ],
}
# The case that the two length cases of each name are made from.
PAYMENT_LENGTH_ORIGINS = {
    "QuickLanded": "quick-landed-1",
    "Paid": "paid-quick",
    "ForcedRevealed": "forced-revealed",
    "ExitRevealed": "exit-revealed",
    "RequestReopened": "request-reopened",
    "ValidatorChangeScheduled": "validator-change-scheduled",
    "ClosingStarted": "closing-started",
}


class TheCommittedPaymentEventCases(unittest.TestCase):
    """The cases of the seven events of ADR-119, while they wait and once they stand in
    inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-payment-events.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in cases}
        self.cases = [case for case in cases if case["label"] in PAYMENT_LENGTH_ORIGINS]

    def published(self, identifier: str) -> dict:
        return copy.deepcopy(self.by_id[identifier]["input"])

    def good_cases(self) -> dict:
        """Each good case of the issue by its id, as its name and its input."""
        found = {}
        for identifier, batch, time, part, number, left_out in QUICK_LANDED_CASES:
            fields = self.published(batch)
            fields = {name: fields[name] for name in BATCH_FIELDS}
            if identifier == "quick-landed-31":
                fields["batchNumber"] = "43"
                fields["lines"] = fields["lines"][:31]
                fields["lines"][15].update(share="0", quickFee="0", payoutTip="0")
            fields.update(
                landingTime=time,
                lander=pattern(0xE0, 20),
                landingPart=part,
                quickNumber=number,
                leftOut=left_out,
            )
            found[identifier] = ("QuickLanded", fields)
        for identifier, route, sent, fee, tip, lander_part, owed in PAID_CASES:
            fields = {
                "lineId": pattern(0x00, 32),
                "marker": pattern(0x20, 32),
                "route": route,
                "amountSent": sent,
                "quickFee": fee,
                "tip": tip,
                "sender": pattern(0x40, 20),
                "landerPart": lander_part,
                "amountOwed": owed,
            }
            found[identifier] = ("Paid", fields)
        found["forced-revealed"] = ("ForcedRevealed", self.published("record-request"))
        found["exit-revealed"] = ("ExitRevealed", self.published("record-claim"))
        found["request-reopened"] = (
            "RequestReopened",
            {"requestNumber": "72623859790382856", "place": "258"},
        )
        for identifier, validator_set, time in (
            ("validator-change-scheduled", "validator-set-full", "1800160000"),
            ("validator-change-scheduled-empty-seat", "validator-set-empty-seat", "1800250000"),
        ):
            fields = {"seats": self.published(validator_set)["seats"], "startTime": time}
            found[identifier] = ("ValidatorChangeScheduled", fields)
        found["closing-started"] = ("ClosingStarted", {"startTime": "1798003600"})
        return found

    def refused(self, name: str, origin: str) -> list[tuple[dict, str]]:
        """The refused cases made from one good case, each as what it changes and its
        reason."""
        good = self.by_id[origin]["input"]
        found = []
        for case in self.cases:
            if case["label"] == name and case.get("madeFrom") == origin:
                self.assertLessEqual(good.keys(), case["input"].keys(), case["id"])
                changed = {
                    key: value
                    for key, value in case["input"].items()
                    if key not in good or good[key] != value
                }
                found.append((changed, case.get("refused")))
        return found

    def test_the_good_cases(self):
        wanted = self.good_cases()
        self.assertEqual(
            sorted(case["id"] for case in self.cases if "refused" not in case),
            sorted(wanted),
        )
        for identifier, (name, fields) in wanted.items():
            with self.subTest(identifier):
                case = self.by_id[identifier]
                self.assertEqual((case["label"], case["input"]), (name, fields))

    def test_each_changed_byte(self):
        for (name, origin), rows in PAYMENT_CHANGED_BYTES.items():
            found = self.refused(name, origin)
            for offset, value, reason in rows:
                with self.subTest(origin, offset=offset, value=value):
                    wanted = {"changedByte": {"offset": str(offset), "value": value}}
                    self.assertEqual(
                        [why for changed, why in found if changed == wanted], [reason]
                    )

    def test_one_byte_short_and_one_long(self):
        for name, origin in PAYMENT_LENGTH_ORIGINS.items():
            with self.subTest(name):
                found = self.refused(name, origin)
                self.assertEqual(
                    [why for changed, why in found if changed == {"missingBytes": "1"}],
                    ["length"],
                )
                [(extra, why)] = [entry for entry in found if "extraBytes" in entry[0]]
                self.assertEqual((list(extra), why), (["extraBytes"], "length"))
                self.assertRegex(extra["extraBytes"], "^0x[0-9a-f]{2}$")

    def test_the_wrong_numbers_of_lines(self):
        longer = self.published("lines-33")["lines"]
        self.assertEqual(len(longer), 33)
        for origin, lines in (("quick-landed-1", []), ("quick-landed-32", longer)):
            with self.subTest(origin):
                found = self.refused("QuickLanded", origin)
                self.assertEqual(
                    [why for changed, why in found if changed == {"lines": lines}],
                    ["line-count"],
                )

    def test_no_other_refused_case_of_the_seven_names(self):
        # Each name has its two length cases, and there are two wrong numbers of lines.
        rows = sum(len(rows) for rows in PAYMENT_CHANGED_BYTES.values())
        self.assertEqual(rows, 76)
        self.assertEqual(
            sum("refused" in case for case in self.cases),
            2 * len(PAYMENT_LENGTH_ORIGINS) + rows + 2,
        )


ZERO_ADDRESS = "0x" + "00" * 20
ZERO_HASH = "0x" + "00" * 32

# ADR-101 section 10, the layouts of the four events that have a case with a changed
# padding byte: where the word of each padded value starts, and how many zero bytes stand
# in front of the value. The request number in `ExitEntry` is left out (SIE-533).
PADDED = {
    "RootRejected": [(32, 24)],
    "RootVoided": [(32, 24)],
    "RootDelayed": [(32, 31), (64, 31)],
    "ExitEntry": [
        (32, 31),
        (96, 20),
        (128, 24),
        (160, 24),
        (192, 12),
        (224, 12),
        (256, 24),
        (416, 31),
    ],
}
FAULT_FIELDS = ("extraBytes", "missingBytes", "recordLength", "changedByte")


EVENTS_AND_CALLS_NAMES = [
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
]


class TheCommittedEventsAndCalls(unittest.TestCase):
    """The cases of the ten names, while they wait and once they stand in inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-events-calls.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in cases}
        self.cases = [case for case in cases if case["label"] in EVENTS_AND_CALLS_NAMES]

    def good(self, name: str) -> list[dict]:
        return [
            case["input"]
            for case in self.cases
            if case["label"] == name and "refused" not in case
        ]

    def faults(self, name: str, field: str, kind: str | None = None) -> list:
        """The values of one fault field in the refused cases of a name. With `kind`,
        only those of that kind of payExit."""
        return [
            case["input"][field]
            for case in self.cases
            if case["label"] == name
            and "refused" in case
            and field in case["input"]
            and kind in (None, case["input"].get("entryKind"))
        ]

    def test_every_name_has_a_good_case(self):
        for name in EVENTS_AND_CALLS_NAMES:
            with self.subTest(name):
                self.assertTrue(self.good(name))

    def test_deposited_has_the_values_of_deposit_with_pack_and_a_caller(self):
        [fields] = self.good("Deposited")
        record = self.by_id["deposit-with-pack"]["input"]
        self.assertEqual(fields, {**record, "caller": fields["caller"]})
        self.assertNotIn("caller", record)

    def test_root_rejected_and_root_voided_have_the_same_values(self):
        [rejected] = self.good("RootRejected")
        [voided] = self.good("RootVoided")
        self.assertEqual(rejected, voided)

    def test_the_two_seat_maps_of_root_delayed_differ(self):
        [fields] = self.good("RootDelayed")
        for name in ("ownerSeats", "watcherSeats"):
            self.assertRegex(fields[name], "^0x[0-9a-f]{2}$")
        self.assertNotEqual(fields["ownerSeats"], fields["watcherSeats"])

    def test_every_route_has_a_good_case(self):
        good = self.good("PayoutRefused")
        self.assertEqual(sorted(fields["route"] for fields in good), ROUTES)
        for fields in good:
            with self.subTest(fields["route"]):
                # "Line ID, or zero for routes 5 and 6"
                self.assertEqual(
                    fields["lineId"] == ZERO_HASH, fields["route"] in ("5", "6")
                )

    def test_the_seven_samples_of_exit_entry(self):
        """ADR-101, "Exit filings: the event ExitEntry"."""
        older = ("oldMarker1", "oldSpend1", "oldMarker2", "oldSpend2")

        def no_older_age(fields: dict) -> bool:
            return fields["withdrawalAge"] == "0" and all(
                fields[name] == ZERO_HASH for name in older
            )

        samples = {
            "claim without an older age": lambda f: f["entryKind"] == "5" and no_older_age(f),
            "Slow debt with an older age": lambda f: f["entryKind"] == "2"
            and f["withdrawalAge"] != "0"
            and f["owner"] == f["receiver"] == ZERO_ADDRESS
            and f["oldMarker1"] == f["marker"]
            and f["oldSpend1"] == f["payHash"],
            "forced debt with an older age": lambda f: f["entryKind"] == "4"
            and f["withdrawalAge"] != "0"
            and f["oldSpend1"].startswith("0x" + "00" * 24)
            and f["oldSpend1"] != ZERO_HASH,
            "change from two notes with an older age": lambda f: f["entryKind"] == "5"
            and f["withdrawalAge"] != "0"
            and ZERO_HASH not in [f[name] for name in older]
            and f["oldMarker1"] < f["oldMarker2"],
            "refund": lambda f: f["entryKind"] == "6" and f["age"] == "0" and no_older_age(f),
            "cancelled claim": lambda f: all(
                value in ("0", ZERO_ADDRESS, ZERO_HASH)
                for name, value in f.items()
                if name != "marker"
            ),
        }
        good = self.good("ExitEntry")
        self.assertEqual(len(good), 7)
        found = {
            sample: [fields for fields in good if fits(fields)]
            for sample, fits in samples.items()
        }
        for sample, fitting in found.items():
            with self.subTest(sample):
                # The claim has two: one in the ETH vault and one in the USDT vault.
                wanted = 2 if sample == "claim without an older age" else 1
                self.assertEqual(len(fitting), wanted)
        vaults = [fields["vault"] for fields in found["claim without an older age"]]
        self.assertEqual(len(set(vaults)), 2)
        self.assertNotIn("0", vaults)

    def test_every_kind_of_pay_exit_has_a_good_case(self):
        good = self.good("payExit")
        self.assertEqual(sorted({fields["entryKind"] for fields in good}), ENTRY_KINDS)
        records = [fields["kind"] for fields in good if fields["entryKind"] == "5"]
        # Kind 1 is a request record and kind 2 a claim record (ADR-101 section 7).
        self.assertEqual(sorted(records), ["1", "2"])

    def test_a_byte_missing_and_a_byte_more(self):
        layouts = [(name, None) for name in EVENTS_AND_CALLS_NAMES if name != "payExit"]
        layouts += [("payExit", kind) for kind in ENTRY_KINDS]
        for name, kind in layouts:
            with self.subTest(name, kind=kind):
                self.assertEqual(self.faults(name, "missingBytes", kind), ["1"])
                [extra] = self.faults(name, "extraBytes", kind)
                self.assertRegex(extra, "^0x[0-9a-f]{2}$")

    def test_the_record_lengths_of_deposited(self):
        self.assertEqual(sorted(self.faults("Deposited", "recordLength")), ["202", "204"])

    def check_changed_padding_bytes(self, name: str, cases: list[dict]) -> None:
        """A case that is a row of STRICT_EVENT_CASES is left out: the test of those
        rows covers it."""
        changed = [
            case["input"]["changedByte"]
            for case in cases
            if case["label"] == name
            and "refused" in case
            and "changedByte" in case["input"]
            and (
                name,
                case.get("madeFrom"),
                case["input"]["changedByte"]["offset"],
                case["input"]["changedByte"]["value"],
                case["refused"],
            )
            not in STRICT_EVENT_CASES
        ]
        self.assertTrue(all(held["value"] == "0x01" for held in changed))
        offsets = sorted(int(held["offset"]) for held in changed)
        if name not in PADDED:
            self.assertEqual(offsets, [])
            return
        in_front = [start + zeros - 1 for start, zeros in PADDED[name]]
        # One more: the first byte of a padded word.
        self.assertEqual(len(offsets), len(in_front) + 1)
        [first] = set(offsets) - set(in_front)
        self.assertIn(first, [start for start, _ in PADDED[name]])
        self.assertEqual(sorted(in_front + [first]), offsets)

    def test_the_changed_padding_bytes(self):
        for name in EVENTS_AND_CALLS_NAMES:
            with self.subTest(name):
                self.check_changed_padding_bytes(name, self.cases)

    def test_a_changed_byte_that_is_no_row_of_the_strict_event_cases(self):
        def made(label, origin, offset, value, reason) -> dict:
            changed = {"offset": offset, "value": value}
            return {
                "label": label,
                "madeFrom": origin,
                "input": {"changedByte": changed},
                "refused": reason,
            }

        row = ("Deposited", "deposited", "0", "0x01", "padding")
        self.assertIn(row, STRICT_EVENT_CASES)
        self.check_changed_padding_bytes("Deposited", [made(*row)])
        others = {
            "label": ("PayoutRefused", "deposited", "0", "0x01", "padding"),
            "madeFrom": ("Deposited", "deposit", "0", "0x01", "padding"),
            "offset": ("Deposited", "deposited", "1", "0x01", "padding"),
            "value": ("Deposited", "deposited", "0", "0x02", "padding"),
            "reason": ("Deposited", "deposited", "0", "0x01", "version"),
        }
        for field, other in others.items():
            with self.subTest(field), self.assertRaises(AssertionError):
                self.check_changed_padding_bytes(other[0], [made(*other)])

    def test_an_older_padding_case_of_exit_entry_that_is_missing(self):
        # The case of byte 62, in front of the kind's word.
        left = [
            case
            for case in self.cases
            if not (
                case["label"] == "ExitEntry"
                and case["input"].get("changedByte", {}).get("offset") == "62"
            )
        ]
        self.assertEqual(len(left), len(self.cases) - 1)
        with self.assertRaises(AssertionError):
            self.check_changed_padding_bytes("ExitEntry", left)

    def test_a_refused_case_has_one_fault_and_a_good_case_none(self):
        for case in self.cases:
            with self.subTest(case["id"]):
                faults = [name for name in FAULT_FIELDS if name in case["input"]]
                self.assertEqual(len(faults), 1 if "refused" in case else 0)


# SIE-572, table "Cases": the name, `madeFrom`, the offset, the value and the reason.
FORCED = "exit-entry-forced-debt-older-age"
CHANGE = "exit-entry-change-two-notes-older-age"
STRICT_EVENT_CASES = [
    ("Deposited", "deposited", "0", "0x01", "padding"),
    ("Deposited", "deposited", "31", "0x60", "padding"),
    ("Deposited", "deposited", "32", "0x01", "padding"),
    ("Deposited", "deposited", "43", "0x01", "padding"),
    ("Deposited", "deposited", "64", "0x01", "padding"),
    ("Deposited", "deposited", "94", "0x01", "padding"),
    ("Deposited", "deposited", "299", "0x01", "padding"),
    ("Deposited", "deposited", "319", "0x01", "padding"),
    ("Deposited", "deposited", "96", "0x07", "unknown-code"),
    ("Deposited", "deposited", "97", "0x02", "unknown-code"),
    ("Deposited", "deposited", "246", "0x00", "version"),
    ("Deposited", "deposited", "246", "0x02", "version"),
    ("PayoutRefused", "payout-refused-quick", "0", "0x01", "padding"),
    ("PayoutRefused", "payout-refused-quick", "30", "0x01", "padding"),
    ("PayoutRefused", "payout-refused-quick", "96", "0x01", "padding"),
    ("PayoutRefused", "payout-refused-quick", "107", "0x01", "padding"),
    ("PayoutRefused", "payout-refused-quick", "31", "0x00", "unknown-code"),
    ("PayoutRefused", "payout-refused-quick", "31", "0x07", "unknown-code"),
    ("ExitEntry", CHANGE, "63", "0x01", "unknown-code"),
    ("ExitEntry", CHANGE, "63", "0x07", "unknown-code"),
    ("ExitEntry", FORCED, "320", "0x01", "padding"),
    ("ExitEntry", FORCED, "343", "0x01", "padding"),
    ("isSanctioned", "is-sanctioned", "0", "0x01", "unknown-code"),
    ("isSanctioned", "is-sanctioned", "3", "0x01", "unknown-code"),
    ("isSanctioned", "is-sanctioned", "4", "0x01", "padding"),
    ("isSanctioned", "is-sanctioned", "15", "0x01", "padding"),
]


class TheCommittedStrictEventCases(unittest.TestCase):
    """The refused event data of ADR-117, while the cases wait and once they stand in
    inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-strict-events.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.cases = cases
        self.by_id = {case["id"]: case for case in cases}

    def test_every_row_of_the_issue_has_its_case(self):
        for name, origin, offset, value, reason in STRICT_EVENT_CASES:
            with self.subTest(name, offset=offset, value=value):
                good = self.by_id[origin]["input"]
                wanted = {**good, "changedByte": {"offset": offset, "value": value}}
                found = [
                    case.get("refused")
                    for case in self.cases
                    if case["label"] == name
                    and case.get("madeFrom") == origin
                    and case["input"] == wanted
                ]
                self.assertEqual(found, [reason])


# SIE-610, "Good cases". The fields that are not named here are those of the published
# case in the second place, unchanged.
ROOT_DELAYED_HASH = "0xa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"


def vote(owners, watchers, validators, takes_effect, lapses, ends) -> dict:
    return {
        "ownerSeats": owners,
        "watcherSeats": watchers,
        "validatorSeats": validators,
        "takesEffectAt": takes_effect,
        "lapsesAt": lapses,
        "endsAt": ends,
    }


ROOT_VOTE_GOOD_CASES = [
    ("root-landed-normal", "RootLanded", "root-normal", {"time": "1798003600"}),
    ("root-landed-repeat", "RootLanded", "root-repeat", {"time": "1798300000"}),
    (
        "root-confirmed-one-seat",
        "RootConfirmed",
        None,
        {"rootHash": ROOT_DELAYED_HASH, "watcherSeats": "0x04"},
    ),
    (
        "root-confirmed-five-seats",
        "RootConfirmed",
        None,
        {"rootHash": ROOT_DELAYED_HASH, "watcherSeats": "0x1f"},
    ),
    ("backup-switched", "BackupSwitched", None, {"restartNumber": "72623859790382856"}),
    (
        "vote-passed-hold",
        "VotePassed",
        "action-0002",
        vote("0x04", "0x11", "0x00000000", "1798100000", "0", "1798143200"),
    ),
    (
        "vote-passed-longer-hold",
        "VotePassed",
        "action-0003",
        vote("0x4d", "0x00", "0x00000000", "1798110000", "0", "1798359200"),
    ),
    (
        "vote-passed-at-once",
        "VotePassed",
        "action-0008",
        vote("0x4d", "0x00", "0x00000000", "1798120000", "0", "0"),
    ),
    (
        "vote-passed-notice",
        "VotePassed",
        "action-0015",
        vote("0x4d", "0x00", "0x00000000", "1800692000", "1800951200", "0"),
    ),
    (
        "vote-passed-validators",
        "VotePassed",
        "action-001b",
        vote("0x4d", "0x00", "0x000e07ff", "1798964000", "1799223200", "0"),
    ),
    (
        "vote-passed-watchers",
        "VotePassed",
        "action-000c",
        vote("0x4d", "0x00", "0x00000000", "1799309600", "1799568800", "0"),
    ),
]

# SIE-610, "Refused cases": the case that each event's refused cases are made from, and the
# changed bytes of it, each as offset, value and reason.
ROOT_VOTE_CHANGED_BYTES = {
    ("RootLanded", "root-landed-normal"): [
        *((offset, "0x01", "root-hash") for offset in (0, 31, 691)),
        *((offset, "0x01", "padding") for offset in (32, 64, 87, 96, 125, 692, 703)),
        (63, "0x61", "padding"),
        (126, "0x03", "length"),
        (127, "0x35", "length"),
    ],
    ("RootConfirmed", "root-confirmed-one-seat"): [
        (offset, "0x01", "padding") for offset in (32, 62)
    ],
    ("BackupSwitched", "backup-switched"): [
        (offset, "0x01", "padding") for offset in (0, 23)
    ],
    ("VotePassed", "vote-passed-longer-hold"): [
        *(
            (offset, "0x01", "padding")
            for offset in (
                (0, 32, 62, 64, 94, 96, 123, 128, 151, 160, 183, 192, 215, 224, 254, 340, 351)
            )
        ),
        (31, "0xc0", "padding"),
        (124, "0x80", "seats"),
        (125, "0x10", "seats"),
        (255, "0x4c", "length"),
        (255, "0x3b", "length"),
        (256, "0x06", "unknown-code"),
        (257, "0x07", "unknown-code"),
        (258, "0x02", "version"),
        (259, "0x01", "version"),
        (314, "0x01", "unknown-code"),
        (315, "0x18", "unknown-code"),
        (315, "0x02", "length"),
        (315, "0x08", "length"),
    ],
}


class TheCommittedRootAndVoteCases(unittest.TestCase):
    """The cases of the four events of ADR-118, while they wait and once they stand in
    inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-root-vote-events.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in cases}
        names = [name for name, _ in ROOT_VOTE_CHANGED_BYTES]
        self.cases = [case for case in cases if case["label"] in names]

    def refused(self, name: str, origin: str) -> list[tuple[dict, str]]:
        """The refused cases made from one good case, each as what it adds and its reason."""
        good = self.by_id[origin]["input"]
        found = []
        for case in self.cases:
            if case["label"] == name and case.get("madeFrom") == origin:
                added = {key: case["input"][key] for key in case["input"].keys() - good.keys()}
                self.assertEqual(case["input"], {**good, **added}, case["id"])
                found.append((added, case.get("refused")))
        return found

    def test_the_good_cases(self):
        for identifier, name, published, own in ROOT_VOTE_GOOD_CASES:
            with self.subTest(identifier):
                fields = self.by_id[published]["input"] if published else {}
                case = self.by_id[identifier]
                self.assertEqual(
                    (case["label"], case["input"]), (name, {**fields, **own})
                )
                self.assertNotIn("refused", case)

    def test_each_changed_byte(self):
        for (name, origin), rows in ROOT_VOTE_CHANGED_BYTES.items():
            found = self.refused(name, origin)
            for offset, value, reason in rows:
                with self.subTest(name, offset=offset, value=value):
                    wanted = {"changedByte": {"offset": str(offset), "value": value}}
                    self.assertEqual(
                        [why for added, why in found if added == wanted], [reason]
                    )

    def test_one_byte_short_and_one_long(self):
        for name, origin in ROOT_VOTE_CHANGED_BYTES:
            with self.subTest(name):
                found = self.refused(name, origin)
                self.assertEqual(
                    [why for added, why in found if added == {"missingBytes": "1"}],
                    ["length"],
                )
                [(extra, why)] = [entry for entry in found if "extraBytes" in entry[0]]
                self.assertEqual((list(extra), why), (["extraBytes"], "length"))
                self.assertRegex(extra["extraBytes"], "^0x[0-9a-f]{2}$")

    def test_no_other_case_of_the_four_names(self):
        good = [identifier for identifier, *_ in ROOT_VOTE_GOOD_CASES]
        self.assertEqual(
            sorted(case["id"] for case in self.cases if "refused" not in case),
            sorted(good),
        )
        # Two length cases for each event, and one for each changed byte.
        self.assertEqual(
            sum("refused" in case for case in self.cases),
            sum(2 + len(rows) for rows in ROOT_VOTE_CHANGED_BYTES.values()),
        )


# SIE-553, "Form": the three messages of a SIETCH reserve with the fields of each, here
# with made-up values of which no two are equal. A good case has the fields of the common
# head and its own. The hash of the message before stands in one of two fields.
RESERVE_LABELS = ["0x050f", "0x0510", "0x0511"]
RESERVE_HEAD = {
    "interfaceVersion": "0x0100",
    "networkHash": "0x1011",
    "generation": "32768",
    "reserve": "3",
    "sequenceNumber": "7",
    "previousMessageHash": "0x2021",
    "endTime": "900",
}
RESERVE_OWN = {
    "0x050f": {
        "amount": "5",
        "keyRoot": "0x3031",
        "spendSecretHash": "0x4041",
        "randomness": "0x5051",
        "keyIndex": "9",
    },
    "0x0510": {"newKeys": [{"key": "0x6061"}, {"key": "0x7071"}]},
    "0x0511": {"unitsPerCredit": "11"},
}
ONE_HASH = "a reserve message has exactly one of previousMessageHash and messageBefore"
ONLY_RESERVES = "label 0x050f, 0x0510 or 0x0511"


def reserve_message(number: str) -> dict:
    """The fields of a good message of this label."""
    return copy.deepcopy({**RESERVE_HEAD, **RESERVE_OWN[number]})


def message_before(number: str) -> dict:
    """The same message as `messageBefore` holds it."""
    return {"messageLabel": number, **reserve_message(number)}


def naming(fields: dict, held: dict) -> dict:
    """These fields with the message before itself in place of its hash."""
    named = {name: value for name, value in fields.items() if name != "previousMessageHash"}
    return {**named, "messageBefore": held}


def made_up_reserve_cases() -> list:
    """What the check asks of the three labels: of each a good case, and the same one byte
    short and one byte long, in a key of the list for 0x0510. The good case has the label
    number as its id."""
    cases = []
    for number in RESERVE_LABELS:
        good = reserve_message(number)
        cases.append({"id": number, "label": number, "input": good})
        lengths = (("short", "0x10", "0x70"), ("long", "0x101112", "0x707172"))
        for word, network_hash, key in lengths:
            fields = copy.deepcopy(good)
            if number == "0x0510":
                fields["newKeys"][1]["key"] = key
            else:
                fields["networkHash"] = network_hash
            cases.append(
                {
                    "id": f"{number}-{word}",
                    "label": number,
                    "input": fields,
                    "refused": "length",
                    "failure": "undecodable",
                    "madeFrom": number,
                }
            )
    return cases


class Reserves(Made):
    """The made-up cases of the three reserve messages, in the file where they wait."""

    def setUp(self):
        super().setUp()
        self.labels += [label("0x050f", "198"), label("0x0510", None), label("0x0511", "100")]
        self.reserves = {"interfaceVersion": "0x0100", "cases": made_up_reserve_cases()}

    def message(self, identifier: str) -> dict:
        return next(case for case in self.reserves["cases"] if case["id"] == identifier)

    def remove(self, *identifiers: str):
        self.reserves["cases"] = [
            case for case in self.reserves["cases"] if case["id"] not in identifiers
        ]

    def change(self, identifier: str, alter):
        """Alters the input of a good case and of the refused cases made from it."""
        for case in self.reserves["cases"]:
            if identifier in (case["id"], case.get("madeFrom")):
                alter(case["input"])

    def add(self, number: str, fields: dict):
        """A further good case m."""
        self.reserves["cases"].append({"id": "m", "label": number, "input": fields})

    def refuse(
        self,
        origin: str,
        reason: str = "length",
        failure: str | None = "undecodable",
        **change,
    ) -> dict:
        """A refused case z: the input of `origin` with `change`."""
        good = self.message(origin)
        case = {
            "id": "z",
            "label": good["label"],
            "input": {**copy.deepcopy(good["input"]), **change},
            "refused": reason,
            "madeFrom": origin,
        }
        if failure is not None:
            case["failure"] = failure
        self.reserves["cases"].append(case)
        return case


class TheThreeReserveLabels(Reserves):
    """They have cases now, so each needs a good one, one a byte short and one a byte long."""

    def test_the_labels_and_fields_of_the_check_are_those_of_the_issue(self):
        self.assertEqual(list(check.RESERVE_FIELDS), RESERVE_LABELS)
        for number in RESERVE_LABELS:
            with self.subTest(number):
                wanted = set(reserve_message(number)) - {"previousMessageHash"}
                self.assertEqual(set(check.RESERVE_FIELDS[number]), wanted)
                self.assertEqual(len(check.RESERVE_FIELDS[number]), len(wanted))

    def test_the_made_up_cases_pass(self):
        self.assertEqual(self.found(), [])

    def test_a_label_without_a_case(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                self.remove(number, f"{number}-short", f"{number}-long")
                self.assert_only(f"label {number} has no good case")

    def test_without_the_short_or_the_long_case(self):
        for number in RESERVE_LABELS:
            for word in ("short", "long"):
                with self.subTest(number, word=word):
                    self.setUp()
                    self.remove(f"{number}-{word}")
                    self.assert_only(
                        f"label {number} has no refused case that is one byte too {word}"
                    )

    def test_two_keys_of_the_list_each_one_byte_off_do_not_count(self):
        self.message("0x0510-short")["input"]["newKeys"][0]["key"] = "0x60"
        self.assert_only("label 0x0510 has no refused case that is one byte too short")

    def test_a_number_of_keys_is_no_case_one_byte_short_or_long(self):
        for word in ("short", "long"):
            with self.subTest(word):
                self.setUp()
                self.remove(f"0x0510-{word}")
                self.refuse("0x0510", numberOfKeys="1")
                self.assert_only(
                    f"label 0x0510 has no refused case that is one byte too {word}"
                )

    def test_a_byte_less_or_more_inside_the_message_before_does_not_count(self):
        # The message before is hashed, and its hash has 32 bytes whatever the message has.
        for word, value in (("short", "0x10"), ("long", "0x101112")):
            with self.subTest(word):
                self.setUp()
                self.remove(f"0x0511-{word}")
                self.add("0x0511", naming(reserve_message("0x0511"), message_before("0x050f")))
                held = {**message_before("0x050f"), "networkHash": value}
                self.refuse("m", messageBefore=held)
                self.assert_only(
                    f"label 0x0511 has no refused case that is one byte too {word}"
                )


class Failure(Reserves):
    """`failure` stands beside `refused` in every refused case of the three labels, and in
    no other case."""

    ELSEWHERE = f"failure is only for a refused case of {ONLY_RESERVES}"

    def test_each_of_the_two_values_passes(self):
        for value in ("undecodable", "invalid"):
            with self.subTest(value):
                self.message("0x050f-short")["failure"] = value
                self.assertEqual(self.found(), [])

    def test_a_refused_case_without_it(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                del self.message(f"{number}-long")["failure"]
                self.assert_only(f"case {number}-long: the key failure is missing")

    def test_another_value(self):
        for value in ("decoded", "Invalid", "length", "", None, True, ["invalid"]):
            with self.subTest(value):
                self.message("0x050f-short")["failure"] = value
                self.assert_only(f"case 0x050f-short: unknown failure {value!r}")

    def test_in_a_good_case_of_the_three_labels(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                self.message(number)["failure"] = "invalid"
                self.assert_only(f"case {number}: {self.ELSEWHERE}")

    def test_in_a_refused_case_of_another_label(self):
        self.case("b")["failure"] = "undecodable"
        self.assert_only(f"case b: {self.ELSEWHERE}")

    def test_in_a_good_case_of_another_label(self):
        self.case("e")["failure"] = "invalid"
        self.assert_only(f"case e: {self.ELSEWHERE}")

    def test_in_a_refused_case_of_a_name(self):
        short = next(c for c in self.events["cases"] if c["id"] == "Deposited-short")
        short["failure"] = "undecodable"
        self.assert_only(f"case Deposited-short: {self.ELSEWHERE}")


class HashOfTheMessageBefore(Reserves):
    """A reserve message gives the hash of the message before it, or that message itself:
    its label and the fields of a good case of that label."""

    def held(self, held):
        """A good case m of 0x0511 that gives this as the message before it."""
        self.add("0x0511", naming(reserve_message("0x0511"), held))

    def test_the_message_itself_passes(self):
        for number in RESERVE_LABELS:
            for before in RESERVE_LABELS:
                with self.subTest(number, before=before):
                    self.setUp()
                    self.add(number, naming(reserve_message(number), message_before(before)))
                    self.assertEqual(self.found(), [])

    def test_a_message_before_that_holds_the_one_before_it_passes(self):
        second = naming(message_before("0x0511"), message_before("0x050f"))
        self.add("0x0510", naming(reserve_message("0x0510"), second))
        self.assertEqual(self.found(), [])

    def test_neither_of_the_two(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                fields = reserve_message(number)
                del fields["previousMessageHash"]
                self.add(number, fields)
                self.assert_only(f"case m: {ONE_HASH}")

    def test_both(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                fields = reserve_message(number)
                self.add(number, {**fields, "messageBefore": message_before("0x050f")})
                self.assert_only(f"case m: {ONE_HASH}")

    def test_neither_inside_the_message_before(self):
        held = message_before("0x050f")
        del held["previousMessageHash"]
        self.held(held)
        self.assert_only(f"case m: {ONE_HASH}")

    def test_both_inside_the_message_before(self):
        self.held({**message_before("0x050f"), "messageBefore": message_before("0x0511")})
        self.assert_only(f"case m: {ONE_HASH}")

    def test_neither_two_messages_before(self):
        first = message_before("0x050f")
        del first["previousMessageHash"]
        self.held(naming(message_before("0x0510"), first))
        self.assert_only(f"case m: {ONE_HASH}")

    def test_a_message_before_that_is_not_an_object(self):
        for held in ("0x2021", [message_before("0x050f")], None, 7):
            with self.subTest(held):
                self.setUp()
                self.held(held)
                self.assert_only("case m: field messageBefore is not an object")

    def test_without_its_label(self):
        held = message_before("0x050f")
        del held["messageLabel"]
        self.held(held)
        self.assert_only(
            "case m: messageBefore has the messageLabel None, "
            "which is none of 0x050f, 0x0510, 0x0511"
        )

    def test_with_another_label(self):
        for other in ("0x0101", "0x0503", "0x050F", "0x050f ", "Deposited", 1295, ["0x050f"]):
            with self.subTest(other):
                self.setUp()
                self.held({**message_before("0x050f"), "messageLabel": other})
                self.assert_only(
                    f"case m: messageBefore has the messageLabel {other!r}, "
                    "which is none of 0x050f, 0x0510, 0x0511"
                )

    def test_without_a_field_of_its_message(self):
        for number in RESERVE_LABELS:
            for name in set(reserve_message(number)) - {"previousMessageHash"}:
                with self.subTest(number, field=name):
                    self.setUp()
                    held = message_before(number)
                    del held[name]
                    self.held(held)
                    self.assert_only(
                        f"case m: messageBefore of label {number} has no field {name}"
                    )

    def test_with_a_field_of_another_message(self):
        others = {
            "0x050f": {"unitsPerCredit": "11"},
            "0x0510": {"amount": "5"},
            "0x0511": {"newKeys": [{"key": "0x6061"}]},
        }
        for number, other in others.items():
            [name] = other
            with self.subTest(number):
                self.setUp()
                self.held({**message_before(number), **other})
                self.assert_only(
                    f"case m: messageBefore of label {number} has the field {name}, "
                    "which that message does not have"
                )

    def test_with_a_field_that_names_a_fault(self):
        faults = {
            "extraBytes": "0xff",
            "missingBytes": "1",
            "recordLength": "202",
            "changedByte": {"offset": "31", "value": "0x01"},
        }
        for name, value in faults.items():
            with self.subTest(name):
                self.setUp()
                self.held({**message_before("0x050f"), name: value})
                self.assert_only(
                    f"case m: messageBefore of label 0x050f has the field {name}, "
                    "which that message does not have"
                )

    def test_with_a_number_of_keys(self):
        self.held({**message_before("0x0510"), "numberOfKeys": "2"})
        self.assert_only(
            "case m: messageBefore of label 0x0510 has the field numberOfKeys, "
            "which that message does not have"
        )

    def test_with_an_unknown_field(self):
        self.held({**message_before("0x050f"), "endTim": "900"})
        self.assert_only("case m: unknown field endTim")

    def test_a_generation_below_0x8000_inside_it(self):
        self.held({**message_before("0x050f"), "generation": "32767"})
        self.assert_only("case m: generation 32767 is below 32768")

    def test_a_generation_below_0x8000_two_messages_before(self):
        first = {**message_before("0x050f"), "generation": "32767"}
        self.held(naming(message_before("0x0510"), first))
        self.assert_only("case m: generation 32767 is below 32768")

    def test_a_value_in_another_form_inside_it(self):
        forms = {
            "reserve": (3, "field reserve is not decimal text"),
            "networkHash": ("0xAB", "field networkHash is not 0x and lower-case hex bytes"),
        }
        for name, (value, message) in forms.items():
            with self.subTest(name):
                self.setUp()
                self.held({**message_before("0x050f"), name: value})
                self.assert_only(f"case m: {message}")

    def test_a_worked_out_value_inside_it(self):
        for name in ("bytes", "result", "signed"):
            with self.subTest(name):
                self.setUp()
                self.held({**message_before("0x050f"), name: "0x22"})
                self.assert_only(f"case m: {name} is not allowed in inputs-reserves.json")

    def test_a_message_label_outside_it(self):
        self.add("0x0511", message_before("0x0511"))
        self.assert_only("case m: unknown field messageLabel")


class NumberOfKeys(Reserves):
    """`numberOfKeys` stands only in a refused case of 0x0510, at the top of its input."""

    ONLY = "field numberOfKeys is only for a refused case of label 0x0510"

    def test_in_a_refused_case_of_new_keys_passes(self):
        for count in ("0", "1", "3", "255"):
            with self.subTest(count):
                self.setUp()
                self.refuse("0x0510", numberOfKeys=count)
                self.assertEqual(self.found(), [])

    def test_in_a_good_case_of_new_keys(self):
        self.add("0x0510", {**reserve_message("0x0510"), "numberOfKeys": "2"})
        self.assert_only(f"case m: {self.ONLY}")

    def test_in_a_case_of_another_reserve_message(self):
        for number in ("0x050f", "0x0511"):
            with self.subTest(number):
                self.setUp()
                self.refuse(number, numberOfKeys="2")
                self.assert_only(f"case z: {self.ONLY}")

    def test_in_a_case_of_another_label(self):
        for identifier in ("a", "b"):
            with self.subTest(identifier):
                self.setUp()
                self.case(identifier)["input"]["numberOfKeys"] = "2"
                self.assert_only(f"case {identifier}: {self.ONLY}")

    def test_below_the_top_of_the_input(self):
        case = self.refuse("0x0510")
        case["input"]["newKeys"][0]["numberOfKeys"] = "2"
        self.assert_only("case z: field numberOfKeys does not stand at the top of the input")

    def test_in_another_form(self):
        for value in (2, "02", "0x02"):
            with self.subTest(value):
                self.setUp()
                self.refuse("0x0510", numberOfKeys=value)
                self.assert_only("case z: field numberOfKeys is not decimal text")


class TheTwoNewReasons(Reserves):
    """`previous-hash` is a reason of the three reserve messages, `seat-keys` one of the
    validator set 0x0503."""

    def setUp(self):
        super().setUp()
        # A validator set of two seats, and the same with one key of one seat zero.
        self.labels.append(label("0x0503", None))
        seats = [
            {"leanSphincsKey": "0x0011", "slhDsaKey": "0x2233"},
            {"leanSphincsKey": "0x4455", "slhDsaKey": "0x6677"},
        ]
        one_zero = copy.deepcopy(seats)
        one_zero[1]["slhDsaKey"] = "0x0000"
        self.inputs["cases"] += [
            {"id": "s", "label": "0x0503", "input": {"seats": seats}},
            {
                "id": "t",
                "label": "0x0503",
                "input": {"seats": one_zero},
                "refused": "seat-keys",
                "madeFrom": "s",
            },
        ]

    def test_previous_hash_in_each_of_the_three_labels_passes(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                self.refuse(number, "previous-hash", "invalid", previousMessageHash="0x0000")
                self.assertEqual(self.found(), [])

    def test_seat_keys_in_a_validator_set_passes(self):
        self.assertEqual(self.found(), [])

    def test_previous_hash_in_a_case_of_another_label(self):
        for identifier in ("b", "t"):
            with self.subTest(identifier):
                self.setUp()
                self.case(identifier)["refused"] = "previous-hash"
                self.assert_only(
                    f"case {identifier}: the reason previous-hash is only for a case of "
                    f"{ONLY_RESERVES}"
                )

    def test_seat_keys_in_a_case_of_another_label(self):
        self.case("b")["refused"] = "seat-keys"
        self.assert_only("case b: the reason seat-keys is only for a case of label 0x0503")

    def test_seat_keys_in_a_reserve_message(self):
        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                self.message(f"{number}-short")["refused"] = "seat-keys"
                self.assert_only(
                    f"case {number}-short: the reason seat-keys is only for a case of "
                    "label 0x0503"
                )

    def test_a_seat_keys_case_with_a_failure(self):
        self.case("t")["failure"] = "invalid"
        self.assert_only(f"case t: {Failure.ELSEWHERE}")


class EqualValuesOfReserves(Reserves):
    """A good case with all its fields different is asked over every field of the label,
    with the hash of the message before and with each key of the list."""

    def lacks(self, number: str, kind: str) -> str:
        return f"label {number} has no good case with all its {kind} fields different"

    def test_two_equal_keys_in_the_list(self):
        self.change("0x0510", lambda fields: fields["newKeys"][0].update(key="0x7071"))
        self.assert_only(self.lacks("0x0510", "hex"))

    def test_a_key_of_the_list_equal_to_another_field(self):
        self.change("0x0510", lambda fields: fields["newKeys"][0].update(key="0x1011"))
        self.assert_only(self.lacks("0x0510", "hex"))

    def test_one_good_case_with_all_keys_different_is_enough(self):
        self.change("0x0510", lambda fields: fields["newKeys"][0].update(key="0x7071"))
        self.add("0x0510", reserve_message("0x0510"))
        self.assertEqual(self.found(), [])

    def test_a_good_case_without_the_list_does_not_count(self):
        self.change("0x0510", lambda fields: fields["newKeys"][0].update(key="0x7071"))
        fields = reserve_message("0x0510")
        del fields["newKeys"]
        self.add("0x0510", fields)
        self.assert_only(self.lacks("0x0510", "hex"))

    def test_the_only_good_case_gives_the_message_before(self):
        # Then no good case shows where the hash stands among the other values.
        def alter(fields: dict):
            del fields["previousMessageHash"]
            fields["messageBefore"] = message_before("0x050f")

        for number in RESERVE_LABELS:
            with self.subTest(number):
                self.setUp()
                self.change(number, alter)
                self.assert_only(self.lacks(number, "hex"))

    def test_a_hash_equal_to_another_field(self):
        self.change("0x0511", lambda fields: fields.update(previousMessageHash="0x0100"))
        self.assert_only(self.lacks("0x0511", "hex"))

    def test_the_only_good_case_lacks_a_number_of_its_label(self):
        self.change("0x0511", lambda fields: fields.pop("endTime"))
        self.assert_only(self.lacks("0x0511", "number"))

    def test_two_equal_numbers(self):
        self.change("0x050f", lambda fields: fields.update(keyIndex="7"))
        self.assert_only(self.lacks("0x050f", "number"))


class OneChangeInAReserveMessage(Reserves):
    """A refused case differs from its good case in one field, also where that field is
    the message before, the list of keys or the added number of keys."""

    WRONG = "case z: the input is not that of 'm' with one change"

    def setUp(self):
        super().setUp()
        self.add("0x0510", naming(reserve_message("0x0510"), message_before("0x050f")))

    def test_one_field_beside_the_message_before_passes(self):
        self.refuse("m", "version", "invalid", interfaceVersion="0x000a")
        self.assertEqual(self.found(), [])

    def test_a_change_inside_the_message_before_alone_passes(self):
        held = {**message_before("0x050f"), "amount": "6"}
        self.refuse("m", "previous-hash", "invalid", messageBefore=held)
        self.assertEqual(self.found(), [])

    def test_a_change_inside_the_message_before_and_one_beside_it(self):
        held = {**message_before("0x050f"), "amount": "6"}
        self.refuse("m", "version", "invalid", interfaceVersion="0x000a", messageBefore=held)
        self.assert_only(self.WRONG)

    def test_the_hash_in_place_of_the_message_before(self):
        case = self.refuse("m", "previous-hash", "invalid", previousMessageHash="0x0000")
        del case["input"]["messageBefore"]
        self.assert_only(self.WRONG)

    def test_an_added_number_of_keys_passes(self):
        self.refuse("m", numberOfKeys="1")
        self.assertEqual(self.found(), [])

    def test_an_added_number_of_keys_beside_a_changed_key(self):
        case = self.refuse("m", numberOfKeys="1")
        case["input"]["newKeys"][0]["key"] = "0x6062"
        self.assert_only(self.WRONG)

    def test_two_changed_keys_of_the_list_are_one_changed_field(self):
        case = self.refuse("m", "order", "invalid")
        case["input"]["newKeys"].reverse()
        self.assertEqual(self.found(), [])

    def test_a_changed_key_beside_another_field(self):
        case = self.refuse("m", "order", "invalid", reserve="4")
        case["input"]["newKeys"].reverse()
        self.assert_only(self.WRONG)


class FailureInThePublishedFile(Made):
    """sietch-vectors.json names the failure of a refused case as inputs.json does."""

    def setUp(self):
        super().setUp()
        self.labels += [label("0x050f", "198"), label("0x0510", None), label("0x0511", "100")]
        self.inputs["cases"] += made_up_reserve_cases()
        self.vectors = copy.deepcopy(vectors_for(self.inputs))

    def published(self, identifier: str) -> dict:
        return next(c for c in self.vectors["cases"] if c["id"] == identifier)

    def assert_differs(self, identifier: str):
        self.assert_only(
            f"sietch-vectors.json: case {identifier}: field failure is not that of inputs.json"
        )

    def test_the_file_that_belongs_to_the_inputs_passes(self):
        self.assertEqual(self.published("0x050f-short")["failure"], "undecodable")
        self.assertEqual(self.found(), [])

    def test_another_failure(self):
        self.published("0x050f-short")["failure"] = "invalid"
        self.assert_differs("0x050f-short")

    def test_a_refused_case_without_its_failure(self):
        del self.published("0x0510-long")["failure"]
        self.assert_differs("0x0510-long")

    def test_a_failure_that_inputs_json_does_not_have(self):
        for identifier in ("b", "e", "0x0511"):
            with self.subTest(identifier):
                self.setUp()
                self.published(identifier)["failure"] = "invalid"
                self.assert_differs(identifier)

    def test_null_as_a_failure_that_inputs_json_does_not_have(self):
        self.published("b")["failure"] = None
        self.assert_differs("b")


ZERO_KEYS = {"leanSphincsKey": "0x" + "00" * 40, "slhDsaKey": "0x" + "00" * 32}
# ADR-113 point 3, the bytes of each hex value of the three messages.
RESERVE_BYTES = {
    "interfaceVersion": 2,
    "networkHash": 32,
    "previousMessageHash": 32,
    "keyRoot": 32,
    "spendSecretHash": 32,
    "randomness": 32,
    "key": 32,
}
# ADR-113, "Vectors of SIE-232": no case uses a number of the reserved pay range.
PAY_RANGE = range(2**40, 2**40 + 2**39)
# SIE-553, "Form" and "Cases": the failure that goes with each reason of these cases.
FAILURES = {"length": "undecodable", "previous-hash": "invalid"}


def values_in(held) -> list:
    """Every text below this value with the name of its field, in the order of the file."""
    if isinstance(held, dict):
        found = []
        for name, value in held.items():
            if isinstance(value, (dict, list)):
                found += values_in(value)
            else:
                found.append((name, value))
        return found
    return [pair for item in held for pair in values_in(item)]


class TheCommittedReserveCases(unittest.TestCase):
    """The cases of SIE-553, while they wait and once they stand in inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-reserves.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in cases}
        self.cases = [case for case in cases if case["label"] in RESERVE_LABELS]
        self.seats = [case for case in cases if case.get("refused") == "seat-keys"]

    def good(self, number: str) -> list[dict]:
        return [
            case["input"]
            for case in self.cases
            if case["label"] == number and "refused" not in case
        ]

    def refused(self, reason: str, number: str | None = None) -> list[dict]:
        return [
            case
            for case in self.cases
            if case.get("refused") == reason and number in (None, case["label"])
        ]

    def patterns(self, number: str) -> list[dict]:
        """The good cases that give the hash of the message before as a pattern, and in
        which no number equals another and no hex value another."""

        def all_differ(fields: dict) -> bool:
            values = values_in(fields)
            numbers = [value for name, value in values if name not in RESERVE_BYTES]
            hexes = [value for name, value in values if name in RESERVE_BYTES]
            return len(set(numbers)) == len(numbers) and len(set(hexes)) == len(hexes)

        return [
            fields
            for fields in self.good(number)
            if fields.get("previousMessageHash", ZERO_HASH) != ZERO_HASH and all_differ(fields)
        ]

    def test_each_label_has_a_good_case_with_a_pattern_and_all_values_different(self):
        for number in ("0x050f", "0x0510"):
            with self.subTest(number):
                patterns = self.patterns(number)
                self.assertTrue(patterns)
                for fields in patterns:
                    self.assertGreater(int(fields["sequenceNumber"]), 1)
                    self.assertNotEqual(fields["reserve"], "0")
        self.assertIn(5, [len(fields["newKeys"]) for fields in self.patterns("0x0510")])
        # Only reserve 0 may send a fee rate.
        [rate] = self.patterns("0x0511")
        self.assertEqual((rate["reserve"], rate["sequenceNumber"]), ("0", "2"))

    def test_the_sample_values(self):
        for case in self.cases:
            for name, value in values_in(case["input"]):
                with self.subTest(case["id"], field=name):
                    if name == "generation":
                        self.assertGreaterEqual(int(value), 32768)
                    if name == "reserve":
                        self.assertLess(int(value), 2**15)
                    if name == "sequenceNumber":
                        self.assertLess(int(value), 2**32)
                    if name == "amount":
                        self.assertGreaterEqual(int(value), 1)
                    if name == "unitsPerCredit":
                        # SIE-267 rule 44: never below 0.001 SIETCH or above 10,000.
                        self.assertGreaterEqual(int(value), 10**15)
                        self.assertLessEqual(int(value), 10**22)

    def test_no_number_of_the_reserved_pay_range(self):
        for case in self.cases + self.seats:
            for name, value in values_in(case["input"]):
                if not value.startswith("0x"):
                    with self.subTest(case["id"], field=name):
                        self.assertNotIn(int(value), PAY_RANGE)

    def test_the_lengths_of_the_hex_values_of_a_good_case(self):
        for number in RESERVE_LABELS:
            for fields in self.good(number):
                for name, value in values_in(fields):
                    if name in RESERVE_BYTES:
                        with self.subTest(number, field=name):
                            self.assertEqual(len(value), 2 + 2 * RESERVE_BYTES[name])

    def test_a_byte_short_and_a_byte_long(self):
        for number in RESERVE_LABELS:
            changes = []
            for case in self.refused("length", number):
                if "numberOfKeys" in case["input"]:
                    continue
                before = values_in(self.by_id[case["madeFrom"]]["input"])
                after = values_in(case["input"])
                self.assertEqual(len(before), len(after))
                [(old, new)] = [(a, b) for a, b in zip(before, after) if a != b]
                # The same field, and in 0x0510 a key of the list.
                self.assertEqual(old[0], new[0])
                self.assertEqual(old[0] == "key", number == "0x0510")
                changes.append((len(new[1]) - len(old[1])) // 2)
            with self.subTest(number):
                self.assertEqual(sorted(changes), [-1, 1])

    def test_the_numbers_of_keys(self):
        found = []
        for case in self.cases:
            if "numberOfKeys" not in case["input"]:
                continue
            good = self.by_id[case["madeFrom"]]["input"]
            count = case["input"]["numberOfKeys"]
            self.assertEqual(case["input"], {**good, "numberOfKeys": count})
            self.assertEqual((case["label"], case["refused"]), ("0x0510", "length"))
            found.append((count, len(good["newKeys"])))
        self.assertEqual(sorted(found), [("255", 5), ("5", 4), ("5", 6)])

    def chain(self) -> list[dict]:
        """The three messages of reserve 0: payment 1, fee rate 2 and new keys 3."""
        [first] = [
            fields
            for fields in self.good("0x050f")
            if fields.get("previousMessageHash") == ZERO_HASH
        ]
        [second] = [fields for fields in self.good("0x0511") if "messageBefore" in fields]
        [third] = [fields for fields in self.good("0x0510") if "messageBefore" in fields]
        return [first, second, third]

    def test_the_chain_of_reserve_0(self):
        first, second, third = self.chain()
        for number, fields in enumerate((first, second, third), start=1):
            with self.subTest(number):
                self.assertEqual((fields["reserve"], fields["sequenceNumber"]), ("0", str(number)))
                self.assertEqual(fields["networkHash"], first["networkHash"])
                self.assertEqual(fields["generation"], first["generation"])
        self.assertEqual(second["messageBefore"], {"messageLabel": "0x050f", **first})
        self.assertEqual(third["messageBefore"], {"messageLabel": "0x0511", **second})

    def test_the_two_hashes_that_cannot_be_right(self):
        [not_zero] = self.refused("previous-hash", "0x050f")
        [zero] = self.refused("previous-hash", "0x0511")
        self.assertEqual(len(self.refused("previous-hash")), 2)
        first = self.chain()[0]
        wrong = not_zero["input"]["previousMessageHash"]
        self.assertEqual(self.by_id[not_zero["madeFrom"]]["input"], first)
        self.assertEqual(not_zero["input"], {**first, "previousMessageHash": wrong})
        self.assertEqual(len(wrong), 66)
        self.assertNotEqual(wrong, ZERO_HASH)
        good = self.by_id[zero["madeFrom"]]["input"]
        self.assertIn(good, self.patterns("0x0511"))
        self.assertEqual(zero["input"], {**good, "previousMessageHash": ZERO_HASH})

    def test_every_refused_case_has_the_failure_of_its_reason(self):
        refused = [case for case in self.cases if "refused" in case]
        self.assertEqual({case["refused"] for case in refused}, set(FAILURES))
        for case in refused:
            with self.subTest(case["id"]):
                self.assertEqual(case["failure"], FAILURES[case["refused"]])

    def test_two_seats_with_one_zero_key(self):
        full = self.by_id["validator-set-full"]["input"]["seats"]
        found = []
        for case in self.seats:
            with self.subTest(case["id"]):
                self.assertEqual(case["label"], "0x0503")
                self.assertEqual(case["madeFrom"], "validator-set-full")
                self.assertNotIn("failure", case)
                self.assertEqual(list(case["input"]), ["seats"])
                seats = case["input"]["seats"]
                self.assertEqual(len(seats), len(full))
                [number] = [n for n, seat in enumerate(seats) if seat != full[n]]
                [key] = [name for name in ZERO_KEYS if seats[number][name] != full[number][name]]
                self.assertEqual(seats[number], {**full[number], key: ZERO_KEYS[key]})
                found.append((number, key))
        self.assertEqual(sorted(key for _, key in found), sorted(ZERO_KEYS))
        self.assertEqual(len({number for number, _ in found}), 2)


# SIE-568, table "Form": the two forms of a case of 0x0702.
BLOB_STEP = {"previousValue": "0x1011", "versionedHash": "0x0121"}
BLOB_CHAIN = {"blobs": [{"versionedHash": "0x0131"}, {"versionedHash": "0x0141"}]}
ONE_FORM = (
    "a case of label 0x0702 has previousValue and versionedHash, or blobs, and no other field"
)


def made_up_blob_cases() -> list:
    """What the check asks of 0x0702: a good step, the same with a versioned hash one byte
    short and one byte long, and a good chain of two blobs."""
    step = {"id": "step", "label": "0x0702", "input": dict(BLOB_STEP)}
    wrong = [
        {
            "id": f"step-{word}",
            "label": "0x0702",
            "input": {**BLOB_STEP, "versionedHash": value},
            "refused": "length",
            "madeFrom": "step",
        }
        for word, value in (("short", "0x01"), ("long", "0x012122"))
    ]
    chain = {"id": "chain", "label": "0x0702", "input": copy.deepcopy(BLOB_CHAIN)}
    return [step, *wrong, chain]


class BlobChain(Made):
    """The made-up cases of the blob chain step, in the file where they wait."""

    def setUp(self):
        super().setUp()
        self.labels.append(label("0x0702", "66"))
        self.blob_chain = {"interfaceVersion": "0x0100", "cases": made_up_blob_cases()}

    def blob_case(self, identifier: str) -> dict:
        return next(case for case in self.blob_chain["cases"] if case["id"] == identifier)

    def remove(self, *identifiers: str):
        self.blob_chain["cases"] = [
            case for case in self.blob_chain["cases"] if case["id"] not in identifiers
        ]

    def add(self, fields: dict):
        """A further good case m."""
        self.blob_chain["cases"].append({"id": "m", "label": "0x0702", "input": fields})


class FormsOfABlobCase(BlobChain):
    def assert_refused_form(self, *inputs: dict):
        for fields in inputs:
            with self.subTest(fields=fields):
                self.setUp()
                self.add(fields)
                self.assert_only(f"case m: {ONE_FORM}")

    def test_the_made_up_cases_pass(self):
        self.assertEqual(self.found(), [])

    def test_both_forms(self):
        self.assert_refused_form({**BLOB_STEP, **BLOB_CHAIN})

    def test_neither_form(self):
        self.assert_refused_form({}, {"marker": "0x22"})

    def test_half_of_a_step(self):
        for name, value in BLOB_STEP.items():
            self.assert_refused_form({name: value})

    def test_half_of_a_step_beside_a_chain(self):
        for name, value in BLOB_STEP.items():
            self.assert_refused_form({name: value, **BLOB_CHAIN})

    def test_another_field_beside_a_form(self):
        self.assert_refused_form(
            {**BLOB_STEP, "marker": "0x22"}, {**BLOB_CHAIN, "marker": "0x22"}
        )


class ListOfBlobs(BlobChain):
    NOT_A_LIST = "case m: field blobs is not a list with at least one entry"
    ENTRY = "case m: each entry of blobs holds versionedHash and nothing else"
    NO_OBJECT = "case m: field blobs is not an object or a list of objects"

    def assert_blobs(self, blobs, message: str):
        with self.subTest(blobs=blobs):
            self.setUp()
            self.add({"blobs": blobs})
            self.assert_only(message)

    def test_a_chain_of_one_blob_passes_beside_a_longer_one(self):
        self.add({"blobs": [{"versionedHash": "0x0151"}]})
        self.assertEqual(self.found(), [])

    def test_an_empty_list(self):
        self.assert_blobs([], self.NOT_A_LIST)

    def test_one_object_in_place_of_the_list(self):
        self.assert_blobs({"versionedHash": "0x0151"}, self.NOT_A_LIST)

    def test_an_entry_with_another_field(self):
        for name in ("marker", "previousValue"):
            entry = {"versionedHash": "0x0151", name: "0x22"}
            self.assert_blobs([{"versionedHash": "0x0161"}, entry], self.ENTRY)

    def test_an_entry_without_a_versioned_hash(self):
        for entry in ({}, {"marker": "0x22"}):
            self.assert_blobs([{"versionedHash": "0x0161"}, entry], self.ENTRY)

    def test_an_entry_that_is_no_object(self):
        for entry in ("0x0151", None, ["0x0151"]):
            self.assert_blobs([{"versionedHash": "0x0161"}, entry], self.NO_OBJECT)


class BlobFieldsElsewhere(BlobChain):
    """`previousValue`, `versionedHash` and `blobs` stand in no case of another label, at
    the top of its input or below. The one exception is the list `blobs` of `DataPosted`."""

    def assert_only_of_a_step(self, name: str, value):
        for where, fields in (("top", {name: value}), ("below", {"lines": [{name: value}]})):
            with self.subTest(name, where=where):
                self.setUp()
                self.case("e")["input"] = {"marker": "0x22", **fields}
                self.assert_only(f"case e: field {name} is only for a case of label 0x0702")

    def test_previous_value(self):
        self.assert_only_of_a_step("previousValue", "0x1011")

    def test_versioned_hash(self):
        self.assert_only_of_a_step("versionedHash", "0x0121")

    def test_blobs(self):
        self.assert_only_of_a_step("blobs", [{"versionedHash": "0x0121"}])

    def test_in_every_other_name(self):
        values = {**BLOB_STEP, **BLOB_CHAIN}
        for name in NAMES:
            if name == "DataPosted":
                continue
            for field, value in values.items():
                with self.subTest(name, field=field):
                    self.setUp()
                    self.events["cases"].append(
                        {"id": "z", "label": name, "input": {field: value}}
                    )
                    self.assertIn(
                        f"case z: field {field} is only for a case of label 0x0702",
                        self.found(),
                    )


class CoverageOfTheBlobChain(BlobChain):
    NO_CHAIN = "label 0x0702 has no good chain of two blobs or more"

    def test_without_a_good_case(self):
        self.blob_chain = None
        self.assertEqual(self.found(), ["label 0x0702 has no good case", self.NO_CHAIN])

    def test_without_the_short_or_the_long_case(self):
        for word in ("short", "long"):
            with self.subTest(word):
                self.setUp()
                self.remove(f"step-{word}")
                self.assert_only(f"label 0x0702 has no refused case that is one byte too {word}")

    def test_without_a_chain(self):
        self.remove("chain")
        self.assert_only(self.NO_CHAIN)

    def test_a_chain_of_one_blob_does_not_count(self):
        del self.blob_case("chain")["input"]["blobs"][1]
        self.assert_only(self.NO_CHAIN)

    def test_a_refused_chain_of_two_blobs_does_not_count(self):
        del self.blob_case("chain")["input"]["blobs"][1]
        self.add(copy.deepcopy(BLOB_CHAIN))
        self.blob_case("m").update(refused="length", madeFrom="chain")
        self.assert_only(self.NO_CHAIN)


class TheCommittedBlobChainCases(unittest.TestCase):
    """The cases of SIE-568, while they wait and once they stand in inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-blob-chain.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.cases = [case for case in cases if case["label"] == "0x0702"]
        self.by_id = {case["id"]: case for case in self.cases}
        good = [case["input"] for case in self.cases if "refused" not in case]
        self.steps = [fields for fields in good if "blobs" not in fields]
        self.chains = [
            [blob["versionedHash"] for blob in fields["blobs"]]
            for fields in good
            if "blobs" in fields
        ]

    def test_a_first_step_and_a_step_of_two_patterns(self):
        zero = [fields for fields in self.steps if fields["previousValue"] == ZERO_HASH]
        patterns = [fields for fields in self.steps if fields["previousValue"] != ZERO_HASH]
        self.assertEqual((len(zero), len(patterns)), (1, 1))

    def test_two_chains_of_the_same_three_blobs_in_two_orders(self):
        first, second = self.chains
        self.assertEqual((len(first), len(set(first))), (3, 3))
        self.assertEqual(sorted(first), sorted(second))
        self.assertNotEqual(first, second)

    def test_every_value_has_its_length_and_a_versioned_hash_starts_with_0x01(self):
        versioned = [fields["versionedHash"] for fields in self.steps]
        versioned += [value for chain in self.chains for value in chain]
        for value in versioned:
            with self.subTest(value):
                self.assertEqual((len(value), value[:4]), (66, "0x01"))
        for fields in self.steps:
            self.assertEqual(len(fields["previousValue"]), 66)

    def test_the_step_of_two_patterns_a_byte_short_and_a_byte_long(self):
        [good] = [
            case
            for case in self.cases
            if "refused" not in case
            and case["input"].get("previousValue", ZERO_HASH) != ZERO_HASH
        ]
        changes = []
        for case in self.cases:
            if "refused" not in case:
                continue
            with self.subTest(case["id"]):
                self.assertEqual((case["refused"], case["madeFrom"]), ("length", good["id"]))
                value = case["input"]["versionedHash"]
                self.assertEqual(case["input"], {**good["input"], "versionedHash": value})
                changes.append((len(value) - len(good["input"]["versionedHash"])) // 2)
        self.assertEqual(sorted(changes), [-1, 1])


class LastEventsFile(RoundFile):
    """inputs-last-events.json, with every test that the other waiting files have."""

    NAME = "inputs-last-events.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.last = None

    def new_cases(self, *cases) -> dict:
        self.last = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.last

    def write(self):
        super().write()
        if self.last is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.last))


class ResultsOfVoteEnded(Named):
    MESSAGE = "case VoteEnded-2: a good case of VoteEnded has a result of the list, not "

    def test_a_result_without_a_good_case(self):
        for result in VOTE_RESULTS:
            with self.subTest(result):
                self.setUp()
                if result == "1":
                    # Its two length cases stay made from it, so only the result is missing.
                    self.put("VoteEnded-1", voteResult="2")
                else:
                    self.remove(f"VoteEnded-{result}")
                self.assert_only(f"VoteEnded has no good case of result {result}")

    def test_a_refused_case_of_a_result_does_not_count(self):
        self.remove("VoteEnded-3")
        self.refuse("VoteEnded-1", "length", voteResult="3", missingBytes="1")
        self.assert_only("VoteEnded has no good case of result 3")

    def test_a_good_case_with_another_result(self):
        for result in ("0", "4"):
            with self.subTest(result):
                self.setUp()
                self.put("VoteEnded-2", voteResult=result)
                self.assertIn(f"{self.MESSAGE}{result!r}", self.found())

    def test_a_good_case_without_a_result(self):
        del self.named("VoteEnded-2")["input"]["voteResult"]
        self.assertIn(f"{self.MESSAGE}None", self.found())

    def test_a_refused_case_with_another_result_passes(self):
        self.refuse("VoteEnded-1", "unknown-code", changedByte={"offset": "63", "value": "0x04"})
        self.assertEqual(self.found(), [])


class StateHash(Named):
    ONLY = "case z: the reason state-hash is only for a case of ListCreated or ListUpdated"

    def change(self, origin: str):
        self.refuse(origin, "state-hash", changedByte={"offset": "31", "value": "0x01"})

    def test_passes_in_the_two_list_events(self):
        for name in ("ListCreated", "ListUpdated"):
            with self.subTest(name):
                self.setUp()
                self.change(name)
                self.assertEqual(self.found(), [])

    def test_fails_in_another_event(self):
        for name in ("Sealed", "ValidatorChangeScheduled", "DataPosted"):
            with self.subTest(name):
                self.setUp()
                self.change(name)
                self.assert_only(self.ONLY)

    def test_fails_in_a_case_of_a_label_number(self):
        self.case("b")["refused"] = "state-hash"
        self.assert_only(
            "case b: the reason state-hash is only for a case of ListCreated or ListUpdated"
        )


class LastEventChangedByteReasons(Named):
    def change(self, name: str, reason: str, value: str):
        origin = "VoteEnded-1" if name == "VoteEnded" else name
        self.refuse(origin, reason, changedByte={"offset": "31", "value": value})

    def test_each_allowed_pair(self):
        for name, reasons in LAST_BYTE_REASONS.items():
            for reason in reasons:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(name, reason, "0x01")
                    self.assertEqual(self.found(), [])

    def test_the_value_0x00_with_the_reason_padding(self):
        for name in LAST_BYTE_REASONS:
            with self.subTest(name):
                self.setUp()
                self.change(name, "padding", "0x00")
                self.assert_only(
                    "case z: field value of changedByte is 0x00, "
                    "which a padding byte has already"
                )

    def test_the_value_0x00_with_the_other_reasons(self):
        for name, reasons in LAST_BYTE_REASONS.items():
            for reason in set(reasons) - {"padding"}:
                with self.subTest(name, reason=reason):
                    self.setUp()
                    self.change(name, reason, "0x00")
                    self.assertEqual(self.found(), [])


class BlobsOfDataPosted(Named):
    HASH = {"versionedHash": "0x0151"}
    ENTRY = "case z: each entry of blobs holds versionedHash and nothing else"
    NOT_A_LIST = "case z: field blobs of DataPosted is not a list"

    def add(self, fields: dict):
        self.events["cases"].append({"id": "z", "label": "DataPosted", "input": fields})

    def test_a_list_of_no_one_or_more_blobs(self):
        for number in (0, 1, 7):
            with self.subTest(number):
                self.setUp()
                self.add({"blobs": [self.HASH] * number})
                self.assertEqual(self.found(), [])

    def test_what_is_no_list(self):
        self.add({"blobs": self.HASH})
        self.assert_only(self.NOT_A_LIST)

    def test_an_entry_that_does_not_hold_versioned_hash_alone(self):
        for entry in (
            {},
            {"marker": "0x22"},
            {**self.HASH, "marker": "0x22"},
            {**self.HASH, "previousValue": "0x1011"},
        ):
            with self.subTest(entry=entry):
                self.setUp()
                self.add({"blobs": [self.HASH, entry]})
                self.assert_only(self.ENTRY)

    def test_an_entry_that_is_no_object(self):
        self.add({"blobs": ["0x0151"]})
        self.assert_only("case z: field blobs is not an object or a list of objects")

    def test_versioned_hash_outside_the_list(self):
        for fields in ({"versionedHash": "0x0151"}, {"lines": [self.HASH]}):
            with self.subTest(fields=fields):
                self.setUp()
                self.add(fields)
                self.assert_only("case z: field versionedHash stands in DataPosted only in blobs")

    def test_previous_value(self):
        for fields in ({"previousValue": "0x1011"}, {"lines": [{"previousValue": "0x1011"}]}):
            with self.subTest(fields=fields):
                self.setUp()
                self.add({"blobs": [], **fields})
                self.assert_only(
                    "case z: field previousValue is only for a case of label 0x0702"
                )


class AnotherLengthOfTheList(Named):
    """A refused ListCreated or ListUpdated with the reason length and no fault field, where
    `addresses`, `additions` or `removals` is the change."""

    ONE = FaultFields.ONE
    A = {"address": MADE_UP_ADDRESS}

    @staticmethod
    def of_bytes(number: int) -> dict:
        return {"address": "0x" + "33" * number}

    def without_fault(self, origin: str, reason: str = "length", **change):
        self.refuse(origin, reason, **change)

    def assert_passes(self, origin: str, **change):
        with self.subTest(origin, change=change):
            self.setUp()
            self.without_fault(origin, **change)
            self.assertEqual(self.found(), [])

    def assert_fails(self, origin: str, **change):
        with self.subTest(origin, change=change):
            self.setUp()
            self.without_fault(origin, **change)
            self.assert_only(self.ONE)

    def test_the_four_cases_of_the_issue(self):
        longer = self.of_bytes(21)
        self.assert_passes("ListCreated", addresses=[])
        self.assert_passes("ListCreated", addresses=[longer])
        self.assert_passes("ListUpdated", additions=[])
        self.assert_passes("ListUpdated", additions=[longer])

    def test_19_and_21_bytes_pass(self):
        for number in (19, 21):
            self.assert_passes("ListCreated", addresses=[self.A, self.of_bytes(number)])
            self.assert_passes("ListUpdated", removals=[self.of_bytes(number)])

    def test_a_multiple_of_20_bytes_fails(self):
        for number in (0, 20, 40):
            self.assert_fails("ListCreated", addresses=[self.A, self.of_bytes(number)])
            self.assert_fails("ListUpdated", removals=[self.of_bytes(number)])

    def test_two_wrong_addresses_fail(self):
        for other in (19, 40):
            wrong = [self.of_bytes(21), self.of_bytes(other)]
            self.assert_fails("ListCreated", addresses=wrong)
            self.assert_fails("ListUpdated", additions=wrong[:1], removals=wrong[1:])

    def test_an_empty_list_beside_a_list_with_an_address_fails(self):
        self.assert_fails("ListUpdated", additions=[], removals=[self.A])

    def test_without_the_list_or_the_address(self):
        self.assert_fails("ListCreated", addresses={})
        self.assert_fails("ListCreated", addresses=[{}])
        self.assert_fails("ListUpdated", additions={})
        for name, fields in (
            ("ListCreated", ("addresses",)),
            ("ListUpdated", ("additions", "removals")),
        ):
            for field in fields:
                with self.subTest(name, without=field):
                    self.setUp()
                    good = dict(self.named(name)["input"])
                    del good[field]
                    self.events["cases"].append(
                        {
                            "id": "z",
                            "label": name,
                            "input": good,
                            "refused": "length",
                            "madeFrom": name,
                        }
                    )
                    self.assert_only(self.ONE)

    def test_with_a_fault_field_as_well(self):
        self.without_fault("ListCreated", addresses=[], missingBytes="1")
        self.assert_only("case z: the input is not that of 'ListCreated' with one change")

    def test_another_reason(self):
        for reason in ("padding", "state-hash", "order", "line-count"):
            with self.subTest(reason):
                self.setUp()
                self.without_fault("ListCreated", reason, addresses=[])
                self.assert_only(self.ONE)

    def test_every_other_name(self):
        origins = {
            "PayoutRefused": "PayoutRefused-1",
            "Paid": "Paid-1",
            "payExit": "payExit-2",
            "VoteEnded": "VoteEnded-1",
        }
        for name in NAMES:
            if name in ("ListCreated", "ListUpdated"):
                continue
            self.assert_fails(origins.get(name, name), addresses=[], additions=[], removals=[])


class AddressesOfAGoodList(Named):
    CREATED = "case ListCreated: a good case of ListCreated has at least 1 address, each of 20 bytes"
    UPDATED = "case ListUpdated: a good case of ListUpdated has at least 1 address, each of 20 bytes"

    def assert_good(self, name: str, message: str | None, **fields):
        with self.subTest(name, fields=fields):
            self.setUp()
            self.put(name, **fields)
            # The two length cases keep the change, so they stay made from the good case.
            self.assertEqual(self.found(), [] if message is None else [message])

    def test_no_address(self):
        self.assert_good("ListCreated", self.CREATED, addresses=[])
        self.assert_good("ListUpdated", self.UPDATED, additions=[], removals=[])

    def test_an_address_of_another_length(self):
        for number in (19, 21, 40):
            wrong = [AnotherLengthOfTheList.of_bytes(number)]
            self.assert_good("ListCreated", self.CREATED, addresses=wrong)
            self.assert_good("ListUpdated", self.UPDATED, removals=wrong)

    def test_one_list_of_an_update_may_be_empty(self):
        self.assert_good("ListUpdated", None, additions=[], removals=[AnotherLengthOfTheList.A])


# SIE-684, "Good cases": the patterns.
LAST_P = pattern(0x80, 32)
LAST_M = pattern(0x20, 32)
LAST_A = pattern(0x40, 20)
LAST_N = "72623859790382856"
LAST_K = "1108152157446"
# The four hashes that follow the three of blob-chain-three-blobs in `DataPosted`.
LAST_HASHES = ["0x01" + pattern(start, 31)[2:] for start in (0xB1, 0xD1, 0x11, 0x31)]
# The case that the two length cases of each event are made from.
LAST_LENGTH_ORIGINS = {
    "DataPosted": "data-posted-1",
    "RootFinished": "root-finished",
    "QuickRejected": "quick-rejected",
    "PaymentFailed": "payment-failed",
    "Sealed": "sealed",
    "KeyTakenOver": "key-taken-over",
    "VoteEnded": "vote-ended-carried-out",
    "ExitOpened": "exit-opened",
    "PayAddressSet": "pay-address-set",
    "ListCreated": "list-created-1",
    "ListUpdated": "list-updated-addition",
}


def rows(offsets: tuple, value: str, reason: str) -> list:
    return [(offset, value, reason) for offset in offsets]


# SIE-684, "Refused cases", the table of changed bytes: offset, value and reason.
LAST_CHANGED_BYTES = {
    ("DataPosted", "data-posted-1"): [
        *rows((0, 11, 32, 55, 64), "0x01", "padding"),
        (95, "0x61", "padding"),
        (96, "0x01", "length"),
        *((127, value, "length") for value in ("0x00", "0x02")),
    ],
    ("RootFinished", "root-finished"): rows((32, 55), "0x01", "padding"),
    ("Sealed", "sealed"): rows((32, 55), "0x01", "padding"),
    ("ExitOpened", "exit-opened"): rows((32, 55), "0x01", "padding"),
    ("QuickRejected", "quick-rejected"): rows((0, 23), "0x01", "padding"),
    ("PaymentFailed", "payment-failed"): rows((32, 43), "0x01", "padding"),
    ("KeyTakenOver", "key-taken-over"): rows((32, 43), "0x01", "padding"),
    ("VoteEnded", "vote-ended-carried-out"): [
        *rows((0, 23, 32, 62), "0x01", "padding"),
        *((63, value, "unknown-code") for value in ("0x00", "0x04")),
    ],
    ("PayAddressSet", "pay-address-set"): rows((32, 43, 64, 87), "0x01", "padding"),
    ("ListCreated", "list-created-1"): [
        *rows((0, 23, 64, 148, 159), "0x01", "padding"),
        (95, "0x61", "padding"),
        (96, "0x01", "length"),
        *rows((32, 63), "0x01", "state-hash"),
    ],
    ("ListCreated", "list-created-127"): [(2667, "0x01", "state-hash")],
    ("ListUpdated", "list-updated-1-and-1"): [
        *rows((32, 252), "0x01", "padding"),
        (63, "0x41", "padding"),
        (64, "0x01", "length"),
        *rows((0, 31, 251), "0x01", "state-hash"),
    ],
    ("ListUpdated", "list-updated-addition"): [(232, "0x01", "padding")],
}


class TheCommittedLastEventCases(unittest.TestCase):
    """The cases of the eleven events of ADR-122, while they wait and once they stand in
    inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-blob-chain.json", "inputs-last-events.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in cases}
        self.cases = [case for case in cases if case["label"] in LAST_LENGTH_ORIGINS]

    def published(self, identifier: str) -> dict:
        return copy.deepcopy(self.by_id[identifier]["input"])

    def good_cases(self) -> dict:
        """Each good case of the issue by its id, as its name and its input."""
        blobs = self.published("blob-chain-three-blobs")["blobs"]
        blobs += [{"versionedHash": value} for value in LAST_HASHES]
        found = {
            f"data-posted-{number}": (
                "DataPosted",
                {"uploader": LAST_A, "uploadNumber": LAST_N, "blobs": blobs[:number]},
            )
            for number in (1, 6, 0, 7)
        }
        found.update(
            {
                "root-finished": ("RootFinished", {"rootHash": LAST_P, "rootHeight": LAST_K}),
                "quick-rejected": ("QuickRejected", {"quickNumber": LAST_K}),
                "payment-failed": (
                    "PaymentFailed",
                    {"lineId": pattern(0x00, 32), "receiver": LAST_A},
                ),
                "sealed": ("Sealed", {"seal": pattern(0xA0, 32), "time": "1798003600"}),
                "key-taken-over": ("KeyTakenOver", {"marker": LAST_M, "sender": LAST_A}),
                "exit-opened": ("ExitOpened", {"rootHash": LAST_P, "time": "1798003600"}),
                "exit-opened-root-0": (
                    "ExitOpened",
                    {"rootHash": ZERO_HASH, "time": "1798007200"},
                ),
            }
        )
        for identifier, result in (("carried-out", "1"), ("cancelled", "2"), ("vetoed", "3")):
            fields = {"actionNumber": LAST_N, "voteResult": result}
            found[f"vote-ended-{identifier}"] = ("VoteEnded", fields)
        pay = self.published("pay-address-0001")
        names = ("slhDsaKey", "payAddress", "messageNumber")
        found["pay-address-set"] = ("PayAddressSet", {name: pay[name] for name in names})
        for number in (1, 2, 127):
            addresses = self.published(f"first-list-{number}")["addresses"]
            self.assertEqual(len(addresses), number)
            found[f"list-created-{number}"] = (
                "ListCreated",
                {"fileDate": "1798848000", "addresses": addresses},
            )
        addition = self.published("list-update-1-and-1")
        addition["removals"] = []
        found["list-updated-addition"] = ("ListUpdated", addition)
        for identifier, origin in (
            ("list-updated-removal", "list-update-removal-only"),
            ("list-updated-1-and-1", "list-update-1-and-1"),
        ):
            found[identifier] = ("ListUpdated", self.published(origin))
        return found

    def refused(self, name: str, origin: str) -> list[tuple[dict, str]]:
        """The refused cases made from one good case, each as what it changes and its
        reason."""
        good = self.by_id[origin]["input"]
        found = []
        for case in self.cases:
            if case["label"] == name and case.get("madeFrom") == origin:
                self.assertLessEqual(good.keys(), case["input"].keys(), case["id"])
                changed = {
                    key: value
                    for key, value in case["input"].items()
                    if key not in good or good[key] != value
                }
                found.append((changed, case.get("refused")))
        return found

    def test_the_good_cases(self):
        wanted = self.good_cases()
        self.assertEqual(len(wanted), 21)
        self.assertEqual(
            sorted(case["id"] for case in self.cases if "refused" not in case),
            sorted(wanted),
        )
        for identifier, (name, fields) in wanted.items():
            with self.subTest(identifier):
                case = self.by_id[identifier]
                self.assertEqual((case["label"], case["input"]), (name, fields))

    def test_one_byte_short_and_one_long(self):
        for name, origin in LAST_LENGTH_ORIGINS.items():
            with self.subTest(name):
                found = self.refused(name, origin)
                self.assertEqual(
                    [why for changed, why in found if changed == {"missingBytes": "1"}],
                    ["length"],
                )
                [(extra, why)] = [entry for entry in found if "extraBytes" in entry[0]]
                self.assertEqual((list(extra), why), (["extraBytes"], "length"))
                self.assertRegex(extra["extraBytes"], "^0x[0-9a-f]{2}$")

    def test_each_changed_byte(self):
        for (name, origin), wanted_rows in LAST_CHANGED_BYTES.items():
            found = self.refused(name, origin)
            for offset, value, reason in wanted_rows:
                with self.subTest(origin, offset=offset, value=value):
                    wanted = {"changedByte": {"offset": str(offset), "value": value}}
                    self.assertEqual(
                        [why for changed, why in found if changed == wanted], [reason]
                    )

    def list_changes(self) -> list[tuple[str, str, dict]]:
        """The four other lengths of a list: the name, `madeFrom` and the change."""
        one = self.published("first-list-1")["addresses"][0]["address"]
        added = self.published("list-update-1-and-1")["additions"][0]["address"]
        return [
            ("ListCreated", "list-created-1", {"addresses": []}),
            ("ListCreated", "list-created-1", {"addresses": [{"address": one + "ff"}]}),
            ("ListUpdated", "list-updated-addition", {"additions": []}),
            (
                "ListUpdated",
                "list-updated-addition",
                {"additions": [{"address": added + "ff"}]},
            ),
        ]

    def test_the_other_lengths_of_a_list(self):
        for name, origin, change in self.list_changes():
            with self.subTest(origin, change=change):
                found = self.refused(name, origin)
                self.assertEqual(
                    [why for changed, why in found if changed == change], ["length"]
                )

    def test_no_other_refused_case_of_the_eleven_names(self):
        changed = sum(len(wanted) for wanted in LAST_CHANGED_BYTES.values())
        counts = (2 * len(LAST_LENGTH_ORIGINS), changed, len(self.list_changes()))
        self.assertEqual(counts, (22, 49, 4))
        self.assertEqual(sum("refused" in case for case in self.cases), sum(counts))


class TransactionsFile(RoundFile):
    """inputs-transactions.json, with every test that the other waiting files have."""

    NAME = "inputs-transactions.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.transactions = None

    def new_cases(self, *cases) -> dict:
        self.transactions = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.transactions

    def write(self):
        super().write()
        if self.transactions is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.transactions))


# SIE-700, "Fields": what a transaction 0x0801 holds for each of the four type codes of
# ADR-101 section 11, here with made-up values. No two of them are equal, except the asset
# and the change note hash of the two lines, which the ADR makes equal.
TRANSACTION_HEAD = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "noteTreeRoot": "0xa0a1",
}
MADE_UP_LINES = [
    {
        "withdrawalTag": "0x1011",
        "marker": "0x2021",
        "share": "500",
        "asset": "1",
        "receiver": "0x4041",
        "quickFee": "12",
        "payoutTip": "34",
        "changeNoteHash": "0x6061",
    },
    {
        "withdrawalTag": "0xc0c1",
        "marker": "0xe0e1",
        "share": "700",
        "asset": "1",
        "receiver": "0x5455",
        "quickFee": "56",
        "payoutTip": "78",
        "changeNoteHash": "0x6061",
    },
]
TRANSACTION_OWN = {
    "0x0001": {
        "marker": "0x2021",
        "noteHash0": "0x4041",
        "noteHash1": "0x6061",
        "message0": "0x0203",
        "message1": "0x8081",
        "unitsPerCredit": "9",
    },
    "0x0002": {
        "lowerMarker": "0x2021",
        "higherMarker": "0x4041",
        "noteHash": "0x6061",
        "message": "0x8081",
        "unitsPerCredit": "9",
    },
    "0x0003": {"lines": MADE_UP_LINES[:1], "message": "0x8081"},
    "0x0004": {"lines": MADE_UP_LINES, "message": "0x8081"},
}
TYPE_CODES = ["0x0001", "0x0002", "0x0003", "0x0004"]
LINE_FIELDS = [
    "withdrawalTag",
    "marker",
    "share",
    "asset",
    "receiver",
    "quickFee",
    "payoutTip",
    "changeNoteHash",
]
# SIE-700, comment of 20:55 UTC on 1 January 2027: the field that the two length cases of
# each type change. In a withdrawal it is a field of the last line.
LENGTH_FIELDS = {
    "0x0001": "message0",
    "0x0002": "noteHash",
    "0x0003": "withdrawalTag",
    "0x0004": "receiver",
}
MADE_UP_PROOF = {"plonky3Proof": "0x1011", "longfellowProof": "0x2021"}
PROOF_LENGTHS = ["plonky3Length", "longfellowLength"]


def transaction(code: str) -> dict:
    """The fields of a good transaction of this type."""
    return copy.deepcopy({**TRANSACTION_HEAD, "typeCode": code, **TRANSACTION_OWN[code]})


def made_up_transaction_cases() -> list:
    """What the check asks of 0x0801 and 0x0802: of each type a good case, and the same one
    byte short and one byte long, and a good proof part. A good transaction has its type
    code as its id."""
    cases = []
    for code in TYPE_CODES:
        cases.append({"id": code, "label": "0x0801", "input": transaction(code)})
        field = LENGTH_FIELDS[code]
        # Every made-up value has two bytes.
        for word, value in (("short", "0x10"), ("long", "0x101112")):
            fields = transaction(code)
            held = fields["lines"][-1] if "lines" in fields else fields
            held[field] = value
            cases.append(
                {
                    "id": f"{code}-{word}",
                    "label": "0x0801",
                    "input": fields,
                    "refused": "length",
                    "madeFrom": code,
                }
            )
    cases.append({"id": "proof", "label": "0x0802", "input": dict(MADE_UP_PROOF)})
    return cases


class Transactions(Made):
    """The made-up cases of the transaction and the proof part, in the file where they
    wait."""

    NAME = "inputs-transactions.json"

    def setUp(self):
        super().setUp()
        self.labels += [label("0x0801", None), label("0x0802", None)]
        self.transactions = {
            "interfaceVersion": "0x0100",
            "cases": made_up_transaction_cases(),
        }

    def write(self):
        super().write()
        (self.folder / self.NAME).write_text(json.dumps(self.transactions))

    def waiting(self, identifier: str) -> dict:
        return next(c for c in self.transactions["cases"] if c["id"] == identifier)

    def remove(self, *identifiers: str):
        self.transactions["cases"] = [
            case for case in self.transactions["cases"] if case["id"] not in identifiers
        ]

    def change(self, identifier: str, alter):
        """Alters the input of a good case and of the refused cases made from it."""
        for case in self.transactions["cases"]:
            if identifier in (case["id"], case.get("madeFrom")):
                alter(case["input"])

    def add(self, fields: dict, number: str = "0x0801"):
        """A further good case m."""
        self.transactions["cases"].append({"id": "m", "label": number, "input": fields})

    def refuse(self, origin: str, reason: str, alter):
        """A refused case z: the input of `origin`, altered."""
        good = self.waiting(origin)
        fields = copy.deepcopy(good["input"])
        alter(fields)
        self.transactions["cases"].append(
            {
                "id": "z",
                "label": good["label"],
                "input": fields,
                "refused": reason,
                "madeFrom": origin,
            }
        )


class TheFourTypes(Transactions):
    """Label 0x0801 is one layout for each of the four type codes, and labels.json gives
    it no length: each type still needs a good case, one a byte short and one a byte long."""

    def test_the_type_codes_and_fields_of_the_check_are_those_of_the_issue(self):
        self.assertEqual(list(check.TRANSACTION_FIELDS), TYPE_CODES)
        for code in TYPE_CODES:
            with self.subTest(code):
                wanted = transaction(code)
                self.assertEqual(set(check.TRANSACTION_FIELDS[code]), set(wanted))
                self.assertEqual(len(check.TRANSACTION_FIELDS[code]), len(wanted))
        self.assertEqual(sorted(check.LINE_FIELDS), sorted(LINE_FIELDS))

    def test_the_made_up_cases_pass(self):
        self.assertEqual(self.found(), [])

    def test_neither_label_is_on_the_later_round_list(self):
        for number in ("0x0801", "0x0802"):
            self.assertNotIn(number, check.LATER_ROUNDS)

    def test_a_type_without_a_case(self):
        for code in TYPE_CODES:
            with self.subTest(code):
                self.setUp()
                self.remove(code, f"{code}-short", f"{code}-long")
                self.assert_only(f"label 0x0801 with type code {code} has no good case")

    def test_a_type_with_refused_cases_only(self):
        for code in TYPE_CODES:
            with self.subTest(code):
                self.setUp()
                self.remove(code)
                self.assert_only(f"label 0x0801 with type code {code} has no good case")

    def test_a_type_without_its_short_or_its_long_case(self):
        for code in TYPE_CODES:
            for word in ("short", "long"):
                with self.subTest(code, word=word):
                    self.setUp()
                    self.remove(f"{code}-{word}")
                    self.assert_only(
                        f"label 0x0801 with type code {code} has no refused case "
                        f"that is one byte too {word}"
                    )

    def test_a_proof_part_without_a_case(self):
        self.remove("proof")
        self.assert_only("label 0x0802 has no good case")

    def test_a_type_code_that_is_shorter_or_longer_does_not_count(self):
        # Such a case belongs to no type, as a case with another action code does.
        for word, code in (("short", "0x00"), ("long", "0x000100")):
            with self.subTest(word):
                self.setUp()
                self.waiting(f"0x0001-{word}")["input"] = {
                    **transaction("0x0001"),
                    "typeCode": code,
                }
                self.assert_only(
                    f"label 0x0801 with type code 0x0001 has no refused case "
                    f"that is one byte too {word}"
                )

    def test_a_good_case_with_a_code_outside_the_list(self):
        for code in ("0x0000", "0x0005"):
            with self.subTest(code):
                self.setUp()
                self.add({**transaction("0x0001"), "typeCode": code})
                self.assert_only(
                    "case m: a good case of label 0x0801 has a type code of the list, "
                    f"not {code!r}"
                )

    def test_a_good_case_without_a_type_code(self):
        fields = transaction("0x0001")
        del fields["typeCode"]
        self.add(fields)
        self.assert_only(
            "case m: a good case of label 0x0801 has a type code of the list, not None"
        )

    def test_a_refused_case_with_a_code_outside_the_list_passes(self):
        for code in ("0x0000", "0x0005"):
            with self.subTest(code):
                self.setUp()
                self.refuse(
                    "0x0001", "unknown-code", lambda fields: fields.update(typeCode=code)
                )
                self.assertEqual(self.found(), [])


class FieldsOfAType(Transactions):
    """A case of 0x0801 whose type code is on the list has exactly the fields of its type,
    good or refused."""

    LINE = "each line of a withdrawal holds the eight fields of a line 0x0302 and nothing else"

    def extra(self, code: str, name: str, identifier: str = "m") -> str:
        return (
            f"case {identifier}: a case of label 0x0801 with type code {code} has the "
            f"field {name}, which that type does not have"
        )

    def number_of_lines(self, code: str) -> str:
        words = {"0x0003": "one line", "0x0004": "two lines"}[code]
        return f"case m: a withdrawal with type code {code} has exactly {words} in lines"

    def test_a_missing_field(self):
        for code in TYPE_CODES:
            for name in transaction(code):
                if name == "typeCode":
                    continue
                with self.subTest(code, field=name):
                    self.setUp()
                    fields = transaction(code)
                    del fields[name]
                    self.add(fields)
                    self.assert_only(
                        f"case m: a case of label 0x0801 with type code {code} "
                        f"has no field {name}"
                    )

    def test_an_extra_field(self):
        for code in TYPE_CODES:
            with self.subTest(code):
                self.setUp()
                self.add({**transaction(code), "salt": "0x7071"})
                self.assert_only(self.extra(code, "salt"))

    def test_a_field_of_another_type(self):
        for code, name, value in (
            ("0x0001", "message", "0x7071"),
            ("0x0002", "noteHash0", "0x7071"),
            ("0x0002", "marker", "0x7071"),
            ("0x0003", "unitsPerCredit", "9"),
            ("0x0004", "marker", "0x7071"),
        ):
            with self.subTest(code, field=name):
                self.setUp()
                self.add({**transaction(code), name: value})
                self.assert_only(self.extra(code, name))

    def test_an_extra_field_in_a_refused_case(self):
        for code in TYPE_CODES:
            with self.subTest(code):
                self.setUp()
                self.refuse(code, "leftover", lambda fields: fields.update(extraBytes="0xff"))
                self.assert_only(self.extra(code, "extraBytes", "z"))

    def test_lines_in_a_transfer_or_a_merge(self):
        for code in ("0x0001", "0x0002"):
            with self.subTest(code):
                self.setUp()
                self.add({**transaction(code), "lines": copy.deepcopy(MADE_UP_LINES[:1])})
                self.assert_only(self.extra(code, "lines"))

    def test_the_number_of_lines(self):
        third = {**MADE_UP_LINES[1], "withdrawalTag": "0x7071", "marker": "0xf0f1"}
        for code, wanted in (("0x0003", 1), ("0x0004", 2)):
            for number in (0, 1, 2, 3):
                with self.subTest(code, lines=number):
                    self.setUp()
                    lines = copy.deepcopy([*MADE_UP_LINES, third][:number])
                    self.add({**transaction(code), "lines": lines})
                    if number == wanted:
                        self.assertEqual(self.found(), [])
                    else:
                        self.assert_only(self.number_of_lines(code))

    def test_one_line_that_is_not_in_a_list(self):
        self.add({**transaction("0x0003"), "lines": dict(MADE_UP_LINES[0])})
        self.assert_only(self.number_of_lines("0x0003"))

    def test_a_line_without_one_of_its_fields(self):
        for code in ("0x0003", "0x0004"):
            for name in LINE_FIELDS:
                with self.subTest(code, field=name):
                    self.setUp()
                    fields = transaction(code)
                    del fields["lines"][-1][name]
                    self.add(fields)
                    self.assert_only(f"case m: {self.LINE}")

    def test_a_line_with_another_field(self):
        for name, value in (("salt", "0x7071"), ("message", "0x7071"), ("amount", "9")):
            with self.subTest(name):
                self.setUp()
                fields = transaction("0x0004")
                fields["lines"][0][name] = value
                self.add(fields)
                self.assert_only(f"case m: {self.LINE}")

    def test_a_line_with_another_field_in_a_refused_case(self):
        self.refuse("0x0004", "order", lambda fields: fields["lines"][1].update(salt="0x7071"))
        self.assert_only(f"case z: {self.LINE}")


class ProofLengths(Transactions):
    """The programs work out both lengths of a proof part. Only a refused case of 0x0802
    gives one, at the top of its input."""

    def only(self, identifier: str, name: str) -> str:
        return f"case {identifier}: field {name} is only for a refused case of label 0x0802"

    def test_in_a_refused_proof_part_passes(self):
        for name in PROOF_LENGTHS:
            with self.subTest(name):
                self.setUp()
                self.refuse("proof", "length", lambda fields: fields.update({name: "3"}))
                self.assertEqual(self.found(), [])

    def test_in_a_good_proof_part(self):
        for name in PROOF_LENGTHS:
            with self.subTest(name):
                self.setUp()
                self.add({**MADE_UP_PROOF, name: "2"}, "0x0802")
                self.assert_only(self.only("m", name))

    def test_in_a_case_of_another_label(self):
        # Case e is good and case b is refused.
        for identifier in ("e", "b"):
            for name in PROOF_LENGTHS:
                with self.subTest(identifier, field=name):
                    self.setUp()
                    self.case(identifier)["input"][name] = "2"
                    self.assert_only(self.only(identifier, name))

    def test_below_the_top_of_the_input(self):
        for name in PROOF_LENGTHS:
            with self.subTest(name):
                self.setUp()
                self.refuse(
                    "proof", "length", lambda fields: fields.update(lines=[{name: "3"}])
                )
                self.assert_only(
                    f"case z: field {name} does not stand at the top of the input"
                )


class TheTwoReasonsOfRound3(Transactions):
    """`lines-differ` is a reason of the transaction 0x0801 only, and `asset` one of the
    number 0x0108 only."""

    def refuse_number(self, reason: str):
        """A refused case g of 0x0108: case d with another asset."""
        self.inputs["cases"].append(
            {
                "id": "g",
                "label": "0x0108",
                "input": {**self.case("d")["input"], "asset": "3"},
                "refused": reason,
                "madeFrom": "d",
            }
        )

    def test_lines_differ_in_a_transaction_passes(self):
        self.refuse(
            "0x0004", "lines-differ", lambda fields: fields["lines"][1].update(asset="2")
        )
        self.assertEqual(self.found(), [])

    def test_asset_in_a_number_of_a_note_passes(self):
        self.refuse_number("asset")
        self.assertEqual(self.found(), [])

    def test_lines_differ_in_a_case_of_another_label(self):
        only = "the reason lines-differ is only for a case of label 0x0801"
        self.case("b")["refused"] = "lines-differ"
        self.assert_only(f"case b: {only}")
        self.setUp()
        self.refuse_number("lines-differ")
        self.assert_only(f"case g: {only}")
        self.setUp()
        self.refuse("proof", "lines-differ", lambda fields: fields.update(extraBytes="0xff"))
        self.assert_only(f"case z: {only}")

    def test_asset_in_a_case_of_another_label(self):
        only = "the reason asset is only for a case of label 0x0108"
        self.case("b")["refused"] = "asset"
        self.assert_only(f"case b: {only}")
        for identifier in ("0x0003-short", "0x0004-long"):
            with self.subTest(identifier):
                self.setUp()
                self.waiting(identifier)["refused"] = "asset"
                self.assert_only(f"case {identifier}: {only}")


class EqualValuesOfATransaction(Transactions):
    """A good case with all its values different is asked of each type, over the top of the
    input and over every line. The asset and the change note hash of the two lines are
    exempt against each other, and against nothing else."""

    def lacks(self, code: str, kind: str) -> str:
        return (
            f"label 0x0801 with type code {code} has no good case "
            f"with all its {kind} fields different"
        )

    def in_line(self, code: str, line: int, kind: str, **change: str):
        """Changes one line of the good case of this type and of the cases made from it,
        and asks that no good case of the type is left with all its values different."""
        with self.subTest(code, line=line, change=change):
            self.setUp()
            self.change(code, lambda fields: fields["lines"][line].update(change))
            self.assert_only(self.lacks(code, kind))

    def test_two_equal_numbers_at_the_top(self):
        for code in ("0x0001", "0x0002"):
            with self.subTest(code):
                self.setUp()
                self.change(code, lambda fields: fields.update(unitsPerCredit="32768"))
                self.assert_only(self.lacks(code, "number"))

    def test_two_equal_byte_strings_at_the_top(self):
        for code, change in (
            ("0x0001", {"noteHash1": "0x2021"}),
            ("0x0002", {"higherMarker": "0x2021"}),
            ("0x0003", {"message": "0xa0a1"}),
            ("0x0004", {"message": "0xa0a1"}),
        ):
            with self.subTest(code):
                self.setUp()
                self.change(code, lambda fields: fields.update(change))
                self.assert_only(self.lacks(code, "hex"))

    def test_two_equal_numbers_inside_one_line(self):
        self.in_line("0x0003", 0, "number", payoutTip="12")
        self.in_line("0x0004", 0, "number", payoutTip="12")
        self.in_line("0x0004", 1, "number", share="56")

    def test_two_equal_byte_strings_inside_one_line(self):
        self.in_line("0x0003", 0, "hex", marker="0x4041")
        self.in_line("0x0004", 0, "hex", marker="0x4041")
        self.in_line("0x0004", 1, "hex", withdrawalTag="0xe0e1")

    def test_two_equal_numbers_between_the_two_lines(self):
        self.in_line("0x0004", 1, "number", share="500")
        self.in_line("0x0004", 1, "number", quickFee="34")

    def test_two_equal_byte_strings_between_the_two_lines(self):
        self.in_line("0x0004", 1, "hex", marker="0x2021")
        self.in_line("0x0004", 1, "hex", withdrawalTag="0x2021")

    def test_a_number_of_a_line_equal_to_one_at_the_top(self):
        self.in_line("0x0003", 0, "number", share="32768")
        self.in_line("0x0004", 0, "number", share="32768")
        self.in_line("0x0004", 1, "number", payoutTip="32768")

    def test_a_byte_string_of_a_line_equal_to_one_at_the_top(self):
        self.in_line("0x0003", 0, "hex", marker="0xa0a1")
        self.in_line("0x0004", 0, "hex", marker="0x8081")
        self.in_line("0x0004", 1, "hex", withdrawalTag="0x0100")

    def test_asset_and_change_note_hash_are_equal_in_both_lines_and_pass(self):
        first, second = self.waiting("0x0004")["input"]["lines"]
        self.assertEqual(
            (first["asset"], first["changeNoteHash"]),
            (second["asset"], second["changeNoteHash"]),
        )
        self.assertEqual(self.found(), [])

    def test_the_asset_of_both_lines_equal_to_another_number(self):
        self.in_line("0x0004", 0, "number", share="1")
        self.in_line("0x0004", 1, "number", payoutTip="1")

    def test_the_change_note_hash_of_both_lines_equal_to_another_byte_string(self):
        self.in_line("0x0004", 0, "hex", marker="0x6061")
        self.in_line("0x0004", 1, "hex", withdrawalTag="0x6061")
        with self.subTest("the message"):
            self.setUp()
            self.change("0x0004", lambda fields: fields.update(message="0x6061"))
            self.assert_only(self.lacks("0x0004", "hex"))

    def test_an_asset_or_a_change_note_hash_of_one_line_alone_counts_too(self):
        # The two differ between the lines here, so each stands for itself.
        self.in_line("0x0004", 1, "number", asset="12")
        self.in_line("0x0004", 1, "hex", changeNoteHash="0x2021")
        self.in_line("0x0004", 0, "number", asset="78")
        self.in_line("0x0004", 0, "hex", changeNoteHash="0xe0e1")

    def test_one_good_case_with_all_different_is_enough(self):
        for code in ("0x0003", "0x0004"):
            with self.subTest(code):
                self.setUp()
                self.change(code, lambda fields: fields["lines"][0].update(payoutTip="12"))
                self.add(transaction(code))
                self.assertEqual(self.found(), [])


class ReservedNumbers(Made):
    """ADR-113 point 6 keeps the numbers 2^40 to 2^40 + 2^39 - 1 free, so no case of
    0x0108 has one, good or refused."""

    FIRST, LAST = 2**40, 2**40 + 2**39 - 1

    def kept_free(self, identifier: str, number: int) -> str:
        return (
            f"case {identifier}: depositNumber {number} is in the range 2^40 to "
            "2^40 + 2^39 - 1, which ADR-113 keeps free"
        )

    def good(self, number: int):
        """Case d, the good case of 0x0108, with this number."""
        self.case("d")["input"]["depositNumber"] = str(number)

    def refuse(self, number: int):
        """A refused case g: case d with this number."""
        self.inputs["cases"].append(
            {
                "id": "g",
                "label": "0x0108",
                "input": {**self.case("d")["input"], "depositNumber": str(number)},
                "refused": "deposit-number",
                "madeFrom": "d",
            }
        )

    def test_the_ends_of_the_range_are_those_of_the_adr(self):
        self.assertEqual((self.FIRST, self.LAST), (1099511627776, 1649267441663))

    def test_both_ends_in_a_good_case(self):
        for number in (self.FIRST, self.LAST):
            with self.subTest(number):
                self.setUp()
                self.good(number)
                self.assert_only(self.kept_free("d", number))

    def test_both_ends_in_a_refused_case(self):
        for number in (self.FIRST, self.LAST):
            with self.subTest(number):
                self.setUp()
                self.refuse(number)
                self.assert_only(self.kept_free("g", number))

    def test_the_numbers_beside_the_range_pass(self):
        for number in (self.FIRST - 1, self.LAST + 1):
            for put in (self.good, self.refuse):
                with self.subTest(number, put=put.__name__):
                    self.setUp()
                    put(number)
                    self.assertEqual(self.found(), [])


class Statement(Transactions):
    """A program works the statement of a transaction out, so no file of inputs holds
    `statement`, as none holds `signed`."""

    def test_in_a_case_of_inputs_json(self):
        self.case("e")["statement"] = "0x22"
        self.assert_only("case e: statement is not allowed in inputs.json")

    def test_in_an_input_of_inputs_json(self):
        self.case("e")["input"]["statement"] = "0x22"
        self.assert_only("case e: statement is not allowed in inputs.json")

    def test_in_a_case_of_a_waiting_file(self):
        self.waiting("0x0001")["statement"] = "0x22"
        self.assert_only(f"case 0x0001: statement is not allowed in {self.NAME}")

    def test_in_an_input_of_a_waiting_file(self):
        self.waiting("0x0001")["input"]["statement"] = "0x22"
        self.assert_only(f"case 0x0001: statement is not allowed in {self.NAME}")

    def test_in_a_line_of_a_waiting_file(self):
        self.waiting("0x0004")["input"]["lines"][1]["statement"] = "0x22"
        self.assert_only(f"case 0x0004: statement is not allowed in {self.NAME}")


# SIE-700, "Good cases" and "Refused cases", with the choices of its comments of 19:02 and
# 20:55 UTC on 1 January 2027. The values are patterns.
ZERO_MESSAGE = "0x" + "00" * 128
TX_HEAD = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "noteTreeRoot": pattern(0xA0, 32),
}
TX_LINES = [
    {
        "withdrawalTag": pattern(0x00, 32),
        "marker": pattern(0x20, 32),
        "share": "5000000",
        "asset": "1",
        "receiver": pattern(0x40, 20),
        "quickFee": "12000",
        "payoutTip": "3400",
        "changeNoteHash": pattern(0x60, 32),
    },
    {
        "withdrawalTag": pattern(0xC0, 32),
        "marker": pattern(0xE0, 32),
        "share": "8000000",
        "asset": "1",
        "receiver": pattern(0x54, 20),
        "quickFee": "560000",
        "payoutTip": "7800",
        "changeNoteHash": pattern(0x60, 32),
    },
]
# ADR-113 point 1 with SIE-267 rule 44: a rate, and the highest one.
TX_RATE = "1234567890123456789"
TX_HIGHEST_RATE = "10000000000000000000000"
# A marker below the one that must be the lower of two, which is pattern(0x20, 32).
TX_LOWER_MARKER = pattern(0x10, 32)
# ADR-101 section 11 and section 5: the bytes of each value of a body. The fee rate is in
# the statement only.
TX_BYTES = {
    "interfaceVersion": 2,
    "typeCode": 2,
    "generation": 2,
    "noteTreeRoot": 32,
    "marker": 32,
    "noteHash0": 32,
    "noteHash1": 32,
    "message0": 128,
    "message1": 128,
    "lowerMarker": 32,
    "higherMarker": 32,
    "noteHash": 32,
    "message": 128,
    "withdrawalTag": 32,
    "share": 12,
    "asset": 8,
    "receiver": 20,
    "quickFee": 12,
    "payoutTip": 12,
    "changeNoteHash": 32,
}
TX_NUMBERS = ("generation", "share", "asset", "quickFee", "payoutTip")
BODY_BYTES = {"0x0001": 390, "0x0002": 262, "0x0003": 326, "0x0004": 486}
# The published case that two refused cases of 0x0108 are made from.
NUMBER_DEPOSIT_0001 = {"asset": "1", "depositNumber": "1", "generation": "32768"}


def in_last_line(fields: dict, **change: str) -> dict:
    """The one change of a refused case that alters the last line of a withdrawal."""
    lines = copy.deepcopy(fields["lines"])
    lines[-1].update(change)
    return {"lines": lines}


def without_change_note(fields: dict) -> dict:
    lines = [{**line, "changeNoteHash": ZERO_HASH} for line in fields["lines"]]
    return {**fields, "lines": lines, "message": ZERO_MESSAGE}


def good_cases_of_round_3() -> dict:
    """Each good case of the issue by its id, as its label and its input."""
    transfer = {
        **TX_HEAD,
        "typeCode": "0x0001",
        "marker": pattern(0x20, 32),
        "noteHash0": pattern(0x40, 32),
        "noteHash1": pattern(0x60, 32),
        "message0": pattern(0x00, 128),
        "message1": pattern(0x80, 128),
        "unitsPerCredit": TX_RATE,
    }
    merge = {
        **TX_HEAD,
        "typeCode": "0x0002",
        "lowerMarker": pattern(0x20, 32),
        "higherMarker": pattern(0x40, 32),
        "noteHash": pattern(0x60, 32),
        "message": pattern(0x80, 128),
        "unitsPerCredit": TX_RATE,
    }
    one_note = {
        **TX_HEAD,
        "typeCode": "0x0003",
        "lines": copy.deepcopy(TX_LINES[:1]),
        "message": pattern(0x80, 128),
    }
    two_notes = {**one_note, "typeCode": "0x0004", "lines": copy.deepcopy(TX_LINES)}
    # Comment of 19:02 UTC: without a change note the second line has no fee and no tip.
    two_notes_no_change = without_change_note(two_notes)
    two_notes_no_change["lines"][1].update(quickFee="0", payoutTip="0")
    transactions = {
        "transaction-transfer": transfer,
        "transaction-transfer-highest-rate": {**transfer, "unitsPerCredit": TX_HIGHEST_RATE},
        "transaction-merge": merge,
        "transaction-withdrawal-1-note": one_note,
        "transaction-withdrawal-1-note-no-change": without_change_note(one_note),
        "transaction-withdrawal-2-notes": two_notes,
        "transaction-withdrawal-2-notes-no-change": two_notes_no_change,
    }
    proofs = {
        "proof-two-short-proofs": {
            "plonky3Proof": pattern(0x00, 5),
            "longfellowProof": pattern(0x10, 3),
        },
        "proof-300-bytes": {
            "plonky3Proof": "0x" + bytes(place % 256 for place in range(300)).hex(),
            "longfellowProof": pattern(0x80, 7),
        },
    }
    # ADR-113 point 6: the first and the last number of a released entry and of a payment
    # from a reserve, the last of reserve 0 and the first of reserve 1.
    numbers = {
        "number-entry-first": 2**32 + 1,
        "number-entry-last": 2**33 - 1,
        "number-reserve-0-first": 2**48 + 1,
        "number-reserve-0-last": 2**48 + 2**32 - 1,
        "number-reserve-1-first": 2**48 + 2**32 + 1,
        "number-reserve-last": 2**48 + 2**47 - 1,
    }
    found = {identifier: ("0x0801", fields) for identifier, fields in transactions.items()}
    found.update({identifier: ("0x0802", fields) for identifier, fields in proofs.items()})
    for identifier, number in numbers.items():
        fields = {"asset": "0", "depositNumber": str(number), "generation": "32768"}
        found[identifier] = ("0x0108", fields)
    return found


def refused_cases_of_round_3(good: dict) -> dict:
    """Each refused case of the issue by its id, as its reason, the case it is made from
    and its one change."""
    found = {}
    transfer, merge = "transaction-transfer", "transaction-merge"
    one_note, two_notes = "transaction-withdrawal-1-note", "transaction-withdrawal-2-notes"
    # One byte short and one byte long, in another field for each type.
    for origin, field in ((transfer, "message0"), (merge, "noteHash")):
        value = good[origin][1][field]
        found[f"{origin}-short"] = ("length", origin, {field: value[:-2]})
        found[f"{origin}-long"] = ("length", origin, {field: value + "ff"})
    for origin, field in ((one_note, "withdrawalTag"), (two_notes, "receiver")):
        fields = good[origin][1]
        value = fields["lines"][-1][field]
        for word, wrong in (("short", value[:-2]), ("long", value + "ff")):
            change = in_last_line(fields, **{field: wrong})
            found[f"{origin}-{word}"] = ("length", origin, change)
    for identifier, code in (("transaction-type-0", "0x0000"), ("transaction-type-5", "0x0005")):
        found[identifier] = ("unknown-code", transfer, {"typeCode": code})
    found["transaction-version"] = ("version", transfer, {"interfaceVersion": "0x0101"})
    second = good[two_notes][1]
    for word, marker in (("lower", TX_LOWER_MARKER), ("equal", pattern(0x20, 32))):
        found[f"{merge}-marker-{word}"] = ("order", merge, {"higherMarker": marker})
        found[f"{two_notes}-marker-{word}"] = (
            "order",
            two_notes,
            in_last_line(second, marker=marker),
        )
    # Comment of 20:55 UTC: the share becomes quick fee + tip - 1, so the fee keeps its digits.
    above = str(560000 + 7800 - 1)
    for word, reason, change in (
        ("other-asset", "lines-differ", {"asset": "2"}),
        ("other-change-note", "lines-differ", {"changeNoteHash": pattern(0x70, 32)}),
        ("fees-above-share", "fee-above-share", {"share": above}),
        ("fee-digits", "digits", {"quickFee": "561000"}),
    ):
        found[f"{two_notes}-{word}"] = (reason, two_notes, in_last_line(second, **change))
    for origin in (f"{one_note}-no-change", f"{two_notes}-no-change"):
        for word, message in (
            ("first", "0x01" + "00" * 127),
            ("last", "0x" + "00" * 127 + "01"),
        ):
            found[f"{origin}-message-{word}-byte"] = (
                "message-not-zero",
                origin,
                {"message": message},
            )
    found[f"{two_notes}-no-change-share-zero"] = (
        "share-zero",
        f"{two_notes}-no-change",
        in_last_line(good[f"{two_notes}-no-change"][1], share="0"),
    )
    proof = "proof-two-short-proofs"
    found["proof-longfellow-length-one-more"] = ("length", proof, {"longfellowLength": "4"})
    found["proof-plonky3-length-highest"] = ("length", proof, {"plonky3Length": "4294967295"})
    found["proof-leftover"] = ("leftover", proof, {"extraBytes": "0xff"})
    deposit, entry = "number-deposit-0001", "number-entry-first"
    found["number-deposit-0"] = ("deposit-number", deposit, {"depositNumber": "0"})
    found["number-deposit-asset-0"] = ("asset", deposit, {"asset": "0"})
    found["number-entry-2-32"] = ("deposit-number", entry, {"depositNumber": str(2**32)})
    found["number-entry-asset-1"] = ("asset", entry, {"asset": "1"})
    return found


class TheCommittedTransactionCases(unittest.TestCase):
    """The cases of SIE-700, while they wait and once they stand in inputs.json."""

    def setUp(self):
        cases = []
        for name in ("inputs.json", "inputs-transactions.json"):
            if (check.VECTORS / name).exists():
                cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.cases = cases
        self.by_id = {case["id"]: case for case in cases}
        self.good = good_cases_of_round_3()
        self.refused = refused_cases_of_round_3(self.good)
        # Every case that a refused one is made from, as its label and its input.
        self.origins = {**self.good, "number-deposit-0001": ("0x0108", NUMBER_DEPOSIT_0001)}

    def transactions(self) -> list[dict]:
        """The inputs of the good cases of 0x0801, as the files hold them."""
        return [
            self.by_id[identifier]["input"]
            for identifier, (number, _) in self.good.items()
            if number == "0x0801"
        ]

    def test_there_are_15_good_and_31_refused_cases(self):
        self.assertEqual((len(self.good), len(self.refused)), (15, 31))
        self.assertEqual(
            Counter(reason for reason, _, _ in self.refused.values()),
            {
                "length": 10,
                "unknown-code": 2,
                "version": 1,
                "order": 4,
                "lines-differ": 2,
                "message-not-zero": 4,
                "share-zero": 1,
                "fee-above-share": 1,
                "digits": 1,
                "leftover": 1,
                "deposit-number": 2,
                "asset": 2,
            },
        )

    def test_the_good_cases(self):
        for identifier, (number, fields) in self.good.items():
            with self.subTest(identifier):
                self.assertEqual(
                    self.by_id[identifier],
                    {"id": identifier, "label": number, "input": fields},
                )

    def test_the_refused_cases(self):
        self.assertEqual(self.by_id["number-deposit-0001"]["input"], NUMBER_DEPOSIT_0001)
        for identifier, (reason, origin, change) in self.refused.items():
            number, fields = self.origins[origin]
            with self.subTest(identifier):
                self.assertEqual(
                    self.by_id[identifier],
                    {
                        "id": identifier,
                        "label": number,
                        "input": {**fields, **change},
                        "refused": reason,
                        "madeFrom": origin,
                    },
                )

    def test_no_other_case_of_the_transaction_and_the_proof_part(self):
        labels = {identifier: number for identifier, (number, _) in self.good.items()}
        for identifier, (_, origin, _) in self.refused.items():
            labels[identifier] = self.origins[origin][0]
        wanted = [
            identifier
            for identifier, number in labels.items()
            if number in ("0x0801", "0x0802")
        ]
        # 7 good and 24 refused transactions, 2 good and 3 refused proof parts.
        self.assertEqual(len(wanted), 36)
        self.assertEqual(
            sorted(c["id"] for c in self.cases if c["label"] in ("0x0801", "0x0802")),
            sorted(wanted),
        )

    def test_each_value_of_a_body_has_its_bytes(self):
        for fields in self.transactions():
            values = [pair for pair in values_in(fields) if pair[0] != "unitsPerCredit"]
            with self.subTest(fields["typeCode"]):
                self.assertEqual(
                    sum(TX_BYTES[name] for name, _ in values), BODY_BYTES[fields["typeCode"]]
                )
                for name, value in values:
                    if name in TX_NUMBERS:
                        self.assertLess(int(value), 256 ** TX_BYTES[name], name)
                    else:
                        self.assertEqual(len(value), 2 + 2 * TX_BYTES[name], name)

    def test_every_good_transaction_keeps_the_plain_checks_of_the_adr(self):
        for fields in self.transactions():
            lines = fields.get("lines", [])
            with self.subTest(fields["typeCode"]):
                if "lowerMarker" in fields:
                    self.assertLess(
                        int(fields["lowerMarker"], 16), int(fields["higherMarker"], 16)
                    )
                if "unitsPerCredit" in fields:
                    # SIE-267 rule 44: never below 0.001 SIETCH or above 10,000.
                    self.assertGreaterEqual(int(fields["unitsPerCredit"]), 10**15)
                    self.assertLessEqual(int(fields["unitsPerCredit"]), 10**22)
                for line in lines:
                    fee, tip = line["quickFee"], line["payoutTip"]
                    self.assertGreaterEqual(int(line["share"]), 1)
                    self.assertLessEqual(int(fee) + int(tip), int(line["share"]))
                    self.assertLessEqual(len(fee.rstrip("0")), 2)
                    self.assertLessEqual(len(tip.rstrip("0")), 2)
                    self.assertEqual(
                        line["changeNoteHash"] == ZERO_HASH, fields["message"] == ZERO_MESSAGE
                    )
                if len(lines) == 2:
                    first, second = lines
                    self.assertLess(int(first["marker"], 16), int(second["marker"], 16))
                    self.assertEqual(first["asset"], second["asset"])
                    self.assertEqual(first["changeNoteHash"], second["changeNoteHash"])

    def test_one_good_case_of_each_type_has_all_values_different(self):
        numbers = (*TX_NUMBERS, "unitsPerCredit")
        for identifier in (
            "transaction-transfer",
            "transaction-merge",
            "transaction-withdrawal-1-note",
            "transaction-withdrawal-2-notes",
        ):
            values = values_in(self.by_id[identifier]["input"])
            # The ADR makes these two equal in both lines, so each counts once.
            same = [pair for pair in values if pair[0] in ("asset", "changeNoteHash")]
            values = [pair for pair in values if pair not in same] + sorted(set(same))
            self.assertLessEqual(len(set(same)), 2, identifier)
            for kind in (True, False):
                held = [value for name, value in values if (name in numbers) == kind]
                with self.subTest(identifier, numbers=kind):
                    self.assertEqual(len(set(held)), len(held))

    def test_the_numbers_of_a_note_are_those_of_adr_113(self):
        # The ADR writes the ends of its two new ranges in digits.
        found = {
            identifier: fields["depositNumber"]
            for identifier, (number, fields) in self.good.items()
            if number == "0x0108"
        }
        self.assertEqual(
            [
                found[identifier]
                for identifier in (
                    "number-entry-first",
                    "number-entry-last",
                    "number-reserve-0-first",
                    "number-reserve-last",
                )
            ],
            ["4294967297", "8589934591", "281474976710657", "422212465065983"],
        )

    def test_no_case_has_a_number_of_the_reserved_pay_range(self):
        for identifier in (*self.good, *self.refused):
            for name, value in values_in(self.by_id[identifier]["input"]):
                if name == "depositNumber":
                    with self.subTest(identifier):
                        self.assertNotIn(int(value), PAY_RANGE)


class PostedDataFile(RoundFile):
    """inputs-posted-data.json, with every test that the other waiting files have."""

    NAME = "inputs-posted-data.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.posted = None

    def new_cases(self, *cases) -> dict:
        self.posted = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.posted

    def write(self):
        super().write()
        if self.posted is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.posted))


# SIE-734, "Fields": the header of 0x0701 and what a row holds for each of the eight row
# types of ADR-101 section 8, here with made-up values. No two of them are equal, except
# the row types and the parts of a line, which the issue leaves out of that question.
POSTED_HEADER = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "restartNumber": "101",
    "rootHeight": "102",
    "parentRootHash": "0xb0b1",
    "firstSietchBlockNumber": "103",
    "lastSietchBlockNumber": "105",
}
POSTED_OWN = {
    "0x0001": {
        "sietchBlockNumber": "104",
        "sietchBlockHash": "0x1011",
        "ethereumBlockNumber": "106",
    },
    "0x0002": {"marker": "0x1213", "noteHash0": "0x1415", "noteHash1": "0x1617"},
    "0x0003": {"lowerMarker": "0x1819", "higherMarker": "0x1a1b", "noteHash": "0x1c1d"},
    "0x0004": {
        "linePart": "0x0101",
        "withdrawalTag": "0x2021",
        "marker": "0x2223",
        "share": "500",
        "asset": "107",
        "receiver": "0x2425",
        "quickFee": "12",
        "payoutTip": "34",
        "changeNoteHash": "0x2627",
    },
    "0x0005": {
        "linePart": "0x0101",
        "batchNumber": "108",
        "withdrawalTag": "0x3031",
        "marker": "0x3233",
        "share": "700",
        "asset": "109",
        "receiver": "0x3435",
        "quickFee": "56",
        "payoutTip": "78",
        "changeNoteHash": "0x3637",
    },
    "0x0006": {"depositNumber": "110", "noteHash": "0x4041"},
    "0x0007": {"queue": "1", "requestNumber": "111", "marker": "0x4243"},
    "0x0008": {
        "restartNumber": "112",
        "batchNumber": "113",
        "lineIndex": "3",
        "lineId": "0x4445",
    },
}
ROW_TYPES = [f"0x000{number}" for number in range(1, 9)]
LINE_PARTS = ["0x0101", "0x0102", "0x0202"]
MADE_UP_ORDER = {"parentBlockHash": "0x1011", "transactionHash": "0x2021"}


def posted_row(code: str) -> dict:
    return {"rowType": code, **POSTED_OWN[code]}


def posted_data(*codes: str) -> dict:
    """The fields of good posted data with a row of each of these types."""
    return {**POSTED_HEADER, "rows": [posted_row(code) for code in codes]}


def made_up_posted_cases() -> list:
    """What the check asks of 0x0701: a good case with a row of every type, and the same
    one byte short and one byte long."""
    good = {"id": "rows", "label": "0x0701", "input": posted_data(*ROW_TYPES)}
    wrong = [
        {
            "id": f"rows-{word}",
            "label": "0x0701",
            "input": {**posted_data(*ROW_TYPES), "parentRootHash": value},
            "refused": "length",
            "madeFrom": "rows",
        }
        for word, value in (("short", "0xb0"), ("long", "0xb0b1b2"))
    ]
    return [good, *wrong]


class PostedData(Made):
    """The made-up cases of the posted data, in the file where they wait. The good case
    `rows` has the row of type n at place n - 1."""

    NAME = "inputs-posted-data.json"

    def setUp(self):
        super().setUp()
        self.labels.append(label("0x0701", None))
        self.posted = {"interfaceVersion": "0x0100", "cases": made_up_posted_cases()}

    def write(self):
        super().write()
        (self.folder / self.NAME).write_text(json.dumps(self.posted))

    def remove(self, *identifiers: str):
        self.posted["cases"] = [
            case for case in self.posted["cases"] if case["id"] not in identifiers
        ]

    def change(self, alter):
        """Alters the input of the good case and of the refused cases made from it."""
        for case in self.posted["cases"]:
            alter(case["input"])

    def change_row(self, code: str, **change: str):
        self.change(lambda fields: fields["rows"][ROW_TYPES.index(code)].update(change))

    def add(self, fields: dict, number: str = "0x0701"):
        """A further good case m."""
        self.posted["cases"].append({"id": "m", "label": number, "input": fields})

    def refuse(self, alter, reason: str = "unknown-code"):
        """A refused case z: the input of the good case, altered."""
        fields = posted_data(*ROW_TYPES)
        alter(fields)
        self.posted["cases"].append(
            {
                "id": "z",
                "label": "0x0701",
                "input": fields,
                "refused": reason,
                "madeFrom": "rows",
            }
        )

    def refuse_row(self, code: str, **change: str):
        self.refuse(lambda fields: fields["rows"][ROW_TYPES.index(code)].update(change))


class TheThreeLabelsOfPostedData(PostedData):
    def test_the_fields_and_codes_of_the_check_are_those_of_the_issue(self):
        self.assertEqual(sorted(check.HEADER_FIELDS), sorted([*POSTED_HEADER, "rows"]))
        self.assertEqual(list(check.ROW_FIELDS), ROW_TYPES)
        for code in ROW_TYPES:
            with self.subTest(code):
                self.assertEqual(sorted(check.ROW_FIELDS[code]), sorted(posted_row(code)))
        self.assertEqual(sorted(check.CODES_OF_A_ROW["rowType"]), ROW_TYPES)
        self.assertEqual(sorted(check.CODES_OF_A_ROW["linePart"]), LINE_PARTS)
        self.assertEqual(sorted(check.CODES_OF_A_ROW["queue"]), ["1", "2"])

    def test_the_made_up_cases_pass(self):
        self.assertEqual(self.found(), [])

    def test_none_of_them_is_on_the_later_round_list(self):
        for number in ("0x0701", "0x0803", "0x0806"):
            self.assertNotIn(number, check.LATER_ROUNDS)

    def test_posted_data_without_a_good_case(self):
        self.posted["cases"] = [
            {"id": "m", "label": "0x0109", "input": {"marker": "0x22"}}
        ]
        self.assert_only("label 0x0701 has no good case")

    def test_posted_data_without_its_short_or_its_long_case(self):
        for word in ("short", "long"):
            with self.subTest(word):
                self.setUp()
                self.remove(f"rows-{word}")
                self.assert_only(
                    f"label 0x0701 has no refused case that is one byte too {word}"
                )

    def test_a_length_case_inside_a_row_counts(self):
        self.remove("rows-short")
        self.refuse_row("0x0008", lineId="0x44")
        self.posted["cases"][-1]["refused"] = "length"
        self.assertEqual(self.found(), [])


class FieldsOfPostedData(PostedData):
    """The header and each row have exactly their fields, in a good case and in a refused
    one. Only a refused case has `numberOfRows` or `extraBytes` too, at the top."""

    NOT_A_LIST = "field rows of label 0x0701 is not a list"

    def lacks(self, code: str, name: str) -> str:
        return f"a row of type {code} has no field {name}"

    def extra(self, code: str, name: str) -> str:
        return f"a row of type {code} has the field {name}, which that row does not have"

    def assert_both_refused(self, alter, message: str):
        """The same change in a further good case m and in a refused case z."""
        fields = posted_data(*ROW_TYPES)
        alter(fields)
        self.setUp()
        self.add(fields)
        self.assert_only(f"case m: {message}")
        self.setUp()
        self.refuse(alter)
        self.assert_only(f"case z: {message}")

    def test_a_header_without_one_of_its_fields(self):
        for name in (*POSTED_HEADER, "rows"):
            with self.subTest(name):
                self.assert_both_refused(
                    lambda fields: fields.pop(name),
                    f"a case of label 0x0701 has no field {name}",
                )

    def test_a_header_with_another_field(self):
        for name, value in (("salt", "0x7071"), ("sietchBlockNumber", "9")):
            with self.subTest(name):
                self.assert_both_refused(
                    lambda fields: fields.update({name: value}),
                    f"a case of label 0x0701 has the field {name}, "
                    "which that label does not have",
                )

    def test_no_rows_pass(self):
        self.add(posted_data())
        self.assertEqual(self.found(), [])

    def test_rows_that_are_not_a_list(self):
        self.assert_both_refused(
            lambda fields: fields.update(rows=posted_row("0x0001")), self.NOT_A_LIST
        )

    def test_a_row_that_is_no_object(self):
        for row in ("0x0001", None, [posted_row("0x0001")]):
            with self.subTest(row=row):
                self.setUp()
                self.add({**POSTED_HEADER, "rows": [row]})
                self.assert_only(
                    "case m: field rows is not an object or a list of objects"
                )

    def test_a_row_without_one_of_its_fields(self):
        for place, code in enumerate(ROW_TYPES):
            for name in POSTED_OWN[code]:
                with self.subTest(code, field=name):
                    self.assert_both_refused(
                        lambda fields: fields["rows"][place].pop(name),
                        self.lacks(code, name),
                    )

    def test_a_row_without_a_row_type(self):
        self.assert_both_refused(
            lambda fields: fields["rows"][3].pop("rowType"),
            "a row of label 0x0701 has no field rowType",
        )

    def test_a_row_with_another_field(self):
        for place, code in enumerate(ROW_TYPES):
            with self.subTest(code):
                self.assert_both_refused(
                    lambda fields: fields["rows"][place].update(salt="0x7071"),
                    self.extra(code, "salt"),
                )

    def test_a_row_with_a_field_of_another_row_or_of_the_header(self):
        for code, name, value in (
            ("0x0001", "marker", "0x7071"),
            ("0x0002", "noteHash", "0x7071"),
            ("0x0003", "marker", "0x7071"),
            ("0x0004", "batchNumber", "9"),
            ("0x0005", "lineIndex", "9"),
            ("0x0006", "asset", "9"),
            ("0x0007", "linePart", "0x0101"),
            ("0x0008", "parentRootHash", "0x7071"),
            ("0x0008", "extraBytes", "0xff"),
        ):
            with self.subTest(code, field=name):
                self.assert_both_refused(
                    lambda fields: fields["rows"][ROW_TYPES.index(code)].update({name: value}),
                    self.extra(code, name),
                )

    def test_a_row_with_the_type_of_another_row(self):
        # The code is on the list, so the fields must be those of that type.
        self.assert_both_refused(
            lambda fields: fields["rows"][1].update(rowType="0x0003"),
            self.lacks("0x0003", "higherMarker"),
        )

    def test_extra_bytes_in_a_refused_case_pass(self):
        self.refuse(lambda fields: fields.update(extraBytes="0xff"), "leftover")
        self.assertEqual(self.found(), [])

    def test_extra_bytes_in_a_good_case(self):
        self.add({**posted_data(*ROW_TYPES), "extraBytes": "0xff"})
        self.assert_only(
            "case m: a case of label 0x0701 has the field extraBytes, "
            "which that label does not have"
        )


class NumberOfRows(PostedData):
    """The programs count the rows. Only a refused case of 0x0701 gives another number, at
    the top of its input."""

    ONLY = "field numberOfRows is only for a refused case of label 0x0701"

    def test_in_a_refused_case_passes(self):
        self.refuse(lambda fields: fields.update(numberOfRows="9"), "length")
        self.assertEqual(self.found(), [])

    def test_in_a_good_case(self):
        self.add({**posted_data(*ROW_TYPES), "numberOfRows": "8"})
        self.assert_only(f"case m: {self.ONLY}")

    def test_in_a_case_of_another_label(self):
        # Case e is good and case b is refused.
        for identifier in ("e", "b"):
            with self.subTest(identifier):
                self.setUp()
                self.case(identifier)["input"]["numberOfRows"] = "8"
                self.assert_only(f"case {identifier}: {self.ONLY}")

    def test_in_a_row(self):
        self.refuse_row("0x0001", numberOfRows="9")
        self.assert_only(
            "case z: field numberOfRows does not stand at the top of the input"
        )


class CodesOfARow(PostedData):
    """A good case has only the row types, the parts of a line and the queues of ADR-101
    sections 2, 5 and 8. A refused case may have another."""

    SHAPE = "the rows do not have the fields of the rows of 'rows'"

    def assert_outside_the_list(self, code: str, name: str, value: str):
        with self.subTest(code, field=name, value=value):
            self.setUp()
            fields = posted_data(*ROW_TYPES)
            fields["rows"][ROW_TYPES.index(code)][name] = value
            self.add(fields)
            self.assert_only(
                f"case m: a good case of label 0x0701 has a {name} of the list, not {value!r}"
            )
            self.setUp()
            self.refuse_row(code, **{name: value})
            self.assertEqual(self.found(), [])

    def test_a_row_type_outside_the_list(self):
        for value in ("0x0000", "0x0009"):
            self.assert_outside_the_list("0x0008", "rowType", value)

    def test_a_part_of_a_line_outside_the_list(self):
        for code in ("0x0004", "0x0005"):
            for value in ("0x0000", "0x0103", "0x0201", "0x0303"):
                self.assert_outside_the_list(code, "linePart", value)

    def test_a_queue_outside_the_list(self):
        for value in ("0", "3", "256"):
            self.assert_outside_the_list("0x0007", "queue", value)

    def test_every_code_of_the_lists_passes_in_a_good_case(self):
        for code, name, values in (
            ("0x0004", "linePart", LINE_PARTS),
            ("0x0005", "linePart", LINE_PARTS),
            ("0x0007", "queue", ["1", "2"]),
        ):
            for value in values:
                with self.subTest(code, field=name, value=value):
                    self.setUp()
                    self.change_row(code, **{name: value})
                    self.assertEqual(self.found(), [])

    def test_a_row_type_or_a_part_that_is_not_two_bytes(self):
        for name in ("rowType", "linePart"):
            for value in ("0x", "0x01", "0x000101"):
                with self.subTest(name, value=value):
                    self.setUp()
                    self.refuse_row("0x0004", **{name: value})
                    self.assert_only(f"case z: field {name} of a row is not two bytes")

    def test_a_row_of_an_unknown_type_with_other_fields_than_the_row_it_is_made_from(self):
        last = ROW_TYPES.index("0x0008")
        for word, alter in (
            ("missing", lambda row: row.pop("lineIndex")),
            ("extra", lambda row: row.update(salt="0x7071")),
            ("of another row", lambda row: (row.clear(), row.update(posted_row("0x0006")))),
        ):
            with self.subTest(word):
                self.setUp()

                def both(fields):
                    alter(fields["rows"][last])
                    fields["rows"][last]["rowType"] = "0x0009"

                self.refuse(both)
                self.assert_only(f"case z: {self.SHAPE}")

    def test_an_added_row_of_an_unknown_type(self):
        self.refuse(lambda fields: fields["rows"].append({"rowType": "0x0009"}))
        self.assert_only(f"case z: {self.SHAPE}")


class EveryRowType(PostedData):
    """Each of the eight row types stands in a good case."""

    def lacks(self, code: str) -> str:
        return f"label 0x0701 has no good case with a row of type {code}"

    def test_a_row_type_in_no_case(self):
        for place, code in enumerate(ROW_TYPES):
            with self.subTest(code):
                self.setUp()
                self.change(lambda fields: fields["rows"].pop(place))
                self.assert_only(self.lacks(code))

    def test_a_row_type_in_a_refused_case_only(self):
        self.change(lambda fields: fields["rows"].pop(0))
        # It is no copy of the good case either, which is asked only after this.
        self.refuse(lambda fields: None)
        self.assert_only(self.lacks("0x0001"))

    def test_two_row_types_in_no_case(self):
        self.change(lambda fields: fields["rows"].__delitem__(slice(0, 2)))
        self.assertEqual(self.found(), [self.lacks("0x0001"), self.lacks("0x0002")])


class EqualValuesOfPostedData(PostedData):
    """One good case has a row of every type and all its values different, over the header
    and every row. The row types and the parts of a line are exempt."""

    NUMBERS = "label 0x0701 has no good case with all its number fields different"
    HEX = "label 0x0701 has no good case with all its hex fields different"

    def equal(self, code: str, message: str, **change: str):
        with self.subTest(code, change=change):
            self.setUp()
            self.change_row(code, **change)
            self.assert_only(message)

    def test_two_equal_values_in_the_header(self):
        self.change(lambda fields: fields.update(rootHeight="101"))
        self.assert_only(self.NUMBERS)

    def test_two_equal_numbers_in_one_row(self):
        self.equal("0x0001", self.NUMBERS, ethereumBlockNumber="104")
        self.equal("0x0004", self.NUMBERS, payoutTip="12")
        self.equal("0x0005", self.NUMBERS, batchNumber="109")
        self.equal("0x0007", self.NUMBERS, requestNumber="1")
        self.equal("0x0008", self.NUMBERS, batchNumber="112")

    def test_two_equal_byte_strings_in_one_row(self):
        self.equal("0x0002", self.HEX, noteHash1="0x1415")
        self.equal("0x0003", self.HEX, higherMarker="0x1819")
        self.equal("0x0004", self.HEX, marker="0x2021")
        self.equal("0x0005", self.HEX, changeNoteHash="0x3435")

    def test_two_equal_numbers_in_two_rows(self):
        # The Slow and the Quick line hold the same eight fields.
        for name in ("share", "asset", "quickFee", "payoutTip"):
            self.equal("0x0005", self.NUMBERS, **{name: POSTED_OWN["0x0004"][name]})
        self.equal("0x0008", self.NUMBERS, batchNumber="108")
        self.equal("0x0008", self.NUMBERS, lineIndex="1")
        self.equal("0x0006", self.NUMBERS, depositNumber="111")

    def test_two_equal_byte_strings_in_two_rows(self):
        for name in ("withdrawalTag", "marker", "receiver", "changeNoteHash"):
            self.equal("0x0005", self.HEX, **{name: POSTED_OWN["0x0004"][name]})
        self.equal("0x0007", self.HEX, marker="0x1213")
        self.equal("0x0006", self.HEX, noteHash="0x1c1d")
        self.equal("0x0008", self.HEX, lineId="0x1011")

    def test_a_value_of_a_row_equal_to_one_of_the_header(self):
        self.equal("0x0008", self.NUMBERS, restartNumber="101")
        self.equal("0x0001", self.NUMBERS, sietchBlockNumber="103")
        self.equal("0x0001", self.HEX, sietchBlockHash="0xb0b1")
        self.equal("0x0008", self.HEX, lineId="0x0100")

    def test_the_row_types_and_the_parts_of_a_line_are_exempt(self):
        rows = self.posted["cases"][0]["input"]["rows"]
        self.assertEqual(rows[3]["linePart"], rows[4]["linePart"])
        self.change(lambda fields: fields["rows"][3].update(marker="0x0101"))
        self.change(lambda fields: fields["rows"][4].update(marker="0x0004"))
        self.assertEqual(self.found(), [])

    def test_a_case_without_a_row_of_every_type_does_not_count(self):
        # Each of the two has all its values different, and no case shows all rows together.
        self.change(lambda fields: fields["rows"].pop())
        self.add(posted_data("0x0008"))
        self.assertEqual(self.found(), [self.NUMBERS, self.HEX])

    def test_one_good_case_with_all_different_is_enough(self):
        fields = posted_data(*ROW_TYPES)
        fields["rows"][1]["noteHash1"] = "0x1415"
        fields["rows"][3]["payoutTip"] = "12"
        self.add(fields)
        self.assertEqual(self.found(), [])


class ReservedNumbersOfARow(PostedData):
    """ADR-113 point 6: no row 0x0006 has a number of the range that is kept free for pay,
    in a good case or in a refused one."""

    FIRST, LAST = 1099511627776, 1649267441663

    def good(self, number: int):
        fields = posted_data("0x0006")
        fields["rows"][0]["depositNumber"] = str(number)
        self.add(fields)

    def refused(self, number: int):
        self.refuse_row("0x0006", depositNumber=str(number))

    def test_both_ends(self):
        for number in (self.FIRST, self.LAST):
            for put, identifier in ((self.good, "m"), (self.refused, "z")):
                with self.subTest(number, case=identifier):
                    self.setUp()
                    put(number)
                    self.assert_only(
                        f"case {identifier}: depositNumber {number} is in the range 2^40 to "
                        "2^40 + 2^39 - 1, which ADR-113 keeps free"
                    )

    def test_the_numbers_beside_the_range_pass(self):
        for number in (self.FIRST - 1, self.LAST + 1):
            for put in (self.good, self.refused):
                with self.subTest(number, put=put.__name__):
                    self.setUp()
                    put(number)
                    self.assertEqual(self.found(), [])


class FieldsOfPostedDataElsewhere(PostedData):
    """Five fields stand only in the cases of their label, at the top of an input or below."""

    VALUES = {
        "rows": ("0x0701", []),
        "rowType": ("0x0701", "0x0001"),
        "linePart": ("0x0701", "0x0101"),
        "parentBlockHash": ("0x0803 or 0x0804", "0x1011"),
        "transactionHash": ("0x0803", "0x2021"),
    }

    def only(self, name: str) -> str:
        return f"field {name} is only for a case of label {self.VALUES[name][0]}"

    def test_in_a_case_of_another_label(self):
        for name, (_, value) in self.VALUES.items():
            for where, fields in (
                ("top", {name: value}),
                ("below", {"lines": [{"share": "1", name: value}]}),
            ):
                # Case e is good and case b is refused.
                for identifier in ("e", "b"):
                    with self.subTest(name, where=where, case=identifier):
                        self.setUp()
                        self.case(identifier)["input"].update(fields)
                        self.assert_only(f"case {identifier}: {self.only(name)}")

    def test_in_a_case_of_a_name(self):
        for name, (_, value) in self.VALUES.items():
            with self.subTest(name):
                self.setUp()
                self.events["cases"].append(
                    {"id": "n", "label": "Deposited", "input": {name: value}}
                )
                self.assert_only(f"case n: {self.only(name)}")

    def test_the_fields_of_one_label_in_the_other(self):
        self.labels.append(label("0x0803", None))
        self.add(dict(MADE_UP_ORDER), "0x0803")
        self.assertEqual(self.found(), [])
        for name in ("rows", "rowType", "linePart"):
            with self.subTest(name):
                self.posted["cases"][-1]["input"] = {
                    **MADE_UP_ORDER,
                    name: self.VALUES[name][1],
                }
                self.assert_only(f"case m: {self.only(name)}")
        for name, value in MADE_UP_ORDER.items():
            with self.subTest(name):
                self.setUp()
                self.add({**posted_data(), name: value})
                self.assert_only(f"case m: {self.only(name)}")


# SIE-734, "Good cases" and "Refused cases". The values are patterns. In "all different"
# each number fills its bytes as far as its own rules allow.
POSTED_ALL_DIFFERENT = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "restartNumber": str(0x1112131415161718),
    "rootHeight": str(0x2122232425262728),
    "parentRootHash": pattern(0x00, 32),
    "firstSietchBlockNumber": str(0x0102030405060708),
    "lastSietchBlockNumber": str(0x010203040506070A),
    "rows": [
        {
            "rowType": "0x0001",
            "sietchBlockNumber": str(0x0102030405060709),
            "sietchBlockHash": pattern(0x0C, 32),
            "ethereumBlockNumber": str(0x3132333435363738),
        },
        {
            "rowType": "0x0006",
            "depositNumber": str(0x01020304),
            "noteHash": pattern(0x18, 32),
        },
        {
            "rowType": "0x0007",
            "queue": "2",
            "requestNumber": str(0x4142434445464748),
            "marker": pattern(0x24, 32),
        },
        {
            "rowType": "0x0002",
            "marker": pattern(0x30, 32),
            "noteHash0": pattern(0x3C, 32),
            "noteHash1": pattern(0x48, 32),
        },
        {
            "rowType": "0x0003",
            "lowerMarker": pattern(0x54, 32),
            "higherMarker": pattern(0x60, 32),
            "noteHash": pattern(0x6C, 32),
        },
        {
            "rowType": "0x0004",
            "linePart": "0x0101",
            "withdrawalTag": pattern(0x78, 32),
            "marker": pattern(0x84, 32),
            "share": str(0x5152535455565758595A5B5C),
            "asset": str(0x5152535455565758),
            "receiver": pattern(0x90, 20),
            "quickFee": "12000",
            "payoutTip": "3400",
            "changeNoteHash": pattern(0x9C, 32),
        },
        {
            "rowType": "0x0005",
            "linePart": "0x0101",
            "batchNumber": str(0x7172737475767778),
            "withdrawalTag": pattern(0xA8, 32),
            "marker": pattern(0xB4, 32),
            "share": str(0x6162636465666768696A6B6C),
            "asset": str(0x6162636465666768),
            "receiver": pattern(0xC0, 20),
            "quickFee": "560000",
            "payoutTip": "7800",
            "changeNoteHash": pattern(0xCC, 32),
        },
        {
            "rowType": "0x0008",
            "restartNumber": str(0x1112131415161710),
            "batchNumber": str(0x7172737475767770),
            "lineIndex": "7",
            "lineId": pattern(0xD8, 32),
        },
    ],
}


def nth(number: int, length: int = 32) -> str:
    """The pattern with this number in the case "first root"."""
    return pattern(5 * number, length)


def nth_line(numbers: tuple, asset: str, share: str, fee: str, tip: str) -> dict:
    """The eight fields of a line. `numbers` are those of the tag, the marker, the receiver
    and the change note."""
    tag, marker, receiver, change = numbers
    return {
        "withdrawalTag": nth(tag),
        "marker": nth(marker),
        "share": share,
        "asset": asset,
        "receiver": nth(receiver, 20),
        "quickFee": fee,
        "payoutTip": tip,
        "changeNoteHash": nth(change),
    }


def block_row(number: int, block_hash: int, ethereum: int) -> dict:
    return {
        "rowType": "0x0001",
        "sietchBlockNumber": str(number),
        "sietchBlockHash": nth(block_hash),
        "ethereumBlockNumber": str(ethereum),
    }


def note_row(number: int, note: int) -> dict:
    return {"rowType": "0x0006", "depositNumber": str(number), "noteHash": nth(note)}


def request_row(queue: str, number: str, marker: int) -> dict:
    return {
        "rowType": "0x0007",
        "queue": queue,
        "requestNumber": number,
        "marker": nth(marker),
    }


def disputed_row(batch: str, index: str, line: int) -> dict:
    return {
        "rowType": "0x0008",
        "restartNumber": "1",
        "batchNumber": batch,
        "lineIndex": index,
        "lineId": nth(line),
    }


# The number of the marker that stands twice: in the transfer of block 2 and in normal
# request 1 of block 5.
TWICE = 7
FIRST_ROOT_BLOCK_2 = [
    block_row(2, 0, 1000),
    note_row(1, 1),
    note_row(2, 2),
    note_row(2**32 + 1, 3),
    note_row(2**32 + 2, 4),
    # ADR-113 point 6: 2^48 + 2^32 x reserve + sequence number. Point 7 does not sort them.
    note_row(2**48 + 2**32 * 3 + 1, 5),
    note_row(2**48 + 1, 6),
    {
        "rowType": "0x0002",
        "marker": nth(TWICE),
        "noteHash0": nth(8),
        "noteHash1": nth(9),
    },
    {
        "rowType": "0x0003",
        "lowerMarker": nth(10),
        "higherMarker": nth(11),
        "noteHash": nth(12),
    },
    {
        "rowType": "0x0004",
        "linePart": "0x0101",
        **nth_line((13, 14, 15, 16), "1", "5000000", "0", "3400"),
    },
    {
        "rowType": "0x0004",
        "linePart": "0x0102",
        **nth_line((17, 18, 19, 20), "2", "6000000", "12000", "0"),
    },
    {
        "rowType": "0x0004",
        "linePart": "0x0202",
        **nth_line((21, 22, 23, 20), "2", "7000000", "560000", "7800"),
    },
    {
        "rowType": "0x0005",
        "linePart": "0x0101",
        "batchNumber": "5",
        **nth_line((24, 25, 26, 27), "1", "8000000", "90000", "100"),
    },
    disputed_row("3", "2", 28),
]
FIRST_ROOT_BLOCK_5 = [
    block_row(5, 29, 1001),
    note_row(3, 30),
    request_row("2", "3", 31),
    request_row("1", "1", TWICE),
    request_row("1", "2", 32),
    {
        "rowType": "0x0005",
        "linePart": "0x0102",
        "batchNumber": "6",
        **nth_line((33, 34, 35, 36), "3", "9000000", "15000", "2000"),
    },
    {
        "rowType": "0x0005",
        "linePart": "0x0202",
        "batchNumber": "6",
        **nth_line((37, 38, 39, 36), "3", "10000000", "250000", "4700"),
    },
    disputed_row("4", "0", 40),
    disputed_row("4", "3", 41),
]
# ADR-101 sections 5 and 8: the bytes of each value of a header or a row.
POSTED_BYTES = {
    "interfaceVersion": 2,
    "generation": 2,
    "restartNumber": 8,
    "rootHeight": 8,
    "parentRootHash": 32,
    "firstSietchBlockNumber": 8,
    "lastSietchBlockNumber": 8,
    "rowType": 2,
    "sietchBlockNumber": 8,
    "sietchBlockHash": 32,
    "ethereumBlockNumber": 8,
    "marker": 32,
    "noteHash0": 32,
    "noteHash1": 32,
    "lowerMarker": 32,
    "higherMarker": 32,
    "noteHash": 32,
    "linePart": 2,
    "withdrawalTag": 32,
    "share": 12,
    "asset": 8,
    "receiver": 20,
    "quickFee": 12,
    "payoutTip": 12,
    "changeNoteHash": 32,
    "batchNumber": 8,
    "depositNumber": 8,
    "queue": 2,
    "requestNumber": 8,
    "lineIndex": 2,
    "lineId": 32,
}
# The totals of ADR-101 section 8. The header has a label and a number of rows too.
HEADER_BYTES = 78 - 2 - 8
ROW_BYTES = dict(zip(ROW_TYPES, (50, 98, 98, 164, 172, 42, 44, 52)))

ORDER_PARENTS = [pattern(0x00, 32), pattern(0x20, 32)]
ORDER_TRANSACTIONS = [pattern(0x40, 32), pattern(0x60, 32), pattern(0x80, 32)]
NODE_LINK_KEY = "0x" + bytes((0x30 + place) % 256 for place in range(2592)).hex()


def good_cases_of_posted_data() -> dict:
    """Each good case of the issue by its id, as its label and its input."""
    first_root = {
        "interfaceVersion": "0x0100",
        "generation": "32768",
        "restartNumber": "1",
        "rootHeight": "1",
        "parentRootHash": ZERO_HASH,
        "firstSietchBlockNumber": "1",
        "lastSietchBlockNumber": "7",
        "rows": FIRST_ROOT_BLOCK_2 + FIRST_ROOT_BLOCK_5,
    }
    no_rows = {
        "interfaceVersion": "0x0100",
        "generation": "32768",
        "restartNumber": "1",
        "rootHeight": "2",
        "parentRootHash": pattern(0xE0, 32),
        "firstSietchBlockNumber": "8",
        "lastSietchBlockNumber": "9",
        "rows": [],
    }
    found = {
        "posted-data-all-different": ("0x0701", POSTED_ALL_DIFFERENT),
        "posted-data-first-root": ("0x0701", first_root),
        "posted-data-no-rows": ("0x0701", no_rows),
    }
    for parent, parent_hash in enumerate(ORDER_PARENTS, 1):
        for place, transaction_hash in enumerate(ORDER_TRANSACTIONS, 1):
            found[f"order-hash-parent-{parent}-transaction-{place}"] = (
                "0x0803",
                {"parentBlockHash": parent_hash, "transactionHash": transaction_hash},
            )
    found["node-name"] = ("0x0806", {"linkKey": NODE_LINK_KEY})
    return copy.deepcopy(found)


def refused_cases_of_posted_data(good: dict) -> dict:
    """Each refused case of the issue by its id, as its reason, the case it is made from
    and its one change."""
    origin = "posted-data-all-different"
    fields = good[origin][1]

    def in_row(code: str, **change: str) -> dict:
        """The one change, in the row of this type."""
        rows = copy.deepcopy(fields["rows"])
        [row] = [row for row in rows if row["rowType"] == code]
        row.update(change)
        return {"rows": rows}

    def lengths(value: str) -> tuple:
        return ("short", value[:-2]), ("long", value + "ff")

    found = {}
    for word, value in lengths(fields["parentRootHash"]):
        found[f"posted-data-parent-root-hash-{word}"] = ("length", {"parentRootHash": value})
    for word, value in lengths(fields["rows"][-1]["lineId"]):
        found[f"posted-data-line-id-{word}"] = ("length", in_row("0x0008", lineId=value))
    for word, reason, number in (
        ("one-more", "length", "9"),
        ("highest", "length", "18446744073709551615"),
        ("one-less", "leftover", "7"),
    ):
        found[f"posted-data-number-of-rows-{word}"] = (reason, {"numberOfRows": number})
    found["posted-data-leftover"] = ("leftover", {"extraBytes": "0xff"})
    found["posted-data-version"] = ("version", {"interfaceVersion": "0x0101"})
    for word, code, change in (
        ("row-type-0", "0x0008", {"rowType": "0x0000"}),
        ("row-type-9", "0x0008", {"rowType": "0x0009"}),
        ("slow-line-part-0201", "0x0004", {"linePart": "0x0201"}),
        ("quick-line-part-0103", "0x0005", {"linePart": "0x0103"}),
        ("queue-0", "0x0007", {"queue": "0"}),
        ("queue-3", "0x0007", {"queue": "3"}),
    ):
        found[f"posted-data-{word}"] = ("unknown-code", in_row(code, **change))
    for word, number in (("0", "0"), ("2-32", "4294967296")):
        found[f"posted-data-deposit-number-{word}"] = (
            "deposit-number",
            in_row("0x0006", depositNumber=number),
        )
    made = {name: (reason, origin, change) for name, (reason, change) in found.items()}
    for name, source, field in (
        ("order-hash", "order-hash-parent-1-transaction-1", "transactionHash"),
        ("node-name", "node-name", "linkKey"),
    ):
        for word, value in lengths(good[source][1][field]):
            made[f"{name}-{word}"] = ("length", source, {field: value})
    return made


class TheCommittedPostedDataCases(unittest.TestCase):
    """The cases of SIE-734, while they wait and once they stand in inputs.json."""

    LABELS = ("0x0701", "0x0803", "0x0806")
    # The codes of a row, which are exempt where values must differ.
    CODES = ("rowType", "linePart")

    def setUp(self):
        self.cases = []
        for name in ("inputs.json", "inputs-posted-data.json"):
            if (check.VECTORS / name).exists():
                self.cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in self.cases}
        self.good = good_cases_of_posted_data()
        self.refused = refused_cases_of_posted_data(self.good)

    def posted(self) -> dict:
        """The inputs of the good cases of 0x0701, as the files hold them."""
        return {
            identifier: self.by_id[identifier]["input"]
            for identifier, (number, _) in self.good.items()
            if number == "0x0701"
        }

    def test_there_are_10_good_and_21_refused_cases(self):
        self.assertEqual(
            Counter(number for number, _ in self.good.values()),
            {"0x0701": 3, "0x0803": 6, "0x0806": 1},
        )
        self.assertEqual(
            Counter(
                (self.good[origin][0], reason)
                for reason, origin, _ in self.refused.values()
            ),
            {
                ("0x0701", "length"): 6,
                ("0x0701", "leftover"): 2,
                ("0x0701", "version"): 1,
                ("0x0701", "unknown-code"): 6,
                ("0x0701", "deposit-number"): 2,
                ("0x0803", "length"): 2,
                ("0x0806", "length"): 2,
            },
        )
        self.assertEqual((len(self.good), len(self.refused)), (10, 21))

    def test_the_good_cases(self):
        for identifier, (number, fields) in self.good.items():
            with self.subTest(identifier):
                self.assertEqual(
                    self.by_id[identifier],
                    {"id": identifier, "label": number, "input": fields},
                )

    def test_the_refused_cases(self):
        for identifier, (reason, origin, change) in self.refused.items():
            number, fields = self.good[origin]
            with self.subTest(identifier):
                self.assertEqual(
                    self.by_id[identifier],
                    {
                        "id": identifier,
                        "label": number,
                        "input": {**fields, **change},
                        "refused": reason,
                        "madeFrom": origin,
                    },
                )

    def test_no_other_case_of_the_three_labels(self):
        self.assertEqual(
            sorted(c["id"] for c in self.cases if c["label"] in self.LABELS),
            sorted([*self.good, *self.refused]),
        )

    def test_each_value_of_the_posted_data_has_its_bytes(self):
        for identifier, fields in self.posted().items():
            header = {name: value for name, value in fields.items() if name != "rows"}
            parts = [(HEADER_BYTES, header)]
            parts += [(ROW_BYTES[row["rowType"]], row) for row in fields["rows"]]
            for total, part in parts:
                with self.subTest(identifier, part=part):
                    self.assertEqual(sum(POSTED_BYTES[name] for name in part), total)
                    for name, value in part.items():
                        if value.startswith("0x"):
                            self.assertEqual(len(value), 2 + 2 * POSTED_BYTES[name], name)
                        else:
                            self.assertLess(int(value), 256 ** POSTED_BYTES[name], name)

    def test_every_row_keeps_the_plain_rules_of_the_adr(self):
        for identifier, fields in self.posted().items():
            first = int(fields["firstSietchBlockNumber"])
            last = int(fields["lastSietchBlockNumber"])
            for row in fields["rows"]:
                with self.subTest(identifier, row=row):
                    if "sietchBlockNumber" in row:
                        self.assertIn(int(row["sietchBlockNumber"]), range(first, last + 1))
                    if "lowerMarker" in row:
                        self.assertLess(
                            int(row["lowerMarker"], 16), int(row["higherMarker"], 16)
                        )
                    if "depositNumber" in row:
                        self.assertNotIn(int(row["depositNumber"]), PAY_RANGE)
                    if "share" in row:
                        fee, tip = row["quickFee"], row["payoutTip"]
                        self.assertGreaterEqual(int(row["share"]), 1)
                        self.assertLessEqual(int(fee) + int(tip), int(row["share"]))
                        self.assertLessEqual(len(fee.rstrip("0")), 2)
                        self.assertLessEqual(len(tip.rstrip("0")), 2)
                    if row["rowType"] == "0x0005":
                        self.assertGreater(int(row["quickFee"]), 0)

    def test_all_different_has_one_row_of_each_type_in_the_order_of_adr_113(self):
        rows = self.posted()["posted-data-all-different"]["rows"]
        self.assertEqual(
            [row["rowType"] for row in rows],
            [
                "0x0001",
                "0x0006",
                "0x0007",
                "0x0002",
                "0x0003",
                "0x0004",
                "0x0005",
                "0x0008",
            ],
        )

    def test_all_different_is_different_and_reads_differently_in_the_other_byte_order(self):
        values = [
            (name, value)
            for name, value in values_in(self.posted()["posted-data-all-different"])
            if name not in self.CODES
        ]
        # The seven values of the header, then those of the rows in the order of their types.
        self.assertEqual(len(values), 7 + 3 + 3 + 3 + 8 + 9 + 2 + 3 + 4)
        self.assertEqual(len({value for _, value in values}), len(values))
        for name, value in values:
            with self.subTest(name):
                if value.startswith("0x"):
                    held = bytes.fromhex(value[2:])
                else:
                    held = int(value).to_bytes(POSTED_BYTES[name], "big")
                self.assertNotEqual(held, held[::-1])

    def test_only_the_values_that_the_issue_names_stand_twice_in_the_first_root(self):
        rows = self.posted()["posted-data-first-root"]["rows"]
        held = Counter(
            value
            for name, value in values_in(rows)
            if value.startswith("0x") and name not in self.CODES
        )
        by_type = {}
        for row in rows:
            by_type.setdefault((row["rowType"], row.get("linePart")), []).append(row)
        [transfer] = by_type["0x0002", None]
        requests = by_type["0x0007", None]
        self.assertEqual(
            [(row["queue"], row["requestNumber"]) for row in requests],
            [("2", "3"), ("1", "1"), ("1", "2")],
        )
        self.assertEqual(requests[1]["marker"], transfer["marker"])
        wanted = {transfer["marker"]: 2}
        for code in ("0x0004", "0x0005"):
            [first], [second] = by_type[code, "0x0102"], by_type[code, "0x0202"]
            self.assertEqual(rows.index(second), rows.index(first) + 1)
            self.assertEqual(first["asset"], second["asset"])
            self.assertEqual(first["changeNoteHash"], second["changeNoteHash"])
            self.assertLess(int(first["marker"], 16), int(second["marker"], 16))
            wanted[first["changeNoteHash"]] = 2
        self.assertEqual({value: n for value, n in held.items() if n > 1}, wanted)

    def test_the_transactions_stand_in_another_order_under_each_parent(self):
        # The file with Keccak-256 imports nothing, so its folder is not put on the path.
        source = CHECK.parent / "a" / "keccak.py"
        spec = importlib.util.spec_from_file_location("keccak_of_program_a", source)
        keccak = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(keccak)
        orders = {}
        for case in self.cases:
            if case["label"] != "0x0803" or "refused" in case:
                continue
            parent = case["input"]["parentBlockHash"]
            transaction_hash = case["input"]["transactionHash"]
            data = bytes.fromhex("0803" + parent[2:] + transaction_hash[2:])
            self.assertEqual(len(data), 66)
            orders.setdefault(parent, []).append((keccak.keccak256(data), transaction_hash))
        self.assertEqual([len(held) for held in orders.values()], [3, 3])
        first, second = (
            [transaction_hash for _, transaction_hash in sorted(held)]
            for held in orders.values()
        )
        by_themselves = sorted(first)
        self.assertEqual(sorted(second), by_themselves)
        # assertTrue and not assertNotEqual, so that a failure prints no order.
        self.assertTrue(first != second, "the same order under both parents")
        for order in (first, second):
            self.assertTrue(order != by_themselves, "the order of the transaction hashes")
            self.assertTrue(order != by_themselves[::-1], "that order, backwards")

    def test_the_link_key_is_2592_bytes_and_not_one_of_a_key_record(self):
        link_key = self.by_id["node-name"]["input"]["linkKey"]
        self.assertEqual(len(link_key), 2 + 2 * 2592)
        records = [c["input"]["linkKey"] for c in self.cases if c["label"] == "0x050b"]
        self.assertTrue(records)
        self.assertNotIn(link_key, records)


class BlockHeaderFile(RoundFile):
    """inputs-block-header.json, with every test that the other waiting files have."""

    NAME = "inputs-block-header.json"

    def setUp(self):
        super().setUp()
        # None: there is no such file.
        self.blocks = None

    def new_cases(self, *cases) -> dict:
        self.blocks = {"interfaceVersion": "0x0100", "cases": list(cases)}
        return self.blocks

    def write(self):
        super().write()
        if self.blocks is not None:
            (self.folder / self.NAME).write_text(json.dumps(self.blocks))


# SIE-746, "Fields of 0x0804": the header in its order and what each database and each quote
# holds, here with made-up values of which no two are equal. "9" and "10" stand the other
# way round as text than as numbers, and so do the assets "2", "11" and "229".
MADE_UP_HEADER = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "restartNumber": "201",
    "sietchBlockNumber": "202",
    "timeInMilliseconds": "203",
    "epoch": "204",
    "view": "205",
    "leaderName": "0xc0c1",
    "parentView": "206",
    "parentBlockHash": "0xc2c3",
    "ethereumBlockNumber": "207",
    "ethereumBlockHash": "0xc4c5",
    "ethereumBlockTime": "208",
    "oldTipNumber": "209",
    "oldTipHash": "0xc6c7",
    "lastOldBlockNumber": "210",
    "lastOldBlockRestartNumber": "211",
    "placeInNextOldBlock": "212",
    "noteTreeRoot": "0xc8c9",
    "spendLabelTreeRoot": "0xcacb",
    "disputedTreeRoot": "0xcccd",
    "depositTreeRoot": "0xcecf",
    "notesInTree": "213",
    "highestDepositWithNote": "214",
    "lastNormalRequestRead": "215",
    "lastReopenedPlaceRead": "216",
    "highestBatchNumber": "217",
    "openProofBytes": "218",
    "gasPrice": "219",
    "contentLength": "220",
    "contentHash": "0xd0d1",
}
MADE_UP_ENTRIES = {
    "databases": [
        {
            "root": "0xd2d3",
            "secondRoot": "0xd4d5",
            "firstOperationKept": "9",
            "numberOfOperations": "10",
        },
        {
            "root": "0xd6d7",
            "secondRoot": "0xd8d9",
            "firstOperationKept": "221",
            "numberOfOperations": "222",
        },
    ],
    "quotes": [
        {"asset": "2", "quickUse": "223", "quickRoom": "224", "price": "225"},
        {"asset": "11", "quickUse": "226", "quickRoom": "227", "price": "228"},
        {"asset": "229", "quickUse": "230", "quickRoom": "231", "price": "232"},
    ],
}
DATABASE_FIELDS = ["root", "secondRoot", "firstOperationKept", "numberOfOperations"]
QUOTE_FIELDS = ["asset", "quickUse", "quickRoom", "price"]
ENTRY_FIELDS = {"databases": DATABASE_FIELDS, "quotes": QUOTE_FIELDS}
COUNT_FIELDS = ["numberOfDatabases", "numberOfVaults"]
# The names that no other label has, each with a value of its form.
NEW_IN_A_BLOCK_HEADER = {
    **dict.fromkeys(
        """
        timeInMilliseconds epoch view parentView oldTipNumber lastOldBlockNumber
        lastOldBlockRestartNumber placeInNextOldBlock highestDepositWithNote
        lastNormalRequestRead lastReopenedPlaceRead highestBatchNumber openProofBytes gasPrice
        contentLength firstOperationKept numberOfOperations quickUse quickRoom price
        """.split(),
        "7",
    ),
    **dict.fromkeys("leaderName oldTipHash contentHash root secondRoot".split(), "0x7071"),
    "databases": [],
    "quotes": [],
}


def block_header() -> dict:
    """The fields of a good header with two databases and three quotes."""
    return copy.deepcopy({**MADE_UP_HEADER, **MADE_UP_ENTRIES})


def made_up_block_cases() -> list:
    """What the check asks of 0x0804: a good case, and the same one byte short and one byte
    long."""
    good = {"id": "header", "label": "0x0804", "input": block_header()}
    wrong = [
        {
            "id": f"header-{word}",
            "label": "0x0804",
            "input": {**block_header(), "parentBlockHash": value},
            "refused": "length",
            "madeFrom": "header",
        }
        for word, value in (("short", "0xc2"), ("long", "0xc2c3c4"))
    ]
    return [good, *wrong]


class BlockHeader(Made):
    """The made-up cases of the block hash, in the file where they wait."""

    NAME = "inputs-block-header.json"

    def setUp(self):
        super().setUp()
        self.labels.append(label("0x0804", None))
        self.blocks = {"interfaceVersion": "0x0100", "cases": made_up_block_cases()}

    def write(self):
        super().write()
        (self.folder / self.NAME).write_text(json.dumps(self.blocks))

    def remove(self, identifier: str):
        self.blocks["cases"] = [
            case for case in self.blocks["cases"] if case["id"] != identifier
        ]

    def change(self, alter):
        """Alters the input of the good case and of the refused cases made from it."""
        for case in self.blocks["cases"]:
            alter(case["input"])

    def add(self, fields: dict, number: str = "0x0804"):
        """A further good case m."""
        self.blocks["cases"].append({"id": "m", "label": number, "input": fields})

    def refuse(self, alter, reason: str = "length"):
        """A refused case z: the input of the good case, altered."""
        fields = block_header()
        alter(fields)
        self.blocks["cases"].append(
            {
                "id": "z",
                "label": "0x0804",
                "input": fields,
                "refused": reason,
                "madeFrom": "header",
            }
        )

    def assert_both_refused(self, alter, message: str):
        """The same change in a further good case m and in a refused case z."""
        fields = block_header()
        alter(fields)
        self.setUp()
        self.add(fields)
        self.assert_only(f"case m: {message}")
        self.setUp()
        self.refuse(alter)
        self.assert_only(f"case z: {message}")


class TheHeaderOfABlock(BlockHeader):
    def test_the_fields_of_the_check_are_those_of_the_issue(self):
        self.assertEqual(sorted(check.BLOCK_FIELDS), sorted(block_header()))
        self.assertEqual(
            {name: sorted(held) for name, held in check.ENTRY_FIELDS.items()},
            {name: sorted(held) for name, held in ENTRY_FIELDS.items()},
        )

    def test_the_made_up_cases_pass(self):
        self.assertEqual(self.found(), [])

    def test_it_is_not_on_the_later_round_list(self):
        self.assertNotIn("0x0804", check.LATER_ROUNDS)

    def test_without_a_good_case(self):
        self.blocks["cases"] = [{"id": "m", "label": "0x0109", "input": {"marker": "0x22"}}]
        self.assert_only("label 0x0804 has no good case")

    def test_without_its_short_or_its_long_case(self):
        for word in ("short", "long"):
            with self.subTest(word):
                self.setUp()
                self.remove(f"header-{word}")
                self.assert_only(
                    f"label 0x0804 has no refused case that is one byte too {word}"
                )

    def test_a_length_case_inside_a_database_counts(self):
        self.remove("header-short")
        self.refuse(lambda fields: fields["databases"][1].update(root="0xd6"))
        self.assertEqual(self.found(), [])


class FieldsOfABlockHeader(BlockHeader):
    """The header, each database and each quote have exactly their fields, in a good case
    and in a refused one."""

    def test_a_header_without_one_of_its_fields(self):
        for name in block_header():
            with self.subTest(name):
                self.assert_both_refused(
                    lambda fields: fields.pop(name),
                    f"a case of label 0x0804 has no field {name}",
                )

    def test_a_header_with_another_field(self):
        # A field of another label, and one that stands in an entry.
        for name, value in (
            ("salt", "0x7071"),
            ("rootHeight", "9"),
            ("root", "0x7071"),
            ("price", "9"),
        ):
            with self.subTest(name):
                self.assert_both_refused(
                    lambda fields: fields.update({name: value}),
                    f"a case of label 0x0804 has the field {name}, "
                    "which that label does not have",
                )

    def test_databases_or_quotes_that_are_not_a_list(self):
        for name in ENTRY_FIELDS:
            with self.subTest(name):
                self.assert_both_refused(
                    lambda fields: fields.update({name: fields[name][0]}),
                    f"field {name} of label 0x0804 is not a list",
                )

    def test_an_entry_without_one_of_its_fields(self):
        for name, held in ENTRY_FIELDS.items():
            for place in (0, 1):
                for field in held:
                    with self.subTest(name, place=place, field=field):
                        self.assert_both_refused(
                            lambda fields: fields[name][place].pop(field),
                            f"an entry of {name} has no field {field}",
                        )

    def test_an_entry_with_another_field(self):
        # A field of no label, of the header and of the other list.
        for name, field, value in (
            ("databases", "salt", "0x7071"),
            ("databases", "epoch", "9"),
            ("databases", "price", "9"),
            ("quotes", "salt", "0x7071"),
            ("quotes", "gasPrice", "9"),
            ("quotes", "root", "0x7071"),
        ):
            with self.subTest(name, field=field):
                self.assert_both_refused(
                    lambda fields: fields[name][1].update({field: value}),
                    f"an entry of {name} has the field {field}, which such an entry "
                    "does not have",
                )

    def test_extra_bytes_in_a_refused_case_pass(self):
        self.refuse(lambda fields: fields.update(extraBytes="0xff"), "leftover")
        self.assertEqual(self.found(), [])

    def test_extra_bytes_in_a_good_case(self):
        self.add({**block_header(), "extraBytes": "0xff"})
        self.assert_only(
            "case m: a case of label 0x0804 has the field extraBytes, "
            "which that label does not have"
        )


class CountsOfABlockHeader(BlockHeader):
    """The programs count the databases and the vaults. Only a refused case of 0x0804 gives
    another number, at the top of its input."""

    def only(self, name: str) -> str:
        return f"field {name} is only for a refused case of label 0x0804"

    def test_in_a_refused_case_passes(self):
        for name in COUNT_FIELDS:
            with self.subTest(name):
                self.setUp()
                self.refuse(lambda fields: fields.update({name: "9"}))
                self.assertEqual(self.found(), [])

    def test_in_a_good_case(self):
        for name in COUNT_FIELDS:
            with self.subTest(name):
                self.setUp()
                self.add({**block_header(), name: "2"})
                self.assert_only(f"case m: {self.only(name)}")

    def test_in_a_case_of_another_label(self):
        # Case e is good and case b is refused.
        for name in COUNT_FIELDS:
            for identifier in ("e", "b"):
                with self.subTest(name, case=identifier):
                    self.setUp()
                    self.case(identifier)["input"][name] = "2"
                    self.assert_only(f"case {identifier}: {self.only(name)}")

    def test_in_an_entry(self):
        for name in COUNT_FIELDS:
            for held in ENTRY_FIELDS:
                with self.subTest(name, held=held):
                    self.setUp()
                    self.refuse(lambda fields: fields[held][0].update({name: "2"}))
                    self.assert_only(
                        f"case z: field {name} does not stand at the top of the input"
                    )


class RulesOfAGoodBlockHeader(BlockHeader):
    """A good case has each first operation kept below its number of operations, and its
    quotes by asset number. A refused case may break either."""

    KEPT = "a good case of label 0x0804 has each firstOperationKept below its numberOfOperations"
    ORDER = "a good case of label 0x0804 has its quotes by asset number, lowest first"

    def assert_only_in_a_refused_case(self, alter, message: str, reason: str):
        fields = block_header()
        alter(fields)
        self.setUp()
        self.add(fields)
        self.assert_only(f"case m: {message}")
        self.setUp()
        self.refuse(alter, reason)
        self.assertEqual(self.found(), [])

    def test_a_first_operation_kept_equal_or_higher(self):
        for place, number in ((0, "10"), (0, "11"), (1, "222"), (1, "223")):
            with self.subTest(place=place, number=number):
                self.assert_only_in_a_refused_case(
                    lambda fields: fields["databases"][place].update(firstOperationKept=number),
                    self.KEPT,
                    "position",
                )

    def test_quotes_swapped(self):
        for first, second in ((0, 1), (1, 2)):

            def swap(fields):
                quotes = fields["quotes"]
                quotes[first], quotes[second] = quotes[second], quotes[first]

            with self.subTest((first, second)):
                self.assert_only_in_a_refused_case(swap, self.ORDER, "order")


class EqualValuesOfABlockHeader(BlockHeader):
    """One good case has all its values different, over the header and both lists, and
    another number of databases than of vaults."""

    WORDS = "different and other numbers of databases and vaults"
    NUMBERS = f"label 0x0804 has no good case with all its number fields {WORDS}"
    HEX = f"label 0x0804 has no good case with all its hex fields {WORDS}"

    def equal(self, message: str, alter):
        self.setUp()
        self.change(alter)
        self.assert_only(message)

    def test_two_equal_values_in_one_entry(self):
        self.equal(self.HEX, lambda fields: fields["databases"][0].update(secondRoot="0xd2d3"))
        self.equal(self.NUMBERS, lambda fields: fields["quotes"][2].update(quickRoom="230"))

    def test_two_equal_values_in_two_entries(self):
        self.equal(self.HEX, lambda fields: fields["databases"][1].update(root="0xd2d3"))
        self.equal(self.NUMBERS, lambda fields: fields["quotes"][2].update(price="225"))
        self.equal(self.NUMBERS, lambda fields: fields["quotes"][0].update(quickUse="222"))

    def test_a_value_of_an_entry_equal_to_one_of_the_header(self):
        self.equal(self.HEX, lambda fields: fields["databases"][1].update(secondRoot="0xc8c9"))
        self.equal(self.NUMBERS, lambda fields: fields["quotes"][0].update(price="219"))
        self.equal(
            self.NUMBERS,
            lambda fields: fields["databases"][1].update(numberOfOperations="32768"),
        )

    def test_as_many_databases_as_vaults(self):
        self.change(lambda fields: fields["quotes"].pop())
        self.assertEqual(self.found(), [self.NUMBERS, self.HEX])

    def test_the_different_values_and_numbers_are_asked_of_one_case(self):
        # The first case has as many databases as vaults, the second has equal values.
        self.change(lambda fields: fields["quotes"].pop())
        fields = block_header()
        fields["view"] = fields["epoch"]
        fields["leaderName"] = fields["contentHash"]
        self.add(fields)
        self.assertEqual(self.found(), [self.NUMBERS, self.HEX])

    def test_one_good_case_with_all_different_is_enough(self):
        fields = block_header()
        fields["view"] = fields["epoch"]
        fields["leaderName"] = fields["contentHash"]
        fields["quotes"].pop()
        self.add(fields)
        self.assertEqual(self.found(), [])


class FieldsOfABlockHeaderElsewhere(BlockHeader):
    """The new fields stand in the cases of 0x0804 only, and the hash of the parent block in
    those of 0x0803 too."""

    def only(self, name: str) -> str:
        return f"field {name} is only for a case of label 0x0804"

    def test_in_a_case_of_another_label(self):
        for name, value in NEW_IN_A_BLOCK_HEADER.items():
            for where, fields in (
                ("top", {name: value}),
                ("below", {"lines": [{"share": "1", name: value}]}),
            ):
                # Case e is good and case b is refused.
                for identifier in ("e", "b"):
                    with self.subTest(name, where=where, case=identifier):
                        self.setUp()
                        self.case(identifier)["input"].update(fields)
                        self.assert_only(f"case {identifier}: {self.only(name)}")

    def test_in_a_case_of_a_name_or_of_the_order_hash(self):
        for name, value in NEW_IN_A_BLOCK_HEADER.items():
            with self.subTest(name):
                self.setUp()
                self.events["cases"].append(
                    {"id": "n", "label": "Deposited", "input": {name: value}}
                )
                self.assert_only(f"case n: {self.only(name)}")
                self.setUp()
                self.labels.append(label("0x0803", None))
                self.add({**MADE_UP_ORDER, name: value}, "0x0803")
                self.assert_only(f"case m: {self.only(name)}")

    def test_the_hash_of_the_parent_block_stands_in_both_labels(self):
        self.labels.append(label("0x0803", None))
        self.add(dict(MADE_UP_ORDER), "0x0803")
        self.assertEqual(self.found(), [])

    def test_the_transaction_hash_in_a_block_header(self):
        self.assert_both_refused(
            lambda fields: fields.update(transactionHash="0x2021"),
            "field transactionHash is only for a case of label 0x0803",
        )


def database(root: int, second: str, kept: int, operations: int) -> dict:
    return {
        "root": pattern(root, 32),
        "secondRoot": second,
        "firstOperationKept": str(kept),
        "numberOfOperations": str(operations),
    }


def quote(asset: int, use: int, room: int, price: int) -> dict:
    return {
        "asset": str(asset),
        "quickUse": str(use),
        "quickRoom": str(room),
        "price": str(price),
    }


# SIE-746, "Good cases". The values are patterns. In "all different" each number fills its
# bytes as far as its own rules allow: at most 2^34 notes, deposits below 2^32 and
# operations below 2^40. It is a carry block, so the old tip and the last old block stand in.
BLOCK_ALL_DIFFERENT = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "restartNumber": str(0x1112131415161718),
    "sietchBlockNumber": str(0x0102030405060708),
    "timeInMilliseconds": str(0x2122232425262728),
    "epoch": str(0x3132333435363738),
    "view": str(0x5152535455565758),
    "leaderName": pattern(0x00, 32),
    "parentView": str(0x4142434445464748),
    "parentBlockHash": pattern(0x0C, 32),
    "ethereumBlockNumber": str(0x6162636465666768),
    "ethereumBlockHash": pattern(0x18, 32),
    "ethereumBlockTime": str(0x7172737475767778),
    "oldTipNumber": str(0x010203040506070B),
    "oldTipHash": pattern(0x24, 32),
    "lastOldBlockNumber": str(0x0102030405060706),
    "lastOldBlockRestartNumber": str(0x1112131415161716),
    "placeInNextOldBlock": str(0x01020304),
    "noteTreeRoot": pattern(0x30, 32),
    "spendLabelTreeRoot": pattern(0x3C, 32),
    "disputedTreeRoot": pattern(0x48, 32),
    "depositTreeRoot": pattern(0x54, 32),
    "notesInTree": str(0x0201020304),
    "highestDepositWithNote": str(0x11121314),
    "lastNormalRequestRead": str(0x8182838485868788),
    "lastReopenedPlaceRead": str(0x9192939495969798),
    "highestBatchNumber": str(0xA1A2A3A4A5A6A7A8),
    "openProofBytes": str(0xB1B2B3B4B5B6B7B8),
    "gasPrice": str(0xC1C2C3C4C5C6C7C8),
    "contentLength": str(0x00010203),
    "contentHash": pattern(0x60, 32),
    "databases": [
        database(0x6C, pattern(0x78, 32), 0x0102030405, 0x1112131415),
        database(0x84, pattern(0x90, 32), 0x2122232425, 0x3132333435),
    ],
    "quotes": [
        quote(1, 0x0102030405060708090A0B0C, 0x1112131415161718191A1B1C, 10**18),
        quote(
            0x0203,
            0x2122232425262728292A2B2C,
            0x3132333435363738393A3B3C,
            0x4142434445464748494A4B4C,
        ),
        quote(
            0x030405,
            0x5152535455565758595A5B5C,
            0x6162636465666768696A6B6C,
            0x7172737475767778797A7B7C,
        ),
    ],
}
BLOCK_ORDINARY = {
    "interfaceVersion": "0x0100",
    "generation": "32768",
    "restartNumber": "1",
    "sietchBlockNumber": "1000",
    "timeInMilliseconds": "1800000000000",
    "epoch": "2",
    "view": "12",
    "leaderName": pattern(0xA0, 32),
    "parentView": "11",
    "parentBlockHash": pattern(0xB0, 32),
    "ethereumBlockNumber": "5000",
    "ethereumBlockHash": pattern(0xC0, 32),
    "ethereumBlockTime": "1799999000",
    "oldTipNumber": "0",
    "oldTipHash": ZERO_HASH,
    "lastOldBlockNumber": "0",
    "lastOldBlockRestartNumber": "0",
    "placeInNextOldBlock": "0",
    "noteTreeRoot": pattern(0x20, 32),
    "spendLabelTreeRoot": pattern(0x40, 32),
    "disputedTreeRoot": pattern(0x60, 32),
    "depositTreeRoot": pattern(0x80, 32),
    "notesInTree": "40",
    "highestDepositWithNote": "7",
    "lastNormalRequestRead": "3",
    "lastReopenedPlaceRead": "1",
    "highestBatchNumber": "9",
    "openProofBytes": "450000",
    "gasPrice": "1100000000",
    "contentLength": "1000",
    "contentHash": pattern(0xD0, 32),
    "databases": [
        database(0xE0, ZERO_HASH, 0, 2000),
        database(0x10, ZERO_HASH, 100, 3000),
    ],
    "quotes": [
        quote(1, 0, 5 * 10**18, 10**18),
        quote(2, 250000000, 750000000, 3000000000),
    ],
}
# The one change of each further good case, by the end of its id.
BLOCK_OTHERS = {
    "other-view": {"view": "13"},
    "other-leader": {"leaderName": pattern(0xA1, 32)},
    "other-restart-number": {"restartNumber": "2"},
}
# The fields of the carry at the offsets 164 to 223, which are zero outside a carry block.
CARRY_FIELDS = (
    "oldTipNumber",
    "oldTipHash",
    "lastOldBlockNumber",
    "lastOldBlockRestartNumber",
    "placeInNextOldBlock",
)
# ADR-101 section 13: the bytes of each value of the header and of both lists.
BLOCK_BYTES = {
    "interfaceVersion": 2,
    "generation": 2,
    "restartNumber": 8,
    "sietchBlockNumber": 8,
    "timeInMilliseconds": 8,
    "epoch": 8,
    "view": 8,
    "leaderName": 32,
    "parentView": 8,
    "parentBlockHash": 32,
    "ethereumBlockNumber": 8,
    "ethereumBlockHash": 32,
    "ethereumBlockTime": 8,
    "oldTipNumber": 8,
    "oldTipHash": 32,
    "lastOldBlockNumber": 8,
    "lastOldBlockRestartNumber": 8,
    "placeInNextOldBlock": 4,
    "noteTreeRoot": 32,
    "spendLabelTreeRoot": 32,
    "disputedTreeRoot": 32,
    "depositTreeRoot": 32,
    "notesInTree": 8,
    "highestDepositWithNote": 8,
    "lastNormalRequestRead": 8,
    "lastReopenedPlaceRead": 8,
    "highestBatchNumber": 8,
    "openProofBytes": 8,
    "gasPrice": 8,
    "contentLength": 4,
    "contentHash": 32,
    "root": 32,
    "secondRoot": 32,
    "firstOperationKept": 8,
    "numberOfOperations": 8,
    "asset": 8,
    "quickUse": 12,
    "quickRoom": 12,
    "price": 12,
}


def good_cases_of_block_header() -> dict:
    """The input of each good case of the issue by its id."""
    found = {
        "block-header-all-different": BLOCK_ALL_DIFFERENT,
        "block-header-ordinary": BLOCK_ORDINARY,
    }
    for word, change in BLOCK_OTHERS.items():
        found[f"block-header-{word}"] = {**BLOCK_ORDINARY, **change}
    return copy.deepcopy(found)


def refused_cases_of_block_header() -> dict:
    """Each refused case of the issue by its id, as its reason and its one change to "all
    different"."""
    fields = copy.deepcopy(BLOCK_ALL_DIFFERENT)
    databases, quotes = fields["databases"], fields["quotes"]

    def in_database(place: int, name: str, value: str) -> dict:
        changed = copy.deepcopy(databases)
        changed[place][name] = value
        return {"databases": changed}

    def lengths(value: str) -> tuple:
        return ("short", value[:-2]), ("long", value + "ff")

    found = {}
    for word, value in lengths(fields["parentBlockHash"]):
        found[f"block-header-parent-block-hash-{word}"] = ("length", {"parentBlockHash": value})
    for word, value in lengths(databases[1]["root"]):
        found[f"block-header-database-root-{word}"] = ("length", in_database(1, "root", value))
    found["block-header-version"] = ("version", {"interfaceVersion": "0x0101"})
    for name, word, reason, number in (
        ("databases", "one-more", "length", "3"),
        ("databases", "highest", "length", "65535"),
        ("databases", "one-less", "leftover", "1"),
        ("vaults", "one-more", "length", "4"),
        ("vaults", "highest", "length", "65535"),
        ("vaults", "one-less", "leftover", "2"),
    ):
        field = f"numberOf{name.capitalize()}"
        found[f"block-header-number-of-{name}-{word}"] = (reason, {field: number})
    found["block-header-leftover"] = ("leftover", {"extraBytes": "0xff"})
    for word, place, more in (("equal", 0, 0), ("higher", 1, 1)):
        number = str(int(databases[place]["numberOfOperations"]) + more)
        found[f"block-header-first-operation-kept-{word}"] = (
            "position",
            in_database(place, "firstOperationKept", number),
        )
    found["block-header-quote-order"] = ("order", {"quotes": [quotes[0], quotes[2], quotes[1]]})
    return found


class TheCommittedBlockHeaderCases(unittest.TestCase):
    """The cases of SIE-746, while they wait and once they stand in inputs.json."""

    ORIGIN = "block-header-all-different"

    def setUp(self):
        self.cases = []
        for name in ("inputs.json", "inputs-block-header.json"):
            if (check.VECTORS / name).exists():
                self.cases += json.loads((check.VECTORS / name).read_text())["cases"]
        self.by_id = {case["id"]: case for case in self.cases}
        self.good = good_cases_of_block_header()
        self.refused = refused_cases_of_block_header()

    def held(self, identifier: str) -> dict:
        """The input of a good case, as the files hold it."""
        return self.by_id[identifier]["input"]

    def test_there_are_5_good_and_15_refused_cases(self):
        self.assertEqual((len(self.good), len(self.refused)), (5, 15))
        self.assertEqual(
            Counter(reason for reason, _ in self.refused.values()),
            {"length": 8, "leftover": 3, "version": 1, "position": 2, "order": 1},
        )

    def test_the_good_cases(self):
        for identifier, fields in self.good.items():
            with self.subTest(identifier):
                self.assertEqual(
                    self.by_id[identifier],
                    {"id": identifier, "label": "0x0804", "input": fields},
                )

    def test_the_refused_cases(self):
        for identifier, (reason, change) in self.refused.items():
            with self.subTest(identifier):
                self.assertEqual(
                    self.by_id[identifier],
                    {
                        "id": identifier,
                        "label": "0x0804",
                        "input": {**self.good[self.ORIGIN], **change},
                        "refused": reason,
                        "madeFrom": self.ORIGIN,
                    },
                )

    def test_no_other_case_of_the_label(self):
        self.assertEqual(
            sorted(case["id"] for case in self.cases if case["label"] == "0x0804"),
            sorted([*self.good, *self.refused]),
        )

    def test_each_value_has_its_bytes(self):
        for identifier in self.good:
            fields = self.held(identifier)
            for name, value in values_in(fields):
                with self.subTest(identifier, name=name, value=value):
                    if value.startswith("0x"):
                        self.assertEqual(len(value), 2 + 2 * BLOCK_BYTES[name])
                    else:
                        self.assertLess(int(value), 256 ** BLOCK_BYTES[name])

    def test_the_headers_have_740_and_696_bytes(self):
        # The two numbers of entries have 2 bytes each and stand in no case.
        for identifier, total in (
            ("block-header-all-different", 740),
            ("block-header-ordinary", 696),
        ):
            with self.subTest(identifier):
                held = values_in(self.held(identifier))
                self.assertEqual(sum(BLOCK_BYTES[name] for name, _ in held) + 2 + 2, total)

    def test_every_good_case_keeps_the_plain_rules_of_the_issue(self):
        # A refused case is a good case with its one fault, see test_the_refused_cases.
        for identifier in self.good:
            with self.subTest(identifier):
                fields = self.held(identifier)
                self.assertLessEqual(int(fields["notesInTree"]), 2**34)
                self.assertLess(int(fields["highestDepositWithNote"]), 2**32)
                for entry in fields["databases"]:
                    kept = int(entry["firstOperationKept"])
                    operations = int(entry["numberOfOperations"])
                    self.assertLess(kept, operations)
                    self.assertLess(operations, 2**40)
                prices = [int(entry["price"]) for entry in fields["quotes"]]
                self.assertEqual(prices.count(10**18), 1)
                self.assertNotIn(0, prices)
                header = 448 + 80 * len(fields["databases"]) + 44 * len(fields["quotes"])
                self.assertLessEqual(header + int(fields["contentLength"]), 4_194_304)
                assets = [int(entry["asset"]) for entry in fields["quotes"]]
                self.assertEqual(assets, sorted(set(assets)))

    def test_all_different_is_a_carry_block_with_every_field_filled(self):
        fields = self.held("block-header-all-different")
        self.assertEqual((len(fields["databases"]), len(fields["quotes"])), (2, 3))
        values = values_in(fields)
        self.assertEqual(len(values), 31 + 2 * 4 + 3 * 4)
        self.assertEqual(len({value for _, value in values}), len(values))
        for name in ("epoch", "view", "parentView", "openProofBytes"):
            with self.subTest(name):
                self.assertGreater(int(fields[name]), 2**53)
        for entry in fields["quotes"]:
            self.assertGreater(int(entry["quickUse"]), 2**64)
            self.assertGreater(int(entry["quickRoom"]), 2**64)
        for name, value in values:
            with self.subTest(name):
                if value.startswith("0x"):
                    held = bytes.fromhex(value[2:])
                else:
                    held = int(value).to_bytes(BLOCK_BYTES[name], "big")
                self.assertTrue(any(held))
                self.assertNotEqual(held, held[::-1])

    def test_ordinary_has_no_carry_and_no_second_root(self):
        fields = self.held("block-header-ordinary")
        self.assertEqual((len(fields["databases"]), len(fields["quotes"])), (2, 2))
        self.assertEqual(
            [fields[name] for name in CARRY_FIELDS], ["0", ZERO_HASH, "0", "0", "0"]
        )
        self.assertEqual(
            [entry["secondRoot"] for entry in fields["databases"]], [ZERO_HASH] * 2
        )

    def test_the_others_are_ordinary_with_one_field_changed(self):
        ordinary = self.held("block-header-ordinary")
        for word, name in (
            ("other-view", "view"),
            ("other-leader", "leaderName"),
            ("other-restart-number", "restartNumber"),
        ):
            with self.subTest(word):
                fields = self.held(f"block-header-{word}")
                self.assertEqual(
                    [key for key in fields if fields[key] != ordinary[key]], [name]
                )
                self.assertEqual(fields.keys(), ordinary.keys())


if __name__ == "__main__":
    unittest.main()
