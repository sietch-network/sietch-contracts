"""Tests compare.py in temporary copies of the vector programs and files.

No assertion may print bytes or a result that a program worked out: the log of a run is
public. Whole files and outputs are therefore compared with assertTrue and assertFalse.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

import compare


ROOT = Path(__file__).resolve().parents[2]
NODE_MODULES = ROOT / "tools" / "vectors" / "b" / "node_modules"
INPUTS = json.loads((ROOT / "vectors" / "inputs.json").read_bytes())["cases"]

# A good case and a refused one that are not the first, so that a place has to be counted.
GOOD = [case["id"] for case in INPUTS if "refused" not in case][3]
REFUSED = [case["id"] for case in INPUTS if case.get("refused", "length") != "length"][1]

FORM = "only in form (spacing or order of keys)"


def render(document) -> bytes:
    return (json.dumps(document, indent=2) + "\n").encode()


def file_for(output: dict) -> bytes:
    """The published file that follows from a program's output, as vectors/README.md says."""
    counts = Counter(case["label"] for case in output["cases"])
    return render(
        {
            "interfaceVersion": output["interfaceVersion"],
            "counts": {label: str(counts[label]) for label in sorted(counts)},
            "cases": output["cases"],
        }
    )


def setUpModule():
    global REAL, EXPECTED
    if not NODE_MODULES.is_dir():
        raise RuntimeError(
            "tools/vectors/b/node_modules is missing: "
            "npm ci --ignore-scripts --prefix tools/vectors/b"
        )
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "a.json"
        program = ROOT / "tools" / "vectors" / "a" / "main.py"
        subprocess.run(
            [sys.executable, "-B", str(program), str(output)], check=True, capture_output=True
        )
        REAL = output.read_bytes()
    EXPECTED = file_for(json.loads(REAL))


def value_at(text: bytes, identifier: str, field: str) -> int:
    """The position of the first hex digit of a field of a case."""
    start = text.index(f'"id": "{identifier}",'.encode())
    key = f'\n      "{field}": "0x'.encode()
    return text.index(key, start) + len(key)


def changed_at(text: bytes, position: int) -> bytes:
    digit = b"1" if text[position : position + 1] == b"0" else b"0"
    return text[:position] + digit + text[position + 1 :]


def case_of(output: dict, identifier: str) -> dict:
    return next(case for case in output["cases"] if case["id"] == identifier)


def leave_out(output: dict):
    output["cases"].remove(case_of(output, GOOD))


class Copy(unittest.TestCase):
    """A copy with the real programs and, as the committed file, the one that follows."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        ignored = shutil.ignore_patterns("node_modules", "__pycache__")
        shutil.copytree(ROOT / "tools" / "vectors", self.root / "tools" / "vectors", ignore=ignored)
        shutil.copytree(ROOT / "vectors", self.root / "vectors")
        (self.root / "tools" / "vectors" / "b" / "node_modules").symlink_to(NODE_MODULES)
        self.file = self.root / "vectors" / "sietch-vectors.json"
        self.file.write_bytes(EXPECTED)

    def compare(self, *arguments: str, path: str | None = None) -> subprocess.CompletedProcess:
        environment = dict(os.environ) if path is None else {**os.environ, "PATH": path}
        program = self.root / "tools" / "vectors" / "compare.py"
        return subprocess.run(
            [sys.executable, "-B", str(program), *arguments],
            capture_output=True,
            text=True,
            env=environment,
        )

    def files(self) -> dict:
        """Every file of the copy with its bytes."""
        return {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file() and "node_modules" not in path.parts
        }

    def program(self, name: str, output: bytes | None, status: int = 0):
        """The program `name` in the copy writes `output`, if any, and ends with `status`."""
        prepared = self.root / f"prepared-{name}.json"
        if output is not None:
            prepared.write_bytes(output)
        if name == "A":
            lines = ["import shutil, sys", "print('PROGRAM-MESSAGE', file=sys.stderr)"]
            if output is not None:
                lines.append(f"shutil.copyfile({str(prepared)!r}, sys.argv[1])")
            lines.append(f"sys.exit({status})")
        else:
            lines = [
                'import { copyFileSync } from "node:fs";',
                'console.error("PROGRAM-MESSAGE");',
            ]
            if output is not None:
                lines.append(f"copyFileSync({json.dumps(str(prepared))}, process.argv[2]);")
            lines.append(f"process.exit({status});")
        main = "main.py" if name == "A" else "main.ts"
        (self.root / "tools" / "vectors" / name.lower() / main).write_text("\n".join(lines) + "\n")

    def altered(self, name: str, alter):
        """The program `name` gives the real output, changed by `alter`."""
        output = json.loads(REAL)
        alter(output)
        self.program(name, render(output))

    def assert_fails(self, result: subprocess.CompletedProcess, *lines: str):
        self.assertEqual((result.returncode, result.stderr.splitlines()), (1, list(lines)))

    def assert_not_written(self, *lines: str):
        """--write fails with `lines`, keeps an older file and does not make a missing one."""
        for older in (b"older\n", b"{}", b"[]", None):
            if older is None:
                self.file.unlink()
            else:
                self.file.write_bytes(older)
            before = self.files()
            self.assert_fails(self.compare("--write"), *lines)
            self.assertTrue(self.files() == before, "a file was changed, made or removed")


class Replayed(Copy):
    """Both programs are replaced by their real output, so that a test varies one thing only,
    and a run does not take the second that program A needs.
    """

    def setUp(self):
        super().setUp()
        self.program("A", REAL)
        self.program("B", REAL)


class CommittedFile(Replayed):
    def assert_only_reads(self, *lines: str):
        before = self.files()
        self.assert_fails(self.compare(), *lines)
        self.assertTrue(self.files() == before, "a file was changed, made or removed")

    def differs(self, position: int, place: str) -> str:
        return f"sietch-vectors.json differs at byte {position}, counted from 0: {place}"

    def test_the_file_that_follows_passes_and_nothing_changes(self):
        before = self.files()
        result = self.compare()
        self.assertEqual(
            (result.returncode, result.stdout, result.stderr),
            (0, f"sietch-vectors.json matches both programs: {len(INPUTS)} cases\n", ""),
        )
        self.assertTrue(self.files() == before, "a file was changed, made or removed")

    def test_one_byte_changed(self):
        position = value_at(EXPECTED, GOOD, "result")
        self.file.write_bytes(changed_at(EXPECTED, position))
        self.assert_only_reads(self.differs(position, f"case {GOOD}, field result"))

    def test_no_value_is_printed(self):
        position = value_at(EXPECTED, GOOD, "result")
        self.file.write_bytes(changed_at(EXPECTED, position))
        result = self.compare()
        real = case_of(json.loads(REAL), GOOD)["result"][2:]
        for value in (real, changed_at(EXPECTED, position)[position : position + 64].decode()):
            self.assertFalse(value in result.stdout + result.stderr, "a value was printed")

    def test_one_field_of_a_case_changed(self):
        position = value_at(EXPECTED, GOOD, "bytes")
        self.file.write_bytes(changed_at(EXPECTED, position))
        self.assert_only_reads(self.differs(position, f"case {GOOD}, field bytes"))

    def test_a_byte_that_breaks_the_json(self):
        position = EXPECTED.index(b'"', value_at(EXPECTED, GOOD, "result"))
        self.file.write_bytes(EXPECTED[:position] + b"x" + EXPECTED[position + 1 :])
        self.assert_only_reads(
            self.differs(position, f"case {GOOD}, field result"),
            "sietch-vectors.json: cannot be read (JSONDecodeError)",
        )

    def test_a_count_changed(self):
        label = INPUTS[0]["label"]
        key = f'"{label}": "'.encode()
        position = EXPECTED.index(key) + len(key)
        self.file.write_bytes(EXPECTED[:position] + b"0" + EXPECTED[position + 1 :])
        self.assert_only_reads(
            self.differs(position, "field counts"),
            f"sietch-vectors.json: counts: the number for label {label} is wrong",
        )

    def test_a_case_of_the_inputs_missing(self):
        document = json.loads(EXPECTED)
        leave_out(document)
        self.file.write_bytes(render(document))
        result = self.compare()
        first, *others = result.stderr.splitlines()
        self.assertEqual(
            (result.returncode, others), (1, [f"sietch-vectors.json: case {GOOD}: is missing"])
        )
        self.assertRegex(first, f"^sietch-vectors.json differs at byte [0-9]+.*: case {GOOD}, ")

    def test_a_difference_in_form_only(self):
        self.file.write_text(json.dumps(json.loads(EXPECTED)))
        self.assert_only_reads(f"sietch-vectors.json differs {FORM} at byte 1, counted from 0")

    def test_keys_in_another_order(self):
        document = json.loads(EXPECTED)
        order = ("counts", "interfaceVersion", "cases")
        self.file.write_bytes(render({key: document[key] for key in order}))
        self.assert_only_reads(
            f"sietch-vectors.json differs {FORM} at byte 5, counted from 0: field interfaceVersion"
        )

    def test_a_missing_final_newline(self):
        self.file.write_bytes(EXPECTED[:-1])
        self.assert_only_reads(
            f"sietch-vectors.json differs {FORM} at byte {len(EXPECTED) - 1}, counted from 0: "
            f"case {INPUTS[-1]['id']}"
        )

    def test_a_missing_file_stays_missing(self):
        self.file.unlink()
        self.assert_only_reads("sietch-vectors.json: cannot be read (FileNotFoundError)")

    def test_write_replaces_an_older_file(self):
        self.file.write_bytes(b"older\n")
        result = self.compare("--write")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertTrue(self.file.read_bytes() == EXPECTED, "not the file that follows")

    def test_an_unknown_argument(self):
        self.file.unlink()
        before = self.files()
        result = self.compare("--wirte")
        self.assertEqual(
            (result.returncode, result.stderr), (2, "usage: compare.py [--write]\n")
        )
        self.assertTrue(self.files() == before, "a file was changed, made or removed")


class RealPrograms(Copy):
    def test_write_makes_the_file_and_a_run_then_passes(self):
        self.file.unlink()
        written = self.compare("--write")
        self.assertEqual(
            (written.returncode, written.stdout, written.stderr),
            (0, f"wrote sietch-vectors.json: {len(INPUTS)} cases\n", ""),
        )
        self.assertTrue(self.file.read_bytes() == EXPECTED, "not the file that follows")
        self.assertEqual(self.compare().returncode, 0)

    def test_inputs_json_names_another_reason_than_both_find(self):
        inputs = self.root / "vectors" / "inputs.json"
        document = json.loads(inputs.read_bytes())
        case = case_of(document, REFUSED)
        case["refused"] = "seats" if case["refused"] != "seats" else "order"
        inputs.write_bytes(render(document))
        self.assert_not_written(
            f"program A: case {REFUSED}: field refused is not that of inputs.json",
            f"program B: case {REFUSED}: field refused is not that of inputs.json",
        )

    def test_inputs_that_the_check_refuses(self):
        inputs = self.root / "vectors" / "inputs.json"
        document = json.loads(inputs.read_bytes())
        case_of(document, GOOD)["note"] = "x"
        inputs.write_bytes(render(document))
        self.assert_not_written(f"case {GOOD}: unknown key note")

    def test_node_cannot_be_started(self):
        empty = self.root / "empty"
        empty.mkdir()
        self.assert_fails(
            self.compare(path=str(empty)), "program B: cannot be started (FileNotFoundError)"
        )


class OneProgramDiffers(Replayed):
    def assert_one_result_differs(self, name: str, other: str):
        position = value_at(REAL, GOOD, "result")
        self.program(name, changed_at(REAL, position))
        where = f"byte {position} of"
        place = f"counted from 0: case {GOOD}, field result"
        before = self.files()
        self.assert_fails(
            self.compare("--write"),
            f"program {name} differs at {where} its output, {place} "
            f"(program {other} agrees with sietch-vectors.json)",
        )
        self.assertTrue(self.files() == before, "a file was changed, made or removed")
        self.assert_not_written(f"programs A and B differ at {where} their output, {place}")

    def test_a_result_of_program_a(self):
        self.assert_one_result_differs("A", "B")

    def test_a_result_of_program_b(self):
        self.assert_one_result_differs("B", "A")

    def test_only_in_form(self):
        self.program("B", json.dumps(json.loads(REAL)).encode())
        before = self.files()
        self.assert_fails(
            self.compare("--write"),
            f"program B differs {FORM} at byte 1 of its output, counted from 0 "
            "(program A agrees with sietch-vectors.json)",
        )
        self.assertTrue(self.files() == before, "a file was changed, made or removed")

    def assert_case_left_out(self, name: str):
        self.altered(name, leave_out)
        result = self.compare("--write")
        first, second = result.stderr.splitlines()
        self.assertEqual(
            (result.returncode, first), (1, f"program {name}: case {GOOD}: is missing")
        )
        self.assertRegex(second, f"differs? at byte [0-9]+ of .*: case {GOOD}, ")
        self.assertTrue(self.file.read_bytes() == EXPECTED, "the file was changed")
        self.file.unlink()
        self.assertEqual(self.compare("--write").returncode, 1)
        self.assertFalse(self.file.exists())

    def test_a_case_left_out_by_program_a(self):
        self.assert_case_left_out("A")

    def test_a_case_left_out_by_program_b(self):
        self.assert_case_left_out("B")

    def assert_stop(self, name: str, output: bytes | None, status: int, message: str):
        self.program("B" if name == "A" else "A", REAL)
        self.program(name, output, status)
        self.assert_not_written(f"program {name}: {message}")
        self.assertNotIn("PROGRAM-MESSAGE", self.compare().stderr)

    def test_a_program_that_stops(self):
        for name in ("A", "B"):
            with self.subTest(name):
                self.file.write_bytes(EXPECTED)
                self.assert_stop(
                    name, None, 1, "stopped with exit status 1, run it by hand to see why"
                )

    def test_a_program_that_writes_the_right_output_and_fails(self):
        for name in ("A", "B"):
            with self.subTest(name):
                self.file.write_bytes(EXPECTED)
                self.assert_stop(
                    name, REAL, 3, "stopped with exit status 3, run it by hand to see why"
                )

    def test_a_program_that_writes_nothing(self):
        for name in ("A", "B"):
            with self.subTest(name):
                self.file.write_bytes(EXPECTED)
                self.assert_stop(name, None, 0, "wrote no file")


class BothProgramsAlike(Replayed):
    """What comparing A with B alone does not see."""

    def assert_both(self, output: bytes, message: str):
        self.program("A", output)
        self.program("B", output)
        self.assert_not_written(f"program A: {message}", f"program B: {message}")

    def assert_both_altered(self, alter, message: str):
        output = json.loads(REAL)
        alter(output)
        self.assert_both(render(output), message)

    def test_a_case_left_out(self):
        self.assert_both_altered(leave_out, f"case {GOOD}: is missing")

    def test_cases_in_another_order(self):
        def swap(output):
            cases = output["cases"]
            cases[0], cases[1] = cases[1], cases[0]

        self.assert_both_altered(swap, f"case {INPUTS[1]['id']}: is not in its place")

    def test_a_good_case_refused(self):
        def refuse(output):
            case = case_of(output, GOOD)
            del case["bytes"], case["result"]
            case["refused"] = "length"

        self.assert_both_altered(refuse, f"case {GOOD}: field refused is not that of inputs.json")

    def test_a_refused_case_worked_out(self):
        def work_out(output):
            case = case_of(output, REFUSED)
            del case["refused"]
            case["result"] = "0x00"

        self.assert_both_altered(
            work_out, f"case {REFUSED}: field refused is not that of inputs.json"
        )

    def test_another_key_beside_the_cases(self):
        self.assert_both_altered(
            lambda output: output.update(note="x"),
            "output: the keys must be interfaceVersion, cases",
        )

    def test_another_interface_version(self):
        self.assert_both_altered(
            lambda output: output.update(interfaceVersion="0x0101"),
            "output: interfaceVersion must be 0x0100",
        )

    def test_a_key_that_stands_twice(self):
        twice = REAL.replace(b"{", b'{"interfaceVersion": "0x0100",', 1)
        self.assert_both(twice, "output: duplicate key 'interfaceVersion'")

    def test_an_output_that_is_not_json(self):
        self.assert_both(b"{", "output: cannot be read (JSONDecodeError)")


class FailureOfAnOutput(unittest.TestCase):
    """An output names the failure of a refused case as the inputs do. No program is run:
    the cases are made up, with a good one, a refused one that has a failure and one that
    has none."""

    GIVEN = [
        {"id": "good", "label": "0x0511", "input": {"reserve": "0"}},
        {
            "id": "with",
            "label": "0x0511",
            "input": {"reserve": "1"},
            "refused": "length",
            "failure": "undecodable",
            "madeFrom": "good",
        },
        {
            "id": "without",
            "label": "0x0101",
            "input": {"keyIndex": "0"},
            "refused": "length",
            "madeFrom": "good",
        },
    ]

    def found(self, identifier: str | None = None, alter=None) -> list[str]:
        """What is wrong with the output that follows from the cases, one case altered."""
        cases = [
            {**self.GIVEN[0], "bytes": "0x00", "result": "0x00"},
            {key: self.GIVEN[1][key] for key in ("id", "label", "input", "refused", "failure")},
            {key: self.GIVEN[2][key] for key in ("id", "label", "input", "refused")},
        ]
        for case in cases:
            if case["id"] == identifier:
                alter(case)
        output = render({"interfaceVersion": "0x0100", "cases": cases})
        return compare.output_problems(output, self.GIVEN)

    def assert_differs(self, identifier: str, alter):
        self.assertEqual(
            self.found(identifier, alter),
            [f"case {identifier}: field failure is not that of inputs.json"],
        )

    def test_the_failure_of_the_inputs_passes(self):
        self.assertEqual(self.found(), [])

    def test_another_failure(self):
        self.assert_differs("with", lambda case: case.update(failure="invalid"))

    def test_a_refused_case_without_its_failure(self):
        self.assert_differs("with", lambda case: case.pop("failure"))

    def test_a_failure_that_the_inputs_do_not_have(self):
        for identifier in ("without", "good"):
            with self.subTest(identifier):
                self.assert_differs(identifier, lambda case: case.update(failure="invalid"))


if __name__ == "__main__":
    unittest.main()
