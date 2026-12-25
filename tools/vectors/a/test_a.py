import ast
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import keccak
import main


FOLDER = Path(__file__).resolve().parent


def copy_folder(destination: str) -> Path:
    ignore = shutil.ignore_patterns("__pycache__")
    return Path(shutil.copytree(FOLDER, Path(destination) / "a", ignore=ignore))


def files(folder: str) -> dict[Path, bytes | None]:
    return {
        path: path.read_bytes() if path.is_file() else None
        for path in Path(folder).rglob("*")
    }


def run_program(folder: Path, cwd: str) -> subprocess.CompletedProcess:
    # -B, or __pycache__ counts as a written file.
    return subprocess.run(
        [sys.executable, "-B", str(folder / "main.py")],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def foreign_imports(folder: Path) -> list[str]:
    """Imports that are neither the standard library's nor a module of folder."""
    own = {path.stem for path in folder.glob("*.py")}
    allowed = sys.stdlib_module_names | own
    found = []
    for path in sorted(folder.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                # A relative import keeps its dots, so it is never allowed.
                names = ["." * node.level + (node.module or "")]
            else:
                continue
            found += [
                f"{path.name}: {name}"
                for name in names
                if name.split(".")[0] not in allowed
            ]
    return found


class Imports(unittest.TestCase):
    def test_the_folder_imports_only_the_standard_library_and_itself(self):
        self.assertEqual(foreign_imports(FOLDER), [])

    def test_a_foreign_import_is_found(self):
        for statement, name in (
            ("import some_package", "some_package"),
            ("import os, some_package.part", "some_package.part"),
            ("from some_package import part", "some_package"),
            ("from .. import part", ".."),
        ):
            with self.subTest(statement), tempfile.TemporaryDirectory() as temporary:
                folder = copy_folder(temporary)
                with (folder / "keccak.py").open("a") as source:
                    source.write(f"\ndef late():\n    {statement}\n")

                self.assertEqual(foreign_imports(folder), [f"keccak.py: {name}"])


class Program(unittest.TestCase):
    def test_exits_0_when_every_known_answer_is_right(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = run_program(copy_folder(temporary), temporary)

        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def assert_stops_on_a_changed_answer(self, digits: str, name: str):
        with tempfile.TemporaryDirectory() as temporary:
            folder = copy_folder(temporary)
            source = (folder / "main.py").read_text()
            self.assertEqual(source.count(digits), 1)
            changed = ("1" if digits[0] == "0" else "0") + digits[1:]
            (folder / "main.py").write_text(source.replace(digits, changed))
            before = files(temporary)

            result = run_program(folder, temporary)

            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stderr, f"wrong known answer: {name}\n")
            self.assertEqual(files(temporary), before)

    def test_stops_on_a_changed_keccak256_answer(self):
        self.assert_stops_on_a_changed_answer(
            "cbdfd9dee5faad38", "keccakRamps length 135"
        )

    def test_stops_on_a_changed_shake256_answer(self):
        self.assert_stops_on_a_changed_answer(
            "c45dae624ad8a2f5", "shake126Ramps length 135"
        )


class KnownAnswers(unittest.TestCase):
    def test_every_known_answer_is_equal(self):
        answers = {name: rest for name, *rest in main.known_answers()}

        self.assertEqual(
            sorted(answers),
            [
                "keccakRamps length 0",
                "keccakRamps length 135",
                "keccakRamps length 136",
                "keccakRamps length 137",
                "shake126Empty",
                "shake126Ramps length 135",
                "shake126Ramps length 136",
                "shake126Ramps length 137",
                "shakeLongRamps (0, 137)",
                "shakeLongRamps (136, 300)",
            ],
        )
        for name, (actual, expected) in answers.items():
            with self.subTest(name):
                self.assertEqual(actual, expected)


class Shake256(unittest.TestCase):
    def test_equals_hashlib_for_input_lengths_0_to_300(self):
        for length in range(301):
            with self.subTest(length=length):
                data = main.ramp(length)
                self.assertEqual(
                    keccak.shake256(data, 300), hashlib.shake_256(data).digest(300)
                )

    def test_equals_hashlib_for_output_lengths_around_the_block(self):
        data = main.ramp(3)
        for output_length in (0, 1, 135, 136, 137, 271, 272, 273):
            with self.subTest(output_length=output_length):
                self.assertEqual(
                    keccak.shake256(data, output_length),
                    hashlib.shake_256(data).digest(output_length),
                )

    def test_refuses_a_negative_output_length(self):
        with self.assertRaises(ValueError):
            keccak.shake256(b"", -1)


if __name__ == "__main__":
    unittest.main()
