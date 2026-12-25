#!/usr/bin/env python3
"""Tests of tools/check-vendor.py, each on a temporary copy of vendor/.

The checker runs as a process of its own: importing it would leave a
__pycache__ folder in the repository.
"""

from pathlib import Path
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parent.parent
CHECKER = REPO / "tools" / "check-vendor.py"


class CheckVendorTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "root"
        shutil.copytree(REPO / "vendor", self.root / "vendor", symlinks=True)
        self.folder = self.root / "vendor" / "lean-sphincs"
        self.manifest = self.root / "vendor" / "lean-sphincs.sha256"
        self.outside = Path(temp.name) / "outside"
        self.outside.mkdir()

    def check(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CHECKER)],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def expect_refusal(self, *lines: str) -> None:
        """The check fails and reports exactly these problems, one a line."""
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.splitlines(), list(lines))

    def list_file(self, listed: str, content: bytes) -> None:
        digest = hashlib.sha256(content).hexdigest()
        with self.manifest.open("a") as manifest:
            manifest.write(f"{digest}  {listed}\n")

    def test_unchanged_copy_passes(self) -> None:
        result = self.check()

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_changed_file_is_refused(self) -> None:
        with (self.folder / "src" / "LeanSphincs.sol").open("ab") as file:
            file.write(b" ")

        self.expect_refusal("changed: src/LeanSphincs.sol")

    def test_missing_file_is_refused(self) -> None:
        (self.folder / "asm" / "main.eas").unlink()

        self.expect_refusal("missing: asm/main.eas")

    def test_extra_file_is_refused(self) -> None:
        (self.folder / "src" / "Extra.sol").write_text("")

        self.expect_refusal("extra: src/Extra.sol")

    def test_extra_file_in_a_build_folder_is_refused(self) -> None:
        (self.folder / "out").mkdir()
        (self.folder / "out" / "Extra.json").write_text("{}")

        self.expect_refusal("extra: out/Extra.json")

    def test_folder_that_cannot_be_read_is_refused(self) -> None:
        folder = self.folder / "hidden"
        folder.mkdir()
        (folder / "Extra.sol").write_text("")
        folder.chmod(0)
        self.addCleanup(folder.chmod, 0o700)

        self.expect_refusal("cannot be read: hidden")

    def test_link_to_a_file_with_the_same_content_is_refused(self) -> None:
        file = self.folder / "README.md"
        file.rename(self.outside / "README.md")
        file.symlink_to(self.outside / "README.md")

        self.expect_refusal("symbolic link: README.md")

    def test_link_to_a_folder_with_the_same_content_is_refused(self) -> None:
        folder = self.folder / "asm"
        folder.rename(self.outside / "asm")
        folder.symlink_to(self.outside / "asm", target_is_directory=True)

        self.expect_refusal("symbolic link: asm")

    def test_link_in_place_of_the_copied_folder_is_refused(self) -> None:
        self.folder.rename(self.outside / "lean-sphincs")
        self.folder.symlink_to(self.outside / "lean-sphincs", target_is_directory=True)

        self.expect_refusal("symbolic link: vendor/lean-sphincs")

    def test_listed_path_above_the_folder_is_refused(self) -> None:
        (self.root / "vendor" / "beside.txt").write_bytes(b"beside")
        self.list_file("../beside.txt", b"beside")

        self.expect_refusal("path leaves the folder: ../beside.txt")

    def test_listed_absolute_path_is_refused(self) -> None:
        target = self.outside / "elsewhere.txt"
        target.write_bytes(b"elsewhere")
        self.list_file(str(target), b"elsewhere")

        self.expect_refusal(f"path leaves the folder: {target}")

    def test_line_that_is_not_a_hash_and_a_path_is_refused(self) -> None:
        with self.manifest.open("a") as manifest:
            manifest.write("README.md\n")

        self.expect_refusal("unreadable line in vendor/lean-sphincs.sha256: README.md")


if __name__ == "__main__":
    unittest.main()
