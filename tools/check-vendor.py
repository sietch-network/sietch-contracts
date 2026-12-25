#!/usr/bin/env python3
"""Fail unless vendor/lean-sphincs holds exactly the files listed for it.

vendor/lean-sphincs.sha256 has one line for each file, as `shasum -a 256`
writes it, with the path relative to the folder.
"""

from pathlib import Path, PurePosixPath
import hashlib
import os
import re
import sys


FOLDER = Path("vendor/lean-sphincs")
LIST = Path("vendor/lean-sphincs.sha256")
LINE = re.compile(r"([0-9a-f]{64})  (.+)")


def find_problems() -> list[str]:
    # A link can show the listed bytes here and other bytes on another machine.
    if FOLDER.is_symlink():
        return [f"symbolic link: {FOLDER}"]

    problems: list[str] = []
    listed: set[str] = set()
    for line in LIST.read_text().splitlines():
        match = LINE.fullmatch(line)
        if not match:
            problems.append(f"unreadable line in {LIST}: {line}")
            continue
        digest, name = match.groups()
        if PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts:
            problems.append(f"path leaves the folder: {name}")
            continue
        listed.add(name)
        file = FOLDER / name
        if not file.is_file():
            problems.append(f"missing: {name}")
        elif hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            problems.append(f"changed: {name}")

    # os.walk skips a folder it cannot read, and with it any extra file inside.
    def unreadable(error: OSError) -> None:
        problems.append(f"cannot be read: {Path(error.filename).relative_to(FOLDER)}")

    for parent, folders, files in os.walk(FOLDER, onerror=unreadable):
        for entry in folders + files:
            path = Path(parent, entry)
            name = path.relative_to(FOLDER).as_posix()
            if path.is_symlink():
                problems.append(f"symbolic link: {name}")
            elif not path.is_dir() and name not in listed:
                problems.append(f"extra: {name}")

    return problems


def main() -> int:
    problems = find_problems()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1

    print(f"{FOLDER} matches {LIST}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
