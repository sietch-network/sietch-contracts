#!/usr/bin/env python3
"""Checks that no published case has changed since the commit BASE. vectors/README.md has the command."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
VECTORS = "vectors/sietch-vectors.json"
CORRECTIONS = "vectors/CORRECTIONS.md"

# A level-2 heading, which starts an entry.
HEADING = re.compile(r"##(?:\s|$)")


class Refused(Exception):
    pass


def git(root: Path, *arguments: str) -> subprocess.CompletedProcess:
    # An inherited GIT_DIR would point git at another repository than `root`.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(
        ["git", "-C", str(root), *arguments], capture_output=True, env=environment
    )


def commit_of(root: Path, base: str) -> str:
    named = git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", base + "^{commit}")
    if named.returncode:
        raise Refused(f"BASE {base!r}: not a commit that can be read")
    commit = named.stdout.decode().strip()
    ancestor = git(root, "merge-base", "--is-ancestor", commit, "HEAD")
    if ancestor.returncode == 1:
        raise Refused(f"BASE {base!r}: not an ancestor of HEAD")
    if ancestor.returncode:
        raise Refused(f"BASE {base!r}: git merge-base failed")
    return commit


def files_in(root: Path, commit: str) -> dict[str, bytes]:
    listed = git(
        root, "ls-tree", "--full-tree", "--name-only", commit, "--", VECTORS, CORRECTIONS
    )
    if listed.returncode:
        raise Refused("BASE: git ls-tree failed")
    found = {}
    for name in listed.stdout.decode().splitlines():
        shown = git(root, "show", f"{commit}:{name}")
        if shown.returncode:
            raise Refused(f"{name} in BASE: git show failed")
        found[name] = shown.stdout
    return found


def files_now(root: Path) -> dict[str, bytes]:
    found = {}
    for name in (VECTORS, CORRECTIONS):
        path = root / name
        # git lists nothing behind a link, so a later run would find nothing published.
        if path.resolve() != root.resolve() / name:
            raise Refused(f"{name}: is reached through a link")
        try:
            found[name] = path.read_bytes()
        except FileNotFoundError:
            pass
        except OSError as error:
            raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error
    return found


def text_of(data: bytes, where: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refused(f"{where}: cannot be read ({type(error).__name__})") from error


def parse(text: str, where: str):
    def unique(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise Refused(f"{where}: duplicate key {key!r}")
            found[key] = value
        return found

    try:
        return json.loads(text, object_pairs_hook=unique)
    except ValueError as error:
        raise Refused(f"{where}: cannot be read ({type(error).__name__})") from error


def canonical(value) -> str:
    # 1, 1.0 and true are equal to Python, but they are not the same JSON.
    return json.dumps(value, sort_keys=True)


def is_line(value) -> bool:
    return isinstance(value, str) and value != "" and value.isprintable()


def vectors_of(files: dict, where: str) -> tuple[str | None, dict]:
    """The interface version and the cases by ID. No version and no case without the file."""
    if VECTORS not in files:
        return None, {}
    document = parse(text_of(files[VECTORS], where), where)
    if not isinstance(document, dict):
        raise Refused(f"{where}: not an object")
    for key in ("interfaceVersion", "cases"):
        if key not in document:
            raise Refused(f"{where}: the key {key} is missing")
    if not isinstance(document["cases"], list):
        raise Refused(f"{where}: cases is not a list")
    cases = {}
    for position, case in enumerate(document["cases"]):
        if not isinstance(case, dict) or not all(
            is_line(case.get(key)) for key in ("id", "label")
        ):
            raise Refused(f"{where}: case number {position}: id or label is not one line of text")
        if case["id"] in cases:
            raise Refused(f"{where}: case {case['id']}: the id stands twice")
        cases[case["id"]] = case
    return canonical(document["interfaceVersion"]), cases


def entries(text: str, where: str) -> dict[str, list[str]]:
    """The lines of each entry by its heading's text, without the blank lines at its end."""
    sections = []
    for line in text.split("\n"):
        if HEADING.match(line):
            sections.append([line])
        elif sections:
            sections[-1].append(line)
    found = {}
    for lines in sections:
        while not lines[-1].strip():
            lines.pop()
        name = lines[0][2:].strip() or lines[0]
        if name in found:
            raise Refused(f"{where}: entry {name} stands twice")
        found[name] = lines
    return found


def entries_of(files: dict, where: str) -> dict[str, list[str]]:
    return entries(text_of(files.get(CORRECTIONS, b""), where), where)


def read_entry(lines: list[str]) -> tuple[str, object]:
    """The replacement's ID and the old case. Refuses an entry that does not fit the form."""
    if not re.fullmatch(r"## \S(?:.*\S)?", lines[0]):
        raise Refused("the heading must be '## ' and the old ID")
    if lines[1:2] != [""]:
        raise Refused("line 2 must be blank")
    values = []
    starts = ("- Replacement: ", "- Place: ", "- Confirmed by: ")
    for index, start in enumerate(starts, start=2):
        line = lines[index] if index < len(lines) else ""
        if not line.startswith(start) or not line[len(start) :].strip():
            raise Refused(f"line {index + 1} must be {start!r} and a value")
        values.append(line[len(start) :])
    if lines[5:7] != ["", "```json"] or lines[-1] != "```":
        raise Refused("the old case must be one fenced json block after a blank line")
    return values[0], parse("\n".join(lines[7:-1]), "the old case")


def check_new_entry(name: str, lines: list[str], before: dict, now: dict):
    replacement, old = read_entry(lines)
    if name not in before:
        raise Refused("there is no case with this ID in BASE")
    if canonical(old) != canonical(before[name]):
        raise Refused("the old case is not the one in BASE")
    if replacement not in now:
        raise Refused(f"the replacement {replacement} is not in the file")
    if replacement in before:
        raise Refused(f"the replacement {replacement} is not a new case, it is in BASE")
    if now[replacement]["label"] != before[name]["label"]:
        raise Refused(f"the replacement {replacement} has another label")


def problems(root: Path, base: str) -> list[str]:
    try:
        files_before = files_in(root, commit_of(root, base))
        files = files_now(root)
        gone = [
            f"{name}: is in BASE and gone now" for name in files_before if name not in files
        ]
        if gone:
            return gone
        version_before, before = vectors_of(files_before, f"{VECTORS} in BASE")
        version, now = vectors_of(files, VECTORS)
        entries_before = entries_of(files_before, f"{CORRECTIONS} in BASE")
        entries_now = entries_of(files, CORRECTIONS)
    except Refused as error:
        return [str(error)]

    found = []
    if version_before is not None and version != version_before:
        found.append(f"{VECTORS}: interfaceVersion has changed")
    for name, case in before.items():
        if name not in now:
            if name not in entries_now:
                found.append(f"case {name}: is gone and has no entry in {CORRECTIONS}")
        elif canonical(now[name]) != canonical(case):
            found.append(f"case {name}: has changed")
    for name, lines in entries_before.items():
        try:
            read_entry(lines)
        except Refused as error:
            found.append(f"entry {name} in BASE: {error}")
        if name not in entries_now:
            found.append(f"entry {name}: is in BASE and was deleted")
        elif entries_now[name] != lines:
            found.append(f"entry {name}: is in BASE and was changed")
    for name, lines in entries_now.items():
        if name in now:
            found.append(f"case {name}: has an entry and stands in the file")
        # Of an entry of BASE only the form is checked: its replacement may be gone by now.
        if name not in entries_before:
            try:
                check_new_entry(name, lines, before, now)
            except Refused as error:
                found.append(f"entry {name}: {error}")
    return found


def main(arguments: list[str]) -> int:
    if len(arguments) != 1:
        print("usage: published.py BASE", file=sys.stderr)
        return 2
    found = problems(ROOT, arguments[0])
    for problem in found:
        print(problem, file=sys.stderr)
    # A file that was in BASE and is gone now is a problem, so here neither side has it.
    if not found and not (ROOT / VECTORS).exists():
        print("nothing is published yet")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
