#!/usr/bin/env python3
"""Checks test/untested-labels.json, the list of labels that no contract test covers.
vectors/README.md has the rules.

The twenty-one names of check.py are labels here too: a case holds one of them where it would hold
a number.

A label has a test when a Solidity file under test/ calls vectorCases with it as a literal.
With --mainnet a label under "not yet" fails too. Only text is read: no program is started.
"""

import json
import re
import sys
from pathlib import Path

import check


ROOT = Path(__file__).resolve().parents[2]
LABELS = "vectors/labels.json"
LIST = "test/untested-labels.json"
NOT_YET = "not yet"
NEVER = "never"

HELPER = "vectorCases"
# The helper's own tests call it with labels, and no contract code works anything out there.
HELPER_TESTS = "test/VectorCases.t.sol"

ISSUE = re.compile(r"SIE-[1-9][0-9]*")
# The two bytes of a label as the text of a hex string.
HEX_PAIR = re.compile(r"([0-9a-f]{2})_?([0-9a-f]{2})")

# Comments and strings are matched whole, so a call or a number inside one is not read as
# code. "open" is a comment or a string without an end. Every other character is a mark
# of its own, so that nothing between two tokens is passed over.
TOKEN = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?\*/)
    |(?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
    |(?P<open>/\*|["'])
    |(?P<word>[A-Za-z0-9_$]+)
    |(?P<mark>\S)""",
    re.DOTALL | re.VERBOSE,
)


class Refused(Exception):
    pass


def read(root: Path, name: str) -> str:
    try:
        return (root / name).read_text(encoding="utf-8")
    except (OSError, ValueError) as error:
        raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error


def parse(root: Path, name: str):
    def unique(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise Refused(f"{name}: duplicate key {key!r}")
            found[key] = value
        return found

    text = read(root, name)
    try:
        return json.loads(text, object_pairs_hook=unique)
    except ValueError as error:
        raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error


def labels_of(root: Path) -> list[str]:
    labels = parse(root, LABELS)
    if not isinstance(labels, list) or not all(
        isinstance(entry, dict) and isinstance(entry.get("number"), str) for entry in labels
    ):
        raise Refused(f"{LABELS}: not a list of labels, each with its number")
    return [entry["number"] for entry in labels]


def list_of(root: Path) -> dict:
    listed = parse(root, LIST)
    if not isinstance(listed, dict) or sorted(listed) != sorted((NOT_YET, NEVER)):
        raise Refused(f'{LIST}: the keys must be "{NOT_YET}" and "{NEVER}"')
    for heading, entries in listed.items():
        if not isinstance(entries, dict):
            raise Refused(f'{LIST}: "{heading}" is not an object from label to text')
    return listed


def entry_problems(listed: dict) -> list[str]:
    found = [
        f'label {label} is under "{NOT_YET}" without an issue such as SIE-123'
        for label, issue in listed[NOT_YET].items()
        if not isinstance(issue, str) or ISSUE.fullmatch(issue) is None
    ]
    found += [
        f'label {label} is under "{NEVER}" without a reason'
        for label, reason in listed[NEVER].items()
        if not isinstance(reason, str) or not reason.strip()
    ]
    found += [
        f"label {label} stands under both headings"
        for label in listed[NOT_YET]
        if label in listed[NEVER]
    ]
    # The search in src/ looks for numbers, so it could not show that a name is used.
    found += [
        f'label {name} is under "{NEVER}", but a contract reads or writes every name'
        for name in check.NAMES
        if name in listed[NEVER]
    ]
    return found


def solidity_files(root: Path, folder: str):
    """The Solidity files under `folder`, each as its tokens without the comments and a
    function that says where a token stands."""
    for path in sorted((root / folder).rglob("*.sol")):
        name = path.relative_to(root).as_posix()
        if name == HELPER_TESTS:
            continue
        text = read(root, name)

        def place(token, name=name, text=text) -> str:
            line = text.count("\n", 0, token.start()) + 1
            return f"{name}:{line}"

        tokens = [token for token in TOKEN.finditer(text) if token.lastgroup != "comment"]
        for token in tokens:
            if token.lastgroup == "open":
                raise Refused(f"{place(token)}: cannot tell where this comment or string ends")
        yield tokens, place


def calls(root: Path, labels: list[str]) -> tuple[set[str], list[str]]:
    """The labels that a file under test/ reads with the helper, and the uses of the helper
    that are no call with one of `labels` as a literal."""
    tested = set()
    found = []
    for tokens, place in solidity_files(root, "test"):
        for index, token in enumerate(tokens):
            if token.lastgroup != "word" or token.group() != HELPER:
                continue
            if index and tokens[index - 1].group() == "function":
                continue
            after = tokens[index + 1 : index + 4]
            brackets = [mark.group() for mark in after[0::2]]
            if brackets != ["(", ")"] or after[1].lastgroup != "string":
                found.append(
                    f"{place(token)}: {HELPER} is not called with one label as a literal string"
                )
                continue
            label = after[1].group()[1:-1]
            if label in labels:
                tested.add(label)
            else:
                found.append(
                    f'{place(token)}: {HELPER} is called with "{label}", which is not in {LABELS}'
                )
    return tested, found


def written_label(before: str, token) -> str:
    """The label that `token` would be as a number or as a hex string, where `before` is the
    token in front of it."""
    text = token.group().lower()
    # Only a word that starts with 0x is a number: _0x050f is a name.
    if token.lastgroup == "word" and text.startswith("0x"):
        return text.replace("_", "")
    if token.lastgroup == "string" and before == "hex":
        pair = HEX_PAIR.fullmatch(text[1:-1])
        if pair:
            return "0x" + pair[1] + pair[2]
    return ""


def constants(root: Path, labels: dict) -> list[str]:
    """Each of `labels` that stands as a number or a hex string in the code under src/, with
    the first place."""
    places = {}
    for tokens, place in solidity_files(root, "src"):
        before = ""
        for token in tokens:
            label = written_label(before, token)
            if label in labels:
                places.setdefault(label, place(token))
            before = token.group()
    return [
        f'label {label} is under "{NEVER}", but {places[label]} has it as a constant'
        for label in labels
        if label in places
    ]


def problems(root: Path, mainnet: bool = False) -> list[str]:
    try:
        labels = [*labels_of(root), *check.NAMES]
        listed = list_of(root)
        tested, found = calls(root, labels)
        found += constants(root, listed[NEVER])
    except Refused as error:
        return [str(error)]
    on_the_list = {**listed[NOT_YET], **listed[NEVER]}
    found = entry_problems(listed) + found
    for label in labels:
        if label in tested and label in on_the_list:
            found.append(f"label {label} has a test and stands on the list")
        if label not in tested and label not in on_the_list:
            found.append(f"label {label} has no test and does not stand on the list")
    found += [
        f"label {label} stands on the list, but is not in {LABELS}"
        for label in on_the_list
        if label not in labels
    ]
    if mainnet:
        found += [
            f'label {label} is still under "{NOT_YET}", for {issue}'
            for label, issue in listed[NOT_YET].items()
        ]
    return found


def main(arguments: list[str], root: Path = ROOT) -> int:
    if arguments not in ([], ["--mainnet"]):
        print("usage: label_tests.py [--mainnet]", file=sys.stderr)
        return 2
    found = problems(root, mainnet=bool(arguments))
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
