#!/usr/bin/env python3
"""Runs both vector programs, compares them byte by byte and checks or writes
vectors/sietch-vectors.json. vectors/README.md has the commands.

Nothing that a program worked out is printed: the CI log is public, and the position of the
first differing byte is enough to find it.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import check


TOOLS = Path(__file__).resolve().parent
PROGRAMS = {
    "A": [sys.executable, "-B", str(TOOLS / "a" / "main.py")],
    "B": ["node", str(TOOLS / "b" / "main.ts")],
}
FORM = "only in form (spacing or order of keys)"


def render(document) -> bytes:
    return (json.dumps(document, indent=2) + "\n").encode()


def run(command: list[str], output: Path) -> bytes:
    try:
        done = subprocess.run([*command, str(output), str(check.VECTORS)], capture_output=True)
    except OSError as error:
        raise check.Refused(f"cannot be started ({type(error).__name__})") from error
    # Its own messages are not passed on: they may quote what it worked out.
    if done.returncode:
        raise check.Refused(
            f"stopped with exit status {done.returncode}, run it by hand to see why"
        )
    try:
        return output.read_bytes()
    except FileNotFoundError as error:
        raise check.Refused("wrote no file") from error


def output_problems(output: bytes, given: list) -> list[str]:
    try:
        worked = check.parse(output, "output")
    except check.Refused as error:
        return [str(error)]
    if not isinstance(worked, dict) or sorted(worked) != ["cases", "interfaceVersion"]:
        return ["output: the keys must be interfaceVersion, cases"]
    if worked["interfaceVersion"] != check.INTERFACE_VERSION:
        return [f"output: interfaceVersion must be {check.INTERFACE_VERSION}"]
    return check.listed_problems(worked["cases"], given)


def file_of(output: bytes) -> bytes:
    """The published file that follows from an output without problems."""
    worked = json.loads(output)
    return render(
        {
            "interfaceVersion": worked["interfaceVersion"],
            "counts": check.counts_of(worked["cases"]),
            "cases": worked["cases"],
        }
    )


def committed() -> bytes | None:
    try:
        return (check.VECTORS / check.PUBLISHED).read_bytes()
    except OSError:
        return None


def output_behind(published: bytes | None) -> bytes | None:
    """The output of a program that a published file would have been written from."""
    if published is None:
        return None
    try:
        document = check.parse(published, check.PUBLISHED)
        return render({key: document[key] for key in ("interfaceVersion", "cases")})
    except (check.Refused, KeyError, TypeError):
        return None


def place(reference: bytes, position: int, given: list) -> str:
    """The case and field that hold a byte of a text with an indent of 2."""
    end = reference.find(b"\n", position)
    number, field = -1, None
    for line in reference[: len(reference) if end < 0 else end].split(b"\n"):
        if line == b"    {":
            number, field = number + 1, None
        elif line.startswith(b"    }"):
            field = None
        elif line.startswith((b'  "', b'      "')):
            field = line.split(b'"')[1].decode(errors="replace")
    found = []
    if number >= 0:
        found.append(f"case {given[number]['id'] if number < len(given) else f'number {number}'}")
    if field is not None:
        found.append(f"field {field}")
    return ", ".join(found)


def same_values(text: bytes, reference: bytes) -> bool:
    try:
        return check.parse(text, "") == check.parse(reference, "")
    except check.Refused:
        return False


def located(subject: str, text: bytes, reference: bytes, given: list, of: str = "") -> str:
    """Says where `text`, which differs from `reference`, does so for the first time."""
    position = next(
        (index for index, (a, b) in enumerate(zip(text, reference)) if a != b),
        min(len(text), len(reference)),
    )
    form = f" {FORM}" if same_values(text, reference) else ""
    where = place(reference, position, given)
    return f"{subject}{form} at byte {position}{of}, counted from 0" + (
        f": {where}" if where else ""
    )


def program_difference(a: bytes, b: bytes, given: list) -> str:
    # The committed file can tell which of the two changed, if one of them still agrees with it.
    behind = output_behind(committed())
    for odd, text, other, agreeing in (("A", a, "B", b), ("B", b, "A", a)):
        if agreeing == behind:
            found = located(f"program {odd} differs", text, agreeing, given, " of its output")
            return f"{found} (program {other} agrees with {check.PUBLISHED})"
    return located("programs A and B differ", b, a, given, " of their output")


def committed_problems(expected: bytes, given: list) -> list[str]:
    published = committed()
    if published == expected:
        return []
    found = []
    if published is not None:
        found.append(located(f"{check.PUBLISHED} differs", published, expected, given))
    return found + check.vector_problems(check.VECTORS)


def problems(write: bool) -> list[str]:
    """Why the file is not written, or is not the one that follows from the programs."""
    found = check.input_problems(check.VECTORS)
    if found:
        return found
    given = check.cases_of(check.read(check.VECTORS, "inputs.json"))
    outputs = []
    with tempfile.TemporaryDirectory() as temporary:
        for name, command in PROGRAMS.items():
            try:
                outputs.append(run(command, Path(temporary) / f"{name}.json"))
            except check.Refused as error:
                found.append(f"program {name}: {error}")
    if found:
        return found
    for name, output in zip(PROGRAMS, outputs):
        found += [f"program {name}: {problem}" for problem in output_problems(output, given)]
    a, b = outputs
    if a != b:
        return found + [program_difference(a, b, given)]
    if found:
        return found
    if not write:
        return committed_problems(file_of(a), given)
    (check.VECTORS / check.PUBLISHED).write_bytes(file_of(a))
    return []


def main(arguments: list[str]) -> int:
    if arguments not in ([], ["--write"]):
        print("usage: compare.py [--write]", file=sys.stderr)
        return 2
    found = problems(write=bool(arguments))
    for problem in found:
        print(problem, file=sys.stderr)
    if found:
        return 1
    cases = len(check.cases_of(check.read(check.VECTORS, "inputs.json")))
    done = f"wrote {check.PUBLISHED}" if arguments else f"{check.PUBLISHED} matches both programs"
    print(f"{done}: {cases} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
