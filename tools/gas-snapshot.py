#!/usr/bin/env python3
"""Write .gas-snapshot, or with --check compare with it, without the tests that read out/.

Such a test copies a whole build file into memory. That file grows or shrinks with the
file numbers solc gives the sources, so the test's gas can change when a source file is
added elsewhere. forge test still runs these tests.
"""

from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent

# The names of the tests that stay out of the comparison, for the check and for forge.
LEFT_OUT = r"^test_the_(abi|storage_layout)_"

ELSEWHERE = "a path into out/ outside the body of a test that is left out of the gas comparison"
ADVICE = (
    "Read a file under out/ in the test itself and start its name with test_the_abi_ "
    "or test_the_storage_layout_, and give no other test such a name."
)

# Comments and strings are matched whole, so a brace, a quote or // inside one is not
# read as code. "open" is a comment or a string without an end.
TOKEN = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?\*/)
    |(?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
    |(?P<open>/\*|["'])
    |(?P<word>[A-Za-z0-9_$]+)
    |(?P<mark>[(){};])""",
    re.DOTALL | re.VERBOSE,
)


def body_of(tokens: list, start: int):
    """Where the body of the function at `start` opens and where the function ends.

    A declaration opens nowhere. None means that neither end was found.
    """
    parentheses = braces = 0
    opened = None
    for index in range(start, len(tokens)):
        mark = tokens[index].group()
        if mark == "(":
            parentheses += 1
        elif mark == ")":
            parentheses -= 1
        elif parentheses:
            continue
        elif mark == "{":
            if opened is None:
                opened = index
            braces += 1
        elif mark == "}":
            braces -= 1
            if braces == 0:
                return opened, index
        elif mark == ";" and opened is None:
            return None, index
    return None


def into_out(token) -> bool:
    return token.lastgroup == "string" and "out" in token.group()[1:-1].split("/")


def problems_of(path: Path) -> list:
    text = path.read_text(encoding="utf-8")
    name_of_file = path.relative_to(ROOT).as_posix()

    def at(token, problem: str) -> str:
        line = text.count("\n", 0, token.start()) + 1
        return f"{name_of_file}:{line}: {problem}"

    tokens = [token for token in TOKEN.finditer(text) if token.lastgroup != "comment"]
    for token in tokens:
        if token.lastgroup == "open":
            return [at(token, "cannot tell where this comment or string ends")]

    problems = []
    allowed = set()
    index = 0
    while index < len(tokens) - 1:
        named = tokens[index + 1]
        if tokens[index].group() != "function" or named.lastgroup != "word":
            index += 1
            continue
        span = body_of(tokens, index)
        if span is None:
            return [at(named, f"cannot tell where function {named.group()} ends")]
        opened, end = span
        if opened is not None and re.match(LEFT_OUT, named.group()):
            # An internal function is a helper whatever its name: a test can call it.
            header = {token.group() for token in tokens[index:opened]}
            if header & {"public", "external"}:
                reads = {body for body in range(opened, end) if into_out(tokens[body])}
                if not reads:
                    problem = f"{named.group()} reads no file under out/ in its own body"
                    problems.append(at(named, problem))
                allowed |= reads
        index = end + 1

    problems += [
        at(token, ELSEWHERE)
        for index, token in enumerate(tokens)
        if into_out(token) and index not in allowed
    ]
    return problems


def main() -> int:
    arguments = sys.argv[1:]
    if arguments not in ([], ["--check"]):
        print("usage: gas-snapshot.py [--check]", file=sys.stderr)
        return 2

    problems = []
    for path in sorted((ROOT / "test").rglob("*.sol")):
        problems += problems_of(path)
    if problems:
        print("\n".join([*problems, ADVICE]), file=sys.stderr)
        return 1

    command = ["forge", "snapshot", "--no-match-test", LEFT_OUT, *arguments]
    return subprocess.run(command, cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
