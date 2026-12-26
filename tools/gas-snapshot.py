#!/usr/bin/env python3
"""Write .gas-snapshot, or with --check compare with it, without two kinds of test.

A test that reads out/ copies a whole build file into memory. That file grows or shrinks
with the file numbers solc gives the sources, so the test's gas can change when a source
file is added elsewhere. Its name starts with test_the_abi_ or test_the_storage_layout_.

A fuzz test's gas depends on the inputs Forge draws. Those change with other test files
and with the number of processor threads. Its name starts with testFuzz_, and every test
with a parameter has such a name and no test without one does.

forge test still runs all of them.
"""

from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent

# How the names of the tests that stay out of the comparison start. LEFT_OUT is for forge.
READS_OUT = r"test_the_(abi|storage_layout)_"
FUZZ = "testFuzz_"
LEFT_OUT = rf"^({READS_OUT}|{FUZZ})"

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


def problems_of(path: Path) -> tuple:
    """The problems with test names, and those with paths into out/."""
    text = path.read_text(encoding="utf-8")
    name_of_file = path.relative_to(ROOT).as_posix()

    def at(token, problem: str) -> str:
        line = text.count("\n", 0, token.start()) + 1
        return f"{name_of_file}:{line}: {problem}"

    tokens = [token for token in TOKEN.finditer(text) if token.lastgroup != "comment"]
    for token in tokens:
        if token.lastgroup == "open":
            return [], [at(token, "cannot tell where this comment or string ends")]

    naming = []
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
            return [], [at(named, f"cannot tell where function {named.group()} ends")]
        opened, end = span
        name = named.group()
        # An internal function is a helper whatever its name: a test can call it.
        header = {token.group() for token in tokens[index:opened]}
        if opened is not None and header & {"public", "external"}:
            # Comments are not among the tokens, so only a parameter can stand before ")".
            has_parameter = tokens[index + 3].group() != ")"
            if name.startswith("test") and has_parameter and not name.startswith(FUZZ):
                problem = (
                    f"{name} has a parameter, so Forge fuzzes it: start its name with "
                    f"{FUZZ} to leave it out of the gas comparison"
                )
                naming.append(at(named, problem))
            if name.startswith(FUZZ) and not has_parameter:
                problem = (
                    f"{name} has no parameter, so Forge does not fuzz it: take {FUZZ} "
                    "from its name to keep it in the gas comparison"
                )
                naming.append(at(named, problem))
            if re.match(READS_OUT, name):
                reads = {body for body in range(opened, end) if into_out(tokens[body])}
                if not reads:
                    problem = f"{name} reads no file under out/ in its own body"
                    problems.append(at(named, problem))
                allowed |= reads
        index = end + 1

    problems += [
        at(token, ELSEWHERE)
        for index, token in enumerate(tokens)
        if into_out(token) and index not in allowed
    ]
    return naming, problems


def main() -> int:
    arguments = sys.argv[1:]
    if arguments not in ([], ["--check"]):
        print("usage: gas-snapshot.py [--check]", file=sys.stderr)
        return 2

    naming = []
    problems = []
    for path in sorted((ROOT / "test").rglob("*.sol")):
        of_names, of_out = problems_of(path)
        naming += of_names
        problems += of_out
    if naming or problems:
        # The advice is about out/ alone. A problem with a name says itself what to do.
        advice = [ADVICE] if problems else []
        print("\n".join([*naming, *problems, *advice]), file=sys.stderr)
        return 1

    command = ["forge", "snapshot", "--no-match-test", LEFT_OUT, *arguments]
    return subprocess.run(command, cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
