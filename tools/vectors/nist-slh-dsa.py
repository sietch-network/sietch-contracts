#!/usr/bin/env python3
"""Write NIST's signature verification cases for SLH-DSA-SHA2-128s to one file.

    nist-slh-dsa.py <source> <output>

<source> is internalProjection.json of SLH-DSA-sigVer-FIPS205 from NIST's
ACVP-Server, downloaded beforehand. vectors/SOURCES.md says from where.

The output holds text only: a byte string as lower-case hex after 0x, a whole
number in decimal, NIST's result as "true" or "false". The private key and the
signing randomness of a case are never copied.
"""

from pathlib import Path
import json
import re
import sys


PARAMETER_SET = "SLH-DSA-SHA2-128s"
# tgId, signatureInterface, preHash. A group is found by its fields, and its
# number is then compared, so a source with another numbering is refused.
GROUPS = (
    (19, "external", "pure"),
    (20, "external", "preHash"),
    (31, "internal", "none"),
)
CASES_IN_A_GROUP = 14
HEX = re.compile(r"([0-9A-Fa-f]{2})*")


class Refusal(Exception):
    pass


def whole_number(value: object) -> str:
    # bool is a kind of int in Python.
    if type(value) is not int:
        raise ValueError
    return str(value)


def result(value: object) -> str:
    if type(value) is not bool:
        raise ValueError
    return "true" if value else "false"


def text(value: object) -> str:
    if type(value) is not str:
        raise ValueError
    return value


def byte_string(value: object) -> str:
    if type(value) is not str or not HEX.fullmatch(value):
        raise ValueError
    return "0x" + value.lower()


def fields(interface: str) -> tuple:
    """The fields copied from a case, in the order they are written."""
    context = (("context", byte_string),) if interface == "external" else ()
    return (
        ("tcId", whole_number),
        ("testPassed", result),
        ("reason", text),
        ("pk", byte_string),
        ("message", byte_string),
        *context,
        ("signature", byte_string),
    )


def find_group(groups: list, tg_id: int, interface: str, pre_hash: str) -> dict:
    name = f"{PARAMETER_SET}, {interface}, {pre_hash}"
    found = [
        group
        for group in groups
        if group.get("parameterSet") == PARAMETER_SET
        and group.get("signatureInterface") == interface
        and group.get("preHash") == pre_hash
    ]
    if not found:
        raise Refusal(f"no group for {name}")
    if len(found) > 1:
        raise Refusal(f"{len(found)} groups for {name}")
    if found[0].get("tgId") != tg_id:
        raise Refusal(f"the group for {name} has tgId {found[0].get('tgId')}, not {tg_id}")
    return found[0]


def extract(source: object) -> dict:
    groups = source.get("testGroups") if isinstance(source, dict) else None
    if not isinstance(groups, list) or not all(isinstance(group, dict) for group in groups):
        raise Refusal("the source has no list of groups testGroups")

    written = []
    for tg_id, interface, pre_hash in GROUPS:
        cases = find_group(groups, tg_id, interface, pre_hash).get("tests")
        if not isinstance(cases, list):
            cases = []
        if len(cases) != CASES_IN_A_GROUP:
            raise Refusal(f"group {tg_id} has {len(cases)} cases, not {CASES_IN_A_GROUP}")

        tests = []
        for place, case in enumerate(cases):
            where = f"group {tg_id}, case at place {place}"
            test = {}
            for name, convert in fields(interface):
                if not isinstance(case, dict) or name not in case:
                    raise Refusal(f"{where}: no field {name}")
                try:
                    test[name] = convert(case[name])
                except ValueError:
                    raise Refusal(f"{where}: field {name} is not as expected") from None
            tests.append(test)
        written.append({"tgId": whole_number(tg_id), "tests": tests})
    return {"testGroups": written}


def main(arguments: list) -> int:
    if len(arguments) != 2:
        print("usage: nist-slh-dsa.py <source> <output>", file=sys.stderr)
        return 2
    source, output = Path(arguments[0]), Path(arguments[1])

    try:
        try:
            content = source.read_bytes()
        except OSError:
            raise Refusal(f"cannot read {source}") from None
        try:
            parsed = json.loads(content)
        except ValueError:
            raise Refusal(f"{source} is not JSON") from None
        written = json.dumps(extract(parsed), indent=2) + "\n"
        try:
            output.write_text(written)
        except OSError:
            raise Refusal(f"cannot write {output}") from None
    except Refusal as refusal:
        print(f"error: {refusal}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
