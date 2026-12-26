#!/usr/bin/env python3
"""Checks labels.json, inputs.json, the waiting inputs and sietch-vectors.json of vectors/.
vectors/README.md has the forms.
"""

import json
import os
import re
import sys
from collections import Counter
from itertools import zip_longest
from pathlib import Path


VECTORS = Path(__file__).resolve().parents[2] / "vectors"
INPUTS = "inputs.json"
# Cases that wait until both programs know them. Neither file need be there. The tests of
# both programs work out inputs-next.json, so cases that a program does not know yet wait
# in the other file.
WAITING_INPUTS = ("inputs-next.json", "inputs-round-2b.json")
PUBLISHED = "sietch-vectors.json"
PUBLISHED_KEYS = ["interfaceVersion", "counts", "cases"]

INTERFACE_VERSION = "0x0100"
CHAIN_ID = 31337
LOWEST_GENERATION = 0x8000

# Labels whose cases come in a later round. A label leaves this list with its first case.
LATER_ROUNDS = frozenset(
    """
    0x0203 0x0204
    0x050f 0x0510 0x0511
    0x0701 0x0702
    0x0801 0x0802 0x0803 0x0804 0x0805 0x0806 0x0807
    0x0904 0x0905 0x0906 0x0907 0x0908 0x0909 0x090a 0x090b
    0x090c 0x090d 0x090e 0x090f 0x0910 0x0911 0x0912 0x0913
    """.split()
)

# Fixed lengths with whole numbers only: no hex field can be a byte short or long.
NO_HEX_FIELD = frozenset({"0x0108", "0x0407"})

# The label of an owner or watcher action. It is one layout for each action code (SIE-232
# rule 5), and each code has a fixed length. The codes are typed from ADR-101 section 9
# and ADR-113 point 4. 0x0018 is retired.
ACTION = "0x0508"
ACTION_CODES = tuple(
    """
    0x0001 0x0002 0x0003 0x0004 0x0005 0x0006 0x0007 0x0008 0x0009 0x000a 0x000b 0x000c
    0x000d 0x000e 0x000f 0x0010 0x0011 0x0012 0x0013 0x0014 0x0015 0x0016 0x0017
    0x0019 0x001a 0x001b 0x001c
    """.split()
)
# Labels whose length varies and that still need a case one byte short and one long.
VARYING_WITH_LENGTH_CASES = frozenset({"0x0303", "0x050d", "0x050e", "0xff03"})
# Hex fields that may have any length, so one byte less or more in them is no wrong length.
VARYING_HEX_FIELDS = frozenset({"networkName"})

REASONS = frozenset(
    """
    length leftover unknown-code version position deposit-number share-zero amount
    fee-above-share digits order message-not-zero signature path line-count seats
    """.split()
)

# Every field of an input by its form, so a misspelled name cannot pass unchecked.
HEX_FIELDS = frozenset(
    """
    actionCode address backupBridgeKey backupKey blobChain bridgeKey cancelledActionCode
    changeNoteHash child0 child1 child2 child3 codeHash contract dataHash
    depositTreeRoot disputedTreeRoot ethereumAccount ethereumBlockHash extraBytes feePot
    firstMarker firstNewKey interfaceVersion key keyRoot lastSietchBlockHash leaf
    leanSphincsKey lineId linkKey listContract marker nameAndKeysHash networkName
    newAddress newOracleContract newRootContract newSetHash nextSetHash node noteHash
    noteLeaf noteTreeRoot number oldKey oneTimeKey owner paidSeatsMap parentRootHash
    payAddress payerSecret publicKey randomNumber randomness receiver requestAnswersRoot
    rootContract rootHash salt secondMarker secondNewKey seed sietchBlockHash
    signingSetHash slhDsaKey spendLabelTreeRoot spendSecret spendSecretHash
    stateHashBefore taggingBlockHash token value votingKeyMlDsa votingKeySlhDsa
    withdrawalLinesRoot withdrawalTag
    """.split()
)
NUMBER_FIELDS = frozenset(
    """
    actionNumber addressNumber alreadyTaken amount amountCredited amountReceived answer
    archiveWeiADay asset batchNumber cancelledActionNumber chainId currentQuickNumber
    currentRestartNumber dataLength date dayMade deadline depositNumber endDate
    ethereumBlockNumber ethereumBlockTime feeCharged feeCredits fileDate firstSeat
    gasDeposit generation highestDepositCovered highestFeeAccepted holdActionNumber
    index keyIndex keyType kind landingPart lastNormalRequestAnswered
    lastReopenedPlaceAnswered lastSietchBlockNumber lengthInSeconds level lineEWeiADay
    lineIndex messageNumber newCap newFee newGeneration notesInTree numberOfLines
    outputIndex payoutTip place position queue quickFee recordNumber reference
    requestNumber restartNumber revealBlock revealTime rootHeight sealTime seat
    secondSeat share sibling sietchBlockNumber taggingBlockNumber tokenAmount
    updateNumber validatorWeiADay version watcherWeiADay weiPerCredit
    """.split()
)
# The fields that change a path by key, each with the one key that it holds.
KEY_PATH_FIELDS = {
    "cutSibling": "sibling",
    "extraSibling": "value",
    "omittedSibling": "sibling",
    "zeroSibling": "sibling",
}
TREES_BY_KEY = frozenset({"0x0402", "0x0404"})
GROUP_FIELDS = frozenset(
    {
        "additions",
        "addresses",
        "changedSibling",
        "leaves",
        "lines",
        "nodes",
        "pathOf",
        "removals",
        "seats",
        "shownFor",
        *KEY_PATH_FIELDS,
    }
)

HEX = re.compile(r"0x(?:[0-9a-f]{2})*")
DECIMAL = re.compile(r"0|[1-9][0-9]*")
LABEL_NUMBER = re.compile(r"0x[0-9a-f]{4}")

LABEL_KEYS = ["number", "name", "hash", "length"]
CASE_KEYS = ["id", "label", "input"]
OPTIONAL_CASE_KEYS = ["refused", "madeFrom", "forbidden"]
EXPECTED_VALUES = frozenset({"bytes", "result", "signed"})


class Refused(Exception):
    pass


def matches(pattern: re.Pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def parse(data: bytes, name: str):
    def unique(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise Refused(f"{name}: duplicate key {key!r}")
            found[key] = value
        return found

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except ValueError as error:
        raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error


def read(folder: Path, name: str):
    try:
        data = (folder / name).read_bytes()
    except OSError as error:
        raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error
    return parse(data, name)


def fixed_lengths(labels) -> dict[str, bool]:
    """Label number to whether it has a fixed length."""
    if not isinstance(labels, list):
        raise Refused("labels.json: not a list")
    found = {}
    for position, entry in enumerate(labels):
        where = f"labels.json: entry {position}"
        if not isinstance(entry, dict) or sorted(entry) != sorted(LABEL_KEYS):
            raise Refused(f"{where}: the keys must be {', '.join(LABEL_KEYS)}")
        number, length = entry["number"], entry["length"]
        if not matches(LABEL_NUMBER, number):
            raise Refused(f"{where}: number is not 0x and four lower-case hex digits")
        where = f"labels.json: label {number}"
        if number in found:
            raise Refused(f"{where} stands twice")
        if not isinstance(entry["name"], str) or not entry["name"]:
            raise Refused(f"{where}: name is not text")
        if entry["hash"] not in ("keccak256", "shake256"):
            raise Refused(f"{where}: hash must be keccak256 or shake256")
        if length is not None and not matches(DECIMAL, length):
            raise Refused(f"{where}: length is not decimal text or null")
        found[number] = length is not None
    return found


def cases_of(inputs, name: str = INPUTS) -> list:
    keys = ["interfaceVersion", "cases"]
    if not isinstance(inputs, dict) or sorted(inputs) != sorted(keys):
        raise Refused(f"{name}: the keys must be {', '.join(keys)}")
    if inputs["interfaceVersion"] != INTERFACE_VERSION:
        raise Refused(f"{name}: interfaceVersion must be {INTERFACE_VERSION}")
    if not isinstance(inputs["cases"], list) or not inputs["cases"]:
        raise Refused(f"{name}: no cases")
    return inputs["cases"]


def check_fields(fields: dict, forbidden: dict, file: str):
    for name, value in fields.items():
        if name in EXPECTED_VALUES:
            raise Refused(f"{name} is not allowed in {file}")
        if name in HEX_FIELDS:
            if not matches(HEX, value):
                raise Refused(f"field {name} is not 0x and lower-case hex bytes")
        elif name in NUMBER_FIELDS:
            if not matches(DECIMAL, value):
                raise Refused(f"field {name} is not decimal text")
            check_sample_value(name, value, forbidden)
        elif name in GROUP_FIELDS:
            group = value if isinstance(value, list) else [value]
            if not all(isinstance(item, dict) for item in group):
                raise Refused(f"field {name} is not an object or a list of objects")
            for item in group:
                for below in item:
                    if below in KEY_PATH_FIELDS:
                        raise Refused(f"field {below} does not stand at the top of the input")
                check_fields(item, forbidden, file)
        else:
            raise Refused(f"unknown field {name}")


def check_sample_value(name: str, value: str, forbidden: dict):
    """A sample must never be valid where real money is."""
    if forbidden.get(name) == value:
        return
    if name == "chainId" and int(value) != CHAIN_ID:
        raise Refused(f"chainId {value} is not {CHAIN_ID}")
    if name in ("generation", "newGeneration") and int(value) < LOWEST_GENERATION:
        raise Refused(f"{name} {value} is below {LOWEST_GENERATION}")


def check_key_path_fields(case: dict):
    fields = case["input"]
    for name, key in KEY_PATH_FIELDS.items():
        if name not in fields:
            continue
        if not isinstance(fields[name], dict) or list(fields[name]) != [key]:
            raise Refused(f"field {name} must hold {key} and nothing else")
        if (
            case.get("refused") != "path"
            or "pathOf" not in fields
            or case["label"] not in TREES_BY_KEY
        ):
            raise Refused(
                f"field {name} is only for a case refused as path, with pathOf, in a tree by key"
            )


def check_case(case: dict, lengths: dict, file: str):
    for key in case:
        if key in EXPECTED_VALUES:
            raise Refused(f"{key} is not allowed in {file}")
        if key not in CASE_KEYS + OPTIONAL_CASE_KEYS:
            raise Refused(f"unknown key {key}")
    for key in CASE_KEYS:
        if key not in case:
            raise Refused(f"the key {key} is missing")
    label = case["label"]
    if not isinstance(label, str) or label not in lengths:
        raise Refused(f"label {label!r} is not in labels.json")
    if "refused" in case:
        reason = case["refused"]
        if not isinstance(reason, str) or reason not in REASONS:
            raise Refused(f"unknown refusal reason {reason!r}")
    forbidden = case.get("forbidden", {})
    if not isinstance(forbidden, dict) or not all(
        name in ("chainId", "generation") and matches(DECIMAL, value)
        for name, value in forbidden.items()
    ):
        raise Refused("forbidden must name chainId or generation with a value")
    if not isinstance(case["input"], dict):
        raise Refused("input is not an object")
    check_fields(case["input"], forbidden, file)
    check_key_path_fields(case)
    code = case["input"].get("actionCode")
    if label == ACTION and "refused" not in case and code not in ACTION_CODES:
        raise Refused(
            f"a good case of label {ACTION} has an action code of the list, not {code!r}"
        )


def case_problems(files: dict[str, list], lengths: dict) -> list[str]:
    found = []
    identifiers = set()
    for file, cases in files.items():
        for position, case in enumerate(cases):
            identifier = case.get("id") if isinstance(case, dict) else None
            if not isinstance(identifier, str) or not identifier:
                where = "" if file == INPUTS else f"{file}: "
                found.append(f"{where}case number {position}: no id")
                continue
            try:
                if identifier in identifiers:
                    raise Refused("the id is used twice")
                identifiers.add(identifier)
                check_case(case, lengths, file)
            except Refused as error:
                found.append(f"case {identifier}: {error}")
    return found


def size_change(good: dict, other: dict) -> int | None:
    """Bytes gained, if the two inputs differ in exactly one hex field. That field may stand
    in one object of a list: a validator set has no hex field at the top of its input."""
    if good.keys() != other.keys():
        return None
    changed = [name for name in good if good[name] != other[name]]
    if len(changed) != 1:
        return None
    before, after = good[changed[0]], other[changed[0]]
    if changed[0] in VARYING_HEX_FIELDS:
        return None
    if changed[0] in HEX_FIELDS:
        return (len(after) - len(before)) // 2
    if not (isinstance(before, list) and isinstance(after, list) and len(before) == len(after)):
        return None
    objects = [(a, b) for a, b in zip(before, after) if a != b]
    return size_change(*objects[0]) if len(objects) == 1 else None


def layouts(cases: list, lengths: dict) -> list[tuple[str, str, list]]:
    """Every layout as its name, its label and its cases. A case of an action whose code
    is not on the list belongs to none."""
    found = []
    for label in lengths:
        own = [case for case in cases if case["label"] == label]
        if label != ACTION:
            found.append((f"label {label}", label, own))
            continue
        for code in ACTION_CODES:
            coded = [case for case in own if case["input"].get("actionCode") == code]
            found.append((f"label {label} with action code {code}", label, coded))
    return found


def coverage_problems(cases: list, lengths: dict) -> list[str]:
    found = []
    for name, label, own in layouts(cases, lengths):
        if label in LATER_ROUNDS:
            if own:
                found.append(f"{name} has a case, take it off the later-round list")
            continue
        good = [case["input"] for case in own if "refused" not in case]
        if not good:
            found.append(f"{name} has no good case")
        elif label in NO_HEX_FIELD:
            found += [
                f"{name} is on the no-hex list, but case {case['id']} has a hex field"
                for case in own
                if HEX_FIELDS & case["input"].keys()
            ]
        elif lengths[label] or label == ACTION or label in VARYING_WITH_LENGTH_CASES:
            wrong = [case["input"] for case in own if case.get("refused") == "length"]
            changes = {size_change(a, b) for a in good for b in wrong}
            for change, word in ((-1, "short"), (1, "long")):
                if change not in changes:
                    found.append(f"{name} has no refused case that is one byte too {word}")
    return found


def is_moved_place(good: dict, other: dict) -> bool:
    """Whether `other` is `good` with the place of pathOf replaced, in leaves and pathOf."""
    before, after = good.get("pathOf"), other.get("pathOf")
    leaves = good.get("leaves")
    if not (isinstance(before, dict) and isinstance(after, dict) and isinstance(leaves, list)):
        return False
    if len(before) != 1 or before.keys() != after.keys():
        return False
    [(field, place)] = before.items()
    moved = [
        {**leaf, field: after[field]} if leaf.get(field) == place else leaf
        for leaf in leaves
    ]
    return other == {**good, "leaves": moved, "pathOf": after}


def is_one_change(good: dict, other: dict) -> bool:
    if good.keys() - other.keys():
        return False
    changed = [name for name in other if good.get(name) != other[name]]
    if "leaves" in changed:
        return is_moved_place(good, other)
    return len(changed) == 1


def check_origin(case: dict, by_id: dict):
    if "refused" not in case:
        if "madeFrom" in case:
            raise Refused("only a refused case has madeFrom")
        return
    if "madeFrom" not in case:
        raise Refused("the key madeFrom is missing")
    origin = case["madeFrom"]
    if not isinstance(origin, str):
        raise Refused("madeFrom is not text")
    good = by_id.get(origin)
    if good is None:
        raise Refused(f"madeFrom names {origin!r}, which is no case")
    if "refused" in good:
        raise Refused(f"madeFrom names {origin!r}, which is refused")
    if good["label"] != case["label"]:
        raise Refused(f"madeFrom names {origin!r}, which has another label")
    if not is_one_change(good["input"], case["input"]):
        raise Refused(f"the input is not that of {origin!r} with one change")


def origin_problems(cases: list) -> list[str]:
    by_id = {case["id"]: case for case in cases}
    found = []
    for case in cases:
        try:
            check_origin(case, by_id)
        except Refused as error:
            found.append(f"case {case['id']}: {error}")
    return found


def equal_value_problems(cases: list, lengths: dict) -> list[str]:
    """Layouts where a program could swap two fields and no good case would show it."""
    found = []
    for name, _, own in layouts(cases, lengths):
        good = [case["input"] for case in own if "refused" not in case]
        for kind, known in (("number", NUMBER_FIELDS), ("hex", HEX_FIELDS)):
            names = set().union(*(known & fields.keys() for fields in good))
            if len(names) < 2:
                continue
            if not any(
                names <= fields.keys()
                and len({fields[name] for name in names}) == len(names)
                for fields in good
            ):
                found.append(f"{name} has no good case with all its {kind} fields different")
    return found


def counts_of(cases: list) -> dict[str, str]:
    """Label number to the number of its cases as decimal text, in ascending order."""
    found = Counter(case["label"] for case in cases)
    return {label: str(found[label]) for label in sorted(found)}


def listed_problems(cases, given: list) -> list[str]:
    """How the worked-out `cases` are not those of inputs.json, which are `given`."""
    if not isinstance(cases, list):
        return ["cases is not a list"]
    names = [case.get("id") if isinstance(case, dict) else None for case in cases]
    wanted = [case["id"] for case in given]
    if names != wanted:
        missing = [f"case {name}: is missing" for name in wanted if name not in names]
        extra = [
            f"case number {position}: is not in inputs.json"
            for position, name in enumerate(names)
            if name not in wanted
        ]
        if missing or extra:
            return missing + extra
        moved = next(a for a, b in zip_longest(names, wanted) if a != b)
        return [f"case {moved}: is not in its place"]
    found = []
    for case, origin in zip(cases, given):
        differing = [key for key in ("label", "input") if case.get(key) != origin[key]]
        if ("refused" in case, case.get("refused")) != ("refused" in origin, origin.get("refused")):
            differing.append("refused")
        found += [
            f"case {origin['id']}: field {key} is not that of inputs.json" for key in differing
        ]
    return found


def vector_problems(folder: Path) -> list[str]:
    """Checks sietch-vectors.json against an inputs.json that has passed."""
    try:
        given = cases_of(read(folder, "inputs.json"))
        document = read(folder, PUBLISHED)
    except Refused as error:
        return [str(error)]
    if not isinstance(document, dict) or sorted(document) != sorted(PUBLISHED_KEYS):
        return [f"{PUBLISHED}: the keys must be {', '.join(PUBLISHED_KEYS)}"]
    if document["interfaceVersion"] != INTERFACE_VERSION:
        return [f"{PUBLISHED}: interfaceVersion must be {INTERFACE_VERSION}"]
    found = listed_problems(document["cases"], given)
    counts, wanted = document["counts"], counts_of(given)
    if not isinstance(counts, dict):
        found.append("counts is not an object")
    else:
        found += [
            f"counts: the number for label {label} is wrong"
            for label in sorted(counts.keys() | wanted.keys())
            if counts.get(label) != wanted.get(label)
        ]
    return [f"{PUBLISHED}: {problem}" for problem in found]


def input_problems(folder: Path) -> list[str]:
    """Checks labels.json and the inputs, as is needed to write the published file."""
    try:
        lengths = fixed_lengths(read(folder, "labels.json"))
        files = {INPUTS: cases_of(read(folder, INPUTS))}
        for name in WAITING_INPUTS:
            # exists() would take a link that leads nowhere for no file and pass over it.
            if os.path.lexists(folder / name):
                files[name] = cases_of(read(folder, name), name)
    except Refused as error:
        return [str(error)]
    cases = [case for own in files.values() for case in own]
    # The last two read fields that the first two have made sure of.
    return (
        case_problems(files, lengths)
        or coverage_problems(cases, lengths)
        or origin_problems(cases) + equal_value_problems(cases, lengths)
    )


def problems(folder: Path) -> list[str]:
    return input_problems(folder) or vector_problems(folder)


def main(arguments: list[str]) -> int:
    found = problems(Path(arguments[0]) if arguments else VECTORS)
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
