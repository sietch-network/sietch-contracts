"""Works out the cases of inputs.json from their labels and inputs.

Of a case it reads `id`, `label` and `input`. It copies `id` and finds a result
or a refusal from the other two.
"""

import re

from keccak import keccak256, shake256
from table import (
    FIELDS,
    INTERFACE_VERSION,
    LABELS,
    SHAKE,
    SHAKE_OUTPUT,
    TREES,
    Bytes,
    Number,
    Tree,
)


ZERO = bytes(32)

DECIMAL = re.compile(r"0|[1-9][0-9]*")
HEX = re.compile(r"0x(?:[0-9a-f]{2})*")


class Stop(Exception):
    """The run cannot go on, and nothing is written."""


class Refused(Exception):
    """The case is one that has to be refused, for this reason."""


def check_labels(entries) -> None:
    """Stop unless labels.json has the numbers, hashes and lengths of ours."""
    theirs = {}
    for entry in entries if isinstance(entries, list) else []:
        entry = entry if isinstance(entry, dict) else {}
        number = str(entry.get("number"))
        if number in theirs:
            raise Stop(f"label {number}: twice in labels.json")
        theirs[number] = (entry.get("hash"), entry.get("length", "none given"))
    ours = {
        number: (hash_name, None if length is None else str(length))
        for number, (hash_name, length) in LABELS.items()
    }
    for number in sorted(ours.keys() | theirs.keys()):
        if ours.get(number) != theirs.get(number):
            raise Stop(f"label {number}: labels.json differs from the table")


def work_out(inputs) -> dict:
    """The output document for the document of inputs.json."""
    if (
        not isinstance(inputs, dict)
        or inputs.get("interfaceVersion") != INTERFACE_VERSION
        or not isinstance(inputs.get("cases"), list)
    ):
        raise Stop(f"inputs.json: no cases of version {INTERFACE_VERSION}")
    return {
        "interfaceVersion": INTERFACE_VERSION,
        "cases": [_case(case) for case in inputs["cases"]],
    }


def _case(case) -> dict:
    case = case if isinstance(case, dict) else {}
    try:
        _names(
            case,
            "a case",
            required={"id", "label", "input"},
            # Named so that they are known. Their values are never read.
            optional=("refused", "madeFrom", "forbidden"),
        )
        label, fields = case["label"], case["input"]
        if not isinstance(label, str) or label not in FIELDS:
            raise Stop(f"unknown label {label}")
        head = {"id": case["id"], "label": label, "input": fields}
        try:
            if label in TREES and "leaves" in _object(fields, "input"):
                return head | _tree(label, TREES[label], fields)
            return head | _single(label, fields)
        except Refused as refused:
            return head | {"refused": str(refused)}
    except Stop as stop:
        raise Stop(f"case {case.get('id')}: {stop}") from None


def _object(value, what: str) -> dict:
    if not isinstance(value, dict):
        raise Stop(f"{what} is not an object")
    return value


def _list(value, what: str) -> list:
    if not isinstance(value, list):
        raise Stop(f"{what} is not a list")
    return value


def _names(value, what: str, required: set, optional=()) -> None:
    """Stop unless the object has every required name and no unknown one."""
    names = _object(value, what).keys()
    unknown = sorted(names - required - set(optional))
    missing = sorted(required - names)
    if unknown:
        raise Stop(f"unknown field in {what}: {', '.join(unknown)}")
    if missing:
        raise Stop(f"missing field in {what}: {', '.join(missing)}")


def _number(value, name: str) -> int:
    if not isinstance(value, str) or not DECIMAL.fullmatch(value):
        raise Stop(f"{name} is not a whole number in decimal text")
    return int(value)


def _value(field: Bytes | Number, value) -> bytes:
    """The bytes of one field."""
    if isinstance(field, Bytes):
        if not isinstance(value, str) or not HEX.fullmatch(value):
            raise Stop(f"{field.name} is not lower-case hex with 0x")
        data = bytes.fromhex(value[2:])
        if len(data) != field.size:
            raise Refused("length")
        return data
    number = _number(value, field.name)
    allowed = field.allowed
    if allowed is None:
        allowed = range(256**field.size)
    if number not in allowed:
        if field.reason:
            raise Refused(field.reason)
        raise Stop(f"{field.name} has a value that does not exist")
    return number.to_bytes(field.size, "big")


def _preimage(label: str, fields: dict) -> bytes:
    """The label and the fields: everything that is hashed."""
    values = [_value(field, fields[field.name]) for field in FIELDS[label]]
    if label == "0x0107":
        if values[0] == values[1]:
            raise Refused("order")
        # Equal widths and big-endian: the order of bytes is that of numbers.
        values.sort()
    return bytes.fromhex(label[2:]) + b"".join(values)


def _hash(label: str, data: bytes) -> bytes:
    if LABELS[label][0] == SHAKE:
        return shake256(data, SHAKE_OUTPUT[label])
    return keccak256(data)


def _hex(data: bytes) -> str:
    return "0x" + data.hex()


def _single(label: str, fields) -> dict:
    _names(fields, "input", {field.name for field in FIELDS[label]})
    data = _preimage(label, fields)
    result = _hash(label, data)
    found = {"bytes": _hex(data), "result": _hex(result)}
    if label == "0x0903":
        found["keyIndex"] = str(int.from_bytes(result[:2], "big"))
    return found


def _check_tree_names(tree: Tree, fields: dict) -> None:
    """Every name in a tree, before any value of it can refuse the case."""
    place = tree.place.name
    _names(
        fields,
        "input",
        required={"leaves"},
        optional=("nodes", "pathOf", "shownFor", "changedSibling"),
    )
    leaf_fields = {field.name for field in FIELDS[tree.leaf]}
    for leaf in _list(fields["leaves"], "leaves"):
        given = {"leaf"} if "leaf" in _object(leaf, "a leaf") else leaf_fields
        _names(leaf, "a leaf", {place} | given)
    for node in _list(fields.get("nodes", []), "nodes"):
        _names(node, "a node", {"level", "index", "node"})
    for name in ("pathOf", "shownFor"):
        if name in fields:
            _names(fields[name], name, {place})
    if "changedSibling" in fields:
        _names(fields["changedSibling"], "changedSibling", {"sibling", "value"})

    if "pathOf" not in fields:
        if "shownFor" in fields or "changedSibling" in fields:
            raise Stop("a path is shown or changed, but none is asked")
    elif tree.key_of:
        raise Stop("paths by key are not worked out")


def _place(tree: Tree, item: dict) -> int:
    data = _value(tree.place, item[tree.place.name])
    return int.from_bytes(data, "big")


def _leaf(tree: Tree, leaf: dict) -> bytes:
    if "leaf" in leaf:
        return _value(Bytes("leaf"), leaf["leaf"])
    value = _hash(tree.leaf, _preimage(tree.leaf, leaf))
    if tree.key_of and leaf[tree.place.name] != leaf[tree.key_of]:
        raise Stop(f"the key of a leaf is not its {tree.key_of}")
    return value


def _parent(label: str, children: list) -> tuple[bytes, bytes | None]:
    """A node and what was hashed for it. Four empty children hash nothing."""
    if all(child == ZERO for child in children):
        return ZERO, None
    data = bytes.fromhex(label[2:]) + b"".join(children)
    return _hash(label, data), data


def _listed_nodes(tree: Tree, nodes: list) -> dict:
    listed = {}
    for node in nodes:
        level = _number(node["level"], "level")
        index = _number(node["index"], "index")
        if not 0 < level < tree.levels or index >= 4 ** (tree.levels - level):
            raise Stop(f"the tree has no node {index} at level {level}")
        if (level, index) in listed:
            raise Stop(f"node {index} at level {level} is listed twice")
        listed[level, index] = _value(Bytes("node"), node["node"])
    return listed


def _levels(label: str, tree: Tree, leaves: dict, listed: dict):
    """The filled places of each level, and what was hashed for the root."""
    levels = [leaves]
    root_data = None
    for level in range(1, tree.levels + 1):
        below = levels[-1]
        filled = {}
        for parent in {index >> 2 for index in below}:
            children = [below.get(4 * parent + c, ZERO) for c in range(4)]
            filled[parent], data = _parent(label, children)
            if level == tree.levels:
                root_data = data
        for (node_level, index), node in listed.items():
            if node_level != level:
                continue
            if index in filled:
                raise Stop(f"node {index} at level {level} covers a listed one")
            filled[index] = node
        levels.append(filled)
    return levels, root_data


def _path(levels: list, position: int) -> list[bytes]:
    """The siblings met on the way up from a position, as a path lists them."""
    siblings = []
    for level, filled in enumerate(levels[:-1]):
        own = position >> 2 * level
        first = own - own % 4
        siblings += [
            filled.get(index, ZERO)
            for index in range(first, first + 4)
            if index != own
        ]
    return siblings


def _root_of_path(label: str, value: bytes, siblings: list, position: int) -> bytes:
    for start in range(0, len(siblings), 3):
        children = siblings[start : start + 3]
        children.insert(position >> 2 * (start // 3) & 3, value)
        value, _ = _parent(label, children)
    return value


def _tree(label: str, tree: Tree, fields: dict) -> dict:
    _check_tree_names(tree, fields)

    leaves = {}
    for leaf in fields["leaves"]:
        place = _place(tree, leaf)
        if place in leaves:
            raise Stop(f"two leaves at place {place}")
        leaves[place] = _leaf(tree, leaf)
    listed = _listed_nodes(tree, fields.get("nodes", []))
    levels, root_data = _levels(label, tree, leaves, listed)
    root = levels[-1].get(0, ZERO)

    found = {} if root_data is None else {"bytes": _hex(root_data)}
    found["result"] = _hex(root)
    if "pathOf" not in fields:
        return found

    asked = _place(tree, fields["pathOf"])
    if any(asked >> 2 * level == index for level, index in listed):
        raise Stop("the path asked lies under a listed node")
    path = _path(levels, asked)

    shown, shown_at = list(path), asked
    if "shownFor" in fields:
        shown_at = _place(tree, fields["shownFor"])
    if "changedSibling" in fields:
        change = fields["changedSibling"]
        sibling = _number(change["sibling"], "sibling")
        if sibling >= len(shown):
            raise Stop(f"the path has no sibling {sibling}")
        shown[sibling] = _value(Bytes("value"), change["value"])
    if _root_of_path(label, leaves.get(asked, ZERO), shown, shown_at) != root:
        raise Refused("path")

    found["path"] = _hex(b"".join(path))
    return found
