"""Works out the cases of inputs.json from their labels and inputs.

Of a case it reads `id`, `label` and `input`. It copies `id` and finds a result,
the bytes of a name or a refusal from the other two.
"""

import re

from keccak import keccak256, shake256
from table import (
    ADDRESS_BYTES,
    AT_ONCE,
    BLOBS,
    CHANGE_KEYS_AT,
    DATA_HASHES_AT,
    DEPOSIT_CALLS,
    DEPOSITED_RECORD_AT,
    EVENTS,
    EXIT_ENTRY_KIND_AT,
    FIELDS,
    FIXED,
    FORCED_DEBT,
    INTERFACE_VERSION,
    LABELS,
    LINE_LABELS,
    LIST_ADDRESSES_AT,
    LIST_HEADS,
    LIST_MESSAGE_AT,
    NAMES,
    NEW_KEYS,
    NEW_KEYS_AT,
    NO_SEAT,
    NUMBER_OF_ROWS,
    OWN_FORM,
    OWN_VALUES,
    PAY_EXIT,
    POSTED_HEAD,
    PROOFS,
    QUICK_LINES_AT,
    RATE,
    RECORD_KINDS,
    REQUEST_RECORD,
    RESERVE_LABELS,
    REVEALED_RECORD_AT,
    ROOT_MESSAGE_AT,
    ROUTES_WITHOUT_LINE,
    ROW_TYPE,
    ROWS,
    SANCTIONS_QUESTION,
    SANCTIONS_QUESTION_LENGTH,
    SEATS,
    SHAKE,
    SHAKE_OUTPUT,
    SIGNED,
    TRANSACTION_HEAD,
    TRANSACTIONS,
    TREASURY,
    TREES,
    TYPE_CODE,
    VOTE_ACTION_AT,
    VOTE_CODE_AT,
    Bytes,
    Count,
    Fixed,
    HashOf,
    Items,
    Name,
    Number,
    Tree,
)


ZERO = bytes(32)

# The faults that only the map of a path by key can have, and what each holds.
MAP_FAULTS = {
    "omittedSibling": {"sibling"},
    "zeroSibling": {"sibling"},
    "cutSibling": {"sibling"},
    "extraSibling": {"value"},
}
# The field by which a refused case of 0x0510 gives a number of keys.
NEW_KEYS_COUNT = "numberOfKeys"

# Every field by which a path is shown other than as it is.
FAULTS = (*MAP_FAULTS, "changedSibling", "shownFor")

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
            optional=("refused", "failure", "madeFrom", "forbidden"),
        )
        label, fields = case["label"], case["input"]
        if not isinstance(label, str) or (
            label not in (*FIELDS, *NAMES, *OWN_FORM)
        ):
            raise Stop(f"unknown label {label}")
        head = {"id": case["id"], "label": label, "input": fields}
        if label in NAMES:
            return head | _named(label, fields)
        try:
            if label in TREES and "leaves" in _object(fields, "input"):
                return head | _tree(label, TREES[label], fields)
            if label == "0x0702" and "blobs" in _object(fields, "input"):
                return head | _chain(fields)
            if label == "0x0701":
                return head | _posted_data(fields)
            if label == "0x0801":
                return head | _transaction(fields)
            if label == "0x0802":
                return head | _proof_part(fields)
            return head | _single(label, fields)
        except Refused as refused:
            return head | _refusal(label, str(refused))
    except Stop as stop:
        raise Stop(f"case {case.get('id')}: {stop}") from None


def _refusal(label: str, reason: str) -> dict:
    found = {"refused": reason}
    if label in RESERVE_LABELS:
        # ADR-113: only bytes that run out or are left over stop the decoder.
        found["failure"] = "undecodable" if reason == "length" else "invalid"
    return found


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


def _data(name: str, value) -> bytes:
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise Stop(f"{name} is not lower-case hex with 0x")
    return bytes.fromhex(value[2:])


def _value(field: Bytes | Number | Name, value) -> bytes:
    """The bytes of one field."""
    if isinstance(field, Bytes):
        data = _data(field.name, value)
        if len(data) != field.size:
            raise Refused("length")
        if field.only is not None and data not in field.only:
            raise Refused(field.reason)
        if field.holds and not field.holds(data):
            raise Stop(f"{field.name} has a value that does not exist")
        return data
    if isinstance(field, Name):
        data = _data(field.name, value)
        if len(data) not in range(1, 256):
            raise Refused("length")
        if not data.isascii():
            raise Stop(f"{field.name} is not ASCII")
        return len(data).to_bytes(1, "big") + data
    number = _number(value, field.name)
    allowed = field.allowed
    if allowed is None:
        allowed = range(256**field.size)
    if number not in allowed:
        if field.reason:
            raise Refused(field.reason)
        raise Stop(f"{field.name} has a value that does not exist")
    return number.to_bytes(field.size, "big")


def _items(items: Items, value) -> list:
    """The objects of a list, if it may have that many."""
    entries = _list(value, items.name)
    if items.count is not None and len(entries) not in items.count:
        if items.reason:
            raise Refused(items.reason)
        raise Stop(f"{items.name} has {len(entries)} entries")
    return entries


def _entry(items: Items, entry: dict) -> bytes:
    if items.label:
        return _preimage(items.label, entry)
    return b"".join(_field(field, entry) for field in items.fields)


def _field(field, fields: dict) -> bytes:
    """What one field of a layout adds, from the input or worked out."""
    if isinstance(field, Items):
        entries = _items(field, fields[field.name])
        written = [_entry(field, entry) for entry in entries]
        # Equal widths and big-endian: the order of bytes is that of numbers.
        if field.rising and any(a >= b for a, b in zip(written, written[1:])):
            raise Refused("order")
        return b"".join(written)
    if isinstance(field, Count):
        entries = _items(field.items, fields[field.items.name])
        if field.instead in fields:
            number = Number(field.instead, field.size)
            return _value(number, fields[field.instead])
        return len(entries).to_bytes(field.size, "big")
    if isinstance(field, HashOf):
        values = {there: fields[here] for there, here in field.takes.items()}
        return _hash(field.label, _preimage(field.label, values))
    return _value(field, fields[field.name])


def _check_line(fields: dict, zero_share: bool = False) -> None:
    """The rules of a withdrawal (ADR-101 section 5), on values that fit."""
    share, quick_fee, tip = (
        int(fields[name]) for name in ("share", "quickFee", "payoutTip")
    )
    if share == 0 and not zero_share:
        raise Refused("share-zero")
    # Two significant digits of the decimal number: 79000 has them.
    if any(len(str(fee).rstrip("0")) > 2 for fee in (quick_fee, tip)):
        raise Refused("digits")
    # Not cut to the 12 bytes of an amount: the sum can be above 2^96.
    if quick_fee + tip > share:
        raise Refused("fee-above-share")


def _zero(text: str) -> bool:
    """Of hex that has already passed as a value."""
    return not any(bytes.fromhex(text[2:]))


def _check_action(fields: dict) -> None:
    """The rules of ADR-101 section 9 that one field alone does not hold."""
    cancelled = fields.get("cancelledActionCode")
    if cancelled is not None:
        if cancelled not in OWN_VALUES:
            raise Refused("unknown-code")
        if cancelled in AT_ONCE:
            raise Stop("cancelledActionCode names a vote that cannot wait")
    if "codeHash" in fields:
        if _zero(fields["newOracleContract"]) != _zero(fields["codeHash"]):
            raise Stop("only one of newOracleContract and codeHash is zero")
    if fields.get("secondSeat") == str(NO_SEAT):
        if not _zero(fields["secondNewKey"]):
            raise Stop("secondNewKey is not zero beside no second seat")
    # The length of an action follows from its code, so nothing may follow.
    if _data("extraBytes", fields.get("extraBytes", "0x")):
        raise Refused("length")


def _check_body(fields: dict) -> None:
    """The plain checks of ADR-101 section 11, on values that fit."""
    lines = fields.get("lines", [])
    for line in lines:
        _check_line(line)
    if lines:
        markers = [line["marker"] for line in lines]
    else:
        merged = ("lowerMarker", "higherMarker")
        markers = [fields[name] for name in merged if name in fields]
    # Lower-case hex of one width: the order of the text is that of the bytes.
    if any(a >= b for a, b in zip(markers, markers[1:])):
        raise Refused("order")
    for name in ("asset", "changeNoteHash"):
        if len({line[name] for line in lines}) > 1:
            raise Refused("lines-differ")
    if lines and _zero(lines[0]["changeNoteHash"]):
        if not _zero(fields["message"]):
            raise Refused("message-not-zero")


def _check_note_asset(fields: dict) -> None:
    """ADR-113 point 6: a deposit has the asset of its vault, which is not 0.

    Every number from 2^32 on has asset 0.
    """
    is_deposit = int(fields["depositNumber"]) < 2**32
    if is_deposit != (int(fields["asset"]) != 0):
        raise Refused("asset")


def _check_seats(fields: dict) -> None:
    """ADR-114: a seat has both keys or none."""
    for seat in fields["seats"]:
        if _zero(seat["leanSphincsKey"]) != _zero(seat["slhDsaKey"]):
            raise Refused("seat-keys")


def _layout(label: str, fields: dict) -> tuple:
    """The fields after the label. Of an action, its code says which."""
    if label != "0x0508":
        return FIELDS[label]
    action = _object(fields, "input").get("actionCode")
    own = OWN_VALUES.get(action, ()) if isinstance(action, str) else ()
    return FIELDS[label] + own


def _optional_names(label: str, fields: dict) -> set:
    """What an input may hold beside the fields of its layout."""
    if label == "0x0510":
        return {NEW_KEYS_COUNT}
    if label != "0x0508":
        return set()
    names = {"extraBytes"}
    action = _object(fields, "input").get("actionCode")
    # A code of another length does not say which own values there are. They
    # must not stop the run before the length of the code is refused.
    if isinstance(action, str) and HEX.fullmatch(action) and len(action) != 6:
        names |= {field.name for own in OWN_VALUES.values() for field in own}
    return names


def _preimage(label: str, fields: dict, zero_share: bool = False) -> bytes:
    """The label and the fields: everything that is hashed."""
    values = [_field(field, fields) for field in _layout(label, fields)]
    if label == "0x0508":
        _check_action(fields)
    if label == "0x0108":
        _check_note_asset(fields)
    if label in LINE_LABELS:
        _check_line(fields, zero_share)
    if label == "0x0503":
        _check_seats(fields)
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


def _check_names(value, layout: tuple, what: str, optional=()) -> None:
    """Every name, also in the lists, before any value can refuse the case."""
    names, lists = set(), []
    for field in layout:
        if isinstance(field, HashOf):
            names.update(field.takes.values())
        elif isinstance(field, Count):
            names.add(field.items.name)
            lists.append(field.items)
        else:
            names.add(field.name)
            if isinstance(field, Items):
                lists.append(field)
    _names(value, what, names, optional)
    for items in lists:
        entry_layout = FIELDS[items.label] if items.label else items.fields
        for entry in _list(value[items.name], items.name):
            _check_names(entry, entry_layout, f"an entry of {items.name}")


def _keys_fit(data: bytes) -> bool:
    """Whether as many keys follow their number as it says, read strictly."""
    (key,) = NEW_KEYS.fields
    return len(data) == NEW_KEYS_AT + key.size * data[NEW_KEYS_AT - 1]


def _reserve_message(label: str, fields, optional=()) -> bytes:
    """A message of a SIETCH reserve, checked as one that stands alone."""
    fields = dict(_object(fields, "input"))
    # First, so that a name it does not know stops before a value is refused.
    if "messageBefore" in fields:
        if "previousMessageHash" in fields:
            raise Stop("previousMessageHash stands beside messageBefore")
        before = fields.pop("messageBefore")
        fields["previousMessageHash"] = _hash_before(before, fields)
    _check_names(fields, FIELDS[label], "input", optional)
    data = _preimage(label, fields)

    if label == "0x0511" and int(fields["reserve"]) != TREASURY:
        raise Stop("a fee rate is from reserve 0 alone")
    # Before what makes a message invalid: it has to be decoded first.
    if label == "0x0510":
        if not _keys_fit(data):
            raise Refused("length")
        if NEW_KEYS_COUNT in fields:
            raise Stop(f"{NEW_KEYS_COUNT} is the number of the keys")
    if fields["interfaceVersion"] != INTERFACE_VERSION:
        raise Refused("version")
    # Zero bytes stand for no message before, so only number 1 has them.
    first = int(fields["sequenceNumber"]) == 1
    if first != _zero(fields["previousMessageHash"]):
        raise Refused("previous-hash")
    return data


def _hash_before(before, fields: dict) -> str:
    """The hash of the message that messageBefore gives, as a field holds it."""
    before = dict(_object(before, "messageBefore"))
    label = before.pop("messageLabel", None)
    if label not in RESERVE_LABELS:
        raise Stop("messageLabel does not name a message of a reserve")
    try:
        data = _reserve_message(label, before)
    except Refused as refused:
        raise Stop(f"messageBefore would be refused as {refused}") from None

    def number(of: dict, name: str) -> int:
        return _number(of.get(name), name)

    if number(fields, "reserve") != number(before, "reserve"):
        raise Stop("messageBefore is of another reserve")
    sequence = number(fields, "sequenceNumber")
    if number(before, "sequenceNumber") != sequence - 1:
        raise Stop("the number of messageBefore is not one less")
    return _hex(_hash(label, data))


def _single(label: str, fields) -> dict:
    optional = _optional_names(label, fields)
    if label in RESERVE_LABELS:
        data = _reserve_message(label, fields, optional)
    else:
        _check_names(fields, _layout(label, fields), "input", optional)
        data = _preimage(label, fields)
    # The empty rule of ADR-101 section 2: such a node is zero, not a hash.
    if label in TREES and data[2:] == 4 * ZERO:
        return {"result": _hex(ZERO)}
    result = _hash(label, data)
    found = {"bytes": _hex(data), "result": _hex(result)}
    if label in SIGNED:
        # ADR-101 section 9: SIETCH, the label of the message, its hash.
        found["signed"] = _hex(b"SIETCH" + data[:2] + result)
    if label == "0x0903":
        found["keyIndex"] = str(int.from_bytes(result[:2], "big"))
    return found


def _chain(fields: dict) -> dict:
    """The last step of the blob chain of these blobs (ADR-101 section 8)."""
    _check_names(fields, (BLOBS,), "input")
    value = ZERO
    for blob in _items(BLOBS, fields["blobs"]):
        data = _preimage("0x0702", {"previousValue": _hex(value), **blob})
        value = _hash("0x0702", data)
    return {"bytes": _hex(data), "result": _hex(value)}


def _transaction(fields) -> dict:
    """The hash of a transaction and what both proof checks get.

    ADR-101 section 11, with the SIETCH fee of ADR-113 point 1.
    """
    # The type code comes first: it says which other names the input has.
    _names(fields, "input", {TYPE_CODE.name}, fields)
    _value(TYPE_CODE, fields[TYPE_CODE.name])
    kind = TRANSACTIONS[fields[TYPE_CODE.name]]
    rate = (RATE,) if kind.rates_in_fee else ()
    layout = (*TRANSACTION_HEAD, *kind.public, *kind.messages, *rate)
    _check_names(fields, layout, "input")

    head, public, messages = (
        b"".join(_field(field, fields) for field in part)
        for part in (TRANSACTION_HEAD, kind.public, kind.messages)
    )
    _check_body(fields)
    data = bytes.fromhex("0801") + head + public + messages
    result = _hash("0x0801", data)

    statement = head + result + public
    if kind.rates_in_fee:
        units = int.from_bytes(_value(RATE, fields[RATE.name]), "big")
        statement += (kind.rates_in_fee * units).to_bytes(12, "big")
    return {
        "bytes": _hex(data),
        "result": _hex(result),
        "statement": _hex(statement),
    }


def _proof_part(fields) -> dict:
    """The proof hash: each proof after its length (ADR-101 section 11).

    A refused case states another length, or has bytes after the last proof.
    """
    stated = {f"{proof}Length" for proof in PROOFS}
    allowed = stated | {"extraBytes"}
    _names(fields, "input", {f"{proof}Proof" for proof in PROOFS}, allowed)
    faults = sorted(allowed & fields.keys())
    if len(faults) > 1:
        raise Stop(f"more than one of {', '.join(faults)}")

    data = bytes.fromhex("0802")
    for proof in PROOFS:
        value = _data(f"{proof}Proof", fields[f"{proof}Proof"])
        length = len(value).to_bytes(4, "big")
        name = f"{proof}Length"
        if name in fields:
            if _value(Number(name, 4), fields[name]) == length:
                raise Stop(f"{name} is the length of its proof")
            raise Refused("length")
        data += length + value
    if "extraBytes" in fields:
        if not _data("extraBytes", fields["extraBytes"]):
            raise Stop("extraBytes is empty")
        raise Refused("leftover")
    return {"bytes": _hex(data), "result": _hex(_hash("0x0802", data))}


def _check_row_names(row) -> None:
    """A row has the names of its type. One of an unknown type has those of
    the row that it was made from, so those of one of the eight.
    """
    kind = _object(row, "a row").get("rowType")
    known = isinstance(kind, str) and kind in ROWS
    layouts = [ROWS[kind]] if known else ROWS.values()
    allowed = [{"rowType", *(field.name for field in each)} for each in layouts]
    if known:
        _names(row, "a row", allowed[0])
    elif set(row) not in allowed:
        raise Stop("a row of no known type has the fields of no row")


def _row(row: dict) -> bytes:
    kind = _value(ROW_TYPE, row["rowType"])
    fields = ROWS[row["rowType"]]
    return kind + b"".join(_field(field, row) for field in fields)


def _posted_data(fields) -> dict:
    """The header of the data posted for a root, then its rows as given
    (ADR-101 section 8). The order of the rows, of the markers of a merge and
    the share and fees of a line are not checked: the ADR does not say who
    refuses them here.

    A refused case names another number of rows, or has bytes after the last.
    """
    faults = {NUMBER_OF_ROWS.name, "extraBytes"}
    required = {field.name for field in POSTED_HEAD} | {"rows"}
    _names(fields, "input", required, faults)
    rows = _list(fields["rows"], "rows")
    for row in rows:
        _check_row_names(row)
    found = sorted(faults & fields.keys())
    if len(found) > 1:
        raise Stop(f"more than one of {', '.join(found)}")

    data = bytes.fromhex("0701")
    data += b"".join(_field(field, fields) for field in POSTED_HEAD)
    data += len(rows).to_bytes(NUMBER_OF_ROWS.size, "big")
    data += b"".join(_row(row) for row in rows)
    if NUMBER_OF_ROWS.name in fields:
        value = _value(NUMBER_OF_ROWS, fields[NUMBER_OF_ROWS.name])
        named = int.from_bytes(value, "big")
        if named == len(rows):
            raise Stop("numberOfRows is the number of the rows")
        # Too high: rows are missing. Too low: a row is left over.
        raise Refused("length" if named > len(rows) else "leftover")
    if "extraBytes" in fields:
        if not _data("extraBytes", fields["extraBytes"]):
            raise Stop("extraBytes is empty")
        raise Refused("leftover")
    return {"bytes": _hex(data), "result": _hex(_hash("0x0701", data))}


def _word(data: bytes) -> bytes:
    """Ethereum's padded form: zeros in front, 32 bytes in all."""
    return data.rjust(32, b"\0")


def _entry_kind(fields) -> str:
    """The kind that says which row of payExit is meant."""
    kind = _object(fields, "input").get("entryKind")
    if not isinstance(kind, str) or kind not in PAY_EXIT:
        raise Stop("entryKind does not name a row of payExit")
    return kind


def _name_layout(name: str, fields) -> tuple:
    """Every field that the input of a name holds, its fault field aside."""
    if name == "Deposited":
        return (*FIELDS["0x0601"], Bytes("caller", 20))
    if name == "RootLanded":
        return (*FIELDS["0x0501"], *EVENTS[name].words)
    if name == "VotePassed":
        return (*_layout("0x0508", fields), *EVENTS[name].words)
    if name in RECORD_KINDS:
        return FIELDS["0x0602"]
    if name == "ValidatorChangeScheduled":
        return (SEATS, *EVENTS[name].words)
    if name == "ListCreated":
        return (*FIELDS["0x050d"], *EVENTS[name].words)
    if name == "ListUpdated":
        return FIELDS["0x050e"]
    if name in EVENTS:
        return EVENTS[name].words
    if name == "isSanctioned":
        return (Bytes("address", 20),)
    if name in DEPOSIT_CALLS:
        return (*FIELDS["0x0601"], *DEPOSIT_CALLS[name][0])
    inner, _ = PAY_EXIT[_entry_kind(fields)]
    # entryKind is no part of the bytes.
    return (Bytes("marker"), Bytes("entryKind"), *FIELDS[inner])


def _check_payout(fields: dict) -> None:
    if fields["route"] in ROUTES_WITHOUT_LINE and not _zero(fields["lineId"]):
        raise Stop("lineId is not zero for a claim or a refund")


def _check_exit_entry(words: dict) -> None:
    """What ADR-101 section 10 makes zero or equal to another value."""
    kind = int.from_bytes(words["entryKind"], "big")
    older = ("oldMarker1", "oldSpend1", "oldMarker2", "oldSpend2")

    def zero(*names: str) -> None:
        for name in names:
            if any(words[name]):
                raise Stop(f"{name} is not zero in an entry of kind {kind}")

    if kind == 0:
        zero(*(n for n in words if n not in ("marker", "entryKind")))
        return
    if not any(words["vault"]):
        raise Stop("vault is zero in an entry that is not cancelled")
    if kind in (2, 3):
        zero("owner", "receiver")
    if kind == 6:
        zero("age", "withdrawalAge")
    if not any(words["withdrawalAge"]):
        zero(*older)
        return
    # A debt, whose older age names its own note first.
    if kind in (2, 3, 4) and words["oldMarker1"] != words["marker"]:
        raise Stop("oldMarker1 of a debt is not its marker")
    # Equal widths and big-endian: the order of bytes is that of numbers.
    second = words["oldMarker2"]
    if any(second) and words["oldMarker1"] >= second:
        raise Stop("the lower of two old markers does not come first")
    # The request number, after 24 zero bytes.
    if kind == 4 and any(words["oldSpend1"][:24]):
        raise Stop("oldSpend1 of a forced debt is not a request number")


def _name_bytes(name: str, fields: dict) -> bytes:
    """The event data, the question or the input of the call, without fault."""
    if name == "Deposited":
        record = _preimage("0x0601", fields)
        caller = _field(Bytes("caller", 20), fields)
        # (bytes record, address caller): where the record starts, the caller,
        # the length of the record, and the record filled up with zeros.
        head = (
            DEPOSITED_RECORD_AT.to_bytes(32, "big")
            + _word(caller)
            + len(record).to_bytes(32, "big")
        )
        return head + record.ljust(EVENTS[name].length - len(head), b"\0")
    if name == "QuickLanded":
        return _quick_landed(fields)
    if name in RECORD_KINDS:
        return _revealed(name, fields)
    if name == "ValidatorChangeScheduled":
        return _change_scheduled(fields)
    if name == "DataPosted":
        return _data_posted(fields)
    if name == "ListCreated":
        return _list_created(fields)
    if name == "ListUpdated":
        return _list_updated(fields)
    if name in EVENTS:
        words = {f.name: _field(f, fields) for f in EVENTS[name].words}
        if name == "PayoutRefused":
            _check_payout(fields)
        if name == "ExitEntry":
            _check_exit_entry(words)
        values = b"".join(_word(value) for value in words.values())
        if name == "RootLanded":
            return _root_landed(values, fields)
        if name == "VotePassed":
            return _vote_passed(values, fields)
        return values
    if name == "isSanctioned":
        selector = keccak256(SANCTIONS_QUESTION.encode("ascii"))[:4]
        return selector + _word(_field(Bytes("address", 20), fields))
    if name in DEPOSIT_CALLS:
        after = (_field(f, fields) for f in DEPOSIT_CALLS[name][0])
        return _preimage("0x0601", fields) + b"".join(after)
    kind = _entry_kind(fields)
    marker = _field(Bytes("marker"), fields)
    inner = _preimage(PAY_EXIT[kind][0], fields)
    if kind == FORCED_DEBT and fields["kind"] != REQUEST_RECORD:
        raise Stop("a forced debt takes a request record")
    return marker + inner


def _quick_landed(fields: dict) -> bytes:
    """One word for each value, that of the lines saying where their length
    starts. Then the length and the lines, filled up to whole words.
    """
    # SIE-262 rule 6: a line with the share 0 is left out, and the batch lands.
    lines = b"".join(
        _preimage("0x0302", line, zero_share=True)
        for line in _list(fields["lines"], "lines")
    )
    words = []
    for field in EVENTS["QuickLanded"].words:
        if isinstance(field, Items):
            words.append(_word((QUICK_LINES_AT - 32).to_bytes(2, "big")))
        else:
            words.append(_word(_field(field, fields)))
    count = len(fields["lines"])
    left_out = int.from_bytes(_field(Bytes("leftOut", 4), fields), "big")
    # A batch of 32 lines or more has a line for every bit.
    if left_out >> count:
        raise Stop("leftOut names a line that the batch does not have")
    return (
        b"".join(words)
        + len(lines).to_bytes(32, "big")
        + lines
        + bytes(-len(lines) % 32)
    )


def _revealed(name: str, fields: dict) -> bytes:
    """(bytes record), filled up."""
    record = _preimage("0x0602", fields)
    if int(fields["kind"]) != RECORD_KINDS[name]:
        raise Stop(f"{name} does not hold a record of this kind")
    head = (REVEALED_RECORD_AT - 32).to_bytes(32, "big")
    head += len(record).to_bytes(32, "big")
    return head + record.ljust(EVENTS[name].length - len(head), b"\0")


def _change_scheduled(fields: dict) -> bytes:
    """(bytes32 setHash, bytes keys, uint64 startTime)."""
    labelled = _preimage("0x0503", fields)
    (start,) = EVENTS["ValidatorChangeScheduled"].words
    keys = labelled[2:]
    return (
        keccak256(labelled)
        + (CHANGE_KEYS_AT - 32).to_bytes(32, "big")
        + _word(_field(start, fields))
        + len(keys).to_bytes(32, "big")
        + keys
    )


def _data_posted(fields: dict) -> bytes:
    """(address uploader, uint64 uploadNumber, bytes32[] versionedHashes)."""
    uploader, number, blobs = EVENTS["DataPosted"].words
    hashes = _field(blobs, fields)
    return (
        _word(_field(uploader, fields))
        + _word(_field(number, fields))
        + (DATA_HASHES_AT - 32).to_bytes(32, "big")
        # Of an array, the number of its items and not of its bytes.
        + len(fields[blobs.name]).to_bytes(32, "big")
        + hashes
    )


def _listed_message(label: str, fields: dict) -> bytes:
    """0x050d or 0x050e as a list event holds it.

    Unlike the label, it takes an address of another length, so that the case
    that has one can be built. It stops where the lengths then add up again:
    the reader would take such bytes as other addresses.
    """
    data = bytes.fromhex(label[2:])
    sizes = []
    for field in FIELDS[label]:
        if not isinstance(field, Items):
            data += _field(field, fields)
            continue
        entries = _list(fields[field.name], field.name)
        written = [_data("address", entry["address"]) for entry in entries]
        if any(a >= b for a, b in zip(written, written[1:])):
            raise Refused("order")
        sizes += map(len, written)
        data += b"".join(written)
    wrong = any(size != ADDRESS_BYTES for size in sizes)
    if wrong and not sum(sizes) % ADDRESS_BYTES:
        raise Stop("addresses of another length add up to whole addresses")
    return data


def _bytes_value(value: bytes) -> bytes:
    """The length of a bytes value, then the value filled up to whole words."""
    return len(value).to_bytes(32, "big") + value + bytes(-len(value) % 32)


def _list_created(fields: dict) -> bytes:
    """(uint64 fileDate, bytes32 stateHash, bytes addresses)."""
    labelled = _listed_message("0x050d", fields)
    (file_date,) = EVENTS["ListCreated"].words
    return (
        _word(_field(file_date, fields))
        + keccak256(labelled)
        + (LIST_ADDRESSES_AT - 32).to_bytes(32, "big")
        + _bytes_value(labelled[2:])
    )


def _list_updated(fields: dict) -> bytes:
    """(bytes32 stateHash, bytes message)."""
    message = _listed_message("0x050e", fields)
    return (
        keccak256(message)
        + (LIST_MESSAGE_AT - 32).to_bytes(32, "big")
        + _bytes_value(message)
    )


def _root_landed(time: bytes, fields: dict) -> bytes:
    """(bytes32 rootHash, bytes message, uint64 time), filled up."""
    message = _preimage("0x0501", fields)
    head = (
        keccak256(message)
        # Where the message starts: after three words.
        + (96).to_bytes(32, "big")
        + time
        + len(message).to_bytes(32, "big")
    )
    return head + message.ljust(EVENTS["RootLanded"].length - len(head), b"\0")


def _vote_passed(values: bytes, fields: dict) -> bytes:
    """(bytes action, six values), the action filled up to whole words."""
    # Without the fault fields: extraBytes here is more event data, and the
    # action would refuse it as its own.
    layout = _layout("0x0508", fields)
    action = _preimage("0x0508", {f.name: fields[f.name] for f in layout})
    head = (
        # Where the action starts: after seven words.
        (224).to_bytes(32, "big")
        + values
        + len(action).to_bytes(32, "big")
    )
    return head + action.ljust(_vote_length(len(action)) - len(head), b"\0")


def _vote_length(action_length: int) -> int:
    return VOTE_ACTION_AT + action_length + -action_length % 32


def _action_length(action: str) -> int:
    """With the 2 bytes of its label."""
    own = OWN_VALUES[action]
    return 2 + sum(field.size for field in FIELDS["0x0508"] + own)


def _vote_code(data: bytes) -> str:
    return _hex(data[VOTE_CODE_AT : VOTE_CODE_AT + 2])


def _vote_data_length(data: bytes) -> int | None:
    """None where there is no room for a code: no length is right then."""
    end_of_code = VOTE_CODE_AT + 2
    # Byte 255 holds the length of the action.
    stated = data[VOTE_ACTION_AT - 1] if len(data) >= end_of_code else 0
    if stated < end_of_code - VOTE_ACTION_AT:
        return None
    action = _vote_code(data)
    # An unknown code has no length to hold the data to. Its row refuses it.
    if action not in OWN_VALUES:
        return len(data)
    return _vote_length(_action_length(action))


def _stated_lines(data: bytes) -> int:
    """The length of the lines of QuickLanded, as the data states it."""
    return int.from_bytes(data[QUICK_LINES_AT - 32 : QUICK_LINES_AT], "big")


def _quick_data_length(data: bytes) -> int | None:
    """None where there is no length field, or it is no number of lines."""
    if len(data) < QUICK_LINES_AT:
        return None
    stated = _stated_lines(data)
    if stated % LABELS["0x0302"][1]:
        return None
    return QUICK_LINES_AT + stated + -stated % 32


def _data_posted_length(data: bytes) -> int | None:
    """None where the data is no head and whole hashes."""
    after_head = len(data) - DATA_HASHES_AT
    if after_head < 0 or after_head % 32:
        return None
    return len(data)


def _stated_list(name: str, data: bytes) -> int:
    """The length of addresses or message, as the data states it."""
    at = LIST_ADDRESSES_AT if name == "ListCreated" else LIST_MESSAGE_AT
    return int.from_bytes(data[at - 32 : at], "big")


def _list_form(name: str, stated: int) -> bool:
    """20 x n, or 116 + 20 x k, with n and k from 0 on."""
    listed = stated - LIST_HEADS[name]
    return listed >= 0 and not listed % ADDRESS_BYTES


def _list_length(name: str, data: bytes) -> int | None:
    """None where there is no length field, or it is the length of no list
    with an address.
    """
    at = LIST_ADDRESSES_AT if name == "ListCreated" else LIST_MESSAGE_AT
    if len(data) < at:
        return None
    stated = _stated_list(name, data)
    if not _list_form(name, stated) or stated == LIST_HEADS[name]:
        return None
    return at + stated + -stated % 32


def _name_length(name: str, data: bytes, entry_kind: str | None) -> int | None:
    if name == "VotePassed":
        return _vote_data_length(data)
    if name == "QuickLanded":
        return _quick_data_length(data)
    if name == "DataPosted":
        return _data_posted_length(data)
    if name in LIST_HEADS:
        return _list_length(name, data)
    if name in EVENTS:
        return EVENTS[name].length
    if name == "isSanctioned":
        return SANCTIONS_QUESTION_LENGTH
    if name in DEPOSIT_CALLS:
        return DEPOSIT_CALLS[name][1]
    return PAY_EXIT[entry_kind][1]


def _worked_out_rows(name: str, data: bytes) -> tuple:
    """The rows whose value or place the bytes themselves say."""
    if name == "RootLanded":
        end = ROOT_MESSAGE_AT + LABELS["0x0501"][1]
        root = keccak256(data[ROOT_MESSAGE_AT:end])
        return (Fixed(0, 31, (int.from_bytes(root, "big"),), "root-hash"),)
    if name == "QuickLanded":
        stated, line = _stated_lines(data), LABELS["0x0302"][1]
        # One bit for each line, and no map has more than 32.
        bits = min(stated // line, 32)
        counts = range(line, 32 * line + 1, line)
        return (
            Fixed(316, 319, range(2**bits), "line-count"),
            Fixed(320, 351, counts, "line-count"),
            Fixed(QUICK_LINES_AT + stated, len(data) - 1),
        )
    if name == "DataPosted":
        hashes = (len(data) - DATA_HASHES_AT) // 32
        return (Fixed(96, 127, (hashes,), "length"),)
    if name == "ListCreated":
        end = LIST_ADDRESSES_AT + _stated_list(name, data)
        listed = b"\x05\x0d" + data[LIST_ADDRESSES_AT:end]
        found = int.from_bytes(keccak256(listed), "big")
        return (
            Fixed(32, 63, (found,), "state-hash"),
            Fixed(end, len(data) - 1),
        )
    if name == "ListUpdated":
        end = LIST_MESSAGE_AT + _stated_list(name, data)
        message = data[LIST_MESSAGE_AT:end]
        found = int.from_bytes(keccak256(message), "big")
        return (
            Fixed(0, 31, (found,), "state-hash"),
            Fixed(end, len(data) - 1),
        )
    if name == "ValidatorChangeScheduled":
        keys = data[CHANGE_KEYS_AT:]
        found = int.from_bytes(keccak256(b"\x05\x03" + keys), "big")
        return (Fixed(0, 31, (found,), "set-hash"),)
    if name == "VotePassed" and _vote_code(data) in OWN_VALUES:
        length = _action_length(_vote_code(data))
        at = VOTE_ACTION_AT - 1
        # The length is read first: after a changed code, values of the old one
        # stand where a shorter action has its padding.
        return (
            Fixed(at, at, (length,), "length"),
            Fixed(VOTE_ACTION_AT + length, len(data) - 1),
        )
    return ()


def fault_in(name: str, data: bytes, entry_kind: str | None = None):
    """Why these bytes of a name are refused, or None.

    Nothing is known about how they were written. For payExit the kind of the
    entry says which length is right (ADR-101 section 10, "What payExit
    takes").
    """
    if len(data) != _name_length(name, data, entry_kind):
        return "length"
    # The calls have no fixed byte of their own.
    for row in (*FIXED.get(name, ()), *_worked_out_rows(name, data)):
        # Only an ExitEntry has a row for one kind, and its bytes say the kind.
        if row.only_kind is not None:
            if data[EXIT_ENTRY_KIND_AT] != row.only_kind:
                continue
        found = int.from_bytes(data[row.first : row.last + 1], "big")
        if found not in row.allowed:
            return row.reason
    return None


def _fault_fields(name: str) -> set:
    """The fields by which a refused case of this name may say its fault."""
    names = {"extraBytes", "missingBytes"}
    if name == "Deposited":
        names.add("recordLength")
    if name in FIXED:
        names.add("changedByte")
    return names


def _faulty(fault: str, data: bytes, value) -> bytes:
    """The good bytes with the fault that a field asks for."""
    if fault == "extraBytes":
        return data + _data(fault, value)
    if fault == "missingBytes":
        missing = _number(value, fault)
        if missing > len(data):
            raise Stop(f"missingBytes: there are only {len(data)} bytes")
        return data[: len(data) - missing]
    if fault == "recordLength":
        length = _number(value, fault)
        if length >= 2**256:
            raise Stop("recordLength does not fit its 32 bytes")
        after = data[DEPOSITED_RECORD_AT + 32 :]
        return data[:DEPOSITED_RECORD_AT] + length.to_bytes(32, "big") + after
    _names(value, fault, {"offset", "value"})
    offset = _number(value["offset"], "offset")
    byte = _data("value", value["value"])
    if offset >= len(data) or len(byte) != 1:
        raise Stop("changedByte does not change one byte of the data")
    return data[:offset] + byte + data[offset + 1 :]


def _named(name: str, fields) -> dict:
    """A case of one of the names."""
    allowed = _fault_fields(name)
    _check_names(fields, _name_layout(name, fields), "input", allowed)
    faults = sorted(allowed & fields.keys())
    if len(faults) > 1:
        raise Stop(f"more than one of {', '.join(faults)}")
    try:
        data = _name_bytes(name, fields)
    except Refused as refused:
        # Refused bytes of a name are good ones with a fault, so none is left.
        raise Stop(f"a value that would be refused as {refused}") from None

    kind = fields.get("entryKind")
    # Only these can be built as their fields say and still be refused: a
    # QuickLanded for its number of lines, a list event for its length.
    built = None
    if name in ("QuickLanded", *LIST_HEADS):
        built = fault_in(name, data, kind)
    if not faults:
        if built:
            return {"bytes": _hex(data), "refused": built}
        found = {"bytes": _hex(data)}
        if name in EVENTS:
            signature = EVENTS[name].signature.encode("ascii")
            found["topic"] = _hex(keccak256(signature))
        return found

    (fault,) = faults
    if built:
        raise Stop(f"{fault} beside a case that is refused as {built}")
    good, data = data, _faulty(fault, data, fields[fault])
    if name == "QuickLanded" and fault == "changedByte":
        stated = _stated_lines(data)
        # ADR-119 leaves open whether this is length or line-count.
        if stated != _stated_lines(good) and not stated % LABELS["0x0302"][1]:
            raise Stop("changedByte makes the length of another number of lines")
    if name in LIST_HEADS and fault == "changedByte":
        stated = _stated_list(name, data)
        # ADR-122 leaves open whether this is length or state-hash.
        if stated != _stated_list(name, good) and _list_form(name, stated):
            raise Stop("changedByte makes the length of another list")
    reason = fault_in(name, data, kind)
    if reason is None:
        raise Stop(f"{fault} makes no fault that has a reason")
    return {"bytes": _hex(data), "refused": reason}


def _check_tree_names(tree: Tree, fields: dict) -> None:
    """Every name in a tree, before any value of it can refuse the case."""
    place = tree.place.name
    _names(
        fields,
        "input",
        required={"leaves"},
        optional=("nodes", "pathOf", *FAULTS),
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
    changed = {"changedSibling": {"sibling", "value"}}
    for name, holds in (changed | MAP_FAULTS).items():
        if name in fields:
            _names(fields[name], name, holds)

    faults = [name for name in FAULTS if name in fields]
    if faults and "pathOf" not in fields:
        raise Stop("a path is shown or changed, but none is asked")
    if tree.key_of:
        if len(faults) > 1:
            names = ", ".join(faults)
            raise Stop(f"more than one of {names} in a tree by key")
    else:
        for name in faults:
            if name in MAP_FAULTS:
                raise Stop(f"{name} is only for a path by key")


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


def _sibling(change: dict, siblings: list) -> int:
    number = _number(change["sibling"], "sibling")
    if number >= len(siblings):
        raise Stop(f"the path has no sibling {number}")
    return number


def _shown_by_key(siblings: list, fields: dict) -> bytes:
    """A path by key, with the fault that a field asks for (ADR-112)."""
    # For each set bit of the map, what follows the map for it.
    sent = {n: value for n, value in enumerate(siblings) if value != ZERO}
    for name in ("omittedSibling", "changedSibling"):
        if name in fields:
            number = _sibling(fields[name], siblings)
            if number not in sent:
                raise Stop(f"{name} names sibling {number}, which is zero")
            if name == "omittedSibling":
                del sent[number]
            else:
                sent[number] = _value(Bytes("value"), fields[name]["value"])
    if "zeroSibling" in fields:
        number = _sibling(fields["zeroSibling"], siblings)
        if number in sent:
            raise Stop(f"zeroSibling names sibling {number}, which is not zero")
        sent[number] = ZERO
    if "cutSibling" in fields:
        number = _sibling(fields["cutSibling"], siblings)
        if number != max(sent, default=None):
            raise Stop(
                "cutSibling does not name the last sibling that is not zero"
            )
        sent[number] = b""

    path = sum(1 << number for number in sent).to_bytes(48, "big")
    path += b"".join(sent[number] for number in sorted(sent))
    if "extraSibling" in fields:
        path += _value(Bytes("value"), fields["extraSibling"]["value"])
    return path


def accepts_path_by_key(
    label: str, path: bytes, key: int, leaf: bytes, root: bytes
) -> bool:
    """Whether these bytes lead from the leaf at this key to the root.

    They are read by points 4 to 6 of ADR-112, with nothing known about how
    they were written.
    """
    sibling_map = int.from_bytes(path[:48], "big")
    if len(path) != 48 + 32 * sibling_map.bit_count():
        return False

    siblings = []
    start = 48
    for number in range(384):
        sibling = ZERO
        if sibling_map >> number & 1:
            sibling = path[start : start + 32]
            start += 32
            # Sent zeros would be a second way to write the same path.
            if sibling == ZERO:
                return False
        siblings.append(sibling)
    return _root_of_path(label, leaf, siblings, key) == root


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
    siblings = _path(levels, asked)

    shown_at = asked
    if "shownFor" in fields:
        shown_at = _place(tree, fields["shownFor"])
    start = leaves.get(asked, ZERO)
    if tree.key_of:
        path = _shown_by_key(siblings, {})
        shown = _shown_by_key(siblings, fields)
        accepted = accepts_path_by_key(label, shown, shown_at, start, root)
    else:
        path = b"".join(siblings)
        shown = list(siblings)
        if "changedSibling" in fields:
            change = fields["changedSibling"]
            number = _sibling(change, shown)
            shown[number] = _value(Bytes("value"), change["value"])
        accepted = _root_of_path(label, start, shown, shown_at) == root
    if not accepted:
        raise Refused("path")

    found["path"] = _hex(path)
    return found
