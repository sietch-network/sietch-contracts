"""Tests of the posted data 0x0701, the order hash 0x0803 and the node name 0x0806.

As in test_cases.py, expected bytes are typed from the ADR (ADR-101 sections 5,
8, 9 and 13, ADR-113 points 6 and 7), and no failure prints worked-out bytes.
"""

import copy
import unittest

from keccak import keccak256
from test_cases import (
    flip,
    make_case,
    number,
    raw,
    real_cases,
    real_output,
    run_cases,
    work_out,
)


def hexed(width: int, first: int) -> str:
    """Bytes that count up from first, in the form of the inputs."""
    return "0x" + bytes((first + i) % 256 for i in range(width)).hex()


# ADR-101 section 8, "Header": name, offset and width. The label is at 0.
HEADER_FIELDS = (
    ("interfaceVersion", 2, 2),
    ("generation", 4, 2),
    ("restartNumber", 6, 8),
    ("rootHeight", 14, 8),
    ("parentRootHash", 22, 32),
    ("firstSietchBlockNumber", 54, 8),
    ("lastSietchBlockNumber", 62, 8),
)
NUMBER_OF_ROWS_AT = 70
HEADER_LENGTH = 78
HEADER_HEX = ("interfaceVersion", "parentRootHash")

# ADR-101 section 8, "Rows": name, offset and width, the row type at 0. A line
# is that of section 5 without its label, so 2 bytes nearer the start.
ROW_LAYOUTS = {
    "0x0001": (
        ("sietchBlockNumber", 2, 8),
        ("sietchBlockHash", 10, 32),
        ("ethereumBlockNumber", 42, 8),
    ),
    "0x0002": (("marker", 2, 32), ("noteHash0", 34, 32), ("noteHash1", 66, 32)),
    "0x0003": (
        ("lowerMarker", 2, 32),
        ("higherMarker", 34, 32),
        ("noteHash", 66, 32),
    ),
    "0x0004": (
        ("linePart", 2, 2),
        ("withdrawalTag", 4, 32),
        ("marker", 36, 32),
        ("share", 68, 12),
        ("asset", 80, 8),
        ("receiver", 88, 20),
        ("quickFee", 108, 12),
        ("payoutTip", 120, 12),
        ("changeNoteHash", 132, 32),
    ),
    "0x0005": (
        ("linePart", 2, 2),
        ("batchNumber", 4, 8),
        ("withdrawalTag", 12, 32),
        ("marker", 44, 32),
        ("share", 76, 12),
        ("asset", 88, 8),
        ("receiver", 96, 20),
        ("quickFee", 116, 12),
        ("payoutTip", 128, 12),
        ("changeNoteHash", 140, 32),
    ),
    "0x0006": (("depositNumber", 2, 8), ("noteHash", 10, 32)),
    "0x0007": (("queue", 2, 2), ("requestNumber", 4, 8), ("marker", 12, 32)),
    "0x0008": (
        ("restartNumber", 2, 8),
        ("batchNumber", 10, 8),
        ("lineIndex", 18, 2),
        ("lineId", 20, 32),
    ),
}
ROW_LENGTHS = {
    "0x0001": 50,
    "0x0002": 98,
    "0x0003": 98,
    "0x0004": 164,
    "0x0005": 172,
    "0x0006": 42,
    "0x0007": 44,
    "0x0008": 52,
}
ROW_HEX = (
    "linePart", "sietchBlockHash", "marker", "noteHash0", "noteHash1",
    "lowerMarker", "higherMarker", "noteHash", "withdrawalTag", "receiver",
    "changeNoteHash", "lineId",
)
LINE_TYPES = ("0x0004", "0x0005")

HEADER = {
    "interfaceVersion": "0x0100",
    "generation": "32769",
    "restartNumber": "72623859790382856",
    "rootHeight": "1230066625199609624",
    "parentRootHash": hexed(32, 1),
    "firstSietchBlockNumber": "2387509390608836392",
    "lastSietchBlockNumber": "3544952156018063160",
}
LINE = {
    "withdrawalTag": hexed(32, 40),
    "marker": hexed(32, 80),
    "share": "25167811224831128909377067868",
    "asset": "4702394921427289928",
    "receiver": hexed(20, 120),
    "quickFee": "12000",
    "payoutTip": "3400",
    "changeNoteHash": hexed(32, 150),
}
# One row of each type, in the order of a block (ADR-113 point 7).
ROWS = (
    {
        "rowType": "0x0001",
        "sietchBlockNumber": "5859837686836516696",
        "sietchBlockHash": hexed(32, 2),
        "ethereumBlockNumber": "7017280452245743464",
    },
    {"rowType": "0x0006", "depositNumber": "16909060", "noteHash": hexed(32, 3)},
    {
        "rowType": "0x0007",
        "queue": "1",
        "requestNumber": "8174723217654970232",
        "marker": hexed(32, 4),
    },
    {
        "rowType": "0x0002",
        "marker": hexed(32, 5),
        "noteHash0": hexed(32, 6),
        "noteHash1": hexed(32, 7),
    },
    {
        "rowType": "0x0003",
        "lowerMarker": hexed(32, 8),
        "higherMarker": hexed(32, 200),
        "noteHash": hexed(32, 9),
    },
    {"rowType": "0x0004", "linePart": "0x0101", **LINE},
    {"rowType": "0x0005", "linePart": "0x0101", "batchNumber": "5", **LINE},
    {
        "rowType": "0x0008",
        "restartNumber": "9332165983064197000",
        "batchNumber": "10489608748473423768",
        "lineIndex": "258",
        "lineId": hexed(32, 10),
    },
)


def row(row_type: str, **changes) -> dict:
    (found,) = [r for r in ROWS if r["rowType"] == row_type]
    return {**found, **changes}


def posted(rows=ROWS, **changes) -> dict:
    return {**HEADER, "rows": copy.deepcopy(list(rows)), **changes}


def typed_field(name: str, value: str, width: int, hex_names: tuple) -> bytes:
    data = raw(value) if name in hex_names else number(value, width)
    assert len(data) == width, name
    return data


def typed_row(fields: dict) -> bytes:
    data = raw(fields["rowType"])
    for name, offset, width in ROW_LAYOUTS[fields["rowType"]]:
        assert len(data) == offset, name
        data += typed_field(name, fields[name], width, ROW_HEX)
    assert len(data) == ROW_LENGTHS[fields["rowType"]], fields["rowType"]
    return data


def typed_posted(fields: dict) -> bytes:
    data = raw("0x0701")
    for name, offset, width in HEADER_FIELDS:
        assert len(data) == offset, name
        data += typed_field(name, fields[name], width, HEADER_HEX)
    assert len(data) == NUMBER_OF_ROWS_AT
    data += number(len(fields["rows"]), 8)
    assert len(data) == HEADER_LENGTH
    return data + b"".join(typed_row(each) for each in fields["rows"])


def typed_order_hash(fields: dict) -> bytes:
    return (
        raw("0x0803") + raw(fields["parentBlockHash"])
        + raw(fields["transactionHash"])
    )


def typed_node_name(fields: dict) -> bytes:
    return raw("0x0806") + raw(fields["linkKey"])


# The label: how its bytes are typed, and how long they are.
TYPED = {
    "0x0701": (typed_posted, None),
    "0x0803": (typed_order_hash, 66),
    "0x0806": (typed_node_name, 2594),
}
ORDER_HASH = {"parentBlockHash": hexed(32, 11), "transactionHash": hexed(32, 12)}
NODE_NAME = {"linkKey": hexed(2592, 13)}


def longer(text: str) -> str:
    return text + "00"


def shorter(text: str) -> str:
    return text[:-2]


class Probe(unittest.TestCase):
    def one(self, label: str, fields: dict) -> dict:
        (case,) = work_out([make_case(label, fields)])
        return case

    def bytes_of(self, fields: dict) -> bytes:
        case = self.one("0x0701", fields)
        self.assertTrue("bytes" in case, case.get("refused"))
        return raw(case["bytes"])

    def assert_laid_out(self, case: dict):
        typed, length = TYPED[case["label"]]
        data = typed(case["input"])
        self.assertEqual(list(case), ["id", "label", "input", "bytes", "result"])
        self.assertTrue(raw(case["bytes"]) == data, f"bytes of {case['id']}")
        self.assertTrue(
            raw(case["result"]) == keccak256(data), f"hash of {case['id']}"
        )
        if length:
            self.assertEqual(len(raw(case["bytes"])), length)

    def assert_good(self, label: str, fields: dict):
        self.assert_laid_out(self.one(label, fields))

    def assert_refused(self, reason: str, label: str, fields: dict):
        case = self.one(label, fields)

        self.assertEqual(list(case), ["id", "label", "input", "refused"])
        self.assertEqual(case["refused"], reason)

    def assert_stops(self, label: str, fields, message: str = ""):
        code, stdout, stderr, written = run_cases([make_case(label, fields)])

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, "written")
        self.assertTrue(stderr.startswith("stopped: case probe: "), stderr)
        self.assertIn(message, stderr)


class TheCasesOfTheInputs(Probe):
    def cases(self, refused: bool) -> list[dict]:
        return [
            case
            for case in real_output()
            if case["label"] in TYPED and ("refused" in case) == refused
        ]

    def test_every_good_case_is_laid_out_as_typed_here(self):
        good = self.cases(refused=False)

        self.assertGreaterEqual(len(good), 10)
        for case in good:
            with self.subTest(case["id"]):
                self.assert_laid_out(case)

    def test_the_transactions_stand_in_another_order_under_each_parent(self):
        parents = {}
        for case in real_output():
            if case["id"].startswith("order-hash-parent-"):
                fields = case["input"]
                parents.setdefault(fields["parentBlockHash"], []).append(
                    (raw(case["result"]), fields["transactionHash"])
                )

        orders = [[tx for _, tx in sorted(found)] for found in parents.values()]

        self.assertEqual([len(order) for order in orders], [3, 3])
        first, second = orders
        self.assertEqual(sorted(first), sorted(second))
        self.assertTrue(first != second, "one order under both parents")
        for order in orders:
            self.assertTrue(order != sorted(order), "the order of the hashes")


class Layout(Probe):
    def test_a_header_without_rows_has_78_bytes(self):
        fields = posted(rows=())

        self.assert_good("0x0701", fields)
        self.assertEqual(len(self.bytes_of(fields)), HEADER_LENGTH)

    def test_each_row_has_its_length_and_layout(self):
        for fields in ROWS:
            row_type = fields["rowType"]
            with self.subTest(row_type):
                stream = posted(rows=[fields])
                self.assert_good("0x0701", stream)
                length = HEADER_LENGTH + ROW_LENGTHS[row_type]
                self.assertEqual(len(self.bytes_of(stream)), length)

    def test_each_header_field_stands_at_its_offset(self):
        data = self.bytes_of(posted())

        self.assertTrue(data[:2] == raw("0x0701"), "label")
        for name, offset, width in HEADER_FIELDS:
            with self.subTest(name):
                expected = typed_field(name, HEADER[name], width, HEADER_HEX)
                self.assertTrue(data[offset:offset + width] == expected, name)
        self.assertTrue(data[70:78] == number(8, 8), "number of rows")

    def test_the_rows_are_counted(self):
        for count in (1, 2, 300):
            with self.subTest(count):
                data = self.bytes_of(posted(rows=[row("0x0001")] * count))

                self.assertTrue(data[70:78] == number(count, 8), "count")

    def test_a_line_of_each_part(self):
        for row_type in LINE_TYPES:
            # One line of a one-note withdrawal, or the two of a two-note one.
            for parts in (("0x0101",), ("0x0102", "0x0202")):
                with self.subTest(f"{row_type} {parts}"):
                    rows = [row(row_type, linePart=part) for part in parts]
                    self.assert_good("0x0701", posted(rows=rows))

    def test_a_request_of_each_queue(self):
        for queue in ("1", "2"):
            with self.subTest(queue):
                fields = posted(rows=[row("0x0007", queue=queue)])
                self.assert_good("0x0701", fields)

    def test_both_ends_of_each_range_of_deposit_numbers(self):
        # ADR-113 point 6. The range that is kept free for pay is left out.
        for name, deposit in (
            ("first deposit", 1),
            ("last deposit", 2**32 - 1),
            ("first release", 2**32 + 1),
            ("last release", 2**33 - 1),
            ("first payment", 2**48 + 1),
            ("last of reserve 0", 2**48 + 2**32 - 1),
            ("first of reserve 1", 2**48 + 2**32 + 1),
            ("last payment", 2**48 + 2**47 - 1),
        ):
            with self.subTest(name):
                fields = row("0x0006", depositNumber=str(deposit))
                self.assert_good("0x0701", posted(rows=[fields]))

    def test_an_order_hash_and_a_node_name(self):
        for label, fields in (("0x0803", ORDER_HASH), ("0x0806", NODE_NAME)):
            with self.subTest(label):
                self.assert_good(label, fields)


class OneByteChanged(Probe):
    def assert_changes_only(self, before: dict, after: dict, at: range):
        old, new = self.bytes_of(before), self.bytes_of(after)
        self.assertEqual(len(old), len(new))
        changed = [i for i, (a, b) in enumerate(zip(old, new)) if a != b]
        self.assertTrue(changed, "nothing changed")
        self.assertTrue(set(changed) <= set(at), f"{changed} outside {at}")

    def other(self, name: str, value: str, hex_names: tuple) -> str:
        # Values that stay within the rules: another code, and fees that still
        # have two significant digits.
        chosen = {
            "linePart": "0x0102",
            "queue": "2",
            "quickFee": "13000",
            "payoutTip": "3500",
        }
        if name in chosen:
            return chosen[name]
        return flip(value) if name in hex_names else str(int(value) + 1)

    def test_in_each_field_of_the_header(self):
        for name, offset, width in HEADER_FIELDS:
            # Any other interface version is refused.
            if name == "interfaceVersion":
                continue
            with self.subTest(name):
                changed = self.other(name, HEADER[name], HEADER_HEX)
                at = range(offset, offset + width)
                self.assert_changes_only(
                    posted(), posted(**{name: changed}), at
                )

    def test_in_each_field_of_each_row_type(self):
        start = HEADER_LENGTH
        for index, fields in enumerate(ROWS):
            row_type = fields["rowType"]
            for name, offset, width in ROW_LAYOUTS[row_type]:
                with self.subTest(f"{row_type} {name}"):
                    after = posted()
                    after["rows"][index][name] = self.other(
                        name, fields[name], ROW_HEX
                    )
                    at = range(start + offset, start + offset + width)
                    self.assert_changes_only(posted(), after, at)
            start += ROW_LENGTHS[row_type]

    def test_in_each_field_of_the_order_hash_and_the_node_name(self):
        for label, fields in (("0x0803", ORDER_HASH), ("0x0806", NODE_NAME)):
            for name, value in fields.items():
                with self.subTest(f"{label} {name}"):
                    before = self.one(label, fields)
                    after = self.one(label, {**fields, name: flip(value)})
                    for key in ("bytes", "result"):
                        self.assertTrue(before[key] != after[key], key)


class Refusals(Probe):
    def assert_row_refused(self, reason: str, fields: dict):
        self.assert_refused(reason, "0x0701", posted(rows=[fields]))

    def test_each_refused_case_of_the_inputs_gives_its_reason(self):
        given = {
            case["id"]: case["refused"]
            for case in real_cases()
            if case["label"] in TYPED and "refused" in case
        }
        found = {
            case["id"]: case.get("refused")
            for case in real_output()
            if case["id"] in given
        }

        self.assertGreaterEqual(len(given), 21)
        self.assertEqual(found, given)

    def test_another_interface_version(self):
        for version in ("0x0000", "0x0101", "0x0001"):
            with self.subTest(version):
                fields = posted(interfaceVersion=version)
                self.assert_refused("version", "0x0701", fields)

    def test_a_header_value_of_another_length(self):
        for name in HEADER_HEX:
            for change in (shorter, longer):
                with self.subTest(f"{name} {change.__name__}"):
                    fields = posted(**{name: change(HEADER[name])})
                    self.assert_refused("length", "0x0701", fields)

    def test_a_row_value_of_another_length(self):
        for fields in ROWS:
            for name in fields:
                if name not in (*ROW_HEX, "rowType"):
                    continue
                for change in (shorter, longer):
                    what = f"{fields['rowType']} {name} {change.__name__}"
                    with self.subTest(what):
                        changed = {**fields, name: change(fields[name])}
                        self.assert_row_refused("length", changed)

    def test_an_unknown_row_type(self):
        for row_type in ("0x0000", "0x0009", "0x0100", "0xffff"):
            for fields in ROWS:
                with self.subTest(f"{row_type} of {fields['rowType']}"):
                    changed = {**fields, "rowType": row_type}
                    self.assert_row_refused("unknown-code", changed)

    def test_an_unknown_line_part(self):
        for row_type in LINE_TYPES:
            for part in ("0x0000", "0x0100", "0x0103", "0x0201", "0x0203"):
                with self.subTest(f"{row_type} {part}"):
                    fields = row(row_type, linePart=part)
                    self.assert_row_refused("unknown-code", fields)

    def test_an_unknown_queue(self):
        for queue in ("0", "3", "65535", "65536"):
            with self.subTest(queue):
                fields = row("0x0007", queue=queue)
                self.assert_row_refused("unknown-code", fields)

    def test_a_deposit_number_in_no_range(self):
        for name, deposit in (
            ("zero", 0),
            ("after the deposits", 2**32),
            ("after the releases", 2**33),
            ("before the payments", 2**48),
            ("sequence 0 of reserve 1", 2**48 + 2**32),
            ("after the payments", 2**48 + 2**47),
            ("more than 8 bytes", 2**64),
        ):
            with self.subTest(name):
                fields = row("0x0006", depositNumber=str(deposit))
                self.assert_row_refused("deposit-number", fields)

    def test_an_amount_that_does_not_fit_12_bytes(self):
        # As in a line 0x0302.
        for row_type in LINE_TYPES:
            for name in ("share", "quickFee", "payoutTip"):
                with self.subTest(f"{row_type} {name}"):
                    fields = row(row_type, **{name: str(2**96)})
                    self.assert_row_refused("amount", fields)

    def test_a_named_number_of_rows_above_the_real_one(self):
        for rows, named in (((), 1), (ROWS, 9), (ROWS, 2**64 - 1)):
            with self.subTest(named):
                fields = posted(rows=rows, numberOfRows=str(named))
                self.assert_refused("length", "0x0701", fields)

    def test_a_named_number_of_rows_below_the_real_one(self):
        for named in (0, 7):
            with self.subTest(named):
                fields = posted(numberOfRows=str(named))
                self.assert_refused("leftover", "0x0701", fields)

    def test_bytes_behind_the_last_row(self):
        for rows in ((), ROWS):
            for extra in ("0x00", "0x0001"):
                with self.subTest(f"{len(rows)} rows, {extra}"):
                    fields = posted(rows=rows, extraBytes=extra)
                    self.assert_refused("leftover", "0x0701", fields)

    def test_an_order_hash_or_node_name_value_of_another_length(self):
        for label, fields in (("0x0803", ORDER_HASH), ("0x0806", NODE_NAME)):
            for name, value in fields.items():
                for change in (shorter, longer):
                    with self.subTest(f"{label} {name} {change.__name__}"):
                        changed = {**fields, name: change(value)}
                        self.assert_refused("length", label, changed)


def without(fields: dict, name: str) -> dict:
    return {key: value for key, value in fields.items() if key != name}


class Stops(Probe):
    def test_at_an_unknown_name_in_the_header(self):
        # "marker" and "rowType" are names of a row, "numberOfKeys" is one of
        # another label.
        for name in ("surprise", "marker", "rowType", "numberOfKeys"):
            with self.subTest(name):
                fields = posted(**{name: "1"})
                message = f"unknown field in input: {name}"
                self.assert_stops("0x0701", fields, message)

    def test_at_a_missing_name_in_the_header(self):
        for name in (*HEADER, "rows"):
            with self.subTest(name):
                self.assert_stops(
                    "0x0701",
                    without(posted(), name),
                    f"missing field in input: {name}",
                )

    def test_at_an_unknown_name_in_a_row(self):
        for fields in ROWS:
            # "generation" is a name of the header.
            for name in ("surprise", "generation"):
                with self.subTest(f"{fields['rowType']} {name}"):
                    self.assert_stops(
                        "0x0701",
                        posted(rows=[{**fields, name: "1"}]),
                        f"unknown field in a row: {name}",
                    )

    def test_at_a_name_of_another_row_type(self):
        for fields, name in (
            (row("0x0004"), "batchNumber"),
            (row("0x0002"), "noteHash"),
            (row("0x0006"), "queue"),
        ):
            with self.subTest(f"{fields['rowType']} {name}"):
                self.assert_stops(
                    "0x0701",
                    posted(rows=[{**fields, name: "1"}]),
                    f"unknown field in a row: {name}",
                )

    def test_at_a_missing_name_in_a_row(self):
        for fields in ROWS:
            for name in fields:
                with self.subTest(f"{fields['rowType']} without {name}"):
                    rows = [without(fields, name)]
                    self.assert_stops("0x0701", posted(rows=rows), "a row")

    def test_at_a_row_of_an_unknown_type_with_the_fields_of_no_row(self):
        unknown = row("0x0006", rowType="0x0009")
        self.assert_refused("unknown-code", "0x0701", posted(rows=[unknown]))
        for what, fields in (
            ("unknown", {**unknown, "surprise": "1"}),
            ("missing", without(unknown, "noteHash")),
        ):
            with self.subTest(what):
                self.assert_stops("0x0701", posted(rows=[fields]), "a row")

    def test_at_a_name_before_any_value_refuses_the_case(self):
        bad_row = row("0x0006", depositNumber="0")
        late = {**row("0x0002"), "surprise": "1"}
        for what, fields in (
            ("header value, then row name",
             posted(rows=[late], interfaceVersion="0x0101")),
            ("row value, then row name", posted(rows=[bad_row, late])),
            ("row value, then header name",
             posted(rows=[bad_row], surprise="1")),
        ):
            with self.subTest(what):
                self.assert_stops("0x0701", fields, "unknown field")

    def test_at_rows_that_are_no_list_of_objects(self):
        for what, rows in (("no list", {}), ("no object", [[]])):
            with self.subTest(what):
                self.assert_stops("0x0701", {**posted(), "rows": rows})

    def test_at_a_row_type_that_is_not_hex(self):
        for row_type in ("6", 6, None, ["0x0006"]):
            with self.subTest(repr(row_type)):
                rows = [row("0x0006", rowType=row_type)]
                self.assert_stops("0x0701", posted(rows=rows), "rowType")

    def test_at_a_named_number_of_rows_that_is_the_real_one(self):
        for rows in ((), ROWS):
            with self.subTest(len(rows)):
                fields = posted(rows=rows, numberOfRows=str(len(rows)))
                self.assert_stops(
                    "0x0701", fields, "numberOfRows is the number of the rows"
                )

    def test_at_empty_extra_bytes(self):
        fields = posted(extraBytes="0x")

        self.assert_stops("0x0701", fields, "extraBytes is empty")

    def test_at_a_named_number_of_rows_beside_extra_bytes(self):
        fields = posted(numberOfRows="9", extraBytes="0x00")

        self.assert_stops(
            "0x0701", fields, "more than one of extraBytes, numberOfRows"
        )

    def test_at_a_name_of_the_order_hash_or_the_node_name(self):
        for label, fields in (("0x0803", ORDER_HASH), ("0x0806", NODE_NAME)):
            with self.subTest(f"{label} unknown"):
                self.assert_stops(label, {**fields, "surprise": "1"}, "unknown")
            for name in fields:
                with self.subTest(f"{label} without {name}"):
                    self.assert_stops(label, without(fields, name), "missing")


if __name__ == "__main__":
    unittest.main()
