"""Tests of the transaction 0x0801, the proof part 0x0802 and the numbers of 0x0108.

The layouts here are typed from the tables of ADR-101 sections 5 and 11 and of
ADR-113 points 1 and 6, a second time and on their own. A failure names the case
and prints no worked-out bytes: CI logs are public.
"""

import copy
import unittest

from keccak import keccak256
from test_cases import (
    b,
    flip,
    h,
    make_case,
    number,
    raw,
    read,
    real_output,
    run_cases,
    work_out,
)


# Section 11, "Type codes": the bytes of the body, of what is hashed with its
# label, and of the statement (with ADR-113 point 1).
SIZES = {
    "0x0001": (390, 392, 178),
    "0x0002": (262, 264, 178),
    "0x0003": (326, 328, 230),
    "0x0004": (486, 488, 390),
}
# ADR-113 point 1: how often the fee of the statement takes the rate.
FEE_TIMES = {"0x0001": 8, "0x0002": 1}
HIGHEST_RATE = 10**22


def message(first: int) -> str:
    """128 bytes that all differ."""
    return "0x" + bytes(range(first, first + 128)).hex()


def line(start: int) -> dict:
    return {
        "withdrawalTag": h(start),
        "marker": h(start + 1),
        "share": "5000000",
        "asset": "72623859790382856",
        "receiver": b(start + 2, 20),
        "quickFee": "12000",
        "payoutTip": "3400",
        "changeNoteHash": h(0x44),
    }


def head(type_code: str) -> dict:
    return {
        "interfaceVersion": "0x0100",
        "typeCode": type_code,
        "generation": "32769",
        "noteTreeRoot": h(0xA0),
    }


SAMPLES = {
    "0x0001": {
        **head("0x0001"),
        "marker": h(0x21),
        "noteHash0": h(0x22),
        "noteHash1": h(0x23),
        "message0": message(0),
        "message1": message(128),
        "unitsPerCredit": "1234567890123456789",
    },
    "0x0002": {
        **head("0x0002"),
        "lowerMarker": h(0x31),
        "higherMarker": h(0x32),
        "noteHash": h(0x33),
        "message": message(64),
        "unitsPerCredit": "1234567890123456789",
    },
    "0x0003": {**head("0x0003"), "lines": [line(0x41)], "message": message(1)},
    "0x0004": {
        **head("0x0004"),
        "lines": [line(0x41), line(0x51)],
        "message": message(2),
    },
}
WITHDRAWALS = ("0x0003", "0x0004")


def without_change(type_code: str) -> dict:
    """A withdrawal without a change note, and so with a message of zeros."""
    fields = copy.deepcopy(SAMPLES[type_code])
    for entry in fields["lines"]:
        entry["changeNoteHash"] = h(0)
    fields["message"] = b(0, 128)
    return fields


def line_without_label(entry: dict) -> bytes:
    """Section 5, bytes 2 to 161."""
    return (
        raw(entry["withdrawalTag"]) + raw(entry["marker"])
        + number(entry["share"], 12) + number(entry["asset"], 8)
        + raw(entry["receiver"]) + number(entry["quickFee"], 12)
        + number(entry["payoutTip"], 12) + raw(entry["changeNoteHash"])
    )


def start_of_body(fields: dict) -> bytes:
    return (
        raw(fields["interfaceVersion"]) + raw(fields["typeCode"])
        + number(fields["generation"], 2) + raw(fields["noteTreeRoot"])
    )


def public_values(fields: dict) -> bytes:
    """The type's own public values, in body order."""
    if fields["typeCode"] == "0x0001":
        names = ("marker", "noteHash0", "noteHash1")
    elif fields["typeCode"] == "0x0002":
        names = ("lowerMarker", "higherMarker", "noteHash")
    else:
        return b"".join(line_without_label(entry) for entry in fields["lines"])
    return b"".join(raw(fields[name]) for name in names)


def hashed(fields: dict) -> bytes:
    """The label and the body."""
    names = ["message"]
    if fields["typeCode"] == "0x0001":
        names = ["message0", "message1"]
    messages = b"".join(raw(fields[name]) for name in names)
    return raw("0x0801") + start_of_body(fields) + public_values(fields) + messages


def statement(fields: dict) -> bytes:
    found = (
        start_of_body(fields) + keccak256(hashed(fields))
        + public_values(fields)
    )
    times = FEE_TIMES.get(fields["typeCode"])
    if times:
        found += number(times * int(fields["unitsPerCredit"]), 12)
    return found


def proof_part(fields: dict) -> bytes:
    """Section 11, "Proof part", after the label 0x0802."""
    found = raw("0x0802")
    for name in ("plonky3Proof", "longfellowProof"):
        found += number(len(raw(fields[name])), 4) + raw(fields[name])
    return found


def note_number(fields: dict) -> bytes:
    return (
        raw("0x0108") + number(fields["generation"], 2)
        + number(fields["asset"], 8) + number(fields["depositNumber"], 8)
    )


def note_fields(value: int, asset: str) -> dict:
    return {"generation": "32769", "asset": asset, "depositNumber": str(value)}


PROOFS = {"plonky3Proof": "0x0001020304", "longfellowProof": "0x101112"}


def given_cases() -> list[dict]:
    published_before = ("number-deposit-0001", "number-deposit-last")
    return [
        case for case in read("inputs.json")["cases"]
        if case["label"] in ("0x0801", "0x0802")
        or (case["label"] == "0x0108" and case["id"] not in published_before)
    ]


def worked_out(fields: dict, label: str = "0x0801") -> dict:
    (case,) = work_out([make_case(label, fields)])
    return case


class Probes(unittest.TestCase):
    def assert_transaction(self, fields: dict, case: dict, name: str):
        self.assertEqual(
            list(case),
            ["id", "label", "input", "bytes", "result", "statement"],
        )
        self.assertTrue(raw(case["bytes"]) == hashed(fields), f"bytes: {name}")
        self.assertTrue(
            raw(case["result"]) == keccak256(hashed(fields)), f"hash: {name}"
        )
        self.assertTrue(
            raw(case["statement"]) == statement(fields), f"statement: {name}"
        )

    def assert_hashed(self, data: bytes, case: dict, name: str):
        self.assertEqual(list(case), ["id", "label", "input", "bytes", "result"])
        self.assertTrue(raw(case["bytes"]) == data, f"bytes: {name}")
        self.assertTrue(raw(case["result"]) == keccak256(data), f"hash: {name}")

    def assert_refused(self, reason: str, fields: dict, label: str = "0x0801"):
        case = worked_out(fields, label)

        self.assertEqual(list(case), ["id", "label", "input", "refused"])
        self.assertEqual(case["refused"], reason)

    def assert_stops(self, why: str, fields, label: str = "0x0801"):
        code, stdout, stderr, written = run_cases([make_case(label, fields)])

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, why)
        self.assertEqual(stderr, f"stopped: case probe: {why}\n")


class CasesOfTheFile(Probes):
    def test_there_are_46_cases(self):
        self.assertEqual(len(given_cases()), 46)

    def test_every_good_case_is_laid_out_as_the_adr_says(self):
        found = {case["id"]: case for case in real_output()}
        good = [case for case in given_cases() if "refused" not in case]
        self.assertEqual(len(good), 15)

        for given in good:
            name, fields = given["id"], given["input"]
            with self.subTest(name):
                case = found[name]
                if given["label"] == "0x0801":
                    self.assert_transaction(fields, case, name)
                elif given["label"] == "0x0802":
                    self.assert_hashed(proof_part(fields), case, name)
                else:
                    self.assertEqual(given["label"], "0x0108")
                    self.assert_hashed(note_number(fields), case, name)

    def test_every_refused_case_has_the_reason_that_the_file_names(self):
        found = {case["id"]: case for case in real_output()}
        refused = [case for case in given_cases() if "refused" in case]
        self.assertEqual(len(refused), 31)

        for given in refused:
            with self.subTest(given["id"]):
                case = found[given["id"]]
                self.assertEqual(
                    list(case), ["id", "label", "input", "refused"]
                )
                self.assertEqual(case["refused"], given["refused"])

    def test_the_keys_that_the_program_may_not_read(self):
        cases = given_cases()
        expected = work_out(cases)
        for case in expected:
            case.pop("id")

        removed, changed = copy.deepcopy(cases), copy.deepcopy(cases)
        for index, case in enumerate(removed):
            case.pop("refused", None)
            case.pop("madeFrom", None)
            case["id"] = f"case-{index}"
        for index, case in enumerate(changed):
            case.update(refused="asset", madeFrom="x", id=f"other-{index}")

        for name, given in (("removed", removed), ("changed", changed)):
            with self.subTest(name):
                found = work_out(given)
                for case in found:
                    case.pop("id")
                self.assertTrue(found == expected, "output differs")

    def test_the_published_cases_come_out_as_before(self):
        published = read("sietch-vectors.json")["cases"]

        found = work_out(read("inputs.json")["cases"])

        self.assertTrue(found == published, "output differs")


class Transactions(Probes):
    def test_each_type_has_the_sizes_of_the_adr(self):
        for type_code, (body, with_label, checked) in SIZES.items():
            with self.subTest(type_code):
                case = worked_out(SAMPLES[type_code])

                self.assertEqual(len(raw(case["bytes"])), body + 2)
                self.assertEqual(len(raw(case["bytes"])), with_label)
                self.assertEqual(len(raw(case["statement"])), checked)

    def test_each_type_is_laid_out_as_the_adr_says(self):
        samples = dict(SAMPLES)
        for type_code in WITHDRAWALS:
            samples[f"{type_code} without change"] = without_change(type_code)
        for name, fields in samples.items():
            with self.subTest(name):
                self.assert_transaction(fields, worked_out(fields), name)

    def test_the_rate_is_in_the_statement_alone(self):
        for type_code in FEE_TIMES:
            with self.subTest(type_code):
                fields = SAMPLES[type_code]
                one = worked_out(fields)
                two = worked_out({**fields, "unitsPerCredit": "5"})

                self.assertTrue(one["bytes"] == two["bytes"], "bytes")
                self.assertTrue(one["result"] == two["result"], "hash")
                self.assertTrue(one["statement"] != two["statement"], "fee")
                self.assertTrue(
                    raw(one["statement"])[:-12] == raw(two["statement"])[:-12],
                    "before the fee",
                )

    def test_a_merge_takes_the_rate_once_and_a_transfer_eight_times(self):
        for type_code, times in FEE_TIMES.items():
            for rate in (0, 1, HIGHEST_RATE):
                with self.subTest(f"{type_code} at {rate}"):
                    fields = {**SAMPLES[type_code], "unitsPerCredit": str(rate)}

                    checked = raw(worked_out(fields)["statement"])

                    self.assertTrue(
                        checked[-12:] == number(times * rate, 12), "fee"
                    )
        # So a fee of 8 bytes is not enough.
        self.assertGreater(8 * HIGHEST_RATE, 2**64 - 1)

    def assert_changes(self, fields: dict, changed: dict, public: bool):
        before, after = worked_out(fields), worked_out(changed)
        self.assertTrue("refused" not in after, "refused")
        self.assertTrue(before["bytes"] != after["bytes"], "bytes")
        self.assertTrue(before["result"] != after["result"], "hash")
        self.assertTrue(before["statement"] != after["statement"], "statement")

        def without_hash(case: dict) -> bytes:
            checked = raw(case["statement"])
            return checked[:38] + checked[70:]

        self.assertEqual(without_hash(before) != without_hash(after), public)

    def test_every_field_changes_the_bytes_and_the_result(self):
        # The interface version and the type code have no second value that
        # keeps the other fields: the refusals and the layouts hold them.
        skipped = ("interfaceVersion", "typeCode", "unitsPerCredit", "lines")
        for type_code, fields in SAMPLES.items():
            for name in fields:
                if name in skipped:
                    continue
                with self.subTest(f"{type_code} {name}"):
                    changed = copy.deepcopy(fields)
                    if name == "generation":
                        changed[name] = "32770"
                    else:
                        changed[name] = flip(changed[name])
                    public = not name.startswith("message")
                    self.assert_changes(fields, changed, public)

    def test_every_field_of_a_line_changes_the_bytes_and_the_result(self):
        other = {
            "share": "5000001",
            "asset": "72623859790382857",
            "quickFee": "13000",
            "payoutTip": "3500",
        }
        for type_code in WITHDRAWALS:
            fields = SAMPLES[type_code]
            places = range(len(fields["lines"]))
            for name, value in fields["lines"][0].items():
                # The lines share these two, so both are changed.
                shared = name in ("asset", "changeNoteHash")
                for place in (None,) if shared else places:
                    with self.subTest(f"{type_code} {name} {place}"):
                        changed = copy.deepcopy(fields)
                        for at in places if shared else (place,):
                            entry = changed["lines"][at]
                            entry[name] = (
                                other[name] if name in other
                                else flip(entry[name])
                            )
                        self.assert_changes(fields, changed, True)


class Refusals(Probes):
    def test_a_field_one_byte_short_or_long(self):
        for type_code, fields in SAMPLES.items():
            hexes = [
                name for name, value in fields.items()
                if name != "lines" and value.startswith("0x")
            ]
            for name in hexes:
                for value in (fields[name][:-2], fields[name] + "00"):
                    with self.subTest(f"{type_code} {name} {len(value)}"):
                        self.assert_refused(
                            "length", {**fields, name: value}
                        )

    def test_a_field_of_a_line_one_byte_short_or_long(self):
        for type_code in WITHDRAWALS:
            for place, entry in enumerate(SAMPLES[type_code]["lines"]):
                hexes = [n for n, v in entry.items() if v.startswith("0x")]
                for name in hexes:
                    for value in (entry[name][:-2], entry[name] + "00"):
                        with self.subTest(f"{type_code} {place} {name}"):
                            fields = copy.deepcopy(SAMPLES[type_code])
                            fields["lines"][place][name] = value
                            self.assert_refused("length", fields)

    def test_a_type_code_that_is_none_of_the_four(self):
        for code in ("0x0000", "0x0005", "0x0100", "0x0101", "0xffff"):
            for type_code, fields in SAMPLES.items():
                with self.subTest(f"{code} with the fields of {type_code}"):
                    self.assert_refused(
                        "unknown-code", {**fields, "typeCode": code}
                    )

    def test_another_interface_version(self):
        for type_code, fields in SAMPLES.items():
            for version in ("0x0000", "0x0101", "0x0200"):
                with self.subTest(f"{type_code} {version}"):
                    self.assert_refused(
                        "version", {**fields, "interfaceVersion": version}
                    )

    def test_the_markers_of_a_merge_are_compared_as_whole_values(self):
        lower = "0x" + "77" * 31 + "01"
        higher = "0x" + "77" * 31 + "02"
        fields = {
            **SAMPLES["0x0002"],
            "lowerMarker": lower,
            "higherMarker": higher,
        }
        self.assert_transaction(fields, worked_out(fields), "last byte")

        for name, first, second in (
            ("last byte lower", higher, lower),
            ("equal", lower, lower),
            ("first byte lower", "0x02" + "00" * 31, "0x01" + "ff" * 31),
        ):
            with self.subTest(name):
                changed = {
                    **fields, "lowerMarker": first, "higherMarker": second,
                }
                self.assert_refused("order", changed)

    def test_the_markers_of_two_lines_are_compared_as_whole_values(self):
        lower = "0x" + "77" * 31 + "01"
        higher = "0x" + "77" * 31 + "02"
        fields = copy.deepcopy(SAMPLES["0x0004"])
        fields["lines"][0]["marker"] = lower
        fields["lines"][1]["marker"] = higher
        self.assert_transaction(fields, worked_out(fields), "last byte")

        for name, place, value in (
            ("first line above", 0, "0x" + "77" * 31 + "03"),
            ("first line equal", 0, higher),
            ("second line below", 1, "0x" + "77" * 31 + "00"),
            ("second line equal", 1, lower),
        ):
            with self.subTest(name):
                changed = copy.deepcopy(fields)
                changed["lines"][place]["marker"] = value
                self.assert_refused("order", changed)

    def test_lines_with_another_asset_or_change_note(self):
        for name, value in (("asset", "1"), ("changeNoteHash", h(0x45))):
            for place in (0, 1):
                with self.subTest(f"{name} in line {place}"):
                    fields = copy.deepcopy(SAMPLES["0x0004"])
                    fields["lines"][place][name] = value
                    self.assert_refused("lines-differ", fields)

    def test_a_message_without_a_change_note_that_is_not_zero(self):
        for type_code in WITHDRAWALS:
            for name, value in (
                ("first byte", "0x01" + "00" * 127),
                ("middle byte", "0x" + "00" * 64 + "80" + "00" * 63),
                ("last byte", "0x" + "00" * 127 + "01"),
            ):
                with self.subTest(f"{type_code} {name}"):
                    fields = {**without_change(type_code), "message": value}
                    self.assert_refused("message-not-zero", fields)

    def test_the_rules_of_a_line_in_every_line(self):
        rules = (
            ("share-zero", {"share": "0", "quickFee": "0", "payoutTip": "0"}),
            ("digits", {"quickFee": "12100"}),
            ("digits", {"payoutTip": "3410"}),
            ("fee-above-share", {"share": "15399"}),
            ("amount", {"share": str(2**96)}),
        )
        for type_code in WITHDRAWALS:
            for place in range(len(SAMPLES[type_code]["lines"])):
                for reason, changes in rules:
                    with self.subTest(f"{type_code} {place} {reason}"):
                        fields = copy.deepcopy(SAMPLES[type_code])
                        fields["lines"][place].update(changes)
                        self.assert_refused(reason, fields)

    def test_fees_that_take_the_whole_share_are_not_refused(self):
        fields = copy.deepcopy(SAMPLES["0x0003"])
        fields["lines"][0]["share"] = "15400"

        self.assert_transaction(fields, worked_out(fields), "whole share")


class ProofParts(Probes):
    def test_the_lengths_are_worked_out_from_the_proofs(self):
        for name, fields in (
            ("two proofs", PROOFS),
            ("long", {**PROOFS, "plonky3Proof": b(0x5A, 70_000)}),
        ):
            with self.subTest(name):
                case = worked_out(fields, "0x0802")

                self.assert_hashed(proof_part(fields), case, name)

    def test_a_stated_length_that_is_not_the_real_one(self):
        for name, real in (("plonky3Length", 5), ("longfellowLength", 3)):
            for value in (0, real - 1, real + 1, 2**32 - 1):
                with self.subTest(f"{name} {value}"):
                    fields = {**PROOFS, name: str(value)}
                    self.assert_refused("length", fields, "0x0802")

    def test_bytes_that_are_left_over(self):
        for extra in ("0x00", "0xff", "0x0102030405"):
            with self.subTest(extra):
                fields = {**PROOFS, "extraBytes": extra}
                self.assert_refused("leftover", fields, "0x0802")

    def test_stops_at_a_stated_length_that_is_the_real_one(self):
        for name, real in (("plonky3Length", "5"), ("longfellowLength", "3")):
            with self.subTest(name):
                self.assert_stops(
                    f"{name} is the length of its proof",
                    {**PROOFS, name: real},
                    "0x0802",
                )

    def test_stops_at_a_stated_length_of_more_than_4_bytes(self):
        for name in ("plonky3Length", "longfellowLength"):
            with self.subTest(name):
                self.assert_stops(
                    f"{name} has a value that does not exist",
                    {**PROOFS, name: str(2**32)},
                    "0x0802",
                )

    def test_stops_at_empty_extra_bytes(self):
        self.assert_stops(
            "extraBytes is empty", {**PROOFS, "extraBytes": "0x"}, "0x0802"
        )

    def test_stops_at_two_fault_fields(self):
        faults = {
            "extraBytes": "0xff",
            "longfellowLength": "4",
            "plonky3Length": "4",
        }
        for left_out in faults:
            two = {k: v for k, v in faults.items() if k != left_out}
            with self.subTest(f"without {left_out}"):
                self.assert_stops(
                    f"more than one of {', '.join(two)}",
                    {**PROOFS, **two},
                    "0x0802",
                )

    def test_stops_at_a_missing_or_unknown_field(self):
        for name in PROOFS:
            with self.subTest(name):
                fields = {k: v for k, v in PROOFS.items() if k != name}
                self.assert_stops(
                    f"missing field in input: {name}", fields, "0x0802"
                )
        self.assert_stops(
            "unknown field in input: surprise",
            {**PROOFS, "surprise": "1"},
            "0x0802",
        )


class Stops(Probes):
    def test_at_a_rate_above_the_limit(self):
        for type_code in FEE_TIMES:
            with self.subTest(type_code):
                rate = str(HIGHEST_RATE + 1)
                self.assert_stops(
                    "unitsPerCredit has a value that does not exist",
                    {**SAMPLES[type_code], "unitsPerCredit": rate},
                )

    def test_at_a_missing_field_of_each_type(self):
        for type_code, fields in SAMPLES.items():
            for name in fields:
                with self.subTest(f"{type_code} {name}"):
                    rest = {k: v for k, v in fields.items() if k != name}
                    self.assert_stops(f"missing field in input: {name}", rest)

    def test_at_an_unknown_field_of_each_type(self):
        for type_code, fields in SAMPLES.items():
            with self.subTest(type_code):
                self.assert_stops(
                    "unknown field in input: surprise",
                    {**fields, "surprise": "1"},
                )

    def test_at_a_rate_of_a_withdrawal(self):
        for type_code in WITHDRAWALS:
            with self.subTest(type_code):
                self.assert_stops(
                    "unknown field in input: unitsPerCredit",
                    {**SAMPLES[type_code], "unitsPerCredit": "1"},
                )

    def test_at_a_missing_or_unknown_field_of_a_line(self):
        for type_code in WITHDRAWALS:
            for place, entry in enumerate(SAMPLES[type_code]["lines"]):
                for name in (*entry, "surprise"):
                    with self.subTest(f"{type_code} {place} {name}"):
                        fields = copy.deepcopy(SAMPLES[type_code])
                        changed = fields["lines"][place]
                        if changed.pop(name, None) is None:
                            changed[name] = "1"
                            why = "unknown"
                        else:
                            why = "missing"
                        self.assert_stops(
                            f"{why} field in an entry of lines: {name}", fields
                        )

    def test_at_a_wrong_number_of_lines(self):
        for type_code, count in (
            ("0x0003", 0), ("0x0003", 2), ("0x0004", 1), ("0x0004", 3),
        ):
            with self.subTest(f"{type_code} with {count}"):
                entries = [line(0x41), line(0x51), line(0x61)][:count]
                self.assert_stops(
                    f"lines has {count} entries",
                    {**SAMPLES[type_code], "lines": entries},
                )


class NumbersOfNotes(Probes):
    DEPOSITS = (1, 2**32 - 1)
    # A released SIETCH entry, then a payment from a reserve.
    WITH_ASSET_0 = (
        2**32 + 1,
        2**33 - 1,
        2**48 + 1,
        2**48 + 2**32 - 1,
        2**48 + 2**32 + 1,
        2**48 + 2**32 * 32767 + 1,
        2**48 + 2**47 - 1,
    )
    # In no built range. 2^40 to 2^40 + 2^39 - 1 is reserved and not built,
    # and 2^48 + 2^32 r would be sequence number 0 of reserve r.
    IN_NO_RANGE = (
        0,
        2**32,
        2**33,
        2**40,
        2**40 + 2**39 - 1,
        2**48,
        2**48 + 2**32,
        2**48 + 2**32 * 32767,
        2**48 + 2**47,
        2**64 - 1,
        2**64,
    )

    def assert_number(self, value: int, asset: str):
        fields = note_fields(value, asset)
        case = worked_out(fields, "0x0108")

        self.assert_hashed(note_number(fields), case, str(value))

    def test_a_deposit_has_an_asset_and_not_0(self):
        for value in self.DEPOSITS:
            with self.subTest(value):
                self.assert_number(value, "1")
                self.assert_refused("asset", note_fields(value, "0"), "0x0108")

    def test_an_entry_and_a_payment_from_a_reserve_have_asset_0(self):
        for value in self.WITH_ASSET_0:
            with self.subTest(value):
                self.assert_number(value, "0")
                self.assert_refused("asset", note_fields(value, "1"), "0x0108")

    def test_a_number_in_no_range_is_refused_whatever_the_asset(self):
        for value in self.IN_NO_RANGE:
            for asset in ("0", "1"):
                with self.subTest(f"{value} with asset {asset}"):
                    fields = note_fields(value, asset)
                    self.assert_refused("deposit-number", fields, "0x0108")

    def test_the_deposit_leaf_keeps_its_limit(self):
        for value in (2**32 + 1, 2**48 + 1):
            with self.subTest(value):
                leaf = {
                    "depositNumber": str(value),
                    "noteLeaf": h(0x11),
                    "position": "0",
                }
                self.assert_refused("deposit-number", leaf, "0x0409")


if __name__ == "__main__":
    unittest.main()
