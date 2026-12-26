"""Tests of the labels of round 2a: each rule with one fault at a time.

As in test_cases.py, expected bytes are typed from the ADR, and no failure
prints worked-out bytes. The reasons are those of vectors/README.md.
"""

import copy
import json
import unittest

from test_cases import (
    LAYOUTS,
    LINES,
    ONE,
    RESERVE_LABELS,
    SEATS,
    SIGNED_LABELS,
    b,
    flip,
    make_case,
    note_of,
    raw,
    run_cases,
    work_out,
)


ROUND_2A = (
    "0x0301", "0x0302", "0x0303", "0x0304", "0x0501", "0x0502", "0x0503",
    "0x0504", "0x0505", "0x0506", "0x0507", "0x0509", "0x0601", "0x0602",
)
LINE_LABELS = ("0x0301", "0x0302")
# The two labels that take a list of lines.
BATCH_LABELS = ("0x0303", "0x0502")
TOO_WIDE = str(2**96)
WIDEST = str(2**96 - 1)
# The largest number with two significant digits below 2^96, and the next.
LARGEST_FEE = "79" + "0" * 27
NEXT_FEE = "80" + "0" * 27


def fields_of(label: str, **changes) -> dict:
    return {**copy.deepcopy(LAYOUTS[label][0]), **changes}


def with_line(label: str, at: int, count: int = 2, **changes) -> dict:
    """A batch of `count` lines with a change in the line `at`."""
    lines = [dict(LINES[n % 2]) for n in range(count)]
    lines[at].update(changes)
    return fields_of(label, lines=lines)


def with_seat(at: int, **changes) -> dict:
    seats = copy.deepcopy(SEATS)
    seats[at].update(changes)
    return {"seats": seats}


class Probes(unittest.TestCase):
    def one(self, label: str, fields: dict) -> dict:
        (case,) = work_out([make_case(label, fields)])
        return case

    def assert_good(self, label: str, fields: dict) -> dict:
        case = self.one(label, fields)

        rest = ["bytes", "result"]
        rest += ["signed"] if label in SIGNED_LABELS else []
        self.assertEqual(list(case), ["id", "label", "input"] + rest)
        return case

    def assert_refused(self, reason: str, label: str, fields: dict):
        case = self.one(label, fields)

        expected = {"refused": reason}
        if label in RESERVE_LABELS:
            kind = "undecodable" if reason == "length" else "invalid"
            expected["failure"] = kind
        keys = ["id", "label", "input", *expected]
        self.assertEqual(list(case), keys)
        self.assertEqual({name: case[name] for name in expected}, expected)

    def assert_line_refused(self, reason: str, **changes):
        """In a line, in a tag, and in the last line of several of a batch."""
        for label in LINE_LABELS:
            with self.subTest(label):
                self.assert_refused(reason, label, fields_of(label, **changes))
        for label in BATCH_LABELS:
            with self.subTest(label):
                fields = with_line(label, 2, count=3, **changes)
                self.assert_refused(reason, label, fields)

    def assert_line_good(self, **changes):
        for label in LINE_LABELS:
            with self.subTest(label):
                self.assert_good(label, fields_of(label, **changes))
        for label in BATCH_LABELS:
            with self.subTest(label):
                fields = with_line(label, 2, count=3, **changes)
                self.assert_good(label, fields)


class WorkedOutValues(Probes):
    def test_the_hash_of_the_lines_of_a_batch_is_the_result_of_0x0303(self):
        for count in (1, 2, 32):
            with self.subTest(count):
                batch = with_line("0x0502", 0, count=count)
                lines = self.assert_good("0x0303", {"lines": batch["lines"]})
                data = raw(self.assert_good("0x0502", batch)["bytes"])

                self.assertTrue(data[154:156] == count.to_bytes(2, "big"))
                self.assertTrue(data[156:188] == raw(lines["result"]), "hash")

    def test_the_note_of_a_record_has_the_amount_credited(self):
        record = fields_of("0x0601")
        self.assertNotEqual(record["amountReceived"], record["amountCredited"])

        note = self.one("0x0101", note_of(record))
        data = raw(self.assert_good("0x0601", record)["bytes"])

        self.assertTrue(data[171:203] == raw(note["result"]), "note hash")


class Lines(Probes):
    def test_a_share_of_0(self):
        fees = {"quickFee": "0", "payoutTip": "0"}
        self.assert_line_refused("share-zero", share="0", **fees)
        self.assert_line_good(share="1", **fees)

    def test_fee_and_tip_equal_to_the_share_and_one_above(self):
        fees = {"quickFee": "1200000", "payoutTip": "34000"}
        self.assert_line_good(share="1234000", **fees)
        self.assert_line_refused("fee-above-share", share="1233999", **fees)

    def test_fee_and_tip_above_2_96_together(self):
        self.assert_line_refused(
            "fee-above-share",
            share=WIDEST,
            quickFee=LARGEST_FEE,
            payoutTip=LARGEST_FEE,
        )

    def test_two_significant_digits_in_the_fee_and_in_the_tip(self):
        for name in ("quickFee", "payoutTip"):
            fees = {"quickFee": "0", "payoutTip": "0"}
            for good in ("0", "7", "99", "990", "79000"):
                with self.subTest(f"{name} {good}"):
                    self.assert_line_good(**{**fees, name: good})
            for bad in ("101", "123", "12300"):
                with self.subTest(f"{name} {bad}"):
                    self.assert_line_refused("digits", **{**fees, name: bad})

    def test_each_amount_of_a_line_at_2_96(self):
        fees = {"quickFee": "0", "payoutTip": "0"}
        self.assert_line_good(share=WIDEST, **fees)
        self.assert_line_refused("amount", share=TOO_WIDE, **fees)
        for name in ("quickFee", "payoutTip"):
            with self.subTest(name):
                changes = {**fees, "share": WIDEST}
                self.assert_line_good(**{**changes, name: LARGEST_FEE})
                self.assert_line_refused("amount", **{**changes, name: NEXT_FEE})
                self.assert_line_refused("digits", **{**changes, name: WIDEST})
                self.assert_line_refused("amount", **{**changes, name: TOO_WIDE})

    def test_0_1_32_and_33_lines(self):
        for label in BATCH_LABELS:
            for count in (1, 32):
                with self.subTest(f"{label} {count}"):
                    lines = [LINES[0]] * count
                    self.assert_good(label, fields_of(label, lines=lines))
            for count in (0, 33):
                with self.subTest(f"{label} {count}"):
                    lines = [LINES[0]] * count
                    fields = fields_of(label, lines=lines)
                    self.assert_refused("line-count", label, fields)


class Fields(Probes):
    def test_one_byte_too_short_and_too_long_in_every_hex_field(self):
        for label in ROUND_2A:
            fields = fields_of(label)
            places = [()]
            for name, value in fields.items():
                if isinstance(value, list):
                    places = [(name, 0), (name, len(value) - 1)] + places
            for place in places:
                target = fields[place[0]][place[1]] if place else fields
                for name, value in target.items():
                    if isinstance(value, list) or not value.startswith("0x"):
                        continue
                    for wrong in (value[:-2], value + "00"):
                        with self.subTest(f"{label} {place} {name}"):
                            changed = copy.deepcopy(fields)
                            at = (
                                changed[place[0]][place[1]]
                                if place
                                else changed
                            )
                            at[name] = wrong
                            self.assert_refused("length", label, changed)

    def test_both_keys_of_the_last_seat(self):
        for name, size in (("leanSphincsKey", 40), ("slhDsaKey", 32)):
            for wrong in (size - 1, size + 1):
                with self.subTest(f"{name} {wrong}"):
                    fields = with_seat(19, **{name: b(1, wrong)})
                    self.assert_refused("length", "0x0503", fields)

    def test_an_empty_seat_is_accepted(self):
        empty = {"leanSphincsKey": b(0, 40), "slhDsaKey": b(0, 32)}

        data = raw(self.assert_good("0x0503", with_seat(19, **empty))["bytes"])

        self.assertTrue(data[-72:] == bytes(72), "the last seat")

    def test_another_interface_version(self):
        for label in ROUND_2A:
            if "interfaceVersion" not in LAYOUTS[label][0]:
                continue
            for version in ("0x000a", "0x0101", "0x0000", "0x0001"):
                with self.subTest(f"{label} {version}"):
                    fields = fields_of(label, interfaceVersion=version)
                    self.assert_refused("version", label, fields)

    def test_the_kinds_of_a_root_and_of_a_record(self):
        for label, good, bad in (
            ("0x0501", ("1", "2", "3", "4"), ("0", "5", "65537")),
            ("0x0602", ("1", "2"), ("0", "3", "257")),
        ):
            for kind in good:
                with self.subTest(f"{label} {kind}"):
                    self.assert_good(label, fields_of(label, kind=kind))
            for kind in bad:
                with self.subTest(f"{label} {kind}"):
                    fields = fields_of(label, kind=kind)
                    self.assert_refused("unknown-code", label, fields)

    def test_each_amount_of_a_record_at_2_96(self):
        for label, name in (
            ("0x0601", "amountReceived"),
            ("0x0601", "amountCredited"),
            ("0x0602", "amount"),
            ("0x0602", "alreadyTaken"),
            ("0x0602", "gasDeposit"),
        ):
            with self.subTest(f"{label} {name}"):
                self.assert_good(label, fields_of(label, **{name: WIDEST}))
                fields = fields_of(label, **{name: TOO_WIDE})
                self.assert_refused("amount", label, fields)

    def test_the_position_of_a_record(self):
        self.assert_good("0x0602", fields_of("0x0602", position=str(2**34 - 1)))
        for position in (2**34, 2**64):
            with self.subTest(position):
                fields = fields_of("0x0602", position=str(position))
                self.assert_refused("position", "0x0602", fields)

    def test_the_deposit_number_of_a_record(self):
        for number in ("1", str(2**32 - 1)):
            with self.subTest(number):
                fields = fields_of("0x0601", depositNumber=number)
                self.assert_good("0x0601", fields)
        for number in ("0", str(2**32)):
            with self.subTest(number):
                fields = fields_of("0x0601", depositNumber=number)
                self.assert_refused("deposit-number", "0x0601", fields)

    def test_the_note_version_of_a_record(self):
        for version in ("0", "2", "256"):
            with self.subTest(version):
                fields = fields_of("0x0601", version=version)
                self.assert_refused("version", "0x0601", fields)

    def test_the_largest_landing_part_and_number_of_notes(self):
        self.assert_good("0x0502", fields_of("0x0502", landingPart="0"))
        self.assert_good("0x0502", fields_of("0x0502", landingPart="10000"))
        self.assert_good("0x0501", fields_of("0x0501", notesInTree=str(2**34)))


def places(fields: dict):
    """Every field of an input, as the way to it: those in a list's ends too."""
    for name, value in fields.items():
        if isinstance(value, list):
            for at in (0, len(value) - 1):
                for inner in value[at]:
                    yield (name, at, inner)
        else:
            yield (name,)


class OneFieldChanged(Probes):
    def test_every_field_is_in_the_bytes_and_the_result(self):
        for label in ROUND_2A:
            before = self.assert_good(label, fields_of(label))
            for place in places(fields_of(label)):
                with self.subTest(f"{label} {place}"):
                    fields = fields_of(label)
                    target = fields
                    for step in place[:-1]:
                        target = target[step]
                    name = place[-1]
                    value = target[name]
                    # The values that the ADR refuses after one step.
                    if name == "interfaceVersion":
                        target[name] = flip(value)
                        self.assert_refused("version", label, fields)
                        continue
                    if name == "version":
                        target[name] = "2"
                        self.assert_refused("version", label, fields)
                        continue
                    if name in ("quickFee", "payoutTip"):
                        target[name] = str(int(value) + 1)
                        self.assert_refused("digits", label, fields)
                        target[name] = str(int(value) + 1000)
                    elif value.startswith("0x"):
                        target[name] = flip(value)
                    else:
                        target[name] = str(int(value) + 1)

                    after = self.assert_good(label, fields)

                    for key in ("bytes", "result"):
                        self.assertTrue(before[key] != after[key], key)


class Stops(Probes):
    def assert_case_stops(self, label: str, fields):
        # The good case before it shows that nothing is written early.
        good = make_case("0x0102", {"spendSecret": ONE}, "good")
        code, stdout, stderr, written = run_cases(
            [good, make_case(label, fields)]
        )

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, label)
        self.assertTrue(stderr.startswith("stopped: case probe: "), stderr)

    def test_at_a_field_name_it_does_not_know_or_misses(self):
        for label in ROUND_2A:
            with self.subTest(f"{label} unknown"):
                self.assert_case_stops(label, fields_of(label, surprise="1"))
            for name in LAYOUTS[label][0]:
                with self.subTest(f"{label} without {name}"):
                    fields = fields_of(label)
                    del fields[name]
                    self.assert_case_stops(label, fields)

    def test_at_a_value_that_the_program_works_out_itself(self):
        for label, name, value in (
            ("0x0502", "numberOfLines", "2"),
            ("0x0502", "linesHash", ONE),
            ("0x0601", "noteHash", ONE),
            ("0x0601", "amount", "1"),
        ):
            with self.subTest(f"{label} {name}"):
                fields = fields_of(label, **{name: value})
                self.assert_case_stops(label, fields)

    def test_at_a_field_name_inside_a_line_or_a_seat(self):
        for label, name in (
            ("0x0303", "lines"),
            ("0x0502", "lines"),
            ("0x0503", "seats"),
        ):
            last = len(fields_of(label)[name]) - 1
            extra = fields_of(label)
            extra[name][last]["surprise"] = "1"
            missing = fields_of(label)
            del missing[name][last][next(iter(missing[name][last]))]
            no_object = fields_of(label)
            no_object[name][last] = []
            # The unknown name stops, whatever an earlier entry would refuse.
            late = fields_of(label)
            late[name][0]["marker" if name == "lines" else "slhDsaKey"] = "0x"
            late[name][last]["surprise"] = "1"
            for what, fields in (
                ("unknown", extra),
                ("missing", missing),
                ("no object", no_object),
                ("behind a refused value", late),
                ("no list", fields_of(label, **{name: {}})),
                ("text", fields_of(label, **{name: "1"})),
            ):
                with self.subTest(f"{label} {what}"):
                    self.assert_case_stops(label, fields)
        with self.subTest("behind a refused value of the batch"):
            fields = with_line("0x0502", 1, surprise="1")
            fields["interfaceVersion"] = "0x000a"
            self.assert_case_stops("0x0502", fields)

    def test_at_a_number_too_large_for_its_field(self):
        for label, name, width in (
            ("0x0501", "chainId", 32),
            ("0x0501", "generation", 2),
            ("0x0501", "rootHeight", 8),
            ("0x0502", "batchNumber", 8),
            ("0x0505", "newGeneration", 2),
            ("0x0601", "feeCredits", 8),
            ("0x0601", "highestFeeAccepted", 2),
            ("0x0602", "recordNumber", 8),
        ):
            with self.subTest(f"{label} {name}"):
                largest = str(256**width - 1)
                self.assert_good(label, fields_of(label, **{name: largest}))
                fields = fields_of(label, **{name: str(256**width)})
                self.assert_case_stops(label, fields)
        for label in BATCH_LABELS:
            with self.subTest(f"{label} asset of a line"):
                fields = with_line(label, 1, asset=str(2**64))
                self.assert_case_stops(label, fields)

    def test_at_a_landing_part_or_a_number_of_notes_above_the_most(self):
        for label, name, value in (
            ("0x0502", "landingPart", "10001"),
            ("0x0501", "notesInTree", str(2**34 + 1)),
        ):
            with self.subTest(name):
                fields = fields_of(label, **{name: value})
                self.assert_case_stops(label, fields)

    def test_at_a_set_that_has_not_20_seats(self):
        for count in (0, 19, 21):
            with self.subTest(count):
                seats = [SEATS[0]] * count
                self.assert_case_stops("0x0503", {"seats": seats})


class Order(Probes):
    def test_signed_stands_after_result_and_only_at_a_signed_message(self):
        for label, (fields, _) in LAYOUTS.items():
            with self.subTest(label):
                keys = list(self.one(label, fields))

                expected = ["id", "label", "input", "bytes", "result"]
                if label in SIGNED_LABELS:
                    expected.append("signed")
                if label == "0x0903":
                    expected.append("keyIndex")
                self.assertEqual(keys, expected)

    def test_the_fields_of_a_list_are_given_back_as_they_were(self):
        fields = {"lines": [dict(reversed(entry.items())) for entry in LINES]}

        case = self.assert_good("0x0303", fields)

        self.assertEqual(json.dumps(case["input"]), json.dumps(fields))


if __name__ == "__main__":
    unittest.main()
