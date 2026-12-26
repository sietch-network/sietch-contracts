"""Tests of the three messages of a SIETCH reserve (ADR-113 point 3) and of a
validator seat with one zero key (ADR-114).

As in test_cases.py, expected bytes are typed from the ADRs, and no failure
prints worked-out bytes.
"""

import copy
import unittest

from keccak import keccak256
from test_cases import (
    BODIES,
    ONE,
    RESERVE_LABELS,
    SAMPLES,
    SEATS,
    b,
    flip,
    h,
    make_case,
    raw,
    real_case,
    real_cases,
    real_output,
    run_cases,
    work_out,
)


ZERO_HASH = h(0)


def expected_bytes(label: str, fields: dict) -> bytes:
    return raw(label) + BODIES[label](fields)


def message(label: str, sequence: int, **changes) -> dict:
    """A good message of the treasury with this number, then the changes."""
    previous = ZERO_HASH if sequence == 1 else ONE
    fields = {
        **SAMPLES[label],
        "reserve": "0",
        "sequenceNumber": str(sequence),
        "previousMessageHash": previous,
    }
    return {**fields, **changes}


def after(label: str, before_label: str, before: dict, **changes) -> dict:
    """The message that follows `before`, which is given as messageBefore."""
    number = int(before.get("sequenceNumber")) + 1
    fields = message(label, number)
    del fields["previousMessageHash"]
    fields["messageBefore"] = {"messageLabel": before_label, **before}
    return {**fields, **changes}


def keys(count: int) -> list:
    return [{"key": h(index % 255 + 1)} for index in range(count)]


def only(label: str, fields: dict) -> dict:
    (case,) = work_out([make_case(label, fields)])
    return case


class Layout(unittest.TestCase):
    def assert_good(self, case: dict):
        label = case["label"]
        data = expected_bytes(label, case["input"])
        digest = keccak256(data)

        self.assertEqual(
            list(case),
            ["id", "label", "input", "bytes", "result", "signed"],
        )
        self.assertTrue(raw(case["bytes"]) == data, "bytes")
        self.assertTrue(raw(case["result"]) == digest, "hash")
        signed = b"SIETCH" + raw(label) + digest
        self.assertTrue(raw(case["signed"]) == signed, "signed")

    def test_every_good_reserve_case_is_laid_out_and_signed(self):
        good = [
            case
            for case in real_output()
            if case["label"] in RESERVE_LABELS and "refused" not in case
        ]
        self.assertEqual({c["label"] for c in good}, set(RESERVE_LABELS))
        for case in good:
            with self.subTest(case["id"]):
                self.assert_good(case)

    def test_the_lengths_of_the_two_fixed_messages(self):
        for label, length in (("0x050f", 198), ("0x0511", 100)):
            with self.subTest(label):
                case = only(label, SAMPLES[label])
                self.assertEqual(len(raw(case["bytes"])), length)

    def test_new_keys_of_4_5_and_6_keys(self):
        counts = set()
        for case in real_output():
            if case["label"] == "0x0510" and "refused" not in case:
                counts.add(len(case["input"]["newKeys"]))
        self.assertLessEqual({4, 5, 6}, counts)

        for count in (4, 5, 6):
            with self.subTest(count):
                fields = message("0x0510", 2, newKeys=keys(count))
                case = only("0x0510", fields)

                self.assert_good(case)
                data = raw(case["bytes"])
                self.assertEqual(len(data), 89 + 32 * count)
                self.assertTrue(data[88] == count, "number of keys")

    def test_the_most_keys_that_one_byte_can_count(self):
        case = only("0x0510", message("0x0510", 2, newKeys=keys(255)))

        self.assert_good(case)


class Chain(unittest.TestCase):
    def hash_in(self, case: dict) -> bytes:
        """The hash of the message before, at offset 48."""
        return raw(case["bytes"])[48:80]

    def test_each_of_the_three_holds_the_hash_of_the_one_before(self):
        ids = (
            "reserve-chain-1-payment",
            "reserve-chain-2-fee-rate",
            "reserve-chain-3-new-keys",
        )
        first, second, third = (
            case
            for wanted in ids
            for case in real_output()
            if case["id"] == wanted
        )

        self.assertTrue(
            self.hash_in(second) == raw(first["result"]), "number 2"
        )
        self.assertTrue(
            self.hash_in(third) == raw(second["result"]), "number 3"
        )

    def test_a_field_of_number_1_changes_number_3(self):
        given = real_case("reserve-chain-3-new-keys")["input"]
        changed = copy.deepcopy(given)
        number_1 = changed["messageBefore"]["messageBefore"]
        number_1["keyRoot"] = flip(number_1["keyRoot"])

        before, after_ = work_out(
            [
                make_case("0x0510", given, "before"),
                make_case("0x0510", changed, "after"),
            ]
        )

        self.assertTrue(before["result"] != after_["result"], "hash")
        self.assertTrue(
            self.hash_in(before) != self.hash_in(after_), "hash inside"
        )

    def test_a_chain_of_any_depth(self):
        fields, label = message("0x050f", 1), "0x050f"
        for index in range(30):
            following = RESERVE_LABELS[index % 3]
            fields, label = after(following, label, fields), following
        case = only(label, fields)

        data = expected_bytes(label, fields)
        self.assertTrue(raw(case["bytes"]) == data, "bytes")

    def test_a_generation_in_the_message_before_is_part_of_its_hash(self):
        first = message("0x050f", 1)
        other = {**first, "generation": "32770"}
        cases = work_out(
            [
                make_case("0x0511", after("0x0511", "0x050f", first), "one"),
                make_case("0x0511", after("0x0511", "0x050f", other), "two"),
            ]
        )

        self.assertTrue(cases[0]["result"] != cases[1]["result"], "hash")


class Refusals(unittest.TestCase):
    def assert_refused(
        self, reason: str, failure: str, label: str, fields: dict
    ):
        case = only(label, fields)

        self.assertEqual(
            list(case), ["id", "label", "input", "refused", "failure"]
        )
        self.assertEqual((case["refused"], case["failure"]), (reason, failure))

    def test_the_reason_and_failure_are_those_that_the_file_names(self):
        found = {case["id"]: case for case in real_output()}
        seen = set()
        for given in real_cases():
            reserve = given["label"] in RESERVE_LABELS
            if "refused" not in given:
                continue
            if not reserve and given.get("refused") != "seat-keys":
                continue
            seen.add((given["label"], given["refused"]))
            with self.subTest(given["id"]):
                case = found[given["id"]]
                self.assertEqual(case["refused"], given["refused"])
                self.assertEqual(case.get("failure"), given.get("failure"))
                self.assertEqual("failure" in case, reserve)

        self.assertLessEqual(
            {
                ("0x050f", "length"),
                ("0x050f", "previous-hash"),
                ("0x0510", "length"),
                ("0x0511", "length"),
                ("0x0511", "previous-hash"),
                ("0x0503", "seat-keys"),
            },
            seen,
        )

    def test_the_keys_that_the_program_may_not_read(self):
        cases = [
            case
            for case in real_cases()
            if case["label"] in (*RESERVE_LABELS, "0x0503")
        ]
        expected = work_out(cases)

        removed = copy.deepcopy(cases)
        for case in removed:
            for name in ("refused", "failure", "madeFrom"):
                case.pop(name, None)
        changed = copy.deepcopy(cases)
        for case in changed:
            case.update(refused="order", failure="neither", madeFrom="x")

        for name, given in (("removed", removed), ("changed", changed)):
            with self.subTest(name):
                self.assertTrue(work_out(given) == expected, "output differs")

        renamed = [{**c, "id": f"case-{i}"} for i, c in enumerate(removed)]
        for case in expected:
            case.pop("id")
        found = work_out(renamed)
        for case in found:
            case.pop("id")
        self.assertTrue(found == expected, "output differs")

    def test_a_previous_hash_that_cannot_be_right_for_its_number(self):
        for label in RESERVE_LABELS:
            for sequence, previous in (
                (1, ONE),
                (1, "0x" + "00" * 31 + "01"),
                (2, ZERO_HASH),
                (3, ZERO_HASH),
                (2**32 - 1, ZERO_HASH),
            ):
                with self.subTest(f"{label} number {sequence}"):
                    fields = message(
                        label, sequence, previousMessageHash=previous
                    )
                    self.assert_refused(
                        "previous-hash", "invalid", label, fields
                    )

    def test_another_interface_version(self):
        for label in RESERVE_LABELS:
            for version in ("0x0101", "0x0000"):
                with self.subTest(f"{label} {version}"):
                    fields = message(label, 2, interfaceVersion=version)
                    self.assert_refused("version", "invalid", label, fields)

    def test_a_field_of_the_wrong_length(self):
        for label, name, value in (
            ("0x050f", "interfaceVersion", "0x01"),
            ("0x050f", "previousMessageHash", ONE[:-2]),
            ("0x050f", "randomness", ONE + "00"),
            ("0x0510", "newKeys", [{"key": ONE[:-2]}]),
            ("0x0511", "networkHash", ONE[:-2]),
        ):
            with self.subTest(f"{label} {name}"):
                fields = message(label, 2, **{name: value})
                self.assert_refused("length", "undecodable", label, fields)

    def test_a_number_of_keys_that_does_not_fit_the_keys(self):
        for count, number in ((5, "4"), (5, "6"), (5, "0"), (5, "255")):
            with self.subTest(f"{number} with {count} keys"):
                fields = message(
                    "0x0510", 2, newKeys=keys(count), numberOfKeys=number
                )
                self.assert_refused("length", "undecodable", "0x0510", fields)

    def test_a_message_that_cannot_be_decoded_is_not_called_invalid(self):
        # The keys do not fit their number, and the hash is wrong as well.
        fields = message(
            "0x0510", 2, numberOfKeys="4", previousMessageHash=ZERO_HASH
        )

        self.assert_refused("length", "undecodable", "0x0510", fields)


def seats_with(seat: int, **changes) -> dict:
    seats = [dict(entry) for entry in SEATS]
    seats[seat].update(changes)
    return {"seats": seats}


class Seats(unittest.TestCase):
    ZERO_KEYS = {"leanSphincsKey": b(0, 40), "slhDsaKey": b(0, 32)}

    def assert_good(self, fields: dict):
        case = only("0x0503", fields)

        self.assertEqual(list(case), ["id", "label", "input", "bytes", "result"])
        data = expected_bytes("0x0503", fields)
        self.assertTrue(raw(case["bytes"]) == data, "bytes")

    def test_one_zero_key_in_any_seat(self):
        cases = [
            make_case("0x0503", seats_with(seat, **{name: zero}), f"{seat} {name}")
            for seat in range(20)
            for name, zero in self.ZERO_KEYS.items()
        ]
        for case in work_out(cases):
            with self.subTest(case["id"]):
                self.assertEqual(
                    list(case), ["id", "label", "input", "refused"]
                )
                self.assertEqual(case["refused"], "seat-keys")

    def test_a_key_with_one_byte_that_is_not_zero_is_a_key(self):
        for name, zero in self.ZERO_KEYS.items():
            size = len(raw(zero))
            for at in (0, size - 1):
                with self.subTest(f"{name} byte {at}"):
                    key = bytearray(size)
                    key[at] = 1
                    value = "0x" + key.hex()
                    self.assert_good(seats_with(7, **{name: value}))

    def test_an_empty_seat_is_good(self):
        self.assert_good(seats_with(3, **self.ZERO_KEYS))

    def test_a_set_with_few_filled_seats_is_a_good_encoding(self):
        empty = dict(self.ZERO_KEYS)

        self.assert_good({"seats": [SEATS[0]] + [empty] * 19})
        self.assert_good({"seats": [empty] * 20})

    def test_a_set_with_one_key_twice_is_a_good_encoding(self):
        self.assert_good({"seats": [SEATS[0], SEATS[0], *SEATS[2:]]})


class Stops(unittest.TestCase):
    def assert_stops(self, label: str, fields: dict, named: str):
        # The good case before it shows that nothing is written early.
        good = make_case("0x0102", {"spendSecret": ONE}, "good")
        code, stdout, stderr, written = run_cases(
            [good, make_case(label, fields)]
        )

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, f"written: {named}")
        self.assertTrue(stderr.startswith("stopped: case probe: "), stderr)
        self.assertIn(named, stderr)

    def test_at_a_reserve_number_from_2_to_the_15(self):
        for label in ("0x050f", "0x0510"):
            with self.subTest(label):
                only(label, message(label, 2, reserve="32767"))
                fields = message(label, 2, reserve="32768")
                self.assert_stops(label, fields, "reserve")

    def test_at_a_sequence_number_that_does_not_exist(self):
        for label in RESERVE_LABELS:
            for sequence in (0, 2**32, 2**64):
                with self.subTest(f"{label} {sequence}"):
                    fields = message(label, 2, sequenceNumber=str(sequence))
                    self.assert_stops(label, fields, "sequenceNumber")
            with self.subTest(f"{label} the last"):
                case = only(label, message(label, 2**32 - 1))
                self.assertTrue("refused" not in case, label)

    def test_at_a_payment_of_nothing(self):
        only("0x050f", message("0x050f", 2, amount="1"))

        for amount in ("0", str(2**96)):
            with self.subTest(amount):
                fields = message("0x050f", 2, amount=amount)
                self.assert_stops("0x050f", fields, "amount")

    def test_at_a_fee_rate_from_another_reserve_than_the_treasury(self):
        for reserve in ("1", "256"):
            with self.subTest(reserve):
                fields = message("0x0511", 2, reserve=reserve)
                self.assert_stops("0x0511", fields, "fee rate")

    def test_at_a_number_of_keys_that_equals_the_count(self):
        fields = message("0x0510", 2, numberOfKeys="5")

        self.assert_stops("0x0510", fields, "numberOfKeys")

    def test_at_a_number_of_keys_that_does_not_fit_its_byte(self):
        fields = message("0x0510", 2, numberOfKeys="256")

        self.assert_stops("0x0510", fields, "numberOfKeys")

    def test_at_more_keys_than_their_byte_can_count(self):
        fields = message("0x0510", 2, newKeys=keys(256))

        self.assert_stops("0x0510", fields, "newKeys")

    def test_at_a_number_of_keys_beside_another_message(self):
        for label in ("0x050f", "0x0511"):
            with self.subTest(label):
                fields = message(label, 2, numberOfKeys="4")
                self.assert_stops(label, fields, "numberOfKeys")

    def test_at_both_or_neither_of_the_two_fields_for_the_hash(self):
        both = after(
            "0x050f", "0x050f", message("0x050f", 1), previousMessageHash=ONE
        )
        neither = message("0x050f", 2)
        del neither["previousMessageHash"]

        for name, fields in (("both", both), ("neither", neither)):
            with self.subTest(name):
                self.assert_stops("0x050f", fields, "previousMessageHash")

    def test_at_a_message_before_that_would_be_refused(self):
        for name, before_label, before in (
            (
                "previous hash",
                "0x050f",
                message("0x050f", 1, previousMessageHash=ONE),
            ),
            (
                "version",
                "0x050f",
                message("0x050f", 1, interfaceVersion="0x0101"),
            ),
            (
                "length",
                "0x050f",
                message("0x050f", 1, keyRoot=ONE[:-2]),
            ),
            (
                "the one before it",
                "0x0511",
                after(
                    "0x0511",
                    "0x050f",
                    message("0x050f", 1, interfaceVersion="0x0101"),
                ),
            ),
        ):
            with self.subTest(name):
                fields = after("0x050f", before_label, before)
                self.assert_stops("0x050f", fields, "messageBefore would be")

    def test_at_a_message_before_of_another_reserve(self):
        before = message("0x050f", 1, reserve="1")
        fields = after("0x050f", "0x050f", before, reserve="2")

        self.assert_stops("0x050f", fields, "another reserve")

    def test_at_a_message_before_whose_number_is_not_one_less(self):
        for before, sequence in ((1, 3), (2, 2), (3, 2), (1, 1)):
            with self.subTest(f"{before} before {sequence}"):
                fields = after(
                    "0x050f",
                    "0x050f",
                    message("0x050f", before),
                    sequenceNumber=str(sequence),
                )
                self.assert_stops("0x050f", fields, "not one less")

    def test_at_a_message_before_that_is_not_in_its_form(self):
        first = message("0x050f", 1)
        good = after("0x050f", "0x050f", first)
        only("0x050f", good)
        before = good["messageBefore"]
        unlabelled = {k: v for k, v in before.items() if k != "messageLabel"}

        for name, value, named in (
            ("no object", [], "messageBefore"),
            ("no label", unlabelled, "messageLabel"),
            ("other label", {**before, "messageLabel": "0x0503"},
             "messageLabel"),
            ("label no text", {**before, "messageLabel": ["0x050f"]},
             "messageLabel"),
            ("unknown field", {**before, "surprise": "1"}, "surprise"),
        ):
            with self.subTest(name):
                fields = {**good, "messageBefore": value}
                self.assert_stops("0x050f", fields, named)

    def test_at_a_number_of_keys_in_a_message_before(self):
        before = message("0x0510", 1, numberOfKeys="4")

        self.assert_stops(
            "0x050f", after("0x050f", "0x0510", before), "numberOfKeys"
        )

    def test_at_an_unknown_name_before_a_refused_value(self):
        before = message("0x050f", 1, surprise="1")
        fields = after("0x050f", "0x050f", before, networkHash=ONE[:-2])

        self.assert_stops("0x050f", fields, "surprise")


if __name__ == "__main__":
    unittest.main()
