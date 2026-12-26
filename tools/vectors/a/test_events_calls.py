"""Tests of the ten names of ADR-101 section 10: six events, the sanctions
question and three calls.

As in test_cases.py, expected bytes are typed from the ADR, and no failure
prints worked-out bytes. The fault fields are those of vectors/README.md.
"""

import copy
import unittest

import cases
from keccak import keccak256
from test_cases import (
    EVENT_NAMES,
    LAYOUTS,
    NAMES,
    ONE,
    WIDE,
    b,
    deposit_body,
    flip,
    h,
    line_body,
    make_case,
    number,
    raw,
    real_output,
    record_body,
    run_cases,
)


# The text behind the first topic of each event.
SIGNATURES = {
    "Deposited": "Deposited(bytes,address)",
    "RootRejected": "RootRejected(bytes32,uint64)",
    "RootVoided": "RootVoided(bytes32,uint64)",
    "RootDelayed": "RootDelayed(bytes32,uint8,uint8)",
    "PayoutRefused": "PayoutRefused(uint8,bytes32,bytes32,address)",
    "ExitEntry": (
        "ExitEntry(bytes32,uint8,bytes32,uint96,uint64,uint64,address,address,"
        "uint64,bytes32,bytes32,bytes32,bytes32,uint8)"
    ),
}
LENGTHS = {
    "Deposited": 320,
    "RootRejected": 64,
    "RootVoided": 64,
    "RootDelayed": 96,
    "PayoutRefused": 128,
    "ExitEntry": 448,
    "isSanctioned": 36,
    "refundDeposit": 1055,
    "collectDepositFee": 203,
}
PAY_EXIT_LENGTHS = {"2": 194, "3": 194, "4": 257, "5": 257, "6": 235}
# The events in which a padding byte that is not zero is refused, and where
# their padding stands: from, up to and not including.
PADDING = {
    "RootRejected": ((32, 56),),
    "RootVoided": ((32, 56),),
    "RootDelayed": ((32, 63), (64, 95)),
    "ExitEntry": (
        (32, 63), (96, 116), (128, 152), (160, 184), (192, 204), (224, 236),
        (256, 280), (416, 447),
    ),
}
FAULT_FIELDS = ("extraBytes", "missingBytes", "recordLength", "changedByte")


def word(value: bytes) -> bytes:
    """Ethereum's padded form: zeros in front, 32 bytes in all."""
    return bytes(32 - len(value)) + value


def deposit_record(fields: dict) -> bytes:
    return raw("0x0601") + deposit_body(fields)


def deposited(fields: dict) -> bytes:
    return (
        number(64, 32) + word(raw(fields["caller"])) + number(203, 32)
        + deposit_record(fields) + bytes(21)
    )


def root_ended(fields: dict) -> bytes:
    return raw(fields["rootHash"]) + number(fields["restartNumber"], 32)


def root_delayed(fields: dict) -> bytes:
    return (
        raw(fields["rootHash"]) + word(raw(fields["ownerSeats"]))
        + word(raw(fields["watcherSeats"]))
    )


def payout_refused(fields: dict) -> bytes:
    return (
        number(fields["route"], 32) + raw(fields["marker"])
        + raw(fields["lineId"]) + word(raw(fields["receiver"]))
    )


def exit_entry(fields: dict) -> bytes:
    return (
        raw(fields["marker"]) + number(fields["entryKind"], 32)
        + raw(fields["payHash"]) + number(fields["amount"], 32)
        + number(fields["age"], 32) + number(fields["filedAt"], 32)
        + word(raw(fields["owner"])) + word(raw(fields["receiver"]))
        + number(fields["withdrawalAge"], 32) + raw(fields["oldMarker1"])
        + raw(fields["oldSpend1"]) + raw(fields["oldMarker2"])
        + raw(fields["oldSpend2"]) + number(fields["vault"], 32)
    )


def is_sanctioned(fields: dict) -> bytes:
    selector = keccak256(b"isSanctioned(address)")[:4]
    return selector + word(raw(fields["address"]))


def refund_deposit(fields: dict) -> bytes:
    return (
        deposit_record(fields) + raw(fields["oneTimeKey"])
        + raw(fields["salt"]) + raw(fields["keyPath"])
        + raw(fields["receiver"])
    )


def pay_exit(fields: dict) -> bytes:
    kind = fields["entryKind"]
    if kind in ("2", "3"):
        inner = raw("0x0302") + line_body(fields)
    elif kind in ("4", "5"):
        inner = raw("0x0602") + record_body(fields)
    else:
        inner = deposit_record(fields)
    return raw(fields["marker"]) + inner


EXPECTED = {
    "Deposited": deposited,
    "RootRejected": root_ended,
    "RootVoided": root_ended,
    "RootDelayed": root_delayed,
    "PayoutRefused": payout_refused,
    "ExitEntry": exit_entry,
    "isSanctioned": is_sanctioned,
    "refundDeposit": refund_deposit,
    "collectDepositFee": deposit_record,
    "payExit": pay_exit,
}


def length_of(name: str, fields: dict) -> int:
    if name == "payExit":
        return PAY_EXIT_LENGTHS[fields["entryKind"]]
    return LENGTHS[name]


DEPOSIT = LAYOUTS["0x0601"][0]
LINE = LAYOUTS["0x0302"][0]
RECORD = LAYOUTS["0x0602"][0]
ROOT_ENDED = {"rootHash": ONE, "restartNumber": WIDE}
REFUSED_PAYOUT = {
    "route": "1", "marker": h(0x21), "lineId": h(0x22),
    "receiver": b(0x23, 20),
}
NO_OLDER_AGE = {
    "withdrawalAge": "0", "oldMarker1": h(0), "oldSpend1": h(0),
    "oldMarker2": h(0), "oldSpend2": h(0),
}
# A claim with an older age for a change from two notes.
ENTRY = {
    "marker": h(0x31), "entryKind": "5", "payHash": h(0x32),
    "amount": "311917102708983781990730508", "age": WIDE,
    "filedAt": "1230066625199609624", "owner": b(0x33, 20),
    "receiver": b(0x34, 20), "withdrawalAge": "72623859790382857",
    "oldMarker1": h(0x35), "oldSpend1": h(0x36), "oldMarker2": h(0x37),
    "oldSpend2": h(0x38), "vault": "2",
}
DEBT = {
    **ENTRY, "entryKind": "2", "owner": b(0, 20), "receiver": b(0, 20),
    "oldMarker1": ENTRY["marker"], "oldMarker2": h(0), "oldSpend2": h(0),
}
REQUEST_NUMBER = "0x" + "00" * 24 + "0102030405060708"
FORCED_DEBT = {
    **DEBT, "entryKind": "4", "owner": b(0x33, 20), "receiver": b(0x34, 20),
    "oldSpend1": REQUEST_NUMBER,
}
REFUND_ENTRY = {**ENTRY, **NO_OLDER_AGE, "entryKind": "6", "age": "0"}
CANCELLED = {
    **NO_OLDER_AGE, "marker": h(0x31), "entryKind": "0", "payHash": h(0),
    "amount": "0", "age": "0", "filedAt": "0", "owner": b(0, 20),
    "receiver": b(0, 20), "vault": "0",
}
REFUND = {
    **DEPOSIT, "oneTimeKey": h(0x41), "salt": h(0x42),
    "keyPath": "0x" + bytes(i % 251 for i in range(768)).hex(),
    "receiver": b(0x43, 20),
}
CLAIM_RECORD = {**RECORD, "kind": "2"}
PAY = {
    "2": {**LINE, "entryKind": "2"},
    "3": {**LINE, "entryKind": "3"},
    "4": {**RECORD, "entryKind": "4"},
    "5": {**CLAIM_RECORD, "entryKind": "5"},
    "6": {**DEPOSIT, "entryKind": "6", "marker": h(0x51)},
}

# A name of the probe and the fields of one good case.
SAMPLES = {
    "Deposited": ("Deposited", {**DEPOSIT, "caller": b(0x11, 20)}),
    "RootRejected": ("RootRejected", ROOT_ENDED),
    "RootVoided": ("RootVoided", ROOT_ENDED),
    "RootDelayed": (
        "RootDelayed",
        {"rootHash": ONE, "ownerSeats": "0x55", "watcherSeats": "0x0a"},
    ),
    **{
        f"PayoutRefused {route}": (
            "PayoutRefused",
            {
                **REFUSED_PAYOUT,
                "route": str(route),
                "lineId": h(0) if route >= 5 else h(0x22),
            },
        )
        for route in range(1, 7)
    },
    "ExitEntry change": ("ExitEntry", ENTRY),
    "ExitEntry claim": ("ExitEntry", {**ENTRY, **NO_OLDER_AGE}),
    "ExitEntry slow debt": ("ExitEntry", DEBT),
    "ExitEntry late Quick debt": ("ExitEntry", {**DEBT, "entryKind": "3"}),
    "ExitEntry forced debt": ("ExitEntry", FORCED_DEBT),
    "ExitEntry refund": ("ExitEntry", REFUND_ENTRY),
    "ExitEntry cancelled": ("ExitEntry", CANCELLED),
    "isSanctioned": ("isSanctioned", {"address": b(0x61, 20)}),
    "refundDeposit": ("refundDeposit", REFUND),
    "collectDepositFee": ("collectDepositFee", DEPOSIT),
    **{f"payExit {kind}": ("payExit", fields) for kind, fields in PAY.items()},
    "payExit converted request": ("payExit", {**RECORD, "entryKind": "5"}),
}


def sample(probe: str, **changes) -> tuple[str, dict]:
    name, fields = SAMPLES[probe]
    return name, {**copy.deepcopy(fields), **changes}


def work_out(probes: list) -> list[dict]:
    """Without the command line, which is too slow for this many probes."""
    inputs = {"interfaceVersion": "0x0100", "cases": probes}
    return cases.work_out(inputs)["cases"]


def changed_byte(offset: int, value: int = 1) -> dict:
    return {"offset": str(offset), "value": f"0x{value:02x}"}


class Probes(unittest.TestCase):
    def one(self, name: str, fields: dict) -> dict:
        (case,) = work_out([make_case(name, fields)])
        return case

    def assert_good(self, name: str, fields: dict) -> bytes:
        case = self.one(name, fields)

        rest = ["bytes", "topic"] if name in EVENT_NAMES else ["bytes"]
        self.assertEqual(list(case), ["id", "label", "input"] + rest)
        return raw(case["bytes"])

    def assert_refused(self, reason: str, name: str, fields, data: bytes):
        case = self.one(name, fields)

        self.assertEqual(
            list(case), ["id", "label", "input", "bytes", "refused"]
        )
        self.assertEqual(case["refused"], reason)
        self.assertTrue(raw(case["bytes"]) == data, "faulty bytes")

    def assert_stops(self, name: str, fields):
        with self.assertRaisesRegex(cases.Stop, "^case probe: "):
            work_out([make_case(name, fields)])


class GoodCases(Probes):
    def test_every_name_has_a_sample(self):
        self.assertEqual({name for name, _ in SAMPLES.values()}, set(NAMES))
        self.assertEqual(set(EXPECTED), set(NAMES))

    def test_the_bytes_and_the_topic_of_each_name(self):
        for probe, (name, fields) in SAMPLES.items():
            with self.subTest(probe):
                data = self.assert_good(name, fields)

                self.assertEqual(len(data), length_of(name, fields))
                self.assertTrue(data == EXPECTED[name](fields), "bytes")
                if name in EVENT_NAMES:
                    topic = keccak256(SIGNATURES[name].encode())
                    found = raw(self.one(name, fields)["topic"])
                    self.assertTrue(found == topic, "topic")

    def test_every_good_case_of_the_inputs_is_laid_out_as_typed_here(self):
        good = [
            case
            for case in real_output()
            if case["label"] in NAMES and "refused" not in case
        ]
        self.assertEqual({case["label"] for case in good}, set(NAMES))

        for case in good:
            name, fields = case["label"], case["input"]
            with self.subTest(case["id"]):
                data = raw(case["bytes"])

                self.assertEqual(len(data), length_of(name, fields))
                self.assertTrue(data == EXPECTED[name](fields), "bytes")
                if name in EVENT_NAMES:
                    topic = keccak256(SIGNATURES[name].encode())
                    self.assertTrue(raw(case["topic"]) == topic, "topic")


class EveryFieldIsInTheBytes(Probes):
    # Two significant digits stay two.
    OTHER = {"quickFee": "13000", "payoutTip": "3500"}

    def assert_each_field_counts(self, probe: str, skip=()):
        name, fields = sample(probe)
        before = self.assert_good(name, fields)
        for field, value in fields.items():
            if field in skip:
                continue
            with self.subTest(f"{probe} {field}"):
                if field in self.OTHER:
                    other = self.OTHER[field]
                elif value.startswith("0x"):
                    other = flip(value)
                else:
                    other = str(int(value) + 1)
                after = self.assert_good(name, {**fields, field: other})

                self.assertTrue(before != after, field)

    def test_in_each_name(self):
        # A note has one version, and the kind of an entry is below.
        fixed = ("version",)
        for probe in (
            "Deposited", "RootRejected", "RootVoided", "RootDelayed",
            "PayoutRefused 1", "isSanctioned", "refundDeposit",
            "collectDepositFee",
        ):
            self.assert_each_field_counts(probe, fixed)
        self.assert_each_field_counts("ExitEntry change", ("entryKind",))
        for probe in ("payExit 2", "payExit converted request", "payExit 6"):
            self.assert_each_field_counts(probe, fixed + ("entryKind",))

    def test_the_kind_of_an_exit_entry(self):
        name, fields = sample("ExitEntry claim", age="0")
        claim = self.assert_good(name, fields)
        refund = self.assert_good(name, {**fields, "entryKind": "6"})

        self.assertTrue(claim != refund)

    def test_the_kind_given_to_pay_exit_is_not_in_the_bytes(self):
        name, fields = sample("payExit 2")
        slow = self.assert_good(name, fields)
        late = self.assert_good(name, {**fields, "entryKind": "3"})

        self.assertTrue(slow == late)


class Lengths(Probes):
    def test_bytes_missing_and_more_in_each_name(self):
        for probe, (name, fields) in SAMPLES.items():
            data = EXPECTED[name](fields)
            for missing in (1, 2, 33):
                with self.subTest(f"{probe} without {missing}"):
                    faulty = {**fields, "missingBytes": str(missing)}
                    self.assert_refused(
                        "length", name, faulty, data[:-missing]
                    )
            for extra in ("0x00", "0xff", b(0xAB, 40)):
                with self.subTest(f"{probe} with {extra}"):
                    faulty = {**fields, "extraBytes": extra}
                    self.assert_refused(
                        "length", name, faulty, data + raw(extra)
                    )

    def test_all_bytes_missing_and_one_more_than_there_is(self):
        for probe in ("RootRejected", "payExit 6"):
            name, fields = sample(probe)
            length = length_of(name, fields)
            with self.subTest(probe):
                faulty = {**fields, "missingBytes": str(length)}
                self.assert_refused("length", name, faulty, b"")
                faulty = {**fields, "missingBytes": str(length + 1)}
                self.assert_stops(name, faulty)

    def test_the_length_of_another_kind_of_pay_exit(self):
        for probe, fault, size in (
            ("payExit 2", "extraBytes", 63),
            ("payExit 2", "extraBytes", 41),
            ("payExit 4", "missingBytes", 63),
            ("payExit 5", "missingBytes", 22),
            ("payExit 6", "extraBytes", 22),
            ("payExit 6", "missingBytes", 41),
        ):
            name, fields = sample(probe)
            data = EXPECTED[name](fields)
            if fault == "extraBytes":
                fields[fault] = b(0, size)
                data += bytes(size)
            else:
                fields[fault] = str(size)
                data = data[:-size]
            with self.subTest(f"{probe} {fault} {size}"):
                self.assertIn(len(data), PAY_EXIT_LENGTHS.values())
                self.assert_refused("length", name, fields, data)

    def test_another_number_in_the_length_of_the_record(self):
        name, fields = sample("Deposited")
        data = deposited(fields)
        for length in (0, 202, 204, 256 + 203, 2**256 - 1):
            with self.subTest(length):
                faulty = {**fields, "recordLength": str(length)}
                expected = data[:64] + number(length, 32) + data[96:]
                self.assertEqual(len(expected), 320)
                self.assert_refused("length", name, faulty, expected)

    def test_a_record_length_that_its_word_cannot_hold(self):
        name, fields = sample("Deposited", recordLength=str(2**256))

        self.assert_stops(name, fields)


class Padding(Probes):
    PROBES = {
        "RootRejected": "RootRejected",
        "RootVoided": "RootVoided",
        "RootDelayed": "RootDelayed",
        "ExitEntry": "ExitEntry change",
    }

    @staticmethod
    def padding_of(name: str) -> set:
        return {at for start, end in PADDING[name] for at in range(start, end)}

    def test_every_padding_byte_alone_is_found(self):
        for name, probe in self.PROBES.items():
            _, fields = sample(probe)
            data = EXPECTED[name](fields)
            offsets = sorted(self.padding_of(name))
            for value in (0x01, 0x80):
                probes = [
                    make_case(
                        name,
                        {**fields, "changedByte": changed_byte(at, value)},
                        str(at),
                    )
                    for at in offsets
                ]
                for at, case in zip(offsets, work_out(probes), strict=True):
                    with self.subTest(f"{name} {at} {value}"):
                        faulty = bytearray(data)
                        faulty[at] = value
                        self.assertEqual(case.get("refused"), "padding")
                        self.assertTrue(raw(case["bytes"]) == faulty, "bytes")

    def assert_no_padding(self, probe: str, offsets):
        name, fields = sample(probe)
        data = EXPECTED[name](fields)
        for at in offsets:
            with self.subTest(f"{probe} {at}"):
                value = 2 if data[at] == 1 else 1
                fields["changedByte"] = changed_byte(at, value)
                self.assert_stops(name, fields)

    def test_a_changed_byte_that_is_no_padding(self):
        for name, probe in self.PROBES.items():
            others = set(range(LENGTHS[name])) - self.padding_of(name)
            self.assert_no_padding(probe, sorted(others))

    def test_the_zero_bytes_in_front_of_a_request_number(self):
        name, fields = sample("ExitEntry forced debt")
        self.assertEqual(exit_entry(fields)[320:344], bytes(24))

        self.assert_no_padding("ExitEntry forced debt", range(320, 344))

    def test_a_changed_byte_past_the_end(self):
        for name, probe in self.PROBES.items():
            for at in (LENGTHS[name], LENGTHS[name] + 1, 10**30):
                with self.subTest(f"{name} {at}"):
                    _, fields = sample(probe, changedByte=changed_byte(at))
                    self.assert_stops(name, fields)

    def test_no_reason_is_named_for_the_other_names(self):
        # Every byte below is zero in the good data or, at 95, the length of
        # the record.
        for probe, offsets in (
            ("Deposited", (0, 32, 64, 95, 299, 319)),
            ("PayoutRefused 1", (0, 96)),
            ("isSanctioned", (4,)),
        ):
            name, fields = sample(probe)
            self.assert_good(name, fields)
            for at in offsets:
                with self.subTest(f"{name} {at}"):
                    faulty = {**fields, "changedByte": changed_byte(at)}
                    self.assert_stops(name, faulty)


class StrictReader(unittest.TestCase):
    """The reason comes from the bytes: the reader gets nothing else."""

    def test_good_bytes_have_no_fault(self):
        for probe, (name, fields) in SAMPLES.items():
            with self.subTest(probe):
                data = EXPECTED[name](fields)

                found = cases.fault_in(name, data, fields.get("entryKind"))

                self.assertIsNone(found)

    def test_a_wrong_length(self):
        for probe, (name, fields) in SAMPLES.items():
            data = EXPECTED[name](fields)
            for faulty in (data[:-1], data + b"\0", b""):
                with self.subTest(f"{probe} {len(faulty)}"):
                    found = cases.fault_in(
                        name, faulty, fields.get("entryKind")
                    )

                    self.assertEqual(found, "length")

    def test_the_length_of_the_record(self):
        data = deposited(SAMPLES["Deposited"][1])
        for at, value in ((95, 202), (95, 204), (64, 1), (94, 1)):
            with self.subTest(f"{at} {value}"):
                faulty = bytearray(data)
                faulty[at] = value

                found = cases.fault_in("Deposited", bytes(faulty))

                self.assertEqual(found, "length")

    def test_a_padding_byte(self):
        for name, at in (
            ("RootRejected", 32), ("RootVoided", 55), ("RootDelayed", 94),
            ("ExitEntry", 446),
        ):
            with self.subTest(name):
                probe = Padding.PROBES[name]
                faulty = bytearray(EXPECTED[name](SAMPLES[probe][1]))
                faulty[at] = 1

                self.assertEqual(
                    cases.fault_in(name, bytes(faulty)), "padding"
                )

    def test_a_length_of_another_kind_of_pay_exit(self):
        data = pay_exit(PAY["4"])

        self.assertIsNone(cases.fault_in("payExit", data, "5"))
        for kind in ("2", "3", "6"):
            with self.subTest(kind):
                found = cases.fault_in("payExit", data, kind)

                self.assertEqual(found, "length")


class Stops(Probes):
    """What has no refusal reason: the run stops and writes nothing."""

    def assert_limit(self, probe: str, field: str, good, bad):
        for value in good:
            with self.subTest(f"{probe} {field} {value} is good"):
                self.assert_good(*sample(probe, **{field: value}))
        for value in bad:
            with self.subTest(f"{probe} {field} {value} stops"):
                self.assert_stops(*sample(probe, **{field: value}))

    def test_a_value_that_a_label_would_refuse(self):
        for probe, field, good, bad in (
            ("payExit 2", "share", ("5000000",), ("0",)),
            ("payExit 2", "quickFee", ("0",), ("12300",)),
            ("payExit 3", "payoutTip", ("0",), (str(2**96),)),
            ("Deposited", "version", ("1",), ("2",)),
            ("Deposited", "depositNumber", ("1",), ("0",)),
            ("refundDeposit", "depositNumber", ("1",), (str(2**32),)),
            ("payExit 4", "position", ("0",), (str(2**34),)),
            ("ExitEntry change", "amount", ("0",), (str(2**96),)),
        ):
            self.assert_limit(probe, field, good, bad)

    def test_a_value_of_the_wrong_width(self):
        for probe, field in (
            ("RootRejected", "rootHash"),
            ("RootDelayed", "ownerSeats"),
            ("PayoutRefused 1", "receiver"),
            ("ExitEntry change", "marker"),
            ("Deposited", "caller"),
            ("Deposited", "keyRoot"),
            ("isSanctioned", "address"),
            ("refundDeposit", "keyPath"),
            ("payExit 6", "marker"),
        ):
            value = SAMPLES[probe][1][field]
            self.assert_limit(probe, field, (), (value[:-2], value + "00"))

    def test_no_good_bytes_and_a_fault_field(self):
        self.assert_stops(*sample("payExit 2", share="0", missingBytes="1"))

    def test_a_number_too_large_for_its_field(self):
        largest = str(2**64 - 1)
        for probe, field in (
            ("RootRejected", "restartNumber"),
            ("ExitEntry change", "filedAt"),
        ):
            self.assert_limit(probe, field, (largest,), (str(2**64),))

    def test_the_seats_that_exist(self):
        self.assert_limit(
            "RootDelayed", "ownerSeats", ("0x00", "0x7f"), ("0x80", "0xff")
        )
        self.assert_limit(
            "RootDelayed", "watcherSeats", ("0x00", "0x1f"), ("0x20", "0x80")
        )

    def test_the_routes_that_exist(self):
        for route in ("0", "7", "256"):
            with self.subTest(route):
                self.assert_stops(*sample("PayoutRefused 1", route=route))

    def test_no_line_id_for_a_claim_or_a_refund(self):
        for route in (5, 6):
            probe = f"PayoutRefused {route}"
            self.assert_limit(probe, "lineId", (h(0),), (h(1),))

    def test_the_kinds_of_an_exit_entry(self):
        for kind in ("1", "7", "256"):
            with self.subTest(kind):
                self.assert_stops(*sample("ExitEntry claim", entryKind=kind))

    def test_the_kinds_of_pay_exit(self):
        name, fields = sample("payExit 2")
        self.assert_good(name, fields)
        for kind in ("0", "1", "7", "02", 2, ["2"], None):
            with self.subTest(repr(kind)):
                self.assert_stops(name, {**fields, "entryKind": kind})

    def test_the_record_that_a_kind_of_pay_exit_takes(self):
        self.assert_limit("payExit 4", "kind", ("1",), ("2", "3"))
        self.assert_limit("payExit 5", "kind", ("1", "2"), ("3",))

    def test_a_debt_of_a_line_names_no_owner_and_no_receiver(self):
        for probe in ("ExitEntry slow debt", "ExitEntry late Quick debt"):
            for field in ("owner", "receiver"):
                self.assert_limit(probe, field, (b(0, 20),), (b(1, 20),))

    def test_a_refund_has_no_age_and_no_older_age(self):
        self.assert_limit("ExitEntry refund", "age", ("0",), ("1",))
        older = {
            "withdrawalAge": "900", "oldMarker1": h(1), "oldSpend1": h(2),
        }
        self.assert_good(*sample("ExitEntry claim", **older))
        self.assert_stops(*sample("ExitEntry refund", **older))

    def test_only_the_marker_after_a_cancelled_claim(self):
        name, fields = sample("ExitEntry cancelled")
        self.assert_good(name, fields)
        for field, value in fields.items():
            if field in ("marker", "entryKind"):
                continue
            with self.subTest(field):
                if value.startswith("0x"):
                    other = flip(value)
                else:
                    other = "1"
                self.assert_stops(name, {**fields, field: other})

    def test_an_entry_that_is_not_cancelled_has_a_vault(self):
        for probe in (
            "ExitEntry change", "ExitEntry slow debt", "ExitEntry refund",
        ):
            self.assert_limit(probe, "vault", ("1", "255"), ("0", "256"))

    def test_no_older_age_values_without_an_older_age(self):
        for field in ("oldMarker1", "oldSpend1", "oldMarker2", "oldSpend2"):
            self.assert_limit("ExitEntry claim", field, (h(0),), (h(1),))

    def test_the_first_old_marker_of_a_debt_is_its_marker(self):
        for probe in (
            "ExitEntry slow debt",
            "ExitEntry late Quick debt",
            "ExitEntry forced debt",
        ):
            marker = SAMPLES[probe][1]["marker"]
            self.assert_limit(
                probe, "oldMarker1", (marker,), (flip(marker), h(0))
            )

    def test_the_lower_of_two_old_markers_comes_first(self):
        first = ENTRY["oldMarker1"]
        self.assert_limit(
            "ExitEntry change",
            "oldMarker2",
            (h(0x37), h(0), "0x36" + "00" * 31),
            (first, flip(first), "0x34" + "ff" * 31),
        )

    def test_the_zeros_in_front_of_a_request_number(self):
        self.assert_limit(
            "ExitEntry forced debt",
            "oldSpend1",
            (REQUEST_NUMBER, "0x" + "00" * 24 + "ff" * 8),
            (
                "0x01" + REQUEST_NUMBER[4:],
                "0x" + "00" * 23 + "01" + "00" * 8,
            ),
        )

    def test_a_fault_field_that_changes_nothing(self):
        data = root_ended(ROOT_ENDED)
        same = {"offset": "0", "value": f"0x{data[0]:02x}"}
        for probe, field, value in (
            ("RootRejected", "missingBytes", "0"),
            ("RootRejected", "extraBytes", "0x"),
            ("RootRejected", "changedByte", same),
            ("Deposited", "recordLength", "203"),
            ("payExit 2", "missingBytes", "0"),
        ):
            with self.subTest(f"{probe} {field}"):
                self.assert_good(*sample(probe))
                self.assert_stops(*sample(probe, **{field: value}))

    def test_a_fault_field_that_is_not_in_its_form(self):
        good = changed_byte(32)
        name, fields = sample("RootRejected")
        self.assert_refused(
            "padding",
            name,
            {**fields, "changedByte": good},
            root_ended(fields)[:32] + b"\x01" + root_ended(fields)[33:],
        )
        for field, value in (
            ("changedByte", {**good, "value": "0x00"}),
            ("changedByte", {**good, "value": "0x"}),
            ("changedByte", {**good, "value": "0x0101"}),
            ("changedByte", {**good, "value": "01"}),
            ("changedByte", {**good, "offset": 32}),
            ("changedByte", {**good, "offset": "032"}),
            ("changedByte", {**good, "offset": "-32"}),
            ("changedByte", {**good, "surprise": "1"}),
            ("changedByte", {"offset": "32"}),
            ("changedByte", {"value": "0x01"}),
            ("changedByte", "32"),
            ("missingBytes", 1),
            ("missingBytes", "01"),
            ("missingBytes", "-1"),
            ("extraBytes", "ff"),
            ("extraBytes", ["0xff"]),
        ):
            with self.subTest(f"{field} {value!r}"):
                self.assert_stops(name, {**fields, field: value})

    def test_more_than_one_fault_field(self):
        for probe, faults in (
            ("RootRejected", {"extraBytes": "0xff", "missingBytes": "1"}),
            ("RootRejected", {"extraBytes": "0x", "missingBytes": "1"}),
            (
                "RootRejected",
                {"changedByte": changed_byte(32), "extraBytes": "0xff"},
            ),
            ("Deposited", {"recordLength": "202", "missingBytes": "1"}),
        ):
            with self.subTest(f"{probe} {sorted(faults)}"):
                self.assert_stops(*sample(probe, **faults))

    def test_a_fault_field_of_another_name(self):
        for probe, (name, fields) in SAMPLES.items():
            if name != "Deposited":
                with self.subTest(f"{probe} recordLength"):
                    faulty = {**fields, "recordLength": "202"}
                    self.assert_stops(name, faulty)
            if name not in EVENT_NAMES:
                with self.subTest(f"{probe} changedByte"):
                    faulty = {**fields, "changedByte": changed_byte(0)}
                    self.assert_stops(name, faulty)

    def test_a_field_name_it_does_not_know_or_misses(self):
        for probe, (name, fields) in SAMPLES.items():
            with self.subTest(f"{probe} unknown"):
                self.assert_stops(name, {**fields, "surprise": "1"})
            for field in fields:
                with self.subTest(f"{probe} without {field}"):
                    less = {k: v for k, v in fields.items() if k != field}
                    self.assert_stops(name, less)

    def test_a_field_that_is_worked_out(self):
        self.assert_stops(*sample("Deposited", noteHash=ONE))
        self.assert_stops(*sample("payExit 6", noteHash=ONE))

    def test_no_object_as_input(self):
        for name in NAMES:
            with self.subTest(name):
                self.assert_stops(name, [])

    def test_a_name_it_does_not_know(self):
        fields = SAMPLES["RootRejected"][1]
        for name in (
            "rootRejected", "ROOTREJECTED", "RootRejected ", "Paid", "payexit",
        ):
            with self.subTest(name):
                self.assert_stops(name, fields)

    def test_at_the_command_line_nothing_is_written(self):
        # The good case before it shows that nothing is written early.
        good = make_case(*sample("RootRejected"), "good")
        bad = make_case(*sample("payExit 2", share="0"))

        code, stdout, stderr, written = run_cases([good, bad])

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, "written")
        self.assertTrue(stderr.startswith("stopped: case probe: "), stderr)


if __name__ == "__main__":
    unittest.main()
