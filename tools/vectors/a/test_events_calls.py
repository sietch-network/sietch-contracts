"""Tests of the names: six events of ADR-101 section 10, four of ADR-118, the
sanctions question and three calls.

As in test_cases.py, expected bytes are typed from the ADRs, and no failure
prints worked-out bytes. The fault fields are those of vectors/README.md.
"""

import copy
import unittest

import cases
from keccak import keccak256
from test_cases import SAMPLES as LABEL_SAMPLES
from test_cases import (
    ACTION_HEAD,
    ACTIONS,
    EVENT_NAMES,
    LAYOUTS,
    NAMES,
    ONE,
    OWN_VALUES,
    WIDE,
    action_body,
    b,
    deposit_body,
    flip,
    h,
    line_body,
    make_case,
    number,
    raw,
    real_cases,
    real_output,
    record_body,
    root_body,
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
    "RootLanded": "RootLanded(bytes32,bytes,uint64)",
    "RootConfirmed": "RootConfirmed(bytes32,uint8)",
    "VotePassed": (
        "VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)"
    ),
    "BackupSwitched": "BackupSwitched(uint64)",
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
    "RootLanded": 704,
    "RootConfirmed": 64,
    "BackupSwitched": 32,
}
# ADR-118 point 1: the length of the event data of VotePassed, by that of its
# action.
VOTE_LENGTHS = {
    **dict.fromkeys((76, 78, 84, 86, 88, 92, 96), 352),
    **dict.fromkeys((97, 98, 104, 108, 128), 384),
    **dict.fromkeys((142, 144), 416),
}
PAY_EXIT_LENGTHS = {"2": 194, "3": 194, "4": 257, "5": 257, "6": 235}
# Where the padding stands in the four events of Padding.PROBES: from, up to
# and not including.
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
# ADR-117 point 2, typed a second time: the ranges that are zero, with both
# ends. The bytes of a code or a number have their values in EveryByte.
ZEROS = {
    "Deposited": ((0, 30), (32, 43), (64, 94), (299, 319)),
    "RootRejected": ((32, 55),),
    "RootVoided": ((32, 55),),
    "RootDelayed": ((32, 62), (64, 94)),
    "PayoutRefused": ((0, 30), (96, 107)),
    "ExitEntry": (
        (32, 62), (96, 115), (128, 151), (160, 183), (192, 203), (224, 235),
        (256, 279), (416, 446),
    ),
    "isSanctioned": ((4, 15),),
    # ADR-118 point 3. VotePassed with an action of 84 bytes.
    "RootLanded": ((32, 62), (64, 87), (96, 125), (692, 703)),
    "RootConfirmed": ((32, 62),),
    "BackupSwitched": ((0, 23),),
    "VotePassed": (
        (0, 30), (32, 62), (64, 94), (96, 123), (128, 151), (160, 183),
        (192, 215), (224, 254), (340, 351),
    ),
}
# In an ExitEntry of kind 4 only, in front of the request number.
ZEROS_OF_KIND_4 = (320, 343)
NUMBER = "deposit-number"
CODE = "unknown-code"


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


def root_message(fields: dict) -> bytes:
    """ADR-101 section 3, with its label: 564 bytes."""
    return raw("0x0501") + root_body(fields)


def root_landed(fields: dict) -> bytes:
    message = root_message(fields)
    return (
        keccak256(message) + number(96, 32) + number(fields["time"], 32)
        + number(564, 32) + message + bytes(12)
    )


def root_confirmed(fields: dict) -> bytes:
    return raw(fields["rootHash"]) + word(raw(fields["watcherSeats"]))


def backup_switched(fields: dict) -> bytes:
    return number(fields["restartNumber"], 32)


def vote_data(action: bytes, fields: dict) -> bytes:
    """The event data around these bytes of an action."""
    return (
        number(224, 32) + word(raw(fields["ownerSeats"]))
        + word(raw(fields["watcherSeats"]))
        + word(raw(fields["validatorSeats"]))
        + number(fields["takesEffectAt"], 32)
        + number(fields["lapsesAt"], 32) + number(fields["endsAt"], 32)
        + number(len(action), 32) + action + bytes(-len(action) % 32)
    )


def vote_passed(fields: dict) -> bytes:
    return vote_data(raw("0x0508") + action_body(fields), fields)


EXPECTED = {
    "RootLanded": root_landed,
    "RootConfirmed": root_confirmed,
    "VotePassed": vote_passed,
    "BackupSwitched": backup_switched,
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
    if name == "VotePassed":
        return VOTE_LENGTHS[ACTIONS[fields["actionCode"]][0]]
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

ROOT_LANDED = {**LABEL_SAMPLES["0x0501"], "time": "1798003600"}
VOTE_VALUES = {
    "ownerSeats": "0x4d", "watcherSeats": "0x11",
    "validatorSeats": "0x000e07ff", "takesEffectAt": "1798110000",
    "lapsesAt": "1798369200", "endsAt": "1798359200",
}


def vote(code: str) -> dict:
    """The input of a VotePassed with this action code."""
    own = OWN_VALUES.get(code, {})
    return {**ACTION_HEAD, "actionCode": code, **own, **VOTE_VALUES}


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
    "RootLanded": ("RootLanded", ROOT_LANDED),
    "RootConfirmed": (
        "RootConfirmed", {"rootHash": ONE, "watcherSeats": "0x0a"},
    ),
    # An action of 84 bytes.
    "VotePassed": ("VotePassed", vote("0x0003")),
    "BackupSwitched": ("BackupSwitched", {"restartNumber": WIDE}),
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
        for probe in (
            "RootLanded", "RootConfirmed", "VotePassed", "BackupSwitched",
        ):
            self.assert_each_field_counts(
                probe, ("interfaceVersion", "actionCode")
            )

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
            # BackupSwitched has only 32 bytes.
            most = 32 if name == "BackupSwitched" else 33
            for missing in (1, 2, most):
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
        for length, reason in (
            (0, "length"),
            (202, "length"),
            (204, "length"),
            # Byte 95 says 203, and byte 94 in front of it is not zero.
            (256 + 203, "padding"),
            (2**256 - 1, "length"),
        ):
            with self.subTest(length):
                faulty = {**fields, "recordLength": str(length)}
                expected = data[:64] + number(length, 32) + data[96:]
                self.assertEqual(len(expected), 320)
                self.assert_refused(reason, name, faulty, expected)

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
            if name == "ExitEntry":
                others -= {63}  # The kind: the next two tests.
            self.assert_no_padding(probe, sorted(others))

    def test_a_changed_kind_of_an_exit_entry(self):
        # Bytes 320 to 343 are zero here, so no kind of the layout finds them.
        name, fields = sample("ExitEntry claim")
        data = exit_entry(fields)
        for kind in (1, 7):
            with self.subTest(kind):
                faulty = {**fields, "changedByte": changed_byte(63, kind)}
                expected = data[:63] + bytes([kind]) + data[64:]
                self.assert_refused("unknown-code", name, faulty, expected)
        for kind in (0, 2, 3, 4, 5, 6):
            with self.subTest(kind):
                faulty = {**fields, "changedByte": changed_byte(63, kind)}
                self.assert_stops(name, faulty)

    def test_a_kind_changed_to_4_in_front_of_other_bytes(self):
        # Read as kind 4, its bytes 320 to 343 have to be zero.
        name, fields = sample("ExitEntry change")
        data = exit_entry(fields)
        faulty = {**fields, "changedByte": changed_byte(63, 4)}

        expected = data[:63] + b"\x04" + data[64:]
        self.assert_refused("padding", name, faulty, expected)

    def test_the_zero_bytes_in_front_of_a_request_number(self):
        name, fields = sample("ExitEntry forced debt")
        data = exit_entry(fields)
        self.assertEqual(data[320:344], bytes(24))
        for at in range(320, 344):
            with self.subTest(at):
                faulty = {**fields, "changedByte": changed_byte(at)}
                expected = data[:at] + b"\x01" + data[at + 1 :]
                self.assert_refused("padding", name, faulty, expected)

        # For every other kind these are free bytes.
        for probe in (
            "ExitEntry change", "ExitEntry claim", "ExitEntry slow debt",
            "ExitEntry late Quick debt", "ExitEntry refund",
            "ExitEntry cancelled",
        ):
            self.assert_no_padding(probe, range(320, 344))

    def test_a_changed_byte_past_the_end(self):
        for name, probe in self.PROBES.items():
            for at in (LENGTHS[name], LENGTHS[name] + 1, 10**30):
                with self.subTest(f"{name} {at}"):
                    _, fields = sample(probe, changedByte=changed_byte(at))
                    self.assert_stops(name, fields)

    def test_a_changed_byte_of_the_other_names(self):
        # Every byte below is zero in the good data or, at 95, the length of
        # the record.
        for probe, rows in (
            (
                "Deposited",
                (
                    (0, "padding"), (32, "padding"), (64, "padding"),
                    (95, "length"), (299, "padding"), (319, "padding"),
                ),
            ),
            ("PayoutRefused 1", ((0, "padding"), (96, "padding"))),
            ("isSanctioned", ((4, "padding"),)),
        ):
            name, fields = sample(probe)
            data = EXPECTED[name](fields)
            for at, reason in rows:
                with self.subTest(f"{name} {at}"):
                    faulty = {**fields, "changedByte": changed_byte(at)}
                    expected = data[:at] + b"\x01" + data[at + 1 :]
                    self.assert_refused(reason, name, faulty, expected)

        # ADR-117 point 2 fixes bytes 0 to 3 of the question as df592f7d.
        name, fields = sample("isSanctioned")
        with self.subTest(f"{name} 0"):
            faulty = {**fields, "changedByte": changed_byte(0, 0x01)}
            expected = bytes.fromhex("01592f7d" + "00" * 12 + "61" * 20)
            self.assert_refused("unknown-code", name, faulty, expected)

    def test_the_deposit_number_of_the_record(self):
        name, fields = sample("Deposited", depositNumber="7")
        data = deposited(fields)
        # 107 is the last byte of the number, and 103 the byte of 2^32.
        for at, value in ((107, 0x00), (103, 0x01)):
            with self.subTest(f"{at} {value}"):
                faulty = {**fields, "changedByte": changed_byte(at, value)}
                expected = data[:at] + bytes([value]) + data[at + 1 :]
                self.assert_refused("deposit-number", name, faulty, expected)


class EveryByte(Probes):
    """ADR-117, byte by byte: a changed value gives the reason of the table,
    and any other byte may have any value.
    """

    SAMPLES = (
        ("Deposited", {"depositNumber": "7"}),
        ("RootRejected", {}),
        ("RootVoided", {}),
        ("RootDelayed", {}),
        ("PayoutRefused 1", {}),
        ("ExitEntry forced debt", {}),
        ("ExitEntry change", {}),
        ("isSanctioned", {}),
        ("RootLanded", {}),
        ("RootConfirmed", {}),
        ("VotePassed", {}),
        ("BackupSwitched", {}),
    )
    # The bytes of a code or a number: values chosen by hand, and the reason.
    CHOSEN = {
        "Deposited": {
            31: dict.fromkeys((0x00, 0x3F, 0x41, 0xC0), "padding"),
            95: dict.fromkeys((0, 202, 204), "length"),
            96: dict.fromkeys((0x00, 0x05, 0x07), CODE),
            97: dict.fromkeys((0x00, 0x02), CODE),
            **{at: {0x01: NUMBER, 0x80: NUMBER} for at in range(100, 104)},
            # Still below 2^32. Read with byte 108 as well, it would not be.
            **{at: {0x01: None, 0xFF: None} for at in range(104, 107)},
            107: {0x00: NUMBER, 0x01: None, 0xFF: None},
            246: {0x00: "version", 0x02: "version"},
        },
        "PayoutRefused 1": {
            31: {0: CODE, 7: CODE, 0x81: CODE, 2: None, 6: None},
        },
        "ExitEntry forced debt": {
            63: {
                1: CODE, 7: CODE, 0x84: CODE,
                0: None, 2: None, 3: None, 5: None, 6: None,
            },
        },
        "ExitEntry change": {
            63: {
                1: CODE, 7: CODE, 0x85: CODE,
                0: None, 2: None, 3: None, 6: None,
                4: "padding",  # Its bytes 320 to 343 are not zero.
            },
        },
        "isSanctioned": {
            at: {0x00: CODE, 0xFF: CODE} for at in range(4)
        },
        "RootLanded": {
            63: dict.fromkeys((0x00, 0x61, 0xE0), "padding"),
            126: dict.fromkeys((0x00, 0x03, 0x82), "length"),
            127: dict.fromkeys((0x00, 0x35, 0xB4), "length"),
        },
        "VotePassed": {
            31: dict.fromkeys((0x00, 0xC0, 0xE1), "padding"),
            # Bits 20 to 31 of the validator map are zero.
            124: {0x01: "seats", 0x80: "seats"},
            125: {0x1E: "seats", 0x8E: "seats", 0x0F: None, 0x06: None},
            255: dict.fromkeys((0x00, 0x3B, 0x4C, 0x55, 0xD4), "length"),
            256: {0x00: CODE, 0x06: CODE, 0x85: CODE},
            257: {0x07: CODE, 0x09: CODE},
            258: {0x00: "version", 0x02: "version"},
            259: {0x01: "version", 0x80: "version"},
            314: {0x01: CODE, 0x80: CODE},
            # 0x0001 has the length of 0x0003, 0x0002 and 0x0008 others.
            315: {
                0x00: CODE, 0x18: CODE, 0x01: None,
                0x02: "length", 0x08: "length",
            },
        },
    }

    def changes(self, probe: str, name: str, data: bytes):
        """Every byte of the data with the values to try and their reasons."""
        ranges = ZEROS[name]
        if probe == "ExitEntry forced debt":
            ranges += (ZEROS_OF_KIND_4,)
        zeros = {at for first, last in ranges for at in range(first, last + 1)}
        chosen = self.CHOSEN.get(probe, {})
        for at in range(len(data)):
            if at in chosen:
                values = chosen[at]
            elif name == "RootLanded" and at < 32:
                values = {
                    data[at] ^ 0x01: "root-hash", data[at] ^ 0x80: "root-hash",
                }
            elif name == "RootLanded" and 128 <= at < 692:
                # One value: each costs a hash of the 564 bytes.
                values = {data[at] ^ 0x01: "root-hash"}
            elif at in zeros:
                values = {0x01: "padding", 0x80: "padding"}
            else:
                values = {data[at] ^ 0x01: None, data[at] ^ 0x80: None}
            for value, reason in values.items():
                self.assertNotEqual(value, data[at], f"{probe} {at}")
                yield at, value, reason

    def test_by_the_reader(self):
        for probe, given in self.SAMPLES:
            name, fields = sample(probe, **given)
            data = EXPECTED[name](fields)
            for at, value, reason in self.changes(probe, name, data):
                with self.subTest(f"{probe} {at} {value}"):
                    faulty = data[:at] + bytes([value]) + data[at + 1 :]

                    self.assertEqual(cases.fault_in(name, faulty), reason)

    def test_by_changed_byte(self):
        """The same through the program, which stops where there is no fault."""
        for probe, given in self.SAMPLES:
            name, fields = sample(probe, **given)
            data = EXPECTED[name](fields)
            for at, value, reason in self.changes(probe, name, data):
                with self.subTest(f"{probe} {at} {value}"):
                    faulty = {**fields, "changedByte": changed_byte(at, value)}
                    if reason is None:
                        self.assert_stops(name, faulty)
                    else:
                        expected = data[:at] + bytes([value]) + data[at + 1 :]
                        self.assert_refused(reason, name, faulty, expected)
            with self.subTest(f"{probe} past the end"):
                past = {**fields, "changedByte": changed_byte(len(data))}
                self.assert_stops(name, past)
            for at in range(len(data)):
                with self.subTest(f"{probe} {at} as it is"):
                    same = {**fields, "changedByte": changed_byte(at, data[at])}
                    self.assert_stops(name, same)

    def test_the_cases_of_the_inputs(self):
        by_id = {case["id"]: case for case in real_cases()}
        changed = [
            case
            for case in by_id.values()
            if case["label"] in NAMES and "changedByte" in case["input"]
        ]
        # Only the cases of ADR-117 have these two reasons.
        self.assertLessEqual(
            {"unknown-code", "version"}, {case["refused"] for case in changed}
        )
        found = {case["id"]: case for case in real_output()}
        for case in changed:
            with self.subTest(case["id"]):
                name, change = case["label"], case["input"]["changedByte"]
                good = by_id[case["madeFrom"]]["input"]
                data = bytearray(EXPECTED[name](good))
                data[int(change["offset"])] = raw(change["value"])[0]
                output = found[case["id"]]

                self.assertEqual(output["refused"], case["refused"])
                self.assertTrue(raw(output["bytes"]) == data, "bytes")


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
        for at, value, reason in (
            (95, 202, "length"),
            (95, 204, "length"),
            (64, 1, "padding"),
            (94, 1, "padding"),
        ):
            with self.subTest(f"{at} {value}"):
                faulty = bytearray(data)
                faulty[at] = value

                found = cases.fault_in("Deposited", bytes(faulty))

                self.assertEqual(found, reason)

    def test_byte_95_is_read_before_the_bytes_in_front_of_it(self):
        data = deposited(SAMPLES["Deposited"][1])
        for at in (64, 94):
            with self.subTest(at):
                faulty = bytearray(data)
                faulty[at], faulty[95] = 1, 202

                found = cases.fault_in("Deposited", bytes(faulty))

                self.assertEqual(found, "length")

    def test_the_deposit_number_is_one_number(self):
        data = deposited(SAMPLES["Deposited"][1])
        for deposit, reason in (
            (0, "deposit-number"),
            (1, None),
            (2**32 - 1, None),
            (2**32, "deposit-number"),
            (2**64 - 1, "deposit-number"),
        ):
            with self.subTest(deposit):
                faulty = data[:100] + number(deposit, 8) + data[108:]

                self.assertEqual(cases.fault_in("Deposited", faulty), reason)

    def test_the_kind_of_an_exit_entry_is_read_from_the_bytes(self):
        for probe, reason in (
            ("ExitEntry forced debt", "padding"),
            ("ExitEntry slow debt", None),
        ):
            faulty = bytearray(exit_entry(SAMPLES[probe][1]))
            faulty[320] = 1
            # The kind that payExit is told says nothing about an event.
            for told in (None, "2", "4"):
                with self.subTest(f"{probe} {told}"):
                    found = cases.fault_in("ExitEntry", bytes(faulty), told)

                    self.assertEqual(found, reason)

    def test_a_bit_for_a_seat_that_does_not_exist(self):
        data = root_delayed(SAMPLES["RootDelayed"][1])
        for at, value in ((63, 0x80), (95, 0x20)):
            with self.subTest(at):
                faulty = data[:at] + bytes([value]) + data[at + 1 :]

                self.assertIsNone(cases.fault_in("RootDelayed", faulty))

    def test_values_that_do_not_fit_together(self):
        # ADR-117 point 5: a reader checks bytes, not sense.
        for what, name, data in (
            (
                "a line ID on a claim",
                "PayoutRefused",
                payout_refused({**REFUSED_PAYOUT, "route": "5"}),
            ),
            (
                "a line ID on a refund",
                "PayoutRefused",
                payout_refused({**REFUSED_PAYOUT, "route": "6"}),
            ),
            (
                "an owner of a slow debt",
                "ExitEntry",
                exit_entry({**DEBT, "owner": b(1, 20)}),
            ),
            (
                "values after a cancelled claim",
                "ExitEntry",
                exit_entry({**ENTRY, "entryKind": "0"}),
            ),
            (
                "no vault",
                "ExitEntry",
                exit_entry({**ENTRY, "vault": "0"}),
            ),
        ):
            with self.subTest(what):
                self.assertIsNone(cases.fault_in(name, data))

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


class RootAndVoteEvents(Probes):
    """ADR-118 points 1 and 3."""

    def test_vote_passed_with_each_code(self):
        for code in ACTIONS:
            with self.subTest(code):
                fields = vote(code)
                data = self.assert_good("VotePassed", fields)

                self.assertEqual(len(data), length_of("VotePassed", fields))
                self.assertTrue(data == vote_passed(fields), "bytes")
                self.assertIsNone(cases.fault_in("VotePassed", data))

    def test_the_length_of_another_code(self):
        lengths = {length for length, _ in ACTIONS.values()}
        self.assertEqual((len(ACTIONS), len(lengths)), (27, 14))
        for code, (own, _) in ACTIONS.items():
            fields = vote(code)
            action = raw("0x0508") + action_body(fields)
            for other in sorted(lengths - {own}):
                # Cut short, or filled up with zeros.
                resized = action[:other].ljust(other, b"\0")
                data = vote_data(resized, fields)
                with self.subTest(f"{code} in {other} bytes"):
                    found = cases.fault_in("VotePassed", data)

                    self.assertEqual(found, "length")
                right = vote_data(action, fields)
                with self.subTest(f"{code} said to have {other} bytes"):
                    faulty = right[:255] + bytes([other]) + right[256:]
                    found = cases.fault_in("VotePassed", faulty)

                    self.assertEqual(found, "length")

    def test_data_too_short_to_hold_a_code(self):
        data = vote_passed(SAMPLES["VotePassed"][1])
        for size in (0, 255, 256, 314, 315, 316):
            with self.subTest(size):
                found = cases.fault_in("VotePassed", data[:size])

                self.assertEqual(found, "length")
        name, fields = sample("VotePassed")
        for size in (0, 315):
            with self.subTest(f"{size} by missingBytes"):
                faulty = {**fields, "missingBytes": str(len(data) - size)}
                self.assert_refused("length", name, faulty, data[:size])

    def test_an_action_too_short_to_hold_a_code(self):
        # Where its code would be, the padding and what follows are zero.
        fields = SAMPLES["VotePassed"][1]
        action = (raw("0x0508") + action_body(fields))[:58]
        data = vote_data(action + b"\0", fields)
        self.assertEqual((len(data), data[255]), (320, 59))

        self.assertEqual(cases.fault_in("VotePassed", data), "length")

    def test_any_byte_of_the_message_with_its_root_hash(self):
        data = root_landed(ROOT_LANDED)
        for at in range(128, 692):
            with self.subTest(at):
                message = bytearray(data[128:692])
                message[at - 128] ^= 0x01
                message = bytes(message)
                changed = keccak256(message) + data[32:128] + message
                changed += data[692:]

                self.assertIsNone(cases.fault_in("RootLanded", changed))

    def test_bits_for_seats_that_do_not_exist(self):
        confirmed = root_confirmed(SAMPLES["RootConfirmed"][1])
        passed = vote_passed(SAMPLES["VotePassed"][1])
        for name, data, at, values in (
            ("RootConfirmed", confirmed, 63, (0x20, 0x40, 0x80, 0xFF)),
            ("VotePassed", passed, 63, (0x80, 0xFF)),
            ("VotePassed", passed, 95, (0x20, 0x40, 0x80, 0xFF)),
        ):
            for value in values:
                with self.subTest(f"{name} {at} {value}"):
                    faulty = data[:at] + bytes([value]) + data[at + 1 :]

                    self.assertIsNone(cases.fault_in(name, faulty))

    def test_values_that_do_not_fit_together(self):
        # ADR-118 point 3: a reader does not judge them.
        for what, name, fields in (
            (
                "a watcher map of 0",
                "RootConfirmed",
                {"rootHash": ONE, "watcherSeats": "0x00"},
            ),
            (
                "an end of a vote that has none",
                "VotePassed",
                {**vote("0x0004"), "endsAt": "1"},
            ),
            (
                "lapsed before it takes effect",
                "VotePassed",
                {**vote("0x0015"), "lapsesAt": "1", "takesEffectAt": "2"},
            ),
            (
                "validator seats where none are needed",
                "VotePassed",
                {**vote("0x0002"), "validatorSeats": "0x000fffff"},
            ),
            (
                "a time that is no block's",
                "RootLanded",
                {**ROOT_LANDED, "time": "0"},
            ),
        ):
            with self.subTest(what):
                data = EXPECTED[name](fields)

                self.assertIsNone(cases.fault_in(name, data))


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

    def test_the_seats_of_a_confirmation_and_of_a_vote(self):
        for probe, field, good, bad in (
            (
                "RootConfirmed",
                "watcherSeats",
                "0x1f",
                ("0x20", "0x40", "0x80"),
            ),
            ("VotePassed", "ownerSeats", "0x7f", ("0x80",)),
            ("VotePassed", "watcherSeats", "0x1f", ("0x20", "0x40", "0x80")),
            (
                "VotePassed",
                "validatorSeats",
                "0x000fffff",
                ("0x00100000", "0x80000000"),
            ),
        ):
            self.assert_limit(probe, field, (good,), bad)

    def test_a_root_hash_given_to_root_landed(self):
        self.assert_good(*sample("RootLanded"))
        self.assert_stops(*sample("RootLanded", rootHash=ONE))

    def test_a_vote_with_a_value_that_would_be_refused(self):
        fields = vote("0x0004")
        self.assert_good("VotePassed", fields)
        for field, value in (
            ("actionCode", "0x0018"),
            ("actionCode", "0x04"),
            ("interfaceVersion", "0x0101"),
        ):
            with self.subTest(f"{field} {value}"):
                self.assert_stops("VotePassed", {**fields, field: value})
        with self.subTest("cancelled code"):
            fields = vote("0x000e")
            self.assert_good("VotePassed", fields)
            self.assert_stops(
                "VotePassed", {**fields, "cancelledActionCode": "0x0018"}
            )
        with self.subTest("own value of another code"):
            self.assert_stops("VotePassed", {**vote("0x0004"), "newFee": "1"})
        with self.subTest("another value of the second event"):
            self.assert_limit("VotePassed", "endsAt", (), (str(2**64),))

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
            # The three calls: ADR-117 fixes no byte of theirs.
            if name in ("refundDeposit", "payExit", "collectDepositFee"):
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
