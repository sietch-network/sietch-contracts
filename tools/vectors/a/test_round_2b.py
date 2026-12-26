"""Tests of the labels of round 2b: the 27 actions and the other messages.

As in test_cases.py, expected bytes are typed from the ADR, and no failure
prints worked-out bytes. The reasons are those of vectors/README.md. 0xff01 is
laid out in SIE-311 rule 16 and not in an ADR.
"""

import copy
import unittest

import cases
from keccak import keccak256
from test_cases import (
    ACTION_HEAD,
    ACTION_SAMPLES,
    ACTIONS,
    LAYOUTS,
    ONE,
    action_body,
    b,
    flip,
    make_case,
    number,
    raw,
    real_output,
    run_cases,
)
from test_round_2a import Probes, places


ZERO_KEY = b(0, 32)
# The labels of this round with one layout each.
MESSAGES = (
    "0x050b", "0x050c", "0x050d", "0x050e", "0xff01", "0xff02", "0xff03",
)
VERSIONED = ("0x0508", "0x050b", "0x050c", "0x050e", "0xff01", "0xff02")
# ADR-101 section 9 and ADR-113 point 4: the codes that do not work at once.
# Only a waiting vote with one of these can be cancelled.
CANCELLABLE = (
    "0x0005", "0x0007", "0x000a", "0x000b", "0x000c", "0x000d", "0x000f",
    "0x0012", "0x0014", "0x0015", "0x0016", "0x0017", "0x0019", "0x001b",
    "0x001c",
)


def samples():
    """(label, fields) of every message of this round, every action included."""
    for label in MESSAGES:
        yield label, LAYOUTS[label][0]
    for fields in ACTION_SAMPLES.values():
        yield "0x0508", fields


def sample(label: str, **changes) -> dict:
    return {**copy.deepcopy(LAYOUTS[label][0]), **changes}


def action(code: str, **changes) -> dict:
    return {**ACTION_SAMPLES[code], **changes}


def listed(*bytes_of: int) -> list:
    return [{"address": b(byte, 20)} for byte in bytes_of]


def name_of(length: int) -> str:
    return b(0x61, length)


def work_out(probes: list) -> list[dict]:
    """Without the command line, which is too slow for this many probes."""
    inputs = {"interfaceVersion": "0x0100", "cases": probes}
    return cases.work_out(inputs)["cases"]


class Messages(Probes):
    def one(self, label: str, fields: dict) -> dict:
        (case,) = work_out([make_case(label, fields)])
        return case

    def assert_stops(self, label: str, fields):
        with self.assertRaisesRegex(cases.Stop, "^case probe: "):
            work_out([make_case(label, fields)])

    def data(self, label: str, fields: dict) -> bytes:
        return raw(self.assert_good(label, fields)["bytes"])


class Actions(Messages):
    def test_each_of_the_27_codes_has_its_own_row(self):
        self.assertEqual(len(ACTIONS), 27)
        for code, (total, _) in ACTIONS.items():
            with self.subTest(code):
                case = self.assert_good("0x0508", action(code))
                data = raw("0x0508") + action_body(action(code))
                digest = keccak256(data)

                self.assertEqual(len(raw(case["bytes"])), total)
                self.assertTrue(raw(case["bytes"]) == data, "bytes")
                self.assertTrue(raw(case["result"]) == digest, "hash")
                signed = b"SIETCH" + raw("0x0508") + digest
                self.assertTrue(raw(case["signed"]) == signed, "signed")

    def test_no_other_code_is_known(self):
        others = [
            code
            for code in (f"0x{number_:04x}" for number_ in range(2**16))
            if code not in ACTIONS
        ]
        probes = [
            make_case("0x0508", {**ACTION_HEAD, "actionCode": code}, code)
            for code in others
        ]

        known = [
            case["id"]
            for case in work_out(probes)
            if case.get("refused") != "unknown-code"
        ]

        self.assertEqual(known, [])

    def test_the_cases_of_the_inputs_have_every_code(self):
        found = {
            case["input"]["actionCode"]
            for case in real_output()
            if case["label"] == "0x0508" and "refused" not in case
        }

        self.assertEqual(found, set(ACTIONS))

    def test_two_actions_that_differ_only_in_the_code(self):
        # The same value at offset 76, under two names.
        for first, second in (
            (("0x0008", "rootHash"), ("0x000f", "newSetHash")),
            (("0x0013", "weiPerCredit"), ("0x001c", "newCap")),
        ):
            with self.subTest(f"{first[0]} {second[0]}"):
                value = ONE if first[0] == "0x0008" else "5000"
                one, two = (
                    self.assert_good("0x0508", action(code, **{name: value}))
                    for code, name in (first, second)
                )
                a, z = raw(one["bytes"]), raw(two["bytes"])

                self.assertTrue(a[:58] == z[:58], "before the code")
                self.assertTrue(a[58:60] != z[58:60], "the code")
                self.assertTrue(a[60:] == z[60:], "after the code")
                for key in ("result", "signed"):
                    self.assertTrue(one[key] != two[key], key)


class Lengths(Messages):
    def test_one_byte_too_short_and_too_long_in_every_hex_field(self):
        every = [(label, fields) for label, (fields, _) in LAYOUTS.items()]
        every += [("0x0508", fields) for fields in ACTION_SAMPLES.values()]
        for label, fields in every:
            for place in places(fields):
                # A network name of another length is a good message.
                if place[-1] == "networkName":
                    continue
                target = fields
                for step in place[:-1]:
                    target = target[step]
                value = target[place[-1]]
                if not value.startswith("0x"):
                    continue
                for wrong in (value[:-2], value + "00"):
                    code = fields.get("actionCode", "")
                    with self.subTest(f"{label} {code} {place} {len(wrong)}"):
                        changed = copy.deepcopy(fields)
                        at = changed
                        for step in place[:-1]:
                            at = at[step]
                        at[place[-1]] = wrong
                        self.assert_refused("length", label, changed)

    def test_a_network_name_of_1_to_255_bytes(self):
        for length in (1, 2, 255):
            with self.subTest(length):
                fields = sample("0xff03", networkName=name_of(length))
                data = self.data("0xff03", fields)

                self.assertEqual(len(data), 5343 + length)
                self.assertTrue(data[2] == length, "the length of the name")
                self.assertTrue(data[3 : 3 + length] == raw(name_of(length)))
        for length in (0, 256, 257):
            with self.subTest(length):
                fields = sample("0xff03", networkName=name_of(length))
                self.assert_refused("length", "0xff03", fields)

    def test_bytes_after_the_last_value_of_an_action(self):
        for code, extra in (
            ("0x0002", b(0x80, 1)),
            ("0x0008", b(0x80, 40)),
            ("0x000f", b(0x80, 8)),
            ("0x001c", b(0, 1)),
        ):
            with self.subTest(f"{code} {extra}"):
                fields = action(code, extraBytes=extra)
                self.assert_refused("length", "0x0508", fields)

    def test_no_bytes_after_the_last_value(self):
        plain = self.assert_good("0x0508", action("0x0008"))
        empty = self.assert_good("0x0508", action("0x0008", extraBytes="0x"))

        self.assertTrue(plain["bytes"] == empty["bytes"], "bytes")


class OneFieldChanged(Messages):
    def test_every_field_is_in_the_bytes_and_the_result(self):
        for label, original in samples():
            before = self.assert_good(label, original)
            for place in places(original):
                name = place[-1]
                # A changed code names another layout.
                if name == "actionCode":
                    continue
                code = original.get("actionCode", "")
                with self.subTest(f"{label} {code} {place}"):
                    fields = copy.deepcopy(original)
                    target = fields
                    for step in place[:-1]:
                        target = target[step]
                    value = target[name]
                    if name == "interfaceVersion":
                        target[name] = flip(value)
                        self.assert_refused("version", label, fields)
                        continue
                    if name in ("fileDate", "dayMade"):
                        target[name] = str(int(value) + 86400)
                    elif value.startswith("0x"):
                        target[name] = flip(value)
                    else:
                        target[name] = str(int(value) + 1)

                    after = self.assert_good(label, fields)

                    for key in ("bytes", "result"):
                        self.assertTrue(before[key] != after[key], key)


class WorkedOutValues(Messages):
    def test_the_numbers_of_additions_and_removals(self):
        for added, removed in ((0, 0), (1, 0), (0, 1), (2, 3)):
            with self.subTest(f"{added} {removed}"):
                fields = sample(
                    "0x050e",
                    additions=listed(*range(1, added + 1)),
                    removals=listed(*range(101, removed + 101)),
                )
                data = self.data("0x050e", fields)

                self.assertEqual(len(data), 116 + 20 * (added + removed))
                counts = number(added, 2) + number(removed, 2)
                self.assertTrue(data[112:116] == counts, "the two numbers")

    def test_the_node_name_is_the_hash_of_the_link_key(self):
        for key in (b(0x01, 2592), b(0x02, 2592)):
            with self.subTest(key[:4]):
                data = self.data("0x050b", sample("0x050b", linkKey=key))
                expected = keccak256(raw("0x0806") + raw(key))

                self.assertTrue(data[92:124] == expected, "the node name")

    def test_at_a_worked_out_value_that_an_input_gives(self):
        for label, name, value in (
            ("0x050b", "nodeName", ONE),
            ("0x050e", "numberOfAdditions", "2"),
            ("0x050e", "numberOfRemovals", "2"),
            ("0xff03", "networkNameLength", "5"),
        ):
            with self.subTest(f"{label} {name}"):
                self.assert_good(label, sample(label))
                self.assert_stops(label, sample(label, **{name: value}))


class Reasons(Messages):
    def test_an_unknown_code(self):
        for code in ("0x0000", "0x0018", "0x001d", "0x0100", "0xffff"):
            with self.subTest(code):
                fields = {**ACTION_HEAD, "actionCode": code}
                self.assert_refused("unknown-code", "0x0508", fields)
                fields = action("0x000e", cancelledActionCode=code)
                self.assert_refused("unknown-code", "0x0508", fields)

    def test_the_key_type_and_the_kind_of_a_test_message(self):
        for label, name, good, bad in (
            ("0xff01", "keyType", ("1", "2"), ("0", "3", "257")),
            ("0xff02", "kind", ("1", "5"), ("0", "6", "257")),
        ):
            for value in good:
                with self.subTest(f"{label} {value}"):
                    self.assert_good(label, sample(label, **{name: value}))
            for value in bad:
                with self.subTest(f"{label} {value}"):
                    fields = sample(label, **{name: value})
                    self.assert_refused("unknown-code", label, fields)

    def test_another_interface_version(self):
        for label in VERSIONED:
            for version in ("0x000a", "0x0101", "0x0000"):
                with self.subTest(f"{label} {version}"):
                    fields = sample(label, interfaceVersion=version)
                    self.assert_refused("version", label, fields)

    def test_an_amount_of_an_action_at_2_96(self):
        for code, name in (
            ("0x0013", "weiPerCredit"),
            ("0x0014", "validatorWeiADay"),
            ("0x0014", "watcherWeiADay"),
            ("0x0014", "archiveWeiADay"),
            ("0x0014", "lineEWeiADay"),
            ("0x001c", "newCap"),
        ):
            with self.subTest(f"{code} {name}"):
                fields = action(code, **{name: str(2**96 - 1)})
                self.assert_good("0x0508", fields)
                fields = action(code, **{name: str(2**96)})
                self.assert_refused("amount", "0x0508", fields)

    def test_addresses_that_do_not_rise(self):
        # Addresses are numbers: the first byte counts the most.
        top_first = [{"address": "0x01" + "ff" * 19}, *listed(0x02)]
        next_to_it = [
            {"address": "0x" + "00" * 19 + "01"},
            {"address": "0x" + "00" * 19 + "02"},
        ]
        for label, name in (
            ("0x050d", "addresses"),
            ("0x050e", "additions"),
            ("0x050e", "removals"),
        ):
            for good in (top_first, next_to_it, listed(1, 2, 3)):
                with self.subTest(f"{label} {name} rising"):
                    self.assert_good(label, sample(label, **{name: good}))
            for bad in (
                top_first[::-1],
                next_to_it[::-1],
                listed(1, 1),
                listed(1, 3, 2),
                listed(2, 1, 3),
            ):
                with self.subTest(f"{label} {name} not rising"):
                    fields = sample(label, **{name: bad})
                    self.assert_refused("order", label, fields)


class Limits(Messages):
    """What ADR-101 rules out and no reason is named for: the run stops."""

    def assert_limit(self, label: str, fields, name: str, good, bad):
        for value in good:
            with self.subTest(f"{label} {name} {value} is good"):
                self.assert_good(label, {**fields, name: value})
        for value in bad:
            with self.subTest(f"{label} {name} {value} stops"):
                self.assert_stops(label, {**fields, name: value})

    def test_the_limits_of_the_messages(self):
        zero_address = b(0, 20)
        low_address = "0x" + "00" * 19 + "01"
        dates = (("0", "86400"), ("1", "43200", "86399", "86401"))
        for label, name, good, bad in (
            ("0x050b", "seat", ("0", "19"), ("20", "65535")),
            ("0x050c", "payAddress", (low_address,), (zero_address,)),
            ("0x050c", "messageNumber", ("1",), ("0",)),
            ("0x050e", "updateNumber", ("1",), ("0",)),
            ("0x050e", "fileDate", *dates),
            ("0x050e", "dayMade", *dates),
            ("0xff03", "networkName", ("0x00", "0x7f"), ("0x80", "0x41c3a9")),
        ):
            self.assert_limit(label, sample(label), name, good, bad)

    def test_the_limits_of_the_actions(self):
        zero_address = b(0, 20)
        low_address = "0x" + "00" * 19 + "01"
        for code, name, good, bad in (
            ("0x000b", "seat", ("0", "6"), ("7", "65535")),
            ("0x000c", "firstSeat", ("0", "4"), ("5", "65535")),
            ("0x000c", "secondSeat", ("0", "4"), ("5", "65534", "65535")),
            (
                "0x0014",
                "paidSeatsMap",
                ("0x00000000", "0x000fffff"),
                ("0x00100000", "0x80000000"),
            ),
            ("0x0016", "token", (low_address,), (zero_address,)),
            ("0x0019", "place", ("0", "4"), ("5", "255")),
            ("0x0019", "newAddress", (zero_address,), ()),
        ):
            self.assert_limit("0x0508", action(code), name, good, bad)

    def test_the_second_watcher_of_a_change_of_one(self):
        fields = action("0x000c", secondSeat="65535", secondNewKey=ZERO_KEY)

        self.assert_good("0x0508", fields)

    def test_only_a_vote_that_waits_can_be_cancelled(self):
        self.assertEqual(len(CANCELLABLE), 15)
        at_once = tuple(code for code in ACTIONS if code not in CANCELLABLE)
        self.assertEqual(len(at_once), 12)

        self.assert_limit(
            "0x0508",
            action("0x000e"),
            "cancelledActionCode",
            CANCELLABLE,
            at_once,
        )

    def test_a_sanctions_oracle_with_one_zero(self):
        nothing = action(
            "0x001b", newOracleContract=b(0, 20), codeHash=ZERO_KEY
        )
        self.assert_good("0x0508", nothing)
        for name, value in (
            ("newOracleContract", b(0, 20)),
            ("codeHash", ZERO_KEY),
        ):
            with self.subTest(name):
                fields = action("0x001b", **{name: value})
                self.assert_stops("0x0508", fields)

    def test_more_addresses_than_their_number_can_say(self):
        many = [{"address": f"0x{n:040x}"} for n in range(2**16)]
        for name, other in (
            ("additions", "removals"),
            ("removals", "additions"),
        ):
            with self.subTest(name):
                self.assert_good("0x050e", sample("0x050e"))
                fields = sample("0x050e", **{name: many, other: []})
                self.assert_stops("0x050e", fields)

    def test_a_number_too_large_for_its_field(self):
        shared = [("chainId", 32), ("generation", 2)]
        action_number = [("actionNumber", 8), ("endDate", 8)]
        numbers = [
            ("0x0508", action("0x0002"), *entry)
            for entry in shared + action_number
        ]
        numbers += [
            ("0x0508", action(code), name, width)
            for code, name, width in (
                ("0x0001", "lengthInSeconds", 8),
                ("0x0003", "holdActionNumber", 8),
                ("0x0009", "currentRestartNumber", 8),
                ("0x0009", "currentQuickNumber", 8),
                ("0x000a", "newGeneration", 2),
                ("0x000e", "cancelledActionNumber", 8),
                ("0x0012", "newFee", 2),
                ("0x0016", "tokenAmount", 32),
                ("0x001a", "updateNumber", 8),
            )
        ]
        numbers += [
            (label, sample(label), name, width)
            for label, name, width in (
                ("0x050b", "chainId", 32),
                ("0x050b", "generation", 2),
                ("0x050c", "chainId", 32),
                ("0x050c", "generation", 2),
                ("0x050e", "chainId", 32),
                ("0xff01", "chainId", 32),
                ("0xff01", "seat", 2),
                ("0xff01", "date", 8),
            )
        ]
        for label, fields, name, width in numbers:
            largest = str(256**width - 1)
            self.assert_limit(
                label, fields, name, ("0", largest), (str(256**width),)
            )
        for label, name in (
            ("0x050c", "messageNumber"),
            ("0x050e", "updateNumber"),
        ):
            largest = str(2**64 - 1)
            self.assert_limit(
                label, sample(label), name, (largest,), (str(2**64),)
            )


class Names(Messages):
    def test_a_stop_at_a_limit_writes_nothing(self):
        # The good case before it shows that nothing is written early.
        good = make_case("0x0102", {"spendSecret": ONE}, "good")
        bad = make_case("0x050b", sample("0x050b", seat="20"))

        code, stdout, stderr, written = run_cases([good, bad])

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, "written")
        self.assertTrue(stderr.startswith("stopped: case probe: "), stderr)

    def test_at_a_field_name_it_does_not_know_or_misses(self):
        for label, fields in samples():
            code = fields.get("actionCode", "")
            with self.subTest(f"{label} {code} unknown"):
                self.assert_good(label, fields)
                self.assert_stops(label, {**fields, "surprise": "1"})
            for name in fields:
                with self.subTest(f"{label} {code} without {name}"):
                    less = {k: v for k, v in fields.items() if k != name}
                    self.assert_stops(label, less)

    def test_at_a_field_of_another_action_code(self):
        own = {}
        for fields in ACTION_SAMPLES.values():
            own |= {k: v for k, v in fields.items() if k not in ACTION_HEAD}
        del own["actionCode"]
        for code, fields in ACTION_SAMPLES.items():
            self.assert_good("0x0508", fields)
            for name in own.keys() - fields.keys():
                with self.subTest(f"{code} with {name}"):
                    self.assert_stops("0x0508", {**fields, name: own[name]})

    def test_at_an_own_value_beside_an_unknown_code(self):
        fields = action("0x0008", actionCode="0x0018")

        self.assert_stops("0x0508", fields)

    def test_at_an_unknown_name_beside_a_code_of_another_length(self):
        fields = action("0x0008", actionCode="0x08")
        self.assert_refused("length", "0x0508", fields)

        self.assert_stops("0x0508", {**fields, "surprise": "1"})

    def test_at_a_code_that_is_not_hex(self):
        self.assert_good("0x0508", action("0x0002"))
        for code in ("2", 2, ["0x0002"], None):
            with self.subTest(repr(code)):
                fields = action("0x0002", actionCode=code)
                self.assert_stops("0x0508", fields)

    def test_at_extra_bytes_that_are_not_hex(self):
        self.assert_good("0x0508", action("0x0002", extraBytes="0x"))

        self.assert_stops("0x0508", action("0x0002", extraBytes="80"))

    def test_at_extra_bytes_in_another_label(self):
        for label, (fields, _) in LAYOUTS.items():
            if label == "0x0508":
                continue
            with self.subTest(label):
                self.assertIn("result", self.one(label, fields))
                self.assert_stops(label, {**fields, "extraBytes": "0x00"})

    def test_at_a_field_name_inside_a_list(self):
        for label, name in (
            ("0x050d", "addresses"),
            ("0x050e", "additions"),
            ("0x050e", "removals"),
        ):
            self.assert_good(label, sample(label))
            extra = sample(label)
            extra[name][-1]["surprise"] = "1"
            missing = sample(label)
            missing[name] = [*listed(1), {}]
            # The unknown name stops, whatever an earlier entry would refuse.
            late = sample(label)
            late[name] = [{"address": "0x"}, *extra[name]]
            for what, fields in (
                ("unknown", extra),
                ("missing", missing),
                ("behind a refused value", late),
                ("no object", sample(label, **{name: [[]]})),
                ("no list", sample(label, **{name: {}})),
            ):
                with self.subTest(f"{label} {name} {what}"):
                    self.assert_stops(label, fields)

    def test_at_a_label_that_is_only_hashed_inside_a_message(self):
        self.assert_good("0x050b", sample("0x050b"))

        self.assert_stops("0x0806", {"linkKey": sample("0x050b")["linkKey"]})


if __name__ == "__main__":
    unittest.main()
