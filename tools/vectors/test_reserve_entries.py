"""Checks vectors/reserve-entries.json: whole entries of the SIETCH reserves, each a message,
a map of 1 byte and the SLH-DSA signatures behind it, and their refused forms (SIE-558).

The sizes, the rule for where an entry ends and the two kinds of refusal are those of ADR-113
point 3. test/ReserveEntryVectors.t.sol checks the signatures and the faults.
"""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import check


TOOLS = Path(__file__).resolve().parent
VECTORS = TOOLS.parents[1] / "vectors"
FILE = "reserve-entries.json"
PROGRAMS = {
    "A": [sys.executable, "-B", str(TOOLS / "a" / "main.py")],
    "B": ["node", str(TOOLS / "b" / "main.ts")],
}

HEX = re.compile(r"0x(?:[0-9a-f]{2})*")
DECIMAL = re.compile(r"0|[1-9][0-9]*")

PAYMENT, NEW_KEYS, FEE_RATE = "0x050f", "0x0510", "0x0511"
# Bytes of a message with a fixed length, of the head of every message, and of a signature.
MESSAGE_BYTES = {PAYMENT: 198, FEE_RATE: 100}
HEAD = 88
SIGNATURE = 7856
SIETCH = b"SIETCH".hex()

PAYMENT_3_OF_5 = "reserve-chain-1-payment"
PAYMENT_2_OF_3 = "reserve-payment"
FEE_RATE_AFTER_IT = "reserve-chain-2-fee-rate"
PUBLISHED_NEW_KEYS = "reserve-chain-3-new-keys"

# M, N and the 16 bytes that start each key of a reserve. A public key starts with the
# PK.seed of FIPS 205, which is the end of the 48-byte seed that SOURCES.md names.
RESERVES = {"0": (3, 5, range(0x50, 0x60)), "258": (2, 3, range(0x80, 0x90))}
NEW_KEY_START = range(0xB0, 0xC0)
NEW_KEY_COUNT = 6


def places(message: str, *signers: int) -> list[str]:
    return [f"{message}-place-{place}" for place in signers]


def new_keys(message: str, count: int) -> list[str]:
    return [f"{message}-new-key-{number}" for number in range(count)]


def entry(name, reserve, label, message, in_map, signatures, fault=None, made_from=None):
    own = message.startswith("new-keys-")
    fields = {"id": name, "reserve": reserve, "label": label}
    fields["message" if own else "messageCase"] = message
    fields["map"] = "0x" + bytes([sum(1 << place for place in in_map)]).hex()
    fields["signatures"] = signatures
    if fault:
        fields |= {"refused": fault[0], "failure": fault[1], "madeFrom": made_from}
    return fields


SEATS = ("seats", "invalid")
WRONG_SIGNATURE = ("signature", "invalid")
KEY_COUNT = ("key-count", "invalid")
LENGTH = ("length", "undecodable")

P = PAYMENT_3_OF_5
FIRST = "payment-3-of-5"
KEYS = "new-keys-3-of-5"
# The signature of place 0 of reserve 0 over the hash of the first payment under `0x0511`.
OTHER_LABEL = f"{P}-place-0-label-0511"

# The four good entries and then the eleven refused ones: those of SIE-558 in the order of its
# table, and last that of SIE-668. Without `messageHash`, which the tests below compare with the messages.
ENTRIES = [
    entry(FIRST, "0", PAYMENT, P, [0, 2, 4], places(P, 0, 2, 4)),
    entry("payment-3-of-5-other-signers", "0", PAYMENT, P, [1, 2, 3], places(P, 1, 2, 3)),
    entry("payment-2-of-3", "258", PAYMENT, PAYMENT_2_OF_3, [0, 2], places(PAYMENT_2_OF_3, 0, 2)),
    entry(
        KEYS, "0", NEW_KEYS, "new-keys-5", [0, 2, 4],
        places("new-keys-5", 0, 2, 4) + new_keys("new-keys-5", 5),
    ),
    entry("payment-3-of-5-one-fewer", "0", PAYMENT, P, [0, 4], places(P, 0, 4), SEATS, FIRST),
    entry(
        "payment-3-of-5-one-more", "0", PAYMENT, P, [0, 1, 2, 4], places(P, 0, 1, 2, 4),
        SEATS, FIRST,
    ),
    entry("payment-3-of-5-bit-5", "0", PAYMENT, P, [0, 2, 5], places(P, 0, 2, 4), SEATS, FIRST),
    entry(
        "payment-3-of-5-swapped", "0", PAYMENT, P, [0, 2, 4], places(P, 2, 0, 4),
        WRONG_SIGNATURE, FIRST,
    ),
    entry(
        "payment-3-of-5-other-label", "0", PAYMENT, P, [0, 2, 4],
        [OTHER_LABEL] + places(P, 2, 4), WRONG_SIGNATURE, FIRST,
    ),
    entry(
        "new-keys-4-keys", "0", NEW_KEYS, "new-keys-4", [0, 2, 4],
        places("new-keys-4", 0, 2, 4) + new_keys("new-keys-4", 4), KEY_COUNT, KEYS,
    ),
    entry(
        "new-keys-6-keys", "0", NEW_KEYS, "new-keys-6", [0, 2, 4],
        places("new-keys-6", 0, 2, 4) + new_keys("new-keys-6", 6), KEY_COUNT, KEYS,
    ),
    entry(
        "payment-3-of-5-signature-missing", "0", PAYMENT, P, [0, 2, 4], places(P, 0, 2),
        LENGTH, FIRST,
    ),
    entry(
        "payment-3-of-5-signature-extra", "0", PAYMENT, P, [0, 2, 4], places(P, 0, 2, 4, 4),
        LENGTH, FIRST,
    ),
    entry(
        "new-keys-signature-missing", "0", NEW_KEYS, "new-keys-5", [0, 2, 4],
        places("new-keys-5", 0, 2, 4) + new_keys("new-keys-5", 4), LENGTH, KEYS,
    ),
    entry(
        "new-keys-3-of-5-new-keys-swapped", "0", NEW_KEYS, "new-keys-5", [0, 2, 4],
        places("new-keys-5", 0, 2, 4)
        + [f"new-keys-5-new-key-{number}" for number in (1, 0, 2, 3, 4)],
        WRONG_SIGNATURE, KEYS,
    ),
]

# The bytes of a whole entry: ADR-113 point 3, "Size of one entry in a block", and for the
# lists of 4 and 6 keys its formula 90 + 32 N + 7,856 (M + N).
ENTRY_BYTES = {
    FIRST: 23767,
    "payment-3-of-5-other-signers": 23767,
    "payment-2-of-3": 15911,
    KEYS: 63098,
    "new-keys-4-keys": 55210,
    "new-keys-6-keys": 70986,
    "new-keys-3-of-5-new-keys-swapped": 63098,
}

# Who signs what, in the order of the file: the message, its label, the reserve, the places
# of that reserve and the number of new keys.
SIGNED = [
    (P, PAYMENT, "0", range(5), 0),
    (PAYMENT_2_OF_3, PAYMENT, "258", (0, 2), 0),
    ("new-keys-4", NEW_KEYS, "0", (0, 2, 4), 4),
    ("new-keys-5", NEW_KEYS, "0", (0, 2, 4), 5),
    ("new-keys-6", NEW_KEYS, "0", (0, 2, 4), 6),
]


def raw(value: str) -> bytes:
    return bytes.fromhex(value[2:])


def end_of_entry(data: bytes) -> int | None:
    """Where the entry at the start of `data` ends, as "Where an entry ends" of ADR-113 says.

    From the label, for 0x0510 the number of keys at offset 88, and all 8 bits of the map.
    None if the label is none of the three or the bytes run out. It judges no value.
    """
    label = "0x" + data[:2].hex()
    keys = 0
    if label in MESSAGE_BYTES:
        message = MESSAGE_BYTES[label]
    elif label == NEW_KEYS and len(data) > HEAD:
        keys = data[HEAD]
        message = HEAD + 1 + 32 * keys
    else:
        return None
    if len(data) <= message:
        return None
    end = message + 1 + SIGNATURE * (data[message].bit_count() + keys)
    return end if end <= len(data) else None


class TheDecoder(unittest.TestCase):
    """The decoder of these tests on made-up bytes, so that it is known to refuse."""

    def whole(self, label: str, in_map: int, signatures: int, keys: int | None = None) -> bytes:
        message = raw(label) + bytes(HEAD - 2)
        if keys is None:
            message += bytes(MESSAGE_BYTES[label] - HEAD)
        else:
            message += bytes([keys]) + bytes(32 * keys)
        return message + bytes([in_map]) + bytes(SIGNATURE * signatures)

    def test_an_entry_ends_behind_one_signature_for_each_of_the_8_bits_of_its_map(self):
        for in_map, signatures in ((0x00, 0), (0x15, 3), (0x80, 1), (0xFF, 8)):
            for label, fixed in ((PAYMENT, 199), (FEE_RATE, 101)):
                with self.subTest(label=label, map=in_map):
                    data = self.whole(label, in_map, signatures)
                    self.assertEqual(len(data), fixed + SIGNATURE * signatures)
                    self.assertEqual(end_of_entry(data), len(data))
                    self.assertEqual(end_of_entry(data + b"\x00"), len(data))
                    self.assertIsNone(end_of_entry(data[:-1]))

    def test_a_list_of_keys_ends_behind_one_more_signature_for_each_key_it_names(self):
        for keys in (0, 4, 5, 6, 255):
            with self.subTest(keys=keys):
                data = self.whole(NEW_KEYS, 0x15, 3 + keys, keys)
                self.assertEqual(len(data), 90 + 32 * keys + SIGNATURE * (3 + keys))
                self.assertEqual(end_of_entry(data), len(data))
                self.assertIsNone(end_of_entry(data[:-1]))

    def test_another_label_and_bytes_that_end_before_the_map_have_no_end(self):
        self.assertIsNone(end_of_entry(self.whole("0x050a", 0, 0, 0)))
        self.assertIsNone(end_of_entry(self.whole("0x0512", 0, 0, 0)))
        self.assertIsNone(end_of_entry(self.whole(PAYMENT, 0, 0)[:-1]))
        self.assertIsNone(end_of_entry(self.whole(NEW_KEYS, 0, 5, 5)[:HEAD]))
        self.assertIsNone(end_of_entry(b""))


class TheFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (VECTORS / FILE).read_bytes()
        cls.file = check.parse(cls.text, FILE)
        published = check.read(VECTORS, check.PUBLISHED)["cases"]
        cls.published = {case["id"]: case for case in published}

    def part(self, name: str) -> dict:
        """One list of the file by the `id` of its objects."""
        return {held["id"]: held for held in self.file[name]}

    def message_of(self, held: dict) -> dict:
        """The message of an entry: a published case, or one of the file's own."""
        if "messageCase" in held:
            return self.published[held["messageCase"]]
        return self.part("messages")[held["message"]]

    def whole(self, held: dict) -> bytes:
        """An entry as it stands in a block: the message, the map, the signatures."""
        signatures = self.part("signatures")
        block = b"".join(raw(signatures[name]["signature"]) for name in held["signatures"])
        return raw(self.message_of(held)["bytes"]) + raw(held["map"]) + block

    # ---- Form

    def test_the_file_is_json_with_an_indent_of_2_and_a_final_newline(self):
        self.assertEqual(self.text, (json.dumps(self.file, indent=2) + "\n").encode())
        self.assertEqual(
            list(self.file), ["reserves", "keys", "messages", "signatures", "entries"]
        )

    def test_no_value_is_a_json_number_a_boolean_or_null(self):
        def leaves(value):
            if isinstance(value, dict):
                for held in value.values():
                    yield from leaves(held)
            elif isinstance(value, list):
                for held in value:
                    yield from leaves(held)
            else:
                yield value

        found = list(leaves(self.file))
        self.assertGreater(len(found), 300)
        self.assertEqual([value for value in found if not isinstance(value, str)], [])

    def assert_forms(self, held: dict, hex_lengths: dict, decimal=(), text=(), others=()):
        """`held` has exactly these fields: hex of the given bytes, decimal text, text, and
        others that the caller checks."""
        name_of = held.get("id")
        self.assertEqual(sorted(held), sorted([*hex_lengths, *decimal, *text, *others]), name_of)
        for name, length in hex_lengths.items():
            self.assertTrue(HEX.fullmatch(held[name]), (name_of, name))
            self.assertEqual(len(raw(held[name])), length, (name_of, name))
        for name in decimal:
            self.assertTrue(DECIMAL.fullmatch(held[name]), (name_of, name))
        for name in text:
            self.assertIsInstance(held[name], str, (name_of, name))
            self.assertNotEqual(held[name], "", (name_of, name))

    def test_every_object_has_its_fields_in_their_forms(self):
        for reserve in self.file["reserves"]:
            self.assert_forms(reserve, {}, ("m", "n", "reserve"), others=("keys",))
        for key in self.file["keys"]:
            self.assert_forms(key, {"slhDsaKey": 32}, text=("id",))
        for message in self.file["messages"]:
            keys = len(message["input"]["newKeys"])
            lengths = {"label": 2, "bytes": HEAD + 1 + 32 * keys, "result": 32, "signed": 40}
            self.assert_forms(message, lengths, text=("id",), others=("input",))
        for signature in self.file["signatures"]:
            lengths = {"label": 2, "messageHash": 32, "message": 40, "signature": SIGNATURE}
            self.assert_forms(signature, lengths, text=("id", "key"))
        for held in self.file["entries"]:
            refused = ("refused", "failure", "madeFrom") if "refused" in held else ()
            named = "messageCase" if "messageCase" in held else "message"
            self.assert_forms(
                held,
                {"label": 2, "messageHash": 32, "map": 1},
                ("reserve",),
                ("id", named, *refused),
                ("signatures",),
            )

    def test_ids_keys_and_signatures_stand_once(self):
        names = [held["id"] for part in self.file.values() for held in part if "id" in held]
        self.assertEqual(len(names), 14 + 3 + 32 + 15)
        self.assertEqual(len(set(names)), len(names))
        # An entry names a published case or a message of this file, so no id is both.
        self.assertEqual(set(names) & set(self.published), set())

        keys = [key["slhDsaKey"] for key in self.file["keys"]]
        self.assertEqual(len(set(keys)), 14)
        signatures = [signature["signature"] for signature in self.file["signatures"]]
        self.assertEqual(len(set(signatures)), 32)
        reserves = [reserve["reserve"] for reserve in self.file["reserves"]]
        self.assertEqual(len(set(reserves)), len(reserves))

    # ---- Reserves and keys

    def test_the_two_reserves_have_their_m_and_n_and_the_keys_of_their_places(self):
        self.assertEqual([reserve["reserve"] for reserve in self.file["reserves"]], list(RESERVES))
        keys = self.part("keys")
        for reserve in self.file["reserves"]:
            number = reserve["reserve"]
            needed, count, start = RESERVES[number]
            self.assertEqual((reserve["m"], reserve["n"]), (str(needed), str(count)))
            self.assertEqual(
                reserve["keys"], [f"reserve-{number}-place-{place}" for place in range(count)]
            )
            for name in reserve["keys"]:
                self.assertEqual(raw(keys[name]["slhDsaKey"])[:16], bytes(start), name)

    def test_the_keys_are_those_of_the_two_reserves_and_then_the_six_new_ones(self):
        new = [f"new-key-{number}" for number in range(NEW_KEY_COUNT)]
        of_reserves = [name for reserve in self.file["reserves"] for name in reserve["keys"]]
        self.assertEqual([key["id"] for key in self.file["keys"]], of_reserves + new)
        keys = self.part("keys")
        for name in new:
            self.assertEqual(raw(keys[name]["slhDsaKey"])[:16], bytes(NEW_KEY_START), name)

    # ---- Messages

    def test_both_programs_work_out_the_bytes_hash_and_signed_bytes_of_the_own_messages(self):
        messages = self.file["messages"]
        self.assertEqual(
            [message["id"] for message in messages], ["new-keys-4", "new-keys-5", "new-keys-6"]
        )
        given = [{name: message[name] for name in ("id", "label", "input")} for message in messages]
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "labels.json").write_bytes((VECTORS / "labels.json").read_bytes())
            (folder / "inputs.json").write_text(
                json.dumps({"interfaceVersion": check.INTERFACE_VERSION, "cases": given})
            )
            for name, command in PROGRAMS.items():
                with self.subTest(program=name):
                    output = folder / f"{name}.json"
                    done = subprocess.run([*command, str(output), temporary], capture_output=True)
                    self.assertEqual(done.returncode, 0, f"program {name} stopped")
                    worked = json.loads(output.read_bytes())["cases"]
                    self.assertEqual(len(worked), 3)
                    for case, message in zip(worked, messages):
                        self.assertEqual(
                            list(case), ["id", "label", "input", "bytes", "result", "signed"]
                        )
                        self.assertEqual(case, message, message["id"])

    def test_the_own_messages_are_the_published_key_list_with_the_first_4_5_and_6_new_keys(self):
        keys = self.part("keys")
        new = [keys[f"new-key-{number}"]["slhDsaKey"] for number in range(NEW_KEY_COUNT)]
        published = next(
            case for case in check.read(VECTORS, check.INPUTS)["cases"]
            if case["id"] == PUBLISHED_NEW_KEYS
        )
        head = raw(self.published[PUBLISHED_NEW_KEYS]["bytes"])[:HEAD]
        fee_rate = self.published[FEE_RATE_AFTER_IT]
        self.assertEqual(fee_rate["label"], FEE_RATE)
        for message, count in zip(self.file["messages"], (4, 5, 6), strict=True):
            with self.subTest(message=message["id"]):
                self.assertEqual(message["id"], f"new-keys-{count}")
                self.assertEqual(message["label"], NEW_KEYS)
                wanted = {**published["input"], "newKeys": [{"key": key} for key in new[:count]]}
                self.assertEqual(message["input"], wanted)
                own = raw(message["bytes"])
                listed = b"".join(raw(key) for key in new[:count])
                self.assertEqual(own, head + bytes([count]) + listed)
                # Each one is number 3 of reserve 0 and names the published number 2.
                self.assertEqual(own[38:48], bytes(9) + b"\x03")
                self.assertEqual(own[48:80], raw(fee_rate["result"]))
                self.assertEqual(message["signed"], "0x" + SIETCH + "0510" + message["result"][2:])

    def test_each_entry_names_the_label_and_the_hash_of_a_message_of_its_reserve(self):
        for held in self.file["entries"]:
            with self.subTest(entry=held["id"]):
                message = self.message_of(held)
                self.assertEqual(held["label"], message["label"])
                self.assertEqual(held["messageHash"], message["result"])
                self.assertEqual(
                    message["signed"], "0x" + SIETCH + held["label"][2:] + held["messageHash"][2:]
                )
                number = int.from_bytes(raw(message["bytes"])[38:40], "big")
                self.assertEqual(held["reserve"], str(number))

    def test_the_published_fee_rate_names_the_hash_of_the_payment_of_both_sets_of_signers(self):
        before = raw(self.published[FEE_RATE_AFTER_IT]["bytes"])[48:80]
        self.assertEqual(before, raw(self.published[PAYMENT_3_OF_5]["result"]))
        entries = self.part("entries")
        for name in (FIRST, "payment-3-of-5-other-signers"):
            self.assertEqual(entries[name]["messageCase"], PAYMENT_3_OF_5)
            self.assertEqual(raw(entries[name]["messageHash"]), before, name)
        other = entries["payment-3-of-5-other-signers"]
        self.assertNotEqual(entries[FIRST]["signatures"], other["signatures"])

    # ---- Signatures

    def test_the_signatures_are_those_of_the_issue_each_over_the_40_signed_bytes(self):
        wanted = []
        for message, label, reserve, signers, new in SIGNED:
            result = self.message_of(
                {"message": message} if label == NEW_KEYS else {"messageCase": message}
            )["result"]
            wanted += [
                (f"{message}-place-{place}", f"reserve-{reserve}-place-{place}", label, result)
                for place in signers
            ]
            wanted += [
                (f"{message}-new-key-{number}", f"new-key-{number}", label, result)
                for number in range(new)
            ]
            if message == P:
                wanted.append((OTHER_LABEL, "reserve-0-place-0", FEE_RATE, result))
        found = [
            (held["id"], held["key"], held["label"], held["messageHash"])
            for held in self.file["signatures"]
        ]
        self.assertEqual(found, wanted)
        self.assertEqual(len(found), 32)
        for held in self.file["signatures"]:
            self.assertEqual(
                held["message"], "0x" + SIETCH + held["label"][2:] + held["messageHash"][2:]
            )

    # ---- Entries

    def test_the_entries_are_those_of_the_issue_in_its_order(self):
        found = [
            {name: value for name, value in held.items() if name != "messageHash"}
            for held in self.file["entries"]
        ]
        self.assertEqual([held["id"] for held in found], [held["id"] for held in ENTRIES])
        for held, wanted in zip(found, ENTRIES):
            self.assertEqual(held, wanted, wanted["id"])
        self.assertEqual(len([held for held in found if "refused" not in held]), 4)
        self.assertEqual(len([held for held in found if "refused" in held]), 11)

    def test_each_whole_entry_has_the_bytes_that_the_adr_gives_its_size(self):
        entries = self.part("entries")
        good = [held["id"] for held in self.file["entries"] if "refused" not in held]
        self.assertEqual(good, list(ENTRY_BYTES)[:4])
        for name, length in ENTRY_BYTES.items():
            self.assertEqual(len(self.whole(entries[name])), length, name)

    def test_the_decoder_reads_good_and_invalid_entries_to_their_last_byte_and_no_other(self):
        kinds = []
        for held in self.file["entries"]:
            with self.subTest(entry=held["id"]):
                data = self.whole(held)
                kind = held.get("failure", "good")
                kinds.append(kind)
                if kind == "undecodable":
                    self.assertNotEqual(end_of_entry(data), len(data))
                else:
                    self.assertEqual(end_of_entry(data), len(data))
        self.assertEqual(
            {kind: kinds.count(kind) for kind in kinds},
            {"good": 4, "invalid": 8, "undecodable": 3},
        )


if __name__ == "__main__":
    unittest.main()
