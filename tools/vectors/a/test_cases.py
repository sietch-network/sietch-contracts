"""Tests of the run that works out the cases.

The layouts here are typed from the interface, a second time and on their own.
A failure names the case or label and prints no worked-out bytes: CI logs are
public.
"""

import contextlib
import copy
import functools
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import main
from keccak import keccak256
from table import LABELS
from test_a import FOLDER, copy_folder


VECTORS = FOLDER.parents[2] / "vectors"
ZERO = bytes(32)

NODE_LABELS = (
    "0x0104", "0x0202", "0x0402", "0x0404", "0x0406", "0x0408", "0x040a",
)
ROUND_LABELS = NODE_LABELS + (
    "0x0101", "0x0102", "0x0103", "0x0105", "0x0106", "0x0107", "0x0108",
    "0x0201", "0x0401", "0x0403", "0x0405", "0x0407", "0x0409",
    "0x0901", "0x0902", "0x0903", "0x0911",
    "0x0702",
    "0x0701", "0x0803", "0x0806",
    "0x0801", "0x0802",
    "0x0301", "0x0302", "0x0303", "0x0304", "0x0501", "0x0502", "0x0503",
    "0x0504", "0x0505", "0x0506", "0x0507", "0x0509", "0x0601", "0x0602",
    "0x0508", "0x050b", "0x050c", "0x050d", "0x050e",
    "0x050f", "0x0510", "0x0511",
    "0xff01", "0xff02", "0xff03",
)
# Their layouts are typed in test_transactions.py, and not in LAYOUTS.
TRANSACTION_LABELS = ("0x0801", "0x0802")
# Their layouts are typed in test_posted_data.py.
POSTED_DATA_LABELS = ("0x0701", "0x0803", "0x0806")
# ADR-113 point 3: the three messages of a SIETCH reserve.
RESERVE_LABELS = ("0x050f", "0x0510", "0x0511")
# ADR-101 section 9: the messages that are signed.
SIGNED_LABELS = (
    "0x0501", "0x0502", "0x0504", "0x0505", "0x0506", "0x0507", "0x0509",
    "0x0508", "0x050b", "0x050c", "0x050e", "0x050f", "0x0510", "0x0511",
    "0xff01", "0xff02",
)
LEVELS = {
    "0x0104": 17,
    "0x0202": 8,
    "0x0402": 128,
    "0x0404": 128,
    "0x0406": 11,
    "0x0408": 7,
    "0x040a": 16,
}


# ADR-101 section 10, ADR-118, ADR-119 and ADR-122: what has cases and no
# label number.
EVENT_NAMES = (
    "Deposited", "RootRejected", "RootVoided", "RootDelayed", "PayoutRefused",
    "ExitEntry", "RootLanded", "RootConfirmed", "VotePassed", "BackupSwitched",
    "QuickLanded", "Paid", "ForcedRevealed", "ExitRevealed",
    "RequestReopened", "ValidatorChangeScheduled", "ClosingStarted",
    "DataPosted", "RootFinished", "QuickRejected", "PaymentFailed",
    "Sealed", "KeyTakenOver", "VoteEnded", "ExitOpened", "PayAddressSet",
    "ListCreated", "ListUpdated",
)
NAMES = EVENT_NAMES + (
    "isSanctioned", "refundDeposit", "payExit", "collectDepositFee",
)


def h(byte: int) -> str:
    """32 bytes of one value, in the form of the inputs."""
    return "0x" + f"{byte:02x}" * 32


def raw(text: str) -> bytes:
    return bytes.fromhex(text[2:])


def number(value, width: int) -> bytes:
    return int(value).to_bytes(width, "big")


def read(name: str):
    return json.loads((VECTORS / name).read_text())


def real_cases() -> list[dict]:
    """The cases of inputs.json, then those that wait in the other files.

    A waiting file is gone once its cases have moved to the end of inputs.json.
    """
    cases = read("inputs.json")["cases"]
    for name in (
        "inputs-next.json",
        "inputs-transactions.json",
        "inputs-round-2b.json",
        "inputs-events-calls.json",
        "inputs-strict-events.json",
        "inputs-reserves.json",
        "inputs-blob-chain.json",
        "inputs-root-vote-events.json",
        "inputs-payment-events.json",
        "inputs-last-events.json",
        "inputs-posted-data.json",
    ):
        if (VECTORS / name).exists():
            cases += read(name)["cases"]
    return cases


def real_case(case_id: str) -> dict:
    (found,) = [case for case in real_cases() if case["id"] == case_id]
    return found


def make_case(label: str, fields: dict, case_id: str = "probe") -> dict:
    return {"id": case_id, "label": label, "input": fields}


def run(arguments: list) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main.main([str(argument) for argument in arguments])
    return code, stdout.getvalue(), stderr.getvalue()


def run_texts(labels: str, inputs: str) -> tuple[int, str, str, str | None]:
    """Run on a folder with these two files. The last item is the output."""
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        (folder / "labels.json").write_text(labels)
        (folder / "inputs.json").write_text(inputs)
        output = folder / "output.json"
        code, stdout, stderr = run([output, folder])
        written = output.read_text() if output.exists() else None
        left = sorted(path.name for path in folder.iterdir())
    expected = ["inputs.json", "labels.json"]
    if written is not None:
        expected.append("output.json")
    assert left == expected, left
    return code, stdout, stderr, written


def run_cases(cases: list, labels: list | None = None, version: str = "0x0100"):
    return run_texts(
        json.dumps(read("labels.json") if labels is None else labels),
        json.dumps({"interfaceVersion": version, "cases": cases}),
    )


def work_out(cases: list) -> list[dict]:
    code, _, stderr, written = run_cases(cases)
    assert (code, stderr) == (0, ""), stderr
    return json.loads(written)["cases"]


@functools.cache
def real_run() -> tuple[str, str]:
    """Standard output and output file of one run on all the real cases."""
    code, stdout, stderr, written = run_cases(real_cases())
    assert (code, stderr) == (0, ""), stderr
    return stdout, written


def real_output() -> list[dict]:
    return json.loads(real_run()[1])["cases"]


# Layouts, label by label: the fields, and the bytes after the label.
ONE = h(0x11)
TWO = h(0x22)
THREE = h(0x33)
WIDE = "72623859790382856"  # 0x0102030405060708

LAYOUTS = {
    "0x0101": (
        {
            "keyRoot": ONE,
            "spendSecretHash": TWO,
            "randomness": THREE,
            "keyIndex": "258",
            "amount": "311917102708983781990730508",
            "asset": WIDE,
            "feeCredits": "1230066625199609624",
            "version": "1",
        },
        lambda: (
            raw(ONE) + raw(TWO) + raw(THREE) + number(258, 2)
            + number("311917102708983781990730508", 12) + number(WIDE, 8)
            + number("1230066625199609624", 8) + b"\x01"
        ),
    ),
    "0x0102": ({"spendSecret": ONE}, lambda: raw(ONE)),
    "0x0103": ({"noteHash": ONE, "number": TWO}, lambda: raw(ONE) + raw(TWO)),
    "0x0105": ({"oneTimeKey": ONE, "number": TWO}, lambda: raw(ONE) + raw(TWO)),
    "0x0106": (
        {"marker": ONE, "outputIndex": "1"},
        lambda: raw(ONE) + number(1, 2),
    ),
    "0x0107": (
        {"firstMarker": TWO, "secondMarker": ONE},
        lambda: raw(ONE) + raw(TWO),
    ),
    "0x0108": (
        {"generation": "32769", "asset": WIDE, "depositNumber": "16909060"},
        lambda: number(32769, 2) + number(WIDE, 8) + number(16909060, 8),
    ),
    "0x0201": (
        {"generation": "32769", "oneTimeKey": ONE},
        lambda: number(32769, 2) + raw(ONE),
    ),
    "0x0401": (
        {"marker": ONE, "kind": "3", "reference": WIDE, "lineId": TWO},
        lambda: raw(ONE) + number(3, 2) + number(WIDE, 8) + raw(TWO),
    ),
    "0x0403": (
        {
            "lineId": ONE,
            "restartNumber": WIDE,
            "batchNumber": "1230066625199609624",
            "lineIndex": "31",
        },
        lambda: (
            raw(ONE) + number(WIDE, 8) + number("1230066625199609624", 8)
            + number(31, 2)
        ),
    ),
    "0x0405": ({"lineId": ONE}, lambda: raw(ONE)),
    "0x0407": (
        {"requestNumber": WIDE, "queue": "2", "answer": "1"},
        lambda: number(WIDE, 8) + number(2, 2) + number(1, 2),
    ),
    "0x0409": (
        {"depositNumber": "16909060", "noteLeaf": ONE, "position": "4749728539"},
        lambda: number(16909060, 8) + raw(ONE) + number(4749728539, 8),
    ),
    "0x0901": (
        {"seed": ONE, "generation": "32769", "addressNumber": WIDE,
         "keyIndex": "258"},
        lambda: raw(ONE) + number(32769, 2) + number(WIDE, 8) + number(258, 2),
    ),
    "0x0902": (
        {"seed": ONE, "generation": "32769", "addressNumber": WIDE},
        lambda: raw(ONE) + number(32769, 2) + number(WIDE, 8),
    ),
    "0x0903": ({"payerSecret": ONE}, lambda: raw(ONE)),
    "0x0911": (
        {"seed": ONE, "generation": "32769", "number": WIDE},
        lambda: raw(ONE) + number(32769, 2) + number(WIDE, 8),
    ),
}
for node_label in NODE_LABELS:
    LAYOUTS[node_label] = (
        {"child0": h(1), "child1": h(2), "child2": h(3), "child3": h(4)},
        lambda: raw(h(1)) + raw(h(2)) + raw(h(3)) + raw(h(4)),
    )


def b(byte: int, size: int) -> str:
    """Bytes of one value, in the form of the inputs."""
    return "0x" + f"{byte:02x}" * size


# The labels of round 2a, typed from ADR-101: what follows the label, for the
# fields of an input.


def head(fields: dict) -> bytes:
    """Section 9: interface version and chain ID."""
    return raw(fields["interfaceVersion"]) + number(fields["chainId"], 32)


def line_body(fields: dict, first: str = "withdrawalTag") -> bytes:
    """Section 5. A tag 0x0301 has the one-time key first."""
    return (
        raw(fields[first]) + raw(fields["marker"])
        + number(fields["share"], 12) + number(fields["asset"], 8)
        + raw(fields["receiver"]) + number(fields["quickFee"], 12)
        + number(fields["payoutTip"], 12) + raw(fields["changeNoteHash"])
    )


def tag_body(fields: dict) -> bytes:
    return line_body(fields, "oneTimeKey")


def batch_body(fields: dict) -> bytes:
    """Section 1: all lines of a batch, each with its label."""
    return b"".join(
        raw("0x0302") + line_body(entry) for entry in fields["lines"]
    )


def seal_body(fields: dict) -> bytes:
    """Section 7."""
    return (
        raw(fields["oneTimeKey"]) + raw(fields["noteHash"])
        + raw(fields["owner"]) + raw(fields["salt"])
    )


def root_body(fields: dict) -> bytes:
    """Section 3."""
    return (
        head(fields) + raw(fields["rootContract"])
        + number(fields["generation"], 2) + number(fields["kind"], 2)
        + number(fields["rootHeight"], 8) + raw(fields["parentRootHash"])
        + number(fields["restartNumber"], 8)
        + number(fields["ethereumBlockNumber"], 8)
        + raw(fields["ethereumBlockHash"])
        + number(fields["ethereumBlockTime"], 8)
        + number(fields["lastSietchBlockNumber"], 8)
        + raw(fields["lastSietchBlockHash"])
        + number(fields["notesInTree"], 8) + raw(fields["noteTreeRoot"])
        + raw(fields["spendLabelTreeRoot"]) + raw(fields["disputedTreeRoot"])
        + raw(fields["withdrawalLinesRoot"])
        + number(fields["numberOfLines"], 8)
        + raw(fields["requestAnswersRoot"])
        + number(fields["lastNormalRequestAnswered"], 8)
        + number(fields["lastReopenedPlaceAnswered"], 8)
        + number(fields["highestDepositCovered"], 8)
        + raw(fields["depositTreeRoot"]) + raw(fields["dataHash"])
        + raw(fields["blobChain"]) + number(fields["dataLength"], 8)
        + raw(fields["signingSetHash"]) + raw(fields["nextSetHash"])
    )


def quick_body(fields: dict) -> bytes:
    """Section 4."""
    return (
        head(fields) + raw(fields["rootContract"])
        + number(fields["generation"], 2) + number(fields["restartNumber"], 8)
        + number(fields["batchNumber"], 8)
        + number(fields["taggingBlockNumber"], 8)
        + raw(fields["taggingBlockHash"]) + number(fields["deadline"], 8)
        + raw(fields["signingSetHash"]) + number(len(fields["lines"]), 2)
        + keccak256(raw("0x0303") + batch_body(fields))
        + number(fields["landingPart"], 2)
    )


def set_body(fields: dict) -> bytes:
    """Section 9: seats 0 to 19, both keys of one seat after the other."""
    return b"".join(
        raw(seat["leanSphincsKey"]) + raw(seat["slhDsaKey"])
        for seat in fields["seats"]
    )


def change_body(fields: dict) -> bytes:
    return (
        head(fields) + raw(fields["rootContract"])
        + number(fields["generation"], 2) + raw(fields["newSetHash"])
        + number(fields["actionNumber"], 8)
    )


def generation_body(fields: dict) -> bytes:
    return (
        head(fields) + raw(fields["rootContract"])
        + number(fields["generation"], 2)
        + number(fields["newGeneration"], 2)
        + raw(fields["newRootContract"]) + number(fields["actionNumber"], 8)
    )


def watched_body(fields: dict) -> bytes:
    return (
        head(fields) + number(fields["generation"], 2)
        + number(fields["restartNumber"], 8)
        + number(fields["sietchBlockNumber"], 8)
        + raw(fields["sietchBlockHash"])
    )


def confirmation_body(fields: dict) -> bytes:
    return (
        head(fields) + raw(fields["rootContract"])
        + number(fields["generation"], 2) + raw(fields["rootHash"])
    )


def veto_body(fields: dict) -> bytes:
    return (
        head(fields) + raw(fields["contract"])
        + number(fields["generation"], 2) + number(fields["actionNumber"], 8)
    )


def note_of(record: dict) -> dict:
    """The note of a deposit: SIE-258 rule 5 takes the amount credited."""
    return {
        "keyRoot": record["keyRoot"],
        "spendSecretHash": record["spendSecretHash"],
        "randomness": record["randomness"],
        "keyIndex": record["keyIndex"],
        "amount": record["amountCredited"],
        "asset": record["asset"],
        "feeCredits": record["feeCredits"],
        "version": record["version"],
    }


def note_body(note: dict) -> bytes:
    """Section 2."""
    return (
        raw(note["keyRoot"]) + raw(note["spendSecretHash"])
        + raw(note["randomness"]) + number(note["keyIndex"], 2)
        + number(note["amount"], 12) + number(note["asset"], 8)
        + number(note["feeCredits"], 8) + number(note["version"], 1)
    )


def deposit_body(fields: dict) -> bytes:
    """Section 6."""
    return (
        number(fields["generation"], 2) + number(fields["depositNumber"], 8)
        + number(fields["asset"], 8) + raw(fields["keyRoot"])
        + raw(fields["spendSecretHash"]) + raw(fields["randomness"])
        + number(fields["keyIndex"], 2)
        + number(fields["amountReceived"], 12)
        + number(fields["amountCredited"], 12)
        + number(fields["feeCredits"], 8) + number(fields["version"], 1)
        + number(fields["highestFeeAccepted"], 2)
        + number(fields["feeCharged"], 2)
        + number(fields["ethereumBlockNumber"], 8)
        + number(fields["ethereumBlockTime"], 8)
        + keccak256(raw("0x0101") + note_body(note_of(fields)))
    )


def record_body(fields: dict) -> bytes:
    """Section 7."""
    return (
        number(fields["generation"], 2) + number(fields["kind"], 1)
        + number(fields["recordNumber"], 8) + number(fields["asset"], 8)
        + raw(fields["marker"]) + raw(fields["noteHash"])
        + number(fields["position"], 8) + number(fields["amount"], 12)
        + number(fields["alreadyTaken"], 12) + raw(fields["owner"])
        + raw(fields["receiver"]) + number(fields["sealTime"], 8)
        + number(fields["revealBlock"], 8) + number(fields["revealTime"], 8)
        + number(fields["gasDeposit"], 12) + raw(fields["rootHash"])
    )


# ADR-101 section 9 and ADR-113 point 4: for each action code the length of the
# whole message, and its own values with their widths, in their order.
ACTIONS = {
    "0x0001": (84, (("lengthInSeconds", 8),)),
    "0x0002": (76, ()),
    "0x0003": (84, (("holdActionNumber", 8),)),
    "0x0004": (76, ()),
    "0x0005": (76, ()),
    "0x0006": (76, ()),
    "0x0007": (76, ()),
    "0x0008": (108, (("rootHash", 32),)),
    "0x0009": (92, (("currentRestartNumber", 8), ("currentQuickNumber", 8))),
    "0x000a": (98, (("newGeneration", 2), ("newRootContract", 20))),
    "0x000b": (142, (("seat", 2), ("oldKey", 32), ("backupKey", 32))),
    "0x000c": (
        144,
        (
            ("firstSeat", 2), ("firstNewKey", 32),
            ("secondSeat", 2), ("secondNewKey", 32),
        ),
    ),
    "0x000d": (76, ()),
    "0x000e": (
        86,
        (("cancelledActionCode", 2), ("cancelledActionNumber", 8)),
    ),
    "0x000f": (108, (("newSetHash", 32),)),
    "0x0010": (76, ()),
    "0x0011": (76, ()),
    "0x0012": (78, (("newFee", 2),)),
    "0x0013": (88, (("weiPerCredit", 12),)),
    "0x0014": (
        128,
        (
            ("validatorWeiADay", 12), ("watcherWeiADay", 12),
            ("archiveWeiADay", 12), ("lineEWeiADay", 12),
            ("paidSeatsMap", 4),
        ),
    ),
    "0x0015": (96, (("address", 20),)),
    "0x0016": (128, (("token", 20), ("tokenAmount", 32))),
    "0x0017": (96, (("address", 20),)),
    "0x0019": (97, (("place", 1), ("newAddress", 20))),
    "0x001a": (104, (("address", 20), ("updateNumber", 8))),
    "0x001b": (128, (("newOracleContract", 20), ("codeHash", 32))),
    "0x001c": (88, (("newCap", 12),)),
}


def action_body(fields: dict) -> bytes:
    """Section 9. A value in hex stands as it is, a number in its width."""
    data = (
        head(fields) + raw(fields["contract"])
        + number(fields["generation"], 2) + raw(fields["actionCode"])
        + number(fields["actionNumber"], 8) + number(fields["endDate"], 8)
    )
    for name, width in ACTIONS[fields["actionCode"]][1]:
        value = fields[name]
        data += raw(value) if value.startswith("0x") else number(value, width)
    return data


def key_record_body(fields: dict) -> bytes:
    """Section 9. The node name is the hash of label 0x0806 and the link key."""
    return (
        head(fields) + raw(fields["rootContract"])
        + number(fields["generation"], 2) + raw(fields["newSetHash"])
        + number(fields["seat"], 2)
        + keccak256(raw("0x0806") + raw(fields["linkKey"]))
        + raw(fields["votingKeyMlDsa"]) + raw(fields["votingKeySlhDsa"])
        + raw(fields["linkKey"])
    )


def pay_address_body(fields: dict) -> bytes:
    return (
        head(fields) + raw(fields["feePot"]) + number(fields["generation"], 2)
        + raw(fields["slhDsaKey"]) + raw(fields["payAddress"])
        + number(fields["messageNumber"], 8)
    )


def addresses(entries: list) -> bytes:
    return b"".join(raw(entry["address"]) for entry in entries)


def first_list_body(fields: dict) -> bytes:
    return addresses(fields["addresses"])


def list_update_body(fields: dict) -> bytes:
    return (
        head(fields) + raw(fields["listContract"])
        + number(fields["updateNumber"], 8) + number(fields["fileDate"], 8)
        + number(fields["dayMade"], 8) + raw(fields["stateHashBefore"])
        + number(len(fields["additions"]), 2)
        + number(len(fields["removals"]), 2)
        + addresses(fields["additions"]) + addresses(fields["removals"])
    )


def key_test_body(fields: dict) -> bytes:
    """SIE-311 rule 16."""
    return (
        head(fields) + number(fields["seat"], 2)
        + number(fields["keyType"], 1) + raw(fields["publicKey"])
        + number(fields["date"], 8)
    )


def file_test_body(fields: dict) -> bytes:
    """Section 9. It has no chain ID."""
    return (
        raw(fields["interfaceVersion"]) + number(fields["kind"], 1)
        + raw(fields["randomNumber"]) + raw(fields["nameAndKeysHash"])
    )


def name_body(fields: dict) -> bytes:
    """Section 9. The length of the name stands before it."""
    name = raw(fields["networkName"])
    return (
        number(len(name), 1) + name + raw(fields["bridgeKey"])
        + raw(fields["backupBridgeKey"]) + raw(fields["votingKeyMlDsa"])
        + raw(fields["votingKeySlhDsa"]) + raw(fields["linkKey"])
        + raw(fields["ethereumAccount"])
    )


def reserve_head(fields: dict) -> bytes:
    """ADR-113 point 3: the common head of 88 bytes, without its label."""
    if "messageBefore" in fields:
        before = fields["messageBefore"]
        label = before["messageLabel"]
        previous = keccak256(raw(label) + BODIES[label](before))
    else:
        previous = raw(fields["previousMessageHash"])
    return (
        raw(fields["interfaceVersion"]) + raw(fields["networkHash"])
        + number(fields["generation"], 2) + number(fields["reserve"], 2)
        + number(fields["sequenceNumber"], 8) + previous
        + number(fields["endTime"], 8)
    )


def payment_body(fields: dict) -> bytes:
    return (
        reserve_head(fields) + number(fields["amount"], 12)
        + raw(fields["keyRoot"]) + raw(fields["spendSecretHash"])
        + raw(fields["randomness"]) + number(fields["keyIndex"], 2)
    )


def new_keys_body(fields: dict) -> bytes:
    keys = fields["newKeys"]
    return (
        reserve_head(fields) + number(len(keys), 1)
        + b"".join(raw(entry["key"]) for entry in keys)
    )


def fee_rate_body(fields: dict) -> bytes:
    return reserve_head(fields) + number(fields["unitsPerCredit"], 12)


def blob_step_body(fields: dict) -> bytes:
    """Section 8, "Blob chain": the previous value, then the versioned hash.

    A chain starts with 32 zero bytes and takes the blobs in their order. Its
    bytes are those of its last step.
    """
    if "blobs" not in fields:
        return raw(fields["previousValue"]) + raw(fields["versionedHash"])
    value = ZERO
    for blob in fields["blobs"]:
        body = value + raw(blob["versionedHash"])
        value = keccak256(raw("0x0702") + body)
    return body


BODIES = {
    "0x0702": blob_step_body,
    "0x050f": payment_body,
    "0x0510": new_keys_body,
    "0x0511": fee_rate_body,
    "0x0508": action_body,
    "0x050b": key_record_body,
    "0x050c": pay_address_body,
    "0x050d": first_list_body,
    "0x050e": list_update_body,
    "0xff01": key_test_body,
    "0xff02": file_test_body,
    "0xff03": name_body,
    "0x0301": tag_body,
    "0x0302": line_body,
    "0x0303": batch_body,
    "0x0304": seal_body,
    "0x0501": root_body,
    "0x0502": quick_body,
    "0x0503": set_body,
    "0x0504": change_body,
    "0x0505": generation_body,
    "0x0506": watched_body,
    "0x0507": confirmation_body,
    "0x0509": veto_body,
    "0x0601": deposit_body,
    "0x0602": record_body,
}


def line(first: str, start: int) -> dict:
    """A line 0x0302, or with `oneTimeKey` as first the inputs of a tag."""
    return {
        first: h(start),
        "marker": h(start + 1),
        "share": "5000000",
        "asset": WIDE,
        "receiver": b(start + 2, 20),
        "quickFee": "12000",
        "payoutTip": "3400",
        "changeNoteHash": h(start + 3),
    }


LINES = [line("withdrawalTag", 0x41), line("withdrawalTag", 0x51)]
SEATS = [
    {"leanSphincsKey": b(seat + 1, 40), "slhDsaKey": b(seat + 101, 32)}
    for seat in range(20)
]
HEAD = {"interfaceVersion": "0x0100", "chainId": "31337"}
# 0x01020304: below 2^32, with 4 bytes that differ.
WIDE_SEQUENCE = "16909060"

SAMPLES = {
    "0x0702": {"previousValue": ONE, "versionedHash": TWO},
    "0x0301": line("oneTimeKey", 0x31),
    "0x0302": line("withdrawalTag", 0x31),
    "0x0303": {"lines": LINES},
    "0x0304": {
        "oneTimeKey": ONE, "noteHash": TWO, "owner": b(0x44, 20),
        "salt": THREE,
    },
    "0x0501": {
        **HEAD,
        "rootContract": b(0xC1, 20),
        "generation": "32769",
        "kind": "2",
        "rootHeight": "101",
        "parentRootHash": h(0x61),
        "restartNumber": "102",
        "ethereumBlockNumber": "103",
        "ethereumBlockHash": h(0x62),
        "ethereumBlockTime": "104",
        "lastSietchBlockNumber": "105",
        "lastSietchBlockHash": h(0x63),
        "notesInTree": "106",
        "noteTreeRoot": h(0x64),
        "spendLabelTreeRoot": h(0x65),
        "disputedTreeRoot": h(0x66),
        "withdrawalLinesRoot": h(0x67),
        "numberOfLines": "107",
        "requestAnswersRoot": h(0x68),
        "lastNormalRequestAnswered": "108",
        "lastReopenedPlaceAnswered": "109",
        "highestDepositCovered": "110",
        "depositTreeRoot": h(0x69),
        "dataHash": h(0x6A),
        "blobChain": h(0x6B),
        "dataLength": "111",
        "signingSetHash": h(0x6C),
        "nextSetHash": h(0x6D),
    },
    "0x0502": {
        **HEAD,
        "rootContract": b(0xC2, 20),
        "generation": "32769",
        "restartNumber": "201",
        "batchNumber": "202",
        "taggingBlockNumber": "203",
        "taggingBlockHash": h(0x71),
        "deadline": "204",
        "signingSetHash": h(0x72),
        "lines": LINES,
        "landingPart": "515",
    },
    "0x0503": {"seats": SEATS},
    "0x0504": {
        **HEAD, "rootContract": b(0xC3, 20), "generation": "32769",
        "newSetHash": ONE, "actionNumber": WIDE,
    },
    "0x0505": {
        **HEAD, "rootContract": b(0xC4, 20), "generation": "32769",
        "newGeneration": "33027", "newRootContract": b(0xC5, 20),
        "actionNumber": WIDE,
    },
    "0x0506": {
        **HEAD, "generation": "32769", "restartNumber": "301",
        "sietchBlockNumber": "302", "sietchBlockHash": ONE,
    },
    "0x0507": {
        **HEAD, "rootContract": b(0xC6, 20), "generation": "32769",
        "rootHash": ONE,
    },
    "0x0509": {
        **HEAD, "contract": b(0xC7, 20), "generation": "32769",
        "actionNumber": WIDE,
    },
    "0x0601": {
        "generation": "32769",
        "depositNumber": "16909060",
        "asset": WIDE,
        "keyRoot": h(0x81),
        "spendSecretHash": h(0x82),
        "randomness": h(0x83),
        "keyIndex": "258",
        "amountReceived": "311917102708983781990730508",
        "amountCredited": "1230066625199609624",
        "feeCredits": "171",
        "version": "1",
        "highestFeeAccepted": "515",
        "feeCharged": "260",
        "ethereumBlockNumber": "401",
        "ethereumBlockTime": "402",
    },
    "0x0602": {
        "generation": "32769",
        "kind": "1",
        "recordNumber": "501",
        "asset": WIDE,
        "marker": h(0x91),
        "noteHash": h(0x92),
        "position": "4749728539",
        "amount": "311917102708983781990730508",
        "alreadyTaken": "1230066625199609624",
        "owner": b(0x93, 20),
        "receiver": b(0x94, 20),
        "sealTime": "502",
        "revealBlock": "503",
        "revealTime": "504",
        "gasDeposit": "72623859790382857",
        "rootHash": h(0x95),
    },
}
ACTION_HEAD = {
    **HEAD, "contract": b(0xC8, 20), "generation": "32769",
    "actionNumber": WIDE, "endDate": "1800000000",
}
# Every value can be raised by one, or changed in its last byte, within its
# limits.
OWN_VALUES = {
    "0x0001": {"lengthInSeconds": "3600"},
    "0x0003": {"holdActionNumber": WIDE},
    "0x0008": {"rootHash": ONE},
    "0x0009": {"currentRestartNumber": "601", "currentQuickNumber": "602"},
    "0x000a": {"newGeneration": "33027", "newRootContract": b(0xC9, 20)},
    "0x000b": {"seat": "5", "oldKey": ONE, "backupKey": TWO},
    "0x000c": {
        "firstSeat": "1", "firstNewKey": ONE,
        "secondSeat": "3", "secondNewKey": TWO,
    },
    "0x000e": {
        "cancelledActionCode": "0x000c", "cancelledActionNumber": WIDE,
    },
    "0x000f": {"newSetHash": ONE},
    "0x0012": {"newFee": "515"},
    "0x0013": {"weiPerCredit": WIDE},
    "0x0014": {
        "validatorWeiADay": "701", "watcherWeiADay": "702",
        "archiveWeiADay": "703", "lineEWeiADay": "704",
        "paidSeatsMap": "0x00030500",
    },
    "0x0015": {"address": b(0xCA, 20)},
    "0x0016": {"token": b(0xCB, 20), "tokenAmount": WIDE},
    "0x0017": {"address": b(0xCC, 20)},
    "0x0019": {"place": "3", "newAddress": b(0xCD, 20)},
    "0x001a": {"address": b(0xCE, 20), "updateNumber": "6"},
    "0x001b": {"newOracleContract": b(0xCF, 20), "codeHash": ONE},
    "0x001c": {"newCap": WIDE},
}
ACTION_SAMPLES = {
    code: {**ACTION_HEAD, "actionCode": code, **OWN_VALUES.get(code, {})}
    for code in ACTIONS
}
ADDRESSES = [{"address": b(byte, 20)} for byte in (0x10, 0x30, 0x50, 0x70)]
KEYS = {
    "votingKeyMlDsa": b(0xA1, 2592),
    "votingKeySlhDsa": b(0xA2, 64),
    "linkKey": b(0xA3, 2592),
}
SAMPLES |= {
    "0x0508": ACTION_SAMPLES["0x0008"],
    "0x050b": {
        **HEAD, "rootContract": b(0xD1, 20), "generation": "32769",
        "newSetHash": ONE, "seat": "5", **KEYS,
    },
    "0x050c": {
        **HEAD, "feePot": b(0xD2, 20), "generation": "32769",
        "slhDsaKey": ONE, "payAddress": b(0xD3, 20), "messageNumber": "801",
    },
    "0x050d": {"addresses": ADDRESSES[:2]},
    "0x050e": {
        **HEAD, "listContract": b(0xD4, 20), "updateNumber": "901",
        "fileDate": "1798848000", "dayMade": "1798934400",
        "stateHashBefore": ONE, "additions": ADDRESSES[:2],
        "removals": ADDRESSES[2:],
    },
    "0xff01": {
        **HEAD, "seat": "4", "keyType": "1", "publicKey": ONE,
        "date": "1800000000",
    },
    "0xff02": {
        "interfaceVersion": "0x0100", "kind": "1", "randomNumber": ONE,
        "nameAndKeysHash": TWO,
    },
    "0xff03": {
        "networkName": "0x" + b"probe".hex(), "bridgeKey": b(0xA4, 40),
        "backupBridgeKey": b(0xA5, 32), **KEYS,
        "ethereumAccount": b(0xA6, 20),
    },
}
RESERVE_HEAD = {
    "interfaceVersion": "0x0100", "networkHash": TWO, "generation": "32769",
    "reserve": "515", "sequenceNumber": WIDE_SEQUENCE,
    "previousMessageHash": ONE, "endTime": "1800000000",
}
SAMPLES |= {
    "0x050f": {
        **RESERVE_HEAD, "amount": "311917102708983781990730508",
        "keyRoot": h(0xB1), "spendSecretHash": h(0xB2),
        "randomness": h(0xB3), "keyIndex": "258",
    },
    "0x0510": {
        **RESERVE_HEAD,
        "newKeys": [{"key": h(byte)} for byte in (0xC1, 0xC2, 0xC3, 0xC4, 0xC5)],
    },
    # Only the treasury sends a fee rate.
    "0x0511": {
        **RESERVE_HEAD, "reserve": "0",
        "unitsPerCredit": "1230066625199609624",
    },
}
for label, sample in SAMPLES.items():
    LAYOUTS[label] = (
        sample,
        lambda label=label, sample=sample: BODIES[label](sample),
    )

SHAKE_OUTPUT = {"0x0901": 32, "0x0902": 32, "0x0903": 34, "0x0911": 32}


class Layouts(unittest.TestCase):
    def test_every_label_of_the_round_has_its_layout_and_hash(self):
        typed = sorted([*LAYOUTS, *TRANSACTION_LABELS, *POSTED_DATA_LABELS])
        self.assertEqual(typed, sorted(ROUND_LABELS))
        cases = [
            make_case(label, fields, label)
            for label, (fields, _) in LAYOUTS.items()
        ]

        for case in work_out(cases):
            label = case["id"]
            with self.subTest(label):
                data = raw(label) + LAYOUTS[label][1]()
                if label in SHAKE_OUTPUT:
                    digest = hashlib.shake_256(data).digest(SHAKE_OUTPUT[label])
                else:
                    digest = keccak256(data)
                self.assertTrue(raw(case["bytes"]) == data, f"bytes of {label}")
                self.assertTrue(raw(case["result"]) == digest, f"hash of {label}")
                if label in SIGNED_LABELS:
                    signed = b"SIETCH" + raw(label) + digest
                    self.assertTrue(
                        raw(case["signed"]) == signed, f"signed of {label}"
                    )
                else:
                    self.assertTrue("signed" not in case, label)

    def test_every_good_case_with_a_body_is_laid_out_as_typed_here(self):
        cases = [
            case
            for case in real_output()
            if case["label"] in BODIES and "refused" not in case
        ]
        self.assertEqual({case["label"] for case in cases}, set(BODIES))

        for case in cases:
            label = case["label"]
            with self.subTest(case["id"]):
                data = raw(label) + BODIES[label](case["input"])
                digest = keccak256(data)
                self.assertTrue(raw(case["bytes"]) == data, "bytes")
                self.assertTrue(raw(case["result"]) == digest, "hash")
                if label in SIGNED_LABELS:
                    signed = b"SIETCH" + raw(label) + digest
                    self.assertTrue(raw(case["signed"]) == signed, "signed")
                else:
                    self.assertTrue("signed" not in case, label)

    def test_the_key_index_of_a_payment_is_the_first_two_bytes(self):
        (case,) = work_out([make_case("0x0903", {"payerSecret": ONE})])

        expected = str(int.from_bytes(raw(case["result"])[:2], "big"))
        self.assertTrue(case["keyIndex"] == expected, "0x0903")

    def test_every_fixed_length_is_the_length_of_the_bytes(self):
        lengths = {
            entry["number"]: entry["length"] for entry in read("labels.json")
        }
        synthetic = work_out([make_case("0x0911", LAYOUTS["0x0911"][0])])
        covered = set()
        for case in real_output() + synthetic:
            # A name has no entry in labels.json: test_events_calls.py holds
            # its length.
            if "bytes" not in case or case["label"] in NAMES:
                continue
            covered.add(case["label"])
            with self.subTest(case["id"]):
                length = lengths[case["label"]]
                if case["label"] in VARYING_LENGTHS:
                    # labels.json names no length for these.
                    self.assertTrue(length is None, case["label"])
                    fields = case["input"]
                    length = str(VARYING_LENGTHS[case["label"]](fields))
                self.assertEqual(str(len(raw(case["bytes"]))), length)

        self.assertEqual(sorted(covered), sorted(ROUND_LABELS))


# The labels without one length, as ADR-101 gives it from the input.
VARYING_LENGTHS = {
    # The header, then each row by its type.
    "0x0701": lambda fields: 78 + sum(
        {
            "0x0001": 50, "0x0002": 98, "0x0003": 98, "0x0004": 164,
            "0x0005": 172, "0x0006": 42, "0x0007": 44, "0x0008": 52,
        }[row["rowType"]]
        for row in fields["rows"]
    ),
    "0x0801": lambda fields: {
        "0x0001": 392, "0x0002": 264, "0x0003": 328, "0x0004": 488,
    }[fields["typeCode"]],
    "0x0802": lambda fields: 10 + len(
        raw(fields["plonky3Proof"]) + raw(fields["longfellowProof"])
    ),
    "0x0303": lambda fields: 2 + 162 * len(fields["lines"]),
    "0x0508": lambda fields: ACTIONS[fields["actionCode"]][0],
    "0x0510": lambda fields: 89 + 32 * len(fields["newKeys"]),
    "0x050d": lambda fields: 2 + 20 * len(fields["addresses"]),
    "0x050e": lambda fields: (
        116 + 20 * len(fields["additions"] + fields["removals"])
    ),
    "0xff03": lambda fields: 5343 + len(raw(fields["networkName"])),
}


def flip(text: str) -> str:
    """The same hex text with its last byte changed."""
    return text[:-2] + f"{int(text[-2:], 16) ^ 1:02x}"


class OneByteChanged(unittest.TestCase):
    def assert_changes(self, pairs: dict):
        cases = []
        for name, (before, after) in pairs.items():
            cases.append({**before, "id": f"{name} before"})
            cases.append({**after, "id": f"{name} after"})
        output = {case["id"]: case for case in work_out(cases)}

        for name in pairs:
            with self.subTest(name):
                before = output[f"{name} before"]
                after = output[f"{name} after"]
                self.assertTrue(before["bytes"] != after["bytes"], name)
                self.assertTrue(before["result"] != after["result"], name)

    def test_in_a_good_case_of_each_label(self):
        only_numbers = {"0x0108": "depositNumber", "0x0407": "requestNumber"}
        # A name has no result. test_events_calls.py changes each of its fields.
        good = [
            c
            for c in real_cases()
            if "refused" not in c and c["label"] not in NAMES
        ]
        good.append(make_case("0x0911", LAYOUTS["0x0911"][0]))
        pairs = {}
        for case in good:
            label = case["label"]
            if label in pairs or "leaves" in case["input"]:
                continue
            changed = copy.deepcopy(case)
            fields = changed["input"]
            if label in only_numbers:
                name = only_numbers[label]
                fields[name] = str(int(fields[name]) + 1)
            else:
                # 0x0303 and 0x0503 hold one list and no other field.
                lists = [v for v in fields.values() if isinstance(v, list)]
                if len(lists) == len(fields):
                    fields = lists[0][0]
                # A changed interface version is refused, and a changed action
                # code names another layout, so neither is taken.
                name = sorted(
                    k for k, v in fields.items()
                    if k not in ("interfaceVersion", "actionCode")
                    and isinstance(v, str)
                    and v.startswith("0x")
                )[0]
                fields[name] = flip(fields[name])
            pairs[label] = (case, changed)

        self.assertEqual(sorted(pairs), sorted(ROUND_LABELS))
        self.assert_changes(pairs)

    def test_in_one_leaf_of_a_tree_of_each_kind(self):
        pairs = {}
        for case in real_cases():
            label = case["label"]
            leaves = case["input"].get("leaves")
            if "refused" in case or label in pairs or not leaves:
                continue
            changed = copy.deepcopy(case)
            leaf = changed["input"]["leaves"][0]
            if "leaf" in leaf:
                leaf["leaf"] = flip(leaf["leaf"])
            elif "noteLeaf" in leaf:
                leaf["noteLeaf"] = flip(leaf["noteLeaf"])
            else:
                leaf["requestNumber"] = str(int(leaf["requestNumber"]) + 1)
            pairs[label] = (case, changed)

        self.assertEqual(sorted(pairs), sorted(NODE_LABELS))
        self.assert_changes(pairs)


def leaf_value(label: str, leaf: dict) -> bytes:
    if "leaf" in leaf:
        return raw(leaf["leaf"])
    if label == "0x040a":
        fields = (
            number(leaf["depositNumber"], 8) + raw(leaf["noteLeaf"])
            + number(leaf["position"], 8)
        )
        return keccak256(raw("0x0409") + fields)
    assert label == "0x0408", label
    fields = (
        number(leaf["requestNumber"], 8) + number(leaf["queue"], 2)
        + number(leaf["answer"], 2)
    )
    return keccak256(raw("0x0407") + fields)


def place(item: dict) -> int:
    if "key" in item:
        return int(item["key"], 16)
    return int(item.get("depositNumber", item.get("position")))


class Reference:
    """A tree worked out from the top, as the rules describe it."""

    def __init__(self, label: str, fields: dict):
        self.label = label
        self.leaves = {
            place(leaf): leaf_value(label, leaf) for leaf in fields["leaves"]
        }
        self.nodes = {
            (int(n["level"]), int(n["index"])): raw(n["node"])
            for n in fields.get("nodes", [])
        }

    def children(self, level: int, index: int) -> list[bytes]:
        return [self.node(level - 1, 4 * index + child) for child in range(4)]

    def node(self, level: int, index: int) -> bytes:
        if (level, index) in self.nodes:
            return self.nodes[level, index]
        if level == 0:
            return self.leaves.get(index, ZERO)
        low, high = index << 2 * level, (index + 1) << 2 * level
        if not any(low <= p < high for p in self.leaves) and not any(
            below < level and low <= i << 2 * below < high
            for below, i in self.nodes
        ):
            return ZERO
        children = self.children(level, index)
        if all(child == ZERO for child in children):
            return ZERO
        return keccak256(raw(self.label) + b"".join(children))

    def path(self, position: int) -> bytes:
        siblings = []
        for level in range(LEVELS[self.label]):
            own = position >> 2 * level
            first = own - own % 4
            siblings += [
                self.node(level, index)
                for index in range(first, first + 4)
                if index != own
            ]
        return b"".join(siblings)


BY_KEY = ("0x0402", "0x0404")


def path_by_key(tree: Reference, key: int) -> bytes:
    """A path by key, typed from ADR-112, points 1 to 4."""
    the_map = bytearray(48)
    sent = b""
    for level in range(128):
        own = (key >> 2 * level) & 3
        parent = key >> 2 * level + 2
        for k in range(3):
            child = k if k < own else k + 1
            sibling = tree.node(level, 4 * parent + child)
            if sibling != ZERO:
                bit = 3 * level + k
                the_map[47 - bit // 8] |= 1 << bit % 8
                sent += sibling
    return bytes(the_map) + sent


class Trees(unittest.TestCase):
    def assert_tree(self, case: dict):
        name, label, fields = case["id"], case["label"], case["input"]
        tree = Reference(label, fields)
        root = tree.node(LEVELS[label], 0)
        self.assertTrue(raw(case["result"]) == root, f"root of {name}")
        if root == ZERO:
            self.assertTrue("bytes" not in case, name)
        else:
            data = raw(label) + b"".join(tree.children(LEVELS[label], 0))
            self.assertTrue(raw(case["bytes"]) == data, f"bytes of {name}")
        if "pathOf" in fields:
            asked = place(fields["pathOf"])
            if label in BY_KEY:
                path = path_by_key(tree, asked)
            else:
                path = tree.path(asked)
            self.assertTrue(raw(case["path"]) == path, f"path of {name}")
        else:
            self.assertTrue("path" not in case, name)

    def test_every_good_tree_follows_the_rules(self):
        trees = [
            case
            for case in real_output()
            if "leaves" in case["input"] and "refused" not in case
        ]
        self.assertEqual({case["label"] for case in trees}, set(NODE_LABELS))
        for case in trees:
            with self.subTest(case["id"]):
                self.assert_tree(case)

    def test_a_path_has_three_siblings_on_every_level(self):
        sizes = {
            "0x0104": 1632,
            "0x0202": 768,
            "0x0406": 1056,
            "0x0408": 672,
            "0x040a": 1536,
        }
        seen = set()
        for case in real_output():
            if "path" in case and case["label"] not in BY_KEY:
                seen.add(case["label"])
                with self.subTest(case["id"]):
                    self.assertEqual(len(raw(case["path"])), sizes[case["label"]])

        self.assertEqual(seen, set(sizes))

    def test_a_path_by_key_has_32_bytes_for_every_set_bit(self):
        seen = set()
        for case in real_output():
            if "path" in case and case["label"] in BY_KEY:
                seen.add(case["label"])
                with self.subTest(case["id"]):
                    path = raw(case["path"])
                    bits = bin(int.from_bytes(path[:48], "big")).count("1")
                    self.assertTrue(len(path) == 48 + 32 * bits, case["id"])

        self.assertEqual(seen, set(BY_KEY))

    def test_a_tree_of_empty_leaves_hashes_nothing(self):
        leaf = {"leaf": h(0), "position": "5"}
        (case,) = work_out([make_case("0x0104", {"leaves": [leaf]})])

        self.assertTrue("bytes" not in case, "0x0104")
        self.assertTrue(raw(case["result"]) == ZERO, "root")

    def test_leaves_given_by_their_fields(self):
        note = {"noteHash": ONE, "number": TWO, "position": "1"}
        key = {"generation": "32768", "oneTimeKey": ONE, "position": "1"}
        line = {"lineId": ONE, "position": "1"}
        spend = {
            "key": ONE, "marker": ONE, "kind": "1", "reference": "0",
            "lineId": TWO,
        }
        disputed = {
            "key": ONE, "lineId": ONE, "restartNumber": "1",
            "batchNumber": "2", "lineIndex": "3",
        }
        for label, leaf, data in (
            ("0x0104", note, raw("0x0103") + raw(ONE) + raw(TWO)),
            ("0x0202", key, raw("0x0201") + number(32768, 2) + raw(ONE)),
            ("0x0406", line, raw("0x0405") + raw(ONE)),
            (
                "0x0402",
                spend,
                raw("0x0401") + raw(ONE) + number(1, 2) + number(0, 8) + raw(TWO),
            ),
            (
                "0x0404",
                disputed,
                raw("0x0403") + raw(ONE) + number(1, 8) + number(2, 8)
                + number(3, 2),
            ),
        ):
            with self.subTest(label):
                name = "key" if "key" in leaf else "position"
                hashed = {name: leaf[name], "leaf": "0x" + keccak256(data).hex()}
                by_fields, by_hash = work_out(
                    [
                        make_case(label, {"leaves": [leaf]}, "fields"),
                        make_case(label, {"leaves": [hashed]}, "hash"),
                    ]
                )
                self.assertTrue(by_fields["result"] == by_hash["result"], label)

    def test_a_path_that_still_leads_to_the_root_is_not_refused(self):
        base = real_case("notes-3-leaves-path-0")["input"]
        second_leaf = base["leaves"][1]["leaf"]
        for name, extra in (
            ("same sibling", {"changedSibling": {"sibling": "0",
                                                 "value": second_leaf}}),
            ("same place", {"shownFor": {"position": "0"}}),
        ):
            with self.subTest(name):
                (case,) = work_out([make_case("0x0104", {**base, **extra})])
                self.assertTrue("refused" not in case, name)
                self.assert_tree(case)


class Refusals(unittest.TestCase):
    def test_the_reason_found_is_the_one_the_inputs_name(self):
        expected = {c["id"]: c.get("refused") for c in real_cases()}
        found = {c["id"]: c.get("refused") for c in real_output()}

        self.assertEqual(found, expected)

    def test_every_case_has_a_result_or_a_refusal_and_all_are_counted(self):
        output = real_output()
        for case in output:
            with self.subTest(case["id"]):
                if case["label"] in NAMES:
                    # Its bytes stand also in a refused case, and no result.
                    self.assertTrue("bytes" in case, case["id"])
                    self.assertTrue("result" not in case, case["id"])
                else:
                    self.assertNotEqual("result" in case, "refused" in case)
        refused = sum("refused" in case for case in real_cases())
        total = len(real_cases())

        self.assertEqual(len(output), total)
        self.assertEqual(
            real_run()[0],
            f"{total} cases: {total - refused} good, {refused} refused\n",
        )

    def test_refused_made_from_and_id_are_not_used(self):
        cases = real_cases()
        for index, case in enumerate(cases):
            case.pop("refused", None)
            case.pop("madeFrom", None)
            case["id"] = f"case-{index}"
        expected = real_output()
        for index, case in enumerate(expected):
            case["id"] = f"case-{index}"

        self.assertTrue(work_out(cases) == expected, "output differs")

    def assert_refused(self, reason: str, label: str, fields: dict):
        (case,) = work_out([make_case(label, fields)])

        self.assertEqual(list(case), ["id", "label", "input", "refused"])
        self.assertEqual(case["refused"], reason)

    def changed(self, label: str, **changes) -> dict:
        return {**LAYOUTS[label][0], **changes}

    def test_a_note_of_another_version(self):
        for version in ("0", "2", "255", "256"):
            with self.subTest(version):
                fields = self.changed("0x0101", version=version)
                self.assert_refused("version", "0x0101", fields)

    def test_unknown_codes(self):
        for label, name, value in (
            ("0x0401", "kind", "0"),
            ("0x0401", "kind", "4"),
            ("0x0401", "kind", "65535"),
            ("0x0401", "kind", "65537"),
            ("0x0407", "queue", "0"),
            ("0x0407", "queue", "3"),
            ("0x0407", "queue", "65535"),
            ("0x0407", "answer", "0"),
            ("0x0407", "answer", "3"),
            ("0x0407", "answer", "65535"),
        ):
            with self.subTest(f"{name} {value}"):
                fields = self.changed(label, **{name: value})
                self.assert_refused("unknown-code", label, fields)

    def test_a_position_the_tree_does_not_have(self):
        for label, levels in LEVELS.items():
            if label in ("0x0402", "0x0404", "0x040a"):
                continue
            with self.subTest(label):
                leaf = {"leaf": ONE, "position": str(4**levels)}
                self.assert_refused("position", label, {"leaves": [leaf]})
                leaf["position"] = str(4**levels - 1)
                (case,) = work_out([make_case(label, {"leaves": [leaf]})])
                self.assertTrue("refused" not in case, label)

    def test_a_value_of_the_wrong_length_in_a_tree(self):
        leaf = {"leaf": ONE, "position": "0"}
        node = {"level": "1", "index": "1", "node": ONE}
        short = ONE[:-2]
        sibling = {"sibling": "0", "value": short}
        for name, label, fields in (
            ("leaf", "0x0104", {"leaves": [{**leaf, "leaf": short}]}),
            ("key", "0x0402", {"leaves": [{"key": short, "leaf": ONE}]}),
            (
                "node",
                "0x0104",
                {"leaves": [leaf], "nodes": [{**node, "node": short}]},
            ),
            (
                "sibling value",
                "0x0104",
                {"leaves": [leaf], "pathOf": {"position": "0"},
                 "changedSibling": sibling},
            ),
        ):
            with self.subTest(name):
                self.assert_refused("length", label, fields)

    def test_a_changed_last_sibling(self):
        fields = dict(real_case("notes-3-leaves-path-0")["input"])
        fields["changedSibling"] = {"sibling": "50", "value": ONE}

        self.assert_refused("path", "0x0104", fields)

    def test_a_value_of_the_wrong_length_in_a_blob_step(self):
        for name in ("previousValue", "versionedHash"):
            for value in (ONE[:-2], ONE + "11"):
                with self.subTest(f"{name} of {len(value) // 2 - 1} bytes"):
                    fields = self.changed("0x0702", **{name: value})
                    self.assert_refused("length", "0x0702", fields)

    def test_a_value_of_the_wrong_length_in_a_blob_chain(self):
        for place in (0, 2):
            for value in (ONE[:-2], ONE + "11"):
                with self.subTest(f"{place}, {len(value) // 2 - 1} bytes"):
                    hashes = list(BLOBS)
                    hashes[place] = value
                    self.assert_refused("length", "0x0702", chain(*hashes))


def chain(*hashes: str) -> dict:
    return {"blobs": [{"versionedHash": value} for value in hashes]}


# Neither ascending nor descending, so a program that sorts them is seen.
BLOBS = (TWO, THREE, ONE)


class BlobChain(unittest.TestCase):
    def test_the_six_cases_of_the_inputs(self):
        found = {
            case["id"]: case.get("refused", "good")
            for case in real_output()
            if case["label"] == "0x0702"
        }

        self.assertEqual(
            found,
            {
                "blob-chain-first-step": "good",
                "blob-chain-step": "good",
                "blob-chain-step-short": "length",
                "blob-chain-step-long": "length",
                "blob-chain-three-blobs": "good",
                "blob-chain-three-blobs-reordered": "good",
            },
        )

    def test_a_chain_of_one_two_and_three_blobs(self):
        for count in (1, 2, 3):
            with self.subTest(count):
                fields = chain(*BLOBS[:count])
                (case,) = work_out([make_case("0x0702", fields)])
                data = raw("0x0702") + blob_step_body(fields)

                self.assertEqual(
                    list(case), ["id", "label", "input", "bytes", "result"]
                )
                self.assertTrue(raw(case["bytes"]) == data, "bytes")
                self.assertTrue(raw(case["result"]) == keccak256(data), "hash")

    def test_a_chain_of_one_blob_is_the_step_from_zero(self):
        step = {"previousValue": h(0), "versionedHash": ONE}
        one, single = work_out(
            [
                make_case("0x0702", chain(ONE), "chain"),
                make_case("0x0702", step, "step"),
            ]
        )

        self.assertTrue(one["bytes"] == single["bytes"], "bytes")
        self.assertTrue(one["result"] == single["result"], "hash")

    def test_the_order_of_the_blobs_counts(self):
        results = {case["id"]: case.get("result") for case in real_output()}

        self.assertTrue(
            results["blob-chain-three-blobs"]
            != results["blob-chain-three-blobs-reordered"],
            "blob-chain-three-blobs-reordered",
        )


class Output(unittest.TestCase):
    def test_has_the_order_keys_indent_and_final_newline(self):
        text = real_run()[1]
        written = json.loads(text)
        given = real_cases()

        self.assertTrue(text == json.dumps(written, indent=2) + "\n", "layout")
        self.assertEqual(list(written), ["interfaceVersion", "cases"])
        self.assertEqual(written["interfaceVersion"], "0x0100")
        self.assertEqual(
            [case["id"] for case in written["cases"]],
            [case["id"] for case in given],
        )
        for case, source in zip(written["cases"], given):
            with self.subTest(case["id"]):
                if source["label"] in NAMES:
                    # The form of vectors/README.md for a name.
                    rest = ["bytes"]
                    if "refused" in source:
                        rest += ["refused"]
                    elif source["label"] in EVENT_NAMES:
                        rest += ["topic"]
                elif "refused" in source:
                    rest = ["refused"]
                    if source["label"] in RESERVE_LABELS:
                        rest += ["failure"]
                elif "leaves" in source["input"]:
                    rest = ["bytes"] if "bytes" in case else []
                    rest += ["result"]
                    rest += ["path"] if "pathOf" in source["input"] else []
                elif (
                    source["label"] in NODE_LABELS
                    and set(source["input"].values()) == {h(0)}
                ):
                    rest = ["result"]
                elif source["label"] == "0x0903":
                    rest = ["bytes", "result", "keyIndex"]
                elif source["label"] == "0x0801":
                    rest = ["bytes", "result", "statement"]
                elif source["label"] in SIGNED_LABELS:
                    rest = ["bytes", "result", "signed"]
                else:
                    rest = ["bytes", "result"]
                self.assertEqual(list(case), ["id", "label", "input"] + rest)
                self.assertEqual(case["label"], source["label"])
                # Compared as text, so that the order of the keys counts.
                self.assertEqual(
                    json.dumps(case["input"]), json.dumps(source["input"])
                )


class Stops(unittest.TestCase):
    def assert_stops(self, result, named: str):
        code, stdout, stderr, written = result

        self.assertEqual((code, stdout), (1, ""), stderr)
        self.assertTrue(written is None, f"written: {named}")
        self.assertTrue(stderr.startswith(f"stopped: {named}: "), stderr)

    def assert_case_stops(self, label: str, fields):
        # The good case before it shows that nothing is written early.
        good = make_case("0x0102", {"spendSecret": ONE}, "good")
        self.assert_stops(
            run_cases([good, make_case(label, fields)]), "case probe"
        )

    def changed(self, label: str, **changes) -> dict:
        return {**LAYOUTS[label][0], **changes}

    def assert_blobs_stop(self, message: str, fields):
        result = run_cases([make_case("0x0702", fields)])

        self.assert_stops(result, "case probe")
        self.assertEqual(result[2], f"stopped: case probe: {message}\n")

    def test_at_both_forms_of_a_blob_case(self):
        self.assert_blobs_stop(
            "unknown field in input: previousValue, versionedHash",
            {**chain(ONE), "previousValue": ONE, "versionedHash": TWO},
        )

    def test_at_half_a_blob_step(self):
        for name, missing in (
            ("previousValue", "versionedHash"),
            ("versionedHash", "previousValue"),
        ):
            with self.subTest(name):
                self.assert_blobs_stop(
                    f"missing field in input: {missing}", {name: ONE}
                )

    def test_at_an_empty_input_of_a_blob_case(self):
        self.assert_blobs_stop(
            "missing field in input: previousValue, versionedHash", {}
        )

    def test_at_an_unknown_field_of_a_blob_case(self):
        for name, fields in (
            ("step", self.changed("0x0702", surprise="1")),
            ("chain", {**chain(ONE), "surprise": "1"}),
        ):
            with self.subTest(name):
                self.assert_blobs_stop("unknown field in input: surprise", fields)

    def test_at_blobs_that_are_no_list(self):
        self.assert_blobs_stop(
            "blobs is not a list", {"blobs": {"versionedHash": ONE}}
        )

    def test_at_an_empty_list_of_blobs(self):
        self.assert_blobs_stop("blobs has 0 entries", {"blobs": []})

    def test_at_a_blob_that_is_no_object(self):
        self.assert_blobs_stop(
            "an entry of blobs is not an object", {"blobs": [ONE]}
        )

    def test_at_a_blob_without_its_hash(self):
        self.assert_blobs_stop(
            "missing field in an entry of blobs: versionedHash",
            {"blobs": [{}]},
        )

    def test_at_a_blob_with_another_field(self):
        self.assert_blobs_stop(
            "unknown field in an entry of blobs: previousValue",
            {"blobs": [{"versionedHash": ONE, "previousValue": ONE}]},
        )

    def test_at_an_unknown_blob_name_before_a_refused_hash(self):
        fields = chain(ONE[:-2], TWO)
        fields["blobs"][1]["surprise"] = "1"

        self.assert_blobs_stop(
            "unknown field in an entry of blobs: surprise", fields
        )

    def test_at_a_label_it_does_not_know(self):
        for label in ("0x9999", "0x040A", "0x0804"):
            with self.subTest(label):
                self.assert_case_stops(label, {"spendSecret": ONE})

    def test_at_a_field_name_it_does_not_know(self):
        extra = self.changed("0x0102", surprise="1")
        missing = {"noteHash": ONE}
        for name, label, fields in (
            ("extra", "0x0102", extra),
            ("missing", "0x0103", missing),
            ("leaves of a leaf label", "0x0102", {"leaves": []}),
            ("no object", "0x0102", []),
        ):
            with self.subTest(name):
                self.assert_case_stops(label, fields)

    def test_at_a_field_name_it_does_not_know_inside_a_tree(self):
        leaf = {"leaf": ONE, "position": "0"}
        node = {"level": "1", "index": "1", "node": ONE}
        at = {"position": "0"}
        sibling = {"sibling": "0", "value": ONE}
        good = {
            "leaves": [leaf],
            "nodes": [node],
            "pathOf": at,
            "shownFor": at,
            "changedSibling": {"sibling": "0", "value": h(0)},
        }
        more = {"surprise": "1"}
        for name, fields in (
            ("tree", {**good, **more}),
            ("leaf", {**good, "leaves": [{**leaf, **more}]}),
            ("leaf and fields", {**good, "leaves": [{**leaf, "number": ONE}]}),
            ("node", {**good, "nodes": [{**node, **more}]}),
            ("pathOf", {**good, "pathOf": {**at, **more}}),
            ("shownFor", {**good, "shownFor": {**at, **more}}),
            ("changedSibling", {**good, "changedSibling": {**sibling, **more}}),
            ("leaves", {**good, "leaves": {}}),
            ("nodes", {**good, "nodes": {}}),
        ):
            with self.subTest(name):
                self.assert_case_stops("0x0104", fields)

    def test_at_an_unknown_name_before_a_refused_value(self):
        leaves = [
            {"leaf": ONE, "position": str(4**17)},
            {"leaf": ONE, "position": "0", "surprise": "1"},
        ]

        self.assert_case_stops("0x0104", {"leaves": leaves})

    def test_at_a_number_without_a_reason_to_refuse_it(self):
        for label, name, value in (
            ("0x0201", "generation", str(2**16)),
            ("0x0108", "asset", str(2**64)),
            ("0x0101", "keyIndex", str(2**16)),
            ("0x0101", "feeCredits", str(2**64)),
            ("0x0403", "lineIndex", str(2**16)),
            ("0x0901", "addressNumber", str(2**64)),
            ("0x0106", "outputIndex", "2"),
        ):
            with self.subTest(f"{label} {name}"):
                fields = self.changed(label, **{name: value})
                self.assert_case_stops(label, fields)

    def test_at_text_that_is_not_in_the_form_of_the_inputs(self):
        for label, name, value in (
            ("0x0201", "generation", "032768"),
            ("0x0201", "generation", "-1"),
            ("0x0201", "generation", " 1"),
            ("0x0201", "generation", "1_000"),
            ("0x0201", "generation", "1\n"),
            ("0x0201", "generation", 32768),
            ("0x0102", "spendSecret", "11" * 32),
            ("0x0102", "spendSecret", "0x" + "AA" * 32),
            ("0x0102", "spendSecret", ONE[:-1]),
            ("0x0102", "spendSecret", ONE + "\n"),
            ("0x0102", "spendSecret", None),
        ):
            with self.subTest(repr(value)):
                fields = self.changed(label, **{name: value})
                self.assert_case_stops(label, fields)

    def test_at_a_tree_that_contradicts_itself(self):
        leaf = {"leaf": ONE, "position": "0"}
        node = {"level": "1", "index": "1", "node": ONE}
        at = {"position": "0"}
        sibling = {"sibling": "0", "value": ONE}
        by_fields = {
            "key": TWO, "marker": ONE, "kind": "1", "reference": "0",
            "lineId": TWO,
        }
        for name, label, fields in (
            ("two leaves", "0x0104", {"leaves": [leaf, leaf]}),
            (
                "node over a leaf",
                "0x0104",
                {"leaves": [leaf], "nodes": [{**node, "index": "0"}]},
            ),
            (
                "node over a node",
                "0x0104",
                {"leaves": [], "nodes": [node, {**node, "level": "2",
                                                "index": "0"}]},
            ),
            ("two nodes", "0x0104", {"leaves": [], "nodes": [node, node]}),
            (
                "node at level 0",
                "0x0104",
                {"leaves": [], "nodes": [{**node, "level": "0"}]},
            ),
            (
                "node at the root",
                "0x0104",
                {"leaves": [], "nodes": [{**node, "level": "17",
                                          "index": "0"}]},
            ),
            (
                "node outside the tree",
                "0x0104",
                {"leaves": [], "nodes": [{**node, "index": str(4**16)}]},
            ),
            (
                "path under a node",
                "0x0104",
                {"leaves": [leaf], "nodes": [node],
                 "pathOf": {"position": "4"}},
            ),
            ("shownFor alone", "0x0104", {"leaves": [leaf], "shownFor": at}),
            (
                "changedSibling alone",
                "0x0104",
                {"leaves": [leaf], "changedSibling": sibling},
            ),
            (
                "no such sibling",
                "0x0104",
                {"leaves": [leaf], "pathOf": at,
                 "changedSibling": {**sibling, "sibling": "51"}},
            ),
            ("key is not the marker", "0x0402", {"leaves": [by_fields]}),
        ):
            with self.subTest(name):
                self.assert_case_stops(label, fields)

    def test_at_a_case_without_a_label(self):
        self.assert_stops(run_cases([{"id": "probe", "input": {}}]), "case probe")

    def test_at_a_label_that_is_no_text(self):
        for label in (["0x0104"], 260):
            with self.subTest(repr(label)):
                self.assert_case_stops(label, {"leaves": []})

    def test_at_a_key_of_a_case_that_it_does_not_know(self):
        case = make_case("0x0102", {"spendSecret": ONE})

        self.assert_stops(run_cases([{**case, "surprise": "1"}]), "case probe")

    def test_the_other_keys_of_a_case_change_nothing(self):
        # A reason that is not the right one, on a good and on a refused case.
        more = {"refused": "order", "madeFrom": "x", "forbidden": {}}
        for name, secret in (("good", ONE), ("refused", ONE[:-2])):
            with self.subTest(name):
                case = make_case("0x0102", {"spendSecret": secret})

                self.assertTrue(
                    work_out([{**case, **more}]) == work_out([case]), name
                )

    def test_at_another_interface_version(self):
        self.assert_stops(run_cases([], version="0x0101"), "inputs.json")

    def test_at_a_key_that_stands_twice(self):
        inputs = '{"interfaceVersion": "0x0100", "cases": [], "cases": []}'

        self.assert_stops(
            run_texts(json.dumps(read("labels.json")), inputs), "inputs.json"
        )

    def test_at_a_file_that_is_no_json(self):
        self.assert_stops(run_texts("[", "{}"), "labels.json")

    def assert_labels_stop(self, label: str, change):
        labels = read("labels.json")
        change(labels)
        # A case that would stop too, so that the order of the checks shows.
        bad = make_case("0x9999", {}, "bad")

        self.assert_stops(run_cases([bad], labels=labels), f"label {label}")

    def entry(self, labels: list, number_: str) -> dict:
        (found,) = [e for e in labels if e["number"] == number_]
        return found

    def test_at_a_changed_label_number(self):
        def change(labels):
            self.entry(labels, "0x0806")["number"] = "0x0808"

        self.assert_labels_stop("0x0806", change)

    def test_at_a_changed_hash_function(self):
        def change(labels):
            self.entry(labels, "0x0901")["hash"] = "keccak256"

        self.assert_labels_stop("0x0901", change)

    def test_at_a_changed_length(self):
        def change(labels):
            self.entry(labels, "0x0501")["length"] = "565"

        self.assert_labels_stop("0x0501", change)

    def test_at_a_label_that_was_removed(self):
        def change(labels):
            labels.remove(self.entry(labels, "0x0303"))

        self.assert_labels_stop("0x0303", change)

    def test_at_a_label_that_was_added(self):
        def change(labels):
            labels.append({**labels[0], "number": "0x0109"})

        self.assert_labels_stop("0x0109", change)

    def test_at_a_label_that_stands_twice(self):
        self.assert_labels_stop("0x0101", lambda labels: labels.append(labels[0]))


class Table(unittest.TestCase):
    def test_the_labels_of_the_sietch_reserves(self):
        self.assertEqual(LABELS.get("0x050f"), ("keccak256", 198))
        self.assertEqual(LABELS.get("0x0510"), ("keccak256", None))
        self.assertEqual(LABELS.get("0x0511"), ("keccak256", 100))
        self.assertNotIn("0x0512", LABELS)


class CommandLine(unittest.TestCase):
    def test_one_argument_reads_the_vectors_of_the_repository(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output.json"
            result = subprocess.run(
                [sys.executable, "-B", str(FOLDER / "main.py"), str(output)],
                cwd=temporary,
                capture_output=True,
                text=True,
            )
            self.assertEqual((result.returncode, result.stderr), (0, ""))
            named = Path(temporary) / "named.json"
            self.assertEqual(run([named, VECTORS])[0], 0)
            self.assertTrue(
                output.read_text() == named.read_text(), "output differs"
            )

    def test_three_arguments_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output.json"
            code, _, stderr = run([output, VECTORS, "more"])

            self.assertEqual(code, 2)
            self.assertIn("usage", stderr)
            self.assertFalse(output.exists())

    def test_a_changed_known_answer_writes_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = copy_folder(temporary)
            source = (folder / "main.py").read_text()
            digits = "cbdfd9dee5faad38"
            self.assertEqual(source.count(digits), 1)
            (folder / "main.py").write_text(
                source.replace(digits, "0" + digits[1:])
            )
            vectors = shutil.copytree(VECTORS, Path(temporary) / "vectors")
            output = Path(temporary) / "output.json"

            result = subprocess.run(
                [sys.executable, "-B", str(folder / "main.py"), str(output),
                 str(vectors)],
                cwd=temporary,
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 1)
            self.assertEqual(
                result.stderr, "wrong known answer: keccakRamps length 135\n"
            )
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
