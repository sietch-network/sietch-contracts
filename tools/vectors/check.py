#!/usr/bin/env python3
"""Checks labels.json, inputs.json, the waiting inputs and sietch-vectors.json of vectors/.
vectors/README.md has the forms.
"""

import json
import os
import re
import sys
from collections import Counter
from itertools import zip_longest
from pathlib import Path


VECTORS = Path(__file__).resolve().parents[2] / "vectors"
INPUTS = "inputs.json"
# Cases that wait until both programs know them. None of the files need be there. The
# tests of both programs work out inputs-next.json, so cases that a program does not know
# yet wait in the other files.
WAITING_INPUTS = (
    "inputs-next.json",
    "inputs-round-2b.json",
    "inputs-events-calls.json",
    "inputs-strict-events.json",
    "inputs-reserves.json",
    "inputs-root-vote-events.json",
    "inputs-blob-chain.json",
    "inputs-payment-events.json",
    "inputs-last-events.json",
    "inputs-transactions.json",
    "inputs-posted-data.json",
    "inputs-block-header.json",
)
PUBLISHED = "sietch-vectors.json"
PUBLISHED_KEYS = ["interfaceVersion", "counts", "cases"]

INTERFACE_VERSION = "0x0100"
CHAIN_ID = 31337
LOWEST_GENERATION = 0x8000

# Labels whose cases come in a later round. A label leaves this list with its first case.
LATER_ROUNDS = frozenset(
    """
    0x0203 0x0204
    0x0805 0x0807
    0x0904 0x0905 0x0906 0x0907 0x0908 0x0909 0x090a 0x090b
    0x090c 0x090d 0x090e 0x090f 0x0910 0x0911 0x0912 0x0913
    """.split()
)

# Fixed lengths with whole numbers only: no hex field can be a byte short or long.
NO_HEX_FIELD = frozenset({"0x0108", "0x0407"})

# The label of an owner or watcher action. It is one layout for each action code (SIE-232
# rule 5), and each code has a fixed length. The codes are typed from ADR-101 section 9
# and ADR-113 point 4. 0x0018 is retired.
ACTION = "0x0508"
ACTION_CODES = tuple(
    """
    0x0001 0x0002 0x0003 0x0004 0x0005 0x0006 0x0007 0x0008 0x0009 0x000a 0x000b 0x000c
    0x000d 0x000e 0x000f 0x0010 0x0011 0x0012 0x0013 0x0014 0x0015 0x0016 0x0017
    0x0019 0x001a 0x001b 0x001c
    """.split()
)
# Labels whose length varies and that still need a case one byte short and one long.
VARYING_WITH_LENGTH_CASES = frozenset(
    {"0x0303", "0x050d", "0x050e", "0x0510", "0x0701", "0x0804", "0xff03"}
)
# Hex fields that may have any length, so one byte less or more in them is no wrong length.
VARYING_HEX_FIELDS = frozenset({"networkName"})

# The events, the question and the calls of ADR-101 section 10 that have cases and no
# label number. A case names one of them in `label`. labels.json holds none of them,
# because it equals the label table of the ADR. Seven are the events whose layouts
# ADR-119 gives, and the last eleven those of ADR-122.
NAMES = (
    "Deposited",
    "RootRejected",
    "RootVoided",
    "RootDelayed",
    "PayoutRefused",
    "ExitEntry",
    "isSanctioned",
    "refundDeposit",
    "payExit",
    "collectDepositFee",
    "RootLanded",
    "RootConfirmed",
    "VotePassed",
    "BackupSwitched",
    "QuickLanded",
    "Paid",
    "ForcedRevealed",
    "ExitRevealed",
    "RequestReopened",
    "ValidatorChangeScheduled",
    "ClosingStarted",
    "DataPosted",
    "RootFinished",
    "QuickRejected",
    "PaymentFailed",
    "Sealed",
    "KeyTakenOver",
    "VoteEnded",
    "ExitOpened",
    "PayAddressSet",
    "ListCreated",
    "ListUpdated",
)
DEPOSITED = "Deposited"
# Each is one layout for all routes, and each route has a good case. The codes are typed
# from the table of routes in ADR-101 section 10.
ROUTED = ("PayoutRefused", "Paid")
ROUTES = ("1", "2", "3", "4", "5", "6")
# ADR-119 point 1: a batch has 1 to 32 lines. Another number cannot be made by changing
# a byte, so a refused case gives it in `lines` itself and names no fault field.
QUICK_LANDED = "QuickLanded"
LINES_OF_A_BATCH = range(1, 33)
# ADR-122 point 2: a vote ends carried out, cancelled or vetoed. Each result has a good case.
VOTE_ENDED = "VoteEnded"
VOTE_RESULTS = ("1", "2", "3")
# The events of ADR-122 with a list of addresses, each with the fields of its input that
# hold them. A contract sends neither without an address, and another length of the list
# cannot be made by changing a byte, so a refused case gives the list itself.
LISTS_OF_ADDRESSES = {"ListCreated": ("addresses",), "ListUpdated": ("additions", "removals")}
ADDRESS_BYTES = 20
# One layout for each kind of exit entry, as for the action codes. The kinds are typed
# from "What payExit takes" in ADR-101 section 10.
PAY_EXIT = "payExit"
ENTRY_KINDS = ("2", "3", "4", "5", "6")
# An entry of this kind holds a claim record or a request record. They are told apart by
# `kind` of the record 0x0602.
KIND_WITH_TWO_RECORDS = "5"
RECORD_KINDS = {"2": "claim", "1": "request"}

# The data of VotePassed holds the action 0x0508, so a good case has an action code of the
# list. It is one layout for all codes: its equal values are asked over the fields that
# every action has and its own, and an action's own values are asked for each code under
# 0x0508. The list is typed, because what the good cases share gets smaller without a
# word when a case lacks a field.
VOTE_PASSED = "VotePassed"
VOTE_PASSED_FIELDS = frozenset(
    """
    interfaceVersion chainId contract generation actionCode actionNumber endDate
    ownerSeats watcherSeats validatorSeats takesEffectAt lapsesAt endsAt
    """.split()
)

# The three messages of a SIETCH reserve (ADR-113 point 3), each with the fields of a good
# case: those of the common head, then its own. A message also names the one before it, in
# exactly one of the two fields of HASH_BEFORE.
RESERVE_HEAD = (
    "interfaceVersion",
    "networkHash",
    "generation",
    "reserve",
    "sequenceNumber",
    "endTime",
)
RESERVE_FIELDS = {
    "0x050f": (*RESERVE_HEAD, "amount", "keyRoot", "spendSecretHash", "randomness", "keyIndex"),
    "0x0510": (*RESERVE_HEAD, "newKeys"),
    "0x0511": (*RESERVE_HEAD, "unitsPerCredit"),
}
HASH_BEFORE = ("previousMessageHash", "messageBefore")
RESERVE_LABELS = "label 0x050f, 0x0510 or 0x0511"
# The label of the new keys, and the field with its list of keys. A message holds the number
# of its keys, which the programs count. Only a refused case gives it, in `numberOfKeys`.
NEW_KEYS = "0x0510"
KEY_LIST = "newKeys"
# The two kinds of refused reserve message in ADR-113: one that cannot be decoded, and one
# that is decoded and invalid. A refused case of the three labels names its kind in `failure`.
FAILURES = ("undecodable", "invalid")

# The blob chain step (ADR-101 section 8). A case is one step or a whole chain, a list of
# blobs, and its input has the fields of that form and no other.
BLOB_CHAIN = "0x0702"
STEP_FIELDS = frozenset({"previousValue", "versionedHash"})
CHAIN_FIELDS = frozenset({"blobs"})
# ADR-122 point 1: the event of posted data has the versioned hashes in `blobs`. There the
# list may be empty.
DATA_POSTED = "DataPosted"

# The transaction hash (ADR-101 section 11). It is one layout for each type code, as the
# action is for each action code, and a case has exactly the fields of its type. The fee
# rate of a transfer and of a merge is in their statement only (ADR-113 point 1).
TRANSACTION = "0x0801"
TRANSACTION_HEAD = ("interfaceVersion", "typeCode", "generation", "noteTreeRoot")
TRANSACTION_FIELDS = {
    "0x0001": (
        *TRANSACTION_HEAD,
        "marker",
        "noteHash0",
        "noteHash1",
        "message0",
        "message1",
        "unitsPerCredit",
    ),
    "0x0002": (
        *TRANSACTION_HEAD,
        "lowerMarker",
        "higherMarker",
        "noteHash",
        "message",
        "unitsPerCredit",
    ),
    "0x0003": (*TRANSACTION_HEAD, "lines", "message"),
    "0x0004": (*TRANSACTION_HEAD, "lines", "message"),
}
# The lines of a withdrawal, by its type code, with their words in a message.
LINES_OF_A_WITHDRAWAL = {"0x0003": (1, "one line"), "0x0004": (2, "two lines")}
# The fields of a line 0x0302 (ADR-101 section 5). Each line of a withdrawal has them all.
LINE_FIELDS = frozenset(
    "withdrawalTag marker share asset receiver quickFee payoutTip changeNoteHash".split()
)
# ADR-101 section 11 makes these two equal in both lines of a withdrawal.
SAME_IN_BOTH_LINES = frozenset({"asset", "changeNoteHash"})
# The proof part. The programs work out the length of each proof, and only a refused case
# gives one.
PROOF = "0x0802"
PROOF_LENGTHS = ("plonky3Length", "longfellowLength")
# The number of a note. ADR-113 point 6 keeps these numbers free for pay, and a published
# case cannot change, so no case has one, here or in a row of the posted data.
NOTE_NUMBER = "0x0108"
RESERVED_NUMBERS = range(2**40, 2**40 + 2**39)

# The data posted for each root (ADR-101 section 8): a header, then a list of rows. A case
# has exactly the fields of the header, and each row those of its row type. The programs
# count the rows, and only a refused case gives another number or bytes behind the last row.
POSTED_DATA = "0x0701"
HEADER_FIELDS = frozenset(
    """
    interfaceVersion generation restartNumber rootHeight parentRootHash
    firstSietchBlockNumber lastSietchBlockNumber rows
    """.split()
)
FAULTS_OF_POSTED_DATA = frozenset({"numberOfRows", "extraBytes"})
ROW_FIELDS = {
    "0x0001": {"rowType", "sietchBlockNumber", "sietchBlockHash", "ethereumBlockNumber"},
    "0x0002": {"rowType", "marker", "noteHash0", "noteHash1"},
    "0x0003": {"rowType", "lowerMarker", "higherMarker", "noteHash"},
    "0x0004": {"rowType", "linePart", *LINE_FIELDS},
    "0x0005": {"rowType", "linePart", "batchNumber", *LINE_FIELDS},
    "0x0006": {"rowType", "depositNumber", "noteHash"},
    "0x0007": {"rowType", "queue", "requestNumber", "marker"},
    "0x0008": {"rowType", "restartNumber", "batchNumber", "lineIndex", "lineId"},
}
# The codes of ADR-101 in a row, by field. A good case has no other.
CODES_OF_A_ROW = {
    "rowType": ROW_FIELDS.keys(),
    "linePart": ("0x0101", "0x0102", "0x0202"),
    "queue": ("1", "2"),
}
# Codes say how a row is read, so they are not asked to differ from the other values.
MAY_BE_EQUAL_IN_ROWS = frozenset({"rowType", "linePart"})
# The header of a Sietch block (ADR-101 section 13), without its content. A case has exactly
# the fields of the header, and each database and each quote exactly those of its list. The
# programs count both lists, and only a refused case gives another count or bytes behind the
# last quote.
BLOCK_HEADER = "0x0804"
BLOCK_FIELDS = frozenset(
    """
    interfaceVersion generation restartNumber sietchBlockNumber timeInMilliseconds epoch view
    leaderName parentView parentBlockHash ethereumBlockNumber ethereumBlockHash
    ethereumBlockTime oldTipNumber oldTipHash lastOldBlockNumber lastOldBlockRestartNumber
    placeInNextOldBlock noteTreeRoot spendLabelTreeRoot disputedTreeRoot depositTreeRoot
    notesInTree highestDepositWithNote lastNormalRequestRead lastReopenedPlaceRead
    highestBatchNumber openProofBytes gasPrice contentLength contentHash databases quotes
    """.split()
)
COUNTS_OF_A_BLOCK_HEADER = ("numberOfDatabases", "numberOfVaults")
FAULTS_OF_A_BLOCK_HEADER = frozenset({*COUNTS_OF_A_BLOCK_HEADER, "extraBytes"})
ENTRY_FIELDS = {
    "databases": frozenset({"root", "secondRoot", "firstOperationKept", "numberOfOperations"}),
    "quotes": frozenset({"asset", "quickUse", "quickRoom", "price"}),
}
# The names that no other label has: fields of the header and of its two lists.
ONLY_IN_A_BLOCK_HEADER = """
    timeInMilliseconds epoch view leaderName parentView oldTipNumber oldTipHash
    lastOldBlockNumber lastOldBlockRestartNumber placeInNextOldBlock highestDepositWithNote
    lastNormalRequestRead lastReopenedPlaceRead highestBatchNumber openProofBytes gasPrice
    contentLength contentHash databases root secondRoot firstOperationKept numberOfOperations
    quotes quickUse quickRoom price
    """.split()
# Fields that stand in the cases of these labels only.
ONLY_IN_LABEL = {
    "rows": (POSTED_DATA,),
    "rowType": (POSTED_DATA,),
    "linePart": (POSTED_DATA,),
    "parentBlockHash": ("0x0803", BLOCK_HEADER),
    "transactionHash": ("0x0803",),
    **dict.fromkeys(ONLY_IN_A_BLOCK_HEADER, (BLOCK_HEADER,)),
}

REASONS = frozenset(
    """
    length leftover unknown-code version position deposit-number share-zero amount
    fee-above-share digits order message-not-zero signature path line-count seats padding
    previous-hash seat-keys root-hash set-hash state-hash lines-differ asset
    """.split()
)
# The reasons that only some labels have, each with those labels and their words in a message.
REASON_LABELS = {
    "previous-hash": (RESERVE_FIELDS.keys(), RESERVE_LABELS),
    "seat-keys": ({"0x0503"}, "label 0x0503"),
    "root-hash": ({"RootLanded"}, "RootLanded"),
    "set-hash": ({"ValidatorChangeScheduled"}, "ValidatorChangeScheduled"),
    "state-hash": (LISTS_OF_ADDRESSES.keys(), "ListCreated or ListUpdated"),
    "lines-differ": ({TRANSACTION}, f"label {TRANSACTION}"),
    "asset": ({NOTE_NUMBER}, f"label {NOTE_NUMBER}"),
}
# The fields that name the fault of a refused case of a name. Such a case has exactly one
# of them. changedByte has its reasons in CHANGED_BYTE_REASONS, and each other field has
# the reason length.
FAULT_FIELDS = ("extraBytes", "missingBytes", "recordLength", "changedByte")
# ADR-117 point 2, ADR-118 point 3, ADR-119 point 3 and ADR-122 point 3: what a changed byte
# can be refused as, for each event and the question.
# The three calls are not here, because their input has no fixed byte of its own.
CHANGED_BYTE_REASONS = {
    "Deposited": ("padding", "unknown-code", "version"),
    "RootRejected": ("padding",),
    "RootVoided": ("padding",),
    "RootDelayed": ("padding",),
    "PayoutRefused": ("padding", "unknown-code"),
    "ExitEntry": ("padding", "unknown-code"),
    "isSanctioned": ("padding", "unknown-code"),
    "RootLanded": ("padding", "length", "root-hash"),
    "RootConfirmed": ("padding",),
    "VotePassed": ("padding", "length", "seats", "unknown-code", "version"),
    "BackupSwitched": ("padding",),
    "QuickLanded": ("padding", "length", "line-count"),
    "Paid": ("padding", "unknown-code"),
    "ForcedRevealed": ("padding", "length", "unknown-code"),
    "ExitRevealed": ("padding", "length", "unknown-code"),
    "RequestReopened": ("padding",),
    "ValidatorChangeScheduled": ("padding", "length", "set-hash"),
    "ClosingStarted": ("padding",),
    "DataPosted": ("padding", "length"),
    "RootFinished": ("padding",),
    "QuickRejected": ("padding",),
    "PaymentFailed": ("padding",),
    "Sealed": ("padding",),
    "KeyTakenOver": ("padding",),
    "VoteEnded": ("padding", "unknown-code"),
    "ExitOpened": ("padding",),
    "PayAddressSet": ("padding",),
    "ListCreated": ("padding", "length", "state-hash"),
    "ListUpdated": ("padding", "length", "state-hash"),
}
# extraBytes is older than the names and also stands in cases of the label 0x0508.
ONLY_IN_A_NAME = frozenset(FAULT_FIELDS) - {"extraBytes"}

# Every field of an input by its form, so a misspelled name cannot pass unchecked.
HEX_FIELDS = frozenset(
    """
    actionCode address backupBridgeKey backupKey blobChain bridgeKey caller
    cancelledActionCode changeNoteHash child0 child1 child2 child3 codeHash contentHash contract
    dataHash depositTreeRoot disputedTreeRoot ethereumAccount ethereumBlockHash
    extraBytes feePot firstMarker firstNewKey higherMarker interfaceVersion key keyPath keyRoot
    lander lastSietchBlockHash leaderName leaf leanSphincsKey leftOut lineId linePart linkKey listContract
    longfellowProof lowerMarker marker message message0 message1
    nameAndKeysHash networkHash networkName newAddress newOracleContract newRootContract
    newSetHash nextSetHash node noteHash noteHash0 noteHash1 noteLeaf noteTreeRoot number
    oldKey oldMarker1 oldMarker2 oldSpend1 oldSpend2 oldTipHash oneTimeKey owner ownerSeats paidSeatsMap
    parentBlockHash parentRootHash payAddress payHash payerSecret plonky3Proof previousMessageHash
    previousValue publicKey randomNumber
    randomness receiver requestAnswersRoot root rootContract rootHash rowType salt seal secondMarker
    secondNewKey secondRoot seed
    sender sietchBlockHash signingSetHash slhDsaKey spendLabelTreeRoot spendSecret
    spendSecretHash stateHashBefore taggingBlockHash token transactionHash typeCode uploader
    validatorSeats value
    versionedHash votingKeyMlDsa votingKeySlhDsa watcherSeats withdrawalLinesRoot withdrawalTag
    """.split()
)
NUMBER_FIELDS = frozenset(
    """
    actionNumber addressNumber age alreadyTaken amount amountCredited amountOwed
    amountReceived amountSent answer archiveWeiADay asset batchNumber cancelledActionNumber chainId
    currentQuickNumber currentRestartNumber dataLength date dayMade deadline
    depositNumber endDate endsAt endTime entryKind ethereumBlockNumber ethereumBlockTime
    feeCharged feeCredits fileDate filedAt firstSeat firstSietchBlockNumber gasDeposit generation highestDepositCovered
    highestFeeAccepted holdActionNumber index keyIndex keyType kind landerPart landingPart
    landingTime lapsesAt lastNormalRequestAnswered lastNormalRequestRead lastOldBlockNumber
    lastOldBlockRestartNumber lastReopenedPlaceAnswered lastReopenedPlaceRead lastSietchBlockNumber
    lengthInSeconds level lineEWeiADay lineIndex longfellowLength messageNumber missingBytes
    newCap newFee newGeneration notesInTree numberOfKeys numberOfLines numberOfRows outputIndex payoutTip
    place plonky3Length
    position queue quickFee quickNumber recordLength recordNumber reference requestNumber reserve
    restartNumber revealBlock revealTime rootHeight route sealTime seat secondSeat
    sequenceNumber share sibling sietchBlockNumber startTime taggingBlockNumber takesEffectAt
    time tip tokenAmount unitsPerCredit updateNumber uploadNumber validatorWeiADay vault
    version voteResult watcherWeiADay weiPerCredit withdrawalAge
    contentLength epoch firstOperationKept gasPrice highestBatchNumber highestDepositWithNote
    numberOfDatabases numberOfOperations numberOfVaults oldTipNumber openProofBytes parentView
    placeInNextOldBlock price quickRoom quickUse timeInMilliseconds view
    """.split()
)
# The fields that change a path by key, each with the one key that it holds.
KEY_PATH_FIELDS = {
    "cutSibling": "sibling",
    "extraSibling": "value",
    "omittedSibling": "sibling",
    "zeroSibling": "sibling",
}
TREES_BY_KEY = frozenset({"0x0402", "0x0404"})
# Fields that stand at the top of an input and in no object below it.
TOP_ONLY = (
    KEY_PATH_FIELDS.keys()
    | ONLY_IN_A_NAME
    | {"numberOfKeys", "numberOfRows", *COUNTS_OF_A_BLOCK_HEADER, *PROOF_LENGTHS}
)
GROUP_FIELDS = frozenset(
    {
        "additions",
        "addresses",
        "blobs",
        "changedSibling",
        "databases",
        "leaves",
        "lines",
        "newKeys",
        "nodes",
        "pathOf",
        "quotes",
        "removals",
        "rows",
        "seats",
        "shownFor",
        *KEY_PATH_FIELDS,
    }
)

HEX = re.compile(r"0x(?:[0-9a-f]{2})*")
ONE_BYTE = re.compile(r"0x[0-9a-f]{2}")
TWO_BYTES = re.compile(r"0x[0-9a-f]{4}")
DECIMAL = re.compile(r"0|[1-9][0-9]*")
LABEL_NUMBER = re.compile(r"0x[0-9a-f]{4}")

LABEL_KEYS = ["number", "name", "hash", "length"]
CASE_KEYS = ["id", "label", "input"]
OPTIONAL_CASE_KEYS = ["refused", "failure", "madeFrom", "forbidden"]
EXPECTED_VALUES = frozenset({"bytes", "result", "signed", "statement"})


class Refused(Exception):
    pass


def matches(pattern: re.Pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def parse(data: bytes, name: str):
    def unique(pairs):
        found = {}
        for key, value in pairs:
            if key in found:
                raise Refused(f"{name}: duplicate key {key!r}")
            found[key] = value
        return found

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    except ValueError as error:
        raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error


def read(folder: Path, name: str):
    try:
        data = (folder / name).read_bytes()
    except OSError as error:
        raise Refused(f"{name}: cannot be read ({type(error).__name__})") from error
    return parse(data, name)


def fixed_lengths(labels) -> dict[str, bool]:
    """Label number to whether it has a fixed length."""
    if not isinstance(labels, list):
        raise Refused("labels.json: not a list")
    found = {}
    for position, entry in enumerate(labels):
        where = f"labels.json: entry {position}"
        if not isinstance(entry, dict) or sorted(entry) != sorted(LABEL_KEYS):
            raise Refused(f"{where}: the keys must be {', '.join(LABEL_KEYS)}")
        number, length = entry["number"], entry["length"]
        if not matches(LABEL_NUMBER, number):
            raise Refused(f"{where}: number is not 0x and four lower-case hex digits")
        where = f"labels.json: label {number}"
        if number in found:
            raise Refused(f"{where} stands twice")
        if not isinstance(entry["name"], str) or not entry["name"]:
            raise Refused(f"{where}: name is not text")
        if entry["hash"] not in ("keccak256", "shake256"):
            raise Refused(f"{where}: hash must be keccak256 or shake256")
        if length is not None and not matches(DECIMAL, length):
            raise Refused(f"{where}: length is not decimal text or null")
        found[number] = length is not None
    return found


def cases_of(inputs, name: str = INPUTS) -> list:
    keys = ["interfaceVersion", "cases"]
    if not isinstance(inputs, dict) or sorted(inputs) != sorted(keys):
        raise Refused(f"{name}: the keys must be {', '.join(keys)}")
    if inputs["interfaceVersion"] != INTERFACE_VERSION:
        raise Refused(f"{name}: interfaceVersion must be {INTERFACE_VERSION}")
    if not isinstance(inputs["cases"], list) or not inputs["cases"]:
        raise Refused(f"{name}: no cases")
    return inputs["cases"]


def check_fields(fields: dict, forbidden: dict, file: str):
    for name, value in fields.items():
        if name in EXPECTED_VALUES:
            raise Refused(f"{name} is not allowed in {file}")
        if name in HEX_FIELDS:
            if not matches(HEX, value):
                raise Refused(f"field {name} is not 0x and lower-case hex bytes")
        elif name in NUMBER_FIELDS:
            if not matches(DECIMAL, value):
                raise Refused(f"field {name} is not decimal text")
            check_sample_value(name, value, forbidden)
        elif name == "changedByte":
            check_changed_byte(value)
        elif name == "messageBefore":
            check_message_before(value, forbidden, file)
        elif name in GROUP_FIELDS:
            group = value if isinstance(value, list) else [value]
            if not all(isinstance(item, dict) for item in group):
                raise Refused(f"field {name} is not an object or a list of objects")
            for item in group:
                for below in item:
                    if below in TOP_ONLY:
                        raise Refused(f"field {below} does not stand at the top of the input")
                check_fields(item, forbidden, file)
        else:
            raise Refused(f"unknown field {name}")


def names_in(held) -> set[str]:
    """The names of the fields at any depth."""
    if isinstance(held, dict):
        return set(held).union(*map(names_in, held.values()))
    if isinstance(held, list):
        return set().union(*map(names_in, held))
    return set()


def check_blob_chain(fields: dict):
    if fields.keys() == STEP_FIELDS:
        return
    if fields.keys() != CHAIN_FIELDS:
        raise Refused(
            f"a case of label {BLOB_CHAIN} has previousValue and versionedHash, or blobs, "
            "and no other field"
        )
    blobs = fields["blobs"]
    if not isinstance(blobs, list) or not blobs:
        raise Refused("field blobs is not a list with at least one entry")
    check_blobs(blobs)


def check_data_posted(fields: dict):
    others = {name: value for name, value in fields.items() if name != "blobs"}
    misplaced = names_in(others) & (STEP_FIELDS | CHAIN_FIELDS)
    if "versionedHash" in misplaced:
        raise Refused(f"field versionedHash stands in {DATA_POSTED} only in blobs")
    if misplaced:
        raise Refused(f"field {min(misplaced)} is only for a case of label {BLOB_CHAIN}")
    blobs = fields.get("blobs", [])
    if not isinstance(blobs, list):
        raise Refused(f"field blobs of {DATA_POSTED} is not a list")
    check_blobs(blobs)


def check_blobs(blobs: list):
    if any(blob.keys() != {"versionedHash"} for blob in blobs):
        raise Refused("each entry of blobs holds versionedHash and nothing else")


def check_transaction(case: dict):
    """A case whose type code is on the list has the fields of its type and no other. A
    refused case with another code belongs to no type, and has the fields of the case it
    is made from."""
    fields = case["input"]
    code = fields.get("typeCode")
    if code not in TRANSACTION_FIELDS:
        if "refused" not in case:
            raise Refused(
                f"a good case of label {TRANSACTION} has a type code of the list, not {code!r}"
            )
        return
    where = f"a case of label {TRANSACTION} with type code {code}"
    for name in TRANSACTION_FIELDS[code]:
        if name not in fields:
            raise Refused(f"{where} has no field {name}")
    for name in fields:
        if name not in TRANSACTION_FIELDS[code]:
            raise Refused(f"{where} has the field {name}, which that type does not have")
    if code not in LINES_OF_A_WITHDRAWAL:
        return
    count, words = LINES_OF_A_WITHDRAWAL[code]
    lines = fields["lines"]
    if not isinstance(lines, list) or len(lines) != count:
        raise Refused(f"a withdrawal with type code {code} has exactly {words} in lines")
    if any(line.keys() != LINE_FIELDS for line in lines):
        raise Refused(
            "each line of a withdrawal holds the eight fields of a line 0x0302 and nothing else"
        )


def check_posted_data(case: dict):
    fields, refused = case["input"], "refused" in case
    where = f"a case of label {POSTED_DATA}"
    if missing := HEADER_FIELDS - fields.keys():
        raise Refused(f"{where} has no field {min(missing)}")
    known = HEADER_FIELDS | FAULTS_OF_POSTED_DATA if refused else HEADER_FIELDS
    if extra := fields.keys() - known:
        raise Refused(f"{where} has the field {min(extra)}, which that label does not have")
    if not isinstance(fields["rows"], list):
        raise Refused(f"field rows of label {POSTED_DATA} is not a list")
    for row in fields["rows"]:
        check_row(row, refused)


def check_row(row: dict, refused: bool):
    """A row whose type is on the list has exactly the fields of its type. In a refused case
    a row may have another type. check_origin compares its fields with those of the row it
    is made from."""
    if "rowType" not in row:
        raise Refused(f"a row of label {POSTED_DATA} has no field rowType")
    for name in ("rowType", "linePart"):
        if name in row and not matches(TWO_BYTES, row[name]):
            raise Refused(f"field {name} of a row is not two bytes")
    for name, codes in CODES_OF_A_ROW.items():
        if not refused and name in row and row[name] not in codes:
            raise Refused(
                f"a good case of label {POSTED_DATA} has a {name} of the list, "
                f"not {row[name]!r}"
            )
    code = row["rowType"]
    if code in ROW_FIELDS:
        where = f"a row of type {code}"
        if missing := ROW_FIELDS[code] - row.keys():
            raise Refused(f"{where} has no field {min(missing)}")
        if extra := row.keys() - ROW_FIELDS[code]:
            raise Refused(f"{where} has the field {min(extra)}, which that row does not have")
    check_not_reserved(row)


def check_block_header(case: dict):
    fields, refused = case["input"], "refused" in case
    where = f"a case of label {BLOCK_HEADER}"
    if missing := BLOCK_FIELDS - fields.keys():
        raise Refused(f"{where} has no field {min(missing)}")
    known = BLOCK_FIELDS | FAULTS_OF_A_BLOCK_HEADER if refused else BLOCK_FIELDS
    if extra := fields.keys() - known:
        raise Refused(f"{where} has the field {min(extra)}, which that label does not have")
    for name, wanted in ENTRY_FIELDS.items():
        if not isinstance(fields[name], list):
            raise Refused(f"field {name} of label {BLOCK_HEADER} is not a list")
        for entry in fields[name]:
            if missing := wanted - entry.keys():
                raise Refused(f"an entry of {name} has no field {min(missing)}")
            if extra := entry.keys() - wanted:
                raise Refused(
                    f"an entry of {name} has the field {min(extra)}, "
                    "which such an entry does not have"
                )
    if not refused:
        check_good_block_header(fields)


def check_good_block_header(fields: dict):
    where = f"a good case of label {BLOCK_HEADER}"
    if any(
        int(database["firstOperationKept"]) >= int(database["numberOfOperations"])
        for database in fields["databases"]
    ):
        raise Refused(f"{where} has each firstOperationKept below its numberOfOperations")
    assets = [int(quote["asset"]) for quote in fields["quotes"]]
    if assets != sorted(assets):
        raise Refused(f"{where} has its quotes by asset number, lowest first")


def check_not_reserved(fields: dict):
    number = fields.get("depositNumber")
    if number is not None and int(number) in RESERVED_NUMBERS:
        raise Refused(
            f"depositNumber {number} is in the range 2^40 to 2^40 + 2^39 - 1, "
            "which ADR-113 keeps free"
        )


def check_hash_before(fields: dict):
    if sum(name in fields for name in HASH_BEFORE) != 1:
        raise Refused(f"a reserve message has exactly one of {' and '.join(HASH_BEFORE)}")


def check_message_before(held, forbidden: dict, file: str):
    """The message before, given whole because its hash is a worked-out value: its label
    and the fields of a good case of that label. It may hold the message before it again."""
    if not isinstance(held, dict):
        raise Refused("field messageBefore is not an object")
    fields = dict(held)
    label = fields.pop("messageLabel", None)
    if not isinstance(label, str) or label not in RESERVE_FIELDS:
        raise Refused(
            f"messageBefore has the messageLabel {label!r}, "
            f"which is none of {', '.join(RESERVE_FIELDS)}"
        )
    check_fields(fields, forbidden, file)
    check_hash_before(fields)
    where = f"messageBefore of label {label}"
    for name in RESERVE_FIELDS[label]:
        if name not in fields:
            raise Refused(f"{where} has no field {name}")
    for name in fields:
        if name not in RESERVE_FIELDS[label] and name not in HASH_BEFORE:
            raise Refused(f"{where} has the field {name}, which that message does not have")


def check_changed_byte(held):
    """The one place where an offset stands: it is the fault itself."""
    if not isinstance(held, dict) or sorted(held) != ["offset", "value"]:
        raise Refused("field changedByte must hold offset and value and nothing else")
    if not matches(DECIMAL, held["offset"]):
        raise Refused("field offset is not decimal text")
    if not matches(ONE_BYTE, held["value"]):
        raise Refused("field value of changedByte is not one byte as lower-case hex")


def check_sample_value(name: str, value: str, forbidden: dict):
    """A sample must never be valid where real money is."""
    if forbidden.get(name) == value:
        return
    if name == "chainId" and int(value) != CHAIN_ID:
        raise Refused(f"chainId {value} is not {CHAIN_ID}")
    if name in ("generation", "newGeneration") and int(value) < LOWEST_GENERATION:
        raise Refused(f"{name} {value} is below {LOWEST_GENERATION}")


def check_key_path_fields(case: dict):
    fields = case["input"]
    for name, key in KEY_PATH_FIELDS.items():
        if name not in fields:
            continue
        if not isinstance(fields[name], dict) or list(fields[name]) != [key]:
            raise Refused(f"field {name} must hold {key} and nothing else")
        if (
            case.get("refused") != "path"
            or "pathOf" not in fields
            or case["label"] not in TREES_BY_KEY
        ):
            raise Refused(
                f"field {name} is only for a case refused as path, with pathOf, in a tree by key"
            )


def number_of_lines(fields: dict) -> int | None:
    """None where there is no list of lines."""
    lines = fields.get("lines")
    return len(lines) if isinstance(lines, list) else None


def address_lengths(name: str, fields: dict) -> list[int] | None:
    """The bytes of each address of a list event. None where a list or an address is
    missing."""
    found = []
    for field in LISTS_OF_ADDRESSES[name]:
        entries = fields.get(field)
        if not isinstance(entries, list) or not all("address" in entry for entry in entries):
            return None
        found += [len(entry["address"].removeprefix("0x")) // 2 for entry in entries]
    return found


def is_wrong_list_length(name: str, fields: dict) -> bool:
    """Whether the list itself makes the length wrong: it has no address, or one address
    that is no multiple of 20 bytes beside others of 20. With a multiple of 20 the total
    would fit again."""
    if name not in LISTS_OF_ADDRESSES:
        return False
    lengths = address_lengths(name, fields)
    if lengths is None:
        return False
    others = [length for length in lengths if length != ADDRESS_BYTES]
    return not lengths or (len(others) == 1 and others[0] % ADDRESS_BYTES != 0)


def check_fault_fields(case: dict):
    fields, reason = case["input"], case.get("refused")
    faults = [name for name in FAULT_FIELDS if name in fields]
    if case["label"] not in NAMES:
        for name in faults:
            if name in ONLY_IN_A_NAME:
                raise Refused(f"field {name} is only for a case of a name")
        if reason == "padding":
            raise Refused("the reason padding is only for a case of a name")
        return
    if "refused" not in case:
        if faults:
            raise Refused(f"field {faults[0]} is only for a refused case")
        return
    if (
        not faults
        and case["label"] == QUICK_LANDED
        and reason == "line-count"
        and (lines := number_of_lines(fields)) is not None
        and lines not in LINES_OF_A_BATCH
    ):
        return
    if not faults and reason == "length" and is_wrong_list_length(case["label"], fields):
        return
    if len(faults) != 1:
        raise Refused(
            f"a refused case of a name has exactly one of {', '.join(FAULT_FIELDS)}"
        )
    [fault] = faults
    reasons = ("length",)
    if fault == "changedByte":
        if case["label"] not in CHANGED_BYTE_REASONS:
            raise Refused("field changedByte is not for a case of a call")
        reasons = CHANGED_BYTE_REASONS[case["label"]]
    if reason not in reasons:
        raise Refused(
            f"field {fault} goes with the reason {' or '.join(reasons)}, not {reason!r}"
        )
    if fault == "changedByte" and reason == "padding" and fields[fault]["value"] == "0x00":
        raise Refused("field value of changedByte is 0x00, which a padding byte has already")
    if fault == "recordLength" and case["label"] != DEPOSITED:
        raise Refused(f"field recordLength is only for {DEPOSITED}")
    if fault == "missingBytes" and int(fields[fault]) < 1:
        raise Refused("field missingBytes is not at least 1")
    if fault == "extraBytes" and fields[fault] == "0x":
        raise Refused("field extraBytes holds no byte")


def check_failure(case: dict):
    wanted = case["label"] in RESERVE_FIELDS and "refused" in case
    if "failure" not in case:
        if wanted:
            raise Refused("the key failure is missing")
        return
    if not wanted:
        raise Refused(f"failure is only for a refused case of {RESERVE_LABELS}")
    failure = case["failure"]
    if not isinstance(failure, str) or failure not in FAILURES:
        raise Refused(f"unknown failure {failure!r}")


def check_case(case: dict, lengths: dict, file: str):
    for key in case:
        if key in EXPECTED_VALUES:
            raise Refused(f"{key} is not allowed in {file}")
        if key not in CASE_KEYS + OPTIONAL_CASE_KEYS:
            raise Refused(f"unknown key {key}")
    for key in CASE_KEYS:
        if key not in case:
            raise Refused(f"the key {key} is missing")
    label = case["label"]
    if not isinstance(label, str) or (label not in lengths and label not in NAMES):
        raise Refused(f"label {label!r} is not in labels.json")
    if "refused" in case:
        reason = case["refused"]
        if not isinstance(reason, str) or reason not in REASONS:
            raise Refused(f"unknown refusal reason {reason!r}")
        if reason in REASON_LABELS:
            labels, words = REASON_LABELS[reason]
            if label not in labels:
                raise Refused(f"the reason {reason} is only for a case of {words}")
    check_failure(case)
    forbidden = case.get("forbidden", {})
    if not isinstance(forbidden, dict) or not all(
        name in ("chainId", "generation") and matches(DECIMAL, value)
        for name, value in forbidden.items()
    ):
        raise Refused("forbidden must name chainId or generation with a value")
    if not isinstance(case["input"], dict):
        raise Refused("input is not an object")
    check_fields(case["input"], forbidden, file)
    if label == BLOB_CHAIN:
        check_blob_chain(case["input"])
    elif label == DATA_POSTED:
        check_data_posted(case["input"])
    elif misplaced := names_in(case["input"]) & (STEP_FIELDS | CHAIN_FIELDS):
        raise Refused(f"field {min(misplaced)} is only for a case of label {BLOB_CHAIN}")
    if label in RESERVE_FIELDS:
        check_hash_before(case["input"])
    if "numberOfKeys" in case["input"] and not (label == NEW_KEYS and "refused" in case):
        raise Refused(f"field numberOfKeys is only for a refused case of label {NEW_KEYS}")
    for name in PROOF_LENGTHS:
        if name in case["input"] and not (label == PROOF and "refused" in case):
            raise Refused(f"field {name} is only for a refused case of label {PROOF}")
    if "numberOfRows" in case["input"] and not (label == POSTED_DATA and "refused" in case):
        raise Refused(f"field numberOfRows is only for a refused case of label {POSTED_DATA}")
    for name in COUNTS_OF_A_BLOCK_HEADER:
        if name in case["input"] and not (label == BLOCK_HEADER and "refused" in case):
            raise Refused(f"field {name} is only for a refused case of label {BLOCK_HEADER}")
    for name in sorted(names_in(case["input"]) & ONLY_IN_LABEL.keys()):
        if label not in ONLY_IN_LABEL[name]:
            labels = " or ".join(ONLY_IN_LABEL[name])
            raise Refused(f"field {name} is only for a case of label {labels}")
    if label == TRANSACTION:
        check_transaction(case)
    if label == POSTED_DATA:
        check_posted_data(case)
    if label == BLOCK_HEADER:
        check_block_header(case)
    if label == NOTE_NUMBER:
        check_not_reserved(case["input"])
    check_key_path_fields(case)
    code = case["input"].get("actionCode")
    coded = label in (ACTION, VOTE_PASSED)
    if coded and "refused" not in case and code not in ACTION_CODES:
        words = f"label {ACTION}" if label == ACTION else label
        raise Refused(f"a good case of {words} has an action code of the list, not {code!r}")
    kind = case["input"].get("entryKind")
    if label == PAY_EXIT and "refused" not in case and kind not in ENTRY_KINDS:
        raise Refused(
            f"a good case of {PAY_EXIT} has an entry kind of the list, not {kind!r}"
        )
    if (
        label == QUICK_LANDED
        and "refused" not in case
        and number_of_lines(case["input"]) not in LINES_OF_A_BATCH
    ):
        raise Refused(f"a good case of {QUICK_LANDED} has 1 to 32 lines")
    result = case["input"].get("voteResult")
    if label == VOTE_ENDED and "refused" not in case and result not in VOTE_RESULTS:
        raise Refused(
            f"a good case of {VOTE_ENDED} has a result of the list, not {result!r}"
        )
    if label in LISTS_OF_ADDRESSES and "refused" not in case:
        lengths_found = address_lengths(label, case["input"])
        if not lengths_found or set(lengths_found) != {ADDRESS_BYTES}:
            raise Refused(
                f"a good case of {label} has at least 1 address, each of 20 bytes"
            )
    check_fault_fields(case)


def case_problems(files: dict[str, list], lengths: dict) -> list[str]:
    found = []
    identifiers = set()
    for file, cases in files.items():
        for position, case in enumerate(cases):
            identifier = case.get("id") if isinstance(case, dict) else None
            if not isinstance(identifier, str) or not identifier:
                where = "" if file == INPUTS else f"{file}: "
                found.append(f"{where}case number {position}: no id")
                continue
            try:
                if identifier in identifiers:
                    raise Refused("the id is used twice")
                identifiers.add(identifier)
                check_case(case, lengths, file)
            except Refused as error:
                found.append(f"case {identifier}: {error}")
    return found


def size_change(good: dict, other: dict) -> int | None:
    """Bytes gained, if the two inputs differ in exactly one hex field. That field may stand
    in one object of a list: a validator set has no hex field at the top of its input."""
    if good.keys() != other.keys():
        return None
    changed = [name for name in good if good[name] != other[name]]
    if len(changed) != 1:
        return None
    before, after = good[changed[0]], other[changed[0]]
    if changed[0] in VARYING_HEX_FIELDS:
        return None
    if changed[0] in HEX_FIELDS:
        return (len(after) - len(before)) // 2
    if not (isinstance(before, list) and isinstance(after, list) and len(before) == len(after)):
        return None
    objects = [(a, b) for a, b in zip(before, after) if a != b]
    return size_change(*objects[0]) if len(objects) == 1 else None


def layouts(cases: list, lengths: dict) -> list[tuple[str, str, list]]:
    """Every layout as its name, its label and its cases. A case of an action whose code
    is not on the list belongs to none, nor does a case of a transaction whose type code
    is not, nor a case of payExit whose entry kind is not."""
    found = []
    for label in lengths:
        own = [case for case in cases if case["label"] == label]
        if label == TRANSACTION:
            for code in TRANSACTION_FIELDS:
                typed = [case for case in own if case["input"].get("typeCode") == code]
                found.append((f"label {label} with type code {code}", label, typed))
            continue
        if label != ACTION:
            found.append((f"label {label}", label, own))
            continue
        for code in ACTION_CODES:
            coded = [case for case in own if case["input"].get("actionCode") == code]
            found.append((f"label {label} with action code {code}", label, coded))
    for name in NAMES:
        own = [case for case in cases if case["label"] == name]
        if name != PAY_EXIT:
            found.append((name, name, own))
            continue
        for kind in ENTRY_KINDS:
            of_kind = [case for case in own if case["input"].get("entryKind") == kind]
            found.append((f"{name} with entry kind {kind}", name, of_kind))
    return found


def named_coverage_problems(name: str, label: str, own: list) -> list[str]:
    """What the cases of a name, or of one kind of payExit, lack."""
    good = [case["input"] for case in own if "refused" not in case]
    if not good:
        return [f"{name} has no good case"]
    # A fault field stands in refused cases only, so no good case passes for one of these.
    every = [case["input"] for case in own]
    found = []
    if not any(other == {**fields, "missingBytes": "1"} for fields in good for other in every):
        found.append(f"{name} has no refused case with one byte missing")
    if not any(
        matches(ONE_BYTE, other.get("extraBytes"))
        and other == {**fields, "extraBytes": other["extraBytes"]}
        for fields in good
        for other in every
    ):
        found.append(f"{name} has no refused case with one byte more")
    if label in ROUTED:
        found += [
            f"{name} has no good case of route {route}"
            for route in ROUTES
            if all(fields.get("route") != route for fields in good)
        ]
    if label == VOTE_ENDED:
        found += [
            f"{name} has no good case of result {result}"
            for result in VOTE_RESULTS
            if all(fields.get("voteResult") != result for fields in good)
        ]
    if label == PAY_EXIT and good[0]["entryKind"] == KIND_WITH_TWO_RECORDS:
        found += [
            f"{name} has no good case with a {word} record"
            for kind, word in RECORD_KINDS.items()
            if all(fields.get("kind") != kind for fields in good)
        ]
    return found


def coverage_problems(cases: list, lengths: dict) -> list[str]:
    found = []
    for name, label, own in layouts(cases, lengths):
        if label in NAMES:
            found += named_coverage_problems(name, label, own)
            continue
        if label in LATER_ROUNDS:
            if own:
                found.append(f"{name} has a case, take it off the later-round list")
            continue
        good = [case["input"] for case in own if "refused" not in case]
        if not good:
            found.append(f"{name} has no good case")
        elif label in NO_HEX_FIELD:
            found += [
                f"{name} is on the no-hex list, but case {case['id']} has a hex field"
                for case in own
                if HEX_FIELDS & case["input"].keys()
            ]
        elif (
            lengths[label]
            or label in (ACTION, TRANSACTION)
            or label in VARYING_WITH_LENGTH_CASES
        ):
            wrong = [case["input"] for case in own if case.get("refused") == "length"]
            changes = {size_change(a, b) for a in good for b in wrong}
            for change, word in ((-1, "short"), (1, "long")):
                if change not in changes:
                    found.append(f"{name} has no refused case that is one byte too {word}")
        # One step alone does not show how the running value is carried to the next blob.
        if label == BLOB_CHAIN and all(len(fields.get("blobs", ())) < 2 for fields in good):
            found.append(f"{name} has no good chain of two blobs or more")
        if label == POSTED_DATA and good:
            shown = set().union(*map(row_types, good))
            found += [
                f"{name} has no good case with a row of type {code}"
                for code in ROW_FIELDS
                if code not in shown
            ]
    return found


def row_types(fields: dict) -> set[str]:
    return {row["rowType"] for row in fields.get("rows", ())}


def is_moved_place(good: dict, other: dict) -> bool:
    """Whether `other` is `good` with the place of pathOf replaced, in leaves and pathOf."""
    before, after = good.get("pathOf"), other.get("pathOf")
    leaves = good.get("leaves")
    if not (isinstance(before, dict) and isinstance(after, dict) and isinstance(leaves, list)):
        return False
    if len(before) != 1 or before.keys() != after.keys():
        return False
    [(field, place)] = before.items()
    moved = [
        {**leaf, field: after[field]} if leaf.get(field) == place else leaf
        for leaf in leaves
    ]
    return other == {**good, "leaves": moved, "pathOf": after}


def is_one_change(good: dict, other: dict) -> bool:
    if good.keys() - other.keys():
        return False
    changed = [name for name in other if good.get(name) != other[name]]
    if "leaves" in changed:
        return is_moved_place(good, other)
    return len(changed) == 1


def check_origin(case: dict, by_id: dict):
    if "refused" not in case:
        if "madeFrom" in case:
            raise Refused("only a refused case has madeFrom")
        return
    if "madeFrom" not in case:
        raise Refused("the key madeFrom is missing")
    origin = case["madeFrom"]
    if not isinstance(origin, str):
        raise Refused("madeFrom is not text")
    good = by_id.get(origin)
    if good is None:
        raise Refused(f"madeFrom names {origin!r}, which is no case")
    if "refused" in good:
        raise Refused(f"madeFrom names {origin!r}, which is refused")
    if good["label"] != case["label"]:
        raise Refused(f"madeFrom names {origin!r}, which has another label")
    if not is_one_change(good["input"], case["input"]):
        raise Refused(f"the input is not that of {origin!r} with one change")
    if case["label"] == POSTED_DATA:
        # A row of an unknown type has no fields of its own to be compared with.
        before, after = good["input"]["rows"], case["input"]["rows"]
        if [row.keys() for row in before] != [row.keys() for row in after]:
            raise Refused(f"the rows do not have the fields of the rows of {origin!r}")


def origin_problems(cases: list) -> list[str]:
    by_id = {case["id"]: case for case in cases}
    found = []
    for case in cases:
        try:
            check_origin(case, by_id)
        except Refused as error:
            found.append(f"case {case['id']}: {error}")
    return found


def values_of(fields: dict, names: set) -> list:
    """The values of these fields. The list of new keys counts with each key in it."""
    found = []
    for name in names:
        held = fields[name]
        if name != KEY_LIST:
            found.append(held)
            continue
        found += [entry.get("key") for entry in (held if isinstance(held, list) else [held])]
    return found


def line_values(fields: dict, names: frozenset) -> list:
    """The values of these fields in the lines of a withdrawal. A value that is the same in
    both lines counts once where the ADR makes it so."""
    found = []
    for name in names:
        held = [line[name] for line in fields.get("lines", ())]
        found += set(held) if name in SAME_IN_BOTH_LINES else held
    return found


def row_values(fields: dict, known: frozenset) -> list:
    """The values of these fields in the rows of the posted data."""
    names = known - MAY_BE_EQUAL_IN_ROWS
    return [row[name] for row in fields.get("rows", ()) for name in names & row.keys()]


def entry_values(fields: dict, known: frozenset) -> list:
    """The values of these fields in the databases and quotes of a block header."""
    return [
        entry[name]
        for field in ENTRY_FIELDS
        for entry in fields.get(field, ())
        for name in known & entry.keys()
    ]


def shows_both_counts(label: str, fields: dict) -> bool:
    """A block header with as many databases as vaults does not show a program that swaps
    the two counts."""
    return label != BLOCK_HEADER or len(fields["databases"]) != len(fields["quotes"])


def equal_value_problems(cases: list, lengths: dict) -> list[str]:
    """Layouts where a program could swap two fields and no good case would show it."""
    found = []
    for name, label, own in layouts(cases, lengths):
        good = [case["input"] for case in own if "refused" not in case]
        # A reserve message is asked for every field of its label, and for the hash of the
        # message before: a good case that gives that message does not show where it stands.
        asked = {*RESERVE_FIELDS[label], HASH_BEFORE[0]} if label in RESERVE_FIELDS else set()
        for kind, known in (("number", NUMBER_FIELDS), ("hex", HEX_FIELDS | {KEY_LIST})):
            if label == VOTE_PASSED:
                names = known & VOTE_PASSED_FIELDS
            else:
                names = set().union(known & asked, *(known & fields.keys() for fields in good))
            # A transaction is asked over the values in its lines too, so a withdrawal with
            # one number at the top is not passed over.
            in_lines = known & LINE_FIELDS if label == TRANSACTION else frozenset()
            if len(names) < 2 and not in_lines:
                continue
            # Posted data is asked over its rows too, in one case with a row of every type.
            in_rows = ROW_FIELDS.keys() if label == POSTED_DATA else set()
            if not any(
                names <= fields.keys()
                and in_rows <= row_types(fields)
                and shows_both_counts(label, fields)
                and len(
                    set(
                        values := values_of(fields, names)
                        + line_values(fields, in_lines)
                        + row_values(fields, known)
                        + entry_values(fields, known)
                    )
                )
                == len(values)
                for fields in good
            ):
                words = (
                    " and other numbers of databases and vaults" if label == BLOCK_HEADER else ""
                )
                found.append(
                    f"{name} has no good case with all its {kind} fields different{words}"
                )
    return found


def counts_of(cases: list) -> dict[str, str]:
    """Label number to the number of its cases as decimal text, in ascending order."""
    found = Counter(case["label"] for case in cases)
    return {label: str(found[label]) for label in sorted(found)}


def listed_problems(cases, given: list) -> list[str]:
    """How the worked-out `cases` are not those of inputs.json, which are `given`."""
    if not isinstance(cases, list):
        return ["cases is not a list"]
    names = [case.get("id") if isinstance(case, dict) else None for case in cases]
    wanted = [case["id"] for case in given]
    if names != wanted:
        missing = [f"case {name}: is missing" for name in wanted if name not in names]
        extra = [
            f"case number {position}: is not in inputs.json"
            for position, name in enumerate(names)
            if name not in wanted
        ]
        if missing or extra:
            return missing + extra
        moved = next(a for a, b in zip_longest(names, wanted) if a != b)
        return [f"case {moved}: is not in its place"]
    found = []
    for case, origin in zip(cases, given):
        differing = [key for key in ("label", "input") if case.get(key) != origin[key]]
        for key in ("refused", "failure"):
            if (key in case, case.get(key)) != (key in origin, origin.get(key)):
                differing.append(key)
        found += [
            f"case {origin['id']}: field {key} is not that of inputs.json" for key in differing
        ]
    return found


def vector_problems(folder: Path) -> list[str]:
    """Checks sietch-vectors.json against an inputs.json that has passed."""
    try:
        given = cases_of(read(folder, "inputs.json"))
        document = read(folder, PUBLISHED)
    except Refused as error:
        return [str(error)]
    if not isinstance(document, dict) or sorted(document) != sorted(PUBLISHED_KEYS):
        return [f"{PUBLISHED}: the keys must be {', '.join(PUBLISHED_KEYS)}"]
    if document["interfaceVersion"] != INTERFACE_VERSION:
        return [f"{PUBLISHED}: interfaceVersion must be {INTERFACE_VERSION}"]
    found = listed_problems(document["cases"], given)
    counts, wanted = document["counts"], counts_of(given)
    if not isinstance(counts, dict):
        found.append("counts is not an object")
    else:
        found += [
            f"counts: the number for label {label} is wrong"
            for label in sorted(counts.keys() | wanted.keys())
            if counts.get(label) != wanted.get(label)
        ]
    return [f"{PUBLISHED}: {problem}" for problem in found]


def input_problems(folder: Path) -> list[str]:
    """Checks labels.json and the inputs, as is needed to write the published file."""
    try:
        lengths = fixed_lengths(read(folder, "labels.json"))
        files = {INPUTS: cases_of(read(folder, INPUTS))}
        for name in WAITING_INPUTS:
            # exists() would take a link that leads nowhere for no file and pass over it.
            if os.path.lexists(folder / name):
                files[name] = cases_of(read(folder, name), name)
    except Refused as error:
        return [str(error)]
    cases = [case for own in files.values() for case in own]
    # The last two read fields that the first two have made sure of.
    return (
        case_problems(files, lengths)
        or coverage_problems(cases, lengths)
        or origin_problems(cases) + equal_value_problems(cases, lengths)
    )


def problems(folder: Path) -> list[str]:
    return input_problems(folder) or vector_problems(folder)


def main(arguments: list[str]) -> int:
    found = problems(Path(arguments[0]) if arguments else VECTORS)
    for problem in found:
        print(problem, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
