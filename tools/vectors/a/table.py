"""The labels, field orders and widths, typed from interface version 0x0100.

Nothing here is taken from the files in vectors/. The run compares the labels
with labels.json, so that one wrong entry there cannot pass into the results.
"""

from collections.abc import Callable, Container
from dataclasses import dataclass


INTERFACE_VERSION = "0x0100"

KECCAK = "keccak256"
SHAKE = "shake256"

# Number: (hash function, bytes with the label). None where there is not
# exactly one length.
LABELS = {
    "0x0101": (KECCAK, 129),
    "0x0102": (KECCAK, 34),
    "0x0103": (KECCAK, 66),
    "0x0104": (KECCAK, 130),
    "0x0105": (KECCAK, 66),
    "0x0106": (KECCAK, 36),
    "0x0107": (KECCAK, 66),
    "0x0108": (KECCAK, 20),
    "0x0201": (KECCAK, 36),
    "0x0202": (KECCAK, 130),
    "0x0203": (KECCAK, 23159),
    "0x0204": (KECCAK, 103),
    "0x0301": (KECCAK, 162),
    "0x0302": (KECCAK, 162),
    "0x0303": (KECCAK, None),
    "0x0304": (KECCAK, 118),
    "0x0401": (KECCAK, 76),
    "0x0402": (KECCAK, 130),
    "0x0403": (KECCAK, 52),
    "0x0404": (KECCAK, 130),
    "0x0405": (KECCAK, 34),
    "0x0406": (KECCAK, 130),
    "0x0407": (KECCAK, 14),
    "0x0408": (KECCAK, 130),
    "0x0409": (KECCAK, 50),
    "0x040a": (KECCAK, 130),
    "0x0501": (KECCAK, 564),
    "0x0502": (KECCAK, 190),
    "0x0503": (KECCAK, 1442),
    "0x0504": (KECCAK, 98),
    "0x0505": (KECCAK, 88),
    "0x0506": (KECCAK, 86),
    "0x0507": (KECCAK, 90),
    "0x0508": (KECCAK, None),
    "0x0509": (KECCAK, 66),
    "0x050b": (KECCAK, 5372),
    "0x050c": (KECCAK, 118),
    "0x050d": (KECCAK, None),
    "0x050e": (KECCAK, None),
    "0x050f": (KECCAK, 198),
    "0x0510": (KECCAK, None),
    "0x0511": (KECCAK, 100),
    "0x0601": (KECCAK, 203),
    "0x0602": (KECCAK, 225),
    "0x0701": (KECCAK, None),
    "0x0702": (KECCAK, 66),
    "0x0801": (KECCAK, None),
    "0x0802": (KECCAK, None),
    "0x0803": (KECCAK, 66),
    "0x0804": (KECCAK, None),
    "0x0805": (KECCAK, None),
    "0x0806": (KECCAK, 2594),
    "0x0807": (KECCAK, None),
    "0x0901": (SHAKE, 46),
    "0x0902": (SHAKE, 44),
    "0x0903": (SHAKE, 34),
    "0x0904": (SHAKE, 44),
    "0x0905": (SHAKE, 3170),
    "0x0906": (SHAKE, 34),
    "0x0907": (SHAKE, 34),
    "0x0908": (SHAKE, 23299),
    "0x0909": (SHAKE, 42),
    "0x090a": (SHAKE, 74),
    "0x090b": (SHAKE, 44),
    "0x090c": (SHAKE, 36),
    "0x090d": (SHAKE, 36),
    "0x090e": (SHAKE, 66),
    "0x090f": (SHAKE, 44),
    "0x0910": (SHAKE, 34),
    "0x0911": (SHAKE, 44),
    "0x0912": (SHAKE, 135),
    "0x0913": (SHAKE, 68),
    "0xff01": (KECCAK, 79),
    "0xff02": (KECCAK, 69),
    "0xff03": (KECCAK, None),
}

# Output bytes of the SHAKE256 labels of this round.
SHAKE_OUTPUT = {"0x0901": 32, "0x0902": 32, "0x0903": 34, "0x0911": 32}


@dataclass(frozen=True)
class Bytes:
    name: str
    size: int = 32
    # The values that exist. None: every value of this size.
    only: tuple | None = None
    # Why another value is refused.
    reason: str | None = None
    # A limit that no reason is named for: the run stops at a value outside it.
    holds: Callable[[bytes], bool] | None = None


@dataclass(frozen=True)
class Number:
    name: str
    size: int
    # The values that exist. None: every value that fits the field.
    allowed: Container[int] | None = None
    # Why another value is refused. None: no reason is named, so the run stops.
    reason: str | None = None


@dataclass(frozen=True)
class Items:
    """A list of objects in the input, written one after the other."""

    name: str
    # How many objects there may be. None: any number.
    count: range | None
    # Each object is hashed as this label, with the label in front.
    label: str | None = None
    # Or, without a label, is written as these fields.
    fields: tuple = ()
    # Why another number of objects is refused. None: the run stops.
    reason: str | None = None
    # Each object is above the one before it, or the case is refused as order.
    rising: bool = False


@dataclass(frozen=True)
class Count:
    """Not given: the number of objects in a list."""

    items: Items
    size: int = 2
    # A field by which an input may give another number to write in its place.
    instead: str | None = None


@dataclass(frozen=True)
class HashOf:
    """Not given: the result of another label, for values of this input."""

    label: str
    # The name of a field of that label: its name in this input.
    takes: dict


@dataclass(frozen=True)
class Name:
    """ASCII text after its length in one byte. The length is not given."""

    name: str


def amount(name: str) -> Number:
    return Number(name, 12, reason="amount")


def position(name: str, end: int) -> Number:
    return Number(name, 8, range(end), "position")


def code(name: str, *values: int) -> Number:
    return Number(name, 2, values, "unknown-code")


DEPOSIT_NUMBER = Number("depositNumber", 8, range(1, 2**32), "deposit-number")


class _NoteNumbers:
    """ADR-113 point 6: the numbers that 0x0108 may hold.

    A deposit, a released SIETCH entry or a payment from a reserve. The range
    that is reserved for pay is in none of them.
    """

    def __contains__(self, number: int) -> bool:
        if number in DEPOSIT_NUMBER.allowed or number in range(2**32 + 1, 2**33):
            return True
        # 2^48 + 2^32 x reserve + sequence number, and the sequence starts at 1.
        return number in range(2**48, 2**48 + 2**47) and number % 2**32 != 0


# The same field as DEPOSIT_NUMBER, which the deposit tree, its leaf and the
# deposit record keep to deposits.
NOTE_NUMBER = Number("depositNumber", 8, _NoteNumbers(), "deposit-number")
GENERATION = Number("generation", 2)

NODE = tuple(Bytes(f"child{child}") for child in range(4))

ASSET = Number("asset", 8)
CHAIN_ID = Number("chainId", 32)
VERSION = Bytes(
    "interfaceVersion",
    2,
    only=(bytes.fromhex(INTERFACE_VERSION[2:]),),
    reason="version",
)
# The start of every signed message.
HEAD = (VERSION, CHAIN_ID)

# A withdrawal line and its tag, after their first hash.
LINE = (
    Bytes("marker"),
    amount("share"),
    ASSET,
    Bytes("receiver", 20),
    amount("quickFee"),
    amount("payoutTip"),
    Bytes("changeNoteHash"),
)
# Their share, fee and tip are held to the rules of a withdrawal.
LINE_LABELS = ("0x0301", "0x0302")
LINES = Items("lines", range(1, 33), label="0x0302", reason="line-count")
# The lines of QuickLanded. It is built with any number of them, and the reader
# refuses the bytes (ADR-119).
EVENT_LINES = Items("lines", None, label="0x0302")

# The blobs of a chain of 0x0702: at least one. The ADR names no upper limit.
BLOBS = Items("blobs", range(1, 2**64), fields=(Bytes("versionedHash"),))
# The hashes of DataPosted, which may also have none (ADR-122).
EVENT_BLOBS = Items("blobs", None, fields=BLOBS.fields)

SEATS = Items(
    "seats",
    range(20, 21),
    fields=(Bytes("leanSphincsKey", 40), Bytes("slhDsaKey")),
)

# ADR-113 point 3: the three messages of a SIETCH reserve.
RESERVE_LABELS = ("0x050f", "0x0510", "0x0511")
TREASURY = 0
# Their common head, after the label.
RESERVE_HEAD = (
    # Any 2 bytes: another version is refused once the message has been read,
    # so that one which cannot be decoded is not called invalid.
    Bytes("interfaceVersion", 2),
    Bytes("networkHash"),
    GENERATION,
    Number("reserve", 2, range(2**15)),
    Number("sequenceNumber", 8, range(1, 2**32)),
    Bytes("previousMessageHash"),
    Number("endTime", 8),
)
# As many as the 1 byte of their number can say.
NEW_KEYS = Items("newKeys", range(256), fields=(Bytes("key"),))
# Where the keys of 0x0510 start, directly after the byte of their number.
NEW_KEYS_AT = 89

# A validator's and an owner's or watcher's seats (ADR-101 section 9, "Seats").
VALIDATOR_SEATS = 20
OWNER_SEATS = range(7)
WATCHER_SEATS = range(5)
# In a change of one watcher: there is no second one.
NO_SEAT = 0xFFFF


def _not_zero(data: bytes) -> bool:
    return any(data)


def _only_validator_seats(data: bytes) -> bool:
    """Of a map with the lowest bit for seat 0."""
    return int.from_bytes(data, "big") < 2**VALIDATOR_SEATS


ADDRESS_BYTES = 20


def _rising_addresses(name: str, count: range | None) -> Items:
    address = Bytes("address", ADDRESS_BYTES)
    return Items(name, count, fields=(address,), rising=True)


# As many as the 2 bytes of their number can say.
ADDITIONS = _rising_addresses("additions", range(2**16))
REMOVALS = _rising_addresses("removals", range(2**16))

# ADR-101 section 9 and ADR-113 point 4: the own values of each action code.
# Its length follows from them.
OWN_VALUES = {
    "0x0001": (Number("lengthInSeconds", 8),),
    "0x0002": (),
    "0x0003": (Number("holdActionNumber", 8),),
    "0x0004": (),
    "0x0005": (),
    "0x0006": (),
    "0x0007": (),
    "0x0008": (Bytes("rootHash"),),
    "0x0009": (
        Number("currentRestartNumber", 8),
        Number("currentQuickNumber", 8),
    ),
    "0x000a": (Number("newGeneration", 2), Bytes("newRootContract", 20)),
    "0x000b": (
        Number("seat", 2, OWNER_SEATS),
        Bytes("oldKey"),
        Bytes("backupKey"),
    ),
    "0x000c": (
        Number("firstSeat", 2, WATCHER_SEATS),
        Bytes("firstNewKey"),
        Number("secondSeat", 2, (*WATCHER_SEATS, NO_SEAT)),
        Bytes("secondNewKey"),
    ),
    "0x000d": (),
    "0x000e": (
        Bytes("cancelledActionCode", 2),
        Number("cancelledActionNumber", 8),
    ),
    "0x000f": (Bytes("newSetHash"),),
    "0x0010": (),
    "0x0011": (),
    "0x0012": (Number("newFee", 2),),
    "0x0013": (amount("weiPerCredit"),),
    "0x0014": (
        amount("validatorWeiADay"),
        amount("watcherWeiADay"),
        amount("archiveWeiADay"),
        amount("lineEWeiADay"),
        Bytes("paidSeatsMap", 4, holds=_only_validator_seats),
    ),
    "0x0015": (Bytes("address", 20),),
    "0x0016": (
        Bytes("token", 20, holds=_not_zero),
        Number("tokenAmount", 32),
    ),
    "0x0017": (Bytes("address", 20),),
    "0x0019": (Number("place", 1, range(5)), Bytes("newAddress", 20)),
    "0x001a": (Bytes("address", 20), Number("updateNumber", 8)),
    "0x001b": (Bytes("newOracleContract", 20), Bytes("codeHash")),
    "0x001c": (amount("newCap"),),
}

ACTION_CODES = tuple(bytes.fromhex(action[2:]) for action in OWN_VALUES)
# These work at once, so no vote with one of them waits to be cancelled.
AT_ONCE = (
    "0x0001", "0x0002", "0x0003", "0x0004", "0x0006", "0x0008", "0x0009",
    "0x000e", "0x0010", "0x0011", "0x0013", "0x001a",
)

# The messages whose 40 signed bytes a case shows.
SIGNED = (
    "0x0501", "0x0502", "0x0504", "0x0505", "0x0506", "0x0507", "0x0508",
    "0x0509", "0x050b", "0x050c", "0x050e", *RESERVE_LABELS, "0xff01",
    "0xff02",
)

VOTING_AND_LINK_KEYS = (
    Bytes("votingKeyMlDsa", 2592),
    Bytes("votingKeySlhDsa", 64),
    Bytes("linkKey", 2592),
)

# The fields after the label, in their order.
FIELDS = {
    "0x0101": (
        Bytes("keyRoot"),
        Bytes("spendSecretHash"),
        Bytes("randomness"),
        Number("keyIndex", 2),
        Number("amount", 12, reason="amount"),
        Number("asset", 8),
        Number("feeCredits", 8),
        Number("version", 1, (1,), "version"),
    ),
    "0x0102": (Bytes("spendSecret"),),
    "0x0103": (Bytes("noteHash"), Bytes("number")),
    "0x0104": NODE,
    "0x0105": (Bytes("oneTimeKey"), Bytes("number")),
    "0x0106": (Bytes("marker"), Number("outputIndex", 2, (0, 1))),
    # Written in ascending order, whichever is named first.
    "0x0107": (Bytes("firstMarker"), Bytes("secondMarker")),
    "0x0108": (GENERATION, Number("asset", 8), NOTE_NUMBER),
    "0x0201": (GENERATION, Bytes("oneTimeKey")),
    "0x0202": NODE,
    "0x0301": (Bytes("oneTimeKey"), *LINE),
    "0x0302": (Bytes("withdrawalTag"), *LINE),
    "0x0303": (LINES,),
    "0x0304": (
        Bytes("oneTimeKey"),
        Bytes("noteHash"),
        Bytes("owner", 20),
        Bytes("salt"),
    ),
    "0x0401": (
        Bytes("marker"),
        code("kind", 1, 2, 3),
        Number("reference", 8),
        Bytes("lineId"),
    ),
    "0x0402": NODE,
    "0x0403": (
        Bytes("lineId"),
        Number("restartNumber", 8),
        Number("batchNumber", 8),
        Number("lineIndex", 2),
    ),
    "0x0404": NODE,
    "0x0405": (Bytes("lineId"),),
    "0x0406": NODE,
    "0x0407": (
        Number("requestNumber", 8),
        code("queue", 1, 2),
        code("answer", 1, 2),
    ),
    "0x0408": NODE,
    "0x0409": (DEPOSIT_NUMBER, Bytes("noteLeaf"), position("position", 2**34)),
    "0x040a": NODE,
    "0x0501": (
        *HEAD,
        Bytes("rootContract", 20),
        GENERATION,
        code("kind", 1, 2, 3, 4),
        Number("rootHeight", 8),
        Bytes("parentRootHash"),
        Number("restartNumber", 8),
        Number("ethereumBlockNumber", 8),
        Bytes("ethereumBlockHash"),
        Number("ethereumBlockTime", 8),
        Number("lastSietchBlockNumber", 8),
        Bytes("lastSietchBlockHash"),
        # At most 2^34.
        Number("notesInTree", 8, range(2**34 + 1)),
        Bytes("noteTreeRoot"),
        Bytes("spendLabelTreeRoot"),
        Bytes("disputedTreeRoot"),
        Bytes("withdrawalLinesRoot"),
        Number("numberOfLines", 8),
        Bytes("requestAnswersRoot"),
        Number("lastNormalRequestAnswered", 8),
        Number("lastReopenedPlaceAnswered", 8),
        Number("highestDepositCovered", 8),
        Bytes("depositTreeRoot"),
        Bytes("dataHash"),
        Bytes("blobChain"),
        Number("dataLength", 8),
        Bytes("signingSetHash"),
        Bytes("nextSetHash"),
    ),
    "0x0502": (
        *HEAD,
        Bytes("rootContract", 20),
        GENERATION,
        Number("restartNumber", 8),
        Number("batchNumber", 8),
        Number("taggingBlockNumber", 8),
        Bytes("taggingBlockHash"),
        Number("deadline", 8),
        Bytes("signingSetHash"),
        Count(LINES),
        HashOf("0x0303", {"lines": "lines"}),
        # In steps of 0.01%, at most all of it.
        Number("landingPart", 2, range(10_001)),
    ),
    "0x0503": (SEATS,),
    "0x0504": (
        *HEAD,
        Bytes("rootContract", 20),
        GENERATION,
        Bytes("newSetHash"),
        Number("actionNumber", 8),
    ),
    "0x0505": (
        *HEAD,
        Bytes("rootContract", 20),
        GENERATION,
        Number("newGeneration", 2),
        Bytes("newRootContract", 20),
        Number("actionNumber", 8),
    ),
    "0x0506": (
        *HEAD,
        GENERATION,
        Number("restartNumber", 8),
        Number("sietchBlockNumber", 8),
        Bytes("sietchBlockHash"),
    ),
    "0x0507": (
        *HEAD,
        Bytes("rootContract", 20),
        GENERATION,
        Bytes("rootHash"),
    ),
    # Before the own values of its code.
    "0x0508": (
        *HEAD,
        Bytes("contract", 20),
        GENERATION,
        Bytes("actionCode", 2, only=ACTION_CODES, reason="unknown-code"),
        Number("actionNumber", 8),
        Number("endDate", 8),
    ),
    "0x0509": (
        *HEAD,
        Bytes("contract", 20),
        GENERATION,
        Number("actionNumber", 8),
    ),
    "0x050b": (
        *HEAD,
        Bytes("rootContract", 20),
        GENERATION,
        Bytes("newSetHash"),
        Number("seat", 2, range(VALIDATOR_SEATS)),
        # The node name.
        HashOf("0x0806", {"linkKey": "linkKey"}),
        *VOTING_AND_LINK_KEYS,
    ),
    "0x050c": (
        *HEAD,
        Bytes("feePot", 20),
        GENERATION,
        Bytes("slhDsaKey"),
        Bytes("payAddress", 20, holds=_not_zero),
        # 1 for the first message of a key.
        Number("messageNumber", 8, range(1, 2**64)),
    ),
    "0x050d": (_rising_addresses("addresses", None),),
    "0x050e": (
        *HEAD,
        Bytes("listContract", 20),
        # The first is 1.
        Number("updateNumber", 8, range(1, 2**64)),
        # The start of a day in UTC.
        Number("fileDate", 8, range(0, 2**64, 86_400)),
        Number("dayMade", 8, range(0, 2**64, 86_400)),
        Bytes("stateHashBefore"),
        Count(ADDITIONS),
        Count(REMOVALS),
        ADDITIONS,
        REMOVALS,
    ),
    "0x050f": (
        *RESERVE_HEAD,
        # At least 1.
        Number("amount", 12, range(1, 2**96)),
        Bytes("keyRoot"),
        Bytes("spendSecretHash"),
        Bytes("randomness"),
        Number("keyIndex", 2),
    ),
    "0x0510": (
        *RESERVE_HEAD,
        Count(NEW_KEYS, 1, instead="numberOfKeys"),
        NEW_KEYS,
    ),
    "0x0511": (*RESERVE_HEAD, Number("unitsPerCredit", 12)),
    "0x0601": (
        GENERATION,
        DEPOSIT_NUMBER,
        ASSET,
        Bytes("keyRoot"),
        Bytes("spendSecretHash"),
        Bytes("randomness"),
        Number("keyIndex", 2),
        amount("amountReceived"),
        amount("amountCredited"),
        Number("feeCredits", 8),
        Number("version", 1, (1,), "version"),
        Number("highestFeeAccepted", 2),
        Number("feeCharged", 2),
        Number("ethereumBlockNumber", 8),
        Number("ethereumBlockTime", 8),
        # The note of the deposit holds the amount credited (SIE-258 rule 5).
        HashOf(
            "0x0101",
            {
                "keyRoot": "keyRoot",
                "spendSecretHash": "spendSecretHash",
                "randomness": "randomness",
                "keyIndex": "keyIndex",
                "amount": "amountCredited",
                "asset": "asset",
                "feeCredits": "feeCredits",
                "version": "version",
            },
        ),
    ),
    "0x0602": (
        GENERATION,
        Number("kind", 1, (1, 2), "unknown-code"),
        Number("recordNumber", 8),
        ASSET,
        Bytes("marker"),
        Bytes("noteHash"),
        position("position", 2**34),
        amount("amount"),
        amount("alreadyTaken"),
        Bytes("owner", 20),
        Bytes("receiver", 20),
        Number("sealTime", 8),
        Number("revealBlock", 8),
        Number("revealTime", 8),
        amount("gasDeposit"),
        Bytes("rootHash"),
    ),
    # One step of the blob chain.
    "0x0702": (Bytes("previousValue"), Bytes("versionedHash")),
    "0x0803": (Bytes("parentBlockHash"), Bytes("transactionHash")),
    # The node name.
    "0x0806": (Bytes("linkKey", 2592),),
    "0x0901": (
        Bytes("seed"),
        GENERATION,
        Number("addressNumber", 8),
        Number("keyIndex", 2),
    ),
    "0x0902": (Bytes("seed"), GENERATION, Number("addressNumber", 8)),
    "0x0903": (Bytes("payerSecret"),),
    "0x0911": (Bytes("seed"), GENERATION, Number("number", 8)),
    # SIE-311 rules 3 and 16.
    "0xff01": (
        *HEAD,
        Number("seat", 2),
        Number("keyType", 1, (1, 2), "unknown-code"),
        Bytes("publicKey"),
        Number("date", 8),
    ),
    "0xff02": (
        VERSION,
        Number("kind", 1, range(1, 6), "unknown-code"),
        Bytes("randomNumber"),
        Bytes("nameAndKeysHash"),
    ),
    "0xff03": (
        Name("networkName"),
        Bytes("bridgeKey", 40),
        Bytes("backupBridgeKey"),
        *VOTING_AND_LINK_KEYS,
        Bytes("ethereumAccount", 20),
    ),
}


def _only_seats(seats: range) -> Callable[[bytes], bool]:
    """Of a 1-byte map, with the lowest bit for seat 0."""
    return lambda data: data[0] < 2 ** len(seats)


# ADR-101 section 11: a transaction has one layout for each type code.


@dataclass(frozen=True)
class Transaction:
    # Both are written in the body, the public values before the messages.
    public: tuple
    messages: tuple
    # How often the SIETCH fee takes the rate (ADR-113 point 1). 0: no fee.
    rates_in_fee: int = 0


def _sealed(name: str) -> Bytes:
    """The sealed message for a new note."""
    return Bytes(name, 128)


def _lines_of_a_body(count: int) -> Items:
    """The lines of section 5, each without its label."""
    return Items(
        "lines",
        range(count, count + 1),
        fields=(Bytes("withdrawalTag"), *LINE),
    )


TRANSACTIONS = {
    # Transfer.
    "0x0001": Transaction(
        (Bytes("marker"), Bytes("noteHash0"), Bytes("noteHash1")),
        (_sealed("message0"), _sealed("message1")),
        rates_in_fee=8,
    ),
    # Merge.
    "0x0002": Transaction(
        (Bytes("lowerMarker"), Bytes("higherMarker"), Bytes("noteHash")),
        (_sealed("message"),),
        rates_in_fee=1,
    ),
    # Withdrawal of 1 note and of 2 notes.
    "0x0003": Transaction((_lines_of_a_body(1),), (_sealed("message"),)),
    "0x0004": Transaction((_lines_of_a_body(2),), (_sealed("message"),)),
}
TYPE_CODE = Bytes(
    "typeCode",
    2,
    only=tuple(bytes.fromhex(kind[2:]) for kind in TRANSACTIONS),
    reason="unknown-code",
)
# What every body starts with.
TRANSACTION_HEAD = (VERSION, TYPE_CODE, GENERATION, Bytes("noteTreeRoot"))
# The rate that the state keeps beside the note tree root. It is in no body.
RATE = Number("unitsPerCredit", 12, range(10**22 + 1))

# ADR-101 section 8: the header of the data posted for a root. The number of
# rows stands behind it.
POSTED_HEAD = (
    VERSION,
    GENERATION,
    Number("restartNumber", 8),
    Number("rootHeight", 8),
    Bytes("parentRootHash"),
    Number("firstSietchBlockNumber", 8),
    Number("lastSietchBlockNumber", 8),
)
# Not given: the rows are counted. A refused case may name another number.
NUMBER_OF_ROWS = Number("numberOfRows", 8)

_LINE_PART = Bytes(
    "linePart",
    2,
    # The one line of a one-note withdrawal, then the two of a two-note one.
    only=(b"\x01\x01", b"\x01\x02", b"\x02\x02"),
    reason="unknown-code",
)
# A line in a row is that of section 5 without its label.
_LINE_IN_A_ROW = (Bytes("withdrawalTag"), *LINE)
# The fields of each row after its type (ADR-101 section 8).
ROWS = {
    # Block.
    "0x0001": (
        Number("sietchBlockNumber", 8),
        Bytes("sietchBlockHash"),
        Number("ethereumBlockNumber", 8),
    ),
    # Transfer.
    "0x0002": (Bytes("marker"), Bytes("noteHash0"), Bytes("noteHash1")),
    # Merge.
    "0x0003": (Bytes("lowerMarker"), Bytes("higherMarker"), Bytes("noteHash")),
    # Slow and Quick line.
    "0x0004": (_LINE_PART, *_LINE_IN_A_ROW),
    "0x0005": (_LINE_PART, Number("batchNumber", 8), *_LINE_IN_A_ROW),
    # Deposit note, with the numbers of ADR-113 point 6.
    "0x0006": (NOTE_NUMBER, Bytes("noteHash")),
    # Forced request.
    "0x0007": (
        code("queue", 1, 2),
        Number("requestNumber", 8),
        Bytes("marker"),
    ),
    # Disputed Quick line.
    "0x0008": (
        Number("restartNumber", 8),
        Number("batchNumber", 8),
        Number("lineIndex", 2),
        Bytes("lineId"),
    ),
}
ROW_TYPE = Bytes(
    "rowType",
    2,
    only=tuple(bytes.fromhex(kind[2:]) for kind in ROWS),
    reason="unknown-code",
)

# The two proofs of a proof part, in their order.
PROOFS = ("plonky3", "longfellow")
# Worked out in a way of their own, so they have no entry in FIELDS.
OWN_FORM = ("0x0701", "0x0801", "0x0802")


# ADR-101 section 10, ADR-118, ADR-119 and ADR-122. These have cases and no
# label number, so they are not in LABELS, which is compared with labels.json.


@dataclass(frozen=True)
class Event:
    # The text whose Keccak-256 is the first topic.
    signature: str
    # The bytes of the event data. None where the data itself says how many.
    length: int | None
    # The values, each in a word of 32 bytes with zeros in front. None for
    # Deposited, ForcedRevealed and ExitRevealed, whose data is laid out around
    # a record. RootLanded and VotePassed have them beside a message or an
    # action, ValidatorChangeScheduled beside the keys. QuickLanded has its
    # list of lines among them and DataPosted its list of hashes. ListCreated
    # has its date beside the addresses, ListUpdated the message alone.
    words: tuple = ()


_ROOT_ENDED = (Bytes("rootHash"), Number("restartNumber", 8))
_OWNER_MAP = Bytes("ownerSeats", 1, holds=_only_seats(OWNER_SEATS))
_WATCHER_MAP = Bytes("watcherSeats", 1, holds=_only_seats(WATCHER_SEATS))

EVENTS = {
    "Deposited": Event("Deposited(bytes,address)", 320),
    "RootRejected": Event("RootRejected(bytes32,uint64)", 64, _ROOT_ENDED),
    "RootVoided": Event("RootVoided(bytes32,uint64)", 64, _ROOT_ENDED),
    "RootDelayed": Event(
        "RootDelayed(bytes32,uint8,uint8)",
        96,
        (Bytes("rootHash"), _OWNER_MAP, _WATCHER_MAP),
    ),
    "PayoutRefused": Event(
        "PayoutRefused(uint8,bytes32,bytes32,address)",
        128,
        (
            Number("route", 1, range(1, 7)),
            Bytes("marker"),
            Bytes("lineId"),
            Bytes("receiver", 20),
        ),
    ),
    "ExitEntry": Event(
        "ExitEntry(bytes32,uint8,bytes32,uint96,uint64,uint64,address,"
        "address,uint64,bytes32,bytes32,bytes32,bytes32,uint8)",
        448,
        (
            Bytes("marker"),
            # 0 after the claim was cancelled.
            Number("entryKind", 1, (0, 2, 3, 4, 5, 6)),
            Bytes("payHash"),
            amount("amount"),
            Number("age", 8),
            Number("filedAt", 8),
            Bytes("owner", 20),
            Bytes("receiver", 20),
            Number("withdrawalAge", 8),
            Bytes("oldMarker1"),
            Bytes("oldSpend1"),
            Bytes("oldMarker2"),
            Bytes("oldSpend2"),
            Number("vault", 1),
        ),
    ),
    "RootLanded": Event(
        "RootLanded(bytes32,bytes,uint64)", 704, (Number("time", 8),)
    ),
    "RootConfirmed": Event(
        "RootConfirmed(bytes32,uint8)",
        64,
        (Bytes("rootHash"), _WATCHER_MAP),
    ),
    "VotePassed": Event(
        "VotePassed(bytes,uint8,uint8,uint32,uint64,uint64,uint64)",
        None,
        (
            _OWNER_MAP,
            _WATCHER_MAP,
            Bytes("validatorSeats", 4, holds=_only_validator_seats),
            Number("takesEffectAt", 8),
            Number("lapsesAt", 8),
            Number("endsAt", 8),
        ),
    ),
    "BackupSwitched": Event(
        "BackupSwitched(uint64)", 32, (Number("restartNumber", 8),)
    ),
    "QuickLanded": Event(
        "QuickLanded(uint64,uint64,uint64,bytes32,bytes,uint64,address,uint16,"
        "uint64,uint32)",
        None,
        (
            Number("restartNumber", 8),
            Number("batchNumber", 8),
            Number("taggingBlockNumber", 8),
            Bytes("taggingBlockHash"),
            EVENT_LINES,
            Number("landingTime", 8),
            Bytes("lander", 20),
            # Any 2 bytes: a part above 10,000 is accepted here.
            Number("landingPart", 2),
            Number("quickNumber", 8),
            Bytes("leftOut", 4),
        ),
    ),
    "Paid": Event(
        "Paid(bytes32,bytes32,uint8,uint96,uint96,uint96,address,uint96,"
        "uint96)",
        288,
        (
            Bytes("lineId"),
            Bytes("marker"),
            Number("route", 1, range(1, 7)),
            amount("amountSent"),
            amount("quickFee"),
            amount("tip"),
            Bytes("sender", 20),
            amount("landerPart"),
            amount("amountOwed"),
        ),
    ),
    "ForcedRevealed": Event("ForcedRevealed(bytes)", 320),
    "ExitRevealed": Event("ExitRevealed(bytes)", 320),
    "RequestReopened": Event(
        "RequestReopened(uint64,uint64)",
        64,
        (Number("requestNumber", 8), Number("place", 8)),
    ),
    "ValidatorChangeScheduled": Event(
        "ValidatorChangeScheduled(bytes32,bytes,uint64)",
        1568,
        (Number("startTime", 8),),
    ),
    "ClosingStarted": Event(
        "ClosingStarted(uint64)", 32, (Number("startTime", 8),)
    ),
    # ADR-122 point 1.
    "DataPosted": Event(
        "DataPosted(address,uint64,bytes32[])",
        None,
        (Bytes("uploader", 20), Number("uploadNumber", 8), EVENT_BLOBS),
    ),
    "RootFinished": Event(
        "RootFinished(bytes32,uint64)",
        64,
        (Bytes("rootHash"), Number("rootHeight", 8)),
    ),
    "QuickRejected": Event(
        "QuickRejected(uint64)", 32, (Number("quickNumber", 8),)
    ),
    "PaymentFailed": Event(
        "PaymentFailed(bytes32,address)",
        64,
        (Bytes("lineId"), Bytes("receiver", 20)),
    ),
    "Sealed": Event(
        "Sealed(bytes32,uint64)", 64, (Bytes("seal"), Number("time", 8))
    ),
    "KeyTakenOver": Event(
        "KeyTakenOver(bytes32,address)",
        64,
        (Bytes("marker"), Bytes("sender", 20)),
    ),
    "VoteEnded": Event(
        "VoteEnded(uint64,uint8)",
        64,
        (Number("actionNumber", 8), Number("voteResult", 1, (1, 2, 3))),
    ),
    "ExitOpened": Event(
        "ExitOpened(bytes32,uint64)",
        64,
        (Bytes("rootHash"), Number("time", 8)),
    ),
    "PayAddressSet": Event(
        "PayAddressSet(bytes32,address,uint64)",
        96,
        (
            Bytes("slhDsaKey"),
            Bytes("payAddress", 20),
            Number("messageNumber", 8),
        ),
    ),
    "ListCreated": Event(
        "ListCreated(uint64,bytes32,bytes)", None, (Number("fileDate", 8),)
    ),
    "ListUpdated": Event("ListUpdated(bytes32,bytes)", None),
}
# The kind of record 0x0602 that each of the two events holds.
RECORD_KINDS = {"ForcedRevealed": 1, "ExitRevealed": 2}
# Where the lines of QuickLanded, the record of the two revealed events and the
# keys of ValidatorChangeScheduled start in the event data. The length of the
# bytes value is in the 32 bytes before.
QUICK_LINES_AT = 352
REVEALED_RECORD_AT = 64
CHANGE_KEYS_AT = 128
# Where versionedHashes, addresses and message start, each after the 32 bytes
# of its length. That of versionedHashes counts hashes.
DATA_HASHES_AT = 128
LIST_ADDRESSES_AT = 128
LIST_MESSAGE_AT = 96
# The list events, and the bytes of addresses or message without an address:
# the message 0x050E has 116 before its first one.
LIST_HEADS = {"ListCreated": 0, "ListUpdated": 116}
# The routes of PayoutRefused that have no line ID: exit claim and refund.
ROUTES_WITHOUT_LINE = ("5", "6")

# Where the record of Deposited starts in the event data.
DEPOSITED_RECORD_AT = 64
# Where the message of RootLanded and the action of VotePassed start.
ROOT_MESSAGE_AT = 128
VOTE_ACTION_AT = 256
# The 2 bytes of the action code in the event data of VotePassed.
VOTE_CODE_AT = 314

SANCTIONS_QUESTION = "isSanctioned(address)"
# The 4 bytes of the selector and one word.
SANCTIONS_QUESTION_LENGTH = 36


@dataclass(frozen=True)
class Fixed:
    """Bytes that a layout fixes, with both ends, as ADR-117 counts them."""

    first: int
    last: int
    # What the bytes may be, read as one big-endian number.
    allowed: range | tuple = (0,)
    reason: str = "padding"
    # The row holds in an ExitEntry of this kind only.
    only_kind: int | None = None


# The byte of an ExitEntry that holds its kind.
EXIT_ENTRY_KIND_AT = 63

# ADR-117 point 2, ADR-118 point 3, ADR-119 point 3 and ADR-122 point 3, the
# whole list for the events and the question. Every other byte may have any
# value. The lengths are in EVENTS and above. The rows that depend on the bytes
# are worked out where they are read.
FIXED = {
    "Deposited": (
        Fixed(0, 31, (DEPOSITED_RECORD_AT,)),
        Fixed(32, 43),
        # The length of the record is read before the zero bytes in front of
        # it, so that data with both wrong is refused for its length.
        Fixed(95, 95, (203,), "length"),
        Fixed(64, 94),
        Fixed(96, 97, (0x0601,), "unknown-code"),
        Fixed(100, 107, range(1, 2**32), "deposit-number"),
        Fixed(246, 246, (1,), "version"),
        Fixed(299, 319),
    ),
    "RootRejected": (Fixed(32, 55),),
    "RootVoided": (Fixed(32, 55),),
    "RootDelayed": (Fixed(32, 62), Fixed(64, 94)),
    "PayoutRefused": (
        Fixed(0, 30),
        Fixed(31, 31, range(1, 7), "unknown-code"),
        Fixed(96, 107),
    ),
    "ExitEntry": (
        Fixed(32, 62),
        Fixed(
            EXIT_ENTRY_KIND_AT,
            EXIT_ENTRY_KIND_AT,
            (0, 2, 3, 4, 5, 6),
            "unknown-code",
        ),
        Fixed(96, 115),
        Fixed(128, 151),
        Fixed(160, 183),
        Fixed(192, 203),
        Fixed(224, 235),
        Fixed(256, 279),
        # In front of the request number of a forced debt.
        Fixed(320, 343, only_kind=4),
        Fixed(416, 446),
    ),
    "RootLanded": (
        Fixed(32, 63, (96,)),
        Fixed(64, 87),
        Fixed(96, 125),
        Fixed(126, 127, (LABELS["0x0501"][1],), "length"),
        Fixed(692, 703),
    ),
    "RootConfirmed": (Fixed(32, 62),),
    "VotePassed": (
        Fixed(0, 31, (224,)),
        Fixed(32, 62),
        Fixed(64, 94),
        Fixed(96, 123),
        Fixed(124, 127, range(2**VALIDATOR_SEATS), "seats"),
        Fixed(128, 151),
        Fixed(160, 183),
        Fixed(192, 215),
        Fixed(224, 254),
        Fixed(256, 257, (0x0508,), "unknown-code"),
        Fixed(258, 259, (int(INTERFACE_VERSION, 16),), "version"),
        Fixed(
            VOTE_CODE_AT,
            VOTE_CODE_AT + 1,
            tuple(int(action, 16) for action in OWN_VALUES),
            "unknown-code",
        ),
    ),
    "BackupSwitched": (Fixed(0, 23),),
    # ADR-119 point 3.
    "QuickLanded": (
        Fixed(0, 23),
        Fixed(32, 55),
        Fixed(64, 87),
        # Where the word of the lines says that their length starts.
        Fixed(128, 159, (QUICK_LINES_AT - 32,)),
        Fixed(160, 183),
        Fixed(192, 203),
        Fixed(224, 253),
        Fixed(256, 279),
        Fixed(288, 315),
    ),
    "Paid": (
        Fixed(64, 94),
        Fixed(95, 95, range(1, 7), "unknown-code"),
        Fixed(96, 115),
        Fixed(128, 147),
        Fixed(160, 179),
        Fixed(192, 203),
        Fixed(224, 243),
        Fixed(256, 275),
    ),
    **{
        name: (
            Fixed(0, 31, (REVEALED_RECORD_AT - 32,)),
            Fixed(32, 62),
            Fixed(63, 63, (LABELS["0x0602"][1],), "length"),
            # After the label and the generation of the record.
            Fixed(68, 68, (kind,), "unknown-code"),
            Fixed(289, 319),
        )
        for name, kind in RECORD_KINDS.items()
    },
    "RequestReopened": (Fixed(0, 23), Fixed(32, 55)),
    "ValidatorChangeScheduled": (
        Fixed(32, 63, (CHANGE_KEYS_AT - 32,)),
        Fixed(64, 87),
        Fixed(96, 125),
        # The keys are those of 0x0503, without its label.
        Fixed(126, 127, (LABELS["0x0503"][1] - 2,), "length"),
    ),
    "ClosingStarted": (Fixed(0, 23),),
    # ADR-122 point 3.
    "DataPosted": (
        Fixed(0, 11),
        Fixed(32, 55),
        # Where the word of the hashes says that their number starts.
        Fixed(64, 95, (DATA_HASHES_AT - 32,)),
    ),
    "RootFinished": (Fixed(32, 55),),
    "QuickRejected": (Fixed(0, 23),),
    "PaymentFailed": (Fixed(32, 43),),
    "Sealed": (Fixed(32, 55),),
    "KeyTakenOver": (Fixed(32, 43),),
    "VoteEnded": (
        Fixed(0, 23),
        Fixed(32, 62),
        Fixed(63, 63, (1, 2, 3), "unknown-code"),
    ),
    "ExitOpened": (Fixed(32, 55),),
    "PayAddressSet": (Fixed(32, 43), Fixed(64, 87)),
    "ListCreated": (
        Fixed(0, 23),
        Fixed(64, 95, (LIST_ADDRESSES_AT - 32,)),
    ),
    "ListUpdated": (Fixed(32, 63, (LIST_MESSAGE_AT - 32,)),),
    "isSanctioned": (
        # The first 4 bytes of Keccak-256 of the text of the question.
        Fixed(0, 3, (0xDF592F7D,), "unknown-code"),
        Fixed(4, 15),
    ),
}

# The calls that start with a deposit record: what follows it, and the length.
DEPOSIT_CALLS = {
    "collectDepositFee": ((), 203),
    "refundDeposit": (
        (
            Bytes("oneTimeKey"),
            Bytes("salt"),
            Bytes("keyPath", 768),
            Bytes("receiver", 20),
        ),
        1055,
    ),
}

# payExit, by the kind of the exit entry: the label of what follows the marker,
# and the length of the whole input.
PAY_EXIT = {
    "2": ("0x0302", 194),
    "3": ("0x0302", 194),
    "4": ("0x0602", 257),
    "5": ("0x0602", 257),
    "6": ("0x0601", 235),
}
# A forced debt takes a request record and no claim record.
FORCED_DEBT = "4"
REQUEST_RECORD = "1"

NAMES = (*EVENTS, "isSanctioned", *DEPOSIT_CALLS, "payExit")


@dataclass(frozen=True)
class Tree:
    """A tree with 4 children to a node, named by the label of its nodes."""

    leaf: str
    levels: int
    place: Bytes | Number
    # In a tree by key: the field of the leaf that is the key.
    key_of: str | None = None


def by_position(leaf: str, levels: int) -> Tree:
    return Tree(leaf, levels, position("position", 4**levels))


TREES = {
    "0x0104": by_position("0x0103", 17),
    "0x0202": by_position("0x0201", 8),
    "0x0402": Tree("0x0401", 128, Bytes("key"), key_of="marker"),
    "0x0404": Tree("0x0403", 128, Bytes("key"), key_of="lineId"),
    "0x0406": by_position("0x0405", 11),
    "0x0408": by_position("0x0407", 7),
    "0x040a": Tree("0x0409", 16, DEPOSIT_NUMBER),
}
