"""The labels, field orders and widths, typed from interface version 0x0100.

Nothing here is taken from the files in vectors/. The run compares the labels
with labels.json, so that one wrong entry there cannot pass into the results.
"""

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


@dataclass(frozen=True)
class Number:
    name: str
    size: int
    # The values that exist. None: every value that fits the field.
    allowed: range | tuple | None = None
    # Why another value is refused. None: no reason is named, so the run stops.
    reason: str | None = None


def position(name: str, end: int) -> Number:
    return Number(name, 8, range(end), "position")


def code(name: str, *values: int) -> Number:
    return Number(name, 2, values, "unknown-code")


DEPOSIT_NUMBER = Number("depositNumber", 8, range(1, 2**32), "deposit-number")
GENERATION = Number("generation", 2)

NODE = tuple(Bytes(f"child{child}") for child in range(4))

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
    "0x0108": (GENERATION, Number("asset", 8), DEPOSIT_NUMBER),
    "0x0201": (GENERATION, Bytes("oneTimeKey")),
    "0x0202": NODE,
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
    "0x0901": (
        Bytes("seed"),
        GENERATION,
        Number("addressNumber", 8),
        Number("keyIndex", 2),
    ),
    "0x0902": (Bytes("seed"), GENERATION, Number("addressNumber", 8)),
    "0x0903": (Bytes("payerSecret"),),
    "0x0911": (Bytes("seed"), GENERATION, Number("number", 8)),
}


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
