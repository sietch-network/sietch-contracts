#!/usr/bin/env python3
"""Program A of the shared test vectors.

    main.py                     checks the known answers
    main.py OUTPUT              also works out the cases of vectors/
    main.py OUTPUT FOLDER       the same, with labels.json and inputs.json of
                                FOLDER

A wrong known answer or anything it cannot work out stops the run with an
error, and OUTPUT is not written.
"""

import json
import sys
from pathlib import Path

from cases import Stop, check_labels, work_out
from keccak import keccak256, shake256


VECTORS = Path(__file__).resolve().parents[3] / "vectors"


# Expected values, under their list names, from commit
# f563f22fd4c0b08921627a74915a1b9e7422285d of
# https://raw.githubusercontent.com/ethereum/lean-sphincs/f563f22fd4c0b08921627a74915a1b9e7422285d/formal/Tests/Vectors.lean
# Keys are the ramp's length, or (ramp length, output length).

# keccakRamps
KECCAK_RAMPS = {
    0: "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    135: "cbdfd9dee5faad3818d6b06f95a219fd290b0e1706f6a82e5a595b9ce9faca62",
    136: "7ce759f1ab7f9ce437719970c26b0a66ff11fe3e38e17df89cf5d29c7d7f807e",
    137: "ac73d4fae68b8453f764007c1a20ce95994187861f0c3227a3a8e99a73a3b1db",
}

# shake126Empty
SHAKE126_EMPTY = (
    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6"
    "fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853"
    "349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16"
)

# shake126Ramps
SHAKE126_RAMPS = {
    135: (
        "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade07f4056bf081a1098101cea8132188c42"
        "2136feb4687d1e2209f3fd28bedfb8f4468cba8501763511f507c9c14537403bf7804a89607b4c3f5afd484ec0c411c6"
        "1e61d8784b2a0cb281ef9f44a4e32732adaba131875b0e34d587d1e63fea"
    ),
    136: (
        "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e"
        "8bc36ba035153691fbe83b9eff5dae4a0aa01d73c984c49adc271297af1baa96931f24ef47a11781fed7722a293e2236"
        "47e4be704fd5d63ee4e15a4a7cf7ad586b561b840e6225e6aae344dbe9a1"
    ),
    137: (
        "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcbe42130c36f3540250ab11796980e7736"
        "83f28d07f0f838606fb9c45e452bd38fb9ed42c8994cbad998a1971cf3d7bc763f40cb04fefe876a20c27ece851d4895"
        "39e1eaa5ecd62bb20bdad6526819462c6e4efb71a45c5b46dd012647abd1"
    ),
}

# shakeLongRamps
SHAKE_LONG_RAMPS = {
    (0, 137): (
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6"
        "fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853"
        "349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86f3d122109e3b1fdd94"
    ),
    (136, 300): (
        "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e"
        "8bc36ba035153691fbe83b9eff5dae4a0aa01d73c984c49adc271297af1baa96931f24ef47a11781fed7722a293e2236"
        "47e4be704fd5d63ee4e15a4a7cf7ad586b561b840e6225e6aae344dbe9a15fb155e4fa2ab7d7df09be06d83195c8892a"
        "2e6c5b56dadbb8f808ac517e305957e7e7cca407f39840a00bb60e35638bf0e2d551fb0e2703b4eb654c53427abb3932"
        "a40afb86b76373e6d8e3cfb91f3afa5412c6f1b9882876d7e458199d28d69fec8f6162b42243a85f2d2f63281c36f776"
        "623fb8cbd9e0664f492887059e38afbdee2b7861bbcb2ab0909ea36d91962dfbaa95eb700ce10e88cfa3b7911a24d648"
        "b1bf2b782c7c7a0867dbae51"
    ),
}


def ramp(length: int) -> bytes:
    """The bytes 0, 1, ... length - 1, modulo 256."""
    return bytes(i % 256 for i in range(length))


def known_answers():
    """Yield (name, worked out, expected) for every known answer."""
    for length, expected in KECCAK_RAMPS.items():
        yield f"keccakRamps length {length}", keccak256(ramp(length)).hex(), expected
    yield "shake126Empty", shake256(b"", 126).hex(), SHAKE126_EMPTY
    for length, expected in SHAKE126_RAMPS.items():
        actual = shake256(ramp(length), 126).hex()
        yield f"shake126Ramps length {length}", actual, expected
    for (length, output_length), expected in SHAKE_LONG_RAMPS.items():
        actual = shake256(ramp(length), output_length).hex()
        yield f"shakeLongRamps ({length}, {output_length})", actual, expected


def _unique(pairs: list) -> dict:
    found = dict(pairs)
    if len(found) != len(pairs):
        names = [name for name, _ in pairs]
        raise ValueError(f"a key stands twice: {max(names, key=names.count)}")
    return found


def _load(path: Path):
    try:
        return json.loads(path.read_bytes(), object_pairs_hook=_unique)
    except (OSError, ValueError) as error:
        raise Stop(f"{path.name}: {error}") from None


def main(arguments: list[str]) -> int:
    wrong = [name for name, actual, expected in known_answers() if actual != expected]
    for name in wrong:
        print(f"wrong known answer: {name}", file=sys.stderr)
    if wrong:
        return 1
    if not arguments:
        return 0
    if len(arguments) > 2:
        print("usage: main.py [OUTPUT [FOLDER]]", file=sys.stderr)
        return 2
    folder = Path(arguments[1]) if len(arguments) == 2 else VECTORS

    try:
        check_labels(_load(folder / "labels.json"))
        output = work_out(_load(folder / "inputs.json"))
    except Stop as stop:
        print(f"stopped: {stop}", file=sys.stderr)
        return 1

    # Written once, after the last case: a stop leaves no file behind.
    Path(arguments[0]).write_text(json.dumps(output, indent=2) + "\n")
    refused = sum("refused" in case for case in output["cases"])
    total = len(output["cases"])
    print(f"{total} cases: {total - refused} good, {refused} refused")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
