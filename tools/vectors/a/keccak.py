"""Keccak-256 as Ethereum pads it, and SHAKE256, written from FIPS 202.

hashlib.sha3_256 pads differently, so it is not Keccak-256.
"""

# The bytes of one block at 256-bit security: (1600 - 2 * 256) / 8.
RATE = 136

KECCAK_SUFFIX = 0x01
SHAKE_SUFFIX = 0x1F

MASK = (1 << 64) - 1

ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Lane (x, y) is at index x + 5 * y, here and in the state.
ROTATIONS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)


def _rotate_left(lane: int, shift: int) -> int:
    return ((lane << shift) | (lane >> (64 - shift))) & MASK


def _permute(state: list[int]) -> None:
    """Keccak-f[1600] on 25 lanes of 64 bits, in place."""
    for round_constant in ROUND_CONSTANTS:
        # theta
        parity = [0] * 5
        for i, lane in enumerate(state):
            parity[i % 5] ^= lane
        for i in range(25):
            x = i % 5
            state[i] ^= parity[(x - 1) % 5] ^ _rotate_left(parity[(x + 1) % 5], 1)

        # rho and pi: lane (x, y) moves to (y, 2x + 3y)
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                i = x + 5 * y
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate_left(
                    state[i], ROTATIONS[i]
                )

        # chi
        for x in range(5):
            for y in range(0, 25, 5):
                state[x + y] = moved[x + y] ^ (
                    ~moved[(x + 1) % 5 + y] & moved[(x + 2) % 5 + y]
                )

        # iota
        state[0] ^= round_constant


def _sponge(data: bytes, suffix: int, output_length: int) -> bytes:
    # The suffix byte, zeros to the end of the block, and the final bit in the
    # block's last byte. Suffix and final bit share a byte when one byte is free.
    padded = bytearray(data)
    padded.append(suffix)
    padded.extend(bytes(RATE - 1 - len(data) % RATE))
    padded[-1] |= 0x80

    state = [0] * 25
    for block in range(0, len(padded), RATE):
        for i in range(RATE // 8):
            start = block + 8 * i
            state[i] ^= int.from_bytes(padded[start : start + 8], "little")
        _permute(state)

    output = bytearray()
    while len(output) < output_length:
        for lane in state[: RATE // 8]:
            output += lane.to_bytes(8, "little")
        _permute(state)
    return bytes(output[:output_length])


def keccak256(data: bytes) -> bytes:
    return _sponge(data, KECCAK_SUFFIX, 32)


def shake256(data: bytes, output_length: int) -> bytes:
    # A negative length would slice the output from its end.
    if output_length < 0:
        raise ValueError(f"negative output length: {output_length}")
    return _sponge(data, SHAKE_SUFFIX, output_length)
