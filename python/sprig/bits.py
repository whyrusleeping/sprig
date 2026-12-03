"""LSB-first packing (§3), including batches along the final axis."""

import numpy as np


def nbytes(nbits: int) -> int:
    return (nbits + 7) // 8


def pack_rows(bits):
    return np.packbits(bits, axis=-1, bitorder="little")


def unpack_rows(data, count: int):
    return np.unpackbits(data, axis=-1, count=count, bitorder="little")


def pack(bits) -> bytes:
    return pack_rows(np.asarray(bits, dtype=np.uint8)).tobytes()


def unpack(data: bytes, count: int):
    # Tape decoding ignores high bits. Wire-format padding is checked separately.
    return unpack_rows(np.frombuffer(data, dtype=np.uint8), count)


def zero_padding(data: bytes, count: int) -> bool:
    return count % 8 == 0 or data[-1] >> (count % 8) == 0
