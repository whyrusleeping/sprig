"""Raw key and signature encodings and strict signature parsing (§11)."""

from typing import NamedTuple

from .bits import nbytes, zero_padding


class Response(NamedTuple):
    hidden_commitment: bytes
    seed_e: bytes
    seed_next: bytes
    transcript_next: bytes
    w2: bytes  # empty if party 2 is hidden


def parse_pk(params, pk: bytes) -> tuple[bytes, bytes] | None:
    if len(pk) != 32 + nbytes(params.O):
        return None
    return pk[:32], pk[32:]


def pack_challenge(trits) -> bytes:
    result = bytearray(nbytes(2 * len(trits)))
    for j, e in enumerate(trits):
        result[j // 4] |= e << (2 * (j % 4))
    return bytes(result)


def encode_signature(salt: bytes, trits, responses) -> bytes:
    return b"".join((salt, pack_challenge(trits), *(b"".join(z) for z in responses)))


def parse_signature(params, sig: bytes) -> tuple[bytes, list[int], list[Response]] | None:
    header = 32 + nbytes(2 * params.T)
    if len(sig) < header:
        return None
    chal = sig[32:header]
    trits = [(chal[j // 4] >> (2 * (j % 4))) & 3 for j in range(params.T)]
    if 3 in trits:
        return None
    if not zero_padding(chal, 2 * params.T):
        return None
    transcript_size, w2_size = nbytes(params.A), nbytes(params.W)
    regular_size = 64 + 32 + 32 + transcript_size
    if len(sig) != header + params.T * regular_size + sum(e != 0 for e in trits) * w2_size:
        return None

    responses = []
    offset = header
    for e in trits:
        hidden = sig[offset:offset + 64]
        seed_e = sig[offset + 64:offset + 96]
        seed_next = sig[offset + 96:offset + 128]
        transcript = sig[offset + 128:offset + regular_size]
        offset += regular_size
        if not zero_padding(transcript, params.A):
            return None
        w2 = b""
        if e != 0:
            w2 = sig[offset:offset + w2_size]
            offset += w2_size
            if not zero_padding(w2, params.W):
                return None
        responses.append(Response(hidden, seed_e, seed_next, transcript, w2))
    return sig[:32], trits, responses
