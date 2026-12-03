"""Key generation, signing, and verification (§§8–10)."""

from .circuit import build_circuit
from .encoding import Response, encode_signature, parse_pk, parse_signature
from .mpc import challenge, sign_views, verify_round_data
from .params import Params
from .xof import H, KEYGEN, MSG, SIGNSEED


def _derive(params: Params, sk_seed: bytes):
    if type(params) is not Params:
        raise TypeError("expected validated Sprig Params")
    if type(sk_seed) is not bytes or len(sk_seed) != 32:
        raise ValueError("expected a 32-byte secret seed")
    expanded = H(params.param_id, KEYGEN, sk_seed, 32 + params.W // 8)
    gseed = expanded[:32]
    x, k = expanded[32:32 + params.n // 8], expanded[32 + params.n // 8:]
    circuit = build_circuit(params, gseed)
    target = circuit.evaluate(x + k)
    return x + k, circuit, gseed + target


def keygen(params: Params, sk_seed: bytes) -> tuple[bytes, bytes]:
    """Return (encoded public key, secret seed)."""
    _, _, pk = _derive(params, sk_seed)
    return pk, sk_seed


def message_digest(params: Params, pk: bytes, msg: bytes, ctx: bytes) -> bytes:
    return H(params.param_id, MSG, (pk, bytes((len(ctx),)), ctx, msg), 64)


def sign(params: Params, sk: bytes, msg: bytes, ctx: bytes, rnd: bytes) -> bytes:
    """Sign using the caller's 32-byte rnd exactly as given."""
    if any(type(value) is not bytes for value in (sk, msg, ctx, rnd)):
        raise TypeError("secret seed, message, context and randomness must be bytes")
    if len(sk) != 32 or len(rnd) != 32 or len(ctx) > 255:
        raise ValueError("invalid secret seed, randomness, or context length")
    witness, circuit, pk = _derive(params, sk)
    mu = message_digest(params, pk, msg, ctx)
    expanded = H(params.param_id, SIGNSEED, (sk, mu, rnd), 32 + 96 * params.T)
    salt = expanded[:32]
    seeds = [tuple(expanded[off:off + 32] for off in range(start, start + 96, 32))
             for start in range(32, len(expanded), 96)]
    views = sign_views(params, circuit, witness, pk[32:], salt, seeds)
    trits = challenge(params, salt, mu, (b"".join(v.outputs + v.commitments) for v in views))
    responses = []
    for e, row, v in zip(trits, seeds, views):
        f, h = (e + 1) % 3, (e + 2) % 3
        responses.append(Response(v.commitments[h], row[e], row[f], v.transcripts[f], v.w2 if e else b""))
    return encode_signature(salt, trits, responses)


def verify(params: Params, pk: bytes, msg: bytes, ctx: bytes, sig: bytes) -> bool:
    """Reject malformed input and verify the Fiat–Shamir challenge."""
    if type(params) is not Params or any(type(value) is not bytes for value in (pk, msg, ctx, sig)):
        return False
    if len(ctx) > 255:
        return False
    public = parse_pk(params, pk)
    if public is None:
        return False
    gseed, target = public
    circuit = build_circuit(params, gseed)
    parsed = parse_signature(params, sig)
    if parsed is None:
        return False
    salt, trits, responses = parsed
    mu = message_digest(params, pk, msg, ctx)
    ds = verify_round_data(params, circuit, target, salt, trits, responses)
    return challenge(params, salt, mu, ds) == trits
