#!/usr/bin/env python3
"""Red-team attack 3: forge toy signatures without the secret key
(analysis/redteam.md, A3).

Two keyless forgeries on a fresh toy key (n = m = 64, T = 16):

1. Cheating prover through ZKB++. The forger runs the three-party
   protocol honestly on a wrong witness w' (all zeros), so the shares
   XOR to Y' = G(w') instead of Y. In every repetition it then flips the
   bits of party 2's AND transcript t_2 at the positions where Y and Y'
   differ. In the Goldreich circuit AND gate i feeds only output i, so
   party 2's output share moves by Y XOR Y' and the three shares XOR to Y.
   The opening for e = 0 (parties 0, 1) and e = 1 (parties 1, 2, with t_2
   taken from the signature) are then consistent. Only e = 2 (parties 2,
   0) recomputes t_2 and fails. The forger grinds over fresh salts and
   seeds until no challenge trit is 2: expected (3/2)^16 = 657 attempts.
   This is the soundness error the spec's T = 438 is sized against
   ((3/2)^438 = 2^256.2 for G-256 and GA-256).

2. Inverting G. Find any preimage x' of yG with a SAT solver, then sign
   honestly with x' as the witness. The preimage found usually differs
   from the key's x, which does not matter: the proof only shows knowledge
   of some w with C(w) = Y.

Every forgery is checked with python/sprig's verify and, if built, with the
Rust implementation through rust/target/release/verify-oracle
(`cargo build --release -p sprig-tools --bin verify-oracle` in rust/).

Requires numpy and pycryptosat. Run with -h for options.
"""

import argparse
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pycryptosat

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from sprig import Params, keygen, verify  # noqa: E402
from sprig.bits import pack_rows, unpack  # noqa: E402
from sprig.circuit import build_circuit  # noqa: E402
from sprig.encoding import Response, encode_signature  # noqa: E402
from sprig.graph import derive_graph  # noqa: E402
from sprig.mpc import _commit, _evaluate, _tapes, challenge  # noqa: E402
from sprig.scheme import message_digest  # noqa: E402
from sprig.xof import H, KEYGEN  # noqa: E402

ORACLE = ROOT / "rust" / "target" / "release" / "verify-oracle"


def run_views(params, circuit, witness, salt, seeds):
    """The three parties' transcripts and output shares for every repetition,
    run honestly on `witness` (no check against the public key)."""
    parties = [(0, 1, 2)] * params.T
    shares, random_bits = _tapes(params, salt, parties, seeds)
    shares[:, 2] = unpack(witness, params.W) ^ shares[:, 0] ^ shares[:, 1]
    w2 = pack_rows(shares[:, 2])
    transcripts, outputs = _evaluate(params, circuit, parties, shares, random_bits)
    return w2, transcripts, outputs


def assemble(params, salt, mu, seeds, w2, transcripts, outputs):
    """Commit, derive the challenge and build the signature, as sign() does."""
    rounds = []
    for j in range(params.T):
        t = tuple(row.tobytes() for row in transcripts[j])
        out = tuple(row.tobytes() for row in outputs[j])
        com = tuple(_commit(params, salt, j, i, seeds[j][i], t[i], w2[j].tobytes()) for i in range(3))
        rounds.append((t, out, com))
    trits = challenge(params, salt, mu, (b"".join(out + com) for _, out, com in rounds))
    responses = []
    for j, (e, (t, _, com)) in enumerate(zip(trits, rounds)):
        f, h = (e + 1) % 3, (e + 2) % 3
        responses.append(Response(com[h], seeds[j][e], seeds[j][f], t[f], w2[j].tobytes() if e else b""))
    return trits, encode_signature(salt, trits, responses)


def fresh_salt_and_seeds(params, rng):
    salt = rng.randbytes(32)
    seeds = [tuple(rng.randbytes(32) for _ in range(3)) for _ in range(params.T)]
    return salt, seeds


def forge_cheating_prover(params, pk, msg, ctx, rng):
    circuit = build_circuit(params, pk[:32])
    target = np.frombuffer(pk[32:], dtype=np.uint8)
    wrong = bytes(params.W // 8)  # w' = 0
    delta = target ^ np.frombuffer(circuit.evaluate(wrong), dtype=np.uint8)
    mu = message_digest(params, pk, msg, ctx)
    attempts = 0
    while True:
        attempts += 1
        salt, seeds = fresh_salt_and_seeds(params, rng)
        w2, transcripts, outputs = run_views(params, circuit, wrong, salt, seeds)
        # AND gate i is output i's only nonlinear term, and t and out use
        # the same bit layout, so flipping t_2 bits moves out_2 by delta.
        transcripts[:, 2] ^= delta
        outputs[:, 2] ^= delta
        trits, sig = assemble(params, salt, mu, seeds, w2, transcripts, outputs)
        if 2 not in trits:
            return sig, attempts


def invert_g(params, pk):
    n = params.n
    graph = derive_graph(params, pk[:32])
    y = unpack(pk[32:32 + params.m // 8], params.m)
    s = pycryptosat.Solver(threads=1)
    for i, (a, b, c, d, e) in enumerate(graph):
        aux = n + 1 + i
        s.add_clause([-aux, d + 1])
        s.add_clause([-aux, e + 1])
        s.add_clause([aux, -(d + 1), -(e + 1)])
        s.add_xor_clause([a + 1, b + 1, c + 1, aux], bool(y[i]))
    sat, sol = s.solve()
    assert sat
    return pack_rows(np.array([int(bool(sol[i + 1])) for i in range(n)], dtype=np.uint8)).tobytes()


def forge_by_inversion(params, pk, msg, ctx, rng):
    start = time.perf_counter()
    witness = invert_g(params, pk)
    solve_time = time.perf_counter() - start
    circuit = build_circuit(params, pk[:32])
    assert circuit.evaluate(witness) == pk[32:]
    salt, seeds = fresh_salt_and_seeds(params, rng)
    w2, transcripts, outputs = run_views(params, circuit, witness, salt, seeds)
    _, sig = assemble(params, salt, message_digest(params, pk, msg, ctx), seeds, w2, transcripts, outputs)
    return sig, witness, solve_time


def rust_verify(lines):
    if not ORACLE.exists():
        return None
    data = "".join(" ".join(f.hex() or "-" if isinstance(f, bytes) else f for f in line) + "\n" for line in lines)
    out = subprocess.run([str(ORACLE)], input=data, capture_output=True, text=True, check=True).stdout
    return out.split()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keys", type=int, default=20, help="fresh toy keys to forge under")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    params = Params("toy")
    msg, ctx = b"forged without the secret key", b"red team"

    attempts, inv_times, other_preimage = [], [], 0
    sigs = []
    for k in range(args.keys):
        sk = rng.randbytes(32)
        pk, _ = keygen(params, sk)
        sig1, a = forge_cheating_prover(params, pk, msg, ctx, rng)
        sig2, witness, t = forge_by_inversion(params, pk, msg, ctx, rng)
        x_key = H(params.param_id, KEYGEN, sk, 32 + params.n // 8)[32:]
        other_preimage += witness != x_key
        for sig in (sig1, sig2):
            assert verify(params, pk, msg, ctx, sig), "python verify rejected a forgery"
            assert not verify(params, pk, msg + b"!", ctx, sig)
            sigs.append(("toy", pk, msg, ctx, sig))
        attempts.append(a)
        inv_times.append(t)
        print(f"  key {k}: cheating prover {a} attempts; inversion {t * 1000:.1f} ms", file=sys.stderr)

    rust = rust_verify(sigs)
    print(f"Toy keys: {args.keys}. Every forgery verifies with python/sprig.")
    if rust is None:
        print("Rust oracle not built; Rust check skipped.")
    else:
        print(f"Rust verify-oracle accepted {rust.count('1')} of {len(rust)} forgeries.")
    print(f"Cheating prover: mean {sum(attempts) / len(attempts):.0f} attempts "
          f"(median {sorted(attempts)[len(attempts) // 2]}, expected (3/2)^16 = {1.5 ** 16:.0f}).")
    print(f"Inversion: mean {1000 * sum(inv_times) / len(inv_times):.1f} ms per key with CryptoMiniSat; "
          f"{other_preimage} of {args.keys} witnesses differ from the key's x.")


if __name__ == "__main__":
    main()
