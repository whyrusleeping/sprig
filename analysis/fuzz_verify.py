#!/usr/bin/env python3
"""Red-team attack 4: differential fuzzing of verify (analysis/redteam.md, A4).

Feeds the same malformed (pk, msg, ctx, sig) inputs to python/sprig's
verify and to the Rust implementation (through
rust/target/release/verify-oracle; build it first with
`cargo build --release -p sprig-tools --bin verify-oracle` in rust/).

Findings are: any Python exception escaping verify, any Rust panic, any
disagreement between the two, and any mutated input that is accepted.

Inputs per parameter set start from honest signatures made with
python/sprig and are mutated by: every single-bit flip (toy) or sampled
bit flips (G-256, GA-256); truncation and extension by 1, 8 and the size of
one response; the empty signature; random signatures of a valid length
pattern for random trits (so parsing passes and the MPC code runs on
garbage); chal set to trit 3 at each position (toy) or at 16 sampled
positions; nonzero chal padding; swapped responses between repetitions;
responses with e changed but the length fixed up; wrong pk lengths and
arbitrary pk bytes; context lengths 255 and 256. Each set also includes
its honest signatures as controls. The script stops if the Rust oracle
does not return exactly one result per input. Run with -h for options.
"""

import argparse
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from sprig import Params, keygen, sign, verify  # noqa: E402
from sprig.bits import nbytes  # noqa: E402

ORACLE = ROOT / "rust" / "target" / "release" / "verify-oracle"


def layout(params, trits):
    header = 32 + nbytes(2 * params.T)
    base = 64 + 64 + nbytes(params.A)
    lens = [base + (nbytes(params.W) if e else 0) for e in trits]
    return header, lens


def parse_trits(params, sig):
    chal = sig[32:32 + nbytes(2 * params.T)]
    return [(chal[j // 4] >> (2 * (j % 4))) & 3 for j in range(params.T)]


def set_trit(params, sig, j, v):
    b = bytearray(sig)
    pos = 32 + j // 4
    b[pos] = (b[pos] & ~(3 << (2 * (j % 4)))) | (v << (2 * (j % 4)))
    return bytes(b)


def responses(params, sig):
    trits = parse_trits(params, sig)
    header, lens = layout(params, trits)
    out, off = [], header
    for ln in lens:
        out.append(sig[off:off + ln])
        off += ln
    return trits, out


def mutations(params, pk, msg, ctx, sig, rng, flips):
    """Yields (label, pk, msg, ctx, sig)."""
    T = params.T
    yield "honest", pk, msg, ctx, sig
    bits = range(8 * len(sig)) if flips is None else rng.sample(range(8 * len(sig)), flips)
    for i in bits:
        b = bytearray(sig)
        b[i // 8] ^= 1 << (i % 8)
        yield f"flip bit {i}", pk, msg, ctx, bytes(b)
    trits, resp = responses(params, sig)
    one = len(resp[0])
    for d in (1, 8, one):
        yield f"truncate {d}", pk, msg, ctx, sig[:-d]
        yield f"extend {d} zero", pk, msg, ctx, sig + bytes(d)
        yield f"extend {d} random", pk, msg, ctx, sig + rng.randbytes(d)
    yield "empty sig", pk, msg, ctx, b""
    yield "header only", pk, msg, ctx, sig[:32 + nbytes(2 * T)]
    yield "one byte short of header", pk, msg, ctx, sig[:32 + nbytes(2 * T) - 1]
    for j in range(T) if T <= 16 else rng.sample(range(T), 16):
        yield f"trit {j} = 3", pk, msg, ctx, set_trit(params, sig, j, 3)
    if (2 * T) % 8:
        last = 32 + nbytes(2 * T) - 1
        for p in range((2 * T) % 8, 8):
            b = bytearray(sig)
            b[last] |= 1 << p
            yield f"chal padding bit {p}", pk, msg, ctx, bytes(b)
    # Change one trit and fix the length up so parsing succeeds.
    for j in rng.sample(range(T), min(T, 8)):
        for v in (0, 1, 2):
            if v == trits[j]:
                continue
            b = bytearray(set_trit(params, sig, j, v))
            header, _ = layout(params, trits)
            r = list(resp)
            w2 = nbytes(params.W)
            if trits[j] == 0:
                r[j] = r[j] + bytes(w2)
            elif v == 0:
                r[j] = r[j][:-w2]
            yield f"trit {j} {trits[j]}->{v}, length fixed", pk, msg, ctx, bytes(b[:header]) + b"".join(r)
    # Swap two responses with equal trits (lengths stay valid).
    same = [(a, c) for a in range(T) for c in range(a + 1, T) if trits[a] == trits[c]]
    for a, c in rng.sample(same, min(len(same), 4)):
        r = list(resp)
        r[a], r[c] = r[c], r[a]
        yield f"swap responses {a},{c}", pk, msg, ctx, sig[:layout(params, trits)[0]] + b"".join(r)
    # Garbage responses for random trits: parsing passes, MPC runs on junk.
    for k in range(8):
        tr = [rng.randrange(3) for _ in range(T)]
        b = bytearray(32 + nbytes(2 * T))
        b[:32] = rng.randbytes(32)
        s = bytes(b)
        for j, e in enumerate(tr):
            s = set_trit(params, s, j, e)
        header, lens = layout(params, tr)
        yield f"random body {k}", pk, msg, ctx, s + rng.randbytes(sum(lens))
    # Public key and context.
    for d in (-1, 1, -len(pk)):
        p = pk[:d] if d < 0 else pk + bytes(d)
        yield f"pk length {len(p)}", p, msg, ctx, sig
    yield "random pk", rng.randbytes(len(pk)), msg, ctx, sig
    yield "pk all zero", bytes(len(pk)), msg, ctx, sig
    yield "pk all ff", b"\xff" * len(pk), msg, ctx, sig
    yield "ctx 255", pk, msg, bytes(255), sig
    yield "ctx 256", pk, msg, bytes(256), sig
    yield "other msg", pk, msg + b"x", ctx, sig


def python_verify(params, pk, msg, ctx, sig):
    try:
        return "1" if verify(params, pk, msg, ctx, sig) else "0"
    except Exception as e:  # noqa: BLE001 - any escape is a finding
        return f"EXC {type(e).__name__}: {e}"


def run(params, n_keys, flips, rng):
    cases = []
    for k in range(n_keys):
        pk, sk = keygen(params, rng.randbytes(32))
        msg, ctx = rng.randbytes(rng.randrange(40)), rng.randbytes(rng.randrange(4))
        sig = sign(params, sk, msg, ctx, rng.randbytes(32))
        if params.name != "toy":
            # Also a 255-byte context signature, the boundary that is allowed.
            sig255 = sign(params, sk, msg, bytes(255), rng.randbytes(32))
            cases.append(("honest ctx 255", pk, msg, bytes(255), sig255))
        cases.extend(mutations(params, pk, msg, ctx, sig, rng, flips))
    lines = "".join(f"{params.name} {pk.hex() or '-'} {msg.hex() or '-'} {ctx.hex() or '-'} {sig.hex() or '-'}\n"
                    for _, pk, msg, ctx, sig in cases)
    rust = subprocess.run([str(ORACLE)], input=lines, capture_output=True, text=True, check=True).stdout.splitlines()
    if len(rust) != len(cases):
        # One result per input, or the comparison below would silently skip some.
        sys.exit(f"verify-oracle returned {len(rust)} results for {len(cases)} inputs")
    findings, accepted = [], 0
    for (label, pk, msg, ctx, sig), r in zip(cases, rust):
        p = python_verify(params, pk, msg, ctx, sig)
        if p != r or p not in ("0", "1") or r not in ("0", "1"):
            findings.append(f"{label}: python={p} rust={r}")
        elif p == "1":
            accepted += 1
            if not label.startswith("honest"):
                findings.append(f"{label}: ACCEPTED by both")
        elif label.startswith("honest"):
            findings.append(f"{label}: honest signature rejected")
    return len(cases), accepted, findings


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sets", nargs="+", default=["toy", "G-256", "GA-256"])
    ap.add_argument("--toy-keys", type=int, default=4)
    ap.add_argument("--flips", type=int, default=64, help="sampled bit flips per signature on G-256 and GA-256")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    if not ORACLE.exists():
        sys.exit(f"build {ORACLE} first")
    rng = random.Random(args.seed)
    total_findings = 0
    print("| set | inputs compared | accepted (honest only) | findings |")
    print("|---|---|---|---|")
    details = []
    for name in args.sets:
        params = Params(name)
        keys = args.toy_keys if name == "toy" else 1
        flips = None if name == "toy" else args.flips
        count, accepted, findings = run(params, keys, flips, rng)
        print(f"| {name} | {count} | {accepted} | {len(findings)} |", flush=True)
        details += [f"{name}: {f}" for f in findings]
        total_findings += len(findings)
    for d in details:
        print(d)
    print(f"\n{total_findings} findings.")


if __name__ == "__main__":
    main()
