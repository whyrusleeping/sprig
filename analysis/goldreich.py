#!/usr/bin/env python3
"""Sanity checks on Sprig's Goldreich graphs (spec sections 12.2 and 14).

For sampled hypergraphs derived exactly as in spec section 5.1, at n = m and
for several sizes, this reports:

1. The degree distribution: how many equations each input variable occurs
   in, split into linear positions (v0, v1, v2) and AND positions (v3, v4).
2. Peeling: the fraction of equations removed by repeatedly deleting an
   equation that contains a variable occurring in no other remaining
   equation. Such an equation can be satisfied last by setting that
   variable, if it occurs linearly. The looser variant also peels through
   AND positions, which only works when the partner bit is 1.
3. A greedy guess-and-linearize attack. Guessing one variable of an AND
   term makes that equation linear. The attacker guesses a set S of
   variables (greedily, the one in the most still-quadratic equations
   first), solves the linearized equations by Gaussian elimination, and
   enumerates the remaining solution space, checking the still-quadratic
   equations. Its cost is 2^E with

       E = |S| + (U - rank L),

   where U is the number of unguessed variables that occur in any equation
   and L is the linearized system. The script computes the exact GF(2)
   rank of L, for a random secret, on a grid of guess counts refined
   around the best one.

This is a sanity check, not a security proof. E is the cost of one simple
attack, so it is an upper bound on the attack cost, not a lower bound on
security. Run with -h for options.
"""

import argparse
import hashlib
import random
import statistics
import sys

DOMAIN = b"SPRIG-v0"
TAG_GRAPH = 0x02
G256_PARAM_ID = 0x01


class ShakeStream:
    """Incremental reader over SHAKE256 output (hashlib only squeezes a
    prefix, so the prefix is regrown as needed)."""

    def __init__(self, data):
        self.data = data
        self.buf = b""
        self.pos = 0

    def read(self, k):
        while self.pos + k > len(self.buf):
            self.buf = hashlib.shake_256(self.data).digest(max(4096, 2 * len(self.buf)))
        out = self.buf[self.pos : self.pos + k]
        self.pos += k
        return out


def derive_graph(n, m, gseed, param_id=G256_PARAM_ID):
    """Spec section 5.1: m ordered 5-tuples of distinct indices below n."""
    stream = ShakeStream(DOMAIN + bytes([param_id, TAG_GRAPH]) + gseed)
    graph = []
    for _ in range(m):
        edge = []
        while len(edge) < 5:
            r = int.from_bytes(stream.read(2), "little") & (n - 1)
            if r not in edge:
                edge.append(r)
        graph.append(tuple(edge))
    return graph


def sample_seed(n, index):
    """A reproducible graph seed for sample `index` at size n."""
    label = b"SPRIG-v0-ANALYSIS" + n.to_bytes(4, "little") + index.to_bytes(4, "little")
    return hashlib.shake_256(label).digest(32)


# 1. Degrees ---------------------------------------------------------------


def degrees(n, graph):
    total = [0] * n
    linear = [0] * n
    quad = [0] * n
    for e in graph:
        for p, v in enumerate(e):
            total[v] += 1
            (linear if p < 3 else quad)[v] += 1
    return total, linear, quad


# 2. Peeling ---------------------------------------------------------------


def peel(n, graph, allow_quadratic):
    """Number of equations removed by peeling."""
    occurs = [[] for _ in range(n)]  # variable -> [(equation, position)]
    for i, e in enumerate(graph):
        for p, v in enumerate(e):
            occurs[v].append((i, p))
    degree = [len(o) for o in occurs]
    alive = [True] * len(graph)
    stack = [v for v in range(n) if degree[v] == 1]
    removed = 0
    while stack:
        v = stack.pop()
        if degree[v] != 1:
            continue
        i, p = next((i, p) for i, p in occurs[v] if alive[i])
        if p >= 3 and not allow_quadratic:
            continue
        alive[i] = False
        removed += 1
        for u in graph[i]:
            degree[u] -= 1
            if degree[u] == 1:
                stack.append(u)
    return removed


# 3. Greedy guess-and-linearize -------------------------------------------


def gf2_rank(rows):
    pivots = {}
    for r in rows:
        while r:
            low = r & -r
            if low in pivots:
                r ^= pivots[low]
            else:
                pivots[low] = r
                break
    return len(pivots)


def greedy_order(n, graph):
    """Greedy guess order: repeatedly the variable in the most equations
    whose AND term is still quadratic (lowest index on ties). Returns the
    order and, for each prefix length s, how many equations are linear."""
    in_and = [[] for _ in range(n)]
    for i, e in enumerate(graph):
        in_and[e[3]].append(i)
        in_and[e[4]].append(i)
    count = [len(x) for x in in_and]
    covered = [False] * len(graph)
    order, linear_after = [], [0]
    while True:
        best = max(range(n), key=lambda v: (count[v], -v))
        if count[best] == 0:
            break
        order.append(best)
        newly = 0
        for i in in_and[best]:
            if not covered[i]:
                covered[i] = True
                newly += 1
                for u in (graph[i][3], graph[i][4]):
                    count[u] -= 1
        linear_after.append(linear_after[-1] + newly)
    return order, linear_after


def exponent(graph, active, guessed, secret):
    """E = |S| + (U - rank L) for guessed set S and secret values."""
    rows = []
    for e in graph:
        v0, v1, v2, v3, v4 = e
        g3, g4 = v3 in guessed, v4 in guessed
        if not (g3 or g4):
            continue  # still quadratic
        row = 0
        for v in (v0, v1, v2):
            if v not in guessed:
                row |= 1 << v
        # x3*x4 with one factor known: the other factor if the known one is 1.
        if g3 and not g4 and secret[v3]:
            row |= 1 << v4
        if g4 and not g3 and secret[v4]:
            row |= 1 << v3
        rows.append(row)
    unknowns = active - len(guessed)
    return len(guessed) + unknowns - gf2_rank(rows)


def attack(n, graph, rng, grid):
    total, _, _ = degrees(n, graph)
    active = sum(1 for d in total if d > 0)
    order, linear_after = greedy_order(n, graph)
    full = len(order)
    # Lower bound for every prefix: rank L <= number of linear equations.
    bound = [s + max(0, active - s - linear_after[s]) for s in range(full + 1)]
    secret = [rng.getrandbits(1) for _ in range(n)]
    exact = {}

    def e_at(s):
        if s not in exact:
            exact[s] = exponent(graph, active, set(order[:s]), secret)
        return exact[s]

    # Coarse grid over every prefix length, then refine around the best.
    step = max(1, full // grid)
    for s in list(range(0, full, step)) + [full]:
        e_at(s)
    while step > 1:
        best = min(exact, key=lambda s: exact[s])
        step = max(1, step // 4)
        for k in range(-4, 5):
            e_at(min(full, max(0, best + k * step)))
    best_s = min(exact, key=lambda s: exact[s])
    return {
        "full_cover": full,
        "full_cover_E": exact[full],
        "bound": min(bound),
        "s": best_s,
        "E": exact[best_s],
        "rank_evals": len(exact),
    }


# Report -------------------------------------------------------------------


def report(sizes, samples, grid, hist_max):
    rng = random.Random(0)
    print("Graphs derived as in spec section 5.1 with param_id 0x01 and n = m.")
    print(f"Samples per size: {samples}. Seeds: SHAKE256('SPRIG-v0-ANALYSIS' || u32le(n) || u32le(i)).\n")

    rows = []
    hist_n = max(sizes)
    hist = {"total": [], "linear": [], "and": []}
    for n in sizes:
        res = []
        for i in range(samples):
            graph = derive_graph(n, n, sample_seed(n, i))
            total, linear, quad = degrees(n, graph)
            if n == hist_n:
                for name, d in (("total", total), ("linear", linear), ("and", quad)):
                    hist[name].append([sum(1 for x in d if x == k) for k in range(hist_max + 1)]
                                      + [sum(1 for x in d if x > hist_max)])
            a = attack(n, graph, rng, grid)
            res.append({
                "free": sum(1 for d in total if d == 0),
                "peel_lin": peel(n, graph, False) / n,
                "peel_any": peel(n, graph, True) / n,
                **a,
            })
            print(f"  n={n} sample {i}: {res[-1]}", file=sys.stderr)
        rows.append((n, res))

    def mean(res, key):
        return statistics.mean(r[key] for r in res)

    print(f"### Degree distribution at n = m = {hist_n} (mean over samples)\n")
    print("| occurrences | " + " | ".join(str(k) for k in range(hist_max + 1)) + f" | >{hist_max} |")
    print("|---" * (hist_max + 3) + "|")
    for name, label in (("total", "any position"), ("linear", "v0..v2"), ("and", "v3, v4")):
        cols = zip(*hist[name])
        print(f"| {label} | " + " | ".join(f"{statistics.mean(c):.0f}" for c in cols) + " |")

    print("\n### Peeling and greedy guess-and-linearize (means over samples)\n")
    print("| n = m | unused vars | peeled (linear) | peeled (any) | guesses to linearize all | E at that point | best guesses | best E (min over samples) | n/4 |")
    print("|---|---|---|---|---|---|---|---|---|")
    for n, res in rows:
        print(
            f"| {n} | {mean(res, 'free'):.1f} | {100 * mean(res, 'peel_lin'):.2f}% | "
            f"{100 * mean(res, 'peel_any'):.2f}% | {mean(res, 'full_cover'):.0f} | "
            f"{mean(res, 'full_cover_E'):.0f} | {mean(res, 's'):.0f} | "
            f"{mean(res, 'E'):.0f} ({min(r['E'] for r in res)}) | {n // 4} |"
        )


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", type=int, nargs="+", default=[256, 512, 1024, 2048, 4096])
    ap.add_argument("--samples", type=int, default=4)
    ap.add_argument("--grid", type=int, default=16, help="coarse grid points for the exact-rank search")
    ap.add_argument("--hist-max", type=int, default=12)
    args = ap.parse_args()
    for n in args.sizes:
        if n < 8 or n & (n - 1):
            ap.error("sizes must be powers of two >= 8")
    report(args.sizes, args.samples, args.grid, args.hist_max)


if __name__ == "__main__":
    main()
