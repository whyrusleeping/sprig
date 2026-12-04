#!/usr/bin/env python3
"""Red-team attack 2: guess-and-decode cost model (analysis/redteam.md, A2),
and the weak-graph statistics of A5.

This extends the greedy guess-and-linearize count of analysis/goldreich.py
with a decoding step in the style of Yang, Guo, Johansson and Lentmaier.
After guessing the first s variables of the greedy order, the equations
with a guessed AND input are linear (rank r over U - s unknowns, leaving
dimension d). goldreich.py enumerates that d-dimensional space. Here the
attacker instead uses the still-quadratic equations as noisy linear ones:
assume x[v3] x[v4] = 0 in k of them, chosen at random among the Q
quadratic equations (Prange-style information-set decoding). The
assumption holds for all k with probability C(Q - w, k) / C(Q, k), where w
is how many of the Q AND terms are 1 under the planted secret. The cost
exponent for the prefix s is

    E_dec(s) = s + min over k of [ log2(C(Q, k) / C(Q - w, k)) + d_k ],

where d_k is the dimension left after adding the first k correct
equations (from exact GF(2) ranks, taking the equations in a random
order). k = 0 is goldreich.py's E. The script also reports the
independent-noise approximation k log2(4/3) for comparison.

Like goldreich.py it uses the planted secret's values on the guessed
variables and AND terms. It is a cost model for one attack, checked against
measured solving in A1, not a lower bound on security.

Per graph it also reports the size of the greedy cover of the AND graph
(edges v3 v4), a lower bound on the minimum cover from leaf removal
(Karp-Sipser: take the neighbour of a degree-one vertex; exact while leaves
remain, then each remaining edge in a greedy maximal matching adds one),
and the number of unused variables. With --samples large at small n this
is the weak-graph survey of A5. Run with -h for options.
"""

import argparse
import math
import multiprocessing as mp
import random
import statistics
import sys

from goldreich import greedy_order
import rtlib


def log2_binom_ratio(q, w, k):
    """log2(C(q, k) / C(q - w, k)), inf if k > q - w."""
    if k > q - w:
        return math.inf
    return (math.lgamma(q + 1) - math.lgamma(q - k + 1) - math.lgamma(q - w + 1) + math.lgamma(q - w - k + 1)) / math.log(2)


class Basis:
    def __init__(self):
        self.piv = {}

    def add(self, r):
        while r:
            low = r & -r
            p = self.piv.get(low)
            if p is None:
                self.piv[low] = r
                return True
            r ^= p
        return False


def evaluate(graph, x, active, order, s, rng):
    guessed = set(order[:s])
    basis = Basis()
    zero_quad = []
    q = w = 0
    for v0, v1, v2, v3, v4 in graph:
        g3, g4 = v3 in guessed, v4 in guessed
        row = 0
        for v in (v0, v1, v2):
            if v not in guessed:
                row ^= 1 << v
        if g3 or g4:
            if g3 and not g4 and x[v3]:
                row ^= 1 << v4
            if g4 and not g3 and x[v4]:
                row ^= 1 << v3
            basis.add(row)
        else:
            q += 1
            if x[v3] & x[v4]:
                w += 1
            else:
                zero_quad.append(row)
    unknowns = active - s
    d = unknowns - len(basis.piv)
    e_lin = s + d
    best = (e_lin, 0)
    indep = e_lin
    rng.shuffle(zero_quad)
    k = 0
    for row in zero_quad:
        if d == 0:
            break
        k += 1
        if basis.add(row):
            d -= 1
        cost = s + log2_binom_ratio(q, w, k) + d
        if cost < best[0]:
            best = (cost, k)
        indep = min(indep, s + k * math.log2(4 / 3) + d)
    return e_lin, best[0], best[1], indep


def karp_sipser_lower(n, graph):
    """Lower bound on the minimum vertex cover of the AND graph."""
    adj = [set() for _ in range(n)]
    for e in graph:
        a, b = e[3], e[4]
        adj[a].add(b)
        adj[b].add(a)
    cover = 0
    leaves = [v for v in range(n) if len(adj[v]) == 1]
    alive_edges = sum(len(a) for a in adj) // 2

    def remove(v):
        nonlocal alive_edges
        for u in list(adj[v]):
            adj[u].discard(v)
            alive_edges -= 1
            if len(adj[u]) == 1:
                leaves.append(u)
        adj[v].clear()

    while alive_edges:
        while leaves:
            v = leaves.pop()
            if len(adj[v]) != 1:
                continue
            u = next(iter(adj[v]))
            cover += 1
            remove(u)
        if not alive_edges:
            break
        # No leaves: a maximal matching of the core lower-bounds its cover.
        matched = set()
        core_matching = 0
        for v in range(n):
            if v in matched:
                continue
            for u in adj[v]:
                if u not in matched:
                    matched.update((u, v))
                    core_matching += 1
                    break
        return cover + core_matching
    return cover


def attack(args):
    n, index, grid = args
    graph, x, _ = rtlib.instance(n, index)
    rng = random.Random(index)
    used = set(v for e in graph for v in e)
    active = len(used)
    order, _ = greedy_order(n, graph)
    full = len(order)
    cache = {}

    def at(s):
        if s not in cache:
            cache[s] = evaluate(graph, x, active, order, s, rng)
        return cache[s]

    step = max(1, full // grid)
    for s in list(range(0, full, step)) + [full]:
        at(s)
    for key in (0, 1):  # refine around the best E_lin and the best E_dec
        st = step
        while st > 1:
            best = min(cache, key=lambda s: cache[s][key])
            st = max(1, st // 4)
            for j in range(-4, 5):
                at(min(full, max(0, best + j * st)))
    s_lin = min(cache, key=lambda s: cache[s][0])
    s_dec = min(cache, key=lambda s: cache[s][1])
    return n, index, {
        "unused": n - active,
        "cover_greedy": full,
        "cover_lower": karp_sipser_lower(n, graph),
        "E_lin": cache[s_lin][0],
        "s_lin": s_lin,
        "E_dec": cache[s_dec][1],
        "s_dec": s_dec,
        "k_dec": cache[s_dec][2],
        "E_indep": min(c[3] for c in cache.values()),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", type=int, nargs="+", default=[64, 128, 256, 512, 1024, 2048, 4096])
    ap.add_argument("--samples", type=int, default=4)
    ap.add_argument("--grid", type=int, default=24)
    ap.add_argument("--jobs", type=int, default=mp.cpu_count())
    args = ap.parse_args()
    work = [(n, i, args.grid) for n in args.sizes for i in range(args.samples)]
    res = {n: [] for n in args.sizes}
    with mp.Pool(args.jobs) as pool:
        for n, i, r in pool.imap_unordered(attack, work):
            res[n].append((i, r))
            print(f"  n={n} sample {i}: {r}", file=sys.stderr, flush=True)
    # Summarize in sample order, so the output does not depend on scheduling.
    res = {n: [r for _, r in sorted(rs, key=lambda p: p[0])] for n, rs in res.items()}

    def col(rs, key):
        vals = [r[key] for r in rs]
        m = statistics.mean(vals)
        sd = statistics.stdev(vals) if len(vals) > 1 else 0.0  # one sample: no spread
        return m, sd, min(vals)

    print(f"Graphs: rtlib.instance(n, i), i < {args.samples}; mean, (standard deviation), [min].\n")
    print("| n = m | unused | greedy cover | cover lower bound | E_lin | E_dec | E_dec / n | guesses s, decoded k at E_dec | E with independent-noise estimate |")
    print("|---|---|---|---|---|---|---|---|---|")
    for n in args.sizes:
        rs = res[n]
        cells = []
        for key in ("unused", "cover_greedy", "cover_lower", "E_lin", "E_dec"):
            m, sd, mn = col(rs, key)
            cells.append(f"{m:.1f} ({sd:.1f}) [{mn:.0f}]")
        cells.append(f"{statistics.mean(r['E_dec'] for r in rs) / n:.3f}")
        cells.append(f"{statistics.mean(r['s_dec'] for r in rs):.0f}, {statistics.mean(r['k_dec'] for r in rs):.0f}")
        cells.append(f"{statistics.mean(r['E_indep'] for r in rs):.1f}")
        print(f"| {n} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
