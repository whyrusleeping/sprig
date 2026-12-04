#!/usr/bin/env python3
"""Red-team attack 2b: guess-and-determine with propagation
(analysis/redteam.md, A2).

analysis/goldreich.py guesses s variables, linearizes the equations whose
AND term has a guessed input, and enumerates the remaining solution space.
It ignores that the linear equations already fix some unguessed
variables. A fixed variable linearizes the equations where it sits in an
AND position too, which can fix more variables, and so on. This script
adds that propagation:

1. Keep the linear system (guesses as unit rows, linearized equations) in
   fully reduced row echelon form over GF(2).
2. A variable is determined when its unit vector is in the row space.
   Every equation with a determined or guessed AND input becomes linear
   and is added. Repeat until nothing changes.
3. Guess next the undetermined variable in the most still-quadratic
   equations (adaptive greedy), and go to 2.

After s guesses the cost of enumerating everything left is 2^E with
E(s) = s + (U - rank), U the number of variables that occur in some
equation. The script reports min over s of E(s), with the propagation
(E_gd) and, on the same guess order, without it (E_static, which is
goldreich.py's measure). Like goldreich.py it uses the planted secret's
values on the guessed and determined variables: in the real attack every
guess is tried, and each branch costs the same linear algebra.

E_gd is still a static count: it enumerates every branch to the end. A
tree search instead abandons a branch as soon as its linear system becomes
inconsistent. With propagation, a linearized equation whose left-hand side
is already implied by the system is a check, and the heuristic assumes a
wrong branch passes it with probability 1/2. After k guesses with c_k
checks so far, about 2^max(0, k - c_k) branches survive, so the pruned
search visits about sum over k of 2^max(0, k - c_k) nodes; E_prune is the
log2 of that. Neither the 1/2 rate nor the assumption that wrong branches
have the planted branch's structure has been validated, so E_prune is a
planted-path heuristic, not a measured search cost or a bound.

With --lookahead K, each guess is chosen among the K greedy candidates by
trial propagation, scored by the smaller rank gain of the candidate's two
values. Only the candidate's own bit is set both ways; the propagation
after it still uses the planted values of every other variable, so the
lookahead too is a planted-path heuristic. Run with -h for options.
"""

import argparse
import math
import multiprocessing as mp
import statistics
import sys

import rtlib


class RREF:
    """Fully reduced row echelon form; rows are int bitmasks."""

    def __init__(self):
        self.rows = {}  # pivot bit -> row
        self.pivmask = 0

    def add(self, r):
        hit = r & self.pivmask
        while hit:
            low = hit & -hit
            r ^= self.rows[low]
            hit = r & self.pivmask
        if not r:
            return None
        p = r & -r
        for q, row in self.rows.items():
            if row & p:
                self.rows[q] = row ^ r
        self.rows[p] = r
        self.pivmask |= p
        return p

    def rank(self):
        return len(self.rows)


class State:
    def __init__(self, n, graph, x):
        self.graph, self.x = graph, x
        self.in_and = [[] for _ in range(n)]
        for i, e in enumerate(graph):
            self.in_and[e[3]].append(i)
            self.in_and[e[4]].append(i)
        self.known = [False] * n
        self.linear = [False] * len(graph)
        self.quad_count = [len(l) for l in self.in_and]
        self.sys = RREF()
        self.checks = 0  # linearized equations already implied: checks

    def copy(self):
        c = State.__new__(State)
        c.graph, c.x, c.in_and = self.graph, self.x, self.in_and
        c.known, c.linear, c.quad_count = self.known[:], self.linear[:], self.quad_count[:]
        c.sys = RREF()
        c.sys.rows, c.sys.pivmask = dict(self.sys.rows), self.sys.pivmask
        c.checks = self.checks
        return c

    def linearize(self, i):
        v0, v1, v2, v3, v4 = self.graph[i]
        known, x = self.known, self.x
        self.linear[i] = True
        self.quad_count[v3] -= 1
        self.quad_count[v4] -= 1
        row = (1 << v0) ^ (1 << v1) ^ (1 << v2)
        if known[v3] and x[v3] and not known[v4]:
            row ^= 1 << v4
        if known[v4] and x[v4] and not known[v3]:
            row ^= 1 << v3
        if self.sys.add(row) is None:
            self.checks += 1

    def make_known(self, v):
        self.known[v] = True
        for i in self.in_and[v]:
            if not self.linear[i]:
                self.linearize(i)

    def guess(self, v, propagate):
        self.sys.add(1 << v)
        self.make_known(v)
        changed = propagate
        while changed:
            changed = False
            for p, row in list(self.sys.rows.items()):
                if row == p:
                    u = p.bit_length() - 1
                    if not self.known[u]:
                        self.make_known(u)
                        changed = True


def run(args):
    n, index, propagate, lookahead = args
    graph, x, _ = rtlib.instance(n, index)
    active = len(set(v for e in graph for v in e))
    st = State(n, graph, x)
    width = []  # log2 of the surviving branches after each guess
    best = (active, 0)  # s = 0: enumerate everything
    s = 0
    while not all(st.linear):
        cands = sorted((u for u in range(n) if not st.known[u]), key=lambda u: (-st.quad_count[u], u))
        if lookahead > 1 and propagate:
            # Try the top candidates and keep the one that gains most rank,
            # scoring each by the worse of its own bit's two values. The trial
            # propagation still uses the planted values of every other
            # variable, so this is a planted-path heuristic.
            def gain(u):
                ranks = []
                for b in (0, 1):
                    t = st.copy()
                    t.x = st.x[:u] + [b] + st.x[u + 1:]
                    t.guess(u, True)
                    ranks.append(t.sys.rank())
                return min(ranks)
            v = max(cands[:lookahead], key=gain)
        else:
            v = cands[0]
        s += 1
        st.guess(v, propagate)
        e = s + active - st.sys.rank()
        if e < best[0]:
            best = (e, s)
        width.append(max(0, s - st.checks))
    # Pruned tree: wrong branches die at checks. Total nodes, log2.
    top = max(width)
    pruned = top + math.log2(sum(2.0 ** (w - top) for w in width))
    return n, index, propagate, best, pruned


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", type=int, nargs="+", default=[64, 128, 256, 512, 1024, 2048, 4096])
    ap.add_argument("--samples", type=int, default=4)
    ap.add_argument("--jobs", type=int, default=mp.cpu_count())
    ap.add_argument("--lookahead", type=int, default=1,
                    help="with K > 1, choose each guess among the K greedy candidates by trial propagation")
    args = ap.parse_args()
    work = [(n, i, p, args.lookahead) for n in args.sizes for i in range(args.samples) for p in (True, False)]
    res = {}
    with mp.Pool(args.jobs) as pool:
        for n, i, p, best, pruned in sorted(pool.imap_unordered(run, work)):
            res.setdefault((n, p), []).append(best)
            if p:
                res.setdefault((n, "pruned"), []).append(pruned)
            print(f"  n={n} sample {i} propagate={p}: E={best[0]} at s={best[1]}, pruned {pruned:.1f}",
                  file=sys.stderr, flush=True)
    print(f"Graphs: rtlib.instance(n, i), i < {args.samples}. Lookahead {args.lookahead}. Mean (min) over samples.\n")
    print("| n = m | E_static | E_gd | E_gd / n | guesses at E_gd | E_prune | E_prune / n | sd of E_prune |")
    print("|---|---|---|---|---|---|---|---|")
    for n in args.sizes:
        st, gd, pr = res[(n, False)], res[(n, True)], res[(n, "pruned")]
        print(f"| {n} | {statistics.mean(e for e, _ in st):.1f} ({min(e for e, _ in st)}) | "
              f"{statistics.mean(e for e, _ in gd):.1f} ({min(e for e, _ in gd)}) | "
              f"{statistics.mean(e for e, _ in gd) / n:.3f} | {statistics.mean(s for _, s in gd):.0f} | "
              f"{statistics.mean(pr):.1f} ({min(pr):.1f}) | {statistics.mean(pr) / n:.3f} | "
              f"{statistics.stdev(pr) if len(pr) > 1 else 0:.1f} |")


if __name__ == "__main__":
    main()
