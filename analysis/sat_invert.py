#!/usr/bin/env python3
"""Red-team attack 1: invert G with a SAT solver (analysis/redteam.md, A1).

For each size n = m, plant a random secret x on a graph derived as in spec
section 5.1 (rtlib.derive_graph), publish y = G(x), and ask CryptoMiniSat
for any preimage. Output bit i is encoded with an auxiliary variable
a_i = x[v3] AND x[v4] (three clauses) and one native XOR clause
x[v0] ^ x[v1] ^ x[v2] ^ a_i = y[i], so the solver's Gauss-Jordan module sees
the linear structure. Every returned preimage is checked against y.

Reports, per size, how many instances were solved within fixed time
budgets, the median and maximum single-thread wall time (a timeout counts
as infinite, so an unreached median is reported as such), and how many
solutions differ from the planted x. It prints local slopes of
log2(median time) and three sensitivity fits extrapolated to n = 4096.
Those extrapolations are scenarios, not estimates: the fits span a short
range of n. The binding does not expose conflict counts. Per-instance
lines go to stderr; --report re-summarizes saved logs.

With --solver, a CNF solver from python-sat runs instead, with each XOR
expanded to its 8 clauses, in a child process that is killed at the time
limit. Requires `pip install pycryptosat` (and
`python-sat` for --solver). Instances run in parallel, one solver
thread each. Run with -h for options.
"""

import argparse
import math
import multiprocessing as mp
import re
import statistics
import subprocess
import sys
import time

import pycryptosat

import rtlib


def cnf_xor(lits, rhs):
    """Clauses forbidding every assignment of `lits` with the wrong parity."""
    out = []
    for mask in range(1 << len(lits)):
        if bin(mask).count("1") % 2 != rhs:
            # mask marks the literals that are true in the forbidden assignment.
            out.append([-v if mask >> k & 1 else v for k, v in enumerate(lits)])
    return out


def solve_pysat(name, n, graph, y):
    from pysat.solvers import Solver

    s = Solver(name=name)
    for i, (a, b, c, d, e) in enumerate(graph):
        aux = n + 1 + i
        s.add_clause([-aux, d + 1])
        s.add_clause([-aux, e + 1])
        s.add_clause([aux, -(d + 1), -(e + 1)])
        for cl in cnf_xor([a + 1, b + 1, c + 1, aux], y[i]):
            s.add_clause(cl)
    start = time.perf_counter()
    sat = s.solve()
    elapsed = time.perf_counter() - start
    model = s.get_model() if sat else None
    s.delete()
    return sat, elapsed, None if model is None else {abs(v): v > 0 for v in model}


def single(n, index, solver):
    """Child process for python-sat solvers: solve one instance, print one
    line 'elapsed differs' (or 'unsat'). The parent enforces the time limit
    by killing this process, because not every python-sat backend supports
    interrupt()."""
    graph, x, y = rtlib.instance(n, index)
    sat, elapsed, sol = solve_pysat(solver, n, graph, y)
    if not sat:
        print("unsat")
        return
    xs = [int(sol.get(i + 1, False)) for i in range(n)]
    assert rtlib.G(graph, xs) == y, "solver returned a non-preimage"
    print(f"{elapsed} {int(xs != x)}")


def solve(args):
    n, index, time_limit, solver = args
    graph, x, y = rtlib.instance(n, index)
    if solver != "cms":
        cmd = [sys.executable, __file__, "--single", str(n), str(index), "--solver", solver]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=time_limit, check=True).stdout
        except subprocess.TimeoutExpired:
            return n, index, None, time_limit, None
        assert out.strip() != "unsat", "planted instance reported UNSAT"
        elapsed, differs = out.split()
        return n, index, differs == "1", float(elapsed), True
    s = pycryptosat.Solver(threads=1, time_limit=time_limit)
    for i, (a, b, c, d, e) in enumerate(graph):
        aux = n + 1 + i
        s.add_clause([-aux, d + 1])
        s.add_clause([-aux, e + 1])
        s.add_clause([aux, -(d + 1), -(e + 1)])
        s.add_xor_clause([a + 1, b + 1, c + 1, aux], bool(y[i]))
    start = time.perf_counter()
    sat, sol = s.solve()
    elapsed = time.perf_counter() - start
    if sat is None:
        return n, index, None, elapsed, None
    assert sat, "planted instance reported UNSAT"
    xs = [int(bool(sol[i + 1])) for i in range(n)]
    assert rtlib.G(graph, xs) == y, "solver returned a non-preimage"
    return n, index, xs != x, elapsed, True


LINE = re.compile(r"n=(\d+) sample (\d+): (solved|TIMEOUT) in ([0-9.]+)s( \(different preimage\))?")
BUDGETS = (1, 10, 100, 1000)


def summarize(results, header):
    print(header + "\n")
    print("| n = m | solved | " + " | ".join(f"<= {b} s" for b in BUDGETS)
          + " | median time (s) | log2 median | max time (s) | other preimage |")
    print("|---" * (6 + len(BUDGETS)) + "|")
    pts = []
    for n in sorted(results):
        res = results[n]
        # Timeouts count as infinite, so the median stays honest.
        times = sorted(t if ok else math.inf for t, ok, _ in res)
        med = statistics.median(times)
        other = sum(1 for _, ok, o in res if ok and o)
        within = " | ".join(f"{sum(1 for t in times if t <= b)}" for b in BUDGETS)
        lg = f"{math.log2(med):.2f}" if math.isfinite(med) else "unreached"
        mx = f"{max(times):.1f}" if math.isfinite(max(times)) else "timeout"
        print(f"| {n} | {sum(1 for _, ok, _ in res if ok)}/{len(res)} | {within} | "
              f"{med:.3f} | {lg} | {mx} | {other} |")
        if math.isfinite(med) and med > 0.05:
            pts.append((n, math.log2(med)))
    if len(pts) < 2:
        return
    print("\nLocal slope of log2(median time) per unit of n: "
          + ", ".join(f"{a}-{c}: {(d - b) / (c - a):.3f}" for (a, b), (c, d) in zip(pts, pts[1:])))
    # Sensitivity fits log2(median) = a + b f(n), extrapolated to n = 4096.
    # Sizes whose median was not reached are held out: for them the table
    # gives each model's predicted median against the time limit.
    held_out = [n for n in sorted(results)
                if not math.isfinite(statistics.median(t if ok else math.inf for t, ok, _ in results[n]))]
    print("\n| model for log2(median s) | fit over n | b | residual sum of squares | predicted log2(seconds) at n = 4096 |"
          + "".join(f" predicted log2 median at n = {n} |" for n in held_out))
    print("|---" * (5 + len(held_out)) + "|")
    for label, f in (("a + b n", lambda n: n), ("a + b n / log2 n", lambda n: n / math.log2(n)),
                     ("a + b sqrt(n)", math.sqrt)):
        xs = [f(n) for n, _ in pts]
        ys = [l for _, l in pts]
        mx_, my = statistics.mean(xs), statistics.mean(ys)
        b = sum((x - mx_) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx_) ** 2 for x in xs)
        a = my - b * mx_
        rss = sum((y - a - b * x) ** 2 for x, y in zip(xs, ys))
        print(f"| {label} | {pts[0][0]}..{pts[-1][0]} | {b:.4f} | {rss:.2f} | {a + b * f(4096):.0f} |"
              + "".join(f" {a + b * f(n):.2f} |" for n in held_out))
    for n in held_out:
        res = results[n]
        first = min(t for t, ok, _ in res if not ok)
        print(f"\nn = {n}: {sum(1 for _, ok, _ in res if ok)} of {len(res)} solved; "
              f"earliest observed timeout {first:.0f} s (log2 {math.log2(first):.2f}).")


def parse_logs(paths):
    results = {}
    for path in paths:
        with open(path) as f:
            for line in f:
                m = LINE.search(line)
                if m:
                    n, ok = int(m[1]), m[3] == "solved"
                    results.setdefault(n, []).append((float(m[4]), ok, bool(m[5])))
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", type=int, nargs="+", default=list(range(64, 177, 16)))
    ap.add_argument("--samples", type=int, default=16)
    ap.add_argument("--time-limit", type=float, default=3600.0, help="seconds per instance")
    ap.add_argument("--jobs", type=int, default=mp.cpu_count())
    ap.add_argument("--solver", default="cms",
                    help="cms (CryptoMiniSat with XOR clauses) or a python-sat solver name such as "
                         "cadical195 or kissat404 (XORs expanded to CNF)")
    ap.add_argument("--report", nargs="+", metavar="LOG",
                    help="summarize per-instance lines from earlier runs' stderr instead of solving")
    ap.add_argument("--single", type=int, nargs=2, metavar=("N", "INDEX"), help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.single:
        single(*args.single, args.solver)
        return
    if args.report:
        summarize(parse_logs(args.report), f"Summary of {', '.join(args.report)}.")
        return

    work = [(n, i, args.time_limit, args.solver) for n in args.sizes for i in range(args.samples)]
    results = {n: [] for n in args.sizes}
    with mp.Pool(args.jobs) as pool:
        for n, i, other, t, ok in pool.imap_unordered(solve, work):
            results[n].append((t, ok, other))
            print(f"  n={n} sample {i}: {'solved' if ok else 'TIMEOUT'} in {t:.2f}s"
                  f"{' (different preimage)' if other else ''}", file=sys.stderr, flush=True)

    name = "CryptoMiniSat 5 with XOR clauses" if args.solver == "cms" else f"python-sat {args.solver}, XORs as CNF"
    summarize(results, f"{name}, one thread per instance, limit {args.time_limit:.0f} s, "
                       f"{args.samples} instances per size. Columns '<= b s' count instances solved within b seconds.")


if __name__ == "__main__":
    main()
