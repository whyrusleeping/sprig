#!/usr/bin/env python3
"""Red-team attack 5b: can the attacker choose the guessed bits instead of
guessing them? (analysis/redteam.md, A5)

Any preimage of yG gives a valid witness, so an attacker might fix a vertex
cover S of the AND graph (edges v3 v4) to chosen constants, which makes
every equation linear, and hope some preimage survives. This script bounds
that hope for genuine (planted) public keys, following the red-team
model's derivation. It treats the GRAPH stream as a random oracle, so the
m tuples are independent uniform ordered 5-tuples of distinct indices.

* Let F(y) be the number of preimages of y. For any set A of outputs fixed
  from the graph alone, before the target is seen, Cauchy-Schwarz gives
  Pr[G(X) in A] <= sqrt(|A| 2^-n E[F(G(X))]). The image of K assignments
  that each fix at least s coordinates has |A| <= K 2^(n-s).
* E[F(G(X))] = sum over x' of Pr[G(x') = G(X)]. For x' at Hamming distance
  d from X, condition on a row's AND endpoints, t of which (0, 1, 2) are
  among the d differing coordinates. The three linear positions are drawn
  without replacement from the other N = n - 2 coordinates, d - t of which
  differ; with z = N - 2(d - t) their parity bias is
  B(z) = (z^3 - (3N - 2) z) / (N (N - 1) (N - 2)). Whatever the AND term
  does, the row agrees with probability at most q_d = (1 + max_t |B|) / 2,
  and rows are independent, so E[F] <= sum_d C(n, d) q_d^m.
* A cover of size at most s exists with probability at most
  P_small(s) = C(n, s) (1 - (n - s)(n - s - 1) / (n (n - 1)))^m (every edge
  must touch the s chosen vertices).
* So one restriction that fixes a minimum cover of the key's graph
  succeeds with probability at most P_small(s) + 2^((log2 E[F] - s) / 2)
  for every s; the table reports the s that minimizes this.

The bound covers restrictions chosen from the graph alone, not ones chosen
adaptively from the target, so it does not bound guess-and-determine or
SAT (A1, A2).

With --certify, the script also checks the red-team model's lower bound on
fiber size at n = 4096: for graphs goldreich.sample_seed(4096, i) and the
witness w = SHAKE256("fiber" || gseed) (512 bytes, LSB first), it marks
every variable that occurs in no linear position and all of whose AND
partners have w bit 0, then takes an independent set of marked variables in
the AND graph (greedily, fewest marked neighbours first, ties by index).
Every subset of that set can be flipped without changing G(w), so G(w) has
at least 2^(set size) preimages. The script verifies this by flipping
random subsets.
"""

import argparse
import hashlib
import math
import random
import statistics

from goldreich import derive_graph, sample_seed


def log2_binom(n, k):
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2)


def log2_sum(terms):
    top = max(terms)
    return top + math.log2(sum(2 ** (t - top) for t in terms))


def log2_expected_fiber(n, m):
    N = n - 2
    terms = []
    for d in range(n + 1):
        best = 0.0
        for t in (0, 1, 2):
            lin = d - t
            if t > d or lin > N:
                continue
            z = N - 2 * lin
            best = max(best, abs((z ** 3 - (3 * N - 2) * z) / (N * (N - 1) * (N - 2))))
        q = (1 + best) / 2
        terms.append(log2_binom(n, d) + m * math.log2(q))
    return log2_sum(terms)


def log2_small_cover(n, m, s):
    p_edge_covered = 1 - (n - s) * (n - s - 1) / (n * (n - 1))
    return log2_binom(n, s) + m * math.log2(p_edge_covered)


def bounds(sizes):
    print("| n = m | log2 E[F] bound | log2 Pr[cover <= 256] | best s | log2 Pr[cover <= s] |"
          " log2 success bound, one restriction | log2 K for success 1/2 if cover > s |")
    print("|---|---|---|---|---|---|---|")
    for n in sizes:
        ef = log2_expected_fiber(n, n)
        total = {s: log2_sum([log2_small_cover(n, n, s), (ef - s) / 2]) for s in range(1, n)}
        s = min(total, key=total.get)
        small = f"{log2_small_cover(n, n, 256):.2f}" if n > 256 else "-"
        print(f"| {n} | {ef:.2f} | {small} | {s} | {log2_small_cover(n, n, s):.1f} | "
              f"{total[s]:.1f} | {s - ef - 2:.0f} |")


def certify(samples):
    n = 4096
    sizes = []
    rng = random.Random(0)
    for i in range(samples):
        gseed = sample_seed(n, i)
        graph = derive_graph(n, n, gseed)
        wb = hashlib.shake_256(b"fiber" + gseed).digest(n // 8)
        w = [(wb[k // 8] >> (k % 8)) & 1 for k in range(n)]
        linear = set(v for e in graph for v in e[:3])
        partners = [set() for _ in range(n)]
        for e in graph:
            partners[e[3]].add(e[4])
            partners[e[4]].add(e[3])
        marked = [v for v in range(n) if v not in linear and all(w[u] == 0 for u in partners[v])]
        mset = set(marked)
        chosen = set()
        for v in sorted(marked, key=lambda v: (len(partners[v] & mset), v)):
            if not partners[v] & chosen:
                chosen.add(v)
        y = [w[a] ^ w[b] ^ w[c] ^ (w[d] & w[e]) for a, b, c, d, e in graph]
        chosen_list = sorted(chosen)
        for _ in range(8):
            flip = set(rng.sample(chosen_list, rng.randrange(len(chosen_list) + 1)))
            w2 = [b ^ (k in flip) for k, b in enumerate(w)]
            assert [w2[a] ^ w2[b] ^ w2[c] ^ (w2[d] & w2[e]) for a, b, c, d, e in graph] == y
        sizes.append(len(chosen))
    print(f"\nFiber certificate at n = m = {n}, {samples} graphs goldreich.sample_seed({n}, i): "
          f"independently flippable coordinates mean {statistics.mean(sizes):.2f}, "
          f"min {min(sizes)}, max {max(sizes)}; each verified by 8 random subset flips.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sizes", type=int, nargs="+", default=[256, 1024, 4096])
    ap.add_argument("--certify", type=int, default=0, metavar="GRAPHS",
                    help="also run the fiber-size certificate on this many n = 4096 graphs")
    args = ap.parse_args()
    bounds(args.sizes)
    if args.certify:
        certify(args.certify)


if __name__ == "__main__":
    main()
