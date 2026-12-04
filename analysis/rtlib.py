"""Shared helpers for the milestone 7 red-team scripts (analysis/redteam.md).

Graphs come from spec section 5.1. For sizes that are not powers of two
(the reduced sizes the attacks sweep through), `derive_graph` masks with the
next power of two and also discards indices >= n. This is rejection
sampling, so the graph is still uniform over ordered 5-tuples of distinct
indices; for powers of two nothing extra is discarded and the result is the
spec derivation exactly.
"""

import hashlib

from goldreich import ShakeStream

DOMAIN = b"SPRIG-v0"
TAG_GRAPH = 0x02


def derive_graph(n, m, gseed, param_id=0x01):
    mask = (1 << (n - 1).bit_length()) - 1
    stream = ShakeStream(DOMAIN + bytes([param_id, TAG_GRAPH]) + gseed)
    graph = []
    for _ in range(m):
        edge = []
        while len(edge) < 5:
            r = int.from_bytes(stream.read(2), "little") & mask
            if r < n and r not in edge:
                edge.append(r)
        graph.append(tuple(edge))
    return graph


def label_bytes(label, n, index, length=32):
    """Reproducible pseudorandom bytes for sample `index` at size n."""
    data = b"SPRIG-v0-REDTEAM-" + label.encode() + n.to_bytes(4, "little") + index.to_bytes(4, "little")
    return hashlib.shake_256(data).digest(length)


def instance(n, index, m=None):
    """A (graph, secret x, image y) instance at size n = m (by default)."""
    m = n if m is None else m
    graph = derive_graph(n, m, label_bytes("graph", n, index))
    xb = label_bytes("secret", n, index, (n + 7) // 8)
    x = [(xb[i // 8] >> (i % 8)) & 1 for i in range(n)]
    return graph, x, G(graph, x)


def G(graph, x):
    return [x[a] ^ x[b] ^ x[c] ^ (x[d] & x[e]) for a, b, c, d, e in graph]
