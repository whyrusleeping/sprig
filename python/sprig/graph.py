"""Ordered Goldreich hypergraph generation (§5.1)."""

from .xof import GRAPH, H


def derive_graph(params, gseed: bytes) -> list[tuple[int, ...]]:
    stream = H(params.param_id, GRAPH, gseed)
    edges = []
    for _ in range(params.m):
        edge = []
        while len(edge) < 5:
            r = int.from_bytes(stream.read(2), "little") & (params.n - 1)
            if r not in edge:
                edge.append(r)
        edges.append(tuple(edge))
    return edges
