//! Goldreich's local function and its hypergraph (spec section 5.1).

use crate::params::Params;
use crate::xof::{Tag, H};

/// One hyperedge `(v0, v1, v2, v3, v4)`: five distinct indices below `n`.
pub(crate) type Hyperedge = [u32; 5];

/// Derives the hypergraph `E` from `gseed`. One stream serves all `m`
/// tuples.
pub(crate) fn derive(params: &Params, gseed: &[u8]) -> Vec<Hyperedge> {
    let mut h = H::new(params.param_id(), Tag::Graph);
    h.update(gseed);
    let mut stream = h.stream();
    let mask = params.n() - 1;
    (0..params.m())
        .map(|_| {
            let mut edge = [0u32; 5];
            let mut len = 0;
            while len < 5 {
                let mut two = [0u8; 2];
                stream.read(&mut two);
                let r = (usize::from(u16::from_le_bytes(two)) & mask) as u32;
                if !edge[..len].contains(&r) {
                    edge[len] = r;
                    len += 1;
                }
            }
            edge
        })
        .collect()
}

/// `G(x)` evaluated directly from the formula, one bit per byte.
pub(crate) fn eval(graph: &[Hyperedge], x: &[u8]) -> Vec<u8> {
    graph
        .iter()
        .map(|e| {
            let v = e.map(|i| x[i as usize]);
            v[0] ^ v[1] ^ v[2] ^ (v[3] & v[4])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuples_are_distinct_and_in_range() {
        for params in [Params::toy(), Params::g256()] {
            for seed in [[0u8; 32], [7u8; 32]] {
                let graph = derive(&params, &seed);
                assert_eq!(graph.len(), params.m());
                for e in &graph {
                    for (a, &v) in e.iter().enumerate() {
                        assert!((v as usize) < params.n());
                        assert!(!e[..a].contains(&v), "repeated index in {e:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn derivation_is_deterministic_and_seed_dependent() {
        let params = Params::toy();
        assert_eq!(derive(&params, &[1; 32]), derive(&params, &[1; 32]));
        assert_ne!(derive(&params, &[1; 32]), derive(&params, &[2; 32]));
    }
}
