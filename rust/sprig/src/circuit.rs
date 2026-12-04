//! The Boolean circuit `C` mapping the witness to `Y` (spec section 6).

use crate::aes_circuit::{self, AesCircuit};
use crate::bits::unpack;
use crate::graph::{self, Hyperedge};
use crate::params::{Params, AES_BITS, SEED_BYTES};

/// A gate. Operands are wire numbers below the wire the gate creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    Xor(u32, u32),
    And(u32, u32),
    Inv(u32),
}

impl Gate {
    /// The gate's output given all earlier wire values in the clear.
    pub fn eval_clear(self, wires: &[u8]) -> u8 {
        match self {
            Gate::Xor(a, b) => wires[a as usize] ^ wires[b as usize],
            Gate::And(a, b) => wires[a as usize] & wires[b as usize],
            Gate::Inv(a) => wires[a as usize] ^ 1,
        }
    }
}

/// The AES sub-circuit in global wire numbering (section 6.2). It
/// depends only on the parameter set, so `Params` maps it once.
#[derive(Debug)]
pub(crate) struct AesPart {
    pub gates: Vec<Gate>,
    pub outputs: Vec<u32>,
}

impl AesPart {
    /// Maps the AES circuit's local wires for a set with `n` input bits
    /// and `m` output bits of `G`: key wires to `x`'s successors in the
    /// witness, public inputs after the witness, and gates after the
    /// Goldreich sub-circuit's `4m`.
    pub fn new(aes: &AesCircuit, n: usize, m: usize) -> Self {
        let n = n as u32;
        let w = n + AES_BITS as u32;
        let aes_first_gate = w + AES_BITS as u32 + 4 * m as u32;
        let map = |l: u32| match l {
            0..=255 => n + l,
            256..=511 => w + (l - 256),
            _ => aes_first_gate + (l - 512),
        };
        AesPart {
            gates: aes
                .gates()
                .iter()
                .map(|g| match *g {
                    Gate::Xor(a, b) => Gate::Xor(map(a), map(b)),
                    Gate::And(a, b) => Gate::And(map(a), map(b)),
                    Gate::Inv(a) => Gate::Inv(map(a)),
                })
                .collect(),
            outputs: aes.outputs().iter().map(|&l| map(l)).collect(),
        }
    }
}

/// The circuit for one public key, in global wire numbering: wires
/// `0 .. W` are the witness, then `P` public inputs, then one wire per gate.
#[derive(Debug)]
pub(crate) struct Circuit {
    pub witness_bits: usize,
    /// Values of the public-input wires (`P0 || P1` as bits, or empty).
    pub public_inputs: Vec<u8>,
    pub gates: Vec<Gate>,
    /// The `O` output wires, in output order.
    pub outputs: Vec<u32>,
}

impl Circuit {
    /// Builds `C` for the key with graph seed `gseed`.
    pub fn build(params: &Params, gseed: &[u8]) -> Self {
        Self::from_graph(params, gseed, &graph::derive(params, gseed))
    }

    /// Builds `C` for graph seed `gseed`, given the graph it derives.
    pub fn from_graph(params: &Params, gseed: &[u8], graph: &[Hyperedge]) -> Self {
        let public_inputs = match params.aes_circuit() {
            Some(_) => unpack(&aes_circuit::plaintexts(params, gseed), AES_BITS),
            None => Vec::new(),
        };
        Self::from_parts(params, graph, public_inputs)
    }

    fn from_parts(params: &Params, graph: &[Hyperedge], public_inputs: Vec<u8>) -> Self {
        let first_gate = (params.witness_bits() + public_inputs.len()) as u32;
        let aes_gates = params.aes_part().map_or(0, |a| a.gates.len());
        let mut gates = Vec::with_capacity(4 * params.m() + aes_gates);
        let mut outputs = Vec::with_capacity(params.output_bits());

        // Goldreich sub-circuit (section 6.1): four gates per output bit.
        for (i, e) in graph.iter().enumerate() {
            let base = first_gate + 4 * i as u32;
            gates.push(Gate::Xor(e[0], e[1]));
            gates.push(Gate::Xor(base, e[2]));
            gates.push(Gate::And(e[3], e[4]));
            gates.push(Gate::Xor(base + 1, base + 2));
            outputs.push(base + 3);
        }

        // AES sub-circuit (section 6.2), mapped to global wire numbers
        // once per parameter set.
        if let Some(aes) = params.aes_part() {
            gates.extend_from_slice(&aes.gates);
            outputs.extend_from_slice(&aes.outputs);
        }

        Circuit {
            witness_bits: params.witness_bits(),
            public_inputs,
            gates,
            outputs,
        }
    }

    /// Builds `C` and the target `Y` (as bits) from a public key of the
    /// correct length.
    pub fn for_public_key(params: &Params, pk: &[u8]) -> (Self, Vec<u8>) {
        debug_assert_eq!(pk.len(), params.public_key_len());
        let circuit = Self::build(params, &pk[..SEED_BYTES]);
        let y = unpack(&pk[SEED_BYTES..], params.output_bits());
        (circuit, y)
    }

    pub fn first_gate_wire(&self) -> usize {
        self.witness_bits + self.public_inputs.len()
    }

    pub fn wire_count(&self) -> usize {
        self.first_gate_wire() + self.gates.len()
    }

    /// Every wire's value in the clear, for witness `w` (bits). Key
    /// generation evaluates the two legs directly; this is the check on
    /// the circuit and the MPC evaluation.
    #[cfg(test)]
    pub fn eval_wires(&self, w: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
        assert_eq!(w.len(), self.witness_bits);
        let mut wires = zeroize::Zeroizing::new(Vec::with_capacity(self.wire_count()));
        wires.extend_from_slice(w);
        wires.extend_from_slice(&self.public_inputs);
        for gate in &self.gates {
            let v = gate.eval_clear(&wires);
            wires.push(v);
        }
        wires
    }

    /// `C(w)` as bits.
    #[cfg(test)]
    pub fn eval(&self, w: &[u8]) -> Vec<u8> {
        let wires = self.eval_wires(w);
        self.outputs.iter().map(|&o| wires[o as usize]).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::random_bits;

    #[test]
    fn goldreich_circuit_matches_formula() {
        for params in [Params::toy(), Params::g256()] {
            for i in 0..4u8 {
                let gseed = crate::test_util::bytes(&[b'g', i], 32);
                let graph = graph::derive(&params, &gseed);
                let circuit = Circuit::build(&params, &gseed);
                assert_eq!(circuit.gates.len(), 4 * params.m());
                let x = random_bits(&[b'x', i], params.n());
                assert_eq!(circuit.eval(&x), graph::eval(&graph, &x));
            }
        }
    }

    #[test]
    fn ga256_layout() {
        let params = Params::ga256().unwrap();
        let circuit = Circuit::build(&params, &[3; 32]);
        let ands = circuit
            .gates
            .iter()
            .filter(|g| matches!(g, Gate::And(..)))
            .count();
        assert_eq!(ands, params.and_gates());
        assert_eq!(circuit.outputs.len(), params.output_bits());
        assert_eq!(circuit.first_gate_wire(), 4096 + 256 + 256);
        // Output i < m is wire W + P + 4i + 3.
        assert_eq!(circuit.outputs[5], (4608 + 4 * 5 + 3) as u32);
        for (q, gate) in circuit.gates.iter().enumerate() {
            let created = (circuit.first_gate_wire() + q) as u32;
            let ok = match *gate {
                Gate::Xor(a, b) | Gate::And(a, b) => a < created && b < created,
                Gate::Inv(a) => a < created,
            };
            assert!(ok, "gate {q} is not topologically ordered");
        }
    }
}
