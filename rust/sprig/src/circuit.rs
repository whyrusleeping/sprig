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

impl Gate {
    /// The wires the gate reads.
    fn operands(self) -> (u32, Option<u32>) {
        match self {
            Gate::Xor(a, b) | Gate::And(a, b) => (a, Some(b)),
            Gate::Inv(a) => (a, None),
        }
    }
}

/// A gate of the AES sub-circuit as the MPC evaluation runs it: it reads
/// slots `a` and `b` and then writes slot `d`, which may be one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Xor { d: u32, a: u32, b: u32 },
    And { d: u32, a: u32, b: u32 },
    Inv { d: u32, a: u32 },
}

/// The AES sub-circuit (section 6.2) with its wires assigned to slots.
/// It depends only on the parameter set, so `Params` builds it once.
///
/// A slot holds one wire's value at a time. Witness bit `k` is slot `k`
/// and public input `p` is slot `W + p`, permanently. A gate's output
/// takes a slot that is free again once the wire it held has been read
/// for the last time, so the evaluation works in a few thousand slots
/// instead of one per gate. The steps are the file's gates in the file's
/// order, so the AND gates are numbered as section 6 numbers them.
#[derive(Debug)]
pub(crate) struct AesPart {
    pub steps: Vec<Step>,
    /// Slots in use, counting the witness and public-input slots.
    pub slots: usize,
    /// The slot of each of the 256 output wires, in output order. These
    /// slots are never reused.
    pub output_slots: Vec<u32>,
}

impl AesPart {
    /// Assigns slots for a parameter set whose `G` has `n` input bits.
    pub fn new(aes: &AesCircuit, n: usize) -> Self {
        let (n, bits) = (n as u32, AES_BITS as u32);
        let first_gate = 2 * bits;
        let gates = aes.gates();

        // The last gate to read each local wire. Outputs are read after
        // every gate; a wire no gate reads keeps `None`.
        let mut last_read: Vec<Option<usize>> = vec![None; first_gate as usize + gates.len()];
        for (i, gate) in gates.iter().enumerate() {
            let (a, b) = gate.operands();
            last_read[a as usize] = Some(i);
            if let Some(b) = b {
                last_read[b as usize] = Some(i);
            }
        }
        for &o in aes.outputs() {
            last_read[o as usize] = Some(usize::MAX);
        }

        // Local wires 0..256 are `k`, the witness bits after `x`; local
        // wires 256..512 are the public inputs, which follow the witness.
        let mut slot: Vec<u32> = (0..first_gate).map(|l| n + l).collect();
        let mut free: Vec<u32> = Vec::new();
        let mut slots = n + first_gate;
        let mut steps = Vec::with_capacity(gates.len());
        for (i, gate) in gates.iter().enumerate() {
            let (a, b) = gate.operands();
            let (sa, sb) = (slot[a as usize], b.map(|b| slot[b as usize]));
            // A step reads before it writes, so an operand read here for
            // the last time can hand its slot to this gate's output.
            let mut release = |wire: u32| {
                if wire >= first_gate && last_read[wire as usize] == Some(i) {
                    free.push(slot[wire as usize]);
                }
            };
            release(a);
            if let Some(b) = b.filter(|&b| b != a) {
                release(b);
            }
            let d = free.pop().unwrap_or_else(|| {
                slots += 1;
                slots - 1
            });
            slot.push(d);
            steps.push(match (*gate, sb) {
                (Gate::Xor(..), Some(b)) => Step::Xor { d, a: sa, b },
                (Gate::And(..), Some(b)) => Step::And { d, a: sa, b },
                _ => Step::Inv { d, a: sa },
            });
            if last_read[first_gate as usize + i].is_none() {
                free.push(d);
            }
        }
        AesPart {
            steps,
            slots: slots as usize,
            output_slots: aes.outputs().iter().map(|&o| slot[o as usize]).collect(),
        }
    }
}

/// The circuit for one public key: the hypergraph of the Goldreich
/// sub-circuit (section 6.1), which differs per key, and the AES
/// sub-circuit of the parameter set with this key's public inputs.
///
/// Section 6 numbers the wires: `0 .. W` are the witness, then `P` public
/// inputs, then one wire per gate, four gates per output bit of `G`
/// followed by the AES gates. The MPC evaluation does not store the
/// Goldreich gates (it computes each output bit of `G` from its five
/// witness bits) and runs the AES gates as [`Step`]s; `gates`, used by
/// the tests, lists every gate as section 6 does.
#[derive(Debug)]
pub(crate) struct Circuit {
    params: Params,
    /// Values of the public-input wires (`P0 || P1` as bits, or empty).
    pub public_inputs: Vec<u8>,
    /// Output bit `i` of `G` is `x[e0] ^ x[e1] ^ x[e2] ^ (x[e3] & x[e4])`
    /// for `graph[i] = [e0, e1, e2, e3, e4]`, and its AND gate is the
    /// circuit's AND gate `i`.
    pub graph: Vec<Hyperedge>,
}

impl Circuit {
    /// Builds `C` for the key with graph seed `gseed`.
    pub fn build(params: &Params, gseed: &[u8]) -> Self {
        Self::from_graph(params, gseed, graph::derive(params, gseed))
    }

    /// Builds `C` for graph seed `gseed`, given the graph it derives.
    pub fn from_graph(params: &Params, gseed: &[u8], graph: Vec<Hyperedge>) -> Self {
        let public_inputs = match params.aes_circuit() {
            Some(_) => unpack(&aes_circuit::plaintexts(params, gseed), AES_BITS),
            None => Vec::new(),
        };
        Circuit {
            params: params.clone(),
            public_inputs,
            graph,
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

    pub fn witness_bits(&self) -> usize {
        self.params.witness_bits()
    }

    /// The AES sub-circuit, if the parameter set has one.
    pub fn aes(&self) -> Option<&AesPart> {
        self.params.aes_part()
    }

    /// Slots the evaluation needs: the witness, the public inputs and the
    /// AES sub-circuit's working slots.
    pub fn slots(&self) -> usize {
        self.aes().map_or(self.witness_bits(), |a| a.slots)
    }

    #[cfg(test)]
    pub fn first_gate_wire(&self) -> usize {
        self.witness_bits() + self.public_inputs.len()
    }

    /// Every gate in section 6's order and wire numbering, and the `O`
    /// output wires in output order.
    #[cfg(test)]
    pub fn gates(&self) -> (Vec<Gate>, Vec<u32>) {
        let first_gate = self.first_gate_wire() as u32;
        let mut gates = Vec::new();
        let mut outputs = Vec::new();

        // Goldreich sub-circuit (section 6.1): four gates per output bit.
        for (i, e) in self.graph.iter().enumerate() {
            let base = first_gate + 4 * i as u32;
            gates.push(Gate::Xor(e[0], e[1]));
            gates.push(Gate::Xor(base, e[2]));
            gates.push(Gate::And(e[3], e[4]));
            gates.push(Gate::Xor(base + 1, base + 2));
            outputs.push(base + 3);
        }

        // AES sub-circuit (section 6.2): key wires are `x`'s successors
        // in the witness, public inputs follow the witness, and gates
        // follow the Goldreich sub-circuit's.
        if let Some(aes) = self.params.aes_circuit() {
            let n = self.params.n() as u32;
            let w = n + AES_BITS as u32;
            let aes_first_gate = first_gate + gates.len() as u32;
            let map = |l: u32| match l {
                0..=255 => n + l,
                256..=511 => w + (l - 256),
                _ => aes_first_gate + (l - 512),
            };
            gates.extend(aes.gates().iter().map(|g| match *g {
                Gate::Xor(a, b) => Gate::Xor(map(a), map(b)),
                Gate::And(a, b) => Gate::And(map(a), map(b)),
                Gate::Inv(a) => Gate::Inv(map(a)),
            }));
            outputs.extend(aes.outputs().iter().map(|&l| map(l)));
        }
        (gates, outputs)
    }

    /// Every wire's value in the clear, for witness `w` (bits). Key
    /// generation evaluates the two legs directly; this is the check on
    /// the circuit and the MPC evaluation.
    #[cfg(test)]
    pub fn eval_wires(&self, w: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
        assert_eq!(w.len(), self.witness_bits());
        let mut wires = zeroize::Zeroizing::new(Vec::new());
        wires.extend_from_slice(w);
        wires.extend_from_slice(&self.public_inputs);
        for gate in self.gates().0 {
            let v = gate.eval_clear(&wires);
            wires.push(v);
        }
        wires
    }

    /// `C(w)` as bits.
    #[cfg(test)]
    pub fn eval(&self, w: &[u8]) -> Vec<u8> {
        let wires = self.eval_wires(w);
        self.gates().1.iter().map(|&o| wires[o as usize]).collect()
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
                assert_eq!(circuit.gates().0.len(), 4 * params.m());
                let x = random_bits(&[b'x', i], params.n());
                assert_eq!(circuit.eval(&x), graph::eval(&graph, &x));
            }
        }
    }

    #[test]
    fn ga256_layout() {
        let params = Params::ga256().unwrap();
        let circuit = Circuit::build(&params, &[3; 32]);
        let (gates, outputs) = circuit.gates();
        let ands = gates.iter().filter(|g| matches!(g, Gate::And(..))).count();
        assert_eq!(ands, params.and_gates());
        assert_eq!(outputs.len(), params.output_bits());
        assert_eq!(circuit.first_gate_wire(), 4096 + 256 + 256);
        // Output i < m is wire W + P + 4i + 3.
        assert_eq!(outputs[5], (4608 + 4 * 5 + 3) as u32);
        for (q, gate) in gates.iter().enumerate() {
            let created = (circuit.first_gate_wire() + q) as u32;
            let ok = match *gate {
                Gate::Xor(a, b) | Gate::And(a, b) => a < created && b < created,
                Gate::Inv(a) => a < created,
            };
            assert!(ok, "gate {q} is not topologically ordered");
        }
    }

    /// Running the AES steps on slots gives the same outputs as running
    /// the file's gates on one wire each, and never reads a slot whose
    /// wire has been replaced.
    #[test]
    fn aes_steps_match_the_gates() {
        let params = Params::ga256().unwrap();
        let circuit = Circuit::build(&params, &[5; 32]);
        let aes = circuit.aes().unwrap();
        assert!(aes.slots < 4 * params.witness_bits(), "{} slots", aes.slots);
        let kinds = |steps: &[Step]| -> Vec<u8> {
            steps
                .iter()
                .map(|s| match s {
                    Step::Xor { .. } => 0,
                    Step::And { .. } => 1,
                    Step::Inv { .. } => 2,
                })
                .collect()
        };
        let (gates, outputs) = circuit.gates();
        let aes_gates = &gates[4 * params.m()..];
        let gate_kinds: Vec<u8> = aes_gates
            .iter()
            .map(|g| match g {
                Gate::Xor(..) => 0,
                Gate::And(..) => 1,
                Gate::Inv(..) => 2,
            })
            .collect();
        assert_eq!(kinds(&aes.steps), gate_kinds);

        let w = random_bits(b"aes steps", params.witness_bits());
        let wires = circuit.eval_wires(&w);
        // `holds[s]` is the wire whose value slot `s` has now.
        let first_aes_wire = circuit.first_gate_wire() + 4 * params.m();
        let mut holds: Vec<Option<usize>> = (0..aes.slots)
            .map(|s| (s < circuit.first_gate_wire()).then_some(s))
            .collect();
        for (i, (step, gate)) in aes.steps.iter().zip(aes_gates).enumerate() {
            let (d, read, want) = match (*step, *gate) {
                (Step::Xor { d, a, b }, Gate::Xor(x, y))
                | (Step::And { d, a, b }, Gate::And(x, y)) => (d, vec![a, b], vec![x, y]),
                (Step::Inv { d, a }, Gate::Inv(x)) => (d, vec![a], vec![x]),
                _ => unreachable!(),
            };
            for (slot, wire) in read.iter().zip(want) {
                assert_eq!(holds[*slot as usize], Some(wire as usize), "step {i}");
            }
            assert!(
                d as usize >= circuit.first_gate_wire(),
                "step {i} overwrites an input"
            );
            holds[d as usize] = Some(first_aes_wire + i);
        }
        for (slot, wire) in aes.output_slots.iter().zip(&outputs[params.m()..]) {
            assert_eq!(holds[*slot as usize], Some(*wire as usize));
        }
        assert_eq!(wires.len(), first_aes_wire + aes.steps.len());
    }
}
