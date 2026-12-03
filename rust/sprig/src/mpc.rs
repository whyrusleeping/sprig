//! One ZKB++ repetition: tapes, three-party evaluation, views and
//! commitments (spec section 7), plus the verifier's two-party
//! recomputation (spec section 10, step 5).
//!
//! Evaluation walks the public circuit gate by gate. Every branch and
//! index depends only on the circuit, the party number and the (public)
//! challenge, never on share or witness values.

use zeroize::Zeroizing;

use crate::bits::{byte_len, pack, unpack};
use crate::circuit::{Circuit, Gate};
use crate::params::{Params, DIGEST_BYTES, SEED_BYTES};
use crate::xof::{Tag, H};

pub(crate) type Seed = [u8; SEED_BYTES];
pub(crate) type Commitment = [u8; DIGEST_BYTES];

/// Absorbs `salt || u16le(j) || u8(party)`, the prefix shared by tapes and
/// commitments.
fn absorb_prefix(h: &mut H, salt: &[u8], j: usize, party: usize) {
    h.update(salt);
    h.update(&(j as u16).to_le_bytes());
    h.update(&[party as u8]);
}

/// A party's tape as bits: `input` (`in_i`, `W` bits) and `rand` (`r_i`,
/// `A` bits).
struct Tape {
    input: Zeroizing<Vec<u8>>,
    rand: Zeroizing<Vec<u8>>,
}

/// Section 7.1.
fn expand_tape(params: &Params, salt: &[u8], j: usize, party: usize, seed: &[u8]) -> Tape {
    let input_len = byte_len(params.witness_bits());
    let rand_len = byte_len(params.and_gates());
    let mut h = H::new(params.param_id(), Tag::Tape);
    absorb_prefix(&mut h, salt, j, party);
    h.update(seed);
    let bytes = Zeroizing::new(h.finish(input_len + rand_len));
    Tape {
        input: Zeroizing::new(unpack(&bytes[..input_len], params.witness_bits())),
        rand: Zeroizing::new(unpack(&bytes[input_len..], params.and_gates())),
    }
}

/// Section 7.5. `t` and `w2` are packed; `w2` is given only for party 2.
pub(crate) fn commit(
    params: &Params,
    salt: &[u8],
    j: usize,
    party: usize,
    seed: &[u8],
    t: &[u8],
    w2: Option<&[u8]>,
) -> Commitment {
    debug_assert_eq!(w2.is_some(), party == 2);
    let mut h = H::new(params.param_id(), Tag::Commit);
    absorb_prefix(&mut h, salt, j, party);
    h.update(seed);
    h.update(t);
    if let Some(w2) = w2 {
        h.update(w2);
    }
    let mut com = [0u8; DIGEST_BYTES];
    com.copy_from_slice(&h.finish(DIGEST_BYTES));
    com
}

/// Party `i`'s AND output (section 7.3). Index 0 of each pair is party
/// `i`'s value, index 1 is party `i+1`'s.
fn and_share(a: [u8; 2], b: [u8; 2], r: [u8; 2]) -> u8 {
    (a[0] & b[0]) ^ (a[1] & b[0]) ^ (a[0] & b[1]) ^ r[0] ^ r[1]
}

/// Starts a party's wire vector: its witness share, then its share of the
/// public inputs, which is the value for party 0 and zero otherwise.
fn initial_wires(circuit: &Circuit, party: usize, input: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut wires = Zeroizing::new(Vec::with_capacity(circuit.wire_count()));
    wires.extend_from_slice(input);
    wires.extend(
        circuit
            .public_inputs
            .iter()
            .map(|&p| if party == 0 { p } else { 0 }),
    );
    wires
}

/// All three parties' shares of every wire, and their transcripts (bits).
pub(crate) struct ThreePartyRun {
    pub wires: [Zeroizing<Vec<u8>>; 3],
    pub t: [Zeroizing<Vec<u8>>; 3],
}

/// Evaluates the circuit for all three parties (sections 7.2–7.4).
pub(crate) fn run_three(circuit: &Circuit, inputs: [&[u8]; 3], rand: [&[u8]; 3]) -> ThreePartyRun {
    let mut wires: [Zeroizing<Vec<u8>>; 3] =
        std::array::from_fn(|i| initial_wires(circuit, i, inputs[i]));
    let and_count = rand[0].len();
    let mut t: [Zeroizing<Vec<u8>>; 3] =
        std::array::from_fn(|_| Zeroizing::new(Vec::with_capacity(and_count)));

    for gate in &circuit.gates {
        let c: [u8; 3] = match *gate {
            Gate::Xor(a, b) => {
                let (a, b) = (a as usize, b as usize);
                std::array::from_fn(|i| wires[i][a] ^ wires[i][b])
            }
            Gate::Inv(a) => std::array::from_fn(|i| wires[i][a as usize] ^ u8::from(i == 0)),
            Gate::And(a, b) => {
                let (a, b) = (a as usize, b as usize);
                let g = t[0].len();
                let c: [u8; 3] = std::array::from_fn(|i| {
                    let next = (i + 1) % 3;
                    and_share(
                        [wires[i][a], wires[next][a]],
                        [wires[i][b], wires[next][b]],
                        [rand[i][g], rand[next][g]],
                    )
                });
                for i in 0..3 {
                    t[i].push(c[i]);
                }
                c
            }
        };
        for i in 0..3 {
            wires[i].push(c[i]);
        }
    }
    ThreePartyRun { wires, t }
}

/// Everything the signer keeps from one repetition. Byte strings are packed.
pub(crate) struct SignerRepetition {
    pub seeds: [Zeroizing<Seed>; 3],
    pub w2: Zeroizing<Vec<u8>>,
    pub t: [Zeroizing<Vec<u8>>; 3],
    pub out: [Vec<u8>; 3],
    pub com: [Commitment; 3],
}

impl SignerRepetition {
    /// `out_0 XOR out_1 XOR out_2`, packed.
    pub fn output(&self) -> Vec<u8> {
        (0..self.out[0].len())
            .map(|k| self.out[0][k] ^ self.out[1][k] ^ self.out[2][k])
            .collect()
    }

    /// `z_j` for challenge `e` (signing step 7).
    pub fn response(&self, e: usize) -> Vec<u8> {
        let (next, hidden) = ((e + 1) % 3, (e + 2) % 3);
        let mut z = Vec::new();
        z.extend_from_slice(&self.com[hidden]);
        z.extend_from_slice(&*self.seeds[e]);
        z.extend_from_slice(&*self.seeds[next]);
        z.extend_from_slice(&self.t[next]);
        if e != 0 {
            z.extend_from_slice(&self.w2);
        }
        z
    }
}

/// Runs repetition `j` for witness `w` (bits): signing step 5.
pub(crate) fn sign_repetition(
    params: &Params,
    circuit: &Circuit,
    salt: &[u8],
    j: usize,
    seeds: [Zeroizing<Seed>; 3],
    w: &[u8],
) -> SignerRepetition {
    let tapes: [Tape; 3] = std::array::from_fn(|i| expand_tape(params, salt, j, i, &*seeds[i]));
    // Party 2 ignores its own `in_2`.
    let w2: Zeroizing<Vec<u8>> = Zeroizing::new(
        (0..w.len())
            .map(|k| w[k] ^ tapes[0].input[k] ^ tapes[1].input[k])
            .collect(),
    );
    let run = run_three(
        circuit,
        [&tapes[0].input, &tapes[1].input, &w2],
        std::array::from_fn(|i| &tapes[i].rand[..]),
    );

    let w2 = Zeroizing::new(pack(&w2));
    let t: [Zeroizing<Vec<u8>>; 3] = std::array::from_fn(|i| Zeroizing::new(pack(&run.t[i])));
    let out: [Vec<u8>; 3] = std::array::from_fn(|i| {
        let bits: Vec<u8> = circuit
            .outputs
            .iter()
            .map(|&o| run.wires[i][o as usize])
            .collect();
        pack(&bits)
    });
    let com: [Commitment; 3] = std::array::from_fn(|i| {
        let extra = (i == 2).then_some(&w2[..]);
        commit(params, salt, j, i, &*seeds[i], &t[i], extra)
    });
    SignerRepetition {
        seeds,
        w2,
        t,
        out,
        com,
    }
}

/// The parts of `z_j`, borrowed from a parsed signature. `t_next` and
/// `w2` are packed fields whose length and padding the parser checked.
pub(crate) struct Opening<'a> {
    pub e: usize,
    pub com_hidden: Commitment,
    pub seed_e: &'a [u8],
    pub seed_next: &'a [u8],
    pub t_next: &'a [u8],
    pub w2: Option<&'a [u8]>,
}

/// What the verifier recomputes for one repetition. Byte strings are packed.
pub(crate) struct Recomputed {
    /// Enters the hash only through `com[e]`; kept so tests can compare it
    /// with the signer's transcript.
    #[cfg_attr(not(test), allow(dead_code))]
    pub t_e: Vec<u8>,
    pub out: [Vec<u8>; 3],
    pub com: [Commitment; 3],
}

/// Verification step 5 for repetition `j`, against target `y` (bits).
/// Returns `None` only if `w2` is missing while party 2 is opened, which
/// the signature parser already rules out.
pub(crate) fn recompute(
    params: &Params,
    circuit: &Circuit,
    y: &[u8],
    salt: &[u8],
    j: usize,
    opening: &Opening<'_>,
) -> Option<Recomputed> {
    let e = opening.e;
    let parties = [e, (e + 1) % 3];
    let hidden = (e + 2) % 3;
    let seeds = [opening.seed_e, opening.seed_next];
    let w2_bits = match opening.w2 {
        Some(w2) => Some(Zeroizing::new(unpack(w2, params.witness_bits()))),
        None if parties.contains(&2) => return None,
        None => None,
    };

    let tapes: [Tape; 2] =
        std::array::from_fn(|s| expand_tape(params, salt, j, parties[s], seeds[s]));
    let inputs: [&[u8]; 2] = std::array::from_fn(|s| match (parties[s], &w2_bits) {
        (2, Some(w2)) => &w2[..],
        _ => &tapes[s].input[..],
    });
    let t_next = unpack(opening.t_next, params.and_gates());
    let (wires, t_e) = run_two(
        circuit,
        parties,
        inputs,
        [&tapes[0].rand, &tapes[1].rand],
        &t_next,
    );

    let mut out: [Vec<u8>; 3] = Default::default();
    for s in 0..2 {
        let bits: Vec<u8> = circuit
            .outputs
            .iter()
            .map(|&o| wires[s][o as usize])
            .collect();
        out[parties[s]] = pack(&bits);
    }
    out[hidden] = (0..out[e].len())
        .map(|k| out[e][k] ^ out[parties[1]][k])
        .collect();
    let y_packed = pack(y);
    for (k, byte) in out[hidden].iter_mut().enumerate() {
        *byte ^= y_packed[k];
    }

    let t_e = pack(&t_e);
    let mut com = [[0u8; DIGEST_BYTES]; 3];
    let views = [&t_e[..], opening.t_next];
    for s in 0..2 {
        let extra = if parties[s] == 2 { opening.w2 } else { None };
        com[parties[s]] = commit(params, salt, j, parties[s], seeds[s], views[s], extra);
    }
    com[hidden] = opening.com_hidden;
    Some(Recomputed { t_e, out, com })
}

/// Evaluates the circuit for the two opened parties. Slot 0 is party
/// `parties[0] = e`, slot 1 is party `e+1`, whose AND outputs come from
/// `t_next`. Returns both parties' wire shares and the computed `t_e` (bits).
fn run_two(
    circuit: &Circuit,
    parties: [usize; 2],
    inputs: [&[u8]; 2],
    rand: [&[u8]; 2],
    t_next: &[u8],
) -> ([Zeroizing<Vec<u8>>; 2], Vec<u8>) {
    let mut wires: [Zeroizing<Vec<u8>>; 2] =
        std::array::from_fn(|s| initial_wires(circuit, parties[s], inputs[s]));
    let mut t_e = Vec::with_capacity(t_next.len());

    for gate in &circuit.gates {
        let c: [u8; 2] = match *gate {
            Gate::Xor(a, b) => {
                let (a, b) = (a as usize, b as usize);
                std::array::from_fn(|s| wires[s][a] ^ wires[s][b])
            }
            Gate::Inv(a) => {
                std::array::from_fn(|s| wires[s][a as usize] ^ u8::from(parties[s] == 0))
            }
            Gate::And(a, b) => {
                let (a, b) = (a as usize, b as usize);
                let g = t_e.len();
                let mine = and_share(
                    [wires[0][a], wires[1][a]],
                    [wires[0][b], wires[1][b]],
                    [rand[0][g], rand[1][g]],
                );
                t_e.push(mine);
                [mine, t_next[g]]
            }
        };
        wires[0].push(c[0]);
        wires[1].push(c[1]);
    }
    (wires, t_e)
}

/// Absorbs `D_j = pack(out_0) || pack(out_1) || pack(out_2) || com_0 ||
/// com_1 || com_2` into the challenge hash.
pub(crate) fn absorb_d(h: &mut H, out: &[Vec<u8>; 3], com: &[Commitment; 3]) {
    for o in out {
        h.update(o);
    }
    for c in com {
        h.update(c);
    }
}

/// Reads `count` challenge trits from a byte source (section 7.6).
pub(crate) fn read_trits(mut next_byte: impl FnMut() -> u8, count: usize) -> Vec<u8> {
    let mut trits = Vec::with_capacity(count);
    while trits.len() < count {
        let byte = next_byte();
        for q in 0..4 {
            let v = (byte >> (2 * q)) & 3;
            if v != 3 {
                trits.push(v);
                if trits.len() == count {
                    break;
                }
            }
        }
    }
    trits
}

/// The challenge derived from a finished `H(CHALLENGE, ...)` absorption.
pub(crate) fn challenge(h: H, count: usize) -> Vec<u8> {
    let mut stream = h.stream();
    read_trits(|| stream.next_byte(), count)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_util::{bytes, random_bits};

    pub(crate) fn seeds(label: &[u8]) -> [Zeroizing<Seed>; 3] {
        std::array::from_fn(|i| {
            Zeroizing::new(bytes(&[label, &[i as u8]].concat(), 32).try_into().unwrap())
        })
    }

    fn param_sets() -> Vec<Params> {
        vec![Params::toy(), Params::g256(), Params::ga256().unwrap()]
    }

    #[test]
    fn shares_xor_to_clear_values_on_every_wire() {
        for params in param_sets() {
            let circuit = Circuit::build(&params, &bytes(b"gseed", 32));
            for rep in 0..3u8 {
                let w = random_bits(&[b'w', rep], params.witness_bits());
                let inputs: [Vec<u8>; 3] =
                    std::array::from_fn(|i| random_bits(&[b'i', rep, i as u8], w.len()));
                let w2: Vec<u8> = (0..w.len())
                    .map(|k| w[k] ^ inputs[0][k] ^ inputs[1][k])
                    .collect();
                let rand: [Vec<u8>; 3] =
                    std::array::from_fn(|i| random_bits(&[b'r', rep, i as u8], params.and_gates()));
                let run = run_three(
                    &circuit,
                    [&inputs[0], &inputs[1], &w2],
                    std::array::from_fn(|i| &rand[i][..]),
                );
                let clear = circuit.eval_wires(&w);
                assert_eq!(run.wires[0].len(), clear.len());
                for (k, &v) in clear.iter().enumerate() {
                    assert_eq!(
                        run.wires[0][k] ^ run.wires[1][k] ^ run.wires[2][k],
                        v,
                        "wire {k}"
                    );
                }
            }
        }
    }

    #[test]
    fn verifier_recomputes_signer_values_for_each_challenge() {
        for params in param_sets() {
            let gseed = bytes(b"gseed", 32);
            let circuit = Circuit::build(&params, &gseed);
            let w = random_bits(b"witness", params.witness_bits());
            let y = circuit.eval(&w);
            let salt = bytes(b"salt", 32);
            let j = 5;
            let rep = sign_repetition(&params, &circuit, &salt, j, seeds(b"s"), &w);
            assert_eq!(rep.output(), pack(&y));

            for e in 0..3 {
                let (next, hidden) = ((e + 1) % 3, (e + 2) % 3);
                let opening = Opening {
                    e,
                    com_hidden: rep.com[hidden],
                    seed_e: &*rep.seeds[e],
                    seed_next: &*rep.seeds[next],
                    t_next: &rep.t[next],
                    w2: (e != 0).then_some(&rep.w2[..]),
                };
                let got = recompute(&params, &circuit, &y, &salt, j, &opening).unwrap();
                assert_eq!(got.t_e, *rep.t[e], "t_e, e = {e}");
                assert_eq!(got.out, rep.out, "out, e = {e}");
                assert_eq!(got.com, rep.com, "com, e = {e}");
            }
        }
    }

    #[test]
    fn trits_skip_value_three_and_stop_mid_byte() {
        // Byte 0b11_10_01_00 gives 0, 1, 2 (3 discarded); 0b10_11_00_01 gives 1, 0, 2.
        let src = [0b1110_0100u8, 0b1011_0001];
        let mut it = src.iter().copied();
        assert_eq!(read_trits(|| it.next().unwrap(), 5), vec![0, 1, 2, 1, 0]);
    }
}
