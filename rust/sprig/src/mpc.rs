//! ZKB++ repetitions: tapes, three-party evaluation, views and
//! commitments (spec section 7), plus the verifier's two-party
//! recomputation (spec section 10, step 5).
//!
//! Repetitions run in batches of up to [`BATCH`], bit-sliced: a party's
//! share of a wire is a `u64` whose bit `r` belongs to repetition
//! `j0 + r`. Every repetition evaluates the same public circuit, so one
//! pass over the gates serves the whole batch. Tapes are transposed into
//! this form on the way in, and views and output shares back into one
//! packed string per repetition on the way out.
//!
//! Every branch and index depends only on the circuit, party numbers and
//! the (public) challenge, never on share or witness values. Where the
//! party differs between lanes (the verifier's, set by the challenge), a
//! lane mask selects it.

use zeroize::Zeroizing;

use crate::bits::{byte_len, lanes_to_rows, rows_to_lanes};
use crate::circuit::{Circuit, Gate};
use crate::params::{Params, DIGEST_BYTES, SEED_BYTES};
use crate::xof::{Tag, H};

pub(crate) type Seed = [u8; SEED_BYTES];
pub(crate) type Commitment = [u8; DIGEST_BYTES];

/// Repetitions per bit-sliced batch: the bits of a `u64`.
pub(crate) const BATCH: usize = 64;

/// Absorbs `salt || u16le(j) || u8(party)`, the prefix shared by tapes and
/// commitments.
fn absorb_prefix(h: &mut H, salt: &[u8], j: usize, party: usize) {
    h.update(salt);
    h.update(&(j as u16).to_le_bytes());
    h.update(&[party as u8]);
}

/// Section 7.1: the packed tape `in_i || r_i`, `byte_len(W)` then
/// `byte_len(A)` bytes.
fn expand_tape(
    params: &Params,
    salt: &[u8],
    j: usize,
    party: usize,
    seed: &[u8],
) -> Zeroizing<Vec<u8>> {
    let len = byte_len(params.witness_bits()) + byte_len(params.and_gates());
    let mut h = H::new(params.param_id(), Tag::Tape);
    absorb_prefix(&mut h, salt, j, party);
    h.update(seed);
    Zeroizing::new(h.finish(len))
}

/// Splits a packed tape into `in_i` and `r_i`.
fn tape_parts<'a>(params: &Params, tape: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    tape.split_at(byte_len(params.witness_bits()))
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

/// Bit-slices one packed string per lane into `bits` words.
fn lanes_of(rows: &[&[u8]], bits: usize) -> Zeroizing<Vec<u64>> {
    let mut words = Zeroizing::new(vec![0u64; bits]);
    rows_to_lanes(rows, &mut words);
    words
}

/// Splits bit-sliced words back into one packed string per lane.
fn rows_of(words: &[u64], lanes: usize) -> Vec<Zeroizing<Vec<u8>>> {
    let mut rows: Vec<Zeroizing<Vec<u8>>> = (0..lanes)
        .map(|_| Zeroizing::new(vec![0u8; byte_len(words.len())]))
        .collect();
    let mut refs: Vec<&mut [u8]> = rows.iter_mut().map(|r| &mut r[..]).collect();
    lanes_to_rows(words, &mut refs);
    rows
}

/// Party `i`'s AND output (section 7.3), for every lane at once. Index 0
/// of each pair is party `i`'s share, index 1 is party `i+1`'s.
#[inline(always)]
fn and_share(a: [u64; 2], b: [u64; 2], r: [u64; 2]) -> u64 {
    (a[0] & b[0]) ^ (a[1] & b[0]) ^ (a[0] & b[1]) ^ r[0] ^ r[1]
}

/// `!0` if `bit` is 1, else 0.
fn broadcast(bit: u8) -> u64 {
    0u64.wrapping_sub(u64::from(bit & 1))
}

/// Starts the bit-sliced wire vector of `N` parties: their witness shares,
/// then their shares of the public inputs, which are the value in lanes
/// where the party is party 0 (`party0[s]`) and zero elsewhere.
fn initial_wires<const N: usize>(
    circuit: &Circuit,
    inputs: [&[u64]; N],
    party0: [u64; N],
) -> Zeroizing<Vec<[u64; N]>> {
    let mut wires = Zeroizing::new(Vec::with_capacity(circuit.wire_count()));
    wires.extend((0..circuit.witness_bits).map(|k| std::array::from_fn(|s| inputs[s][k])));
    wires.extend(circuit.public_inputs.iter().map(|&p| {
        let v = broadcast(p);
        std::array::from_fn(|s| v & party0[s])
    }));
    wires
}

/// All three parties' bit-sliced shares of every wire, and their
/// bit-sliced transcripts (one word per AND gate).
pub(crate) struct ThreePartyRun {
    pub wires: Zeroizing<Vec<[u64; 3]>>,
    pub t: [Zeroizing<Vec<u64>>; 3],
}

/// Evaluates the circuit for all three parties (sections 7.2–7.4) over a
/// batch. `inputs[i]` has `W` words, `rand[i]` has `A`.
pub(crate) fn run_three(
    circuit: &Circuit,
    inputs: [&[u64]; 3],
    rand: [&[u64]; 3],
) -> ThreePartyRun {
    let mut wires = initial_wires(circuit, inputs, [!0, 0, 0]);
    let and_count = rand[0].len();
    let mut t: [Zeroizing<Vec<u64>>; 3] =
        std::array::from_fn(|_| Zeroizing::new(Vec::with_capacity(and_count)));

    for gate in &circuit.gates {
        let c: [u64; 3] = match *gate {
            Gate::Xor(a, b) => {
                let (a, b) = (wires[a as usize], wires[b as usize]);
                [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2]]
            }
            Gate::Inv(a) => {
                let a = wires[a as usize];
                [!a[0], a[1], a[2]]
            }
            Gate::And(a, b) => {
                let (a, b) = (wires[a as usize], wires[b as usize]);
                let g = t[0].len();
                let r = [rand[0][g], rand[1][g], rand[2][g]];
                let c = [
                    and_share([a[0], a[1]], [b[0], b[1]], [r[0], r[1]]),
                    and_share([a[1], a[2]], [b[1], b[2]], [r[1], r[2]]),
                    and_share([a[2], a[0]], [b[2], b[0]], [r[2], r[0]]),
                ];
                for i in 0..3 {
                    t[i].push(c[i]);
                }
                c
            }
        };
        wires.push(c);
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

    /// Appends `z_j` for challenge `e` (signing step 7) to `sig`.
    pub fn write_response(&self, e: usize, sig: &mut Vec<u8>) {
        let (next, hidden) = ((e + 1) % 3, (e + 2) % 3);
        sig.extend_from_slice(&self.com[hidden]);
        sig.extend_from_slice(&*self.seeds[e]);
        sig.extend_from_slice(&*self.seeds[next]);
        sig.extend_from_slice(&self.t[next]);
        if e != 0 {
            sig.extend_from_slice(&self.w2);
        }
    }

    /// Frees the views of the parties opened by challenge `e` without
    /// wiping them. Once `e` is fixed they are public: `t_{e+1}` is in
    /// `z_j`, and the verifier recomputes `t_e` from `z_j`. The hidden
    /// party's view, seed and (for `e = 0`) `w2` are still wiped on drop.
    pub fn release_opened(&mut self, e: usize) {
        for i in [e, (e + 1) % 3] {
            drop(std::mem::take(&mut *self.t[i]));
        }
    }
}

/// A repetition's three tapes (signing step 5, section 7.1).
pub(crate) type SignerTapes = [Zeroizing<Vec<u8>>; 3];

/// Stage 1 of signing repetition `j`: expands the parties' tapes.
pub(crate) fn signer_tapes(
    params: &Params,
    salt: &[u8],
    j: usize,
    seeds: &[Zeroizing<Seed>; 3],
) -> SignerTapes {
    std::array::from_fn(|i| expand_tape(params, salt, j, i, &*seeds[i]))
}

/// A repetition's views and output shares, packed: stage 2's result.
pub(crate) struct SignerViews {
    w2: Zeroizing<Vec<u8>>,
    t: [Zeroizing<Vec<u8>>; 3],
    out: [Vec<u8>; 3],
}

/// Stage 2 of signing: evaluates the circuit for the packed witness `w`
/// over a batch of consecutive repetitions, one entry of `tapes` each.
pub(crate) fn signer_eval(
    params: &Params,
    circuit: &Circuit,
    w: &[u8],
    tapes: &[SignerTapes],
) -> Vec<SignerViews> {
    let lanes = tapes.len();
    assert!((1..=BATCH).contains(&lanes));
    let (wb, ab) = (params.witness_bits(), params.and_gates());

    // Party 2 ignores its own `in_2`. Bits after `W` are zero, as `pack`
    // would leave them.
    let w2: Vec<Zeroizing<Vec<u8>>> = tapes
        .iter()
        .map(|tp| {
            let (in0, in1) = (tape_parts(params, &tp[0]).0, tape_parts(params, &tp[1]).0);
            let mut w2: Vec<u8> = (0..w.len()).map(|k| w[k] ^ in0[k] ^ in1[k]).collect();
            if wb % 8 != 0 {
                *w2.last_mut().unwrap() &= (1u8 << (wb % 8)) - 1;
            }
            Zeroizing::new(w2)
        })
        .collect();

    let input_rows = |i: usize| -> Vec<&[u8]> {
        (0..lanes)
            .map(|r| match i {
                2 => &w2[r][..],
                _ => tape_parts(params, &tapes[r][i]).0,
            })
            .collect()
    };
    let rand_rows = |i: usize| -> Vec<&[u8]> {
        tapes
            .iter()
            .map(|tp| tape_parts(params, &tp[i]).1)
            .collect()
    };
    let inputs: [Zeroizing<Vec<u64>>; 3] = std::array::from_fn(|i| lanes_of(&input_rows(i), wb));
    let rand: [Zeroizing<Vec<u64>>; 3] = std::array::from_fn(|i| lanes_of(&rand_rows(i), ab));
    let run = run_three(
        circuit,
        std::array::from_fn(|i| &inputs[i][..]),
        std::array::from_fn(|i| &rand[i][..]),
    );

    let mut t: [std::vec::IntoIter<Zeroizing<Vec<u8>>>; 3] =
        std::array::from_fn(|i| rows_of(&run.t[i], lanes).into_iter());
    let mut out: [std::vec::IntoIter<Zeroizing<Vec<u8>>>; 3] = std::array::from_fn(|i| {
        let words: Vec<u64> = circuit
            .outputs
            .iter()
            .map(|&o| run.wires[o as usize][i])
            .collect();
        rows_of(&words, lanes).into_iter()
    });
    w2.into_iter()
        .map(|w2| SignerViews {
            w2,
            t: std::array::from_fn(|i| t[i].next().unwrap()),
            out: std::array::from_fn(|i| out[i].next().unwrap().to_vec()),
        })
        .collect()
}

/// Stage 3 of signing repetition `j`: commits to the views.
pub(crate) fn signer_commit(
    params: &Params,
    salt: &[u8],
    j: usize,
    seeds: [Zeroizing<Seed>; 3],
    views: SignerViews,
) -> SignerRepetition {
    let SignerViews { w2, t, out } = views;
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
/// `w2` is present exactly when `e != 0`, that is, when party 2 is opened.
pub(crate) struct Opening<'a> {
    pub e: usize,
    pub com_hidden: Commitment,
    pub seed_e: &'a [u8],
    pub seed_next: &'a [u8],
    pub t_next: &'a [u8],
    pub w2: Option<&'a [u8]>,
}

impl Opening<'_> {
    /// The opened parties `[e, e+1]`.
    fn parties(&self) -> [usize; 2] {
        [self.e, (self.e + 1) % 3]
    }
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

/// The opened parties' tapes for one repetition.
pub(crate) type VerifierTapes = [Zeroizing<Vec<u8>>; 2];

/// Stage 1 of verifying repetition `j`: expands the opened parties' tapes.
pub(crate) fn verifier_tapes(
    params: &Params,
    salt: &[u8],
    j: usize,
    o: &Opening<'_>,
) -> VerifierTapes {
    let seeds = [o.seed_e, o.seed_next];
    let p = o.parties();
    std::array::from_fn(|s| expand_tape(params, salt, j, p[s], seeds[s]))
}

/// The opened parties' recomputed views and output shares, packed: stage
/// 2's result. Slot 0 is party `e`, slot 1 party `e+1`.
pub(crate) struct VerifierViews {
    t_e: Vec<u8>,
    out: [Vec<u8>; 2],
}

/// Stage 2 of verification: evaluates the circuit over a batch of
/// consecutive repetitions, one entry of `openings` and `tapes` each.
pub(crate) fn verifier_eval(
    params: &Params,
    circuit: &Circuit,
    openings: &[Opening<'_>],
    tapes: &[VerifierTapes],
) -> Vec<VerifierViews> {
    let lanes = openings.len();
    assert!((1..=BATCH).contains(&lanes) && tapes.len() == lanes);
    let (wb, ab) = (params.witness_bits(), params.and_gates());

    // Party 2's input share is `w2` from the signature, not its tape.
    let input_rows = |s: usize| -> Vec<&[u8]> {
        openings
            .iter()
            .zip(tapes)
            .map(|(o, tp)| match (o.parties()[s], o.w2) {
                (2, Some(w2)) => w2,
                _ => tape_parts(params, &tp[s]).0,
            })
            .collect()
    };
    let rand_rows = |s: usize| -> Vec<&[u8]> {
        tapes
            .iter()
            .map(|tp| tape_parts(params, &tp[s]).1)
            .collect()
    };
    let inputs: [Zeroizing<Vec<u64>>; 2] = std::array::from_fn(|s| lanes_of(&input_rows(s), wb));
    let rand: [Zeroizing<Vec<u64>>; 2] = std::array::from_fn(|s| lanes_of(&rand_rows(s), ab));
    let t_next_rows: Vec<&[u8]> = openings.iter().map(|o| o.t_next).collect();
    let t_next = lanes_of(&t_next_rows, ab);
    // Lanes in which slot `s` is party 0.
    let party0: [u64; 2] = std::array::from_fn(|s| {
        openings
            .iter()
            .enumerate()
            .fold(0, |m, (r, o)| m | (u64::from(o.parties()[s] == 0) << r))
    });

    let (wires, t_e) = run_two(
        circuit,
        std::array::from_fn(|s| &inputs[s][..]),
        std::array::from_fn(|s| &rand[s][..]),
        &t_next,
        party0,
    );

    let mut out: [std::vec::IntoIter<Zeroizing<Vec<u8>>>; 2] = std::array::from_fn(|s| {
        let words: Vec<u64> = circuit
            .outputs
            .iter()
            .map(|&o| wires[o as usize][s])
            .collect();
        rows_of(&words, lanes).into_iter()
    });
    rows_of(&t_e, lanes)
        .into_iter()
        .map(|t_e| VerifierViews {
            t_e: t_e.to_vec(),
            out: std::array::from_fn(|s| out[s].next().unwrap().to_vec()),
        })
        .collect()
}

/// Stage 3 of verifying repetition `j` against the packed target `y`:
/// derives the hidden party's output share and the opened parties'
/// commitments.
pub(crate) fn verifier_finish(
    params: &Params,
    y: &[u8],
    salt: &[u8],
    j: usize,
    o: &Opening<'_>,
    views: VerifierViews,
) -> Recomputed {
    let VerifierViews {
        t_e,
        out: [out_e, out_next],
    } = views;
    let p = o.parties();
    let hidden = (o.e + 2) % 3;
    let mut out: [Vec<u8>; 3] = Default::default();
    out[hidden] = (0..y.len())
        .map(|k| out_e[k] ^ out_next[k] ^ y[k])
        .collect();
    out[p[0]] = out_e;
    out[p[1]] = out_next;

    let seeds = [o.seed_e, o.seed_next];
    let views = [&t_e[..], o.t_next];
    let mut com = [[0u8; DIGEST_BYTES]; 3];
    for s in 0..2 {
        let extra = if p[s] == 2 { o.w2 } else { None };
        com[p[s]] = commit(params, salt, j, p[s], seeds[s], views[s], extra);
    }
    com[hidden] = o.com_hidden;
    Recomputed { t_e, out, com }
}

/// Evaluates the circuit for the two opened parties over a batch. Slot 0
/// is party `e`, slot 1 is party `e+1`, whose AND outputs come from
/// `t_next`; `party0[s]` marks the lanes where slot `s` is party 0.
/// Returns both slots' wire shares and the computed `t_e`, bit-sliced.
fn run_two(
    circuit: &Circuit,
    inputs: [&[u64]; 2],
    rand: [&[u64]; 2],
    t_next: &[u64],
    party0: [u64; 2],
) -> (Zeroizing<Vec<[u64; 2]>>, Vec<u64>) {
    let mut wires = initial_wires(circuit, inputs, party0);
    let mut t_e = Vec::with_capacity(t_next.len());

    for gate in &circuit.gates {
        let c: [u64; 2] = match *gate {
            Gate::Xor(a, b) => {
                let (a, b) = (wires[a as usize], wires[b as usize]);
                [a[0] ^ b[0], a[1] ^ b[1]]
            }
            Gate::Inv(a) => {
                let a = wires[a as usize];
                [a[0] ^ party0[0], a[1] ^ party0[1]]
            }
            Gate::And(a, b) => {
                let (a, b) = (wires[a as usize], wires[b as usize]);
                let g = t_e.len();
                let mine = and_share(a, b, [rand[0][g], rand[1][g]]);
                t_e.push(mine);
                [mine, t_next[g]]
            }
        };
        wires.push(c);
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
    use crate::bits::pack;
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
            let (wb, ab) = (params.witness_bits(), params.and_gates());
            // A different witness in each of three lanes.
            let lanes = 3u8;
            let w: Vec<Vec<u8>> = (0..lanes).map(|r| random_bits(&[b'w', r], wb)).collect();
            let mut input_rows: [Vec<Vec<u8>>; 3] = Default::default();
            let mut rand_rows: [Vec<Vec<u8>>; 3] = Default::default();
            for r in 0..lanes {
                let shares: [Vec<u8>; 2] =
                    std::array::from_fn(|i| random_bits(&[b'i', r, i as u8], wb));
                let w2: Vec<u8> = (0..wb)
                    .map(|k| w[r as usize][k] ^ shares[0][k] ^ shares[1][k])
                    .collect();
                for (i, bits) in [&shares[0], &shares[1], &w2].into_iter().enumerate() {
                    input_rows[i].push(pack(bits));
                    rand_rows[i].push(pack(&random_bits(&[b'r', r, i as u8], ab)));
                }
            }
            let slice = |rows: &[Vec<u8>], bits| {
                lanes_of(&rows.iter().map(|x| &x[..]).collect::<Vec<_>>(), bits)
            };
            let inputs: [_; 3] = std::array::from_fn(|i| slice(&input_rows[i], wb));
            let rand: [_; 3] = std::array::from_fn(|i| slice(&rand_rows[i], ab));
            let run = run_three(
                &circuit,
                std::array::from_fn(|i| &inputs[i][..]),
                std::array::from_fn(|i| &rand[i][..]),
            );
            for (r, w) in w.iter().enumerate() {
                let clear = circuit.eval_wires(w);
                assert_eq!(run.wires.len(), clear.len());
                for (k, &v) in clear.iter().enumerate() {
                    let s = run.wires[k];
                    assert_eq!(
                        ((s[0] ^ s[1] ^ s[2]) >> r) as u8 & 1,
                        v,
                        "wire {k}, lane {r}"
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
            let y = pack(&circuit.eval(&w));
            let salt = bytes(b"salt", 32);
            // A partial batch at an offset, with every challenge value.
            let (j0, lanes) = (5, 7);
            let seeds: Vec<_> = (0..lanes).map(|r| seeds(&[b's', r as u8])).collect();
            let tapes: Vec<SignerTapes> = (0..lanes)
                .map(|r| signer_tapes(&params, &salt, j0 + r, &seeds[r]))
                .collect();
            let views = signer_eval(&params, &circuit, &pack(&w), &tapes);
            let reps: Vec<SignerRepetition> = seeds
                .into_iter()
                .zip(views)
                .enumerate()
                .map(|(r, (s, v))| signer_commit(&params, &salt, j0 + r, s, v))
                .collect();
            assert_eq!(reps.len(), lanes);
            for rep in &reps {
                assert_eq!(rep.output(), y);
            }

            let openings: Vec<Opening<'_>> = reps
                .iter()
                .enumerate()
                .map(|(r, rep)| {
                    let e = (r + j0) % 3;
                    let (next, hidden) = ((e + 1) % 3, (e + 2) % 3);
                    Opening {
                        e,
                        com_hidden: rep.com[hidden],
                        seed_e: &*rep.seeds[e],
                        seed_next: &*rep.seeds[next],
                        t_next: &rep.t[next],
                        w2: (e != 0).then_some(&rep.w2[..]),
                    }
                })
                .collect();
            let tapes: Vec<VerifierTapes> = (0..lanes)
                .map(|r| verifier_tapes(&params, &salt, j0 + r, &openings[r]))
                .collect();
            let views = verifier_eval(&params, &circuit, &openings, &tapes);
            for (r, ((rep, o), v)) in reps.iter().zip(&openings).zip(views).enumerate() {
                let got = verifier_finish(&params, &y, &salt, j0 + r, o, v);
                let e = o.e;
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
