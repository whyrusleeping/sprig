//! ZKB++ repetitions: tapes, three-party evaluation, views and
//! commitments (spec section 7), plus the verifier's two-party
//! recomputation (spec section 10, step 5).
//!
//! Repetitions are handled in *batches* of up to [`BATCH`] consecutive
//! ones, repetition `first + r` being lane `r`. A batch's data is blocks
//! of [`Wide`]s in the two layouts of [`transpose_blocks`]: *rows*, where
//! a `Wide` is 64 bits of the packed strings of eight lanes, and
//! *sliced*, where a `Wide` is one bit of the scheme in every lane. The
//! eight words of a `Wide` are never mixed, and they are what vector
//! instructions work on, in each of a batch's three stages:
//!
//! 1. *Tapes.* [`ShakeX8`] runs eight SHAKE256 computations side by
//!    side, so the tapes of eight lanes come out a `Wide` at a time, as
//!    rows. They are sliced for the evaluation.
//! 2. *Evaluation.* Every repetition evaluates the same public circuit,
//!    so one pass over the gates serves all lanes.
//! 3. *Commitments.* The views go back to rows, and into `ShakeX8` a
//!    `Wide` at a time.
//!
//! Byte strings exist only at the edges: seeds, the `D_j` that the
//! challenge hash absorbs, and the signature.
//!
//! Stages 1 and 3 treat each party on its own, so the caller may run the
//! parties side by side. Each works in place in its share of one buffer
//! that the caller allocates per signature ([`Signer::buffers`],
//! [`Verifier::buffers`]): a view `t_i` overwrites the tape bits `r_i` it
//! was computed from. One allocation per call, rather than several per
//! stage, is what lets the allocator hand the same memory back on the
//! next call.
//!
//! Every branch and index depends only on the circuit, party numbers and
//! the (public) challenge, never on share or witness values. Where the
//! party differs between lanes (the verifier's, set by the challenge), a
//! lane mask selects it. Lanes past the end of a short batch hold values
//! nobody reads.

use zeroize::Zeroizing;

use crate::arch::{Kernel, Level, Simd};
use crate::bits::{aligned, aligned_len, block_words, byte_len, lane_mask};
use crate::bits::{copy_rows, put_le, set_rows, transpose_blocks, Wide, WideOps, LANES, ZERO};
use crate::circuit::{Circuit, Step};
use crate::keccak::{ShakeX8, RATE_WORDS};
use crate::params::{Params, DIGEST_BYTES, SEED_BYTES};
use crate::xof::{Tag, DOMAIN, H};

pub(crate) type Commitment = [u8; DIGEST_BYTES];

/// Most repetitions in a batch.
pub(crate) const BATCH: usize = LANES;

/// A batch's repetitions: `len` of them from `first`. Repetition
/// `first + r` is lane `r`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Span {
    pub first: usize,
    pub len: usize,
}

/// What every stage needs to know about the signature being made or
/// checked.
#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub params: &'a Params,
    pub circuit: &'a Circuit,
    pub salt: &'a [u8],
    pub level: Level,
}

impl Context<'_> {
    /// Batches that hold all `T` repetitions.
    fn batches(&self) -> usize {
        self.params.repetitions().div_ceil(BATCH)
    }

    /// The repetitions of batch `b`.
    fn span(&self, b: usize) -> Span {
        let first = b * BATCH;
        Span {
            first,
            len: BATCH.min(self.params.repetitions() - first),
        }
    }

    /// Whether one party's stage of a batch is enough work to be worth a
    /// thread of its own: at least a hundred microseconds or so of
    /// SHAKE256, reckoned from the words that its sponges squeeze.
    pub fn worth_a_thread(&self, span: Span) -> bool {
        span.len.div_ceil(8) * (self.tape_words() / 64) >= 4096
    }

    /// `Wide` of a sliced tape at which `r_i` starts: `in_i`'s `W` bits
    /// come first. (`Params` makes `W` a multiple of 64, so `in_i` and
    /// `r_i` are whole blocks each.)
    fn rand_start(&self) -> usize {
        self.params.witness_bits()
    }

    /// `Wide`s of a batch's `r_i` or `t_i`, in either layout.
    fn and_words(&self) -> usize {
        block_words(self.params.and_gates())
    }

    /// `Wide`s of a batch's tapes, in either layout: `in_i`, then `r_i`.
    fn tape_words(&self) -> usize {
        self.rand_start() + self.and_words()
    }

    /// `Wide`s of a batch's output shares, in either layout.
    fn out_words(&self) -> usize {
        block_words(self.params.output_bits())
    }

    fn t_len(&self) -> usize {
        byte_len(self.params.and_gates())
    }

    fn w2_len(&self) -> usize {
        byte_len(self.params.witness_bits())
    }

    fn out_len(&self) -> usize {
        byte_len(self.params.output_bits())
    }

    /// Bytes of one party's part of a `D_j`: `pack(out_i) || com_i`.
    fn share_len(&self) -> usize {
        self.out_len() + DIGEST_BYTES
    }

    /// One sponge per eight lanes of a batch, each lane having absorbed
    /// `"SPRIG-v0" || param_id || tag || salt || u16le(j) || u8(party) ||
    /// seed`: all of a tape's input, and the start of a commitment's.
    /// `party(r)` and `seed(r)` are lane `r`'s.
    fn sponges<'s>(
        &self,
        tag: Tag,
        span: Span,
        party: &dyn Fn(usize) -> usize,
        seed: &dyn Fn(usize) -> &'s [u8],
    ) -> Vec<ShakeX8> {
        let mut shared = ShakeX8::new(self.level);
        shared.absorb_all(DOMAIN);
        shared.absorb_all(&[self.params.param_id(), tag as u8]);
        shared.absorb_all(self.salt);
        (0..span.len.div_ceil(8))
            .map(|g| {
                let mut own = Zeroizing::new([[0u8; 3 + SEED_BYTES]; 8]);
                for (r, own) in (8 * g..span.len).zip(own.iter_mut()) {
                    own[..2].copy_from_slice(&((span.first + r) as u16).to_le_bytes());
                    own[2] = party(r) as u8;
                    own[3..].copy_from_slice(seed(r));
                }
                let mut sponge = shared.clone();
                sponge.absorb_each(&std::array::from_fn(|s| &own[s][..]));
                sponge
            })
            .collect()
    }

    /// Section 7.1 for one party in each lane: writes their tapes
    /// `in_i || r_i`, sliced, to `tape`, which is zero.
    fn expand_tapes<'s>(
        &self,
        span: Span,
        party: &dyn Fn(usize) -> usize,
        seed: &dyn Fn(usize) -> &'s [u8],
        tape: &mut [Wide],
    ) {
        let blocks = tape.len() / 64;
        let mut sponges = self.sponges(Tag::Tape, span, party, seed);
        sponges.iter_mut().for_each(ShakeX8::finish);
        for (i, together) in sponges.chunks_mut(TOGETHER).enumerate() {
            for first in (0..blocks).step_by(RATE_WORDS) {
                for (g, sponge) in (TOGETHER * i..).zip(together.iter_mut()) {
                    // Word `q` of the tapes of group `g`'s eight lanes.
                    for (q, words) in (first..blocks).zip(sponge.squeeze_block()) {
                        tape[64 * q + g] = *words;
                    }
                }
            }
        }
        transpose_blocks(self.level, tape);
    }

    /// Section 7.5 for one party in each lane: `t` and `w2` hold the
    /// lanes' views and party 2's input shares, as rows. Party 2 commits
    /// to `w2` as well. Writes lane `r`'s commitment after its output
    /// share in `shares`.
    fn commitments<'s>(
        &self,
        span: Span,
        party: &dyn Fn(usize) -> usize,
        seed: &dyn Fn(usize) -> &'s [u8],
        t: &[Wide],
        w2: &[Wide],
        shares: &mut [u8],
    ) {
        let out_len = self.out_len();
        let mut coms: Vec<&mut [u8]> = (shares.chunks_exact_mut(self.share_len()))
            .map(|share| &mut share[out_len..])
            .collect();
        let group = |g: usize| 8 * g..span.len.min(8 * g + 8);
        let mut sponges = self.sponges(Tag::Commit, span, party, seed);
        let all = vec![true; sponges.len()];
        self.level.run(AbsorbRows {
            sponges: &mut sponges,
            rows: t,
            len: self.t_len(),
            pick: &all,
        });
        // A sponge's lanes all absorb the same amount. Where a group
        // mixes parties, a copy ends here for parties 0 and 1, and the
        // original goes on to absorb `w2` for party 2.
        let stops_here = |r: &usize| party(*r) != 2;
        for (g, sponge) in sponges.iter().enumerate() {
            if group(g).any(|r| stops_here(&r)) {
                write_digests(sponge.clone(), group(g).filter(stops_here), &mut coms);
            }
        }
        let goes_on: Vec<bool> = (0..sponges.len())
            .map(|g| group(g).any(|r| !stops_here(&r)))
            .collect();
        self.level.run(AbsorbRows {
            sponges: &mut sponges,
            rows: w2,
            len: self.w2_len(),
            pick: &goes_on,
        });
        for (g, sponge) in sponges.into_iter().enumerate() {
            if goes_on[g] {
                write_digests(sponge, group(g).filter(|r| !stops_here(r)), &mut coms);
            }
        }
    }

    /// Writes each lane's packed output share, from `out` (rows), to the
    /// front of its part of `shares`.
    fn write_outputs(&self, out: &[Wide], shares: &mut [u8]) {
        let out_len = self.out_len();
        let mut outs: Vec<&mut [u8]> = (shares.chunks_exact_mut(self.share_len()))
            .map(|share| &mut share[..out_len])
            .collect();
        copy_rows(out, &mut outs);
    }
}

/// Splits `len` items off the front of `rest`.
fn take<'b, T>(rest: &mut &'b mut [T], len: usize) -> &'b mut [T] {
    let (head, tail) = std::mem::take(rest).split_at_mut(len);
    *rest = tail;
    head
}

/// Ends the input of `sponge` and writes the 64-byte output of the
/// computation of each of `lanes` (lane `r` is computation `r % 8`) to
/// `coms[r]`.
fn write_digests(mut sponge: ShakeX8, lanes: impl Iterator<Item = usize>, coms: &mut [&mut [u8]]) {
    sponge.finish();
    let digest = sponge.squeeze_block();
    for r in lanes {
        for (bytes, word) in coms[r].chunks_exact_mut(8).zip(digest) {
            bytes.copy_from_slice(&word[r % 8].to_le_bytes());
        }
    }
}

/// Sponges advanced side by side when squeezing tapes and absorbing
/// views. Each sponge reads or writes one `Wide` in every 64 of the
/// rows. This many at a time, the states stay in the first-level cache
/// and the rows are still touched in runs, not one cache line here and
/// one there.
const TOGETHER: usize = 8;

/// Absorbs the first `len` bytes of every lane of `rows` into the
/// sponges: group `g`'s eight lanes into the eight computations of
/// `sponges[g]`, for the groups with `pick[g]`.
struct AbsorbRows<'a> {
    sponges: &'a mut [ShakeX8],
    rows: &'a [Wide],
    len: usize,
    pick: &'a [bool],
}

impl Kernel for AbsorbRows<'_> {
    type Output = ();

    #[inline(always)]
    fn run<S: Simd>(self, s: S) {
        let (blocks, _) = self.rows.as_chunks::<64>();
        let together = self
            .sponges
            .chunks_mut(TOGETHER)
            .zip(self.pick.chunks(TOGETHER));
        for (i, (sponges, pick)) in together.enumerate() {
            for (q, block) in blocks.iter().enumerate() {
                if 8 * q >= self.len {
                    break;
                }
                let bytes = (self.len - 8 * q).min(8);
                let words = &block[TOGETHER * i..];
                for ((sponge, &pick), words) in sponges.iter_mut().zip(pick).zip(words) {
                    if pick {
                        sponge.absorb_words_with(s, words, bytes);
                    }
                }
            }
        }
    }
}

/// `words` as the evaluation's slots: per slot, `P` parties' shares.
fn as_slots<const P: usize>(words: &mut [Wide]) -> &mut [[Wide; P]] {
    let (slots, rest) = words.as_chunks_mut::<P>();
    assert!(rest.is_empty());
    slots
}

// In the evaluation, a wire's shares are loaded into registers, combined
// with the vector operations of `Simd`, and stored: nothing in the inner
// loops is left for the compiler to vectorize, or to undo.

/// Party `i`'s AND output (section 7.3) in every lane. `a0`, `b0` and
/// `r0` are party `i`'s shares and tape bit; `a1`, `b1` and `r1` are party
/// `i+1`'s. The first three terms `a0 b0 ^ a1 b0 ^ a0 b1` are computed as
/// `(a0 ^ a1) b0 ^ a0 b1`.
#[inline(always)]
fn and_share<S: Simd>(s: S, [a0, a1]: [S::V; 2], [b0, b1]: [S::V; 2], [r0, r1]: [S::V; 2]) -> S::V {
    let products = s.xor(s.and(s.xor(a0, a1), b0), s.and(a0, b1));
    s.xor(products, s.xor(r0, r1))
}

/// `P` parties' shares of a wire, from a slot into registers.
#[inline(always)]
fn load<S: Simd, const P: usize>(s: S, slot: &[Wide; P]) -> [S::V; P] {
    let mut v = [s.splat(0); P];
    for p in 0..P {
        v[p] = s.load(&slot[p]);
    }
    v
}

/// `P` parties' shares of a wire, from registers into a slot.
#[inline(always)]
fn store<S: Simd, const P: usize>(s: S, slot: &mut [Wide; P], v: [S::V; P]) {
    for p in 0..P {
        s.store(&mut slot[p], v[p]);
    }
}

/// One party of a batch of the signer's repetitions: its share of the
/// working buffer and of the `D_j`. What the fields hold changes with
/// the stages.
pub(crate) struct SignerParty<'b> {
    pub span: Span,
    party: usize,
    /// `W` words, then `A` words rounded up to whole blocks.
    ///
    /// After stage 1: the tape `in_i || r_i` (section 7.1), sliced.
    /// After stage 2: the view `t_i` in place of `r_i`, and for party 2
    /// its input share `w2` in place of `in_2`.
    /// After stage 3: `t_i` as rows, and for party 2 `w2` as rows.
    tape: &'b mut [Wide],
    /// After stage 2: the output share, sliced.
    out: &'b mut [Wide],
    /// After stage 3: `pack(out_i) || com_i` of every repetition.
    shares: &'b mut [u8],
    /// Working space for stage 2, with party 0.
    slots: &'b mut [Wide],
}

/// The signer's side of one signature.
pub(crate) struct Signer<'a> {
    pub cx: Context<'a>,
    /// The three seeds of every repetition: 96 bytes each.
    pub seeds: &'a [u8],
    /// The witness: per bit, a word of all ones or all zeros.
    pub w: &'a [u64],
    /// The target `Y`, packed.
    pub y: &'a [u8],
}

impl Signer<'_> {
    fn seed(&self, j: usize, party: usize) -> &[u8] {
        &self.seeds[3 * SEED_BYTES * j + SEED_BYTES * party..][..SEED_BYTES]
    }

    /// `Wide`s that [`Signer::buffers`] hands out.
    fn wides(&self) -> usize {
        let cx = &self.cx;
        cx.batches() * 3 * (cx.tape_words() + cx.out_words() + cx.circuit.slots())
    }

    /// Words of working buffer for [`Signer::buffers`]. The buffer holds
    /// tapes and views, so the caller wipes it.
    pub fn buffer_words(&self) -> usize {
        aligned_len(self.wides())
    }

    /// Bytes of every party's part of every `D_j`.
    pub fn share_bytes(&self) -> usize {
        3 * self.cx.params.repetitions() * self.cx.share_len()
    }

    /// Divides a zeroed working buffer, and the space for the `D_j`,
    /// among the batches and their parties.
    pub fn buffers<'b>(
        &self,
        words: &'b mut [u64],
        mut shares: &'b mut [u8],
    ) -> Vec<[SignerParty<'b>; 3]> {
        let cx = &self.cx;
        assert!(words.len() == self.buffer_words() && shares.len() == self.share_bytes());
        let mut words = aligned(words, self.wides());
        (0..cx.batches())
            .map(|b| {
                let span = cx.span(b);
                std::array::from_fn(|party| SignerParty {
                    span,
                    party,
                    tape: take(&mut words, cx.tape_words()),
                    out: take(&mut words, cx.out_words()),
                    shares: take(&mut shares, span.len * cx.share_len()),
                    slots: match party {
                        0 => take(&mut words, 3 * cx.circuit.slots()),
                        _ => &mut [],
                    },
                })
            })
            .collect()
    }

    /// Stage 1 of signing a batch, for one party: expands its tapes.
    pub fn tapes<'b>(&self, party: SignerParty<'b>) -> SignerParty<'b> {
        let (span, i) = (party.span, party.party);
        let seed = |r: usize| self.seed(span.first + r, i);
        self.cx.expand_tapes(span, &|_| i, &seed, party.tape);
        party
    }

    /// Stage 2 of signing a batch: evaluates the circuit.
    pub fn eval(&self, parties: &mut [SignerParty<'_>; 3]) {
        let cx = &self.cx;
        let [p0, p1, p2] = parties;
        // Party 2 ignores its own `in_2` (section 7.2).
        for (k, w) in self.w.iter().enumerate() {
            p2.tape[k] = [*w; 8].xor(p0.tape[k]).xor(p1.tape[k]);
        }
        cx.level.run(EvalThree {
            circuit: cx.circuit,
            rand_start: cx.rand_start(),
            tapes: [&mut *p0.tape, &mut *p1.tape, &mut *p2.tape],
            out: [&mut *p0.out, &mut *p1.out, &mut *p2.out],
            slots: as_slots(p0.slots),
        });
    }

    /// Stage 3 of signing a batch, for one party: commits to its views
    /// and writes out its part of each `D_j`.
    pub fn commit<'b>(&self, party: SignerParty<'b>) -> SignerParty<'b> {
        let cx = &self.cx;
        let (span, i) = (party.span, party.party);
        transpose_blocks(cx.level, party.out);
        cx.write_outputs(party.out, party.shares);

        let (input, view) = party.tape.split_at_mut(cx.rand_start());
        transpose_blocks(cx.level, view);
        if i == 2 {
            transpose_blocks(cx.level, input);
        }
        let seed = |r: usize| self.seed(span.first + r, i);
        cx.commitments(span, &|_| i, &seed, view, input, party.shares);
        party
    }

    /// Absorbs the batch's `D_j = pack(out_0) || pack(out_1) ||
    /// pack(out_2) || com_0 || com_1 || com_2` into the challenge hash,
    /// in order. Returns whether every repetition's output shares XOR to
    /// the target `Y`.
    pub fn absorb(&self, parties: &[SignerParty<'_>; 3], ch: &mut H) -> bool {
        let (share_len, out_len) = (self.cx.share_len(), self.cx.out_len());
        let mut differs = 0;
        for r in 0..parties[0].span.len {
            let share: [&[u8]; 3] =
                std::array::from_fn(|i| &parties[i].shares[r * share_len..][..share_len]);
            for (k, y) in self.y.iter().enumerate() {
                differs |= share[0][k] ^ share[1][k] ^ share[2][k] ^ y;
            }
            for share in share {
                ch.update(&share[..out_len]);
            }
            for share in share {
                ch.update(&share[out_len..]);
            }
        }
        differs == 0
    }

    /// Appends `z_j` (signing step 7) of each of the batch's repetitions
    /// to `sig`, `trits` being their challenges.
    pub fn write_responses(&self, parties: &[SignerParty<'_>; 3], trits: &[u8], sig: &mut Vec<u8>) {
        let cx = &self.cx;
        let (span, input) = (parties[0].span, cx.rand_start());
        assert!(trits.len() == span.len);
        let start = sig.len();
        let total: usize = trits.iter().map(|&e| cx.params.response_len(e)).sum();
        sig.resize(start + total, 0);

        // Each repetition's fixed-length fields, and where its `t_{e+1}`
        // and `w2` go. Those are copied a block at a time for all
        // repetitions, so that the views are read from front to back.
        let mut rest = &mut sig[start..];
        let mut views: [Vec<&mut [u8]>; 3] = Default::default();
        let mut w2s: Vec<&mut [u8]> = Vec::new();
        for (r, &e) in trits.iter().enumerate() {
            let (e, j) = (usize::from(e), span.first + r);
            let (next, hidden) = ((e + 1) % 3, (e + 2) % 3);
            let share = &parties[hidden].shares[r * cx.share_len()..][..cx.share_len()];
            take(&mut rest, DIGEST_BYTES).copy_from_slice(&share[cx.out_len()..]);
            take(&mut rest, SEED_BYTES).copy_from_slice(self.seed(j, e));
            take(&mut rest, SEED_BYTES).copy_from_slice(self.seed(j, next));
            // Lane `r` reads party `next`'s view; the other parties get
            // an empty destination for this lane.
            let mut places: [&mut [u8]; 3] = Default::default();
            places[next] = take(&mut rest, cx.t_len());
            for (views, place) in views.iter_mut().zip(places) {
                views.push(place);
            }
            w2s.push(take(&mut rest, if e != 0 { cx.w2_len() } else { 0 }));
        }
        for (party, views) in parties.iter().zip(&mut views) {
            copy_picked_rows(&party.tape[input..], views);
        }
        copy_picked_rows(&parties[2].tape[..input], &mut w2s);
    }
}

/// Copies the first `out[r].len()` bytes of lane `r` of `rows` (in row
/// form) to `out[r]`, for every `r` whose `out[r]` is not empty. The
/// others' lengths are equal.
fn copy_picked_rows(rows: &[Wide], out: &mut [&mut [u8]]) {
    let len = out.iter().map(|o| o.len()).max().unwrap_or(0);
    for (q, block) in rows.chunks_exact(64).enumerate() {
        let (at, n) = (8 * q, len.saturating_sub(8 * q).min(8));
        if n == 0 {
            break;
        }
        for (r, out) in out.iter_mut().enumerate() {
            if !out.is_empty() {
                put_le(&mut out[at..at + n], block[r / 8][r % 8]);
            }
        }
    }
}

/// The three-party evaluation (sections 7.2–7.4) of a batch. `tapes[i]`
/// is party `i`'s tape, in which its view `t_i` replaces `r_i`; its
/// output share goes to `out[i]`.
struct EvalThree<'a> {
    circuit: &'a Circuit,
    rand_start: usize,
    tapes: [&'a mut [Wide]; 3],
    out: [&'a mut [Wide]; 3],
    slots: &'a mut [[Wide; 3]],
}

impl Kernel for EvalThree<'_> {
    type Output = ();

    #[inline(always)]
    fn run<S: Simd>(self, s: S) {
        let EvalThree {
            circuit,
            rand_start,
            tapes: [t0, t1, t2],
            out: [o0, o1, o2],
            slots,
        } = self;
        assert!(slots.len() == circuit.slots());

        // Each party's share of the wire in every slot: the witness
        // shares, then the public inputs, which are party 0's alone.
        // Every other slot is written before it is read.
        let witness = circuit.witness_bits();
        for k in 0..witness {
            slots[k] = [t0[k], t1[k], t2[k]];
        }
        for (slot, &p) in slots[witness..].iter_mut().zip(&circuit.public_inputs) {
            *slot = [[broadcast(p); 8], ZERO, ZERO];
        }

        // The parties' views take the place of their tape bits `r_i`:
        // AND gate `g` (section 7.3) reads the three words at `g` and
        // writes its three outputs there.
        let mut tape = [
            &mut t0[rand_start..],
            &mut t1[rand_start..],
            &mut t2[rand_start..],
        ];
        let out = [o0, o1, o2];

        // The Goldreich sub-circuit: output bit `i` is three XOR gates
        // and AND gate `i`.
        for (i, edge) in circuit.graph.iter().enumerate() {
            let [x0, x1, x2, a, b]: [[S::V; 3]; 5] = [
                load(s, &slots[edge[0] as usize]),
                load(s, &slots[edge[1] as usize]),
                load(s, &slots[edge[2] as usize]),
                load(s, &slots[edge[3] as usize]),
                load(s, &slots[edge[4] as usize]),
            ];
            let c = and_three(s, &mut tape, i, a, b);
            for p in 0..3 {
                let y = s.xor(s.xor(x0[p], x1[p]), s.xor(x2[p], c[p]));
                s.store(&mut out[p][i], y);
            }
        }

        // The AES sub-circuit, whose AND gates and output bits follow.
        if let Some(aes) = circuit.aes() {
            let mut g = circuit.graph.len();
            for step in &aes.steps {
                match *step {
                    Step::Xor { d, a, b } => {
                        let (a, b) = (load(s, &slots[a as usize]), load(s, &slots[b as usize]));
                        let c = [s.xor(a[0], b[0]), s.xor(a[1], b[1]), s.xor(a[2], b[2])];
                        store(s, &mut slots[d as usize], c);
                    }
                    Step::And { d, a, b } => {
                        let (a, b) = (load(s, &slots[a as usize]), load(s, &slots[b as usize]));
                        let c = and_three(s, &mut tape, g, a, b);
                        store(s, &mut slots[d as usize], c);
                        g += 1;
                    }
                    // Party 0 alone flips its share (section 7.3).
                    Step::Inv { d, a } => {
                        let a = load(s, &slots[a as usize]);
                        store(
                            s,
                            &mut slots[d as usize],
                            [s.xor(a[0], s.splat(!0)), a[1], a[2]],
                        );
                    }
                }
            }
            for (o, &slot) in (circuit.graph.len()..).zip(&aes.output_slots) {
                [out[0][o], out[1][o], out[2][o]] = slots[slot as usize];
            }
        }
    }
}

/// The parties' outputs of AND gate `g` (section 7.3) on shares `a` and
/// `b`. Each party's output replaces the tape bit it used, at `tape[i][g]`.
#[inline(always)]
fn and_three<S: Simd>(
    s: S,
    tape: &mut [&mut [Wide]; 3],
    g: usize,
    a: [S::V; 3],
    b: [S::V; 3],
) -> [S::V; 3] {
    let r = [
        s.load(&tape[0][g]),
        s.load(&tape[1][g]),
        s.load(&tape[2][g]),
    ];
    let c = [
        and_share(s, [a[0], a[1]], [b[0], b[1]], [r[0], r[1]]),
        and_share(s, [a[1], a[2]], [b[1], b[2]], [r[1], r[2]]),
        and_share(s, [a[2], a[0]], [b[2], b[0]], [r[2], r[0]]),
    ];
    for i in 0..3 {
        s.store(&mut tape[i][g], c[i]);
    }
    c
}

/// `!0` if `bit` is 1, else 0.
pub(crate) fn broadcast(bit: u8) -> u64 {
    0u64.wrapping_sub(u64::from(bit & 1))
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

/// One opened party of a batch of the verifier's repetitions: its share
/// of the working buffer and of the `D_j`. Slot 0 is party `e`, slot 1
/// party `e+1`, so the party differs between lanes. What the fields hold
/// changes with the stages.
pub(crate) struct VerifierSlot<'b> {
    pub span: Span,
    slot: usize,
    /// `W` words, then `A` words rounded up to whole blocks.
    ///
    /// After stage 1: the tape `in_i || r_i` (section 7.1), sliced, with
    /// `w2` from the signature in place of `in_i` in the lanes where the
    /// party is 2.
    /// After stage 2, in slot 0: the recomputed view `t_e` in place of
    /// `r_e`.
    /// After stage 3: the party's view as rows (slot 1's is `t_{e+1}`
    /// from the signature), after `w2` as rows in the lanes where the
    /// party is 2.
    tape: &'b mut [Wide],
    /// In slot 1, after stage 1: `t_{e+1}` from the signature, sliced.
    scratch: &'b mut [Wide],
    /// After stage 2: the output share, sliced.
    out: &'b mut [Wide],
    /// After stage 3: `pack(out_i) || com_i` of every repetition.
    shares: &'b mut [u8],
    /// Working space for stage 2, with slot 0.
    slots: &'b mut [Wide],
}

/// The verifier's side of one signature. Everything it handles is public.
pub(crate) struct Verifier<'a> {
    pub cx: Context<'a>,
    /// One per repetition. `w2` is present exactly when `e != 0`.
    pub openings: &'a [Opening<'a>],
    /// The target `Y`, packed.
    pub y: &'a [u8],
}

impl<'a> Verifier<'a> {
    /// The openings of a batch's repetitions, by lane.
    fn openings(&self, span: Span) -> &'a [Opening<'a>] {
        &self.openings[span.first..span.first + span.len]
    }

    /// `Wide`s of scratch space for each slot: slot 1's holds `t_{e+1}`,
    /// and both hold `w2` in passing.
    fn scratch_words(&self) -> [usize; 2] {
        let cx = &self.cx;
        [cx.rand_start(), cx.rand_start().max(cx.and_words())]
    }

    /// `Wide`s that [`Verifier::buffers`] hands out.
    fn wides(&self) -> usize {
        let cx = &self.cx;
        let [scratch0, scratch1] = self.scratch_words();
        let slots = 2 * (cx.tape_words() + cx.out_words() + cx.circuit.slots());
        cx.batches() * (slots + scratch0 + scratch1)
    }

    /// Words of working buffer for [`Verifier::buffers`].
    pub fn buffer_words(&self) -> usize {
        aligned_len(self.wides())
    }

    /// Bytes of both opened parties' parts of every `D_j`.
    pub fn share_bytes(&self) -> usize {
        2 * self.cx.params.repetitions() * self.cx.share_len()
    }

    /// Divides a zeroed working buffer, and the space for the opened
    /// parties' parts of the `D_j`, among the batches and their slots.
    pub fn buffers<'b>(
        &self,
        words: &'b mut [u64],
        mut shares: &'b mut [u8],
    ) -> Vec<[VerifierSlot<'b>; 2]> {
        let cx = &self.cx;
        assert!(words.len() == self.buffer_words() && shares.len() == self.share_bytes());
        let mut words = aligned(words, self.wides());
        (0..cx.batches())
            .map(|b| {
                let span = cx.span(b);
                std::array::from_fn(|slot| VerifierSlot {
                    span,
                    slot,
                    tape: take(&mut words, cx.tape_words()),
                    scratch: take(&mut words, self.scratch_words()[slot]),
                    out: take(&mut words, cx.out_words()),
                    shares: take(&mut shares, span.len * cx.share_len()),
                    slots: match slot {
                        0 => take(&mut words, 2 * cx.circuit.slots()),
                        _ => &mut [],
                    },
                })
            })
            .collect()
    }

    /// Writes `w2` of the lanes in which `slot`'s party is 2 to `rows`,
    /// and zeros for the other lanes.
    fn load_w2(&self, span: Span, slot: usize, rows: &mut [Wide]) {
        let os = self.openings(span);
        set_rows(rows, os.len(), |r| match (os[r].e + slot) % 3 {
            2 => os[r].w2.unwrap_or(&[]),
            _ => &[],
        });
    }

    /// Writes `t_{e+1}` of every lane to `rows`.
    fn load_t_next(&self, span: Span, rows: &mut [Wide]) {
        let os = self.openings(span);
        set_rows(rows, os.len(), |r| os[r].t_next);
    }

    /// Stage 1 of verifying a batch, for one slot: expands the party's
    /// tapes and slices what the signature gives of its inputs and view.
    pub fn tapes<'b>(&self, slot: VerifierSlot<'b>) -> VerifierSlot<'b> {
        let cx = &self.cx;
        let (span, s) = (slot.span, slot.slot);
        let os = self.openings(span);
        let party = |r: usize| (os[r].e + s) % 3;
        let seed = |r: usize| match s {
            0 => os[r].seed_e,
            _ => os[r].seed_next,
        };
        cx.expand_tapes(span, &party, &seed, slot.tape);

        // Party 2's input share is `w2` from the signature, not its tape.
        let w2 = &mut slot.scratch[..cx.rand_start()];
        self.load_w2(span, s, w2);
        transpose_blocks(cx.level, w2);
        let is_2 = lane_mask(|r| r < span.len && party(r) == 2);
        for (input, w2) in slot.tape.iter_mut().zip(w2.iter()) {
            *input = input.and(is_2.not()).or(w2.and(is_2));
        }

        if s == 1 {
            let t_next = &mut slot.scratch[..cx.and_words()];
            self.load_t_next(span, t_next);
            transpose_blocks(cx.level, t_next);
        }
        slot
    }

    /// Stage 2 of verifying a batch: evaluates the circuit.
    pub fn eval(&self, slots: &mut [VerifierSlot<'_>; 2]) {
        let cx = &self.cx;
        let os = self.openings(slots[0].span);
        let [s0, s1] = slots;
        cx.level.run(EvalTwo {
            circuit: cx.circuit,
            rand_start: cx.rand_start(),
            party0: std::array::from_fn(|s| {
                lane_mask(|r| r < os.len() && (os[r].e + s).is_multiple_of(3))
            }),
            tapes: [&mut *s0.tape, &mut *s1.tape],
            t_next: &s1.scratch[..cx.and_words()],
            out: [&mut *s0.out, &mut *s1.out],
            slots: as_slots(s0.slots),
        });
    }

    /// Stage 3 of verifying a batch, for one slot: recomputes the party's
    /// commitment and writes out its part of each `D_j`.
    pub fn finish<'b>(&self, slot: VerifierSlot<'b>) -> VerifierSlot<'b> {
        let cx = &self.cx;
        let (span, s) = (slot.span, slot.slot);
        let os = self.openings(span);
        transpose_blocks(cx.level, slot.out);
        cx.write_outputs(slot.out, slot.shares);

        // The party's view: slot 0's was recomputed in place of its
        // `r_e`, and slot 1's is the signature's. Neither needs its
        // input share any more, so `w2` goes there.
        let (input, view) = slot.tape.split_at_mut(cx.rand_start());
        match s {
            0 => transpose_blocks(cx.level, view),
            _ => self.load_t_next(span, view),
        }
        self.load_w2(span, s, input);
        let party = |r: usize| (os[r].e + s) % 3;
        let seed = |r: usize| match s {
            0 => os[r].seed_e,
            _ => os[r].seed_next,
        };
        cx.commitments(span, &party, &seed, view, input, slot.shares);
        slot
    }

    /// Absorbs the batch's `D_j` into the challenge hash, in order. The
    /// hidden party's output share is `out_e ^ out_{e+1} ^ Y`, and its
    /// commitment is the signature's.
    pub fn absorb(&self, slots: &[VerifierSlot<'_>; 2], ch: &mut H) {
        let (share_len, out_len) = (self.cx.share_len(), self.cx.out_len());
        let mut hidden = vec![0u8; out_len];
        for (r, o) in self.openings(slots[0].span).iter().enumerate() {
            let share: [&[u8]; 2] =
                std::array::from_fn(|s| &slots[s].shares[r * share_len..][..share_len]);
            for (k, y) in self.y.iter().enumerate() {
                hidden[k] = share[0][k] ^ share[1][k] ^ y;
            }
            // Party `p` is in slot `p - e`; slot 2 is the hidden party.
            for p in 0..3 {
                ch.update(match (p + 3 - o.e) % 3 {
                    2 => &hidden,
                    s => &share[s][..out_len],
                });
            }
            for p in 0..3 {
                ch.update(match (p + 3 - o.e) % 3 {
                    2 => &o.com_hidden,
                    s => &share[s][out_len..],
                });
            }
        }
    }
}

/// The two opened parties' evaluation of a batch. Slot 0 is party `e`
/// and slot 1 is party `e+1`; `party0[s]` marks the lanes in which slot
/// `s` is party 0. `tapes[s]` is slot `s`'s tape, and slot 0's computed
/// view `t_e` replaces its `r_e`. Slot 1's AND outputs come from
/// `t_next`. The output shares go to `out[s]`.
struct EvalTwo<'a> {
    circuit: &'a Circuit,
    rand_start: usize,
    party0: [Wide; 2],
    tapes: [&'a mut [Wide]; 2],
    t_next: &'a [Wide],
    out: [&'a mut [Wide]; 2],
    slots: &'a mut [[Wide; 2]],
}

impl Kernel for EvalTwo<'_> {
    type Output = ();

    #[inline(always)]
    fn run<S: Simd>(self, s: S) {
        let EvalTwo {
            circuit,
            rand_start,
            party0,
            tapes: [t0, t1],
            t_next,
            out: [o0, o1],
            slots,
        } = self;
        assert!(slots.len() == circuit.slots());

        // The witness shares, then the public inputs, which are party
        // 0's alone: the value where a slot is party 0, and zero
        // elsewhere. Every other slot is written before it is read.
        let witness = circuit.witness_bits();
        for k in 0..witness {
            slots[k] = [t0[k], t1[k]];
        }
        for (slot, &p) in slots[witness..].iter_mut().zip(&circuit.public_inputs) {
            let value = [broadcast(p); 8];
            *slot = [value.and(party0[0]), value.and(party0[1])];
        }

        // AND gate `g`: party `e`'s output is computed (section 7.3) and
        // takes the place of its tape bit, and party `e+1`'s is read
        // from its view.
        let (mine, theirs) = (&mut t0[rand_start..], &t1[rand_start..]);
        let mut and = AndTwo {
            mine,
            theirs,
            t_next,
        };
        let out = [o0, o1];
        let party0 = load(s, &party0);

        for (i, edge) in circuit.graph.iter().enumerate() {
            let [x0, x1, x2, a, b]: [[S::V; 2]; 5] = [
                load(s, &slots[edge[0] as usize]),
                load(s, &slots[edge[1] as usize]),
                load(s, &slots[edge[2] as usize]),
                load(s, &slots[edge[3] as usize]),
                load(s, &slots[edge[4] as usize]),
            ];
            let c = and.gate(s, i, a, b);
            for p in 0..2 {
                let y = s.xor(s.xor(x0[p], x1[p]), s.xor(x2[p], c[p]));
                s.store(&mut out[p][i], y);
            }
        }

        if let Some(aes) = circuit.aes() {
            let mut g = circuit.graph.len();
            for step in &aes.steps {
                match *step {
                    Step::Xor { d, a, b } => {
                        let (a, b) = (load(s, &slots[a as usize]), load(s, &slots[b as usize]));
                        store(
                            s,
                            &mut slots[d as usize],
                            [s.xor(a[0], b[0]), s.xor(a[1], b[1])],
                        );
                    }
                    Step::And { d, a, b } => {
                        let (a, b) = (load(s, &slots[a as usize]), load(s, &slots[b as usize]));
                        let c = and.gate(s, g, a, b);
                        store(s, &mut slots[d as usize], c);
                        g += 1;
                    }
                    // Flipped where the slot's party is party 0.
                    Step::Inv { d, a } => {
                        let a = load(s, &slots[a as usize]);
                        let c = [s.xor(a[0], party0[0]), s.xor(a[1], party0[1])];
                        store(s, &mut slots[d as usize], c);
                    }
                }
            }
            for (o, &slot) in (circuit.graph.len()..).zip(&aes.output_slots) {
                [out[0][o], out[1][o]] = slots[slot as usize];
            }
        }
    }
}

/// What the verifier's AND gates read and write: slot 0's tape bits
/// `r_e`, which its recomputed view replaces, slot 1's tape bits
/// `r_{e+1}`, and slot 1's view `t_{e+1}`.
struct AndTwo<'a> {
    mine: &'a mut [Wide],
    theirs: &'a [Wide],
    t_next: &'a [Wide],
}

impl AndTwo<'_> {
    /// The opened parties' outputs of AND gate `g` on shares `a` and
    /// `b`.
    #[inline(always)]
    fn gate<S: Simd>(&mut self, s: S, g: usize, a: [S::V; 2], b: [S::V; 2]) -> [S::V; 2] {
        let r = [s.load(&self.mine[g]), s.load(&self.theirs[g])];
        let mine = and_share(s, a, b, r);
        s.store(&mut self.mine[g], mine);
        [mine, s.load(&self.t_next[g])]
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
    use crate::bits::{bit, pack};
    use crate::circuit::Gate;
    use crate::test_util::{bytes, random_bits};

    fn param_sets() -> Vec<Params> {
        vec![Params::toy(), Params::g256(), Params::ga256().unwrap()]
    }

    /// The first `len` bytes of each of the first `lanes` lanes of
    /// `rows`.
    fn rows_of(rows: &[Wide], lanes: usize, len: usize) -> Vec<Vec<u8>> {
        let mut out = vec![vec![0; len]; lanes];
        copy_rows(
            rows,
            &mut out.iter_mut().map(|o| &mut o[..]).collect::<Vec<_>>(),
        );
        out
    }

    /// SHAKE256 of `data`, as an independent record of what the
    /// challenge hash absorbed.
    fn absorbed(data: impl FnOnce(&mut H)) -> Vec<u8> {
        let mut h = H::new(0, Tag::Challenge);
        data(&mut h);
        h.finish(32)
    }

    /// One repetition as the signer leaves it.
    struct Signed {
        t: [Vec<u8>; 3],
        w2: Vec<u8>,
        out: [Vec<u8>; 3],
        com: [Vec<u8>; 3],
    }

    struct Run {
        signed: Vec<Signed>,
        /// Whether the signer found every repetition's output to be `Y`.
        consistent: bool,
        /// The view `t_e` that the verifier recomputed, per repetition.
        t_e: Vec<Vec<u8>>,
        /// Digests of all the `D_j` as the signer and the verifier
        /// absorbed them.
        absorbed: [Vec<u8>; 2],
    }

    /// Signs with witness `w` and verifies with challenge `e(j)`, on a
    /// parameter set cut down to `t` repetitions, for the key whose
    /// witness is `random_bits(b"witness")`.
    fn run(params: &Params, level: Level, t: usize, w: &[u8], e: impl Fn(usize) -> usize) -> Run {
        let params = params.with_repetitions(t);
        let circuit = Circuit::build(&params, &bytes(b"gseed", 32));
        let y = pack(&circuit.eval(&random_bits(b"witness", params.witness_bits())));
        let (salt, seeds) = (bytes(b"salt", 32), bytes(b"seeds", 96 * t));
        let cx = Context {
            params: &params,
            circuit: &circuit,
            salt: &salt,
            level,
        };
        let (t_len, w2_len, out_len) = (cx.t_len(), cx.w2_len(), cx.out_len());
        let input = cx.rand_start();

        let w_words: Vec<u64> = w.iter().map(|&b| broadcast(b)).collect();
        let signer = Signer {
            cx,
            seeds: &seeds,
            w: &w_words,
            y: &y,
        };
        let mut words = vec![0u64; signer.buffer_words()];
        let mut shares = vec![0u8; signer.share_bytes()];
        let mut consistent = true;
        let mut batches = Vec::new();
        let signer_absorbed = absorbed(|h| {
            for parties in signer.buffers(&mut words, &mut shares) {
                let mut parties = parties.map(|p| signer.tapes(p));
                signer.eval(&mut parties);
                let parties = parties.map(|p| signer.commit(p));
                consistent &= signer.absorb(&parties, h);
                batches.push(parties);
            }
        });
        let mut signed = Vec::new();
        let mut sig = Vec::new();
        let mut bounds = vec![0];
        for b in &batches {
            let span = b[0].span;
            assert_eq!(span.first, signed.len());
            let t: [_; 3] = std::array::from_fn(|i| rows_of(&b[i].tape[input..], span.len, t_len));
            let w2 = rows_of(&b[2].tape[..input], span.len, w2_len);
            let share = |i: usize, r: usize| &b[i].shares[r * cx.share_len()..][..cx.share_len()];
            signed.extend((0..span.len).map(|r| Signed {
                t: std::array::from_fn(|i| t[i][r].clone()),
                w2: w2[r].clone(),
                out: std::array::from_fn(|i| share(i, r)[..out_len].to_vec()),
                com: std::array::from_fn(|i| share(i, r)[out_len..].to_vec()),
            }));
            let trits: Vec<u8> = (span.first..span.first + span.len)
                .map(|j| e(j) as u8)
                .collect();
            signer.write_responses(b, &trits, &mut sig);
            for &e in &trits {
                bounds.push(bounds.last().unwrap() + params.response_len(e));
            }
            assert_eq!(sig.len(), *bounds.last().unwrap());
        }
        assert_eq!(signed.len(), t);
        let openings: Vec<Opening<'_>> = (0..t)
            .map(|j| {
                let z = &sig[bounds[j]..bounds[j + 1]];
                let (com, z) = z.split_at(DIGEST_BYTES);
                let (seed_e, z) = z.split_at(SEED_BYTES);
                let (seed_next, z) = z.split_at(SEED_BYTES);
                let (t_next, w2) = z.split_at(t_len);
                Opening {
                    e: e(j),
                    com_hidden: com.try_into().unwrap(),
                    seed_e,
                    seed_next,
                    t_next,
                    w2: (e(j) != 0).then_some(w2),
                }
            })
            .collect();

        let verifier = Verifier {
            cx,
            openings: &openings,
            y: &y,
        };
        let mut words = vec![0u64; verifier.buffer_words()];
        let mut shares = vec![0u8; verifier.share_bytes()];
        let mut t_e = Vec::new();
        let verifier_absorbed = absorbed(|h| {
            for slots in verifier.buffers(&mut words, &mut shares) {
                let mut slots = slots.map(|s| verifier.tapes(s));
                verifier.eval(&mut slots);
                let slots = slots.map(|s| verifier.finish(s));
                verifier.absorb(&slots, h);
                t_e.extend(rows_of(&slots[0].tape[input..], slots[0].span.len, t_len));
            }
        });
        Run {
            signed,
            consistent,
            t_e,
            absorbed: [signer_absorbed, verifier_absorbed],
        }
    }

    #[test]
    fn shares_xor_to_clear_values() {
        for params in param_sets() {
            let t = 21;
            let w = random_bits(b"witness", params.witness_bits());
            let circuit = Circuit::build(&params, &bytes(b"gseed", 32));
            let wires = circuit.eval_wires(&w);
            let (gates, _) = circuit.gates();
            let and_wires: Vec<u8> = (gates.iter().enumerate())
                .filter(|(_, g)| matches!(g, Gate::And(..)))
                .map(|(q, _)| wires[circuit.first_gate_wire() + q])
                .collect();
            assert_eq!(and_wires.len(), params.and_gates());
            let y = pack(&circuit.eval(&w));

            for level in Level::all() {
                let run = run(&params, level, t, &w, |_| 0);
                assert!(run.consistent);
                for (j, rep) in run.signed.iter().enumerate() {
                    // The three views XOR to the AND gates' clear outputs
                    // (the tape bits cancel), so every AND gate saw
                    // shares of the right inputs.
                    for (g, &want) in and_wires.iter().enumerate() {
                        let got = (0..3).fold(0, |x, i| x ^ bit(&rep.t[i], g));
                        assert_eq!(got, want, "AND gate {g}, repetition {j}");
                    }
                    let out: Vec<u8> = (0..y.len())
                        .map(|k| rep.out[0][k] ^ rep.out[1][k] ^ rep.out[2][k])
                        .collect();
                    assert_eq!(out, y, "repetition {j}");
                }
            }
        }
    }

    #[test]
    fn verifier_recomputes_signer_values_for_each_challenge() {
        for params in param_sets() {
            // Two batches, the second short, with every challenge value
            // in every group of eight lanes.
            let t = BATCH + 21;
            let w = random_bits(b"witness", params.witness_bits());
            let e = |j: usize| (j + j / 7) % 3;
            let mut first: Option<Vec<u8>> = None;
            for level in Level::all() {
                let run = run(&params, level, t, &w, e);
                assert!(run.absorbed[0] == run.absorbed[1], "{}", params.name());
                for (j, (rep, t_e)) in run.signed.iter().zip(&run.t_e).enumerate() {
                    assert!(rep.t[e(j)] == *t_e, "t_e differs in repetition {j}");
                }
                // Every level computes the same bytes.
                let digest = run.absorbed[0].clone();
                assert!(*first.get_or_insert(digest.clone()) == digest, "{level:?}");
            }
        }
    }

    #[test]
    fn commitments_match_section_7_5() {
        let params = Params::ga256().unwrap();
        let w = random_bits(b"witness", params.witness_bits());
        let run = run(&params, Level::detect(), 11, &w, |j| j % 3);
        let (salt, seeds) = (bytes(b"salt", 32), bytes(b"seeds", 96 * 11));
        for (j, rep) in run.signed.iter().enumerate() {
            for i in 0..3 {
                let mut h = H::new(params.param_id(), Tag::Commit);
                h.update(&salt);
                h.update(&(j as u16).to_le_bytes());
                h.update(&[i as u8]);
                h.update(&seeds[96 * j + 32 * i..][..32]);
                h.update(&rep.t[i]);
                if i == 2 {
                    h.update(&rep.w2);
                }
                assert_eq!(rep.com[i], h.finish(64), "{j}, party {i}");
            }
        }
    }

    #[test]
    fn tapes_match_section_7_1() {
        let params = Params::ga256().unwrap().with_repetitions(11);
        let circuit = Circuit::build(&params, &bytes(b"gseed", 32));
        let (salt, seeds) = (bytes(b"salt", 32), bytes(b"seeds", 96 * 11));
        let (w, a) = (params.witness_bits(), params.and_gates());
        for level in Level::all() {
            let cx = Context {
                params: &params,
                circuit: &circuit,
                salt: &salt,
                level,
            };
            let mut tape = vec![ZERO; cx.tape_words()];
            let seed = |r: usize| &seeds[96 * r + 32..][..32];
            let span = Span { first: 0, len: 11 };
            cx.expand_tapes(span, &|_| 1, &seed, &mut tape);
            for j in 0..11 {
                let mut h = H::new(params.param_id(), Tag::Tape);
                h.update(&salt);
                h.update(&(j as u16).to_le_bytes());
                h.update(&[1]);
                h.update(seed(j));
                let want = h.finish(byte_len(w) + byte_len(a));
                for (i, wide) in tape[..w + a].iter().enumerate() {
                    let got = (wide[j % 8] >> (j / 8)) & 1;
                    assert_eq!(got as u8, bit(&want, i), "bit {i}, lane {j}");
                }
            }
        }
    }

    #[test]
    fn wrong_witness_is_flagged() {
        let params = Params::toy();
        let w = random_bits(b"witness", params.witness_bits());
        let mut wrong = w.clone();
        wrong[0] ^= 1;
        // Short of a batch: the unused lanes must not count.
        assert!(run(&params, Level::detect(), 13, &w, |_| 0).consistent);
        assert!(!run(&params, Level::detect(), 13, &wrong, |_| 0).consistent);
    }

    #[test]
    fn batches_cover_the_repetitions() {
        for (t, lens) in [
            (1, vec![1]),
            (438, vec![438]),
            (512, vec![512]),
            (513, vec![512, 1]),
            (1100, vec![512, 512, 76]),
        ] {
            let params = Params::toy().with_repetitions(t);
            let circuit = Circuit::build(&params, &[0; 32]);
            let cx = Context {
                params: &params,
                circuit: &circuit,
                salt: &[],
                level: Level::detect(),
            };
            let spans: Vec<Span> = (0..cx.batches()).map(|b| cx.span(b)).collect();
            assert_eq!(spans.iter().map(|s| s.len).collect::<Vec<_>>(), lens);
            assert!(spans.iter().all(|s| s.first % BATCH == 0));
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
