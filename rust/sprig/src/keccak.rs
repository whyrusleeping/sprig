//! SHAKE256 (FIPS 202) as a sponge over [`Level::keccak`], singly
//! ([`Shake`]) and for eight messages of equal length at once
//! ([`ShakeX8`]).
//!
//! Input is XORed straight into the state, so no copy of it is kept
//! elsewhere, and the state is wiped when a sponge is dropped.

use zeroize::Zeroize;

use crate::arch::{Level, Portable, Simd};

/// SHAKE256's rate in bytes: the input or output of one permutation.
pub(crate) const RATE: usize = 136;
/// The rate in 64-bit lanes.
pub(crate) const RATE_WORDS: usize = RATE / 8;

/// SHAKE's domain-separation suffix and the first padding bit.
const SUFFIX: u64 = 0x1f;
/// The last padding bit, in the last byte of the rate.
const LAST_BIT: u64 = 0x80 << 56;

/// One SHAKE256 computation: `absorb` any number of times, `finish`,
/// then `squeeze` any number of times.
///
/// Byte `i` of the rate is byte `i % 8` (least significant first) of lane
/// `i / 8`. `pos` counts the bytes of the current block already absorbed
/// or squeezed; at `RATE` the block is used up, and the permutation runs
/// when the next byte is needed.
#[derive(Clone)]
pub(crate) struct Shake {
    st: [u64; 25],
    pos: usize,
    level: Level,
}

impl Shake {
    pub fn new(level: Level) -> Self {
        Shake {
            st: [0; 25],
            pos: 0,
            level,
        }
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.pos == RATE {
                self.level.keccak(&mut self.st);
                self.pos = 0;
            }
            if self.pos.is_multiple_of(8) && data.len() >= 8 {
                // Whole lanes, to the end of the block or of `data`.
                let lanes = ((RATE - self.pos) / 8).min(data.len() / 8);
                let (head, rest) = data.split_at(8 * lanes);
                let first = self.pos / 8;
                for (lane, bytes) in self.st[first..first + lanes]
                    .iter_mut()
                    .zip(head.chunks_exact(8))
                {
                    *lane ^= u64::from_le_bytes(bytes.try_into().expect("eight bytes"));
                }
                self.pos += 8 * lanes;
                data = rest;
            } else {
                self.st[self.pos / 8] ^= u64::from(data[0]) << (8 * (self.pos % 8));
                self.pos += 1;
                data = &data[1..];
            }
        }
    }

    /// Ends the input: pads it, so that the next `squeeze` starts the
    /// output.
    pub fn finish(&mut self) {
        if self.pos == RATE {
            self.level.keccak(&mut self.st);
            self.pos = 0;
        }
        self.st[self.pos / 8] ^= SUFFIX << (8 * (self.pos % 8));
        self.st[RATE_WORDS - 1] ^= LAST_BIT;
        self.pos = RATE;
    }

    /// The next `out.len()` bytes of output. Call only after `finish`.
    pub fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == RATE {
                self.level.keccak(&mut self.st);
                self.pos = 0;
            }
            if self.pos.is_multiple_of(8) && out.len() >= 8 {
                // Whole lanes, to the end of the block or of `out`.
                let lanes = ((RATE - self.pos) / 8).min(out.len() / 8);
                let (head, rest) = out.split_at_mut(8 * lanes);
                let first = self.pos / 8;
                for (bytes, lane) in head.chunks_exact_mut(8).zip(&self.st[first..]) {
                    bytes.copy_from_slice(&lane.to_le_bytes());
                }
                self.pos += 8 * lanes;
                out = rest;
            } else {
                out[0] = (self.st[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
                self.pos += 1;
                out = &mut out[1..];
            }
        }
    }
}

impl Drop for Shake {
    fn drop(&mut self) {
        self.st.zeroize();
    }
}

/// Eight SHAKE256 computations side by side: computation `s` is element
/// `s` of every lane. All eight absorb the same number of bytes at each
/// step, so one `pos` and one permutation serve them all. Unused
/// computations may absorb anything; their output is ignored.
#[derive(Clone)]
pub(crate) struct ShakeX8 {
    st: States,
    pos: usize,
    level: Level,
}

/// The eight states, each lane's eight words within one cache line.
#[derive(Clone)]
#[repr(C, align(64))]
struct States([[u64; 8]; 25]);

impl ShakeX8 {
    pub fn new(level: Level) -> Self {
        ShakeX8 {
            st: States([[0; 8]; 25]),
            pos: 0,
            level,
        }
    }

    /// Out of line, to keep `absorb_words` small where it is inlined.
    #[inline(never)]
    fn permute(&mut self) {
        self.level.keccak_x8(&mut self.st.0);
        self.pos = 0;
    }

    /// Absorbs `data` into every computation.
    pub fn absorb_all(&mut self, data: &[u8]) {
        self.absorb_each(&[data; 8]);
    }

    /// Absorbs `data[s]` into computation `s`. The eight are equally long.
    pub fn absorb_each(&mut self, data: &[&[u8]; 8]) {
        let len = data[0].len();
        assert!(data.iter().all(|d| d.len() == len));
        for at in (0..len).step_by(8) {
            let take = (len - at).min(8);
            let mut words = [0u64; 8];
            for (word, d) in words.iter_mut().zip(data) {
                let mut bytes = [0u8; 8];
                bytes[..take].copy_from_slice(&d[at..at + take]);
                *word = u64::from_le_bytes(bytes);
            }
            self.absorb_words(&words, take);
        }
    }

    /// Absorbs the low `len` bytes (at most 8) of `words[s]`, least
    /// significant first, into computation `s`.
    pub fn absorb_words(&mut self, words: &[u64; 8], len: usize) {
        self.absorb_words_with(Portable, words, len);
    }

    /// [`ShakeX8::absorb_words`] with the vector operations of `simd`,
    /// for use in a [`Kernel`](crate::arch::Kernel).
    #[inline(always)]
    pub fn absorb_words_with<S: Simd>(&mut self, s: S, words: &[u64; 8], len: usize) {
        debug_assert!((1..=8).contains(&len));
        if self.pos == RATE {
            self.permute();
        }
        let words = s.and(s.load(words), s.splat(u64::MAX >> (64 - 8 * len)));
        let (lane, shift) = (self.pos / 8, 8 * (self.pos % 8) as u32);
        let state = &mut self.st.0[lane];
        s.store(state, s.xor(s.load(state), s.shl(words, shift)));

        // Bytes that did not fit in `lane` go to the next one, which is
        // in the next block if `lane` was the last of the rate.
        let fit = 8 - self.pos % 8;
        self.pos += len.min(fit);
        if len > fit {
            if self.pos == RATE {
                self.permute();
            }
            let state = &mut self.st.0[self.pos / 8];
            s.store(state, s.xor(s.load(state), s.shr(words, 8 * fit as u32)));
            self.pos += len - fit;
        }
    }

    /// Ends the input of all eight: pads it, so that the next
    /// `squeeze_block` starts the output.
    pub fn finish(&mut self) {
        if self.pos == RATE {
            self.permute();
        }
        let (lane, shift) = (self.pos / 8, 8 * (self.pos % 8));
        for s in 0..8 {
            self.st.0[lane][s] ^= SUFFIX << shift;
            self.st.0[RATE_WORDS - 1][s] ^= LAST_BIT;
        }
        self.pos = RATE;
    }

    /// The next `RATE` bytes of every computation's output, as lanes:
    /// bytes `8w .. 8w + 8` of computation `s` are `block[w][s]`, least
    /// significant first. Call only after `finish`.
    pub fn squeeze_block(&mut self) -> &[[u64; 8]; RATE_WORDS] {
        self.level.keccak_x8(&mut self.st.0);
        self.st.0[..RATE_WORDS]
            .try_into()
            .expect("the rate is shorter than the state")
    }
}

impl Drop for ShakeX8 {
    fn drop(&mut self) {
        for lane in &mut self.st.0 {
            lane.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{bytes, hex};
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    /// SHAKE256 from the `sha3` crate, as an independent implementation.
    fn reference(data: &[u8], len: usize) -> Vec<u8> {
        let mut s = sha3::Shake256::default();
        s.update(data);
        let mut out = vec![0u8; len];
        s.finalize_xof().read(&mut out);
        out
    }

    fn shake(level: Level, pieces: &[&[u8]], len: usize) -> Vec<u8> {
        let mut s = Shake::new(level);
        for p in pieces {
            s.absorb(p);
        }
        s.finish();
        let mut out = vec![0u8; len];
        // In two parts, to cross a block boundary mid-read.
        let (a, b) = out.split_at_mut(len / 3);
        s.squeeze(a);
        s.squeeze(b);
        out
    }

    #[test]
    fn fips202_vectors() {
        for level in Level::all() {
            assert_eq!(
                hex(&shake(level, &[], 32)),
                "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
            );
            assert_eq!(
                hex(&shake(level, &[b"abc"], 32)),
                "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
            );
            // FIPS 202 example: 200 bytes of 0xa3 (1600 bits).
            assert_eq!(
                hex(&shake(level, &[&[0xa3; 200]], 32)),
                "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
            );
        }
    }

    #[test]
    fn single_matches_reference_at_every_length_and_split() {
        let data = bytes(b"shake input", 3 * RATE + 9);
        for level in Level::all() {
            for len in (0..=2 * RATE + 2).chain([3 * RATE, 3 * RATE + 9]) {
                let msg = &data[..len];
                let want = reference(msg, 2 * RATE + 5);
                assert_eq!(shake(level, &[msg], want.len()), want, "length {len}");
                let (a, rest) = msg.split_at(len / 3);
                let (b, c) = rest.split_at(rest.len() / 2);
                assert_eq!(shake(level, &[a, b, c], want.len()), want, "length {len}");
            }
        }
    }

    /// The first `len` output bytes of each of the eight computations.
    fn squeeze_x8(mut s: ShakeX8, len: usize) -> [Vec<u8>; 8] {
        s.finish();
        let mut out: [Vec<u8>; 8] = Default::default();
        while out[0].len() < len {
            let block = s.squeeze_block();
            for (o, s) in out.iter_mut().zip(0..) {
                o.extend(block.iter().flat_map(|w| w[s].to_le_bytes()));
            }
        }
        out.map(|mut o| {
            o.truncate(len);
            o
        })
    }

    #[test]
    fn eight_way_matches_reference() {
        let data: [Vec<u8>; 8] = std::array::from_fn(|s| bytes(&[b'x', s as u8], 3 * RATE));
        let shared = bytes(b"shared", 11);
        for level in Level::all() {
            for len in [0, 1, 7, 8, 9, 125, 135, 136, 137, 2 * RATE - 11, 3 * RATE] {
                let mut s = ShakeX8::new(level);
                s.absorb_all(&shared);
                // In two parts, to resume inside a lane and a block.
                let parts: [(&[u8], &[u8]); 8] =
                    std::array::from_fn(|i| data[i][..len].split_at(len / 2));
                s.absorb_each(&parts.map(|p| p.0));
                s.absorb_each(&parts.map(|p| p.1));
                let got = squeeze_x8(s, 2 * RATE + 3);
                for i in 0..8 {
                    let msg = [&shared[..], &data[i][..len]].concat();
                    assert_eq!(
                        got[i],
                        reference(&msg, 2 * RATE + 3),
                        "length {len}, way {i}"
                    );
                }
            }
        }
    }

    #[test]
    fn words_absorb_like_their_bytes_at_every_offset() {
        let words: Vec<[u64; 8]> = (0..40u8)
            .map(|q| {
                std::array::from_fn(|s| {
                    u64::from_le_bytes(bytes(&[b'w', q, s as u8], 8).try_into().unwrap())
                })
            })
            .collect();
        for level in Level::all() {
            for prefix in 0..10 {
                for last in 1..=8 {
                    let head = bytes(b"prefix", prefix);
                    let mut s = ShakeX8::new(level);
                    s.absorb_all(&head);
                    for w in &words {
                        s.absorb_words(w, 8);
                    }
                    s.absorb_words(&words[0], last);
                    let got = squeeze_x8(s, 64);
                    for i in 0..8 {
                        let mut msg = head.clone();
                        msg.extend(words.iter().flat_map(|w| w[i].to_le_bytes()));
                        msg.extend(&words[0][i].to_le_bytes()[..last]);
                        assert_eq!(got[i], reference(&msg, 64), "prefix {prefix}, last {last}");
                    }
                }
            }
        }
    }
}
