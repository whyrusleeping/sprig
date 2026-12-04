//! Bit strings (spec section 3).
//!
//! Inside the crate a bit string is a slice with one bit per byte (each 0
//! or 1). `pack` turns it into the least-significant-bit-first byte form.
//! The repetitions of a signature are handled up to [`LANES`] at a time
//! as blocks of [`Wide`]s; see [`transpose_blocks`].

use crate::arch::{Kernel, Level, Simd};

/// `ceil(bits / 8)`.
pub fn byte_len(bits: usize) -> usize {
    bits.div_ceil(8)
}

/// Bit `i` of a byte string: `(B[i / 8] >> (i % 8)) & 1`.
pub fn bit(bytes: &[u8], i: usize) -> u8 {
    (bytes[i / 8] >> (i % 8)) & 1
}

/// `pack(s)`: unused high bits of the last byte are zero.
pub fn pack(bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; byte_len(bits.len())];
    for (i, &b) in bits.iter().enumerate() {
        out[i / 8] |= (b & 1) << (i % 8);
    }
    out
}

/// Reads the first `len` bits of `bytes`, ignoring any bits after them.
/// This is how bits are read from hash output.
pub fn unpack(bytes: &[u8], len: usize) -> Vec<u8> {
    (0..len).map(|i| bit(bytes, i)).collect()
}

/// True if the bits of `bytes` after the first `len` are all zero, where
/// `bytes` is a packed field of `byte_len(len)` bytes. Parsers of packed
/// fields in keys and signatures check this after checking the length.
pub fn padding_is_zero(bytes: &[u8], len: usize) -> bool {
    let used = len % 8;
    match bytes.last() {
        Some(&last) if used != 0 => last >> used == 0,
        _ => true,
    }
}

pub(crate) use crate::arch::Wide;

/// A `Wide` of zeros.
pub const ZERO: Wide = [0; 8];

/// Bitwise operations on every word of a [`Wide`], for code outside the
/// kernels (which use [`Simd`]).
pub trait WideOps {
    fn xor(self, other: Self) -> Self;
    fn and(self, other: Self) -> Self;
    fn or(self, other: Self) -> Self;
    fn not(self) -> Self;
}

impl WideOps for Wide {
    fn xor(self, other: Wide) -> Wide {
        std::array::from_fn(|k| self[k] ^ other[k])
    }

    fn and(self, other: Wide) -> Wide {
        std::array::from_fn(|k| self[k] & other[k])
    }

    fn or(self, other: Wide) -> Wide {
        std::array::from_fn(|k| self[k] | other[k])
    }

    fn not(self) -> Wide {
        self.map(|word| !word)
    }
}

/// Words to allocate so that [`aligned`] finds `len` `Wide`s in them.
pub fn aligned_len(len: usize) -> usize {
    8 * len + 7
}

/// `len` `Wide`s inside `words` that start on a 64-byte boundary, so
/// that each lies within one cache line. (`Wide` is a plain array so
/// that a zeroed `Vec<u64>` can hold them: the allocator can hand out
/// zeroed words without writing them, which it cannot do for a type with
/// an alignment of its own.)
pub fn aligned(words: &mut [u64], len: usize) -> &mut [Wide] {
    let skip = (words.as_ptr() as usize).wrapping_neg() % 64 / 8;
    words[skip..skip + 8 * len].as_chunks_mut().0
}

/// Bit strings handled together: 64 groups of the eight in a [`Wide`].
/// String `r`, called lane `r`, is word `r % 8` of group `r / 8`.
pub const LANES: usize = 512;

/// `Wide`s that hold [`LANES`] bit strings of `bits` bits each, in either
/// form described at [`transpose_blocks`]: `bits` rounded up to whole
/// blocks.
pub fn block_words(bits: usize) -> usize {
    64 * bits.div_ceil(64)
}

/// One stage of a transpose of 64×64 bit matrices, one in each word:
/// `x` and `y` are rows `r` and `r + j` with `r & j == 0`, and the stage
/// swaps the off-diagonal `j × j` blocks of every `2j × 2j` block on the
/// diagonal. `mask` selects the low `j` bits of every `2j`.
#[inline(always)]
fn swap_blocks<S: Simd>(s: S, x: S::V, y: S::V, j: u32, mask: u64) -> (S::V, S::V) {
    let t = s.and(s.xor(s.shr(x, j), y), s.splat(mask));
    (s.xor(x, s.shl(t, j)), s.xor(y, t))
}

/// The masks of [`swap_blocks`] for `j` = 1, 2, 4, 8, 16 and 32.
const MASKS: [u64; 6] = [
    0x5555_5555_5555_5555,
    0x3333_3333_3333_3333,
    0x0f0f_0f0f_0f0f_0f0f,
    0x00ff_00ff_00ff_00ff,
    0x0000_ffff_0000_ffff,
    0x0000_0000_ffff_ffff,
];

/// Three stages of a transpose on rows `first`, `first + step`, ...,
/// `first + 7 * step`, held in registers meanwhile: the stages for
/// `j` = `step`, `2 * step` and `4 * step`.
#[inline(always)]
fn swap_three<S: Simd>(s: S, a: &mut [Wide; 64], first: usize, step: usize) {
    let mut v = [s.splat(0); 8];
    for i in 0..8 {
        v[i] = s.load(&a[first + step * i]);
    }
    for stage in 0..3 {
        let dist = 1 << stage;
        let j = (step * dist) as u32;
        for i in 0..8 {
            if i & dist == 0 {
                (v[i], v[i + dist]) =
                    swap_blocks(s, v[i], v[i + dist], j, MASKS[j.ilog2() as usize]);
            }
        }
    }
    for i in 0..8 {
        s.store(&mut a[first + step * i], v[i]);
    }
}

/// Transposes eight 64×64 bit matrices in place, one in each word of the
/// 64 `Wide`s: afterwards bit `c` of `a[r]` is what bit `r` of `a[c]`
/// was. Swaps the off-diagonal blocks of each size from 1 up to 32
/// (Hacker's Delight, section 7-3; the six swaps commute).
#[inline(always)]
fn transpose64<S: Simd>(s: S, a: &mut [Wide; 64]) {
    if S::VECTORS {
        // Sizes 1, 2 and 4 pair rows within a run of eight, and sizes
        // 8, 16 and 32 pair rows eight apart.
        for first in (0..64).step_by(8) {
            swap_three(s, a, first, 1);
        }
        for first in 0..8 {
            swap_three(s, a, first, 8);
        }
    } else {
        swap_in_place::<S, 1>(s, a);
        swap_in_place::<S, 2>(s, a);
        swap_in_place::<S, 4>(s, a);
        swap_in_place::<S, 8>(s, a);
        swap_in_place::<S, 16>(s, a);
        swap_in_place::<S, 32>(s, a);
    }
}

/// The stage of a transpose for `j = J`, a pair of rows at a time.
#[inline(always)]
fn swap_in_place<S: Simd, const J: usize>(s: S, a: &mut [Wide; 64]) {
    for i in 0..64 {
        if i & J == 0 {
            let mask = MASKS[J.ilog2() as usize];
            let (x, y) = swap_blocks(s, s.load(&a[i]), s.load(&a[i + J]), J as u32, mask);
            s.store(&mut a[i], x);
            s.store(&mut a[i + J], y);
        }
    }
}

struct TransposeBlocks<'a>(&'a mut [Wide]);

impl Kernel for TransposeBlocks<'_> {
    type Output = ();

    #[inline(always)]
    fn run<S: Simd>(self, s: S) {
        let (blocks, rest) = self.0.as_chunks_mut::<64>();
        assert!(rest.is_empty(), "whole blocks only");
        for block in blocks {
            transpose64(s, block);
        }
    }
}

/// Converts [`LANES`] bit strings between their two layouts, in place.
/// `words` is a whole number of blocks of 64 `Wide`s, and block `q`
/// covers bits `64q .. 64q + 64` of every string:
///
/// - as *rows*, `words[64q + g]` holds those 64 bits of the eight
///   strings of group `g`, least significant first (so string `r` is the
///   little-endian bytes of word `r % 8` of `words[r / 8]`,
///   `words[64 + r / 8]`, `words[128 + r / 8]`, ...);
/// - *sliced*, `words[64q + b]` holds bit `64q + b` of every string:
///   string `r`'s is bit `r / 8` of word `r % 8`.
///
/// The two are transposes of each other, block by block and word by
/// word, so the same call converts in both directions.
pub fn transpose_blocks(level: Level, words: &mut [Wide]) {
    level.run(TransposeBlocks(words));
}

/// Bytes `start .. start + 8` of `bytes` as a little-endian word, zero
/// past the end of `bytes`.
#[inline(always)]
fn load_le(bytes: &[u8], start: usize) -> u64 {
    match bytes.get(start..start + 8) {
        Some(b) => u64::from_le_bytes(b.try_into().unwrap()),
        None => {
            let mut le = [0u8; 8];
            let tail = &bytes[start.min(bytes.len())..];
            le[..tail.len()].copy_from_slice(tail);
            u64::from_le_bytes(le)
        }
    }
}

/// Writes the low `out.len()` bytes (at most 8) of `word` to `out`,
/// least significant first.
#[inline(always)]
pub fn put_le(out: &mut [u8], word: u64) {
    match <&mut [u8; 8]>::try_from(&mut *out) {
        Ok(out) => *out = word.to_le_bytes(),
        Err(_) => out.copy_from_slice(&word.to_le_bytes()[..out.len()]),
    }
}

/// Stores a packed bit string as each of the first `lanes` lanes of
/// `rows` (in row form), `bytes(r)` as lane `r`. Bits past the end of a
/// string, and the remaining lanes, are set to zero.
pub fn set_rows<'a>(rows: &mut [Wide], lanes: usize, bytes: impl Fn(usize) -> &'a [u8]) {
    let strings: Vec<&[u8]> = (0..lanes).map(bytes).collect();
    for (q, block) in rows.chunks_exact_mut(64).enumerate() {
        block.fill(ZERO);
        for (r, string) in strings.iter().enumerate() {
            block[r / 8][r % 8] = load_le(string, 8 * q);
        }
    }
}

/// Copies the first `out[r].len()` bytes of lane `r` of `rows` (in row
/// form) to `out[r]`, for every `r`. The lengths are equal.
pub fn copy_rows(rows: &[Wide], out: &mut [&mut [u8]]) {
    let len = out.first().map_or(0, |o| o.len());
    assert!(out.iter().all(|o| o.len() == len));
    for (q, block) in rows.chunks_exact(64).enumerate() {
        let (at, n) = (8 * q, len.saturating_sub(8 * q).min(8));
        if n == 0 {
            break;
        }
        for (r, out) in out.iter_mut().enumerate() {
            put_le(&mut out[at..at + n], block[r / 8][r % 8]);
        }
    }
}

/// A mask, for sliced words, of the lanes `r` for which `pick(r)` holds.
pub fn lane_mask(pick: impl Fn(usize) -> bool) -> Wide {
    let mut mask = ZERO;
    for r in (0..LANES).filter(|&r| pick(r)) {
        mask[r % 8] |= 1 << (r / 8);
    }
    mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::bytes;

    /// Lane `r` of `sliced`, bit `i`.
    fn sliced_bit(sliced: &[Wide], i: usize, r: usize) -> u8 {
        ((sliced[i][r % 8] >> (r / 8)) & 1) as u8
    }

    #[test]
    fn rows_and_slices_convert_at_every_level() {
        // 200 bits per lane: three full blocks and a partial one. Every
        // third lane is left empty.
        let len = 200;
        let strings: Vec<Vec<u8>> = (0..LANES)
            .map(|r| match r % 3 {
                0 => vec![0; byte_len(len)],
                _ => pack(&unpack(
                    &bytes(&(r as u16).to_le_bytes(), byte_len(len)),
                    len,
                )),
            })
            .collect();
        // Fewer strings than lanes: the rest must come out empty.
        let given = LANES - 5;
        let mut store = vec![!0u64; aligned_len(block_words(len))];
        let rows = aligned(&mut store, block_words(len));
        assert_eq!((rows.len(), rows.as_ptr() as usize % 64), (256, 0));
        set_rows(rows, given, |r| &strings[r]);
        for level in Level::all() {
            let mut sliced = rows.to_vec();
            transpose_blocks(level, &mut sliced);
            for i in 0..sliced.len() {
                for (r, s) in strings.iter().enumerate() {
                    let want = if i < len && r < given { bit(s, i) } else { 0 };
                    assert_eq!(sliced_bit(&sliced, i, r), want, "bit {i}, lane {r}");
                }
            }
            transpose_blocks(level, &mut sliced);
            assert_eq!(sliced, rows);
        }
        for len in [byte_len(len), 3, 16] {
            let mut out = vec![vec![0xee; len]; given];
            let mut outs: Vec<&mut [u8]> = out.iter_mut().map(|o| &mut o[..]).collect();
            copy_rows(rows, &mut outs);
            for (out, s) in out.iter().zip(&strings) {
                assert_eq!(out[..], s[..len]);
            }
        }
    }

    #[test]
    fn lane_masks_pick_lanes() {
        let mask = lane_mask(|r| r % 5 == 2);
        for r in 0..LANES {
            assert_eq!(sliced_bit(&[mask], 0, r), u8::from(r % 5 == 2));
        }
        assert_eq!(lane_mask(|_| true), [!0; 8]);
        assert_eq!(lane_mask(|r| r < 16), [0b11; 8]);
    }

    #[test]
    fn round_trip_on_odd_lengths() {
        for len in [0usize, 1, 5, 7, 8, 9, 13, 64, 67, 4351] {
            let bits: Vec<u8> = bytes(b"bits", len).iter().map(|b| b & 1).collect();
            let packed = pack(&bits);
            assert_eq!(packed.len(), byte_len(len));
            assert!(padding_is_zero(&packed, len));
            assert_eq!(unpack(&packed, len), bits);
        }
    }

    #[test]
    fn bit_order_is_lsb_first() {
        assert_eq!(pack(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 1]), vec![0x01, 0x02]);
        assert_eq!(unpack(&[0x80], 8), vec![0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn nonzero_padding_is_detected() {
        // 13 bits: bits 5..7 of the second byte are padding.
        let packed = pack(&[1; 13]);
        assert_eq!(packed, vec![0xff, 0x1f]);
        for pad_bit in 5..8 {
            let mut bad = packed.clone();
            bad[1] |= 1 << pad_bit;
            assert!(!padding_is_zero(&bad, 13));
            // Hash-output reading ignores the same bits.
            assert_eq!(unpack(&bad, 13), vec![1; 13]);
        }
        assert!(padding_is_zero(&[0xff; 2], 16));
    }
}
