//! Bit strings (spec section 3).
//!
//! Inside the crate a bit string is a slice with one bit per byte (each 0
//! or 1). `pack` turns it into the least-significant-bit-first byte form.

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

/// Transposes a 64×64 bit matrix in place: afterwards bit `c` of `a[r]`
/// is what bit `r` of `a[c]` was. Swaps the off-diagonal blocks of each
/// size from 32 down to 1 (Hacker's Delight, section 7-3).
pub fn transpose64(a: &mut [u64; 64]) {
    swap_blocks::<32>(a, 0x0000_0000_ffff_ffff);
    swap_blocks::<16>(a, 0x0000_ffff_0000_ffff);
    swap_blocks::<8>(a, 0x00ff_00ff_00ff_00ff);
    swap_blocks::<4>(a, 0x0f0f_0f0f_0f0f_0f0f);
    swap_blocks::<2>(a, 0x3333_3333_3333_3333);
    swap_blocks::<1>(a, 0x5555_5555_5555_5555);
}

/// One stage of [`transpose64`]: in every `2J × 2J` block on the
/// diagonal, swaps the top-right and bottom-left `J × J` blocks. `m`
/// selects the low `J` bits of every `2J`.
#[inline(always)]
fn swap_blocks<const J: usize>(a: &mut [u64; 64], m: u64) {
    for pair in a.chunks_exact_mut(2 * J) {
        let (lo, hi) = pair.split_at_mut(J);
        for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
            let t = ((*x >> J) ^ *y) & m;
            *x ^= t << J;
            *y ^= t;
        }
    }
}

/// Bytes `start .. start + 8` of `row` as a little-endian word, zero past
/// the end of `row`.
#[inline(always)]
fn load_le(row: &[u8], start: usize) -> u64 {
    match row.get(start..start + 8) {
        Some(b) => u64::from_le_bytes(b.try_into().unwrap()),
        None => {
            let mut le = [0u8; 8];
            let tail = &row[start.min(row.len())..];
            le[..tail.len()].copy_from_slice(tail);
            u64::from_le_bytes(le)
        }
    }
}

/// Bit-slices up to 64 packed bit strings: bit `r` of `out[i]` is bit `i`
/// of `rows[r]`, for `i < out.len()`. Each row has at least
/// `byte_len(out.len())` bytes; later bits are ignored. Lanes without a
/// row are zero.
pub fn rows_to_lanes(rows: &[&[u8]], out: &mut [u64]) {
    assert!(rows.len() <= 64);
    let bytes = byte_len(out.len());
    let rows: Vec<&[u8]> = rows.iter().map(|r| &r[..bytes]).collect();
    let mut block = zeroize::Zeroizing::new([0u64; 64]);
    for (c, words) in out.chunks_mut(64).enumerate() {
        for (slot, row) in block.iter_mut().zip(&rows) {
            *slot = load_le(row, 8 * c);
        }
        block[rows.len()..].fill(0);
        transpose64(&mut block);
        words.copy_from_slice(&block[..words.len()]);
    }
}

/// The inverse of [`rows_to_lanes`]: writes bit `i` of row `r` from bit
/// `r` of `words[i]` into each of `rows`, which are `byte_len(words.len())`
/// bytes long. Padding bits come out zero.
pub fn lanes_to_rows(words: &[u64], rows: &mut [&mut [u8]]) {
    assert!(rows.len() <= 64);
    let bytes = byte_len(words.len());
    let mut block = zeroize::Zeroizing::new([0u64; 64]);
    for (c, chunk) in words.chunks(64).enumerate() {
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()..].fill(0);
        transpose64(&mut block);
        let start = 8 * c;
        for (row, word) in rows.iter_mut().zip(block.iter()) {
            let row = &mut row[..bytes];
            match row.get_mut(start..start + 8) {
                Some(dst) => dst.copy_from_slice(&word.to_le_bytes()),
                None => row[start..].copy_from_slice(&word.to_le_bytes()[..bytes - start]),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::bytes;

    #[test]
    fn transpose64_matches_definition() {
        let src: [u64; 64] = std::array::from_fn(|i| {
            u64::from_le_bytes(bytes(&[b't', i as u8], 8).try_into().unwrap())
        });
        let mut a = src;
        transpose64(&mut a);
        for (r, row) in a.iter().enumerate() {
            for (c, col) in src.iter().enumerate() {
                assert_eq!((row >> c) & 1, (col >> r) & 1);
            }
        }
    }

    #[test]
    fn lanes_round_trip_on_partial_blocks() {
        for (lanes, len) in [(1usize, 8usize), (5, 13), (64, 64), (37, 4351), (64, 200)] {
            let rows: Vec<Vec<u8>> = (0..lanes)
                .map(|r| pack(&unpack(&bytes(&[b'r', r as u8], byte_len(len)), len)))
                .collect();
            let refs: Vec<&[u8]> = rows.iter().map(|r| &r[..]).collect();
            let mut words = vec![0u64; len];
            rows_to_lanes(&refs, &mut words);
            for (i, w) in words.iter().enumerate() {
                for r in 0..64 {
                    let want = rows.get(r).map_or(0, |row| bit(row, i));
                    assert_eq!(
                        ((w >> r) & 1) as u8,
                        want,
                        "lanes {lanes}, bit {i}, row {r}"
                    );
                }
            }
            let mut back = vec![vec![0xffu8; byte_len(len)]; lanes];
            let mut back_refs: Vec<&mut [u8]> = back.iter_mut().map(|r| &mut r[..]).collect();
            lanes_to_rows(&words, &mut back_refs);
            assert_eq!(back, rows);
        }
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
