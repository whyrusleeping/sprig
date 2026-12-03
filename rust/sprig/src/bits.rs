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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::bytes;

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
