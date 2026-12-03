//! Deterministic test inputs.

use sha3::digest::{ExtendableOutput, Update, XofReader};

/// `len` pseudorandom bytes determined by `label`.
pub(crate) fn bytes(label: &[u8], len: usize) -> Vec<u8> {
    let mut h = sha3::Shake128::default();
    h.update(b"sprig test input");
    h.update(label);
    let mut out = vec![0u8; len];
    h.finalize_xof().read(&mut out);
    out
}

/// `len` pseudorandom bits, one per byte.
pub(crate) fn random_bits(label: &[u8], len: usize) -> Vec<u8> {
    bytes(label, len).iter().map(|b| b & 1).collect()
}

pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
