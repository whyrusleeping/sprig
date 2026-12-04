//! Parameter sets (spec section 4).

use std::sync::Arc;

use crate::aes_circuit::{AesCircuit, AES_CIRCUIT_FILE};
use crate::bits::byte_len;
use crate::circuit::AesPart;
use crate::Error;

/// Length of seeds, salts and `sk` in bytes.
pub const SEED_BYTES: usize = 32;
/// Length of `mu` and of commitments in bytes.
pub const DIGEST_BYTES: usize = 64;
/// Bits of `k`, of `P0 || P1` and of `yA` when the AES leg is present.
pub(crate) const AES_BITS: usize = 256;

/// A Sprig parameter set. GA-256 holds the validated AES circuit.
#[derive(Clone)]
pub struct Params {
    name: &'static str,
    param_id: u8,
    n: usize,
    m: usize,
    t: usize,
    aes: Option<Arc<AesCircuit>>,
    /// `aes` with its wires assigned to this set's slots.
    aes_part: Option<Arc<AesPart>>,
}

impl std::fmt::Debug for Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Params")
            .field("name", &self.name)
            .field("param_id", &self.param_id)
            .field("n", &self.n)
            .field("m", &self.m)
            .field("t", &self.t)
            .field("aes_leg", &self.aes.is_some())
            .finish()
    }
}

impl Params {
    /// The toy set, for tests only. It has no security.
    pub fn toy() -> Self {
        Self::build("toy", 0x00, 64, 64, 16, None)
    }

    /// G-256: Goldreich leg only.
    pub fn g256() -> Self {
        Self::build("G-256", 0x01, 4096, 4096, 438, None)
    }

    /// GA-256: Goldreich and AES-256 legs, using the AES circuit file
    /// embedded at build time. Fails if that file does not have the
    /// recorded digest and AND count.
    pub fn ga256() -> Result<Self, Error> {
        Self::ga256_with_circuit_file(AES_CIRCUIT_FILE)
    }

    /// GA-256 with the AES circuit read from the given file bytes, which
    /// must have the digest and AND count recorded in spec section 6.2.
    pub fn ga256_with_circuit_file(file: &[u8]) -> Result<Self, Error> {
        let circuit = AesCircuit::load(file)?;
        Ok(Self::build(
            "GA-256",
            0x02,
            4096,
            4096,
            438,
            Some(Arc::new(circuit)),
        ))
    }

    fn build(
        name: &'static str,
        param_id: u8,
        n: usize,
        m: usize,
        t: usize,
        aes: Option<Arc<AesCircuit>>,
    ) -> Self {
        assert!(n.is_power_of_two() && (8..=65_536).contains(&n));
        assert!(m > 0 && m % 8 == 0);
        assert!((1..=65_535).contains(&t));
        // A limit of this implementation, not of the specification, which
        // every set above meets: `mpc` handles tapes in 64-bit words and
        // wants `r_i`, which follows the `W` bits of `in_i`, to start on
        // one.
        assert!(n >= 64);
        let aes_part = aes.as_ref().map(|c| Arc::new(AesPart::new(c, n)));
        Params {
            name,
            param_id,
            n,
            m,
            t,
            aes,
            aes_part,
        }
    }

    /// This set with `t` repetitions, so that tests can run a few chunks.
    #[cfg(test)]
    pub(crate) fn with_repetitions(&self, t: usize) -> Self {
        Params { t, ..self.clone() }
    }

    /// `"toy"`, `"G-256"` or `"GA-256"`.
    pub fn name(&self) -> &'static str {
        self.name
    }

    pub fn param_id(&self) -> u8 {
        self.param_id
    }

    /// Input bits of `G`.
    pub fn n(&self) -> usize {
        self.n
    }

    /// Output bits of `G`.
    pub fn m(&self) -> usize {
        self.m
    }

    /// `T`, the number of parallel repetitions.
    pub fn repetitions(&self) -> usize {
        self.t
    }

    pub fn has_aes_leg(&self) -> bool {
        self.aes.is_some()
    }

    pub(crate) fn aes_circuit(&self) -> Option<&AesCircuit> {
        self.aes.as_deref()
    }

    pub(crate) fn aes_part(&self) -> Option<&AesPart> {
        self.aes_part.as_deref()
    }

    fn aes_bits(&self) -> usize {
        if self.aes.is_some() {
            AES_BITS
        } else {
            0
        }
    }

    /// `W`, witness bits.
    pub fn witness_bits(&self) -> usize {
        self.n + self.aes_bits()
    }

    /// `P`, public-input bits.
    pub fn public_bits(&self) -> usize {
        self.aes_bits()
    }

    /// `A`, AND gates.
    pub fn and_gates(&self) -> usize {
        self.m + self.aes.as_ref().map_or(0, |c| c.and_count())
    }

    /// `O`, output bits.
    pub fn output_bits(&self) -> usize {
        self.m + self.aes_bits()
    }

    /// Public key length: `32 + m/8`, plus 32 with the AES leg.
    pub fn public_key_len(&self) -> usize {
        SEED_BYTES + self.m / 8 + self.aes_bits() / 8
    }

    /// Length of the packed challenge field `chal`: `ceil(2T/8)`.
    pub fn chal_len(&self) -> usize {
        byte_len(2 * self.t)
    }

    /// `len(z_j)` for challenge trit `e`.
    pub fn response_len(&self, e: u8) -> usize {
        let w2 = if e != 0 {
            byte_len(self.witness_bits())
        } else {
            0
        };
        DIGEST_BYTES + 2 * SEED_BYTES + byte_len(self.and_gates()) + w2
    }

    /// Shortest possible signature (every trit 0).
    pub fn min_signature_len(&self) -> usize {
        SEED_BYTES + self.chal_len() + self.t * self.response_len(0)
    }

    /// Longest possible signature (no trit 0).
    pub fn max_signature_len(&self) -> usize {
        SEED_BYTES + self.chal_len() + self.t * self.response_len(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The size tables of spec sections 2, 4 and 11.
    #[test]
    fn sizes_match_spec_tables() {
        let ga = Params::ga256().unwrap();
        let rows = [
            (
                Params::toy(),
                [64, 0, 64, 64, 40, 4, 136, 144, 2_212, 2_340],
            ),
            (
                Params::g256(),
                [4096, 0, 4096, 4096, 544, 110, 640, 1_152, 280_462, 504_718],
            ),
            (
                ga,
                [
                    4352, 256, 20_096, 4352, 576, 110, 2_640, 3_184, 1_156_462, 1_394_734,
                ],
            ),
        ];
        for (p, want) in rows {
            let got = [
                p.witness_bits(),
                p.public_bits(),
                p.and_gates(),
                p.output_bits(),
                p.public_key_len(),
                p.chal_len(),
                p.response_len(0),
                p.response_len(1),
                p.min_signature_len(),
                p.max_signature_len(),
            ];
            assert_eq!(got, want, "{}", p.name());
        }
    }
}
