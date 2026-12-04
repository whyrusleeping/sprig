//! Sprig v0: an experimental post-quantum signature scheme.
//!
//! **Nobody has reviewed this scheme. Do not use it to protect anything.**
//!
//! This is the reference implementation of `spec.md` at the repository
//! root. It favours being readable and checkable, and is fast where that
//! costs little clarity. Nearly all of the scheme's cost is SHAKE256, so
//! the implementation is arranged around running eight SHAKE256
//! computations side by side (`keccak`): repetitions are
//! handled up to 512 at a time, with the same eight-word vectors carrying
//! the tapes, the circuit evaluation and the views (`mpc`). The vector
//! code for x86-64 is chosen when the program runs and lives in `arch`,
//! the one module that may use `unsafe`; other CPUs run portable code.
//! With the `parallel` feature, signing and verification use a thread
//! per party. The public API is spec section 13:
//!
//! ```
//! let params = sprig::Params::toy();
//! let (pk, sk) = sprig::keygen(&params, &[7u8; 32]);
//! let sig = sprig::sign(&params, &*sk, b"msg", b"ctx", &[0u8; 32]).unwrap();
//! assert!(sprig::verify(&params, &pk, b"msg", b"ctx", &sig));
//! ```

#![deny(unsafe_code)]

mod aes_circuit;
#[allow(unsafe_code)]
mod arch;
mod bits;
mod circuit;
mod encoding;
mod graph;
mod keccak;
mod keygen;
mod mpc;
mod params;
mod sign;
mod threads;
mod verify;
mod xof;

#[cfg(test)]
mod test_util;

pub use aes_circuit::{AES_CIRCUIT_AND_GATES, AES_CIRCUIT_SHA256};
pub use keygen::{generate_keypair, keygen};
pub use params::{Params, DIGEST_BYTES, SEED_BYTES};
pub use sign::{message_digest, sign, sign_randomized, MAX_CONTEXT_LEN};
pub use verify::verify;

/// Errors from parameter construction, key generation and signing.
/// Verification reports only true or false.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// `sk` is not 32 bytes.
    InvalidSecretKeyLength,
    /// `ctx` is longer than 255 bytes.
    ContextTooLong,
    /// The repetitions' output shares did not XOR to the public key's
    /// image. Indicates a bug; no signature is produced.
    SelfCheckFailed,
    /// The AES circuit file failed validation, so GA-256 parameters could
    /// not be constructed.
    InvalidAesCircuit(String),
    /// The operating system's random generator failed.
    Randomness,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidSecretKeyLength => write!(f, "secret key must be 32 bytes"),
            Error::ContextTooLong => write!(f, "context must be at most 255 bytes"),
            Error::SelfCheckFailed => write!(
                f,
                "internal error: output shares do not match the public key"
            ),
            Error::InvalidAesCircuit(why) => write!(f, "invalid AES circuit file: {why}"),
            Error::Randomness => write!(f, "operating system random generator failed"),
        }
    }
}

impl std::error::Error for Error {}
