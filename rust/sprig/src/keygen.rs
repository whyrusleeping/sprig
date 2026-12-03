//! Key generation (spec section 8).

use zeroize::Zeroizing;

use crate::aes_circuit;
use crate::bits::{bit, pack, unpack};
use crate::graph;
use crate::params::{Params, SEED_BYTES};
use crate::xof::{h, Tag};
use crate::Error;

/// The output of `derive(sk_seed)`.
pub(crate) struct Derived {
    pub x: Zeroizing<Vec<u8>>,
    /// The AES key as bytes; empty without the AES leg.
    pub k: Zeroizing<Vec<u8>>,
    pub pk: Vec<u8>,
}

impl Derived {
    /// `w = x || k` as bits.
    pub fn witness(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Zeroizing::new(self.x.to_vec());
        w.extend((0..8 * self.k.len()).map(|i| bit(&self.k, i)));
        w
    }
}

/// `derive(sk_seed)`. `gseed` is the first 32 bytes of `pk`.
pub(crate) fn derive(params: &Params, sk_seed: &[u8; SEED_BYTES]) -> Derived {
    let n_bytes = params.n() / 8;
    let k_len = if params.has_aes_leg() { 32 } else { 0 };
    let buf = Zeroizing::new(h(
        params.param_id(),
        Tag::Keygen,
        sk_seed,
        SEED_BYTES + n_bytes + k_len,
    ));
    let gseed = &buf[..SEED_BYTES];
    let x = Zeroizing::new(unpack(&buf[SEED_BYTES..SEED_BYTES + n_bytes], params.n()));
    let k = Zeroizing::new(buf[SEED_BYTES + n_bytes..].to_vec());

    let graph = graph::derive(params, gseed);
    let mut pk = gseed.to_vec();
    pk.extend(pack(&graph::eval(&graph, &x)));
    if let Some(aes) = params.aes_circuit() {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&k);
        pk.extend(aes.eval(&key, &aes_circuit::plaintexts(params, gseed)));
    }
    Derived { x, k, pk }
}

/// Derives the key pair for `sk_seed`. Returns `(pk, sk)` with
/// `sk = sk_seed`.
pub fn keygen(
    params: &Params,
    sk_seed: &[u8; SEED_BYTES],
) -> (Vec<u8>, Zeroizing<[u8; SEED_BYTES]>) {
    (derive(params, sk_seed).pk, Zeroizing::new(*sk_seed))
}

/// Draws `sk_seed` from the operating system's random generator and
/// derives a key pair.
pub fn generate_keypair(params: &Params) -> Result<(Vec<u8>, Zeroizing<[u8; SEED_BYTES]>), Error> {
    let mut sk_seed = Zeroizing::new([0u8; SEED_BYTES]);
    getrandom::getrandom(&mut *sk_seed).map_err(|_| Error::Randomness)?;
    Ok(keygen(params, &sk_seed))
}
