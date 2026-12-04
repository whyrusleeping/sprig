//! Signing (spec section 9).

use zeroize::Zeroizing;

use crate::bits::{pack, unpack};
use crate::circuit::Circuit;
use crate::encoding::pack_trits;
use crate::keygen::derive;
use crate::mpc::{absorb_d, challenge, signer_commit, signer_eval, signer_tapes, Seed};
use crate::params::{Params, DIGEST_BYTES, SEED_BYTES};
use crate::pipeline;
use crate::xof::{h, Tag, H};
use crate::Error;

/// Longest allowed context string.
pub const MAX_CONTEXT_LEN: usize = 255;

/// `mu = H(MSG, pk || u8(len(ctx)) || ctx || msg, 64)`. The caller has
/// checked `len(ctx) <= 255`.
pub(crate) fn mu(params: &Params, pk: &[u8], msg: &[u8], ctx: &[u8]) -> [u8; DIGEST_BYTES] {
    debug_assert!(ctx.len() <= MAX_CONTEXT_LEN);
    let mut x = H::new(params.param_id(), Tag::Msg);
    x.update(pk);
    x.update(&[ctx.len() as u8]);
    x.update(ctx);
    x.update(msg);
    let mut out = [0u8; DIGEST_BYTES];
    out.copy_from_slice(&x.finish(DIGEST_BYTES));
    out
}

/// The message digest `mu` that a signature over `msg` and `ctx` under
/// `pk` binds to. Exposed for known-answer tests.
pub fn message_digest(
    params: &Params,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<[u8; DIGEST_BYTES], Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    Ok(mu(params, pk, msg, ctx))
}

/// Signs `msg` under context `ctx` with secret key `sk` (the 32-byte
/// `sk_seed`). `rnd` is used exactly as given: pass 32 fresh random bytes,
/// or use [`sign_randomized`]. Fixed `rnd` is for tests only.
pub fn sign(
    params: &Params,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; SEED_BYTES],
) -> Result<Vec<u8>, Error> {
    let sk_seed: Zeroizing<[u8; SEED_BYTES]> =
        Zeroizing::new(sk.try_into().map_err(|_| Error::InvalidSecretKeyLength)?);
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    let derived = derive(params, &sk_seed);
    let w = derived.witness();
    let circuit = Circuit::from_graph(params, &derived.pk[..SEED_BYTES], &derived.graph);
    let y = unpack(&derived.pk[SEED_BYTES..], params.output_bits());
    let mu = mu(params, &derived.pk, msg, ctx);
    prove(params, &sk_seed, &circuit, &y, &w, &mu, rnd, true)
}

/// [`sign`] with `rnd` drawn from the operating system's random generator.
pub fn sign_randomized(
    params: &Params,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut rnd = Zeroizing::new([0u8; SEED_BYTES]);
    getrandom::getrandom(&mut *rnd).map_err(|_| Error::Randomness)?;
    sign(params, sk, msg, ctx, &rnd)
}

/// Signing steps 4–8 for witness `w` and target `y` (bits). With
/// `self_check` off, a wrong witness is not caught at step 5; tests use
/// that to play a cheating signer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove(
    params: &Params,
    sk_seed: &[u8; SEED_BYTES],
    circuit: &Circuit,
    y: &[u8],
    w: &[u8],
    mu: &[u8; DIGEST_BYTES],
    rnd: &[u8; SEED_BYTES],
    self_check: bool,
) -> Result<Vec<u8>, Error> {
    let t = params.repetitions();
    let mut seed_input = Zeroizing::new(Vec::with_capacity(SEED_BYTES + DIGEST_BYTES + SEED_BYTES));
    seed_input.extend_from_slice(sk_seed);
    seed_input.extend_from_slice(mu);
    seed_input.extend_from_slice(rnd);
    let buf = Zeroizing::new(h(
        params.param_id(),
        Tag::SignSeed,
        &seed_input,
        SEED_BYTES + 96 * t,
    ));
    let salt = &buf[..SEED_BYTES];

    let y_packed = pack(y);
    let w_packed = Zeroizing::new(pack(w));
    let seeds = |j: usize| -> [Zeroizing<Seed>; 3] {
        std::array::from_fn(|i| {
            let offset = SEED_BYTES + 96 * j + SEED_BYTES * i;
            let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
            seed.copy_from_slice(&buf[offset..offset + SEED_BYTES]);
            seed
        })
    };
    let mut ch = H::new(params.param_id(), Tag::Challenge);
    ch.update(salt);
    ch.update(mu);
    let mut reps = Vec::with_capacity(t);
    pipeline::run(
        t,
        |j| signer_tapes(params, salt, j, &seeds(j)),
        |_, tapes| signer_eval(params, circuit, &w_packed, &tapes),
        |j, views| signer_commit(params, salt, j, seeds(j), views),
        |rep| {
            if self_check && rep.output() != y_packed {
                return Err(Error::SelfCheckFailed);
            }
            absorb_d(&mut ch, &rep.out, &rep.com);
            reps.push(rep);
            Ok(())
        },
    )?;
    let trits = challenge(ch, t);

    let len: usize = trits.iter().map(|&e| params.response_len(e)).sum();
    let mut sig = Vec::with_capacity(SEED_BYTES + params.chal_len() + len);
    sig.extend_from_slice(salt);
    sig.extend(pack_trits(&trits));
    for (rep, &e) in reps.iter_mut().zip(&trits) {
        rep.write_response(usize::from(e), &mut sig);
        rep.release_opened(usize::from(e));
    }
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify;

    #[test]
    fn wrong_witness_cannot_produce_verifying_signature() {
        for params in [Params::toy(), Params::g256(), Params::ga256().unwrap()] {
            let sk_seed = [9u8; SEED_BYTES];
            let derived = derive(&params, &sk_seed);
            let (circuit, y) = Circuit::for_public_key(&params, &derived.pk);
            let (msg, ctx) = (b"message", b"ctx");
            let mu = mu(&params, &derived.pk, msg, ctx);
            // Flip one bit of x, and on GA-256 also one bit of k.
            let mut flips = vec![3];
            if params.has_aes_leg() {
                flips.push(params.n() + 17);
            }
            for flip in flips {
                let mut w = derived.witness();
                w[flip] ^= 1;
                assert_ne!(circuit.eval(&w), y);
                let rnd = [flip as u8; SEED_BYTES];
                assert_eq!(
                    prove(&params, &sk_seed, &circuit, &y, &w, &mu, &rnd, true),
                    Err(Error::SelfCheckFailed)
                );
                let sig = prove(&params, &sk_seed, &circuit, &y, &w, &mu, &rnd, false).unwrap();
                assert!(
                    !verify(&params, &derived.pk, msg, ctx, &sig),
                    "{}",
                    params.name()
                );
            }
        }
    }
}
