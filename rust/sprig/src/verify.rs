//! Verification (spec section 10).

use crate::circuit::Circuit;
use crate::encoding::parse_signature;
use crate::mpc::{absorb_d, challenge, recompute};
use crate::params::Params;
use crate::sign::{mu, MAX_CONTEXT_LEN};
use crate::xof::{Tag, H};

/// Returns true if `sig` is a valid signature on `msg` under context `ctx`
/// and public key `pk`. Returns false on every malformed input.
pub fn verify(params: &Params, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > MAX_CONTEXT_LEN || pk.len() != params.public_key_len() {
        return false;
    }
    // Parsing first only changes how fast a malformed signature is
    // rejected, not the result.
    let Some(parsed) = parse_signature(params, sig) else {
        return false;
    };
    let (circuit, y) = Circuit::for_public_key(params, pk);
    let mu = mu(params, pk, msg, ctx);

    let mut ch = H::new(params.param_id(), Tag::Challenge);
    ch.update(parsed.salt);
    ch.update(&mu);
    for (j, opening) in parsed.openings.iter().enumerate() {
        let Some(r) = recompute(params, &circuit, &y, parsed.salt, j, opening) else {
            return false;
        };
        absorb_d(&mut ch, &r.out, &r.com);
    }
    challenge(ch, params.repetitions()) == parsed.trits
}
