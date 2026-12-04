//! Verification (spec section 10).

use crate::bits::pack;
use crate::circuit::Circuit;
use crate::encoding::parse_signature;
use crate::mpc::{absorb_d, challenge, verifier_eval, verifier_finish, verifier_tapes};
use crate::params::Params;
use crate::pipeline;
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
    // The parser gives `w2` exactly when party 2 is opened (`e != 0`);
    // recomputation relies on it.
    let openings = &parsed.openings;
    if openings.iter().any(|o| (o.e != 0) != o.w2.is_some()) {
        return false;
    }
    let (circuit, y) = Circuit::for_public_key(params, pk);
    let y = pack(&y);
    let mu = mu(params, pk, msg, ctx);

    let mut ch = H::new(params.param_id(), Tag::Challenge);
    ch.update(parsed.salt);
    ch.update(&mu);
    let salt = parsed.salt;
    let absorbed: Result<(), ()> = pipeline::run(
        params.repetitions(),
        |j| verifier_tapes(params, salt, j, &openings[j]),
        |j0, tapes| verifier_eval(params, &circuit, &openings[j0..j0 + tapes.len()], &tapes),
        |j, views| verifier_finish(params, &y, salt, j, &openings[j], views),
        |r| {
            absorb_d(&mut ch, &r.out, &r.com);
            Ok(())
        },
    );
    absorbed.is_ok() && challenge(ch, params.repetitions()) == parsed.trits
}
