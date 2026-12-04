//! Verification (spec section 10).

use crate::arch::Level;
use crate::bits::pack;
use crate::circuit::Circuit;
use crate::encoding::parse_signature;
use crate::mpc::{challenge, Context, Verifier};
use crate::params::Params;
use crate::sign::{mu, MAX_CONTEXT_LEN};
use crate::threads::join_all;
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
    let y_packed = pack(&y);
    let mu = mu(params, pk, msg, ctx);

    let verifier = &Verifier {
        cx: Context {
            params,
            circuit: &circuit,
            salt: parsed.salt,
            level: Level::detect(),
        },
        openings,
        y: &y_packed,
    };
    let mut words = vec![0u64; verifier.buffer_words()];
    let mut shares = vec![0u8; verifier.share_bytes()];
    let mut ch = H::new(params.param_id(), Tag::Challenge);
    ch.update(parsed.salt);
    ch.update(&mu);
    for slots in verifier.buffers(&mut words, &mut shares) {
        let threads = verifier.cx.worth_a_thread(slots[0].span);
        let mut slots = join_all(threads, slots.map(|slot| move || verifier.tapes(slot)));
        verifier.eval(&mut slots);
        let slots = join_all(threads, slots.map(|slot| move || verifier.finish(slot)));
        verifier.absorb(&slots, &mut ch);
    }
    challenge(ch, params.repetitions()) == parsed.trits
}
