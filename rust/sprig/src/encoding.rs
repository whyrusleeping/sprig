//! Signature encoding and parsing (spec section 11).

use crate::bits::{byte_len, padding_is_zero};
use crate::mpc::Opening;
use crate::params::{Params, DIGEST_BYTES, SEED_BYTES};

/// Packs trits into `chal`: trit `j` in bits `2j` and `2j+1`.
pub(crate) fn pack_trits(trits: &[u8]) -> Vec<u8> {
    let mut chal = vec![0u8; byte_len(2 * trits.len())];
    for (j, &e) in trits.iter().enumerate() {
        chal[2 * j / 8] |= e << (2 * j % 8);
    }
    chal
}

/// A signature split into fields, borrowing from the input.
pub(crate) struct ParsedSignature<'a> {
    pub salt: &'a [u8],
    pub trits: Vec<u8>,
    pub openings: Vec<Opening<'a>>,
}

/// Splits `n` bytes off the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if rest.len() < n {
        return None;
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Some(head)
}

/// Parses `sig`, applying the checks of section 11 in order. Returns
/// `None` at the first failure. Every length is checked before any
/// response is read, and allocation is bounded by `T`.
pub(crate) fn parse_signature<'a>(params: &Params, sig: &'a [u8]) -> Option<ParsedSignature<'a>> {
    let t = params.repetitions();
    let mut rest = sig;

    // 1. Long enough for salt and chal.
    let salt = take(&mut rest, SEED_BYTES)?;
    let chal = take(&mut rest, params.chal_len())?;

    // 2. No trit is 3.
    let trits: Vec<u8> = (0..t)
        .map(|j| (chal[2 * j / 8] >> (2 * j % 8)) & 3)
        .collect();
    if trits.contains(&3) {
        return None;
    }

    // 3. Padding bits of chal are zero.
    if !padding_is_zero(chal, 2 * t) {
        return None;
    }

    // 4. Exact total length.
    let responses_len: usize = trits.iter().map(|&e| params.response_len(e)).sum();
    if rest.len() != responses_len {
        return None;
    }

    // 5. Padding bits of every t and w2 are zero.
    let t_len = byte_len(params.and_gates());
    let w2_len = byte_len(params.witness_bits());
    let mut openings = Vec::with_capacity(t);
    for &e in &trits {
        let com_hidden: [u8; DIGEST_BYTES] = take(&mut rest, DIGEST_BYTES)?.try_into().ok()?;
        let seed_e = take(&mut rest, SEED_BYTES)?;
        let seed_next = take(&mut rest, SEED_BYTES)?;
        let t_next = take(&mut rest, t_len)?;
        if !padding_is_zero(t_next, params.and_gates()) {
            return None;
        }
        let w2 = if e != 0 {
            let w2 = take(&mut rest, w2_len)?;
            if !padding_is_zero(w2, params.witness_bits()) {
                return None;
            }
            Some(w2)
        } else {
            None
        };
        openings.push(Opening {
            e: usize::from(e),
            com_hidden,
            seed_e,
            seed_next,
            t_next,
            w2,
        });
    }
    Some(ParsedSignature {
        salt,
        trits,
        openings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trit_packing_layout() {
        assert_eq!(pack_trits(&[1, 2, 0, 1, 2]), vec![0b0100_1001, 0b0000_0010]);
    }
}
