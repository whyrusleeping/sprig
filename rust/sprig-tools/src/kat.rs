//! Known-answer vectors (spec section 14).

use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sprig::Params;

const MSG_LENS: [usize; 10] = [0, 1, 31, 32, 33, 100, 255, 1000, 4096, 10000];
const CTX_LENS: [usize; 10] = [0, 0, 1, 0, 255, 16, 0, 32, 1, 255];

/// File name under `kat/` for a parameter set.
pub fn file_name(params: &Params) -> &'static str {
    match params.param_id() {
        0 => "toy.json",
        1 => "g256.json",
        2 => "ga256.json",
        _ => unreachable!("unknown parameter set"),
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// One vector's inputs: `SHAKE256("SPRIG-v0-KAT" || u8(param_id) || u8(v))`
/// split as `sk_seed || msg || ctx`.
pub fn inputs(params: &Params, v: usize) -> ([u8; 32], Vec<u8>, Vec<u8>) {
    let (msg_len, ctx_len) = (MSG_LENS[v], CTX_LENS[v]);
    let mut h = sha3::Shake256::default();
    h.update(b"SPRIG-v0-KAT");
    h.update(&[params.param_id(), v as u8]);
    let mut buf = vec![0u8; 32 + msg_len + ctx_len];
    h.finalize_xof().read(&mut buf);
    let sk_seed = buf[..32].try_into().unwrap();
    let msg = buf[32..32 + msg_len].to_vec();
    let ctx = buf[32 + msg_len..].to_vec();
    (sk_seed, msg, ctx)
}

/// The JSON text of the known-answer file for `params`.
pub fn generate(params: &Params) -> String {
    let aes_digest = if params.has_aes_leg() {
        format!("\"{}\"", sprig::AES_CIRCUIT_SHA256)
    } else {
        "null".to_string()
    };
    let mut s = String::new();
    writeln!(s, "{{").unwrap();
    writeln!(s, "  \"scheme\": \"sprig-v0\",").unwrap();
    writeln!(s, "  \"param_set\": \"{}\",", params.name()).unwrap();
    writeln!(s, "  \"param_id\": {},", params.param_id()).unwrap();
    writeln!(s, "  \"aes_circuit_sha256\": {aes_digest},").unwrap();
    writeln!(s, "  \"vectors\": [").unwrap();
    for v in 0..10 {
        let (sk_seed, msg, ctx) = inputs(params, v);
        let rnd = [0u8; 32];
        let (pk, sk) = sprig::keygen(params, &sk_seed);
        let mu = sprig::message_digest(params, &pk, &msg, &ctx).unwrap();
        let sig = sprig::sign(params, &*sk, &msg, &ctx, &rnd).unwrap();
        assert!(
            sprig::verify(params, &pk, &msg, &ctx, &sig),
            "KAT {v} does not verify"
        );
        let salt = &sig[..32];
        let chal = &sig[32..32 + params.chal_len()];

        let fields = [
            ("index", v.to_string()),
            ("sk_seed", format!("\"{}\"", hex(&sk_seed))),
            ("msg", format!("\"{}\"", hex(&msg))),
            ("ctx", format!("\"{}\"", hex(&ctx))),
            ("rnd", format!("\"{}\"", hex(&rnd))),
            ("pk", format!("\"{}\"", hex(&pk))),
            ("mu", format!("\"{}\"", hex(&mu))),
            ("salt", format!("\"{}\"", hex(salt))),
            ("chal", format!("\"{}\"", hex(chal))),
            ("sig_len", sig.len().to_string()),
            ("sig_sha256", format!("\"{}\"", hex(&Sha256::digest(&sig)))),
        ];
        writeln!(s, "    {{").unwrap();
        for (i, (key, value)) in fields.iter().enumerate() {
            let comma = if i + 1 < fields.len() { "," } else { "" };
            writeln!(s, "      \"{key}\": {value}{comma}").unwrap();
        }
        writeln!(s, "    }}{}", if v < 9 { "," } else { "" }).unwrap();
    }
    writeln!(s, "  ]").unwrap();
    writeln!(s, "}}").unwrap();
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published vectors match this implementation, compared as parsed
    /// JSON values (spec section 14).
    fn check(params: Params) {
        let path = format!(
            "{}/../../kat/{}",
            env!("CARGO_MANIFEST_DIR"),
            file_name(&params)
        );
        let published = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let published: serde_json::Value = serde_json::from_str(&published).unwrap();
        let generated: serde_json::Value = serde_json::from_str(&generate(&params)).unwrap();
        assert!(
            published == generated,
            "{path} differs from this implementation"
        );
    }

    #[test]
    fn toy_vectors() {
        check(Params::toy());
    }

    #[test]
    fn g256_vectors() {
        check(Params::g256());
    }

    #[test]
    fn ga256_vectors() {
        check(Params::ga256().unwrap());
    }
}
