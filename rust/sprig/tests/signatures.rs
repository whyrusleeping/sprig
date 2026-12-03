//! Signature tests of spec section 14, through the public API.

use sprig::{keygen, sign, verify, Error, Params};

/// A small deterministic generator for test inputs (not cryptographic).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Random bytes of a random length below `max`.
    fn bytes_below(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max);
        self.bytes(len)
    }

    fn seed(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
}

fn all_params() -> Vec<Params> {
    vec![Params::toy(), Params::g256(), Params::ga256().unwrap()]
}

struct Fixture {
    params: Params,
    pk: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    sig: Vec<u8>,
}

fn fixture(params: Params, label: u64) -> Fixture {
    let mut rng = Rng(label);
    let (pk, sk) = keygen(&params, &rng.seed());
    let msg = rng.bytes(50);
    let ctx = rng.bytes(7);
    let sig = sign(&params, &*sk, &msg, &ctx, &rng.seed()).unwrap();
    assert!(verify(&params, &pk, &msg, &ctx, &sig));
    Fixture {
        params,
        pk,
        msg,
        ctx,
        sig,
    }
}

impl Fixture {
    fn verifies(&self, sig: &[u8]) -> bool {
        verify(&self.params, &self.pk, &self.msg, &self.ctx, sig)
    }
}

#[test]
fn sign_then_verify_succeeds() {
    let mut rng = Rng(1);
    for params in all_params() {
        let keys = if params.n() == 64 { 8 } else { 2 };
        for _ in 0..keys {
            let (pk, sk) = keygen(&params, &rng.seed());
            assert_eq!(pk.len(), params.public_key_len());
            let msg = rng.bytes_below(300);
            let ctx = rng.bytes_below(256);
            let sig = sign(&params, &*sk, &msg, &ctx, &rng.seed()).unwrap();
            assert!(sig.len() >= params.min_signature_len());
            assert!(sig.len() <= params.max_signature_len());
            assert!(verify(&params, &pk, &msg, &ctx, &sig), "{}", params.name());
        }
    }
}

#[test]
fn randomized_api_round_trips() {
    let params = Params::toy();
    let (pk, sk) = sprig::generate_keypair(&params).unwrap();
    let a = sprig::sign_randomized(&params, &*sk, b"m", b"").unwrap();
    let b = sprig::sign_randomized(&params, &*sk, b"m", b"").unwrap();
    assert_ne!(a, b, "fresh rnd gives a fresh salt");
    assert!(verify(&params, &pk, b"m", b"", &a));
    assert!(verify(&params, &pk, b"m", b"", &b));
}

#[test]
fn signing_is_deterministic_in_rnd() {
    let params = Params::toy();
    let (_, sk) = keygen(&params, &[1; 32]);
    let a = sign(&params, &*sk, b"m", b"c", &[0; 32]).unwrap();
    assert_eq!(a, sign(&params, &*sk, b"m", b"c", &[0; 32]).unwrap());
    assert_ne!(a, sign(&params, &*sk, b"m", b"c", &[1; 32]).unwrap());
}

#[test]
fn every_single_bit_flip_fails_on_toy() {
    let f = fixture(Params::toy(), 2);
    let mut sig = f.sig.clone();
    for bit in 0..8 * sig.len() {
        sig[bit / 8] ^= 1 << (bit % 8);
        assert!(!f.verifies(&sig), "flip of bit {bit} still verifies");
        sig[bit / 8] ^= 1 << (bit % 8);
    }
}

#[test]
fn sampled_bit_flips_fail_on_real_sets() {
    let mut rng = Rng(3);
    for params in [Params::g256(), Params::ga256().unwrap()] {
        let f = fixture(params, 4);
        // The salt, chal, the first response's fields, and random positions.
        let chal_end = 32 + f.params.chal_len();
        let mut bits = vec![0, 8 * 31 + 7, 8 * 32, 8 * chal_end - 1];
        for field_start in [0, 64, 96, 128] {
            bits.push(8 * (chal_end + field_start) + 3);
        }
        bits.extend((0..12).map(|_| rng.below(8 * f.sig.len())));
        bits.push(8 * f.sig.len() - 1);
        for bit in bits {
            let mut sig = f.sig.clone();
            sig[bit / 8] ^= 1 << (bit % 8);
            assert!(
                !f.verifies(&sig),
                "{}: flip of bit {bit} still verifies",
                f.params.name()
            );
        }
    }
}

#[test]
fn wrong_message_context_or_key_fails() {
    for params in all_params() {
        let f = fixture(params, 5);
        let p = &f.params;
        let mut other_msg = f.msg.clone();
        other_msg[0] ^= 1;
        assert!(!verify(p, &f.pk, &other_msg, &f.ctx, &f.sig));
        assert!(!verify(p, &f.pk, &f.msg[1..], &f.ctx, &f.sig));
        assert!(!verify(p, &f.pk, &f.msg, b"other", &f.sig));
        assert!(!verify(p, &f.pk, &f.msg, b"", &f.sig));
        let (other_pk, _) = keygen(p, &[0xee; 32]);
        assert!(!verify(p, &other_pk, &f.msg, &f.ctx, &f.sig));
        let mut flipped_pk = f.pk.clone();
        let last = flipped_pk.len() - 1;
        flipped_pk[last] ^= 0x80;
        assert!(!verify(p, &flipped_pk, &f.msg, &f.ctx, &f.sig));
        assert!(!verify(p, &f.pk[1..], &f.msg, &f.ctx, &f.sig));
    }
}

#[test]
fn malformed_lengths_fail() {
    for params in all_params() {
        let f = fixture(params, 6);
        let n = f.sig.len();
        assert!(!f.verifies(&[]));
        for cut in [1, 2, 63, 64, n - 32] {
            assert!(!f.verifies(&f.sig[..n - cut]), "truncated by {cut}");
        }
        for extra in [1, 8, 64] {
            let mut sig = f.sig.clone();
            sig.extend(vec![0; extra]);
            assert!(!f.verifies(&sig), "extended by {extra}");
        }
    }
}

#[test]
fn trit_of_value_three_fails() {
    for params in all_params() {
        let f = fixture(params, 7);
        let t = f.params.repetitions();
        for j in [0, 1, t - 1] {
            let mut sig = f.sig.clone();
            sig[32 + 2 * j / 8] |= 3 << (2 * j % 8);
            assert!(!f.verifies(&sig), "trit {j} set to 3");
        }
    }
}

#[test]
fn nonzero_chal_padding_fails() {
    for params in [Params::g256(), Params::ga256().unwrap()] {
        let f = fixture(params, 8);
        let last = 32 + f.params.chal_len() - 1;
        // 2T = 876 bits: bits 4..7 of the last chal byte are padding.
        for bit in 4..8 {
            let mut sig = f.sig.clone();
            sig[last] |= 1 << bit;
            assert!(!f.verifies(&sig), "padding bit {bit}");
        }
    }
}

#[test]
fn context_of_256_bytes_is_rejected() {
    for params in all_params() {
        let f = fixture(params, 9);
        let (_, sk) = keygen(&f.params, &[3; 32]);
        let long = vec![0u8; 256];
        assert_eq!(
            sign(&f.params, &*sk, b"m", &long, &[0; 32]),
            Err(Error::ContextTooLong)
        );
        assert!(!verify(&f.params, &f.pk, &f.msg, &long, &f.sig));
        assert_eq!(
            sprig::message_digest(&f.params, &f.pk, b"m", &long),
            Err(Error::ContextTooLong)
        );
    }
}

#[test]
fn secret_key_of_wrong_length_is_rejected() {
    let params = Params::toy();
    for len in [0, 31, 33] {
        assert_eq!(
            sign(&params, &vec![0; len], b"m", b"", &[0; 32]),
            Err(Error::InvalidSecretKeyLength)
        );
    }
}

/// Arbitrary `pk`, `ctx` and `sig` bytes, plus mutations of a valid
/// signature that keep its length or its trits. Must never panic.
#[test]
fn fuzz_verify() {
    let mut rng = Rng(10);
    for params in all_params() {
        let f = fixture(params, 11);
        let p = &f.params;
        let rounds = if p.n() == 64 { 3000 } else { 40 };
        for _ in 0..rounds {
            let sig = match rng.below(4) {
                0 => rng.bytes_below(f.sig.len() + 200),
                1 => {
                    // Valid salt and chal, random responses of a random length.
                    let mut s = f.sig[..32 + p.chal_len()].to_vec();
                    let len = rng.below(f.sig.len() + 200);
                    s.extend(rng.bytes(len));
                    s
                }
                2 => {
                    // Exact length, random bytes after the chal.
                    let mut s = f.sig.clone();
                    let len = s.len();
                    s[32 + p.chal_len()..].copy_from_slice(&rng.bytes(len - 32 - p.chal_len()));
                    s
                }
                _ => {
                    // A few random byte changes anywhere.
                    let mut s = f.sig.clone();
                    for _ in 0..1 + rng.below(4) {
                        let at = rng.below(s.len());
                        s[at] = rng.next() as u8;
                    }
                    if s == f.sig {
                        continue;
                    }
                    s
                }
            };
            let pk = if rng.below(4) == 0 {
                rng.bytes_below(2 * p.public_key_len())
            } else {
                f.pk.clone()
            };
            let ctx = rng.bytes_below(300);
            assert!(!verify(p, &pk, &f.msg, &ctx, &sig));
        }
        // An arbitrary but well-formed pk with the real signature.
        let pk = rng.bytes(p.public_key_len());
        assert!(!verify(p, &pk, &f.msg, &f.ctx, &f.sig));
    }
}
