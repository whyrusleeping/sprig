# Sprig v0 in Python

This is Sprig's second, clean-room implementation, written from `spec.md` and
using the frozen AES circuit. It supports `toy`, `G-256`, and `GA-256`.

From the repository root, run the tests with Python 3.10+:

```sh
cd python
python3 -m pip install -e .
python3 -m unittest
```

The API is `Params(name, aes_path=None)`, `keygen(params, sk_seed)`,
`sign(params, sk, msg, ctx, rnd)`, and `verify(params, pk, msg, ctx, sig)`.
All keys, messages, contexts, signatures and randomness are `bytes`. For GA-256,
parameter construction validates the circuit file's SHA-256 and AND count.
The default path is the checkout's `circuits/aes256x2.txt`; pass `aes_path`
explicitly if the circuit is elsewhere (including for an out-of-tree install).
Pass fresh 32-byte randomness to `sign`; the tests use zeroes for KATs only.

This is an interoperability implementation, not production cryptography:
there is no secret zeroization and there are no constant-time guarantees in
Python. It also does not meet spec section 13's fixed memory bound for hash
streams, which section 14 allows a second implementation to state instead:
`hashlib` cannot squeeze incrementally, so `ShakeStream` re-digests a
growing prefix, and its memory grows with how far a stream is read. At
G-256 the graph stream reads about 41 KB (a little more for each rejected
duplicate index) and holds at most twice what it has read; the challenge
stream reads a few hundred bytes.
Sprig itself is experimental and should not protect anything of value.
