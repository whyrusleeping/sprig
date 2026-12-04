# Sprig

Sprig v0 is an experimental post-quantum signature scheme: a ZKB++ proof of knowledge of a preimage under Goldreich's local function and AES-256. **No cryptographer has reviewed it. Do not use it to protect anything.**

`spec.md` is the normative specification. If the specification and an implementation disagree, the specification is fixed first (spec section 15).

## The scheme

The public key is the image of a 32-byte secret under two unrelated one-way functions: Goldreich's local function `G` (predicate `x0 ⊕ x1 ⊕ x2 ⊕ x3·x4` on a per-key random hypergraph, `n = m = 4096`) and AES-256 applied to two public blocks. A signature is a ZKB++ proof of knowledge of that secret: Picnic's three-party MPC-in-the-head with 438 parallel repetitions and a SHAKE256 Fiat-Shamir challenge. The only new ingredient is `G`.

| | toy | G-256 | GA-256 |
|---|---|---|---|
| `G` size (`n = m`) | 64 | 4096 | 4096 |
| AES-256 leg | no | no | yes |
| Public key | 40 B | 544 B | 576 B |
| Signature, average | about 2.3 kB | about 430 kB | about 1.3 MB |
| Target security | none | 256-bit | 256-bit |

GA-256 is the intended scheme. G-256 isolates `G` for analysis, and toy exists so that tests run in milliseconds.

## Status

- Two implementations, a Rust reference and a clean-room Python one written from `spec.md` alone, agree on all 30 known-answer vectors.
- A red team found no break of G-256 or GA-256. The best attack found is a SAT solver, whose log running time grows by about 0.124 bits per input bit (fitted on `n` = 64 to 192, checked against runs at 224 and 256). Reaching `2^256` at `n = 4096` would take a growth rate of about 0.0625. Whether the measured rate holds up to `n = 4096` is the open question the scheme rests on. See `analysis/redteam.md`.
- The implementations are not hardened against side channels, and the version 0 formats will change without notice.

`paper/sprig-v0.md` describes all of this, with a section titled "Why you should not use this".

## Layout

| Path | Contents |
|---|---|
| `spec.md` | The specification. The PDF next to it is the historical draft. |
| `circuits/aes256x2.txt` | The frozen AES-256 circuit file (spec section 6.2). Shared by all implementations. |
| `kat/` | Known-answer vectors `toy.json`, `g256.json`, `ga256.json` (spec section 14). Shared by all implementations. |
| `rust/` | The reference implementation (Cargo workspace). |
| `python/` | The clean-room second implementation (spec milestone 5), written from `spec.md` alone. |
| `analysis/` | `goldreich.py`, the graph analysis of spec section 14, whose results are in spec section 12.2. Also the red-team attack scripts, their outputs in `results/`, and the write-up `redteam.md` (spec milestone 7). |
| `backlog/` | Completed project tasks. |
| `paper/` | `sprig-v0.md`, the write-up (spec milestone 8), including "Why you should not use this". |

Other implementations go in their own top-level directory named after the language (for example `go/`). They read `circuits/` and `kat/` from the repository root and must reproduce every vector in `kat/`.

## Rust reference implementation

- `rust/sprig`: the library. It exposes `keygen`, `sign`, `verify` and `Params::{toy, g256, ga256}`. It embeds the AES circuit file and checks its SHA-256 and AND count when GA-256 parameters are constructed. It has its own SHAKE256, which runs eight computations side by side; on x86-64 it picks AVX-512 or AVX2 code when the program runs, and other CPUs run portable code. That vector code is in one module (`arch`), the only one allowed `unsafe`. The optional `parallel` feature gives each party's part of signing and verification a thread of its own (standard library only). Signatures are identical in every case.
- `rust/sprig-tools`: the reference generators. `gen-aes-circuit` reproduces the frozen circuit file, and `gen-kat <dir>` writes the known-answer files. `bench` times `keygen`, `sign` and `verify`.

```sh
cd rust
cargo test --workspace                                  # every test of spec section 14
cargo run -p sprig-tools --bin gen-kat -- ../kat        # regenerate the vectors
cargo run -p sprig-tools --bin gen-aes-circuit > ../circuits/aes256x2.txt
cargo run --release -p sprig-tools --bin bench          # timings; add `-- ga256 --iters 50` etc.
cargo run --release -p sprig-tools --bin bench --features parallel   # the same with a thread per party
```

The tests check that the generators reproduce the committed `circuits/` and `kat/` files byte for byte and value for value. The workspace needs Rust 1.89 or newer.

Median times on one thread of a shared AMD EPYC 9684X (Zen 4, December 2026, default build, Rust 1.96). The AVX2 and portable columns are the same machine with the choice of code restricted.

| | keygen | sign, AVX-512 | verify, AVX-512 | sign, AVX2 | verify, AVX2 | sign, portable | verify, portable |
|---|---|---|---|---|---|---|---|
| G-256 | 0.12 ms | 3.2 ms | 3.0 ms | 4.6 ms | 4.3 ms | 9.7 ms | 8.2 ms |
| GA-256 | 0.22 ms | 6.7 ms | 5.2 ms | 10 ms | 8.1 ms | 25 ms | 18 ms |

For comparison, GA-256 took 30 ms to sign and 20 ms to verify on one thread before SHAKE256 was run eight at a time, and 336 ms and 175 ms before the MPC evaluation was bit-sliced.

With AVX-512, about three fifths of the time is the SHAKE256 permutation itself, which the specification fixes: 4.0 of the 6.7 ms of signing GA-256. Of that, 1.2 ms is the challenge hash, a single computation over 800 kB that cannot be run eight at a time. The rest is moving bits between the hash's layout and the circuit's, the circuit itself, and assembling the signature.

With `--features parallel`, GA-256 takes 4.4 ms to sign and 3.8 ms to verify when the process is confined to cores that share a cache (`taskset -c 0-7` on that machine, which is one of its twelve chiplets). Without that, its threads land on different chiplets and signing takes longer than on one thread (about 8 ms). That is why the feature is not a default. The build target matters little (`-C target-cpu=native` is within a few percent either way), because the vector code is chosen at run time.

## Python implementation

`python/` needs Python 3.10 or newer. See `python/README.md` for the API and its limitations.

```sh
cd python
python3 -m pip install -e .
python3 -m unittest
```

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
