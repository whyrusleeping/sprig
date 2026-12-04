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

- `rust/sprig`: the library. It exposes `keygen`, `sign`, `verify` and `Params::{toy, g256, ga256}`. It embeds the AES circuit file and checks its SHA-256 and AND count when GA-256 parameters are constructed.
- `rust/sprig-tools`: the reference generators. `gen-aes-circuit` reproduces the frozen circuit file, and `gen-kat <dir>` writes the known-answer files.

```sh
cd rust
cargo test --workspace                                  # every test of spec section 14
cargo run -p sprig-tools --bin gen-kat -- ../kat        # regenerate the vectors
cargo run -p sprig-tools --bin gen-aes-circuit > ../circuits/aes256x2.txt
```

The tests check that the generators reproduce the committed `circuits/` and `kat/` files byte for byte and value for value.

## Python implementation

`python/` needs Python 3.10 or newer. See `python/README.md` for the API and its limitations.

```sh
cd python
python3 -m pip install -e .
python3 -m unittest
```

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
