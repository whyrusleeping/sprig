# Sprig

Sprig v0 is an experimental post-quantum signature scheme: a ZKB++ proof of knowledge of a preimage under Goldreich's local function and AES-256. **No cryptographer has reviewed it. Do not use it to protect anything.**

`spec.md` is the normative specification. If the specification and an implementation disagree, the specification is fixed first (spec section 15).

## Layout

| Path | Contents |
|---|---|
| `spec.md` | The specification. The PDF next to it is the historical draft. |
| `circuits/aes256x2.txt` | The frozen AES-256 circuit file (spec section 6.2). Shared by all implementations. |
| `kat/` | Known-answer vectors `toy.json`, `g256.json`, `ga256.json` (spec section 14). Shared by all implementations. |
| `rust/` | The reference implementation (Cargo workspace). |
| `python/` | The clean-room second implementation (spec milestone 5), written from `spec.md` alone. |
| `analysis/` | `goldreich.py`, the graph analysis of spec section 14, whose results are in spec section 12.2. |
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
