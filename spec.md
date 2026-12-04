# Sprig v0: signature scheme specification

Author: Jeromy. Converted from the PDF draft dated Dec 3, 2026 (`Sprig v0 signature scheme specification.pdf`), with the interoperability gaps closed. This file is now normative; the PDF is historical. Appendix A lists every point where this file decides something the PDF left open or changed.

## 1. Status

Sprig is an experimental post-quantum signature scheme that no cryptographer has reviewed. It must not protect anything of value.

This document is the build specification for a reference implementation. It is written so that a developer or coding agent can implement it without further design decisions, and so that two independent implementations produce byte-identical keys and signatures. Where a decision is still open, section 12 says so. The digest of the AES circuit file was recorded at milestone 4 (section 6.2).

"Sprig" is a working name. Version 0 formats will change without notice.

The design was produced in conversation with an AI model. Section 12 lists what that implies and what a human expert needs to check.

## 2. Overview

A Sprig public key is the image of a secret under a one-way function, and a signature is a zero-knowledge proof that the signer knows the secret, bound to the message.

- **Secret key:** a 32-byte seed, which expands to a bit string `x` and an AES-256 key `k`.
- **Public key:** a graph seed, `yG = G(x)` and `yA = AES(k)`. `G` is Goldreich's local function on a random hypergraph. `AES` is AES-256 applied to two public blocks.
- **Signature:** a non-interactive proof of knowledge of `(x, k)`. The proof system is ZKB++, the three-party MPC-in-the-head protocol used by Picnic-FS, with 438 parallel repetitions and a SHAKE256 Fiat-Shamir challenge.

A forger needs a full witness, so they must invert both `G` and `AES`. The scheme uses no RSA, elliptic curves or lattices.

**What is new:** Goldreich's function as the one-way function of a signature scheme (to our knowledge; not exhaustively checked), and a key that is the conjunction of two unrelated one-way functions inside one proof.

**What is borrowed:** the proof system, the Fiat-Shamir structure, the salting and domain separation, and AES.

Sizes for the parameter sets (section 4). Size and speed are not design goals.

| Item | toy | G-256 | GA-256 |
|---|---|---|---|
| Public key (bytes) | 40 | 544 | 576 |
| Secret key (bytes) | 32 | 32 | 32 |
| Signature, minimum (bytes) | 2,212 | 280,462 | 1,156,462 |
| Signature, average (bytes) | about 2,297 | about 430,000 | about 1,315,000 |
| Signature, maximum (bytes) | 2,340 | 504,718 | 1,394,734 |

Signature length varies because one field is present in two of every three repetitions on average. The GA-256 figures depend on the AES circuit having exactly 16,000 AND gates (section 6.2).

## 3. Conventions

All data is byte strings. `a || b` is concatenation. `len(a)` is the length of `a` in bytes. Hexadecimal in this document and in test vectors is lowercase with no prefix or separators.

**Bit strings.** A string `s` of `L` bits is packed into `ceil(L/8)` bytes, least significant bit first: bit `i` of `s` is `(B[i / 8] >> (i % 8)) & 1`. `pack(s)` is this byte string. When packing, unused high bits of the last byte are zero. A parser of a packed field in a key or signature rejects input where they are not. Reading bits out of hash output (section 7.1) ignores the unused high bits instead, because hash output is not zero-padded.

Every bit string named in this document (`x`, `k`, `w`, `yG`, `yA`, `Y`, `in_i`, `r_i`, `w2`, `t_i`, `out_i`) uses this packing, and every byte string such as `k` or `P0` is read as a bit string by the same rule.

**Integers.** `u8(v)` is one byte. `u16le(v)` is two bytes, little-endian.

**Hashing.** The only hash inside the scheme is SHAKE256 (FIPS 202). Every call is domain-separated:

```
H(tag, data, L) = first L bytes of SHAKE256( "SPRIG-v0" || u8(param_id) || u8(tag) || data )
```

`"SPRIG-v0"` is the 8 ASCII bytes `53 50 52 49 47 2d 76 30`. Where `L` is "stream", the caller squeezes output incrementally, from the first output byte onward, for as long as it needs. A fixed-length call is a prefix of the stream for the same input.

SHA-256 appears only outside the scheme: as the digest of the AES circuit file and of signatures in test vectors.

| Tag | Value | Used for |
|---|---|---|
| KEYGEN | 0x01 | Expanding the secret seed |
| GRAPH | 0x02 | Deriving the hypergraph |
| AESPT | 0x03 | Deriving the two AES plaintext blocks |
| MSG | 0x04 | Hashing the message |
| SIGNSEED | 0x05 | Deriving the salt and party seeds |
| TAPE | 0x06 | Expanding a party seed into its random tape |
| COMMIT | 0x07 | Committing to a party's view |
| CHALLENGE | 0x08 | Deriving the Fiat-Shamir challenge |

**Parties.** Party indices are 0, 1, 2. Index arithmetic on parties is modulo 3.

**AES bits.** An AES byte string maps to bits in the same order as any other byte string: bit `8*i + j` is bit `j` (least significant first) of byte `i`. Bit `j` of a byte is the coefficient of `x^j` in FIPS 197's polynomial representation of that byte. The bytes of a key, plaintext or ciphertext are in FIPS 197 input and output order (the order a byte-oriented AES library takes and returns them).

## 4. Parameter sets

There are three parameter sets. GA-256 is the intended scheme, G-256 is the first build milestone, and toy exists only for tests.

| Parameter | toy | G-256 | GA-256 |
|---|---|---|---|
| `param_id` | 0x00 | 0x01 | 0x02 |
| `n`, input bits of `G` | 64 | 4096 | 4096 |
| `m`, output bits of `G` | 64 | 4096 | 4096 |
| AES leg | no | no | yes |
| `T`, repetitions | 16 | 438 | 438 |
| Seed and salt length (bytes) | 32 | 32 | 32 |
| Digest length (bytes) | 64 | 64 | 64 |
| Security | none | target 256-bit classical | target 256-bit classical |

Constraints on any parameter set: `n` is a power of two with `8 <= n <= 65,536`; `m` is a positive multiple of 8; `1 <= T <= 65,535`.

Derived sizes used throughout:

| Symbol | Meaning | Without AES leg | With AES leg | toy | G-256 | GA-256 |
|---|---|---|---|---|---|---|
| `W` | witness bits | `n` | `n + 256` | 64 | 4096 | 4352 |
| `P` | public-input bits | 0 | 256 | 0 | 0 | 256 |
| `A` | AND gates | `m` | `m + 16,000` | 64 | 4096 | 20,096 |
| `O` | output bits | `m` | `m + 256` | 64 | 4096 | 4352 |

`T = 438` is the smallest count for which `(2/3)^T` is at most `2^-256`. It matches Picnic-L5-FS.

## 5. One-way functions

The public key carries `Y = yG || yA`, the image of the witness `w = x || k` under two independent functions. G-256 and toy omit the AES leg, so `w = x` and `Y = yG`. As bit strings, `w` has `x` in bits `0 .. n-1` and `k` in bits `n .. n+255`; `Y` has `yG` in bits `0 .. m-1` and `yA` in bits `m .. m+255`.

### 5.1 Goldreich's local function

`G` maps `n` bits to `m` bits. Output bit `i` applies a fixed predicate to five input bits chosen by a public hypergraph:

```
yG[i] = x[v0] XOR x[v1] XOR x[v2] XOR (x[v3] AND x[v4])    where (v0, v1, v2, v3, v4) = E[i]
```

The hypergraph `E` is a list of `m` ordered 5-tuples of distinct indices in `[0, n)`. It is derived from the 32-byte `gseed` in the public key:

1. Open the stream `S = H(GRAPH, gseed, stream)`.
2. For `i` from 0 to `m - 1`, start an empty tuple and repeat until it holds five indices:
   1. Read the next two bytes from `S` as a little-endian integer `v`.
   2. Set `r = v AND (n - 1)`.
   3. If `r` is already in the tuple, discard it. Otherwise append it.
3. `E[i]` is the tuple in the order the indices were appended.

One stream serves all `m` tuples: tuple `i + 1` continues reading where tuple `i` stopped. No other condition is placed on the graph. Every key has its own graph.

### 5.2 AES-256 leg

The AES leg encrypts two public blocks under the secret 32-byte key `k`:

```
P0 || P1 = H(AESPT, gseed, 32)                    (16 bytes each)
yA       = AES256(k, P0) || AES256(k, P1)         (32 bytes)
```

AES-256 is as defined in FIPS 197. Key generation does not check whether `P0 = P1` (probability `2^-128`; see Appendix A). Two blocks are used so that the image is 256 bits and the leg stands at the full security level by itself.

## 6. Circuit representation

The proof system works on one Boolean circuit `C` that maps the witness to `Y`. Both one-way functions are compiled to it.

**Wires.** Every wire carries one bit. Wires are numbered from 0:

- Wires `0 .. W-1` are the witness bits: wire `i` is `w[i]`, so `x` occupies `0 .. n-1` and, with the AES leg, `k` occupies `n .. n+255`.
- Wires `W .. W+P-1` are the public-input wires. With the AES leg, wire `W + i` is bit `i` of `P0 || P1`. Otherwise there are none.
- Gates follow, in list order. Gate number `q` (counting all gate types from 0) creates wire `W + P + q`.

**Gates.** There are three gate types. Every operand refers to a wire numbered lower than the wire the gate creates.

| Gate | Output |
|---|---|
| `XOR a b` | `a XOR b` |
| `AND a b` | `a AND b` |
| `INV a` | `NOT a` |

AND gates are numbered `0 .. A-1` in list order. This order is normative, because it fixes the layout of tapes and transcripts.

Wire numbering is normative for the description, but no hashed value depends on it. Two implementations agree on every key and signature as long as they have the same AND gates in the same order, and every AND operand and output wire is the same affine function of the witness, public inputs and earlier AND outputs. The AND share rule (section 7.3) is symmetric in its two operands, so operand order within an AND gate does not matter either.

**Outputs.** The circuit names `O` output wires, in order. Output `i` for `i < m` is the wire carrying `yG[i]`; output `m + i` is the wire carrying bit `i` of `yA`.

### 6.1 Goldreich sub-circuit

The Goldreich gates come first. For `i` from 0 to `m - 1`, with `(v0, v1, v2, v3, v4) = E[i]`, emit exactly these four gates:

```
s     = XOR v0 v1        creates wire W + P + 4i
t     = XOR s  v2        creates wire W + P + 4i + 1
u     = AND v3 v4        creates wire W + P + 4i + 2   (AND gate number i)
out_i = XOR t  u         creates wire W + P + 4i + 3
```

AND gate `i` therefore belongs to output bit `i`, and output `i` is wire `W + P + 4i + 3`.

### 6.2 AES sub-circuit

The AES gates follow all Goldreich gates and are read from the file `circuits/aes256x2.txt`. Their AND gates are numbered `m .. A-1` in file order.

The circuit computes `AES256(k, P0) || AES256(k, P1)` with the key schedule computed once and shared by both blocks. AES-256 has 52 S-boxes in the key schedule and 224 per block. With a 32-AND S-box the count is `(52 + 2 * 224) * 32 = 16,000` AND gates. The S-box is the Boyar–Peralta circuit with 32 AND gates and 83 XOR/XNOR gates (XNOR is `XOR` then `INV`). These construction details guide the reference generator only. Once the file is frozen, the file is normative and these details are not.

**Normative values** (recorded at milestone 4):

| Item | Value |
|---|---|
| AND gates in the file | 16,000 |
| SHA-256 of the file bytes | `0bff4c0cdd08b79a1bfaf7cd0ea1ab25bd62ac1071a583f88141f228e28f1d64` |

For orientation only, the file has 78,742 lines: 16,000 `A`, 60,732 `X` and 2,007 `N` gate lines (four XNORs per S-box and one `INV` per set bit of the round constants), plus the `key`, `public` and `out` lines. Implementations do not regenerate the file. Constructing the GA-256 parameter set succeeds only with a validated circuit, so `keygen`, `sign` and `verify` never run on an unchecked one. An implementation validates in one of two ways:

- It checks the raw file bytes' SHA-256 and the AND count each time it loads the file, and fails parameter construction on a mismatch.
- It embeds the exact file bytes at build time, and a required test checks their SHA-256 and AND count.

Failure to construct parameters is an initialization error. It is not a signature rejection.

**File format.** ASCII text. Every line, including the last, ends with a single LF (0x0A). There are no CR bytes, blank lines, comments, leading or trailing spaces, or tabs. Fields are separated by exactly one space. Numbers are decimal with no sign and no leading zeros (zero is `0`). The lines are, in order:

```
key 256              local wires 0..255 are k (wire i = bit i of k)
public 256           local wires 256..511 are P0 || P1 (wire 256 + i = bit i of P0 || P1)
X a b                XOR gate, creates the next local wire
A a b                AND gate, creates the next local wire
N a                  INV gate, creates the next local wire
out w0 w1 ... w255   exactly 256 local wire numbers; wire wi carries bit i of yA
```

The first gate line creates local wire 512, and each later gate line creates the next number. Gate lines appear in topological order: each operand is a local wire numbered below the wire being created. The `out` line is the last line and may name any local wire.

**Mapping to circuit wires.** Local wire `l` maps to circuit wire:

- `n + l` for `0 <= l < 256` (the `k` bits of the witness),
- `W + (l - 256)` for `256 <= l < 512` (the public inputs),
- `W + P + 4m + (l - 512)` for `l >= 512` (gates, after all Goldreich gates).

Output `m + i` of the circuit is the mapped wire of `wi`.

## 7. Proof system

Each repetition splits every wire value into three shares, one per party, whose XOR is the true value. The signer commits to all three parties' views and later opens two of them.

This section defines one repetition, with index `j` in `[0, T)`, 32-byte party seeds `seed_0, seed_1, seed_2`, and the signature's 32-byte `salt`.

### 7.1 Tapes

Each party `i` expands its seed into a tape. All three parties use the same tape length:

```
tape_i = H(TAPE, salt || u16le(j) || u8(i) || seed_i, ceil(W/8) + ceil(A/8))
```

- `in_i` is bits `0 .. W-1` of the first `ceil(W/8)` bytes of `tape_i`. Unused high bits of the last of those bytes are ignored.
- `r_i` is bits `0 .. A-1` of the remaining `ceil(A/8)` bytes, which start at byte offset `ceil(W/8)`. Unused high bits are ignored. `r_i[g]` is the randomness for AND gate `g`.

### 7.2 Input shares

- Party 0's share of the witness is `in_0`.
- Party 1's share is `in_1`.
- Party 2's share is `w2 = w XOR in_0 XOR in_1`. Party 2 ignores its own `in_2`.

A public-input wire with value `p` has shares `(p, 0, 0)`.

### 7.3 Gate evaluation

Write `a_i` and `b_i` for party `i`'s shares of a gate's operands, and `c_i` for its share of the gate's output.

- **XOR:** `c_i = a_i XOR b_i` for each party.
- **INV:** `c_0 = a_0 XOR 1`. Parties 1 and 2 copy their share: `c_i = a_i`.
- **AND**, gate number `g`, for each party `i`:

```
c_i = (a_i AND b_i) XOR (a_{i+1} AND b_i) XOR (a_i AND b_{i+1}) XOR r_i[g] XOR r_{i+1}[g]
```

Party `i`'s AND output depends on party `i+1`'s shares. That is why a verifier holding parties `e` and `e+1` can recompute party `e` but must be given party `e+1`'s AND outputs.

### 7.4 Views and output shares

- The transcript `t_i` is the `A`-bit string of party `i`'s AND outputs: `t_i[g] = c_i` at AND gate `g`.
- The output share `out_i` is the `O`-bit string of party `i`'s shares on the output wires, in output order.

For an honest signer, `out_0 XOR out_1 XOR out_2 = Y`.

### 7.5 Commitments

```
com_i = H(COMMIT, salt || u16le(j) || u8(i) || seed_i || pack(t_i) || extra_i, 64)
```

`extra_2` is `pack(w2)`, `ceil(W/8)` bytes. `extra_0` and `extra_1` are empty.

### 7.6 Challenge trits

The challenge is `T` values in `{0, 1, 2}`, read from a hash stream. For each byte of the stream in order, and for `q = 0, 1, 2, 3` in that order, take `v = (byte >> 2q) AND 3`. Discard `v = 3`. Otherwise append `v`. Stop as soon as `T` values are collected; the rest of that byte is ignored.

## 8. Key generation

Key generation expands one 32-byte seed into the whole keypair, so it is a deterministic, total function of the seed.

`derive(sk_seed)` returns `(gseed, x, k, pk)`:

1. Compute `buf = H(KEYGEN, sk_seed, 32 + n/8 + 32)` and split it as `gseed (32) || xbytes (n/8) || k (32)`. Without the AES leg, request `32 + n/8` bytes and `k` is absent (empty); `derive` still returns four values. `x` is the `n`-bit string read from `xbytes`.
2. Derive the hypergraph `E` from `gseed` (section 5.1) and compute `yG = G(x)`.
3. With the AES leg, derive `P0, P1` and compute `yA` (section 5.2).
4. `pk = gseed || pack(yG) || yA`, where `pack(yG)` is `m/8` bytes and `yA` is present only with the AES leg.

`keygen(params, sk_seed)` returns `(pk, sk)` with `pk` from `derive(sk_seed)` and `sk = sk_seed`. A caller that wants a fresh key draws `sk_seed` as 32 bytes from the operating system's random generator.

## 9. Signing

`sign(params, sk, msg, ctx, rnd)` returns a signature or an error. `sk` is the 32-byte `sk_seed`. `msg` is any byte string. `ctx` is a context string of 0 to 255 bytes. `rnd` is 32 bytes, used exactly as given. Normal callers pass 32 fresh bytes from the operating system's random generator; known-answer tests pass 32 zero bytes. An implementation may add a convenience function that draws `rnd` and calls `sign`.

1. If `len(sk) != 32`, `len(rnd) != 32` or `len(ctx) > 255`, return an error. (Bindings with fixed-size types enforce the first two by type.)
2. Compute `(gseed, x, k, pk) = derive(sk_seed)`, set `w = x || k` (or `w = x` without the AES leg), and build the circuit `C` and target `Y` from `pk`.
3. Hash the message: `mu = H(MSG, pk || u8(len(ctx)) || ctx || msg, 64)`.
4. Derive the salt and seeds: `buf = H(SIGNSEED, sk_seed || mu || rnd, 32 + 96*T)`. The first 32 bytes are `salt`. The rest are the party seeds in the order `seed_{0,0}, seed_{0,1}, seed_{0,2}, seed_{1,0}, ...`, 32 bytes each; `seed_{j,i}` starts at byte offset `32 + 96*j + 32*i`.
5. For each repetition `j`, run section 7 with seeds `seed_{j,0..2}` to get `w2_j`, the transcripts `t_{j,i}`, the output shares `out_{j,i}` and the commitments `com_{j,i}`. If `out_{j,0} XOR out_{j,1} XOR out_{j,2}` differs from `Y`, return an internal error and no signature.
6. Derive the challenge. Open the stream `H(CHALLENGE, salt || mu || D_0 || D_1 || ... || D_{T-1}, stream)` where

   ```
   D_j = pack(out_{j,0}) || pack(out_{j,1}) || pack(out_{j,2}) || com_{j,0} || com_{j,1} || com_{j,2}
   ```

   and read `T` trits `e_0 .. e_{T-1}` from it (section 7.6).
7. For each `j`, with `e = e_j`, build the response

   ```
   z_j = com_{j,e+2} || seed_{j,e} || seed_{j,e+1} || pack(t_{j,e+1}) || pack(w2_j)
   ```

   where `pack(w2_j)` is included only if `e` is 1 or 2 (party 2 is opened).
8. Output `sig = salt || chal || z_0 || ... || z_{T-1}`, where `chal` packs the trits (section 11).

The message is bound to the public key through `mu`, and every tape and commitment is bound to the salt, the repetition and the party.

## 10. Verification

`verify(params, pk, msg, ctx, sig)` returns true or false. It never crashes on any input, returns false on every malformed input, and otherwise returns the result of step 7.

1. If `len(ctx) > 255`, return false.
2. Parse `pk` (section 11). Return false if its length is wrong. Build the circuit `C` and target `Y`.
3. Parse `sig` into `salt`, the trits `e_0 .. e_{T-1}` and the responses `z_j`. Return false on any rule in section 11.
4. Compute `mu` as in signing step 3.
5. For each repetition `j`, with `e = e_j`, the opened parties are `e` and `e+1` and the hidden party is `e+2` (modulo 3). From `z_j` take `com_{e+2}`, `seed_e`, `seed_{e+1}`, `t_{e+1}`, and `w2` if present. Then:
   1. Expand `tape_e` and `tape_{e+1}` (section 7.1).
   2. Set each opened party's input share: `w2` from the signature if the party is 2, otherwise `in_p` from its tape.
   3. Evaluate the circuit for the two opened parties only, gate by gate in list order. A public-input wire gives its value to party 0 and zero to the others. XOR is share-wise. INV flips the share only for party 0.
   4. At AND gate `g`, party `e+1`'s output is `t_{e+1}[g]` from the signature. Party `e`'s output is computed with the formula in section 7.3 (with `i = e`, using party `e+1`'s operand shares and `r_e[g]`, `r_{e+1}[g]`) and recorded as `t_e[g]`.
   5. Read `out_e` and `out_{e+1}` from the output wires and set `out_{e+2} = Y XOR out_e XOR out_{e+1}`.
   6. Recompute `com_e` from `seed_e` and the computed `t_e`, and `com_{e+1}` from `seed_{e+1}` and the given `t_{e+1}` (section 7.5). Include `pack(w2)` for whichever of them is party 2.
   7. Form `D_j` as in signing step 6, with the three output shares and three commitments in party order 0, 1, 2.
6. Derive `T` trits from `salt`, `mu` and all `D_j` as in signing step 6.
7. Return true if and only if every derived trit equals the parsed trit.

The verifier never sees the hidden party's seed or transcript. It learns two of three shares of every wire. Except on public-input wires, whose shares are fixed at `(p, 0, 0)`, those two shares are uniformly random and independent of the witness.

## 11. Encodings

All three objects are plain concatenations with no length prefixes. The parameter set is known from context and is not encoded.

**Public key.** Its length is exactly `32 + m/8`, plus 32 with the AES leg. Any byte values are accepted.

```
pk = gseed (32) || pack(yG) (m/8) || yA (32, AES leg only)
```

**Secret key.**

```
sk = sk_seed (32)
```

**Signature.**

```
sig = salt (32) || chal (ceil(2T/8)) || z_0 || z_1 || ... || z_{T-1}
z_j = com (64) || seed_e (32) || seed_{e+1} (32) || pack(t) (ceil(A/8)) || pack(w2) (ceil(W/8), only if e_j != 0)
```

`chal` is the `2T`-bit string with trit `j` in bits `2j` and `2j+1`: the trit's value is `bit(2j) + 2 * bit(2j+1)`.

Field sizes in bytes:

| Field | toy | G-256 | GA-256 |
|---|---|---|---|
| `chal` | 4 | 110 | 110 |
| `t` | 8 | 512 | 2,512 |
| `w2` | 8 | 512 | 544 |
| `z_j` when `e_j = 0` | 136 | 640 | 2,640 |
| `z_j` when `e_j != 0` | 144 | 1,152 | 3,184 |

**Parsing order.** A verifier checks, in this order, and returns false at the first failure:

1. `len(sig) >= 32 + ceil(2T/8)`.
2. No trit in `chal` has the value 3.
3. Every padding bit in `chal` (bits `2T` and above of its last byte) is zero.
4. `len(sig)` equals `32 + ceil(2T/8) + sum over j of len(z_j)`, with `len(z_j)` from the table above.
5. Every padding bit in every `t` and `w2` field is zero. (With the current parameter sets these fields have no padding.)

The order affects only how quickly a malformed signature is rejected, never the result.

## 12. Security rationale and open questions

Sprig's security is a conjecture, not a result. This section records the reasoning so a reviewer can attack it.

### 12.1 What the scheme relies on

- **One-wayness of the key map.** A forger who can produce proofs must know a witness, so they must invert `G` and, in GA-256, also AES-256 on two known blocks.
- **SHAKE256** behaving as a random oracle, for commitments, tapes and the challenge.
- **ZKB++** being sound and zero-knowledge. Its analysis is in the ZKBoo and Picnic papers. The quantum random-oracle treatment of Fiat-Shamir for this protocol family is by Don, Fehr, Majenz and Schaffner.

The claim is existential unforgeability under chosen-message attack. Strong unforgeability is not claimed.

### 12.2 Why these Goldreich parameters

The concrete security of Goldreich's function has been misjudged before. Couteau et al. (2018) proposed challenge parameters for the five-bit predicate used here, and Yang, Guo, Johansson and Lentmaier (2021) broke all of them. For `n = 4096` with output length `m = n^1.295`, the claimed cost was `2^140` and their guess-and-decode attack costs about `2^78`.

Those attacks target the generator setting, where `m` is much larger than `n`. Their guess-and-determine cost grows roughly as `2^(n^2 / 4m)`. Sprig sets `m = n`, where that formula gives `2^(n/4)`, or `2^1024` at `n = 4096`.

That extrapolation is ours and is not in the papers. Guess-and-decode beats the formula by a factor the paper reports only experimentally. `n = 4096` is chosen so that the attack could be four times better in the exponent than the formula and still cost `2^256`.

`m = n` also keeps the graph dense enough that only a small fraction of equations can be peeled away through variables that appear once. The analysis script in section 14 measures this for real graphs.

**Measurements (milestone 6).** `analysis/goldreich.py` samples four graphs per size, derived as in section 5.1 with `n = m`; it runs in about 15 seconds.

- *Degrees.* At `n = 4096` the number of equations each variable occurs in has the Poisson(5) shape expected of random tuples. On average 25 variables occur in no equation, so each key's `G` ignores about 25 bits of `x`. 546 variables never occur in an AND term and 207 never occur linearly.
- *Peeling.* Repeatedly removing an equation that holds the only remaining occurrence of some variable, in a linear position, removes 2.1% of the equations. Also peeling through AND positions, which works only when the partner bit is 1, removes 3.9%. The system stays dense, as intended.
- *Greedy guess-and-linearize.* Guessing one input of an AND term makes that equation linear. The attack guesses variables in greedy order (the one in the most still-quadratic equations first), solves the linearized equations and enumerates their solution space, checking the rest. Its cost is `2^E`, where `E` is the number of guesses plus the dimension of that space, from exact GF(2) ranks:

| `n = m` | guesses to linearize every equation | best number of guesses | best `E`, mean (min of 4) | `n/4` |
|---|---|---|---|---|
| 256 | 102 | 56 | 70 (65) | 64 |
| 512 | 207 | 110 | 145 (141) | 128 |
| 1024 | 418 | 210 | 288 (277) | 256 |
| 2048 | 838 | 433 | 578 (566) | 512 |
| 4096 | 1683 | 850 | 1157 (1139) | 1024 |

`E` grows as about `0.28 n` at every size, close to the `n/4` extrapolation above. At `n = 4096` it is about 4.5 times 256 in the exponent. `E` is a dimension count on the planted secret's path, not a measured solving time, and it ignores the information in the still-quadratic equations.

**Red team (milestone 7).** `analysis/redteam.md` records the attacks run against these parameters. The results that change the picture above:

- *Guess-and-determine.* A variable that the linear equations already fix linearizes its AND terms for free. Counting this propagation, on the planted secret's path as above, lowers the count to `E ≈ 0.196 n` (803 at `n = 4096`). A heuristic for pruning inconsistent branches lowers it to about `0.18 n` (746), and a lookahead among 32 candidates lowers that to about `0.16`–`0.18 n` at sizes up to 2048. These are planted-path counts, not measured search costs or bounds. Decoding the quadratic equations as noisy linear ones, in the style of Yang et al., gains only 1–3 bits, because `m = n` leaves no redundancy.
- *SAT solvers.* CryptoMiniSat, with the XORs as native clauses, finds a preimage of planted instances with median single-thread times of 12 s at `n = 128`, 90 s at 160 and 25 minutes at 176. At 192, 13 of 20 instances finish within 2 hours. Over `n = 64 .. 192` the log of the median time grows by about 0.124 per input bit. CaDiCaL, which sees the XORs only as CNF clauses, does about as well (0.144 per bit). This is the best attack found. As a rule of thumb, `256 / 4096 = 0.0625` per bit is the growth of an attack that reaches `2^256` at `n = 4096`, ignoring the intercept and the conversion from seconds to operations. That is half the measured rate. If the measured rate continued to `n = 4096`, this attack would stay far above `2^256`, but nothing guarantees that it continues.
- *Extrapolation.* A linear fit, which fits best, gives about `2^497` seconds at `n = 4096`. A fit in `n / log2 n` gives `2^354` seconds. A fit in `sqrt(n)`, which fits worst, gives `2^146` seconds, which would be a break. That fit puts the median at `n = 224` at about 3.5 hours. In a held-out run, none of 16 instances at `n = 224`, and none of 16 at 256, finished within 4 hours, which rejects that fitted curve. The data reach only `n = 256`, so they cannot rule out every slower-than-linear growth.
- *Weak graphs.* None found, in sampling that assumes the GRAPH stream is a random oracle. Between graphs, the modeled attack cost has a standard deviation of 3 bits at `n = 256` and 5 bits at 1024. The cheapest of 256 graphs at `n = 256` was 3.6 standard deviations below the mean. An AND-graph vertex cover of 256 or fewer variables, which would make inversion cheap, occurs with probability below `2^-11098`.

The 256-bit target for `G` is therefore neither shown nor refuted. It rests on extrapolating solver behavior from the sizes measured here (`n <= 256`) to `n = 4096`.

### 12.3 Lessons taken from Picnic

- Tapes and commitments include the salt, repetition index and party index. This follows the fix for the multi-target seed attack on early Picnic (Dinur and Nadler).
- `T = 438` copies Picnic-L5-FS.
- Sprig does not use LowMC or any other purpose-built cipher.

### 12.4 Open questions for expert review

1. **Novelty.** A short literature search found no signature built on Goldreich's function. That is weak evidence. Check before claiming it.
2. **Attack cost at `m = n`.** Cook, Etesami, Miller and Trevisan (2009) timed MiniSat inverting this predicate at `m = n` for `n` up to about 180 and saw exponential growth, but nobody has published attack costs extrapolated to cryptographic sizes. The red team (section 12.2) timed SAT solvers up to `n = 192`; none of 32 instances at `n = 224` and 256 finished within 4 hours. Up to 192 it found that the log of the median time grows by about 0.124 per input bit, about twice the rule-of-thumb rate `256 / 4096` of an attack that reaches `2^256` at `n = 4096`. Whether that rate holds up to `n = 4096` is the main open question. Gröbner-basis and XL attacks were not run.
3. **Graph quality.** Each key uses a fresh random graph with no expansion check. The red team found no weak graphs: in samples of up to 256 graphs, the modeled attack cost had a standard deviation of a few bits and no sampled graph was far below the mean, and small vertex covers of the AND graph are vanishingly rare (section 12.2). Sampling cannot rule out a rare weak class.
4. **Quantum attacks on `G`.** Only a generic square-root speedup of guessing attacks has been considered.
5. **Predicate choice.** The 2021 paper also studies XOR-MAJ and larger XOR-AND predicates. One of them may be a better choice.
6. **Tightness.** The Fiat-Shamir reduction in the quantum random-oracle model is not tight. `T` may need to grow for a conservative quantum claim.
7. **Implementation attacks.** Side channels and fault attacks have not been assessed.
8. **Automated cryptanalysis.** As of December 2026, AI systems have produced attacks on at least one post-quantum candidate, and US agencies have cited undisclosed AI-found results in urging faster migration. A new, lightly studied assumption like this one is an obvious target. Treat an AI red-team pass as part of the design process (section 15).

### 12.5 What would retire a leg

If `G` is broken at these parameters, GA-256 keys remain as strong as AES-256, and the design has failed at being interesting. If the proof system is broken, both legs fail together.

## 13. Implementation requirements

The reference implementation favors being readable and checkable over being fast.

**Language and layout.** Rust is suggested, as one library crate. `unsafe` code is allowed in one module only, for CPU-specific vector instructions chosen at run time; every such path computes the same function as the crate's portable code and is tested against it. Suggested modules: `xof` (the `H` function), `bits`, `graph`, `circuit`, `aes_circuit`, `mpc` (section 7), `sign`, `verify`, `encoding`, `params`.

**Dependencies.** Keep them to a zeroizing wrapper for secrets, the operating system random source, and SHA-256 if the AES circuit is checked at load time (section 6.2). SHAKE256 is either a dependency or part of the crate. The reference implementation has its own, so that it can run several computations side by side, and checks it against the FIPS 202 examples and an independent implementation. AES is needed only in tests, as an independent check on the AES circuit.

**API.**

```
keygen(params, sk_seed: [u8; 32]) -> (pk, sk)
sign(params, sk, msg, ctx, rnd: [u8; 32]) -> Result<sig, Error>
verify(params, pk, msg, ctx, sig) -> bool
```

**Rules.**

- The circuit is public, so evaluation has no secret-dependent branches or memory indexes. Keep it that way. Do not add shortcuts that depend on share or witness values.
- Zeroize `sk_seed`, `x`, `k`, party seeds, tapes and unopened views after use.
- `verify` never panics or reads out of bounds, and it returns false on every malformed input. Its memory use has a fixed bound derived from the parameter set; it does not grow with the signature's contents or with how far a hash stream is read. (The caller's `msg` is hashed in one pass and is not copied.)
- Check lengths before parsing. Compute the expected signature length from the trits before reading any response (section 11).
- Squeeze the graph and challenge streams incrementally, for as long as needed. How many bytes they consume has no fixed bound, because rejected values are skipped (sections 5.1 and 7.6), so do not precompute a fixed-length prefix. Reading incrementally keeps memory within the bound above even though stream length is unbounded.
- Signing with fresh `rnd` is the default. Deterministic signing is for tests only.

**Performance.** No target. Besides one pass over `msg`, signing GA-256 evaluates about 26 million AND-gate shares and hashes under 10 MB. That should take well under a second in an optimized build of straightforward code. Almost all of that time is SHAKE256, and most of the SHAKE256 is thousands of independent computations of equal length (tapes and commitments), so an implementation that wants speed runs those side by side.

## 14. Test plan

Every item below is a required test. The toy parameter set exists so that these run in milliseconds. Tests use fixed seeds, so they are deterministic. Some properties hold only with overwhelming probability, and on toy only with high probability (`T = 16` gives `3^16` possible challenges). If a fixed fixture hits one of these rare exceptions, pick another fixture. Do not add verifier rules to make the test pass.

**Primitives**

- SHAKE256 against the FIPS 202 test vectors.
- Bit packing round-trips on lengths that are not multiples of 8, including rejection of nonzero padding.
- Graph derivation: every tuple has five distinct indices below `n`, and the same seed gives the same graph.

**Circuits**

- Generator test: the S-box netlist equals the FIPS 197 S-box for all 256 inputs. (Published Boyar–Peralta netlists number S-box input bits most significant first; the generator must map them to the bit order of section 3.) The frozen file does not mark S-box boundaries, so only the generator can run this test.
- The Goldreich circuit, evaluated in the clear, equals a direct evaluation of the formula in section 5.1 on random inputs.
- The AES circuit file, evaluated in the clear, equals a library AES-256 in three cases. First, on random keys with distinct random `P0` and `P1`, checking both output halves. Second, with `P0` and `P1` both equal to the FIPS 197 Appendix C.3 plaintext, where both halves must equal the C.3 ciphertext. Third, with `P0` the C.3 plaintext and `P1` all zero bytes, which catches swapped halves.
- The AES circuit file has exactly 16,000 AND gates and the SHA-256 recorded in section 6.2, and the loader rejects a file that differs in either.

**Proof system**

- For random witnesses and seeds, the three shares of every wire XOR to the wire's clear value.
- The verifier's recomputed `t_e`, `out_e`, `out_{e+1}` and commitments equal the signer's, for each of the three challenge values.

**Signatures**

- Sign then verify succeeds for random keys and messages, in all three parameter sets.
- Verification fails after flipping any single bit of a fixed signature. Run exhaustively on toy and by sampling on the real sets.
- Verification fails for a different message, a different context and a different public key.
- Verification fails for truncated, extended and empty signatures and for a trit of value 3.
- Verification fails for a nonzero padding bit in `chal` (bits 4–7 of its last byte) on G-256 and GA-256. Toy has no padding in `chal`, and no current set has padding in `t` or `w2`, so those cases are covered by the bit-packing tests.
- `sign` returns an error, and `verify` returns false, for a 256-byte context.
- A signer that runs the honest procedure on a witness `w'` with `C(w') != Y` produces a signature that fails verification. The test drives the repetition and response code directly, because `sign` refuses at step 5. This is a fixed regression test, not a soundness check: a malicious prover with a wrong witness passes each repetition with probability 2/3 (`analysis/forge_toy.py` forges toy signatures this way in about 657 attempts).
- Fuzz `verify` with arbitrary `pk`, `ctx` and `sig` bytes. It must never panic. It must return false on every malformed input.

**Known-answer tests**

Ten vectors per parameter set, generated as defined below, so that any implementation can regenerate the inputs from this document alone.

For vector `v` in `0 .. 9`:

```
msg_len = [0, 1, 31, 32, 33, 100, 255, 1000, 4096, 10000][v]
ctx_len = [0, 0,  1,  0, 255, 16,   0,   32,    1,   255][v]
buf     = SHAKE256("SPRIG-v0-KAT" || u8(param_id) || u8(v)), first 32 + msg_len + ctx_len bytes
sk_seed || msg || ctx = buf          (32, msg_len and ctx_len bytes)
rnd     = 32 zero bytes
```

`"SPRIG-v0-KAT"` is 12 ASCII bytes. This call is plain SHAKE256, not `H`.

The vectors are stored as `kat/toy.json`, `kat/g256.json` and `kat/ga256.json`, in this format (all byte strings as hex):

```json
{
  "scheme": "sprig-v0",
  "param_set": "G-256",
  "param_id": 1,
  "aes_circuit_sha256": null,
  "vectors": [
    {
      "index": 0,
      "sk_seed": "…",
      "msg": "…",
      "ctx": "…",
      "rnd": "…",
      "pk": "…",
      "mu": "…",
      "salt": "…",
      "chal": "…",
      "sig_len": 0,
      "sig_sha256": "…"
    }
  ]
}
```

`param_set` is `"toy"`, `"G-256"` or `"GA-256"`. `aes_circuit_sha256` is the section 6.2 digest for GA-256 and `null` otherwise. `mu`, `salt` and `chal` are intermediate values included so that a disagreement can be located; `chal` is the packed field from the signature. `vectors` is in increasing `index` order.

Implementations agree when the parsed JSON values are equal: the same keys with the same values, with hex compared case-insensitively. Whitespace, key order and trailing newlines in the file are not part of the comparison.

**Second implementation**

A separate agent session, given only this document and `circuits/aes256x2.txt`, writes an independent implementation in another language. It must reproduce every known-answer vector and accept and reject the same inputs as section 10 requires. Each disagreement is a bug in this document until shown otherwise. Section 13's rules on zeroization, secret-independent evaluation and bounded memory bind the reference implementation. A second implementation that cannot meet them, for example because its hash library cannot squeeze a stream incrementally, must say so in its documentation.

**Analysis script**

For sampled graphs at `n = m = 4096`, report the degree distribution, the fraction of equations removed by repeatedly peeling variables that appear in one equation, and the number of guesses a greedy guess-and-linearize attack needs. This gives a sanity check on section 12.2. It is not a security proof. The script is `analysis/goldreich.py`, its definitions are in its header, and its results are in section 12.2.

## 15. Milestones

Build in this order. Each milestone is done when its tests from section 14 pass.

1. **Primitives.** `H`, bit packing, graph derivation, and the circuit type with a clear-value evaluator.
2. **Proof system on toy.** Section 7, signing, verification and encodings for the toy set, with the full negative-test suite.
3. **G-256.** The same code at real parameters. Publish known-answer vectors for toy and G-256.
4. **AES leg.** Generate and verify the AES circuit, freeze `circuits/aes256x2.txt`, and record its SHA-256 digest and AND count in section 6.2. If the AND count is not 16,000, update `A` and every size that depends on it before freezing. Then enable GA-256 and publish its vectors.
5. **Second implementation.** Run the clean-room build and reconcile every difference by fixing this document.
6. **Analysis.** Run the analysis script and write up the numbers next to section 12.2.
7. **Red team.** Give a separate model this document and ask it to break the scheme: invert `G` at reduced sizes, find weak graphs, forge on toy, and find parser bugs. Record what it tried, including failures.
8. **Write-up.** A short paper with the specification, the rationale, the open questions, and a section titled "Why you should not use this".

If the document and the code disagree at any point, stop and fix the document first.

## 16. References

The PDF draft cited most of these from memory. During the write-up (milestone 8, December 2026) every entry except the two FIPS standards was checked against the publisher's or an archive's record, and the specific facts this document takes from it were checked against the text where noted. `paper/sprig-v0.md` records how each was checked.

- Yang, Guo, Johansson, Lentmaier. Revisiting the Concrete Security of Goldreich's Pseudorandom Generator. IEEE Transactions on Information Theory 68(2), 2022 (online November 2021). arXiv 2103.02668. (The `2^140` and `2^78` figures of section 12.2 are in its Table I.)
- Couteau, Dupin, Méaux, Rossi, Rotella. On the Concrete Security of Goldreich's Pseudorandom Generator. Asiacrypt 2018, LNCS 11273.
- Goldreich. Candidate One-Way Functions Based on Expander Graphs. ECCC TR00-090, 2000.
- Cook, Etesami, Miller, Trevisan. Goldreich's One-Way Function Candidate and Myopic Backtracking Algorithms. TCC 2009. (MiniSat timings for this predicate at `m = n`, in its Appendix A.)
- Giacomelli, Madsen, Orlandi. ZKBoo: Faster Zero-Knowledge for Boolean Circuits. USENIX Security 2016.
- Chase, Derler, Goldfeder, Orlandi, Ramacher, Rechberger, Slamanig, Zaverucha. Post-Quantum Zero-Knowledge and Signatures from Symmetric-Key Primitives. CCS 2017. (ZKB++ and Picnic.)
- The Picnic Signature Algorithm Specification, version 3.0 (contact: Greg Zaverucha), April 2020. (Table 2 gives `T = 438` for picnic-L5-FS.)
- Don, Fehr, Majenz, Schaffner. Security of the Fiat-Shamir Transformation in the Quantum Random-Oracle Model. Crypto 2019.
- Dinur, Nadler. Multi-Target Attacks on the Picnic Signature Scheme and Related Protocols. Eurocrypt 2019.
- Boyar, Peralta. A New Combinational Logic Minimization Technique with Applications to Cryptology. SEA 2010, LNCS 6049. (AES S-box with 32 AND and 83 XOR/XNOR gates.)
- Anthropic. Discovering cryptographic weaknesses with Claude. July 2026. (An AI-found attack on the HAWK candidate; section 12.4 item 8.)
- Office of the National Cyber Director, NSA and CISA. Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities. December 2, 2026. (Section 12.4 item 8.)
- NIST FIPS 197 (AES) and FIPS 202 (SHA-3 and SHAKE).

## Appendix A. Changes from the PDF draft

None of these changes alter the cryptographic design. Items 1–3 change behavior; the rest pin down what the PDF left implicit.

1. **No `P0 = P1` restart.** The PDF restarted key generation with a new seed if `P0 = P1`. That contradicts the API, where `keygen` and `derive` are functions of a given `sk_seed` and cannot resample, and the event has probability `2^-128`. Key generation is now a total function of `sk_seed`.
2. **Context length.** `sign` returns an error and `verify` returns false when `ctx` exceeds 255 bytes. The PDF stated the limit without saying what happens.
3. **`sign` returns a `Result`.** The PDF's signing could abort with an internal error but its API returned a bare signature. `sign` uses `rnd` exactly as given; drawing fresh randomness is the caller's job or a convenience wrapper's. GA-256 parameters cannot be constructed without a validated AES circuit (section 6.2).
4. **Renamed symbols** to remove collisions: party seeds `k_i` → `seed_i` (the AES key stays `k`); commitments `C_i` → `com_i` (the circuit stays `C`); party 2's share `x2` → `w2` (it is a share of `w`, not `x`); graph tuple `(a, b, c, d, e)` → `(v0, …, v4)`; verifier parties `a, b, c` → `e, e+1, e+2` (`a_i, b_i` remain gate operand shares).
5. **Parameter constraints:** `n >= 8` (graph derivation needs five distinct indices), `m` a multiple of 8 (`pk` uses `m/8` bytes), `T <= 65,535` (`u16le(j)`).
6. **Hashing:** `"SPRIG-v0"` given as bytes; a fixed-length `H` is a prefix of the stream; the graph uses one stream across all tuples. When reading trits from the challenge XOF stream, the unused bits of the last stream byte read are ignored. In the serialized `chal` field, unused bits must instead be zero.
7. **Bit reading from tapes** ignores the unused high bits, and `r_i` starts at byte offset `ceil(W/8)`. Padding bits are zero only in packed fields the scheme writes.
8. **Packing inside hashes:** `t_i`, `w2` and `out_i` enter commitments and `D_j` as `pack(·)`, `ceil(·/8)` bytes.
9. **Seed offsets:** `seed_{j,i}` is at byte `32 + 96*j + 32*i` of the SIGNSEED output.
10. **AES bit and byte order** tied to FIPS 197: byte order as a byte-oriented library uses it, bit `j` = coefficient of `x^j`.
11. **Global wire numbering** for witness, public inputs, Goldreich gates and AES gates, the Goldreich gate wire formula, and the mapping of AES file wires into the circuit. Section 6 also states which properties of the circuit actually affect interoperability.
12. **Exact AES file syntax:** line endings, separators, number format, line order, topological operand rule, and the loader's digest and AND-count checks.
13. **Signature parsing order** and the exact padding position in `chal`.
14. **Known-answer vectors:** a deterministic input generator, file names and a JSON schema with intermediate values (`mu`, `salt`, `chal`), so a second implementation can regenerate inputs and locate disagreements.
15. **Size table** gained toy and minimum-size columns.
