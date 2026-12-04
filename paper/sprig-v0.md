# Sprig v0: a signature from Goldreich's one-way function and AES-256, and why you should not use it

Jeromy, with AI models. December 2026.

This paper is milestone 8 of the Sprig specification (`spec.md`, section 15). `spec.md` is the normative reference for everything summarized here. Where the two differ, `spec.md` is right and this paper is wrong. The measurements come from `analysis/redteam.md`, `analysis/results/` and spec section 12.2. They can be reproduced with the commands given there.

## Abstract

Sprig is an experimental post-quantum signature scheme. Its public key is the image of a secret under two unrelated one-way functions: Goldreich's local function `G`, with the predicate `x0 ⊕ x1 ⊕ x2 ⊕ x3·x4` on a fresh random hypergraph with `n = m = 4096`, and AES-256 applied to two public blocks. A signature is a ZKB++ proof of knowledge of the secret: the three-party MPC-in-the-head protocol of Picnic, with 438 parallel repetitions and a SHAKE256 Fiat-Shamir challenge. The only new ingredient is `G`. As far as a short search shows, nobody has used it as the one-way function of a signature before.

There are two implementations: a Rust reference and a clean-room Python implementation written from the specification alone. They agree on all 30 known-answer vectors. A red team run by two other AI models found no break. The best attack found is a SAT solver, which inverts `G` in a median 25 minutes at `n = 176`. Its log running time grows by about 0.124 per input bit, about twice the 0.0625 per bit of an attack that would reach `2^256` at `n = 4096`. Whether that rate holds from the measured sizes (`n <= 256`) up to `n = 4096` is the open question everything rests on. No cryptographer has reviewed the scheme. It must not protect anything.

## 1. Introduction

Signatures built from symmetric primitives with an MPC-in-the-head proof, such as Picnic [CDG+17], rest on one assumption: that the one-way function the key is built from cannot be inverted. Picnic used LowMC, a cipher designed to have few AND gates. Sprig asks what happens with a different one-way function: Goldreich's candidate [Gol00]. Each output bit of `G` applies a fixed five-bit predicate to input bits that a public hypergraph selects. The function has `n` AND gates for `n` output bits, which makes the proof cheap, and its security has a separate line of cryptanalysis behind it [CDM+18, YGJL22, CEMT09].

Goldreich's function has not been studied long, and its concrete security has been misjudged before (section 3.2). So Sprig's intended parameter set, GA-256, also puts an AES-256 key in the witness. A forger who works by finding a witness must invert both functions. If `G` fails, GA-256 keys stand or fall with AES-256, as long as the proof system holds (section 3.3).

The design was produced in conversation with an AI model and written up as a build specification. A Rust reference implementation followed. A separate agent session then built a second implementation in Python from the specification alone, and two other models were asked to break the scheme. This paper reports all of it, including what is still unknown.

**Contributions.**

- A complete, interoperable specification of a signature on Goldreich's function, with known-answer vectors and two implementations that agree on them (sections 2 and 4).
- Measurements of attacks on `G` in the one-way-function setting `m = n`: SAT solvers up to `n = 256`, guess-and-determine models up to `n = 4096`, and a search for weak graphs (section 5).
- A list of what a cryptographer would need to check before anyone takes the scheme seriously (section 6), and why nobody should use it today (section 7).

## 2. The scheme

This section summarizes spec sections 2–11. Every byte-level detail is in the specification.

### 2.1 Parameter sets

| | toy | G-256 | GA-256 |
|---|---|---|---|
| Input and output bits of `G` (`n = m`) | 64 | 4096 | 4096 |
| AES-256 leg | no | no | yes |
| Repetitions `T` | 16 | 438 | 438 |
| AND gates in the circuit | 64 | 4,096 | 20,096 |
| Public key (bytes) | 40 | 544 | 576 |
| Secret key (bytes) | 32 | 32 | 32 |
| Signature, average (bytes) | about 2,297 | about 430,000 | about 1,315,000 |
| Target security | none | 256-bit classical | 256-bit classical |

GA-256 is the intended scheme. G-256 drops the AES leg; it was the first build milestone and isolates `G` for analysis. Toy exists so that tests run in milliseconds, and it has no security.

### 2.2 Keys

All hashing is SHAKE256 with a domain prefix and a one-byte tag per use. A secret key is a 32-byte seed. Hashing it gives:

- a 32-byte graph seed `gseed`,
- the `n`-bit input `x` of `G`,
- with the AES leg, a 32-byte AES-256 key `k`.

The graph seed is hashed into `m` ordered 5-tuples of distinct indices `E[i] = (v0, ..., v4)`, drawn by rejection sampling from one output stream. Every key has its own graph, and no condition is placed on it. The public key is

```
pk = gseed || G(x) || AES256(k, P0) || AES256(k, P1)
G(x)[i] = x[v0] ⊕ x[v1] ⊕ x[v2] ⊕ (x[v3] ∧ x[v4])
```

where `P0 || P1` is hashed from `gseed`. The AES part is present only with the AES leg. Two blocks give a 256-bit image, so that the AES leg can aim at the 256-bit target by itself. That is a target: a 256-bit image does not by itself give 256-bit preimage resistance.

### 2.3 The circuit

Both functions are compiled into one Boolean circuit with XOR, AND and NOT gates, which maps the witness `w = x || k` to `Y = G(x) || yA`. Each output bit of `G` takes four gates, one of them an AND. The AES-256 sub-circuit computes the key schedule once and both blocks from it. Each S-box is the Boyar–Peralta circuit with 32 AND and 83 XOR/XNOR gates [BP10], for 16,000 AND gates in all. The AES circuit is a frozen file, `circuits/aes256x2.txt`. Implementations check its SHA-256 and AND count before they use it.

### 2.4 Signing and verification

A signature is a ZKB++ proof [GMO16, CDG+17] that the signer knows `w` with `C(w) = Y`. In each of `T` repetitions:

1. The signer splits `w` into three XOR shares, one per party, using tapes expanded from three party seeds.
2. It evaluates the circuit on the shares. XOR and NOT gates are local. An AND gate's output share for party `i` also uses party `i+1`'s shares and fresh tape bits.
3. It commits to each party's seed, AND transcript and, for party 2, its input share.

The challenge is a hash of the salt, a digest of the message, every output share and every commitment. It is read as `T` trits. For trit `e`, the signer opens parties `e` and `e+1`: their seeds, the transcript of party `e+1` and, if party 2 is opened, party 2's input share. The verifier recomputes party `e`'s view, rebuilds the hidden party's output share from `Y`, recomputes the commitments and the challenge, and accepts if the challenge matches.

In the interactive protocol, a prover without a witness can pass each repetition with probability at most 2/3. `T = 438` is the smallest `T` with `(2/3)^T <= 2^-256`, the same count as picnic-L5-FS [Pic20]. This is a bound on cheating the challenge, not a proved bound on forging signatures (section 3.1). Tapes and commitments are bound to the salt, the repetition and the party, following the fix for the multi-target attack on early Picnic [DN19].

## 3. Design rationale

### 3.1 What the scheme relies on

The security claim is existential unforgeability under chosen-message attack. Strong unforgeability is not claimed. The claim rests on three assumptions:

- **The key map is one-way.** The intended argument is that a forger must know a witness, by the proof of knowledge: some preimage of `Y`. For G-256 that is a preimage of `G(x)`; for GA-256 it is also an AES-256 key for two known plaintext–ciphertext pairs. Any preimage will do, not just the key's own `x`. Forgeries that need no witness, such as cheating the challenge (section 5.4), are ruled out only by the proof system's soundness.
- **SHAKE256 behaves as a random oracle** for tapes, commitments and the challenge.
- **ZKB++ is sound and zero-knowledge.** It is analysed in [GMO16, CDG+17]. Don, Fehr, Majenz and Schaffner treat the Fiat-Shamir transform of such protocols in the quantum random-oracle model [DFMS19].

None of this is proved for Sprig. The scheme is a composition of these pieces, and only the choice of `G` is new.

### 3.2 Why these Goldreich parameters

Most cryptanalysis of Goldreich's function targets the pseudorandom-generator setting, where `m` is much larger than `n`. That setting has a warning in it. Couteau et al. [CDM+18] proposed challenge parameters for this predicate. Yang et al. [YGJL22] then broke all of them: for `n = 4096` and `m = n^1.295`, the claimed cost was `2^140`, and their guess-and-decode attack costs about `2^78` (their Table I).

The guess-and-determine cost of Yang et al. grows roughly as `2^(n^2 / 4m)`. Sprig sets `m = n`, which Goldreich's original proposal also advocates. There the formula gives `2^(n/4)`, or `2^1024` at `n = 4096`. That extrapolation is ours, not theirs. `n = 4096` was chosen so that an attack four times better in the exponent than the formula would still cost `2^256`. That allows for an exponent growing at a quarter of the formula's rate, `256 / 4096 = 0.0625` per bit. The best attack measured in section 5 grows at about half the formula's rate, 0.124 per bit, which is twice that allowance. This compares fitted slopes; it is not a measured security margin.

`m = n` also keeps the equations dense. At `n = 4096`, peeling equations through variables that occur only once removes 2.1% of them (3.9% if peeling through AND positions is allowed too). About 25 input bits per key occur in no equation, which only enlarges the set of preimages.

### 3.3 Why two legs, and why ZKB++

GA-256 puts both functions in one witness. A forger who works by finding a witness needs both preimages, so inverting `G` alone, or AES-256 alone, does not give such a forgery. If `G` is broken at these parameters, GA-256 falls back on the AES-256 leg, provided the proof system and its Fiat-Shamir transform hold up; the design has then failed at being interesting. If the proof system is broken, both legs fail together.

ZKB++ was chosen because it is simple and well studied, and because its cost depends only on the number of AND gates. `G` has 4,096. Later MPC-in-the-head systems give much shorter signatures, but size and speed were not design goals. Sprig does not use LowMC or any other purpose-built cipher.

## 4. Implementation and interoperability

The Rust reference implementation (`rust/`) is one library crate. Its only `unsafe` code is one module of CPU-specific vector instructions, chosen at run time and tested against the portable code. It keeps secret-dependent branches and memory indexes out of circuit evaluation, wipes secrets after use, and bounds the verifier's memory by the parameter set. Its tests cover every item of spec section 14, which includes:

- an exhaustive single-bit-flip test on toy signatures;
- the AES circuit against a library AES-256 and the FIPS 197 example;
- a test that the generators reproduce the frozen circuit file byte for byte and the known-answer files value for value.

A separate agent session then wrote a second implementation in Python (`python/`), given only `spec.md` and the AES circuit file. Each disagreement was to be treated as a bug in the specification. The clean-room build reproduced all 30 known-answer vectors, 10 per parameter set, including GA-256. It led to one change in the specification, which reconciled the verifier's fixed memory bound with hash streams of unbounded length (spec section 13). Both test suites still pass on the current tree: the Python known-answer tests regenerate every input from the specification and match all 30 vectors on every field, and the Rust tests do the same.

The Python implementation does not meet section 13's rules on wiping secrets, constant-time code and bounded stream memory. Section 14 binds those rules to the reference implementation only, and the Python README says so.

The specification itself went through the same process. The original design was a PDF draft. Appendix A of the specification lists 15 points where the build specification decides something the draft left open, or changes it: for example the bit order of AES bytes, the wire numbering and the signature parsing order.

## 5. Measured security

All attacks in this section target `G`. AES-256 was not attacked. Instances use the specification's graph derivation at `n = m` and a planted random secret, and an attack succeeds if it finds any preimage. Timings are single-threaded on a shared AMD EPYC 9684X. Section 5.6 says who ran what.

### 5.1 SAT solvers: the best attack found

Each output bit becomes one XOR clause plus three clauses for its AND term. CryptoMiniSat 5.18 [SNC09], which handles XOR clauses natively, then searches for any preimage. There were 20 instances per size and a 2-hour limit.

| `n = m` | solved | median time (s) | log2 median |
|---|---|---|---|
| 64 | 20/20 | 0.06 | -4.06 |
| 96 | 20/20 | 0.42 | -1.27 |
| 128 | 20/20 | 12.0 | 3.58 |
| 160 | 20/20 | 90.3 | 6.50 |
| 176 | 20/20 | 1,502 | 10.55 |
| 192 | 13/20 | 3,036 | 11.57 |

The log of the median time grows by about 0.124 per input bit over `n = 64 .. 192`. The rule-of-thumb rate of an attack that reaches `2^256` at `n = 4096` is `256 / 4096 = 0.0625` per bit, ignoring the intercept and the conversion from seconds to operations. The measured rate is about twice that.

Extrapolation to `n = 4096` depends on the model:

| model for log2(median seconds) | residual sum of squares | log2 seconds at `n = 4096` |
|---|---|---|
| `a + b n` | 4.82 | 497 |
| `a + b n / log2 n` | 5.87 | 354 |
| `a + b sqrt(n)` | 9.20 | 146 |

Only the worst-fitting model, in `sqrt(n)`, would break G-256. That fit predicted a median of about 3.5 hours at `n = 224`. A run done afterwards, with 16 instances each at `n = 224` and `n = 256` and a 4-hour limit, solved none of the 32. If the fitted median at 224 were right, each instance there would finish with probability at least 1/2, so 0 of 16 has probability at most `2^-16`. The fitted `sqrt(n)` curve is therefore rejected, under the assumption that instances are independent. The timeouts do not show that the rate of 0.124 per bit continued past 192, and they do not rule out other slower-than-linear growth laws. Nothing at all is known between `n = 256` and 4096.

CaDiCaL 1.9.5, which sees the XORs only as CNF clauses, did about as well: its log median grows by 0.144 per bit, and its median at `n = 192` is 4,632 s. Native XOR handling showed no large advantage at these sizes.

Two further observations:

- **Most solutions are another preimage.** About three quarters of the solutions (128 of 173 up to `n = 192`) differ from the planted secret. Every sampled key at `n = 4096` has at least `2^55` preimages: 55 to 93 coordinates per key can be flipped in any combination without changing `G(x)`.
- **This agrees with earlier work.** Cook, Etesami, Miller and Trevisan ran MiniSat on the same predicate at `m = n` in 2009 [CEMT09, Appendix A]. Their times were of the same order as ours: about 100 seconds near `n = 140`–`150`, and one instance near `2·10^4` seconds at `n = 180`. They concluded that the attack becomes infeasible at a few hundred bits. The runs here add current solvers, 20 instances per size, sizes held out from the fit, and an explicit extrapolation.

### 5.2 Guess-and-determine models

These attacks guess input bits until the remaining equations become linear, then solve them. Their costs are computed by following the planted secret's values. They give the exponent of one attack on that path, not a bound in either direction.

| `n = m` | greedy guess-and-linearize, `E_lin` | with propagation, `E_gd` | with pruning, `E_prune` | `E_prune / n` |
|---|---|---|---|---|
| 256 | 72.5 | 46.0 | 42.7 | 0.167 |
| 1024 | 282.0 | 201.5 | 186.5 | 0.182 |
| 4096 | 1137.8 | 803.5 | 745.9 | 0.182 |

The columns are defined as follows:

- **`E_lin`** is the greedy guess-and-linearize attack of spec section 12.2: guess the variable in the most AND terms, repeat, then enumerate the remaining linear solution space. It grows as about `0.28 n`.
- **`E_gd`** adds propagation. A variable that the linear equations already fix linearizes its AND terms for free, which can fix more variables in turn. This brings the exponent to `0.196 n`, about 803 at `n = 4096`.
- **`E_prune`** also abandons branches that fail a check. It assumes each check halves the wrong branches, which has not been validated.

Choosing each guess by lookahead among 32 candidates lowers `E_prune / n` to 0.156–0.175 at sizes from 256 to 2048.

The guess-and-decode attack of Yang et al., which treats the quadratic equations as noisy linear ones, gains less than 3 bits here. At `m = n` there are no redundant equations to decode against.

Read literally, these models put the cost of `G` at `n = 4096` near `2^750`. Their exponents grow by 0.16–0.18 per bit, faster than the SAT solver's 0.124. Their units (branches) differ from the solver's (seconds), so only the growth rates compare. The comparison suggests the solver exploits something the models do not capture.

### 5.3 Weak graphs

Every key has its own random graph, so a rare class of weak graphs would mean a rare class of weak keys.

- **Spread between graphs.** Across 256 graphs at `n = 256` and 64 at `n = 1024`, `E_prune` has a standard deviation of 3 and 5 bits. The cheapest graph was 3.6 standard deviations below the mean. At `n = 4096` the standard deviation is about 14 bits, so a graph 500 bits cheaper than the mean would be about 35 standard deviations out. Sampling cannot rule out a rare weak class.
- **Small vertex covers.** Fixing a vertex cover of the graph of AND pairs makes `G` linear. At `n = 4096` a cover of 256 or fewer variables exists with probability below `2^-11098`, treating the graph stream as a random oracle. In the four sampled graphs, a lower bound on the minimum cover is about 1,600 variables.
- **Fixing the cover instead of guessing it.** Any preimage will do, so an attacker might fix the cover to chosen values and hope that some preimage survives. A counting bound proposed by the cryptanalysis model shows that one such restriction, chosen from the graph alone, succeeds with probability at most `2^-444.9` at `n = 4096`. The bound does not cover choices that depend on the target `Y`, as the attacks in 5.1 and 5.2 make.

### 5.4 Forging toy signatures

Toy has no security, and two forgeries without the key confirm it:

- **Cheating prover.** It runs the protocol honestly on the wrong witness `w' = 0`. It then flips party 2's AND transcript bits wherever `G(w')` and the public key differ. This passes every challenge except `e = 2`. Grinding salts until no trit is 2 took a mean of 588 attempts, against `(3/2)^16 = 657` expected. Both implementations accepted all 20 forgeries.
- **Inversion.** CryptoMiniSat inverts a toy key in about 70 ms. Signing honestly with the preimage gives valid signatures, and for 12 of 20 keys the preimage was not the key's own `x`.

At full size, the cheating prover costs `(3/2)^438 = 2^256.2` attempts. This confirms the arithmetic behind `T = 438`. The Kales–Zaverucha attack [KZ20] targets five-round protocols and does not apply to this three-round one.

### 5.5 Parsing and implementation bugs

A differential fuzzer ran both implementations' verifiers on 73,942 inputs: 73,672 on toy and 135 each on G-256 and GA-256, 8 of them honest controls. The mutations were:

- **Bits and length:** single-bit flips (all of them on toy), truncation, extension, and empty or header-only signatures.
- **Challenge field:** trits set to 3, nonzero padding, changed trits with the length fixed up, and swapped responses.
- **Garbage that parses:** random bodies that pass the length checks and run the MPC.
- **Keys and contexts:** keys of the wrong length, random, all-zero and all-ones keys, and 255- and 256-byte contexts.

Only the 8 honest controls were accepted. There were no panics, no exceptions and no disagreements between the two implementations.

The code review found no verification bugs. It found the following, all fixed except the last two:

- a buffer in Rust signing that held `x` and was freed without being wiped;
- Keccak states in Rust that were not wiped (fixed by enabling the hash library's wiping; partial blocks in its buffers are still not wiped);
- two tests section 14 requires that the Python suite lacked;
- a false sentence in section 14 that called the wrong-witness test a soundness check;
- possible unwiped stack copies of moved secrets in Rust (not verified);
- Python's growing hash-stream buffer (section 4).

### 5.6 Who did what

As section 15 of the specification requires, the attacks came from models other than the one that designed the scheme. An OpenAI model (`gpt-6.2-astra`) did the cryptanalysis. It proposed attacks, did some measurements, and critiqued the results. An Anthropic model (`claude-opus-5-5`) reviewed both implementations and fuzzed them. A coordinating session wrote and ran every script in `analysis/`. The record of every attack, including the ones that failed, is `analysis/redteam.md`.

## 6. Open questions

These are spec section 12.4, updated with the red team's results.

1. **Novelty.** Short literature searches, for the draft and again for this paper, found no signature built on Goldreich's function. That is weak evidence.
2. **Attack cost at `m = n`.** The SAT solver's rate of 0.124 bits per input bit is measured at `n <= 192`. At 224 and 256, 32 instances all exceeded the 4-hour limit. That rejects one fitted curve that would have meant a break, but it does not measure the rate at those sizes. Whether it holds to `n = 4096` is the main open question. Gröbner-basis and XL attacks were not run. With `m = n`, about one pair of equations shares an AND monomial, so plain linearization has little to work with, but a specialist with Magma or msolve should try.
3. **Graph quality.** Keys use fresh random graphs with no expansion check. No weak graph was found, but sampling cannot exclude a rare weak class.
4. **Quantum attacks on `G`.** Not studied. Grover-style search could speed up the guessing step of guess-and-determine attacks by up to a square root. How much quantum algorithms gain over a classical SAT solver is unknown.
5. **Predicate choice.** Yang et al. also study XOR-MAJ and larger XOR-AND predicates. One of them may be a better choice.
6. **Tightness.** The Fiat-Shamir reduction in the quantum random-oracle model is not tight. `T` may need to grow for a conservative quantum claim.
7. **Implementation attacks.** Side channels and fault attacks have not been assessed.
8. **Automated cryptanalysis.** In 2026 an AI model found an attack that halves the effective key size of HAWK, a candidate in NIST's additional signature process [Ant26]. In December 2026 US agencies urged faster migration to post-quantum cryptography, citing undisclosed AI-found results [ONCD26]. A new, lightly studied assumption such as `G` is an obvious target. The red team here was a first pass of that kind, not a substitute for expert review.

## 7. Why you should not use this

- **Nobody has reviewed it.** No cryptographer has looked at the design, the parameters or the code. Everything in this paper was produced or checked by AI models and one non-specialist.
- **The security of `G` is an extrapolation.** The 256-bit target rests on extending solver behavior measured at `n <= 256` to `n = 4096`, a factor of 16. The best attack's fitted slope is already about half the formula's, where the design allowed for a quarter. One reasonable-looking curve fitted to the data would have meant a break, and only a later run contradicted it. A better solver, encoding or algorithm could change the picture overnight.
- **Goldreich's function has a short and humbling record.** Challenge parameters for this exact predicate, proposed for 128-bit security, fell to between `2^68` and `2^78` within three years [YGJL22]. The `m = n` setting has had even less attention.
- **The only part with a long track record is AES-256.** If you want AES-256 security, a signature on AES-256 alone, or a standardized scheme such as SLH-DSA, gives you that without an unreviewed function in front.
- **There is no security proof.** Unforgeability is argued from the components, not proved for this composition, and the quantum random-oracle reduction is not tight.
- **The signatures are huge.** GA-256 signatures average about 1.3 MB, and G-256 about 430 kB. Standardized post-quantum signatures are kilobytes or less. Size was not a design goal, and nothing here is optimized.
- **The implementations are not hardened.** Side channels and fault attacks were not assessed. The Rust code may still leave some secret material unwiped: stack copies of moved secrets, and values left in vector registers. The Python code makes no constant-time or wiping attempt at all.
- **The formats are not stable.** Version 0 formats will change without notice.
- **It is a research toy.** Its purpose is to make a new assumption concrete enough to attack. Use it for that, and report what you find.

## References

Each entry notes what was checked during this write-up (December 2026) and how.

- **[Ant26]** Anthropic Frontier Red Team. *Discovering cryptographic weaknesses with Claude.* July 28, 2026. https://www.anthropic.com/research/discovering-cryptographic-weaknesses. Checked: the post states that the HAWK-256 key-recovery cost fell from `2^64` to `2^38`, and that the reduced-round AES result is on 7-round AES-128 (it does not concern the AES-256 leg here).
- **[BP10]** J. Boyar, R. Peralta. *A New Combinational Logic Minimization Technique with Applications to Cryptology.* SEA 2010, LNCS 6049. Checked: the full text gives the AES S-box circuit with 32 AND and 83 XOR/XNOR gates, 115 in total.
- **[CDG+17]** M. Chase, D. Derler, S. Goldfeder, C. Orlandi, S. Ramacher, C. Rechberger, D. Slamanig, G. Zaverucha. *Post-Quantum Zero-Knowledge and Signatures from Symmetric-Key Primitives.* ACM CCS 2017. ePrint 2017/279. Checked: title, authors and venue against the ACM and ePrint records. The Picnic specification [Pic20] cites it for ZKB++.
- **[CDM+18]** G. Couteau, A. Dupin, P. Méaux, M. Rossi, Y. Rotella. *On the Concrete Security of Goldreich's Pseudorandom Generator.* Asiacrypt 2018, LNCS 11273, pp. 96–124. ePrint 2018/1162. Checked: title, authors and venue. The challenge-parameter figures cited in section 3.2 come from [YGJL22], Table I.
- **[CEMT09]** J. Cook, O. Etesami, R. Miller, L. Trevisan. *Goldreich's One-Way Function Candidate and Myopic Backtracking Algorithms.* TCC 2009, LNCS 5444, pp. 521–538. Checked: Appendix A and its Figure 1 (MiniSat 2.0 beta on this predicate with a random graph and `m = n`).
- **[DFMS19]** J. Don, S. Fehr, C. Majenz, C. Schaffner. *Security of the Fiat-Shamir Transformation in the Quantum Random-Oracle Model.* CRYPTO 2019, LNCS 11693. arXiv 1902.07556. Checked: title, authors, venue and abstract.
- **[DN19]** I. Dinur, N. Nadler. *Multi-Target Attacks on the Picnic Signature Scheme and Related Protocols.* EUROCRYPT 2019, pp. 699–727. ePrint 2018/1212. Checked: title, authors, venue and abstract.
- **[GMO16]** I. Giacomelli, J. Madsen, C. Orlandi. *ZKBoo: Faster Zero-Knowledge for Boolean Circuits.* USENIX Security 2016, pp. 1069–1083. ePrint 2016/163. Checked: title, authors and venue against the USENIX record.
- **[Gol00]** O. Goldreich. *Candidate One-Way Functions Based on Expander Graphs.* ECCC TR00-090, 2000. Also ePrint 2000/063. Checked: title, author, date and abstract.
- **[KZ20]** D. Kales, G. Zaverucha. *An Attack on Some Signature Schemes Constructed from Five-Pass Identification Schemes.* CANS 2020. ePrint 2020/837. Checked: title, authors, venue and abstract (a forgery on Fiat-Shamir signatures from 5-round identification schemes with parallel repetition).
- **[ONCD26]** Office of the National Cyber Director, NSA and CISA. *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities.* December 2, 2026. https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities. Checked: the statement says that AI companies have disclosed discoveries that affect some cryptography in use, without naming them, and calls for an expedited upgrade. An NSA press release of the same day advises national security systems to accelerate their move to post-quantum cryptography.
- **[Pic20]** *The Picnic Signature Algorithm Specification,* version 3.0, April 15, 2020 (contact: G. Zaverucha). Checked: Table 2 gives `T = 438` for picnic-L5-FS.
- **[Pra62]** E. Prange. *The use of information sets in decoding cyclic codes.* IRE Transactions on Information Theory 8(5), 1962, pp. 5–9. Checked: title, author and venue. The guess-and-decode model in `analysis/guess_decode.py` uses Prange-style decoding.
- **[SNC09]** M. Soos, K. Nohl, C. Castelluccia. *Extending SAT Solvers to Cryptographic Problems.* SAT 2009. Checked: title, authors and venue. This is the paper that introduced CryptoMiniSat's native XOR clauses.
- **[YGJL22]** J. Yang, Q. Guo, T. Johansson, M. Lentmaier. *Revisiting the Concrete Security of Goldreich's Pseudorandom Generator.* IEEE Transactions on Information Theory 68(2), 2022, pp. 1329–1354. arXiv 2103.02668. Checked: Table I (for `(n, s) = (4096, 1.295)`, a claimed `2^140` against `2^78` by guess-and-decode) and the asymptotic guess-and-determine cost `Õ(2^(n^(2-s)/4))`.
- NIST FIPS 197 (AES) and FIPS 202 (SHA-3 and SHAKE). Standards documents. They were not re-opened for this paper. The AES circuit is tested against the FIPS 197 example vector, and SHAKE256 against the FIPS 202 vectors.

**Software.** CryptoMiniSat 5.18.0 through `pycryptosat`, and CaDiCaL 1.9.5 through `python-sat`, with Python 3.10.
