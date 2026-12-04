# Sprig v0 red team (milestone 7)

This is the record that spec section 15, item 7, asks for: every attack tried against Sprig v0, with its setup and its measured cost or outcome, failures included. The scripts are in this directory, and their outputs are in `results/`. Each section below names the command that reproduces its numbers.

## Summary

- **No break of G-256 or GA-256.** Extrapolated with the model that fits the data best, no attack below comes near `2^256` at `n = 4096`. The margin is smaller than section 12.2 assumed, though, and the best attack's scaling is measured only up to `n = 192`. The one fitted model that would put it within reach fits worst, and runs held out at `n = 224` reject it (A1b).
- **The best measured attack on `G` is a SAT solver.** CryptoMiniSat's median time to find a preimage grows by about 0.124 bits per input bit for `n = m` from 64 to 192. Section 12.2's greedy guess-and-linearize count grows by 0.28 bits per bit. A linear extrapolation of the solver's time to `n = 4096` gives about `2^497` seconds. As a rule of thumb, `256 / 4096 = 0.0625` bits per bit is the growth rate of an attack that reaches `2^256` at `n = 4096`. The rule draws its line through the origin, ignoring the intercept and the conversion from seconds to operations. The measured rate is about twice that, where section 12.2's count gave 4.5 times. Extrapolating from `n <= 192` to `n = 4096` is the weakest step in this record.
- **Guess-and-determine with propagation beats the section 12.2 count.** A variable that the linear equations already fix linearizes its AND terms for free. On the planted path, counting that brings the exponent from `0.28 n` to `0.196 n` (`E_gd = 803` at 4096). A pruning heuristic brings it to `0.18 n` (`E_prune = 746`), and lookahead to `0.14`–`0.18 n` at sizes up to 2048. These are counts on the planted path, not measured costs. Decoding the quadratic equations as noisy linear ones (Yang et al.) gains only 1–3 bits, because `m = n` leaves no redundancy.
- **No weak graphs found.** The attack cost varies little between graphs: its standard deviation grows roughly as `sqrt(n)`, from 3 bits at `n = 256` to about 14 bits at 4096. The cheapest of 256 graphs at `n = 256` was 3.6 standard deviations below the mean. Sampling cannot exclude a rare weak class. An AND-graph vertex cover of 256 or fewer variables occurs with probability below `2^-11098` at `n = 4096`. That figure assumes the GRAPH stream behaves as a random oracle.
- **Toy forged two ways, without the key, as expected.** A cheating prover passes each repetition with probability 2/3, so the forger grinds about `(3/2)^16 = 657` attempts. Toy keys can also simply be inverted, in under 100 ms each. This confirms the soundness arithmetic behind `T = 438`.
- **No parser or verification bugs.** Both implementations rejected all 73,934 malformed inputs without a panic or exception. They accepted the 8 honest controls and never disagreed. The review did find zeroization gaps in Rust and gaps in Python's tests. Two of the Rust gaps are fixed (one only partly) and the Python tests are added; see A4. It also found that one sentence in the section 14 test plan was false as written.

## Who did what

Following section 15, the attack ideas and the implementation review came from separate models, given `spec.md` and the code:

- **Cryptanalysis:** an OpenAI model (`gpt-6.2-astra`). It wrote a written analysis, did some measurements, and critiqued the results.
- **Implementation review:** an Anthropic model (`claude-opus-5-5`). It read both implementations, ran its own fuzzing, and cross-checked the two.

The coordinating session (Claude) wrote and ran every script here. All timings are single-threaded, on an AMD EPYC 9684X with other instances running alongside. The software was Python 3.10, CryptoMiniSat 5.18.0 through `pycryptosat`, and CaDiCaL 1.9.5 through `python-sat`.

Instances (`rtlib.py`) use the section 5.1 graph derivation at `n = m`, and a planted random secret `x` with `y = G(x)`. For sizes that are not powers of two, indices are drawn by rejection sampling, which keeps the graph uniform. An attack succeeds if it finds any preimage of `y`, because the proof shows knowledge of some witness, not of the key's `x`.

## A1. Invert `G` with a SAT solver

`sat_invert.py` encodes each output bit as one native XOR clause plus three clauses for the AND term. CryptoMiniSat then searches for any preimage, and the script checks every solution against `y`. CryptoMiniSat sees the XORs natively, through its Gauss-Jordan module. As a comparison, CaDiCaL gets the XORs expanded to CNF.

```
python3 sat_invert.py --sizes 64 80 96 112 128 144 160 176 192 --samples 20 --time-limit 7200 --jobs 180 2> results/sat_cms_64-192.log
python3 sat_invert.py --report results/sat_cms_64-192.log
```

CryptoMiniSat, 20 instances per size, 2-hour limit (`results/sat_cms_64-192.md`):

| n = m | solved | median time (s) | log2 median | other preimage |
|---|---|---|---|---|
| 64 | 20/20 | 0.060 | -4.06 | 14 |
| 96 | 20/20 | 0.415 | -1.27 | 17 |
| 128 | 20/20 | 11.985 | 3.58 | 16 |
| 160 | 20/20 | 90.270 | 6.50 | 14 |
| 176 | 20/20 | 1502.125 | 10.55 | 19 |
| 192 | 13/20 | 3035.830 | 11.57 | 11 |

The results file also has the sizes in between and counts of instances solved within fixed budgets. Fits of `log2(median seconds)` over `n = 64..192`, extrapolated to 4096:

| model | slope | residual sum of squares | log2 seconds at 4096 |
|---|---|---|---|
| `a + b n` | 0.124 | 4.82 | 497 |
| `a + b n / log2 n` | 1.086 | 5.87 | 354 |
| `a + b sqrt(n)` | 2.709 | 9.20 | 146 |

How to read this:

- **The linear model fits best.** Local slopes between neighbouring sizes do not fall as `n` grows; they range from 0.04 to 0.25 with no trend.
- **Only the `sqrt(n)` model, which fits worst, would put `G-256` within reach.** One second is about `2^31.5` cycles, so its `2^146` seconds is well under `2^256` operations. Runs held out at `n = 224` reject this fitted curve (A1b).
- **These are scenarios, not estimates.** Extrapolating from `n <= 192` to 4096 spans a factor of 21.
- **A partial median would mislead.** While the run was in progress, the median of the instances finished so far seemed to flatten between 160 and 192. That was survivor bias, and it disappeared once all instances finished. The script now counts a timeout as an infinite time when it takes the median.
- **The fiber is large.** Most solutions are a different preimage from the planted one. The red-team model proposed a certificate that every sampled `n = 4096` instance has at least `2^55` preimages: a set of coordinates that can be flipped in any combination without changing the output. `python3 fiber_bound.py --certify 64` reproduces it on 64 graphs (`results/fiber_bound.md`): 55 to 93 such coordinates per graph, mean 74.7, each checked by flipping random subsets.

**Larger sizes and CaDiCaL:** see A1b at the end.

## A2. Guess-and-linearize, guess-and-decode, guess-and-determine

These are cost models, computed on the planted solution path. They decide which coefficients survive linearization using the planted secret's values, so they measure rank on that path only. Each gives the exponent of one attack, not a bound on security in either direction. The red-team model pointed out two biases:

- **Overstated cost:** the models enumerate a whole affine space where one solution would do.
- **Possibly understated cost:** the pruning and the lookahead rest on unvalidated assumptions about wrong branches.

**Guess-and-decode** (`guess_decode.py`; `results/guess_decode.md`, 4 graphs per size):

- **Method:** take the greedy guess-and-linearize attack of `goldreich.py` (`E_lin`), then add Prange-style decoding. The decoder assumes `x[v3] x[v4] = 0` in `k` randomly chosen still-quadratic equations, which holds for all `k` with probability `C(Q-w, k)/C(Q, k)`, and solves the system.
- **Result:** decoding gains 0.4 to 3 bits at every size; at `n = 4096`, `E_dec = 1135` against `E_lin = 1138`. A guessed variable linearizes about two equations and removes one unknown, which is worth more than the 0.415 bits a noisy equation costs. With `m = n` there are no redundant equations to decode against. Treating the AND terms as independent noise at rate 1/4 gives the same numbers.
- **Verdict:** failed. It is no meaningful improvement.

**Guess-and-determine with propagation** (`guess_determine.py`; `results/guess_determine*.md`):

- **Method:** keep the linear system in reduced echelon form. A variable whose unit vector lies in the row space is determined. A determined variable linearizes every equation where it sits in an AND position, which can determine more variables, and so on. This propagation step is what `goldreich.py` leaves out.
- **`E_gd`** is the number of guesses plus the remaining dimension.
- **`E_prune`** models a tree search that abandons a branch when one of its linearized equations has a left-hand side already implied by the system and fails as a check. It assumes each check halves the wrong branches, which has not been validated.

| n = m | E_static (goldreich.py) | E_gd | E_prune | E_prune / n |
|---|---|---|---|---|
| 256 | 72.5 | 46.0 | 42.7 | 0.167 |
| 1024 | 282.0 | 201.5 | 186.5 | 0.182 |
| 4096 | 1137.8 | 803.5 | 745.9 | 0.182 |

**Lookahead:**

- **Method:** among the top `K` greedy candidates, pick the guess that gains the most rank after trial propagation. Each candidate is scored by the smaller rank gain of its two values. Only the candidate's own bit is tried both ways; the propagation after it uses the planted values of every other variable, so this is still a planted-path heuristic.
- **`K = 32`** (`n <= 2048`): `E_prune / n` falls to 0.156 at `n = 256` and 0.175 at 2048. `E_gd / n` falls to 0.169 and 0.191.
- **All candidates** (`n <= 256`): `E_prune / n` = 0.144 at `n = 256`.

The modeled exponents grow by 0.16–0.18 per bit. The SAT solver's log time grows by 0.124 per bit. The units differ (modeled branches against seconds), so only the growth rates can be compared. They suggest the solver gains something the models do not capture, but the comparison is no stronger than that. Read literally, the models put `E` at about 750–800 for `n = 4096`, with no lookahead run at that size.

Commands: `python3 guess_decode.py`, `python3 guess_determine.py`, `python3 guess_determine.py --sizes 64 128 256 512 1024 2048 --lookahead 32` and `python3 guess_determine.py --sizes 64 128 256 --lookahead 100000`, each with `--samples 4`.

## A3. Forge on toy without the key

`forge_toy.py --keys 20` forges under 20 fresh toy keys, two ways (`results/forge_toy.md`):

1. **Cheating prover through ZKB++.**
   - **Setup:** run the three parties honestly on the wrong witness `w' = 0`, so the shares XOR to `G(w')`.
   - **The cheat:** flip party 2's AND transcript bits wherever `G(w')` and `yG` differ. Each Goldreich AND gate feeds only its own output, so this moves party 2's output share by exactly the difference.
   - **What passes:** openings `e = 0` and `e = 1` are then consistent, because the verifier takes party 2's transcript from the signature. Only `e = 2` recomputes party 2's transcript and fails.
   - **Cost:** grind fresh salts until no trit is 2. That took a mean of 588 attempts (median 466; `(3/2)^16 = 657` expected) and about a second in Python. Both implementations accept all 20 forgeries.
   - **At full size:** the same attack costs `(3/2)^438 = 2^256.2` attempts on G-256 and GA-256. No cheating strategy wins all three challenges of a repetition without a witness, so the 2/3 rate per repetition is the right base. Parallel repetition here is a single three-move protocol. The Kales–Zaverucha attack targets five-move protocols, so it does not apply.
2. **Inversion.** CryptoMiniSat finds a preimage of a toy `yG` in about 70 ms. The signer then runs honestly with that preimage as the witness. All 20 forgeries verify in both implementations. In 12 of 20 keys the preimage differs from the key's `x`.

**Verdict:** both succeed, as expected for a set with "Security: none".

Ideas that failed:

- **Transcript binding.** The hidden party's output share is not sent; it is reconstructed from `Y` and still enters `D_j` in party order. `mu` binds the public key and the context length. Tapes and commitments bind salt, repetition and party. Neither reviewer found a missing binding.
- **Reusing `rnd`.** Repeating `rnd` across different messages does not repeat the SIGNSEED input. Repeating it for the same message reproduces the same signature, not a second opening.
- **`T`.** `T = 438` is the smallest `T` with `(2/3)^T <= 2^-256`: 437 repetitions give `2^-255.6`.

## A4. Parser and implementation bugs

`fuzz_verify.py` runs both implementations on the same inputs. The Rust side goes through `rust/sprig-tools/src/bin/verify-oracle.rs`, which reports panics as well as results. A finding is any Python exception, any Rust panic, any disagreement between the two, or any mutated input that is accepted.

The mutations:

- **Bits:** every single-bit flip on toy, and 64 sampled flips on G-256 and GA-256.
- **Length:** truncation and extension by 1 byte, 8 bytes and one response; the empty and header-only signatures.
- **Challenge field:** each trit set to 3 (all positions on toy, 16 sampled positions on G-256 and GA-256), and nonzero `chal` padding.
- **Structure:** trits changed with the length fixed up, swapped responses, and random bodies that parse and run the MPC on garbage.
- **Key and context:** wrong `pk` lengths, random, all-zero and all-ones `pk`, and 255- and 256-byte contexts.

```
cd ../rust && cargo build --release -p sprig-tools --bin verify-oracle && cd ../analysis
python3 fuzz_verify.py
```

Results (`results/fuzz_verify.md`): 73,672 toy, 135 G-256 and 135 GA-256 inputs, 8 of them honest controls. Only the honest controls were accepted. There were no exceptions, no panics and no disagreements. The script stops if the Rust oracle does not return exactly one result per input.

The implementation reviewer also ran its own checks. They were run on copies outside the repository and are not reproduced by the scripts here, so they count as reported observations. It:

- cross-checked 45 Python-signed signatures against Rust (byte-identical keys and signatures);
- fuzzed Rust 20,000 times on toy and 30 times on G-256;
- fed Python's `verify` wrong types and a 50 MB signature.

It confirmed the following in both implementations:

- **Parsing:** the section 11 parse order; the exact-length check comes before any response is read; Rust's allocation is bounded by `T`.
- **Context:** 255 bytes is accepted and 256 rejected.
- **Verifier logic:**
  - the opened parties are `(e, e+1)`;
  - the AND share uses `r_e` and `r_{e+1}`;
  - INV flips only party 0's share, and public inputs are shared as `(p, 0, 0)`;
  - `w2` goes only into party 2's commitment;
  - the hidden output is `Y XOR out_e XOR out_{e+1}`.
- **AES circuit loading:** strict, and checked by hash first.
- **Rust:** no secret-dependent branches.

Findings and what was done:

| # | Finding | Severity | Action |
|---|---|---|---|
| F1 | Rust `Derived::witness` grew a vector holding `x` to append `k`, freeing the old buffer without wiping it (GA-256 signing). | low | Fixed: the vector is allocated at full length first. Regression test `keygen::tests::witness_does_not_reallocate`. |
| F2 | Rust's `sha3` was built without its `zeroize` feature, so Keccak states that absorbed `sk_seed`, party seeds and tapes were not wiped on drop. | low | Fixed: `features = ["zeroize"]`. The `digest` crate's block buffers (at most one partial block) were still not wiped at the time. Later the implementation got its own SHAKE256, which has no block buffer and wipes its state. |
| F3 | Moves of `Zeroizing<[u8; 32]>` can leave stack copies. | very low, not verified | Not fixed; this is a general Rust limitation. |
| F4 | Python `verify` returns false, and `sign` raises, for `bytearray` or `memoryview` arguments. | API note | Not changed. The spec's inputs are byte strings, and rejecting other types is safe. |
| F5 | Python's `ShakeStream` keeps a growing prefix, against section 13's fixed memory bound. | spec/code mismatch | `hashlib` cannot squeeze incrementally. Section 14 now says section 13's zeroization, secret-independence and memory rules bind the reference implementation, and a second implementation that cannot meet them must say so. `python/README.md` says so, with the memory actually used. |
| F6 | Python `verify` builds the circuit before parsing the signature. | informational | Not changed. The result is the same, and section 10's step order allows it. |
| F7 | Python's tests lacked two required section 14 items: the exhaustive single-bit flip test on toy and the wrong-witness test. | test gap | Both tests were added to `python/tests/test_signatures.py`. |
| F8 | Section 14 said "a signer whose witness `w'` satisfies `C(w') != Y` cannot produce a verifying signature". As a universal claim that is false: A3's cheating prover does it on toy. | spec wording | Section 14 now describes the test as an honest-procedure regression test and points to A3. |

F1, F2 and F7 implement rules the spec already had, so the spec needed no change for them.

## A5. Weak graphs, and choosing values instead of guessing them

**Spread between graphs.** The surveys cover 256 graphs at `n = 256` and 64 at `n = 1024` (`guess_determine.py --sizes 256 --samples 256`, `--sizes 1024 --samples 64`, and the same for `guess_decode.py`; `results/*_survey.md`).

| quantity | `n = 256`: sd | `n = 256`: lowest | `n = 1024`: sd | `n = 1024`: lowest |
|---|---|---|---|---|
| `E_prune` | 3.0 | 3.6 sd below the mean | 5.0 | 2.6 sd below |
| `E_lin` | 3.5 | 3.1 sd below | 7.4 | 1.8 sd below |

At `n = 4096` the standard deviation is about 14 bits (4 graphs). A graph 500 bits below the mean would be about 35 standard deviations out. The surveys cannot exclude a rare weak class. They show only that none of the 320 sampled graphs was far from the mean.

**Structural weaknesses checked:**

- **Graph derivation:** `65536` is a multiple of `n`, so masking is unbiased, and the five indices are distinct.
- **Unused variables:** about 25 per key at 4096. They only enlarge the set of preimages.
- **Duplicate AND monomials:** about one pair per graph is expected, which is too few for linearization to exploit.

**Small vertex covers.** If the attacker sets a vertex cover of the AND graph (edges `v3 v4`) to constants, the system becomes linear. The cover must be small for that to help.

- The leaf-removal lower bound on the minimum cover is 1611 at `n = 4096`; the greedy cover is 1675 (`guess_decode.py`).
- `fiber_bound.py` bounds the probability that a cover of `s` or fewer variables exists: `C(n, s) (1 - (n-s)(n-s-1)/(n(n-1)))^m`. For `s = 256` this is `2^-11098.65`. The bound treats the GRAPH stream as a random oracle.

**Choosing the cover's values instead of guessing them** (the red-team model's idea, checked by `fiber_bound.py`). Any preimage will do, so could the attacker fix the cover to chosen values, say all zero, and hope that some preimage survives? The model bounded this for real (planted) keys:

- Bound on the expected number of preimages: `log2 E[F(G(X))] <= 324.37` at `n = 4096`.
- By Cauchy–Schwarz, a set of `K` restrictions, each fixing at least `s` bits and all chosen from the graph alone, succeeds with probability at most `sqrt(K 2^-s E[F])`.
- One restriction of a minimum cover succeeds with probability at most `Pr[cover <= s] + 2^((324.37 - s)/2)`, for any `s`. The best choice, `s = 1215`, gives `2^-446.9 + 2^-445.3`, a total of `2^-444.9`.
- When the minimum cover exceeds 1215, a family of restrictions needs at least about `2^889` members to succeed half the time.

This bound does not cover restrictions chosen adaptively from the target, which is what A1 and A2 do.

**Verdict:** no weak graph class found.

## Ideas considered but not run

- **Gröbner bases and XL.** No algebra system is installed, and degree-2 linearization has nothing to cancel: with `m = n`, about one pair of equations shares an AND monomial. CryptoMiniSat's Gauss-Jordan module and A2's propagation already use the linear structure. This is open for someone with Magma or msolve.
- **Quantum speedups** (section 12.4 item 4). Not attempted. Grover-style search over A1's or A2's guesses would at most halve the exponent. Applied to the linear extrapolation, that is about 250 bits, and the trend is not established to that precision.
- **Side channels and fault attacks** (section 12.4 item 7). Not attempted.
- **Where alternative preimages differ.** The red-team model suggested measuring this for SAT solutions on the first guessed coordinates. That would test whether the planted-path models miss useful branches. Not done.

## Changes to the security picture

Section 12.2 now reports these measurements and the revised margin. Section 12.4 items 2 and 3 record what was tested. Section 14 has the wording fix (F8) and the scope of section 13's rules for a second implementation (F5).

## A1b. Larger sizes and CaDiCaL

**CryptoMiniSat at `n = 224` and 256** (16 instances each, 4-hour limit):

```
python3 sat_invert.py --sizes 224 256 --samples 16 --time-limit 14400 --jobs 32 2> results/sat_cms_224-256.log
python3 sat_invert.py --report results/sat_cms_64-192.log results/sat_cms_224-256.log
```

None of the 32 instances finished within 4 hours (`2^13.81` s). The first run was fitted on `n <= 192` before these sizes were run. Each of its models predicts the median at `n = 224` (`results/sat_cms_all.md`):

| model | predicted log2 median at 224 | predicted log2 median at 256 |
|---|---|---|
| `a + b n` | 15.25 (about 11 h) | 19.23 |
| `a + b n / log2 n` | 14.75 (about 7.5 h) | 18.35 |
| `a + b sqrt(n)` | 13.64 (about 3.5 h) | 16.44 |

What the held-out sizes show:

- **The fitted `sqrt(n)` curve is rejected.** It is the scenario that would break G-256, and it puts the median at 224 below the limit. If that were right, each instance would finish within the limit with probability at least 1/2. 0 of 16 then has probability at most `2^-16`, taking the instances as independent.
- **The other two models survive.** Their medians at 224 lie above the limit, so 0 of 16 is consistent with both.
- **What this does not show:** the held-out data reject one fitted curve, not every slower-than-linear growth law. They also say nothing about what happens between 256 and 4096.

**CaDiCaL comparison at `n = 64 .. 192`** (20 instances each, 2-hour limit; `results/sat_cadical_64-192.md`):

```
python3 sat_invert.py --solver cadical195 --sizes 64 80 96 112 128 144 160 176 192 --samples 20 --time-limit 7200 --jobs 120 2> results/sat_cadical_64-192.log
python3 sat_invert.py --report results/sat_cadical_64-192.log
```

**How the limit is enforced.** CaDiCaL runs through `python-sat`, whose CaDiCaL backend does not support interrupts. Each instance therefore runs in a child process that the parent kills at the limit. A solved instance's time is measured inside the child and covers the solve only. The limit is wall-clock time for the whole child, so it also counts interpreter start-up and building the CNF, a few seconds at most. An earlier CaDiCaL run had no working limit; it was stopped and its data discarded.

| n = m | solved | median time (s) | log2 median |
|---|---|---|---|
| 128 | 20/20 | 7.355 | 2.88 |
| 160 | 20/20 | 93.500 | 6.55 |
| 176 | 18/20 | 1198.330 | 10.23 |
| 192 | 12/20 | 4632.195 | 12.18 |

**Result.** CaDiCaL sees the XORs only as CNF clauses, yet it performs about like CryptoMiniSat with native XORs:

- **Medians:** CaDiCaL's are lower up to `n = 128` and at 176, and higher at 144, 160 and 192 (4632 s against 3036 s at 192).
- **Linear fit over `n = 80 .. 192`:** slope 0.144, against CryptoMiniSat's 0.124. The residual sums of squares are 2.30 for the linear fit, 2.93 for `n / log2 n` and 4.95 for `sqrt(n)`.

Native XOR handling therefore shows no large advantage at these sizes. No controlled comparison isolates its effect. Of the two solvers' measured rates, 0.124 per bit is the faster.
