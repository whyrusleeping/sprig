---
id: "0001"
title: Red-team Sprig v0 (milestone 7)
status: done
priority: 2
created: "2026-12-03"
updated: "2026-12-04"
depends_on: []
spec_refs:
    - spec.md#15. Milestones
    - spec.md#12.4 Open questions for expert review
    - spec.md#12.2 Why these Goldreich parameters
---

## Description

Spec §15 item 7: give a separate model `spec.md` (and the implementations as targets) and ask it to break the scheme. Record everything it tried, including failed attempts.

Scope (from §15, §12.4 and the §12.2 measurements):
- **Invert `G` at reduced sizes.** Attack `n = m` from 64 up as far as feasible. Compare against the greedy guess-and-linearize cost in §12.2 (`E ≈ 0.28 n`). Aim especially at attacks that use the still-quadratic equations, and at guess-and-decode in the style of Yang et al.
- **Weak graphs.** Look for graph properties that make inversion much cheaper, and estimate how often they occur under the §5.1 derivation (§12.4 item 3).
- **Forge on toy.** Try to forge without the key on the toy set, through the Fiat-Shamir/ZKB++ layer rather than by inverting `G`.
- **Parser and implementation bugs.** Malformed keys and signatures against `rust/sprig` and `python/sprig`: panics, exceptions, acceptance of non-canonical encodings, any disagreement between the two implementations.

Acceptance criteria:
- A written record, e.g. `analysis/redteam.md`, lists each attack tried, its setup, its measured cost or outcome, and failures as well as successes.
- Every attack script used is committed under `analysis/` and reproduces its reported numbers.
- Any break or bug found is fixed in the spec first, then in both implementations, with a regression test (§15: "fix the document first").
- §12.2 or §12.4 is updated if the results change the security picture.

## Outcome

Red team done; analysis/redteam.md records every attack. No break of G-256/GA-256: the best attack (SAT) grows ~0.124 log2 s per input bit up to n=192, and 0/32 instances at n=224/256 finished in 4 h, rejecting the fitted sqrt-growth break scenario. Guess-and-determine models give ~0.18–0.196n. No weak graphs found. Toy forged via cheating prover (~657 tries) and by inversion. Fuzzing (73,934 malformed inputs) found no verify bugs. Fixed a Rust zeroization gap (with regression test), enabled sha3 zeroize, and added the missing Python §14 tests. Spec §12.2/§12.4/§14 updated.

Commit: Red-team Sprig v0 (milestone 7): attack scripts, results and analysis/redteam.md
