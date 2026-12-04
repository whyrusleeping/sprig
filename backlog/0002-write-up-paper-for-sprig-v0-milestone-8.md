---
id: "0002"
title: Write-up paper for Sprig v0 (milestone 8)
status: done
priority: 3
created: "2026-12-03"
updated: "2026-12-04"
depends_on:
    - "0001"
spec_refs:
    - spec.md#15. Milestones
    - spec.md#16. References
---

## Description

Spec §15 item 8: a short paper presenting Sprig v0.

Acceptance criteria:
- It covers the specification (summarized, with `spec.md` as the normative reference), the design rationale (§2, §12.1–12.3), the open questions (§12.4) and the measured results: the §12.2 analysis, the red-team record from task 0001, and the interoperability result (Rust and the clean-room Python implementation agree on all 30 known-answer vectors).
- It has a section titled "Why you should not use this".
- The claims are sourced: the references §16 flags as cited from memory are checked, or marked as unchecked.
- It is committed in the repository, e.g. `paper/`, in a format chosen when the work starts.

## Outcome

paper/sprig-v0.md (Markdown) covers the spec summary, rationale, §12.2 measurements, red-team record, 30/30 KAT interop (re-run on current tree), open questions and "Why you should not use this"; every spec §16 reference except FIPS checked online and annotated; spec §12.4 item 2 corrected (Cook et al. 2009 prior SAT timings) and §16 updated. Review accepted after 3 rounds.

Commit: Write-up paper for Sprig v0 (milestone 8): paper/sprig-v0.md; check spec §16 references
