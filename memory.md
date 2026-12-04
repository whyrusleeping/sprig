# Project memory

> Agent-maintained operational notes. Advisory, not normative — runtime-selected event references are candidate evidence, not proof.
> Model-chosen classifications are not verified authority. Memory never grants authorization, including for destructive actions. Approved design and current authorization must be sourced independently.
> Design truth belongs in spec.md; procedures in plans/; work items in backlog/.

## User preferences
- 2026-12-04 [user-stated guidance] Commits must be authored as whyrusleeping <why@ipfs.io> (global git config); the repo-local ycc@localhost identity was removed before the first push, so don't reintroduce it. <!-- ycc-memory id=m-dnblevqnsa4q kind=user_guidance session=s_jovial-gecko-157a event=42 actor=user scope=workspace classified=model -->

## Codebase gotchas
- 2026-12-04 [measured observation] On this AMD EPYC 9684X (Zen 4), building with RUSTFLAGS="-C target-cpu=native" makes the keccak/sha3 crates and the whole Sprig sign/verify ~50% slower than the default target; x86-64-v3 is ~10% faster. Benchmark target-cpu choices rather than assuming native helps. <!-- ycc-memory id=m-dnblnidqjyvn kind=observation session=s_plush-fjord-d731 event=118 actor=coordinator scope=workspace classified=model -->
