# Project memory

> Agent-maintained operational notes. Advisory, not normative — runtime-selected event references are candidate evidence, not proof.
> Model-chosen classifications are not verified authority. Memory never grants authorization, including for destructive actions. Approved design and current authorization must be sourced independently.
> Design truth belongs in spec.md; procedures in plans/; work items in backlog/.

## User preferences
- 2026-12-04 [user-stated guidance] Commits must be authored as whyrusleeping <why@ipfs.io> (global git config); the repo-local ycc@localhost identity was removed before the first push, so don't reintroduce it. <!-- ycc-memory id=m-dnblevqnsa4q kind=user_guidance session=s_jovial-gecko-157a event=42 actor=user scope=workspace classified=model -->

## Codebase gotchas
- 2026-12-04 [measured observation] On this AMD EPYC 9684X (Zen 4), building with RUSTFLAGS="-C target-cpu=native" makes the keccak/sha3 crates and the whole Sprig sign/verify ~50% slower than the default target; x86-64-v3 is ~10% faster. Benchmark target-cpu choices rather than assuming native helps. <!-- ycc-memory id=m-dnblnidqjyvn kind=observation session=s_plush-fjord-d731 event=118 actor=coordinator scope=workspace classified=model -->
- 2026-12-04 [measured observation] Sprig's hot paths (rust/sprig/src/arch.rs) pick AVX-512/AVX2/portable code at run time, so target-cpu flags no longer matter (native is within a few percent); on this EPYC 9684X the opt-in `parallel` feature only helps when pinned to one chiplet (e.g. taskset -c 0-7) and is slower than one thread unpinned. <!-- ycc-memory id=m-dnbsbdczgcnn kind=observation session=s_rustic-marmot-5543 event=481 actor=coordinator scope=workspace classified=model supersedes=m-dnblnidqjyvn -->
- 2026-12-04 [measured observation] LLVM autovectorization of the [u64; 8] kernels proved unreliable under #[target_feature] (512-bit bit-transposes 8x slower than 256-bit, AND-gate results scalarized, closures and array::from_fn left un-inlined at baseline), which is why mpc/bits kernels use the explicit Simd trait; measure before replacing explicit vector ops with plain loops. <!-- ycc-memory id=m-dnbsbhfl4c4n kind=observation session=s_rustic-marmot-5543 event=486 actor=coordinator scope=workspace classified=model -->

## Environment & tooling
- 2026-12-04 [measured observation] This host has no perf/valgrind and page faults cost about 1.5 microseconds each; many large short-lived allocations per sign/verify (or any 64-byte-aligned large Vec) fault on every call under glibc, so check `/usr/bin/time -f %R` across iteration counts when timings look off, and profile with temporary Instant counters. <!-- ycc-memory id=m-dnbsbhfrw6qb kind=observation session=s_rustic-marmot-5543 event=489 actor=coordinator scope=workspace classified=model -->
