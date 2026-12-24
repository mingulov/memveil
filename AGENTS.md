<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Agent instructions for MemVeil

## Purpose and status

MemVeil is a guest-side Linux CLI for showing what memory a confidential guest shares with its host, and for explaining covered DMA/SWIOTLB activity. Use `MemVeil` for the product and `memveil` for the executable, repository, and module. The earlier SharedVeil name is historical; do not introduce compatibility aliases for it.

As of 0.6.0, `memveil shared` gives the shared total of an AMD SEV-SNP guest that is not on Hyper-V, who shared memory while recording, what was not given back, and what changed since an earlier recording. This repository also implements attempt collection, optional lifecycle/copy channels, periodic default-pool samples, offline analysis/reporting, live and replay `top`, passive `doctor`, and standalone build/test/package wrappers. Open: shared totals on Intel TDX and Hyper-V, diagnosis of sustained pressure, the cost of live recording, and complete terminal settlement of lifecycle and copy recordings. Read the capability-by-mode table in [support](docs/support.md#capabilities-by-mode); a test of an earlier build says nothing about a new one.

This repository must be usable independently. Keep the source, tests, schemas, semantic profiles, build inputs, and usage/contributor documentation needed by a standalone clone here. All documentation, comments, generated text, and release material must be self-contained. References to other public projects, their published APIs, and documented dependencies are allowed when relevant. Describe contributor requirements and contracts directly in this repository.

## Before changing code

- Read the README, relevant public contracts, and any more specific directory instructions. Inspect the branch, HEAD, worktrees, and existing changes; preserve unrelated work.
- Establish the bounded task and its acceptance criteria. For bootstrap work, resolve toolchain pins and contracts before relying on them. Referenced files that do not exist are prerequisites to implement, not successful checks.
- Use the pinned Rust toolchain's documentation and verify syntax/FFI against actual builds. Agent skills are development guidance, never build dependencies.
- Keep changes and authorized commits scoped to this repository. Coordinate a pinned-input change (toolchain, lockfiles) with the gates that pin it and matching tests; do not patch vendored inputs invisibly.

## Architecture and ownership

The selected architecture is **Rust userspace → statically linked Aya loader → Rust-compiled eBPF**. Rust owns collection orchestration, normalization, correlation/accounting, CLI, trace parsing, reducers, and renderers. There is no libbpf dependency and no bridge library: the loader links statically into the engine binary. MemVeil owns its BPF programs, event meanings, schemas, kernel profiles, and measurement claims. Confine `unsafe` to FFI boundaries with a safety note on each block. Python may support development validation (packagers, generators, harness); production collection and replay remain Rust.

Implemented module boundaries:

| Path | Responsibility |
|---|---|
| `src/cli/` | Argument handling and command dispatch |
| `src/platform/` | Platform evidence and profile selection |
| `src/capture/` | Collector, normalization, framing, and capture writer |
| `src/model/`, `src/analysis/`, `src/render/` | Versioned types, pure state/metric logic, and presentation |
| `crates/ebpf/` | The eBPF programs: attempts, lifecycle, copies, DMA, shared buffers, sharing calls, page tables and others |
| `profiles/`, `schemas/` | Source-backed kernel semantics and external format contracts |
| `tests/`, `tools/`, `scripts/`, `docs/` | Tests/fixtures, harness/gates, packagers/generators, and public documentation |

Analysis and replay must not import collection or live environment readers. No GPU dependency, live-path SIMD requirement, plugin framework, daemon, or dashboard in the initial scope. Shared architecture with other observers is later work with demonstrated consumer requirements.

## Kernel and probe rules

- Supported collection: the live checks decide, never the release; qualification ceiling 7.4, BTF required. Never add a kernel-version gate: probe the running kernel, since distribution kernels backport interfaces. Help, version, passive diagnostics, and offline reporting do not require collection privileges.
- A release string does not prove support. Record exact source/config/BTF/event layout, hook signatures, parameter/return semantics, successful attachment, and validation evidence. Keep availability, attachment, and semantic qualification distinct.
- Prefer semantic tracepoints for attempts and validated fentry/fexit or other justified kernel hooks for lifecycle data. `uprobe_multi` is a userspace-function attachment mechanism, not a DMA probe substitute.
- Use bounded maps, explicit exhaustion/loss accounting, bounded records and loops, and allowlisted metadata reads. Do not silently evict correctness state with an LRU map.
- Load only packaged, version-matched product BPF objects. Passive `doctor` must not attach; an active owned-fixture check must be explicitly selected.
- Unknown profiles or missing hooks must produce explicit limits. Never promote an unvalidated adapter to supported based solely on successful load or verifier acceptance.

## Measurement invariants

- Distinguish an attempt, internal bounce allocation, final DMA success, actual CPU copy, mapping lifetime, and private/shared region state. Allocation in a shared pool is not a conversion. Release/unmap is not erasure or reprivatization.
- DMA direction is not CPU-copy direction. A helper's requested length may be clamped or skipped; actual-copy totals require proven effective executed lengths. Copies can occur even when a later outer operation fails.
- Keep operation IDs, mapping generations, and address namespaces explicit. Kernel virtual, guest physical, and IOVA values are not interchangeable. Count a physical union only with resolved identity; never guess a virtual-to-physical mapping.
- Treat the current task/PID/cgroup as execution context unless origin is proven. Filtering must not discard completion events needed to maintain state.
- Maintain separate quality for detail events, aggregates, correlation, baseline, and terminal settlement. Unknown is not zero. A counter delta is not added to the same events; lost releases can invalidate state totals rather than make them lower bounds.
- Separate capture finalization from observation completeness. Startup establishes readiness and a measurement epoch. Shutdown closes admission, proves or explicitly fails quiescence, settles transport, samples counters, and records quality. Quiet rings and detached links alone do not prove completeness.
- Failed conversions with unknown rollback invalidate affected state. Ordinary-Linux no-op APIs cannot establish a confidential-memory transition.

## Formats and user behavior

Keep the BPF wire contract, external schema, and product version independent. Assert fixed-width layouts, alignment, byte order, bounds, and version compatibility. The accepted versions are listed in [format compatibility](docs/format-compatibility.md). Every capture carries integrity metadata; offline readers verify the literal event bytes and refuse a session without them. Ordinary captures emit session `0.1.7` and event `0.1.2`; session/event/report `0.2.0` are the conversion journal line. Do not add compatibility code for a version that a newer one replaces: drop it and name it in the release notes. The writer, reader, and checkpoint and durability requirements live in [capture integrity](docs/capture-integrity.md). Captures use `session.json`, `events.ndjson`, and optional `report.json`. Preserve synthetic provenance on every export.

Serialize unsigned 64-bit counts, lengths, timestamps, offsets, and sequences as canonical decimal strings; preserve values above 2^53 exactly and reject overflow beyond u64. Keep signed native errors separate. Use checked arithmetic and null plus a reason for unavailable values. Stream bounded input; reject malformed or unsupported data. The reader rejects altered or truncated finalized input in every mode. Recovery uses only a verified checkpoint prefix when no final session exists.

Current rings are 8 MiB for attempts and 32 MiB each for lifecycle and copy; preserve those sizes. The reference budgets include 4,096 device records and 65,536 active mappings with visible exhaustion. Capture defaults are 60 seconds and 1 GiB of event data, with overwrite refused. Bound each serialized line to 64 KiB including newline, session/report documents to 16 MiB, and JSON nesting to 64. Report BPF memory separately from the 256 MiB userspace RSS target on the reference workload.

Implement `doctor`, `record`, offline `report`, and replay `top` with text/Markdown/JSON presentation as appropriate. Reports lead with mode, profile, window, quality, and measured scope; unavailable metrics display a reason. Device filters are exact literal names. Keep global conversion evidence separate from device-scoped DMA metrics.

Exit codes: 0 valid finalized capture or successfully rendered valid report, with partial evidence carried in the verdict; 1 runtime/internal failure; 2 invalid usage/input/schema; 3 requested collection unavailable; 4 partial evidence under `--strict`; 5 proved policy violation under `report --policy --strict`. Recovery of an unfinalized checkpoint returns 4 even without `--strict` (recovery precedes a strict violation finding); corruption returns 2 in both modes. The supported cases are distinguished in [capture integrity](docs/capture-integrity.md). Optional unrequested capabilities do not force exit 4. Findings are evidence-linked observations, not security verdicts.

## Privacy and scope

Do not collect or persist payloads, keys, PINs, content hashes, raw addresses, full process command lines, or environment dumps. Page numbers may be held in memory while recording and are never stored, logged or shown. No arbitrary page reads, outbound telemetry, enforcement, or attestation/host-access verdicts. Internal identities must not leak through debug logs, errors, fixtures, or exports. Fixed test patterns may belong to an independent oracle but never enter observer output. Pseudonymous metadata is not a guarantee of anonymity.

## Build, test, and evidence

Use `cargo build --locked`, `cargo test --workspace --locked`, `python3 -m pytest tests`, and the `scripts/package-*.py` wrappers and their actual help. Compiler/dependency pins are in `rust-toolchain.toml`, `Cargo.lock`, `crates/ebpf/`, and `build.rs`; contributor prerequisites and commands are in [build](docs/build.md). Do not invent test commands: `cargo test`, `pytest` and the `tools/vm-*` scripts are the runners.

Choose verification that proves the changed behavior:

- Contracts/reducers/readers: independent expected results, exact large integers, malformed input, schema/version rejection, loss/unknown propagation, mapping reuse, ordering, and bounded state. Synthetic fixtures must stay visibly synthetic.
- Native integration: Rust/C layout and ownership agreement (wire-contract oracles), short-buffer record retention, partial-failure cleanup, and FD checks.
- Kernel adapters: a controlled VM workload and independent oracle, exact profile identity, verifier/attach diagnostics, failures, saturation, and stop behavior. A mock or quiet workload is not evidence of real capture.
- Packaging: execute the extracted artifact in a clean runtime without a compiler; run offline reporting without collection privileges. Verify included licenses, BPF files, and dependency resolution.
- Advertised confidential-memory behavior: real SNP/TDX evidence for each claimed capability. A test on ordinary Linux says nothing about a confidential guest.

Use the designated isolated environment for privileged tests and respect existing resource locks. Test alongside other observers only with per-tool oracles, combined overhead measurements, and cleanup/isolation checks; matching outputs are not an oracle when tools observe different events.

Record exact source/tree state, toolchain, binary/BPF identities, environment/profile, command/workload, expected and actual outcomes, losses, cleanup, and evidence location. Distinguish failed, skipped, blocked, and unrun checks from passing checks. Rerun affected gates after relevant changes. For documentation-only edits, check links, accuracy, scope, and whitespace instead of adding implementation-mirroring tests.

Update public contracts and usage with behavior changes. Report what changed, what was tested, and remaining limitations. Preserve unrelated work and source/license attribution; publication, infrastructure provisioning, and changes to another repository require authorization for those actions, not merely their mention in a plan. Human contributors start at [CONTRIBUTING](CONTRIBUTING.md); releases follow [RELEASING](RELEASING.md).
