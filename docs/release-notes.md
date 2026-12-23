<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil release notes

## 0.6.0 - What the host can read, on one screen

`sudo memveil shared` is the new first command. It records for ten seconds, or
while a command runs, and prints one screen: what memory the host can read, what
was given back or came back late, and what is not known, each with its reason.
The total and the lines about sharing need an AMD SEV-SNP guest that is not on
Hyper-V. See [what the host can read](shared.md).

The assessment now opens with the total: how much of its mapped memory an AMD
SEV-SNP guest shares with the host at the end of a recording that selected
`census`. When the evidence does not carry the number, the row says why and
shows none. It then says where that memory is: the I/O bounce pool, the DMA
pools, the kernel image's decrypted section, and the rest, whose owner is not
identified. When one of these cannot be trusted, the reason stands in their
place. See [first run](first-run.md).

The direct-map sweep behind the total covers exactly the RAM of the guest, up to
16 TiB; it stopped at 32 GiB and counted memory outside RAM at both ends. It
takes one step per page-table entry instead of one per page, supports 5-level
page tables, and repeats a sweep, at most twice, when the page tables or the
memory changed under it. A sweep that still does not add up gives no number.

Fixes to statements that were not true, and to captures the recorder wrote
but the reader refused:

- The direct-map sweep refuses with `access-denied` when the kernel masks
  `/proc/iomem`, which it does without `CAP_SYS_ADMIN`. It used to sweep 1 GiB
  and call the result complete.
- The assessment declares `direct-map-census` by its closing sweep, not as
  `ambiguous-source`.
- A live conversion journal is no longer described as synthetic.
- Every recording prints the `ready` line once all its sources listen. A
  recording of the conversion journal alone, or of host interfaces, printed
  none.
- `--duration` counts from the `ready` line. It counted from the attach, so a
  slow start took part of it. The recorded window can now be longer than the
  duration by the time the start takes.
- The journal summary gives the time the journal itself was open instead of the
  recording's length. It adds the recording's length when the two differ, and
  names a late opening. See
  [conversion journal](conversion-journal.md#when-the-journal-listens).
- A report of a capture that recorded no attempts no longer opens with an
  attempts line; it shows the window.
- The assessment's `pool-occupancy` row names `in-use-bytes` and, where the
  capture has it, `pool-total-bytes`. It replaces `used-bytes`, which also
  changes the assessment JSON.
- Captures with only the conversion journal or only host interfaces record the
  guest technology the recorder identified instead of `unknown`.
- `report` reads a capture that holds the conversion journal together with
  attempts, lifecycle or copies, including pool-private copy markers.
- `top` shows the journal only on its own. Live `top` refuses the journal with
  other capabilities before recording, instead of failing after it; replay of
  such a capture points to `report`.
- Journal verdicts count the delivered records instead of always saying 0.
- The journal's loss comes from its own counters. It is zero only when all of
  them are present and zero, and a report names any nonzero one. Beside other
  sources, the journal block no longer shows their quality as its own.
- `record` and `top` refuse `--device` together with the conversion journal.
  They used to finish a capture that could not be opened.
- One recording can carry the census, object lifetimes, the mapping inventory
  and the egress context together. The three without hooks no longer need a
  declaration in the profile.
- A default selection that no profile can record says which capability is
  missing for this guest, instead of naming a profile for another platform.
- An AMD SEV-SNP guest is identified on kernels without the `sev/vmpl` file,
  such as Amazon Linux 2023 with kernel 6.1, by the `sev-guest` platform device
  that the kernel registers only when it runs as SNP. It used to be `unknown`
  and recordings that need a known platform were refused. `doctor` shows it as
  `sev-device:present`. If that device exists but `/dev/sev-guest` does not,
  the guest is no longer called `ordinary`; `doctor` and `record` say to load
  the `sev-guest` module. See [guest identification](support.md#guest-identification).
- An isolated Hyper-V guest, such as an Azure confidential VM, is no longer
  called `ordinary` when its kernel shows no SNP or TDX device. Hyper-V states
  the isolation type and the paravisor in CPUID; `doctor` and the report show
  them as the hypervisor's statement, not attested. The guest type is `unknown`
  and exposure sources use the platform label `hyper-v`. Nothing more can be
  recorded there than before. Tested with synthetic CPUID leaves, not on a real
  isolated guest. See [isolated Hyper-V guests](support.md#isolated-hyper-v-guests).
- A refusal on a guest with contradicting evidence names the contradiction. It
  asks for root only when some of the guest evidence was unreadable.
- Help and documentation give one statement of where live collection stands,
  and the [exposure coverage](exposure-coverage.md) page matches what ships.

Every download now holds the same static program:

- The DEB and the RPM need no other package and no glibc version. One file
  installs on Debian, Ubuntu, Fedora and AlmaLinux, old and new.
- The glibc archive `memveil-VERSION.tar.gz` is gone. Use
  `memveil-VERSION-linux-x86_64-musl.tar.gz`.
- The program runs on any 64-bit x86 CPU; the packages no longer ask for
  x86-64-v3.
- The RPM is in format 4 with SHA-256 digests, so Enterprise Linux 9 and
  newer read it without extra tools.
- The single file `memveil-VERSION-linux-x86_64-musl` works on its own:
  download it, `chmod +x`, run. `doctor`, `record`, `top` and the profile
  verbs refused without a `profiles/` directory; now the program carries the
  shipped profiles. A packaged directory still comes first, and a broken one
  refuses. `doctor` and captures say which source was used, with the digest of
  the profile. See [profiles](profiles.md#where-profiles-come-from).
- A program outside a `bin/` directory no longer reads `../profiles`, and one
  inside reads it only if the directory belongs to the program's owner or to
  root and others cannot write to it; otherwise `doctor` and `record` say why.
  Pass `--profiles-dir` if you relied on that.
- `--profile ID` also accepts the ids of the two profiles under
  `profiles/explicit`. A shipped id always means the shipped profile, also when
  the current directory has a file of that name; name a file with a path.
- `doctor --profile` shows the source and digest of the named document, also
  when the answer is `unavailable`.
- A capture that has more evidence items than fit says how many were dropped.
- The doctor JSON has two new fields, `profile.source` and
  `profile.profile_sha256`.
- `gh attestation verify` works on all six release files, `SHA256SUMS` and
  the SBOM included.

Pre-release packages carry `~` in their RPM and DEB versions, so they sort
before the final release.

## 0.5.0 — Workload behavior profiles for Linux x86-64

This research preview lets you save and compare local workload references.
For a first experiment, download `memveil-0.5.0-linux-x86_64-musl.tar.gz`
and follow [the first-run guide](https://github.com/mingulov/memveil/blob/v0.5.0/docs/first-run.md).
Live collection on SNP, TDX and Hyper-V confidential VMs remains unqualified.
Start with [Compare an owned workload](behavior-profile.md). You can save a
reusable local reference, compare an update, and see an actionable reason
instead of a misleading zero when the source or metric is missing. Specify
which quality channels matter independently of whole-report strict mode.

A first run needs no reference: [assess one local capture](first-run.md) to
see witnessed facts, unavailable evidence and results of any explicit rules.
A [directional copy policy](exposure-policy.md) can flag retained guest-wide
bytes above a declared cap. The current native source remains partial, so
an under-limit live observation is inconclusive. Device selection applies
only to attempts. Where a marked capture includes qualified DMA-BUF pairs,
assessment can report a final release after completion. This evidence
concerns references and cannot establish page state.

Declare [experiment context](comparison-context.md) for live profile
comparisons. Missing or contradictory labels and mixed synthetic/live
inputs withhold numerical changes. The separate `profile residence` view reports coverage-qualified byte-time,
completed episode durations, repeated acquisition and open lower bounds.
Only explicit synthetic state models currently qualify for that view.

The optional native completion receipt records a guest-clock interval and the
last recorder-loop observation, not a host-independent deadline. The bounded
region policy distinguishes an observed restoration, a still-open obligation,
a failed conversion, and uncertainty. All six positive/negative policy
examples are **synthetic**. An ordinary Linux file read can demonstrate
receipt handling and partial inventory without measuring private/shared state.
Version 0.5.0 preserves existing event versions.
The older immutable schemas and unmarked recording behavior stay unchanged.

## 0.4.0 — Linux x86-64 R&D preview

Start with the static musl tarball. It includes the executable, reference
profiles, schemas, examples and license notices, and needs neither a host
glibc loader nor installed Rust. GNU tar, Debian and RPM packages are also
available. Build provenance applies to the downloaded files, not hardware
or capture completeness.

0.4.0 adds guest-side observation channels and offline comparisons.
The ordinary hookless mapping and egress context sources can run without
root. Live DMA and confidential-guest collection are not qualified by
this release; the bundled DMA, DMA-BUF, and TDX cases are synthetic replay
examples. Exit 0 can contain partial observations; use `report --strict`
when completeness is required.

| What changed since 0.3.0 | What the observation can establish | What it cannot establish |
|---|---|---|
| DMA paths and shared buffers | Distinguish observed DMA operations, virtio queue use, buffer creation and release on a matching ordinary guest. Ambiguous overlapping allocation identities are withheld. | A visible queue is not proof of traffic. DMA-BUF identity is not proof of shared origin. |
| Census, inventory and context | Preserve measured pool, mapping and registered-device counts. Resample guest controls; keep missing reads, missed ticks and unmeasured sources explicit. | Zero registered DAX devices is not a DAX-support verdict. Point samples do not prove absence across the window. |
| Journal, object lifetimes and guest interfaces | On specifically admitted configurations record source-scoped request/result and lifecycle evidence; replay existing captures without a device. | An observed wrapper return or guest-reported mode is not evidence of host access, encryption or successful re-privatization. |
| Offline compare and policy | Bind each side to an explicit workload, role and epoch; evaluate a scoped policy over verified evidence. A close-scan fact can now bind without editing or resealing its timestamps. | A refused comparison has no numeric delta. Missing evidence is not policy compliance. |

- `memveil report --format json CAPTURE` on exposure captures now includes
  named measurements, source windows/quality, and retained fact and object
  counts in report schema 0.4.0. Missing samples are not converted to zero.

The 0.4.0 ordinary-Linux preview retains the earlier attempt,
mapping-lifecycle, copy and pool channels. The [support table](support.md)
distinguishes candidate paths, admission requirements and platform limits.
An older trace replay proves reader compatibility, not a new live run.

## Earlier releases

### What 0.3.0 contained

- Everything in the 0.2.0 bundle: SWIOTLB bounce-attempt capture,
  mapping lifetimes, executed copies, pool samples, offline
  report/top/doctor, source/runtime packaging.
- `record --capability census`: hookless existing-sharing sweep
  with an honest late-attach baseline; unknown classes stay
  omitted, never zeroed.
- `record --capability mapping-inventory`: hookless MMIO/DAX/PCI
  snapshot scan persisted as `exposure_fact` event lines.
- Truncated-tail recovery verdicts and session admission for
  determined members (sequence order, session window, budgets,
  identities); see the support envelope for the exact rules.

## Known issues (0.3.0)

> **What this RnD release is — and is not**
>
> MemVeil 0.3.0 is a research-and-development preview for
> explaining SWIOTLB bounce behaviour and guest-view sharing
> from inside an ordinary x86-64 Linux guest.
> - **Not qualified on confidential VMs.** Collection is not
>   qualified on AMD SEV-SNP, Intel TDX, or Hyper-V
>   confidential guests. One historical SEV-SNP run exists
>   (older binary); TDX has not been run.
>   Ordinary-Linux results do not transfer. MemVeil performs
>   **no attestation** and its output is not evidence about
>   what a host or hypervisor did or could read**.
> - **Exposure facts are point samples.** A census sweep or
>   mapping scan never proves absence over the capture
>   window, and guest-view inventory is never hardware
>   truth. Compared values refuse across differing windows,
>   profiles, or bounded scans.
> - **Attempts are not copies.** `bounce_attempts` counts
>   tries; only the copy channel reports bytes actually
>   copied. **Unmapping is not erasure or re-privatization.**
> - **Exit 0 does not mean a complete measurement.**
>   `record`, `report`, and `top` exit 0 for valid output
>   with *partial* evidence; see the 0.2.0 notes below
>   for the full partial-evidence discipline, which
>   still applies.
>
> The hardened 0.3.0 ordinary-Linux preview does not
> qualify confidential collection; a later release must
> earn real SNP I/O and owned conversion/reversion
> evidence for its exact packaged bytes.

## MemVeil 0.2.0 notes (history)

Status: **attempt/lifecycle/copy development preview**. The version names
development bytes and schema compatibility, not a qualified full release.
The [capability table](support.md#capabilities-by-mode) is the support
contract for shipping collection, offline analysis, and laboratory work.

The 0.2.0 line rebuilt the userspace in Rust: collection, CLI, and reporting
come from the Cargo workspace, the BPF loader is statically linked,
and the inspection objects are embedded in the binary. The 0.1.0
bundle notes below stay as the history of that prerelease.

## Known issues

> **What this RnD release is — and is not**
>
> MemVeil 0.2.0 is a research-and-development preview for
> explaining SWIOTLB bounce behaviour from inside an ordinary
> x86-64 Linux guest. It records bounce *attempts* (try-counts
> and requested bytes), mapping lifetimes, and executed bounce
> copies, and replays captures offline. Read this before relying
> on any number it prints:
>
> - **Not qualified on confidential VMs.** Collection is not
>   qualified on AMD SEV-SNP, Intel TDX, or Hyper-V confidential
>   guests. One historical SEV-SNP run exists (older binary);
>   TDX has not been run. Ordinary-Linux results do not transfer.
>   MemVeil performs **no attestation** and its output is **not evidence about what a host or hypervisor did or could read**, and not a verdict on guest confidentiality.
>   `doctor`'s guest line (e.g. `guest: snp`) is a kernel-reported
>   signal, not platform proof.
> - **Attempts are not copies, and inner success is not DMA
>   success.** `bounce_attempts` counts tries; only the copy
>   channel reports bytes actually copied. A successful inner
>   allocation can still be followed by outer DMA failure.
>   **Unmapping is not erasure or re-privatization**: an
>   unmap/release ends a mapping lifetime; it says nothing about
>   later accessibility of the underlying pages.
> - **Exit 0 does not mean a complete measurement.** `record`,
>   `report`, and `top` exit 0 for valid output with *partial*
>   evidence (live terminal quality is partial by design). Read
>   the `verdict:` line, or pass `--strict` in scripts (exit 4
>   unless the verdict is `complete`). Rows shown as
>   `unavailable`/`withheld` mean "not measured" — never zero.
>   "No findings" means no diagnostic fired, not that the
>   condition was absent.
> - **Only the exact tested artifact is tested.** Kernel-matrix
>   results name one binary by hash (see release notes); the
>   matrix ran bundle mode of the canonical binary, byte-identical
>   to the `.deb` install (all three package binaries share one
>   sha256). Rows not listed as PASS carry no verdict;
>   the T5 and T8 campaigns measured all 20 matrix
>   kernels on this build — 8 T5-admitted rows plus 12
>   T8 rows (see `evidence/matrix/` in the evidence
>   archive).
>   A machine-local `qualify` receipt records that a smoke
>   capture worked on one host; it is not release qualification
>   and does not hash the memveil executable — re-run `qualify`
>   after any reinstall. Pool samples cannot diagnose sustained
>   pressure, and saturation (~153k records/s, lower pre-6.7)
>   degrades to partial/unknown rather than blocking.
> - **Metadata only, with fingerprints.** Captures contain
>   allowlisted measurement metadata only — no payload bytes,
>   keys, PINs, content hashes, raw addresses, full command
>   lines, or environment dumps (the shipped collector also never
>   writes process names/ids; the format reserves a
>   never-rendered execution-context block for other producers —
>   check a foreign capture before sharing it). Captures *do*
>   contain a per-boot identifier, device PCI names, and
>   kernel/build hashes: share a capture like you would share a
>   `dmesg` — deliberately, not anonymously.
> - **Privilege.** Recording needs root in the initial user
>   namespace (BPF load + tracefs); there is no supported
>   capabilities-only mode. Replay (`report`, `top DIR`) and
>   passive `doctor` are unprivileged and make no network
>   connections. This is an RnD prerelease: verify downloads with
>   the signed `SHA256SUMS.txt`; build from source if you need a
>   stronger chain — signed release custody returns at 1.x.

**Exit 0 does not mean complete measurement. Read the `verdict:` line, or pass `--strict` in scripts.**

Finalized session 0.1.4 captures now bind and verify literal event bytes,
counts, kinds and contiguous sequences. Report 0.1.4 exposes verified
bytes/events. Finalized corruption returns 2 with or without partial mode.
Legacy input remains readable with unverified arithmetic and no complete
channels; normal mode returns 0 and strict mode returns 4. This source change
does not qualify older packaged artifacts. See [capture integrity](capture-integrity.md).

New captures allocate a synced 17 MiB finalization reserve and publish a durable
empty checkpoint before readiness, then checkpoint every 10 seconds or 1,000
committed events. With no final session, `report --allow-partial DIR` verifies
and reports only the checkpoint prefix, returning 4. Final evidence always wins;
a corrupt final session never falls back. SIGHUP stops orderly and a lost final
stdout summary preserves the durable capture's exit and reports its path on
stderr. Full-filesystem and hard-power-cut qualification remain open; these
source changes do not qualify older packages.

One canonical binary: the bundle, `.deb`, and `.rpm`
binaries are byte-identical (sha256
`6fa00bfba2bbff4aecd5b8185a6d736b7170f12fbe26754fd51b97750395275d`);
matrix ran bundle mode of it, byte-identical to the
`.deb` install (matrix mode + binary hash per row in
`evidence/matrix/*/artifacts.json` in the evidence archive;
retained-`.deb` install journey receipt privately retained).

## What this bundle contains

- `record`: SWIOTLB bounce-attempt capture, requested bytes, attach-anchored
  window/deadline, and readable default-pool capacity/used/high-water
  samples at start, on a best-effort 1 s cadence (4,096 routine,
  then pressurized-only up to 64), and close,
  plus opt-in mapping-lifecycle and copy-actual channels on the admitted
  profile. Admission checks profile bindings, bridge, and privilege.
  Attempts are not outer DMA successes or actual copies.
- `report`: offline text/JSON/Markdown analysis. Lifecycle, copy, and mapping
  reducers consume the shipped channels on the admitted profile; region and
  pool reducers work only when input supplies their evidence. Allocation
  occupancy and byte-time are distinct from sharing lifetime.
- `top DIR`: periodic summaries of finished-capture replay prefixes.
  `top --output` observes live with provisional prefixes; the final
  answer always equals a replay of the retained capture.
- Human reports expose captured kernel/profile/scope and exact window
  duration. Missing/conflicting provenance remains explicit; an unbound
  capture remains unbound. Full hashes stay available in session/JSON.
- Passive `doctor`, and source/runtime tarball packaging with licenses
  and manifests. The runtime tarball ships the binary, runtime closure,
  BPF objects, profiles, docs, and example; versioned schemas in
  `schemas/` and the standalone build/test wrappers stay in the
  source tree.

## Evidence scope

The release payload is asserted per package by the
packaging suites: the engine binary plus the three BPF
inspection objects of the `.deb`, the `.rpm`, and the
runtime tarball, with payload-manifest and SPDX checks
over each. In-payload license texts cover compliance;
no committed byte-pin manifest exists (the collected
manifest's shape stands in until requalification pins
release bytes). Each artifact's `MANIFEST.json` binds
its own verified bytes.

The `.deb` entry set is the kernel-matrix-tested one. The
matrix ran bundle mode of the sealed 0.2.0 build (seal
`08bdeaed2e8646c28b1a6dda760ae9071f603816ab8e219600cb465749b890c9`,
source `bdf641c36addc345f3fb6d8bf925059c6f1fa714`)
whose `/usr/bin/memveil` is sha256
`6fa00bfba2bbff4aecd5b8185a6d736b7170f12fbe26754fd51b97750395275d`.
The AWS SEV-SNP run installed the older 0.1.0 `.deb`
(`ae2d3c13...`, historical — see the [support
appendix](support.md#historical-appendix-010-matrix-superseded)).
The sealed artifacts, all from the one seal:

| Artifact | sha256 | Size |
| --- | --- | --- |
| `memveil-0.2.0.tar.gz` | `1421538887f8fc7673b5edcb55c6633ff6febec6d21257a181fcab4cd20d863e` | 1826844 |
| `memveil_0.2.0-1_amd64.deb` | `45e0085508fa24b5b1033616ee64e4ef576b6aa05db766fe33bc75e5fd3f9d6e` | 1273512 |
| `memveil-0.2.0-1.fc44.x86_64.rpm` | `439a32ee2f2fa11ce0636f5eccba52fac6bde098871178513bfd4389f00df0b7` | 1385858 |
| `memveil-source.tar.gz` | `b8226ace8d843d3cc06c2a94a0f243f889f762b9d564d90ed8cfa3cfcdd52280` | 3375252 |
| `memveil.spdx.json` | `3e253dd3b88ac9a41c9c6e1f1c0b74e0b611ce94492ec5ff348aa3a1f0ccee86` | 213354 |
| `memveil.provenance.json` | `62139c3687c0ab3de4714577d025209822b69e37e2ad7007856c9af6df4e6c6e` | 1638 |
| `qualification.json` | `44df17ac0897b102f96265b1bce9faf840868dad75a34851e699c682ed4ea058` | 758 |
| `qualification-evidence.tar.gz` | `16d320ff6ad15d20fd9c1fc3b9f6dc9f2c21000109c218310f4de7b8036cc7fe` | 303131684 |
| `tested-payload.sha256` | `5dff6a1737eca7fa7e80b2a0260e48657fc9340271f60e021d422014159de99a` | 37696 |

These six hashes are re-verified by the T5 campaign's
pre-VM gates (6/6 match `candidate.json`) and the
release lists them in `SHA256SUMS.txt`, which covers only
those six. The three export rows verify differently:
`tested-payload.sha256` regenerates byte-for-byte from the
sealed candidate (`tools/kernel-matrix --export-tested`),
and `qualification.json` binds the two signed gate receipts
(signatures check against `signer.pub`) plus the evidence
archive hash and size; compare all three against the release
assets on download.
The T8 full-repeat campaign completed the full 20-row matrix,
so this prerelease carries the full export (table above):
`tested-payload.sha256` (312 entries over bundle, `.deb` and
`.rpm`), `qualification.json` binding both gate receipts, and
`qualification-evidence.tar.gz` with the 20 row receipts.
Earlier development receipts and CI successes apply to their recorded
revisions, binaries, BPF objects and environments. They are historical
evidence, not a final re-gate of every later candidate. Laboratory lifecycle,
copy and oracle lanes compare decoded probe records or synthetic translated
reports; see [oracles](oracles.md). Shipping lifecycle/copy qualification
comes from the shipped-record VM gates on the admitted profile, not from
these laboratory comparisons. Historical replay/performance and coexistence
experiments likewise do not establish current-candidate live overhead or
pairing support; see [performance](performance.md) and
[coexistence](coexistence.md).

For a candidate, retain exact source and dependency revisions, source/runtime
archive hashes, manifest verification, observed toolchain, binary/BPF/profile
identities, commands, expected/actual results and cleanup. Compiler-free
offline replay is a packaging boundary; collection additionally needs its
exact bound profile/environment and independent live oracle. Source-export
builds may produce different BPF bytes and fail recorded bindings.
Do not silently rewrite a profile hash to make them admitted.

## Open release gates and limits

- Periodic pressure sampling, live summary, proven writer settlement,
  and their independent operational qualification remain open. The
  original lifecycle-qualified preview and full confidential first
  release are not complete.
- Confidential scope is one exact run, not a qualification: a
  single SEV-SNP guest run exists (AWS c6a.large, Ubuntu
  7.0.0-1014-aws) and no TDX guest was run. The confidential
  gates are incomplete, no attestation is performed, offline
  region analysis and ordinary-Linux conversion calls do not
  prove a confidential transition, and observations are not
  host-access verdicts.
- SEV-SNP guests are detected through the `vmpl` node
  (`/sys/devices/system/cpu/sev/vmpl` beside the sev-guest
  node), fixture-proven and live-proven on that AWS guest: doctor
  reports `sev-vmpl:0`, matching the kernel's "SNP running at VMPL0".
- Pool samples are best-effort reads (start, 1 s cadence with
  4,096 routine samples then pressurized-only persists up to 64,
  missed ticks skipped, close) and cannot alone diagnose
  sustained pressure. The sampler never resets high-water; equal values
  share an allocator lifetime only if no reset occurred. Dynamic pools
  are outside the reader's scope; see [privacy](privacy.md).
- Live terminal quality stays partial: a finalized capture and a
  quiet ring do not prove writer settlement. The wired close-out
  (detach, 100 ms settle, bounded drain, 100 confirmation polls,
  counter sample, finalize) stamps `stop` evidence with the 5,000 ms
  budget as a completeness threshold; live runs stay partial with
  `quiescence unproven` because no kernel protocol proves settlement.
  `record`, `report`, and `top` exit 0 for a finalized capture with
  that partial verdict; `--strict` exits 4 unless the verdict is
  `complete`.
- CPU targets and ELF linkage minima are compatibility prerequisites,
  not tests of every claimed platform. See [support](support.md).
- Sustained saturation drains about 153,000 records/s
  (3,118,447 records in 20.33 s on a 4-vCPU guest). A
  busy capture above the 1 GiB default needs
  `report --max-events-bytes` to replay.
- Rows that refuse, with their codes: 6.0 and 6.6 refuse
  lifecycle and copy (need 6.11); BTF-less kernels
  refuse lifecycle and copy (`btf-absent-config`);
  confidentiality lockdown refuses everything (T5 row
  receipts `evidence/matrix/6.0/receipt.json`,
  `evidence/matrix/6.6/receipt.json`,
  `evidence/matrix/6.12.114-nobtf/receipt.json`,
  `evidence/matrix/7.0.14-lockdown/receipt.json`).
- Saturated busy runs can stop at the 4,194,304-record
  cap with bytes below the 4 GiB cap, which the gate
  accepts as a filled budget (no T5 row stopped at the
  cap; 6.11 stopped there in the earlier 0.1.0 run).
  Main-window captures can lose a few map or copy events
  to BPF trampoline recursion; memveil counts them as
  `recursion_missed` and reports detail partial (T5 7.0
  row: map SHORT-COVERED, 73 events declared as loss —
  `evidence/matrix/7.0/receipt.json`). Attempt loss before 6.7 is a lower bound:
  the 6.0 and 6.6 rows report partial with the
  lower-bound label in detail and aggregate.
- The 6.18.0 kernel leaves read maps unmapped (640,
  384, and 1152 across 0.1.0 runs); the product reports
  them open with the kernel-left-open note and the
  oracle agrees on every channel. This is a
  [known kernel issue](kernel-issues.md), not capture
  loss. 6.18.0 was not re-run in T5.
- The aggregate attempt claim covers the attempt
  hook's attached interval, stated in the aggregate
  scope text; the busy path allows a 2 s oracle edge
  gap while the main path keeps 1 s, and rows whose
  oracle samples stall fail closed.
- `forced` mirrors the kernel's swiotlb force bit and is
  not a confidential-guest signal; see
  [privacy](privacy.md).
- The BTF-less row proves attempt counts only; bytes
  stay unproven (`evidence/matrix/6.12.114-nobtf/receipt.json`).
- Passive doctor can read `ready (load not checked)`
  while the memcg precheck reports `memcg-headroom`
  unknown; only `doctor --load-check` or a record proves
  the load fits. Detection-scenario contract: 12/12 legs
  green on 3 sealed-bytes runs, with formal row receipt
  privately retained (run `20261123T121047Z`,
  receipt
  `f4d4a677c98da9cfc8351f0af41e7d9b5af54299f04a612ac247635e11dba611`;
  judge 12/12, validate/rederive/`--verify-out` PASS).

## Compatibility

Product `0.2.0` is not a format version: session, event,
and report `0.1.4` remains the write format (`0.1.5` with a
nameless device filter; event `0.1.2` unchanged). Current output
versions are report `0.1.4` (`0.2.0` for journal captures),
session `0.1.4`/`0.1.5`, and event `0.1.2`. Readers accept frozen session `0.1.1`/`0.1.2`/`0.1.3`/`0.1.4`/`0.1.5`/`0.2.0` and event
`0.1.1`/`0.1.2`/`0.2.0`. Reports are output only; there is no report-input reader.
Retained report schemas are reference contracts. Doctor emits `0.1.1`,
profiles accept `0.1.1`/`0.1.2`, and receipts remain `0.1.0`.

Session/report `0.1.4` implement integrity with event `0.1.2`
unchanged. Session/event/report `0.2.0` are the conversion
request/result journal line: readable, not produced (no admitted
journal profile). The hardened 0.2.0-era ordinary-Linux
preview did not qualify confidential collection; the 0.3.0
section above carries the current claim.
(The broader 0.3.0 security milestone named here at the time
was later rescoped: 0.3.0 ships census/mapping-inventory, and
the security families moved to the 0.4.0 backlog.)

Normal successful `record`, `report` and `top` output returns 0 even with
partial evidence; `--strict` returns 4 unless complete. Current legacy tail
recovery follows that rule, while unfinalized checkpoint recovery
always returns 4. Corrupt finalized integrity input returns 2 even
with the partial flag. Full current and planned reader rules live in
[format compatibility](format-compatibility.md) and the
[integrity exit table](capture-integrity.md#reader-and-report-behavior).
Captures replay offline without the recording host or native bridge. Current
legacy data has no integrity verification; arithmetic is not authenticity.

## Support

RnD prerelease; supported until the next 0.x; report
issues with your `memveil version` output plus the seal
ID above.
