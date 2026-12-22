<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil support envelope (research preview 0.5.0)

## Trust model

MemVeil is the guest reporting on itself. It assumes an honest guest kernel that
may have bugs. These limits apply to every result:

- A hostile kernel can feed consistent data to every hook and counter, so a
  capture can look clean and pass every policy. No tool inside the guest can
  detect that. Sealing a capture shows that it was not changed later, not that
  the kernel told the truth.
- Host reads of memory that is already shared leave no trace in the guest.
- A report of what was launched does not describe what the guest did later.
- MemVeil records no payloads, enforces nothing and gives no overall verdict
  on a VM.

## Capabilities by mode

This preview includes the ordinary, inventory, guest-control and experimental
guest-interface sources listed below. Lifecycle qualification remains open.
Live collection is being tested on AMD SEV-SNP. It is not yet qualified on SNP, TDX or Hyper-V confidential VMs.

| Capability | Shipping collection | Offline/laboratory boundary |
| --- | --- | --- |
| Bounce attempts/requested bytes | `swiotlb_bounced` attempts on an admitted profile; attempts are not successful DMA or actual copies | Report and replay `top` reduce captured attempts/counters without adding alternative measurements |
| Default-pool capacity/used/high-water | Readable debugfs samples at start, on a best-effort 1 s cadence (cap 4,096; missed ticks skipped), and close; unreadable reads persist as unavailable, never failed runs | Pool reducers require matching generation/scope; samples are opportunistic reads with possible gaps, so they cannot establish sustained pressure alone |
| Allocation occupancy, copy, sync, lifetimes | Eligible only on source-admitted profiles, with runtime attachment plus exact-artifact evidence (see Kernel generations); a machine-local `local-auto` receipt from `memveil qualify` supplies bounded local admission; collect with `--capability` (with `--lc-object`/`--cp-object` as optional overrides). Exact bindings and live checks refuse anything else | Offline reducers accept corresponding records; laboratory probes and scripted DMA comparisons do not qualify packaged lifecycle collection |
| Sharing census (0.3.0 exposure) | `record --capability census` runs a hookless sweep under any admitted profile (candidate): pool byte classes plus attempt/map/unmap/copy count classes from 6.0 up with no hook or BTF requirement, plus a direct-map traversal (attach baseline and close re-measurement with exact per-class deltas; needs BPF plus readable kallsyms and 4-level paging, degrades per source). Exposure-only runs attach nothing and record no attempts. Unknown classes stay omitted, never zeroed | Point samples with interval atomicity; a sample never proves absence over the capture window. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)); compared census values refuse across differing windows, profiles, or bounded scans |
| Mapping inventory (0.3.0 exposure) | `record --capability mapping-inventory` runs a hookless scan under any admitted profile (candidate): one fact event per label-matched MMIO/DAX `/proc/iomem` entry (classes match kernel label keywords; unmatched labels are out of scope and uncounted) plus PCI/DAX count classes from 6.0 up with no hook or BTF requirement. Exposure-only runs attach nothing and record no attempts. Unknown classes stay omitted, never zeroed | Point scans with interval atomicity; a scan never proves absence over the capture window. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)) |
| Egress context (0.4.0 exposure) | `record --capability exposure-context` runs a hookless resample under any admitted profile (candidate): one fact event per swap/dump/hibernation/module control sample at open, one-second resamples, and close from 6.0 up with no hook or BTF requirement. Exposure-only runs attach nothing and record no attempts. Denied reads stay unknown, never interpolated; channel/nic/device controls have no live source and stay explicit gaps. One reading at open also lists mounted filesystems and swap areas with their dm-crypt state, without mount paths | Point resamples with interval atomicity; samples never prove absence over the capture window, and missed ticks read as explicit interval gaps. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)) |
| Conversion journal (experimental) | `record --capability conversion-journal` selects global wrapper requests/results, not DMA attempts. On SEV-SNP the running kernel is checked, with any distribution or version; the shipped TDX and Hyper-V candidates refuse | Offline reports preserve signed native results, request counts and loss/censoring. Wrapper success does not prove converted bytes or a privacy state; see [conversion journal](conversion-journal.md) |
| Object lifetimes (experimental) | `record --capability object-lifetimes` uses the conversion-wrapper hooks on kernels with BTF. On SEV-SNP the running kernel is checked, with any distribution; TDX and Hyper-V host/paravisor need their named profile; ordinary guests refuse. Combined journal-plus-lifetimes records the combined envelope (0.3.3 with the current commitment) | Observe per-range token/generation and created/live/released/quarantined/unknown states. Ambiguous joins remain unlinked; journal-only input is not lifetime evidence. Shipped references and offline tests do not qualify live hardware |
| Host interfaces (experimental) | `record --capability host-interfaces` selects one loader and cannot mix with other capabilities. Standalone SNP targets GHCB, standalone TDX targets conversion and VE metadata, and Hyper-V targets VMBus. On SEV-SNP the running kernel is checked, with any distribution or version; the shipped TDX and Hyper-V candidates have unset exact bindings and refuse before attachment | Coverage and facts keep those sources separate. Host versus paravisor topology is binding-specific. Detail keeps at most 65,536 records. Past that, GHCB and TDX detail is an even sample of the whole recording (`detail_sample_stride` in the capture says one in how many), and every record not kept is a counted detail drop, so totals stay exact.
The capture also records the probe's own count of records it sent
(`emitted`), which equals kept records plus detail drops when the close
is clean; VMBus keeps its first records, since its lineage joins need every earlier offer. An SEV-SNP guest makes several thousand GHCB calls a second, so a capture longer than a few seconds is partial. Offline fixtures verify metadata and refusal behavior, not host access, encryption state or platform qualification |
| DMA paths (candidate) | `record --capability dma-paths` with the ordinary dma profile attaches the dm-trace hooks on kernels with BTF whose hooks pass the live checks: one virtio queue-ledger line per observed queue plus per-map/alloc fact events over coherent, single-page, scatter-gather, and streaming shapes. Where the running kernel has `dma_map_phys` and `dma_unmap_phys`, direct driver calls to them are recorded too (block devices on 7.0 use this path), and a page map that calls them internally counts once. The kernel itself is checked, not its version. Records together with `census`, `mapping-inventory` and `exposure-context`, and with the attempt, lifecycle and copy channels the profile declares; the conversion journal, `object-lifetimes` and `shared-buffers` still refuse beside it. Unadmitted profiles refuse binding | Kernel DMA entry points without a hook (for example `dma_map_sgtable` and `dma_iova_link`) are named by `doctor` and in the capture, and the source row is then `partial`, never `available`. Detail keeps at most 65,536 records. Past that, the kept map and unmap records are an even sample of the whole recording, and totals stay exact. Unlinked observations stay unknown, never zeroed; ambiguous joins fail. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)). No confidential-guest claim: ordinary guests only |
| Shared buffers (candidate) | `record --capability shared-buffers` with the ordinary buffers profile attaches the bf-trace hooks plus a dmabuf iterator on kernels with BTF whose hooks pass the live checks and an admitted heap: per-buffer `(token, generation)` identity lines in live/released/pre-existing/unknown states plus per-transition fact events over system-heap exports, mmaps, and kernel attach/map cycles. Records together with `census`, `mapping-inventory` and `exposure-context`, and with the attempt, lifecycle and copy channels the profile declares; the conversion journal, `object-lifetimes` and `dma-paths` still refuse beside it. Unadmitted profiles refuse binding | Unlinked observations stay unknown, never zeroed; ambiguous joins fail. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)). No confidential-guest claim: ordinary guests only |
| Private/shared state and physical unions | No qualified shipping source | Offline region/baseline reducers and laboratory conversion probes; ordinary-Linux APIs do not prove confidential transitions |
| Offline activity | Uses a saved capture | `activity` groups recorded attempts and copies by time. `--pool-windows` shows copies between pool samples without assigning them to a device or pool. |
| Summary | `top --output DIR [--object PATH]` observes live under the same admission as `record`, retaining the capture while printing prefix summaries (provisional; the final answer always equals a replay of the retained capture); startup/collection refusals exit 3 | `top DIR` replays prefixes of a finished capture |
| Joint observers/two instances | No current-candidate qualification | Historical experiments only; see [coexistence](coexistence.md) |
| SNP/TDX | No real confidential-guest qualification | Missing hardware evidence stays open; synthetic/offline tests are separate |

Rows without evidence remain unavailable with reasons. Allocation
release reduces observed occupancy, not persistent sharing state;
allocation byte-time is not a measured sharing lifetime. Absence of a
pressure finding is not evidence of absent pressure. Unmapping is not
erasure or reprivatization.

## Guest identification

`doctor` and `record` identify the guest from files the running kernel exposes,
never from its version. An SEV-SNP guest needs `/dev/sev-guest`, readable, plus
one of these. Flags that show `sev` without `sev_snp` are the exception: that
guest is `sev-classic`, whatever the other two say.

| Evidence beside `/dev/sev-guest` | Where it exists |
| --- | --- |
| `sev_snp` in the `/proc/cpuinfo` flags | Kernels that leave the flag visible to a guest; many clear it |
| Level `0` to `3` in `/sys/devices/system/cpu/sev/vmpl` | Mainline since 6.11, and older distribution kernels with a backport, such as AlmaLinux 9 (5.14) |
| The platform device `/sys/devices/platform/sev-guest`, when there is no `vmpl` file | Mainline since 5.19, for example Amazon Linux 2023 with 6.1 |

The kernel creates the `vmpl` file and the platform device only when it runs as
an SNP guest. Loading the `sev-guest` module on another machine creates neither.
Both are the guest kernel's own statement, not attestation: they prove nothing
about the host, and a hostile guest kernel can fake them.

Incomplete or contradicting evidence is `unknown`, never a guess:

- `/dev/sev-guest` with none of the three, or with a `vmpl` file that cannot be
  read or holds something else, unless the flags settle it.
- The platform device or the `vmpl` file without `/dev/sev-guest`. Usually the
  `sev-guest` module is not loaded; load it with `sudo modprobe sev-guest`.
- SNP evidence together with TDX evidence.
- An evidence file this user cannot read. Run the command as root.

A Hyper-V guest whose own kernel shows this SNP evidence is recorded as
Hyper-V, not as plain SEV-SNP.

### Isolated Hyper-V guests

Behind a paravisor, as in Azure confidential VMs, the guest kernel may show no
SNP or TDX device and no flag. Hyper-V states the isolation type and the
paravisor in CPUID, in the same leaves Linux reads. `doctor` and `record` read
them on x86-64, without privilege, when the CPU reports a hypervisor and leaf
`0x40000000` carries Hyper-V's signature. Under any other signature they are
not read. KVM can present Hyper-V's signature to its guests; it states no
isolation, so nothing changes there.

| Signal in `doctor` | Meaning |
| --- | --- |
| `hyperv-isolation:none` | No isolation stated; the guest is identified as before |
| `hyperv-isolation:snp`, `:tdx` | SNP or TDX isolation stated |
| `hyperv-isolation:vbs` | VBS isolation stated. It is not memory encryption |
| `hyperv-isolation:unknown:N` | A type MemVeil does not know; `0` when a paravisor is stated without a type |
| `hyperv-isolation:unknown:unread` | Isolation stated, but Hyper-V does not offer the leaf with its type |
| `hyperv-paravisor:present`, `:absent` | Whether a paravisor is stated |

The hypervisor states this. It is not the guest kernel's own evidence and it is
not attested, so it never identifies a guest as SNP or TDX:

- A guest that would otherwise be `ordinary` is `guest: unknown`, and `doctor`
  adds a note with the stated isolation. A capture has environment mode
  `unknown`, detection `unverified`, and the report's environment line shows
  `hypervisor-isolation=...` with who stated it.
- A guest its own kernel identifies keeps its type and is recorded under the
  platform label `hyper-v`, also when `/sys/bus/vmbus` is missing. If the
  hypervisor states a different type, the guest is `unknown` with a conflict.

What such a guest can record:

- Attempts, lifecycle and copies, as on any Hyper-V guest.
- Exposure sources, among them egress context and mapping inventory, under the
  platform label `hyper-v`; their conditions and grades are the ones of an
  ordinary guest. Swap page counts are recorded on ordinary guests only. The
  census reads the page-table encryption mark, which a guest behind a paravisor
  may not use, so a count of zero marked pages there does not mean shared
  memory. With an unknown isolation type these sources refuse.
- Not the conversion journal, object lifetimes or host interfaces: they need a
  guest type the kernel shows. The stated paravisor does not satisfy a profile
  that requires one. The conversion functions they watch may also do nothing
  behind a paravisor.
- MemVeil gives no total of the memory the host can read there; the assessment
  says `platform-not-supported`.

This was checked on ordinary Hyper-V guests and with synthetic CPUID leaves.
It has not been run on an Azure confidential VM or any other isolated Hyper-V
guest.

## Confidence and device scope

Metric confidence is independent of measurement, coverage and loss. `high`
means directly observed without platform interpretation; `medium` means
interpreted through an admitted profile; `proxy` means an ordinary-guest
stand-in for an exposure question. These are evidence classes, never
calibrated probabilities. High confidence cannot repair incomplete evidence
or prove whole-guest confidentiality.

A device name persists verbatim only for the canonical 12-byte PCI scope
`DDDD:BB:DD.F` (ASCII hexadecimal groups). Other names retain separate opaque
session IDs with label `unresolved`; driver identity can remain unresolved.
A scope label identifies observed device context, not causal application
origin. Exact literal device filtering applies to device-scoped ordinary
channels; the opt-in conversion journal has global scope.

## Trace-offset admission

The attempt source requires `common_type` as `unsigned short`, width 2 at
offset 0. `dev_name` (`__data_loc char[]`, width 4), `size` (`size_t`, width
8), and `force` (`bool`, width 1) may move offsets only when the live format
is parsed and probed from the same bytes used for its binding. The load-time
offset table must remain bounded and nonoverlapping (fixed-region cap 128
bytes). Extra fields do not excuse missing, duplicate, retyped, resized,
malformed, overlapping or out-of-bound fields; those refuse with reasons.
Offset-only admission is not semantic qualification. The full recipe and
exact binding checks live in [profiles](profiles.md#4-record-hook-evidence).

## Requirements

Tracing channels need the checks below on the recording host. Hookless
mapping and context snapshots do not require a BPF attach; they still
need readable scoped inputs and a verifiable capture clock. Offline
replay needs neither a trace mount nor a recording profile. For tracing,
`memveil doctor --load-check` tests loading; passive doctor does not.

- Kernel BTF: built with `CONFIG_DEBUG_INFO_BTF=y` and
  readable at `/sys/kernel/btf/vmlinux`. Check with
  `test -r /sys/kernel/btf/vmlinux` and the running config
  (`/proc/config.gz` or the matching `/boot/config-*`).
- Tracing support: `CONFIG_FTRACE=y` and
  `CONFIG_BPF_EVENTS=y` in the running config.
- ftrace enabled: `kernel.ftrace_enabled=1`
  (`cat /proc/sys/kernel/ftrace_enabled`).
- tracefs mounted at `/sys/kernel/tracing`
  (`mount | grep tracefs`).
- Lockdown below `confidentiality`
  (`cat /sys/kernel/security/lockdown`); `integrity` is fine.
- Privilege: root in the initial user namespace
  (`CAP_SYS_ADMIN`). `CAP_BPF` plus `CAP_PERFMON` loads BPF
  but cannot reach tracefs whenever
  `/sys/kernel/debug/tracing` exists: libbpf resolves the
  tree by existence (debugfs first), so a capabilities-only
  setup refuses at hook admission. There is no supported
  capabilities-only recipe.
- Memory-cgroup headroom for the BPF maps (see the map
  sizes under Resource defaults); the memcg precheck
  reports `unknown` when outer limits are not visible.
- GNU distribution only: glibc 2.35 or later for its supported package
  closure. The portable musl executable has no host libc loader. The GNU floor is derived from the
  staged bytes and currently set by the pinned Debian
  libgcc (libgcc-s1 14.2.0-19, GLIBC_2.35, no ABI
  nodes), pinned because the host toolchain libgcc would
  raise the floor to 2.40 through GLIBC_ABI_GNU2_TLS.

Known out of reach: Kata, CoCo, Contrast, and AKS
kernel-uvm guests (no BTF; some also lack `FTRACE` or
`KPROBES`), and, for the GNU distribution, userlands below its
applicable glibc floor. Portable replay is independent of that glibc floor;
its success does not qualify a host for live BPF. External BTF files and a kprobe
fallback are not provided.

## Confidential preflight facts

`memveil doctor` also reports bounded preflight facts when
the host exposes them: lockdown mode, effective
module-signature enforcement, the module and kexec sysctls,
hibernation state, kdump image presence, and swap presence
with backing protection. Every fact is a typed observation
from world-readable status files; nothing is a safety
verdict, and nothing changes a kernel setting.

- Lockdown reports the same mode the admission gate reads
  (`none`, `integrity`, `confidentiality`). Under
  `confidentiality` collection is impossible; the report
  carries that typed inability and attempts no bypass.
- Module-signature enforcement combines the sysfs
  parameter, the kernel config force option, and the
  command-line token. The sysfs parameter is runtime truth:
  a config force or command-line token alone never asserts
  enforcement without it. Any disagreement is `unknown`.
- Hibernation reports the `/sys/power/state`
  advertisement, the selected method, whether a resume
  target is configured (never the target itself), and the
  build option. Advertisement is not proof a transition
  would succeed.
- Kdump reports crash-image presence plus the reservation
  size. Presence reveals nothing about the second kernel's
  initramfs, filter, target, or whether a dump ever
  completed.
- Swap presence (`none`, `present`, `unknown`) and backing
  protection stay separate. The positive backing value
  needs every persistent swap branch to report its
  encryption layer; the resolved-negative value needs
  every branch resolved with no guest encryption layer
  observed, and means only that observed configuration
  fact, never plaintext, host-read, or hardware-encryption
  proof. Mixed, denied, unresolved, unsupported, or
  unproved branches keep the aggregate `unknown` while
  each branch keeps its own fact; paths that disagree
  inside one branch report that branch `unknown` with
  reason `mixed`. No configured swap, or
  RAM-only zram without writeback, yields a null backing
  with its reason.

Unknown or denied evidence never becomes an
encrypted/unencrypted assertion. Observed facts ride the
report's notes as `preflight ...` lines in both text and
`--json`; reports without any observed fact render no
preflight notes.

## Limits

- Passive doctor can read `ready (load not checked)`
  while the memcg precheck reports `memcg-headroom`
  unknown; only `doctor --load-check` or a record proves
  the load fits.
- Sustained saturation drains about 153,000 records/s
  (3,118,447 records in 20.33 s on a 4-vCPU guest);
  beyond it detail loss reads unknown and quality
  partial, never complete. On 6.0 through 6.6 the
  saturated runs instead report a partial lower bound,
  and 6.10 and later bind strictly; see the release
  notes.
- `forced` mirrors the kernel's swiotlb force bit and is
  not a confidential-guest signal (see
  [privacy](privacy.md)).
- A measured lifecycle total is always a lower bound:
  detail reads `partial` with the reason suffix `lifecycle
  loss counts are a lower bound`, and per-channel ring legs
  that stay out of the counted total undercount only, never
  overstate it (see
  [lifecycle hooks](lifecycle-hooks.md)).
- The 7.0 scenario guest admits, and the 12 detection
  scenarios are 12/12 legs green on 3 sealed-bytes runs
  (formal row receipt privately retained,
  run `20261123T121047Z`):
  every negative refuses correctly, `nocaps` drops
  every capability through `setpriv` (CapEff 0 in the
  dropped child), and `memcg` refuses `load-enomem`
  under its calibrated limit.
- This repository's booted matrix (below) qualifies
  the 6.0 and 6.6 attempt-only rows for the exact
  sealed bytes named there.
- Whitespace-only tails refuse via framing though
  completions exist; brief-vs-framing tension referred
  to owner. The framing ruling stays open, so a cut
  that held only whitespace never recovers into a
  record.

## Configuration and artifact admission

- Two reference profiles (x86-64, written against 7.0 and
  6.0; the release is never a gate). Recording admission checks the live interfaces
  (BTF signatures, tracepoint format, ftrace
  attachability), not just the release string, and refuses
  when a time-namespace offset is present. A bound document
  additionally checks exact kernel-image hash/build ID,
  config hash and config source, BTF, event-format, and
  object bindings; a rebuilt BPF object can fail those
  bindings. Building/packaging/offline replay does
  not earn collection qualification. A machine-local receipt
  from `memveil qualify` admits a covering reference profile as
  `local-auto`. A document with a usable narrow note must match its recorded
  identity, format and object bindings. A nonvalidated reference without a
  usable narrow note instead plans against live interfaces and measures its
  bindings from that host; this does not make its semantics release-qualified.
  See the [bound-reference recipe](profiles.md). A receipt
  binds kernel identity and the admitted profile bindings, bridge and
  requested object hashes, and records the product version and smoke workload.
  It does not hash the executable or the entire profile document, and never
  claims `validated`. See [receipt limits](policy.md#qualify-receipts-no-expiry-date-binding-bound-life).
  Only manifest-listed documents are
  visible: register a new reference file in the active
  profiles directory's `manifest.txt` first. Without
  `--profile`, the first validated profile passing full
  binding wins, then the first reference profile whose
  receipt verifies, else the first covering profile
  records with partial diagnostics; an explicit `--profile` that fails binding
  refuses; requested extra channels must pass their own recorded or live
  signature, layout, attachment and artifact checks. `record` re-verifies the receipt at
  every start; a change to a checked kernel, object, bridge or profile binding
  loses `local-auto` admission until the bindings are refreshed and `qualify`
  re-proves the host. A same-version executable rebuild or unrelated profile
  text change is not automatically detected by the receipt. Attempt-only
  recording can fall back to partial diagnostics.
- The GNU package minimum CPU eligibility is x86-64-v3, declared by the
  loader mark. The engine emits the compiler default
  (x86-64 baseline); the mark declares eligibility, not
  the generated instruction set.
  The binary carries its runtime closure in `lib/memveil/`
  (the vendored libgcc for the unwinder) with the Aya loader
  statically linked; no bridge ships. Offline verbs (help,
  version, doctor, report, replay `top`) need libc, libm,
  libdl, and the dynamic loader from the host; `record` and
  live `top` additionally use the vendored libgcc.
  `libpthread` and `libzstd` are permitted by the
  loader allowlist but unused; the manifest's
  `system_libraries` records that allowlist, a superset of
  the per-verb needs above. Compiler-free offline consumption
  has been tested
  on Ubuntu 26.04.1 (glibc 2.43) for specific development artifacts,
  and re-proven on the sealed 0.2.0 bytes (compiler-free
  `env -i` version/report exit 0 — T5 step-6 receipt
  privately retained).
  Observed linkage minima are glibc 2.35 (binary plus
  vendored libgcc, no ABI nodes). The Debian
  libgcc is pinned because the host
  toolchain libgcc would raise the floor to 2.40
  through GLIBC_ABI_GNU2_TLS. These
  minima and the CPU build target
  do not qualify Ubuntu 22.04/24.04, every later userland, or every
  eligible CPU; each advertised environment needs an exact-artifact test.
  An earlier unmarked closure failed under Nehalem and
  SandyBridge emulation with illegal instructions in a runtime library.
  The engine now declares its required ISA for the glibc loader to check before
  library constructors execute. On the verified loaders, an incompatible
  CPU exits 127 with `CPU ISA level is lower than required`; this is a pre-CLI
  loader refusal, separate from the command exits below. Emulated basic probes
  do not qualify every x86-64-v3 platform or a confidential guest.
- Profiles resolve from the executable location
  (`<root>/bin/memveil` reads `<root>/profiles`), never from
  the caller's working directory. BPF objects are embedded
  in the binary with the loader statically linked, so no
  environment setup is needed and plain `sudo` works.
  `record`, live `top`, and `doctor --load-check` take
  explicit `--object`/`--lc-object`/`--cp-object` paths and
  `--bridge` verbatim, defaulting to the embedded objects
  and the linked loader; `qualify` and `bind-profile` mint
  explicit artifacts only and refuse without them.

## Kernel generations

Supported collection: the live checks decide, never the
release; qualification ceiling 7.3, BTF required. Mainline
passes attempt-trace from 6.0 and mapping-lifecycle and
copy-actual from 6.11; kernels with backported interfaces
pass earlier (RHEL 9-family 5.14 kernels record all three
in a VM). Admission is by live interface checks (BTF
signatures, tracepoint format, ftrace attachability),
never by trusting the release string. One prebuilt probe
set covers every row; no rebuild on the device.

Attempt counts work without BTF: the 6.12.114-nobtf row
below reports attempt EXACT with lifecycle/copy refused
(`btf-absent-config`), while attempt bytes on BTF-less
kernels stay unproven and unqualified. Lifecycle/copy
require BTF (T5 row receipt
`evidence/matrix/6.12.114-nobtf/receipt.json`).

Capabilities have no kernel-version floor: the live checks
decide. On mainline 6.0 through 6.10 some lifecycle hooks are
missing and `swiotlb_bounce` takes other arguments, so lifecycle
and copy requests there refuse naming the hook; distribution
kernels with the backported hooks pass. Whether attempt loss counts
are exact is also checked live: before the window, `record` loads a
small trial object that makes the kernel skip one probe program the
way it skips the attempt hook, then reads whether the skip was counted
(`attempt.loss_check`).
Counts are exact only when it was; otherwise they are a lower bound
and the quality rows say so. Mainline counts these skips from 6.7.
7.3 is a qualification ceiling, not a code refusal ceiling.
Kernels above
it still need live semantic admission and a machine-local `local-auto`
receipt, and never become support claims without exact-artifact booted
evidence. The conversion journal requires BTF;
its production profile admits only with matching runtime
evidence, and no ordinary-channel receipt admits it.

Booted 2026-11-23 with the sealed 0.2.0 build
(seal `08bdeaed2e8646c28b1a6dda760ae9071f603816ab8e219600cb465749b890c9`,
source `bdf641c36addc345f3fb6d8bf925059c6f1fa714`,
binary sha256
`6fa00bfba2bbff4aecd5b8185a6d736b7170f12fbe26754fd51b97750395275d`):
one canonical binary; matrix ran bundle mode
of it, byte-identical to the `.deb` install. The tarball
and `.rpm` binaries are byte-identical
to the matrix binary, and the clean-VM journey ran the
retained `.deb` install (T5 step-1 journey and step-6
package receipts privately retained). Every recorded row
passed for
those exact bytes. The table below states verdicts for the
T5-admitted rows; the other 12 kernels were measured on
these same bytes by the T8 campaign (all PASS — see
`evidence/matrix/` in the archive) but carry no verdict
in this table. Refused capabilities stay
measured observations recorded with their exact refusal
codes. Evidence: row receipt `receipt.json` per
`evidence/matrix/<row>/` dir in
`qualification-evidence.tar.gz` (run `20261123T104854Z`
receipts, byte-identical in the T8 export) plus
`summary.txt`.
`SHORT-COVERED` means memveil persisted fewer events
than the oracle saw and declared the difference as loss;
the row fails if the declared loss does not cover the
gap. The `floor` refusals below came from kernel-version
floors that no longer exist; the live checks now refuse
the same capabilities on these rows (5.15: the attempt
tracepoint layout, so every capability; 6.0 through 6.10:
a lifecycle or copy hook is absent or takes other
arguments).

| Lock id | Booted release | attempt-trace | mapping-lifecycle | copy-actual | Row | Receipt |
| --- | --- | --- | --- | --- | --- | --- |
| 6.0 | 6.0.19-060019-generic | available | refused (`floor`) | refused (`floor`) | PASS (attempt-only; aggregate partial lower bound) | `evidence/matrix/6.0/receipt.json` |
| 6.6 | 6.6.160-0606160-generic | available | refused (`floor`) | refused (`floor`) | PASS (attempt-only; aggregate partial lower bound) | `evidence/matrix/6.6/receipt.json` |
| 6.11 | 6.11.11-061111-generic | available | available | available | PASS (5/5 EXACT, complete_for_scope, loss 0) | `evidence/matrix/6.11/receipt.json` |
| 7.0 | 7.0.14-070014-generic | available | available | available | PASS (4 EXACT + map SHORT-COVERED, partial, loss 73) | `evidence/matrix/7.0/receipt.json` |
| debian13 | 6.12.107+deb13-amd64 | available | available | available | PASS (5/5 EXACT, complete_for_scope, loss 0) | `evidence/matrix/debian13/receipt.json` |
| 6.12.114-btf | 6.12.114-mv-6.12.114-btf | available | available | available | PASS (5/5 EXACT, complete_for_scope, loss 0) | `evidence/matrix/6.12.114-btf/receipt.json` |
| 6.12.114-nobtf | 6.12.114-mv-6.12.114-nobtf | available | refused (`btf-absent-config`) | refused (`btf-absent-config`) | PASS (attempt-only; counts only) | `evidence/matrix/6.12.114-nobtf/receipt.json` |
| 7.0.14-lockdown | 7.0.14-070014-generic | refused (`lockdown-confidentiality`) | refused (`lockdown-confidentiality`) | refused (`lockdown-confidentiality`) | PASS (no admitted caps; all refusals exit 3) | `evidence/matrix/7.0.14-lockdown/receipt.json` |

Notes:

- The nobtf row asserts counts only: attempt counts
  are oracle-proven (attempt EXACT) while bytes stay
  unproven. Lifecycle/copy refuse `btf-absent-config`
  with exit 3.
- The 7.0 row's map channel is SHORT-COVERED (92599
  persisted of 92672 oracle events, 73 declared as
  loss); a `--kernel 7.0` preflight row on the same
  sealed bytes was all-EXACT with loss 0
  (preflight receipt privately retained).
- Rows not listed above carry no verdict in this table:
  5.15, 6.10, 6.12, 6.12.0,
  6.12.114-rt, 6.12.114-debug, 6.18, 6.18.0, 7.1, 7.2,
  7.3-rc3, 7.3. The T8 campaign measured all of them on
  these bytes (all PASS — see `evidence/matrix/` in the
  archive); the 0.1.0 rows for some of them sit in the
  historical appendix below and do not qualify this
  build.
- A positive `stop.open_mappings` count means the
  kernel never released those mappings, not that the
  product lost their unmaps; see
  [kernel issues](kernel-issues.md).
- Admission is not qualification: booted matrix evidence
  stays on the tested kernel and artifact. Other
  builds additionally need a machine-local `local-auto`
  receipt from `memveil qualify` plus the independent
  oracle comparison before results are trusted.

### Boot verification

The lock `tests/vm/kernels.lock.json` pins one newest
mainline build per generation with its expected verdicts,
artifact hashes, and oracle tool versions. Run the lane
and read the per-row verdicts from the summary; any row
that disagrees with the table above keeps failing with
its evidence attached, and the table stays unchanged
until the product or the lock is fixed on purpose.

Rerun with a built deb (the tool refuses to overwrite an
existing evidence dir, so start from a fresh one):

```sh
cargo build --release --locked
python3 scripts/package-deb.py --out dist
rm -rf build/vm/kernels
MV_DEB=dist/memveil_0.6.0~dev-1_amd64.deb \
  MEMVEIL_VM_KERNELS=1 ./tools/test vm-kernels
```

`tools/kernel-matrix --all --out DIR` runs the same
matrix directly (one evidence dir per kernel plus a
summary table; sharing one `DIR` across runs merges
rows by kernel id). Each guest boots with forced
swiotlb and a read-only emulated NVMe disk, at most 4
vCPUs. The run holds the VM resource lock
(`build/vm/suite.lock`, nonblocking, one guest at a
time) for its whole duration.

Environment:

- `MV_DEB` or `MV_KERNELS_BUNDLE`: binary under test
  (exactly one; the lane needs one when armed).
- `MV_KERNELS_OUT`: evidence parent dir
  (default `build/vm/kernels`).
- `MV_KERNELS_DISK`: NVMe backing image (default
  `build/vm/kernel-matrix-disk.img`, outside the
  evidence dir).
- `MV_HOST_CPUS`: host CPU set for the guest
  processes through `taskset` (for example `0-7`);
  unset runs without `taskset`.
- `MV_BPFTRACE_NOBTF`: absolute path to the pinned
  bpftrace 0.25 oracle binary, needed only when a
  selected row selects the `bpftrace_nobtf` lock pin
  (today just `6.12.114-nobtf`); other rows never
  read it, and a missing or drifting binary refuses
  before booting.

`tools/kernel-matrix --scenarios --kernels 7.0 --out DIR`
runs the detection-scenario lane on the 7.0 row: twelve
scenarios that prove refusal codes and remedies
(`MEMVEIL_VM_SCENARIOS` arms the `vm-scenarios` lane with
`MV_DEB` pointing at the deb). Lockdown and BTF absence
are covered by their matrix rows instead of scenarios.
Scenario contract: 12/12 legs green on 3 sealed-bytes
runs, with formal row receipt privately retained
(run `20261123T121047Z`, receipt
`f4d4a677c98da9cfc8351f0af41e7d9b5af54299f04a612ac247635e11dba611`;
judge 12/12, validate/rederive/`--verify-out` PASS).

| Scenario | Record outcome | Remedy family |
| --- | --- | --- |
| base | finalizes (exit 0, partial verdict) | none, ready path |
| neg-renamed | `verifier-rejected` (exit 3) | verifier lines |
| neg-layout | finalizes with `copy.unknown_layout` | object binding |
| neg-shift | finalizes with `copy.unknown_shift` | object binding |
| neg-argcnt | finalizes with an argument count mismatch | object binding |
| nonroot | `tracefs-denied` (exit 3) | privilege |
| nocaps | `load-eperm` (exit 3) | privilege |
| ftrace-off | `ftrace-disabled` (exit 3) | ftrace enablement |
| tracefs-unmounted | `tracefs-not-mounted` (exit 3) | tracefs mount |
| btf-empty | `btf-truncated` (exit 3) | kernel BTF build |
| btf-truncated | `btf-truncated` (exit 3) | kernel BTF build |
| memcg | `load-enomem` (exit 3) | memcg headroom |

## Historical appendix: 0.1.0 matrix (superseded)

The table below ran the CI-built 0.1.0 `.deb` (binary
sha256 `ae2d3c13ddad4c093317b90b0e2975cc388ff8566ae8bd4d0c13b7e9ecb2ae5e`)
on 2026-10-24, all rows in one run with no re-boot. It is
kept as history only: these rows do not qualify the
sealed 0.2.0 build or any other bytes.

| Lock id | Booted release | attempt-trace | mapping-lifecycle | copy-actual | Row |
| --- | --- | --- | --- | --- | --- |
| 5.15 | 5.15.223-0515223-generic | refused (`floor`) | refused (`floor`) | refused (`floor`) | PASS |
| 6.0 | 6.0.19-060019-generic | available | refused (`floor`) | refused (`floor`) | PASS (attempt-only; aggregate partial lower bound) |
| 6.6 | 6.6.160-0606160-generic | available | refused (`floor`) | refused (`floor`) | PASS (attempt-only; aggregate partial lower bound) |
| 6.10 | 6.10.14-061014-generic | available | refused (`floor`) | refused (`floor`) | PASS (attempt-only; busy SHORT-COVERED) |
| 6.11 | 6.11.11-061111-generic | available | available | available | PASS (busy stops at the 4,194,304-record cap) |
| 6.12.0 | 6.12.0-061200-generic | available | available | available | PASS |
| 6.12.114-btf | 6.12.114-mv-6.12.114-btf | available | available | available | PASS |
| 6.12.114-debug | 6.12.114-mv-6.12.114-debug | available | available | available | PASS |
| 6.12.114-nobtf | 6.12.114-mv-6.12.114-nobtf | available | refused (`btf-absent-config`) | refused (`btf-absent-config`) | PASS (counts only; busy SHORT-COVERED) |
| 6.12.114-rt | 6.12.114-mv-6.12.114-rt | available | available | available | PASS (main SHORT-COVERED: 222 recursion misses) |
| 6.12 | 6.12.114-0612114-generic | available | available | available | PASS |
| 6.18.0 | 6.18.0-061800-generic | available | available | available | PASS (kernel leaves read maps unmapped, 384 this run; product reports them open with the kernel-left-open note; see [kernel issues](kernel-issues.md)) |
| 6.18 | 6.18.58-061858-generic | available | available | available | PASS |
| 7.0.14-lockdown | 7.0.14-070014-generic | refused (`lockdown-confidentiality`) | refused (`lockdown-confidentiality`) | refused (`lockdown-confidentiality`) | PASS |
| 7.0 | 7.0.14-070014-generic | available | available | available | PASS (main SHORT-COVERED: 8 recursion misses) |
| 7.1 | 7.1.13-070113-generic | available | available | available | PASS (main SHORT-COVERED: 6 recursion misses) |
| 7.2 | 7.2.6-070206-generic | available | available | available | PASS |
| 7.3-rc3 | 7.3.0-070300rc3-generic | available | available | available | PASS (main SHORT-COVERED: 5 recursion misses) |
| 7.3 | 7.3.0-mv-7.3 | available | available | available | PASS (main SHORT-COVERED: 21 recursion misses) |
| debian13 | 6.12.107+deb13-amd64 | available | available | available | PASS |

Historical notes (0.1.0 rows only):

- The historical nobtf row asserted counts only:
  attempt counts were oracle-proven while bytes stayed
  unproven (no hist triggers in the built config). Its
  busy verdict was a strict SHORT-COVERED bound with
  declared omits.
- 7.3 changes one detail: `swiotlb_tbl_map_single`
  takes `attrs` as a pointer (present since rc1,
  verified through rc3, the newest 7.3 in the lock).
  The shipped probe never reads map-side `attrs`
  (`fexit` map ignores it; `unmap` still passes it by
  value), so the same object serves both shapes and the
  signature check accepts either. If a future probe
  reads map-side `attrs`, this row must be revisited.
- Release candidates and mainline snapshots parse to
  their triple (`7.3.0-rc2` is 7.3.0) and are admitted
  by the same live checks. They are moving targets: a
  newer rc that changes a shape is refused fail-closed
  with the exact diff, never silently admitted.
- Trying a 7.4 pre-alpha above the ceiling means
  two checks: a source check (re-fetch
  mainline `kernel/dma/swiotlb.c` and the trace
  header, diff the five hooks plus the tracepoint
  fields), then a boot check (run `doctor` and
  `record` on the new kernel). Admission without
  the boot check is not a support claim.

## Permissions

| Verb   | Needs                                      | Refusal looks like                    |
|--------|--------------------------------------------|---------------------------------------|
| doctor | none (passive)                             | exit 3 with per-hook reasons          |
| report | read access to the capture directory       | exit 2 on invalid input               |
| top    | replay: read access to the capture directory; live: root like `record` | replay: exit 2 on invalid input; live: exit 3 on refusal |
| record | root: BPF load plus tracefs                | exit 3 naming profile/bridge/privilege|
| qualify | root: smoke capture plus receipt write under the profiles dir | exit 3 with the exact cause |

Captures are created mode 0600 (session, events) inside a mode
0700 directory. A capture recorded under `sudo` is handed
back to the invoking user automatically (failures warn
once with `cannot restore capture ownership` and the
capture stands); a root run outside `sudo` stays
root-owned and still needs a manual handoff before
unprivileged replay. Full privilege
details live in `permissions.md`; surprises go to
`troubleshooting.md`.

## Resource defaults

- `--duration` 60 s; `--max-events-bytes` 1 GiB, the
  replay default, so a default capture always reports (allowed
  128 KiB..4 GiB, minus a 64 KiB closing reserve); at most
  4,194,304 attempt records; ring buffers of 8 MiB for
  attempt and 32 MiB each for lifecycle and copy (72 MiB
  with all three channels). `record` loads the embedded
  channel objects with the statically linked loader;
  explicit `--bridge`/`--object`/`--lc-object`/`--cp-object`
  paths win verbatim. `qualify` and `bind-profile` take
  explicit artifacts only: a missing `--object` refuses
  with exit 3 `no object: pass --object PATH`, and
  requested extra channels refuse with
  `no object: pass --lc-object PATH` and
  `no object: pass --cp-object PATH`.
  Extra channels are opt-in per run (`--capability`,
  with `--lc-object`/`--cp-object` as optional
  overrides); see
  [lifecycle hooks](lifecycle-hooks.md#capability-requested-selection).
- Report caps: 64 KiB per record, 16 MiB session file,
  1 GiB events total by default, 16 MiB rendered output,
  JSON depth 64, and 4,194,304 tracked identities. Only the
  events cap is raisable (up to 4 GiB): a capture recorded
  with a larger `--max-events-bytes` replays with the same
  value on both replay verbs; the record and
  session caps accept their default or lower (a higher value
  is refused with exit 2). `--allow-partial` drops only a
  clean truncated unterminated tail and reports the loss
  instead of failing; a parsable record missing its newline
  and any corrupt tail stay invalid (exit 2).
- Wired close-out: detach, a 100 ms settle sleep, a bounded
  drain (30 s / 100,000 polls, unsettled exits marked busy),
  100 confirmation polls, a counter sample, and finalize,
  stamping session 0.1.3 `stop` evidence. The 5,000 ms budget
  is a completeness threshold, not a shutdown deadline:
  overrunning it finalizes partial. Quiescence is never
  observed on the live path (no kernel protocol proves
  writers settled), so live terminal quality stays partial
  with the stop-linked reason; normal exit 0 records the partial verdict,
  and `--strict` returns 4 unless the verdict is complete. A failed stdout
  write exits 1,
  never silent success; a blocked pipe may wait without a
  timeout.

A finalized capture does not by itself provide complete terminal evidence.

## Exit codes

The following describes current commands; forthcoming integrity/checkpoint
cases are defined separately in [capture integrity](capture-integrity.md).

- `record`: 0 valid finalized capture (including partial or zero-event and
  signal stops); 4 under `--strict` unless complete; 3 cannot start;
  2 usage error; 1 runtime/output error or unfinalizable capture.
- `report`: 0 successfully rendered valid report, including partial evidence;
  4 under `--strict` unless complete; 2 invalid input or usage;
  1 internal/render/output failure. With `--policy`, a proved
  violation under `--strict` exits 5, incomplete strict evidence
  exits 4, and recovery exits 4 in both modes.
- `compare`: 0 exact comparison rows; 4 refused rows with typed
  reasons; 2 invalid request or capture with no rows.
- `top`: same normal/strict verdict policy as `report`, judged on the final
  summary. Live `top` adds 3 for startup/collection refusal and 1 for runtime
  failures; printed prefixes remain provisional when the run fails.
- `doctor`: 0 attempt-trace available; 3 unavailable/unknown;
  2 usage/internal error; 1 stdout write failure.
- `qualify`: 0 receipt minted; 3 planning/smoke refusal; 2 usage error;
  1 internal, mint or publish failure.

Exit codes never stand alone: every non-zero outcome carries a
structured reason (stderr diagnostic, JSON field, or both).
Diagnostics are best-effort when standard error itself is
broken: a `record` refusal then keeps exit 3 without its
diagnostic.

## Unsupported (explicitly out of scope)

Kernels whose live checks refuse (see the generations matrix);
shipping region (laboratory probes
and offline reducers do not supply this shipping capability);
sharing transitions and
physical unions (rendered unavailable, never inferred);
SNP/TDX or any attestation verdict; joint runs with other
observers; multi-profile fleets. Doctor verdicts are passive
observations, not host-access decisions. The capability table
above is the support contract; sustained-pressure diagnosis
stays unqualified even though periodic sampling ships.

On the admitted profile, mapping lifecycle and actual copy
bytes ship from the collector; pool pressure, conversion
requests, region state, and diagnostic findings still reduce
offline over captures that carry the corresponding events or
baseline observations. Rows without their source stay null
with reasons, never zero.

Human reports show recorded `kernel.release`, `profile.decision`,
`measurement_scope`, and exact duration from the report window.
Missing or conflicting recorded provenance is explicit; unbound
remains unbound. These are captured claims, never admission decisions
about the reader's host. Full evidence/hashes remain in session/JSON.
