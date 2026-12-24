<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What MemVeil supports (0.6.0)

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.

0.6.0 is a full release with the limits on this page. It is not a certificate
for any machine or kernel.

## What was tested for shared totals

Every guest was AMD SEV-SNP at VMPL0 on AWS: c6a.large with 2 CPUs and 4 GiB of
memory, and once r6a.4xlarge with 16 CPUs and 128 GiB. These tests ran on the
released program.

| System | Kernel | Taken from | Result |
| --- | --- | --- | --- |
| Ubuntu 26.04 | 7.0.0-1021-aws | archive | all equal |
| Ubuntu 24.04 | 7.0.0-1021-aws | archive | all equal |
| Ubuntu 24.04, 128 GiB | 7.0.0-1021-aws | archive | all equal |
| Ubuntu 22.04 | 6.8.0-1073-aws | archive | all equal |
| Red Hat Enterprise Linux 9, SELinux enforcing | 5.14.0-687.59.1.el9_8 | archive | all equal |
| AlmaLinux 9, FIPS mode, SELinux enforcing | 5.14.0-741.27.1.el9_9 | RPM | all equal |
| AlmaLinux 10, SELinux enforcing | 6.12.0-264.24.1.el10_3 | RPM | all equal |
| Amazon Linux 2023 | 6.12.120 | archive | all equal |
| Amazon Linux 2023 | 6.1.193 | archive | all equal |

"All equal" means that each of these was the same as an independent count:

- the shared total: a test kernel module that walks the page tables itself
- where the shared memory is: the kernel's own counters
- how much was shared and given back during a recording, also with a command:
  `bpftrace`
- `called from`: it named the function and the module of the test
- a page that the test gave back 2 seconds after the command had ended
- `--since`: exactly the 256 pages that the test had shared more, and `same` when
  nothing had changed
- the calls that the [conversion journal](conversion-journal.md) lists: `bpftrace`

Not tested:

- More than 128 GiB, and several memory nodes (NUMA), on real hardware. Larger
  sizes were checked with made-up page tables only.
- 5-level page tables on real hardware. They were tested with an emulated CPU.
- Intel TDX, and any confidential VM on Hyper-V, such as those of Azure. The
  shared total is not supported there: the program gives none and says why.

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

Each source has its own conditions. "Experimental" and "candidate" sources were
tested less than the shared total. A source that cannot be used says why.

| Capability | Shipping collection | Offline/laboratory boundary |
| --- | --- | --- |
| Bounce attempts/requested bytes | `swiotlb_bounced` attempts on an admitted profile; attempts are not successful DMA or actual copies | Report and replay `top` reduce captured attempts/counters without adding alternative measurements |
| Default-pool capacity/used/high-water | Readable debugfs samples at start, on a best-effort 1 s cadence (cap 4,096; missed ticks skipped), and close; unreadable reads persist as unavailable, never failed runs. The high-water mark is not measured (`untracked`) when it reads 0 or below the use: some kernels track it only with `track_hiwater` in the `swiotlb=` boot option | Pool reducers require matching generation/scope; samples are opportunistic reads with possible gaps, so they cannot establish sustained pressure alone |
| Allocation occupancy, copy, sync, lifetimes | Eligible only on source-admitted profiles, with runtime attachment plus exact-artifact evidence (see Kernel generations); collect with `--capability` (with `--lc-object`/`--cp-object` as optional overrides). Exact bindings and live checks refuse anything else | Offline reducers accept corresponding records; laboratory probes and scripted DMA comparisons do not qualify packaged lifecycle collection |
| Sharing census (0.3.0 exposure) | `record --capability census` runs a hookless sweep under any admitted profile (candidate): pool byte classes plus attempt/map/unmap/copy count classes from 6.0 up with no hook or BTF requirement, plus a direct-map traversal (attach baseline and close re-measurement with exact per-class deltas; needs BPF plus readable kallsyms, 4- or 5-level paging, degrades per source). Exposure-only runs attach nothing and record no attempts. Unknown classes stay omitted, never zeroed | Point samples with interval atomicity; a sample never proves absence over the capture window. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)); compared census values refuse across differing windows, profiles, or bounded scans |
| Mapping inventory (0.3.0 exposure) | `record --capability mapping-inventory` runs a hookless scan under any admitted profile (candidate): one fact event per label-matched MMIO/DAX `/proc/iomem` entry (classes match kernel label keywords; unmatched labels are out of scope and uncounted) plus PCI/DAX count classes from 6.0 up with no hook or BTF requirement. Exposure-only runs attach nothing and record no attempts. Unknown classes stay omitted, never zeroed | Point scans with interval atomicity; a scan never proves absence over the capture window. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)) |
| Egress context (0.4.0 exposure) | `record --capability exposure-context` runs a hookless resample under any admitted profile (candidate): one fact event per swap/dump/hibernation/module control sample at open, one-second resamples, and close from 6.0 up with no hook or BTF requirement. Exposure-only runs attach nothing and record no attempts. Denied reads stay unknown, never interpolated; channel/nic/device controls have no live source and stay explicit gaps. One reading at open also lists mounted filesystems and swap areas with their dm-crypt state, without mount paths | Point resamples with interval atomicity; samples never prove absence over the capture window, and missed ticks read as explicit interval gaps. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)) |
| Conversion journal (experimental) | `record --capability conversion-journal` selects global wrapper requests/results, not DMA attempts. On SEV-SNP the running kernel is checked, with any distribution or version; the shipped TDX and Hyper-V candidates refuse | Offline reports preserve signed native results, request counts and loss/censoring. Wrapper success does not prove converted bytes or a privacy state; see [conversion journal](conversion-journal.md) |
| Object lifetimes (experimental) | `record --capability object-lifetimes` uses the conversion-wrapper hooks on kernels with BTF. On SEV-SNP the running kernel is checked, with any distribution; TDX and Hyper-V host/paravisor need their named profile; ordinary guests refuse. Combined journal-plus-lifetimes records the combined envelope (0.3.3 with the current commitment) | Observe per-range token/generation and created/live/released/quarantined/unknown states. Ambiguous joins remain unlinked; journal-only input is not lifetime evidence. Shipped references and offline tests do not qualify live hardware |
| Host interfaces (experimental) | `record --capability host-interfaces` selects one loader and cannot mix with other capabilities. Standalone SNP targets GHCB, standalone TDX targets conversion and VE metadata, and Hyper-V targets VMBus. On SEV-SNP the running kernel is checked, with any distribution or version; the shipped TDX and Hyper-V candidates have unset exact bindings and refuse before attachment | Coverage and facts keep those sources separate. Host versus paravisor topology is binding-specific. Detail keeps at most 65,536 records. Past that, GHCB and TDX detail is an even sample of the whole recording (`detail_sample_stride` in the capture says one in how many), and every record not kept is a counted detail drop, so totals stay exact.
The capture also records the probe's own count of records it sent
(`emitted`), which equals kept records plus detail drops when the close
is clean; VMBus keeps its first records, since its lineage joins need every earlier offer. An SEV-SNP guest makes several thousand GHCB calls a second, so a capture longer than a few seconds is partial. Offline fixtures verify metadata and refusal behavior, not host access, encryption state or platform qualification |
| DMA paths (candidate) | `record --capability dma-paths` with the ordinary dma profile attaches the dm-trace hooks on kernels with BTF whose hooks pass the live checks: one virtio queue-ledger line per observed queue plus per-map/alloc fact events over coherent, single-page, scatter-gather, and streaming shapes. Where the running kernel has `dma_map_phys` and `dma_unmap_phys`, direct driver calls to them are recorded too (block devices on 7.0 use this path), and a page map that calls them internally counts once. The kernel itself is checked, not its version. Records together with `census`, `mapping-inventory` and `exposure-context`, and with the attempt, lifecycle and copy channels the profile declares; the conversion journal, `object-lifetimes` and `shared-buffers` still refuse beside it. Unadmitted profiles refuse binding | Kernel DMA entry points without a hook (for example `dma_map_sgtable` and `dma_iova_link`) are named by `doctor` and in the capture, and the source row is then `partial`, never `available`. Detail keeps at most 65,536 records. Past that, the kept map and unmap records are an even sample of the whole recording, and totals stay exact. A scatter/gather size is the sum of the whole list, up to 2,560 list entries including the links between its parts; a longer or unreadable list has an unknown size with its reason, never a part of it. Unlinked observations stay unknown, never zeroed; ambiguous joins fail. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)). No confidential-guest claim: ordinary guests only |
| Shared buffers (candidate) | `record --capability shared-buffers` with the ordinary buffers profile attaches the bf-trace hooks plus a dmabuf iterator on kernels with BTF whose hooks pass the live checks and an admitted heap: per-buffer `(token, generation)` identity lines in live/released/pre-existing/unknown states plus per-transition fact events over system-heap exports, mmaps, and kernel attach/map cycles. Records together with `census`, `mapping-inventory` and `exposure-context`, and with the attempt, lifecycle and copy channels the profile declares; the conversion journal, `object-lifetimes` and `dma-paths` still refuse beside it. Unadmitted profiles refuse binding | Unlinked observations stay unknown, never zeroed; ambiguous joins fail. Report JSON 0.4.0 gives source rows and named measurements (see [format compatibility](format-compatibility.md)). No confidential-guest claim: ordinary guests only |
| Shared memory and who shared it | `memveil shared`, or `record --capability census,object-lifetimes`, on an SEV-SNP guest that is not on Hyper-V. See [what the host can read](shared.md) | The guest's own page tables and calls, not the host's page state |
| Private/shared state and physical unions | No live source for the state of single regions | Offline region/baseline reducers and laboratory conversion probes; ordinary-Linux APIs do not prove confidential transitions |
| Offline activity | Uses a saved capture | `activity` groups recorded attempts and copies by time. `--pool-windows` shows copies between pool samples without assigning them to a device or pool. |
| Summary | `top --output DIR [--object PATH]` observes live under the same admission as `record`, retaining the capture while printing prefix summaries (provisional; the final answer always equals a replay of the retained capture); startup/collection refusals exit 3 | `top DIR` replays prefixes of a finished capture |
| Joint observers/two instances | No current-candidate qualification | Historical experiments only; see [coexistence](coexistence.md) |
| SEV-SNP, TDX, Hyper-V isolation | SEV-SNP: the sources behind `memveil shared`, and the conversion journal, tested on the systems [above](#what-was-tested-for-shared-totals). TDX and Hyper-V: no live test on a confidential guest | Synthetic and offline tests are separate and prove nothing about hardware |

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
- The `sev` flag without `sev_snp`, `/dev/sev-guest` or other SNP evidence, when
  a hypervisor is reported. SEV and SEV-ES guests have no such device, and a host
  can also offer SEV to a guest that starts encrypted guests. The mapping
  inventory, the egress context and the census still record, with the platform
  label `unverified`; sources that need a guest type refuse.
- SNP evidence together with TDX evidence.
- An evidence file this user cannot read. Run the command as root.

`ordinary` is inferred from the absence of all this evidence. A guest with plain
SEV or SEV-ES can look the same, so on a CPU that is not from Intel `doctor` adds
the signal `ordinary:sev-not-excluded`, and [`memveil shared`](shared.md#without-memory-encryption)
decides from the encryption mark in the page tables.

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
Offset-only admission is not semantic qualification. See
[how live checks decide](profiles.md#how-live-checks-decide).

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
  (`CAP_SYS_ADMIN`). `CAP_BPF` plus `CAP_PERFMON` loads BPF,
  but by default only root reads tracefs. MemVeil reads
  `/sys/kernel/tracing`, and `/sys/kernel/debug/tracing` where
  nothing is mounted there. No capabilities-only setup is
  tested.
- Memory-cgroup headroom for the BPF maps (see the map
  sizes under Resource defaults); the memcg precheck
  reports `unknown` when outer limits are not visible.


Known out of reach: Kata, CoCo, Contrast, and AKS
kernel-uvm guests (no BTF; some also lack `FTRACE` or
`KPROBES`). Replay works there too;
its success does not qualify a host for live BPF. External BTF files and a kprobe
fallback are not provided.

## Confidential preflight facts

`memveil doctor` also reports bounded preflight facts when
the host exposes them: lockdown mode, effective
module-signature enforcement, the module and kexec sysctls,
hibernation state, kdump image presence, and swap presence
with backing protection. Every fact is a typed observation
from world-readable status files, except the cipher of
dm-crypt, which only root can read; nothing is a safety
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
  needs a dm-crypt layer with a real cipher on every
  persistent swap branch. A null cipher counts as no
  encryption: the branch is `no_encryption_observed
  (null_cipher)`. Without root, or on a kernel that does not
  tell the cipher, swap on dm-crypt is `unknown
  (cipher_not_read)`. One path without encryption decides:
  its branch is `no_encryption_observed` and the whole is
  `no_guest_encryption_observed`, whatever is beside it.
  Only a branch whose layers could not all be followed is
  `unknown` even with such a path. The negative value
  means only this observed configuration fact, never
  plaintext, host-read, or hardware-encryption proof.
  Otherwise denied, unresolved, unsupported, or unproved
  branches keep the aggregate `unknown`. Each branch keeps
  its own fact. No configured swap, or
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
  scenarios are 12/12 legs green on 3 sealed-bytes runs:
  every negative refuses correctly, `nocaps` drops
  every capability through `setpriv` (CapEff 0 in the
  dropped child), and `memcg` refuses `load-enomem`
  under its calibrated limit.
- This repository's booted matrix (below) qualifies
  the 6.0 and 6.6 attempt-only rows for the exact
  sealed bytes named there.
- An event file that ends in blank space or in an
  unfinished line is refused.

## Configuration and artifact admission

- Two reference profiles (x86-64, written against 7.0 and
  6.0; the release is never a gate). Recording admission checks the live interfaces
  (BTF signatures, tracepoint format, ftrace
  attachability), not just the release string, and refuses
  when a time-namespace offset is present, or cannot be judged. A
  kernel without time namespaces records. A bound document
  additionally checks exact kernel-image hash/build ID,
  config hash and config source, BTF, event-format, and
  object bindings; a rebuilt BPF object can fail those
  bindings. Building/packaging/offline replay does
  not earn collection qualification. The shipped profiles record no hashes:
  the live checks on the running kernel admit them as `candidate`, which does
  not make their semantics release-qualified. See [profiles](profiles.md).
  Automatic selection sees only documents the manifest
  lists: register a new reference file in the active
  profiles directory's `manifest.txt` first, or name it with
  `--profile`. Without
  `--profile`, the first validated profile passing full
  binding wins, then the first covering profile that
  passes the live checks; else attempt-only recording
  continues with partial diagnostics. An explicit `--profile` that fails binding
  refuses; requested extra channels must pass their own recorded or live
  signature, layout, attachment and artifact checks. `record` repeats these checks at every start and stores no
  result between runs.
- Every download carries the same static program, built for the
  x86-64 baseline: any 64-bit x86 CPU, no host libc and no
  dynamic loader. Each release is installed and run on Debian 13,
  Ubuntu 22.04 and 26.04, Fedora 45, and AlmaLinux 9 and 10 before
  it is published. Those checks replay a capture; they load no BPF
  and do not qualify a kernel or a confidential guest.
- Profiles come from `--profiles-dir`, else the package the
  program is in (`<root>/bin/memveil` reads `<root>/profiles`),
  else from inside the program, never from
  the caller's working directory
  (see [profiles](profiles.md#where-profiles-come-from)). BPF objects are embedded
  in the binary with the loader statically linked, so no
  environment setup is needed and plain `sudo` works.
  `record`, live `top`, and `doctor --load-check` take
  explicit `--object`/`--lc-object`/`--cp-object` paths
  verbatim, defaulting to the embedded objects.

## Kernel generations

Supported collection: the live checks decide, never the
release; qualification ceiling 7.4, BTF required. Mainline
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
require BTF (row receipt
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
7.4 is a qualification ceiling, not a code refusal ceiling.
Kernels above
it still need live semantic admission, and never become support claims
without exact-artifact booted evidence. The conversion journal requires BTF;
its production profile admits only with matching runtime
evidence.

The results below come from different builds, and each table
names its own: the released Linux 7.3 and 7.4 ran with a
development build of 0.6.1, the older rows with 0.2.0 or
0.1.0. No row says anything about another build.

### Linux 7.3 and 7.4

Booted 2026-12-24 with a development build of 0.6.1 (source
`b2be4df5` plus the new rows, binary sha256
`60d2016b1b989d8b71906b21bbe08608313e2d665bd178344034645b2ce717cc`),
bpftrace 0.26.0 and bpftool 7.7.0. 7.2 ran as the control for
these tool versions. The kernels are the archive builds named in
`tests/vm/kernels.lock.json`. An independent bpftrace program
counted the same calls: `EXACT` means equal counts, and
`SHORT-COVERED` is explained below.

| Lock id | Booted release | attempt-trace | mapping-lifecycle | copy-actual | Row |
| --- | --- | --- | --- | --- | --- |
| 7.2 | 7.2.6-070206-generic | available | available | available | PASS (partial: 116 of 66944 map records missing) |
| 7.3.0 | 7.3.0-070300-generic | available | available | available | PASS (partial: 48 of 60608 map records missing) |
| 7.3 | 7.3.11-070311-generic | available | available | available | PASS (partial: 13 of 41280 map records missing) |
| 7.4 | 7.4.0-070400-generic | available | available | available | PASS, three runs of three (partial: 34 of 89408, 150 of 93120 and 22 of 28096 map records missing) |

Attempts, unmaps, copies and syncs were EXACT in every run, and
the bytes agreed with the block device. The map records were
SHORT-COVERED: in each run the missing number was the declared
loss and the kernel's own count of skipped calls of that probe.

Each run also has a short recording under overload. It loses
records and says so: the loss is unknown, and every kind of
record is present.

Why the kernel skips the map probe: a BPF program of this kind
runs only once at a time on a CPU. When the scheduler interrupts
a task in the middle of the program, other tasks on that CPU can
make the same call before the first one goes on; the kernel then
skips the program for them and counts it. This was traced under
heavy load on 7.2.6 and 7.4: for every skipped call another task
stood in this program, or in the kernel's code around it, on the
same CPU. The skipped calls in the table were counted, not
traced, and 7.3 was not traced. Skipped map records are not new
in 7.4.

The hooks and the tracepoint fields that MemVeil reads are the
same in 7.3.0, 7.3.11 and 7.4, in the source and in the types of
the booted kernels.

### Rows of the 0.2.0 build

Booted 2026-11-23 with the sealed 0.2.0 build
(seal `08bdeaed2e8646c28b1a6dda760ae9071f603816ab8e219600cb465749b890c9`,
source `bdf641c36addc345f3fb6d8bf925059c6f1fa714`,
binary sha256
`6fa00bfba2bbff4aecd5b8185a6d736b7170f12fbe26754fd51b97750395275d`):
one canonical binary; matrix ran bundle mode
of it, byte-identical to the `.deb` install. The tarball
and `.rpm` binaries are byte-identical
to the matrix binary, and the clean-VM journey ran the
retained `.deb` install. Every recorded row
passed for
those exact bytes. The table below states verdicts for the
tested rows; the other 12 kernels were measured on
these same bytes in a later run (all PASS — see
`evidence/matrix/` in the archive) but carry no verdict
in this table. Refused capabilities stay
measured observations recorded with their exact refusal
codes. Evidence: row receipt `receipt.json` per
`evidence/matrix/<row>/` dir in
`qualification-evidence.tar.gz` (run `20261123T104854Z`
receipts) plus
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
  sealed bytes was all-EXACT with loss 0.
- Rows not listed above carry no verdict in this table:
  5.15, 6.10, 6.12, 6.12.0,
  6.12.114-rt, 6.12.114-debug, 6.18, 6.18.0, 7.1, 7.2,
  7.3-rc3 and the self-built 7.3.0. A later run measured all of them on
  these bytes (all PASS — see `evidence/matrix/` in the
  archive); the 0.1.0 rows for some of them sit in the
  historical appendix below and do not qualify this
  build. The lock no longer has 7.3-rc3; the self-built
  7.3.0, once `7.3`, is now `7.3.0-nodyn`.
- A positive `stop.open_mappings` count means the
  kernel never released those mappings, not that the
  product lost their unmaps; see
  [kernel issues](kernel-issues.md).
- Admission is not qualification: booted matrix evidence
  stays on the tested kernel and artifact. Other
  builds need the independent oracle comparison before
  results are trusted.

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
MV_DEB=dist/memveil_0.6.1~dev-1_amd64.deb \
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
runs.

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
sealed 0.2.0 build or any other bytes. Its `7.3` row is the
self-built kernel that the lock now calls `7.3.0-nodyn`.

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
  unchanged in 7.4).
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
- Trying a kernel above the ceiling means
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
| record | root: BPF load plus tracefs                | exit 3 naming profile/privilege       |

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

- `--duration` 60 s, counted from the `ready` line, so the recorded
  window can be longer by the time the start takes;
  `--max-events-bytes` 1 GiB, the
  replay default, so a default capture always reports (allowed
  128 KiB..4 GiB, minus a 64 KiB closing reserve); at most
  4,194,304 attempt records; ring buffers of 8 MiB for
  attempt and 32 MiB each for lifecycle and copy (72 MiB
  with all three channels). `record` loads the embedded
  channel objects with the statically linked loader;
  explicit `--object`/`--lc-object`/`--cp-object`
  paths win verbatim.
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
  is refused with exit 2). A finished capture with a cut, removed
  or changed line is refused with exit 2, with and without
  `--allow-partial`. That option only recovers the verified
  part of a capture that has a checkpoint and no final
  session, and the report then exits 4.
- Wired close-out: detach, a 100 ms settle sleep, a bounded
  drain (30 s / 100,000 polls, unsettled exits marked busy),
  100 confirmation polls, a counter sample, and finalize,
  storing how the recording stopped. The 5,000 ms budget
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

- `shared`: 0 the screen was printed, also when lines are unknown or the command
  failed; 4 under `--strict` when a line is unknown; 2 wrong options, a command
  that cannot be executed, or an unusable recording in `--since`, before anything
  is recorded; 2 with a screen when the recording in `--since` cannot be
  compared; 3 recording is not possible or the output exists; 1 error.
- `record`: 0 valid finalized capture (including partial or zero-event and
  signal stops); 4 under `--strict` unless complete; 3 cannot start;
  2 usage error; 1 runtime/output error or unfinalizable capture.
- `report`: 0 successfully rendered valid report, including partial evidence;
  4 under `--strict` unless complete; 2 invalid input or usage;
  1 internal/render/output failure. With `--policy`, a proved
  violation under `--strict` exits 5, incomplete strict evidence
  exits 4, and recovery exits 4 in both modes. With `--since`: 0 the block was
  printed; 4 under `--strict` when a part is unknown or not compared; 2 when a
  recording is unusable or the two cannot be compared.
- `compare`: 0 exact comparison rows; 4 refused rows with typed
  reasons; 2 invalid request or capture with no rows.
- `top`: same normal/strict verdict policy as `report`, judged on the final
  summary. Live `top` adds 3 for startup/collection refusal and 1 for runtime
  failures; printed prefixes remain provisional when the run fails.
- `doctor`: 0 attempt-trace available; 3 unavailable/unknown;
  2 usage/internal error; 1 stdout write failure.

Exit codes never stand alone: every non-zero outcome carries a
structured reason (stderr diagnostic, JSON field, or both).
Diagnostics are best-effort when standard error itself is
broken: a `record` refusal then keeps exit 3 without its
diagnostic.

## Unsupported (explicitly out of scope)

Kernels whose live checks refuse (see the generations matrix);
the state of single memory regions and
physical unions (rendered unavailable, never inferred);
shared totals on TDX and Hyper-V; any attestation verdict; joint runs with other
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
