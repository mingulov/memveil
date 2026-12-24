<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What MemVeil supports (0.6.1)

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.

0.6.1 is a full release with the limits on this page. It is not a certificate
for any machine or kernel.

## What 0.6.x was tested on

| Version | Place | System | Kernel | Date | What was checked |
| --- | --- | --- | --- | --- | --- |
| 0.6.0 | AWS SEV-SNP | Ubuntu 26.04 | 7.0.0-1021-aws | 2026-12-23 | shared totals: all equal |
| 0.6.0 | AWS SEV-SNP | Ubuntu 24.04 | 7.0.0-1021-aws | 2026-12-23 | shared totals: all equal |
| 0.6.0 | AWS SEV-SNP, 128 GiB | Ubuntu 24.04 | 7.0.0-1021-aws | 2026-12-23 | shared totals: all equal |
| 0.6.0 | AWS SEV-SNP | Ubuntu 22.04 | 6.8.0-1073-aws | 2026-12-23 | shared totals: all equal |
| 0.6.0 | AWS SEV-SNP | Red Hat Enterprise Linux 9, SELinux enforcing | 5.14.0-687.59.1.el9_8 | 2026-12-23 | shared totals: all equal |
| 0.6.0 | AWS SEV-SNP | AlmaLinux 9, FIPS mode, SELinux enforcing | 5.14.0-741.27.1.el9_9 | 2026-12-23 | shared totals: all equal (RPM) |
| 0.6.0 | AWS SEV-SNP | AlmaLinux 10, SELinux enforcing | 6.12.0-264.24.1.el10_3 | 2026-12-23 | shared totals: all equal (RPM) |
| 0.6.0 | AWS SEV-SNP | Amazon Linux 2023 | 6.12.120 | 2026-12-23 | shared totals: all equal |
| 0.6.0 | AWS SEV-SNP | Amazon Linux 2023 | 6.1.193 | 2026-12-23 | shared totals: all equal |
| 0.6.1 | AWS SEV-SNP | Ubuntu 24.04 | 7.0.0-1021-aws | 2026-12-24 | shared totals: all equal; which disks are reported as encrypted |
| 0.6.1 | AWS SEV-SNP | AlmaLinux 9, FIPS mode, SELinux enforcing | 5.14.0-741.27.1.el9_9 | 2026-12-24 | shared totals: all equal (RPM) |
| 0.6.0 | local VM | CentOS Stream 9 and Rocky Linux 9 | 5.14 | 2026-12-21 | attempts, lifecycle and copies are recorded |
| 0.6.0 | Hyper-V, ordinary VM | Ubuntu 26.04 | 7.0.0-48-generic | 2026-12-21 | all probe programs load there; how the guest is identified |
| 0.6.0 and 0.6.1 | local VM, on every change | mainline kernels | 6.0, 6.12, 7.2 | since 2026-12-21 | the kernel accepts every probe program; nothing is recorded |
| 0.7.0, development build | local VM, on every change | mainline kernels | 6.0, 6.1, 6.12, 7.2, 7.4 | since 2026-12-24 | the kernel accepts the expected number of probe programs; nothing is recorded |
| 0.7.0, development build | local VM, on every change | AlmaLinux 9 and 10 | 5.14.0-611.55.1.el9_7, 6.12.0-124.56.5.el10_1 | since 2026-12-24 | the kernel accepts the expected number of probe programs; nothing is recorded |
| 0.6.1, development build | local VM, on every change | mainline kernels | 6.12, 7.4 | since 2026-12-24 | the numbers of a report equal the kernel's own counters |
| 0.7.0, development build | local VM made to look like a confidential guest, on every change | mainline kernels | 6.12, 7.4 | since 2026-12-24 | the numbers of `memveil shared` equal the count of a test kernel module |
| 0.6.1, development build | local VM | mainline kernels | 7.2.6, 7.3.0, 7.3.11, 7.4.0 | 2026-12-24 | attempts, mappings, copies and syncs are recorded: [equal, or declared as lost](#linux-73-and-74) |
| 0.6.1, development build | local VM | CentOS Stream 9 | 5.14.0-775.el9 | 2026-12-23 | which disks are reported as encrypted |
| 0.6.1, development build | local VM | Rocky Linux 9 | 5.14.0-741.37.1.el9_9 | 2026-12-23 | which disks are reported as encrypted |

A version was tested only where the table names it. 0.6.1 was not tested again on
Hyper-V: the results there are of 0.6.0.

Every AWS guest was AMD SEV-SNP at VMPL0: c6a.large with 2 CPUs and 4 GiB of
memory, and once, with 0.6.0, r6a.4xlarge with 16 CPUs and 128 GiB. These tests
ran the released program of the version in the row. "All equal" means that each of
these was the same as an independent count:

- the shared total: a test kernel module that walks the page tables itself
- where the shared memory is: the kernel's own counters
- how much was shared and given back during a recording, also with a command:
  `bpftrace`
- `called from`: it named the function and the module of the test
- a page that the test gave back 2 seconds after the command had ended
- `--since`: exactly the 256 pages that the test had shared more, and `same` when
  nothing had changed
- the calls that the [conversion journal](conversion-journal.md) lists: `bpftrace`,
  with 0.6.0 only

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
tested less than the shared total. A source that cannot be used says why, and a
source that was not fully seen reads `partial`.

| What | How it is collected | Limits |
| --- | --- | --- |
| Bounce attempts and requested bytes | `record`, from the `swiotlb_bounced` tracepoint | An attempt is not a successful DMA and not a copy |
| Bounce pool size, use and peak | Samples of debugfs at the start, about once a second (at most 4,096; missed ticks are skipped) and at the end. A read that fails is stored as unavailable and does not stop the run | A peak of 0, or below the use, is `untracked`: some kernels track the peak only with `track_hiwater` in the `swiotlb=` boot option. Samples can miss short peaks |
| Bounce buffers and copies | `record --capability mapping-lifecycle,copy-actual`, where the running kernel passes the live checks | What the hooks see; see [lifecycle hooks](lifecycle-hooks.md) |
| Shared and copy counts (`census`) | `record --capability census`: the byte counts of the bounce pool, and a walk of the direct map at the start and the end (needs BPF, a readable kallsyms and 4- or 5-level paging; each part degrades by itself). When the same recording also has `attempt-trace`, `mapping-lifecycle` or `copy-actual`, it adds their counts. Alone it hooks nothing and records no attempts | Point samples: they never prove that something was absent during the recording. Unknown classes are left out, never zero. `compare` refuses values from different windows, profiles or cut scans |
| Mappable memory (`mapping-inventory`) | `record --capability mapping-inventory`: one record for each MMIO or DAX entry of `/proc/iomem` whose label matches a kernel keyword, and PCI and DAX counts. No hook and no BTF | Labels that match no keyword are out of scope and not counted. A scan never proves that something was absent |
| Ways out of the guest (`exposure-context`) | `record --capability exposure-context`: swap, dump, hibernation and module settings at the start, once a second and at the end, without hooks and without BTF. One reading at the start also lists mounted filesystems and swap areas with their dm-crypt state, without mount paths | A read that is denied stays unknown. Network channels, NICs and devices have no source and show as gaps. Missed ticks show as gaps |
| Conversion journal (experimental) | `record --capability conversion-journal`: calls that ask to share memory or to make it private again, on SEV-SNP where the running kernel passes the checks. The TDX and Hyper-V profiles that ship refuse | A successful call does not prove that bytes changed or what state memory is in; see [conversion journal](conversion-journal.md) |
| Object lifetimes (experimental) | `record --capability object-lifetimes`: the life of each shared range. On SEV-SNP the running kernel is checked. TDX and Hyper-V need a named profile; ordinary guests refuse. With the journal in one recording it makes a combined capture | A join that is ambiguous stays unlinked. The journal alone is no evidence of a range's life. Not tested on TDX or Hyper-V |
| Host interfaces (experimental) | `record --capability host-interfaces`, alone: GHCB calls on SEV-SNP (checked on the running kernel), conversion and VE records on TDX, VMBus channels on Hyper-V. The TDX and Hyper-V profiles that ship have no exact bindings and refuse | At most 65,536 records are kept. Past that, GHCB and TDX records are an even sample of the whole recording (`detail_sample_stride`), each dropped record is counted and totals stay exact; VMBus keeps the first records. An SEV-SNP guest makes several thousand GHCB calls a second, so a longer capture is partial. Proves nothing about host access or encryption state |
| DMA paths (candidate) | `record --capability dma-paths`: one line for each virtio queue seen, and a record for each map and allocation. Where the kernel has `dma_map_phys` and `dma_unmap_phys`, direct driver calls count too. Needs virtio built into the kernel; where virtio is a module, `--profile linux-x86-64-dma-page-coherent` records the page mappings and coherent allocations of drivers without virtio queues and scatter/gather lists. Cannot be combined with the journal, `object-lifetimes` or `shared-buffers` | DMA functions without a hook (such as `dma_map_sgtable` and `dma_iova_link`) are named by `doctor` and in the capture, and the source is then `partial`. At most 65,536 records are kept; past that the map and unmap records are an even sample, and every number computed from them says `sample: 65536 of N records` and is a lower bound. Exact totals exist only where the recording has them: the kernel's count of map and allocation results, in the line `DMA calls:`. It is missing when the kernel skipped a probe on a busy guest. A scatter/gather size is the sum of the whole list, up to 2,560 entries, or unknown. Tested on ordinary guests only |
| Shared buffers (candidate) | `record --capability shared-buffers` with the ordinary buffers profile: the life of each DMA-BUF of the system heap. Cannot be combined with the journal, `object-lifetimes` or `dma-paths` | A join that is ambiguous fails; what cannot be linked stays unknown. Tested on ordinary guests only |
| Shared memory and who shared it | `memveil shared`, or `record --capability census,object-lifetimes`, on an SEV-SNP guest that is not on Hyper-V. See [what the host can read](shared.md) | The guest's own page tables and calls, not the host's view |
| State of one memory region | Not collected | Reports show it only from captures that carry it |
| Activity over time | `activity`, from a saved capture | `--pool-windows` shows copies between pool samples without saying which device or pool |
| Summary while recording | `top --output DIR` records like `record` and prints summaries; `top DIR` replays a finished capture | A printed summary is provisional until the run ends |
| Two observers, or two MemVeil runs | Not tested | |
| Confidential guests | SEV-SNP: `memveil shared` and the conversion journal, tested on the systems [above](#what-06x-was-tested-on) | TDX and Hyper-V: no test on a confidential guest. Tests on saved data prove nothing about hardware |

The report fields of these sources are listed in
[format compatibility](format-compatibility.md).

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
interpreted through a profile; `proxy` means an ordinary-guest
stand-in for an exposure question. These are evidence classes, never
calibrated probabilities. High confidence cannot repair incomplete evidence
or prove whole-guest confidentiality.

A device name persists verbatim only for the canonical 12-byte PCI scope
`DDDD:BB:DD.F` (ASCII hexadecimal groups). Other names retain separate opaque
session IDs with label `unresolved`; driver identity can remain unresolved.
A scope label identifies observed device context, not causal application
origin. Exact literal device filtering applies to device-scoped ordinary
channels; the opt-in conversion journal has global scope.

## Moved tracepoint fields

The attempt count reads the `swiotlb_bounced` tracepoint. Its field
`common_type` must be an `unsigned short` at offset 0. The fields `dev_name`,
`size` and `force` may sit at another offset than the profile says: MemVeil
reads it from the running kernel. A field that is missing, has another type or
size, overlaps another one or ends past the first 128 bytes refuses, with the
reason. See [how live checks decide](profiles.md#how-live-checks-decide).

## Requirements

A source with hooks needs all of the list below on the machine that records.
`census`, `mapping-inventory` and `exposure-context` attach no hook; they need
their input files and a usable clock. The page-table walk of `census` also needs
BPF (run it as root) and a readable kallsyms. Reading a recording needs neither
tracefs nor a profile. `memveil doctor --load-check` also loads the programs;
plain `doctor` does not.

- Kernel BTF, for every source with hooks but `attempt-trace`: built with
  `CONFIG_DEBUG_INFO_BTF=y` and readable at `/sys/kernel/btf/vmlinux`. Check with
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

Kata, Confidential Containers, Contrast and AKS guest kernels often have no BTF
(some also lack `FTRACE` or `KPROBES`). There at most `attempt-trace` can record,
where the tracing support above is present; 0.6.x has not been tested on such a
kernel. Reading a recording works there. MemVeil does not read BTF from a file
and has no kprobe fallback.

## Confidential preflight facts

`memveil doctor` also reports bounded preflight facts when
the host exposes them: lockdown mode, effective
module-signature enforcement, the module and kexec sysctls,
hibernation state, kdump image presence, and swap presence
with backing protection. Every fact is a typed observation
from world-readable status files, except the cipher of
dm-crypt, which only root can read; nothing is a safety
verdict, and nothing changes a kernel setting.

- Lockdown reports the same mode that the live checks read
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

- `doctor` can read `ready (load not checked)` while `memcg-headroom` is
  unknown; only `doctor --load-check` or a recording shows that the programs
  fit in the memory limit.
- Under heavy load MemVeil can lose records. It then says so: the number of
  lost records is exact, a lower bound or unknown, and the verdict is partial,
  never complete. A number that is too low for this reason says `at least`.
- `forced` is the kernel's swiotlb force bit. It is not a sign of a
  confidential guest (see [privacy](privacy.md)).
- A measured lifecycle loss is always a lower bound, also when it is 0: with
  mappings recorded, the detail reads `partial` with `lifecycle loss counts are
  a lower bound` (see [lifecycle hooks](lifecycle-hooks.md)).
- An event file that ends in blank space or in an unfinished line is refused.

## Profiles and downloads

- A profile lists the hooks a recording uses. The kernel release never decides:
  before every recording MemVeil checks the running kernel (BTF signatures,
  tracepoint format, whether each function can be traced) and refuses when a
  time namespace offsets the clock or cannot be judged. A kernel without time
  namespaces records. The shipped profiles record no hashes, so a recording has
  the grade `candidate`: the hooks passed the checks, which does not show that
  the kernel kept their meaning. See [profiles](profiles.md).
- When no listed profile passes, attempts are still recorded, with the grade
  `partial`. A profile named with `--profile` that fails its binding refuses.
  Other sources must pass their own checks.
- Every download carries the same static program, built for the x86-64
  baseline: any 64-bit x86 CPU, no host libc and no dynamic loader. Each release
  is installed and run on Debian 13, Ubuntu 22.04 and 26.04, Fedora 45, and
  AlmaLinux 9 and 10 before it is published. Those checks replay a capture; they
  load no BPF and test no kernel and no confidential guest.
- Profiles come from `--profiles-dir`, else from the package the program is in
  (`<root>/bin/memveil` reads `<root>/profiles`), else from inside the program,
  never from the current directory (see
  [profiles](profiles.md#where-profiles-come-from)). The BPF programs are inside
  the binary, so plain `sudo` works without any setup. `record`, live `top` and
  `doctor --load-check` take other files with `--object`, `--lc-object` and
  `--cp-object`.

## Kernel generations

Supported collection: the live checks decide, never the
release; qualification ceiling 7.4, BTF required. Mainline
passes attempt-trace from 6.0 and mapping-lifecycle and
copy-actual from 6.11; kernels with backported interfaces
pass earlier (RHEL 9-family 5.14 kernels record all three
in a VM). One set of probe programs covers every kernel;
nothing is built on the machine.

The live checks allow `attempt-trace` on a kernel without BTF; 0.6.x has not
been run on such a kernel. `mapping-lifecycle`, `copy-actual` and the other
sources with hooks need BTF.

On mainline 6.0 through 6.10 some lifecycle hooks are missing and
`swiotlb_bounce` takes other arguments, so lifecycle and copy requests there
refuse and name the hook. Whether attempt loss counts are exact is also checked
live: before the window, `record` loads a small trial program that makes the
kernel skip one probe the way it would skip the attempt hook, then reads whether
the skip was counted (`attempt.loss_check`). Counts are exact only when it was;
otherwise they are a lower bound and the quality rows say so. Mainline counts
these skips from 6.7.

The ceiling is the newest kernel that was tested, not a limit in the program. A
newer kernel is checked the same way, and passing the checks is not a claim that
MemVeil was tested on it. A positive `stop.open_mappings` count can mean that the
kernel never released those mappings; see [kernel issues](kernel-issues.md).

### Linux 7.3 and 7.4

Tested on 2026-12-24 with a development build of 0.6.1, in a local VM with the
bounce pool forced on. An independent `bpftrace` program counted the same calls;
in every run the bytes agreed with the disk's own counters. The kernels are
mainline builds from https://kernel.ubuntu.com/mainline/.

| Kernel | Runs passed | Attempts, unmaps, copies, syncs | Mapping records missing |
| --- | --- | --- | --- |
| 7.2.6, for comparison | 1 of 1 | all equal | 116 of 66944 |
| 7.3.0 | 1 of 1 | all equal | 48 of 60608 |
| 7.3.11 | 1 of 1 | all equal | 13 of 41280 |
| 7.4.0 | 3 of 3 | all equal | 34 of 89408, 150 of 93120, 22 of 28096 |

In each run the number of missing records was exactly the declared loss and the
kernel's own count of skipped calls. Each run also had a short recording under
overload: it lost records and said so.

Why the kernel skips the probe: a BPF program of this kind runs only once at a
time on a CPU. When the scheduler interrupts a task in the middle of the program,
other tasks on that CPU can make the same call before the first one goes on; the
kernel then skips the program for them and counts it. This was traced under heavy
load on 7.2.6 and 7.4: for every skipped call another task stood in this program,
or in the kernel's code around it, on the same CPU. The skipped calls in the table
were counted, not traced, and 7.3 was not traced.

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
  with all three). Together with the rest of the program a
  recording with all three needs more than 112 MiB free under
  a memory limit: at 112 MiB the kernel ended it in a test on
  Linux 7.4. With too little room the kernel can also end
  another program under the same limit. Lifecycle and copy are recorded only when
  asked for with `--capability`; see
  [lifecycle hooks](lifecycle-hooks.md#choosing-the-sources).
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
- At the end `record` detaches the hooks, waits 100 ms, reads what is left in
  the buffers (at most 30 s; a buffer that did not empty is marked busy), reads
  the kernel counters and writes the capture with how the recording stopped. A
  stop that takes more than 5 s is recorded as partial. A recording with
  lifecycle or copy records always ends partial, because nothing shows that
  every running probe had finished (see
  [measurement windows](measurement-windows.md)). The exit is still 0, and
  `--strict` returns 4 unless the verdict is complete. A failed write to stdout
  exits 1; a blocked pipe can wait without a time limit.

A finalized capture does not by itself provide complete terminal evidence.

## Exit codes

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
- `doctor`: 0 the requested capabilities are available; 3 unavailable or
  unknown; 2 usage or internal error; 1 stdout write failure.

Exit codes never stand alone: every non-zero outcome carries a
structured reason (stderr diagnostic, JSON field, or both).
Diagnostics are best-effort when standard error itself is
broken: a `record` refusal then keeps exit 3 without its
diagnostic.

## Unsupported (explicitly out of scope)

Kernels whose live checks refuse; the state of single memory regions and
physical unions (shown as unavailable, never guessed); shared totals on TDX and
Hyper-V; any attestation verdict; runs beside other observers; fleets with
several profiles. What `doctor` says is an observation, not a decision about
what the host can read. The capability table above is the support statement;
finding sustained pressure on the bounce pool is not part of it.

On a kernel that passes the checks, mapping lifecycle and copy bytes come from
the recording. Pool pressure, conversion requests, region state and the findings
are worked out from captures that carry the matching events. A row without its
source stays null with a reason, never zero.

Text reports show the recorded kernel release, the profile decision, the scope
and the exact length of the window. A value that is missing or conflicts says
so. These are what the capture says, not a check of the machine that reads it.
