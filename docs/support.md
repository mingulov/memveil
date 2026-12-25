<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What MemVeil supports (0.7.0)

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel lists the memory it shares, but nobody has tested them on a real guest.

0.7.0 is a full release with the limits on this page. It is not a certificate
for any machine or kernel.

## What was tested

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
| 0.7.0, development build | AWS SEV-SNP | Ubuntu 26.04 | 7.0.0-1021-aws | 2026-12-25 | shared totals: all equal; memory that a test module, the network driver and the `sev-guest` driver shared and gave back; an encrypted and a plain disk; all other sources record |
| 0.7.0, development build | AWS SEV-SNP | Ubuntu 24.04 | 7.0.0-1021-aws | 2026-12-25 | all sources record, also `--one-of 8` and `io` |
| 0.7.0, development build | AWS SEV-SNP | AlmaLinux 9, FIPS mode, SELinux enforcing | 5.14.0-741.27.1.el9_9 | 2026-12-25 | shared totals: all equal (RPM); memory that a test module shared and gave back; an encrypted and a plain disk; all other sources record |
| 0.7.0, development build | AWS SEV-SNP, 16 CPUs, 128 GiB | Ubuntu 26.04 | 7.0.0-1021-aws | 2026-12-25 | shared totals: all equal; memory that a test module shared and gave back |
| 0.6.0 | local VM | CentOS Stream 9 and Rocky Linux 9 | 5.14 | 2026-12-21 | attempts, lifecycle and copies are recorded |
| 0.6.0 | Hyper-V, ordinary VM | Ubuntu 26.04 | 7.0.0-48-generic | 2026-12-21 | all probe programs load there; how the guest is identified |
| 0.6.0 and 0.6.1 | local VM, on every change | mainline kernels | 6.0, 6.12, 7.2 | since 2026-12-21 | the kernel accepts every probe program; nothing is recorded |
| 0.7.0, development build | local VM, on every change | mainline kernels | 6.0, 6.1, 6.12, 7.2, 7.4 | since 2026-12-24 | the kernel accepts the expected number of probe programs; nothing is recorded |
| 0.7.0, development build | local VM, on every change | AlmaLinux 9 and 10 | 5.14.0-611.55.1.el9_7, 6.12.0-124.56.5.el10_1 | since 2026-12-24 | the kernel accepts the expected number of probe programs; nothing is recorded |
| 0.7.0, development build | Hyper-V, VM with VBS isolation | Fedora 44, Secure Boot, SELinux enforcing | 7.3.4-200.fc44 | 2026-12-25 | attempts: each equal to the kernel's own trace, in size and order; the shared total: equal to an independent reader of the kernel's list, page for page; memory that a driver shared and gave back, with the name of the driver; all other sources record |
| 0.6.1, development build | local VM, on every change | mainline kernels | 6.12, 7.4 | since 2026-12-24 | the numbers of a report equal the kernel's own counters |
| 0.7.0, development build | local VM made to look like a confidential guest, on every change | mainline kernels | 6.12, 7.4 | since 2026-12-24 | the numbers of `memveil shared` equal the count of a test kernel module |
| 0.6.1, development build | local VM | mainline kernels | 7.2.6, 7.3.0, 7.3.11, 7.4.0 | 2026-12-24 | attempts, mappings, copies and syncs are recorded: [equal, or declared as lost](https://github.com/mingulov/memveil/blob/main/docs/dev/oracles.md#linux-73-and-74) |
| 0.6.1, development build | local VM | CentOS Stream 9 | 5.14.0-775.el9 | 2026-12-23 | which disks are reported as encrypted |
| 0.6.1, development build | local VM | Rocky Linux 9 | 5.14.0-741.37.1.el9_9 | 2026-12-23 | which disks are reported as encrypted |

A version was tested only where the table names it. A release that only updates
dependencies is tested in local virtual machines, not on these systems again.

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

Not tested:

- More than 128 GiB, and several memory nodes (NUMA), on real hardware. Larger
  sizes were checked with made-up page tables only.
- 5-level page tables on real hardware. They were tested with an emulated CPU.
- AMD SEV and SEV-ES, and Intel TDX. The total was checked with made-up page tables
  only, and the screen says so. On Intel TDX it appears only when the kernel's own
  count is equal.
- SEV-SNP and Intel TDX on Hyper-V, such as [the confidential VMs of Azure](#azure).

## Trust model

MemVeil is the guest reporting on itself. It assumes an honest guest kernel that
may have bugs. These limits apply to every result:

- A hostile kernel can feed consistent data to every hook and counter, so a
  recording can look clean and stay under every limit. No tool inside the guest can
  detect that. The seal of a recording shows that it was not changed by accident later, not
  that the kernel told the truth, and it is no signature.
- Host reads of memory that is already shared leave no trace in the guest.
- Memory that firmware, a paravisor or an SVSM shared before or below this kernel is not in the
  total.
- A report of what was launched does not describe what the guest did later.
- MemVeil records no payloads, enforces nothing and gives no overall verdict
  on a VM.

## Capabilities by mode

A source that cannot be used says why, and a source that was not fully seen
reads `partial`. `memveil help record` has the names in one table, and
[Record I/O](recording.md#choose-the-sources) says when to take which.

| What | Needs | Limits |
| --- | --- | --- |
| `memveil shared`: the total | Root, and AMD SEV, SEV-ES, SEV-SNP or Intel TDX: a kernel that lists its page-table symbols (`CONFIG_KALLSYMS_ALL=y`), 4- or 5-level paging, at most 16 TiB. On TDX also the kernel's own count (Linux 6.10). On [Hyper-V](shared.md#on-hyper-v) the kernel's list of shared pages (Linux 6.18) | The guest's own page tables, not the host's view. SEV, SEV-ES, TDX and Azure are not tested |
| `memveil shared`: who shared and gave back (`object-lifetimes`) | Root, type data of the kernel, and a guest identified as one of these | What happens while it records. A join that is not certain stays unlinked |
| Bounce attempts (`attempt-trace`) | Root, tracefs | An attempt is not a successful DMA and not a copy |
| Bounce buffers and copies (`mapping-lifecycle`, `copy-actual`) | Root, type data, the kernel functions that mainline has since 6.11 | What the hooks see |
| The code that causes bounces (`bounce-callers`) | Root, type data | How much, not when |
| Pool size, use and peak | Root, debugfs | Read at the start, about once a second (at most 4,096 times, then half as often; missed ticks are skipped) and at the end. Readings miss short peaks. A peak of 0 or below the use is `untracked` |
| Shared and copy counts (`census`) | Works in part everywhere; the page tables need root | Two points in time: they never prove that something was absent in between. Unknown kinds are left out, never zero |
| Device memory (`mapping-inventory`) | Any kernel, no root for a part | Entries of `/proc/iomem` with a known label, and PCI and DAX counts. A label is a hint, other labels are not counted |
| Ways out of the guest (`exposure-context`) | Any kernel, no root for a part | Swap, dump, hibernation and module settings and network bytes, once a second; disks at the start and the end. A read that is denied stays unknown. Which connection the bytes belong to has no source |
| DMA paths (`dma-paths`, experimental) | Root, type data | Tested on ordinary guests only. DMA functions that this program does not know are named, and the source is then `partial`. [More](recording.md#dma-calls-and-virtio-queues) |
| How long written files wait for a disk (`writeback-delay`, experimental) | Root, tracefs with the tracepoint `writeback_single_inode` | Not what a program writes out itself (`fsync`, `O_DIRECT`), so databases are missing. [More](recording.md#how-long-files-wait-for-a-disk) |
| Activity over time (`activity`, experimental) | A recording | Shows copies between pool samples without saying which device or pool |

- **Without type data (BTF)**, as in many kernels for Kata, Confidential Containers, Contrast
  and AKS, these sources can work: `attempt-trace`, `census`, `mapping-inventory` and
  `exposure-context`. So the total is possible, but not who shared. On Hyper-V, and so on AKS,
  the total needs BTF too. In a VM without BTF the
  page tables and `mapping-inventory` were available; 0.6.x was not tested on a real kernel of
  this kind. Some of them also lack `FTRACE` or `KPROBES`. MemVeil does not read BTF from a file
  and has no kprobe fallback.
- A recording that reports loss, a gap or a source that stopped never counts as complete. A
  finished recording does not by itself give complete terminal evidence.
- Two observers at once, or two MemVeil runs, were not tested.
- Tests on saved data prove nothing about hardware.

### Azure

Not tested. What we expect from the sources of the kernels, read in December 2026:

- The images run Linux 6.8 to 6.17. The list of shared pages that the total needs there came
  with 6.18. So the total is `unknown`, and `--strict` cannot pass.
- The calls are recorded all the same. So the limits for one driver work, such as
  `--fail-if-grown 0:hv_netvsc`.
- `hv_netvsc` is a module in the Ubuntu kernel for Azure. NVMe, `storvsc`, `pci-hyperv` and
  `mana` are built in: their name is `vmlinux`. The same holds for NVMe on AWS and for virtio on
  every Ubuntu kernel.

If you run it there, please [tell us](https://github.com/mingulov/memveil/issues) what you see.

## What the running kernel decides

- The kernel release never decides. The hooks, signatures and structure fields of
  each source are fixed in the program, and before every recording MemVeil looks
  for them in the running kernel: the tracepoint has the expected fields, each
  function exists, can be traced and has the signature in the kernel's BTF, and
  BTF describes the structures that the programs read. A changed type or
  size, a missing field or another signature refuses, and the message names it.
- Nothing is stored between runs and nothing is built on the machine, so a kernel upgrade needs
  no extra step.
- `sudo memveil doctor` names each source that cannot run, with the reason and a
  fix when there is one. Without root most checks cannot be made.
- A recording names the hooks that it used, and says `checked on this running
  kernel`. That does not show that the kernel kept their meaning.
- A time namespace that offsets the clock, or that cannot be judged, refuses. A
  kernel without time namespaces records.
- Every source that is asked for by name must pass, else nothing is recorded, and
  the last line of the refusal is what works: `without copy-actual: --capability
  attempt-trace,mapping-lifecycle`. `--capability io` records each of the four
  ordinary sources that can run. It names the others with the reason, in the
  terminal and in the recording. `doctor --capability io` says the same before.
- A part of `dma-paths` can be missing: the virtio queues, scatter-gather maps,
  direct maps, or allocations on a chosen memory node. The source records without it,
  and `record`, `doctor` and the report say what is not counted. A part that this
  kernel does not have is not missing. All other hooks are needed: without one of them
  other numbers would be wrong.
- The compiler can make a second copy of a function, such as
  `swiotlb_bounce.constprop.0`, and no probe sees its calls. For `object-lifetimes`
  this refuses. For the others `doctor` and the report name the copy, and the
  numbers of that source say `at least`.

## Kernel generations

Supported collection: the live checks decide, never the
release; qualification ceiling 7.4, BTF required.

- Mainline passes `attempt-trace` from 6.0, and `mapping-lifecycle` and `copy-actual` from 6.11.
  Kernels with backported interfaces pass earlier: those of the RHEL 9 family (5.14) record all
  three in a VM.
- The ceiling is the newest kernel that was tested, not a limit in the program. A newer kernel
  is checked in the same way, and passing the checks is no claim that MemVeil was tested on it.
- Whether the loss of attempts is exact is also tried live. Mainline counts skipped probes from
  6.7; before, the loss is a lower bound and the report says so.
- `open_mappings` can mean that the kernel never freed them:
  [kernel issues](https://github.com/mingulov/memveil/blob/main/docs/dev/kernel-issues.md).
- Every download is built for any 64-bit x86 CPU. Each release is installed and run on Debian
  13, Ubuntu 22.04 and 26.04, Fedora 45, and AlmaLinux 9 and 10 before it is published. Those
  checks read a recording; they load no BPF and test no confidential guest.

## Requirements

`sudo memveil doctor` checks all of this and names what is missing. A source with hooks needs:

- root in the initial user namespace (`CAP_SYS_ADMIN`). `CAP_BPF` and `CAP_PERFMON` load the
  programs, but by default only root reads tracefs. No setup with capabilities only is tested;
- `CONFIG_FTRACE=y` and `CONFIG_BPF_EVENTS=y`, and `kernel.ftrace_enabled=1`;
- type data, `CONFIG_DEBUG_INFO_BTF=y`, readable at `/sys/kernel/btf/vmlinux`; only
  `attempt-trace` works without;
- tracefs at `/sys/kernel/tracing`, or at `/sys/kernel/debug/tracing`;
- kernel lockdown below `confidentiality`; `integrity` is fine;
- [room under a memory limit](recording.md#how-large-how-much-memory-how-fast). `doctor` can say
  that a source works while this room is not known; only `doctor --load-check` or a recording
  shows that the programs fit.

`census`, `mapping-inventory` and `exposure-context` attach nothing. Reading a recording needs
nothing of the kernel.

## Guest identification

The guest type is one word: `none` (no memory encryption), `sev`, `sev-es`, `sev-snp`, `tdx`,
`hyper-v` or `unknown`. It comes from files that the running kernel shows, never from its
version, and it is no attestation: a hostile kernel can fake each of them.

- As root, an AMD guest is identified by the kernel's own variable `sev_status`. Else an
  SEV-SNP guest needs a readable `/dev/sev-guest` and one more sign of the kernel.
- `unknown` is the answer to incomplete or contradicting signs. Usual reasons: no root, or the
  module `sev-guest` is not loaded (`sudo modprobe sev-guest`). The `sev` flag alone does not
  decide, because a host can also offer SEV to a guest that starts encrypted guests.
- `none` means that no sign was found. On a CPU that is not from Intel a guest with plain SEV
  can look the same without root; [the page tables decide](shared.md#without-memory-encryption).
- Isolation by Hyper-V, also behind a paravisor as on Azure, is what the hypervisor states. Such
  a guest is `hyper-v` or `unknown`, never SNP or TDX on this word alone.

`exposure-context`, `mapping-inventory`, `census` and `writeback-delay` also record with the type
`unknown`.
[All signs](https://github.com/mingulov/memveil/blob/main/docs/dev/guest-identification.md), and
what `doctor` says below `Details`, are on a page for developers.

## Exit codes

One table for all commands. The help of a command has its rows, and each man page has the
whole table. A code always comes with its reason, on stderr, on standard output or in the
JSON. When a command cannot start and its reason cannot be written to stderr, the code is
1 instead of 2 or 3.

| Command | Exit | Meaning |
|---|---|---|
| Every command | 0 | done; this never means that all is fine or that nothing is missing |
| Every command | 1 | an error, also when standard output cannot be written |
| Every command | 2 | wrong options, or a recording that cannot be read |
| Every command | 3 | cannot record here |
| Every command | 4 | incomplete, or not judged |
| Every command | 5 | more than a limit allows |
| `memveil shared` | 0 | the screen was printed, also when the command failed; this never means that all is fine |
| `memveil shared` | 1 | an error while recording or printing |
| `memveil shared` | 2 | wrong options, no such command, folder or file, or --from or --since names a recording that cannot be read; nothing was recorded |
| `memveil shared` | 3 | cannot record here, the output exists, or it was stopped before it began |
| `memveil shared` | 4 | a limit cannot be judged, --since cannot be compared, or --junit has a cut-off recording; --strict: also an unknown line or a failed command |
| `memveil shared` | 5 | more than a limit allows |
| `memveil record` | 0 | the recording is finished, also when it was stopped, has no events or lost some |
| `memveil record` | 1 | an error while recording; a line says when what came before it is saved |
| `memveil record` | 2 | wrong options, or no such folder or file |
| `memveil record` | 3 | cannot record here, or the output exists |
| `memveil record` | 4 | with --strict: a source that you asked for is not complete |
| `memveil report` | 0 | the report was printed, also when the verdict is partial |
| `memveil report` | 1 | an error: standard output cannot be written |
| `memveil report` | 2 | wrong options, or a recording that cannot be read; nothing was printed |
| `memveil report` | 4 | the recording was cut off and --allow-partial read what is left, or --since has two that cannot be compared, for example of different guests; with --strict also when it is not complete, or something could not be compared |
| `memveil activity` | 0 | the parts were printed |
| `memveil activity` | 1 | an error: standard output cannot be written |
| `memveil activity` | 2 | wrong options, or a recording that cannot be read |
| `memveil activity` | 4 | nothing to show was recorded, or the recording was cut off and --allow-partial read what is left |
| `memveil doctor` | 0 | memveil shared works here, also in part; with --capability: memveil record runs with this list |
| `memveil doctor` | 1 | an error: standard output cannot be written |
| `memveil doctor` | 2 | wrong options |
| `memveil doctor` | 3 | memveil shared cannot work here; with --capability: memveil record refuses this list, or nobody can tell |
| `memveil pack` | 0 | the file is there, also when the recording is not whole |
| `memveil pack` | 1 | an error while writing; no part of the file is left |
| `memveil pack` | 2 | wrong options, no recording there, or one that cannot be opened |
| `memveil pack` | 3 | the file exists already, or cannot be made there |

`memveil help` and `memveil version` end with 0, or with 1 when standard output cannot be
written. A command that does not exist, and `memveil` alone, end with 2.

- Two recordings that cannot be compared: `shared --since` ends with 4, because the new
  recording is good and its screen was printed. `report --since` ends with 4 too, and prints
  nothing.
- When one limit of `shared` is over and another cannot be judged, the code is 5. With a
  limit a command that failed is `not judged`, so the code is 4 also without `--strict`.
- `--strict` judges the sources that you asked for. With `report --since` a source of
  traffic that neither recording has does not count. `record --strict` with
  `copy-actual` alone can never pass and is refused with 2.
- When only the lines of `record` on standard output are lost, the code stays that of the
  recording.

## Unsupported (explicitly out of scope)

Kernels whose live checks refuse; the state of single memory regions; any attestation verdict;
runs beside other observers; finding sustained pressure on the bounce pool. What `doctor` says
is an observation, not a decision about what the host can read. A row without its source stays
null with a reason, never zero.
