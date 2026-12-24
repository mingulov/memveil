<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil release notes

## 0.6.1 (in development)

- **A null cipher is no longer called encryption.** 0.6.0 listed every LUKS
  volume as `dm-crypt`. With the cipher `cipher_null` such a volume writes plain
  text, and a drive that encrypts itself uses the same kind of name without
  dm-crypt. `shared`, `report --assessment` and `doctor` now ask the kernel for
  the cipher and list a volume as `dm-crypt` only when it has a real one.
- **Without root the cipher is unknown.** Encrypted volumes are then `cipher not
  read`, and `--strict` exits 4. `doctor` says `cipher_not_read` for swap. A
  recording of 0.6.0 did not read the cipher, so its volumes are `cipher not
  read` too.
- **Storage that is not a disk is listed.** `NOT DISKS` names filesystems that
  the host or the network serves, such as virtiofs, 9p and NFS.
- **A second device is not passed over.** An XFS or ext4 volume whose mount
  options name another device for its log, journal or real-time data is `not
  known`, not `dm-crypt`.
- **Long lists are counted in full.** 0.6.0 stopped at 64 mounts. A recording now
  keeps up to 64 names of each kind, and the numbers have all.
- **A machine without memory encryption gets one clear answer.** `shared`
  printed six lines of `not supported here yet` there. An ordinary VM now reads
  `all of it: without memory encryption the host can read all memory of this
  VM`. Where no hypervisor is reported the answer is `unknown`, because a VM can
  hide it. `report --assessment` gives the same sentence with the new reason
  `no-memory-encryption`. On a CPU that is not from Intel this needs root: a
  guest with plain SEV can look like an ordinary VM, and only the page tables
  tell. Facts in JSON keep their ids; `--strict` still exits 4.
- **A `sev` flag alone is no longer an ordinary guest.** `doctor` says `unknown`.
  `shared` lists the disks and says `memory encryption is active` when the page
  tables show it.
- **A peak that the kernel does not track is not measured.** Linux 7.3 and 7.4
  track the peak use of the bounce pool only with `track_hiwater` in the
  `swiotlb=` boot option and show 0 without it. Recordings had that 0 as the
  peak. Now a peak of 0, or below the use, is left out with the reason
  `untracked`, also in the report of a 0.6.0 recording. On such a kernel the
  `sharing-census` source of a full recording is then `partial`.
- **One open swap path decides in `doctor` too.** Encrypted swap beside swap
  without encryption was `unknown (mixed)`. It is now
  `no_guest_encryption_observed`, as in `shared`. The reason `mixed` is gone.
- The docs name two more limits: memory shared through `memremap()`, and old data
  in unused slots of the bounce pool.
- **No private pool on a machine without private memory.** On Linux 7.3 and 7.4,
  an ordinary machine reported every copy through the bounce pool as
  `copy_private_pool_bytes`. That row is gone there, and has no value in the
  report of a 0.6.0 recording. In a guest with encrypted memory Linux 7.3 and
  7.4 mark every bounce pool as shared, so no row is expected there either. The
  copy totals are unchanged.
- `memveil profile residence` and `memveil profile cleanup` are removed, with
  `examples/cleanup-050`. They gave results only for synthetic recordings.
  `profile compare` no longer prints state residence lines or the
  `state_residence` key. `memveil shared -- COMMAND` says what was not given
  back on a real guest.
- **Mapping totals count each mapping once.** With `dma-paths` and
  `mapping-lifecycle` in one recording, `successful_allocations`,
  `mapped_bytes_total` and the maps of `activity` counted the DMA API call and
  the bounce allocation inside it. They now count bounce allocations only, and
  the report says how many DMA records are not added. The live and peak rows no
  longer lose their value because of a DMA release. With `dma-paths` alone the
  totals are the same, and the text says that they are DMA API mappings. The
  JSON of `activity` has the new field `map_level`: `bounce`, `dma-api`, or
  `null` when no mapping result is recorded.
- **Clearer refusals.** An unknown command is named before the usage text.
  `memveil shared --output` refuses with a `code:` and a `fix:` line, as `record`
  does. The refusal of an ordinary 0.6.0 recording says that 0.6.0 reads it.
- **No advice that breaks a system.** `report` and `top` on a directory that is
  no recording, such as `/etc`, advised to take over its ownership. They now say
  that it is no recording, and never advise that again. Paths
  such as `/sys/kernel/tracing` are printed whole in the messages of `shared`.
- **CI checks the numbers.** On two kernels the packaged program records traffic
  of known size, and its totals and list sizes must equal the kernel's own.
- **An unknown share of a device is not 0.** The rows of one device said
  `Attributed copies on this device` with 0 or with a part of the bytes when the
  recording did not link every copy to a device. The same held for the mapping
  rows, also with `dma-paths` alone. Such copy and mapping rows now
  have no value and say why. The totals of all devices are unchanged.
- Since when: the double count is in 0.4.0 to 0.6.0, the zero of a device in
  0.1.0 to 0.6.0. The fault was in the report, not in the recording: `report` of
  this version counts a `dma-paths` recording of 0.6.0 right.
- `dma-paths` shows the right size for a scatter/gather operation. Before, a
  list of more than 64 entries was cut without a word, and a chained list
  got a wrong size. A size that the probe cannot read whole is now unknown,
  with a reason, and a byte total that would include it is withheld. In `events.ndjson`,
  `length_bytes` and `mapped_bytes` can then be `null`, with
  `length_bytes_reason` or `mapped_bytes_reason` beside it. A kernel whose
  type data lacks the layout of a list entry refuses this source and names
  what is missing.
- `shared-buffers` finds each kernel structure member in the type data of the
  running kernel. Before, the size of a buffer was read at a fixed place
  without a check, and a kernel that has one of three other members at
  another place was refused. A refusal now names the member, event or event
  field that is missing. The copy source refuses a kernel whose copy-length
  rule is not known; none of the kernels we tested is affected.
- The security walkthrough page, the run logs of the exposure examples, the
  review backlog page and the frozen 0.3.0 test cells file are removed. The
  known limits of policies are in [exposure-policy.md](exposure-policy.md).
- The verbs `qualify` and `bind-profile` are removed. With the shipped
  profiles they changed nothing: `record` checks the running kernel at every
  start. Nothing reads the old files in `/var/lib/memveil/receipts`; an upgrade
  leaves them there and you can delete them. A recording with the grade
  `local-auto` is refused.
- **Refusals say what is missing.** They no longer name kernel releases or
  libbpf. Where virtio is not built into the kernel, the refusal says so and
  that virtio DMA paths are not measured.
- **More machines record.** Kernels without time namespaces, and machines whose
  `/proc/cpuinfo` or `/proc/iomem` is larger than 1 MiB.
  `/sys/kernel/tracing` is now tried before debugfs.
- Things that nothing wrote are removed. `top --compact` is a usage error; it
  did nothing. The event format has no `observer_context` block for process
  names and ids any more; an event with it is refused. An exposure fact with
  the label `importer-ref` is refused. The report schemas no longer list the
  integrity status `legacy_unverified`.
- An exposure policy has one format, 0.2.0, with a profile for each source. A
  policy file 0.1.0 is refused with exit 2. Change `schema_version` to `0.2.0`
  and replace `"profile": "P"` in `applies_to` with
  `"source_profiles": {"SOURCE": "P"}`: one entry for each source in
  `required_sources`, and one for each other source that a rule covers. A rule
  covers its `source_id`, or all sources of its `capability`, or all sources
  when it names neither. A profile that does not match no longer refuses the
  whole report. A rule over that source is `inconclusive`, or `unavailable` if
  a required source is missing as well; for a required source this holds for
  every rule. `--strict` then exits 4, or 5 if another rule is violated.
- A source without usable evidence no longer hides a proved violation in a
  policy 0.2.0. The rule is `violates` and `--strict` exits 5; a missing
  required source is still named. Without a violation such a rule stays
  `inconclusive` or `unavailable`, as before.
- **Record again what 0.6.0 recorded without exposure sources.** Such ordinary
  recordings now have one format, session 0.1.7 with event 0.1.2, in place of
  two that differed in optional parts. The same holds for a recording with a
  workload boundary and no exposure sources. `report` and `top` refuse session
  0.1.6 and event 0.1.1 with exit 2 and `recorded by an earlier MemVeil, record
  it again`. `shared --since` says it before it starts to record. 0.6.0 is the
  last release that reads them. Recordings with exposure sources, which is what
  `shared` makes, keep their format.
- A recording without its metadata commitment is refused with exit 2 and `the
  metadata commitment is missing: the file was changed, or MemVeil did not write
  it`.
  MemVeil writes one into every recording except a journal-only one. Before,
  `report` read such a file and only said `commitment=absent`. A refusal of an
  unfinished recording names `checkpoint.json`; it named `session.json`.
- A recording without `quality.correlation.relations` or
  `stop.checkpoint_failures` is refused with exit 2 and a reason that names the
  missing key. Every release that wrote a format read here wrote both. In the
  refreshes of live `top`, a copy or sync without its mapping now makes only the
  copy or sync rows partial, as in the report on the finished recording.
- In a recording with a journal or with exposure sources, a line in the version
  of an ordinary recording is refused.
- A recording of `mapping-inventory` or `exposure-context` that was killed can be
  recovered with `report --allow-partial`. It was refused.
- **One copy record and one set of maps per probe object.** Copy records of 48
  bytes, which only the C probes of older versions sent, are not read any more:
  a record of a wrong size counts as `malformed` in the detail loss. A file for
  `--lc-object` or `--cp-object` must declare the maps of this version. Older
  objects are refused before recording starts, with the reason, for
  example the missing map.
- **`--bridge` is gone.** `record`, `top` and `doctor` refuse it as an unknown
  option (exit 2), and `LMB_NATIVE_LIB` is not read. The option only named a
  file whose hash the recording kept; no such library exists any more. New
  recordings have no `bridge.sha256` and `bridge.abi` evidence rows. Finished
  recordings that have them still open.
- **All bounce-buffer hooks of a recording start together.** They went live one
  after the other. On a busy machine that took up to seconds, and a recording
  that lost records could have copies but no sync or unmap at all, while the
  report called sync attribution complete. Now nothing is recorded or counted
  until the last hook is attached, and the window starts there. When records
  were lost and a kind of record is missing altogether, its relation is
  `partial` and names that kind, also in reports on older recordings.
- **Tested on the released Linux 7.3 and 7.4**, with a development build of
  0.6.1. Attempts, unmaps, copies and syncs equal an independent count on both.
  13 to 150 mapping records were missing in each run, 0.2% at most, and exactly
  that number was declared as loss; see [support](support.md#linux-73-and-74).
- **The pages say what this version does.** Text about earlier builds, test
  machines and plans is gone, with the pages on running beside other observers,
  on keeping test evidence and the recipe for one test kernel.
  [support.md](support.md#what-06x-was-tested-on) has one table of what was
  tested. The DMA profile for drivers' page and coherent mappings is named where
  virtio is a module. [troubleshooting.md](troubleshooting.md#codes) lists every
  refusal code.
- **Only policy examples that can give a result remain.** `examples/exposure/`
  and the closed-scope and lifecycle-boundary policies are gone: their rules
  could not match or judge a real recording. `examples/policies/` holds three
  that can.
- When nothing can be recorded, `shared` says first what stops everything. In a
  directory on a network share it named a missing SEV-SNP guest; now it says that
  the new directory belongs to another user, and `record` does too.
- `compare`, `profile save` and `profile compare` name the missing metadata
  commitment with the same sentence as `report`.
- The recorded text of the mapping source counts the records of the bounce
  buffer hooks only, without those of `dma-paths`.
- The detail reason says `copies missing` when another rule is named first and
  missing copies are why no loss count is given.
- `record` and `doctor` say what to change when a named profile does not take the
  request, and `record --capability conversion-observe` prints its refusal code.
- The advice for a policy of another version starts with the version.
- The profile schema has `runtime_binding`, which shipped profiles use.

## 0.6.0 - What the host can read, on one screen

On an AMD SEV-SNP guest, one command now says how much memory the host can read,
what was shared while it recorded and not given back, and which code shared that:

```sh
sudo memveil shared
```

This is a full release with the limits named below, not a certificate.

### What is new

- **`memveil shared`** records for ten seconds, or while a command runs
  (`-- COMMAND`), and prints [one screen](shared.md). What is not certain is
  `unknown`, with the reason.
- **The total.** How much of its memory the guest shares, and where that is: the
  I/O bounce pool, the DMA pools, the kernel image, and the rest. On every
  system tested on AWS the total was the same as an independent count. See
  [what was tested](support.md#what-06x-was-tested-on).
- **Who shared it.** The kernel function and module that called for memory which
  was shared during the recording and is still shared at its end. Memory shared
  earlier, for example at boot, is in the total without a name.
- **What came back late,** after the command had ended.
- **What changed.** `--since DIR` compares with an earlier recording of the same
  guest: platform, kernel, configuration, total and who shares.
- **Which disks have no dm-crypt,** so that the host can read their blocks.
- **One static program in every download.** The single file works alone:
  download it, `chmod +x`, run.
- **More kernels.** The running kernel is checked instead of its version, so
  distribution kernels with backports work. SEV-SNP guests no longer need a
  profile made for their kernel build.

### What changed for you

- **One archive.** `memveil-VERSION.tar.gz` is gone. Use
  `memveil-VERSION-linux-x86_64-musl.tar.gz`.
- **No glibc requirement.** The DEB and the RPM need no other package, and the
  program runs on any 64-bit x86 CPU. The RPM installs on Enterprise Linux 9 and
  newer.
- **Older captures are not read.** Session formats 0.1.1 to 0.1.5, 0.3.0 and
  0.3.1 are refused, which includes ordinary recordings of 0.4.0 and older. Use
  0.5.0 to read them, or record again. A recording made by 0.5.0 itself can be
  read, but it lacks most of what `--since` compares. 0.5.0 cannot read
  recordings of 0.6.0 that hold the new parts. See
  [format compatibility](format-compatibility.md).
- **Profiles of your own must be made again.** Profile formats 0.1.1 and 0.1.2 are
  refused. `bind-profile` of 0.5.0 and older wrote 0.1.1 for most profiles. Run
  `bind-profile` again, then `qualify`. Run `qualify` again after this upgrade in
  any case. 0.5.0 is the last release that reads the old formats. The shipped
  profiles need nothing.
- **A cut recording is refused.** `report` checks that no line was removed, cut or
  changed, and exits 2 if one was. `--allow-partial` no longer accepts a cut last
  line. It only recovers the checked part of a recording that never finished.
- **More is stored.** A recording of `memveil shared` holds names of kernel
  functions, the names of all loaded modules, the CPU family, the hypervisor, the
  RAM size in GiB, four kernel settings, the kinds of devices, and the mounted
  disks with their device names and filesystems. Page numbers are held in memory
  while recording and never stored. The command you run is never stored. See
  [privacy](privacy.md).
- **`--duration` counts from the `ready` line,** no longer from the start.
- **Scripts:** the assessment's `pool-occupancy` row has `in-use-bytes` instead of
  `used-bytes`. The doctor JSON has `profile.source` and `profile.profile_sha256`,
  and no longer `eligible_floor` and `floor_reason`.
- **Profiles:** a program reads `../profiles` only from a `bin/` directory whose
  profiles belong to its owner or to root. Otherwise it uses its built-in ones.
  `--profile` with a shipped id always means the shipped profile; name a file
  with a path.

### Known limits of 0.6.0

- The shared total needs AMD SEV-SNP outside Hyper-V. On Intel TDX and on
  Hyper-V confidential VMs, such as those of Azure, the program gives no total
  and says why.
- On AWS every system was tested with 4 GiB of memory, and Ubuntu 24.04 also with
  128 GiB. More than 128 GiB and several memory nodes (NUMA) were not tested on
  real hardware. 5-level page tables were tested with an emulated CPU only.
- There is no total when reading the page tables takes more than 30 seconds.
- Memory that is marked as shared only under another address than the kernel's
  direct map can be missing from the total.
- Memory shared before the recording, for example at boot, has no name.
- A name says where the call came from, not who wanted the memory.
- The end of a command is known to about 10 ms. What comes back in that time is
  counted apart.
- `--since` cannot tell two machines of the same type apart, and refuses when the
  RAM size differs.
- On Amazon Linux 2023 with kernel 6.1 the conversion journal takes about 9 s to
  start. `ready` says when it listens. `memveil shared` does not use it.
- While a recording runs, sharing one page took about 20 to 25 microseconds
  longer than the 290 to 330 it takes otherwise.
- When `memveil record` with `mapping-lifecycle` or `copy-actual` is killed while
  it loads, a directory `/sys/fs/bpf/memveil-*` can stay until you remove it or
  the guest restarts. `memveil shared` does not use it.
- `doctor` looks for `memveil` on your own PATH. `sudo` can use another one; then
  give the full path.
- As before, MemVeil trusts the guest kernel, cannot show what the host did read,
  and performs no attestation.

### Fixes

- The total covers the memory of large guests. Before, reading the page tables
  stopped at 32 GiB. The limit is now 16 TiB; the largest guest tested had
  128 GiB. When reading takes more than 30 seconds, there is no total.
- Memory outside RAM is no longer counted. When the kernel hides its memory map,
  there is no total; before, 1 GiB was reported as complete.
- An SEV-SNP guest on a kernel without the `sev/vmpl` file, such as Amazon Linux
  2023 with 6.1, is identified. A confidential guest on Hyper-V is no longer
  called `ordinary`; that was tested with made-up CPUID data only. See
  [guest identification](support.md#guest-identification).
- The conversion journal names the direct caller on kernels that unwind by frame
  pointers, such as Ubuntu's, or says `unresolved`.
- The journal counts its losses from its own counters, says how long it listened,
  and is called synthetic only when it is.
- Every recording prints `ready` once all its sources listen.
- `report` reads a journal recorded together with attempts, lifecycle or copies.
  `record` and `top` refuse the combinations that could not be read, before they
  record.
- `census`, `object-lifetimes`, `mapping-inventory` and `exposure-context` work in
  one recording.
- `host-interfaces` and `dma-paths` keep an even sample of the whole recording when
  there are too many records, not only the first ones.
- Some probes that 6.12 kernels refused now load there.
- A capture that has more evidence items than fit says how many were dropped.
- `gh attestation verify` works on all six release files, `SHA256SUMS` and the SBOM
  included.

The [changelog](https://github.com/mingulov/memveil/blob/main/CHANGELOG.md) has
the full list.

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
(`ae2d3c13...`, historical).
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
pairing support; see [performance](performance.md).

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
