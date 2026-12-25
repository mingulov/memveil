<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Sources beyond the bounce buffers

A confidential guest keeps its memory private and shares a part of it with its
host on purpose. Bounce buffers are the best known part. This page is about the
other things that `memveil record` can look at: other shared memory, device
memory, and settings that let data leave the guest. For each it says what is
recorded and what stays unknown.

To ask what your host can read now, run [`memveil shared`](../shared.md). You need
this page when you choose single sources with `record --capability`.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel lists the memory it shares, but nobody has tested them on a real guest.
[Support](../support.md#what-06x-was-tested-on) lists the kernels.

## The sources

| Name | What it shows |
| --- | --- |
| `census` | How much is shared, also what was shared before the recording |
| `object-lifetimes` | Each range that the guest shares, and whether it was given back |
| `dma-paths` | Which DMA mappings, virtio queues and driver paths the kernel used |
| `mapping-inventory` | Device memory that is mapped into the guest (MMIO and DAX) |
| `exposure-context` | Settings for swap, dumps, hibernation and modules |
| `writeback-delay` | How long written files wait in memory before they go to a disk |

The [support table](../support.md#capabilities-by-mode) says where each one
records, and the tables below which records each one makes.

On an AMD SEV-SNP guest one recording can carry four of them:

    sudo memveil record --output DIR \
        --capability census,object-lifetimes,mapping-inventory,exposure-context

`object-lifetimes` and `dma-paths` hook
kernel functions. They record on the guests that the support table names; elsewhere they refuse (exit 3). A result from an ordinary Linux guest
says nothing about a confidential guest.

`object-lifetimes` hooks the entry and the exit of `set_memory_decrypted`, which
shares memory, and of `set_memory_encrypted`, which takes it back. One more program on
each entry reads the call stack, to name the caller. A last one counts the requests that the
bounce pool refused. When the kernel refuses one of these three, only its names or its
count are missing, and `record`, `doctor` and the report say so.

## The three sources without hooks

`census`, `mapping-inventory` and `exposure-context` hook nothing. `mapping-inventory` and `exposure-context` were tested
less than the shared total of `memveil shared`.

**`census`** reads the files of the bounce pool. When the same recording also
has `attempt-trace`, `mapping-lifecycle` or `copy-actual`, it adds their counts.
It also walks the page tables of the direct map at the start and at the end and
counts the bytes of each class of memory. The walk needs BPF, a readable
kallsyms and 4- or 5-level paging; when a part is missing, only that part is
lost.

**`mapping-inventory`** reads `/proc/iomem` and the bus listings. It stores one
record for each MMIO or DAX entry whose label matches a known keyword, and a
count. A label is only a hint. Entries with other labels are left out and not
counted, and nested entries are counted separately. When `/proc/iomem` and the
PCI list cannot be read but the DAX list can, the source keeps the DAX count,
also a count of zero, and reads `partial`; the count speaks only of registered
DAX entries. A DAX list that is missing or unreadable proves neither zero nor
that DAX is supported. The text report says when, after the start, this short
reading was made; it does not describe the whole recording.

**`exposure-context`** reads the swap, dump, hibernation and module settings at
the start, once a second and at the end, and stores one record for each reading.
A read that is denied stays unknown. A missed second is stored as a gap for that
setting (`gap-intervals`, `gap-ticks` and `gap-{control}-{index}-from/to` in the
count sample). Network channels, NICs and devices have no source and stay gaps.

`swap-pages-in` and `swap-pages-out` in the
`exposure-context` observation count kernel-reported pages across adjacent
valid reads. A missing read or a counter decrease censors the corresponding
interval, so these are totals only over the accepted pairs. They describe the
kernel view, not a process, device, transfer in bytes, or encryption state.
A zero with an accepted pair is measured quiet; a missing count is unknown.

The `exposure-context` timeline of the text report separately locates retained
`/proc/swaps` inventory reads by their first and last sample stamps, using only directly
observed records from the matching snapshot source. `empty` means a
readable table explicitly reported no entries; `listed-entry` means at
least one entry was retained at a sampled tick, not that all rows were
retained. A class shown as `unobserved` or a tick with no retained evidence
is not an empty reading. These point summaries neither describe the state
between samples nor measure swap-page activity or device behavior.

### Recording only these three

They join any recording. When only these three are asked for, nothing is hooked
and no hook of the kernel is checked. `hooks.check` in the capture then says
`nothing attaches, no hook checked`.

## Claim strength and limits

A census is a guest-view inventory, never hardware truth.
Coherent memory is not synonymous with host-shared, and a
generic buffer object never implies confidential sharing.
Allocation is not conversion, release is not erasure, and
a wrapper result alone never establishes state. Smaller
or fewer buffers alone never improve any safety reading;
no report says the guest is secure, the host read
something, or no attack happened. Payloads, keys,
content hashes, raw addresses, command lines and
environment dumps are never collected; see
[privacy](../privacy.md).

## Sources and platforms

Every fact names its catalog source, and the coverage row of the source names the
platform. No token or number in a fact is a physical address. MemVeil was tested on
AMD SEV-SNP and on Hyper-V with VBS isolation. TDX and Azure confidential guests have not
been tested, so what a capability records there is unproven.

## Fail, partial and not-applicable rules

A denied channel, quiet stream, lost final event or
clock mismatch leaves the affected scope incomplete,
never counted as complete. A platform
not-applicable decision needs a catalog reason; denied
access, unknown topology, an unimplemented adapter or
mere absence of events cannot be relabeled
not-applicable. Exhaustion produces an explicit scoped
partial result with the bound named. Unknown required
evidence always blocks conformity; loss is never
converted to zero.

## Records, bounds and versions

Exposure records (`CoverageSource`, `ExposureFact`,
`ExposureObject`, `BaselineSample`) share the durable
capture protocol:
no unsealed sidecar can supply evidence, and
quality stays independent per detail, aggregate,
identity, baseline and terminal channel. Scans stay
bounded: 65,536 live objects, 262,144 reference edges,
4,294,967,296 visited entries and as many returned
records per scan (the direct-map traversal visited
cap; smaller scans use small fractions).

The direct-map traversal takes one step per
page-table entry and counts all pages under it, from
the first to the last `System RAM` page, holes
included. Limits:

- A span of 16 TiB and 30 seconds. The rest is an
  `over-budget` gap. The opening sweep of a recording
  that also attached event hooks has 2 seconds, because
  their buffers are not read until it ends.
- 64 gaps. The rest is a `too-many-gaps` gap.
- A stop signal. It ends the opening sweep with a
  `stopped` gap. The closing sweep runs after the stop,
  so signals that came before it had read the memory map
  and the symbols, or within one second after that, are
  ignored. A later one ends it.
- An entry counts only when the tables above it still
  point to it after it was read and it maps the page
  it was read for. An entry that stays in doubt is a
  `chunk-read-failed` gap.
- The counts must add up to the span, and the RAM
  ranges must be the same after the sweep
  (`coverage-mismatch`, `memory-changed`). Such a
  sweep has no counts.

The probe reads the tables. When the kernel does not
take the probe, or does not list the symbols it needs,
the same walk reads `/proc/kcore`, and session evidence
says `read through /proc/kcore`.

A complete sweep that saw the encryption mark also
records, when it can measure them,
`shared-pool-slots` and `pool-slots` (the bounce
pools of the kernel, their shared and all pages),
`dma-pool-slots` (the size of the DMA pools in
debugfs, the same before and after the sweep) and
`image-shared-slots` (the shared pages of the kernel
image's decrypted section, from a second short sweep
over the mapping of the image). The probe finds the pool through
kernel BTF, checks its range against its slot count
at the start and end of every call, and cuts large
entries at the pool's ends. When the kernel has added
pools to its list, each one is counted by itself before
and after one more sweep, and the numbers are those of
all pools. When these counts differ, or a range does not
hold, there are no pool counts, and session evidence holds
a `no split` or `bounce pool not found` line with the
reason. The other shared pages are counted by the marks
in `/proc/kpageflags`, read twice with a second sweep in
between: `shared-free-slots`, `shared-process-slots`,
`shared-cache-slots`, `shared-slab-slots`,
`shared-table-slots`, `shared-reserved-slots`,
`shared-unmarked-slots`, `shared-changed-slots` and
`shared-unread-slots`. Only those with pages are there; the
pages of the DMA pools have no mark. Without any page with
the encryption mark, as on ordinary guests, none of these is
recorded: no mark does not mean shared there. On Intel TDX the mark means shared:
its count is `direct-shared-marked-slots` in place of
`direct-enc-marked-slots`, and `kernel-shared-slots` is
the kernel's own count when it was the same before and
after the sweep. A count that changed during the sweep
is a `sharing-changed` gap.

Where Hyper-V states isolation, `kernel-shared-slots` is
the number of pages in the list that the kernel keeps of
all memory it opened to the host. It is read before and
after the sweep, and the shared pages of the pools and the
kinds of the other pages come from it. A list that is
missing, empty, or whose links do not fit gives no number,
and session evidence holds a `no list of shared pages`
line with the reason. The structures of the bus are read
too: `vmbus-ring-slots` are the pages of the rings of all
open channels that the host can read,
`vmbus-network-slots` the buffers of the network devices,
`vmbus-channels` the open channels, and
`vmbus-hidden-rings` and `vmbus-hidden-buffers` those whose
rings or data the host cannot read. The same three with the
class of the device at the end, such as `vmbus-channels-network`
or `vmbus-hidden-rings-other`, are there for each class with an
open channel, and add up to them. With SEV-SNP or TDX
there the mark is counted as well, by the rule that the
kernel states. The closing point then compares the two page
by page, with a further walk: `listed-and-marked-slots`,
`only-listed-slots` and `only-marked-slots`. They are missing
when the pages changed meanwhile or no time was left.

On bare metal they
are not recorded with the mark either: a host with
memory encryption has it and shares nothing with a
host, and session evidence says `no shared memory by
place`. Bare metal is an ordinary system whose
`/proc/cpuinfo` has no `hypervisor` flag. After a
repeated sweep all of them are from the last try.

A sweep that faulted or did not add up is repeated at
most twice. Session evidence then holds a
`sweep retries` line with the reason of each repeated
sweep, and only the last sweep is recorded. A sweep
with a gap inside the span has no counts, and its gaps
are recorded as a number, their reasons and a size
rounded up to a power of two in GiB: exact numbers
would tell which page was read last. Pages of a large leaf that an end of the
span cuts count as `direct-4k-slots`, so the classes
always add up to the visited pages.

The seal covers the event lines and the whole session: objects, terminal status,
loss counts and coverage rows too. It has no key, so it shows that the files belong
together, not who wrote them.

A coverage row that is there twice, an evidence ID that is there twice, two epochs of
one source and a fact outside the coverage of its source are
[refused](capture-integrity.md#repeated-records-and-facts-without-coverage).

The JSON report has the windows, samples and counts in `observations`, never the
records themselves. See [format compatibility](format-compatibility.md).

## CLI capability selection

`record --capability` names what to collect as comma-separated
the names of the sources. Without it, `record` selects
`attempt-trace`, and `bounce-callers` where it can run; the sole item `io` records each of the four
ordinary channels that can run, names the others, and never implies an
exposure channel. There is no `all`. Outputs use the same names; a source with
parts adds the part after a point, as in `dma-paths.totals`.
Splitting is strict, so a spaced item names nothing, and a
repeated name is refused. The two groups behave differently:

| Group | Ids | Attempt hook | Outcome |
| --- | --- | --- | --- |
| Ordinary | `attempt-trace`, `mapping-lifecycle`, `copy-actual`, `bounce-callers` | `attempt-trace` is the base of `mapping-lifecycle` and `copy-actual` and is added when the list does not name it; `bounce-callers` runs without it | Selects |
| Exposure | `census`, `mapping-inventory`, `exposure-context`, `object-lifetimes`, `dma-paths`, `writeback-delay` | Hookless sweep, scan, or resample attaches nothing and needs no attempt base; `object-lifetimes` attaches conversion-wrapper hooks and `dma-paths` attaches dm-trace hooks; `writeback-delay` attaches [one tracepoint](lifecycle-hooks.md#writeback) | The first three work on any kernel, the others where the running kernel has their hooks; exposure-only runs record no attempts |

A literal device filter selects alongside ordinary channels:
a request with exposure channels alone refuses it.

These usage errors exit 2. The first three also list the valid ids:

| Message | Meaning |
| --- | --- |
| `unknown capability: NAME` | A name outside the catalog |
| `bad capability list` | An empty item in the list |
| `duplicate capability: NAME` | A name given twice |
| `--capability needs a value` | No list, or an empty one |
| `--device must be 1..256 characters` | An overlong device filter |
| `--device selects alongside ordinary channels only` | A device filter without an ordinary channel |
