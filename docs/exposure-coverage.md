<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Sources beyond the bounce buffers

A confidential guest keeps its memory private and shares a part of it with its
host on purpose. Bounce buffers are the best known part. This page is about the
other things that `memveil record` can look at: other shared memory, device
memory, and settings that let data leave the guest. For each it says what is
recorded and what stays unknown.

To ask what your host can read now, run [`memveil shared`](shared.md). You need
this page when you choose single sources with `record --capability`.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
[Support](support.md#what-06x-was-tested-on) lists the kernels.

## The sources

| Name | What it shows |
| --- | --- |
| `census` | How much is shared, also what was shared before the recording |
| `object-lifetimes` | Each range that the guest shares, and whether it was given back |
| `dma-paths` | Which DMA mappings, virtio queues and driver paths the kernel used |
| `shared-buffers` | Shared buffers (DMA-BUF) that stay alive |
| `host-interfaces` | Calls between the guest and its host, without their content |
| `mapping-inventory` | Device memory that is mapped into the guest (MMIO and DAX) |
| `exposure-context` | Settings for swap, dumps, hibernation and modules |

The [support table](support.md#capabilities-by-mode) says where each one
records. [The exposure catalog](../profiles/exposure/catalog.json) lists their
names, records and reasons in machine-readable form; MemVeil does not read it.

On an AMD SEV-SNP guest one recording can carry four of them:

    sudo memveil record --output DIR \
        --capability census,object-lifetimes,mapping-inventory,exposure-context

`object-lifetimes`, `dma-paths`, `shared-buffers` and `host-interfaces` hook
kernel functions. They record on the profiles and guests that the support table
names; elsewhere they refuse (exit 3). `conversion-observe` is a known name that
records nothing and refuses the same way. A result from an ordinary Linux guest
says nothing about a confidential guest.

## The three sources without hooks

`census`, `mapping-inventory` and `exposure-context` hook nothing. Each writes a
session of version 0.3.2. `mapping-inventory` and `exposure-context` were tested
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

On ordinary Linux, `swap-pages-in` and `swap-pages-out` in the
`egress-controls` observation count kernel-reported pages across adjacent
valid reads. A missing read or a counter decrease censors the corresponding
interval, so these are totals only over the accepted pairs. They describe the
kernel view, not a process, device, transfer in bytes, or encryption state.
A zero with an accepted pair is measured quiet; a missing count is unknown.

The text egress-control timeline separately locates retained `/proc/swaps`
inventory reads by their first and last sample stamps, using only directly
observed records from the matching snapshot source. `empty` means a
readable table explicitly reported no entries; `listed-entry` means at
least one entry was retained at a sampled tick, not that all rows were
retained. A class shown as `unobserved` or a tick with no retained evidence
is not an empty reading. These point summaries neither describe the state
between samples nor measure swap-page activity or device behavior.

### Profiles and these three

A profile need not list them: they join any recording whose profile allows the
other sources in it. Their coverage rows name that profile and the platform of
the guest. A profile that marks one of them `unsupported`, or declares hooks for
it, still refuses. When only these three are asked for and the profile has exact
bindings, nothing is hooked and nothing in the profile is compared with the
kernel. The capture's `profile.decision` then says `nothing attaches, bindings
not checked`, never `validated`.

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
[privacy](privacy.md).

## Sources and platforms

Every fact names its catalog source, the platform it was recorded on and the
address namespace of its fields. Namespaces never mix: `guest_virtual`,
`guest_physical`, `session_token`, `interface_register` and `channel_relid`
values stay separate, and no token is a physical address. MemVeil was tested on
AMD SEV-SNP. TDX and Hyper-V confidential guests have not been tested, so what a
capability records there is unproven.

## Fail, partial and not-applicable rules

A denied channel, quiet stream, lost final event or
clock mismatch makes the affected required rule
inconclusive, never conforming. A platform
not-applicable decision needs a catalog reason; denied
access, unknown topology, an unimplemented adapter or
mere absence of events cannot be relabeled
not-applicable. Exhaustion produces an explicit scoped
partial result with the bound named. Unknown required
evidence always blocks conformity; loss is never
converted to zero.

## Records, bounds and versions

Exposure records (`CoverageSource`, `ExposureFact`,
`ExposureObject`, `BaselineSample`, `PolicyResult`,
`ComparisonResult`) share the durable capture protocol:
no unsealed sidecar can supply policy evidence, and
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

A complete sweep that saw the encryption mark also
records, when it can measure them,
`shared-pool-slots` and `pool-slots` (the default
bounce pool, its shared and all pages),
`dma-pool-slots` (the size of the DMA pools in
debugfs, the same before and after the sweep) and
`image-shared-slots` (the used part of the kernel
image's decrypted section, which the sweep itself
does not see). The probe finds the pool through
kernel BTF, checks its range against its slot count
at the start and end of every call, and cuts large
entries at the pool's ends. With more than one pool
in the kernel's list, or a range that does not hold,
there are no pool counts, and session evidence holds a
`no split` or `bounce pool not found` line with the
reason. Without any page with the mark, as on TDX and
on ordinary guests, none of the four is recorded: no
mark does not mean shared there. On bare metal they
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

Policy evaluation binds records to the snapshot's own
capture id and requires a sealed stream, a settled
capture (complete terminal with known-zero loss plus
finalization), unanimous platform and profile rows, and
the exposure session version. The seal is unkeyed
consistency over the event
stream, not authenticity: session objects, terminal
status and loss counts, coverage rows, the session detail
channel, and the finalization bit come from
the session block the digest does not cover, so
evaluation consistency-checks them without
authenticating them against a rewriter.

Report 0.3.0 is produced when a policy evaluated and
there are no exposure observations (report 0.4.0 carries
those, with or without policy_results); it never embeds
the records themselves. Exposure captures emit session
0.3.2 (0.3.3 with the conversion journal, 0.3.4 with a
workload boundary) and 0.3.0 exposure fact lines. An
authored policy file is version 0.2.0. See
[format compatibility](format-compatibility.md).

## Capture comparison compatibility

Two persisted captures compare metric by metric. Each
metric first passes the compatibility predicate below;
only a compatible metric gets an exact delta (right
minus left, in the shared unit). A refused metric
carries its typed reason and no numeric delta, and one
refused metric never hides the comparable unaffected
metrics beside it.

Before any row runs, both captures validate; an invalid
input refuses the whole comparison with no rows and no
repaired or guessed result. The left capture validates
first, then the right; within a capture, in order:

| Order | Reason | Meaning |
| --- | --- | --- |
| V1 | `duplicate-metric` | A metric id repeats on one side |
| V2 | `invalid-window` | The window ends before it starts |
| V3 | `invalid-value` | A known value carries a reason, or an unknown value lacks one; a blank reason counts as lacking one, and a non-blank reason with a control character is malformed |
| V4 | `invalid-meaning` | A non-blank source meaning carries a control character |
| V5 | `invalid-clock` | A non-blank clock domain carries a control character |

A blank string is invalid everywhere it carries
meaning: blank means empty or ASCII-whitespace-only
(space, tab, line feed, carriage return, vertical
tab, form feed). A blank string counts as
missing where its content is interpreted: a blank
source meaning, clock domain or unit is unknown,
never equal to another blank and never a change or
a mismatch; a blank value reason explains nothing,
so the capture refuses as `invalid-value`. Units
compare only when both sides name the catalog
vocabulary (`bytes`, `count`, `unknown`); any other
unit label refuses its metric as `unit-unknown`
with no delta and records the result unit as
`unknown`, never the invalid input label. A
one-sided metric keeps reason `metric-missing` but
records `unknown` when its present-side unit falls
outside the vocabulary.

A control character (U+0000-U+001F or U+007F-U+009F)
in a meaning, clock label or reason is malformed
input and refuses the whole comparison: meanings as
`invalid-meaning`, clocks as `invalid-clock`, reasons
as `invalid-value`. Blank is checked first, so ASCII
whitespace stays missing rather than malformed.
The comparator never repairs or guesses a value.

Checks run in order; the first failure names the reason:

| Order | Reason | Meaning |
| --- | --- | --- |
| 1 | `metric-missing` | Metric absent on one side; reported `unavailable`, recording the present side's unit when it names the vocabulary and `unknown` otherwise |
| 2 | `unit-unknown` | A side names a unit outside the `bytes`/`count`/`unknown` vocabulary; a blank unit counts as no unit and the row records `unknown` |
| 3 | `unit-mismatch` | Units differ; no delta across units |
| 4 | `scope-mismatch` | Scopes differ; scan scopes stay distinct |
| 5 | `epoch-mismatch` | Epochs differ; counters restarted |
| 6 | `device-binding-mismatch` | Bound devices differ |
| 7 | `profile-mismatch` | Profiles differ; every metric refuses |
| 8 | `workload-unknown` | A side records no workload; a blank workload counts as no workload, and two blanks never agree |
| 9 | `workload-mismatch` | Workloads differ under an equal profile |
| 10 | `source-mismatch` | The metric names different sources per side |
| 11 | `source-meaning-unknown` | A side records no meaning for the source; a blank meaning counts as no meaning |
| 12 | `source-meaning-change` | The metric's source changed meaning |
| 13 | `clock-unknown` | A side records no clock domain; a blank clock is unknown, never shared |
| 14 | `clock-mismatch` | Clock domains differ |
| 15 | `window-mismatch` | Either compared window is empty (start equal to end); endpoints, duration, and overlap are no longer required |
| 16 | `partial-census` | Census-derived on either side with a bounded scan on either side |
| 17 | `compatible` | Predicate passed; delta rules below apply |

Compatible rows carry `delta` except when a side is
unknown (`value-unknown`, null delta with reason) or
the difference overflows the signed range
(`delta-overflow`, null delta with reason).

Row quality derives from the row itself across the five
channels (detail, aggregate, identity, baseline,
terminal). Only a row with an exact delta reports
`complete`; unknown and refused rows never do:

| Row | Quality on every channel |
| --- | --- |
| Exact delta | `complete` |
| Compatible with null delta | `unknown` |
| `incompatible` | `refused` |
| `unavailable` | `refused`, except identity is `unknown` |

Incomplete journal events never enter a delta: the
comparator reads sealed, settled metric values only. A
comparison whose requested metrics include refused rows
exits 4 with per-metric reasons; counts stay counts and
never become verdicts about the guest.

## CLI capability selection

A capability list names what to collect as comma-separated
ids from the exposure catalog. An absent list
selects the default `attempt-trace` channel; the sole item
`all` expands to the three ordinary channels and never
implies an opt-in channel. Splitting is strict, so a
spaced item names nothing; duplicates collapse with the
first occurrence winning. The three groups behave
differently:

| Group | Ids | Attempt hook | Outcome |
| --- | --- | --- | --- |
| Ordinary | `attempt-trace`, `mapping-lifecycle`, `copy-actual` | Always required when selected, and `attempt-trace` is the mandatory base | Selects |
| Journal (opt-in) | `conversion-observe`, `conversion-journal` | Never required, and never implied by the default or `all` | `conversion-journal` records after checking the running kernel; `conversion-observe` refuses, it has no record channel |
| Exposure | `census`, `mapping-inventory`, `exposure-context`, `object-lifetimes`, `dma-paths`, `shared-buffers`, `host-interfaces` | Hookless sweep, scan, or resample attaches nothing and needs no attempt base; `object-lifetimes` attaches conversion-wrapper hooks, `dma-paths` attaches dm-trace hooks, `shared-buffers` attaches bf-trace hooks plus a dmabuf iterator, and `host-interfaces` attaches pairing or tracepoint hooks after the checks of its platform | The first three work with any profile that passes the checks, the others with profiles that declare them (candidate); exposure-only runs record no attempts |

Any selection containing an ordinary channel keeps the
existing attempt dependency. A literal device filter selects
alongside ordinary channels only: filtering cannot hide
global conversion evidence, so a device filter with a
journal selection refuses.

Stage exits follow one precedence, earliest first:
invalid input (2), missing collection (3), recovered
capture (4), refused requested metrics (4), strict
proved violation (5), strict incomplete evidence (4),
else 0. Recovery stays partial regardless of policy
flags; a comparison with refused requested metrics is
partial for the same reason. A non-strict valid report
stays 0 with its policy field shown independently.
`compare` refuses malformed requests; per-metric reasons
stay attached to their metrics, and no summary claims
the pair is healthy.

Refusal reasons:

| Reason | Meaning |
| --- | --- |
| `unknown-capability` | A name outside the catalog |
| `bad-capability-list` | An empty item in the list |
| `empty-capability-list` | An explicitly empty list; the default applies only when absent |
| `attempt-trace-required` | An ordinary channel without the attempt base |
| `invalid-device` | An empty or overlong device filter |
| `device-hides-global-evidence` | A device filter with a journal selection |
| `no-record-channel` | A selection with nowhere to record, such as `conversion-observe` |
| `invalid-capture` | A comparison side that failed validation |
| `no-requested-metrics` | A comparison with no requested rows |
| `duplicate-metric` | A comparison naming one metric twice |
| `unknown-compatibility` | A comparison row with an unknown verdict label |

## Worked examples

The policies under `examples/policies/` show how a policy names a source and
what result it gives when that source is not in the capture; see
`examples/policies/README.md`.
