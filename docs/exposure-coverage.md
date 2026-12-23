<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Exposure coverage beyond SWIOTLB

This document describes what the exposure
capabilities cover, what each claim requires, and what
stays unknown. Census and mapping-inventory shipped in
0.3.0; exposure-context, object-lifetimes, dma-paths,
shared-buffers and host-interfaces shipped in 0.4.0. The
machine-readable companion is the
[exposure catalog](../profiles/exposure/catalog.json):
capability, source, platform, record, reason, reservation,
exit and scenario entries. No reader consumes the catalog.
Its capability statuses follow the product; the source rows
and platform lists are the planning freeze made for 0.3.0.
The [support table](support.md#capabilities-by-mode) says
what records now.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
[Support](support.md#what-was-tested-for-shared-totals) lists the kernels.

All seven exposure capabilities have a record channel.
Census, mapping-inventory and exposure-context attach no
hook, so a profile need not declare them: they join any
selection that a profile admits for its other
capabilities. Their coverage rows name that profile and
the platform cell of the guest. A profile that marks one
of them `unsupported`, or declares hooks for it, still
refuses. When only these three are requested under a
profile with exact bindings, nothing attaches and nothing
of the profile is compared with the kernel. The capture's
`profile.decision` then says `nothing attaches, bindings
not checked`, never `validated`.

On an AMD SEV-SNP guest one recording carries the census,
the record of memory given to and taken back from the
host, the mapping inventory and the egress facts:

    sudo memveil record --output DIR \
        --capability census,object-lifetimes,mapping-inventory,exposure-context

`record --capability census` runs a hookless
sweep (candidate status:
pool files and event counts are read passively,
semantics unproven) plus a direct-map traversal
(attach-time interval baseline and close-time
re-measurement over guest page tables, reconciled
into exact per-class deltas; needs BPF plus readable
kallsyms, 4- or 5-level paging, degrades per source)
and writes a 0.3.2 session with sweep and traversal
coverage rows plus byte, count, and traversal
baseline samples,
`record --capability mapping-inventory` runs a hookless
mapping scan (candidate
status: `/proc/iomem` and bus listings are read
passively, semantics unproven) and writes a 0.3.2
session with a coverage row, a count baseline sample,
and one fact event per label-matched MMIO/DAX entry:
classes match kernel label keywords (labels are
hints, classes are closed), regions with unmatched
labels stay out of scope and uncounted, and the flat
scan counts nested entries separately. A complete DAX bus listing can
supply a retained device count even when both required iomem and PCI reads
are unavailable. In that case coverage remains partial and the count
(including zero for a readable empty listing) describes only registered
entries in this view. A missing or unreadable DAX listing without other
qualifying evidence does not establish zero or DAX support.
For a uniquely bound, commitment-verified mapping sample, the text report
locates the sweep's measured read span relative to capture start. That short
snapshot is not a continuous description of the capture window.

`record --capability exposure-context` runs a hookless
egress resample (candidate
status: swap, dump, hibernation, and module control
files are read passively at open, one-second
resamples, and close, semantics unproven) and writes a
0.3.2 session with a coverage row, a count baseline
sample, and one fact event per control sample: denied
reads stay unknown, missed ticks read as explicit
per-control interval gaps (gap-intervals and
gap-ticks totals plus gap-{control}-{index}-from/to
boundary counters on the count sample, derived from
scheduled ticks plus per-control read outcomes, so a
successfully read idle swap tick covers its tick; a
skipped tail with no following covered tick counts
in refused-record loss), the usable-facts counter
carries the observed facts with a known control value
for the mint gate (observed singletons whose mode
stays unknown observe nothing usable), and
the channel, nic, and device controls have no live
source and stay explicit gaps.
`object-lifetimes`, `dma-paths`, `shared-buffers` and
`host-interfaces` attach hooks and record on the profiles
and guests the support table names; elsewhere they refuse
(exit 3). The reserved `conversion-observe` name parses and
refuses the same way, having no record channel.
Ordinary-Linux evidence never qualifies a
confidential-guest claim.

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

## Capability families

| Capability | Covers | Minimum positive proof |
| --- | --- | --- |
| `census` | Existing sharing and an honest late-attach baseline | Exact owned increase/decrease deltas with interval, alias and race bounds |
| `object-lifetimes` | Region and object identity, lifetime and expected cleanup | One live owned shared-to-private lifecycle against an independent ledger |
| `dma-paths` | Persistent coherent DMA, virtio queues and operation paths | One real persistent queue path plus bounced and admitted non-bounced cases |
| `shared-buffers` | Explicit shared heaps and DMA-BUF retention | Shared-origin allocation with multi-reference retention and release |
| `host-interfaces` | Guest/host interface metadata | Covered activity on the matching cell with a rejection-source catalog |
| `mapping-inventory` | MMIO, device and DAX mapping inventory | Supported mapping-class observation plus presence, absence and unsupported fixtures |
| `exposure-context` | Egress, control and configuration facts | Independently configured swap, dump, driver and NIC-mode facts |

Journal-sourced rows below depend on the
[`conversion-journal`](conversion-journal.md) capability, which
records on SEV-SNP guests.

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

## Sources and cells

Every fact names its catalog source, the exact admitted
platform cell, and the address namespace of its fields.
Namespaces never mix: guest_virtual, guest_physical,
session_token, interface_register and channel_relid
values stay separate, and no token is a physical
address. The required cells
are one exact SNP guest, one standalone TDX guest and
one Hyper-V guest with its paravisor topology; ordinary
Linux is the reference cell for ordinary capabilities
only. None of the three confidential cells is qualified, so
a confidential result is unproven even where a capability
records there.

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
cap; smaller scans use small fractions), with census
inside one second on its admitted reference cell.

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
workload boundary) and 0.3.0 exposure fact lines. Standalone policy 0.2.0 is likewise current
for authored files, with 0.1.0 retained. See
[format compatibility](format-compatibility.md) for the
reservation table.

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
tab, form feed), identically in the comparator and
its independent oracle. A blank string counts as
missing where its content is interpreted: a blank
source meaning, clock domain or unit is unknown,
never equal to another blank and never a change or
a mismatch; a blank value reason explains nothing,
so the capture refuses as `invalid-value`. Units
compare only when both sides name the frozen
catalog vocabulary (`bytes`, `count`, `unknown`); any other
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
Malformed clocks also refuse at parse once the
capture reader lands; the comparator never repairs
or guesses one.

Checks run in order; the first failure names the reason:

| Order | Reason | Meaning |
| --- | --- | --- |
| 1 | `metric-missing` | Metric absent on one side; reported `unavailable`, recording the present side's unit when it names the frozen vocabulary and `unknown` otherwise |
| 2 | `unit-unknown` | A side names a unit outside the frozen `bytes`/`count`/`unknown` vocabulary; a blank unit counts as no unit and the row records `unknown` |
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
ids from the frozen exposure catalog. An absent list
selects the default `attempt-trace` channel; the sole item
`all` expands to the three ordinary channels and never
implies an opt-in channel. Splitting is strict, so a
spaced item names nothing; duplicates collapse with the
first occurrence winning. The four partitions behave
differently:

| Partition | Ids | Attempt hook | Outcome |
| --- | --- | --- | --- |
| Ordinary | `attempt-trace`, `mapping-lifecycle`, `copy-actual` | Always required when selected, and `attempt-trace` is the mandatory base | Selects |
| Journal (opt-in) | `conversion-observe`, `conversion-journal` | Never required, and never implied by the default or `all` | `conversion-journal` records after checking the running kernel; `conversion-observe` refuses, it has no record channel |
| Shipped exposure | `census`, `mapping-inventory`, `exposure-context`, `object-lifetimes`, `dma-paths`, `shared-buffers`, `host-interfaces` | Hookless sweep, scan, or resample attaches nothing and needs no attempt base; `object-lifetimes` attaches conversion-wrapper hooks, `dma-paths` attaches dm-trace hooks, `shared-buffers` attaches bf-trace hooks plus a dmabuf iterator, and `host-interfaces` attaches pairing or tracepoint hooks through host admission | The first three select under any admitted profile, the others on profiles declaring them (candidate); exposure-only runs record no attempts |
| Planned exposure | None: every planned id ships | — | — |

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
stays 0 with its policy field shown independently. The
comparison skeleton reads the comparator verdict rows
and refuses malformed requests; per-metric reasons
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
| `no-record-channel` | A parsed journal or planned selection with nowhere to record |
| `invalid-capture` | A comparison side that failed validation |
| `no-requested-metrics` | A comparison with no requested rows |
| `duplicate-metric` | A comparison naming one metric twice |
| `unknown-compatibility` | A comparison row with an unknown verdict label |

## Worked examples

The ordinary exercise examples illustrate the request
and refusal shapes above on a provisional build (live
legs executed 2026-11-29; see each case receipt): the
exercise
index at `examples/exposure/README.md` links every
coverage request to its case or blocker, and the
[security walkthrough](security-walkthrough.md) ties
the five cases into one operator session. The examples
change no coverage claim.
