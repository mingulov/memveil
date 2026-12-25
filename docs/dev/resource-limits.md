<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Resource limits and loss channels

Every bounded store refuses past its budget with an explicit
quality change and a visible limitation note. Nothing is
silently evicted, and no refusal corrupts unrelated state.

## Capacity table

| Store | Budget | Overflow behavior |
|---|---|---|
| Ring reservation (live) | 8 MiB attempt, 32 MiB lifecycle and copy | submit fails count in `submit_fail`; detail degrades, counters survive |
| What `--one-of N` leaves out (live) | one counter for each kind of call and of bytes, 64 bits | none: the counters are read once the probes are off; unreadable, the totals are lower bounds and `capture.sample.left_out` is null |
| Native staging (live) | loader bound | malformed counts |
| Probe recursion (live) | kernel | runs the kernel skips while a probe already runs on that CPU count in `recursion_missed` (mappings and copies each have a second program: misses + deferred - recovered; the sync programs have none); detail degrades; unreadable or contradictory makes detail loss unknown |
| Pending operations | 65,536 | `pending table exhausted`; event unpaired |
| Resolved operations | 16,384 | oldest history cycles; `resolved-operation history exceeded`, quality partial |
| Mappings that `report` and `activity` follow at one time | 262,144 | `active table exhausted`; a further one counts in the totals, and the rows about open mappings have no value |
| Open bounce mappings that the probes remember | as many as the pool has slots, 32,768 to 1,048,576; about 80 bytes each | a further one is counted, its end is not known; `mapping-lifecycle.without_id` |
| Live mappings that the probes of `dma-paths` remember | 32,768 made while recording | the release of a further one is unpaired |
| Pairs of device and call stack that `bounce-callers` counts | 1,024 | a further one is counted in one row without a device and with the function `unknown` |
| Backing devices that `writeback-delay` counts | 256 | writes to a further one are in `not known`, counted in `writes_past_table`; the recording is not complete |
| Nested copies per operation | 8 | `nesting budget exceeded`; event unpaired |
| Calls that one shared object names in `session.json` | the newest 4,096 | none: every call is in `events.ndjson` |
| Share and return calls of one recording (`object-lifetimes`) | the first 65,536 | the rest is counted as lost, and the lines about shared memory say `some calls were lost` |
| Different call stacks that `object-lifetimes` keeps, of shares and returns together | 1,024 | the caller of a further one is not known (`stack-not-kept`); its pages count |
| Shared objects in `session.json` | as many as fit into 16 MiB, about 50,000 | the list is left out and the report says so; every call is in `events.ndjson` |
| Retired identities | 16,384 tombstones | oldest tombstone cycles; repeat release unpaired |
| Device identities | 4,096 | `device table exhausted`; event unpaired |
| Pool table | 1,024 | sample refused; `pool table exhausted` note |
| Pool detail rows | 256 | extra pools withheld from per-pool rows, counted |
| Time between two pool samples | 1 second, doubled after each 4,096 samples | none: a day has about 18,000 samples; the session names the first and the last interval |
| Mapping devices (detail) | 512 | extra devices folded out of per-device rows |
| Report metric rows | 4,096 | prefix kept in order; withheld count recorded |
| Reader line | 64 KiB | `line too large`; capture rejected (exit 2) |
| Reader session document | 16 MiB | `session.json too large`; capture rejected |
| Reader events total | 4 GiB, the most that `record` writes; less with `--max-events-bytes` of `report` | `events.ndjson too large`, before the first line is read; capture rejected |
| Reader tracked identities | 4,194,304 | operations plus mappings plus distinct copy/sync references; past budget, `too many tracked identities` and the capture is rejected |
| Writer tracked identities | 4,194,304 estimate, +2 headroom | `size_limit` latch while the costliest next record (a map plus its mapping) still fits; a finalized capture passes reader admission |
| Memory of `report` | about 95 MiB for each million records, about 400 MiB for the largest recording | the program ends with `memory allocation of N bytes failed` and exit code 134; the recording is not changed |
| Reader JSON depth | 64 | parse error; capture rejected |
| Diagnostics findings | ≤ 8 per report | fixed code set; stateless by construction |

## Resolved-operation history

Completed operations leave the pending table for a bounded
resolved history of 16,384 operation identities. This bound
is separate from the 16,384 retired mapping tombstones: one
bounds duplicate and nesting verdicts for operations, the
other bounds release verdicts for mapping tokens.

When turnover exceeds the history, the oldest entry cycles
and correlation quality degrades to partial with a
`resolved-operation history exceeded` cause; the resolving
event still pairs, and completed churn is never refused as
pending exhaustion. Past the retained horizon, verdicts
turn uncertain instead of borrowing certainty: a duplicate
result reads `map_result without pending operation`, and a
reused operation id opens as a new operation. A copy naming
a live mapping still pairs against the mapping's recorded
operation after the operation left history, while a
mapping-less copy after a retained resolution reads `copy
after operation resolved`.

## Loss-channel matrix

Detail events and counter deltas are alternative measurements,
never additive totals.

| Detail | Counters | Result |
|---|---|---|
| loss (known count) | intact pair | detail partial with loss count; counter delta valued |
| intact | reset/decrease | detail complete; aggregate partial, no delta |
| loss (unknown count) | - | detail partial without loss count; counts are lower bounds |
| gap | mapping open | live bytes withheld; completed lifetimes exclude open |
| clean | mapping open | live bytes valued as observed; completed lifetimes null, never a leak |

A refused mapping or an unpaired event withholds the
affected live totals and records a limitation; it never
quietly lowers a sum. A release without an observed map is
the expected pre-window class: the end-state live total
stands with partial coverage (the observed release proves
its mapping closed) while only the peak is withheld.

On multi-channel runs (lifecycle and/or copy armed), the
detail-loss reason carries a per-channel suffix after the
pooled pairs, so one pooled number never hides which ring
lost what:

`; channels attempt:(submit_fail=A malformed=B) lifecycle:(...) copy:(...)`

Only armed channels appear; a channel whose evidence is
invalid reports `unavailable` per component. Attempt-only
captures keep byte-identical reasons with no suffix.
