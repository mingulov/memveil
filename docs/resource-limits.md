<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Resource limits and loss channels

Every bounded store refuses past its budget with an explicit
quality change and a visible limitation note. Nothing is
silently evicted, and no refusal corrupts unrelated state.

## Capacity table

| Store | Budget | Overflow behavior |
|---|---|---|
| Ring reservation (live) | 8 MiB attempt, 32 MiB lifecycle and copy | submit fails count in `submit_fail`; detail degrades, counters survive |
| Native staging (live) | bridge bound | malformed/dropped counts; see the bridge contract |
| Probe recursion (live) | kernel | runs the kernel skips while a probe already runs on that CPU count in `recursion_missed` (other programs summed net of unmap plus misses(`mv_bounce`) + deferred - recovered for copies; exit-only misses never lose); detail degrades; unreadable or contradictory makes detail loss unknown |
| Pending operations | 65,536 | `pending table exhausted`; event unpaired |
| Resolved operations | 16,384 | oldest history cycles; `resolved-operation history exceeded`, quality partial |
| Active mappings | 65,536 | `active table exhausted`; event unpaired |
| Nested copies per operation | 8 | `nesting budget exceeded`; event unpaired |
| Retired identities | 16,384 tombstones | oldest tombstone cycles; repeat release unpaired |
| Device identities | 4,096 | `device table exhausted`; event unpaired |
| Pool table | 1,024 | sample refused; `pool table exhausted` note |
| Pool detail rows | 256 | extra pools withheld from per-pool rows, counted |
| Periodic pool samples | 4,096 routine + 64 pressurized | past the routine cap only pressurized samples persist; quiet ticks persist nothing, named in the session note |
| Mapping devices (detail) | 512 | extra devices folded out of per-device rows |
| Report metric rows | 4,096 | prefix kept in order; withheld count recorded |
| Reader line | 64 KiB | `line too large`; capture rejected (exit 2) |
| Reader session document | 16 MiB | `session.json too large`; capture rejected |
| Reader events total | 1 GiB default (a 1 GiB capture replays in about 27 s at 326 MB RSS on a 16-thread Ryzen 9 7940HS) | `events.ndjson too large`; capture rejected |
| Reader tracked identities | 4,194,304 | operations plus mappings plus distinct copy/sync references; past budget, `too many tracked identities` and the capture is rejected |
| Writer tracked identities | 4,194,304 estimate, +2 headroom | `size_limit` latch while the costliest next record (a map plus its mapping) still fits; a finalized capture passes reader admission |
| Reader JSON depth | 64 | parse error; capture rejected |
| Diagnostics findings | ≤ 8 per report | fixed code set; stateless by construction |
| Region table | 4,096 | `region table exhausted`; observation refused, counted |
| Region interval segments | 65,536 | `interval budget exceeded`; affected region excluded, counted |

The `budgets` lane proves N/N+1 at the exact production
ceilings for pending (65,536/65,537), active (65,536/65,537
with raised pending), and devices (4,096/4,097), plus retired
churn with small live occupancy, tracker refusals with
limitation notes, exact row truncation (4,096/4,097), and the
findings bound. The active-ceiling case takes about a minute;
that cost is the proof.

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
after operation resolved`. The `correlation` lane proves
the plateau, the explicit pressure cause, and the
expired-horizon verdicts on small histories.

## Loss-channel matrix

Detail events and counter deltas are alternative measurements,
never additive totals. The `quality` lane proves each cell:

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

`; channels attempt:(submit_fail=A malformed=B dropped=C) lifecycle:(...) copy:(...)`

Only armed channels appear; a channel whose evidence is
invalid reports `unavailable` per component. Attempt-only
captures keep byte-identical reasons with no suffix.

## Live saturation

Ring and staging exhaustion under load are proved by the
`vm-saturation` gate on qualified probes; unarmed runs skip.
Until that gate passes on an admitted profile, live
saturation behavior on that profile stays unqualified.
