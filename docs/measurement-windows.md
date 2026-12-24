<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Measurement windows and terminal evidence

A capture directory holds one measurement window: `session.json`
carries the window bounds plus readiness metadata, and
`events.ndjson` carries the ordered records inside it. This note
defines how a window starts, how it stops, and what the terminal
evidence may claim.

## Startup readiness

Recording begins only after the collector proves readiness:
the BPF object is loaded, every expected map has its admitted
geometry, attachment succeeded, and the first counter read
established the session epoch.

The bounce-buffer channels (attempts, map and unmap, copies and
syncs) start together. The window starts when the last of their
hooks is attached; only then do they begin to record and count,
so none of them covers a longer part of the window than another.

The `ready` line is printed later, once every selected source listens, and
`--duration` counts from it. The window can therefore be longer than the
duration by the time the start takes.

## Stop stages

Stopping runs six stages in order, implemented and
unit-tested by `src/capture/stop.rs`:

1. `readiness` - measurement ran under a proved session epoch.
2. `admission-close` - no new writer may begin.
3. `quiescence` - every admitted writer settled (exited its
   callback). This waits for BPF callbacks only.
4. `bounded-drain` - records move to a proved transport
   boundary within the poll budget.
5. `counter-sample` - the final counter cut is read.
6. `finalize` - terminal evidence is written.

The scripted stop budget is 5000 ms of monotonic time,
recorded in the evidence beside the elapsed time. The budget
bounds waiting; a deadline never establishes quiescence.

The live collector close-out runs this controller:
it detaches, records the admission close (or the failed
close), sleeps 100 ms, then drains with a 30 s /
100,000-poll budget. Drained batches feed the stop drain
count; any unsettled exit (exhausted budget, drain error,
unreadable stats) marks the drain busy. There is still no
wired admission-epoch or active-writer protocol (the kernel
control map is staged, not wired), so the live run cannot
observe callback quiescence: live terminal evidence always
carries quiescence unproven.

## Complete versus partial

`complete` requires every stage proved: admission closed,
quiescence observed, drain reached its boundary with no BUSY
record outstanding, and the final counter sample valid. Any
gap - unsettled writers, a missing drain, BUSY at the
boundary, a failed sample, or budget exhaustion - yields
`partial` with a named reason, never a silent
complete. A submit landing after the drain recorded its
boundary claim is one such gap ("late submit past drain"):
the drain cannot have covered that record, so only a later
drain re-proves the boundary.

Two separations are load-bearing:

- A quiet ring proves nothing by itself. Zero drained records
  with unsettled writers (or without observed quiescence) is
  partial, not complete. The live collector's drain uses
  exactly this quiet-ring signal, which is why live terminal
  quality stays `partial` ("stop partial: quiescence
  unproven", wire reason "quiescence unproven"); live
  captures still exit 0 with that partial verdict, and exit
  4 only under `--strict`.
- Open logical DMA mappings never block quiescence. The
  controller waits for callbacks, not for logical mappings to
  end; the count of mappings still open travels beside the
  verdict so lifetimes stay censored instead of invented.
  The wire count is persisted successful `map_result`
  events minus persisted `unmap` events, saturating at
  zero: failed maps never count as opened, and an unmap
  surplus (unpaired unmaps persist) reports zero, never a
  wrapped value. It is a persisted-event balance, not a
  mapping inventory: an unpaired unmap can mask a
  still-open mapping (unmap for B, then a successful map
  for A, reports zero while A is open), and duplicate
  records can skew either side. Consumers must not treat
  it as an exact per-mapping census.

The `drain_closure` provenance item has a precisely narrow
meaning: `proven` means only that close-out noted no
deviation (no failed detach, no drain error, no exhausted
budget, no unresolved snapshot). It does not claim the six
stages above; the terminal channel stays `partial` beside it.

## Stop budget and the live drain path

The 5000 ms stop budget is a total over close-out,
measured from detach to the finalize stamp with
milliseconds rounded up. The stamp precedes the
closing writes and session publication, so
`elapsed_ms` excludes any delay there. It bounds the complete
claim, not liveness: a close-out that exceeds the
budget stays partial, and the measured elapsed time
travels beside the budget in the evidence so the
overrun stays visible.

The live drain path is longer than the budget on
purpose: the drain consumes up to 30 s / 100,000
polls so a busy transport still gets a bounded
chance to settle, and either bound marks BUSY with
a named cause when it trips. A drain that actually
consumes more than 5000 ms therefore reports
partial; on the live path the reason names the
first unproven stage (below), which is quiescence
until the kernel-side protocol is wired, while
`elapsed_ms` above `budget_ms` records the
overrun. No relaxed total is claimed: a larger
budget needs an accepted contract change first.

## Failure states and reason precedence

A partial outcome carries the first unproven
stage, in stop order:

1. `admission close failed` - the detach failed,
   so the close is not claimed.
2. `quiescence unproven` - an admitted writer may
   still be in flight.
3. `drain missing` - no drain reached a boundary.
4. `transport BUSY at drain` - the boundary was
   missed (exhausted budget, drain error,
   unreadable stats, or records still staged).
5. `late submit past drain` - a submit landed
   after the boundary claim; only a later drain
   re-proves it.
6. `final counter sample failed` - the end cut is
   missing or unusable, or a re-drain invalidated
   an earlier sample.
7. `stop budget exhausted` - close-out exceeded
   5000 ms with every earlier stage proved.

Later stages still record their own evidence
fields (busy flag, drain count, sample validity,
elapsed time) beside the first failure, so a
single reason never hides a second deviation.

## Output and cleanup bounds

Close-out output is bounded in volume, not in
wait time. The drain and confirmation phases
append nothing; closing appends at most six
bounded lines (four counter snapshots under a
rollback group, one pool sample, one gap
record) and then one session document. Each
append and the session publication perform
synchronous writes with no deadline and retry
interrupted calls without a bound, so bounded
handling of stalled output is UNPROVEN: a
stalled filesystem can stall close-out past
the budget, and that delay is absent from
`elapsed_ms`. Blocked output degrades loudly: a
failed closing append aborts its group and the
session still finalizes with error state; a
failed session write keeps the events file for
forensics with no session. Every path accounts
for its resources: a pre-readiness refusal
closes the owned session exactly once, and
post-readiness release belongs to the adapter's
scope exit, whose leak-freedom the cleanup gate
proves by inventory equality.

## Kernel-side protocol (staged)

The staged kernel-side protocol inventories the current
probe writers through an explicit control map (admission
epoch plus active-writer count). Wiring it into the probes
changes the BPF objects and needs a fresh profile
qualification first; until then the consumer-side stages
above carry the proof.
