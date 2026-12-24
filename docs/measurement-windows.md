<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Measurement windows and terminal evidence

A capture directory holds one measurement window: `session.json` carries the
window bounds and `events.ndjson` the records inside it. This page says how a
window starts, how it stops, and what a capture may claim about its end.

## Start

Recording begins when the programs are loaded and attached, their maps have the
expected shape and the first counter reading has been taken.

The bounce-buffer channels (attempts, map and unmap, copies and syncs) start
together. The window starts when the last of their hooks is attached; only then
do they record and count, so none of them covers a longer part of the window
than another.

The `ready` line is printed later, once every selected source listens, and
`--duration` counts from it. The window can therefore be longer than the
duration by the time the start takes.

## Stop

`record` detaches the hooks, waits 100 ms, then reads what is left in the
buffers (at most 30 s or 100,000 polls), reads the counters a last time and
writes the capture. The `stop` object of the session says what was proved:

- admission closed: the hooks were detached;
- quiescence: every running probe had finished. The kernel has no interface
  that shows this. MemVeil concludes it only for a recording that has attempts
  and none of `mapping-lifecycle`, `copy-actual` and `object-lifetimes` (those
  hook function returns, which can run at any later time), and only when nothing
  moved after the detach: the buffers, the counters and the statistics read the
  same;
- drain: the buffers were emptied in time;
- counter sample: the final reading worked.

A recording is `complete` only when all of these hold. Otherwise it is `partial`
and names the first one that failed, in this order:

1. `admission close failed`: the detach failed.
2. `quiescence unproven`: a probe may still be running.
3. `drain missing`: the buffers were not read to the end.
4. `transport BUSY at drain`: the time or poll limit ran out, reading failed, or
   a record was still waiting.
5. `late submit past drain`: a record arrived after the buffers were emptied.
6. `final counter sample failed`: the last reading is missing or unusable.
7. `stop budget exhausted`: stopping took more than 5,000 ms.

The terminal quality of such a capture is `partial` with `stop partial: ...`; it
still exits 0, and `--strict` exits 4. So a recording is always `partial` at its
end when it has `mapping-lifecycle`, `copy-actual`, `object-lifetimes` or
`conversion-journal`, and when it records no attempts. The conversion journal
gives its own reason, `Journal closure unproved`.

The 5,000 ms budget is the total from the detach to the end stamp; it bounds the
claim, not the wait. The end stamp is taken before the capture is written, so
`elapsed_ms` does not include slow writes, and a stalled filesystem can delay
the end with no time limit. A failed closing write is reported, and the capture
is then finalized as an error or, when the session cannot be written, left with
its events only.

## Mappings still open

An open DMA mapping does not delay the end. `stop.open_mappings` in
`session.json` is the number of successful map records minus the unmap records,
not below zero. It counts bounce allocations when their channel ran, else DMA
calls, never both. It is a balance of records, not an inventory: an unmap
without its map can hide a mapping that is still open. The report's own
`open_mappings` row has no value when records may be missing, which is normal
for a live recording.

The `drain_closure` evidence says `proven` when the close-out noted no cause
for unknown loss, else `unknown:` and the cause. It does not claim that the other
points above hold.
