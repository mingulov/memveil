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

With `--observe-after-ms N` a program that runs the workload can tell `record` when it
ended: `memveil help record` has the line that it writes. `record` believes this time and
goes on for N milliseconds. After a stop signal it waits for the line until the pipe is
closed, a second signal comes or 15 seconds passed.

## Stop

Every source stops at one moment, however the recording ends: its duration is over,
the workload ended, a signal, the size limit or an error. At this moment `record`
switches its probes off and takes the time. Then it

1. waits until the probes that ran at that moment have finished;
2. stores the records that are still in the buffers, at most 5 seconds for each
   source. What is left then is counted as lost, and the recording says that the disk
   or the machine was too slow;
3. reads the counters a last time and writes the recording;
4. removes its hooks. The kernel can need up to a minute for it, so after two seconds
   `record` says that the recording is complete. To stop the program here loses
   nothing, and the hooks go with it.

The window ends at that moment, or at the last stored record if a probe that ran then
wrote one a little later. Only a recording with `census` has a later end, because it
counts the memory again after the hooks are off: for a rate, take the time from
`attach_ns` to `close_ns` in the evidence.

A call that began before the end and returned after it has its start in the recording,
but maybe not its result. This is not a loss.

The `stop` object of the session says what was proved:

- admission closed: the probes were switched off;
- quiescence: every running probe had finished, and nothing moved after that: the
  buffers, the counters and the statistics read the same in a last look. Where the
  kernel does not let `record` wait for its probes, this stays open for a recording of
  mappings, copies or `object-lifetimes`;
- drain: the buffers were read to the end;
- counter sample: the final reading worked.

A recording is `complete` only when all of these hold. Otherwise it is `partial`
and names the first one that failed, in this order:

1. `admission close failed`: the kernel refused to end the recording.
2. `quiescence unproven`: a probe may still be running.
3. `drain missing`: the buffers were not read to the end.
4. `transport BUSY at drain`: the time or poll limit ran out, reading failed, or
   a record was still waiting.
5. `late submit past drain`: a record arrived after the buffers were read.
6. `final counter sample failed`: the last reading is missing or unusable.
7. `stop budget exhausted`: stopping took more than 5,000 ms.

The terminal quality of such a capture is `partial` with `stop partial: ...`; it
still exits 0. `--strict` exits 4 when a source that writes a record for each event was
asked for. A recording of other sources only is judged by those sources: its terminal
quality is still `partial`, its verdict need not be.

The 5,000 ms budget is the time from the end of the window until everything was read
(`elapsed_ms`); it bounds the claim, not the wait. It does not include the last writes,
so a stalled file system can delay the end with no time limit. A failed last write is
reported, and the capture is then finalized as an error or, when the session cannot be
written, left with its events only.

`record` also looks at its directory at each checkpoint. When two checkpoints in a row
fail, for example because the directory was moved or deleted, the recording ends and
says why.

## Mappings still open

An open DMA mapping does not delay the end. The report's `open_mappings` row is the
number of successful maps without their unmap: bounce allocations when their channel
ran, else DMA calls, never both. It has no value when neither source ran or when
records may be missing.

The `drain_closure` evidence says `proven` when the close-out noted no cause
for unknown loss, else `unknown:` and the cause. It does not claim that the other
points above hold.
