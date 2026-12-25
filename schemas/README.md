<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Schemas of the file formats

| File | Describes | Version |
| --- | --- | --- |
| [session-v0.7.schema.json](session-v0.7.schema.json) | `session.json`, and `checkpoint.json` of a recording that goes on | 0.7 |
| [event-v0.7.schema.json](event-v0.7.schema.json) | One line of `events.ndjson` | 0.7 |
| [report-v0.7.schema.json](report-v0.7.schema.json) | `memveil report --format json` | 0.7 |
| [doctor-v0.7.schema.json](doctor-v0.7.schema.json) | `memveil doctor --format json` | 0.7 |
| [shared-v0.7.schema.json](shared-v0.7.schema.json) | `memveil shared --format json` | 0.7 |

The recording has one version for its three files, and there is one kind of
recording: `exposure` and `workload_boundary` in the session and `observations`
in the report are there when the recording has something for them. No 0.7.x
changes the files of a recording. [Format compatibility](https://github.com/mingulov/memveil/blob/main/docs/dev/format-compatibility.md)
says which release wrote and reads what.

The schemas of the three outputs, report, doctor and shared, allow fields that they do
not name, so [a reader of the output](../docs/for-tools.md) must do the same. The schemas of a recording
allow no unknown field.

The files are JSON Schema Draft 2020-12. Each one is complete: a validator needs
no other file and no network. MemVeil itself needs no schema; its reader has the
same rules in the program, and a test changes every field and asks both.
MemVeil does not read reports.

## Files and integer representation

A recording is a directory with `session.json` and `events.ndjson`. Validate each
line of the events separately. Every line has the session ID and the version.
The session and the report have the flag `synthetic`: true for made-up data. It
must stay in every export. A line has no such flag: it counts as its session, and
a line without its session is not a recording.

Counts, byte lengths, offsets, monotonic nanoseconds and sequence numbers are
unsigned 64-bit **decimal strings**, without a sign, leading zeros, a fraction or
an exponent. The largest is `18446744073709551615`: the schema checks the form,
the reader also the range. `crosscheck_pages` is such a string and can have a minus
sign. `native_result` of an exposure fact is a plain JSON integer, with a sign.

Check sums and intervals before you write them to a field. An overflow makes the
number unavailable. It never wraps and never goes through floating point.

Conventions of the numbers in a report:

- A mean is rounded down to a whole unit; `sample_count` has the number of
  completed samples.
- A quantile is the value with the rank `ceil(p*n)` among the ordered completed
  samples.
- A quantile from a histogram has `measurement = estimated` and its notes state
  the resolution. The lifetime histogram has 8 steps for each power of two, and one
  for each value below 16. The report gives the upper edge of the step: never too
  low and less than 13 % too high. Count, mean, minimum and maximum are exact.

## Source, environment and quality

`source` of a line names the hook or reader, the backend and `correlation`:
`direct` or `unpaired`, with nothing in between. `direct` holds within the
recorded model. It is not proof of host access, of the origin or of an
attestation. `backend` is free text (`tracepoint`, `tracing`, `synthetic`).

Every line is an observation: a recording holds no estimates. A `copy` line is a
copy that the CPU did.

`sources` of the session names every source that was asked for (`requested`) or
that ran (`ran`). How well a source ran is in its capability or its coverage row.

A capability is `partial` or `unavailable`, with a reason and its hooks. `partial`
is about what the probes can see on this kernel, not about the safety of the
guest. An unavailable capability stays visible.

The session has four quality channels: `detail`, `aggregate`, `correlation` and
`terminal`. A report also has `baseline`, and so do the rows of the exposure
sources, with `identity` in place of `correlation`. `loss_count` is null when the
loss is not known, and `"0"` only when it was measured. `correlation` also has
`relations` with one channel each for `mapping_release`, `copy_attribution` and
`sync_attribution`.

The device catalog gives the name of each device ID of the session. The report
copies it, and each metric names its device and pool in `dimensions`. Null there
means that the metric is not about one device or pool.

`complete_for_scope` is about the named paths and filters only. A metric without a
value has `measurement = unavailable`, and its coverage and notes say why. An
unknown value is never 0.

## Event meanings

| Kind | What its data represents |
|---|---|
| `bounce_attempt` | A request that reached the bounce source, not the result of an allocation |
| `map_result` | The result of a bounce allocation, with a mapping ID when it succeeded |
| `unmap` | A release; the mapping can stay null when it is not known |
| `copy` | A bounce copy that the CPU did; its direction is not the direction of the DMA request |
| `sync_request` | A request to synchronize, not the copy that may follow |
| `pool_sample` | Values of one bounce pool at one time; a missing value has a reason |
| `gap` | A known fault of one quality channel; the count can be unknown |
| `counter_snapshot` | One reading of a counter that only grows, in `count` or `bytes` |
| `exposure_fact` | One record of an exposure source: see [exposure coverage](https://github.com/mingulov/memveil/blob/main/docs/dev/exposure-coverage.md) |

Subtract two readings of the same counter to get a change. Without a reading at the
start, or when the counter went down, there is no number for the whole window. A
counter and the detailed lines of the same activity are two measurements of one
thing: do not add them.

`operation_id` can name work before a `mapping_id` exists. A copy inside an
allocation then has the operation and `mapping_id = null`; join them when the
result arrives. A failed allocation gets no mapping ID, and an attempt alone is
never a mapping.

A `copy` can have two marks, `pool_private` and `offset_past_allocation`. Each is
true or absent; false is refused. `pool_private` says that the pool was private. It
is written only in a guest that was identified as one with encrypted memory; absent
means not proven, never shared. `offset_past_allocation` says that the offset was
past the end of the allocation, so the whole size was copied. A report has rows for
these marks only when they were seen.

## Checks that a schema cannot do

The reader also checks:

- that all lines have the session ID, and sequence numbers without a hole;
- the digests, counts and kinds of [capture integrity](https://github.com/mingulov/memveil/blob/main/docs/dev/capture-integrity.md);
- that a coverage row and an evidence ID are there once, that a source has one
  epoch, and that each fact lies in a coverage row of its source;
- mapping IDs: one successful result for each, and no second release;
- that times lie in the window `[start_ns, end_ns)`. Counter readings may start at
  `baseline_start_ns`, the reading before the recording was ready.

Lines of different CPUs need not be ordered by time. Use the sequence and the IDs,
not a sort by time. `recorded_at` is the time of day at the start; it orders
nothing.

## Size and depth bounds

A line has at most 64 KiB (65536 bytes) with its newline, a session at most 16 MiB
(16777216 bytes), and JSON is at most 64 levels deep. A cut last line is refused;
nothing is repaired. An integer is written as one: `1.0` is refused, and so is a key
that is there twice.

`tests/support/recording.py` checks a recording and its report with these files,
then counts events, attempts and bytes again.

## Ends of a recording

`capture.end_reason` is `duration`, `size_limit`, `signal` or `error`, and
`in_progress` in a checkpoint. A report of a recovered checkpoint says `cut_off`.
