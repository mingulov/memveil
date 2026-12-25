<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Capture integrity and recovery

A recording is a directory. `events.ndjson` holds one record per line and
`session.json` describes the run. `session.json` also stores a SHA-256 checksum
of the event file, the number of lines and the number of records of each kind.
`report` and `top` check these while they read, and refuse a directory that
does not match or that lacks them.

This finds damage and simple edits. It is not a signature: whoever can change
the events can also write a new checksum. This page says what is checked, which
exit code you get and how to read a recording that never finished.

Which program reads which recording is in [format compatibility](format-compatibility.md).

## Committed-byte record

Every session requires `capture.integrity` with:

| Field | Meaning |
| --- | --- |
| `events_bytes` | Number of committed literal event bytes, including newlines |
| `line_count` | Number of committed event records |
| `first_seq`, `last_seq` | Nullable canonical u64 strings; null for the empty stream |
| `events_sha256` | SHA-256 of those literal bytes, never reserialized JSON |
| `kinds` | Every event kind, each with a count that may be zero |

All u64 measurements use canonical decimal strings in the range
0..18446744073709551615; reject signs, leading zeros, fractions and overflow.
The kind keys are `bounce_attempt`, `map_result`, `unmap`, `copy`,
`sync_request`, `pool_sample`, `gap`, `counter_snapshot` and `exposure_fact`.
Unknown, missing and extra kind keys fail.
An empty stream has zero bytes, lines and kind counts, null first/last
sequence, and SHA-256
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
Otherwise persisted sequence numbers are exactly 0..N-1, with first 0 and
last N-1, not merely increasing. Kind counts sum to the line count.

A record that cannot be encoded takes no sequence number. A torn append is
rolled back before the counts and digest move on; if the rollback fails, the
capture cannot be finalized as valid. The digest covers the stored records, not
any memory contents. It detects accidental edits and truncation;
an actor able to rewrite both stream and digest defeats it.
It supplies no authenticity, attestation or host-access verdict.

The event digest covers the literal event lines only.
`capture.commitment` is the SHA-256 of the whole session in the form that the
recorder writes (its key order, no spaces), without the `commitment` key itself. It
covers the event digest too, so any change of the metadata fails. A file without a
commitment was changed, or MemVeil did not write it, and is refused.

The seal has no key. It shows that the files belong together, not who wrote them:
whoever rewrites the events, the session and both digests is not found.

## What a session says about the recording

| Field | Meaning |
| --- | --- |
| `product.version` | The program that recorded, for example `memveil-0.7.0` |
| `recorded_at` | Time of day at the start: UTC, whole seconds |
| `sources` | Every source that was asked for or that ran, each once, with `requested` and `ran`. `requested` is false for a source that the program added. How well it ran is in its coverage and quality |
| `capture.requested_duration_ns` | The duration that was set, or the default. Absent when the end of a workload ends the recording |
| `capture.end_reason` | Why the recording ended |

| `end_reason` | Meaning |
| --- | --- |
| `duration` | The time was over, or the workload had ended and the time after it was over |
| `size_limit` | The limit of the event bytes was reached |
| `signal` | A signal stopped it, such as Ctrl-C |
| `error` | A fault stopped it |
| `in_progress` | Only in a checkpoint: the recording goes on |

A report of a recovered checkpoint says `cut_off`. No file has this word.
`report` and `activity` show when and by which version a recording was made.

## Repeated records and facts without coverage

The reader refuses a recording with exit 2, also with `--allow-partial`, when it has:

- **a coverage row twice**: two rows of `exposure.sources` with the same source,
  subject, phase and window. Another status does not make it another row;
- **an evidence ID twice, or two epochs of one source** in the exposure facts;
- **a fact without a coverage row**: no row of its source has a window with the time of
  the fact. The start of the window belongs to it, the end does not.

Such a recording could count one thing twice, or show a fact of a time that nobody
watched.

### Workload-bound captures (opt-in)

A session has `workload_boundary` only when one was asked for, and only when the
recording is finished. A recovered checkpoint has none.

The boundary records the guest active monotonic clock, pre-publication
readiness, at most one controller-declared completion interval, the native
receipt time, the requested follow-up, and the active-loop horizon before
terminal drain or publication. The horizon is only a temporal ceiling.
Missing, rejected, or incomplete completion evidence does not establish a completion
boundary. Scope, baseline, continuity, terminal quality and state
evidence still have to qualify independently. The unkeyed commitment does
not authenticate the controller, prove success, attest the guest, or bound
elapsed host time. A mutable wrapper receipt does not become capture evidence.

## Reader and report behavior

Replay inputs are regular files: this applies to session metadata and event
streams. Open nonblocking, validate the type
on the same descriptor used for reading, and reject FIFOs, devices and directories
with exit 2. Finalized regular symlinks and hardlinks remain
readable; checkpoint recovery keeps its stricter ownership and no-symlink rules.
A finalized capture is not a stream that is still being written.

Verify streams incrementally with bounded memory. A finalized byte,
line, sequence, kind count or digest mismatch is `READ_INVALID` (exit 2),
with the discrepancy named. `--allow-partial` never repairs, bypasses or
falls back from a corrupt finalized session. A valid final session takes
precedence over a checkpoint; a present but corrupt final session fails.

Reports expose the integrity status `verified` or `checkpoint_prefix`, plus
canonical `verified_bytes` and `verified_events` strings. Text, Markdown and
JSON explain the status. Recovery emits `checkpoint_prefix` and
`unverified_bytes` for the excluded suffix, and no evidence channel of a
recovered prefix is `complete`. Verified integrity is
necessary but never sufficient for complete evidence: detail, aggregate,
correlation, baseline and terminal quality stay independent. Unknown is not
zero, and finalized is not settled.

| Input | Normal report | Strict report | Evidence rule |
| --- | --- | --- | --- |
| Valid finalized, complete evidence | 0 | 0 | Integrity alone does not prove completeness |
| Valid finalized, partial evidence | 0 | 4 | Preserve each quality channel and partial verdict |
| Final session without an integrity record, or without a commitment | 2 | 2 | Nothing to verify, or the file was changed or not written by MemVeil |
| Altered finalized, with or without the partial flag | 2 | 2 | No checkpoint fallback |
| No final session, valid checkpoint, no partial flag | 2 | 2 | Explain recovery command and verified prefix size |
| No final session, valid checkpoint, `--allow-partial` | 4 | 4 | Only the verified checkpoint prefix contributes metrics |
| Missing both, invalid checkpoint, or another format version | 2 | 2 | Never guess a reconstruction |

`record`, `report` and `top` return 0 for valid
finalized output even when evidence is partial; `--strict` returns 4 unless
the verdict is complete, and says on stderr which source is not and why, in at
most five lines. Only the sources that were asked for are judged. What a source
cannot see by design is not a gap; a loss, a full table, a refused read, a
source that stopped or a number that is `at least` is. Runtime/internal or output failures return 1,
invalid usage/input/schema returns 2, and explicitly requested unavailable
collection returns 3. Findings do not change the exit code. The checkpoint-recovery exit 4 is unconditional, including
normal mode. Invalid finalized evidence remains exit 2 in both modes.

Interim live `top` blocks say `unverified live stream`; replay refreshes say
`unverified replay prefix`. These text-only views withhold completeness and
do not claim a finalized file or durable checkpoint. Final blocks use the
fully consumed reader's status. Arithmetic is calculated
before the integrity quality overlay, preserving independent channel facts.

## Checkpoint publication and locking

Before readiness, durably publish a zero-or-more-event checkpoint. Publish
another after 0.2 seconds, then each time after twice as long, and from 10 seconds
on every 10 seconds of a progressing poll loop. Records reach the file in
blocks: at 64 KiB, or 100 ms after the first one. So the file of a killed recorder
lacks at most its last 100 ms, and what a recovery reads ends at the last checkpoint.
The sharing calls of `object-lifetimes` are stored at each checkpoint. DMA calls, queues
and the two scans of the guest are stored only at the end.
A block that cannot be written is lost as a whole, and its records are counted.
A checkpoint is a
session-shaped snapshot with
`end_reason="in_progress"`, prefix integrity, a monotonic checkpoint
generation and partial quality. It does not claim a closed measurement
window. A stalled loop does not promise at most ten seconds of loss.

`record` refuses an existing target, a symlink, a second writer and a special
file. It holds the capture directory open and checks that it is still the same
one, creates files with mode 0600 inside a mode 0700 directory, follows no
symlinks, never replaces a final session, and holds an exclusive lock on the
directory until it closes. A recovery reader takes a shared lock and refuses a
directory that is still being written.

Commit order is append events, sync the prefix, write and sync a private
temporary checkpoint, atomically rename it, and sync its containing
directory. A file system that cannot exchange two names, such as NFS, gets a
plain rename: the old checkpoint is then gone when the new one has its name.
Also sync the capture directory's parent before announcing readiness. A failed checkpoint preserves the last durable checkpoint and
increments `stop.checkpoint_failures` when a later checkpoint/final session
can persist that counter. It never upgrades quality.

Recovery verifies the exact prefix, session identity and counts. Ignore all
later bytes for metrics, including complete valid-looking lines; report
their byte extent as unverified. Never extend the stored digest to bless a
suffix. Invalid checkpoints, identity mismatches and missing evidence fail
rather than trigger raw suffix salvage.

## Reserve, finalization and signals

Before the `ready` line, `record` allocates a real **17 MiB reserve** (16 MiB for
the largest session and 1 MiB of margin) and a staging file, and refuses to start
if it cannot. It releases the reserve when it finalizes. It syncs the events,
writes and syncs the final session, renames it without replacing another one,
syncs the directory and its parent, and only then removes the checkpoint. If an
I/O failure still prevents this, `record` fails and keeps the last checkpoint.
No file system is promised to survive a storage failure.

SIGHUP stops a recording like SIGINT and SIGTERM. SIGPIPE is ignored, and
so is SIGXFSZ: at the size limit of a file (`ulimit -f`) the write fails, and the
recording ends with that reason. When the
final summary cannot be written to stdout after the capture was published, the
path is reported on stderr and the exit is that of the capture.

## Limits

A record line is at most 64 KiB including its newline, a session or report at
most 16 MiB, and JSON depth at most 64. The default recording is 60 seconds and
at most 1 GiB of events. The ring buffers are 8 MiB for attempts and 32 MiB each
for lifecycle and copies.

Checkpoint generations are positive numbers that grow with every attempt, so a
failed checkpoint leaves a gap. Checkpoints have
`end_reason="in_progress"` and partial terminal quality, and final sessions and
checkpoints count `stop.checkpoint_failures`. A new checkpoint replaces the old
one in one atomic exchange after checking it; no checkpoint is written inside a
group of records that may still be rolled back.
