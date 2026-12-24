<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Capture integrity and recovery

A recording is a directory. `events.ndjson` holds one record per line and
`session.json` describes the run. `session.json` also stores a SHA-256 checksum
of the event file, the number of lines and the number of records of each kind.
`report`, `top` and `compare` check these while they read, and refuse a
directory that does not match or that lacks them.

This finds damage and simple edits. It is not a signature: whoever can change
the events can also write a new checksum. This page says what is checked, which
exit code you get and how to read a recording that never finished.

Format versions are independent of the program version; see
[format compatibility](format-compatibility.md).

## Committed-byte record

Every session requires `capture.integrity` with:

| Field | Meaning |
| --- | --- |
| `algorithm` | Exactly `sha256` |
| `events_bytes` | Number of committed literal event bytes, including newlines |
| `line_count` | Number of committed event records |
| `first_seq`, `last_seq` | Nullable canonical u64 strings; null for the empty stream |
| `events_sha256` | SHA-256 of those literal bytes, never reserialized JSON |
| `kinds` | Every kind that the capture's event schema allows, and no other, each with a count that may be zero |

All u64 measurements use canonical decimal strings in the range
0..18446744073709551615; reject signs, leading zeros, fractions and overflow.
For ordinary captures the exact kind keys are `bounce_attempt`, `map_result`,
`unmap`, `copy`, `sync_request`, `transition_result`, `pool_sample`, `gap`,
`marker`, and `counter_snapshot`. Unknown, missing and extra kind keys fail.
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

The event digest covers the literal event lines and their kind
census only. Sessions 0.1.7, 0.3.2, and 0.3.3
also carry `capture.commitment`, the version-3
metadata seal: SHA-256 over fixed-order canonical bytes
covering finalization, terminal settlement
(`stop.outcome`, admission closure, quiescence), every
capability profile binding, the full coverage rows and
baseline samples used for absence, the window bounds,
the detail channel, the baseline cut, the session id, the
schema version, and the event digest itself (chaining
event bytes to metadata). Any committed-metadata change with fixed
event bytes fails verification. A file without one was changed, or
MemVeil did not write it, and is refused.
Journal-only 0.2.0 carries no commitment, and its
reports say `absent`.
Exposure evaluation binds replayed records to the
snapshot's own capture id, requires the exposure session
version, and derives sealed, settled and usability bits
from the same bytes. The seal is unkeyed consistency
evidence, not authenticity: none of this authenticates a
capture against an actor who rewrites stream, session,
and both digests together.

### Workload-bound captures (opt-in)

Session 0.3.4 requires metadata commitment v4. It preserves the v3
commitment inputs and additionally binds the synthetic flag, capture mode
and end reason, recorded environment mode and detection labels,
the recorded attestation label (a declaration, not independent appraisal),
product version, filter state, region and conversion capability descriptors,
baseline completeness, baseline regions and their quality, aggregate and
correlation quality, and the typed workload boundary. Checkpoint recovery does not claim a committed workload boundary.
When the executed-copy source is selected, optional `capture.copy_capability_binding: "1"` also binds the full recorded copy capability descriptor. Its absence leaves earlier v4 bytes unchanged and does not qualify the copy channel for strict comparison.

The boundary records the guest active monotonic clock, pre-publication
readiness, at most one controller-declared completion interval, the native
receipt time, the requested follow-up, and the active-loop horizon before
terminal drain or publication. The horizon is only a temporal ceiling.
Missing, rejected, or incomplete marker evidence does not establish a completion
boundary. Scope, baseline, continuity, terminal quality and state
evidence still have to qualify independently. The unkeyed commitment does
not authenticate the controller, prove success, attest the guest, or bound
elapsed host time. A mutable wrapper receipt does not become capture evidence.

## Reader and report behavior

Replay inputs are regular files: this applies to session metadata and event
streams in every supported format version. Open nonblocking, validate the type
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
| Final session without an integrity record, or without the commitment that its version needs | 2 | 2 | Nothing to verify, or the file was changed or not written by MemVeil |
| Altered finalized, with or without the partial flag | 2 | 2 | No checkpoint fallback |
| No final session, valid checkpoint, no partial flag | 2 | 2 | Explain recovery command and verified prefix size |
| No final session, valid checkpoint, `--allow-partial` | 4 | 4 | Only the verified checkpoint prefix contributes metrics |
| Missing both, invalid checkpoint, or unsupported version | 2 | 2 | Never guess a reconstruction |
| Valid finalized exposure capture, `--policy` proving a violation | 0, violation shown | 5 | Findings show in both modes; strict violation exits 5 |
| Valid finalized exposure capture, `--policy` with incomplete evidence | 0, inconclusive shown | 4 | Never conforms on incomplete evidence |
| Recovered capture, `--policy` with a finding | 4, finding shown | 4 | Recovery precedes the strict violation exit |

`record`, `report` and `top` return 0 for valid
finalized output even when evidence is partial; `--strict` returns 4 unless
the verdict is complete. Runtime/internal or output failures return 1,
invalid usage/input/schema returns 2, and explicitly requested unavailable
collection returns 3. Findings do not by themselves change the exit code,
except a proved policy violation under `--policy --strict`, which
exits 5. The checkpoint-recovery exit 4 is unconditional, including
normal mode. Invalid finalized evidence remains exit 2 in both modes.

Interim live `top` blocks say `unverified live stream`; replay refreshes say
`unverified replay prefix`. These text-only views withhold completeness and
do not claim a finalized file or durable checkpoint. Final blocks use the
fully consumed reader's status. Arithmetic is calculated
before the integrity quality overlay, preserving independent channel facts.

## Checkpoint publication and locking

Before readiness, durably publish a zero-or-more-event checkpoint. Publish
another every 10 seconds or 1,000 committed events of a progressing poll loop. A checkpoint is a
session-shaped snapshot with `finalized=false`,
`end_reason="checkpoint"`, prefix integrity, a monotonic checkpoint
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
directory. Also sync the capture directory's parent before announcing
readiness. A failed checkpoint preserves the last durable checkpoint and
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

SIGHUP stops a recording like SIGINT and SIGTERM. SIGPIPE is ignored. When the
final summary cannot be written to stdout after the capture was published, the
path is reported on stderr and the exit is that of the capture.

## Limits

A record line is at most 64 KiB including its newline, a session or report at
most 16 MiB, and JSON depth at most 64. The default recording is 60 seconds and
at most 1 GiB of events. The ring buffers are 8 MiB for attempts and 32 MiB each
for lifecycle and copies.

Checkpoint generations are positive numbers that grow with every attempt, so a
failed checkpoint leaves a gap. Checkpoints have `finalized=false`,
`end_reason="checkpoint"` and partial terminal quality, and final sessions and
checkpoints count `stop.checkpoint_failures`. A new checkpoint replaces the old
one in one atomic exchange after checking it; no checkpoint is written inside a
group of records that may still be rolled back.
