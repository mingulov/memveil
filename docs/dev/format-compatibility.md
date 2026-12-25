<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Format compatibility

A recording has one format version for its files: `session.json`, `checkpoint.json`
and each line of `events.ndjson`. The JSON of `report`, `activity` and `doctor` has the
same version. It is `0.7`. The version of the kernel records is internal.

The JSON of `report`, `activity` and `doctor` begins with `format`
(`memveil-report`, `memveil-activity` or `memveil-doctor`), `format_version` and
`program_version`; `report` and `activity` then have `recorded_at` and
`session_id`. In all, integers are strings and keys are snake_case. `activity` has
no schema; [its keys](../for-tools.md#the-json-of-activity) are listed.

**0.7.x never changes the files of a recording. Every 0.7.x reads the recordings of
every other 0.7.x.** The JSON of `report` and `doctor`, and that of `shared`, can get new
fields; none is removed or renamed. That of `activity` can change in any release.

| Release | Formats that it writes |
| --- | --- |
| 0.7.x | session, event, report, activity and doctor 0.7 |
| 0.6.1 | session 0.1.7, 0.2.0, 0.3.2, 0.3.3, 0.3.4; event 0.1.2, 0.2.0, 0.3.0; report 0.1.4, 0.2.0, 0.3.0, 0.4.0 |
| 0.6.0 | session 0.1.6, 0.1.7, 0.2.0, 0.3.2, 0.3.3, 0.3.4; event 0.1.1, 0.1.2, 0.2.0, 0.3.0; report 0.1.4, 0.2.0, 0.3.0, 0.4.0 |
| 0.5.0 | session 0.1.6, 0.1.7, 0.2.0, 0.3.2, 0.3.3, 0.3.4; event 0.1.1, 0.1.2, 0.3.0; report 0.1.4, 0.2.0, 0.3.0, 0.4.0 |
| 0.4.0 | session 0.1.4, 0.1.5, 0.3.0, 0.3.1; event 0.1.1, 0.1.2, 0.3.0; report 0.1.4, 0.2.0, 0.3.0, 0.4.0 |
| 0.3.0 | session 0.1.4, 0.1.5, 0.3.0; event 0.1.1, 0.1.2, 0.3.0; report 0.1.4, 0.2.0 |
| 0.2.0 | session 0.1.4; event 0.1.1, 0.1.2; report 0.1.4 |
| 0.1.0 | session 0.1.1, 0.1.2; event 0.1.1, 0.1.2; report 0.1.1 |

## Recordings of another format

There is no reader for older formats and nothing converts them. `report`,
`activity` and `shared --since` refuse such a recording with exit 2, and the message
names the program that made it:

```text
made by memveil-0.6.1, this is memveil-0.7.0: read it with that version
```

When a newer program made it, the message ends with `or a newer one`. A field that
this program does not know is refused in the same way, with `unknown field NAME: `
before the message. A file that names no other MemVeil is `not a recording that
memveil-0.7.0 can read`.

Keep the program that made a recording as long as you keep the recording, or record
again.

## What a recording holds

There is one kind of recording. Some parts are there only when it has something for
them:

| Part | When |
| --- | --- |
| `exposure` in the session, `exposure_fact` lines | A source of [exposure coverage](exposure-coverage.md) ran |
| `exposure.sharing` | `object-lifetimes` ran: how many pages were shared, which were returned and when, which function and module shared them, who gave back memory that was shared before the recording (`returned_before`), and whether the page tables agree |
| `exposure.guest_facts` | An exposure source ran: CPU family, hypervisor, RAM in whole GiB, four kernel settings, names of modules, kinds of devices, consoles and an armed crash dump. A value that was not read is null |
| `workload_boundary` | `--observe-after-ms` was given: the readiness, the end of the workload as its controller told it, and the time after it |
| `capture.requested_duration_ns` | Always, but not when the end of a workload ends the recording |
| `capture.filters.device`, or `capture.filters.matched` | A device filter. `matched: false` says that the device was not found; its name is not kept |
| `capture.sample` | `record --one-of N`: `one_of` is N, and `left_out` has the calls and bytes that were counted and not stored, with `null` in a checkpoint or when the counters could not be read |
| `capture.checkpoint_generation` | A checkpoint |

An exposure source can have the platform label `unknown`: the recording user could
not read the guest device, or the kernel shows only the `sev` flag.

The JSON report has `observations` when exposure sources ran: their windows, named
samples and counts of the whole capture. The sample of `writeback-delay` has a `note`
that says which writes it is about. A counter that was not observed is absent
and unknown loss is null. The records stay in the recording. `end_reason` says why
the recording ended, and `loss_ratio_bps` is `null` when the loss is not known.

The [schemas](../../schemas/README.md) describe every field.

## Integrity

A session has the digest of the event bytes and a commitment over everything else.
Readers check both before they report `verified`, and refuse a session without them.

A missing final session can be recovered with `--allow-partial` from a
`checkpoint.json` that the user owns and that nobody writes. Only its verified prefix
gives metrics; the report has `unverified_bytes` for the rest. Recovery always
returns 4.

[Capture integrity](capture-integrity.md) gives the required fields, how the
bytes are checked, when quality is lowered and the exit codes of readers and
recovery.

The replay path treats every capture as untrusted and stays
offline: it never loads BPF objects, touches tracefs or
BTF, opens the network, or requires privileges.

## Current reader policy

- Another format version, unknown event kind, unknown field, or
  duplicated key: refused, exit 2. There is no last-wins and no
  silent field drop.
- Exact byte bounds: session document 16 MiB, single line
  64 KiB including its newline, events total 4 GiB, JSON
  depth 64. Over-bound input is refused before it is parsed.
- Cross-record rules: every event matches the session id,
  sequence numbers have no hole, timestamps land inside
  the half-open session window, and each exposure fact has a
  [coverage row, one evidence ID and one epoch](capture-integrity.md#repeated-records-and-facts-without-coverage).
  Violations exit 2.
- Canonical integers: no leading zeros, no whitespace, no
  sign on u64 spellings; out-of-range and overflowing sums
  are refused, never wrapped.

Every record is an observation: a recording holds no estimates.
`copy` records describe actual executed CPU copies.

## Correlation relations

The producer splits correlation evidence into three relation
classes (`mapping_release`, `copy_attribution`, `sync_attribution`)
under `quality.correlation.relations`, keeping the aggregate rollup
as the channel body. The rollup is `complete_for_scope` only when
every class is, `not_applicable` only when every class is, else
`partial`, and its reason names every non-complete class in fixed
class order with a bounded summary of their causes. A class that
lacks a kind of record (a copy, a sync, or for `mapping_release` a map
or an unmap) is `complete_for_scope` only when no detail was lost: with
unknown or nonzero detail loss it is `partial` and its reason names the
missing kind, in the recording and in the report.

Every session needs the relations object and `stop.checkpoint_failures`. A
session without one of them is refused with exit 2, and the message names the
missing key.

The relations narrow uncertainty to one class: copy-attribution-only loss
preserves proven occupancy, while unknown or lost releases still
withhold it, and a dangling copy reference never excuses a dangling
sync reference.

## Partial mode

`report --allow-partial` recovers a verified checkpoint prefix when no final
session exists, and returns 4 in normal and strict modes. It changes nothing
for a capture with a final session: a cut, altered or extended event stream
exits 2 with and without the flag.
