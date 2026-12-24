<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Format compatibility

The program version, the kernel record version and each file format have their
own numbers. These versions are read and written:

| Family | Accepted input | Current output |
| --- | --- | --- |
| Session | 0.1.7, 0.2.0 (journal), 0.3.2, 0.3.3, 0.3.4 | 0.1.7 (ordinary), 0.2.0 (journal), 0.3.2 (exposure), 0.3.3 (combined), 0.3.4 (opt-in workload boundary) |
| Event | 0.1.2, 0.2.0 (journal), 0.3.0 | 0.1.2 (lines of an ordinary session), 0.2.0 (lines of a journal session), 0.3.0 (lines of an exposure session, and every exposure fact) |
| Profile | 0.1.3 | Authored profile documents |
| Report | None (output only) | 0.1.4 (ordinary), 0.2.0 (journal), 0.3.0 (policy only), 0.4.0 (exposure observations, optionally with policy) |
| Doctor | None (output only) | 0.1.1 |

Every other version is refused with exit 2. For a recording of an earlier
MemVeil the message is `recorded by an earlier MemVeil, record it again`.
MemVeil 0.6.0 is the last release that reads session 0.1.6 and event 0.1.1;
for these the message ends with `or read it with MemVeil 0.6.0`.

The other way round, 0.6.0 may refuse any recording of 0.6.1, also where it
accepts the version number. It then says `commitment mismatch`, or does not know
a value or a field. Read recordings of 0.6.1 with 0.6.1.

The runtime constants and the schema pins in `tests/provenance/test_provenance.py` define the implemented set.
Every line must have the version that its session writes. In a session with both
a journal and exposure, exposure facts have 0.3.0 and all other lines 0.2.0.

A `copy` can carry the true-only markers `pool_private` and
`offset_past_allocation`. Events 0.3.0 add the `exposure_fact` kind, which
requires an exposure session.
Every session carries `stop` evidence, the event-integrity record and the
metadata commitment. Only 0.2.0 has no commitment and refuses one. An ordinary
session, 0.1.7, has the key `capture.filters.matched` for a filter recorded
without a literal. Session 0.3.2 requires the exposure block (coverage sources,
objects, baseline samples). Session 0.3.3 requires both the journal and the
exposure block.
Session 0.3.4 is written only when a workload boundary is asked for. It needs a
finalized event record and a version 4 metadata commitment, and carries the
local controller's declaration and timing.

Sessions 0.3.2 to 0.3.4 can carry the `unverified` platform label on
`mapping-inventory`, `exposure-context` and `census` coverage: the guest device
node was not readable by the recording user, or the kernel shows only the `sev`
flag. Their exposure block can have a `sharing` section, written by recordings
with `object-lifetimes`: how many pages were shared, which of them were returned
and when, which function and module shared them, and whether the page tables
agree. It can also have a `guest_facts` section: CPU family, hypervisor, RAM in
whole GiB, four kernel settings, module names and kinds of devices; a value that
was not read is null. The metadata commitment covers both.

A field that belongs to another version is refused. Reports are output only;
MemVeil does not read them. Since 0.6.1 a report has `end_reason` when the
recording states one, and its `loss_ratio_bps` is `null` when the loss is not
known. The report versions did not change.

## Exposure reports

Exposure captures replay into report 0.4.0: the JSON observations block has the
source windows, named samples and counts of the whole capture. A counter that
was not observed is absent and unknown loss is null. The report summarizes the
exposure records; the records themselves stay in the exposure block of
`session.json` and in the `exposure_fact` lines of `events.ndjson`. A combined
capture keeps two separate JSON objects: `journal` on 0.2.0 and `ordinary` on
0.4.0.

## Integrity

A session binds the literal event bytes, counts, kinds and contiguous sequences.
Offline readers verify the whole stream before reporting it as `verified`, and
refuse a session without the record. Report 0.1.4 includes the integrity status
and verified byte/event counts.

A missing final session can be recovered with `--allow-partial` from an owned,
locked `checkpoint.json`. Only its verified prefix contributes metrics; the
report includes `unverified_bytes` for the excluded suffix. Recovery always
returns 4. A checkpoint carries `capture.checkpoint_generation`.

## Journal

Session, event and report 0.2.0 belong to the conversion journal, which is
recorded only on request. It keeps the same integrity and recovery guarantees;
a successful call does not show what state the memory is in or how long a range
lived.

`report` and `top` read journal 0.2.0 captures, and their reports are 0.2.0.
`record` produces journal captures on SEV-SNP guests that pass the
[checks on the running kernel](conversion-journal.md#which-kernels-it-runs-on).

## Versions by use

- A report is 0.2.0 for a journal capture, 0.4.0 when it carries
  exposure observations, 0.3.0 when only a policy evaluated (see
  [exposure policy](exposure-policy.md)), and 0.1.4 otherwise.
- Exposure captures write session 0.3.2, 0.3.3 or 0.3.4 and event
  0.3.0. With a journal, lines other than exposure facts are
  event 0.2.0.
- The [policy reader](exposure-policy.md) accepts exposure policy
  0.2.0. Policy 0.3.0 specifies a directional copy cap
  over a whole capture.

No schema number may be reused. The schema file of a dropped version
is removed with its reader.

[Capture integrity](capture-integrity.md) gives the required fields, how the
bytes are checked, when quality is lowered and the exit codes of readers and
recovery.

The replay path treats every capture as untrusted and stays
offline: it never loads BPF objects, touches tracefs or
BTF, opens the network, or requires privileges.

## Current reader policy

- Unknown schema major, unknown event kind, unknown field, or
  duplicated key: refused, exit 2. There is no last-wins, no
  silent field drop and no tolerance for unknown minor versions.
- Exact byte bounds: session document 16 MiB, single line
  64 KiB including its newline, events total 1 GiB by default, JSON
  depth 64. Over-bound input is refused before it is parsed.
- Cross-record rules: every event matches the session id,
  sequence numbers strictly increase, timestamps land inside
  the half-open session window. Violations exit 2.
- Canonical integers: no leading zeros, no whitespace, no
  sign on u64 spellings; out-of-range and overflowing sums
  are refused, never wrapped.

`copy` records describe actual executed CPU copies and require
`source.measurement=observed`. Estimated or derived copy records
are refused with exit 2, including streams mixing them with observed
copies. Other event kinds retain their supported measurement enum.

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
missing kind, in the recording and in reports over older recordings.

Every session needs the relations object and `stop.checkpoint_failures`. A
session without one of them is refused with exit 2, and the message names the
missing key. When a recording also has other sources, the report on its
conversion journal has no relations.

The relations narrow uncertainty to one class: copy-attribution-only loss
preserves proven occupancy, while unknown or lost releases still
withhold it, and a dangling copy reference never excuses a dangling
sync reference.

## Partial mode

`report --allow-partial` recovers a verified checkpoint prefix when no final
session exists, and returns 4 in normal and strict modes. It changes nothing
for a capture with a final session: a cut, altered or extended event stream
exits 2 with and without the flag.
