<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Format compatibility

Product versions, BPF wire versions and each
external schema family are independent. The current exact contracts are:

| Family | Accepted input | Current output |
| --- | --- | --- |
| Session | 0.1.7, 0.2.0 (journal), 0.3.2, 0.3.3, 0.3.4 | 0.1.7 (ordinary), 0.2.0 (journal), 0.3.2 (exposure), 0.3.3 (combined), 0.3.4 (opt-in workload boundary) |
| Event | 0.1.2, 0.2.0 (journal), 0.3.0 | 0.1.2 (lines of an ordinary session), 0.2.0 (lines of a journal session), 0.3.0 (lines of an exposure session, and every exposure fact) |
| Profile | 0.1.3 | Authored profile documents |
| Report | None (output only) | 0.1.4 (ordinary), 0.2.0 (journal), 0.3.0 (policy only), 0.4.0 (exposure observations, optionally with policy) |
| Doctor | None (output only) | 0.1.1 |

Every other version is refused with exit 2. For a recording of an earlier
MemVeil the message is `recorded by an earlier MemVeil, record it again`.
Session 0.1.6 and event 0.1.1, the ordinary format of 0.6.0, were read up to
0.6.0. Sessions 0.1.1 to 0.1.5, 0.3.0 and 0.3.1 and profiles 0.1.1 and 0.1.2
were read up to 0.5.0.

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
Session 0.3.4 is emitted only for an explicitly requested workload boundary.
It requires finalized event integrity and metadata commitment v4, and carries
a versioned local-controller declaration and native timing metadata. Existing
event versions and ordinary, unmarked capture formats do not change.
Sessions 0.3.2 to 0.3.4 also accept the `unverified` platform label on
`mapping-inventory` and `exposure-context` coverage: the guest device node was
not readable by the recording user. It is not a platform cell. This widened
those three formats in place, so the 0.5.0 binary refuses a capture that
carries the label; captures without it are unchanged in both directions. Since
0.6.1 `census` coverage can carry it too, where the kernel shows only the `sev`
flag; 0.6.0 refuses such a capture.
Their exposure block also has an optional `sharing` section, written by
recordings with `object-lifetimes`: how many pages were shared, which of them
were returned and when, which function and module shared them, and whether the
page tables agree. It was added in place
too, so an older binary refuses a capture that carries it; captures without it
are unchanged. The metadata commitment covers it.
The optional `guest_facts` section of the same block says what the guest is and
how it is configured: CPU family, hypervisor, RAM in whole GiB, four kernel
settings, module names and kinds of devices. A value that was not read is null.
It was added in place, with the same effect on older binaries, and the metadata
commitment covers it.
A field that belongs to another version is refused. Reports are output only;
MemVeil does not read them.

## Exposure reports

Exposure captures replay into report 0.4.0: the JSON observations block
contains capture-wide source windows, named samples and retained counts.
Unobserved counters are absent; unknown loss is null. The raw records
remain in `session.json` and `events.ndjson`. A combined capture keeps
its two distinct JSON objects: `journal` on 0.2.0, `ordinary` on 0.4.0.

## Integrity implementation boundary

A session binds literal event bytes, counts, kinds and contiguous sequences.
Offline readers verify the whole stream before reporting it as `verified`, and
refuse a session without the record. Report 0.1.4 includes the integrity status
and verified byte/event counts.

A missing final session can be recovered with `--allow-partial` from an owned,
locked `checkpoint.json`. Only its verified prefix contributes metrics; the
report includes `unverified_bytes` for the excluded suffix. Recovery always
returns 4. A checkpoint carries `capture.checkpoint_generation`.

## Journal line

Session, event and report 0.2.0 are the opt-in conversion
request/result journal line. It retains integrity and recovery
guarantees; successful API results cannot establish physical
state or range lifetimes.

`report` and `top` read journal 0.2.0 captures, and journal
reports emit report 0.2.0; the journal suites validate the
emitted JSON against the frozen 0.2.0 schema files, which are
normative validation artifacts. `record` produces journal
captures on SEV-SNP guests that pass the
[checks on the running kernel](conversion-journal.md#which-kernels-it-runs-on).

## Reserved versions (planned, unavailable)

- Report rendering of the exposure records themselves
  ([exposure coverage](exposure-coverage.md)) is reserved. Report
  0.4.0 summarizes them; the records are in the session.json
  exposure block and the events.ndjson exposure_fact lines, as the
  report limitation note says.

## Versions by use

- A report is 0.2.0 for a journal capture, 0.4.0 when it carries
  exposure observations, 0.3.0 when only a policy evaluated (see
  [exposure policy](exposure-policy.md)), and 0.1.4 otherwise.
- Exposure captures write session 0.3.2, 0.3.3 or 0.3.4 and event
  0.3.0. With a journal, lines other than exposure facts are
  event 0.2.0. There is no session 0.3.0 any more.
- The [policy reader](exposure-policy.md) accepts exposure policy
  0.2.0. Policy 0.3.0 specifies a directional copy cap
  over a whole capture.

No schema number may be reused. The schema file of a dropped version
is removed with its reader.

The [integrity and recovery contract](capture-integrity.md) specifies the
required fields, literal-byte verification, quality demotion, durable
publication ordering and authoritative exit table for readers and recovery.

The replay path treats every capture as untrusted and stays
offline: it never loads BPF objects, touches tracefs or
BTF, opens the network, or requires privileges.

## Current reader policy

- Unknown schema major, unknown event kind, unknown field, or
  duplicated key: refused, exit 2. There is no last-wins, no
  silent field drop, and no minor-version tolerance in this
  release; compatible minor additive fields stay a documented
  future policy, never an implemented leniency.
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

## Fuzzing

`tests/fuzz/run.py` mutates seed captures deterministically
and replays each case through the built binary: exits stay in
{0, 2} (the harness never passes --strict), exit 2 keeps
stdout empty with a stderr reason, exit 0 JSON parses, and
no crash marker appears. The smoke
lane runs 200 seeds; the campaign lane runs 10,000 seeds
(`MEMVEIL_FUZZ_SEEDS` overrides) and records the binary hash.
Violations retain their seed and input; promoted regressions
become named adversarial fixtures. Campaign time is sampling,
not exhaustive proof.
