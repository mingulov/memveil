<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Format compatibility

Product versions, BPF wire versions, native bridge ABI versions and each
external schema family are independent. The current exact contracts are:

| Family | Accepted runtime input | Current output | Other versions / retained contracts |
| --- | --- | --- | --- |
| Session | 0.1.1–0.1.7; 0.2.0 (journal); 0.3.0–0.3.4 | 0.1.6 (ordinary), 0.1.7 (nameless filter), 0.2.0 (journal), 0.3.2 (exposure), 0.3.3 (combined), 0.3.4 (opt-in workload boundary) | 0.1.0 refused (not shipped); old v1/v2 envelopes remain readable |
| Event | 0.1.1, 0.1.2, 0.2.0 (journal), 0.3.0 | 0.1.2 (0.3.0 for exposure-fact lines) | 0.1.0 refused (not shipped) |
| Profile | 0.1.1, 0.1.2, 0.1.3 | Authored profile documents | 0.1.0 refused (not shipped) |
| Report | None (output only) | 0.1.4 (ordinary), 0.2.0 (journal), 0.3.0 (policy only), 0.4.0 (exposure observations, optionally with policy) | 0.1.0, 0.1.1, 0.1.2, 0.1.3 |
| Doctor | None (output only) | 0.1.1 | 0.1.0 |
| Receipt | 0.1.0 | 0.1.0 | None |

The runtime constants and the schema pins in `tests/provenance/test_provenance.py` define the implemented set;
retained schema files alone do not admit an input. All listed legacy session
and event inputs remain readable. A capture's event version is checked per
record; a session version does not silently upgrade its event records.

Events 0.1.2 adds true-only copy markers `pool_private` and
`offset_past_allocation`. Events 0.3.0 adds the `exposure_fact` kind;
legacy-kind shapes are byte-identical to 0.1.2, and fact lines require
an exposure session (refused otherwise). Profile 0.1.2 adds CO-RE-derived layouts checked by
kind and size instead of exact offsets. Profile 0.1.3 adds the `census`,
`mapping-inventory`, and `exposure-context` capability ids for hookless
exposure admission.
Session 0.1.1 requires terminal
`stop` evidence; 0.1.2 adds optional correlation relations; 0.1.3 adds the
optional record verdict and `drain_completed`/`submit_after_drain` stop keys.
Session 0.1.5 adds the optional `capture.filters.matched` key for filters
recorded without a literal; integrity stays optional there. Session 0.3.0
adds the exposure block (coverage sources, objects, baseline samples),
present only in, and required by, 0.3.0; writers emit 0.3.0 only when
exposure content is present, and readers accept it alongside every older
session. Session 0.3.1 is the combined envelope: journal and exposure
blocks, both required; writers emit it only when both are present, and
per-record event versions (0.2.0 journal lines beside 0.3.0 fact lines)
coexist in one stream. Sessions 0.1.4, 0.1.5, 0.3.0, and 0.3.1 may carry
the optional `capture.commitment` version-2 metadata seal; journal-only
0.2.0 keeps v1-only bytes, and legacy v1-only documents keep replaying
with window-wide absence inconclusive over them.
Session 0.3.4 is emitted only for an explicitly requested workload boundary.
It requires finalized event integrity and metadata commitment v4, and carries
a versioned local-controller declaration and native timing metadata. Existing
event versions and ordinary, unmarked capture formats do not change.
Sessions 0.3.2 to 0.3.4 also accept the `unverified` platform label on
`mapping-inventory` and `exposure-context` coverage: the guest device node was
not readable by the recording user. It is not a platform cell. This widened
those three formats in place, so the 0.5.0 binary refuses a capture that
carries the label; captures without it are unchanged in both directions.
Fields introduced in a later version are refused in older documents. Session
0.1.1/0.1.2/0.1.3 can carry optional `boot_id`. Report 0.1.2 adds the required
verdict, and 0.1.3 adds `LONG_LIVED_NOT_EVALUATED`. Reports are output only;
the renderer emits the current version and does not read older reports.

## Retained report schema erratum

The frozen `schemas/report-v0.1.3.schema.json` has the 0.1.3 filename and
`$id`, but its `schema_version` constant is `0.1.2`. It therefore cannot
establish JSON Schema conformance for a report labeled `0.1.3`. The artifact
and historical report labels remain unchanged; do not relabel 0.1.3 data as
0.1.2 to satisfy that incorrect constant.

MemVeil does not read report documents. Legacy compatibility means replaying
accepted session/event captures into an applicable current report. The ordinary 0.1.4 schema uses
the correct constant. The development validator independently checks the
retained 0.1.3 fixture's structure and arithmetic; those checks are not
validation against the inconsistent JSON Schema artifact. No alternate
legacy schema or new format version is introduced for this erratum.

Exposure captures replay into report 0.4.0: the JSON observations block
contains capture-wide source windows, named samples and retained counts.
Unobserved counters are absent; unknown loss is null. The raw records
remain in `session.json` and `events.ndjson`. A combined capture keeps
its two distinct JSON objects: `journal` on 0.2.0, `ordinary` on 0.4.0.

## Integrity implementation boundary

Session 0.1.4 binds literal event bytes, counts, kinds and contiguous
sequences. Offline readers verify the whole stream before reporting it as
`verified`. Report 0.1.4 includes integrity status and verified byte/event
counts. Legacy input remains readable as `legacy_unverified`; normal reports
return 0 and strict reports return 4, with no complete evidence channels.

A missing final session can be recovered with `--allow-partial` from an owned, locked `checkpoint.json`. Only its verified prefix contributes metrics; report 0.1.4 includes `unverified_bytes` for the excluded suffix. Recovery always returns 4. Session 0.1.4 adds checkpoint-only `capture.checkpoint_generation` and optional `stop.checkpoint_failures`, without changing event 0.1.2.

## Journal line (readable, not produced)

Session, event and report 0.2.0 are the opt-in conversion
request/result journal line. It retains integrity and recovery
guarantees; successful API results cannot establish physical
state or range lifetimes.

`report` and `top` read journal 0.2.0 captures, and journal
reports emit report 0.2.0; the journal suites validate the
emitted JSON against the frozen 0.2.0 schema files, which are
normative validation artifacts. `record` does not produce
journal captures: no admitted journal profile ships, and
provisional journal profiles refuse with exit 3.

Version 0.5.0 adds workload profiles to the 0.4.0 ordinary-Linux preview. The
journal and real-SNP qualification target stays a later,
unnumbered release. Neither statement is a qualification
receipt. Wider security families moved to the 0.4.0
backlog when 0.3.0's scope froze; they stay separate
from these formats.

## Reserved versions (planned, unavailable)

- Report 0.3.0 is produced when a policy evaluated, carrying the
  report body plus policy_results verdicts, and only then (see
  [exposure policy](exposure-policy.md)); without a policy, reports
  stay on 0.1.4 (0.2.0 for journal captures). What stays reserved
  is the full exposure-records rendering in
  [exposure coverage](exposure-coverage.md): no report version carries
  exposure records yet — readers find them in session.json exposure
  and events.ndjson exposure_fact lines, as the report limitation
  note says. Session and event 0.3.0 are current
  instead of reserved: readers accept them and exposure captures
  produce them (fact lines only for events; legacy records keep
  their versions per record). The [policy reader](exposure-policy.md)
  accepts exposure policies 0.2.0 and 0.1.0. Policy 0.3.0 specifies
  a directional copy cap over a whole capture. No schema number may
  be reused. Schemas of superseded versions stay as published.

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

## Correlation relations (session 0.1.2, report 0.1.1)

The producer splits correlation evidence into three relation
classes (`mapping_release`, `copy_attribution`, `sync_attribution`)
under `quality.correlation.relations`, keeping the aggregate rollup
as the channel body. The rollup is `complete_for_scope` only when
every class is, `not_applicable` only when every class is, else
`partial`, and its reason names every non-complete class in fixed
class order with a bounded summary of their causes.

Relations in a `0.1.1` document are refused whatever the key order,
so the frozen schema needs no new parser. A `0.1.2` document without
relations, like every `0.1.1` document, expands
legacy-conservatively: the aggregate applies to every class, and
analysis keeps its coarse degradation. Only a present relations
object narrows uncertainty to one class: copy-attribution-only loss
preserves proven occupancy, while unknown or lost releases still
withhold it, and a dangling copy reference never excuses a dangling
sync reference.

## Current legacy partial mode

`report --allow-partial` recovers exactly one shape: a final
record that is a clean truncation (the tail classifier says
incomplete and no complete byte already proves it invalid).
Recovery drops the tail, reports through exit 0 with a
partial verdict, and never repairs JSON. A final record
that parses but lacks its
newline, an unterminated tail that is corrupt rather than
truncated, and any interior corruption exit 2 in both modes.

This tail behavior does not verify capture-file integrity. It will not apply
to an altered finalized 0.1.4 capture: that input must fail with exit 2, even
with the partial flag. Unfinalized recovery uses only a verified
checkpoint prefix and returns 4 in normal and strict modes.

## Planned conversion-journal boundary

The planned selector is `record --capability conversion-journal`, with the
same selector on live `top`. Journal-only collection must work without attempt
hooks; an omitted capability keeps the current attempt-only default. Lists
containing existing capabilities preserve their implicit attempt requirement,
including mixed journal/ordinary lists. `--journal-object PATH` is an optional
object override, with normal discovery when absent. An explicitly requested
unavailable journal refuses with exit 3; journal-only `--device` is invalid
(exit 2) because conversion scope is global. The flags ship in current help;
admission of a live journal profile stays planned.

The journal observes admitted `set_memory_decrypted`/`set_memory_encrypted`
requests and native results, preferring fexit arguments/results with bounded
entry/exit window membership. A kprobe fallback needs its own profile and
equivalence evidence. Records describe direction/target, requested pages/bytes,
native result and operation token, with optional observed path label/class.
The shipping wrapper adapter must leave `region` unavailable and `effect`
`request_only` (or `unknown` when evidence is insufficient). Exact journal
field shapes and wire layout need a separate source-admitted schema freeze;
this reservation does not invent that layout.

`--journal-callers` is separately opt-in, requires the journal, and is off by
default: caller status is `disabled` and no stack is collected. When enabled,
resolve at most 16 frames in memory to bounded allowlisted `symbol [module]`
labels. Unresolved/truncated/ambiguous paths stay explicit. Never persist raw
addresses, raw stack frames, symbol offsets, task names, kallsyms dumps,
payloads, keys or memory-content hashes, including diagnostic artifacts.
Capture-file hashes remain allowed. A label describes an observed path,
not proved causal origin. The ordinary channels retain their existing
[metadata allowlist](privacy.md).

Native failures and censored in-flight calls stay distinct. Never net
conversion counts into shared bytes, infer a reverted range or claim a state
union. Ordinary-Linux no-op API calls prove transport only. Quiet rings,
detached links or a global in-flight count alone do not prove a settled window.
Every journal report must name boot/pre-attach, MMIO, kexec/accept and
unobserved-path exclusions. Real SNP I/O and owned conversion/reversion tests
must qualify the exact packaged artifact before a confidential support claim.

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

The source-reviewed provisional journal family is frozen in [conversion journal](conversion-journal.md). Its generated schemas and synthetic fixtures do not admit live collection; the replay reader accepts journal captures.
