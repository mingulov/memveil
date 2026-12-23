<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Format compatibility

Product versions, BPF wire versions, native bridge ABI versions and each
external schema family are independent. The current exact contracts are:

| Family | Accepted input | Current output |
| --- | --- | --- |
| Session | 0.1.6, 0.1.7, 0.2.0 (journal), 0.3.2, 0.3.3, 0.3.4 | 0.1.6 (ordinary), 0.1.7 (nameless filter), 0.2.0 (journal), 0.3.2 (exposure), 0.3.3 (combined), 0.3.4 (opt-in workload boundary) |
| Event | 0.1.1, 0.1.2, 0.2.0 (journal), 0.3.0 | 0.1.1 and 0.1.2 (ordinary lines), 0.2.0 (journal lines), 0.3.0 (exposure-fact lines) |
| Profile | 0.1.3 | Authored profile documents |
| Report | None (output only) | 0.1.4 (ordinary), 0.2.0 (journal), 0.3.0 (policy only), 0.4.0 (exposure observations, optionally with policy) |
| Doctor | None (output only) | 0.1.1 |
| Receipt | 0.1.0 | 0.1.0 |

Every other version is refused with exit 2. Sessions 0.1.1 to 0.1.5, 0.3.0 and
0.3.1 and profiles 0.1.1 and 0.1.2 were accepted up to memveil 0.5.0; use that
version to read such a capture, or record it again.

The runtime constants and the schema pins in `tests/provenance/test_provenance.py` define the implemented set.
A capture's event version is checked per record.

Events 0.1.2 adds true-only copy markers `pool_private` and
`offset_past_allocation`; lines without them stay on 0.1.1. Events 0.3.0 adds
the `exposure_fact` kind, which requires an exposure session.
Every session carries `stop` evidence and the event-integrity record. The
metadata commitment is optional, except that 0.2.0 refuses it and 0.3.4
requires it. Session 0.1.7 adds the `capture.filters.matched` key for filters
recorded without a literal. Session 0.3.2 requires the exposure block (coverage
sources, objects, baseline samples). Session 0.3.3 requires both the journal
and the exposure block, and its stream mixes 0.2.0 journal lines with 0.3.0
fact lines.
Session 0.3.4 is emitted only for an explicitly requested workload boundary.
It requires finalized event integrity and metadata commitment v4, and carries
a versioned local-controller declaration and native timing metadata. Existing
event versions and ordinary, unmarked capture formats do not change.
Sessions 0.3.2 to 0.3.4 also accept the `unverified` platform label on
`mapping-inventory` and `exposure-context` coverage: the guest device node was
not readable by the recording user. It is not a platform cell. This widened
those three formats in place, so the 0.5.0 binary refuses a capture that
carries the label; captures without it are unchanged in both directions.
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

Version 0.5.0 adds workload profiles to the 0.4.0 ordinary-Linux preview. The
journal and real-SNP qualification target stays a later,
unnumbered release. Neither statement is a qualification
receipt. Wider security families moved to the 0.4.0
backlog when 0.3.0's scope froze; they stay separate
from these formats.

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
  0.3.0 for exposure fact lines; other records keep their own
  versions. There is no session 0.3.0 any more.
- The [policy reader](exposure-policy.md) accepts exposure policies
  0.2.0 and 0.1.0. Policy 0.3.0 specifies a directional copy cap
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
class order with a bounded summary of their causes.

A document without relations expands conservatively: the aggregate applies to
every class, and analysis keeps its coarse degradation. Only a present relations
object narrows uncertainty to one class: copy-attribution-only loss
preserves proven occupancy, while unknown or lost releases still
withhold it, and a dangling copy reference never excuses a dangling
sync reference.

## Partial mode

`report --allow-partial` recovers a verified checkpoint prefix when no final
session exists, and returns 4 in normal and strict modes. It changes nothing
for a capture with a final session: a cut, altered or extended event stream
exits 2 with and without the flag.

## Planned conversion-journal boundary

The planned selector is `record --capability conversion-journal`, with the
same selector on live `top`. Journal-only collection must work without attempt
hooks; an omitted capability keeps the current attempt-only default. Lists
containing existing capabilities preserve their implicit attempt requirement,
including mixed journal/ordinary lists. `--journal-object PATH` is an optional
object override, with normal discovery when absent. An explicitly requested
unavailable journal refuses with exit 3; `--device` with any journal selection
is invalid (exit 2) because conversion scope is global. The flags ship in current help;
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
