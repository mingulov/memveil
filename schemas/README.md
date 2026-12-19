<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# External schema notes

**Observation reports (0.4.0).** When ordinary report JSON carries exposure
evidence, it uses [report-v0.4.0.schema.json](report-v0.4.0.schema.json).
The capture-wide `observations` block reports source windows and five
independent quality channels, measured baseline/close sample values,
and counts of retained facts and object generations. A present `"0"` is
measured zero; an absent counter is not zero. Unknown loss stays null.
Ranges are monotonic within each session, not a cross-run wall clock.
Device filtering does not narrow capture-wide measurements. The original
records remain in the capture. Source and profile labels are visible;
raw object tokens and offsets are not exported by this summary. Policy results remain separate from observation completeness.
Ordinary reports without exposure still use 0.1.4; journal uses 0.2.0.


These are self-contained JSON Schema Draft 2020-12 **producer contracts**;
validation never fetches references from the network. The product implements
only the exact reader versions listed in [format compatibility](../docs/format-compatibility.md).
Schema availability alone does not imply a shipping event source or a runtime
reader. Families version independently of the product and BPF wire version.

| Family | Current output | Retained contracts | Readable, not produced | Reserved, not implemented |
| --- | --- | --- | --- | --- |
| Session | 0.1.4 (0.1.5 with a nameless filter; 0.3.x exposure) | 0.1.1, 0.1.2, 0.1.3 (accepted inputs) | 0.2.0 journal | None |
| Event | 0.1.2 (0.3.0 exposure fact lines) | 0.1.1 (accepted input) | 0.2.0 journal | None |
| Report | 0.1.4 (ordinary), 0.2.0 (journal), 0.3.0 (policy only), 0.4.0 (observation summaries) | 0.1.0, 0.1.1, 0.1.2, 0.1.3 (output reference only) | None (output only) | None (raw exposure records remain in the capture) |
| Profile | 0.1.2 | 0.1.1 (accepted input) | None | None |
| Doctor | 0.1.1 | 0.1.0 (retained schema; no report-input reader) | None | None |
| Receipt | 0.1.0 | None | None | None |
| Policy | 0.3.0 (copy cap), 0.2.0 (exposure policy) | 0.1.0 (accepted exposure input) | None | None |

Never reuse a frozen schema number or modify old schemas to carry new fields.
Session/report 0.1.4 are the current integrity outputs, adding the
committed-byte integrity record, verification result and checkpoint contract
in [capture integrity](../docs/capture-integrity.md); integrity keeps event
0.1.2 unchanged. Session 0.1.5 adds the optional nameless device filter. Session 0.3.4 covers explicitly requested workload boundaries and requires a version-4 metadata commitment; it does not change event records.
The journal's session/event/report 0.2.0 line is readable but not
produced: report/top replay journal captures (no admitted journal
profile), and journal reports emit 0.2.0. Session/event 0.3.0 are
current for the exposure records in
[exposure coverage](../docs/exposure-coverage.md): readers accept
them and exposure captures emit them (fact lines only for
events). Report 0.4.0 carries the observation summary and also the policy results
when a policy was evaluated. Historic 0.3.0 policy report contracts
remain available; raw records are not duplicated by either version.
The [policy reader](../docs/exposure-policy.md) accepts exposure
policies 0.2.0 and 0.1.0. Use [policy 0.3.0](policy-v0.3.0.schema.json)
for one directional copy cap over a whole capture.

Events 0.1.2 adds true-only copy `pool_private` and
`offset_past_allocation` markers. Session 0.1.2 adds optional correlation
relations; 0.1.3 adds an optional record verdict and optional
`drain_completed`/`submit_after_drain` stop keys. Report 0.1.2 adds a required
verdict; 0.1.3 adds `LONG_LIVED_NOT_EVALUATED`. Profile 0.1.2 adds
CO-RE-derived layouts. Doctor 0.1.1 adds the typed platform findings.

## Files and integer representation

A capture directory contains `session.json`, `events.ndjson`, and optionally
`report.json`. Validate each line of the event stream separately. Every
record has a session ID and schema version. The session and report carry an
explicit `synthetic` flag, which must survive every reporting/export path.
Event records inherit that flag from their session; a detached event is not
a complete capture.

All counts, byte lengths, offsets, monotonic nanoseconds and sequence values
use canonical unsigned 64-bit **decimal strings**. No signs, leading zeros,
fractions, scientific notation or JSON-number substitutions are allowed. The
maximum is `18446744073709551615`; JSON Schema checks the representation and
the application must also check the range. Ordinary bounded identifiers such
as CPU/PID numbers, signed API result codes and schema ABI versions are not
this numeric class.

Intermediate sums and interval arithmetic must be checked before conversion
to external fields. Overflow makes a dependent metric unavailable or
terminates that calculation with an explicit diagnostic; it must never wrap,
saturate silently or pass through floating point. Metrics use integral base
units.

A non-integral mean is rounded down to the nearest base unit, with
`aggregation = mean` and the completed `sample_count` retained. Quantiles
use the nearest-rank definition, rank `ceil(p*n)` after ordering valid
completed samples; computed without overflowing `p*n`. Any histogram
approximation must be labeled `measurement = estimated`, identify its
resolution, and retain the completed sample count. Do not manufacture
precision from a histogram.

The initial bounded lifetime histogram uses 65 integer-nanosecond buckets:
bucket 0 contains 0; bucket `b` from 1 through 64 contains
`[2^(b-1), 2^b-1]`. Find the bucket containing nearest rank `ceil(p*n)` and
report its upper edge. Exact mean/count/min/max remain separate metrics.

## Source, environment and quality

`source` identifies the exact hook, backend and semantic profile plus
measurement and correlation strength. `correlation = direct` is direct
within the recorded semantic model, not proof of host access, application
origin, or attestation. A normalized `map_result.return_code = null` is
valid when the underlying allocator returns a buffer identity/failure
sentinel rather than an errno. Do not serialize that address as an error
code. Conversion wrappers with an observable integer status should preserve
it. `copy` means actual executed CPU bytes and therefore requires
`source.measurement = observed`; estimated or derived copy records are
invalid, even when mixed with observed copies. Other event kinds keep
their measurement options.

A capability's `verified` status describes tested **product support**, not
platform security assurance. For live probe-based observations it requires a
tested profile and successful runtime attachment; synthetic fixtures can
describe a fictional successful state only when explicitly marked synthetic.
Unavailable and disabled capabilities remain visible rather than disappearing
from the manifest.

Quality channels are independent: `detail`, `aggregate`, `correlation`,
`baseline`, and `terminal`. Their `loss_count` is null when unobservable,
zero only when measured as zero. The correlation channel carries an
aggregate rollup plus, in session `0.1.2` and report `0.1.1`, an optional
`relations` object splitting that rollup into the `mapping_release`,
`copy_attribution`, and `sync_attribution` classes. Absent relations mean
legacy-conservative expansion: the aggregate applies to every class. The
device catalog preserves resolvable
device labels and driver information behind session-local IDs. Reports copy
that catalog; each metric has `dimensions.device_id` and
`dimensions.pool_id` for machine-readable grouping. Null dimensions mean the
metric's explicitly described global/non-device scope. Unresolved devices
retain their token and an explicit identity status.

`baseline.region_observations` contains actual initial region observations
with provenance. It must be empty when that initial state is unknown; do not
construct a transition to encode a late-attach baseline.

`complete_for_scope` is always relative to the named supported paths and
capture filters. A metric with null value must use measurement
`unavailable`; its coverage and notes explain whether the cause is absent
support, incomplete data or inapplicability. No metric may use a numeric
zero to encode an unknown value.

## Event meanings

| Kind | What its data represents |
|---|---|
| `bounce_attempt` | A covered request reaching the bounce-attempt source, not an allocation result |
| `map_result` | An internal bounce-allocation result, with a generation-specific mapping ID on success |
| `unmap` | A covered release boundary; unmatched identity may remain null |
| `copy` | An observed actual CPU bounce copy; direction is separate from the DMA request direction |
| `sync_request` | A synchronization request, not a substitute for the copy that might follow |
| `transition_result` | A covered conversion API result and requested target state, subject to platform/profile interpretation |
| `pool_sample` | Contemporaneous values for one explicitly identified allocator scope |
| `gap` | A known detail, aggregate, or correlation-quality failure; count can be unknown |
| `marker` | A bounded, sanitized workflow annotation, never arbitrary payload data |
| `counter_snapshot` | A cumulative independent counter reading, with stable identity, reset epoch, device and scope |

Counter snapshots are authoritative only for their explicitly supported
source. Compute a delta between compatible readings within the same epoch; a
reset, absent baseline or unavailable reading prevents a full-window claim.
A counter delta and detailed events describing the same activity are
alternative measurements, not values to add. This lets an offline report
preserve a valid aggregate even when the separate detailed-event channel
lost records.

`operation_id` can identify work before a `mapping_id` exists. A copy inside
allocation may therefore reference the allocation operation with
`mapping_id = null`; correlate it when the result arrives. A failed
allocation must not acquire a successful mapping ID. Never manufacture
mappings or success from attempt events.

Events `0.1.2` adds two true-only `copy` data markers,
`pool_private` and `offset_past_allocation`: each is either
present-and-true or absent, and an explicit false is refused.
`pool_private` proves the allocator toggle saw a private pool;
absent means not proven private, never proven shared.
`offset_past_allocation` proves the hook offset ran past the
allocation end so the full size copied unchecked. Reports
split these markers into their own rows only when observed.

Region references expose opaque session tokens, relative byte offsets,
lengths, an address-space namespace and resolution. `physical_span`
computations require `guest_physical` and a normalization adapter that
actually resolved the identity. The schema does not make a guessed identity
true. `identity_only` and unresolved virtual/IOVA observations cannot
establish a physical interval union. An interval must have positive length
and a checked representable end offset; zero-sized requests may exist
without becoming intervals.

Region identity is the (token, namespace, generation) triple. Both
`transition_result` events and `baseline.region_observations` carry an
optional `generation` member (absent means 1); intervals split and merge
only within one lineage, so a token reused under a new generation never
merges with its earlier lineage.

## Cross-record checks

Schemas alone cannot validate the whole state machine. Readers must also
check: session consistency; increasing normalized sequence IDs; referenced
mapping generations; duplicate successful IDs; release pairing;
operation/result relationships; interval identity and overflow;
status/return-code consistency; source authority; capture filters; synthetic
provenance; and metric/finding references. Preserve legitimate nested
copies that precede their allocation result.

Timestamps need not be strictly ordered across unrelated CPUs. Preserve
documented source ordering and direct correlation rather than sorting
timestamps and assuming causality. For finalized captures, timestamps use
the same monotonic epoch and lie in the half-open declared observation
window `[start_ns, end_ns)`; wall-clock creation time is metadata, not an
ordering source. The window's optional `baseline_start_ns` vouches the
start-cut read that predates readiness: `counter_snapshot` records are
admissible from the baseline, every other record from `start_ns`.

## Size and depth bounds

Enforce bounds before unbounded parsing. An NDJSON event line is limited to
64 KiB (65536 bytes) including its newline; a session or report JSON file is
limited to 16 MiB (16777216 bytes); JSON nesting is limited to depth 64. A
truncated final line may be recovered only in explicit partial-capture mode;
no guessed JSON repair.

## Enforcement split

Strict schema validation is for producers and CI. Three layers share the
work, and each is tested separately:

1. These schema files state the contract in standard Draft 2020-12 for any
   compliant validator and for human review.
2. The legacy mode of `tools/validate-schemas` (Python standard library only) enforces the
   critical subset - canonical integers with range checks, required fields,
   size/depth bounds, session/sequence/window/identity cross-record rules -
   and independently recomputes the fixture's expected report. It validates
   local files only.
3. The product reader (Rust) strictly parses and cross-validates untrusted
   captures at runtime; its bounds and rejection behavior have their own
   tests.

The package validator exercises schemas and selected synthetic invariants
only. It is not a replacement implementation of the reducers, and passing
it does not establish kernel-hook correctness.

Canonical-form strictness beyond JSON Schema: the validator additionally
requires canonical JSON number forms for integer fields (a value such as
`1.0` is rejected even though Draft 2020-12 classifies it as an integer),
rejects duplicate object keys, requires the report's environment and
device catalog to equal the session's, and requires synthetic flags to
agree with the capture mode. These rules keep every reader's
interpretation identical.

### Workload session 0.3.4

Validate [session 0.3.4](session-v0.3.4.schema.json) using a Draft 2020-12
validator with the sibling schema files registered locally; its references
do not need a network. In a source checkout, the optional development
dependency `jsonschema` enables the combined contract check:

```sh
python3 tools/validate-schemas --check-workload CAPTURE_DIR --memveil /path/to/memveil
```

This checks the JSON Schema and runs native finalized replay over those
same session bytes. A successful check confirms the event stream and
metadata commitment verified, not that every source provided evidence or
that the selected workload succeeded. The legacy producer arithmetic
mode intentionally refuses workload sessions. Native `memveil report`
remains usable without Python or any schema validator installed.

## Reconstruction notes

These schemas were reconstructed from the specification's field-meaning
notes after the original companion files proved absent. The following
choices resolve points the notes left open; they are versioned with the
schemas and any incompatible change requires the documented version policy:

- `source.backend` is a bounded free string (examples: `tracepoint`,
  `tracing`, `synthetic`) rather than a closed enum, so new backends do
  not break the major version.
- `source.correlation` is `direct` or `unpaired`. No weaker in-between
  strength is representable in 0.1.0.
- `observer_context.cpu/pid/tgid` are bounded JSON integers, not decimal
  strings, because they are identifiers outside the u64 measurement class.
- `pool_sample.unit` is `bytes` or `unknown`; unknown units disable ratio
  rules. Wider unit vocabularies need a minor version with reader rules.
- `capture.end_reason` enumerates `duration`, `size_limit`, `signal`,
  `error`, and `unknown`; null means the capture was not finalized with a
  recorded reason.
- Report `aggregation` is nullable for metrics (such as unavailable ones)
  where no aggregation applies.
- Mean/quantile/histogram conventions above are part of this contract:
  floor means, nearest-rank quantiles, and the 65-bucket estimated
  histogram with stated resolution and sample count.
