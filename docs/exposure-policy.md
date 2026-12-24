<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Authored sharing policy

This page describes the policy file format, how it is
evaluated and what `compare` checks. Policy
files are local, written by you and fixed for a run. There
is no learning and no automatic broadening of an
allowlist. `memveil report --policy FILE` evaluates it and
shows per-rule results beside the report. `memveil compare`
reads no policy: it explains metric differences between two
captures.

## Status

Policies are experimental in the 0.x series. Run
`memveil report --policy FILE DIR` to show the result of each
rule beside the report, adding `--strict` to get exit codes
that enforce it. In JSON the results are part of the
exposure report. Refusal codes and reason text are not stable
and may change between 0.x releases; only the verdict
ladder (violates, inconclusive, deviates_known,
conforms, unavailable) and the fail-closed direction are
promised. A proved violation under `--policy --strict`
exits 5; incomplete strict evidence exits 4; recovery
exits 4 in both modes. See [Known limits](#known-limits) before
citing a result.

## Directional CPU copy cap

Use policy 0.3.0 with `report --policy` to cap repeated CPU copy bytes
in one direction. The schema is `schemas/policy-v0.3.0.schema.json`
in the portable bundle and source tree. The DEB and RPM install it under
`/usr/share/memveil/docs/schemas/`.

Try the synthetic rule from the root of the extracted archive.

```sh
EX=examples/copy-profile-050
./bin/memveil report "$EX/changed" --assessment --strict --policy "$EX/policy.json" --format json
```

This example exits 5. The rule allows 4,096 bytes and the capture contains
8,192 bytes from the original buffer to the bounce buffer. Use `baseline`
for equality and exit 0, or `partial` for inconclusive and exit 4. Without
`--strict`, a rendered finalized report exits 0 even for a violation.

One document specifies one rule. Keep `subject_scope` set to `guest-wide`
and `window` to `capture`. Set `direction` to `original_to_bounce` or
`bounce_to_original`, pin the exact copy `profile_id`, and declare
`provenance` as `live` or `synthetic`. Write `max_bytes` as an unsigned
64-bit decimal string without leading zeros. MemVeil sums the selected
executed bytes as a 128-bit integer. Each repeated copy counts again.
Exposure policies limit record counts instead. Mixing
their fields with this rule, using duplicate keys or passing a journal-only
capture causes exit 2.

A checked, finalized capture needs a version 4 commitment covering the
copy capability and matching observed records. The cap uses the half-open
capture window on the guest monotonic clock. A live recording
must have used both copy hooks (entry and exit). The timestamp records
emission. A retained lower bound above the cap proves a violation even
with detail loss. A result at or below the cap needs a verified source,
complete detail and terminal coverage, a settled stop and observed positive
bytes in the chosen direction to conform. A live copy recording is always
partial at its end, so it can only show that the cap was exceeded. A quiet direction, filtered capture, source
mismatch or missing binding leaves the rule inconclusive. The whole report
can still exit 4 under strict checks when a rule conforms.

The rule reason gives the authored scope, profile, direction and cap, with
qualified bytes or the reason they were withheld. The exposure-specific
evidence ID and source lists stay empty for this aggregate. Review the
copy rows in the assessment for the observations. These guest-wide bytes
do not establish device or workload attribution, unique pages, host reads
or a physical state transition.

## File format

An exposure count policy (0.2.0, schema `schemas/policy-v0.2.0.schema.json`
in the source tree) carries schema and version, a policy id, a
subject scope, the platform, one profile for each source, the
required sources, a clock contract, logical-role
bindings, rules and bounded exceptions:

```json
{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "example-snp-virtio",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "sev-snp", "source_profiles": {"dma-virtio-paths": "pinned"}},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {"queue": "snapshot-role-1"},
  "rules": [
    {
      "rule_id": "no-unexpected-queue",
      "selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}
```

Each source belongs to one capability:

| Capability | Sources |
| --- | --- |
| `census` | `sharing-census`, `direct-map-census` |
| `object-lifetimes` | `object-lineage` |
| `dma-paths` | `dma-virtio-paths` |
| `shared-buffers` | `heap-dmabuf-objects` |
| `host-interfaces` | `ghcb-exceptions`, `tdx-conversions`, `tdx-ve-metadata`, `vmbus-channels` |
| `mapping-inventory` | `mapping-inventory-scan` |
| `exposure-context` | `egress-controls` |
| `conversion-journal` | `conversion-requests` |

`source_profiles` names the profile that each source must have
in the capture. Every source in `required_sources` needs an
entry; a policy without one is refused with exit 2. Add an entry
for each other source that a rule covers and that the capture can
have: the `source_id` that the rule selects, all sources of the
capability that it selects, or all sources when it names
neither. Without that entry the rule is inconclusive when the
capture has usable evidence from the source. An exposure policy
without `source_profiles` or with another `schema_version` is
refused with exit 2.

Rules have stable ids, selector AND constraints over
finite enumerated fields and exact labels, a permitted
operation and direction, per-operation or window limits,
and an optional admitted lifecycle obligation. Selector
fields take only the values that the catalog lists; kind,
direction, caller and counter labels cannot be used.
There are no arbitrary
expressions and no unrestricted patterns. All applicable
rules intersect; an exception names one rule, one field,
and the admitted values, and cannot bypass others.
Applied exceptions render as `rule:exception` references;
neither half may contain a colon.

## Evaluation

Duplicate keys, conflicting rules, unknown kinds, an
empty required scope and unresolved selectors can never
produce a vacuous pass. An unknown selector is
inconclusive, never an allowlist match. Known
out-of-allowlist activity inside a closed declared
scope is a violation; activity outside the scope is
shown separately. Result precedence is violates, then
inconclusive, then deviates_known, then conforms, and
an unavailable required source counts as inconclusive.
Known positive findings survive unrelated data loss
with the remaining gaps visible. Hits count toward
limits even when their references cannot fit the
bounded output; those disclose themselves by count in
every arm. Capture validity,
source quality, policy outcome and external trust
context stay separate fields.

The evaluation trusts only what the capture itself proves. It
checks the seal, reads the records and session objects that
belong to that capture, and works out the seal, settlement,
usability, platform and one profile for each source by fixed
rules. It refuses captures that do not fit together and
captures with more than one platform. Sealed means that the
capture's local integrity digest verifies. Settlement needs a
complete terminal with no lost records and a finalized
capture, and the session must have the exposure session
version: an ordinary session with a copied exposure section
evaluates nothing. The policy's scope id names which policy
evaluates the run.
A scope or platform mismatch refuses the whole input. Profiles
are compared for each source with usable evidence that a rule
covers, and for each required source with usable evidence, which
counts for every rule. When the policy or the capture has no
profile for such a source, when its rows disagree, or when the
profiles differ, the rule is blocked: it is inconclusive, or
unavailable when a required source is missing as well, also when
an unexpected record was seen. The reason names the source and
the cause; an inconclusive one also counts the records. Other
rules keep their results, so a violation of another rule still
decides the exit. A source without usable evidence has no profile
to compare: it hides no violation, and a rule that covers it
never passes. With no proved
violation, a clock mismatch is inconclusive (presence is
frame-free, so a matched violation still reports); a required
source without usable evidence is missing, which makes a rule
unavailable unless evidence from the matching sources proves a
violation; a capability selector
whose owning sources are not all required or usable stays
unresolved on the absence path, as does an explicit source
the named capability does not own.
Only a sealed, settled capture with complete usable sources
can conform, and every source the rule reasons over
(required, explicitly selected, capability-implied, or
class-global) additionally needs a complete detail stream:
complete status with known-zero loss over rows covering the
capture window within each observed (subject, phase) group.
Rows never pool time across groups: a handoff split over two
groups, or a group with no in-window observation at all,
fails closed rather than proving absence. Usable-but-lossy
evidence proves presence, never absence, whether the loss is
reported, unknown, or recorded only at session level
(session detail channel, sealed detail gaps); an ordered
nonempty gap wholly outside the capture window blocks
nothing, while a gap that cannot state a span (equal or
reversed endpoints) blocks wherever it sits. Objects the
session itself marks uncertain stay out of verdicts the same
way. An evaluation without any rule result is inconclusive.
A rule that no record matches can conform, when its sources are
complete. (The snapshot verdict answers another question,
whether the collection ran, not whether the policy holds.) Results keep absent and lossy sources in
separate fields: `missing_sources` names required sources
without usable evidence, while `detail_gaps` names sources
the rule reasons over whose detail stream is incomplete. A
proved violation carries both, and reasons narrate both.
Every emitted result re-validates before
return, so even a mutated policy cannot smuggle out an
invalid result.

## Exits

Invalid capture, policy, schema or output refuses
without a guessed result. Explicitly requested but
unavailable required collection refuses naming the
missing capability. A recovered unsealed or unsettled
capture stays partial. A valid sealed, settled strict
evaluation with a proved violation reports the violation; without
a violation but with required evidence incomplete it
reports incomplete, never conforming; complete scope
with no violation conforms or explicitly permits a
known deviation. With `report --policy` the exit is 2 for
invalid input, 4 for recovery or incomplete strict evidence, 5
for a proved violation under `--strict`, and 0 otherwise.

## Comparison

`compare` gives a difference for each compatible
metric and a typed reason for each one it refuses. Every requested
metric checks identity, profile, workload, window and
unit compatibility first; incomparable fields refuse
individually with a reason and carry no numeric delta.
Cross-capture selectors use the explicit logical-role
binding of each snapshot, never equal opaque ids.

Run it as `memveil compare LEFT RIGHT --left-role ROLE
--right-role ROLE --left-workload ID --right-workload ID
--left-epoch N --right-epoch N [--metric ID ...]
[--format text|json] [--show-samples]`: each side binds a logical role, a
caller-asserted workload id, and an explicit epoch, and
each requested metric compares over the paired baseline
sample. Compatible metrics carry exact deltas; the rest
refuse per metric with a typed reason and no delta. Each
side must be sealed: sealed means its local integrity
digest verifies. Exit
0 carries exact rows, 2 refuses an invalid request or
capture with no rows, and 4 carries refused rows.

Use `--show-samples` to see each side's literal retained count even when
an unsettled capture bars a delta. It requires a verified session commitment
and exactly one available or partial source row covering the sample. Each
value carries its own unit, capture-relative bounds and quality. The
synthetic marker is the capture’s declaration, not a provenance guarantee.
A retained zero is not a missing value. This option changes neither delta nor exit;
it does not estimate a rate or infer a change between runs.

## Bounds

A policy file is at most 1 MiB with at most 1,024
rules, 64 exceptions per rule, and 64 admitted labels
per exception; identifiers are at most 64 ASCII
characters. See
[exposure coverage](exposure-coverage.md) for the
capabilities a policy can require.

## Worked policies

Five example policies in this file format ship in
`examples/exposure/`: an allowlist with one exception,
a strict allowlist, a lifecycle rule, a baseline rule
and a rule over settings.
Each names the placeholder profile `pinned-at-execution`
for each source; write the capture's profile there before
`report --policy`. With the placeholder no rule can conform
or violate.
See `examples/exposure/README.md`;
each case directory holds its policy beside its page.

## Known limits

- The session block is protected only by an unkeyed digest.
  Verification detects accidental changes; it does not
  authenticate the producer. Keep an independently obtained
  capture hash when citing a result.
- `memveil report --policy POLICY CAPTURE` evaluates scoped
  evidence. A retained positive finding can survive incomplete
  coverage; a claim of absence still requires sealed, settled,
  complete evidence. See `examples/policies/README.md` in the
  unpacked bundle, or
  `/usr/share/memveil/docs/examples/policies/README.md` in a
  DEB or RPM install, for both outcomes from one synthetic
  capture.
- An exposure rule that names neither a source nor a
  capability claims every source; an object-class rule does so
  whenever it names no source. A later MemVeil version with more sources can
  therefore move the same policy from conforms to inconclusive
  or unavailable.
