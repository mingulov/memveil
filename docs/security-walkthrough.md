<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Security exercise walkthrough (ordinary, provisional build)

> Confusion-risk banner: ordinary operator exercise on a
> provisional build. Ordinary evidence never qualifies a
> confidential-guest claim. This walkthrough contains no
> confidential example; every confidential-shaped variant
> is unattempted. Coverage requests the exercise build
> cannot serve refuse with typed errors — a refusal is
> the correct answer, never a finding.

This is one end-to-end exercise, not a counter
collection: prepare the build, walk the healthy path,
walk the seeded-finding path, run the baseline and
incomplete legs, compare against the guest ledger, and
grade five answer sheets. The five worked cases live
under `../examples/exposure/`; this narrative ties them
into a single operator session.

This exercise is not a population-wide accuracy claim:
it checks five named scenarios against independent
pre-registered expectations. Pass or fail is per leg,
by exact exit, stderr, and number agreement.

## What you need

- The provisional 0.2.0 exercise build (tarball sha256
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`,
  source `79110c0`), unpacked on each harness.
- The designated harnesses: `journal-harness-611`
  (Ubuntu 26.04, kernel 7.0.0-43, eligible: 6.11+) for
  the positive legs, and `journal-harness-01` (Ubuntu
  24.04.5, kernel 6.8.0-147, below floor) for the typed
  floor refusal. No other machine is an applicable
  cell.
- A granted lease per harness. Lease status, exact
  commands, workload bindings, and kernel and profile
  identities are pinned per case in its live-leg
  receipt; at the time of writing every live leg is
  BLOCKED (leases not granted, no capture taken).

End-to-end means `record` then `report` in text, JSON,
and Markdown. Profile selection is automatic (no
`--profile` flag): the first validated profile passing
full identity binding wins, and the receipt pins the
printed decision.

## Path A: the healthy exercise

Case: `../examples/exposure/healthy-sharing/README.md`.
Record a 20 s steady window on `journal-harness-611`:

```
sudo bin/memveil record --output /tmp/exp-healthy --duration 20
```

Workload from a second shell (bind the gateway address
on the harness at execution):

```
ping -i 0.2 -c 100 <default-gateway-ip>
```

Report the capture three ways:

```
bin/memveil report --format text /tmp/exp-healthy
bin/memveil report --format json /tmp/exp-healthy
bin/memveil report --format markdown /tmp/exp-healthy
```

Pre-registered expectation (not yet observed): record
exit 0 with a finalized capture; each report exit 0
with counts as observed and detail loss 0; zero
violation-like output lines. A quiet window with zero
attempts is honest (covered and quiet); only missing
coverage is unknown. Then probe the sharing-coverage
request:

```
sudo bin/memveil record --capability dma-paths --output /tmp/exp-healthy-x --duration 20
```

Pre-registered: exit 2 with the typed refusal and no
capture directory:

```
memveil record: unknown capability: dma-paths; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

Fill the healthy answer sheet; the grader holds the
independent expected answers.

## Path B: the seeded-finding exercise

Cases: `../examples/exposure/seeded-sharing/README.md`
and `../examples/exposure/cleanup-quarantine/README.md`.
Same carrier shape as Path A, plus exactly one seeded
stimulus per case: one extra burst from an undeclared
source at T+5 s (seeded sharing), and a two-reference
retain with one release before close (cleanup). The
stimuli are ordinary traffic; the sharing and lifecycle
findings they stand in for are unverifiable on the
exercise build, which ships no sharing or lifetime
adapter and no policy evaluation. The correct seeded
answer is the refusal evidence plus `finding
unverifiable` — an invented violation fails — with safe
quarantine (hold the retained object out of findings
pending review, never silently drop it) as the cleanup
handling. Each case README carries its exact commands,
policy, answer sheet, and receipt.

## Baseline and incomplete legs

Case: `../examples/exposure/pre-attach-baseline/README.md`.
On `journal-harness-611`, the baseline-coverage probe
refuses before any collection:

```
sudo bin/memveil record --capability census --output /tmp/exp-baseline --duration 10
```

Pre-registered: exit 2 with the typed unknown-capability
refusal; no baseline is produced and no retroactive
sharing claim is made. On `journal-harness-01`, the
journal baseline attempt refuses at the kernel gate:

```
sudo bin/memveil record --capability conversion-journal --output /tmp/exp-baseline-j --duration 10
```

Pre-registered: exit 3 with the frozen code line and the
fix line naming the 6.11 floor (the parenthesized
release binds at execution); no capture directory,
nothing attached, nothing finalized:

```
memveil record: journal_profile_not_admitted
memveil record: fix: capability conversion-journal needs kernel 6.11+ (this kernel: 6.8.0-147)
```

Case: `../examples/exposure/incomplete-observation/README.md`.
The carrier reports normally (exit 0, partial verdict)
and under `--strict`:

```
bin/memveil report --strict /tmp/exp-incomplete
```

Pre-registered for a fresh capture: exit 4 — incomplete
evidence never conforms. Executed offline (exercise
build, unprivileged build-host check, not a lease leg):
strict reports over both held captures exit 4 with
`partial_unknown_loss` verdicts (30 and 208 delivered
events); conversion and region rows render
`unavailable` with reasons, never zero.

## Native-ledger comparison

The guest-side ledger already kept by the held
three-channel example is the independent side; a fresh
render of that held capture with the exercise build is
the operator side. Both sides below are real numbers,
not a benchmark.

Ledger side (held oracle logs, read-only): oracle phase
2 operations (4,096 plus 1,024 bytes) with 2 releases;
fail phase 4 operations (512 and 1,024 bytes ok, one
outer failure with a healthy 2,048-byte inner copy, one
4,096-byte held-open release). The example pins exact
agreement: oracle slice 2 operations and 20 events,
fail slice 5 maps, 5 unmaps, 8 syncs, 8 copies, and 5
attempts, 208 lifetimes paired with 0 open.

Operator side (fresh `report` render of the held
capture): 208 attempts (7 on `d000001`, 201 on
`d000002`), 35,002 original-to-bounce and 24,784
bounce-to-original bytes over 412 copies, 208 completed
lifetimes (mean 48,937,130 ns, min 6,903, max
10,026,248,707), peak live observed allocation 5,120
bytes, detail loss 0, verdict `partial_unknown_loss`.

Added interpretation over the raw ledger: opaque
mapping generations with lineage (208 distinct, 0
unassigned), exact completed-lifetime distribution,
per-device grouping, independent quality per channel,
and correlation discipline (412 unpaired copies and
613 unpaired syncs stay out of attribution while their
byte facts persist). Counts never become verdicts
about the guest.

## Grading and limits

Grade the five answer sheets against the independent
expected answers: correct rule (or typed refusal),
caller or `unknown`, exact path, evidence, and
next-action per executed leg; zero false violations in
the named healthy cases; no false conformity in
missing-coverage cases. Blocked legs stay blank with
the blocker named. Ordinary evidence from this
exercise never qualifies a confidential claim, and
nothing here is a population-wide accuracy claim.
