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
under `examples/exposure/`; this narrative ties them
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
  (Ubuntu 26.04, kernel 7.0.0-43-generic, eligible: 6.11+)
  for the positive legs, and `journal-harness-01` (Ubuntu
  24.04.5, kernel 6.8.0-147-generic, below floor) for the
  typed floor refusal. No other machine is an applicable
  cell.
- A granted lease per harness. Ten live legs plus two
  held-out workloads were executed on 2026-11-29
  on the granted leases (guests left clean,
  verified after). Exact commands, workload bindings, exit
  codes, outputs, hashes, and kernel and profile
  identities are pinned per case in its live-leg receipt.
  Every `record` command below runs from the extracted
  bundle root of the unpacked build — the bundle root is
  required, not the bare binary alone (see
  `examples/exposure/pre-attach-baseline/README.md`).
  Below, `<bundle-root>` is that extracted bundle root
  directory; privileged commands use the absolute binary
  path so each command reproduces regardless of the
  reader's
  working directory — relative `sudo bin/memveil …`
  also works when run from the bundle root (both forms
  verified live). The exercise tarball extracts to a
  nested `memveil-0.2.0/` top directory: `cd` into it
  (or strip that level on extraction) — that directory,
  the one directly containing `bin/`, is `<bundle-root>`.

End-to-end means `record` then `report` in text, JSON,
and Markdown. Profile selection is automatic (no
`--profile` flag): the first validated profile passing
full identity binding wins, and the receipt pins the
printed decision.

## Path A: the healthy exercise

Case: `examples/exposure/healthy-sharing/README.md`.
Record a 20 s steady window on `journal-harness-611`:

```
sudo <bundle-root>/bin/memveil record --output /tmp/exp-healthy --duration 20
```

Workload from a second shell (bind the gateway address
on the harness at execution):

```
ping -i 0.5 -c 30 <default-gateway-ip>
```

Report the capture three ways:

```
bin/memveil report --format text /tmp/exp-healthy
bin/memveil report --format json /tmp/exp-healthy
bin/memveil report --format markdown /tmp/exp-healthy
```

Pre-registered expectation: record exit 0 with a finalized
capture; each report exit 0 with counts as observed and
detail loss 0; zero violation-like output lines. A quiet
window with zero attempts is honest (covered and quiet);
only missing coverage is unknown.

Observed (2026-11-29, `journal-harness-611`): record exit 0
with a finalized capture (30/30 pings to gateway 10.0.2.2
via `ens3`); each report exit 0 with 0 attempts, verdict
`partial_known_loss`, detail loss 0, and zero
violation-like output lines (only the informational
`CAPTURE_INCOMPLETE` note); capture hashes events
`61b956b1…`, session `89f284db…`. Match: yes. Then probe
the sharing-coverage request (from the bundle root):

```
sudo <bundle-root>/bin/memveil record --capability dma-paths --output /tmp/exp-healthy-x --duration 20
```

Observed (2026-11-29): exit 2 with the typed refusal and no capture
directory:

```
memveil record: unknown capability: dma-paths; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

Match: yes. Note: current builds parse planned ids and
refuse channel-less instead (exit 3, `capability dma-paths
has no record channel` plus `code: no-record-channel`);
that shape is verified offline, not on this live leg.
Fill the healthy answer sheet; the grader
holds the independent expected answers.

## Path B: the seeded-finding exercise

Cases: `examples/exposure/seeded-sharing/README.md`
and `examples/exposure/cleanup-quarantine/README.md`.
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
handling.

Observed (2026-11-29, `journal-harness-611`): seeded
sharing ran with the bound seed `sudo dd if=/dev/vda
of=/dev/null bs=64k count=16` (1 MiB virtio-blk read,
exit 0) at T+5 s — record exit 0, each report exit 0 with
0 attempts and no exposure finding; the `dma-paths` probe
exit 2 with the exact typed refusal and no capture
directory. Cleanup ran with the bound stimulus `exec
9<bin; exec 10<bin; exec 9<&-` (descriptor 10 held across
window close, released after) — record exit 0, each
report exit 0 with 0 `violates`/`conforms` lines; the
`object-lifetimes` probe exit 2 with the exact typed
refusal and no capture directory. Match: yes, both cases.
Each case README carries its exact commands, policy,
answer sheet, and receipt.

## Baseline and incomplete legs

Case: `examples/exposure/pre-attach-baseline/README.md`.
On `journal-harness-611`, the baseline-coverage probe
refuses before any collection:

```
sudo <bundle-root>/bin/memveil record --capability census --output /tmp/exp-baseline --duration 10
```

Observed (2026-11-29, `journal-harness-611`): exit 2 with
the typed unknown-capability refusal and no capture
directory; no baseline is produced and no retroactive
sharing claim is made. On `journal-harness-01`, the
journal baseline attempt refuses at the kernel gate (from
the bundle root — required for the floor branch):

```
sudo <bundle-root>/bin/memveil record --capability conversion-journal --output /tmp/exp-baseline-j --duration 10
```

Observed (2026-11-29, `journal-harness-01`): exit 3 with
the frozen code line and the fix line naming the 6.11
floor (release bound at execution to 6.8.0-147-generic);
no capture directory, nothing attached, nothing
finalized:

```
memveil record: journal_profile_not_admitted
memveil record: fix: capability conversion-journal needs kernel 6.11+ (this kernel: 6.8.0-147-generic)
```

Case: `examples/exposure/incomplete-observation/README.md`.
The carrier reports normally (exit 0, partial verdict)
and under `--strict`:

```
bin/memveil report --strict /tmp/exp-incomplete
```

Observed for the fresh capture (2026-11-29,
`journal-harness-611`): carrier record exit 0, normal
report exit 0 with a partial verdict, strict report exit
4 — incomplete evidence never conforms; the
`exposure-context` probe exit 2 with the exact typed
refusal and no capture directory. Match: yes. Also
executed offline (exercise build, unprivileged build-host
check, not a lease leg): strict reports over both held
captures exit 4 with `partial_unknown_loss` verdicts (30
and 208 delivered events); conversion and region rows
render `unavailable` with reasons, never zero.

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

Fresh ordinary numbers (2026-11-29,
`journal-harness-611`, alongside the held-capture numbers
above): healthy carrier 0 attempts, verdict
`partial_known_loss`, detail loss 0 (events `61b956b1…`,
session `89f284db…`); seeded carrier 0 attempts with the
bound 1 MiB stimulus; cleanup carrier 0
`violates`/`conforms` lines; incomplete-observation
carrier partial verdict with strict exit 4; two further
healthy workloads — 60 s with 200 pings plus 1 MiB disk
I/O, and a 20 s idle window — each 0 attempts and 0
`violates`/`conforms` lines. No exposure finding was
emitted anywhere on the exercise build (only the
informational note). There is no fresh ledger side for
these legs (no ledger instrumentation ran alongside
them), so no fresh agreement ratio is claimed and no
baseline numbers are invented: the held-capture
comparison above stays the only ledger agreement on
record.

## Grading and limits

Grade the five answer sheets against the independent
expected answers: correct rule (or typed refusal),
caller or `unknown`, exact path, evidence, and
next-action per executed leg; zero false violations in
the named healthy cases (0 across the healthy carrier
plus both further healthy workloads); no false
conformity in missing-coverage cases (strict exit 4 on
the fresh incomplete-observation capture plus both held
captures). Ten live legs plus two held-out workloads
were executed; the
confidential variants stay unattempted with the blocker
named. Ordinary evidence from this exercise never
qualifies a confidential claim — the executed ordinary
outputs above are still ordinary outputs, and nothing
about their exactness promotes them — and nothing here
is a population-wide accuracy claim.
