<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: owned cleanup violation and safe quarantine (ordinary exercise)

> Confusion-risk banner: ordinary exercise on a provisional
> build. Ordinary evidence never qualifies a
> confidential-guest claim. No confidential example exists
> here; every confidential-shaped variant is unattempted
> (see `live-leg-receipt.md`).

Provenance: provisional 0.2.0 exercise build (tarball sha256
`ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`,
source `79110c0`); designated harness `journal-harness-611`
(Ubuntu 26.04, kernel 7.0.0-43, eligible: 6.11+); status
BLOCKED (lease not granted, no capture taken) — see
`live-leg-receipt.md`; receipt date 2026-11-29.

A retained buffer beside a released control: the operator
records a 60 s three-channel window while holding two
references on one ordinary file and releasing only one
before window close, then reports the capture and probes
the lifetime-coverage request. The retain/release shape
is an ordinary analogue; related DMA events are not
expected (no DMA is involved), and the lifecycle finding
is unverifiable on the exercise build (no lifetime
adapter and no policy evaluation ship). The correct
answer records the stimulus log plus the refusal — never
an invented violation — and names safe quarantine (hold
the retained object out of findings pending review, never
silently drop it) as the handling.

## Files

- `policy.json` — authored lifecycle policy for the case
  (`queues-released` obligation: selected objects reach
  `released`). Offline text; nothing on the exercise
  build evaluates it.
- `answer-template.md` — blank operator answer sheet (rule,
  caller, path, evidence, next-action slots).
- `live-leg-receipt.md` — lease record, exact commands,
  workload, kernel, profile rule, and the BLOCKED status
  with its missing prerequisite.

Reviewed before inclusion: procedure and policy text only;
no capture bytes, no guest identifiers, no payloads, keys,
raw addresses, full command lines beyond the documented
exercise commands, or host identifiers.

## Try it

Needs the granted `journal-harness-611` lease; every
command below is BLOCKED until then (see
`live-leg-receipt.md`). From the unpacked exercise build
on the harness, with no `--profile` flag (the first
validated profile passing full identity binding wins; the
receipt pins the printed profile decision). The channel
list has no spaces (splitting is strict):

```
sudo bin/memveil record --capability attempt-trace,mapping-lifecycle,copy-actual --output /tmp/exp-cleanup --duration 60
```

Stimulus from a second shell during that window (two
references, one released before close; log each step
with its clock time):

```
head -c 1048576 /dev/urandom > /dev/shm/exp-quarantine
exec 9</dev/shm/exp-quarantine
exec 10</dev/shm/exp-quarantine
exec 9<&-
exec 10<&-
```

Then report the capture in three formats (no root needed):

```
bin/memveil report --format text /tmp/exp-cleanup
bin/memveil report --format json /tmp/exp-cleanup
bin/memveil report --format markdown /tmp/exp-cleanup
```

Then probe the lifetime-coverage request (same harness):

```
sudo bin/memveil record --capability object-lifetimes --output /tmp/exp-cleanup-x --duration 20
```

## Expected

Pre-registered (not observed — the live legs are blocked):
carrier record exit 0 with a finalized capture; each
report exit 0 with counts as observed (likely quiet:
ordinary file holds are not DMA); zero violation-like
output lines; the coverage probe exits 2 with:

```
memveil record: unknown capability: object-lifetimes; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

and creates no capture directory. Record the five answer
slots in `answer-template.md` with the stimulus log, the
refusal evidence, and safe quarantine as the next-action;
the exercise grader holds the independent expected
answers.

See also: `../README.md`,
`../../../docs/security-walkthrough.md`.
