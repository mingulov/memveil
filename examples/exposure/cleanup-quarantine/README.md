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
(Ubuntu 26.04, kernel 7.0.0-43-generic, eligible: 6.11+);
status EXECUTED (2026-11-29 on the
granted lease, stimulus ran) — see `live-leg-receipt.md`;
receipt date 2026-11-29.

A retained buffer beside a released control: the operator
records a 20 s carrier while holding two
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
- `live-leg-receipt.md` — lease record, exact executed
  commands, bound retain/release stimulus, workload,
  kernel, profile rule, exit codes, outputs, and the PASS
  verdict per leg.

Reviewed before inclusion: procedure and policy text only;
no capture bytes, no guest identifiers, no payloads, keys,
raw addresses, full command lines beyond the documented
exercise commands, or host identifiers.

## Try it

Ran on the granted `journal-harness-611` lease (see
`live-leg-receipt.md` for the executed record, including
the bound stimulus). From the extracted bundle root of
the unpacked exercise build on the harness — the bundle
root is required, not the bare binary alone (see
`../pre-attach-baseline/README.md`) — with no `--profile`
flag (the first validated profile passing full identity
binding wins). Below, `<bundle-root>` is that extracted
bundle root directory (`/tmp/mv3317-P` in the executed
legs); privileged commands use the absolute binary path
so each command reproduces regardless of the reader's
working directory — relative `sudo bin/memveil …` also
works when run from the bundle root (both forms verified
live). The exercise tarball extracts to a nested
`memveil-0.2.0/` top directory: `cd` into it (or strip
that level on extraction) — that directory, the one
directly containing `bin/`, is `<bundle-root>`.

```
sudo <bundle-root>/bin/memveil record --output /tmp/exp-cleanup --duration 20
```

Workload from a second shell (bind the gateway address on
the harness at execution; the receipt pins it): the
steady base below, plus the retain/release stimulus
during that window (run from the bundle root; two
references, one released before close, the other held
across window close and released after; log each step
with its clock time):

```
ping -i 0.5 -c 20 <default-gateway-ip>
```

Stimulus (same second shell):

```
exec 9<bin
exec 10<bin
exec 9<&-
```

Descriptor 10 stays open across window close; release it
after the window finalizes:

```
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
sudo <bundle-root>/bin/memveil record --capability object-lifetimes --output /tmp/exp-cleanup-x --duration 20
```

## Expected

Expected (pre-registered): carrier record exit 0 with a
finalized capture; each report exit 0 with counts as
observed (likely quiet: ordinary file holds are not DMA);
zero violation-like output lines; the coverage probe exits
2 with the typed refusal below and creates no capture
directory.

Observed (2026-11-29, `journal-harness-611`): bound
stimulus `exec 9<bin; exec 10<bin; exec 9<&-` (descriptor
10 held across window close, released after); record exit
0; each report exit 0 with 0 `violates`/`conforms` lines;
the coverage probe exit 2 with:

```
memveil record: unknown capability: object-lifetimes; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

and no capture directory.

Match: yes. Record the five answer slots in
`answer-template.md` with the stimulus log, the refusal
evidence, and safe quarantine as the next-action; the
exercise grader holds the independent expected answers.

See also: `../README.md`,
`../../../docs/security-walkthrough.md`.
