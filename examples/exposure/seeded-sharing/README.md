<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: seeded unexpected sharing (ordinary exercise)

> Confusion-risk banner: ordinary exercise on a provisional
> build. Ordinary evidence never qualifies a
> confidential-guest claim. No confidential example exists
> here; every confidential-shaped variant is unattempted
> (see `live-leg-receipt.md`).

Provenance: provisional 0.2.0 exercise build (tarball sha256
`ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`,
source `79110c0`); designated harness `journal-harness-611`
(Ubuntu 26.04, kernel 7.0.0-43-generic, eligible: 6.11+);
status EXECUTED (controller-executed 2026-11-29 on the
granted lease, seed injected) — see `live-leg-receipt.md`;
receipt date 2026-11-29.

One unexpected burst inside an otherwise steady window:
the operator records a 20 s carrier, injects a single
extra burst from an undeclared source at T+5 s, reports
the capture, then probes the sharing-coverage request.
The burst is ordinary traffic; the sharing finding it
stands in for is unverifiable on the exercise build (no
sharing adapter and no policy evaluation ship), so the
correct seeded answer records the refusal plus
`finding unverifiable` — never an invented violation.

## Files

- `policy.json` — authored strict allowlist for the case
  (`no-unexpected-queue` with no exception: the seeded
  burst has no admission). Offline text; nothing on the
  exercise build evaluates it.
- `answer-template.md` — blank operator answer sheet (rule,
  caller, path, evidence, next-action slots).
- `live-leg-receipt.md` — lease record, exact executed
  commands, bound seed stimulus, workload, kernel, profile
  rule, exit codes, outputs, and the PASS verdict per leg.

Reviewed before inclusion: procedure and policy text only;
no capture bytes, no guest identifiers, no payloads, keys,
raw addresses, full command lines beyond the documented
exercise commands, or host identifiers.

## Try it

Ran on the granted `journal-harness-611` lease (see
`live-leg-receipt.md` for the executed record, including
the bound seed stimulus). From the extracted bundle root
of the unpacked exercise build on the harness — the bundle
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
sudo <bundle-root>/bin/memveil record --output /tmp/exp-seeded --duration 20
```

Workload from a second shell (bind the gateway address on
the harness at execution; the receipt pins it): the
steady base below plus exactly one extra burst at T+5 s
after record start, from the undeclared source — the
bound seed stimulus (exit 0):

```
ping -i 0.5 -c 20 <default-gateway-ip>
```

At T+5 s after record start (same second shell):

```
sudo dd if=/dev/vda of=/dev/null bs=64k count=16
```

Then report the capture in three formats (no root needed):

```
bin/memveil report --format text /tmp/exp-seeded
bin/memveil report --format json /tmp/exp-seeded
bin/memveil report --format markdown /tmp/exp-seeded
```

Then probe the sharing-coverage request (same harness):

```
sudo <bundle-root>/bin/memveil record --capability dma-paths --output /tmp/exp-seeded-x --duration 20
```

## Expected

Expected (pre-registered): carrier record exit 0 with a
finalized capture; each report exit 0 with counts as
observed (the burst appears only as ordinary attempts, if
the window bounces at all); zero violation-like output
lines; the coverage probe exits 2 with the typed refusal
below and creates no capture directory.

Observed (2026-11-29, `journal-harness-611`): bound seed
`sudo dd if=/dev/vda of=/dev/null bs=64k count=16` (1 MiB
virtio-blk read, exit 0) at T+5 s; record exit 0; each
report exit 0 with 0 attempts and no exposure finding
(only the informational finding note); the coverage probe
exit 2 with:

```
memveil record: unknown capability: dma-paths; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

and no capture directory.

Match: yes. The seeded finding is unverifiable on the
exercise build: record the five answer slots in
`answer-template.md` with the refusal evidence and
`finding unverifiable` as the next-action; the exercise
grader holds the independent expected answers.

See also: `../README.md`,
`../../../docs/security-walkthrough.md`.
