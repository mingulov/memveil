<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: healthy persistent sharing (ordinary exercise)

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
granted lease) — see `live-leg-receipt.md`; receipt date
2026-11-29.

Steady ordinary traffic with no unexpected sharing: the
operator records a 20 s window and reports it in three
formats, then probes the sharing-coverage request the
exercise build cannot serve yet. On the exercise build the
correct healthy answer is a finalized ordinary capture with
counts as observed, detail loss 0, zero violation-like
output (no finding mechanism ships), and a typed refusal
for the coverage probe.

## Files

- `policy.json` — authored allowlist policy for the case
  (`no-unexpected-queue`, allowlisted-only, one bounded
  exception for the admitted peer). Offline text; nothing
  on the exercise build evaluates it.
- `answer-template.md` — blank operator answer sheet (rule,
  caller, path, evidence, next-action slots).
- `live-leg-receipt.md` — lease record, exact executed
  commands, workload, kernel, profile rule, exit codes,
  outputs, hashes, and the PASS verdict per leg.

Reviewed before inclusion: procedure and policy text only;
no capture bytes, no guest identifiers, no payloads, keys,
raw addresses, full command lines beyond the documented
exercise commands, or host identifiers.

## Try it

Ran on the granted `journal-harness-611` lease (see
`live-leg-receipt.md` for the executed record). From the
extracted bundle root of the unpacked exercise build on
the harness — the bundle root is required, not the bare
binary alone (see `../pre-attach-baseline/README.md`) —
with no `--profile` flag (the first validated profile
passing full identity binding wins). Below,
`<bundle-root>` is that extracted bundle root directory
(`/tmp/mv3317-P` in the executed legs); privileged
commands use the absolute binary path so each command
reproduces regardless of the reader's working directory
— relative `sudo bin/memveil …` also works when run
from the bundle root (both forms verified live). The
exercise tarball extracts to a nested `memveil-0.2.0/`
top directory: `cd` into it (or strip that level on
extraction) — that directory, the one directly
containing `bin/`, is `<bundle-root>`.

```
sudo <bundle-root>/bin/memveil record --output /tmp/exp-healthy --duration 20
```

During that window, run the steady workload from a second
shell (bind the gateway address on the harness at
execution; the receipt pins it):

```
ping -i 0.5 -c 30 <default-gateway-ip>
```

Then report the capture in three formats (no root needed):

```
bin/memveil report --format text /tmp/exp-healthy
bin/memveil report --format json /tmp/exp-healthy
bin/memveil report --format markdown /tmp/exp-healthy
```

Then probe the sharing-coverage request (same harness):

```
sudo <bundle-root>/bin/memveil record --capability dma-paths --output /tmp/exp-healthy-x --duration 20
```

## Expected

Expected (pre-registered): carrier record exit 0 with a
finalized capture; each report exit 0 with counts as
observed and detail loss 0; zero violation-like output
lines; the coverage probe exits 2 with the typed refusal
below and creates no capture directory.

Observed (2026-11-29, `journal-harness-611`): record exit 0
(30/30 pings); each report exit 0 with 0 attempts, verdict
`partial_known_loss`, detail loss 0, and zero
violation-like output lines (only the informational
`CAPTURE_INCOMPLETE` note); capture hashes events
`61b956b1…`, session `89f284db…`; the coverage probe exit 2
with:

```
memveil record: unknown capability: dma-paths; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

and no capture directory.

Match: yes. Record the five answer slots in
`answer-template.md`; the exercise grader holds the
independent expected answers. A quiet window with zero
attempts is honest (covered and quiet); only missing
coverage is unknown.

See also: `../README.md`,
`../../../docs/security-walkthrough.md`.
