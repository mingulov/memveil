<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: incomplete observation (ordinary exercise)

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

Missing coverage never conforms: the operator records a
20 s carrier, reports it normally and under `--strict`,
and probes the context-coverage request. The normal
report stays partial by design; the strict report
refuses to conform; the coverage probe refuses as
unknown. The strict behavior below is executed both live
on the fresh capture and offline against the two held
captures (see Expected).

## Files

- `policy.json` — authored context policy for the case
  (`no-unexpected-context` over state records, with a
  second required source that stays missing so the
  evaluation is inconclusive). Offline text; nothing on
  the exercise build evaluates it.
- `answer-template.md` — blank operator answer sheet (rule,
  caller, path, evidence, next-action slots).
- `live-leg-receipt.md` — lease record, exact executed
  commands, workload, kernel, profile rule, exit codes,
  outputs, and the PASS verdict per leg.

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
sudo <bundle-root>/bin/memveil record --output /tmp/exp-incomplete --duration 20
```

Workload from a second shell (bind the gateway address on
the harness at execution; the receipt pins it):

```
ping -i 0.5 -c 20 <default-gateway-ip>
```

Then the normal report plus the strict report (no root
needed):

```
bin/memveil report --format text /tmp/exp-incomplete
bin/memveil report --strict /tmp/exp-incomplete
```

Then probe the context-coverage request (same harness):

```
sudo <bundle-root>/bin/memveil record --capability exposure-context --output /tmp/exp-incomplete-x --duration 20
```

## Expected

Expected (pre-registered): record exit 0 with a finalized
capture; normal report exit 0 with a partial verdict;
strict report exit 4 (incomplete evidence never
conforms); the coverage probe exits 2 with the typed
refusal below and creates no capture directory.

Observed (2026-11-29, `journal-harness-611`): record exit
0; normal report exit 0 with a partial verdict; strict
report exit 4; the coverage probe exit 2 with:

```
memveil record: unknown capability: exposure-context; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

and no capture directory.

Match: yes. Also executed offline (exercise build,
unprivileged build-host check, not a lease leg):
`report --strict` over both held captures exits 4 with
`partial_unknown_loss` verdicts (30 and 208 delivered
events); conversion and region rows render `unavailable`
with reasons, never zero. Record the five answer slots in
`answer-template.md`; the exercise grader holds the
independent expected answers.

See also: `../README.md`,
`../../../docs/security-walkthrough.md`.
