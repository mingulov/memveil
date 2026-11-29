<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: pre-attach baseline (ordinary exercise)

> Confusion-risk banner: ordinary exercise on a provisional
> build. Ordinary evidence never qualifies a
> confidential-guest claim. No confidential example exists
> here; every confidential-shaped variant is unattempted
> (see `live-leg-receipt.md`).

Provenance: provisional 0.2.0 exercise build (tarball sha256
`ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`,
source `79110c0`); designated harnesses `journal-harness-611`
(Ubuntu 26.04, kernel 7.0.0-43-generic, eligible: 6.11+)
for the baseline-coverage probe and `journal-harness-01`
(Ubuntu 24.04.5, kernel 6.8.0-147-generic, below floor) for
the typed floor refusal; status EXECUTED
(controller-executed 2026-11-29 on the granted leases) —
see `live-leg-receipt.md`; receipt date 2026-11-29.

An honest late-attach baseline: the operator probes the
baseline-coverage request on the eligible harness and
attempts the journal baseline on the below-floor
harness. Both legs refuse on the exercise build — the
first because no baseline adapter ships, the second
because the kernel is below the 6.11 floor — so no
baseline is produced and no retroactive sharing claim is
made. The correct answer is the pair of typed refusals.

## Files

- `policy.json` — authored baseline-scope policy for the
  case (`baseline-declared-scope` over inventory records).
  Offline text; nothing on the exercise build evaluates
  it.
- `answer-template.md` — blank operator answer sheet (rule,
  caller, path, evidence, next-action slots).
- `live-leg-receipt.md` — lease record, exact executed
  commands, workload, kernels, profile rule, exit codes,
  outputs, and the PASS verdict per leg.

Reviewed before inclusion: procedure and policy text only;
no capture bytes, no guest identifiers, no payloads, keys,
raw addresses, full command lines beyond the documented
exercise commands, or host identifiers.

## Try it

Ran on the granted leases (see `live-leg-receipt.md` for
the executed record). From the extracted bundle root of
the unpacked exercise build, with no `--profile` flag
(the first validated profile passing full identity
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

Bundle-root layout requirement (learned live): the
journal request resolves profiles from the binary path,
so a bare `bin/memveil` copied alone to a scratch
directory refuses with the discovery branch (`candidate
profile unavailable`, branch 1) instead of the floor
branch — observed once on the below-floor harness, then
superseded by rerunning from the extracted bundle root,
which refuses with the floor branch exactly as
pre-registered. Run every `record` command below from the
bundle root. The `unknown capability` probes are
unaffected (the capability check precedes discovery).

On `journal-harness-611`, probe the baseline-coverage
request (no workload needed: the request refuses before
any collection):

```
sudo <bundle-root>/bin/memveil record --capability census --output /tmp/exp-baseline --duration 10
```

On `journal-harness-01`, attempt the journal baseline
(same no-workload note; the kernel gate fires first):

```
sudo <bundle-root>/bin/memveil record --capability conversion-journal --output /tmp/exp-baseline-j --duration 10
```

## Expected

Expected (pre-registered). The eligible-harness probe
exits 2 with the typed refusal below and creates no
capture directory. The below-floor attempt exits 3 with
the frozen code line plus the fix line (the parenthesized
kernel release binds at execution; pre-registered from
the harness inventory as 6.8.0-147); it creates no
capture directory, attaches nothing, and finalizes
nothing.

Observed (2026-11-29, `journal-harness-611` +
`journal-harness-01`): the probe exit 2 with:

```
memveil record: unknown capability: census; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

and no capture directory. The below-floor attempt exit 3
with the release bound to 6.8.0-147-generic:

```
memveil record: journal_profile_not_admitted
memveil record: fix: capability conversion-journal needs kernel 6.11+ (this kernel: 6.8.0-147-generic)
```

with no capture directory, nothing attached, and nothing
finalized.

Match: yes. Record the five answer slots per leg in
`answer-template.md`; the exercise grader holds the
independent expected answers. Absence of a baseline is
not a zero-sharing claim.

See also: `../README.md`,
`../../../docs/security-walkthrough.md`.
