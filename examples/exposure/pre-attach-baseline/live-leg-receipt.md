<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: pre-attach baseline

- Exercise build: provisional 0.2.0, source `79110c0`.
  Full tarball sha256:
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`.
  Shipped whole (114-file bundle) to both harnesses;
  `bin/memveil` hash-verified `02ce1ed2…ea0e2` on receipt.
  Every command below ran from the extracted bundle root on
  its harness: a bare `bin/memveil` copied alone refuses
  with the discovery branch (`candidate profile
  unavailable`, branch 1) instead of the floor branch, so
  the bundle root is required for the floor leg below. Below,
  `<bundle-root>` is that extracted bundle root directory
  (`/tmp/mv3317-P` in the executed legs); privileged commands
  use the absolute binary path so each command reproduces
  regardless of the reader's working directory — relative
  `sudo bin/memveil …` also works when run from the bundle
  root (both forms verified live). The exercise tarball
  extracts to a nested `memveil-0.2.0/` top directory: `cd`
  into it (or strip that level on extraction) — that
  directory, the one directly containing `bin/`, is
  `<bundle-root>`.
- Designated harnesses: `journal-harness-611` (Ubuntu
  26.04, kernel 7.0.0-43-generic, eligible: 6.11+, BTF
  present) for the baseline probe; `journal-harness-01`
  (Ubuntu 24.04.5, kernel 6.8.0-147-generic, below floor)
  for the floor leg.
- Profile: automatic selection (first validated profile
  passing full identity binding); no `--profile` flag was
  passed on any leg (both legs refuse before any profile
  binds).
- Workload: none (both requests refuse before collection).
- Execution date: 2026-11-29 (controller-executed on the
  granted `journal-harness-611` and `journal-harness-01`
  leases; guests left clean, verified after).

## Leg status

EXECUTED (both legs). The lease check of 2026-11-29 first
returned no grant and this receipt read BLOCKED; the granted
leases then arrived and the controller executed both legs
below, each on its designated harness.

## Executed baseline probe

Baseline probe (ran on `journal-harness-611`, from the
bundle root; capability probes are layout-independent):

```
sudo /tmp/mv3317-P/bin/memveil record --capability census --output <B1dir> --duration 10
```

Exit 2 with the exact typed refusal on stderr and no capture
directory created:

```
memveil record: unknown capability: census; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

No baseline is produced and no retroactive sharing claim is
made.

Verdict: PASS. Answer slots: rule
`refused:unknown-capability`; caller `unknown`; path the
probe command above; evidence exit 2 + the exact stderr line
+ output absent; next-action `census adapter unshipped on
the exercise build`.

## Executed floor leg

Floor leg (ran on `journal-harness-01`, from the bundle
root — required: only from the bundle root does this
harness refuse with the floor branch):

```
sudo <bundle-root>/bin/memveil record --capability conversion-journal --output <B1j> --duration 10
```

Exit 3 with the frozen code line plus the fix line on
stderr (parenthesized kernel release bound at execution to
6.8.0-147-generic); no capture directory created, nothing
attached, nothing finalized:

```
memveil record: journal_profile_not_admitted
memveil record: fix: capability conversion-journal needs kernel 6.11+ (this kernel: 6.8.0-147-generic)
```

Verdict: PASS. Answer slots: rule `refused:floor`; caller
`unknown`; path the floor command above; evidence exit 3 +
both stderr lines verbatim + output absent; next-action the
fix line verbatim.

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
