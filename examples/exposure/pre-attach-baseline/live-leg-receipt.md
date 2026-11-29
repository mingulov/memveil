<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: pre-attach baseline

- Exercise build: provisional 0.2.0, source `79110c0`.
  Full tarball sha256:
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`.
- Designated harnesses: `journal-harness-611` (Ubuntu
  26.04, kernel 7.0.0-43, eligible: 6.11+) for the
  baseline probe; `journal-harness-01` (Ubuntu 24.04.5,
  kernel 6.8.0-147, below floor) for the floor leg.
- Profile: automatic selection (first validated profile
  passing full identity binding); decision pinned here at
  execution. Not yet bound (both legs refuse before any
  profile binds).
- Workload: none (both requests refuse before collection).
- Receipt date: 2026-11-29.

## Leg status

BLOCKED (both legs). Lease check 2026-11-29 (single
check): no grant in hand for `journal-harness-611` or
`journal-harness-01` (no lease grant present; no SSH
attempted, no provisioning, no access request). No
capture taken; no command below has run.

## Exact blocked commands

Baseline probe (runs on `journal-harness-611`):

```
sudo bin/memveil record --capability census --output /tmp/exp-baseline --duration 10
```

Floor leg (runs on `journal-harness-01`):

```
sudo bin/memveil record --capability conversion-journal --output /tmp/exp-baseline-j --duration 10
```

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
