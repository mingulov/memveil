<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: incomplete observation

- Exercise build: provisional 0.2.0, source `79110c0`.
  Full tarball sha256:
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`.
- Designated harness: `journal-harness-611` (Ubuntu 26.04,
  kernel 7.0.0-43, eligible: 6.11+).
- Profile: automatic selection (first validated profile
  passing full identity binding); decision pinned here at
  execution. Not yet bound.
- Workload: steady `ping` base (see `README.md`); gateway
  address bound at execution. Not yet bound.
- Receipt date: 2026-11-29.

## Leg status

BLOCKED (fresh-capture legs). Lease check 2026-11-29
(single check): no grant in hand for
`journal-harness-611` (no lease grant present; no SSH
attempted, no provisioning, no access request). No fresh
capture taken; no command below has run. The strict
behavior quoted in `README.md` was executed offline
against the two held captures (unprivileged build-host
check, not a lease leg).

## Exact blocked commands

Carrier record (runs first on the harness):

```
sudo bin/memveil record --output /tmp/exp-incomplete --duration 20
```

Carrier reports (run after the record finalizes):

```
bin/memveil report --format text /tmp/exp-incomplete
bin/memveil report --strict /tmp/exp-incomplete
```

Coverage probe (runs last on the harness):

```
sudo bin/memveil record --capability exposure-context --output /tmp/exp-incomplete-x --duration 20
```

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
