<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: seeded unexpected sharing

- Exercise build: provisional 0.2.0, source `79110c0`.
  Full tarball sha256:
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`.
- Designated harness: `journal-harness-611` (Ubuntu 26.04,
  kernel 7.0.0-43, eligible: 6.11+).
- Profile: automatic selection (first validated profile
  passing full identity binding); decision pinned here at
  execution. Not yet bound.
- Workload: steady `ping` base plus one seeded burst at
  T+5 s (see `README.md`); gateway address bound at
  execution. Not yet bound.
- Receipt date: 2026-11-29.

## Leg status

BLOCKED. Lease check 2026-11-29 (single check): no grant
in hand for `journal-harness-611` (no lease grant
present; no SSH attempted, no provisioning, no access
request). No capture taken; the seed was never injected;
no command below has run.

## Exact blocked commands

Carrier record (runs first on the harness):

```
sudo bin/memveil record --output /tmp/exp-seeded --duration 20
```

Seeded workload (second shell; the burst runs at T+5 s
after record start):

```
ping -i 0.2 -c 100 <default-gateway-ip>
ping -i 0.05 -c 20 <default-gateway-ip>
```

Carrier reports (run after the record finalizes):

```
bin/memveil report --format text /tmp/exp-seeded
bin/memveil report --format json /tmp/exp-seeded
bin/memveil report --format markdown /tmp/exp-seeded
```

Coverage probe (runs last on the harness):

```
sudo bin/memveil record --capability dma-paths --output /tmp/exp-seeded-x --duration 20
```

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
