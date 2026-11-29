<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: owned cleanup violation and safe quarantine

- Exercise build: provisional 0.2.0, source `79110c0`.
  Full tarball sha256:
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`.
- Designated harness: `journal-harness-611` (Ubuntu 26.04,
  kernel 7.0.0-43, eligible: 6.11+).
- Profile: automatic selection (first validated profile
  passing full identity binding); decision pinned here at
  execution. Not yet bound.
- Workload: three-channel carrier with the two-reference
  retain/release stimulus (see `README.md`); stimulus
  log pinned here at execution. Not yet bound.
- Receipt date: 2026-11-29.

## Leg status

BLOCKED. Lease check 2026-11-29 (single check): no grant
in hand for `journal-harness-611` (no lease grant
present; no SSH attempted, no provisioning, no access
request). No capture taken; the stimulus never ran; no
command below has run.

## Exact blocked commands

Carrier record (runs first on the harness; the channel
list has no spaces):

```
sudo bin/memveil record --capability attempt-trace,mapping-lifecycle,copy-actual --output /tmp/exp-cleanup --duration 60
```

Stimulus (second shell during that window; each step
logged with its clock time):

```
head -c 1048576 /dev/urandom > /dev/shm/exp-quarantine
exec 9</dev/shm/exp-quarantine
exec 10</dev/shm/exp-quarantine
exec 9<&-
exec 10<&-
```

Carrier reports (run after the record finalizes):

```
bin/memveil report --format text /tmp/exp-cleanup
bin/memveil report --format json /tmp/exp-cleanup
bin/memveil report --format markdown /tmp/exp-cleanup
```

Coverage probe (runs last on the harness):

```
sudo bin/memveil record --capability object-lifetimes --output /tmp/exp-cleanup-x --duration 20
```

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
