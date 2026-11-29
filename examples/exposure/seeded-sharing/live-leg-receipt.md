<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: seeded unexpected sharing

- Exercise build: provisional 0.2.0, source `79110c0`.
  Full tarball sha256:
  `ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`.
  Shipped whole (114-file bundle) to the harness; `bin/memveil`
  hash-verified `02ce1ed2…ea0e2` on receipt. Every command below
  ran from the extracted bundle root on the harness. Below,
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
- Designated harness: `journal-harness-611` (Ubuntu 26.04,
  kernel 7.0.0-43-generic, eligible: 6.11+, BTF present).
- Profile: automatic selection (first validated profile
  passing full identity binding); no `--profile` flag was
  passed on any leg.
- Workload: steady `ping` base (20 pings to gateway 10.0.2.2
  via `ens3` at 0.5 s cadence) plus the BOUND seed stimulus
  at T+5 s after record start (second shell, exit 0):

```
sudo dd if=/dev/vda of=/dev/null bs=64k count=16
```

  one 1 MiB virtio-blk read.
- Execution date: 2026-11-29 (controller-executed on the
  granted `journal-harness-611` lease; guest left clean,
  verified after).

## Leg status

EXECUTED (both legs). The lease check of 2026-11-29 first
returned no grant and this receipt read BLOCKED; the granted
lease then arrived and the controller executed both legs
below on `journal-harness-611`, injecting the bound seed
above. Per-leg scratch capture directory names are shown as
`<...>` placeholders: the execution record redacts them
(`--output ...`), so no directory name here is quoted as
executed.

## Executed carrier leg

Carrier record (ran first on the harness, from the bundle
root):

```
sudo /tmp/mv3317-P/bin/memveil record --output <S1dir> --duration 20
```

with the workload plus the bound seed stimulus above. Record
exit 0 with a finalized capture; the seed `dd` exited 0.

Carrier reports (ran after the record finalized):

```
bin/memveil report --format text <S1dir>
bin/memveil report --format json <S1dir>
bin/memveil report --format markdown <S1dir>
```

Each report exit 0: 0 attempts, ordinary metrics only, no
exposure finding emitted (only the informational finding
note). The seeded sharing finding is unverifiable on the
exercise build, which ships no sharing adapter and no
policy evaluation.

Verdict: PASS. Answer slots: rule `none-fires-on-P`;
caller `unknown`; path the record + seed + report commands
above; evidence exit 0/0 + 0 attempts + no exposure
finding; next-action `finding unverifiable on the exercise
build; seed preserved for a future adapter build`.

## Executed coverage probe

Coverage probe (ran last on the harness, from the bundle
root; capability probes are layout-independent):

```
sudo <bundle-root>/bin/memveil record --capability dma-paths --output <S1x> --duration 20
```

Exit 2 with the exact typed refusal on stderr and no capture
directory created:

```
memveil record: unknown capability: dma-paths; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

Verdict: PASS. Answer slots: rule
`refused:unknown-capability`; caller `unknown`; path the
probe command above; evidence exit 2 + the exact stderr line
+ output absent; next-action `finding unverifiable; the
seeded violation shape applies to a future build only`.

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
