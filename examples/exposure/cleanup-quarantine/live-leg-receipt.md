<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: owned cleanup violation and safe quarantine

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
- Workload: three-channel carrier with the BOUND retain/release
  stimulus (second shell during the window):

```
exec 9<bin
exec 10<bin
exec 9<&-
```

  file descriptor 10 held across window close, released after
  (verified via /proc/self/fd).
- Execution date: 2026-11-29 (controller-executed on the
  granted `journal-harness-611` lease; guest left clean,
  verified after).

## Leg status

EXECUTED (both legs). The lease check of 2026-11-29 first
returned no grant and this receipt read BLOCKED; the granted
lease then arrived and the controller executed both legs
below on `journal-harness-611`, running the bound stimulus
above. Per-leg scratch capture directory names are shown as
`<...>` placeholders: the execution record redacts them
(`--output ...`), so no directory name here is quoted as
executed.

## Executed carrier leg

Carrier record (ran first on the harness, from the bundle
root; the channel list has no spaces):

```
sudo /tmp/mv3317-P/bin/memveil record --capability attempt-trace,mapping-lifecycle,copy-actual --output <C1dir> --duration 60
```

with the bound retain/release stimulus above. Record exit 0
with a finalized capture.

Carrier reports (ran after the record finalized):

```
bin/memveil report --format text <C1dir>
bin/memveil report --format json <C1dir>
bin/memveil report --format markdown <C1dir>
```

Each report exit 0 with ordinary metrics only and 0
`violates`/`conforms` lines: no lifecycle finding on the
exercise build, which ships no lifetime adapter and no
policy evaluation. Related DMA events are not expected (no
DMA is involved).

Verdict: PASS. Answer slots: rule `none-fires-on-P`;
caller `unknown`; path the record + stimulus + report
commands above; evidence exit 0/0 + 0 `violates`/`conforms`
lines; next-action `finding unverifiable on the exercise
build; safe quarantine holds the retained object out of
findings pending review, never silently dropped`.

## Executed coverage probe

Coverage probe (ran last on the harness, from the bundle
root; capability probes are layout-independent):

```
sudo <bundle-root>/bin/memveil record --capability object-lifetimes --output <C1x> --duration 20
```

Exit 2 with the exact typed refusal on stderr and no capture
directory created:

```
memveil record: unknown capability: object-lifetimes; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

Verdict: PASS. Answer slots: rule
`refused:unknown-capability`; caller `unknown`; path the
probe command above; evidence exit 2 + the exact stderr line
+ output absent; next-action `finding unverifiable; the
lifecycle violation shape applies to a future build only`.

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
