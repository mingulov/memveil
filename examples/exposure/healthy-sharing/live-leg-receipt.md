<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Live-leg receipt: healthy persistent sharing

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
- Workload: steady `ping` base (see `README.md`): 30 pings to
  gateway 10.0.2.2 via `ens3` (virtio-net) at 0.5 s cadence
  during the 20 s window; 30/30 returned.
- Execution date: 2026-11-29 (controller-executed on the
  granted `journal-harness-611` lease; guest left clean,
  verified after).

## Leg status

EXECUTED (both legs). The lease check of 2026-11-29 first
returned no grant and this receipt read BLOCKED; the granted
lease then arrived and the controller executed both legs
below on `journal-harness-611`. Per-leg scratch capture
directory names are shown as `<...>` placeholders: the
execution record redacts them (`--output ...`), so no
directory name here is quoted as executed.

## Executed carrier leg

Carrier record (ran first on the harness, from the bundle
root):

```
sudo /tmp/mv3317-P/bin/memveil record --output <H1dir> --duration 20
```

with the 30-ping workload above from a second shell. Record
exit 0 with a finalized capture. Capture hashes: events
`61b956b1…`, session `89f284db…`.

Carrier reports (ran after the record finalized):

```
bin/memveil report --format text <H1dir>
bin/memveil report --format json <H1dir>
bin/memveil report --format markdown <H1dir>
```

Each report exit 0: 0 attempts, verdict `partial_known_loss`
with detail loss 0, no violation or finding output of any
kind (only the informational `CAPTURE_INCOMPLETE` note). A
quiet covered window with zero attempts is honest; only
missing coverage is unknown.

Verdict: PASS. Answer slots: rule `none-fires`; caller
`unknown`; path the record + three report commands above;
evidence exit 0/0/0/0 + the two capture hashes + 0 attempts
with `partial_known_loss` (loss 0); next-action `compare
against a held-out healthy workload`.

## Executed coverage probe

Coverage probe (ran last on the harness, from the bundle
root; capability probes are layout-independent):

```
sudo <bundle-root>/bin/memveil record --capability dma-paths --output <H1x> --duration 20
```

Exit 2 with the exact typed refusal on stderr and no capture
directory created:

```
memveil record: unknown capability: dma-paths; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, all
```

Verdict: PASS. Answer slots: rule
`refused:unknown-capability`; caller `unknown`; path the
probe command above; evidence exit 2 + the exact stderr line
+ output absent; next-action `dma-paths adapter unshipped
on the exercise build; no finding possible`.

## Confidential variants

Unattempted. No confidential cell was touched, no
confidential example was invented, and no ordinary
output here qualifies a confidential claim.
