<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Operator answer sheet: pre-attach baseline

Fill one row per executed leg. Leave every slot blank until
its leg has actually run; a blocked leg stays blank with
the blocker named. The exercise grader holds the
independent expected answers. Pass rules below are
pre-registered criteria, not results.

Provenance: sibling `README.md` (exercise build, harness,
and receipt date) and `live-leg-receipt.md` (lease record). Exercise build
tarball sha256
`ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`,
source `79110c0`.

## Baseline-probe leg (eligible harness)

- rule:
- caller (or `unknown`):
- path (exact command run):
- evidence (exit code, exact stderr, output presence):
- next-action:

Pass rule: exit 2 with the pre-registered typed refusal
(see `README.md`); no capture directory created; no
baseline claimed.

## Floor leg (below-floor harness)

- rule:
- caller (or `unknown`):
- path (exact command run):
- evidence (exit code, exact stderr lines, output presence):
- next-action:

Pass rule: exit 3 with the frozen code line and the fix
line naming the 6.11 floor (see `README.md`); no capture
directory created; nothing attached; nothing finalized.

## Grading note

This sheet checks one named missing-baseline scenario,
not population-wide accuracy. A refused baseline
produces no inventory: any sharing total invented for
the pre-attach window fails.
