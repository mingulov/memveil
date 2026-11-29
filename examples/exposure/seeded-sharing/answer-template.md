<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Operator answer sheet: seeded unexpected sharing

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

## Carrier-plus-seed leg (record with the burst, report it)

- rule:
- caller (or `unknown`):
- path (exact commands run, burst timing):
- evidence (exit codes, capture hashes, report numbers):
- next-action:

Pass rule: record exit 0 with a finalized capture; all
three reports exit 0; zero violation-like output lines;
the seeded finding recorded as `finding unverifiable`
with the refusal evidence attached. An invented
violation fails.

## Coverage-probe leg (sharing-coverage request)

- rule:
- caller (or `unknown`):
- path (exact command run):
- evidence (exit code, exact stderr, output presence):
- next-action:

Pass rule: exit 2 with the pre-registered typed refusal
(see `README.md`); no capture directory created; no
finding claimed.

## Grading note

This sheet checks one named seeded scenario, not
population-wide accuracy. The seed stimulus is ordinary
traffic; only a shipped sharing adapter plus policy
evaluation could turn it into a finding, and neither
ships on the exercise build.
