<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Operator answer sheet: incomplete observation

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

## Carrier leg (record the window, normal plus strict report)

- rule:
- caller (or `unknown`):
- path (exact commands run):
- evidence (exit codes, capture hashes, report numbers):
- next-action:

Pass rule: record exit 0 with a finalized capture; normal
report exit 0 with a partial verdict; strict report exit
4; unavailable rows carry reasons, never zero; no
conformance claimed.

## Coverage-probe leg (context-coverage request)

- rule:
- caller (or `unknown`):
- path (exact command run):
- evidence (exit code, exact stderr, output presence):
- next-action:

Pass rule: exit 2 with the pre-registered typed refusal
(see `README.md`); no capture directory created; no
finding claimed.

## Grading note

This sheet checks one named missing-coverage scenario,
not population-wide accuracy. The strict refusal is the
correct answer: relabeling a partial window as
conforming fails.
