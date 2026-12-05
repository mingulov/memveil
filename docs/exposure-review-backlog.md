<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Exposure review backlog

Deferred hardening for the policy evaluator, recorded
at merge time so later work picks it up deliberately.
Every item below fails closed today: no verdict passes
over unobserved, lossy, unknown-loss, unfinalized, or
uncertain evidence, and no reason states a false fact.
Only a false claim or a verdict that fails open blocks
a merge; the items here do not.

## Deferred themes

- Refusal-code parity and order: both entry paths agree
  on refuse versus accept; which of two invalid fields
  reports first is unpinned.
- Reason phrasing: counts, observed facts, and
  uncertainty agree with the verdict; exact wording,
  diagnostic ordering, and truncation format are
  unstable in 0.x.
- Full oracle mirroring: the Python oracle keeps
  independent expected verdicts for critical cases; it
  does not mirror every refusal branch.
- Complexity comments and micro-optimizations: no
  intended workload has a repeatable resource failure;
  comment terms may lag the code.
- Comment and document accuracy: operator-facing
  support and trust claims stay accurate; internal
  comment drift waits.
- Strict test pairing: each critical failure mode is
  exercised through the applicable entry points;
  identical mutations and test names across languages
  are not required.

## Deferred findings

- The gap suffix can omit a required source name behind
  `(+N more)` when many gaps render at once; the
  structured result retains every name.
- The `unavailable` arms omit known within-limit
  records from evidence and reason; the verdict itself
  stays honest.
- The shared oracle scope fold slows down on thousands
  of rows with distinct run contexts; no suite case
  runs at that scale.

## Known limits

- The session block carries an unkeyed digest: a
  hand-edited capture re-verifies, so record capture
  hashes outside the file when each capture is taken.
- No command-line verb calls the evaluator yet; wiring
  it up must keep the sealed-and-settled absence gate
  or the CLI will over-claim.
- Rules with no source dimension claim every source:
  adding catalog sources moves existing policies from
  conforms toward inconclusive or unavailable, which
  cross-version comparison runs will show as change.
