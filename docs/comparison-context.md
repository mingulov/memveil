<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Control what changes between runs

Use [profile save and compare](behavior-profile.md) with a separate
experiment ledger. Record the kernel release, device name, driver, runtime
version, settings, concurrency and background activity for each run. Keep
the same input class and workload ID. Inspect the completed work and the
actual measurement interval before interpreting any delta.

This local example uses **synthetic** fixtures. The settings change from
4 KiB to 8 KiB is a declaration for the example. No workload runs.
Use a fresh destination in a private directory.

```sh
EX=examples/copy-profile-050
set -- --workload synthetic-copy --epoch 1 --completed-bytes 1048576 \
  --input-class generated-file --context kernel=6.11 --context device=testdev0 \
  --context driver=synthetic-test --context runtime=demo-v1 \
  --context concurrency=1 --context background=quiet
./bin/memveil profile save "$EX/baseline" --output context-reference \
  "$@" --context settings=4k
./bin/memveil profile compare context-reference "$EX/changed" \
  "$@" --context settings=8k --vary settings --format json
```

The JSON `comparison_context` shows both sets of labels, their
`caller-asserted` provenance and the outcome. The example reports
`declared-variation`. Remove `--vary settings` and it reports
`context-mismatch` on `settings`, with exit 4. Both retained readings
remain visible. Use identical labels and omit `--vary` for a repeat.

- Pass each `--context KEY=ID` once. The seven keys above are the complete
  set. Use 1–128 ASCII letters, digits, underscores, dots or hyphens,
  starting with a letter, digit or underscore. Use short non-sensitive
  labels. Never include a path, command line, payload or secret.
- Use `unknown` when you lack evidence. Missing fields or an unknown value
  on either side prevent numeric comparisons. With `--vary KEY`, exactly
  that key must differ. Duplicate keys, malformed values or an unsupported
  factor in a declared context return 2.
- A captured kernel release or a resolved driver for the named device can
  contradict a declaration. Such conflicts withhold deltas. Absent metadata
  cannot corroborate caller labels. Checking a device label never assigns
  guest-wide work to a particular device.
- A compatible context still needs comparable sources and measurement
  windows. Copy phases require equal exact lengths and equal completion
  uncertainty. A shorter active horizon, ambiguous event timing or loss
  can withhold a result. Read the per-phase reasons. A refusal withholds
  both the delta and the normalized ratio while preserving available raw
  evidence. Selecting an explicit metric keeps the exit tied to that
  metric. State residence remains descriptive.

The reference index carries optional `context`, `context_provenance` and
`context_sha256` fields. The digest covers the canonical index prefix through
the context, including both capture digests. Comparison rechecks the index
against the original capture. This detects accidental edits. Someone who
can rewrite the files can also rewrite the digest.

Older references remain readable. For live captures without context, keep
the raw evidence and save a new reference using known settings. Two
synthetic inputs with no context keep their original illustrative comparison
under `synthetic-context-undeclared`. In that case a legacy `--vary` label
is descriptive only. No pair establishes repeatability or causality.
