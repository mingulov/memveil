<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Compare synthetic observations offline

These three small captures are **fully synthetic**. Their device, workload, timestamps, profile and counters are fabricated. They do not describe a guest or demonstrate any provider, confidentiality, or security property. They exercise offline comparison only; no privileges or kernel probes are needed.

Each input has a `sharing-census` sample for the `guest-view` scope, with a matching observation window. The authored reference says `pool-used-bytes=0`, the changed input says `4096`, and the missing input intentionally has no value for that metric. Workload and epoch are caller assertions, not claims proved by a capture. The unkeyed integrity checks bind local bytes for this demonstration, not authenticity.

From the extracted bundle or the repository root, using the candidate `memveil` executable:

```sh
EX=examples/observations-compare
memveil compare "$EX/reference" "$EX/changed" \
  --left-role baseline --right-role candidate \
  --left-workload synthetic-demo --right-workload synthetic-demo \
  --left-epoch 1 --right-epoch 1 --metric pool-used-bytes
```

Expected relevant line and exit status:

```text
sharing-census/sample-1/pool-used-bytes compatible compatible 4096 bytes guest-view workload synthetic-demo (caller-asserted)
exit 0
```

You can use the exact row name printed above as the selector: `--metric sharing-census/sample-1/pool-used-bytes`. A bare counter name selects it across matching samples; the three-part name selects only that source and sample. For example, when a capture has separate `direct-map-baseline` and `direct-map-close` samples, a qualified selector can isolate the closing sample. An absent sample gives an unavailable row, not a fallback to the baseline.

For a quiet control, replace `"$EX/changed"` with `"$EX/reference"`: the delta is `0`, exit 0. For a missing observation, use `"$EX/missing"`: the row says `unavailable metric-missing -`, and the command exits 4 rather than treating missing as zero. The inputs intentionally change only the sample value/availability; they are not measurements of a workload.

For maintainers, `tests/observations_compare_examples.rs` deterministically constructs these fixtures from an existing synthetic test fixture with the project's session encoder and version-3 commitment helper, and checks their bytes and the real CLI outputs. Recreate them from a source checkout with `MEMVEIL_WRITE_SYNTHETIC_EXAMPLES=1 cargo test --locked --test observations_compare_examples`; review the resulting changes before committing. The checked-in files themselves require neither Rust nor a source checkout to replay.

## Save a local reference and explain a candidate

The `profile` command makes a standalone local reference from the sealed
synthetic capture. It copies `session.json` and `events.ndjson`, verifies
their existing integrity, and writes a versioned `reference.json` index.
The reference remains usable if the original capture is removed. Pick a
new destination: existing directories are never overwritten.

```sh
EX=examples/observations-compare
memveil profile save "$EX/reference" --output synthetic-reference \
  --workload synthetic-demo --epoch 1
memveil profile compare synthetic-reference "$EX/changed" \
  --workload synthetic-demo --epoch 1 --metric pool-used-bytes
memveil profile compare synthetic-reference "$EX/missing" \
  --workload synthetic-demo --epoch 1 --metric pool-used-bytes --format json
```

The first comparison reports a single observed difference, not a proven
regression. The second reports an inconclusive, missing metric and exits 4;
the next check is to restore the missing source and metric on both sides.
`--format json` returns the versioned explanation with exact decimal strings
for values and null for unavailable deltas. A completed-work denominator
is not established in this example, so normalization is withheld. A caller
can optionally provide `--completed-bytes BYTES` to both `profile save`
and `profile compare`: these values are displayed as caller assertions.
The option does not establish process attribution or turn an incompatible
or missing source into a measurement. Optionally add `--input-class ID`
on each side and `--vary ID` on comparison to describe the input class
and deliberately varied factor. These are bounded caller labels, not
identity or workload-completeness proof.

The workload name and epoch are **caller assertions**, not a workload
identity or completeness proof. A local digest detects inconsistent capture
or index bytes, not malicious tampering or genuine guest identity.
Comparison verifies the reference again and refuses if the capture has
been replaced or the index disagrees with its measured observations.
These synthetic examples do not establish process attribution, page
privatization, safety, payload content, or behavior on confidential hardware.

For each side, `profile compare` currently performs two bounded,
sequential offline scans: the native event reader and the exposure sample
verifier. Both session and event digests must match before it prints a
combined result. For a capture near the 1 GiB default event limit, plan
for up to approximately 2 GiB of reads per side. The scans never modify
the source capture.
