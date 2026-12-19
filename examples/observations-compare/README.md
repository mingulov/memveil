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
