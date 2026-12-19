<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Synthetic directional copy comparison

These are **newly authored synthetic inputs**, not guest captures. Their
single, committed test source and timestamps model 4,096 versus 8,192 bytes
copied from an original buffer to a bounce buffer between readiness and
completion. The fixed follow-up contains no copy records. The `zero` case
has a qualified synthetic source but no copy records; `mismatch` has a
conflicting source profile and `partial` has incomplete detail coverage.
`short` records a requested follow-up that extends beyond the active horizon.
The model does not prove DMA direction, process attribution, page state,
host reads, payload content, or security. A local commitment proves only
consistency of retained input, not authenticity.

Use a new private reference directory. The completed-byte and input-class
values below are caller declarations, not measurements by MemVeil. The
separate block-size label names an experimental factor; the examples do not
assert any actual workload ran.

```sh
EX=examples/copy-profile-050
memveil profile save "$EX/baseline" --output copy-reference \
  --workload synthetic-copy --epoch 1 \
  --completed-bytes 1048576 --input-class generated-file
memveil profile compare copy-reference "$EX/changed" \
  --workload synthetic-copy --epoch 1 --completed-bytes 1048576 \
  --input-class generated-file --vary block-size --format json
```

A numeric reading is a description of this constructed dataset, not a
proven regression, device-level measurement, or safety decision. To see
withholding, compare against `mismatch` or `partial`; the tool must not
substitute zero for unavailable coverage. `zero` is a distinct complete
synthetic observation and does not mean there was no unobserved activity
outside its declared scope.

Or run the full positive and negative model checks from the portable bundle:

```sh
python3 examples/copy-profile-050/run.py --memveil ./bin/memveil
```

The runner verifies changed and unchanged inputs, a valid measured-zero
model, mismatched source, partial detail, input-class mismatch, and zero
completed-byte refusal. It runs only local synthetic replay.

## Check an authored cap

From the extracted bundle, run the supplied [policy](policy.json)
against the changed synthetic capture.

```sh
EX=examples/copy-profile-050
./bin/memveil report "$EX/changed" --assessment --strict --policy "$EX/policy.json" --format json
```

The expected exit is 5. The 8,192 guest-wide original-to-bounce bytes
exceed the 4,096-byte cap. Substitute `baseline` for equality and exit 0,
or `partial` for incomplete coverage and exit 4. See the
[rule contract](../../docs/exposure-policy.md#directional-cpu-copy-cap).
