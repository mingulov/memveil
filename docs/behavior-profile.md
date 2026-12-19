<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Compare an owned workload

No reference yet? [Assess one capture first](first-run.md); a comparison is optional.

Use the installed executable (or `./bin/memveil` from an extracted portable
bundle). Run all examples locally. Choose a **new** reference path each time.
The workload ID and epoch are your declarations, not process attribution.

```sh
EX=examples/observations-compare
./bin/memveil profile save "$EX/reference" --output demo-reference \
  --workload synthetic-demo --epoch 1
./bin/memveil profile compare demo-reference "$EX/changed" \
  --workload synthetic-demo --epoch 1 --metric pool-used-bytes --format json
./bin/memveil profile compare demo-reference "$EX/missing" \
  --workload synthetic-demo --epoch 1 --metric pool-used-bytes --format json
```

A saved reference contains the original sealed capture, not an anonymized
export. It adds no stable machine ID, but the original metadata can carry
per-boot or device identifiers. Keep the directory local and review it
before sharing.

The example is synthetic. The changed sample differs by 4,096 bytes. The last
command returns 4: a metric disappeared, so there is no numerical improvement.
Read its reason and next check, restore the requested source or choose a new
baseline. A single measured delta is not a reproducible regression. Keep the
capture, completed-work ledger, independently recorded experiment settings and
idle control for each run. Do not equate guest-wide activity with a process.

| Question | 0.4.0 | 0.5.0 decision and scope |
|---|---|---|
| Can I reuse one verified baseline and see why a delta is unavailable? | Compare two capture directories; interpret refusals separately. | Save a self-contained reference and explain its comparison with retained readings and per-metric next checks. Synthetic example; ordinary terminal gaps still withhold deltas. |
| Did the source I need settle? | Whole-report strict verdict and source rows. | Ask for named quality channels; a source can meet an aggregate requirement while detail is unavailable, or fail terminal quality even when global strict succeeds. Not a proof that an operation occurred. |
| How long did recording continue after my read finished? | Helper-side workload bracket; recording end includes finalization. | Opt-in bound receipt plus recorder-loop cutoff. Verified on ordinary Linux; completion is controller-declared, the clock is the guest's and the bound is not continuous source coverage. |
| Did temporary pages meet my cleanup deadline? | Equal final counters can hide different histories. | Try the six **synthetic** fixtures below: a supported delay, witnessed breach, censoring or explicit abstention. Live resolved private/shared state is not qualified. |
| Did actual copy activity occur between equal pool gauges? | Already supported: event-time pool windows. | Same historical replay, not a new sensor: count retained records across the capture, never assign them to a pool or a workload based solely on timing. |

For live comparisons, supply [comparison context](comparison-context.md)
on both runs. The kernel, driver, device and experiment labels are operator
declarations. Source compatibility is checked separately.

The device option selects bounce attempts only. All copy records remain
guest-wide. On new marked native captures, the sealed copy descriptor names
both entry and recovery exit for `swiotlb_bounce`. The v1 record retains the
entry label for the whole family. Its timestamp is the observation time.
It cannot distinguish a recovered record from an entry or locate the
instant a transfer completed. A matching partial source can establish
a lower bound on retained work in the capture. Missing rows, device-filtered
captures and legacy unbound descriptors cannot prove a zero. The current
live collector does not establish complete scope for strict phase deltas.

For directed-copy comparisons, provide each run's own positive completed-byte
count and input class only if your workload ledger supports them. Those
declarations are not attested by MemVeil. The raw retained counts are
guest-wide; an exact bytes-per-MiB ratio is provided only for comparable
source semantics, measurement phase and workload context. On an ordinary
hookless recording these copy measurements remain unavailable, not zero.
Run the self-contained positive, unchanged, zero and refusal controls:

```sh
python3 examples/copy-profile-050/run.py --memveil ./bin/memveil
```

Run every shipped cleanup case without a compiler or privileges:

```sh
python3 examples/cleanup-050/run.py --memveil ./bin/memveil
```

To inspect only the Slow case:

```sh
./bin/memveil profile cleanup examples/cleanup-050/slow \
  --expect temporary-private --deadline 10ms --format json --strict
```

The second command exits 5: in this model, the last temporary 4 KiB
returns to private 50 ms after completion. Fast returns after 2 ms even
though the final state is identical. Pending is a **witnessed lower bound**,
not a completed duration; failure preserves its native error without
inferring a state transition. The 10 ms requirement belongs only to this
example. It does not describe security or prohibit sharing in the first place.

For a real operation use the [owned, read-only storage control](ordinary-io.md).
Keep the same device, profile, I/O size, completed bytes, concurrency, duration
and follow-up between repeats; vary only a named factor. Request
`--observe-after-ms 250` to bracket the declared completion with a committed
recorder-side receipt and report how much follow-up was achieved. Use
`doctor` before selecting an optional eBPF path. If tracing, BTF, a matched
profile or an appropriate guest is missing, use the hookless control or
offline examples and keep those measurements separate. Neither an unmap nor
a buffer's last userspace close proves a guest page was made private.
