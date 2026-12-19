<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Compare an owned workload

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

Run every shipped cleanup case without a compiler or privileges:

```sh
python3 examples/cleanup-050/run.py --memveil ./bin/memveil
./bin/memveil profile cleanup examples/cleanup-050/slow \
  --expect temporary-private --deadline 10ms --format json --strict
```

The second command exits 5: in this model, the last temporary 4 KiB
returns to private 50 ms after completion. Fast returns after 2 ms even
though the final state is identical. Pending is a **witnessed lower bound**,
not a completed duration; failure preserves its native error without
inferring a state transition. The 10 ms requirement belongs only to this
example. It does not describe security or prohibit sharing in the first place.

For a real operation use the [owned, read-only storage control](../examples/ordinary-storage-io/README.md).
Keep the same device, profile, I/O size, completed bytes, concurrency, duration
and follow-up between repeats; vary only a named factor. Request
`--observe-after-ms 250` to bracket the declared completion with a committed
recorder-side receipt and report how much follow-up was achieved. Use
`doctor` before selecting an optional eBPF path. If tracing, BTF, a matched
profile or an appropriate guest is missing, use the hookless control or
offline examples and keep those measurements separate. Neither an unmap nor
a buffer's last userspace close proves a guest page was made private.
