<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Investigate memory sharing and I/O with MemVeil

A guest can reuse a shared buffer without another request to change
its memory state. It can also request a change that fails. To investigate
what happened, look separately at **requests**, **data movement** and
**lifetimes**. Start with the [portable bundle](portable-quickstart.md).
All examples before the live section run offline without root.

## Did data move while pool usage looked flat?

Run both commands from the unpacked bundle.

```sh
./bin/memveil activity examples/lifecycle-copy --pool-windows
```

```sh
./bin/memveil report examples/lifecycle-copy
```

Look for the interval around 26 to 27 seconds. Both pool readings show
0 bytes in use, and 190 copies lie between them: the pool was busy and
empty again before the next sample. These records describe activity
across the capture. They do not identify a pool or device.

For a machine-readable breakdown, run the following command and look at
`totals` and the eighth entry in `bins`.

```sh
./bin/memveil activity examples/lifecycle-copy --bins 16 --format json
```

| Measurement | Full capture (60.21 s) | Eighth interval (3.76 s) |
| --- | ---: | ---: |
| Bounce attempts | 168 | 66 |
| Bytes requested | 688,128 | 270,336 |
| CPU copies | 268 | 132 |
| Bytes copied into bounce buffers | 688,128 | 270,336 |
| Bytes copied back to original buffers | 409,600 | 270,336 |

`map_level` says what `map_successes` and `map_failures` count: `bounce`
for bounce-pool allocations, `dma-api` for DMA API calls, or `null` when
the recording has no mapping result.

The eighth interval holds 66 of the 100 disk reads of 4 KiB. Each read cost two
copies, one in each direction. The CPU copied **1,097,728 bytes** in
total. Adding both directions measures copying work. It does not tell
you how many distinct bytes left the guest. The capture is verified but
has partial coverage; the README in the
recording's directory lists the workload.

## What happened to a request to restore private memory?

```sh
./bin/memveil report examples/tdx-interfaces
```

In this **synthetic** trace, read the `conversion-result` rows. The
`share` operation returned `0`. The `restore` operation returned `-5`.
A request row by itself would miss that failure. The separate
`tdx-ve-metadata` event belongs to a different source. Neither the final
state of the pages nor host access can be inferred from these records.

## Choose a recording

| Try this | What you should see | What it means |
|---|---|---|
| `./bin/memveil report examples/real-capture` | 30 bounce attempts, 122,880 requested bytes, verdict complete | Real ordinary-guest evidence from 30 disk requests. Requested bytes are not executed copies. |
| `./bin/memveil report examples/lifecycle-copy` | 168 attempts; 688,128 copied bytes in one direction, 409,600 in the other | Another real recording, not the same workload or observation window. |
| `./bin/memveil report examples/ordinary-dma-synthetic` | 3 map/allocation results (2 successful, 1 failed), 1 linked bounce and 2 covered nonmatches. 2 queue generations; one use window with 3 observed hook calls. | **Synthetic native collector replay**. Hook calls are not I/O requests, and a covered nonmatch does not establish a physical DMA path. |
| `./bin/memveil report examples/ordinary-buffers-synthetic` | 2 generations: one released, one pre-existing. One confirmed allocation, one unresolved descriptor association, two successful mmaps, one importer map and one final release. | **Synthetic native collector replay**. An observed put is not a destruction. Missing attempt tracing is not a measured zero. |
| `./bin/memveil report examples/tdx-interfaces` | Five synthetic facts: two conversion request/result pairs and one separate VE observation. The signed restore result is −5. | The native fixture records the **requested** direction. A wrapper outcome does not establish a host action, page state or confidentiality. |
| `./bin/memveil report --format json examples/tdx-interfaces` | `observations.sources` gives window, status/reason and separate detail/aggregate/identity/baseline/terminal channels; `fact_counts` counts retained facts | Schema 0.4.0 summarizes capture-wide evidence without exposing object tokens or offsets. A null loss count is not a measured zero. Read the capture for full records. |

## Compare: changed, quiet and missing

```sh
EX=examples/observations-compare
./bin/memveil compare "$EX/reference" "$EX/changed" \
  --left-role baseline --right-role candidate \
  --left-workload synthetic-demo --right-workload synthetic-demo \
  --left-epoch 1 --right-epoch 1 --metric pool-used-bytes
```

This **synthetic** pair gives a +4,096-byte delta. Use `reference` on
both sides for exact zero, or `missing` on the right for unavailable
and exit 4. Workload and epoch are your assertions, not measurements.

## Evaluate a policy

Suppose a virtio queue should remain unused during a test. Replay a
**synthetic** trace against two rules for the same queue.

```sh
./bin/memveil report --format json --strict \
  --policy examples/policies/dma-queue-demo.json examples/ordinary-dma-synthetic
```

**Exit 5 is expected.** Inspect `policy_results`. The observed queue use
violates `no-queue-use`. The second rule, `device-peer-permitted`, allows
that device. It stays `inconclusive` because the trace cannot account for
possible missing events. A single observed event can contradict a rule
even when the same trace cannot establish compliance with another.

The five worked policies in `examples/exposure/README.md` include a
literal profile placeholder. The recipe binds *copies* to the
declared synthetic demo profile and shows the five expected results.
Non-strict exit 0 means the evaluation ran, not that the policy passed.
Strict incomplete evidence returns 4; a proved violation returns 5.
When a source has another profile than the policy names, a rule over that
source is `inconclusive`, or `unavailable` if a required source is missing as
well. For a required source this holds for every rule. Never substitute a
different profile just to get a verdict about a real capture.

## Collect on an authorized ordinary guest

For a before-and-after test, write down the expected change first.
For example, after a driver update, does the same disk read still use
the same I/O path? Keep the workload, duration and device fixed. Record
an idle control as well as a workload run for each version. Save the
kernel version, profile and coverage with each report. Use `compare` for
compatible measurements only. If coverage changes, investigate that
change before drawing conclusions about the workload.

For DMA, follow the [direct read example](ordinary-io.md#virtio-and-swiotlb).
For a first look at mapping inventories and guest settings without BPF
attachment, run the helper below. It writes a temporary 32 MiB file.
Choose a test filesystem with adequate free space.

```sh
./bin/memveil doctor --profiles-dir ./profiles --capability mapping-inventory,exposure-context
MEMVEIL="$PWD/bin/memveil" MEMVEIL_PROFILES_DIR="$PWD/profiles" \
  bash examples/ordinary-observations/run.sh "$PWD/observation-windows"
```

The helper deliberately creates two **separate** windows, first idle,
then a bounded file write on your chosen scratch filesystem. Check
`workload-window.json` for timing containment; it does not attribute I/O
or prove coverage. A policy or comparison may still be unable
to bind a verified, complete scope. A passive source check is not a
guarantee that recording will pass its clock or finalization checks.
Read the per-source reasons; do not turn an unavailable channel into zero.

For DMA/virtio and DMA-BUF, see the [ordinary I/O guide](ordinary-io.md).
An observed queue generation differs from a use window and a use-hook call;
a retained reference differs from an observed final release. A result from an
ordinary guest says nothing about a confidential one. Consult the [support table](support.md)
before attempting a live journal, object-lifetime or guest-interface source.
