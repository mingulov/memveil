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

### The JSON of `activity`

It begins with the [head](format-compatibility.md) of a report. Integers are strings;
a value that was not measured is `null`.

| Key | Meaning |
| --- | --- |
| `basis` | `retained-events`: only events that are in the recording count |
| `recorded_by`, `synthetic` | The program that made the recording, and whether it is made up |
| `integrity` | `verified`, or `checkpoint_prefix` for a recovered part |
| `detail`, `detail_loss`, `terminal`, `end_reason` | Quality of the events, events known to be lost, quality of the end, why it ended |
| `map_level` | What the counts of maps count: `bounce`, `dma-api`, or `null` without a source of mappings |
| `at_least` | Which of `attempts`, `copies` and `maps` are a lower bound |
| `peak_attempt_bin`, `peak_copy_bin`, `active_attempt_bins` | The first interval with the most, from 1, and how many intervals have attempts |
| `unlocated_detail_gaps` | Gaps without a place in time |
| `shortest_90pct_retained_span` | The shortest time that holds 90% of the attempts and of the copied bytes, as a range |
| `totals`, `bins` | The counts of all, and of each interval from `from_ns` to `until_ns` |
| `pool_windows` | With `--pool-windows`: the copies between two pool samples |
| `context_sampling` | When `exposure-context` ran: its samples in each interval |

## Choose a recording

| Try this | What you should see | What it means |
|---|---|---|
| `./bin/memveil report examples/real-capture` | 30 bounce attempts, 122,880 requested bytes, verdict complete | Real ordinary-guest evidence from 30 disk requests. Requested bytes are not executed copies. |
| `./bin/memveil report examples/lifecycle-copy` | 168 attempts; 688,128 copied bytes in one direction, 409,600 in the other | Another real recording, not the same workload or observation window. |

## Set a limit on the JSON report

`memveil report --format json` prints one document, and `jq -e` turns a
limit on it into an exit status: 0 within the limit, any other over it or
not answerable. Put your recording in place of `DIR` and choose your own number.

At most 1 MiB copied into the bounce pool, for the whole guest:

```sh
./bin/memveil report --format json DIR | jq -e '[.metrics[] | select(.name == "copy_original_to_bounce_bytes" and .dimensions.device_id == null) | .value] | length == 1 and .[0] != null and (.[0] | tonumber) <= 1048576'
```

At most 9 retained records of one source, here `dma-paths`:

```sh
./bin/memveil report --format json DIR | jq -e '.observations as $o | $o.withheld_facts == "0" and any($o.sources[]?; .source_id == "dma-paths" and .status == "available") and ([$o.fact_counts[] | select(.source_id == "dma-paths") | .retained | tonumber] | add // 0) <= 9'
```

A report counts the first 4,096 records of all sources together; with more
of them the second line does not pass. Both numbers count what the
recording retained. A number over the limit stands. Exit 0 says no more than
that: when the report's verdict is `partial`, work that was not recorded can
be above the limit. The pipe
hides the exit status of `memveil` itself.

## Collect on an authorized ordinary guest

For a before-and-after test, write down the expected change first.
For example, after a driver update, does the same disk read still use
the same I/O path? Keep the workload, duration and device fixed. Record
an idle control as well as a workload run for each version. Save the
kernel version and coverage with each report. `report --since OLD
NEW` [says what changed](comparison-context.md). If coverage changes, investigate that
change before drawing conclusions about the workload.

For DMA, follow the [direct read example](ordinary-io.md#virtio-and-swiotlb).
For a first look at mapping inventories and guest settings without BPF
attachment, run the helper below. It writes a temporary 32 MiB file.
Choose a test filesystem with adequate free space.

```sh
./bin/memveil doctor --capability mapping-inventory,exposure-context
MEMVEIL="$PWD/bin/memveil" \
  bash examples/ordinary-observations/run.sh "$PWD/observation-windows"
```

The helper deliberately creates two **separate** windows, first idle,
then a bounded file write on your chosen scratch filesystem. Check
`workload-window.json` for timing containment; it does not attribute I/O
or prove coverage. A passive source check is not a
guarantee that recording will pass its clock or finalization checks.
Read the per-source reasons; do not turn an unavailable channel into zero.

For DMA and virtio, see the [ordinary I/O guide](ordinary-io.md).
An observed queue generation differs from a use window and a use-hook call. A result from an
ordinary guest says nothing about a confidential one. Consult the [support table](support.md)
before attempting a live object-lifetime source.
