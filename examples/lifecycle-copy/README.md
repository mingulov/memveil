<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: attempts, mappings and copies together

A 60-second capture with three channels
(`attempt-trace,mapping-lifecycle,copy-actual`), recorded live with
a development build of MemVeil 0.6.1 in a throwaway virtual machine:
mainline kernel 7.3.11, booted with `swiotlb=force`, and one emulated NVMe
disk. The guest ran three bursts of direct disk I/O with pauses between
them; udev was stopped, because it reads a disk again after each write:

| Workload | Attempts | Copied to bounce | Copied back |
| --- | ---: | ---: | ---: |
| 4 writes of 4 KiB | 4 | 16,384 | 0 |
| 100 reads of 4 KiB | 100 | 409,600 | 409,600 |
| 4 writes of 64 KiB | 64 | 262,144 | 0 |
| **Total** | **168** | **688,128** | **409,600** |

Every row follows from the workload: the disk driver maps 4 KiB pages,
so a 64 KiB write needs 16 of them. The kernel's own `swiotlb_bounced`
trace, running at the same time, also counted 168 attempts.

The reads show something the request sizes do not: Linux copies a
buffer *to* the bounce area even for a read, so that a short transfer
cannot expose old bounce memory. The 100 reads therefore cost 200
copies.

## What the capture can and cannot say

- All 168 mappings were released. They lived between 286,400 ns and
  14,910,928 ns. The pool was sampled once a second. 60 of the 61 samples
  read 0 bytes in use, and one, in the middle of the first burst, read
  4,096: nearly every mapping came and went between two samples.
- The peak use of the pool is not measured: this kernel tracks it only
  with a boot option that was not set.
- The verdict is partial. Detail loss is 0, but MemVeil could not prove
  that every probe had finished when it detached.
- Every copy and every sync names the mapping it belongs to, so
  correlation is `complete_for_scope`: each of the 168 mappings has one
  sync and one copy to the bounce area, and the 100 read mappings also
  one copy back. Map records carry no device, so copies are still not
  split by device.

## Files

- `events.ndjson` - 1,005 events: 168 `bounce_attempt`, 168
  `map_result`, 168 `unmap`, 168 `sync_request`, 268 `copy`,
  61 `pool_sample` and 4 `counter_snapshot`.
- `session.json` - what was recorded, when, and how complete it is.
  It is sealed: `report` checks the events and the metadata against it.

Reviewed before inclusion: device name, byte counts, timestamps, flags
and kernel fingerprints of a disposable guest. No payloads, raw
addresses, command lines or host identifiers.

## Try it

From the bundle root (or a source checkout, with
`target/release/memveil` in place of `bin/memveil`):

    bin/memveil report --format text examples/lifecycle-copy
    bin/memveil report --format json examples/lifecycle-copy
    bin/memveil report --format markdown examples/lifecycle-copy
    bin/memveil activity examples/lifecycle-copy --pool-windows
    bin/memveil top examples/lifecycle-copy

Expected: exit 0 with a partial verdict, and among the metrics:

    bounce_attempts = 168
    copy_original_to_bounce_bytes = 688128
    copy_bounce_to_original_bytes = 409600
    completed_lifetime_count = 168

`--strict` returns 4, because the capture is not complete.
