<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: bounce attempts from one disk

A 20-second capture of bounce attempts only, recorded live with MemVeil
0.5.0 in a throwaway virtual machine: Fedora kernel 7.3.9, booted with
`swiotlb=force`, and one emulated NVMe disk. The guest ran this while
MemVeil was recording:

```sh
for i in $(seq 15); do
  dd if=/dev/zero of=$D bs=4096 count=1 seek=$i oflag=direct
  dd if=$D of=/dev/null bs=4096 count=1 skip=$i iflag=direct
  sleep 0.3
done
```

That is 15 writes and 15 reads of 4,096 bytes, and the capture holds
exactly 30 bounce attempts for 122,880 bytes. The kernel's own
`swiotlb_bounced` trace, running at the same time, also counted 30.

## Files

- `events.ndjson` - 30 `bounce_attempt` events, 21 `pool_sample`
  readings and 4 `counter_snapshot` aggregates (never added together).
- `session.json` - what was recorded, when, and how complete it is.
  It is sealed: `report` checks the events and the metadata against it.

After the recording, only its format numbers and digests were converted, to
those of the current MemVeil.

Reviewed before inclusion: device name, byte counts, timestamps, flags
and kernel fingerprints of a disposable guest. No payloads, raw
addresses, command lines or host identifiers.

## Try it

From the bundle root (or a source checkout, with
`target/release/memveil` in place of `bin/memveil`):

    bin/memveil report --format text examples/real-capture
    bin/memveil report --format json examples/real-capture
    bin/memveil report --format markdown examples/real-capture

Expected: exit 0, `bounce_attempts = 30`, detail loss 0, verdict
`complete`. Copy bytes, mapping lifetimes and sharing transitions are
unavailable, because this run traced attempts only.

The recorded kernel and profile decision describe that guest. Replaying
the capture says nothing about the machine you replay it on.
