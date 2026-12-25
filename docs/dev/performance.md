<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Performance

## Reports

A report keeps only what it needs for the sums, not the recording.
`tests/cli/test_large_recording.py` runs in CI: a recording of 600,000
attempts (about 235 MB) must give exact sums with at most 256 MiB of memory in at
most 60 seconds, and so must one with 65,536 mappings open at the same time. A
file above `--max-events-bytes` is refused before it is read. The limits are in
[resource limits](resource-limits.md).

## Recording

No job measures what a recording costs the workload, and no number is promised.
It depends on how often the guest maps memory for devices and on the machine.
Measure it with your own workload: run it several times without and with
`memveil record`, in turns, and compare throughput and latency. `attempt-trace`
alone costs less than all of `attempt-trace,mapping-lifecycle,copy-actual`, and
`bounce-callers` alone costs least: in a virtual machine 1.4 to 2.5 microseconds for
each bounce, beside 3.3 to 3.5 for `attempt-trace`, and nothing on the disk.

When records come faster than they can be stored, the kernel side drops them and
counts them. The report then says how many were lost; `--strict` exits 4. CI
checks this count against the kernel's own (`tools/vm-numbers`).

In a virtual machine with two busy processors, `sudo chrt -f 1 memveil record ...`
stored 30 to 60 percent more of such a flood: it gives the recorder real-time
priority, so it also takes that time from the workload. `nice` changed nothing.

When nothing happens the recorder looks at its buffers 40 times a second and uses
less than one percent of a processor.
