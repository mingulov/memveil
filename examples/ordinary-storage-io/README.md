<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Bounded direct file read in an ordinary Linux guest

Choose an existing, writable scratch directory you own on the **guest
disk you intend to exercise**, with at least 64 MiB free. Use a disposable
ordinary guest and its test filesystem, not production storage. The
helper requires Bash, GNU coreutils, grep, and util-linux `findmnt`.

For Btrfs subvolumes with an anonymous filesystem device number, the
helper requires a visible block-device mount source. Use a separate tmpfs
for the capture output. The subvolume number cannot supply block counters.

From the unpacked bundle root:

```sh
lab_scratch=/path/to/your/guest-disk/scratch
workload=$(bash examples/ordinary-storage-io/run.sh prepare "$lab_scratch")
printf '%s\n' "$workload"
```

Preparation writes and synchronizes a single 64 MiB zero-filled file in a
new private subdirectory. Do this before recording **either** window.
To make an idle/active pair, keep the same record profile, capability
selection and duration. Do not run this read in the idle window. Choose
an owned, writable capture parent on a different filesystem (for example
tmpfs for the bounded capture only), then check both paths without
starting a recording:

```sh
work=$(mktemp -d)
bash examples/ordinary-storage-io/run.sh preflight "$workload" "$work"
```

The full idle/active commands are in `docs/ordinary-io.md` in the
unpacked bundle or `/usr/share/memveil/docs/ordinary-io.md` in a DEB or RPM
install. The active runner uses Python 3 and the bundle's
native recorder; it does not raise privileges. This example instead
uses the rootless mapping and context scope, not DMA:

```sh
python3 examples/ordinary-storage-io/run-window.py --memveil ./bin/memveil \
  --capability mapping-inventory,exposure-context --duration 4 \
  "$workload" "$work/active"
```

Review `active/workload-window.json` and `active/capture.report.json`.
A successful receipt encloses the read in the finalized window and
before the requested cutoff, not in the recorder's finalization tail.
Exit 3 means the control was not proved; read the retained logs and
report if present. A partial observation source can still have a valid
timing receipt. Neither this receipt nor an inventory sample establishes
continuous observation of the workload.


On recorders that support it, add `--observe-after-ms 250` to request a
quarter-second of post-read guest time. The 4-second duration and byte budget
still cap collection. The helper sends a single receipt through the private
recorder stdin pipe after the successful read and closes the pipe. Completion
is bracketed by the caller's monotonic clock and is not the time of the
last kernel I/O, the recorder's exit, or a hardware state transition.
The native session commitment binds the accepted boundary. If the receipt
does not match or the active horizon falls short, the timing check is
unproven; the capture and independently valid observations are kept.

The helper's recorder deadline is measured from observed readiness:
requested duration plus 45 seconds for close and publication. This is a
wrapper allowance, not a native latency guarantee or an extension of the
active window. If that deadline expires the receipt says
`record-finalization-timeout`. The helper asks its recorder to stop,
allows 8 seconds, then attempts a forced stop and waits up to 2 more
seconds for exit. If exit is still unobserved, the receipt says so and
the helper does not read a capture the recorder might still be writing.
A readable report from a recorder that exits during cleanup is kept
for diagnosis; it cannot turn that timeout into a successful control.

For an untimed direct read outside this workflow, use
`bash examples/ordinary-storage-io/run.sh read "$workload"`.
The helper performs one direct I/O read of the prepared file. It refuses
tmpfs, overlay, an unknown/mismatched mount, a replaced fixture, and a
failed or short direct read. It never substitutes buffered I/O. A direct
read does not establish DMA or a specific device path. When Linux exposes
the mounted block counters, the helper reports ambient completed reads and
sectors read (Linux counts 512-byte units), with the source of each
snapshot. It prefers sysfs and, when needed and `awk` is available, checks
the exact same mounted device number in `/proc/diskstats`. It never uses
another device's row. Either snapshot may be unavailable even when the
read succeeds. Unavailable is not zero, and differences between the
snapshots are not attributable to this file or process. Keep capture output in a separate private
directory with a byte cap. Remove the generated workload directory when
no longer needed.

## Repeat with two event budgets

Set `--max-events-bytes` to change the requested native event cap from
the helper default of 32 MiB. The helper accepts 128 KiB to 32 MiB.
For a short repeat, set both budgets and use the same prepared file:

```sh
python3 examples/ordinary-storage-io/run-window.py --memveil ./bin/memveil \
  --capability mapping-inventory,exposure-context --duration 4 \
  --max-events-bytes 131072 --compare-max-events-bytes 8388608 \
  "$workload" "$work/budget-control"
```

The example runs four independent sequential windows in A/B/B/A order
with the same selection, duration, and one 64 MiB direct read per
attempted active window. Each window is at most 15 requested seconds.
The run retains its own logs, native report when readable, and receipt.
`budget-sweep.json` records the fixed plan and each result as it arrives;
it leaves unattempted windows explicit. It exits 0 only if all four
workload timings are proved. The order balances which cap is tried
first and last; it does not make the recordings statistically equivalent.

Keep the two outcomes separate. The receipt's `read_status` records what
the workload helper did. Its `recording` object records the native exit,
reported end reason, and verified event bytes/count only if a finalized,
integrity-checked native capture is readable. A verified `size_limit`
capture is useful diagnostic data, but cannot prove a requested-duration
window. A refused or unverified recording has unavailable counts, not
zero. A 128 KiB cap can also finish normally when the retained stream fits.

The event cap is **not a filesystem quota**: native recording needs
separate finalization/checkpoint space (including a 17 MiB staging
reserve) and the helpers also retain logs and reports. The native writer
holds back the last 64 KiB of the event cap for closing records; some
ordinary sources emit groups at close rather than through the normal
stream. Do not infer the effective observation duration, sample density
or a causal effect from the requested cap alone.

## Optional local controls without a reference

On a disposable guest, prepare the same generated input in advance and use a
private capture parent you own on a separate filesystem. Then deliberately opt
in to eight bounded recordings. No network, privileges, mounts, attestation or
historical capture is needed for the rootless selection:

```sh
python3 examples/ordinary-storage-io/run-window.py --memveil ./bin/memveil \
  --capability mapping-inventory,exposure-context --duration 4 \
  --observe-after-ms 250 --max-events-bytes 8388608 --local-controls 142 \
  "$workload" "$work/local-controls"
```

A seeded initial block contains 200 ms of idle, memory-only controls over
1 MiB and 8 MiB of generated bytes, and the 64 MiB direct-file read. The
reverse order forms a held-out block, balancing early and late positions.
Both blocks are fixed before any recording, and use the same capability
selection, duration cap, byte cap and requested quiet follow-up. This small
series does not eliminate background activity, paging, ordering effects or
recorder overhead. The memory code writes and checks the logical bytes; it
makes no intended device I/O and does not measure physical memory traffic.

Each trial reports separately:

- **Passive readiness:** the existing native `doctor --json` status and reason
  per requested capability, with the matched or candidate profile when known.
  Passive compatibility does not mean a channel attached or exercised its path.
  If the requested selection is refused, no weaker selection is substituted.
- **Completed workload:** measured elapsed idle time, checked logical memory
  bytes, or exact logical read bytes. `control-completed-path-unconfirmed`
  deliberately says nothing about whether SWIOTLB, DMA or another device path
  was exercised. Mounted block counters are ambient, not a path-specific
  witness for the read. A missing event without independent path-specific
  evidence is not a measurement discrepancy or measured zero.
- **Capture and follow-up:** the recorder exit, verified retained evidence when
  available, the conservative bracket and actual follow-up horizon. A valid
  timing receipt does not turn partial source coverage into continuous coverage.

See `local-controls.json` and each trial's `capture.report.json`. The controller
file is experiment bookkeeping, not a source accepted by `memveil report` or
policy. The native commitment binds the reported bracket, not the phase label,
completed-byte declaration or workload identity. Exit 0 means all eight
control brackets and requested follow-up were verified; it is not a policy
pass, copy measurement or suitability decision. Exit 3 preserves partial
results and labels unattempted trials. No automatic baseline, idle subtraction
or expected-traffic threshold is derived from these controls.

## Optional SWIOTLB copy controls

Use this selection only in a disposable, approved guest with existing
collection privileges, Linux 6.11 or later, matching BTF and an admitted
profile. Set `PROFILE` to that profile ID or path. Prepare the owned file
and separate private capture parent as above. Pick a fresh output directory.

```sh
python3 examples/ordinary-storage-io/run-window.py --memveil ./bin/memveil \
  --profile "$PROFILE" --capability attempt-trace,copy-actual --duration 4 \
  --observe-after-ms 250 --max-events-bytes 8388608 --local-controls 142 \
  "$workload" "$work/copy-controls"
```

The same selector and profile go to passive diagnosis and recording.
Refusal stops the trial without requesting additional privileges or
substituting another capability. A successful timing receipt requires
a verified v4 commitment with the selected copy profile and the ordered
`fentry:swiotlb_bounce`, `fexit:swiotlb_bounce` descriptor. The
`copy_source` field reports the descriptor's quality and capture-wide
retained record count. A partial source can retain zero records while
actual work remains unknown. Even a positive count cannot attribute work
to this read. `workload_exercised` and the independent path witness stay
null until separately established.

For marked runs, inspect `readiness_ns`, `completion_earliest_ns`,
`completion_latest_ns` and `active_end_ns` in the receipt. The controller
brackets the whole operation, so the gap between the completion bounds
can include all its work. The readiness phase ends before the earliest
bound. The fixed follow-up starts strictly after the latest bound.
Finalization time never extends it. Compare the same phase in each block
and keep the exact durations. A timing success alone cannot establish
that the active source settled or that repeated runs are comparable.
