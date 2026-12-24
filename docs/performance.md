<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Performance envelope

This page says how the speed and memory use of MemVeil are tested, and what the
targets are. A measured time holds only for the program, input and machine it was
measured on. Check counts and quality before reading times, and name every run
that is left out. See the [support table](support.md#capabilities-by-mode) for
the modes.

## Replay protocol and targets

`./tools/test perf-replay` generates a fixed 600,000-record synthetic
capture (214,148,895 bytes, under the default 1 GiB input cap) with
independently known totals. It measures the built `report` verb and verifies
prefix scaling and paced regular-file reads. Targets are at most 60 seconds,
at most 256 MiB userspace RSS and at least 10,000 records/second, with exact
counts.

The default paced leg still reads all 600,000 records over 60 seconds. A test-only
`fread` adapter calls the real reader, counts bytes/newlines in the returned
buffer, and delays return to cumulative monotonic deadlines. It never generates
records or reports and never prebuffers the input; each actual product read is
at most 64 KiB. Independent checks require the same regular-file identity,
exact byte/record totals, reached EOF, bounded requests and the full paced duration.
The product still parses and reduces every record. Exact byte arithmetic and the
256 MiB RSS check also apply to this leg. The adapter's negative controls reject
missing, short, unpaced or unbounded read evidence.

`MEMVEIL_PACED_SECONDS` selects a shorter run; the target holds for the default
60 seconds. Pacing tests only how the reader behaves when input arrives slowly,
not live capture or storage.

## Region scaling protocol

`./tools/test perf-region` replays mixed attempt/mapping/
fragmented-region captures with known unions and lifetimes at
doubling big-region sizes up to the admitted 65,536-segment
ceiling, plus one active-mapping ceiling step with a small
fragmented region and 66,000 mappings peaking at 65,535
simultaneously open lifetimes, one slot under the admitted
active-mapping ceiling. Each scale step pairs a large
fragmented region (one shared span with doubling private
holes) with a small region churned after the fragments are
fully built, so every churned update meets the full
fragmented state, plus background mappings held at a
controlled peak of open lifetimes. An independent
interval oracle, itself checked against the pinned region
fixtures, recomputes every union and count; the suite asserts
exact equality first, then the limits: at most 60 seconds
per scale replay and at most 256 MiB peak RSS, with throughput
reported next to the replay target above. The workload and
limits are declared at the top of
`tests/perf/region_replay.py`.

The region reducer keeps sorted, disjoint intervals separately for each
proved lineage. An update finds its overlap with two binary searches,
replaces that span, and merges adjacent equal states. Only the affected
lineage's tail moves; unrelated lineages are never rebuilt or sorted.
The global segment budget is checked on the merged result before mutation.
Exhaustion still invalidates the affected lineage and excludes its state.
Storage is compacted after a lineage shrinks below half its retained high
water mark, so cycling large lineages cannot accumulate retained capacity.
Arbitrary insertion order can still require a linear tail move; the fixed
scale rows and the independent interval and lifetime checks cover it.

## Live workload protocol

This test uses 10 seconds warmup, a 60-second measured window
and at least five interleaved baseline/observer pairs per mode on scratch
block and virtual network paths independently proved to reach the hooks.
`./tools/test perf-workload` runs only with `MEMVEIL_VM_PERF=1`; without it
the suite skips. A result covers only the tested mode and program.

`./tools/test perf-overhead` measures the cost of the recorder in a
guest: a fail-fast probe (one summary leg plus one
attached-idle leg) then a 40-leg campaign (5 rounds; every observed
mode paired with its own matched off leg in seeded order) over fixed
scratch block and virtual network workloads. Modes are off (bare
control), attached-idle (a three-channel record held stopped across
the measured window), summary (attempt-trace record), detail
(three-channel record), and undersized-buffer (test programs reading
4 KiB rings). It runs only with `MEMVEIL_VM_PERF=1` and covers only the
tested modes and program. The workload, modes and limits are
declared at the top of `tests/perf/overhead.py` and
`tests/vm/overhead_guest.py`.

Summary-mode targets are at most 5% throughput decrease and at most 10% p99
increase on the documented reference workload, with at most 256 MiB peak
userspace RSS per leg and BPF memory reported separately. Detail,
attached-idle, and undersized-buffer ratios report as measured without
thresholds; a summary ratio outside the targets is a declared
limitation, never a silent pass.

## Soak

`./tools/test soak` runs 30 mixed minutes of replay cycles across formats
and replay `top`, checking exact counts and child RSS.
`MEMVEIL_SOAK_MINUTES` changes the duration. A passing replay soak makes
no always-on-service claim and does not exercise real collection, how the
writer finishes, or confidential guests. Keep the binary and input hashes, the
command, duration, cycle count, RSS, counts, quality and cleanup for each run.

## Live campaigns

Performance suites run against the development build: `MEMVEIL_BIN`
overrides the binary under test, `MV_DEB` names the
development `.deb` for the runs that install it.

`MEMVEIL_VM_PERF=1 tools/test perf-overhead` runs the
development binary in an ephemeral guest through five separately paired baseline
runs for each of `attempt-record-summary`, actual `live-top-1s`, no-stack
`journal-summary`, and `journal-callers-detail`. Summary targets remain at
most 5% throughput decrease and 10% p99 increase. Caller-enabled journal
detail is reported separately. Live top must cover the measured window with
one-second refreshes: adjacent refreshes must remain within 0.5 to 1.5 seconds,
both window edges within 1.5 seconds, and at least 59 refreshes for a
sixty-second window. Missing middle intervals or startup bursts fail. Missing
or refused journal support skips its row with a recorded reason;
an attach refusal is never a performance pass.

`perf-workload` measures test programs that read the rings; its numbers are not
those of MemVeil.

Installed campaign workload units are a 16 MiB direct scratch read and 32
paced packets to the guest's emulated peer, run concurrently. Each leg warms
for ten seconds and measures for at least sixty. Throughput counts completed
bytes/packets over wall time. p99 is the nearest-rank latency of those
complete operations, including helper process overhead; it is not per-request
device or per-packet latency. The exact same protocol runs in each paired
baseline.

`MEMVEIL_VM_LIVE_SOAK=1 python3 tests/vm/live_campaign.py soak --deb DEV_DEB`
runs repeated one-minute captures with concurrent scratch block
and peer-network traffic for at least thirty measured active minutes, then
one 4,260-second live capture whose pool samples must span more than seventy
minutes. Readiness, warmup, reporting and cleanup time never count toward
the thirty-minute total; campaign wall time is reported separately. The pool
case uses one 16 KiB direct read and one peer packet per second so it
exercises the full sampling duration within the default event-byte budget; it
is not an overhead measurement. The first 4,096 periodic pool samples must
demonstrate timed coverage. After that routine cap, quiet sampling
legitimately stops persisting records. A separately identified intrusive
pool-only `strace` oracle therefore checks positive reads of the exact
used/capacity debugfs paths through the measured post-cap interval, excluding
finalization. Each label needs at least 4,096 reads; gaps above three seconds
or bursts below half a second fail. Trace delivery must remain within 250 ms.
The tracer, parser, product executable, process start identity and guest
nonce are recorded with the result. Raw trace lines remain in bounded memory;
only labels, positive byte counts and monotonic receive timestamps are
retained. The oracle is never attached on overhead legs and proves read
cadence, not pressure behavior. The repeated-capture case retains the mixed
workload specified above. It records all quality channels, stop facts,
process RSS/FD samples, BPF program/map/link inventories, installed byte
identities, capture hashes and cleanup. Userspace RSS remains bounded by
256 MiB; map memory is reported separately and unknown map memory stays null.
Captures and progress remain in the exported evidence directory. Failed
captures and checkpoints are retained with bounded, allowlisted exports and
failure observations. Independent cleanup/export failures do not replace the
original product exit; export failure leaves the owned local evidence in a
second host-backed evidence directory. Failure exports are explicitly
unverified. This is distinct from the offline replay `soak` suite.

Live campaigns require the pinned VM tool versions, KVM, root in the
isolated guest, and no other VM test at the same time. The host root remains
read-only; package installation uses guest overlays, the scratch NVMe image
is created for that one run, and cleanup addresses only the owned guest
process group and scratch image. Without `MEMVEIL_VM_LIVE_SOAK=1` the live
soak exits 77. With it, a missing prerequisite, a refused capture, a quality or
loss failure or a cleanup failure fails the campaign. A result from an ordinary
guest says nothing about confidential guests.
