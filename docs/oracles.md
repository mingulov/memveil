# Independent oracles

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

MemVeil checks itself with oracles that never import reducer code
and never apply reducer math. Each oracle below states what it
proves, what it cannot prove, and how to run it. A passing oracle
proves only its own boundary; read the scope limit before citing
a result. A "lane" on this page is one suite of `tools/test`.

## Ordinary capture validator (`tools/validate-schemas`)

Validates ordinary captures (session 0.1.7), then independently recomputes attempts counts, bytes,
window membership, and identity resolution. It is a checkout-only
development oracle, not the validator for current exposure captures.
It uses only the Python standard library.

Scope limits:

- Only the attempts slice is recomputed. Lifecycle, region, and
  pool metrics are schema-checked, not independently recomputed.
- Strict mode requires every mapping reference to resolve
  inside the capture. Partial-capture recovery belongs to the
  product reader, not to this tool.

Run the built-in acceptance suite with no arguments or pass an ordinary
capture directory. The reports lane uses this oracle to
recompute counts independently of the renderer.

For current exposure captures use native replay. From a portable
bundle root, for example:

```sh
./bin/memveil report --format json examples/tdx-interfaces
```

The native reader checks the capture and reports its integrity status.
For an independent shape check, use a JSON Schema 2020-12 validator and
the schema named by each record's own version. In the source checkout or
portable archive, this example uses `schemas/session-v0.3.2.schema.json`
for `session.json`, `schemas/event-v0.3.0.schema.json` for each
`events.ndjson` row, and `schemas/report-v0.4.0.schema.json` for the JSON
report. The DEB and RPM install the report schema under
`/usr/share/memveil/docs/schemas/`. Use the source checkout or portable
archive for the session and event schemas. Shape validation is not
independent recomputation or proof of how an observation was acquired.

## Owned-DMA ledger (`tests/vm/oracle_ledger.py`)

Scripted laboratory DMA facts, separate from shipping collection. The test-only kernel module
`tests/kernel/memveil_dma_oracle.c` drives scripted map, sync,
and unmap calls against its own synthetic platform device and
logs every raw call; the harness replays that log into the
ledger, which counts expectations directly from raw entries.
Lifetime quantiles are checked as exact bucket membership of
the true nearest rank, and `compare()` matches a finished JSON
report against the sealed ledger with any mismatch failing
its comparison. Inner allocations and outer outcomes remain distinct.
The laboratory translator reconstructs operation identity by unique size;
its capture is synthetic, attempts are derived, correlation is unpaired,
and terminal quality stays partial (report exit 0 with a partial verdict). A separate authored synthetic projection uses the synthetic backend and
profile identity, with direct relations only within its authored model;
that is reducer consistency evidence, not observational pairing.
Report lifetimes in that projection are compared exactly to independently extracted probe intervals; the separate
module-duration upper bound does not prove interval containment.

Scope limits:

- Scripted traffic only: four transfer sizes (512, 1024, 2048,
  4096 bytes), clean map/unmap cycles, one double sync, and one
  mapping held open until unload.
- Matrix/copy lanes compare decoded records, not shipping product reports.
  The oracle lane compares a synthetic translated report. Neither tests the
  packaged program's lifecycle and copy recording.
- VM tools must match `tests/vm/harness.lock.json` (virtme-ng 1.42,
  QEMU 11.1.3). Without their prerequisites the VM lanes fail when asked for,
  and exit 77 when not.
  Set `MEMVEIL_VM_KEEP_EXPORTS=1` to keep the checked exports after a
  success; the raw ftrace output stays in the guest.
- The module binds no real hardware, performs no DMA to real
  devices, and refuses to load without `mv_oracle_arm=1`.
  Load it only inside a disposable VM.

The scatter-list oracle (`tests/kernel/memveil_sg_oracle.c`) maps lists of
known size, also chained ones, and logs the true byte total of each. It
can also time one map and one unmap. It has no automatic lane: load it by
hand in a disposable guest.

The region oracle (`tests/kernel/memveil_region_oracle.c`) allocates and
zeros 1 to 256 owned contiguous pages. An explicit `share` command retains
the allocation; `restore` requests encryption of the entire range before
normal unload can release it. Failed decryption also requests a full-range
restore. A failed restore keeps the allocation and its module reference
until the disposable guest is rebooted. Forced unload is prohibited.

The independent native ledger contains only test epoch, native ordinal,
direction, requested pages and native result, in a bounded sysfs file.
There are no PFNs, addresses, payloads or kernel-log artifacts. The product
never consumes this ledger. A validator compares the ordered request tuples
with a list taken separately from a product capture, labelled by the caller.
Nothing makes that list from a live capture yet, so passing on made-up fixtures
says nothing about a real guest.
For owned-region operation and safety, read the "Test-only region oracle module"
section of `tests/kernel/README.md` in the source checkout and the
[confidential recipe](recipes/confidential-guest.md).

Ordinary per-CPU bpftrace counts, zero-retention control and repeated
load/unload show only that records arrive. Native success on an ordinary guest can
be a no-op; even a real confidential request result alone does not establish
persistent region identity, hardware state or host visibility.

## Kernel matrix oracle (`tools/kernel-matrix`)

Boots each kernel pinned in `tests/vm/kernels.lock.json`
under virtme-ng with forced swiotlb and a fixed phased
O_DIRECT workload (aligned reads, misaligned reads,
writes to a scratch disk, concurrent readers), then
compares every admitted channel against a bpftrace
per-CPU `count()` oracle attached to the same tracepoint
and hooks. Before measuring, the guest settles udev and
shuts its daemon down: udevd otherwise re-reads the
scratch partition table when the write phase closes the
device, and that guest self-IO is removed rather than
folded into the totals. A row passes only when the guest
boots the locked kernel, the workload sits inside the
capture window, each channel shortfall fits that channel
memveil misses plus transport loss, reported loss fits
the oracle bounds, the fixed workload ratios hold, and
three independent byte totals agree: memveil requested,
mapped and sync sums plus each copy direction from the
persisted events, the oracle `sum(args.size)` counter at
the tracepoint, and the block layer sector delta times
512. Count floor and ceiling derive from those measured
block bytes, never from workload constants.
`tools/validate-schemas` checks each capture, and block
sectors tracking the reads proves the workload ran. The
map and copy oracle probes also split counts by DMA
direction, so original-to-bounce copies must equal maps
and bounce-to-original copies must equal read maps
exactly, within attributed loss. On rows without BTF the
oracle runs count-only (no tracepoint arguments) and a
tracefs `hist:key=size` trigger supplies the independent
byte total instead; when no byte source works the row
asserts counts only with bytes recorded unproven. A
second busy capture runs 4 pre-faulted O_DIRECT readers
for 20 s under the product-maximum events-bytes cap
(4 GiB, so the default 1 GiB cap cannot end the window
early), stops the record with
SIGINT and the load with SIGTERM. Its verdict comes from
its own session window and loss counters, never the main
capture: a numeric claim gets strict per-channel lower
bounds, an unknown partial gets honesty only, and a
complete aggregate claim must match its counter deltas
against the oracle. The busy load must span record
spawn to exit, the busy capture is schema-validated and
reported with an explicit read cap, and its 1 GB events
file is replaced by per-kind counts plus a sha256 after
evaluation.

Scope limits:

- The oracle shares memveil attach points (one tracepoint,
  five fentry/fexit hooks), so a blind spot common to both
  reads exact on both sides. The workload ratios, the byte
  equality of both sides against block accounting, and the
  independent oracle byte counter bound that shared risk;
  they do not remove it.
- Only the fixed phased workload and the 20 s busy
  capture are compared. Nothing here covers other
  traffic shapes, other devices, or longer sustained
  pressure.
- Correlation quality stays partial (copy and sync events
  unattributed to mappings); the matrix compares counts
  and bytes, never pairing.
- A refused row proves the refusal text and exit only,
  never collection on that kernel.

Run it through the `vm-kernels` lane with a built deb. The tool refuses to
write into an existing evidence directory, so start from a fresh one:

```sh
cargo build --release --locked
python3 scripts/package-deb.py --out dist
rm -rf build/vm/kernels
MV_DEB=dist/memveil_0.6.1~dev-1_amd64.deb \
  MEMVEIL_VM_KERNELS=1 ./tools/test vm-kernels
```

`tools/kernel-matrix --all --out DIR` runs the same matrix directly: one
evidence directory for each kernel and a summary table. Runs that share one
`DIR` merge their rows by kernel id. Each guest boots with forced swiotlb and a
read-only emulated NVMe disk, with at most 4 virtual CPUs. A lock
(`build/vm/suite.lock`) lets only one guest run at a time.

- `MV_DEB` or `MV_KERNELS_BUNDLE`: the program under test, exactly one.
- `MV_KERNELS_OUT`: the evidence directory (default `build/vm/kernels`).
- `MV_KERNELS_DISK`: the NVMe disk image (default
  `build/vm/kernel-matrix-disk.img`).
- `MV_HOST_CPUS`: host CPUs for the guest processes, through `taskset` (for
  example `0-7`); without it `taskset` is not used.
- `MV_BPFTRACE_NOBTF`: absolute path of the bpftrace 0.25 binary that only the
  `6.12.114-nobtf` row needs. A missing or different binary refuses before
  anything boots.

`tools/kernel-matrix --scenarios --kernels 7.0 --out DIR` runs the scenarios
below (the `vm-scenarios` lane, armed by `MEMVEIL_VM_SCENARIOS`, with `MV_DEB`).
Lockdown and a kernel without BTF are rows of the matrix instead.

Row sources: `archive` rows boot Ubuntu mainline builds
fetched by virtme-ng; `built` rows are compiled from a
pinned kernel.org tarball plus tracked config fragments by
`tools/kernel-build` and prove their identity with the
decompressed `/proc/config.gz` hash; `distro` rows unpack
pinned distribution packages with `tools/kernel-fetch` and
prove theirs with the `/proc/version` banner. A row may
carry extra boot arguments; the guest proves each one took
effect.

Each kernel gets its own evidence directory with a `receipt.json` that
names the source, toolchain, program and probe hashes, the kernel, the
command, the expected and actual results, the losses and a hash of every
file beside it. `tools/kernel-matrix --out DIR --verify-out` re-checks all
of it without booting anything and fails on any changed, added or missing
file. It does not run the comparisons again. A claim about a kernel should
keep its evidence directory until a newer run replaces it.

The scenario lane (`tools/kernel-matrix --scenarios`)
reuses the matrix guest to prove detection behavior:
twelve scenarios on the 7.0 row check that readiness,
refusal codes, and remedies come out exactly (base
readiness, four negative copy objects, unprivileged and
unconfigured hosts, empty/truncated BTF, and a memcg
ceiling). Each scenario judges passive doctor,
`--load-check` doctor, and record exits against its
expected codes; negatives additionally check degraded
capture markers. A scenario shows only its own refusal
path, on a kernel that passes the live checks: when the guest
itself is refused, every scenario fails at its
precondition and nothing is shown.

## Fuzz oracle (`tests/fuzz/run.py`)

Replays deterministically mutated seed captures through the
built report verb. Every case must exit 0 or 2 with no
crash marker on either stream; exit 2 must leave stdout empty
and stderr non-empty; exit 0 must emit valid
JSON. (Exit 4 needs `--strict`, which the harness never
passes.)

Scope limits:

- Mutation covers replay robustness, not kernel semantics.

## Soak gate (`tests/perf/soak.py`)

Replays a 50,000-attempt capture in a loop (default 30
minutes) through the text, Markdown, and JSON renderers plus
one `top` refresh block per cycle, and asserts peak child RSS
stays within 256 MiB.

Scope limits:

- Every cycle asserts exact counts and byte totals in JSON,
  text, and Markdown, the detail-channel quality in JSON,
  and the exact count in the `top` final summary. Deeper
  renderer content is covered by the reports lane goldens
  and the JSON recompute above.

## Native reference extractor (`tests/native/test_attempt_decode.c`)

Decodes attempt wire bytes with a C implementation that
deliberately mirrors the BPF encoder and shares validation
helpers. Agreement between the two is transport evidence that
the bytes survive the ring; it is not an independent
kernel-semantic oracle.

## Which oracle for which claim

| Claim | Oracle |
|---|---|
| An ordinary capture is well formed and its attempts add up | `tools/validate-schemas` |
| Matrix kernel counts and bytes match the oracle and block layer | kernel matrix oracle |
| Scripted laboratory counts match independent module facts | owned-DMA ledger |
| Controlled observed request tuples match independent native results | region oracle |
| Replay never crashes or mis-exits on corrupt input | fuzz oracle |
| Long replays hold counts and memory | soak gate |
| Wire bytes survive the ring intact | native reference extractor |
