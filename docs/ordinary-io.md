<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Observe DMA and shared buffers on an ordinary guest

These experimental channels describe different things. Start in an
existing disposable Linux x86-64 guest, not on a production host.
Use the executable and the `profiles/` directory from the same bundle. With
the program alone, leave out `--profiles-dir` and give `--profile` the file
name without its directory and `.json`.
`doctor` attaches nothing. A kernel version alone does not say that recording
will work: the live checks decide. If `doctor` reports unavailable, keep the reason and do not interpret a
missing capture as zero activity.

To see both report forms without a guest or kernel attachment, use the
[observation tour](observations-quick-tour.md) to replay the synthetic DMA
and virtio or DMA-BUF capture. The fixture notes are
`ordinary-dma-synthetic/README.md` and `ordinary-buffers-synthetic/README.md`
under `examples/` in an unpacked bundle or
`/usr/share/memveil/docs/examples/` after a DEB or RPM install.
Both examples were written by hand; they are not results from a device.

## Try one narrower source on a test machine

From the unpacked bundle root, choose **one** profile. Page/coherent DMA
observes page map/unmap and coherent alloc/free only: it does not observe
scatter/gather, virtio, or SWIOTLB. Event-only DMA-BUF still checks the
heap, event signatures and tracepoint layouts but does not require the
inventory iterator. Its baseline is unavailable, not an empty inventory.
Neither profile is a fallback for the full selection.

```sh
cap=dma-paths
profile=profiles/explicit/linux-x86-64-dma-page-coherent.json
# Or set both variables to the alternative:
# cap=shared-buffers
# profile=profiles/explicit/linux-7.0.14-x86-buffers-events-only.json
```

```sh
./bin/memveil doctor --profiles-dir profiles --profile "$profile" --capability "$cap"
```

A program installed from a package, or downloaded alone, has these
profiles too: give the id and leave `--profiles-dir` out, as in
`memveil doctor --capability shared-buffers --profile linux-7.0.14-x86-buffers-events-only`.

If ready, run in a new private directory. Once `record` prints `ready`,
perform an ordinary workload you own in a second terminal. Do not mix the
two narrow profiles or treat missing observations as measured zero.

```sh
work=$(mktemp -d)
./bin/memveil record --profiles-dir profiles --profile "$profile" --capability "$cap" \
  --duration 20 --max-events-bytes 33554432 --output "$work/capture"
```

```sh
./bin/memveil report "$work/capture"
```

## Virtio and SWIOTLB

The full `dma-paths` profile needs virtio built into the kernel. Where virtio is
a module, the page/coherent profile above still records the page mappings and
coherent allocations of drivers.

To learn whether a command moves its data through memory that the host can
read, [`memveil shared -- COMMAND`](shared.md) is the short way. This section is for the
details of the DMA path.

Use the unpacked bundle root. Write the file to read on the guest disk that
you want to test, **before either recording window**. `/tmp` is suitable for
the recordings, but a file there may never reach the test disk.

```sh
profiles="$PWD/profiles"
profile="$profiles/linux-7.0.14-x86-dma-ordinary.json"
caps=attempt-trace,dma-paths
workload=/path/to/your/guest-disk/memveil-read
dd if=/dev/urandom of="$workload" bs=1M count=64 conv=fsync
work=$(mktemp -d)
```

Use the **same explicit profile and capabilities** for `doctor` and both
recordings. A passive check is not a guarantee of successful attachment.
If it refuses, do not interpret a missing capture as a negative result.

```sh
./bin/memveil doctor --profiles-dir "$profiles" --profile "$profile" --capability "$caps"
```

```sh
./bin/memveil record --profiles-dir "$profiles" --profile "$profile" --capability "$caps" \
  --duration 20 --max-events-bytes 33554432 --output "$work/dma-idle"
```

Start the second recording, and read the file in another terminal as soon as
`record` prints `ready`. `iflag=direct` reads from the disk and not from the
page cache. If `dd` answers `Invalid input`, as the one of Ubuntu 26.04 can, use
`gnudd` in its place.

```sh
./bin/memveil record --profiles-dir "$profiles" --profile "$profile" --capability "$caps" \
  --duration 20 --max-events-bytes 33554432 --output "$work/dma-active"
```

```sh
dd if=/path/to/your/guest-disk/memveil-read of=/dev/null bs=1M iflag=direct
```

The read must end before the recording does. A completed read alone does not
establish DMA, virtio or SWIOTLB. Inspect partial scope and byte-budget stops
before comparing windows.

```sh
./bin/memveil report --format text "$work/dma-idle"
```

```sh
./bin/memveil report --format markdown "$work/dma-active"
```

- A virtio queue generation can be retained without proved use. Use-hook
  calls combine observed add, completion, kick, and notify events, not
  I/O requests, bytes, or causal attribution to a process.
  The report shows up to four retained generations by capture-local
  queue number. A queue can have multiple generations. No retained use
  window is not proof of idle; windows without a usable displayed
  generation stay in the global retained counts. The queue numbers are
  display labels, not device IDs or stable identifiers across captures.
- `dma-paths` distinguishes mapping/allocation outcomes from observed
  unmap/free calls. Separately, `attempt-trace` counts SWIOTLB attempts;
  it does not count executed copies or prove successful DMA. Absence of
  a matching attempt is not proof of the physical DMA path. Missing or
  lost attempt coverage leaves the association unknown.
- The size of a scatter/gather operation is the sum of all entries of its
  list, or unknown. It is unknown when the list has more than 2,560
  entries (links between its parts count too), ends before the stated
  count, or cannot be read. The fact then shows `size=unknown` with the
  reason, the operation joins no attempt by size, and byte totals that
  would include it are withheld.
  Reading a list takes time in the driver's own call. Measured in a VM on a
  busy machine, the median added to one map was 1 to 2 microseconds for a
  single entry, about 12 for 128 entries and about 240 for 2,048, and about half
  of that or less to the unmap. Single calls can take much longer.
- Default-pool samples are point observations. Do not extrapolate a
  missing sample or treat byte movement as a private/shared conversion.

For captures produced with the full DMA profile and a retained split,
show the four hook counts separately:

```sh
./bin/memveil report --format virtio-hook-mix "$work/dma-active"
```

This view reconciles with the saved queue-use records. Add, kick, and
notify count entries; get_buf counts non-null returns. They do not measure
successful submissions, I/O requests, interrupts, or host traffic. Older
captures, unverified prefixes, and the page/coherent profile cannot supply
a split. Partial positive reports show source detail quality separately
from terminal settlement. Settled shutdown does not make an incomplete
stream complete. Check the separate unmatched or unretained record
counts before comparing runs. The first and last saved hook times are
relative to the DMA source window, not the recorder's start. They do
not show activity or gaps between those times.

## Check one source independently of the whole report

`source-quality` checks the recorded quality of explicitly named
channels in one source row. It preserves the capture's recorded
`synthetic` flag. `provenance` says whether the declaration is unverified,
unbound by the verified metadata, or committed. None authenticates
a guest. It does not change `report --strict`, which
checks the whole report. For example, missing bounce attempts can leave
the whole report partial even when the DMA-BUF aggregate settled.

```sh
./bin/memveil report --format source-quality --source heap-dmabuf-objects \
  --source-profile ordinary-buffers-synthetic --require-channels aggregate,terminal \
  examples/ordinary-buffers-synthetic
```

This bundled synthetic capture meets those two requirements. Asking for
`detail` returns `withheld`: its loss count is null, not zero. The format
returns an independent JSON document (`kind: source-quality`, schema
`0.1.0`), with the requested channels and the uniquely bound source row
when verified. It exits 0 only for `requirements-met`, 4 for `withheld`,
and 2 for invalid input or arguments. Both the finalized event stream
and session commitment must verify. A matching profile is an optional
assertion, not a way to resolve multiple rows for one source. The result
is not an attestation, a proof of activity, or a completeness claim for
unrequested channels. Unknown loss, a partial source or an unavailable
channel does not pass. Use `--format virtio-hook-mix` to examine the
retained hook split where that separate evidence was recorded.

## Shared-buffer lifecycle

```sh
profiles="$PWD/profiles"
profile="$profiles/linux-7.0.14-x86-buffers-ordinary.json"
work=$(mktemp -d)
```

```sh
./bin/memveil doctor --profiles-dir "$profiles" --profile "$profile" --capability shared-buffers
```

```sh
./bin/memveil record --profiles-dir "$profiles" --profile "$profile" --capability shared-buffers \
  --duration 20 --max-events-bytes 33554432 --output "$work/buffers-active"
```

```sh
./bin/memveil report --format text "$work/buffers-active"
```

```sh
./bin/memveil top "$work/buffers-active"
```

Use a system DMA heap and a workload which owns its buffers.

Compare confirmed allocations, successful mappings, importer maps and
final releases. A first holder's close is not a last-reference release;
absence from a snapshot alone is not release. A transfer or mapping does
not prove shared origin, host access, or bytes copied. Ambiguous install
or export associations stay unresolved even when an export itself was
observed. Keep availability, source quality and withheld details with any
reported counts. The sealed-report reference activity line distinguishes
retained hook traffic of usable capture-local generations from
the other rows. A generation with both saved roles need not have a
matched get/put pair. The counts are not holder counts or a reference
balance. The event-only profile omits the collector inventory;
when inventory is selected, it can also generate put observations.

The two recipes create separate capture windows. Do not join their
session-local queue or buffer identifiers, or claim the captures ran
simultaneously. Read `session.json` and `events.ndjson` for source-level
records when exploring aggregate summaries.
