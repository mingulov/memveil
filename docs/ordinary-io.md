<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Observe DMA on an ordinary guest

This experimental channel describes DMA paths. Start in an
existing disposable Linux x86-64 guest, not on a production host.
`doctor` attaches nothing. A kernel version alone does not say that recording
will work: the live checks decide. If `doctor` says that a source cannot be recorded, keep the reason and do not interpret a
missing capture as zero activity.

## Virtio and SWIOTLB

The virtio queues are recorded where virtio is built into the kernel, and where its
module `virtio_ring` is loaded when the recording starts (Debian 12 has it as a
module). A module that is loaded later is not seen. Without the queues `dma-paths`
records the maps and allocations, and `record`, `doctor` and the report say
`virtio queues are not counted`, with the reason. Linux before 6.6 cannot trace the
function that makes a queue: there `record` and the report say `new virtio queues are not
counted`, and a queue made while recording counts as one that was there before. `doctor`
does not attach a probe, so it cannot know that. While the recording runs, the
module cannot be unloaded. In the same way it goes on without scatter-gather maps, or without the
maps that drivers make through `dma_map_phys` (`direct maps`): the number of DMA
calls is then `at least`. Some functions exist only on newer kernels, such as those
for buffers that a driver mapped itself. Where the kernel does not have them, nothing is
missing and nothing is said. A DMA function of the kernel that this program does not know
is named as `not recorded`.

To learn whether a command moves its data through memory that the host can
read, [`memveil shared -- COMMAND`](shared.md) is the short way. This section is for the
details of the DMA path.

Run these from the root of the unpacked bundle. Write the file to read on the guest disk that
you want to test, **before either recording window**. `/tmp` is suitable for
the recordings, but a file there may never reach the test disk.

```sh
caps=attempt-trace,dma-paths
workload=/path/to/your/guest-disk/memveil-read
dd if=/dev/urandom of="$workload" bs=1M count=64 conv=fsync
work=$(mktemp -d)
```

Use the **same capabilities** for `doctor` and both
recordings. A passive check is not a guarantee of successful attachment.
If it refuses, do not interpret a missing capture as a negative result.

```sh
./bin/memveil doctor --capability "$caps"
```

```sh
./bin/memveil record --capability "$caps" \
  --duration 20 --max-events-bytes 33554432 --output "$work/dma-idle"
```

Start the second recording, and read the file in another terminal as soon as
`record` prints `ready`. `iflag=direct` reads from the disk and not from the
page cache. If `dd` answers `Invalid input`, as the one of Ubuntu 26.04 can, use
`gnudd` in its place.

```sh
./bin/memveil record --capability "$caps" \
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
  calls count each buffer that a driver adds, each one that it gets back, and
  each kick. A kick by `virtqueue_kick` counts once, with the notification that it may
  send. A driver that calls the two halves itself (network card, disk) has one for each.
  They are not I/O requests, bytes, or causal attribution to a process.
  The report shows up to four retained generations by capture-local
  queue number. A queue can have multiple generations. No retained use
  window is not proof of idle; windows without a usable displayed
  generation stay in the global retained counts. The queue numbers are
  display labels, not device IDs or stable identifiers across captures.
- `dma-paths` distinguishes mapping/allocation outcomes from observed
  unmap/free calls. With `attempt-trace` in the same recording, the report says
  how many calls of each DMA function bounced: `Recorded DMA calls that bounced:
  dma_map_page_attrs 431 of 431`. A bounce belongs to the call that its thread was in at
  that time. When records are lost it says `at least`, as a call without a
  bounce may be one whose bounce was lost. An attempt is not an executed copy and does
  not prove successful DMA.
- An unmap is joined to its map by the DMA address, in the kernel; the address is not
  recorded. The map stays unknown when it was made before the recording, when the
  same memory was mapped twice at the same time, or when records were lost. Then the
  report gives no number of open mappings.
- The size of a scatter/gather operation is the sum of all entries of its
  list, or unknown. It is unknown when the list has more than 2,560
  entries (links between its parts count too), ends before the stated
  count, or cannot be read. The fact then shows `size=unknown` with the
  reason, and byte totals that would include it are withheld.
  Reading a list takes time in the driver's own call. Measured in a VM on a
  busy machine, the median added to one map was 1 to 2 microseconds for a
  single entry, about 12 for 128 entries and about 240 for 2,048, and about half
  of that or less to the unmap. Single calls can take much longer.
- Default-pool samples are point observations. Do not extrapolate a
  missing sample or treat byte movement as a private/shared conversion.

Each recipe creates a separate capture window. Do not join session-local
queue identifiers, or claim the captures ran simultaneously. Read
`session.json` and `events.ndjson` for source-level records when exploring
aggregate summaries.
