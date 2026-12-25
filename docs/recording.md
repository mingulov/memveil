<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Record I/O and read the numbers

`memveil shared` says what the host can read. It does not count copies; `memveil record
--capability io` does. This page is for the next question: how does
this guest move its data through the bounce pool, how much, for which device, and which
kernel code asks for it?

| Command | Does |
| --- | --- |
| `memveil record` | Writes a recording into a new directory. eBPF tracing needs root |
| `memveil report` | Prints the numbers of a recording, or compares two |
| `memveil activity` | Shows when a recording was busy (experimental) |

`report` and `activity` read files only: no root, no network, any 64-bit x86 Linux. The
commands below use an installed `memveil`. In the directory of the archive write
`./bin/memveil`.

## Try it on an example

The archive has two real recordings of ordinary VMs, and the packages have them in
`/usr/share/memveil/examples`. From the directory of the archive:

```sh
./bin/memveil report examples/real-capture
```

It shows 30 bounce attempts, 122,880 requested bytes, no loss and the verdict `complete`:
[30 disk requests](../examples/real-capture/README.md) of 4 KiB. The number of copied bytes
is `unavailable`, because this recording only counted the requests.

```sh
./bin/memveil activity examples/lifecycle-copy --pool-windows
```

[This guest](../examples/lifecycle-copy/README.md) wrote and read a disk in three bursts.
Around second 14 two readings of the pool in a row show 0 bytes in use, and 200 copies lie
between them. **A reading shows one moment, not what happened between two.**
`--bins 16 --format json` gives the same as numbers:

| Measurement | All (60.00 s) | Fifth interval (3.75 s) |
| --- | ---: | ---: |
| Bounce attempts | 168 | 100 |
| Bytes requested | 688,128 | 409,600 |
| CPU copies | 268 | 200 |
| Bytes copied into bounce buffers | 688,128 | 409,600 |
| Bytes copied back | 409,600 | 409,600 |

The fifth interval holds 100 reads of 4 KiB, and each cost two copies. Reading a disk makes
copies in both directions: before the device writes, the kernel copies the old contents into
the bounce buffer. **A copy to the device is not data that was sent.** The sum of both
directions is work of the processor, not the number of bytes that left the guest.

## Choose the sources

`--capability LIST` names what to record, separated by commas without blanks.
`memveil help record` has this table in short.

| Source | Records | Good to know |
| --- | --- | --- |
| `attempt-trace` | Each request for a bounce buffer: device, bytes, time | Not a copy, and not a DMA that succeeded |
| `mapping-lifecycle` | Each bounce buffer taken and freed | Includes `attempt-trace` |
| `copy-actual` | Each copy that the kernel really made, and each sync request | Includes `attempt-trace`. Take `mapping-lifecycle` too: only then can the copies be checked |
| `bounce-callers` | Which kernel code asks, by device | Alone it writes nothing for each bounce: for hours or days |
| `census` | How much is shared, at the start and the end | Two points in time |
| `object-lifetimes` | Each range that was shared or given back, and by whom | Confidential guests only |
| `mapping-inventory` | Device memory that the guest lists: MMIO and DAX | Only entries with a known label |
| `exposure-context` | Swap, crash dump, hibernation and module settings, disks, network bytes | One reading a second |
| `dma-paths` | DMA calls and virtio queues (experimental) | [See below](#dma-calls-and-virtio-queues) |
| `writeback-delay` | How long written files wait in memory before they go to a disk (experimental) | [See below](#how-long-files-wait-for-a-disk). Databases are missing |
| `io` | The first four, each where it can run | Stands alone in the list; names what is left out |

- Without `--capability`: `attempt-trace`, and `bounce-callers` where it can run.
- `memveil shared` records `census`, `object-lifetimes`, `mapping-inventory` and
  `exposure-context`.
- A source that you name must work, else nothing is recorded: exit 3, the reason, and in the
  last line a list that works. `sudo memveil doctor --capability LIST` tells you before.
- `mapping-lifecycle` and `copy-actual` need kernel functions that mainline has since 6.11.
  Some distributions have them in older kernels. MemVeil looks at the running kernel, never
  at its version.
- `mapping-inventory` and `exposure-context` work without root, with less. [A script](../examples/ordinary-observations/README.md)
  records them twice, idle and with a file write.
- A result from an ordinary guest says nothing about a confidential one.

`--device NAME` keeps the bounce attempts, and the rows of `bounce-callers`, of one device.
NAME is the exact name, such as `0000:00:04.0`. Mappings, copies, pool readings and counters
have no device and stay whole, so do not compare them with the attempts of one device. When
nothing matched, `record` says so and names the devices that it saw; the recording is then
not complete. The requests that were left out are not loss.

## Make a recording

```sh
sudo memveil record --output ./rec --duration 60 --capability io
```

Start your workload when the line `ready` appears. The duration counts from there. Then:

```sh
memveil report ./rec
```

- The directory must be new. Under `sudo` it belongs to you afterwards.
- Ctrl-C ends a recording early, and it is still whole. `record` first switches its probes
  off, stores what is in the buffers for at most 5 seconds, writes the recording and removes
  its hooks last, which can take the kernel up to a minute.
- **One recording is one phase.** Record the quiet machine, the work and the time after it
  apart, and change the order when you repeat. Do not subtract the quiet one as if the rest
  belonged to one program.
- **Your own output is disk traffic too.** Write it to a file system in memory, such as
  `/dev/shm`. Under a memory limit it then counts as memory.
- A program that runs the workload can say when it ended: `--observe-after-ms`, in
  `memveil help record`.
- `--folder DIR`, together with the source `exposure-context`, adds whether the disk below DIR is
  encrypted by dm-crypt, at the start and at the end. `memveil shared --from RECORDING
  --fail-if-plain` turns it into an exit code. The recording has no path.
- `--one-of 10` keeps 1 of 10 mappings with their copies, for a machine that is
  [too fast to record whole](#a-machine-that-is-too-fast).
- `--hooks FILE` names kernel functions that a later kernel [renamed](troubleshooting.md#a-kernel-renamed-a-function).
- Bounces need a reason. A confidential guest bounces most of its device traffic. An ordinary
  VM hardly does: with `swiotlb=force` at boot every device uses the pool.
- Is the pool used at all? `sudo cat /sys/kernel/debug/swiotlb/io_tlb_used` is enough for that.

A test file on the disk that you want to look at, not in `/tmp`, which can be memory. The
`iflag=direct` reads the disk and not the cache:

```sh
dd if=/dev/urandom of=/path/on/that/disk/memveil-read bs=1M count=64 conv=fsync
```

```sh
dd if=/path/on/that/disk/memveil-read of=/dev/null bs=1M iflag=direct
```

Make the file before the recording, and read it while one runs. If `dd` answers `Invalid
input`, as the one of Ubuntu 26.04 can, use `gnudd`.

### Send a recording to somebody

```sh
sudo memveil pack ./rec -o rec.tar.gz
```

One new file with the recording, what `memveil doctor --format json` says about this machine, and
`CONTENTS.txt`. This list has each file, its size and what it says, and whether the recording is
whole. It is on the screen before the file is written, and nothing is sent.

- Pack on the machine that recorded: `doctor.json` is about the machine where you pack.
- `doctor.json` knows nothing of a file for `--hooks`: a source that ran with one can be `unavailable`
  there.
- With `sudo` the answers of `doctor` are complete, and the file belongs to you. `sudo` gives no
  access to a recording that you cannot open yourself.
- There are no memory contents, memory addresses or keys inside, but it is
  [not anonymous](privacy.md).
- It works for recordings of `shared` too, and for one that was cut off or changed: the list says so.
  One that was cut off under `sudo` still belongs to root, and so does its file:
  `sudo env -u SUDO_UID -u SUDO_GID memveil pack ./rec -o rec.tar.gz`.
- To read it: `tar -xzf rec.tar.gz`, then `memveil report memveil-pack/recording`.

### Which code causes the bounces

```sh
sudo memveil record --output ./callers --duration 24h --capability bounce-callers
```

```text
caller virtblk_add_req in module virtio_blk for 0000:00:05.0: 7 attempts, 42.9 KiB (43960 bytes)
```

It says how much, not when. The name is that of the first kernel function in the call stack
that is not a common layer, and [can be unknown](for-tools.md#why-a-name-is-unknown). There is
room for 1,024 pairs of device and call stack; what comes later is counted in one row without
a name.

### DMA calls and virtio queues

`dma-paths` records DMA maps, allocations and virtio queues. It can change in any release and
was tested on ordinary guests only.

- With `attempt-trace` beside it the report says how many calls bounced: `Recorded DMA calls
  that bounced: dma_map_page_attrs 431 of 431`.
- On Linux 6.1 it can take about 10 seconds until the line `ready`.
- A queue that was seen is not one that was used. The hooks count each buffer that a driver
  adds or takes back and each kick, not I/O requests or bytes. The queue numbers hold in one
  recording only.
- Where a part cannot be recorded, such as the virtio queues, `record`, `doctor` and the
  report say `not counted` with the reason, and the number of calls is `at least`. Virtio can
  be built in or a module that is loaded at the start; one that is loaded later is not seen.
  Before Linux 6.6 a queue that is made while recording counts as an older one. The module
  cannot be unloaded while the recording runs.
- At most 65,536 records are kept. Past that they are an even sample: numbers from them say
  `sample: 65536 of N records`. The line `DMA calls:` has the count of the kernel, exact
  unless it says `at least`: then the kernel skipped a probe.
- An unmap finds its map by the DMA address, in the kernel; the address is not recorded. When
  the map is not certain there is no number of open mappings.
- The size of a scatter/gather call is the sum of its list, or `unknown` for more than 2,560
  entries. Reading a list slows the driver's call: 1 to 2 microseconds for one entry, about
  240 for 2,048, measured in a VM.

### How long files wait for a disk

In a confidential guest a file that was written is only in encrypted memory until the kernel
writes it to a disk. From then on the host has it, encrypted by dm-crypt or not.
`writeback-delay` counts these writes and how long the data waited. It is experimental: it can
change in any release.

```sh
sudo memveil record --output ./waits --duration 10m --capability writeback-delay
```

`memveil report ./waits` then has one line for each kind of disk: how many writes there were, half of them after
at most so many seconds, 9 of 10 after at most so many, and the longest.

- **It is about the kernel's writeback threads and `sync`.** Other ways to the disk are not
  counted, and data can be there at once:
  - what a program writes out itself, with `fsync`, `msync`, `sync_file_range`, `O_SYNC` or
    `O_DIRECT`. So databases are missing;
  - what a file system writes out early: ext4 when a file replaces another by a rename or was
    cut to zero, and data that goes through its journal;
  - pages that the kernel writes out because memory is short.
- A write is one file going to the disk once. A large file, or one that is written all the
  time, can count several times. A filesystem's own tables can count as a file.
- The time is since the kernel's own mark of the first change of the file. The kernel sets this
  mark again when it puts a file back in its queue, so **data can have waited longer than the
  report says**. The report rounds up: by at most an eighth, one tick of the kernel, and the
  last digit that it shows.
- `encrypted by dm-crypt` and `not encrypted` are said only of a disk that was there at the
  start and at the end, with the same layers below it. These are `not known`: a disk that came
  or went during the recording, a loop device, btrfs, NFS and FUSE, and an encrypted disk with
  a mount that uses or can use a second disk. On a kernel that gives disks no `DISKSEQ` all
  are `not known`. A mount that came and went during the recording is not seen, and neither is
  one that only a container has.
- The recording has the sums of each kind of disk. No name of a file, a device or a program is
  in it. There is room for 256 devices; writes to further ones are in `not known`, and the
  recording is then not complete.

## Read the numbers

Read the `verdict:` line first. **Exit code 0 means that the report was printed, not that
the measurement is complete.**

- `complete`: every source that was asked for saw all that it can see. `partial`: something is
  missing, and the report says what. In a script `--strict` turns it into exit code 4.
- The loss is exact (`loss 1.80%`), a lower bound (`loss at least 84.33%`) or `loss not
  known`.
- `at least` before a number: some calls or records are missing. The true number is higher.
- `unavailable`: nobody measured it, with the reason. It never means 0. A recording of a quiet
  machine has `bounce_attempts = 0`, and that is a measured 0.
- The first line says when the recording ended early, for example at its size limit.
- `high`, `medium` and `proxy` say how directly a number was seen: as it is, through a kernel
  function or layout that was checked, or on an ordinary guest that stands in for a
  confidential one. They are no probabilities and do not repair a partial recording.

What a number does not say:

- An attempt is not a completed transfer. The outer DMA call can still fail.
- Unmapping is not erasure, and it does not make memory private again.
- The direction of a DMA is not the direction of a copy.
- A bounce does not show that the pool is the bottleneck. Compare runs that finished the same
  work. No finding about pressure is no proof that there was none.
- `open_mappings` are buffers that were taken and not freed when the recording ended. They can
  still be in use. With a loss of 0 and a pool that stays full on an idle device, suspect the
  driver: NVMe of Linux 6.18.0 to 6.18.39 [never freed some](https://github.com/mingulov/memveil/blob/main/docs/dev/kernel-issues.md).
- Default-pool readings come about once a second and miss short peaks. The peak is
  `untracked` where the kernel does not count it.
- A device is the one that the kernel names in the call, not the program that wanted the data.
  A device without a PCI address is `unresolved`.
- Counters of the kernel and recorded events measure the same thing twice. Never add them.
- The window can begin a little before `ready` and is then longer than the duration. Take the
  window of the report for a rate. With `census` the reading of the page tables is in the window
  too: then take `attach_ns` to `close_ns` of the evidence.
- The bytes of a disk request that completed are not DMA bytes.

`terminal: partial` with `stop partial: ...` means that MemVeil could not prove that its last
look was complete; the reason follows. [How a recording starts and
ends](https://github.com/mingulov/memveil/blob/main/docs/dev/measurement-windows.md) has the
rules.

A recording without a final session was cut off. `memveil report --allow-partial` reads it up
to its last checkpoint, and exits 4. A finished recording whose files were changed or cut is
always refused, with exit code 2.

### A machine that is too fast

When the report says that records were lost, record again with `--one-of 10`. MemVeil then
stores 1 of 10 mappings, each with all its copies, sync requests and its release, and counts
the others in the kernel. Near the top the report says

```text
sample: 1 of 10 mappings with their copies; 48,211 mappings were left out on purpose, the totals include them
```

- **The totals are exact**: mappings, releases, copies, sync requests and their bytes are what
  is stored and what was counted. That is also what `--since` compares.
- The lifetimes are those of the mappings that were kept, and say so. The shortest and the
  longest can be among the others.
- What was open at one moment, and the mappings and copies of each device, have no value: the
  kernel does not count them for what it leaves out.
- `activity` shows the kept mappings only and says `mappings and copies: 1 of 10`.
- On some systems the probes of the copies cannot know the mapping. Then every copy is stored,
  and that line says `1 of 10 mappings and all copies`.
- Every attempt is still stored, and so is every mapping that failed. When attempts alone are
  too many, `bounce-callers` counts them without a record for each.
- The number is 2 to 1000, and `mapping-lifecycle` must be among the sources.

## Set a limit on the JSON report

`jq -e` turns a limit into an exit code: 0 within the limit, any other over it or not
answerable. Put your recording in place of `DIR` and choose your own number.

At most 1 MiB copied into the bounce pool, for the whole guest:

```sh
./bin/memveil report --format json DIR | jq -e '[.metrics[] | select(.name == "copy_original_to_bounce_bytes" and .dimensions.device_id == null) | .value] | length == 1 and .[0] != null and (.[0] | tonumber) <= 1048576'
```

At most 9 retained records of one source, here `dma-paths`:

```sh
./bin/memveil report --format json DIR | jq -e '.observations as $o | $o.withheld_facts == "0" and any($o.sources[]?; .source_id == "dma-paths" and .status == "available") and ([$o.fact_counts[] | select(.source_id == "dma-paths") | .retained | tonumber] | add // 0) <= 9'
```

Both count what was recorded. A number over the limit stands. When the verdict is `partial`,
work that was not recorded can be above the limit although the exit code is 0. A report counts
the first 4,096 records of all sources together; with more the second line does not pass. The
pipe hides the exit code of `memveil` itself.

## Compare two recordings

```sh
memveil report --since OLD NEW
```

Fix the workload, the duration and the devices, and write down first what you expect. The
block `TRAFFIC` has both recordings as totals and per second, and below them the ten devices
whose rate changed most:

```text
TRAFFIC
  attempts                   1,200 (120.0/s) -> 900 (90.0/s)
  requested bytes            4,915,200 (491,520.0/s) -> 3,686,400 (368,640.0/s)
  not compared: the earlier recording has no copies
  by device, the largest change of requested bytes first:
  0000:00:04.0
    attempts                 1,200 (120.0/s) -> 900 (90.0/s)
    requested bytes          4,915,200 (491,520.0/s) -> 3,686,400 (368,640.0/s)
```

This is an example from test data. It never says whether a change is good. A source that only
one recording has is `not compared`, and so are two recordings with different `--device`
filters, or mappings when one counts DMA calls and the other bounce buffers. `--strict` exits
4 for each `not compared` and `not known`. Above this block stands [what changed in the
guest](everyday.md#compare-before-and-after-an-update). For numbers in a script, [subtract two
JSON reports](for-tools.md#compare-two-recordings).

## How large, how much memory, how fast

| What | Default or limit |
| --- | --- |
| `--duration` | 60 seconds |
| `--max-events-bytes` | 1 GiB; 128 KiB to 4 GiB. At the limit the recording ends and says so |
| `--one-of` | Off: every mapping is stored; 2 to 1000 |
| Bounce attempts in one recording | 4,194,304 |
| Free disk space at the start | 18 MiB |
| Kernel buffers | 8 MiB for attempts, 32 MiB each for mappings and copies |
| Memory of `record` | The buffers of the chosen sources and 40 MiB. All three ran from 160 MiB in a test, attempts alone with 64 MiB. With less room it refuses with `memcg-headroom` |
| Memory of `report` | About 95 MiB for each million records, about 400 MiB for the largest recording |

- What a recording costs your workload depends on how often it maps memory. No number is
  promised: run it several times without and with `record`, in turns. In a VM one bounce cost
  1.4 to 2.5 microseconds with `bounce-callers` and 3.3 to 3.5 with `attempt-trace`.
- When records come faster than they can be stored they are dropped and counted, and the
  report says how many. Fewer sources or [`--one-of`](#a-machine-that-is-too-fast) help, and `sudo chrt -f 1 memveil record ...` stored 30
  to 60 percent more in a test; it takes that time from the workload.
- MemVeil beside another tracer, or twice at once, was not tested.

[All limits](https://github.com/mingulov/memveil/blob/main/docs/dev/resource-limits.md) and
[every kernel function that is hooked](https://github.com/mingulov/memveil/blob/main/docs/dev/lifecycle-hooks.md)
are on the pages for developers.
