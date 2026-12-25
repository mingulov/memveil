<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# What can the host read? `memveil shared`

```sh
sudo memveil shared                      # record for 10 seconds (an ordinary machine: 1)
sudo memveil shared -- ./my-workload     # record while a command runs
sudo memveil shared --since DIR          # and say what changed since DIR
memveil shared --from DIR                # show a recording again
```

A confidential VM encrypts its memory, but shares some of it with the host on
purpose: network and disk data, messages to the hypervisor. This command
records for a while, then prints one screen: how much is shared, what was given
back, and what is not known. The recording is a new directory that
every other command can read.

The total and the lines about sharing need root and an AMD SEV, SEV-ES, SEV-SNP
or Intel TDX guest, or one that [Hyper-V isolates](#on-hyper-v). Only SEV-SNP and VBS
isolation were tested on real guests: on the others the screen says so and asks you to
tell us what you see. On Intel TDX the total appears only when the kernel's own count
(Linux 6.10 and later) is equal to it. A machine without memory encryption gets
[one line](#without-memory-encryption) instead.

## The lines

An example, put together from test data:

```text
Memory this guest shares with the host
AMD SEV-SNP, kernel 7.0.0-1021-aws
State at the end of the recording, as the guest kernel sees it.

SHARED AT THE END     261.7 MiB of 3.85 GiB mapped RAM (6.6%)
  since the start     no change
  I/O bounce pool     256.0 MiB: in use 8.0 MiB, highest seen 19.1 MiB
  DMA pools           1.5 MiB, kernel reserve for device buffers
  kernel image        4.0 MiB
  other               168 KiB, owner not identified
    kernel            168 KiB, in use by it or given back a moment ago

SHARED DURING THE RECORDING
  by driver           sev_guest: 8 KiB shared, 0 KiB given back, +8 KiB
                      caller not known: 20 KiB shared, 20 KiB given back, no
                      change
  still shared        8 KiB in 1 range, open for at least 16.9 s
    called from       snp_msg_alloc, module sev_guest, 8 KiB in 1 range
  given back          20 KiB, held for at most 4.00 s
  could not be undone none seen
  page tables         agree with the recorded calls

GIVEN BACK LATE       1 range, at most 4 KiB, 1.90-2.01 s after the workload
                      ended
COMMAND               ended with exit status 0

CONSOLE               the kernel's messages go to ttyS0: the host can read them
HOST DEVICES          pci-network-0200, pci-storage-0108: their drivers here
                      take data from the host
DISKS                 2 not encrypted by dm-crypt: the host can read their
                      blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
NETWORK               3.0 MiB received and 40 KiB sent while recording, by 1
                      device: the host can read what programs do not encrypt
DEVICE MEMORY         8 ranges listed, outside RAM and not in the total
```

No line is wider than 78 columns, so that a serial console can show it; only paths
and commands can be longer. A script reads `--format json`, not this text.

The second line names the type of the guest and its kernel, and on an AMD SEV-SNP guest its
VMPL (privilege level), when the kernel shows it: `AMD SEV-SNP, VMPL 0, kernel ...`.

| Line | Says | Does not say |
|---|---|---|
| `SHARED AT THE END` | Memory that the guest's own page tables show without the encryption mark, when the recording ended. | Who shared it, or whether the host read it. [Some shared memory can be missing](#what-it-cannot-show). |
| `kernel's list` | Only [on Hyper-V](#on-hyper-v), and only when the kernel's list of shared pages and the marks in its page tables differ: how much only one of them has. | Which of the two is right. |
| `since the start` | What changed in the total between the start and the end of this recording, and in which of the places below. `no change in total` means that memory moved from one place to another. | Which code did it: see `by driver`. |
| `I/O bounce pool` | How much of the kernel's copy buffer for devices is shared, used or not, how much was in use at the last reading, and the highest use: `highest since start` where the kernel counts it, else `highest seen` in the readings of this recording, about one a second. Without a total only the part in use is shown. | Every short peak between two readings. |
| `refused` | Requests for a buffer in the pool that the kernel refused during the recording: [what it can mean](#the-size-of-the-bounce-pool). No line means none, or that this kernel does not let them be counted (Linux 6.0 to 6.5): `bounce_pool_refused` is `unknown` in JSON then. | Which device asked, why the kernel refused, and requests before the recording. |
| `its size` | [Advice](#the-size-of-the-bounce-pool), only when the use of the pool speaks clearly. | |
| `DMA pools` | Shared memory that the kernel keeps ready for device buffers. | |
| `kernel image` | The part of the kernel's own image that it shares, such as clock data. | |
| `network buffers` | Only [on Hyper-V](#on-hyper-v): the receive buffer and the send buffer of its network device. Large packets go through the I/O bounce pool instead. | What was in them, and which connection was encrypted. |
| `device messages` | Only [on Hyper-V](#on-hyper-v): the rings through which the guest and the host exchange requests, with the number of device channels in use, and of how many of them the host cannot read the messages or the data. | |
| `other` | The rest of the total, and below it [what these pages are](#what-the-other-pages-are). | Who owns it. |
| `where it is` | Only when the total cannot be split into these parts: the reason. The total itself still holds. | |
| `by driver` | What each kernel module shared and gave back during the recording, [and the difference](#what-this-recording-changed). No line when nothing was shared or given back. | That a driver with more shared memory has a fault. |
| `still shared` | New memory: shared during the recording and still shared at its end. A driver that gave back as much old memory shares no more than before, so look at `by driver` first. `at least` stands there when a return failed and nobody can say whether the kernel took those pages back: they are left out and named in `could not be undone`, and `given back` shows no time. | That this is a fault. A driver keeps shared memory while it works. Memory shared before the recording is only in the total. |
| `given back` | Memory shared during the recording and returned, and the longest time any of it was shared. `more that was shared before the recording` came back too; when the page tables cannot confirm that it was shared, `not seen being shared` stands there. | That the contents were erased. |
| `could not be undone` | Pages whose return was tried and failed, and that did not come back later. `not seen being shared` are those shared before the recording, or never. `none seen` means that no such page was recorded. | |
| `page tables` | Whether the recorded calls explain how the page tables changed. If not, memory was shared or returned in a way that was not recorded, and the lines above are withheld. `unknown` with `after the last reading` means that the total misses that change. | |
| `GIVEN BACK LATE` | Memory shared before the command ended and returned after it. The delay lies between the two times; with several ranges it is the longest one. `at least` and a second line stand there when a call ran just as the command ended: see below. Memory that was shared before the recording has its own words and time: [older memory](#late-or-just-at-the-end). | That the command shared it. Any part of the guest can. |
| `COMMAND` | How the command ended, and [how long the recording went on](#options). This is the only line that is not in the capture. | |
| `CRASH DUMP` | A kernel for the time after a crash is loaded (`armed`). After a crash it writes the memory of this guest out, in plain text unless the target encrypts. Not armed has no line; JSON says `not-armed`. | Where the dump goes. |
| `CONSOLE` | The kernel's messages go to a console that the host serves (`ttyS`, `hvc`, `ttyAMA`) or over the network (`netcon`). Only in a virtual machine, and only consoles in use. | What was written there. |
| `HOST DEVICES` | The kinds of devices that the guest has from the host. Each has a driver in the guest that takes data from the host, so fewer kinds are less to attack. Only where memory can be private. | How many there are, and whether a driver is safe. |
| `DISKS` | Mounted filesystems and swap, by what dm-crypt does below them. See [disks and other storage](#disks-and-other-storage). | Whether something above encrypts, such as fscrypt or ZFS, and who holds the key. |
| `NOT DISKS` | Mounted storage that comes from the host, over the network or from a program. The line is missing when there is none. | Whether a network filesystem encrypts, and where a program keeps its data. |
| `SWAP` | How much the kernel wrote to swap and read back during the recording, and that the host can read it when a swap area has no real dm-crypt below. The line is there when a swap area is in use or pages moved, or when nobody can tell. JSON always has the fact `swap`: `area` is `in-use` or `none`. | What was written, and what was in swap before the recording. |
| `NETWORK` | Bytes that the network devices received and sent during the recording, as they count them: all of it passed the host. Bridges, tunnels and the ends of containers are not counted, their data is in these numbers when it leaves the guest. `at least` stands there when a device came or went, or when a driver set its counters back, as `ethtool -G` does on Hyper-V. | Whether a program encrypted it, for example with TLS. |
| `DEVICE MEMORY` | Address ranges of devices that the guest lists. | Whether anybody reads them. `no range with a known label is listed` does not mean that there is no device memory. |

### What this recording changed

Two lines answer whether more is shared after the command than before it, without an
earlier recording to compare with. `since the start` is about all shared memory, from the
page tables, and `by driver` about each kernel module, from the recorded calls. One driver
can hide another in the total. An example from a test with two
drivers, without the other lines:

```text
SHARED AT THE END     104 KiB of 2.00 GiB mapped RAM (<0.1%)
  since the start     no change
SHARED DURING THE RECORDING
  by driver           driver_a: 48 KiB shared, 16 KiB given back, +32 KiB
                      driver_b: 0 KiB shared, 32 KiB given back, -32 KiB
```

- Memory belongs to the driver that shared it, whoever gives it back. Nobody saw who
  shared the memory from before the recording: there the driver that gives it back stands
  for it.
- `built into the kernel` is code without a module, and `caller not known` a call whose
  [name is in doubt](for-tools.md#why-a-name-is-unknown). `the I/O bounce pool grew` has a
  line of its own: the pool stays for its next user.
- `not exact: a return failed` stands there when the kernel may have taken back some of
  the pages, and `not exact: 32 KiB not seen being shared` when nobody checked that the
  older memory that came back was shared at all. As a rule neither stands there when `page
  tables` agree with the recorded calls. Two things they cannot prove: a failed return and
  a return of memory that nobody saw being shared can hide each other, and a return before
  the first or after the last reading of the page tables is not in the comparison.
- When they agree, the changes of all drivers add up to `since the start`. Only what a
  driver did in the short time before the first look at the page tables can make a
  difference: `by driver` has it, and the total does not.
- `places not compared` stands there when a part of the total, such as the DMA pools, was
  not read at both times: memory can have moved there.
- `without the kernel image` stands there when the size of the image was read only at the
  start or only at the end.
- The drivers with the largest change come first. The text has six, `--format json` all.

### The size of the bounce pool

All of the pool is shared, used or not. When it is full, a request of a disk or a
network card fails or waits.

- `more than 80% was in use`: make it larger. The advice is twice the size or a little
  more: the kernel takes powers of two.
- `less than 25% is the highest use that the kernel has counted`: a smaller pool shares
  less memory. MemVeil says so only when the kernel counts the highest use, the guest has
  run for more than a day and the pool is larger than 128 MiB. Root can set the highest
  use back, and the kernel does not say when; `days_since_start` in JSON is the time since
  the start of the guest. The advice leaves four times that use, and at
  least 128 MiB: 64 MiB is the kernel's default, and a guest with memory encryption takes
  that option as none.

`refused` counts requests for which the kernel found no buffer. A device then waits,
tries again or reports an error. The pool can be full, or have no free piece that is
long enough, and then a larger pool helps. It does not help a request above 256 KiB: no
buffer is longer, whatever the size of the pool.

The kernel counts the highest use only where it was built with `CONFIG_DEBUG_FS`; some kernels
also need `track_hiwater` in the boot option, such as `swiotlb=131072,track_hiwater`. The number
counts slots of 2 KiB. All this is advice: a day without a backup or an update does not show
their load.

### What the other pages are

The kernel marks what it uses a page for (`/proc/kpageflags`). MemVeil lists the
shared pages that are in no pool, reads their marks, lists them again and reads the
marks again. Only kinds with pages have a line. In JSON each one is a fact `other-kind`:

| Line | The pages are | `kind` in JSON | [Stray](#options) |
|---|---|---|---|
| `free memory` | On the kernel's list of free memory. What the last owner left in them is readable, and so is what the next owner writes. | `free` | yes |
| `process memory` | Memory of a program, or a buffer of a driver that a program has mapped. | `process` | yes |
| `cached files` | File contents, or memory that processes share. | `file-cache` | yes |
| `kernel objects` | A slab: small objects of the kernel. | `slab` | yes |
| `page tables` | Page tables. | `page-table` | yes |
| `reserved` | Set aside by the kernel, or not usable as memory. | `reserved` | no |
| `kernel` | Without a mark. Buffers of drivers look like this, and so does a page that was given back a moment ago. | `unmarked` | no |
| `changed` | Of another kind at the second look, or not shared any more. | `changed` | no |
| `not known` | Not looked at: MemVeil looks at up to 4096 pieces and 1 GiB. The DMA pools can be among them, so pages without a mark are counted here too. | `unread` | perhaps |

`kernel` and `reserved` are usual: buffers of drivers, and pages that each processor
uses to talk to the host. Free memory, process memory or files here mean, as a rule,
that something gave pages back without making them private first: a fault in a driver.
Shared page tables or kernel objects are, as a rule, a fault too, and a serious one.
To find who shared, record while it happens: `called from` names the function.

`what it is` with `unknown` stands there when nobody can say, with the reason: the
kernel has no such file, there was no time for the second look, or the pages changed
meanwhile. The total does not depend on it.

### On Hyper-V

Hyper-V can isolate a guest in three ways: AMD SEV-SNP, Intel TDX, and VBS, which needs no
special CPU and does not encrypt memory. In all of them the kernel of the guest opens pages
to the host, and mainline Linux since 6.18 keeps a list of them. That list is the total. A
part of a guest with VBS isolation, as recorded:

```text
Hyper-V with VBS isolation, memory is not encrypted, stated by the hypervisor,
not attested, kernel 7.3.4-200.fc44.x86_64

SHARED AT THE END     275.9 MiB of 3.95 GiB mapped RAM (6.8%)
  I/O bounce pool     256.0 MiB: in use 0 KiB, highest seen 0 KiB
  DMA pools           1.5 MiB, kernel reserve for device buffers
  network buffers     17.0 MiB, receive and send buffers of the Hyper-V
                      network device
  device messages     1.3 MiB, 5 device channels, readable by the host
  other               16 KiB, owner not identified
```

- The list is read before and after the page tables. When it changed meanwhile, all of it is
  read again.
- With SEV-SNP and TDX, as on Azure, the page tables have a mark for shared pages too. The
  total then appears only when both say the same. This was not tested on Azure. The closing
  reading also compares the two page by page. A line `kernel's list` says how much only one
  of them has. There is none when they agree, or when there was no time to compare them; the
  [JSON](for-tools.md#the-facts-of-memveil-shared) says which.
- That the guest is isolated is what the hypervisor states. The guest cannot prove it from
  inside. Only attestation can, and MemVeil does not do that.
- With VBS isolation the hypervisor keeps the host out, not encryption.
- The host can be kept out of the channels of one class of device and not of another. Then there
  is a line for each class below `device messages`, such as `network` or `scsi`. No machine with
  such hidden channels was at hand: this is tested with made-up data only.
- `other` of 16 KiB is usual with VBS isolation: pages for messages between the hypervisor and
  each processor.
- The kernel changes its list before it asks the hypervisor. A list that was read twice and
  equal shows that nothing changed while we read, not that the list is right.
- When there is no list, or it could not be read, there is no total. What was
  shared during the recording, the pool, the disks and the network are still shown.

### Without memory encryption

An ordinary VM, with test data:

```text
Memory this guest shares with the host
ordinary VM, no memory encryption, kernel 7.0.0-1021-aws

SHARED WITH THE HOST  all of it: without memory encryption the host can read
                      all memory of this VM

DISKS                 2 not encrypted by dm-crypt: the host can read their
                      blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
  dm-crypt            data on dm-0 (xfs)
NETWORK               3.0 MiB received and 40 KiB sent while recording, by 1
                      device: the host can read what programs do not encrypt
DEVICE MEMORY         8 ranges listed, outside RAM
```

If no hypervisor is reported, the answer is `unknown`: real hardware has no host, but a VM can
hide its hypervisor, and a recording cannot tell the two apart. If the hypervisor could not be
named, the line says `if this is a virtual machine`. `shared folder` in `NOT DISKS` is a
filesystem that a host usually serves, such as 9p.

On an ordinary VM `--format json` has the lines about sharing as `known`, with the reason
`no-memory-encryption`, or as `not_measured`, and `--strict` does not count them. Without a reported
hypervisor they are `unknown`, and `--strict` exits 4. A limit on shared memory cannot be judged on
either: exit code 4. `CHANGED SINCE LAST` has one line for the total and the sharers.

On a CPU that is not from Intel, a guest with plain SEV or SEV-ES can look like an ordinary
VM. The kernel has a status word that says it for sure, and root can read that through
`/proc/kcore`. Where it cannot be read, the page tables decide:

- No page carries the encryption mark: the screen above.
- Some do: `memory encryption is active, type not known`, and the lines about sharing are
  `not supported here yet`.
- They were not read: `no sign of memory encryption, not proven on this CPU`, and the lines
  about sharing are `unknown`. The same holds when a recorder was killed before it stored the
  name of the CPU (`the CPU was not recorded`).

The `sev` flag alone does not say what the guest is: it can also mean that this guest may start
encrypted guests of its own. The type is then not identified. All this was tested with made-up
recordings, not on a guest with plain SEV.

### Disks and other storage

```text
DISKS                 3 not encrypted by dm-crypt: the host can read their
                      blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p15 (vfat)
  null cipher         data on dm-1 (xfs): dm-crypt is set up but writes plain
                      text
  dm-crypt            data on dm-0 (xfs)
  cipher not read     data on dm-2 (xfs): dm-crypt, needs root to read its
                      cipher
NOT DISKS             1 served by the host: data (virtiofs)
                      1 over the network: data (nfs4), encryption not known
```

The disks are looked at when the recording starts and when it ends. A layer that was taken away
and put back in between is not seen, unless the kernel measures the tables of its disks
(dm-IMA, off by default): then `tables` says how many were loaded while recording. IMA leaves
out a line that it has already, so the number is `at least`.

- `no dm-crypt`: at least one path to a device has no dm-crypt layer. This
  includes a drive that encrypts itself: the host may be that drive.
- `null cipher`: dm-crypt is there, but with a cipher that changes nothing.
- `dm-crypt`: every path that was seen passes dm-crypt with a real cipher.
- `cipher not read`: the name says dm-crypt, but its cipher could not be read.
  Only root can read it, and only from a kernel that can show a device-mapper
  table without the key. Linux 5.15 and later can, and so can some older
  distribution kernels, such as that of Rocky Linux 9. This is unknown, so
  `--strict` counts it.
- `not known`: the layers could not be followed, or the filesystem uses a second
  device. The mount options of XFS and ext4 can name such a device for the log,
  the journal or real-time data. It is not followed. If the main device is
  already open, that stays the answer. This is unknown too.
- `served by the host`: a directory of the host, such as virtiofs or 9p. The
  host has the files.
- `over the network`: such as NFS, SMB or Ceph.
- `served by a program`: other FUSE filesystems, only as a number.
- `not named`: a recording keeps up to 64 names of each kind. The numbers count
  all of them.
- `changed`: the disks at the end are not those of the start. `DISKS` and `NOT DISKS` show the
  end of the recording, and this line how many there were at the start. One that the command
  mounted and unmounted again is not seen. A change in `NOT DISKS` alone does not give this line.
  It says `not known` when the start could not be read in full, and `--strict` counts that.
- `read`: at the end the disks could not be read, so these are the disks of the
  start. `--strict` counts this.

An ext4 journal on another device is not in the mount table. The kernel lists the journals in
use, but not whose they are: with such a journal in use, an encrypted ext4 disk without a journal
of its own is `not known`. Nothing here shows f2fs on several devices.

### Late, or just at the end

The end of the command is known only to about 10 ms, and programs return memory
as they exit. Such a range is counted apart from those that are certainly late:

```text
GIVEN BACK LATE       at least 1 range and 4 KiB, the longest certain delay 1.99-2.02 s after the workload ended
                      1 more range, at most 16 KiB, came back just as the workload ended, at most 8 ms after it
```

Without a range that is certainly late the line says how late it was at most:

```text
GIVEN BACK LATE       none later than 8 ms after the workload ended (watched for 10.0 s)
                      1 range, at most 16 KiB, came back just as the workload ended
```

This is known, so `--strict` does not count it. Memory that was shared just as
the command ended is different: nobody can say whether it was shared before. It
gets a line of its own beside a late range, and alone it makes the answer
unknown.

Memory that was shared before the recording can come back late too:

```text
GIVEN BACK LATE       18.0 MiB or less, shared before the recording, the last of it 210-240 ms after the workload ended
```

The recording keeps the first and the last return of each caller, not every one.
`or less` stands there when some of these pages can have come back before the end. The
recording has the callers in `exposure.sharing.returned_before`.

### Who shared it

```text
    called from       snp_msg_alloc, module sev_guest, 8 KiB in 1 range
    called from       vring_alloc_queue, 12 KiB in 1 range, module unknown: the
                      call stack is longer than what is read
    called from       example_ring_alloc, module example_net, 4 KiB in 1 range
                      the module in this call stack is no longer loaded
```

These lines say where the memory that is still shared was shared from: the
kernel function, and the first module in the call stack. Without `module` there
is none. It is where the call came from, not who wanted it: a kernel worker can
act for somebody else.

`unknown` in place of a name, or `module unknown`, means that the name could not
be read or is not certain; the reason follows. The memory is counted all the
same. [Why a name is unknown](for-tools.md#why-a-name-is-unknown) explains each reason and
what a name can miss. The text shows the six callers with the most memory and
sums up the rest; `--format json` has all.

Every number is right for what was recorded, or not shown. Times that are a
limit are rounded away from the claim.

## What changed since last time

```sh
sudo memveil shared --output monday
sudo memveil shared --output tuesday --since monday
```

`--since DIR` compares this recording with an earlier one of the same guest and adds the block
`CHANGED SINCE LAST`. [Compare before and after an
update](everyday.md#compare-before-and-after-an-update) shows it and says what each part
compares. Recordings that cannot be compared, for example of another guest or RAM size, keep
the rest of the screen; the block says why, and the exit code is 4.

DIR is checked before anything is recorded and before the command starts. Under
`sudo` it is read with the rights of the user who called `sudo`. That also holds
in a `sudo -i` shell, where a capture that only root can read is refused: give
that user access to it, or start with `env -u SUDO_UID -u SUDO_GID memveil
shared`, and then a command after `--` runs as root too. Nothing of the capture,
and not its path, is stored in the new recording.

## Unknown and not measured

`unknown: REASON` means that the line was asked for and the capture cannot
answer. It never means zero. `not measured` means that nobody asked: without a
command there is no end of a workload that something could be late for.

The common reasons:

- `the kernel's list of the pages that it shares was empty, could not be read or changed
  each time`: as a rule a guest on Hyper-V that shared or gave back memory during each
  reading. Record again.
- `this kernel keeps no list of the pages that it shares, or does not let it be found`: a
  guest on Hyper-V with a kernel before 6.18, or one that hides the list. The rest of the
  screen holds.
- `on Hyper-V, and nothing that can be relied on says how it isolates this guest`: the
  hypervisor states no isolation, or the signs contradict each other.
- `not supported here yet`: the type of this confidential guest is not one of the
  four above.
- `the kernel counts 512 shared pages, the page tables show 514`: both must be equal on Intel
  TDX, and on Hyper-V with SEV-SNP or TDX. Else there is no total. Please report it.
- `the page tables could not be read in full`: the sentence below it says why. When the kernel
  does not list the symbols that the total needs, use one with `CONFIG_KALLSYMS_ALL=y`; the fix
  line of `memveil doctor` names it. Recording again does not help there, nor when the
  memory of the guest spans more than 16 TiB with its holes, or when reading takes more than 30
  seconds.
- `where it is` with a reason: a bounce pool could not be found or read, or the parts together
  are larger than the total. The total itself holds.
- `it is not known whether memory is encrypted`: only the page tables tell, and
  they were not read. Usually the recording ran without root, or was killed.
- `the guest type was not identified`: usually the recording ran without root. A
  guest behind a paravisor, or with only the `sev` flag, says so as root too.
- `the calls were not recorded`: the kernel does not allow the recording of the
  calls that share memory. The program prints why before the screen.
- `some calls were lost`, `a call was running when recording started or ended`
  and similar: the recording has a gap, so it cannot be sure. Record again.
- `the recording did not finish cleanly`: the recorder was killed, or the
  recording failed. The last line of the screen names the command that reads
  what is left. That command exits 4.

[All reason codes](for-tools.md#why-a-fact-is-unknown) are on the page for programs.

## Options

`--output DIR` names the new directory. The default is
`./memveil-shared-YYYYMMDD-HHMMSS`, in UTC. An existing path, also a link, is
refused before anything starts. The directory above it must exist.

`--duration DURATION` is the length of a recording without a command: a number of seconds,
or a number with `s`, `m` or `h`, such as `2m`.

`--after DURATION` is how long to go on at most after the command ended, from 1 to 300 seconds;
the default is 10. Memory that comes back later than that is in `still shared`. The recording
ends as soon as all memory is back that was shared while it ran, but not before 200
milliseconds. The page tables are then read once more as always. The whole time passes when:

- nothing new was shared, because older memory can still come back;
- a call to share or to give back failed, records were lost or a counter was not read;
- a driver gave the memory back in other pieces than it was shared.

After an early end nobody waits for older memory that is still to come back, or sees what is
shared later, such as by a reset that a driver does after some seconds. The line `COMMAND`
says how long the recording went on, such as `recorded for 2.36 s more of at most 30.0 s`.

`--from DIR` shows a recording that is there, also from another machine. It needs no root and
records nothing, so it takes no `--output`, `--duration`, `--after` or command. The first line
says when it was recorded and for how long. `memveil report DIR` prints the same screen. Of a
command that never started, or still ran when the program gave up, the recording says only that
its end was not recorded.

`--junit FILE` writes a new file for test frameworks: a test suite in the XML form of JUnit, with
one test case for the recording and one for each entry of `checks`, so for each limit. Over the
limit is a failure, not judged an error, each with the words of stderr. The file is there with
every exit code but 2. With 2 there was no test. When it exists already nothing is recorded, and
the exit code is 3. It also works with `--from`. Under `sudo` it belongs to you. With this option
a recording that did not finish cleanly ends with 4 also without a limit.

[Which limit for which question](everyday.md#in-ci) is on another page.

`--fail-if-grown SIZE` exits 5 when the total is more than SIZE larger than when this
recording started, or with `--since` than at the last reading of that recording.

`--fail-if-grown SIZE:MODULE` asks the same of one kernel module, always about this
recording: what it shared, less what came back. It needs no total. One driver cannot hide
behind another here, and a driver that shares new buffers and gives the old ones back
passes with `0`.

`--fail-if-kept SIZE` exits 5 when more than SIZE of new memory is still shared: shared
while recording and not given back. `--fail-if-kept SIZE:MODULE` counts only what that
kernel module shared. A driver that replaced its buffers does not pass with `0`, because
the new ones are new memory; `--fail-if-grown` is the limit for it.

`--fail-if-stray SIZE` exits 5 when more than SIZE of the shared memory is of a kind with `yes`
in the [table of kinds](#what-the-other-pages-are), at the end of the recording. So it finds what
a driver leaked before anybody looked. A driver that maps its shared buffer into a program is
counted as `process memory`: allow its size. Pages that nobody looked at can be stray, so a limit
that they can pass is not judged.

`--fail-if-over SIZE` exits 5 when the total at the end is more than SIZE.

`--fail-if-plain FOLDER` exits 5 when the disk below FOLDER is not encrypted by dm-crypt, at the
start or at the end of the recording. It is judged as the [disks](#disks-and-other-storage) are, for one folder:

- The mount that holds the folder counts, also a bind mount or a btrfs subvolume. All layers down
  to the last disk are followed: LVM, RAID, partitions. One open disk among several is enough.
  A null cipher counts as not encrypted.
- `not judged` is what is on no disk or cannot be followed: a network share, a shared folder of
  the host, FUSE, a file system in memory, overlay, ZFS, a disk that is a file (loop), a file
  system with a log on a second device, or a cipher that was not read, which needs root. The same
  holds for an encrypted disk with a file system that can have more disks and does not name them,
  such as f2fs. ext2 to ext4, xfs, btrfs, FAT, exFAT, NTFS (ntfs3), ISO 9660, UDF and squashfs
  can be judged.
- Another disk that is mounted below FOLDER, such as on `/work/cache`, is not looked at. Give the
  option once more for it.
- The recording keeps only `encrypted`, `plain` or `unknown` with the reason, never the path. On
  stderr and in the JSON the folders are `folder-1`, `folder-2` and so on, in the order of the
  command line. Like every argument, the path is in the list of processes while it records.
- A folder that does not exist is refused with exit code 2 before the recording begins.
- `--from DIR --fail-if-plain`, without FOLDER, judges the answers that the recording has. A
  recording that was made without the option is `not judged`.

SIZE is a number of bytes, or a number with `K`, `M` or `G`: `64M`. `0` allows nothing.
MODULE can be `vmlinux`: all code that is built into the kernel, as many drivers are in the
kernels of cloud images. `-` and `_` are the same in a name. A pool of the kernel that grew
does not count for a driver and not for `--fail-if-kept`: it stays for its next user.

In place of MODULE, `fn=NAME` is a function of the kernel: `--fail-if-kept 0:fn=vring_alloc_queue`.
It tells drivers apart that are built into the kernel, where `vmlinux` is one name for all of
them. NAME is compared with one function of each call stack, the one in the line `called from`:
the first that is not common code such as `dma_alloc_...` or `set_memory_...`. Its callers are not
recorded. These rules are its own:

- Such a name can change with every kernel: a function is renamed, or the compiler builds it into
  its caller. A name that the recording does not have is `not judged`, never `ok`.
- Memory whose call stack was not read or has no plain name can belong to NAME.
- Memory from before the recording is mostly given back by another function than the one that
  shared it. For `--fail-if-grown` it can then belong to NAME when the same driver gave it back,
  or code without a module name.
- Drivers can have functions of one name. NAME is then all of them together, but what one gave
  back does not set off what another one shared.
- A function that only gave memory back is `not judged` with `--fail-if-kept`.
- A pool that grew counts only for the function that made it larger, such as
  `fn=swiotlb_dyn_alloc`.

`--fail-if-grown` and `--fail-if-kept` can be given several times, once for the whole guest and
once for each module or function: `--fail-if-grown 0:hv_netvsc --fail-if-grown 1M:hv_storvsc`. Each is judged
by itself. The same limit twice is a wrong option: exit code 2.

One line on stderr says what each limit found, also when it holds. The reason for the exit
code is the last line:

```text
memveil shared: --fail-if-grown 0:hv_netvsc: ok: nothing more is shared
memveil shared: --fail-if-kept 0:hv_netvsc: over: 18.0 MiB (18870272 bytes) that was shared while recording is still shared
```

`not judged` and exit code 4 mean that nobody can tell. The line says why:

- The total is unknown, calls were lost, or the two recordings cannot be compared.
- The module shared nothing and gave nothing back. Most often the change did not happen,
  the name is wrong, or the driver is built into the kernel.
- Code without a module name shared or gave back memory that can belong to MODULE.
- The return of memory failed, and the numbers with and without it lie on two sides of SIZE.
  Pages from before the recording whose return failed are never certain to count: nobody
  saw that they were shared.
- Memory was shared or given back while a reading of the page tables ran, or after the
  last one: a limit on the total then has two possible answers. What a list with too many
  ranges leaves out can have been such memory.
- A call to share memory failed, and the page tables do not show that it shared nothing.
- For `--fail-if-plain`, nobody can tell what is below the folder.
- For `--fail-if-over`, the size of the kernel image could not be read.
- The command did not end with exit status 0.

What an `ok` relies on stands in brackets at its end. For example: the page tables were
not compared, older memory came back outside the two readings, a total is without the
kernel image, a pool grew, or calls were lost.

A limit that is certainly passed is 5, whatever else is unknown. `at least` and `at most`
stand in a line when only that is certain. Two things are taken as given. A driver gives
back only pages that are shared; the page tables check this, and `the page tables were not
compared` stands in the line where they could not. And pages whose return failed are not
shared again by somebody else.

`--format json` prints the same facts as [one line of JSON](for-tools.md#the-facts-of-memveil-shared).
The output of the command comes before it.

`--strict` exits 4 when any line is `unknown`, or when the command did not end with exit
status 0. `not measured` does not count. A line on stderr names each unknown fact and why,
at most five lines.

[One table](support.md#exit-codes) has the exit codes. 0 means that the screen was printed,
never that all is fine: without a limit or `--strict` it is also 0 when the command failed. If
the new recording itself did not finish, nothing is compared with `--since`, and the code 4 needs
a limit or `--strict`.

## The command

It starts when the recording listens. Only the process started here counts: if
it leaves others behind in the background, its end is still the end.

**User.** Under `sudo` the command runs as the user who called `sudo`, with the
groups of that user from the local group file, and cannot become root again.
Groups that come only from a directory service such as LDAP are missing. If
`SUDO_UID` and `SUDO_GID` do not name a user, the program refuses. Without
`sudo` the command runs as the current user: that is root in a root shell that
was opened without `sudo`, and under other tools such as `doas`. In a root shell
that `sudo` opened, it is still the user who called `sudo`.

**Files and terminal.** It has the same input, output and working directory.
Other open files are closed. The screen comes after its output.

**Environment.** It gets what `sudo` left of your environment, with `HOME`,
`USER`, `LOGNAME` and `SHELL` of its user and without the `SUDO_` variables.
`sudo` drops most other variables and can replace `PATH`. Give a full path, and
set variables like this:

```sh
sudo memveil shared -- env MODE=test ./my-workload
```

**Privacy.** The name, arguments and environment of the command are never stored, logged or
shown. Other users of the guest can see them in the process list, as for every program.

**Stop.** Ctrl-C reaches the command and ends the recording. The screen still
appears, for what was recorded, and limits are judged. `systemctl stop UNIT` and `kill -INT`
do the same. A command that goes on after five seconds gets
SIGTERM. If it goes on after five more, it is left alone and its process number
is printed. The recording goes on until the command ended. A second Ctrl-C ends it
at once, and then the recording does not say how the command ended. One more ends the last
reading of the page tables early, and then there is no total. If `memveil shared`
itself is killed with SIGKILL, the recording stops, but the command runs on.

## Without root

Only the disks need no root, except for the cipher of dm-crypt: without root such
a disk is `cipher not read`. `DEVICE MEMORY` is `unknown: needs root`, because
the kernel hides the addresses. Root of a container is not enough for it.

The last lines say what root adds: `The shared total needs root: sudo memveil shared`, or `Root
can show more: sudo memveil shared` where a total is not promised, such as on a guest of
unknown type. There is no such line where root adds nothing. An SEV-SNP guest is not identified
without root, but it can be seen that `/dev/sev-guest` exists and that only root can read it.

## Check the total yourself

A small Python script counts the same pages without MemVeil. It loads nothing
into the kernel, needs only Python's standard library, and reads the page tables
through `/proc/kcore`. It is short enough to read before you run it as root:
[kcore_walk.py](https://github.com/mingulov/memveil/blob/main/tests/vm/kcore_walk.py).

Run it right after a recording; on Intel TDX with the option `--tdx`:

```console
$ sudo python3 kcore_walk.py
mapped=524255 shared=17418
```

- `shared` is the number of 4 KiB pages in `SHARED AT THE END` without the line
  `kernel image`: that part is shared through another mapping, which the script
  does not walk. `mapped` can differ by a few pages, because loading the probe
  changes some.
- On Intel TDX `kernel=` is what the kernel counts itself.
- Memory that the guest shares or returns between the two makes them
  differ. So does loading a driver. On a quiet guest they are equal.
- A kernel in lockdown mode `confidentiality` lets nobody read `/proc/kcore`.

Our tests compare the two on every change, in a VM where a test module shares a
known number of pages.

## What it cannot show

- What the host did read. Nothing inside a guest can show that.
- A guest kernel that lies. MemVeil trusts it. This is not attestation.
- Whether network traffic is encrypted.
- **Memory that was shared below this kernel.** Firmware, a paravisor or an SVSM can share
  memory before or below it. The total does not have that.
- Memory shared only through another mapping than the direct map and the kernel image. An
  example is `memremap()`: it makes no call that MemVeil watches, and the total can miss it too.
- The page state of the host. MemVeil reads the guest's own page tables. The reading takes some
  time, and memory shared or taken back while it runs can be missed or counted.
- What is in the bounce pool. Its slots that are not in use are shared as well,
  and still hold old data until something overwrites them.
- What was disclosed. Shared does not mean disclosed: often it holds data that is encrypted
  already.

A [one-line bpftrace script](https://github.com/mingulov/memveil#is-this-more-than-a-bpftrace-script)
answers a smaller question.
