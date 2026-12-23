<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# First run on an unfamiliar guest

Use the 0.6.0 bundle on an x86-64 Linux guest you control.
You do not need a previous capture, a provider account or guest attestation.
MemVeil trusts what the guest reports. It does not observe the
host, prove which pages the host accessed, or decide what sharing is allowed.

## One command

```sh
sudo ./bin/memveil shared
```

It records for ten seconds and prints one screen: what memory the host can
read, what was given back, and what is not known, with the reason. Put
`-- COMMAND` behind it to record while a command runs. Without root it shows
what it can. [What the host can read](shared.md) explains each line. The rest
of this page does the same in single steps.

## Ask one question of this machine

From the unpacked bundle, check the two rootless sources, then record in a
**new** directory. Stop if the requested selection is refused. No automatic
fallback or privileged tracing is needed.

```sh
MV="./bin/memveil"
caps=mapping-inventory,exposure-context
work=$(mktemp -d)
"$MV" doctor --json --capability "$caps"
"$MV" record --capability "$caps" --duration 3 --output "$work/first"
"$MV" report --assessment "$work/first"
"$MV" report --assessment --format json "$work/first"
```

On a confidential guest the guest device (`/dev/sev-guest` or
`/dev/tdx_guest`) is usually readable only by root. Without root, `doctor`
then reports `guest: unknown` and these two sources still work, because they
do not depend on the guest type. The capture records its platform as
`unverified` and the assessment says so. A denied device is never treated as
proof of SNP or TDX. To identify the platform, or to use a source that needs
it, run the same commands with `sudo`; the refusal of such a source says this.
An `unverified` capture cannot satisfy a policy that names a platform and
cannot be compared with another capture.

Look at the question, evidence, guest-clock bounds and next check, not just
the exit code. For example, two valid counter readings with no increase
can establish **zero increments in that interval**. An unreadable dump
control is **unknown**, not disabled. Counted MMIO labels with all ranges
redacted do not establish a byte footprint. Guest-wide retained copy
records may establish a lower bound when their source and semantics qualify;
no such records without a path witness do not establish zero traffic.

The source list separates what the capture declared from what was observed.
`not-recorded` does not mean this kernel lacks the feature. Run a separate
passive check, such as `"$MV" doctor --json --capability attempt-trace,copy-actual`,
to see current readiness and its reason. A passive match is not attachment;
attachment is not proof that this workload used the path. Do not equate
an ordinary guest's partial mapping inventory with SNP, TDX or Hyper-V
qualification. A sealed recording establishes local consistency, not external
appraisal of the guest or host.

Absent a policy, exit 0 means the descriptive report rendered. To see the
difference between a witnessed contradiction and an unanswerable rule,
use this **synthetic** offline example:

```sh
./bin/memveil report --assessment --strict --policy examples/policies/dma-queue-demo.json examples/ordinary-dma-synthetic
```

The recorded queue use contradicts `no-queue-use`; the peer-permission rule
remains inconclusive. The command exits 5. On a partial capture, ordinary
`--strict` can exit 4. A single observed event cannot satisfy an unrelated
rule. Choose your own rule and scope; a long-lived resource is not a
violation just because it is long-lived.

## How much memory is shared with the host?

On an AMD SEV-SNP guest, record the page tables and read the first row. This
source needs root:

```sh
sudo "$MV" record --capability census --duration 3 --output "$work/census"
sudo "$MV" report --assessment "$work/census"
```

```text
shared-with-host: observed [guest-page-tables.end-of-recording] 257.7 MiB of 3.85 GiB mapped RAM (6.5%) at the end of the recording
  I/O bounce pool: 256.0 MiB
  DMA pools: 1.5 MiB
  kernel image: 20 KiB
  other: 168 KiB, owner not identified
```

The total is the memory mapped in the kernel's direct map without the
encryption mark, counted by the sweep that closes the recording, plus the
decrypted section of the kernel image. JSON carries the exact `shared-bytes`
and `mapped-bytes`. The sweep takes some time, so memory shared or taken back
while it runs can be missed or counted. The row does not say whether sharing is
a fault, or whether the host read it.

The lines below the total say where that memory is:

- `I/O bounce pool`: the shared pages of the kernel's default bounce pool
  (SWIOTLB), counted by the same sweep. Pages of the pool that are private are
  not in it.
- `DMA pools`: the kernel's pools for DMA memory taken in atomic context, as
  the kernel reports their size in debugfs. When debugfs is not mounted or
  kernel lockdown hides it, the line says `not measured` and these pages are in
  `other`.
- `kernel image`: the used part of the image's decrypted section, counted
  from its size: the distance between its symbols. These pages are shared in the
  kernel image mapping and look private in the direct map, so they add to the
  sweep's count. When the symbols are missing or hidden, the line says
  `not counted` and the total does not hold them.
- `other`: what is left. The evidence does not say who shared it.

JSON carries them as `bounce-pool-bytes`, `dma-pool-bytes`,
`kernel-image-bytes` and `other-bytes`. A part that was not measured is absent,
never zero.

When a part cannot be trusted, a `no split` line, `no_split` in JSON, gives the
reason and only the total and the kernel image are shown:

| Reason | Meaning |
|---|---|
| `more-than-one-pool` | The kernel uses more than one bounce pool. It can add some when the first is full. |
| `pool-range-not-found` | There is no default bounce pool, or the kernel's description of it could not be read or does not add up. The session evidence has a `bounce pool not found` line that says which. |
| `parts-exceed-total` | The parts together are larger than the memory the sweep found shared. |

The row does not cover everything the host can read:

- Memory shared only through another mapping than the direct map and the kernel
  image is not counted. An example is memory that the kernel maps as shared with
  `memremap()`; it makes no call that MemVeil watches either.
- The slots of the bounce pool that are not in use are shared too, and still hold
  old data until something overwrites them.
- The row reads the guest's own page tables, not the host's page state.

When the evidence does not carry a total, the row is `unknown` with one of
these reasons and no number:

| Reason | Meaning |
|---|---|
| `capture-or-metadata-unverified` | The capture is not finished or its integrity data does not verify. |
| `platform-not-supported` | The recording did not identify an SEV-SNP guest. TDX, Hyper-V, ordinary and unidentified guests are not supported here yet. |
| `encryption-not-known` | The kernel reports no memory encryption, but on this CPU a guest with plain SEV or SEV-ES can look the same, and the page tables were not read. Record with `sudo` and `census`, on a kernel that lists its page-table symbols. A killed recording does not name the CPU; record again. |
| `census-not-recorded` | The recording did not select `census`. |
| `sweep-incomplete` | The closing sweep is missing, has gaps, or its counts do not add up. An earlier sweep is never used instead. |
| `no-encrypted-pages-seen` | No page carries the encryption mark, so shared and private cannot be told apart. |

When [`memveil shared`](shared.md#without-root) runs without root and root would
help, its JSON has the fact `root` with status `not_measured` and one of these
reasons:

| Reason | Meaning |
|---|---|
| `the-shared-total-needs-root` | This is an SEV-SNP guest: `/dev/sev-guest` exists and only root can read it, or the guest is already identified. Root gives the total. |
| `root-can-show-more` | Root can identify the guest, or read whether pages carry the encryption mark. A total is not promised. |

The sweep covers everything from the first to the last page of RAM, with 4- or
5-level page tables. It repeats itself up to two times when the page tables or
the memory of the guest changed under it, and gives no number when that does
not help.

Recording again does not help with `sweep-incomplete` when the guest is outside
the limits of the sweep. The next check in the row tells these cases apart:

- The physical memory of the guest spans more than 16 TiB including holes, or
  30 seconds were not enough to read its page tables.
- The kernel does not list the page-table symbols.
- The kernel hides its memory map or symbol addresses. The recorder needs root
  with `CAP_SYS_ADMIN` and `CAP_SYSLOG`, and `kernel.kptr_restrict` must not
  be 2.

## What was given back?

A recording with `object-lifetimes` on an AMD SEV-SNP guest adds four rows about
the calls that share memory with the host and take it back. Record `census` too,
so that the calls can be compared with the page tables:

```sh
caps=census,object-lifetimes,mapping-inventory,exposure-context
sudo "$MV" record --capability "$caps" --duration 60 --output "$work/shared"
sudo "$MV" report --assessment "$work/shared"
```

| Row | Says |
|---|---|
| `not-given-back` | Ranges and pages shared while recording and still shared at the end. `pages-with-a-failed-return` counts those whose return was tried and failed. Without a comparison with the page tables such pages are not counted as kept: `pages-with-a-failed-return-state-not-known` lists them apart, and the other numbers, also those of the callers, end in `-at-least`. `pages-with-a-failed-return-and-no-share-seen` counts pages whose return failed and that were shared before the recording, or never. |
| `given-back` | Pages shared and returned. Pages returned without a share seen are counted apart: they were shared before the recording, or never. |
| `given-back-late` | Ranges shared while recording and before the workload ended whose last return came after it, with bounds on the longest delay. When a call ran just as the workload ended, `late-ranges-at-least` and `late-pages-at-least` count what is certainly late, and the ranges that cannot be sorted are counted apart: see below. Pages returned without a share seen are listed, but nobody knows when they came back. It needs a recording with a workload boundary. |
| `page-table-check` | Whether the calls explain the net change in the page tables between the first and the last sweep, or by how many pages they differ. |

The end of a workload is known only to some milliseconds, and programs return
memory as they exit. So `given-back-late` can also hold:

| Number | Meaning |
|---|---|
| `ranges-returned-as-the-workload-ended` | The last return overlaps that end. It came at most `longest-delay-as-the-workload-ended-upper-ns` after it. `pages-returned-as-the-workload-ended-at-most` counts what came back of these ranges; some of it can have come earlier. |
| `ranges-shared-as-the-workload-ended` | The share overlaps that end, and `returned-pages-in-ranges-shared-as-the-workload-ended` pages came back, the last of them then or later. |
| `longest-certain-delay-lower-ns`, `longest-certain-delay-upper-ns` | Bounds on the longest delay among the ranges that are certainly late. Another one can have come back later still. |

`late-ranges-at-least=0` with only returned ranges beside it means that nothing came
back later than `longest-delay-as-the-workload-ended-upper-ns` after the workload ended.

"Not given back" is a fact, not a fault: a driver keeps shared memory while it
works. Memory shared before the recording that did not come back appears only in
`shared-with-host`.

`not-given-back` also lists where the shares were called from, most pages first:

```text
not-given-back: observed [guest-wide.pages-shared-while-recording] ranges=3 pages=11 pages-with-a-failed-return=0
  called from example_ring_alloc [example_net]: ranges=2 pages=8
    the module in this call stack is no longer loaded
  called from vring_alloc_queue: ranges=1 pages=3
```

The name is the first kernel function in the call stack that is not a common
layer such as `dma_alloc_attrs` or `set_memory_decrypted`. In brackets is the
first module in the stack; without brackets there is none. It says where the
call came from, not why. The text lists ten callers, the JSON all of them in
`sharers`. A module that was unloaded and loaded again counts as loaded.

A name that is in doubt is `unknown`, with a reason. The pages are counted all
the same:

| Reason | Meaning |
|---|---|
| `names-refused-by-the-kernel` | This kernel does not let the recorder read call stacks here. |
| `stack-not-read` | The call stack could not be read for this share. |
| `stack-not-kept` | More than 1024 different call stacks were seen, or this one could not be read back. |
| `direct-caller-not-known` | The function that called for the share itself could not be proved from the stack. No function further up is named instead. This also happens when another tracer hooks the return of the same function (function graph tracing, a kretprobe), or with a very low `kernel.perf_event_max_stack`. |
| `stack-too-deep` | The stack has more callers than are read: 16, or fewer with a low `kernel.perf_event_max_stack`. The first module can be beyond them. |
| `symbol-not-found` | A caller has no name in the kernel's symbol table. |
| `name-not-plain` | A name has unusual characters or is too long. |
| `only-shared-layers` | Only common layers are in the stack. |
| `module-function-not-known` | The module is known. The function is start-up or exit code, for which the kernel prints a common name. |

`module unknown` with a reason means that the function is known, and that a
module further up may be missing.

For a function without a symbol of its own the kernel prints the function before
it, so the name can be that of a neighbour. This happens in modules stripped of
their symbols. The module in brackets is right all the same. Start-up code is
named while its module loads, when the module has the symbols. A function whose
last step is the call can have left the stack already; then its caller is named.

Any gap makes a row `unknown` with the reason and no number:

| Reason | Meaning |
|---|---|
| `records-lost`, `table-full` | Not every call was recorded. |
| `call-start-unknown` | The start of a call was not recorded, for example because it was already running. |
| `call-at-the-window-edge` | A call was running when recording started or ended. |
| `overlapping-operations` | Two calls named the same page at the same time, so their order is unknown. |
| `share-failed` | A share failed. The kernel may have shared some of its pages. |
| `failed-call` | A return failed, and the kernel may have taken back some of its pages. |
| `page-count-invalid` | A call named an impossible number of pages. |
| `other-mapping` | A call named pages outside the direct map, which can be the same memory at another address, or other memory the second time. |
| `direct-map-unknown` | The start of the direct map could not be read, so other mappings could not be told apart. |
| `too-many-ranges` | More than 4096 ranges were shared. |
| `page-tables-differ` | The page tables changed in a way the calls do not explain. `page-table-check` has the number of pages. |
| `workload-end-not-recorded`, `workload-end-rejected` | There is no usable end of a workload to compare with. |
| `shared-while-the-workload-ended` | A share overlaps the end of the workload and came back, so nobody knows whether it was shared before that end. No other range was certainly late. |

`page-table-check` is also `unknown` when a sweep is missing, incomplete or
covers other memory (`sweep-missing`, `sweep-incomplete`,
`sweeps-differ-in-extent`, `sweep-outside-the-window`), when no page carries the
encryption mark (`no-encrypted-pages-seen`), when a call ran during a sweep
(`operation-during-a-sweep`), when memory was shared or returned after the last
sweep, so that the total misses it too (`changed-after-the-last-sweep`), and
when a failed call could explain a difference or came before or after both
sweeps (`failed-call`).

## Which disks can the host read?

A confidential guest keeps its memory private, but disk blocks leave it. The
host can read every block that the guest did not encrypt first. The
`block-io-protection` row lists the mounted filesystems and swap areas:

```text
block-io-protection: observed [guest-view.mounts-and-swap-at-open] no-dm-crypt=1 null-cipher=0 dm-crypt=1 cipher-not-read=0 unknown=0
  no-dm-crypt: root on nvme0n1p1 (ext4)
  dm-crypt: data on dm-0 (xfs)
```

A filesystem counts as `dm-crypt` only when every path that was seen below it
passes a dm-crypt layer whose cipher the kernel names, and that is not the null
cipher.
dm-verity and dm-integrity do not encrypt. With a null cipher dm-crypt writes
plain text: such a volume is `null-cipher`, and the host can read it. Without
root, or on a kernel that does not name the cipher, the volume is
`cipher-not-read`. A stack that could not be followed to the last device is
`unknown`, with the reason. The reason `second-device` means that the mount
options name another device for a log, a journal or real-time data; it is not
followed, and only a main device that is already open stays the answer. Second
devices that the mount table does not show are missed: f2fs on several devices,
and an ext4 journal on another device that the options do not name.

Storage that is on no disk has its own names: `served-by-the-host` (such as
virtiofs or 9p), `over-the-network` (such as NFS or SMB) and
`served-by-a-program` (other FUSE filesystems, only counted).

The row reports what the guest kernel says at the start of the recording. What
stays unknown: who holds the key, whether something encrypts inside a filesystem
(fscrypt, ZFS) or on the network, and whether the host changed blocks. The host
still sees sizes, positions and timing, and can change blocks unnoticed unless
the guest also checks integrity. Devices that are not mounted are not listed.

`network-io-protection` is always `unknown`: the kernel cannot see whether an
application uses TLS.

## Did anything stay shared?

```sh
sudo ./bin/memveil shared -- ./my-workload
```

This records while the command runs and for a while after. The screen then says
what was shared during the recording and not given back, and what came back
after the command ended. These lines need root and an AMD SEV-SNP guest that is
not on Hyper-V. A machine without memory encryption gets one line instead. See
[what can the host read](shared.md).

A mapping can outlive its original file descriptor. This is a guest resource
lifetime, not proof of page residence, physical sharing or host access.

## Did a DMA-BUF outlast completion?

For a capture with `shared-buffers` evidence and a workload marker,
`report --assessment` adds `dma-buf-handoff`. The opening rootless example
does not request those sources. The row counts retained guest-wide buffer
pairs. It cannot attribute a buffer to your workload or identify a holder.

For example, suppose an export ended before the controller's completion
interval of 100–110 ms and final release occurred at 130–135 ms. The
release delay was 20–35 ms. The row reports bounds on the longest delay
among qualifying pairs, in nanoseconds. Both endpoints must belong to the
same generation and fall within the verified source and active windows.
Even a short follow-up can retain a complete pair. A tie with a completion
bound, a competing endpoint, or a release seen only during drain cannot
qualify that pair. An FD close or a reference decrement alone does not
establish final release. If no pair qualifies, the answer stays unknown.

## Optional local controls

If you want to test the observation setup, use the bundled
`examples/ordinary-storage-io/README.md`. Its `--local-controls SEED` mode
balances idle, two memory-only sizes and an owned direct-file read in two
blocks. Each run has the same configured cap, not necessarily the same
elapsed time; inspect actual windows and the path-specific witness. Completed
logical bytes alone are not DMA bytes. Do not subtract idle activity as if
it were attributable to a process. Saving a reference is optional.
