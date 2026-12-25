<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# First run on an unfamiliar guest

Use the 0.6.1 bundle on an x86-64 Linux guest you control.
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
"$MV" doctor --format json --capability "$caps"
"$MV" record --capability "$caps" --duration 3 --output "$work/first"
"$MV" report "$work/first"
"$MV" shared --from "$work/first" --format json
```

On a confidential guest the guest device (`/dev/sev-guest` or
`/dev/tdx_guest`) is usually readable only by root. Without root, `doctor`
then cannot name the type of the guest, and these two sources still work, because they
do not depend on the guest type. The capture records its platform as
`unknown` and the screen says so. A denied device is never treated as
proof of SNP or TDX. To identify the platform, or to use a source that needs
it, run the same commands with `sudo`; the refusal of such a source says this.
`report --since` then says that the platform is unknown, and compares the
rest.

`report` prints the screen of `shared` here, because all that was recorded is about what
the host can read. A recording that also traces I/O gets its metrics, and the last line
names the command for the screen. `report --metrics` prints the metrics of any recording.

`unknown` never means zero, and an unreadable control is not a disabled one. Listed device
ranges whose addresses are hidden do not say how many bytes they cover.

That a source was not recorded does not mean this kernel lacks the feature. Run a separate
passive check, such as `"$MV" doctor --format json --capability attempt-trace,copy-actual`,
to see current readiness and its reason. A passive match is not attachment;
attachment is not proof that this workload used the path. A partial mapping
inventory of an ordinary guest says nothing about a confidential one. The seal
of a recording shows that its files belong together, not that anybody outside
the guest has checked the guest or the host.

Exit 0 means the report was printed. On a partial capture,
`--strict` exits 4. To hold a recording to a number of your own, see
[a limit on the JSON report](observations-quick-tour.md#set-a-limit-on-the-json-report).

## How much memory is shared with the host?

On an AMD SEV, SEV-ES, SEV-SNP or Intel TDX guest, record the page tables and read
the first line. This source needs root:

```sh
sudo "$MV" record --capability census --duration 3 --output "$work/census"
sudo "$MV" report "$work/census"
```

```text
SHARED AT THE END     257.7 MiB of 3.85 GiB mapped RAM (6.5%)
  I/O bounce pool     256.0 MiB
  DMA pools           1.5 MiB, kernel reserve for device buffers
  kernel image        20 KiB
  other               168 KiB, owner not identified
    kernel            168 KiB, in use by it or given back a moment ago
```

The total is the memory mapped in the kernel's direct map that the mark in the
page tables says the host can read, counted by the sweep that closes the recording,
plus the decrypted section of the kernel image. On AMD the mark means private and
shared pages lack it; on Intel TDX it means shared, and the number is shown only when
the kernel counts the same. `memveil shared --from DIR --format json` has the exact
`shared_bytes` and `mapped_bytes`. The sweep takes some time, so memory shared or taken back
while it runs can be missed or counted. The line does not say whether sharing is
a fault, or whether the host read it.

The lines below the total say where that memory is:

- `I/O bounce pool`: the shared pages of the kernel's bounce pool (SWIOTLB) and
  of those that it added when the first was full, counted by the same sweep.
  Pages of the pool that are private are not in it.
- `DMA pools`: the kernel's pools for DMA memory taken in atomic context, as
  the kernel reports their size in debugfs. When debugfs is not mounted or
  kernel lockdown hides it, the line says `unknown` and these pages are in
  `other`.
- `kernel image`: the shared pages of the image's decrypted section, counted by a
  second short sweep over the mapping of the kernel image. They look private in the
  direct map, so they add to the first count. When the symbols are missing or hidden, the line says
  `unknown` and the total does not hold them.
- `other`: what is left. The evidence does not say who shared it, but the kernel's
  marks say [what the pages are](shared.md#what-the-other-pages-are).

When a part cannot be trusted, the line `where it is`, the fact `places` in JSON, gives the
reason and only the total and the kernel image are shown:

| Reason | Meaning |
|---|---|
| `more-than-one-pool` | The kernel uses more than one bounce pool: it adds some when the first is full. MemVeil counts up to 64, each by itself, but here one could not be read, one was added meanwhile, or the time was up. |
| `pool-range-not-found` | There is no default bounce pool, or the kernel's description of it could not be read or does not add up. The session evidence has a `bounce pool not found` line that says which. |
| `pool-differs` | The kernel's list and its page tables count the same total, but another part of it in the bounce pool. Only where both exist. |
| `parts-exceed-total` | The parts together are larger than the memory the sweep found shared. |

The total does not cover everything the host can read:

- Memory shared only through another mapping than the direct map and the kernel
  image is not counted. An example is memory that the kernel maps as shared with
  `memremap()`; it makes no call that MemVeil watches either.
- The slots of the bounce pool that are not in use are shared too, and still hold
  old data until something overwrites them.
- It reads the guest's own page tables, not the host's page state.

When the evidence does not carry a total, the line is `unknown` with no number. The
screen says why in words, and JSON has one of these codes as the `reason`:

| Reason | Meaning |
|---|---|
| `capture-or-metadata-unverified` | The capture is not finished or its integrity data does not verify. |
| `no-memory-encryption` | The kernel reports no memory encryption. The host can read all memory of an ordinary VM. |
| `platform-not-supported` | The recording did not identify an AMD SEV or Intel TDX guest, and Hyper-V states no isolation. |
| `no-kernel-list` | A guest on Hyper-V whose kernel keeps no list of the memory it shares (mainline has one since Linux 6.18), or hides it. |
| `kernel-list-not-read` | A guest on Hyper-V whose kernel has that list, but it could not be read, was empty, or changed during each reading. Record again. |
| `no-kernel-count` | Intel TDX: the kernel has no count of shared pages to compare with (it exists since Linux 6.10), or its symbols are hidden. |
| `kernel-count-differs` | Intel TDX, and Hyper-V with SEV-SNP or TDX: the kernel counts another number of shared pages than the page tables show. |
| `encryption-not-known` | The kernel reports no memory encryption, but on this CPU a guest with plain SEV or SEV-ES can look the same, and the page tables were not read. Record with `sudo` and `census`, on a kernel that lists its page-table symbols. A killed recording does not name the CPU; record again. |
| `census-not-recorded` | The recording did not select `census`. |
| `sweep-incomplete` | The closing sweep is missing, has gaps, or its counts do not add up. An earlier sweep is never used instead. |
| `no-encrypted-pages-seen` | No page carries the encryption mark, so shared and private cannot be told apart. |

The sweep covers everything from the first to the last page of RAM, with 4- or
5-level page tables. It repeats itself up to two times when the page tables or
the memory of the guest changed under it, and gives no number when that does
not help.

Recording again does not help with `sweep-incomplete` when the guest is outside
the limits of the sweep. The line below the reason tells these cases apart:

- The physical memory of the guest spans more than 16 TiB including holes, or
  30 seconds were not enough to read its page tables.
- The kernel does not list the page-table symbols, or hides them
  (`kernel.kptr_restrict` is 2), and `/proc/kcore` cannot be read either. On Intel
  TDX the symbols are needed.
- The kernel hides its memory map. The recorder needs root with `CAP_SYS_ADMIN` and
  `CAP_SYSLOG`.

## What was given back?

A recording with `object-lifetimes` on such a guest adds lines about
the calls that share memory with the host and take it back. Record `census` too,
so that the calls can be compared with the page tables:

```sh
caps=census,object-lifetimes,mapping-inventory,exposure-context
sudo "$MV" record --capability "$caps" --duration 60 --output "$work/shared"
sudo "$MV" report "$work/shared"
```

[The lines](shared.md#the-lines) says what each one means, and
[late, or just at the end](shared.md#late-or-just-at-the-end) how the end of a workload is
judged.

"Not given back" is a fact, not a fault: a driver keeps shared memory while it
works. Memory shared before the recording that did not come back appears only in the
total.

`called from` names the first kernel function in the call stack that is not a common
layer such as `dma_alloc_attrs` or `set_memory_decrypted`, and the first module in the
stack. It says where the call came from, not why. A module that was unloaded and loaded
again counts as loaded.

A name that is in doubt is `unknown`, with a reason. The pages are counted all
the same:

| Reason | Meaning |
|---|---|
| `names-refused-by-the-kernel` | This kernel does not let the recorder read call stacks here. |
| `stack-not-read` | The call stack could not be read for this share or return. |
| `stack-not-kept` | More than 1024 different call stacks were seen, or this one could not be read back. |
| `direct-caller-not-known` | The function that called for the share or return itself could not be proved from the stack. No function further up is named instead. This also happens when another tracer hooks the return of the same function (function graph tracing, a kretprobe), or with a very low `kernel.perf_event_max_stack`. |
| `stack-too-deep` | The stack has more callers than are read: 16, or fewer with a low `kernel.perf_event_max_stack`. The first module can be beyond them. |
| `symbol-not-found` | A caller has no name in the kernel's symbol table. |
| `name-not-plain` | A name has unusual characters or is too long. |
| `only-shared-layers` | Only common layers are in the stack. |
| `module-function-not-known` | The module is known. The function is start-up or exit code, for which the kernel prints a common name. |

`module unknown` with a reason means that the function is known, and that a
module further up may be missing.

For a function without a symbol of its own the kernel prints the function before
it, so the name can be that of a neighbour. This happens in modules stripped of
their symbols. The module is right all the same. Start-up code is
named while its module loads, when the module has the symbols. A function whose
last step is the call can have left the stack already; then its caller is named.

Any gap makes a line `unknown` with the reason and no number. The codes in JSON:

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
| `page-tables-differ` | The page tables changed in a way the calls do not explain. The line `page tables` has the number of pages. |
| `workload-end-not-recorded`, `workload-end-rejected` | There is no usable end of a workload to compare with. |
| `shared-while-the-workload-ended` | A share overlaps the end of the workload and came back, so nobody knows whether it was shared before that end. No other range was certainly late. |

The line `page tables` is also `unknown` when a sweep is missing, incomplete or
covers other memory (`sweep-missing`, `sweep-incomplete`,
`sweeps-differ-in-extent`, `sweep-outside-the-window`), when no page carries the
encryption mark (`no-encrypted-pages-seen`), when a call ran during a sweep
(`operation-during-a-sweep`), when memory was shared or returned after the last
sweep, so that the total misses it too (`changed-after-the-last-sweep`), and
when a failed call could explain a difference or came before or after both
sweeps (`failed-call`).

## Did anything stay shared?

```sh
sudo ./bin/memveil shared -- ./my-workload
```

This records while the command runs and for a while after. The screen then says
what was shared during the recording and not given back, and what came back
after the command ended. These lines need root and an AMD SEV or Intel TDX guest, or
one that Hyper-V isolates. A machine without memory encryption gets one line instead. See
[what can the host read](shared.md).

A mapping can outlive its original file descriptor. This is a guest resource
lifetime, not proof of page residence, physical sharing or host access.

## Optional local controls

To test the observation setup, record once while idle and once while you
[read a file from the disk](ordinary-io.md#virtio-and-swiotlb). The bytes that
the read completed are not DMA bytes. Do not subtract idle activity as if
it were attributable to a process. Saving a reference is optional.
