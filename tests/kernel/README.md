# Test-only DMA oracle module

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

`memveil_dma_oracle.c` (GPL-2.0-only, like all kernel-side sources)
drives a scripted sequence of DMA map, sync, and unmap calls
against a synthetic platform device and logs every raw call to
the kernel log with an `mv-oracle:` prefix. The VM harness
replays that log into the independent oracle ledger
(`tests/vm/oracle_ledger.py`) and compares it against MemVeil
reports over the same window.

Safety rules:

- The module refuses to load without `mv_oracle_arm=1`.
- It binds no real hardware and performs no DMA to real
  devices; all traffic targets its own platform device.
- It never imports MemVeil code and never applies reducer
  math. Ground truth only.
- Build with `make -C tests/kernel`; the makefile never
  installs or loads. Loading happens only inside the
  disposable VM gate, after the lifecycle probes it validates
  against are qualified.

The scripted traffic covers four operations (512, 1024, 2048,
4096 bytes): clean map/unmap cycles, a double sync, and one
mapping held open until unload to model an open mapping at the
horizon.

# Test-only region oracle module

`memveil_region_oracle.c` is an independent native request/result oracle.
It allocates exactly 1 to 256 contiguous owned pages with `__GFP_ZERO`.
It never reads or writes payloads after exposure, and neither the module
nor its harness logs addresses, PFNs, stacks, task names or kernel logs.
The product never consumes its ledger.

Build only, without installing or loading:

```sh
make -C /path/to/guest/kernel/build M="$PWD/tests/kernel" memveil_region_oracle.ko
python3 tests/kernel/test_region_oracle.py
python3 -m unittest discover -s tests/confidential -p 'test_owned*.py'
```

The offline test compiles the actual module against a native-operation
stub. It injects allocation, decryption, restoration and module-reference
failures, checks every free against an independent uncertainty flag,
checks zeroing and full-range operations, and tests concurrent commands.
ASan/UBSan cover the operation matrix. Mutations prove that removing the
free guard, releasing the pin on failure or omitting zeroing is detected.
This does not exercise a real kernel's memory encryption implementation.

## Ownership and operation

Only inside an explicitly authorized disposable guest, load with
`mv_region_oracle_arm=1 mv_region_oracle_pages=N mv_region_oracle_epoch=TOKEN`.
The token is a nonzero unsigned 64-bit decimal unique to this load. Loading
only allocates memory; it does not invoke a conversion API. Invalid parameters
and allocation failure occur before exposure. Initialization publishes the
allocation under the same mutex used by commands and unload.

The root-only parameters are under
`/sys/module/memveil_region_oracle/parameters/`:

- Write `share` to `command` once. A module reference is acquired before
  calling `set_memory_decrypted` on all N pages. Successful return retains
  the owned allocation for the declared observation interval.
- Write `restore` once. `set_memory_encrypted` receives the entire range.
  Its successful return releases the module reference. Normal `rmmod`
  subsequently frees the allocation. Unload never performs a conversion.
- Read `ledger` before removal. It contains at most two rows:
  `epoch=7 ordinal=1 direction=shared pages=3 result=0` followed by
  `epoch=7 ordinal=2 direction=private pages=3 result=0`.
  These are native call results, not a persistent state ledger.

The command mutex serializes concurrent writers. There is one allocation,
one epoch, one decryption attempt and at most one full-range restoration
attempt per load. Early, repeated or unknown commands are refused.

If decryption fails, the module immediately attempts a full-range restore:
a failure may have changed some pages. If restoration fails, it retains
the allocation and module reference permanently. No further conversion is
attempted, normal unload is blocked, and the guest must be rebooted.
Never force unload or deliberately inject a fatal failure on real SNP
hardware. The uncertainty guard also prevents freeing if unload is entered
unexpectedly, but forced removal destroys the ownership guarantee and is
prohibited. A native failure, missing ledger or uncertain cleanup fails the gate.

The lifetime mechanism follows Linux's documented
[sysfs active-reference and module-reference contract](https://github.com/torvalds/linux/blob/v6.11/include/linux/module.h).
The full-range failure policy follows the kernel's
[partial-update warning](https://www.kernel.org/doc/html/next/mm/kernel-page-tables.html#failures-and-partial-updates).
Each real guest still needs source review of its selected conversion and
restore semantics. Successful calls on ordinary Linux may be no-ops.

## Ordinary disposable-guest transport

After an independent safety review, boot an owned ordinary guest with
matching module bytes, readable BTF and the bpftrace version pinned in
`tests/vm/kernels.lock.json`. Inside that guest:

```sh
MEMVEIL_OWNED_REGION_GUEST=1 python3 tests/confidential/owned_region.py \
  --module tests/kernel/memveil_region_oracle.ko \
  --output /owned-export/region-transport --pages 3 --cycles 3 --retain-seconds 1 \
  --tracer /usr/bin/bpftrace
```

Measure the tracer path on the guest first (`command -v bpftrace`,
then `readlink -f` to canonicalize) and substitute it for
`/usr/bin/bpftrace` above. The runner requires an absolute path to a
regular file and refuses a missing, relative, or bare-name tracer
before any collection.

The output directory must not exist. The runner does not boot guests,
change policy, install packages, read kernel logs or force module removal.
It refuses an existing oracle module and confidential CPU capabilities.
The arming variable expresses explicit disposable-guest authorization; it
is not a detector of isolation and must never be set on a host.

Each cycle runs a zero-retention control and a retained/revert case in
separate loads with unique epochs. bpftrace starts the worker only after
attachment and uses per-CPU `count()` at both native entries and successful
returns, restricted to the worker process. Exactly one call per direction
must agree with the independently read native ledger. Every worker must
confirm ordinary unload and module disappearance. Tracer errors, missing
or extra counts, loss records, native failures and unproved cleanup fail.
Only parsed allowlisted metadata is retained; tracer diagnostics stay
unpersisted. On interruption, inspect cleanup receipts and reboot the guest
if cleanup is missing or unproved. Never replace cleanup uncertainty with PASS.

The receipt records module/source/runner/BTF/tracer hashes and kernel release.
The surrounding guest qualification must additionally bind the booted image,
config and kernel source identities, matching headers and tool locks.
A host-header build does not qualify the guest module. bpftrace shares the
conversion hooks with collection, so agreement has a shared-hook blind spot.
Transport PASS never proves a confidential transition or real guest admission.

# Test-only exposure oracle module

`memveil_exposure_oracle.c` is an independent native oracle for the
exposure fixture ledgers: owned share/restore cycles, a persistent
virtio-style queue, and quarantine accounting, each load carrying a
unique nonzero epoch. It refuses to load without
`mv_exposure_oracle_arm=1`, binds no real hardware, never reads or
writes payloads, and never logs addresses or kernel internals. The
product never consumes its ledger.

A stub-harness suite (`test_exposure_oracle.py`) pins the
failure-order semantics without a kernel: restore and exit-path
conversions stay gated on proven region state. Real KDIR build, load
and guest behavior need a lease and stay unproven until then.

# Test-only shared-memory witness module

`memveil_shared_witness.c` counts, by reading the page tables, how much
memory is mapped shared with the host, and shares and returns a known
number of its own pages. It takes nothing from MemVeil: the counts are
there to check the product's numbers. It never reads page contents and
never prints an address. The product never consumes its ledger.

Build only, without installing or loading:

```sh
make -C /path/to/guest/kernel/build M="$PWD/tests/kernel" memveil_shared_witness.ko
python3 tests/kernel/test_shared_witness.py
```

`tools/vm-sweep --witness` loads it in a throwaway guest. It compares the
sweep with these counts, and checks that a recording names this module, also
after it was unloaded, and that the conversion journal sees it as the caller.

`tools/vm-numbers` loads it with `pretend=1` in a guest without memory
encryption and compares `memveil shared` with the ledger.

The build asks the kernel tree whether modules can call `cc_mkdec()` and
falls back to `sme_me_mask`; it does not look at the kernel version.

Load it only in a disposable guest, with `arm=1`; it refuses to load
otherwise. `leave=1` keeps pages shared after unload. `pretend=1` is for a
guest without memory encryption, and loads only there: the no-execute bit,
which the direct map has on every page without code, then stands for the
mark of a private page. `share` maps its pages by 4 KiB entries and takes
the bit from them, `return` sets it again, and `walk` counts the pages
without it. The host sees all memory of such a guest in any case; this
tests how the pages are counted, not how a real mark is set. Parameters are in
`/sys/module/memveil_shared_witness/parameters/`. Write one command at a
time to `command` (root only):

- `walk` counts 4 KiB pages in the direct map, from the start of the
  lowest System RAM range to the end of the highest. `mapped` and
  `shared` cover that whole span, gaps included; `ram_mapped` and
  `ram_shared` cover only whole pages inside a System RAM range.
- `image START END` counts pages of the kernel image mapping. The two
  hexadecimal addresses are `_text` and `_end` from `/proc/kallsyms`.
  `pages` is the number of mapped pages, which can be below the size.
- `share ID PAGES` allocates 1 to 1024 pages under an ID from 0 to 15 and
  shares them. An ID is free again when all its pages are returned.
- `large ID` shares one 2 MiB block that a single entry maps, and leaves it
  one entry. It comes back only as a whole: `return ID 0 512`.
- `again ID` shares all pages of an ID once more, while they are shared.
- `pool ADDRESS` works only with `pretend=1`: it takes the mark from the
  default bounce pool, in large entries where the pool has them. The
  hexadecimal address is `io_tlb_default_mem` from `/proc/kallsyms`. Only a
  reboot sets the mark again. Kernels before 6.7 describe the pool in another
  way and refuse it.
- `return ID OFFSET PAGES` makes part of them private again. Every page
  in the range must still be shared.

`ledger` has one line per command that ran, with `ktime_get_ns()` times:

```text
walk start_ns=N end_ns=N mapped=N shared=N ram_mapped=N ram_shared=N
image pages=N shared=N
share id=N pages=N rc=N start_ns=N end_ns=N
again id=N pages=N rc=N start_ns=N end_ns=N
pool pages=N large=N
return id=N offset=N pages=N rc=N start_ns=N end_ns=N
```

A command that is refused before it does anything fails the write and has
no line. The ledger is one page: a command whose longest line might not
fit is refused with `ENOSPC`, so no result is cut or lost. Reload the
module for an empty ledger. A guest without memory encryption prints
`unsupported` instead of the shared counts.

A walk is a sample, not a snapshot. Other CPUs change mappings while it
runs, so compare it only when little changes between its two times. Do
not remove memory from the guest during a walk.

Unload returns every page still shared, unless `leave=1`. Pages that stay
shared, and pages whose conversion failed, are never converted again and
never freed; the kernel log says how many. Reboot the guest to get them
back. A result on an ordinary guest proves only that the calls run.

# Test-only scatter-list oracle module

`memveil_sg_oracle.c` maps and unmaps scatter lists of known size: flat
lists, lists chained from two and three arrays, and lists from the
kernel's own allocator with 300, 2048 and 5000 entries. The kernel log
has the entry count and the exact byte total of each, with the prefix
`mv-sg-oracle:`. The slots after a link hold a length too, so a reader
that does not follow the link reports a wrong size.

With `mv_sg_oracle_rounds=N` it instead times N rounds of one map and one
unmap for lists of 1, 128 and 2048 entries, with interrupts off, and logs
the median and the maximum. Compare a run without a recording and one
with a recording to see what the recording costs.

It refuses to load without `mv_sg_oracle_arm=1`, binds no real hardware
and performs no DMA to real devices. All traffic happens while it loads.
Load it only in a disposable guest:

```sh
make -C /path/to/guest/kernel/build M="$PWD/tests/kernel" memveil_sg_oracle.ko
```
