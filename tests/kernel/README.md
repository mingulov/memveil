# Test-only DMA oracle module

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

`memveil_dma_oracle.c` (GPL-2.0-only, like all kernel-side sources)
drives a scripted sequence of DMA map, sync, and unmap calls
against a synthetic platform device and logs every raw call to
the kernel log with an `mv-oracle:` prefix. `tools/vm-numbers`
loads it in a guest and compares this log with MemVeil's report.

Safety rules:

- The module refuses to load without `mv_oracle_arm=1`.
- It binds no real hardware and performs no DMA to real
  devices; all traffic targets its own platform device.
- It never imports MemVeil code and never applies reducer
  math. Ground truth only.
- Build with `make -C tests/kernel`; the makefile never
  installs or loads. Load it only in a disposable guest.

The scripted traffic covers four operations (512, 1024, 2048,
4096 bytes): clean map/unmap cycles, a double sync, and one
mapping held open until unload to model an open mapping at the
horizon.

Of the scenarios, the number check loads three: 3 asks for 4096
bytes of a mapping of 1024, 4 for a copy after the unmap, and 8
for three mappings that are too large for any bounce pool.
With `mv_oracle_witness=1` the log says how many bytes the
kernel really copied.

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
after it was unloaded.

`tools/vm-numbers` loads it with `pretend=1` and then with `pretend=2` in a
guest without memory encryption and compares `memveil shared` with the ledger.
It also builds two copies with other names, `memveil_driver_a` and
`memveil_driver_b`: two drivers that share and return pages of their own.

The build asks the kernel tree whether modules can call `cc_mkdec()` and
falls back to `sme_me_mask`; it does not look at the kernel version.

Load it only in a disposable guest, with `arm=1`; it refuses to load
otherwise. `leave=1` keeps pages shared after unload. `pretend=1` is for a
guest without memory encryption, and loads only there: the no-execute bit,
which the direct map has on every page without code, then stands for the
mark of a private page. `share` maps its pages by 4 KiB entries and takes
the bit from them, `return` sets it again, and `walk` counts the pages
without it. With `pretend=2` it is the other way round, as on Intel TDX: bit 53,
which neither the processor nor Linux uses, stands for the mark of a shared page.
The variables `witness_mask`, `witness_status` and `witness_nr_shared` stand for
`sme_me_mask` or `cc_mask`, `sev_status` and `nr_shared` of the kernel. The host
sees all memory of such a guest in any case; this tests how the pages are
counted, not how a real mark is set. Parameters are in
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
- `open START END` works only with `pretend=1`: it shares the pages of this
  part of the kernel image, in the mapping of the image alone. It has no line in
  the ledger; `image` counts them.
- `miscount` works only with `pretend=2`: it makes `witness_nr_shared` wrong by one.
- `page NUMBER` works only with `pretend`: it shares the page with this number,
  whoever has it. The number is not in the ledger.
- `kinds` works only with `pretend`, once: it shares one page of a slab, the page
  table that maps the stack of the caller, and a block of 1024 pages that it then
  frees. The slab page is private again after the module is unloaded.
- `pool ADDRESS` works only with `pretend`: it shares the
  default bounce pool, in large entries where the pool has them. The
  hexadecimal address is `io_tlb_default_mem` from `/proc/kallsyms`. Only a
  reboot makes it private again. Kernels before 6.7 describe the pool in another
  way and refuse it.
- `return ID OFFSET PAGES` makes part of them private again. Every page
  in the range must still be shared.

`ledger` has one line per command that ran, with `ktime_get_ns()` times:

```text
walk start_ns=N end_ns=N mapped=N shared=N ram_mapped=N ram_shared=N
image pages=N shared=N
share id=N pages=N rc=N start_ns=N end_ns=N
again id=N pages=N rc=N start_ns=N end_ns=N
page pages=1
kinds slab=1 table=1 free=1024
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
