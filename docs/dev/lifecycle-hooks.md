<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Lifecycle hooks

These are the kernel functions that MemVeil hooks to record bounce buffer
mappings (`mapping-lifecycle`) and copies (`copy-actual`), and what each record
means. Before a recording the running kernel is checked: each function must
exist, can be traced and have the signature below in the kernel's BTF.
Anything else refuses.

## Attach points

The lifecycle and copy programs, which are inside the binary, attach to seven
kernel functions.

| Probe program | Attach | Kernel function |
| --- | --- | --- |
| `mv_map_result` | fexit | `swiotlb_tbl_map_single` |
| `mv_map_again` | fexit | `swiotlb_tbl_map_single` |
| `mv_map_enter` | fentry | `swiotlb_map` |
| `mv_map_outer` | fexit | `swiotlb_map` |
| `mv_unmap` | fentry | `__swiotlb_tbl_unmap_single` |
| `mv_release` | fentry | `swiotlb_release_slots` |
| `mv_sync_device` | fentry | `__swiotlb_sync_single_for_device` |
| `mv_sync_cpu` | fentry | `__swiotlb_sync_single_for_cpu` |
| `mv_bounce` | fentry | `swiotlb_bounce` |
| `mv_bounce_exit` | fexit | `swiotlb_bounce` |

`mv_bounce_exit` catches copies that `mv_bounce` missed, and `mv_map_again`
mappings that `mv_map_result` missed; they are not separate sources (see
[Recursion fallback](#recursion-fallback)).

The attempt tracepoint `swiotlb:swiotlb_bounced` is the only source of attempts.
A second program on it, `mv_bounce_caller`, counts them by the code that asked
for the bounce buffer (`bounce-callers`, see [Callers](#callers)).

## Choosing the sources

Without a list `record` takes `attempt-trace`, and `bounce-callers` where it can
run. Attempts are also recorded when the list names `attempt-trace`,
`mapping-lifecycle`, `copy-actual` or `io`. A list of only other sources
records none. Mappings and copies are recorded only when asked for:

```sh
sudo memveil record --output DIR \
    --capability attempt-trace,mapping-lifecycle,copy-actual
```

`--capability` takes a comma-separated list without spaces; `mapping-lifecycle`
and `copy-actual` include `attempt-trace`.
The hooks that each source needs are fixed: `mapping-lifecycle` needs the map
exit, the entry and exit of `swiotlb_map`, the unmap entry and the release entry;
`copy-actual` needs the two sync entries and the bounce entry. `census`,
`mapping-inventory` and `exposure-context` attach no hook.

A source that cannot be used refuses the whole recording with exit 3 and names
the hook and the reason; `--capability io` goes on with the others. `memveil
doctor` shows the reason for each source. A requested source is never recorded without its checks.

## Callers

`bounce-callers` answers which code causes the bounces. For each one the kernel
adds to a table of counts and bytes, by device and by call stack. The table is
read at each checkpoint and at the end. `session.json` has it as
`bounce_callers`: device, function, module, attempts and bytes, the most bytes
first. The function is the first one in the call stack that is not a common
layer, such as `dma_map_page_attrs`; the
[reasons for a missing name](../for-tools.md#why-a-name-is-unknown) are those of the shares.

- Alone (`--capability bounce-callers`) it writes no record for each bounce. The
  recording stays small however long it runs, and nothing can be lost because the
  recorder is slow. It has no times: it says how much, not when.
- The table has room for 1,024 pairs of device and call stack. What comes later, or
  has a call stack that cannot be read, is counted in one row without a function and a
  device. With `--device` that row stays: it can hold calls of the device.
- `missed_calls` is the number of bounces that are in no row: the kernel skips a program
  that is already running on the same processor, or the call could not be read. Where the
  kernel does not say how many it skipped, it is `null`.
- Beside `attempt-trace` it starts a moment earlier and stops a moment later, so
  its sums can be a few attempts higher.

## Writeback

`writeback-delay` has one program, `mv_writeback`, on the tracepoint
`writeback:writeback_single_inode`. It needs no type data: the places of `name`,
`dirtied_when` and `wrote` are read from the `format` file of the running kernel. A field that
is not there or has another type refuses the source with `layout-missing`.

- A write with `wrote` above 0 counts. `wrote` is not used as a size: before Linux 6.5 it can
  count a large folio as one page. The wait is `bpf_jiffies64()` less `dirtied_when`, modulo
  2^64. The kernel sets `dirtied_when` at the first change after the file was clean, and again
  when it puts the file back in its queue (`redirty_tail`).
- The kernel has one row for each backing device: the longest wait, and 240 classes of
  the wait in ticks. The first 16 classes are exact; then a class ends at most an eighth after
  its start. A share in the report is the end of its class, and never above the longest.
- The length of a tick is the resolution that the kernel states for its coarse clock, if it is
  that of 100, 250, 300 or 1000 ticks a second. Else the report has the counts without times.
- `writes_not_counted` are writes that the kernel did not show the program or whose record it
  could not read. Where the kernel does not say how many it skipped, the count is missing.
- `fsync`, `msync`, `sync_file_range`, `O_SYNC` and `O_DIRECT` do not pass this tracepoint, nor
  do `filemap_flush` of a file system, data in a journal, and page reclaim.
- The names of the devices are read at each checkpoint and at the end, and only the sums of
  each kind of disk are stored. The kind is that of a disk with the same `DISKSEQ` and the same
  layers before the first count and at the reading; else it is not known.

## Signatures

These are the signatures of Linux 7.0 (`phys_addr_t` and `size_t` are 64-bit;
`dma_data_direction` is 0 BIDIRECTIONAL, 1 TO_DEVICE, 2 FROM_DEVICE, 3 NONE).
The running kernel's BTF must have them. Linux 7.3 passes `attrs` of
`swiotlb_tbl_map_single` as a pointer, and that form is accepted too.

```c
phys_addr_t swiotlb_tbl_map_single(struct device *dev,
    phys_addr_t orig_addr, size_t mapping_size,
    unsigned int alloc_align_mask, enum dma_data_direction dir,
    unsigned long attrs);
dma_addr_t swiotlb_map(struct device *dev, phys_addr_t paddr,
    size_t size, enum dma_data_direction dir,
    unsigned long attrs);
void __swiotlb_tbl_unmap_single(struct device *dev,
    phys_addr_t tlb_addr, size_t mapping_size,
    enum dma_data_direction dir, unsigned long attrs,
    struct io_tlb_pool *pool);
void swiotlb_release_slots(struct device *dev,
    phys_addr_t tlb_addr, struct io_tlb_pool *pool);
void __swiotlb_sync_single_for_device(struct device *dev,
    phys_addr_t tlb_addr, size_t size,
    enum dma_data_direction dir, struct io_tlb_pool *pool);
void __swiotlb_sync_single_for_cpu(struct device *dev,
    phys_addr_t tlb_addr, size_t size,
    enum dma_data_direction dir, struct io_tlb_pool *pool);
void swiotlb_bounce(struct device *dev, phys_addr_t tlb_addr,
    size_t size, enum dma_data_direction dir,
    struct io_tlb_pool *mem);
```

The copy probe has no structure layout of its own: the program finds each place
and width in the type data of the running kernel and hands them to the probe in
the table `mv_copy_offs`. From it the probe reads the pool start, end, slot count
and slots, then the original address and size of the slot, and the device's
`min_align_mask`. A place that is not found, or has another width, refuses the
copy source. A direction value that matches none counts as malformed, never a
guess. A pool whose span is not its number of slots gives an event with the
reason SHIFT.

`mv_bounce` repeats the length rule of `swiotlb_bounce`, and no type
data states that rule. A kernel whose `io_tlb_slot` has no `pad_slots`
may have the older rule, so it refuses the copy source: the copy-length
rule of this kernel is not known. Mainline has the member and the
current rule from 6.9. Stable 6.6 kernels have the member and the older
rule; there the bounce functions take other arguments, which refuses the
copy source as well. A kernel with the member, the pool argument and the
older rule would not be recognised; none is known.

The map, unmap, sync and bounce probes use the device and the bounce address only
as a key inside the kernel; `mv_bounce` also reads the pool slot to work out the
copied length. No address and no device name leaves the kernel: records carry
sizes, directions, flags and a generation number that names a mapping without
saying where it is.

- `swiotlb_tbl_map_single(dev, orig_addr, mapping_size,
  alloc_align_mask, dir, attrs)` returns the bounce address or the
  all-ones mapping-error sentinel. The fexit probe reports
  `mapping_size`, `dir`, ok = (return != sentinel), and the
  mapping generation (freshly assigned on success, 0 with an
  explicit flag when assignment is impossible, 0 on failure).
- `__swiotlb_tbl_unmap_single(dev, tlb_addr, mapping_size, dir,
  attrs, pool)` reports `mapping_size`, `dir`, the skip-sync
  bit read from attrs bit 5 (`DMA_ATTR_SKIP_CPU_SYNC`), and
  the looked-up generation (0 with an explicit miss flag when
  the mapping was never tracked).
- `__swiotlb_sync_single_for_device(dev, tlb_addr, size, dir,
  pool)` and `__swiotlb_sync_single_for_cpu(...)` report `size`
  and `dir` as sync requests. A sync request is never an executed
  copy and contributes zero executed bytes by definition.
- `swiotlb_bounce(dev, tlb_addr, size, dir, pool)` reports
  `size`, `dir`, and replicated effective bytes (below).

## Effective-byte rule

`mv_bounce` works out the bytes that the kernel function copies: it reads the
same pool slot, the device's `min_align_mask` and applies the same limit. An
invalid slot copies nothing (the function returns early; effective bytes 0).
Otherwise the room is `alloc_size - tlb_offset` in wrapping `size_t` arithmetic,
as in the kernel: a negative offset widens the room, and an offset past the
allocation makes the room huge, so the full size is copied without a check or a
warning. The event then has the offset-past flag. A read that fails makes that
event unknown, with a reason; the request (size and direction) is still
recorded.

## Kernel constants

- `DMA_ATTR_SKIP_CPU_SYNC` is bit 5 of `attrs`.
- `DMA_MAPPING_ERROR` is all ones: a map is successful only when the function
  returns something else.
- `IO_TLB_SHIFT` is 11: a pool slot covers 2048 bytes. The copy probe checks that
  the pool is exactly that many slots wide.
- Copy flag `0x10` (offset past the allocation) and `0x20` (private pool) mark
  known copies only. An unknown copy names one of `SLOT_READ`, `MASK_READ`,
  `BOUNDS`, `LAYOUT` or `SHIFT`; `LAYOUT` means a size read at its new place did
  not match. Reports show the two flags as the rows
  `copy_private_pool_bytes` and `copy_offset_past_allocation_count`, only when
  not zero.
- The private-pool flag comes from `io_tlb_mem.cc_shared`. Without memory
  encryption it reads false although no pool is private, so MemVeil sets the flag
  only in a guest that it identified, without a conflict, as SEV-SNP or TDX. A
  plain SEV or SEV-ES guest normally has no `/dev/sev-guest`; it is then not
  identified and gets no flag. A kernel without the field gives none either.
  With memory encryption Linux 7.3 and 7.4 mark every bounce pool as shared, so
  on these kernels no guest shows the row. The flag is a fact about the pool,
  never a claim of confidentiality.
- A hook called with another number of arguments than the signature sets a flag
  that stays for the whole recording; the loss of that channel is then unknown.

## Recursion fallback

On x86 the kernel guards each tracing program with one per-CPU
counter shared by task, softirq and hardirq context. A bounce in
an interrupt (for example NVMe completion unmapping in hardirq)
that lands while `mv_bounce` runs on the interrupted task is
skipped and counted in that program's `recursion_misses`; one
interrupt completing a batch loses the whole batch.
The counter also stays taken while a task is preempted inside the
program: calls of other tasks on that CPU are skipped until it runs
again. This was the cause of the skipped calls of `mv_map_result` that were
traced on 7.2 and 7.4. A second program on the same function records such a call.
When both were skipped, the report says `at least` for the number and size of the
mappings, with the number of lost calls, and has no value for failed allocations.
In tests on Linux 7.4 with 2 CPUs and six programs that read an NVMe disk, the first
program was skipped for 14 to 26 % of the mappings, and both for 0.3 to 6 %.

`mv_bounce_exit` recovers those copies. `mv_bounce` claims a
slot in the kernel-private `mv_claims` table keyed by the
trampoline frame address (unique among live calls in any
context) and a call id from `tlb_addr`, `size` and `dir`, then
records the copy. `mv_bounce_exit` releases the claim and
records the copy only when no matching claim exists and the
fallback is armed, so each copy is recorded once. The fentry
program attaches before the fexit program; the armed slot in
`mv_copy_fb` (written after the start gate, cleared before it closes)
keeps a bare exit from counting recoveries, so the gate plus
entry-first order make the count exact. A full probe window
leaves the copy to `mv_bounce_exit` and counts deferred in
`mv_copy_fb`; a call neither program can match counts as
`submit_fail`. A claim that nobody released, because the second program was
skipped, is free again after ten seconds.

`mv_map_again` does the same for mappings with a table `mv_map_claims` and the
counters `mv_map_fb`. Both of its programs run at the exit of the call, and the
kernel does not promise their order, so each leaves its mark for the other: the
one that comes second finds the mark and records nothing. The unmap, release and
sync programs have no second program.

The report counts `recursion_missed` from these numbers: the misses of the two
sync programs, plus the misses of `mv_bounce` and the deferred copies, less the
recovered ones, plus the same for `mv_map_result`. A miss of a second program alone
loses nothing. A
missed call of the outer and unmap programs can hide at most one record that
MemVeil would have made itself. All raw counts, and the deferred and recovered
ones of both, are kept in the capture; a negative result means that the
counters disagree, and the loss is then unknown.

A loss of 0 is exact, and such a recording can be `complete`. A loss above 0 is a
lower bound: the detail reads `partial` with `lifecycle loss counts are a lower
bound`, because a skipped probe can also have hidden the release of a mapping that
failed. The same words stand beside a loss of 0 when a mapping failed after its
buffer was allocated and the probes could not tell whether its release is among the
records: in interrupt context on an idle CPU, with a full internal table, or without
an id. The loss reads unknown when the counters cannot be read or changed after the
last reading.

The recording keeps these counters: `mv_bounce_misses`, `mv_bounce_exit_misses`,
`mv_sync_device_misses`, `mv_sync_cpu_misses`, `deferred` and `recovered` of
`copy-actual`, and `mv_map_result_misses`, `mv_map_enter_misses`,
`mv_map_outer_misses`, `mv_unmap_misses`, `mv_release_misses`, `deferred`,
`recovered` and `without_id` of `mapping-lifecycle`; each is named
`SOURCE.COUNTER`. What `mv_map_again` missed is in `deferred`.
Misses count from the start: the counters are read right before
the first program starts recording and subtracted at the end. A miss between the
two is counted as loss. If the first reading fails, the misses are unknown. One
limit: a copy that is running at the start, whose entry was skipped before that
reading or found no free slot, and whose exit runs after the fallback is on,
counts as `recovered` without a miss. Alone it makes the loss unknown. With one
later miss that nothing recovered, the two cancel out and that copy is not
counted. The same holds for a mapping. The fallback is turned on after the start and off just before the end;
if turning it on fails, nothing is recorded, and if turning it off fails, the
detail is unknown.

The runs that the kernel skipped are read once, right after
the programs are switched off: the kernel goes on counting
them behind that. A record that arrives after the last
counters were read marks the detail loss unknown with reason
`post-snapshot activity`.

A first-read detail failure with a valid attempt count
keeps the count and marks only detail unknown, with
reason `copy detail unreadable: ...` (or `lifecycle
detail unreadable: ...` without a copy channel).

## What the records mean

- Clamps: a clamped copy sets the clamped flag; requested and
  effective bytes stay distinct fields. A recording keeps the
  effective bytes only, not the flag.
- Early returns: invalid-slot bounces emit effective 0 with the
  early-zero flag, never silence. A recording has a copy of 0
  bytes.
- Skip-sync: unmaps with attrs bit 5 set the skip-sync flag; the
  release fact is still emitted.
- Nested calls: every hook firing emits its own record; nested
  4096 + 1024 copies sum to 5120 effective bytes.
- Interrupt context: firings in any context count and emit like
  any other firing; ordering across CPUs is ring order, not
  causal order.
- Identity: each successful map is assigned a fresh opaque
  generation, so same numeric address reuse yields distinct
  generations. An unmap pairs to its map only on a nonzero
  generation; a missed or unassigned one never pairs and is
  counted explicitly. A recording has null in place of 0.
- Copy and sync identity: the lifecycle and copy objects share
  four maps (`mv_gen_table`, `mv_gen_next`, `mv_premap`,
  `mv_unmapping`). The loader pins one instance of each in a
  fresh private directory under `/sys/fs/bpf` while both
  objects load, then removes the pins. A sync or copy on a live
  mapping finds its generation in `mv_gen_table`. The copy
  inside a map call runs before the map's exit assigns a
  generation, so it reserves one from the shared counter in
  `mv_premap`, and that map's exit adopts it (same task only).
  The copy inside an unmap call runs after the generation left
  the table, so the unmap entry leaves it in `mv_unmapping`
  until release. Release clears both entries for the slot.
  Records whose mapping was made before the capture carry no
  generation (class `miss`). Without bpffs at `/sys/fs/bpf`
  nothing is shared: copy and sync records carry no
  generation, and provenance `copy_attribution` says why.
- Pairing across rings: copy records and map records arrive on
  separate rings, so a copy can reach the collector before its
  map. The collector holds such a record (at most 4,096) until
  its map arrives, then persists it; one still held when the
  bound is reached or the capture ends is persisted unpaired.
- Lifetimes: a map and an unmap are paired when both carry the same generation.
  Missed calls, lost records and an invalid recording period still limit what
  the report can say.
- Open mappings: the table `mv_gen_table` has room for as many mappings as the
  bounce pool has slots, at least 32,768 and at most 1,048,576. A mapping that
  finds no room is recorded and counted without a generation, so its end is not
  known; `mapping-lifecycle.without_id` has the number, and the rows about open mappings
  then name the table and have no value.
- Outer failure: a successful map means that the bounce allocator found slots.
  The outer DMA call may still fail afterwards, and its cleanup arrives as its
  own unmap record. Success here is never a claim of a successful DMA. Newer
  kernels free such a mapping directly, without the hooked unmap; `mv_map_outer`
  then makes the same unmap record itself (with skip-sync set), but only when
  `swiotlb_release_slots` has shown that this mapping was released. When it
  cannot tell (a missed call, a full table, an idle CPU in interrupt context) it
  makes no record; the map then stays open, and the report cannot tell it from
  a live mapping. A release that the kernel inlined is not seen.

## One of N mappings

With `record --one-of N` the probes leave out records of `mapping-lifecycle` and
`copy-actual` on purpose. All records of one mapping carry its generation, so each
probe decides by that number alone: it is multiplied by a fixed odd constant, and the
mapping is kept when the result is in the lowest 1/N of all 64-bit numbers. So a
mapping is there with all its records or not at all, and a driver that maps in a
fixed pattern does not always lose the same kind of buffer.

- What is left out is counted by kind in the map `mv_sample` of each object: maps,
  releases, copies in each direction and sync requests, with the bytes of maps and
  copies. The session has these numbers in `capture.sample.left_out`, and the report adds
  them to its totals.
- A copy whose length the probe could not read is in `copies_of_unknown_length` alone. With one
  of them the bytes of the copies are a lower bound.
- A record without a generation is always kept: a failed map, a mapping from before the
  recording, or one that found no room in `mv_gen_table`. A copy to the device that finds
  no open mapping reserves a number of its own, so 1 of N of these is kept. When the identity maps are not
  shared (`copy_attribution` is not `shared`) every copy is kept.
- What is left out is no loss. The loss counters and the check below count it as seen. The
  check compares left-out maps with left-out copies to the device; copies back it compares
  only among the kept mappings.
- Without the option the limit in `mv_sample` is 0. Each record then costs one more
  lookup in an array and one comparison, about 20 instructions, and no write.

## Are the hooks alive

After the recording MemVeil checks that the counts fit each other, so that a
hook that silently does nothing is noticed. It compares attempts with maps, maps
with copies, copies with maps, unmaps with copies and copies with unmaps. Loss of
records and missed calls are allowed for on the side of the effects; if the
counters that say how much was lost cannot be read, the check is left open. A
rule with nothing to check is `not exercised`. A failed rule means silent hooks:
the detail becomes partial and its loss number is removed. The capability row
then says `; liveness hooks silent`, or `; liveness verified` when the rules
held. An unexercised rule changes nothing. In a recording too short to prove
silent hooks, calls without any copy leave the check open and the loss unknown.

The programs attach in the order copy, lifecycle, attempt, and are removed in the
reverse order after the recording is written. Attaching can take most of a second on a busy machine, so no
program records or counts anything until it is switched on. The start of the
window is read after the last program is attached; then the programs are switched
on in the same order, one right after the other. A call that runs at the start
may leave only a part of its records: an unmap whose map is older than the
recording, a map without its copy, or, between two of these switches, a copy
without its attempt or a copy without its map record (`copy references unknown
mapping`).

## Not covered

- Scatter/gather: only the calls above are hooked. Whether scatter/gather
  mapping uses them on your kernel is not checked here; `dma-paths` records those
  operations, see [DMA tracing](../recording.md#dma-calls-and-virtio-queues).
- Coherent, direct and other DMA that does not use swiotlb.
- A sync request records no offset, so how much of a mapping it covered is
  unknown.
- Other architectures, and kernels whose hooks are missing or take other
  arguments (mainline before 6.11): these sources refuse.

## Moved tracepoint fields

The attempt count reads the `swiotlb_bounced` tracepoint. Its field
`common_type` must be an `unsigned short` at offset 0. The fields `dev_name`,
`size` and `force` may sit at any offset: MemVeil
reads it from the running kernel. A field that is missing, has another type or
size, overlaps another one or ends past the first 128 bytes refuses, with the
reason.
