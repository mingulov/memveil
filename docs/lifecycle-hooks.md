<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Lifecycle hook freeze (0.6.0)

Frozen attach points and source semantics for swiotlb mapping
lifetimes and executed copies. A profile admits these capabilities
through one of two lanes: a bound document whose narrow
bindings match the kernel source, config, BTF, and object
bytes exactly, or an unbound reference document whose
tracing interfaces verify against the running kernel (live
tracepoint format, BTF hook signatures, ftrace
attachability). Object statics (program set, map layout,
ring sizes) verify in both lanes; anything else refuses.

## Attach points

All seven have a frozen contract, implemented by the
shipped lifecycle and copy channel objects (embedded in
the binary; `bpf/*.bpf.o` inspection copies ship
alongside). The tracing attaches resolve by function
name through the statically linked loader. Collector integration, multi-channel
packaging, capability-requested profile selection, and live VM
qualification of lifecycle/copy collection are complete; the
shipped reference profiles declare both capabilities as
candidates with the frozen hook sets below, and a bound
document whose bindings hold declares them supported.

| Probe program | Attach | Kernel function |
| --- | --- | --- |
| `mv_map_result` | fexit | `swiotlb_tbl_map_single` |
| `mv_map_enter` | fentry | `swiotlb_map` |
| `mv_map_outer` | fexit | `swiotlb_map` |
| `mv_unmap` | fentry | `__swiotlb_tbl_unmap_single` |
| `mv_release` | fentry | `swiotlb_release_slots` |
| `mv_sync_device` | fentry | `__swiotlb_sync_single_for_device` |
| `mv_sync_cpu` | fentry | `__swiotlb_sync_single_for_cpu` |
| `mv_bounce` | fentry | `swiotlb_bounce` |
| `mv_bounce_exit` | fexit | `swiotlb_bounce` |

`mv_bounce_exit` is the recursion fallback for the
`fentry:swiotlb_bounce` hook (same function and signature), not a
separate profile hook; see [Recursion fallback](#recursion-fallback).

The attempt tracepoint `swiotlb:swiotlb_bounced` is unchanged and
stays the only attempt source.

## Capability-requested selection

`record` always captures the attempt channel. Extra channels are
opt-in per run:

```sh
memveil record --output DIR --object attempt.bpf.o \
    --capability attempt-trace,mapping-lifecycle,copy-actual \
    --lc-object lifecycle.bpf.o --cp-object copy.bpf.o ...
```

`--capability` takes a comma-separated list without spaces
(default: `attempt-trace`, which ordinary channels include
implicitly; journal-only selections use no attempts).
Each channel's BPF object is discovered beside the
executable or under the system directory; `--lc-object`
and `--cp-object` are optional overrides for non-bundled
objects. The winning profile must declare each requested
capability `supported` (or `candidate`) with all named hooks
present; `census`, `mapping-inventory` and
`exposure-context` attach no hook and need no declaration.
A bound document must also match the exact extra
object hashes and ring sizes in its narrow note
(`lc_object`, `lc_ring_bytes`, `cp_object`,
`cp_ring_bytes`); an unbound reference document instead
verifies the tracing interfaces live and records measured
identities. Anything else refuses with exit 3 naming the
capability, for example
`capability mapping-lifecycle unsupported by <profile-id>`
(the named profile, or one that marks it `unsupported`),
`capability dma-paths unsupported: no usable profile for this guest declares it`,
`binding failed: mismatch lc_object`, or
`live check failed: ...`. Extra channels never run
partial: without full binding or a passing live check the
run refuses instead of recording an unverified channel.

Each requested extra capability also binds its hooks
one by one: every named hook must be a `tracing` hook whose
(function, attach) pair is a frozen member of that
capability (`mapping-lifecycle` needs exactly the map fexit,
the outer-map fentry and fexit, the unmap fentry, plus the
release fentry; `copy-actual` needs exactly the two
sync fentries plus the bounce fentry) with the exact frozen
signature text, and every frozen member must be named. A
wrong function, a wrong attach point, a missing or extra
hook, or a corrupted signature refuses admission before any
probe attaches. Live signature identity rides the
whole-BTF narrow binding for bound documents; the live lane compares the same frozen
signatures against the running kernel's BTF instead
(accepting the 7.3 map shape via `signature_alt`). The
profile text is the auditable document side of that chain,
pinned by profile schema 0.1.3.

## Signatures

Signatures below are frozen against the 7.0.0-34-generic BTF
(`phys_addr_t` is 64-bit, `size_t` is 64-bit,
`dma_data_direction` is 0 BIDIRECTIONAL, 1 TO_DEVICE,
2 FROM_DEVICE, 3 NONE). A bound profile binds these exact
signatures before it admits the hooks; the live lane
checks them against the running kernel's BTF instead.
Any mismatch refuses.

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

Pinned layouts on the same kernel: `io_tlb_pool` size 104
with `slots` at byte 56; `io_tlb_slot` size 24
(`orig_addr`@0, `alloc_size`@8, `list`@16,
`pad_slots`@18); `device_dma_parameters` size 16
(`max_segment_size`@0, `min_align_mask`@4);
`device.dma_parms` at byte 632. The copy probe holds no
layout of its own: the loader finds each place and width in
the type data of the running kernel and writes them into the
table `mv_copy_offs`. From it the probe reads pool start, end,
nslabs and slots, then orig_addr and alloc_size over the slot
stride, plus dev->dma_parms and min_align_mask. A place that
is not found, or that has another width, refuses the copy
source. The table also has the direction values (a value that
matches none counts as malformed, never a guessed direction);
the pool span must be exactly nslabs slots wide or the event
degrades with reason SHIFT;
hook argument counts verify live against the frozen
signatures. Layout identity still rides the whole-BTF
narrow binding, which refuses admission on any BTF change
before load; a resolved table alone never establishes it.

`mv_bounce` repeats the length rule of `swiotlb_bounce`, and no type
data states that rule. A kernel whose `io_tlb_slot` has no `pad_slots`
may have the older rule, so it refuses the copy source: the copy-length
rule of this kernel is not known. Mainline has the member and the
current rule from 6.9. Stable 6.6 kernels have the member and the older
rule; there the bounce functions take other arguments, which refuses the
copy source as well. A kernel with the member, the pool argument and the
older rule would not be recognised; none is known.

Argument lists are the kernel function signatures as the probes
read them. Map, unmap, sync and bounce probes use the (device,
tlb address) pair only as a kernel-private table key;
`mv_bounce` also reads address metadata (pool slot fields and
`tlb_addr`) internally to replicate the copied length. No
addresses or device names are emitted: MVLC v2 records carry
sizes, directions, flags, and an opaque mapping generation;
MVCP v2 records carry sizes, directions, flags, reasons, and
the opaque generation of the mapping they belong to when the
probe finds it.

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

`mv_bounce` replicates the bytes the hook itself copies: it reads
the pool slot the hook reads (`start`, `end`, `nslabs`, `slots`,
then `orig_addr` and `alloc_size`) plus
`dev->dma_parms->min_align_mask`, and applies the hook clamp
from `bpf/include/memveil_events.h`. An invalid slot copies
nothing (hook early return, effective 0); otherwise the room
is `alloc_size - tlb_offset` in wrapping size_t arithmetic,
exactly like the hook: a negative offset widens the room, and
an offset past the allocation wraps the room huge so the full
size copies unchecked and unwarned (the event then carries the
offset-past flag; only a request above even the wrapped room
clamps). Any failed read degrades that event to
unknown-with-reason while the request fact (size, direction)
is still emitted.

## Qualified kernel constants

The probes pin these kernel constants; each carries a check,
never a bare assumption:

- `DMA_ATTR_SKIP_CPU_SYNC` is attrs bit 5
  (`MV_DMA_ATTR_SKIP_CPU_SYNC (1UL << 5)`,
  matching `include/linux/dma-mapping.h`). The unmap probe
  reads it from the attrs argument, and the unmap->copy
  liveness equations assert it on the matrix: a wrong bit
  fires them under the reference workload.
- `DMA_MAPPING_ERROR` is all-ones `phys_addr_t`
  (`MV_INVALID_PHYS`). The map fexit probe reports ok only
  when the return differs from that sentinel.
- `phys_addr_t` and `size_t` are 8 bytes on x86-64; the
  frozen signatures above encode that width.
- `IO_TLB_SHIFT` is 11 (`MV_IO_TLB_SHIFT_WIRE`): one pool
  slot covers 1 << 11 bytes. The copy probe checks each
  pool span is exactly nslabs slots wide and degrades the
  event to unknown with reason SHIFT otherwise.
- Copy flags `0x10` (offset past the allocation) and
  `0x20` (private pool) mark known copies only: the first
  when the hook offset ran past the allocation end so the
  full size copied unchecked, the second when the allocator
  toggle proves the pool private. Unknown copies name one
  of SLOT_READ, MASK_READ, BOUNDS, LAYOUT, or SHIFT, where
  LAYOUT means a relocated size read mismatched its local
  expectation. Reports surface both markers as subset rows
  (`copy_private_pool_bytes` in bytes,
  `copy_offset_past_allocation_count` in counts), each
  emitted only when nonzero. The toggle is
  `io_tlb_mem.cc_shared`. Without memory encryption it
  reads false although no pool is private, so MemVeil sets
  the marker only in a guest that it identified, without a
  conflict, as SEV-SNP or TDX. A plain SEV or SEV-ES guest
  normally has no `/dev/sev-guest`; it is then not
  identified and gets no marker. A kernel without the field
  gives none either. With memory encryption Linux 7.3 and
  7.4 set the toggle for every bounce pool, so on these
  kernels no guest shows the row; a kernel that keeps a
  pool private would. The marker is a pool fact, never a
  confidentiality claim.
- The argument-count counter flag is xcounter flag word
  bit 6 (`MV_FLAG_ARGCNT`, sticky). It sets when the
  observed hook argument count differs from the frozen
  signature; like any set flag bit it invalidates the
  epoch and voids the liveness loss for that channel.

## Recursion fallback

On x86 the kernel guards each tracing program with one per-CPU
counter shared by task, softirq and hardirq context. A bounce in
an interrupt (for example NVMe completion unmapping in hardirq)
that lands while `mv_bounce` runs on the interrupted task is
skipped and counted in that program's `recursion_misses`; one
interrupt completing a batch loses the whole batch.
The counter also stays taken while a task is preempted inside the
program: calls of other tasks on that CPU are skipped until it runs
again. For `mv_map_result`, which has no fallback, this was the
cause of the skipped calls that were traced on 7.2 and 7.4.

`mv_bounce_exit` recovers those copies. `mv_bounce` claims a
slot in the kernel-private `mv_claims` table keyed by the
trampoline frame address (unique among live calls in any
context) and a call id from `tlb_addr`, `size` and `dir`, then
records the copy. `mv_bounce_exit` releases the claim and
records the copy only when no matching claim exists and the
fallback is armed, so each copy is recorded once. The fentry
program attaches before the fexit program; the armed slot in
`mv_copy_fb` (written after the start gate, cleared before detach)
keeps a bare exit from counting recoveries, so the gate plus
entry-first order make the count exact. A full probe window
leaves the copy to `mv_bounce_exit` and counts deferred in
`mv_copy_fb`; a call neither program can match counts as
`submit_fail`.

`recursion_missed` charges exact loss for the unconditional
emitters: misses of every program except `mv_bounce` and
`mv_bounce_exit`, `mv_map_enter` and `mv_map_outer`,
`mv_unmap`, and `mv_release`, plus misses(`mv_bounce`) +
deferred - recovered.
Exit-only misses never lose a copy. The outer programs emit
only fail-path synths (enter emits nothing), so their
nesting-driven guard hits would overstate loss; each
excluded miss bounds at most one hidden synth, and only when
the missed call's outer actually fails on a bypassing
kernel. The hooked unmap is excluded because a later
assigned outer synth can repair the same logical cleanup
while arriving wire-identical to a hooked record, so no
delivered shape can credit the repair and any netting
overstates the bound. Raw per-program misses with deferred
and recovered persist as session evidence; a negative
remainder contradicts the counters and makes detail loss
unknown.

A measured lifecycle total is always a lower bound and
detail says so: status `partial` with the reason suffix
`lifecycle loss counts are a lower bound`. Map, outer
entry/exit misses and lifecycle submit failures bound the
counted concealment classes (one hidden synth each); the
trigger sum in provenance bounds that gap. Outside it sit
accepted rare residuals: idle-context (`pid_tgid` 0)
cleanups are never synthesized, unassigned cleanups on
bypassing kernels go unobserved by design (no mark table),
inlined free-path releases retire nothing, a missed release
or an LRU-evicted proof suppresses the assigned synth, and
foreign fills or a full pending table fall back without a
miss.
Each undercounts only, so the lower-bound direction always
holds; recovering exactness needs an end-state generation
audit or a BPF concealment counter, both follow-up work.
The qualification harness checks label presence against
admitted lifecycle captures both ways. Null stays reserved
for unmeasurable loss (unreadable counters, post-snapshot
activity), where even the measured total is unknown.

The eleven persisted names are `copy.mv_bounce_misses`,
`copy.mv_bounce_exit_misses`, `copy.mv_sync_device_misses`,
`copy.mv_sync_cpu_misses`, `lifecycle.mv_map_result_misses`,
`lifecycle.mv_map_enter_misses`,
`lifecycle.mv_map_outer_misses`,
`lifecycle.mv_unmap_misses`, `lifecycle.mv_release_misses`,
`copy.deferred` and `copy.recovered`.
Misses count from the start: the collector reads the counters of
all programs right before it opens the first gate and subtracts
them. A miss between the two is counted as loss, never hidden, and
an unreadable first read leaves the misses unknown.
One limit: a copy that is running at the start, whose entry was
skipped before that read or found no free claim slot, and whose
exit runs after arming, counts as `recovered` without a miss.
Alone it makes the loss unknown. With one later miss that nothing
recovered the two cancel out, and that one lost copy is not
counted.
Arming is a capture gate, not evidence: the armed slot is set
after the start gate and cleared before detach, a failed arm
write refuses the capture, a failed disarm write leaves copy
detail unknown, and a disarmed exit records nothing.

After the end cut, the collector re-reads every recursion
counter and compares it with the first read, which is
never replaced. A detected move marks detail loss unknown
with reason `post-snapshot activity`; an unreadable
re-read marks it unknown with reason `recursion misses
unreadable after settle: ...`. A moved or unreadable attempt
count, or a skipped re-read, also marks the aggregate
loss unknown with its own reason.

A first-read detail failure with a valid attempt count
keeps the count and marks only detail unknown, with
reason `copy detail unreadable: ...` (or `lifecycle
detail unreadable: ...` without a copy channel).

## Semantic edges

- Clamps: a clamped copy sets the clamped flag; requested and
  effective bytes stay distinct fields.
- Early returns: invalid-slot bounces emit effective 0 with the
  early-zero flag, never silence.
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
  generation; missed or unassigned identities never pair and
  are counted explicitly.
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
- Lifetimes: pairing is eligible once wire generations are
  observed; misses, ring loss, and invalid epochs still
  caveat completeness.
- Outer failure: fexit ok means the inner allocator found slots;
  the outer DMA call may still fail afterwards, and its cleanup
  unmap arrives as its own event. Inner success is never a claim
  of final DMA success. Newer kernels release the failed outer
  map with a direct slot release that bypasses the hooked
  unmap; `mv_map_outer` then synthesizes the wire-identical
  cleanup record (skip-sync forced) for assigned generations
  with retired proof, so the event stream stays exact on
  both shapes. Unassigned maps synthesize nothing:
  an earlier revision spent an owner-CAS mark here, but a
  same-task IRQ reusing the slot shares pid_tgid and could
  take the mark, emitting a phantom duplicate with no kernel
  event behind it; the mark table is gone with the phantom.
  A silent fentry probe on `swiotlb_release_slots`
  retires the generation for any released slot before the
  allocator can hand it to a reuse, and records the retired
  proof: on hooked paths the unmap takes first, emits the
  real record, and the release writes no proof, so the
  fexit stays silent; on bypass paths the release wins and
  the fexit emits exactly when its pending gen matches the
  proof. Both are kernel-observed facts about the same
  inner, so the record is tied to the invocation that
  released it: no phantoms, no blind spend against a nested
  live map. The proof table is LRU_HASH, so stranded proofs
  are reclaimed by later writes instead of pinning the
  table; an evicted live proof only ever silences one
  synth. pid_tgid 0 (interrupt context on an idle CPU)
  never synthesizes, since the pid gate cannot separate two
  idle CPUs arming the same key, and the outer exit spends
  its pending entry and returns before synthesis.
- Fallback accounting: when the outer exit cannot
  correlate (a missed inner or enter, a full arming table, a
  same-key overwrite, a snapshot/remove race, a missed
  release or an absent or evicted matching proof (nothing
  to spend), or pid_tgid 0, including softirq/NAPI mapping
  on an idle CPU), it falls back to pre-synth behavior
  instead of synthesizing. On
  bypassing kernels the map record stands while the cleanup
  unmap is missing, and the unpaired generation sits open
  at the horizon, indistinguishable from a live mapping:
  with no same-key reuse in the window the skip is silent
  in quality (detail counters count record delivery only,
  and correlation sees an open map, not a gap). The
  release hook bounds the damage: it retires the stranded
  generation at the kernel's own release, so a later reuse
  claims fresh or reports an honest `GEN_MISS` instead of
  diverting or mis-pairing. Residual: fully inlined
  free-path releases stay invisible, so a stranded slot
  reused there keeps its generation until a later hooked
  unmap consumes it; this needs coherent-traffic
  coincidence on top of the fallback conjunction. On hooked
  kernels the real unmap still fires and the fallback loses
  nothing. No counter channel exists for never-attempted
  emits. Without the synth, every bypassed cleanup leaks
  the same way; synthesis reduces this to fallback-only
  cases.

## Hook liveness check

After close, the collector judges five one-sided equations
over two windows: forward F from the start to one second
before detach begins, reverse R from one second after
readiness to one second before detach begins. Forward
equations count causes in F and effects over the whole run;
reverse equations count effects in R and causes over the
whole run. A map record follows its copy, which may have run
just before the start, and a stalled call can last any time. So
a map without its copy leaves the loss unknown, and it reads as
silent hooks only when more than one such map came after the
start of R. A run without any copy toward the device counts all
its maps, however short it is.
The five are attempt->map, map->copy, copy->map,
unmap->copy, and copy->unmap. Each channel carries its own
loss term of observed-minus-read records plus the recursion
misses of its unconditionally-emitting programs (the outer
lifecycle programs are excluded like the record-loss sum;
their raw counters persist in provenance and bound the
conditional synth residual), with deferred-minus-recovered
entries for copy, so ring-full drops, skipped runs,
drain-stranded, and rejected records are absorbed, never
silent. The term is known only when the miss and fallback
counters are readable; otherwise its equations stay
unverified. Only effects-side loss joins a bound
(absorbing cause-side loss would double-count the
masking already missing from the causes). Cause-side
loss is tolerated within measured bounds instead: the
provenance counters `liveness.attempt_masking`,
`lifecycle.mv_map_result_misses`,
`lifecycle.mv_unmap_misses`, `liveness.lc_base_masking`
and `liveness.cp_base_masking` state exactly how much
silence each equation could hide; absence means
unknown, never zero. Two precise rare cases void
rather than tolerate: attempt transport loss voids
attempt->map, and unmap misses void unmap->copy. Map
misses stay tolerated (routine nesting noise would
collapse the gate), as does the aggregate base (it
cannot split map from unmap transport, so voiding on
it would false-fire). Copy-only runs judge the
sync-only terms with the lifecycle terms vacuous.
Hidden fail-path synths need no liveness term: every
synth ships skip-sync forced and the tally excludes
skip-sync unmaps, so concealed synths never enter an
equation side. The trigger bound constrains the loss
total only.

Per equation, an empty window or a zero left-hand side is
not exercised; unknown loss or a saturated counter is
unverified; a violated inequality names silent hooks; a
held inequality is verified. The map->copy and unmap->copy
equations also evaluate on copy-only runs over their sync
terms, so syncs without copies still name the dead bounce
hook. Overall precedence is silent over unverified over
verified over not exercised, and a copy channel without
lifecycle stays unverified regardless. Silent and
unverified verdicts append a cause to detail quality
(partial); silent hooks, maps without their copy and copies
without lifecycle also clear the numeric loss count. Each capability reason
carries only its own channel rollup: `; liveness verified`
when its equations held, `; liveness hooks silent` when
they fired. An unexercised verdict changes nothing, so
captures whose records predate attach replay
byte-identical. Error paths never judge liveness.

Channels attach copy, then lifecycle, then attempt, and
detach in the reverse order. Attaching can take most of a
second on a busy machine, so no attached program records or
counts anything until its object's `mv_gate` slot is 1. After
the last link exists the collector reads the window start and
then opens the gates in the attach order, back to back;
a failed write ends the start with an error. A call that runs
at the start may leave a part of its records: an unmap whose
map is older than the recording, a map without its copy, or,
between two of the writes, a copy without its attempt.

## Explicitly unsupported

- Scatter-gather segments: only the single-mapping hooks above
  are probed. Whether SG paths call these inner helpers is
  unconfirmed on the admitted kernel, so SG attribution and
  segment reconstruction stay unavailable.
- Coherent, direct, and non-swiotlb DMA paths: unobserved and
  unclaimed.
- Copy-to-mapping attribution and per-mapping byte totals: no
  copy identity exists, so copies aggregate as byte facts only.
- Sync ranges: the wire observes no sync offset, so coverage is
  unknown, never assumed whole-mapping.
- Kernels, configs, BTF builds, or object bytes outside the
  admitting profile's narrow bindings (or failing the live
  interface checks for an unbound reference): refused, never
  degraded.
- Other architectures, and kernels whose hooks are missing or take
  other arguments (mainline before 6.11): no hooks are admitted there.
