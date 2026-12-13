<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# P10 host-kernel runbook (route `p10-host`)

Route id `p10-host`: host-kernel rows on the virtme-ng recipe.
Every catalog row with runner `p10-host` executes through this
launcher. No host-kernel row may cite "the P10 recipe" instead
of this runbook.

## Environment

- Guest: KVM via virtme-ng 1.41 on the qualification host, host
  kernel booted in guest, 4G RAM, 2 vCPUs, no network.
- Kernel: the host kernel (measured class: 7.2.13-200.fc44),
  cmdline extra `swiotlb=force`, BTF present
  (`/sys/kernel/btf/vmlinux`, 6984391 bytes on 7.2.13).
- Held guests on :2222/:2223/:2224 are never touched; this
  launcher opens no ports.

## Host prerequisites

- `vng` 1.41, `qemu-system-x86_64` 10.2.2, `/dev/kvm`
  readable, `qemu-img` for the scratch disk.
- `strace` on the host rootfs (the guest shares it):
  refusal and DMA rows run record under it to observe
  attachment and output creation during the run.
- A verified clean tree, checked immediately before the
  build. `git rev-parse HEAD` must succeed and
  `git status --porcelain` must succeed with empty
  output; record the checked HEAD with the run. A failed
  Git read or any listed change refuses the run: stop
  before building, record the refusal, and never stage
  or judge from that tree. Each check exits nonzero
  before any build step:
  ```
  HEAD=$(git rev-parse HEAD) \
      || { echo "p10: git HEAD read failed" >&2; exit 1; }
  PORCELAIN=$(git status --porcelain) \
      || { echo "p10: git status read failed" >&2; exit 1; }
  [ -z "$PORCELAIN" ] \
      || { echo "p10: tree dirty, refusing" >&2; exit 1; }
  ```
- A release build from that verified tree:
  `cargo build --release --locked` with the pinned toolchain.
- The oracle modules built for the host kernel (they are
  generated, never committed):
  `make -C /lib/modules/$(uname -r)/build M=$PWD/tests/kernel modules`
  (override `KDIR` when the guest kernel differs). Per run,
  check each vermagic names the booted kernel before staging:
  `modinfo -F vermagic tests/kernel/memveil_dma_oracle.ko`
  and `modinfo -F vermagic
  tests/kernel/memveil_exposure_oracle.ko` must start with
  `uname -r` (trailing flags vary). Rebuild when the host
  kernel moves.

## Staging (per run, under `build/vm/p10-<row>/`)

```
share/
  memveil                     release binary copy (executable)
  memveil_dma_oracle.ko       oracle module copy
  memveil_exposure_oracle.ko  exposure oracle module copy
  profiles/battery-profile.json   bound profile copy
  profiles/manifest.txt       names exactly battery-profile.json
  profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json
                              staged journal candidate copy
  profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json
                              staged journal production copy
  profiles/linux-7.0.14-x86-lifetimes-snp.json
                              staged lifetimes SNP copy
  profiles/linux-7.0.14-x86-dma-ordinary.json
                              staged dma ordinary copy (B5 rows)
  memveil-budget-harness      harness binary copy (executable)
  p10-guest-row.sh            guest row script copy
  p10-b5-row.sh               B5 guest row script copy (B5 rows)
  scratch-expect              staged scratch identity: `size=<bytes>`
                              plus `token=<label>` (short hyphenated
                              label, at most 64 chars)
out/                          guest copy-out target (created by guest)
io-disk.img                   fresh 2G raw scratch disk, sparse
                              (`qemu-img create -f raw io-disk.img 2G`),
                              stamped with the identity token at byte
                              offset 1MiB before boot
                              (`printf %s "$TOKEN" | dd of=io-disk.img
                              bs=1 seek=1048576 conv=notrunc`); raw
                              keeps guest block offsets identical to
                              file offsets, so the stamp lands where
                              the guest reads it. The image stays
                              zeroed past the stamp, and the guest
                              requires the NUL delimiter after the
                              token, so a longer stamped token with
                              this row's token as a prefix never
                              matches. The guest formats only the
                              disk whose stamped token matches
                              exactly
```

Record `sha256sum` of every staged input before booting; the
guest re-records the binary, the harness binary, both
modules, profile, manifest, journal candidates,
lifetimes SNP profile, row-script, and scratch-expect
digests into `out/<row>/input-digests`, and the host
compares both sets. Re-run the plain release build
immediately before staging and re-verify the binary digest:
workspace Rust tests rebuild the release binary with remap
flags as a side effect, silently swapping these bytes. The guest also records BTF identity
(byte length plus sha256, or explicit `absent`) and the
kernel-config identity (`/proc/config.gz` sha256, or explicit
`absent`); the host carries those identities into the run
record instead of assuming them. The runbook independently
verifies only the proc source: the capture's own
`session.json` config digest is product-recorded (the
product falls back to `/boot/config-<release>` with
`src: file` when the proc source is unavailable) and is
recorded beside the proc identity, never as its
replacement.

The bound profile is `profiles/linux-x86_64-7.0-reference.json`
(reference-unvalidated); record takes it explicitly with
`--profile` plus `--profiles-dir` (record loads the profiles
dir for the scan order even with an explicit profile).

## Launcher (exact)

```sh
vng --run --user root --memory 4G --cpus 2 \
  --rwdir=/tmp/export=<share> --disk <io-disk.img> \
  --append "swiotlb=force" \
  --exec "bash /tmp/export/p10-guest-row.sh <row>"
```

`<row>` is `attempt`, `lifecycle`, `copy`, `census`,
`mapping`, `context`, `context-transient`,
`context-denied`, `context-gap-change`,
`census-pressure`, `census-directmap`,
`census-directmap-denied`, `census-directmap-hammer`,
`refuse-<capability-id>`,
`refuse-mixed-<id>+<id>[+<id>...]`,
`refuse-journal-default`,
`refuse-mixed-journal-default`, `refuse-journal-snp`,
`refuse-mixed-journal-snp`,
`refuse-lifetimes-default`,
`refuse-mixed-lifetimes-default`, `refuse-lifetimes-snp`,
`refuse-mixed-lifetimes-snp`,
`refuse-mixed-attempt-lifetimes-default`,
`refuse-mixed-attempt-lifetimes-snp`, `harness-over-budget`,
`harness-fit`, or `diag-record-attempt` (mixed selections
join ids with `+`, translated to the comma list `record`
parses). The `census-directmap` and
`census-directmap-hammer` rows append
`kfence.sample_interval=0` (documented isolation; each
cmdline identity records it). The guest sees the share
at `/tmp/export`;
captures record guest-local under `/tmp/work` and copy
out to `/tmp/export/out`. The `--exec` payload stays a
short pointer so the kernel command line never truncates.

B5 rows boot the same launcher with
`--exec "bash /tmp/export/p10-b5-row.sh <row>"` where
`<row>` is `dma-w1` … `dma-w6`, `refuse-dma-binding`,
`refuse-matrix`, or `dma-over-budget`. The
`dma-w1`/`dma-w3`/`dma-w6`, `refuse-*`, and
`dma-over-budget` rows boot with no `--append`
(the no-force shape is part of their recipe);
`dma-w2`/`dma-w4`/`dma-w5` append `swiotlb=force`.
The `dma-w1`/`dma-w5`/`dma-w6` rows take the scratch
disk; the rest boot without `--disk`.

## Guest workload commands (in the row script)

- Identity: `uname -r`, cmdline, BTF size plus sha256 (or
  explicit `absent`), `/proc/config.gz` sha256 (or explicit
  `absent` when the proc source is missing), input digests.
- DMA rows (`attempt`, `lifecycle`, `copy`): start `memveil
  record` guest-local in the background (attempt: `--duration
  20` default channel; lifecycle/copy: `--duration 25` with
  `--capability`), await the `ready session=` line, then arm
  the `swiotlb_bounced` tracepoint and `insmod` the oracle
  with `mv_oracle_arm=1 mv_oracle_ops=300
  mv_oracle_delay_ms=20` (copy rows add `mv_oracle_witness=1`
  for the executed-copy witness) — the oracle script runs at
  insmod, so insmod must land inside the window, never
  before readiness. Snapshot `dmesg` oracle lines plus the
  tracepoint count after record exits, then `rmmod`, then
  snapshot `dmesg` oracle lines again for the exit ledger.
  A pre-readiness exit 3 exports as a refusal (no workload);
  any other early exit fails the row. `record` runs under
  the same strace classes on DMA rows; the admitted
  control must show attach lines and capture-path
  references in its `strace.log`, proving the observers
  trigger.
- Snapshot rows (`census`, `mapping`): `record --duration 12`
  with `--capability`, no module, no tracepoint. The
  `census` row is smoke evidence only: pool-sweep
  acceptance runs on the `census-pressure` row and
  traversal acceptance on the `census-directmap` rows;
  its idle pair still span-binds against DirectMap/iomem
  brackets exported before and after the record. The
  `mapping` row brackets
  the record with independent oracle snapshots of every
  scan input (`/proc/iomem` text plus PCI and DAX sysfs
  listings, before and after); the host judges the
  persisted facts against them. The recorder exit banks
  before the after-snapshot, and a failed bus read
  marks `FAILED` (distinct from `ABSENT` and from a
  successful empty listing).
- Context row (`context`): background mixed
  `record --duration 30 --capability
  mapping-inventory,exposure-context` (the mapping
  re-measurement shares this same window) with the
  swapfile workload inside the window, no module, no
  tracepoint. The script formats the scratch disk
  bound to the launcher-staged identity (the share
  names the staged size plus the stamped device
  token; the only candidate is an unmounted,
  unpartitioned whole disk at exactly that size whose
  stamped token matches, carrying neither mounts nor
  root on itself or any descendant; anything else
  fails the row), mounts it guest-local, snapshots
  the mapping and context oracle inputs, awaits
  `ready session=`, then creates a 256M swapfile plus
  `swapon` mid-window, samples while the swap stays
  active, then `swapoff` with cleanup verified (no
  residual test swap, file removed). Every workload
  step logs its uptime beside the wall clock into
  `timeline`; transitions bracket with pre and post
  stamps on the same clock, and `/proc/swaps`
  snapshots bracket the active span. Every failure
  past scratch acquisition — workload or oracle
  snapshot — releases owned swap and mount state
  before failing the row
  (`P10_FAIL_WORKLOAD_AFTER_SWAPON=1` injects one for
  the cleanup proof). The guest never touches the
  read-only overlay or the shared export for the
  workload.
- Transient row (`context-transient`): background mixed
  30 s record with a swapfile active the whole window
  and a malformed table bound over `/proc/swaps`
  mid-window for ~3 s (bracketed). The bound ticks
  skip their swap control behind an explicit interval
  gap with refused loss; no fact is fabricated for the
  masked span. Cleanup restores the owned bind before
  checking or releasing swap; while the bind stays
  unconfirmed (failed unmount, mount-table lookup
  failure) the owned swap releases directly without
  consulting the masked table and the cleanup stays
  explicitly unresolved
  (`P10_FAIL_WORKLOAD_MASKED=1` injects a failure
  inside the masked span for the bind-cleanup proof).
  Scratch binding, oracles, timeline, and copy-out
  mirror the context row.
- Gap-change row (`context-gap-change`): background
  mixed 30 s record with a swapfile active early, a
  malformed table bound over `/proc/swaps`
  mid-window, and the `swapoff` driven inside the
  masked span (bracketed). The between-samples change
  is unobservable by construction: masked ticks skip
  behind an explicit interval gap with refused loss,
  facts cover the active side only, and the restored
  snapshot proves the change landed inside the mask.
  Scratch binding, oracles, timeline, cleanup, and
  copy-out mirror the transient row.
- Denied row (`context-denied`): foreground
  context-only 12 s record as the `nobody` user with an
  unreadable file bound over `/sys/power/state` for
  the whole window. Unprivileged `cat` probes before
  and after the record prove the denial; the bind
  restores with content verified after. The denied
  control reads unknown with no loss; every other
  control reads exact. The row uses no scratch disk.
- Pressure row (`census-pressure`): background mixed
  `record --duration 25 --capability
  attempt-trace,census` with the dma oracle workload
  (300 ops) inside its window, mirroring the DMA rows
  (tracepoint arm, `dmesg` oracle logs, tracepoint
  count, `rmmod` after the record exits). Debugfs pool
  snapshots bracket the record (before at readiness,
  after at exit while the held mapping still pins the
  final pool state). The host judges the pool classes
  against the after-snapshot and the event classes
  against the tracepoint/ledger. No scratch disk.
- Direct-map row (`census-directmap`): background
  census-only 25 s record with the exposure oracle
  share/restore cycle inside its window. After
  readiness the script stages the exposure oracle
  (`mv_exposure_oracle_arm=1`, a boot-unique epoch,
  16 owned pages), snapshots DirectMap, drives
  `share`, snapshots DirectMap plus the ledger, drives
  `restore`, snapshots DirectMap plus the ledger
  again, then awaits the record exit and unloads the
  module. DirectMap/iomem brackets plus both ledgers
  export for host-side judging; no kallsyms content
  ever exports. No scratch disk, no tracepoint. This
  row boots with `kfence.sample_interval=0` appended
  (row-specific isolation, recorded in its cmdline
  identity): stock KFENCE sampling unmaps freed slabs
  behind the sweep, which moves tens of slots per
  minute invisibly to DirectMap counters; the stock
  behavior is characterized on the smoke row instead
  (repeatability within 1%), while the owned cycle
  proves exact against a quiescent map here.
- Hammer row (`census-directmap-hammer`): background
  census-only 25 s record with back-to-back oracle
  lifecycles across the whole window (the oracle runs
  one share/restore cycle per load, so each hammer
  cycle reloads with a unique epoch, drives
  share/restore, and unloads; dozens of cycles
  overlap the close sweep with lifecycle churn with
  certainty) plus BPF program/map snapshots bracketing
  the record. Boots with the same KFENCE isolation as
  the direct-map row. The worker retains every cycle
  with its timed operation window plus a worker status
  and a confirmed-teardown proof; any load, command,
  ledger, or unload failure fails the row (never a
  silent stop). The host requires the close
  available with owned deltas exact despite the
  hammering, dozens of completed cycles with timed
  successes overlapping the close window, confirmed
  teardown, and no BPF residue (before/after
  snapshots equal modulo IDs, nothing
  memveil-named).
- Traversal-denied row (`census-directmap-denied`):
  foreground census-only 12 s record as root with
  `kptr_restrict=2` hiding kallsyms addresses for the
  whole window (saved value restored after, verified).
  The kptr state plus a hidden-address proof (the
  three traversal symbols reading zero) export beside
  the capture; the traversal row must read unavailable
  with its denial reason while the pool sweep beside
  it reads exact. No scratch disk.
- Refusal rows (`refuse-<id>`, `refuse-mixed-<a>+<b>`):
  `record --duration 5` with the selection, expecting
  exit 3 with no output created and no attachment. The
  script exports `output-state` (`absent`, or `PRESENT`
  with a listing plus `session.json` presence) and
  `attach-state` (`ready_lines=`, zero expected) beside
  the exit code and stdio. `record` runs under
  `strace -f -qq -e
  trace=bpf,perf_event_open,mkdir,mkdirat,openat`; the
  script exports the raw `strace.log` plus
  `attach-watch` (`bpf_lines=`, zero expected) and
  `output-watch` (`cap_refs=`, zero expected).
  Post-B5 the inherited matrix also runs consolidated
  as the B5 `refuse-matrix` row (18 cells plus 2
  admitted controls, one boot); see the B5 rows
  section.
- Journal refusal rows (`refuse-journal-default`,
  `refuse-mixed-journal-default`, `refuse-journal-snp`,
  `refuse-mixed-journal-snp`): the same refusal
  exports, pinning the two ordinary-host journal
  refusals separately. Default rows omit `--profile`
  so discovery reads the staged provisional
  candidate; production rows pass the staged
  production profile id so discovery binds this
  image's config, BTF, and embedded object bytes
  before the runtime leg refuses. Mixed rows pair
  the journal with `attempt-trace` (no separate
  ordinary profile is needed: the journal refuses
  before ordinary admission runs).
- Lifetimes refusal rows (`refuse-lifetimes-default`,
  `refuse-mixed-lifetimes-default`,
  `refuse-lifetimes-snp`, `refuse-mixed-lifetimes-snp`,
  `refuse-mixed-attempt-lifetimes-default`,
  `refuse-mixed-attempt-lifetimes-snp`):
  the same refusal exports, pinning the two
  ordinary-host lifetimes refusals separately, and
  the journal-first order on journal mixes. Default rows
  omit `--profile` so the reference scan refuses
  binding; SNP rows pass the staged lifetimes
  profile path so the runtime leg refuses without
  SNP evidence. Journal-mixed rows pair the journal with
  `object-lifetimes`; the mixed SNP row additionally
  passes `--journal-profile` with the staged journal
  production id, and the journal leg refuses first.
  Attempt-mixed rows pair `attempt-trace` with
  `object-lifetimes` instead, so each lifetimes code
  also pins beside a bound attempt leg (the
  `diag-record-attempt` row is the admitted attempt
  control); the journal-first rows stay separate.
- Budget rows (`harness-over-budget`, `harness-fit`,
  `diag-record-attempt`): no workload, no oracle, no
  strace; the stderr timelines are the evidence. The
  harness rows run the staged harness binary below
  admission (unprivileged-safe, no BPF): the
  over-budget row substitutes over-ceiling charges
  and must refuse exit 3 with the guard-refusal
  record and zero loader markers, while the fit row
  must exit 0 with the guard line ahead of one
  ordered marker per selected loader. The diag row
  records attempts with `MEMVEIL_BUDGET_DIAG=1` and
  must show the guard line ahead of the ordinary
  marker beside a normal capture.
- B5 DMA rows (`dma-w1` … `dma-w6`,
  `refuse-dma-binding`, `refuse-matrix`,
  `dma-over-budget`, via `p10-b5-row.sh`): the
  `dma-paths` route. W1 (queue lifecycle: dd, then
  scratch unbind/bind, then dd), W2 (bounced ops:
  force-boot, oracle scenario 0 × 300), W3 (direct
  ops: no-force boot, scenario 0 × 300), W4 (sg +
  coherent: force-boot, oracle scenarios 6/7 × 50),
  W5 (steady traffic: force-boot, dd ≥ 128 MB; the
  zero-conversion leg stays BLOCKED — no conversion
  sensor covers the interval on an ordinary host),
  W6 (teardown: unbind then ≥ 10 s quiet). The
  `refuse-dma-binding` row pins the dma battery
  pair (standalone + mixed, `dma_profile_not_admitted`,
  no output, no attach) beside an admitted attempt
  control. The `refuse-matrix` row reruns the full
  inherited standalone/mixed matrix in one boot (18
  cells: unwired ids, scan-stage observe, both
  journal cases, both lifetimes cases solo +
  attempt-mixed + journal-mixed, the dma battery
  pair — each with per-selection exit, stderr,
  output-state, attach-state, attach-watch, and
  output-watch) beside two admitted controls
  (attempt-trace and dma-paths). The
  `dma-over-budget` row runs the harness
  ordinary+dma and full-set variants (both refuse
  with the guard record and zero markers) plus the
  fit control. W1/W3/W6 boot without
  `swiotlb=force`; W2/W4/W5 append it; W1/W5/W6
  take the scratch disk. Workload rows run record
  under strace with attach-watch/output-watch
  exports like the DMA rows above.

## Oracle commands

- Primary ground truth: `dmesg` lines tagged `mv-oracle:`
  (scripted op attempts, outcomes, syncs, releases,
  held-open/exit-release notes, copy witness entries on
  witness runs).
- Attempt cross-check: `swiotlb:swiotlb_bounced` tracepoint
  count over the window (trace cleared and enabled around
  the workload; count read from `/sys/kernel/tracing/trace`).
- The oracle holds its last op open until exit by script
  design (`held-open` in-window, `exit-release` at `rmmod`,
  past the record window): the lifecycle release ledger
  is in-window releases plus the held-open plus the
  exit-release, never bare in-window releases alone.
- Judge DMA rows from the union of both oracle snapshots:
  the oracle logger omits trailing newlines, so each
  snapshot can miss its phase's final line (which the
  next snapshot then carries); the union is complete.
- Copy judging deduplicates the union snapshots, sums
  only in-window witness entries by direction
  (original-to-bounce map plus sync witnesses,
  bounce-to-original release witnesses), and records
  the held mapping's exit-release witness (past the
  window) in the exit ledger, never in the measured
  total.
- Mapping oracle: the before/after `/proc/iomem` text
  plus PCI and DAX sysfs listings. The host
  re-classifies them with its own rules (never the
  collector's): before and after must agree (the
  inputs are static across the window), and the
  persisted facts must match the oracle exactly —
  one fact per label-matched MMIO/DAX entry with the
  right class, native result, and extent, plus exact
  PCI/DAX counts. Oracle before/after disagreement
  fails the row (the window moved under the scan).
- Context oracle: the before/after control-file
  snapshots plus the `/proc/swaps` active-span
  brackets and the uptime-stamped `timeline`. The
  host re-classifies every control with its own
  rules: swap facts exist exactly across the
  swapon-to-swapoff span (one scheduling tick of
  tolerance each side: the resample fires when its
  quantum lands, not on the script's sleep edge),
  with the independently configured backing, and no
  swap fact outside the span; dump, hibernation, and
  module facts match the static snapshots exactly;
  no nic, channel, or device fact exists (explicit
  design gaps, and the coverage residual names
  them); no fact interpolates across a recorded
  interval gap.
- Pool oracle (pressure row): the before/after debugfs
  counter snapshots. The host converts slots to bytes
  with the kernel-fixed slot size and requires the
  swept pool classes to equal the after-snapshot
  exactly; hiwater above zero proves pressure
  happened; event classes judge against the
  tracepoint/ledger like the DMA rows.
- Direct-map oracle: the oracle sysfs ledgers (epoch,
  ordinal, object, direction, pages, result per
  conversion) plus the DirectMap/iomem brackets. The
  host re-derives the planned slot span from the
  System RAM ranges with its own rules (never the
  collector's), requires both traversals complete
  within 1 s with structural classes exact against
  the brackets, and requires the owned-cycle deltas
  exact against the ledger (on ordinary hosts the
  `set_memory` cycle is a direct-map no-op, so exact
  0/0 with reason passes on the KFENCE-isolated row;
  KFENCE sampling reads 0 in its exports); the smoke
  row characterizes stock KFENCE flapping instead
  (back-to-back idle sweeps agree within 1%); the
  denied row reads unavailable with `access-denied`
  while its sweep reads exact.
- The guest script never judges; every row is judged
  host-side from the exports against these oracles.

## Copy-out path and host verification

- Guest exports land in `<share>/out/<row>/`: `record.exit`,
  `record.stdout`, `record.stderr`, `input-digests`,
  `identity-*`, `oracle.log` + `oracle-exit.log` +
  `tracepoint-count` (DMA rows), `output-state` +
  `attach-state` (snapshot and refusal rows), `strace.log`
  + `attach-watch` + `output-watch` (DMA and refusal
  rows), `oracle-iomem-*` + `oracle-pci-*` +
  `oracle-dax-*` (mapping and context rows),
  `oracle-swaps-*` + `oracle-*-before/after` +
  `timeline` (context row), `oracle-pool-before/after`
  (pressure row), `oracle-directmap-before/after` +
  `oracle-iomem-ram-before/after` (smoke row),
  `oracle-directmap-before/share/after`
  + `oracle-iomem-ram-*` + `oracle-ledger-share/restore`
  + `oracle-epoch` + `oracle-kfence` + `timeline`
  (direct-map row), `oracle-hammer` +
  `oracle-hammer-ops` + `oracle-hammer-status` +
  `oracle-hammer-teardown` +
  `oracle-ledger-hammer` + `oracle-bpf-prog/map-before/after`
  (hammer row),
  `oracle-kptr` + `oracle-kallsyms-hidden` (denied
  traversal row), `session.json` +
  `events.ndjson` when produced. B5 rows add
  bpftrace `wN.bt.counts`, `dma-counters.dump`,
  oracle `oracle*.log` ledgers (W2/W3/W4), `dd`
  logs (W1/W5/W6), `unbind.log` + sysfs virtio
  brackets (W1/W6), the W5 `lt-probe.*` leg, and
  the refusal rows' per-selection `matrix-*` /
  `refuse-*` exports (argv, stdio, exit,
  output-state, attach-state, attach-watch,
  output-watch) beside the control sessions.
- Host verifies: staged-vs-guest input digests equal;
  oracle op count is 300 with zero failures; memveil
  counts equal the oracle counts exactly (attempt:
  tracepoint 300 and bytes 576000; lifecycle: 300 outcomes
  plus 299 in-window releases plus 1 held-open plus 1
  exit-release; copy: per-direction executed bytes equal
  the witness verified sums); mapping and context facts
  equal their independent oracles exactly per the rules
  above; pressure pool classes equal the after-snapshot
  exactly with hiwater above zero; direct-map
  traversals complete within 1 s with structural
  classes exact and owned-cycle deltas exact per the
  oracle rules above; integrity verifies on report.
- Host verifies each refusal row: exit 3, the
  selection-specific stderr lines below, `output-state`
  `absent` (a present dir, with or without `session.json`,
  fails), `attach-state` `ready_lines=0`, `attach-watch`
  `bpf_lines=0`, and `output-watch` `cap_refs=0`. Bare
  exit 3 from any other cause does not pass. The admitted
  positive control (the `attempt` row) runs beside the
  refusals in the same window, on the same staged inputs,
  and must show attach lines plus capture-path
  references in its own `strace.log`.
- Refusal stderr contracts (the `code:` line prints only
  for classified refusals, so `profile`-coded and journal
  refusals show their diagnostic text with no `code:` line):
  unwired ids (`shared-buffers`, `host-interfaces`)
  standalone and mixed refuse
  `code: no-record-channel` (`dma-paths` left this set
  in B5: it is wired now, and asserting
  `no-record-channel` for it fails);
  `dma-paths` against a non-declaring profile
  standalone and mixed refuses
  `code: dma_profile_not_admitted` (no attachment, no
  output, beside an admitted control);
  `exposure-context` selects and records (the admitted
  `context` row doubles as its positive control);
  `conversion-observe` refuses with the
  `conversion-observe has no record channel` diagnostic
  (scan-stage code `profile`, no `code:` line);
  `conversion-journal` refuses with the
  `journal_profile_not_admitted` diagnostic (no `code:` line).
  The journal rows pin the two ordinary-host cases
  separately (never one blanket code): default rows
  (`refuse-journal-default`,
  `refuse-mixed-journal-default`) refuse
  `journal_profile_not_admitted`, production rows
  (`refuse-journal-snp`, `refuse-mixed-journal-snp`)
  refuse `journal_runtime_technology_not_bound`. The
  lifetimes rows pin their two cases the same way:
  default rows refuse `lifetimes_profile_not_admitted`
  (with the `code:` line), SNP rows refuse with
  `code: lifetimes_runtime_technology_not_bound`;
  journal-mixed rows refuse through the journal leg
  first, and attempt-mixed rows pin each lifetimes
  code beside a bound attempt leg. The B5
  `refuse-matrix` row reruns this whole matrix in one
  boot with per-selection no-attach (`ready_lines=0`,
  `bpf_lines=0`) and no-create (`absent`, `cap_refs=0`)
  observations beside the attempt and dma admitted
  controls. The
  harness rows judge stderr timelines only: refusal
  record plus zero markers on over-budget, guard
  line ahead of ordered per-loader markers on fit
  (plus the diag record's ordinary marker beside a
  normal capture). Harness results record separately
  from shipped-CLI evidence and never support a
  product claim alone.

## Cleanup

The guest exits when `--exec` completes; `rmmod` runs inside
the script before copy-out. No host state persists outside
the per-run directory. Never boot with `--rw` and never reuse
another run's share.
