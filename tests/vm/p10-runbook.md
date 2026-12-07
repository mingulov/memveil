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
- A release build from a clean tree:
  `cargo build --release --locked` with the pinned toolchain.
- The committed oracle module matching the host kernel
  (`tests/kernel/memveil_dma_oracle.ko`, vermagic checked
  per run); rebuild from `tests/kernel/Makefile` when the
  host kernel moves.

## Staging (per run, under `build/vm/p10-<row>/`)

```
share/
  memveil                     release binary copy (executable)
  memveil_dma_oracle.ko       oracle module copy
  profiles/battery-profile.json   bound profile copy
  profiles/manifest.txt       names exactly battery-profile.json
  p10-guest-row.sh            guest row script copy
out/                          guest copy-out target (created by guest)
io-disk.img                   fresh 2G qcow2 scratch disk
                              (`qemu-img create -f qcow2 io-disk.img 2G`)
```

Record `sha256sum` of every staged input before booting; the
guest re-records the binary, module, and profile digests into
`out/<row>/input-digests`, and the host compares both sets.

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
`mapping`, or `refuse-<capability-id>`. The guest sees the
share at `/tmp/export`; captures record guest-local under
`/tmp/work` and copy out to `/tmp/export/out`. The `--exec`
payload stays a short pointer so the kernel command line
never truncates.

## Guest workload commands (in the row script)

- Identity: `uname -r`, BTF size, input digests.
- DMA rows (`attempt`, `lifecycle`, `copy`): start `memveil
  record` guest-local in the background (attempt: `--duration
  20` default channel; lifecycle/copy: `--duration 25` with
  `--capability`), await the `ready session=` line, then arm
  the `swiotlb_bounced` tracepoint and `insmod` the oracle
  with `mv_oracle_arm=1 mv_oracle_ops=300
  mv_oracle_delay_ms=20` — the oracle script runs at insmod,
  so insmod must land inside the window, never before
  readiness. Snapshot `dmesg` oracle lines plus the
  tracepoint count after record exits, then `rmmod`. A
  pre-readiness exit 3 exports as a refusal (no workload);
  any other early exit fails the row.
- Snapshot rows (`census`, `mapping`): `record --duration 12`
  with `--capability`, no module, no tracepoint.
- Refusal rows (`refuse-<id>`): `record --duration 5
  --capability <id>`, expecting exit 3 with no output dir.

## Oracle commands

- Primary ground truth: `dmesg` lines tagged `mv-oracle:`
  (scripted op attempts, outcomes, syncs, releases).
- Attempt cross-check: `swiotlb:swiotlb_bounced` tracepoint
  count over the window (trace cleared and enabled around
  the workload; count read from `/sys/kernel/tracing/trace`).
- The guest script never judges; every row is judged
  host-side from the exports against these oracles.

## Copy-out path and host verification

- Guest exports land in `<share>/out/<row>/`: `record.exit`,
  `record.stdout`, `record.stderr`, `input-digests`,
  `identity-*`, `oracle.log` + `tracepoint-count` (DMA rows),
  `session.json` + `events.ndjson` when produced.
- Host verifies: staged-vs-guest input digests equal; oracle
  op count is 300 with zero failures; memveil counts equal
  the oracle counts exactly (attempt: tracepoint 300 and
  bytes 576000; lifecycle: 300 outcomes plus 300 releases;
  copy: executed bytes); integrity verifies on report;
  refusal rows show exit 3, the expected code, and no
  output dir.

## Cleanup

The guest exits when `--exec` completes; `rmmod` runs inside
the script before copy-out. No host state persists outside
the per-run directory. Never boot with `--rw` and never reuse
another run's share.
