<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Compare two recordings

## What changed since an earlier recording

```sh
memveil report --since OLD NEW
```

[`memveil shared --since OLD`](shared.md#what-changed-since-last-time) records and
prints the same comparison in one step.

You type no context: everything comes from the two capture directories. Record
both with `sudo` and `--capability census,object-lifetimes` to fill all parts.

```text
earlier: cap-1000-10, 10.0 s
later: cap-2000-11, 10.0 s

CHANGED SINCE LAST
  platform       same
  kernel         changed  7.0.0-1019-aws -> 7.0.0-1021-aws
  configuration  changed  new module: nvme_tcp
  shared total   changed  +8.0 MiB (257.7 MiB -> 265.7 MiB)
                          I/O bounce pool: +8.0 MiB
  sharers        unknown  some calls were lost
```

| Part | Compared |
| --- | --- |
| platform | confidential mode, CPU family, hypervisor, RAM in whole GiB |
| kernel | release, build id, hash of the kernel configuration |
| configuration | size of the I/O bounce pool, `swiotlb`, `mem_encrypt`, `iommu`, `kexec_load_disabled`, loaded modules, kinds of PCI and virtio devices |
| shared total | memory shared with the host at the end, and where it is |
| sharers | kernel function and module of each share, and how much they did not give back |

- Each part is judged on its own. A part that cannot be compared is `unknown`
  with a reason, never `same`. A gap beside real changes is a line that starts
  with `not compared`. `--strict` exits 4 for both.
- Without memory encryption, or where no hypervisor is reported, there is no
  total and no sharer. One line, `sharing  unknown  not compared:`, with the
  reason stands for both.
- A difference is a result, not an error. Only a known difference of the
  platform, or of the unit of the counts, is refused, with exit 2. A guest that
  was given another RAM size is refused too; the message names both sizes.
- **Give two recordings of one guest.** No machine id is stored, so two machines
  of the same type look like one guest, and their differences like changes.
- When both recordings are from one boot and `NEW` started before `OLD`, the
  command refuses with exit 2 and asks to swap them. Two boots have no common
  clock, so there the order is yours to check.
- `sharer not seen this time` does not mean that it ended. A recording sees only
  sharing that happens while it runs, and a longer one can see more. A new
  kernel can also give a function another name.
- A share without a full name can be anyone's. A recording that holds one never
  says who was not seen in it, and no amounts are compared; a `not compared`
  line says so.
- The shared total needs two finished sweeps on an AMD SEV-SNP guest that is not
  on Hyper-V. The sharers need two recordings without lost records or full
  tables, with the probes attached throughout. The session itself need not be
  complete.
- The size of the I/O bounce pool comes from the sweeps. If neither recording has
  it there, it comes from their pool samples, when all samples of a recording
  agree. A sweep is never compared with samples.
- When the total was read but not where it is, or not the kernel image, that is a
  gap: pages can move between places without changing the total.
- Not compared: boot id, times, and numbers of calls or events. A device of a
  kind that was there before is not a change.
- A recording without any exposure source stores no such facts, so its platform
  and configuration are `unknown`. The kernel fields are not covered by the metadata
  seal; the other parts are, except the confidential mode in a capture without a
  workload boundary.

The text says what changed, not whether that is good or bad. What a capture
stores for this is listed in [privacy](privacy.md#persisted-per-capture).

`memveil compare` follows the same rule for one kind of row: a finished sweep of
the page tables (`direct-map-census`) is a closed sample and compares also when
the session is not settled. Every other row still needs a settled session.

## Control what changes between runs

Use [profile save and compare](behavior-profile.md) with a separate
experiment ledger. Record the kernel release, device name, driver, runtime
version, settings, concurrency and background activity for each run. Keep
the same input class and workload ID. Inspect the completed work and the
actual measurement interval before interpreting any delta.

This local example uses **synthetic** fixtures. The settings change from
4 KiB to 8 KiB is a declaration for the example. No workload runs.
Use a fresh destination in a private directory.

```sh
EX=examples/copy-profile-050
set -- --workload synthetic-copy --epoch 1 --completed-bytes 1048576 \
  --input-class generated-file --context kernel=6.11 --context device=testdev0 \
  --context driver=synthetic-test --context runtime=demo-v1 \
  --context concurrency=1 --context background=quiet
./bin/memveil profile save "$EX/baseline" --output context-reference \
  "$@" --context settings=4k
./bin/memveil profile compare context-reference "$EX/changed" \
  "$@" --context settings=8k --vary settings --format json
```

The JSON `comparison_context` shows both sets of labels, their
`caller-asserted` provenance and the outcome. The example reports
`declared-variation`. Remove `--vary settings` and it reports
`context-mismatch` on `settings`, with exit 4. Both retained readings
remain visible. Use identical labels and omit `--vary` for a repeat.

- Pass each `--context KEY=ID` once. The seven keys above are the complete
  set. Use 1 to 128 ASCII letters, digits, underscores, dots or hyphens,
  starting with a letter, digit or underscore. Use short non-sensitive
  labels. Never include a path, command line, payload or secret.
- Use `unknown` when you lack evidence. Missing fields or an unknown value
  on either side prevent numeric comparisons. With `--vary KEY`, exactly
  that key must differ. Duplicate keys, malformed values or an unsupported
  factor in a declared context return 2.
- A captured kernel release or a resolved driver for the named device can
  contradict a declaration. Such conflicts withhold deltas. Absent metadata
  cannot corroborate caller labels. Checking a device label never assigns
  guest-wide work to a particular device.
- A compatible context still needs comparable sources and measurement
  windows. Copy phases require equal exact lengths and equal completion
  uncertainty. A shorter active horizon, ambiguous event timing or loss
  can withhold a result. Read the per-phase reasons. A refusal withholds
  both the delta and the normalized ratio while preserving available raw
  evidence. Selecting an explicit metric keeps the exit tied to that
  metric.

The reference index carries optional `context`, `context_provenance` and
`context_sha256` fields. The digest covers the canonical index prefix through
the context, including both capture digests. Comparison rechecks the index
against the original capture. This detects accidental edits. Someone who
can rewrite the files can also rewrite the digest.

A reference saved without context can still be read. For live captures without
context, keep the raw evidence and save a new reference using known settings. Two
synthetic inputs with no context keep their original illustrative comparison
under `synthetic-context-undeclared`. In that case a `--vary` label
is descriptive only. No pair establishes repeatability or causality.
