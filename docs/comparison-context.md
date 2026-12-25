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

TRAFFIC
  attempts                   1,200 (120.0/s) -> 900 (90.0/s)
  requested bytes            4,915,200 (491,520.0/s) -> 3,686,400 (368,640.0/s)
  not compared: the earlier recording has no copies
  by device, the largest change of requested bytes first:
  0000:00:04.0
    attempts                 1,200 (120.0/s) -> 900 (90.0/s)
    requested bytes          4,915,200 (491,520.0/s) -> 3,686,400 (368,640.0/s)

Sharing: memveil shared --from NEW --since OLD
```

| Part | Compared |
| --- | --- |
| platform | type of the confidential guest, on Hyper-V also with or without a paravisor, CPU family, hypervisor, RAM in whole GiB |
| kernel | release, build id, hash of the kernel configuration |
| configuration | size of the I/O bounce pool, number of device channels of Hyper-V, `swiotlb`, `mem_encrypt`, `iommu`, `kexec_load_disabled`, loaded modules, kinds of PCI and virtio devices |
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
- The shared total needs two finished sweeps on a guest where
  [`memveil shared`](shared.md) shows one. The sharers need two recordings without lost records or full
  tables, with the probes attached throughout. The session itself need not be
  complete.

## Traffic

`TRAFFIC` has the numbers of `memveil report` for each recording, as a total and
per second of its window: attempts and requested bytes, mappings and unmappings,
copies and copied bytes in both directions, DMA calls. Below them are attempts and
bytes of the ten devices whose rate changed most, by name. The report itself does not
print the number of unmappings and of copies.

- It never says whether a change is good.
- `at least` stands before a number that is known to be too low. `not known` is one
  that the recording cannot tell.
- A source that only one recording has is one line, `not compared:`. So are mappings
  when one recording counts DMA API calls and the other bounce allocations.
- Recordings with different `--device` filters are not compared, nor is one whose filter
  has no name in it: only the address of a PCI device is recorded.
- `--strict` exits 4 for each `not compared` and `not known`. A source that neither
  recording has does not count, and `at least` does not either.
- `Sharing:` names the command that compares what the host can read, when both
  recordings can say something about it.

A program reads [two JSON reports](for-tools.md#compare-two-recordings) instead.
- The size of the I/O bounce pool comes from the sweeps. If neither recording has
  it there, it comes from their pool samples, when all samples of a recording
  agree. A sweep is never compared with samples.
- On Hyper-V the total comes from the kernel's list of shared pages, elsewhere from the
  page tables. A total from one is never compared with a total from the other.
- When the total was read but not where it is, or not the kernel image, that is a
  gap: pages can move between places without changing the total.
- Not compared: boot id, times, and numbers of calls or events. A device of a
  kind that was there before is not a change.
- A recording without any exposure source stores no such facts, so its platform
  and configuration are `unknown`. The kernel fields are not covered by the metadata
  seal; the other parts are, except the type of the guest in a capture without a
  workload boundary.

The text says what changed, not whether that is good or bad. What a capture
stores for this is listed in [privacy](privacy.md#persisted-per-capture).
