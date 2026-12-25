<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil privacy: what a capture contains

A capture directory holds exactly two files: `session.json`
(envelope, provenance, quality) and `events.ndjson` (one JSON
record per line). Both are allowlisted metadata; there is no
free-form payload channel.

**Metadata is not anonymous.** PCI device scopes, queue indices
and the capture's boot identity can also distinguish a machine
or workload. The JSON `observations` summary groups facts rather than exporting
raw handles, but the complete report and the raw
capture are not anonymized. Check both before sharing them.

## Persisted per bounce attempt

- Monotonic timestamp (`ts_ns`), sequence number.
- Requested byte count (`requested_bytes`).
- Force flag (`forced`: normal vs forced bounce path).
- Synthetic device id (`d000001`, ...) plus the observed PCI
  name scope (`0000:00:0c.0`). No driver name is stored.
  The catalog admits a name verbatim only when it matches the
  canonical `DDDD:BB:DD.F` scope; any other observed name keeps
  its distinct id but persists as `unresolved`. Distinct devices
  never merge; only the human-readable label degrades.
- Hook identity (`swiotlb:swiotlb_bounced`), backend.

`forced` mirrors the kernel's swiotlb force bit for that
bounce; on confidential guests it depends on the kernel
version (6.11 sets it for encrypted-memory guests, 7.3
does not, while streaming DMA still bounces), so it is
not a confidential-guest signal.

## Persisted per capture

- Session id, window bounds, end reason.
- The time of day at the start (`recorded_at`, UTC, whole seconds), the version of
  MemVeil, the sources that were asked for and that ran, and the duration that was set.
- Boot identity (`boot_id`) when the capture is tied to one
  boot: the live `/proc/sys/kernel/random/boot_id` value,
  validated as an opaque id and persisted in `session.json`.
  An unreadable or malformed id persists as absent (the field
  is omitted), never as a zero. A boot id names one boot of
  the recording machine; it scopes a capture with the
  session id but attests nothing else.
- Counter snapshots (bounded u64 attempt/byte counters).
- With `--one-of N`, how many mappings, releases, copies and sync requests were not
  stored, and their bytes: one sum for each, without a device.
- Default-pool allocator counters (`io_tlb_used`,
  `io_tlb_nslabs`, `io_tlb_used_hiwater`) sampled at
  capture start, about once a second (after each 4,096
  samples half as often) and close:
  aggregate slot counts only, no addresses or device
  state. Unreadable counters persist as unavailable
  halves with a reason, never as zeros. Transient and
  dynamic pools are not sampled.
- With `census`, page counts of the direct-map sweep: mapped and
  encryption-marked pages, and where shared pages are
  (`shared-pool-slots`, `pool-slots`, `dma-pool-slots`,
  `image-shared-slots`), and on Intel TDX the kernel's own count. The range of the bounce pool is read and
  used inside the kernel probe; user space gets its size and never
  its place. Kernel addresses go to the probe and nowhere else.
  In a guest that Hyper-V isolates, the kernel's list of shared pages and the state of its
  device channels are read the same way: the recording has the number of pages and
  channels, never which.
- With `writeback-delay`, for each kind of disk (encrypted by dm-crypt, not encrypted, not
  known) how many writes of files there were, their pages and how long the data waited. The
  kernel probe counts by the number of the disk; that number, names of files and what is in
  them are never stored.
- With `exposure-context`, the sum of the bytes that the network devices received and sent
  during the recording, and how many devices there are. No name or address of an interface
  is stored.
- For the other shared pages, the probe gives their numbers to the program,
  which looks up their marks in `/proc/kpageflags` and forgets the numbers. The
  recording has one count for each kind (`shared-free-slots` and so on). No
  contents are read, and no number of a page is in a file or a message.
- When the probe cannot be used, page-table entries and a few variables of the
  kernel are read through `/proc/kcore`, 8 bytes at a time. Nothing else of that
  file is read, and only the counts are kept.
- Quality per channel (detail, aggregate, correlation,
  baseline, terminal) with loss counts and reasons.
- Provenance: identity hashes of the admission inputs (BPF
  object, kernel BTF/config/image/build-id,
  tracepoint format), the times of the start and the end, output
  filesystem type, guest-mode signals, and the kernel release as
  text, for example `7.0.0-1021-aws`. These identify the
  toolchain and kernel, never captured traffic.

- With `object-lifetimes`: for each share, how many pages it
  covered, how many came back or failed to, and the times of
  the share and its last return. Rows follow the order of the
  calls and carry an opaque name (`r-1`).
- For each of those shares, who made it: the name of a kernel
  function, the name of the first kernel module in the call
  stack, and whether that module was still loaded at the end.
  For memory that was shared before the recording and came back
  in it, the same names of the code that gave it back, with the
  number of calls and pages and the times of the first and the
  last call.
  Addresses and offsets are not stored. The names tell which
  drivers the guest uses, including modules of your own.

- With `shared -- COMMAND`: when the command ended and its exit status or signal, never
  what it was.
- With any exposure source, what the guest is and how it is
  configured, read once at the end, for a later comparison
  (`exposure.guest_facts`):
  - CPU vendor (AMD, Intel or Hygon, else nothing) and family, the
    name of the hypervisor, and RAM rounded up to whole GiB;
  - the names of **all loaded kernel modules**, also modules of
    your own. They tell which drivers and features the guest uses;
  - the kinds of PCI and virtio devices present, such as
    `pci-network-0200`: never which device, its address or how many;
  - four settings by name: the boot options `swiotlb`, `mem_encrypt`
    and `iommu`, and the running setting `kexec_load_disabled`. Only
    documented words and pool sizes are kept; other text becomes
    `unknown`. Nothing else of the kernel command line is stored or
    shown;
  - which consoles in use the host serves or that send over the network, such
    as `ttyS0`, never what was written to them;
  - whether a kernel is loaded that writes the memory out after a crash.

  Serial numbers, machine ids, and device or network addresses are
  not read for this.

- With `exposure-context`, which `shared` also selects:
  - each mounted disk and swap area at the end of the recording (of the start only
    how many there were): what it is used for (`root`, `boot`,
    `data` or `swap`), the filesystem type, the kernel's name of the
    device, and what dm-crypt does below it, such as
    `block-root-plain-btrfs-sda3`. Mount paths, labels and the names of
    encrypted or logical volumes are not stored, nor the name of a swap file. To learn the cipher, root
    asks device-mapper in the form that leaves the key out; only whether it
    encrypts is stored, and the reply is cleared from memory;
  - how many disk tables the kernel measured while recording, where its list of measurements
    (IMA) has such lines. That list has names of files and devices: none is stored;
  - each mount that the host or the network serves: its use and filesystem
    type, such as `served-data-network-nfs4`, never a path or a server name.
    Other FUSE filesystems are only counted;
  - for each folder of `--fail-if-plain` or `--folder` its number on the command line and
    `encrypted`, `plain` or `unknown` with the reason, never its path;
  - the state of swap, crash dumps, hibernation, and whether module loading is restricted.

- With `--hooks`, the names of the kernel functions from that file that a hook used. Other text
  of the file and its path are not stored.

## In memory only

Page numbers may be held in memory while recording and are
never stored, logged or shown. `object-lifetimes` needs them
to match a return with its share, and needs the start of the
kernel's direct map to compare the calls with the page tables.
Only page counts, times, names and a verdict leave the recorder.
They show how calls relate, not where the pages are: a share
with fewer new pages than its call named overlaps an earlier
one, and shares whose last return has the same time were
returned by one call, so they lie within its page count.

To name who shared memory or gave it back, or who asked for a bounce buffer, a probe takes the addresses of up to
17 callers inside the kernel, and the kernel turns 16 of them into
text. Some kernels leave out the direct caller, so the probe also
reads three words of its own kernel stack and the five bytes of the
call that they point to. None of that leaves the probe except as the
name of the caller. A caller without a symbol comes out as an address: such
text stays in memory, is dropped, and gives the reason
`symbol-not-found`. So does every name that is not made of plain
letters, digits, `_`, `.` or, for a module, `-` (`name-not-plain`).
The addresses and the text are in kernel maps of the recorder.
While it records, root can read these maps; they are gone when
the recording ends.
Of the list of loaded modules only the names are kept, and whether a
module that shared memory or gave it back is among them. Its sizes and addresses are not.

## Never persisted

Payload bytes, encryption keys, PINs, hashes of captured
content, raw virtual or DMA addresses, page numbers, full command lines,
the name, arguments or environment of a command given to
`shared`, environment dumps, hostnames, usernames, or IP/MAC addresses.
A `record --device` selector persists verbatim only when it
matched an observed PCI-scope device name; an unmatched
selector, or a matched non-PCI one, keeps no literal (the
session records `matched` with no `device` key), since
either is arbitrary text outside the admittable scope
(see [recording selection](https://github.com/mingulov/memveil/blob/main/docs/dev/recording-selection.md)).
Verifier tails keep this promise by construction: kernel
address patterns (`0x` + 8-16 hex digits, bare `ffff` +
12 hex) are redacted to `0xADDR` before the tail is capped
or persisted, while offsets, counts, and hashes survive.
Messages on stderr are not part of a recording. They name
paths whole, those that you gave and those of the system, and
replace control characters. Look at them before you share them:
a path can hold a user name.

## In a file of `shared --junit`

When and how long was recorded, the limits as they were typed, and their answers, as on stderr. A
folder has its number, never its path. The path of the file is stored nowhere.

## In a file of `memveil pack`

The files of the recording as they are, the JSON of `memveil doctor` of the machine where it was
packed, and `CONTENTS.txt`, the list that was printed. The archive has no owner, no path of yours
and no other file of the directory. A recording that was changed is packed as it is, and the list
says that nobody checked its files.

## Doctor preflight facts

The `preflight ...` notes in the JSON of `doctor`, and the
lines about them below `Details` on its page, keep the
same bounds. Every fact is a typed word (`enforced`,
`available`, `loaded`, `present`) or a sanitized label:
swap sources render as `dev:` plus an allowlisted name, or
bare `file` or `mapper`, and hostile bytes collapse to
`renamed` or `invalid`. Resume target values, mapper names,
and dm uuids never reach a fact; only their observed
presence shapes the verdict. A resolved-negative backing
value means no guest encryption layer was observed in the
resolved topology, never that any bytes are plaintext.

## Handling notes

- Files are mode 0600 in a mode 0700 directory.
- A report has the same bounds: it prints what the recording holds, computed numbers and its
  own version.
- MemVeil makes no network connections and runs no daemon;
  copying a capture directory or a file of `memveil pack` is the only export path.
- Captures contain no secrets, but do contain a per-boot
  identifier and kernel/hardware fingerprints; treat a
  capture like a `dmesg`: fine to share deliberately,
  not anonymous.
