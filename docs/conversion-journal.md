<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Conversion journal

The conversion journal is an experimental recording, made only on request, of
the calls that ask to share memory with the host or to make it private again
(`set_memory_decrypted` and `set_memory_encrypted`) and of their results. On a
SEV-SNP guest it needs no profile: MemVeil checks the running kernel, whatever
its version or distribution, and refuses with exit 3 and the name of what is
missing. There is no way to override the checks. A recorded result does not show
that the memory changed.

## Which kernels it runs on

```sh
sudo memveil record --capability conversion-journal --output /tmp/journal --duration 60
```

There is no list of approved kernels. Before recording, MemVeil checks that

- the kernel's BTF declares `set_memory_decrypted` and `set_memory_encrypted`
  with the arguments the probe reads;
- each of them exists once in the kernel, with no compiler-made copy that would
  run without the probe;
- the probe object is the packaged one;
- the guest is identified as SEV-SNP, which needs root;
- all four probes attach. If one does not, nothing is recorded.

The capture names the kernel and says that these checks passed. They show that
the probe reads the right arguments. They do not show that a vendor kept the
meaning of the functions, and no capture can prove that the kernel is honest.

### Checking the hooks with a real conversion

```sh
sudo memveil record --capability conversion-journal --exercise-sev-guest --output /tmp/journal --duration 60
```

With `--exercise-sev-guest`, before the window opens MemVeil attaches a second,
short-lived set of journal probes and reloads the `sev-guest` module. Its driver
shares its message pages when it starts and restores them when it stops. The
check passes when the probes see at least one successful share and one
successful restore. The module is left as it was found: unloaded and loaded
again, or loaded and unloaded again. These conversions are not part of the
capture.

- **Passes:** the capture records `journal.exercise` with the counts it saw.
- **Fails:** nothing is recorded, and `record` exits 3 with code
  `journal_exercise_failed`. A failure means the probes did not see the
  conversions, a conversion failed, or the reload itself failed.
- **Cannot run:** the module is built in, in use (for example `/dev/sev-guest`
  is open) or its state cannot be read. The capture goes on and says why.

The flag is off by default, because it briefly removes `/dev/sev-guest`. It
needs `modprobe` in `/usr/sbin`, `/sbin`, `/usr/bin` or `/bin`. On guests not
identified as SEV-SNP it refuses.

TDX and Hyper-V guests are not covered by these checks yet and need a named
profile, as described below.

## When the journal listens

`record` prints `ready session=ID start_ns=N` on stdout once every selected
source listens. Start the workload after that line: a call made before it may be
missed. Attaching the probes takes seconds on some kernels: about 9 s on Amazon
Linux 2023 with kernel 6.1, because the kernel checks two of them for about 4 s
each. `--duration` counts
from that line. The recorded window can start before it, so the window can be
longer than `--duration` by the time the start takes.

The report's journal summary gives the time the journal itself was open. When
that is more than 100 ms shorter than the recording, it also gives the
recording's length. If the journal opened more than 100 ms after the start, it
says how long after. Without a recorded
opening or closing time it says that the open time is unavailable, and why. A
checkpoint or a `top` replay refresh counts up to its own end.

## What a result means

Both functions take an address and a number of pages and return a number: zero
for success. MemVeil records the pages asked for and the result, never the
address. A zero result does not show that memory changed: the kernel returns zero
without doing anything on a guest without memory encryption, and an error does
not mean that nothing changed. Calls made at boot, before the recording, and
through other paths (MMIO, kexec, accepting memory) are not seen. A request for a
negative number of pages is kept as it is, with no byte count and the reason
`invalid_native_pages`.

## Named profiles

Outside SEV-SNP the journal needs a named profile, such as the files in
`profiles/journal-candidates/`. The shipped TDX and Hyper-V profiles have no
kernel config, BTF or program hashes and refuse live recording. A profile with
hashes matches only that exact kernel and program file. The TDX profiles describe
other hooks than the ones the journal program attaches, so matching hashes alone
would not make them work.

## Selection

`record --capability conversion-journal` and the equivalent live `top` request
select only the journal. Ordinary capabilities still select attempt-trace, and
a journal plus ordinary-channel selection records both. `top`, live or replay,
shows the journal only on its own: it refuses the other selections before
recording, and `report` reads such a capture. A device filter applies
only to ordinary DMA: every selection with the journal rejects it before the run
starts, because the journal is global and its capture cannot record a filter. The
combined journal-and-lifetimes selection produces a combined session; other
journal/exposure combinations refuse before output. Duplicate or unknown
capability IDs are usage errors.

Use `--journal-profile ID|PATH` to select the journal binding independently
when the lifetimes leg also needs `--profile ID|PATH`. Without it the journal
uses `--profile`, then falls back to the checks on the running kernel.
`--journal-object PATH` overrides the embedded conversion object; the object
must still match the selected binding. `--journal-callers` enables bounded
caller processing and is off by default. `doctor --capability conversion-journal
[--profile ID|PATH]` checks the journal alone without loading anything.

## Related guest observations

These are separate recordings; one does not stand in for another.

| Selection | What the implementation can retain | Where it is bounded |
| --- | --- | --- |
| `conversion-journal` | Matched wrapper requests/results, native outcomes, requested size and completeness; supports offline replay and verified-prefix recovery | No actual converted size, shared physical identity or proof of a privacy state |
| `object-lifetimes` | The life of each shared range (created, live, released, quarantined or unknown), with links to the records behind it; can be joined to one matching journal call | On SEV-SNP it needs no profile: the running kernel must have both functions once each, with the expected signatures. TDX and Hyper-V need a named profile with the exact technology and topology. A journal result alone never creates a range; ambiguous matches stay unlinked |
| `host-interfaces` | GHCB calls on SEV-SNP, conversion calls and #VE records on TDX, or VMBus channel and GPADL events on Hyper-V, depending on the program file | Record it alone. On SEV-SNP it needs no profile: the running kernel must have `sev_es_ghcb_hv_call` once, with the expected signature and `es_result` values. The shipped TDX and Hyper-V profiles lack exact bindings and refuse; they have not been tested on live hardware. Hyper-V host and paravisor profiles are not interchangeable. It says nothing about what the host read or whether memory is encrypted |

`doctor` checks them without loading anything. With the program on `PATH`:

```sh
sudo memveil doctor --capability conversion-journal
sudo memveil doctor --capability object-lifetimes
memveil doctor --capability object-lifetimes --profile linux-7.0.14-x86-lifetimes-tdx
sudo memveil doctor --capability host-interfaces
memveil doctor --capability host-interfaces --host-profile linux-7.0.14-x86-host-tdx
```

On an ordinary Linux guest these refuse (exit 3). Where they pass, it means
only that a recording can be tried. A `host-interfaces` recording and a journal
recording are two separate windows.

To see journal reports without hardware, run these in a source checkout:

```sh
memveil report --format json tests/fixtures/journal/success
memveil report --allow-partial tests/fixtures/journal/open-checkpoint
memveil report --format text tests/fixtures/reader/lifetimes-combined-040-a
```

The first is a report of made-up requests and results. The second recovers the
verified part of an unfinished capture and exits 4. The third is a made-up
combined capture, which shows no real change of memory. The exposure records are
in `session.json` and `events.ndjson`; a JSON report does not repeat them.

## Fixed wire

The kernel program sends one record of exactly 72 packed little-endian bytes,
version 1, magic `MVJR` (0x524a564d), declared in
`bpf/include/memveil_journal.h`. Read it by byte offset, never by casting.

| Offset | Width | Field |
| --- | --- | --- |
| 0 | 4 | magic |
| 4 | 2 | wire version = 1 |
| 6 | 2 | kind = 1 (native wrapper result) |
| 8 | 2 | flags: bit 0 matched entry; every other bit zero |
| 10 | 2 | direction: 1 decrypt, 2 encrypt |
| 12 | 4 | CPU observed at exit |
| 16 | 8 | per-CPU transport sequence |
| 24 | 8 | exit monotonic nanoseconds |
| 32 | 8 | nonzero capture admission epoch |
| 40 | 8 | operation token; zero only for unmatched exit |
| 48 | 8 | entry monotonic nanoseconds; zero for unmatched exit |
| 56 | 4 | signed native requested pages |
| 60 | 4 | signed native result |
| 64 | 2 | caller status: 0 disabled, 1 resolved, 2 unresolved, 3 ambiguous, 4 truncated |
| 66 | 2 | caller class: 0 unavailable, 1 owned, 2 swiotlb, 3 direct_dma |
| 68 | 2 | finite label code 0..10, table below |
| 70 | 2 | reserved zero |

Matched results require a nonzero token and entry time <= exit time. Unmatched
results require zero token/entry. Epoch is always nonzero. CPU <= 1048575.
A resolved caller requires the matching class/label; all other statuses require
zero class/label. Reject bad length, magic, version, kind, flags, enum, reserved
bytes or contradictory fields before normalizing. Native result includes positive
nonzero failures, not only negative errno. Tokens and timestamps are unsigned.

## Pairing, limits and the window

The probe pairs the entry and the exit of a call by the current task, its start
time, the recording and the nesting depth. The task pointer stays inside the
kernel; neither it nor the start time is written anywhere. Each accepted call
gets a token, a number counted from 1 that is never reused. At most 4,096 calls
can be open, each task at most 8 deep. Nothing is evicted: when a limit is
reached the capture counts it and the affected quality is partial. A lost or
missed call, a nesting that overflowed or a mismatched direction or page count
leaves the result unmatched; nothing is guessed.

The probes of the function returns are attached before those of the calls. The
window opens for new calls only after the first checkpoint is written. At the
end no new call is admitted, the returns of admitted calls are still recorded,
and then the counters are read; this takes at most 5 seconds. Calls still open
are counted as `censored`. The ring is 8 MiB. A result whose call was not
admitted is an `unmatched_exit`. What happened before the window is unknown.

The counters are `entries`, `exits`, `matched_results`, `unmatched_exits`,
`censored`, three exhaustion counters, `ring_drops`, `invalid_records` and
`missed_callbacks`. Each is a number or null with a reason (`not_observable`,
`read_failed` or `overflow`). Nothing shows that every running probe had
finished, so `closure` stays `unproved`. Records and counters describe the same
calls: do not add them together.

A recording can replay at most 65,536 separate token ranges; a larger file is
refused with exit 2 and `journal_token_resource_limit`.

## Caller classification and privacy

Only `--journal-callers` makes the journal read call stacks, at most 16 frames,
in memory. A caller is named only from a fixed list of functions; no address,
raw frame, offset, task name, payload or memory content is written anywhere. At
most 4,096 stacks are kept. Some kernels leave the direct caller out of the stack. The probe then
takes it from its own kernel stack, if the call before that address is one of the
hooked function; otherwise the sample is `unresolved`, never labelled from further
up. One exception: on kernels with the ORC unwinder a function whose last step is
a jump into the hooked function is not on the stack, so its caller counts as the
direct one. Function and module names of other callers do not enter the journal:
`object-lifetimes` reads call stacks too and stores those names, see
[privacy](privacy.md). Finite labels describe observed paths, not causal origin or
a device.

| Code | Exact label | Class |
| --- | --- | --- |
| 1 | `mv_command_set [memveil_region_oracle]` | owned |
| 2 | `mv_restore [memveil_region_oracle]` | owned |
| 3 | `swiotlb_init_late` | swiotlb |
| 4 | `swiotlb_alloc_tlb` | swiotlb |
| 5 | `swiotlb_free_tlb` | swiotlb |
| 6 | `swiotlb_exit` | swiotlb |
| 7 | `dma_set_decrypted` | direct_dma |
| 8 | `dma_set_encrypted` | direct_dma |
| 9 | `dma_direct_alloc` | direct_dma |
| 10 | `dma_direct_free` | direct_dma |

A full or cut stack is `truncated`; matches of several classes, or a name that is
not unique, are `ambiguous`; no allowed match is `unresolved`; one class is
`resolved`, and within a class the lowest code wins. A module that was unloaded
or loaded again gives `unresolved`.

## In the capture

A journal capture is session, event and report `0.2.0`; other versions are
refused. A `transition_result` record has the direction, the pages asked for and
the bytes (pages times 4,096), the native result, the recording it belongs to,
the token and entry time when matched, and the caller status, class and label. It
has no address and no range.

A report calls the journal's loss zero only when `unmatched_exits`, `censored`,
the three exhaustion counters, `ring_drops`, `invalid_records` and
`missed_callbacks` are all present and zero. Otherwise the loss is unknown: the
verdict is `partial_unknown_loss`, `ring_drops` plus `invalid_records` give its
lower bound, and the journal block names each nonzero counter (`losses` in JSON).
Live recording does not read `missed_callbacks`, so a live journal's loss is
never a known zero.

The report's journal summary separates requests, successes, failures, unmatched
returns and censored calls. Only matched calls count in the totals of requested
bytes; the two directions are not netted, and a bad size or an overflow makes
the total unavailable. `shared_bytes` and `unreverted_ranges` are always null. A
failed request is `CONVERSION_FAILED` with the state unknown; a share without a
matching private request is information, not a leak finding.
