# How the numbers are checked

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

Each check below compares MemVeil with something that shares no code with it.
A passing check proves only what its row says. All of them run in CI, except
`tools/vm-sweep` and `tests/vm/disk_ciphers.py`, which are run by hand.

| Claim | Compared with | Check |
|---|---|---|
| Counts, sizes and lifetimes of a live recording are right, on Linux 6.12 and 7.4 | the logs of two test modules and the kernel's own trace histograms | `tools/vm-numbers` |
| A copy that the kernel cuts short counts with the bytes that were copied; a mapping without an unmap is open at the end | the module, which reads its own bounce slot | `tools/vm-numbers` |
| Size and use of the bounce buffer | the kernel's own numbers in debugfs | `tools/vm-numbers` |
| Records that could not be stored are declared as lost | the kernel's count of all of them | `tools/vm-numbers` |
| A recording stopped in the middle of traffic is whole; a killed one gives only what was saved | the same | `tools/vm-numbers` |
| Memory shared with the host, who shared it and what was given back | the ledger of a module that shares its own pages | `tools/vm-numbers`, `tools/vm-sweep --witness` |
| What each driver shared and gave back, and the exit codes of the limits (`--fail-if-grown` and the others) | two test drivers that share a known number of pages, and their ledgers | `tools/vm-numbers` |
| What the other shared pages are | pages of a process, of a file, of a slab, a page table and a free block that the test shares itself | `tools/vm-numbers` |
| The same total by the rule of Intel TDX, and no total when the kernel counts another number | the same module and its count | `tools/vm-numbers` |
| The page tables are read right | a [Python script](shared.md#check-the-total-yourself) that reads them through `/proc/kcore` | `tools/vm-numbers` |
| `record` refuses where it cannot work, and says why; `doctor` says the same | a guest that takes these things away | `tools/vm-numbers` |
| No BPF program, map or link stays after a recording that was stopped, killed or ran out of disk space | the kernel's list of them | `tools/vm-numbers` |
| Every probe loads, on kernels from Linux 5.14 to 7.4 | the kernel's verifier | `tools/vm-probe-load` |
| Attaching, sharing calls and hash checks that need root | the running kernel | `tools/vm-root-tests` |
| A report says what its recording says: events, attempts, bytes, seal | a second count of `events.ndjson` | `tests/cli/test_reports.py`, `tests/cli/test_large_recording.py`, `tests/schemas` |
| A changed or cut recording is never read as a good one | the same second count | `tests/fuzz`, `tests/cli/test_capture_integrity.py` |
| What `memveil shared` says of a disk | the text found on the disk below | `tests/vm/disk_ciphers.py` |

`CONTRIBUTING.md` in the source checkout says how to run each of them and what
`tools/vm-numbers` does not cover.

## What no check shows

- A real confidential guest: no CI machine is one. The number check makes an
  ordinary guest look like one of AMD and like one of Intel, which tests how pages
  are counted and not how a processor marks them. What was tested on real guests is in
  [support](support.md#what-06x-was-tested-on).
- What a recording costs the workload. See [performance](performance.md).
- That a recording survives a power cut. A recording has a SHA-256 seal, so one
  that is not whole is refused.

## Checking a recording yourself

`memveil report --format json DIR` checks the seal and the form, and reports the
integrity. For a check without MemVeil, use any validator for JSON Schema
2020-12 with the schema of the version that each record names (`schema_version`,
in a report `format_version`), for example `schemas/session-v0.7.schema.json`. In a source checkout
`tests/support/recording.py` does this and counts again; it needs the Python
package `jsonschema`. A valid form is not a proof that the numbers are right.
