<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Changelog

## 0.7.0

In short; the
[release notes](docs/release-notes.md#070---which-driver-keeps-memory-a-total-on-hyper-v-and-one-lasting-format)
have the text. Tag v0.7.0.

- One format, `0.7`, for recordings and JSON. Recordings of 0.6.1 and earlier are not read.
- `memveil shared`: a total on Hyper-V, AMD SEV and SEV-ES and Intel TDX; what the recording
  itself changed, by driver; limits for CI (`--fail-if-grown`, `--fail-if-kept`,
  `--fail-if-stray`, `--fail-if-over`, `--fail-if-plain`); `--from`; the lines `SWAP`,
  `NETWORK`, `CONSOLE`, `CRASH DUMP` and `HOST DEVICES`; the disks at the end.
- `memveil record`: the source `bounce-callers`; the group `io`; the running kernel alone
  decides what can be recorded, and one missing function no longer stops everything.
- `memveil record`: the experimental source `writeback-delay`, how long files wait for a disk.
- `memveil record --one-of N`: 1 of N mappings with their copies, and exact totals.
- `--hooks FILE` of `shared`, `record` and `doctor`: other names of hooked functions.
- `memveil report`: the screen for recordings of `shared`; `--since` compares the traffic.
- `memveil pack DIR -o FILE`: a recording and the answer of `doctor` in one file.
- `shared --junit FILE`, a GitHub Action and a tool class for LISA (`contrib/lisa`).
- `memveil doctor` answers whether `memveil shared` works here.
- One table of exit codes, one form for all help texts and messages, and a list of what is
  stable from now on.
- Removed: `top`, `compare`, `profile`, `report --policy`, the profile documents, and the sources
  `shared-buffers`, `host-interfaces` and `conversion-journal`.
- The pages for users are fewer. Those for developers are in `docs/dev` and not in the packages.
- `tools/reproduce` builds the program of a commit in a container and compares it.
- Inside: Rust 1.101.0, `nightly-2026-06-25` and `aya` 0.16.0; `scripts/package.py` makes all
  files of a release; `tools/vm-numbers` compares the numbers with test drivers.

## 0.6.1

Corrected disks and numbers of 0.6.0, removed old formats and commands, tested on Linux 7.3 and
7.4. [Release notes](docs/release-notes.md#061---corrected-disks-and-numbers-and-linux-73-and-74),
tag v0.6.1.

## 0.6.0

`memveil shared`: what the host can read, on one screen. One static program in every download.
[Release notes](docs/release-notes.md#060---what-the-host-can-read-on-one-screen), tag v0.6.0.

## 0.5.0

Behavior profiles and an optional workload boundary.
[Release notes](docs/release-notes.md#050--workload-behavior-profiles-for-linux-x86-64), tag v0.5.0.

## 0.4.0

Offline comparison and policies.
[Release notes](docs/release-notes.md#040--linux-x86-64-rd-preview), tag v0.4.0.

## Earlier

- 0.3.0: [release notes](docs/release-notes.md#what-030-contained).
- 0.2.0, 2026-11-23, tag v0.2.0: rewritten in Rust; `--strict`; an SBOM in each release.
  [Release notes](docs/release-notes.md#memveil-020-notes-history).
- 0.1.0, 2026-10-24, tag v0.1.0: first development release, with attempts, mappings and copies.
