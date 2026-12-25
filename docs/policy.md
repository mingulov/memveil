<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Support policy

## What you can expect

- 0.7.x gets updates of its dependencies and security fixes, in new releases. Only the newest
  release is supported: there is no older branch with fixes. Dates are not promised.
- An answer to an issue can take weeks.
- **MemVeil looks at the running kernel itself.** A new kernel needs no new version to be tried:
  what cannot be recorded there is named, with the reason. What was really tested is in
  [support](support.md#what-06x-was-tested-on), and no other kernel is claimed to be.
- Report a vulnerability [in private](https://github.com/mingulov/memveil/blob/main/SECURITY.md).

An update is the installation of the newer package, and the way back that of the older one. A
published file is never replaced: a repaired release has a new version.

Recordings are your files. MemVeil never deletes, moves or sends them.

## Formats

All formats have one version, `0.7`. 0.7.x never changes the files of a recording: every 0.7.x
reads the recordings of every other 0.7.x. Older formats are refused with exit 2, and the
message names the program that made the recording: keep that program as long as the recording.
[The formats of each release](https://github.com/mingulov/memveil/blob/main/docs/dev/format-compatibility.md).

## What is stable from 0.7.0 on

A script or a program can rely on the left side: no 0.7.x removes, renames or
gives another meaning to any of it. New options can come, and new fields and reasons in the
JSON that a command prints, but nothing new in the two files of a recording. So a new source
or a new reason for the end of a recording needs a new version of the formats. The right side can change in any release; the [release notes](release-notes.md)
say so.

| Stable | Can change in any release |
| --- | --- |
| The commands `shared`, `record`, `report`, `doctor`, `pack`, `help` and `version`, and their options | The command `activity`, its options, its exit codes and its JSON |
| The [exit codes](support.md#exit-codes) of these commands | The text on the screen, also of a help text, a message and a report; the order of the lines |
| The five [schemas](../schemas/README.md): ids, reason codes, units | The words in `why`, `fix` and other sentences inside the JSON |
| The form `SIZE:fn=NAME` of a limit, and `folder-1` and so on in the JSON for the folders of `--fail-if-plain` | The names of kernel functions themselves: they are those of the running kernel |
| The names of the test cases of `--junit`: `recording`, and each limit as it was typed | The sentences in that file |
| The form of the file of `--hooks`: a hook, and a list of names | Which functions are hooked, and so which names that file can have on its left side |
| The names of the sources for `--capability` and of the group `io`, except the experimental ones | The sources that the help of `record` marks as experimental: `dma-paths` and `writeback-delay` |
| The line `ready session=SESSION start_ns=N` of `record` on standard output, and the line `complete` that `--observe-after-ms` reads | Every other line that is not JSON |
| The two files of a recording, `session.json` and `events.ndjson`; that a file of `pack` is a `.tar.gz` with `memveil-pack/recording/` and `memveil-pack/doctor.json` | `memveil-seal`, a tool for the tests of MemVeil, which no download has |

Which sources a kernel allows is no promise: it depends on that kernel.
[Use from a program](for-tools.md) says how to read the JSON.

## Shipped licences

The product is GPL-3.0-or-later (`LICENSE`), its eBPF
programs are GPL-2.0-only (`LICENSES/`). The archive and
the packages also hold `THIRD-PARTY-LICENSES.txt`: every
crate and every part of the static runtime inside the
program, with its version and its licence text.
