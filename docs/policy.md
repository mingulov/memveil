<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Evolution and support policy

This policy covers releases from v0.1.0. It states how
long formats, kernels and packages stay
supported, how each changes, and how to report a
vulnerability. Every `vX.Y.Z` named here must exist as
a git tag (pinned by the docs gate); future releases
are named without the `v` prefix until they are tagged.

## Schema and format windows

All formats have one version, `0.7`. 0.7.x never
changes the files of a recording: every 0.7.x reads the
recordings of every other 0.7.x. What a command prints
as JSON [can get new fields](#what-is-stable-from-070-on).
The reader has no code for older formats. It refuses them with exit 2 and names
the program that made the recording. The table in
[format compatibility](format-compatibility.md) has the
formats of each release. A version is never reinterpreted,
and no schema number may be reused.

The exit codes of all commands are in [one table](support.md#exit-codes).
`complete` is a statement about the sources that were asked for, never about
others.

Tests refuse recordings of the earlier formats and of a
later one, and compare the schemas with the reader field
by field.

## Kernel cadence and the 7.5 watch

The kernel lock gains rows only through matrix
runs with oracle agreement; the
[qualification ceiling](support.md#kernel-generations)
moves from 7.4 to a newer kernel only together
with its passing row and the accompanying doc
update. Each minor release re-runs the matrix.
Between releases, the 7.5 watch is the documented
probing path: a source check (diff the five hooks
plus the tracepoint fields against the frozen
shapes) and a boot check (`doctor` plus `record`
on the new kernel). Admission without the boot
check is never a support claim. No calendar
promises a row: unrun kernels stay unqualified no
matter their version.

## Package upgrade, rollback, end of life

- Upgrade installs the newer package with the
  same commands as a fresh install (see
  [install](install.md)). No other step is needed.
- Rollback reinstalls the older package; a
  rerun of a release tag never replaces
  published files (rollback is a new tag).
- Only the newest release is supported. A fix
  comes in a new release; there is no long-term
  branch.

## Capture retention

Captures are your files: the product never
deletes, moves, uploads, or phones them home.
Keep a capture as long as its conclusions
matter; delete the directory when they no
longer do.

## Security response

Report vulnerabilities privately through the
[form on GitHub](https://github.com/mingulov/memveil/security/advisories/new),
or to the maintainer address recorded in the
package metadata (Debian control `Maintainer`
field; currently Denis Mingulov
<denis@mingulov.com>). Do not file public
issues for unpatched disclosures. Each report
gets a private fix with a regression test, a
release-notes entry crediting the reporter
unless they decline, and a new release; the
advisory states affected versions and the
upgrade path. Response-time promises start
with the first stable release; until then
this route is best-effort.

## What is stable from 0.7.0 on

A script or a program can rely on the left side: no 0.7.x removes, renames or
gives another meaning to any of it. New options, sources and exit reasons can come, and
new fields in the JSON that a command prints, but nothing new in the two files of a
recording. The right side can change in any release; the [release notes](release-notes.md)
say so.

| Stable | Can change in any release |
| --- | --- |
| The commands `shared`, `record`, `report`, `doctor`, `help` and `version`, and their options | The command `activity`, its options, its exit codes and its JSON |
| The [exit codes](support.md#exit-codes) of these commands | The text on the screen, also of a help text, a message and a report; the order of the lines |
| The five [schemas](../schemas/README.md): ids, reason codes, units | The words in `why`, `fix` and other sentences inside the JSON |
| The names of the sources for `--capability` and of the group `io`, except the experimental ones | The sources that the help of `record` marks as experimental: `dma-paths` |
| The line `ready session=SESSION start_ns=N` of `record` on standard output, and the line `complete` that `--observe-after-ms` reads | Every other line that is not JSON |
| The two files of a recording, `session.json` and `events.ndjson` | `memveil-seal`, a tool for the tests of MemVeil, which no download has |

Which sources a kernel allows is no promise: it depends on that kernel.
[Use from a program](for-tools.md) says how to read the JSON.

| Command | Page |
| --- | --- |
| `shared` | [What the host can read](shared.md) |
| `record` | [The sources and their hooks](lifecycle-hooks.md), [recording selection](recording-selection.md) |
| `report` | [First run](first-run.md), [compare two recordings](comparison-context.md), [checks](oracles.md) |
| `doctor` | [Troubleshooting](troubleshooting.md), [support](support.md) |
| `activity` | [Quick tour](observations-quick-tour.md) |

| Format | Schema | Page |
| --- | --- | --- |
| shared | `schemas/shared-v*.schema.json` | [use from a program](for-tools.md) |
| session | `schemas/session-v*.schema.json` | [format compatibility](format-compatibility.md) |
| event | `schemas/event-v*.schema.json` | [format compatibility](format-compatibility.md) |
| report | `schemas/report-v*.schema.json` | [format compatibility](format-compatibility.md), [checks](oracles.md) |
| doctor | `schemas/doctor-v*.schema.json` | [support](support.md) |

## Shipped licences

The product is GPL-3.0-or-later (`LICENSE`), its eBPF
programs are GPL-2.0-only (`LICENSES/`). The archive and
the packages also hold `THIRD-PARTY-LICENSES.txt`: every
crate and every part of the static runtime inside the
program, with its version and its licence text.
