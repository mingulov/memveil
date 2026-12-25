<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Contributing

## Prerequisites

The history is 150 MB, the files are 10 MB:
`git clone --filter=blob:none` fetches old files only
when they are needed.

Pinned compilers and some system tools; see
[build](docs/dev/build.md). To update a compiler, a
crate or a test kernel, and when CI is red without
a change: [maintenance](docs/dev/maintenance.md).

## Build and test

```sh
export RUSTC="$(rustup which rustc)"
cargo build --release --locked
cargo test --workspace --locked
python3 -m pytest tests
cargo fmt --all --check && cargo clippy --workspace --locked --all-targets -- -D warnings
```

CI does the same in five jobs (`.github/workflows/ci.yml`). `build`
makes the static program as a release does. `tests` runs the Rust
tests, for the static target. `packages` packs the program of
`build`, installs it on six distributions and runs the Python tests. `probes` and
`numbers` boot virtual machines, see below. After a merge the jobs run
again only if `main` has other files than the pull request had.

The Python tests start
`target/release/memveil`, or the program that
`MEMVEIL_BIN` names, as a normal user, and need
`python3-pytest`, `python3-jsonschema`, `python3-yaml`,
`strace` and a C compiler. The ones under
`tests/package` need the static program and the packaging
tools. A test that cannot run fails: no test is
skipped. See [build](docs/dev/build.md) for the tools and
why `RUSTC` is pinned.

A probe change also needs the verifier:
`tools/vm-probe-load` boots pinned kernels with
virtme-ng and loads every probe program in each,
as root inside the guest. It needs vng, QEMU and
`/dev/kvm`, so a container that has them works too,
and for the AlmaLinux kernels `el9` and `el10` also
a static busybox, `rpm2cpio` and `cpio`, for `debian12`
`dpkg-deb` in place of `rpm2cpio`. In `debian12` virtio is
a module, so its queue programs load and attach there.
CI runs it on 5.14 (EL9), 6.0, 6.1, 6.1 (Debian 12), 6.12, 6.12 (EL10),
7.2 and 7.4, and on the
runner's own kernel. A parse-only test cannot see
what the verifier refuses. Each row of
`tests/vm/kernels.lock.json` says how many programs
load there and names those that find no function to
attach to, or one with other arguments; anything
else fails. A program that loaded before and is now
absent is a fault, unless this kernel really lacks
the function: look for its name in the kernel's type
data. A program that loads now and did not before is
fine. For what is fine, also after a row moved to a
newer kernel, write the row with `--update-lock` and
read the difference. `NOT CHECKED` (exit code 3)
means that a download failed.

`tools/vm-root-tests` runs the Rust tests that need
root or live probes in such a guest. A plain
`cargo test` lists them as ignored. CI runs it on 7.4.

A change to a probe, to the collector or to a report
total also needs `tools/vm-numbers`: in two pinned
kernels the static program records mappings of known
size, and its numbers must equal the logs of two test
modules and the kernel's own trace histograms. Then it
gets more traffic than it can store: the stored records
and those that the report calls lost must be all that
the kernel counted, and the program may use at most
256 MiB of memory. Further recordings hold a mapping
older than they are and one that fails, copies that the
kernel cuts short, and a mapping still open at the end;
or have a bounce buffer in use, whose numbers must be
the kernel's; or they end in the
middle of traffic: stopped while nobody reads the output,
and killed. Eight more end by a stop, a kill or a full
disk, and no BPF program or map may stay. After that
the guest looks like one
with SEV-SNP, a third module shares and returns pages,
and the total, the caller, what was given back and what
is still shared in `memveil shared` must equal the
module's own count (`pretend=1` in
[its description](tests/kernel/README.md)). This
covers shares in 4 KiB and in 2 MiB entries, the
bounce pool, two callers, a second share of the same
pages, `--since` and the sizes on the text screen.
Two copies of that module are two drivers: one that
changes its buffers and is healthy, one that forgets
some, and one whose leak the other driver hides in the
total. What `shared` says of each, and the exit code of
each limit (`--fail-if-...`), must be right.
Of `shared` it does not cover:

- the mark that a real processor and hypervisor set
- 1 GiB entries: a guest of 2 GB has none
- the size of the DMA pools, which the test makes up
- a share by the kernel itself instead of a module
- a failed share or return, and lost calls
- the lines about calls on the text screen
- the marks of the kernel image, and its bounds
- the times: how long a page is open at least, how long
  was watched, and how late one came back, except that
  one return is checked to a quarter of a second
- the bytes of the pool in use
- the return of a 2 MiB block
- `--since` for anything but a total that grew

At the end
the guest takes away root, privileges, tracefs, ftrace,
the kernel's types, and last goes into lockdown: each time
`record` must refuse with that reason and leave nothing,
and `doctor` must name it too. It needs
the tools of `tools/vm-probe-load` and a C compiler. CI
runs it with the packaged program.
Of a report it does not cover the pressure and the peak
of the bounce buffer, private pools, the times
and percentiles of lifetimes, `unpaired_lifecycle_events`,
the notes of a row, how a DMA call ended (except that it
is not `direct`), or the virtio queue records. `NOT CHECKED`
(exit code 3) means that a download, a build or the
guest failed, not that a number is wrong. When the
kernel skipped a probe on a busy machine and that
explains every missing record, that kernel runs once
more; a second time is `NOT CHECKED` too.
A change to the check itself must still fail the released
0.6.0 program, with `tools/vm-numbers --program FILE`: on
both kernels for wrong list sizes, for mappings counted
twice (`successful_allocations`, `mapped_bytes_total`) and
for device copies shown as 0, and on the newest one also
for `copy_private_pool_bytes`.

A change to the direct-map sweep also needs
`tools/vm-sweep`: it runs a live sweep in a guest,
with `--pool` in one that has an I/O bounce pool to
find, with `--grow` in one whose kernel adds more pools
(needs `CONFIG_SWIOTLB_DYNAMIC`, as in Ubuntu's kernels
since 6.6), with `--la57` on an emulated CPU with 5-level
page tables, and with `--witness` against the count
of an independent kernel module. With `--witness`
it also checks that a recording names that module as
the caller of its shares. Run it after a change to
the probe, on one kernel of each unwinder:
`CONFIG_UNWINDER_ORC` and
`CONFIG_UNWINDER_FRAME_POINTER`. Among the latter,
take one with `CONFIG_DYNAMIC_FTRACE_WITH_JMP` and
one without: they enter a probe in different ways.

## Style and scope

- Keep changes scoped to this repository;
  change a pinned input together with the
  tests that pin it.
- Every first-party source file carries an
  SPDX header; keep the [agent
  instructions](AGENTS.md) measurement
  invariants (attempt vs copy vs success,
  unknown is not zero, no inferred
  identity).
- Documentation edits need link, accuracy,
  scope, and whitespace checks, not new
  runtime tests. Behavior changes need
  behavior-focused tests for the affected
  contracts.
- All writing must stand alone: no
  references to private plans, sibling
  checkouts, or internal workflow.

## Licence acceptance

Contributions are accepted under the
repository licence (GPL-3.0-or-later;
eBPF programs GPL-2.0-only; see
[README](README.md#licensing)). Only
contribute material you have the right to
license this way, and preserve source
attribution.
