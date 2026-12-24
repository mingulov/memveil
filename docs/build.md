<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Build and toolchain guide

This repository builds with a pinned Rust toolchain plus
system C tooling for test shims and fixtures. Pinned
versions live in `rust-toolchain.toml`,
`crates/ebpf/rust-toolchain.toml` (a nightly for
the eBPF child build), `Cargo.lock` plus
`crates/ebpf/Cargo.lock` (exact dependency closures), and
`build.rs` (`BPF_LINKER_VERSION`).
`cargo build --locked` refuses any drift from the locks.

To move a version see [maintenance](maintenance.md).

If your environment forces `RUSTUP_TOOLCHAIN`, unset it
first so the repository pins win (`env -u
RUSTUP_TOOLCHAIN cargo ...`).

## Prerequisites

- A clone: `git clone --filter=blob:none` fetches old files
  only when they are needed.
- Rust via rustup, which reads the version from
  `rust-toolchain.toml`: run `rustup toolchain install`
  here and once more in `crates/ebpf`.
- `bpf-linker` in the version that `build.rs` names (it
  refuses any other):
  `cargo install bpf-linker --version VERSION --locked`.
- A native `clang` for the C test shims, the C wire
  oracles, and the perf pacing adapters (compiled
  on demand by the suites that use them).
- `python3` for the packagers, doc generators, and the
  harness runner; `python3-pytest` for the pytest-driven
  suites. The examples suite needs `python3-pytest` and
  `python3-jsonschema` 4.18 or later.
- `readelf`, `dpkg-deb` and `rpmbuild` to make packages,
  and `rpm2cpio`, `cpio` and `lintian` to test them; `dnf` has
  them too.
- `strace` for the offline-environment audit.
- `bpftool`, QEMU/KVM, and passwordless `sudo` only for
  the tests that boot a VM.

## Layout and wrappers

| Path | Purpose |
|---|---|
| `Cargo.toml`, `build.rs` | Workspace root; the build script compiles the eBPF programs |
| `src/` | CLI, platform, capture, model, analysis, and render modules |
| `crates/ebpf/` | The eBPF programs (attempts, lifecycle, copies, DMA, sharing calls and others) |
| `crates/ebpf-common/` | Shared eBPF-side decode tables |
| `scripts/` | `package.py` makes the files of a release, with the pages and completions of `gen-man.py` and `gen-completions.py` |
| `packaging/` | What the DEB and the RPM say about themselves, and the licences of the static runtime |
| `tools/vm-*` | Checks in virtual machines; see `CONTRIBUTING.md` |
| `schemas/`, `profiles/` | Capture and report formats, and kernel profiles |
| `tests/` | Rust and Python tests, fixtures, and test kernel modules |

What each check compares is in [how the numbers are checked](oracles.md).

Build and test:

```sh
export RUSTC="$(rustup which rustc)"  # one rustc for nested builds (see below)
env -u RUSTUP_TOOLCHAIN cargo build --release --locked
env -u RUSTUP_TOOLCHAIN cargo test --workspace --locked --no-fail-fast
cargo fmt --all --check && cargo clippy --workspace --locked --all-targets -- -D warnings
cargo clippy --locked -- -D warnings   # finds code that only tests reach
```

The `RUSTC` pin matters on hosts with more than one Rust
toolchain installed: some Rust tests spawn nested cargo
builds, and nested cargo resolves `rustc` next to its own
shim, which can mix compiler versions and fail the build
with `E0514`. Pointing `RUSTC` at the pinned toolchain's
`rustc` keeps every build on one compiler; the eBPF child
build still selects its own pinned nightly.

Public build/test suites work from a standalone clone
using only this repository. No Python test is skipped:
what cannot run fails.

`tests/package` packs the program that `MEMVEIL_BIN` names, so
it needs the static one:

    python3 scripts/package.py --build
    release=$PWD/target/x86_64-unknown-linux-musl/release
    MEMVEIL_BIN=$release/memveil MEMVEIL_SEAL_BIN=$release/memveil-seal \
        python3 -m pytest tests

`python3 tests/vm/disk_ciphers.py` is run by hand. It boots
a throwaway VM with virtme-ng, makes disks with and without
a real cipher inside it, and compares what `memveil shared`
says with the text found on the disks below. It needs the
release build, `vng`, `/dev/kvm`, `cryptsetup` and `dmsetup`.

## Compiler settings

- Shipped builds keep the compiler's normal safety checks
  enabled. Explicit input validation never depends on
  debug assertions.
- Edition 2024, `rust-version 1.100`. Optimization and
  debug info follow the release profile recorded by
  `cargo build --release --locked`.
- No sanitizer lane is wired into CI. `unsafe` is
  confined to FFI boundaries (Aya helpers, libc calls,
  signal handling) with a `SAFETY` note on each block;
  new `unsafe` needs a bound it cannot exceed and a test
  that trips the bound.
- No compiler internals or unstable APIs are used on the
  stable toolchain. `cargo fmt` keeps sources canonical;
  `cargo clippy --locked --all-targets -- -D warnings`
  must stay clean, and so must the same without
  `--all-targets`: then the library is private to the
  program, and the compiler names code that only tests
  reach. The tests see the library through the feature
  `test-door`, which cargo turns on for them alone. Code
  that only tests need carries
  `#[cfg(feature = "test-door")]`. CI checks the eBPF
  programs too, with a type check that refuses dead code.
  Three things neither check sees: public items of
  `crates/ebpf-common` that nobody uses any more; items
  of `crates/ebpf/src/common.rs`, because each eBPF
  program needs only some of them; and modules marked
  `#[allow(dead_code)]`. Search for their names by hand.

## Dependencies

Rust crates come from the crates.io registry pinned by
`Cargo.lock` and `crates/ebpf/Cargo.lock`; there are no
vendored or patched dependencies. `cargo-deny` checks
every `Cargo.lock` of the repository
(`scripts/check-dependencies.sh`, with `deny.toml` and
`crates/ebpf/deny.toml`):

- `policy`: bans, licenses, sources, and a list of the
  crates that may have a build script. It depends only on
  the change itself and is always required.
- `advisories`: known holes, yanked crates, and direct
  dependencies without a maintainer. A new notice can turn
  it red without a change, so it only warns in a pull
  request.

The eBPF crates link no
libbpf: Aya loads through its own statically linked
runtime.

No shared library ships: musl, libunwind and the Rust
standard library are linked into the program from the
pinned toolchain. See
[third-party notices](https://github.com/mingulov/memveil/blob/main/THIRD-PARTY-NOTICES.md).

## Packages

```sh
python3 scripts/package.py --out dist
tests/package/install_matrix.sh dist   # needs podman or docker
```

The first command builds the program and writes all six
files of a [release](https://github.com/mingulov/memveil/blob/main/RELEASING.md) into the new directory
`dist`. It needs the target `x86_64-unknown-linux-musl` of the
pinned Rust toolchain. One list in the script, `TREES`, says
what the archive, the DEB and the RPM hold. They hold the same
program, byte for byte, and `BUILD.json` beside it names the
commit and the compilers.

The script refuses:

- a program that needs a loader, a shared library or a CPU
  above the x86-64 baseline, or that has another version;
- a crate from anywhere but crates.io, or without a licence
  text;
- a Rust toolchain that its list of the static runtime does
  not describe. `tools/set-toolchain` writes that list.

The same commit, compilers and packaging tools give the same
files. The program does not contain the paths of the machine
that built it.

The second command installs every file on six distributions,
runs the program there and removes the package.

## Pinned inputs

| Input | Pinned by | Checked by |
|---|---|---|
| Actions | Commit SHA, with the tag in a comment | `tests/provenance` |
| Rust toolchains | `rust-toolchain.toml` and `mise.toml`; `crates/ebpf/rust-toolchain.toml` | `tests/provenance`, the build |
| Crates | `Cargo.lock`, `crates/ebpf/Cargo.lock` | `cargo build --locked` |
| `bpf-linker` | Version in `build.rs` | The build |
| `cargo-deny` | Version and hash in `ci.yml` | The CI job `tests` |

The C compiler, `dpkg-deb`, `rpmbuild` and `readelf` are those
of the system. [Maintenance](maintenance.md) says how to move
each pin.
