<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Build and toolchain guide

This repository builds with a pinned Rust toolchain plus
system C tooling for test shims and fixtures. Pinned
versions live in `rust-toolchain.toml` (Rust 1.100.0),
`crates/ebpf/rust-toolchain.toml` (nightly-2026-05-20 for
the eBPF child build), `Cargo.lock` plus
`crates/ebpf/Cargo.lock` (exact dependency closures), and
`build.rs` (`BPF_TOOLCHAIN`, `BPF_LINKER_VERSION`).
`cargo build --locked` refuses any drift from the locks.

Move the nightly only when a crate or a kernel forces you,
and then to the oldest one that is new enough. After the
move run `tools/vm-probe-load`. If a kernel refuses a
program, see the two rules at the head of
`crates/ebpf/src/common.rs`.

If your environment forces `RUSTUP_TOOLCHAIN`, unset it
first so the repository pins win (`env -u
RUSTUP_TOOLCHAIN cargo ...`).

## Prerequisites

- A clone: `git clone --filter=blob:none` fetches old files
  only when they are needed.
- Rust 1.100.0 via rustup (`rust-toolchain.toml`
  selects it automatically), plus the nightly-2026-05-20
  toolchain and `bpf-linker` 0.10.4 for the eBPF child
  build (`build.rs` refuses anything else).
- A native `clang` for the C test shims, the C wire
  oracles, and the perf pacing adapters (compiled
  on demand by the suites that use them).
- `python3` for the packagers, doc generators, and the
  harness runner; `python3-pytest` for the pytest-driven
  suites. The examples suite needs `python3-pytest` and
  `python3-jsonschema` 4.18 or later.
- `readelf` (ELF inspection in tests), `sha256sum`,
  `dpkg-deb`, `rpmbuild`, `rpm2cpio`, and `cpio` for the
  packaging suites; on Fedora the same set comes from
  `dnf`.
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
| `scripts/` | `package-tarball.py`, `package-deb.py`, `package-rpm.py`, `gen-man.py`, `gen-completions.py`, `gen-docs.py` |
| `packaging/` | deb templates, rpm spec, and the static runtime's licence texts |
| `tools/vm-*` | Checks in virtual machines; see `CONTRIBUTING.md` |
| `schemas/`, `profiles/` | Capture and report formats, and kernel profiles |
| `tests/` | Rust and Python tests, fixtures, and test kernel modules |

What each check compares is in [how the numbers are checked](oracles.md).

Build, test, package, and document generation:

```sh
export RUSTC="$(rustup which --toolchain 1.100.0 rustc)"  # one rustc for nested builds (see below)
env -u RUSTUP_TOOLCHAIN cargo build --release --locked
env -u RUSTUP_TOOLCHAIN cargo test --workspace --locked --no-fail-fast
cargo fmt --all --check && cargo clippy --workspace --locked --all-targets -- -D warnings
cargo clippy --locked -- -D warnings   # finds code that only tests reach
python3 -m pytest tests
python3 scripts/package-tarball.py --out dist
python3 scripts/gen-docs.py --out /tmp/docs --build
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

The tests of the archive, the DEB and the RPM are a crate of
their own, `memveil-package-tests`. They take the static program
from `target/`; without one they build it as a release does. They
pack the last commit, so commit first and then build again:

    python3 tests/package/build_program.py target
    cargo test --locked -p memveil-package-tests

One test installs the DEB on the machine, runs the program as
root and removes it again, so it is ignored. Run it on a machine
that can be thrown away, as CI does:

    cargo test --locked -p memveil-package-tests -- --ignored

It fails without `dpkg` or passwordless `sudo`. The RPM goes
through the same in a Fedora container. That test always runs
and needs docker; `-- --skip rpm_fedora_journey` leaves it out.

The full `cargo test --workspace` suite needs a git
checkout: the tests of the packages clone and stage
through git, so they fail on a git-free source export
while `cargo build --release --locked --offline` and
every suite without a VM pass there. Run the full suite from
a checkout.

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
  `crates/ebpf-common`, `crates/remap-flags` and
  `crates/release-entry` that nobody uses any more; items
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
pinned toolchain. See the root `THIRD-PARTY-NOTICES.md`
for the full third-party inventory.

## Staged verification

The packagers verify what they consume: every staged file
is read through a verified digest, the staged tree is
compared byte-for-byte against those digests (missing
and extra files fail as well as differing bytes), and a
failed run leaves no staging directory and no final
bundle. The release binary embeds its eBPF
objects at build time; the packager binds the staged
objects to the exact bytes the binary embeds
(`--embedded-manifest`) and refuses a mix of builds.
`MANIFEST.json` records the source digest, receipt
hash, and dependency identities next to the descriptive
git revision.

## Runtime provenance

The program is static. The manifest lists the runtime
parts linked into it (`static_runtime`), and the packager
refuses a toolchain other than the one their versions and
texts belong to. Crate provenance comes from the locked
registries (`Cargo.lock` shas), not from archives. Staged
symlinks fail; staged license texts must equal their
locked sources.

## Pinned executable inputs

Pinned inputs are verified before use. Some system tools
are checked against exact versions or minimum versions.
The native C compiler and the packaging helpers only have
to be present; their versions and hashes are recorded, so
a change shows, but it is not refused.

| Input | Immutable identity | Verified by |
|---|---|---|
| Automation actions | Full commit SHA plus the tag comment in `.github/workflows` and `.github/actions` | Provenance gate |
| Rust toolchains | `rust-toolchain.toml` plus `crates/ebpf/rust-toolchain.toml`, cross-checked against `mise.toml` and `build.rs` | Provenance gate, build refusal |
| Crate closures | `Cargo.lock` plus `crates/ebpf/Cargo.lock` with `--locked` builds | `cargo build`, provenance gate |
| `bpf-linker` | Version pin in `build.rs` | Build refusal |
| `cargo-deny` | 0.21.0 with its hash in `ci.yml` | CI `tests` job |
| rpm Source0 | Owned selection: an owning checkout contributes tracked plus unignored-untracked files, never a parent's set | Packager refusal |
| Native `cc` and linker | Ambient, availability checked | Tests compile shims and oracles on demand |
| Packaging helpers (`dpkg-deb`, `rpmbuild`, `readelf`, `sha256sum`) | Ambient, availability checked | Packager refusal, manifest records versions |

To update one input at a time, and run its tests again:

- Actions: resolve the tag to its commit with `git
  ls-remote` against the action repository (corroborate
  with the published tag listing), then update the SHA
  and the tag comment together.
- Toolchains, crates, linker: update the pins, locks,
  and recorded hashes together; the build and the
  provenance gate re-verify each side.
- System tools: run the tests with the new versions.

The bundle `MANIFEST.json` carries the source digest,
receipt hash, and dependency identities, and the `.deb`
control fields (`X-` entries) carry the revision, cargo
lock digest, and observed tool versions into the
artifacts.

## Canonical runtime packages

Build the canonical bundle once from clean source, then
pass its directory to both package adapters:

```sh
python3 scripts/package-tarball.py --build --out dist
python3 scripts/package-deb.py --bundle "$PWD/dist/memveil-0.7.0-dev" --out dist
python3 scripts/package-rpm.py --work build/rpm --out dist \
    --bundle "$PWD/dist/memveil-0.7.0-dev"
python3 scripts/package-portable.py --bundle "$PWD/dist/memveil-0.7.0-dev"
```

These commands build local files and publish nothing.
A release runs the same commands fresh
from a version tag (see `RELEASING.md`) and publishes the
result as a GitHub Release with stock SLSA provenance.

`--build` compiles for `x86_64-unknown-linux-musl`, so
that target of the pinned Rust toolchain must be
installed. The bundle is an internal step: releases
publish the archive, the single program, the DEB and
the RPM made from it, and all four hold the same
program bytes.

The runtime uses `bin/memveil`, `bpf/`, and
`profiles/`. Debian and RPM map the same bytes to `/usr/bin`, `/usr/lib/memveil` and
`/usr/share/memveil/profiles`. The manifest's file
inventory contains all runtime entries with normalized
path, type, size and SHA-256. Verification rejects
missing, added, changed and escaping entries. The current report JSON
schema is under `docs/schemas/` in the bundle and
`/usr/share/memveil/docs/schemas/` in installed native packages.
The portable archive carries the source `schemas/` directory instead.

The program runs on the x86-64 baseline. The packager
refuses one that has an interpreter, needs a shared
library, or declares a higher CPU level. CPU level and
recorded tool identities do not qualify an artifact or
environment.

`--bundle DIR` is the package-adapter interface for a
retained canonical tree. Adapters retain its verified
complete file manifest before copying. They compare
every copied runtime, license, notice, manual and
example at its installed destination before executing
the staged engine and again before assembly. Generated
package metadata, man pages and completions are
separate outputs. Keep the matching source export
alongside distributable archives.

For package-only verification of a retained bundle,
build the packages from that bundle directory and run
the packaging suites against them; an explicit bundle
input never triggers a product rebuild. Installing and
recording with the DEB or the RPM has to be tried on a
machine that can be thrown away; comparing unpacked files
does not replace that.

A test archives the tree without git, runs the
provenance checks from that copy and packages from it, so
a release needs no repository metadata.

RPM assembly compares the current source inventory
(content, membership and modes) with the recorded build
inputs before constructing Source0 or invoking rpmbuild.
File timestamps may differ across identical exports.
Other or changed source files are refused.
The finished .rpm names the fixed placeholder
`build.invalid` as its build host instead of the
builder's hostname; `rpm -qp --queryformat
'%{BUILDHOST}'` on the artifact must print the
placeholder on any host. No wider reproducibility is
claimed: the Release tag still carries the distro
`%{?dist}` expansion, so the same source built on
different distributions yields different Release tags
and file names.
