<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# memveil

Is this guest bounce-buffering, how much, on which device,
and are copies actually happening? MemVeil records SWIOTLB
bounce attempts, mapping lifetimes and executed copies from
inside an x86-64 Linux guest, and replays captures offline.

**0.4.0 R&D preview.** In addition to SWIOTLB attempts, lifetimes,
copies and pool samples, the development line adds DMA paths, shared
buffers, guest configuration changes, and specifically admitted journal,
lifetime and guest-interface observations. Use `report` and `top` for one
capture, `compare` for paired observations and `report --policy` for an
authored rule set. See [what is new and what remains unqualified](docs/release-notes.md).
Start with the [three-minute offline tour](docs/observations-quick-tour.md):
replay a real historical ordinary capture, inspect synthetic DMA, buffer and
TDX traces, and compare an exact zero, a change and a missing observation.
The [capability table](docs/support.md#capabilities-by-mode) distinguishes
a compiled path from evidence that it works on a named platform.

> **What this RnD release is — and is not**
>
> MemVeil 0.4.0 is a research-and-development preview for
> explaining SWIOTLB bounce behaviour and guest-view sharing
> from inside an ordinary x86-64 Linux guest. It records bounce
> *attempts* (try-counts and requested bytes), mapping lifetimes,
> executed bounce copies, sharing census sweeps, and mapping
> inventories, and replays captures offline. Read this before
> relying on any number it prints:
>
> - **Not qualified on confidential VMs.** Collection is not
>   qualified on AMD SEV-SNP, Intel TDX, or Hyper-V confidential
>   guests. One historical SEV-SNP run exists (older binary);
>   TDX has not been run. Ordinary-Linux results do not transfer.
>   MemVeil performs **no guest attestation** and its output is not
>   evidence of what a host or hypervisor did or could read.
>   `doctor`'s guest line (e.g. `guest: snp`) is a kernel-reported
>   signal, not platform proof.
> - **Attempts are not copies, and inner success is not DMA
>   success.** `bounce_attempts` counts tries; only the copy
>   channel reports bytes actually copied. A successful inner
>   allocation can still be followed by outer DMA failure.
>   **Unmapping is not erasure or re-privatization**: an
>   unmap/release ends a mapping lifetime; it says nothing about
>   later accessibility of the underlying pages.
> - **Exit 0 does not mean a complete measurement.** `record`,
>   `report`, and `top` exit 0 for valid output with *partial*
>   evidence (live terminal quality is partial by design). Read
>   the `verdict:` line, or pass `--strict` in scripts (exit 4
>   unless the verdict is `complete`). Rows shown as
>   `unavailable`/`withheld` mean "not measured" — never zero.
>   "No findings" means no diagnostic fired, not that the
>   condition was absent.
> - **Only the exact tested artifact is tested.** Kernel-matrix
>   results name one binary by hash (see release notes); the
>   matrix ran bundle mode of the canonical binary, byte-identical
>   to the `.deb` install (all three package binaries share one
>   sha256). Rows
>   not listed as PASS for this build were not run on this build.
>   A machine-local `qualify` receipt records that a smoke
>   capture worked on one host; it is not release qualification
>   and does not hash the memveil executable — re-run `qualify`
>   after any reinstall. Pool samples cannot diagnose sustained
>   pressure, and saturation (~153k records/s, lower pre-6.7)
>   degrades to partial/unknown rather than blocking.
> - **Metadata only, with fingerprints.** Captures contain
>   allowlisted measurement metadata only — no payload bytes,
>   keys, PINs, content hashes, raw addresses, full command
>   lines, or environment dumps (the shipped collector also never
>   writes process names/ids; the format reserves a
>   never-rendered execution-context block for other producers —
>   check a foreign capture before sharing it). Captures *do*
>   contain a per-boot identifier, device PCI names, and
>   kernel/build hashes: share a capture like you would share a
>   `dmesg` — deliberately, not anonymously.
> - **Privilege.** BPF tracing needs root in the initial user
>   namespace (BPF load + tracefs); there is no supported
>   capabilities-only mode. The hookless `mapping-inventory` and
>   `exposure-context` capabilities can run without root. Replay
>   (`report`, `top DIR`) and passive `doctor` are unprivileged
>   and make no network connections. This is an R&D prerelease: verify downloads
>   (signed `SHA256SUMS.txt` for 0.2.0, `SHA256SUMS` plus
>   `gh attestation verify` after); build from source if you
>   need a stronger chain.

The [support table](docs/support.md#capabilities-by-mode) defines the
capabilities by mode. Two reference profiles ship; kernels are
admitted through live interface checks, and a bound document
additionally requires its exact config/BTF/object bindings.
The VM gates themselves run on any
host kernel: they mint an unvalidated gate profile for the kernel
under test (see [VM gate kernel](docs/recipes/ordinary-linux.md#vm-gate-kernel)),
which exercises the code but qualifies nothing.
A rebuilt package or matching kernel name alone earns no qualification.

## Use

For a first run on Linux x86-64, use the static musl bundle from the
[0.4.0 R&D release](https://github.com/mingulov/memveil/releases/tag/v0.4.0).
It needs neither a host glibc loader nor installed Rust. With a recent,
authenticated GitHub CLI, download and verify the asset before extracting:

```sh
asset=memveil-0.4.0-linux-x86_64-musl.tar.gz
gh release download v0.4.0 --repo mingulov/memveil --pattern "$asset"
gh attestation verify "$asset" --repo mingulov/memveil
tar -xzf "$asset"
cd memveil-0.4.0-linux-x86_64-musl
./bin/memveil report --format json examples/real-capture
```

Build provenance identifies the file and its build, not a supported
kernel or guest. The GNU packages have separate runtime requirements.

For the Debian package:

    sudo dpkg -i memveil_0.4.0-1_amd64.deb
    memveil doctor                            # passive host check
    sudo memveil record --output /tmp/cap1 --duration 10
    memveil report --format text /tmp/cap1   # unprivileged replay

**Exit 0 does not mean complete measurement. Read the `verdict:` line, or pass `--strict` in scripts.**

Confidential guests are not qualified; the
[confidential-guest recipe](docs/recipes/confidential-guest.md)
states the boundary, and no support claim follows from it.

## GNU development tarball

    tar -xzf memveil-0.4.0.tar.gz && cd memveil-0.4.0
    ./bin/memveil doctor                            # passive host check
    sudo ./bin/memveil record --output /tmp/cap1 --duration 10
    # BPF objects are embedded in the binary with the loader
    # statically linked, so plain sudo works; --bridge and
    # --object are optional overrides for non-embedded artifacts.
    sudo cp -r /tmp/cap1 ~/cap1 && sudo chown -R $USER ~/cap1
    ./bin/memveil report --format text ~/cap1       # unprivileged replay
    ./bin/memveil top --interval 1s ~/cap1          # finished-capture replay

`docs/quickstart.md` walks the five-minute test;
`docs/support.md` states the tested envelope and exit codes;
`docs/privacy.md` lists exactly what a capture contains.
`docs/permissions.md` details privilege separation and the
record refusal gates; `docs/troubleshooting.md` is the
symptom-to-fix index; `docs/profiles.md` walks
bound-reference authoring from `doctor` to `qualify`.
`docs/evidence-retention.md` states what gate and matrix
evidence is kept and how a receipt re-derives its verdict.
`docs/policy.md` states the evolution and support policy.
`examples/real-capture` is a reviewed 30-event capture with
expected outputs. `CONTRIBUTING.md` is the contributor
workflow, `RELEASING.md` the release process,
`SECURITY.md` the vulnerability route, and
`CHANGELOG.md` the version history.

## Build and test (from source)

Pinned Rust 1.100.0 toolchain (plus nightly-2026-05-20
for the eBPF child build); see `docs/build.md`,
`rust-toolchain.toml`, and `Cargo.lock`. No bridge
library, no vendored native dependencies.

    cargo build --release --locked          # build everything
    cargo test --workspace --locked         # Rust suites
    ./tools/test --help                     # list harness suites

`report`, replay `top`, and `doctor` run anywhere; `record`
and live `top` load the embedded probes at session open,
and `qualify` checks artifact bindings when proving the
host.

## Licensing

MemVeil is GPL-3.0-or-later (`LICENSE`), except the eBPF
programs (`crates/ebpf/`, GPL-2.0-only), the shared
eBPF-side tables (`crates/ebpf-common/`,
GPL-2.0-or-later), and the test-only oracle kernel
modules (`tests/kernel/memveil_dma_oracle.c`,
`tests/kernel/memveil_region_oracle.c`, and
`tests/kernel/Makefile`, GPL-2.0-only); texts in
`LICENSES/`. Every first-party source file carries an
SPDX header. Redistributed third-party components, with
their staged license texts, are listed in
`THIRD-PARTY-NOTICES.md`; per-artifact crate texts ship
under the bundle's `licenses/crates/`.
