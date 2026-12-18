<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Releasing

Releases ship as GitHub Releases from version tags. Push `vX.Y.Z`
and the `release` workflow (`.github/workflows/release.yml`)
builds the bundle, `.deb`, and `.rpm` fresh from the tag,
publishes the release with SHA256SUMS plus the frozen SBOM,
and attests the subjects with stock SLSA provenance. Verify
with `gh attestation verify <file>`. No seals, no custody,
no per-commit ceremony: per-commit sealing returns no
earlier than 1.0, if ever.

## Portable pull-request candidate

The read-only `portable candidate` workflow on a pull request uploads a
`portable-<version>` artifact, then qualifies the downloaded executable and
tarball. It does not create GitHub Releases. The portable and GNU native
artifacts are different builds: static-musl baseline Linux x86-64 versus
GNU x86-64-v3 with a declared glibc floor. The existing tag workflow below
still builds and publishes the GNU format; it does not attach these
portable candidates.

To build the same portable file layout locally from a clean checkout, use
the pinned Rust and eBPF toolchains (see [build](docs/build.md)), binutils,
and Python 3.11+:

```sh
rustup target add --toolchain 1.100.0 x86_64-unknown-linux-musl
cargo fetch --locked
cargo fetch --locked --manifest-path crates/ebpf/Cargo.toml
python3 scripts/package-portable.py
(cd dist/portable && sha256sum -c SHA256SUMS)
```

The packager builds offline from the locked inputs in a fresh target
directory. The assets include the standalone executable and a tarball with
the same executable, profiles, schemas, examples, and license notices.
`BUILD.json` records the source revision. An existing output directory is
not replaced. See [the portable quickstart](docs/portable-quickstart.md).

## The light rule

Every release records `git rev-parse HEAD` plus tree-clean,
refuses on dirty, and rebuilds fresh. The workflow enforces
it hosted (clean tag checkout, tag equals `v<Cargo version>`,
fresh per-tag target dir); the operator enforces it locally
before tagging:

```sh
git rev-parse HEAD
test -z "$(git status --porcelain)" || echo "REFUSING: dirty tree"
grep -m1 '^version = ' Cargo.toml
```

Tag only a clean tree whose `Cargo.toml` version matches the
tag. A rerun of the same tag fails instead of replacing
uploaded files; rollback is a new tag.

## Operator order

1. Land the release commit: version bump in `Cargo.toml`
   (plus `Cargo.lock`) and the `Version:` tag in
   `packaging/rpm/memveil.spec` (the packager refuses a
   mismatch), release notes in `docs/release-notes.md`,
   everything green on CI.
2. Apply the light rule above on the release commit.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. Watch the `release` workflow: the `build` job records
   HEAD, builds the bundle, `.deb`, `.rpm`, SBOM, and
   SHA256SUMS; the `publish` job creates the GitHub
   Release and attests the subjects.
5. Verify from a clean machine:
   `gh release download vX.Y.Z` plus `gh attestation verify
   <file> --repo mingulov/memveil`.

## Local build (same commands the workflow runs)

Prerequisites: Rust 1.100.0 (`rust-toolchain.toml`),
nightly-2026-05-20 plus bpf-linker 0.10.4 for the eBPF
child build (`build.rs`), packaging tools (`binutils`,
`cpio`, `dpkg-dev`, `patchelf`, `rpm`), and `gh`. Keep
scratch output under the ignored `dist/` tree.

```sh
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
VERSION=$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)
python3 scripts/package-tarball.py --build --root . --out dist
python3 scripts/package-deb.py \
  --bundle "dist/memveil-$VERSION" --out dist/deb
python3 scripts/package-rpm.py --work dist/work/rpm \
  --out dist/rpm --bundle "dist/memveil-$VERSION"
mkdir -p dist/artifacts
cp "dist/memveil-$VERSION.tar.gz" dist/artifacts/
set -- dist/deb/*.deb; test $# -eq 1 && cp "$1" dist/artifacts/
set -- dist/rpm/*.rpm; test $# -eq 1 && cp "$1" dist/artifacts/
cargo build -p memveil-release-entry --locked --offline
DEB=$(echo dist/artifacts/*.deb)
RPM=$(echo dist/artifacts/*.rpm)
target/debug/memveil-release-entry sbom-emit \
  --manifest "dist/memveil-$VERSION/MANIFEST.json" \
  --out dist/artifacts/memveil.spdx.json \
  --bundle "dist/artifacts/memveil-$VERSION.tar.gz" \
  --deb "$DEB" \
  --rpm "$RPM" \
  --lock Cargo.lock \
  --ebpf-lock crates/ebpf/Cargo.lock
sha256sum dist/artifacts/* | tee dist/artifacts/SHA256SUMS
```

A Docker image may additionally be published per release;
no Dockerfile ships yet.
