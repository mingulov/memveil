<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Releasing

Releases ship as GitHub Releases from version tags. The `release`
workflow builds a static Linux x86-64 musl bundle and standalone
executable as well as the GNU tar, Debian and RPM packages. It creates
one checksum list and attaches the existing GNU SPDX SBOM. The build job
attests these exact files with GitHub build provenance.

The publish job stages all assets on a draft, downloads them back, checks
their bytes and verifies the portable tarball against the release workflow
and exact tag commit. Only then does the release become visible. Build
provenance is not live hardware qualification.

## Portable pull-request candidate

The read-only `portable candidate` workflow on a pull request uploads a
`portable-<version>` artifact, then qualifies the downloaded executable and
tarball. It does not create GitHub Releases or release attestations. The
release rebuilds those artifacts from the exact tag instead of promoting
a pull-request artifact. The musl and GNU packages remain distinct:
static Linux x86-64 baseline versus GNU x86-64-v3 with a glibc floor.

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

Tag only the verified commit on main, with matching `Cargo.toml` version.
Never move an existing tag. The publish job can resume an unpublished
draft only if the entire asset list and exact bytes match its staged
payload. It never replaces assets or edits a published release. If a
draft contains incomplete or different files, inspect it before retrying.
To retry a failed publication step, rerun the failed jobs so it uses the
same build artifact.

## Operator order

1. Land the release commit: version bump in `Cargo.toml`
   (plus `Cargo.lock`) and the `Version:` tag in
   `packaging/rpm/memveil.spec` (the packager refuses a
   mismatch), release notes in `docs/release-notes.md`,
   everything green on CI.
2. Apply the light rule above on the release commit.
3. Tag the exact reviewed main commit and push that tag with an account
   authorized to trigger the workflow:
   `git tag vX.Y.Z <verified-main-commit> && git push origin refs/tags/vX.Y.Z`.
4. Watch the tag's `release` workflow. Confirm the publish job verified the
   downloaded draft archive and the release is visible.
5. On a clean machine with current, authenticated GitHub CLI, verify a fresh download:

   ```sh
   tag=v0.5.0 # use only after the reviewed candidate has been tagged and published
   file="memveil-${tag#v}-linux-x86_64-musl.tar.gz"
   source_commit=... # full reviewed commit from the release run
   gh release download "$tag" --repo mingulov/memveil --pattern "$file"
   gh attestation verify "$file" --repo mingulov/memveil \
     --signer-workflow mingulov/memveil/.github/workflows/release.yml \
     --source-ref "refs/tags/$tag" --source-digest "$source_commit" --deny-self-hosted-runners
   ```

## Local GNU build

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
