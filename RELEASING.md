<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Releasing

Releases ship as GitHub Releases from version tags. The `release`
workflow builds one static Linux x86-64 program and puts it in every
download. A release has six files and their attestation:

| File | What it is |
|---|---|
| `memveil-VERSION-linux-x86_64-musl.tar.gz` | The program with pages, examples, schemas and licences |
| `memveil-VERSION-linux-x86_64-musl` | The program alone |
| `memveil_VERSION-1_amd64.deb` | Debian and Ubuntu package |
| `memveil-VERSION-1.x86_64.rpm` | Fedora and Enterprise Linux package |
| `memveil.spdx.json` | SBOM: the four files above, and every part and tool of the program |
| `SHA256SUMS` | Hashes of the five files above, names only |
| `memveil.attestation.json` | The attestation of the six files above |

A version with a suffix, such as `0.6.0-pre`, is a pre-release. The packages
write it as `0.6.0~pre` inside, and as `0.6.0.pre` in their file names,
because GitHub does not keep `~` in a file name.

All six files are attested, `SHA256SUMS` and the SBOM included, so
`gh attestation verify FILE` works on each, and with
`--bundle memveil.attestation.json` it needs no login. `SHA256SUMS` is written last,
after the SBOM and before the attestation: it lists what is attested and
cannot list itself. An attestation says which workflow and commit built a
file. It is not live hardware qualification.

The workflow has four jobs:

1. `build` makes the six files, attests them and uploads them.
2. `install` runs `tests/package/install_matrix.sh`: every file is installed
   or unpacked on Debian 13, Ubuntu 22.04 and 26.04, Fedora 45, and
   AlmaLinux 9 and 10, then prints its version and replays an example.
3. `attestation` runs `scripts/verify-candidate.sh` on every file.
4. `publish` runs only for a pushed tag, and only after the other three.

## Candidate run

Start the `release` workflow by hand on `main`, with no inputs. It runs the
first three jobs on that commit and stops. It can never publish. The build
job prints the line the tag message needs:

```text
program-sha256: HEX
```

The files stay on the run as a workflow artifact for 90 days. They are
attested too, so `gh attestation verify` works on them. Use that program for
the live tests.

## The packages of a pull request

The job `packages` of a pull request uploads the archive, the DEB and the RPM
it tested as `memveil-packages`, for seven days. They are not attested, and a
release never takes them: it builds its own.

## The light rule

Every release records `git rev-parse HEAD` plus tree-clean,
refuses on dirty, and rebuilds fresh. The workflow enforces
it hosted (clean checkout, annotated tag equal to `v<Cargo version>` on a
commit of `main`, a fresh target dir, the program hash in the tag message); the
operator enforces it locally before tagging:

```sh
git rev-parse HEAD
test -z "$(git status --porcelain)" || echo "REFUSING: dirty tree"
grep -m1 '^version = ' Cargo.toml
```

Tag exactly the commit of the verified candidate, and only on main, with
matching `Cargo.toml` version. The workflow refuses a tag on a commit that is
not on main.
Never move an existing tag. The publish job can resume an unpublished
draft only if the entire asset list and exact bytes match its staged
payload. It never replaces assets or edits a published release. If a
draft contains incomplete or different files, inspect it before retrying.
To retry a failed publication step, rerun the failed jobs so it uses the
same build artifact.

## What to test

Every release, with the program of the candidate run:

- `ci` is green on this commit. It loads every probe and compares numbers.
- `tools/vm-numbers --program FILE`, all kernels.
- `sudo FILE shared` once in a virtual machine.

Also after a change of the program, of a kernel program, of `aya` or of a
compiler of the kernel programs:

- `tools/vm-sweep IMAGE --witness MODULE`, see [CONTRIBUTING](CONTRIBUTING.md).
- `sudo FILE shared` in a real SEV-SNP guest, with a name in the table of
  [docs/support.md](docs/support.md). Without such a guest: release, and
  leave the table as it is.

## Operator order

1. Land the release commit: `tools/set-version X.Y.Z` writes the version and
   names the headings that you write. The release page shows only the section
   `## X.Y.Z` of `docs/release-notes.md`; the workflow stops without one.
2. Apply the light rule above on the release commit. `ci` must be green on
   `main` for it: the workflow refuses the tag otherwise.
3. Run the candidate workflow on that commit and [test its
   program](#what-to-test). Then make an annotated tag whose message holds the
   program line, and push it with an account authorized to trigger the
   workflow. Do that within a few days: the runner's own tools change about
   once a week, and another linker can mean another hash.

   ```sh
   git tag -a vX.Y.Z VERIFIED_MAIN_COMMIT -m "MemVeil X.Y.Z" -m "program-sha256: HEX"
   git push origin refs/tags/vX.Y.Z
   ```

   The build is repeated from the tag. `build` compares the new program with
   this line before it attests anything, and `publish` compares it again. Both
   refuse a missing line, a second one or another hash. The same commit and
   the same pinned toolchain give the same program.

   If the hash differs, nothing is attested or published. First rerun the
   candidate workflow on the same commit: another hash there means that the
   runner's tools changed since the first candidate. The pushed tag stays
   where it is, unused: never move, delete or reuse it. Raise the version to
   the next patch version (`0.6.0` becomes `0.6.1`, `0.6.0-pre` becomes
   `0.6.0-pre.2`), land that commit, run the candidate workflow on it, test
   the new program and tag it with the new hash.
4. Watch the tag's `release` workflow. Confirm the publish job verified the
   downloaded draft files and the release is visible.
5. On a clean machine with current, authenticated GitHub CLI, verify a fresh download:

   ```sh
   tag=vX.Y.Z # use only after the reviewed candidate has been tagged and published
   file="memveil-${tag#v}-linux-x86_64-musl.tar.gz"
   source_commit=... # full reviewed commit from the release run
   gh release download "$tag" --repo mingulov/memveil --pattern "$file"
   gh attestation verify "$file" --repo mingulov/memveil \
     --signer-workflow mingulov/memveil/.github/workflows/release.yml \
     --source-ref "refs/tags/$tag" --source-digest "$source_commit" --deny-self-hosted-runners
   ```

## All six files, built here

```sh
python3 scripts/package.py --out dist
tests/package/install_matrix.sh dist
```

The [build page](docs/dev/build.md) names the tools. The install matrix needs
`podman` or `docker` and pulls the images it lacks. Give it a second directory
with the DEB and RPM of the previous release to check the upgrade too. The
release workflow does not do that: a release must not depend on downloading an
older one. The workflow `weekly` does.
