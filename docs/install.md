<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# All downloads

Every download holds the same static program for 64-bit x86. It needs no libc, no other
package and no network. No account is needed to download it.

| File | For | Also has |
|---|---|---|
| `memveil-0.7.0-linux-x86_64-musl` | Any distribution, nothing to install | Nothing: the probes are inside |
| `memveil-0.7.0-linux-x86_64-musl.tar.gz` | The same | Pages, examples, schemas, man pages, completions, licences |
| `memveil_0.7.0-1_amd64.deb` | Debian, Ubuntu | The same |
| `memveil-0.7.0-1.x86_64.rpm` | Fedora, Enterprise Linux 9 or newer | The same |

## Download and check

Set `file` to the name that you want:

```sh
file=memveil_0.7.0-1_amd64.deb
url=https://github.com/mingulov/memveil/releases/download/v0.7.0
curl -fsSLO "$url/$file" &&
curl -fsSLO "$url/SHA256SUMS" &&
sha256sum -c --ignore-missing SHA256SUMS
```

It must print `OK`. If it prints `FAILED`, delete the file and download it again.
`sha256sum` finds a broken download. It does not find a changed release, because
the list comes from the same place.

### Who built it

The GitHub CLI `gh` shows which workflow and commit built the file:

```sh
gh attestation verify "$file" --repo mingulov/memveil \
  --source-ref refs/tags/v0.7.0
```

It needs `gh` 2.49 or newer, a network and a GitHub login. The `gh` packages of
Ubuntu 24.04 and Debian 13 are older. Any machine will do: check the file there
and copy it into the VM. From 0.7.0 on it works without a login: download
`memveil.attestation.json` of the release too, and add
`--bundle memveil.attestation.json`. Keep `--source-ref`: builds made to test a commit are
attested too, and only the tag marks a release. The check says nothing about the
machine that you run the file on.

You need not believe the workflow either: in a clone of the repository
`git checkout v0.7.0 && tools/reproduce FILE` builds the single file again in a container and
says whether it has the same bytes. It needs `git`, and `podman` or `docker`.

A build of your own or from a pull request has no release attestation. Check that one with
its own `SHA256SUMS`. `BUILD.json` in the archive and the packages names the source commit and
the compilers.

## One file

```sh
chmod +x "$file"
sudo "./$file" shared
```

## Archive

```sh
version=0.7.0
tar -xzf "memveil-${version}-linux-x86_64-musl.tar.gz"
cd "memveil-${version}-linux-x86_64-musl"
sudo ./bin/memveil shared
```

The directory has the name of the single file, so do not unpack the archive beside that one.

## .deb and .rpm

```sh
sudo apt install ./memveil_0.7.0-1_amd64.deb
```

```sh
sudo dnf install ./memveil-0.7.0-1*.x86_64.rpm
```

| Path | Contents |
|---|---|
| `/usr/bin/memveil` | The program |
| `/usr/share/memveil/` | `docs`, `examples` and `schemas` |
| `/usr/share/doc/memveil/` | Licences, and `BUILD.json` with the commit and the compilers |
| `/usr/share/man/man1/` | `memveil.1` and one page for each command |
| completions dirs | Bash and zsh completions |

The packages depend on nothing. They run no script when they are installed, have no setuid
bits or file capabilities, and start nothing. `dpkg --verify memveil` and `rpm -V memveil`
print nothing when all files are as they were.

- The packages have no signature. `apt install ./FILE` and `dnf install ./FILE`
  take them as they are. `rpm -i` of Fedora 45 refuses them, and so does `dnf` on
  a system with `localpkg_gpgcheck=1`: use the single file there.
- In a VM without a network `dnf` stops because it cannot read its repositories. The package
  needs nothing from them: add `--disablerepo='*'`.
- Container images of Fedora and AlmaLinux leave out man pages and licences
  (`tsflags=nodocs`). `--setopt=tsflags=` brings them.

To update, install the newer file with the same command. To go back, install the older one.
[Remove everything](everyday.md#remove-everything) says how to get rid of it.
