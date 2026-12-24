<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Install MemVeil from a .deb or .rpm

The `.deb` is for Debian and Ubuntu, the `.rpm` for Fedora and Enterprise
Linux 9 or newer. Both hold the same static program as every other download. It
needs no libc and no other package, so one file installs on old and new
distributions. To install nothing, run the [one-file
download](portable-quickstart.md#one-file) or the
[archive](portable-quickstart.md#the-bundle).

Both packages put the same files in the same places, and need no options or
environment variables afterwards.

| Path | Contents |
|---|---|
| `/usr/bin/memveil` | The CLI, one static program |
| `/usr/lib/memveil/` | BPF objects for inspection; the program carries its own copy |
| `/usr/share/memveil/profiles/` | Profile manifest plus shipped profiles |
| `/usr/share/memveil/docs/` | This manuals tree plus the worked example |
| `/usr/share/doc/memveil/` | Copyright, licenses, and notices |
| `/usr/share/man/man1/` | `memveil.1` plus one page per verb |
| completions dirs | Static bash and zsh completions |

No maintainer scripts run at install, no setuid bits or file
capabilities ship, and no collection runs until you invoke
it. The packages depend on no other package. A capability that
needs a newer kernel or more privilege says so when you run it;
it never blocks the install.

## Download and check

No account is needed. Set `file` to the package that you want. The RPM is
`memveil-0.6.1-1.x86_64.rpm`:

```sh
file=memveil_0.6.1-1_amd64.deb
url=https://github.com/mingulov/memveil/releases/download/v0.6.1
curl -fsSLO "$url/$file" &&
curl -fsSLO "$url/SHA256SUMS" &&
sha256sum -c --ignore-missing SHA256SUMS
```

It must print `OK`. If it prints `FAILED`, delete the file and download it again.
`sha256sum` finds a broken download. It does not find a changed release, because
the list comes from the same place.

The packages are not signed; use `dnf install ./FILE` or `apt install ./FILE`.

### Who built it

The GitHub CLI `gh` shows which workflow and commit built the file:

```sh
gh attestation verify "$file" --repo mingulov/memveil \
  --source-ref refs/tags/v0.6.1
```

It needs `gh` 2.49 or newer, a network and a GitHub login. The `gh` packages of
Ubuntu 24.04 and Debian 13 are older. Any machine will do: check the file there
and copy it into the VM. Keep `--source-ref`: builds made to test a commit are
attested too, and only the tag marks a release. The check says nothing about the
machine that you run the file on.

## .deb: install, use, uninstall

Install the file on Debian or Ubuntu:


    sudo apt install ./memveil_0.6.1-1_amd64.deb
    dpkg -s memveil            # Status: install ok installed
    dpkg --verify memveil      # empty output, exit 0


Then run with zero flags. `doctor` is passive and needs no
privilege; `shared` and `record` need root for live
collection:


    sudo memveil shared        # what the host can read
    memveil doctor
    sudo memveil record --output /tmp/cap1 --duration 5
    memveil report --format text /tmp/cap1


Expected: `doctor` prints one environment report (exit 0
ready, 3 unavailable). Without root it usually ends with
`verdict: unavailable`, because only root can read the
tracing files. That verdict is about I/O tracing, not about
`shared`. `record` writes a capture directory;
`report` replays it offline. The [profile](profiles.md)
is selected automatically; on a host no profile covers,
`record` refuses with exit 3 and the exact cause, leaving
no capture directory.

Uninstall and confirm nothing remains:


    sudo dpkg -r memveil
    dpkg -s memveil            # not installed, exit 1
    ls /usr/lib/memveil /usr/share/memveil
                               # all absent


## .rpm: build, install, use, uninstall

Build with real `rpmbuild` from a source tree with the
contributor toolchain from [build](build.md) plus
`rpmbuild`:


    python3 scripts/package-tarball.py --build --out dist
    python3 scripts/package-rpm.py --work build/rpm --out dist \
        --bundle "$PWD/dist/memveil-0.7.0-dev"


The last line names the `.rpm` in `dist/` (the release may
carry a distro suffix on Fedora builders). The packager takes the source files
of this checkout and refuses other or changed ones.

On Fedora, AlmaLinux and other Enterprise Linux systems,
install the file with `sudo dnf install ./FILE.rpm`:


    sudo dnf install ./memveil-0.6.1-1*.x86_64.rpm
    rpm -q memveil            # memveil-0.6.1-1...
    rpm -V memveil            # empty output, exit 0


In a VM without a network, `dnf` stops because it cannot
read its repositories. The package needs nothing from them:


    sudo dnf install --disablerepo='*' ./memveil-0.6.1-1*.x86_64.rpm


Use exactly like the `.deb` (same layout, same zero-flag
verbs): `memveil doctor`, `memveil record --output`, and offline
`memveil report --format`. Uninstall and confirm:


    sudo dnf remove memveil
    rpm -q memveil            # package memveil is not installed
    ls /usr/lib/memveil /usr/share/memveil
                               # all absent


Fedora and AlmaLinux container images set `tsflags=nodocs`, which skips
the man pages and license texts at install; real Fedora
installs ship them. Pass `--setopt=tsflags=` to `dnf
install` in a container to get them.

## Overrides

`--profiles-dir DIR` still selects another profiles tree
for development; see [where profiles come
from](profiles.md#where-profiles-come-from). `--object`
likewise selects non-shipped artifacts explicitly;
without them the embedded objects
run with no environment (under `sudo` the environment is
ignored by design). See [support](support.md) for the
capability envelope and [build](build.md) for the
toolchain.
