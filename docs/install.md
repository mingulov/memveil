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
| `/usr/share/memveil/` | `docs`, `examples` and `schemas` |
| `/usr/share/doc/memveil/` | Licences, and `BUILD.json` with the commit and the compilers |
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

The packages have no signature. `apt install ./FILE` and `dnf install ./FILE`
take them as they are. `rpm -i` of Fedora 45 refuses them, and so does `dnf` on
a system with `localpkg_gpgcheck=1`: use the [one-file
download](portable-quickstart.md#one-file) there.

### Who built it

The GitHub CLI `gh` shows which workflow and commit built the file:

```sh
gh attestation verify "$file" --repo mingulov/memveil \
  --source-ref refs/tags/v0.6.1
```

It needs `gh` 2.49 or newer, a network and a GitHub login. The `gh` packages of
Ubuntu 24.04 and Debian 13 are older. Any machine will do: check the file there
and copy it into the VM. From 0.7.0 on it works without a login: download
`memveil.attestation.json` of the release too, and add
`--bundle memveil.attestation.json`. Keep `--source-ref`: builds made to test a commit are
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
`report` replays it offline. The running
kernel [is checked](support.md#what-the-running-kernel-decides) first. Where it
lacks a hook, `record` refuses with exit 3 and the exact cause, leaving
no capture directory.

Uninstall and confirm nothing remains:


    sudo dpkg -r memveil
    dpkg -s memveil            # not installed, exit 1
    ls /usr/share/memveil      # absent


## .rpm: install, use, uninstall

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
    ls /usr/share/memveil      # absent


Fedora and AlmaLinux container images set `tsflags=nodocs`, which skips
the man pages and license texts at install; real Fedora
installs ship them. Pass `--setopt=tsflags=` to `dnf
install` in a container to get them.
