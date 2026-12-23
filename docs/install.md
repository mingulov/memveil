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
| `/var/lib/memveil/receipts/` | Empty state dir; `qualify` publishes here |

No maintainer scripts run at install, no setuid bits or file
capabilities ship, and no collection runs until you invoke
it. The packages depend on no other package. A capability that
needs a newer kernel or more privilege says so when you run it;
it never blocks the install.

The 0.5.0 packages were different: they needed glibc 2.35 or later.

## Check a download before you copy it

`gh` needs a network and a GitHub login. Run the check on another
machine and copy only the checked file into the VM:


    gh release download v0.6.0 --repo mingulov/memveil --pattern '*.deb' --pattern '*.rpm'
    gh attestation verify memveil_0.6.0-1_amd64.deb --repo mingulov/memveil \
        --source-ref refs/tags/v0.6.0
    gh attestation verify memveil-0.6.0-1.x86_64.rpm --repo mingulov/memveil \
        --source-ref refs/tags/v0.6.0
    scp memveil_0.6.0-1_amd64.deb VM:      # or the .rpm


Keep `--source-ref`: builds made to test a commit are attested too, and
only the tag marks a release. The check says which workflow
and commit built the file. It says
nothing about the machine you run it on.

## .deb: install, use, uninstall

Install the file on Debian or Ubuntu:


    sudo dpkg -i memveil_0.6.0-1_amd64.deb
    dpkg -s memveil            # Status: install ok installed
    dpkg --verify memveil      # empty output, exit 0


Then run with zero flags. `doctor` is passive and needs no
privilege; `shared`, `record` and `qualify` need root for live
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
`report` replays it offline. Machine-local qualification
(`memveil qualify`) needs a bound document authored for
this host (see the [bound-reference recipe](profiles.md));
the bundle ships reference profiles only.
Pick `--profile` from the installed profiles (list
`/usr/share/memveil/profiles/`); on a host no profile
covers, `record` refuses with exit 3 and the exact cause,
leaving no capture directory.

Uninstall and confirm nothing remains:


    sudo dpkg -r memveil
    dpkg -s memveil            # not installed, exit 1
    ls /usr/lib/memveil /usr/share/memveil /var/lib/memveil
                               # all absent


Receipts you published are runtime state, not package
files: remove `/var/lib/memveil/receipts/*.json` before
uninstalling if you qualified this host, else the
directory stays behind with your receipts.

## .rpm: build, install, use, uninstall

Build with real `rpmbuild` from a source tree with the
contributor toolchain from [build](build.md) plus
`rpmbuild`:


    python3 scripts/package-tarball.py --build --out dist
    python3 scripts/package-rpm.py --work build/rpm --out dist \
        --bundle "$PWD/dist/memveil-0.6.1-dev"


The last line names the `.rpm` in `dist/` (the release may
carry a distro suffix on Fedora builders). The packager assembles its Source0 from the
owning checkout (tracked plus unignored-untracked files,
never a parent's set) and refuses foreign or changed
source inputs; no build fallback is permitted.

On Fedora, AlmaLinux and other Enterprise Linux systems,
install the file with `sudo dnf install ./FILE.rpm`:


    sudo dnf install ./memveil-0.6.0-1*.x86_64.rpm
    rpm -q memveil            # memveil-0.6.0-1...
    rpm -V memveil            # empty output, exit 0


In a VM without a network, `dnf` stops because it cannot
read its repositories. The package needs nothing from them:


    sudo dnf install --disablerepo='*' ./memveil-0.6.0-1*.x86_64.rpm


Use exactly like the `.deb` (same layout, same zero-flag
verbs): `memveil doctor`, then `memveil qualify --output`
with `--profile`, `memveil record --output`, and offline
`memveil report --format`. Uninstall and confirm:


    sudo dnf remove memveil
    rpm -q memveil            # package memveil is not installed
    ls /usr/lib/memveil /usr/share/memveil /var/lib/memveil
                               # all absent


Fedora and AlmaLinux container images set `tsflags=nodocs`, which skips
the man pages and license texts at install; real Fedora
installs ship them. Pass `--setopt=tsflags=` to `dnf
install` in a container to prove the full payload.

## Manual rpm gate (no docker)

When the containerized `rpm-journey` lane cannot run, the
same flow by hand is the gate. On the build host, run the
build above, then on (or in) a Fedora target run install,
`rpm -V`, `memveil version`, zero-flag `memveil doctor`,
`ldd` answering `not a dynamic executable`,
zero-env `memveil record`, privileged
`memveil qualify` (receipt under
`/var/lib/memveil/receipts/` on a qualifying host, else a
past-resolution exit 3), uninstall, and the residue check.
Expected outputs are the ones inline above; every step
must pass with no `--bridge`, `--object`, or
`--profiles-dir` anywhere. Record the `.rpm` sha256, the
Fedora release, and the qualify branch (receipt or
refusal) with the result.

## Overrides

`--profiles-dir DIR` still selects another profiles tree
for development; receipts then stay beside it at
`DIR/receipts/`, and `record` and `doctor` must use the
same flag to see them. The installed
`/usr/share/memveil/profiles` and the profiles [inside the
program](profiles.md#where-profiles-come-from) map to
`/var/lib/memveil/receipts`. `--bridge` and `--object`
likewise select non-shipped artifacts explicitly;
without them the embedded objects and the linked loader
run with no environment (under `sudo` the environment is
ignored by design). See [support](support.md) for the
capability envelope and [build](build.md) for the
toolchain.
