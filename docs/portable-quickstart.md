<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil portable quickstart

MemVeil runs on any 64-bit x86 Linux without installing anything: no glibc, no
Rust, no network and no source checkout. There are two downloads with the same
program: the single file `memveil-VERSION-linux-x86_64-musl`, and the archive
with the same name and `.tar.gz`, which adds the license notices, schemas,
examples and BPF files for inspection.

## One file

The single file needs nothing beside it: the reference profiles are inside.

```sh
file=memveil-0.6.1-linux-x86_64-musl
url=https://github.com/mingulov/memveil/releases/download/v0.6.1
curl -fsSLO "$url/$file" &&
curl -fsSLO "$url/SHA256SUMS" &&
sha256sum -c --ignore-missing SHA256SUMS &&
chmod +x "$file" &&
sudo "./$file" shared
```

This needs no account. It must print `OK`. If it prints `FAILED`, delete the file
and download it again. `sha256sum` finds a broken download. It does not find a
changed release, because the list comes from the same place: see
[who built it](#who-built-it).

`"./$file" doctor` checks whether this machine allows I/O tracing.
Without root it usually ends with `verdict: unavailable`, because only root can
read the tracing files. That verdict is about I/O tracing, not about `shared`.

It prints `profile-source: built-in`. See
[where profiles come from](profiles.md#where-profiles-come-from).

## The bundle

For the archive, set `file=memveil-0.6.1-linux-x86_64-musl.tar.gz` and run the
same two `curl` commands and `sha256sum`. The [DEB and RPM](install.md) hold the
same program.

### Who built it

The GitHub CLI `gh` shows which workflow and commit built a file:

```sh
gh attestation verify "$file" --repo mingulov/memveil \
  --source-ref refs/tags/v0.6.1
```

It needs `gh` 2.49 or newer, a network and a GitHub login. The `gh` packages of
Ubuntu 24.04 and Debian 13 are older. Any machine will do: check the file there
and copy it into the VM.

There is no release attestation for a build that you made yourself or took from
a pull request. For that one, save its files and its `SHA256SUMS` in one
directory and use `sha256sum -c SHA256SUMS`. The archive's `BUILD.json` names the
source commit, the program and the BPF objects in it.

### Unpack and run

Unpack the archive in a fresh directory. The extracted directory
has the same name as the standalone executable, so keep that executable
outside the extraction directory. Set `version` to the release version.

```sh
version=0.6.1
tar -xzf "memveil-${version}-linux-x86_64-musl.tar.gz"
cd "memveil-${version}-linux-x86_64-musl"
```

Check which executable you have:

```sh
./bin/memveil version
```

See what memory the host can read:

```sh
sudo ./bin/memveil shared
```

Check whether this machine allows I/O tracing, without attaching probes:

```sh
./bin/memveil doctor
```

As above, `verdict: unavailable` without root says nothing about `shared`.

Follow [First run on an unfamiliar guest](first-run.md)
for a useful local report. This does not require a reference, provider connection or guest attestation.

The [offline tour](observations-quick-tour.md) walks through real copy
activity, a synthetic memory conversion failure and a policy check.
To start with the smallest example, replay the attempt-only capture.

```sh
./bin/memveil report --format json examples/real-capture
```

Show a compact replay of the lifecycle and copy example:

```sh
./bin/memveil top --interval 3m examples/lifecycle-copy
```

The first report replays a real attempt-only capture and shows
30 attempts with zero recorded detail loss and verified integrity. A replay says
nothing about whether this machine can record.
The policies in `examples/policies` can be checked against a capture that holds
what they ask for; a missing input is not a pass.

The bundled `bpf/` files are for inspection. MemVeil loads its own embedded
objects without them. The reference profile directory is located relative to
`bin/memveil` even if you start it from another working directory; without
one, the profiles inside the executable are used. Tracing needs root and a
kernel that passes the live checks, and some experimental capabilities need a
profile made for the machine. See `docs/support.md` and `docs/quickstart.md`. Use
`--profiles-dir DIR` to select another profile tree.
Offline `version`, `report`, `top`, and `compare` need no kernel profile.
On ordinary Linux the hookless `mapping-inventory,exposure-context`
capabilities can also run without root. These sources can be partial.
