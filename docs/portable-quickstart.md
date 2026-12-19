<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil portable quickstart

Use the `linux-x86_64-musl.tar.gz` asset for the complete portable
bundle. It runs on 64-bit x86 Linux without a host glibc loader, installed
Rust, a libbpf bridge, network access, or a source checkout. The bare
`linux-x86_64-musl` asset is the same executable. Download the bundle for
its license notices, reference profiles, schemas, and examples.

For a GitHub Release, verify the downloaded tarball before unpacking
with a current, authenticated GitHub CLI:

```sh
gh attestation verify memveil-0.4.0-linux-x86_64-musl.tar.gz --repo mingulov/memveil
```

Local and PR candidates have no release provenance.
For candidate checksums, save both assets in one directory and use
`sha256sum -c SHA256SUMS`. For downloaded release assets, the shared
`SHA256SUMS` also lists the GNU packages; use `sha256sum -c --ignore-missing SHA256SUMS`
if you downloaded only the portable files. The archive's `BUILD.json`
identifies the source commit, executable and embedded BPF objects.

Unpack the verified bundle in a fresh directory. The extracted directory
has the same name as the standalone executable, so keep that executable
outside the extraction directory. Set `version` to the release version.

```sh
version=0.5.0  # local candidate, use 0.4.0 for the published example above
tar -xzf "memveil-${version}-linux-x86_64-musl.tar.gz"
cd "memveil-${version}-linux-x86_64-musl"
```

Check which executable you have:

```sh
./bin/memveil version
```

Inspect the machine without attaching probes:

```sh
./bin/memveil doctor
```

On a 0.5.0 development bundle, follow [First run on an unfamiliar guest](first-run.md)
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

The first report replays a real, historical attempt-only capture and shows
30 attempts with zero recorded detail loss. Its integrity is legacy
unverified. Replay does not qualify collection on the current machine.
The authored policies in `examples/policies` can be evaluated against matching
evidence; missing inputs are not policy passes.

The bundled `bpf/` files are for inspection. MemVeil loads its own embedded
objects without them. The reference profile directory is located relative to
`bin/memveil` even if you start it from another working directory. BPF
tracing needs an eligible Linux kernel and privileges, and some
experimental channels require a matching host-specific profile or measured
binding. See `docs/support.md` and `docs/quickstart.md`. Use
`--profiles-dir DIR` when a separately copied binary needs a profile tree.
Offline `version`, `report`, `top`, and `compare` need no kernel profile.
On ordinary Linux the hookless `mapping-inventory,exposure-context`
capabilities can also run without root. These sources can be partial.
