<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil portable quickstart

Use the `linux-x86_64-musl.tar.gz` asset for the complete portable
bundle. It runs on 64-bit x86 Linux without a host glibc loader, installed
Rust, a libbpf bridge, network access, or a source checkout. The bare
`linux-x86_64-musl` asset is the same executable. Download the bundle for
its license notices, reference profiles, schemas, and examples.

Verify the downloaded files with `sha256sum -c SHA256SUMS` after saving both
assets in one directory. The archive's `BUILD.json` identifies the source
commit and embeds the identities of the assembled executable and probes.

Unpack the bundle. Set `version` to the version in the downloaded filename:

```sh
version=0.4.0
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

Replay the bundled attempt-only capture as JSON:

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
`bin/memveil` even if you start it from another working directory. Real
collection still requires an eligible Linux kernel and privileges, and some
experimental channels require a matching host-specific profile or measured
binding. See `docs/support.md` and `docs/quickstart.md`. Use
`--profiles-dir DIR` when a separately copied binary needs a profile tree.
Offline `version`, `report`, `top`, and `compare` need no kernel profile.
