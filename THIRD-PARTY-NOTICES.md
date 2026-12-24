<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Third-party notices

MemVeil's own licences are in `LICENSE` and `LICENSES/`. The program
also holds:

- the crates that `Cargo.lock` and `crates/ebpf/Cargo.lock` pin, all
  from crates.io and unchanged;
- the static runtime of the Rust target `x86_64-unknown-linux-musl`:
  the Rust standard library (MIT OR Apache-2.0), musl (MIT), LLVM
  libunwind (Apache-2.0 WITH LLVM-exception) and startup objects of GCC
  (GPL-3.0-or-later WITH GCC-exception-3.1).
  [packaging/runtime](packaging/runtime/SOURCES.md) has their versions,
  sources and licences.

It loads no library of the system.

The archive and the packages hold every licence text in
`THIRD-PARTY-LICENSES.txt`. `memveil.spdx.json` of a release lists each
part with its version. `scripts/package.py` writes both and refuses a
crate without a licence text.
