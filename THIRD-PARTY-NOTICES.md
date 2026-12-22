<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Third-party notices (memveil 0.6.0-dev)

Third-party inputs to this source tree. Per-artifact
notices are generated at package time and enumerate the
exact staged set; this file names the sources they come
from. MemVeil's own texts are `LICENSE` and `LICENSES/`.

- The static runtime inside every shipped program: musl
  1.2.5 (MIT), LLVM libunwind (Apache-2.0 WITH
  LLVM-exception), the Rust standard library (MIT OR
  Apache-2.0) and GCC startup objects (GPL-3.0-or-later
  WITH GCC-exception-3.1). They come from the pinned Rust
  toolchain; `packaging/portable/README.md` names the
  sources.

- The crates.io dependency closure pinned by `Cargo.lock`
  and `crates/ebpf/Cargo.lock`: every Rust crate below
  comes from the registry at its locked version. The
  packager stages each crate's license text under
  `licenses/crates/` from the locked sources and refuses
  a crate that ships no text. No vendored or patched
  dependencies.

The Rust product links no libbpf and stages no bridge:
the Aya loader is statically linked into the engine
binary. It loads no library from the host.

License texts: `LICENSE`, `LICENSES/` (MemVeil);
`packaging/portable/` (musl, libunwind, Rust);
`packaging/GPL-3.0.txt` plus
`packaging/RUNTIME.LIBRARY.EXCEPTION` (GCC startup
objects); per-crate texts. All are staged per artifact
under `licenses/`.
