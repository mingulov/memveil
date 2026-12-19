<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Static runtime notices

These texts accompany the self-contained Linux x86-64 binary built using
Rust 1.100.0's `x86_64-unknown-linux-musl` target. This target ships its
own startup objects, musl static archives, and LLVM libunwind; none is a
separate host/shared runtime dependency.

- Rust standard library, compiler builtins and Rust runtime notices:
  [Rust 1.100.0 source](https://github.com/rust-lang/rust/tree/0ef1bc386059596dada8fb65b50425aab2ea637a).
- musl 1.2.5 notice: [upstream release sources](https://musl.libc.org/releases/).
  The Rust tree above also records the build and patches under
  `src/ci/docker/scripts/musl-toolchain.sh` and `src/ci/docker/host-x86_64/dist-x86_64-musl/Dockerfile`.
- LLVM libunwind notice: [Rust's LLVM source pin](https://github.com/rust-lang/llvm-project/tree/0a5579eb649d3634a9c30ac873300cc2944fa070/libunwind).
- GCC runtime/startup notices: GCC 9.4.0 startup objects in the Rust
  toolchain, covered by the included GPL-3.0 and Runtime Library Exception
  texts. [GCC 9.4.0 source](https://gcc.gnu.org/releases.html).

The bundle root contains MemVeil's own license texts and a record of the
source revision and runtime dependency notices. The bare executable
release asset is byte-identical to the executable inside that bundle.
