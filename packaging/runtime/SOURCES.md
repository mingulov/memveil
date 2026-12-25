<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Static runtime notices

These texts accompany the self-contained Linux x86-64 binary built using
Rust 1.101.0's `x86_64-unknown-linux-musl` target. This target ships its
own startup objects, musl static archives, and LLVM libunwind; none is a
separate host/shared runtime dependency.

- Rust standard library, compiler builtins and Rust runtime notices:
  [Rust 1.101.0 source](https://github.com/rust-lang/rust/tree/4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25).
- musl 1.2.5 notice: [upstream release sources](https://musl.libc.org/releases/).
  The Rust tree above also records the build and patches under
  `src/ci/docker/scripts/musl-toolchain.sh` and `src/ci/docker/host-x86_64/dist-x86_64-musl/Dockerfile`.
  They hold the fixes for CVE-2026-6042 and CVE-2026-40200, which scanners name
  for plain 1.2.5.
- LLVM libunwind notice: [Rust's LLVM source pin](https://github.com/rust-lang/llvm-project/tree/92e03afdfa564c44fe05fac9cc43180df9a9859d/libunwind).
- GCC runtime/startup notices: GCC 9.4.0 startup objects in the Rust
  toolchain, covered by the included GPL-3.0 and Runtime Library Exception
  texts. [GCC 9.4.0 source](https://gcc.gnu.org/releases.html).
