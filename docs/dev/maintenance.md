<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Maintenance

For the person who keeps MemVeil alive without changing its code.

## Once a month

1. Look for an issue "The weekly check is red". The workflow `weekly` tests
   `main` every Monday against new advisories, new kernels and today's
   distributions. GitHub stops it after 60 days without a commit: start it by
   hand under *Actions*, then it goes on. A run by hand on a branch tries all of it and
   opens nothing.
2. Merge the pull requests of Dependabot that are green. `main` takes nothing without
   `build`, `tests`, `packages`, `probes` and `numbers`: a rule under *Settings*, *Rules*
   has these names.
3. `tools/kernel-row --newest` names the newest kernel. If the tests do not
   have it: `tools/kernel-row v7.5 --numbers`, and a pull request.
4. If something changed for users, release: [RELEASING.md](https://github.com/mingulov/memveil/blob/main/RELEASING.md).

## One command for each change

| Change | Command | Then |
|---|---|---|
| Version of MemVeil | `tools/set-version 0.7.1` | Write the headings it names |
| Main compiler | `tools/set-toolchain --rust 1.102.0` | Compare the licence texts it asks about |
| Compiler of the kernel programs | `tools/set-toolchain --ebpf nightly-2027-01-15` | `tools/vm-probe-load` |
| `bpf-linker` | `tools/set-toolchain --linker 0.10.5` | `tools/vm-probe-load` |
| Test kernel | `tools/kernel-row v7.5 --numbers` | Read the difference of the lock file |

The main compiler can move at any time. The rest belongs together:

- Leave the compiler of the kernel programs, the linker and the `aya` crates
  alone while they build. An old set goes on working.
- To move them: first the nightly, to the oldest one that the new crates
  accept, then the crates, both `aya` and `aya-ebpf`.
- Aya cannot attach to a function of a kernel module; `src/bpf/module.rs` does it
  with the parser `aya-obj`. Both crates move together. When `FEntry::load` and
  `FExit::load` of `aya` take the type data of a module, remove that file, use them
  in `attach_spec` of `src/capture/dma.rs`, and run `tools/vm-probe-load debian12`.
- The linker only when it cannot read what the nightly writes. A linker for
  another LLVM may not build with `cargo install`: it then asks for
  `llvm-config`, and the text of that error is no fault of MemVeil.
- A build without an error proves nothing: the kernel can refuse the program.
  The two usual reasons are at the head of `crates/ebpf/src/common.rs`.

## This is red

| Red | Do this |
|---|---|
| `tests`, step advisories | `cargo update -p CRATE` in the folder of the lock file it names. No repaired version: an entry with a reason in `deny.toml` |
| `probes`: a program is refused | An update of the compiler, linker or `aya` did it: take that update back |
| `probes` or `kernels`: now absent or different, on a new kernel | The kernel changed a function. Recording goes on without this part and says so. If that is right, `tools/vm-probe-load --update-lock` |
| `kernels`: a release candidate does not start | Wait for the next one |
| `NOT CHECKED` | A download failed: run the job again. A kernel that is gone from the archive: `tools/kernel-row` with a newer one of the same series |
| `numbers on` a kernel, and with it `numbers` | Do not release. A number of the program is wrong on this kernel |
| `install` | A distribution changed its image or its package tool. The files of the release may still be good: try one by hand |
| `reproduce`: NOT the same | A build in a clean container gave other bytes than `ci` on the same commit. `tools/reproduce --out FILE PROGRAM` keeps the other one: compare them before the next release. When the build failed, run the job again |
| `next-compiler` | Nothing now. Do not move the nightly past the last good one |
| `release`: no green run of `ci` | Run `ci` on `main`, wait for it, then run the failed job of `release` again |
| `release`: another hash | [RELEASING.md](https://github.com/mingulov/memveil/blob/main/RELEASING.md), operator order, step 3 |
