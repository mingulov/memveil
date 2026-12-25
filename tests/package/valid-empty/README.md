<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Valid-empty capture fixture

Real recording of bounce attempts (10 s window) in a throwaway virtual
machine without disk I/O: mainline kernel 7.4.0, booted with
`swiotlb=force`. It holds 11 pool samples, four counter snapshots and zero
bounce attempts. The kernel's own `swiotlb_bounced` trace, running at the
same time, also counted 0. The files are the writer's original output.

Expected replay: exit 0, also with `--strict`; detail `complete_for_scope`
loss 0; every attempt metric `0` - visibly distinct from unavailable
(`null`) metrics.
