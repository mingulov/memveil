<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Committed fixtures and the VM runner preflight

The captures under `tests/fixtures/` and the profiles under `profiles/` keep the
hashes they were made with. The sources of some committed BPF objects are no
longer in the tree, so those objects are not rebuilt. Tests with fixtures check
offline behaviour only.

## Isolated VM runner preflight

Provision the exact versions in `tests/vm/harness.lock.json` and
`tests/vm/kernels.lock.json` in a container, guest, or local tool prefix. Put
that prefix first on `PATH` and verify all four tools without booting:

```sh
PYTHONPATH=tests/vm python3 -c \
  'from harness_env import check_harness_versions; print(check_harness_versions("vng"))'
```

The preflight checks virtme-ng 1.42, QEMU 11.1.3, bpftrace 0.26.0 and
bpftool 7.7.0. QEMU packaging attribution after the exact generation remains
accepted; the other identities must equal their locked first lines. Missing,
failing, timed-out or mismatched commands refuse the preflight. This check
runs before the existing VM boot helpers. The sudo boot path preserves the
preflight PATH order; a separate vng helper directory is appended, so it cannot
shadow the selected QEMU or oracle executables. The prefix must also be available
to the guest; matching host versions alone does not establish that the guest
executes the same tools.

Only one VM test may run at a time. A passing preflight or test boot shows only
that the tools work.
