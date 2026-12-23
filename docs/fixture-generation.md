<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Committed fixtures and the VM runner preflight

Historical fixtures under `tests/fixtures/` and qualified profiles under
`profiles/` retain their recorded identities. The C probe sources are gone,
so the committed BPF objects are not regenerated. Fixture tests establish
offline coverage only; they do not promote profiles or qualify rebuilt
artifacts.

## Isolated VM runner preflight

Provision the exact versions in `tests/vm/harness.lock.json` and
`tests/vm/kernels.lock.json` in a container, guest, or local tool prefix. Put
that prefix first on `PATH` and verify all four tools without booting:

```sh
PYTHONPATH=tests/vm python3 -c \
  'from harness_env import check_harness_versions; print(check_harness_versions("vng"))'
```

The preflight checks virtme-ng 1.41, QEMU 10.2.2, bpftrace 0.24.2 and
bpftool 7.6.0. QEMU packaging attribution after the exact generation remains
accepted; the other identities must equal their locked first lines. Missing,
failing, timed-out or mismatched commands refuse the preflight. This check
runs before the existing VM boot helpers. The sudo boot path preserves the
preflight PATH order; a separate vng helper directory is appended, so it cannot
shadow the selected QEMU or oracle executables. The prefix must also be available
to the guest; matching host versions alone does not establish that the guest
executes the same tools.

The VM suite lease must be held by the designated runner before starting a
boot. A successful preflight or smoke boot proves environment readiness only.
Artifact qualification still requires the exact packaged objects and the
applicable kernel/config/BTF/profile/workload/oracle receipts.
