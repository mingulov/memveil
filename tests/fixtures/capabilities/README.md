<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Capability fixtures

Synthetic evidence trees for the profiles and doctor test lanes.
Each evidence directory mirrors an evidence root: host path `P`
becomes `<fixture>` + `P`, plus a `meta.txt` header with
`arch`/`release`/`euid` and optional `denied`/`asserted_guest_tech`.
An optional `cpuid.txt` holds the CPUID leaves the fixture CPU answers, one
`leaf=eax,ebx,ecx,edx` per line in 8-digit lowercase hex; a fixture never reads
the real CPU, so without the file every leaf is absent.
Live-shaped fixtures can be seeded with
`tools/probe-inventory --emit-fixture`; the committed trees below
are built by `gen-fixtures.sh` for determinism. Rerunning it
reproduces the evidence and manifest files byte for byte.

No fixture content is a recorded kernel signature. The
tracepoint `format` files are illustrative 144-byte stand-ins,
the `vmlinux` files hold 24-byte text markers, and device nodes
are empty markers. CPU data is one fake processor with chosen
flag tokens.

## Evidence fixtures

| Directory | Shape |
|---|---|
| `ordinary-7.0/` | x86_64 7.0.0, no guest nodes, plain flags, hooks present; second CPU block carries token-lookalike model text as a verdict-source decoy |
| `snp-7.0/` | sev-guest node plus `sev sev_snp` flags |
| `tdx-7.0/` | tdx_guest node plus `tdx_guest` flag |
| `sev-classic-7.0/` | sev-guest node plus `sev` flag without `sev_snp` |
| `unavailable-evidence/` | no cpuinfo, no nodes; hooks present |
| `conflicting-evidence/` | both guest nodes present |
| `conflicting-flags/` | sev-guest node with flags lacking `sev` |
| `user-asserted-snp/` | no cpuinfo, no nodes, `asserted_guest_tech=snp` |
| `user-asserted-agree/` | SNP evidence plus matching assertion |
| `user-asserted-conflict/` | SNP evidence plus `tdx` assertion |
| `missing-btf/` | ordinary without the BTF file |
| `denied-tracepoint/` | format file held but meta-denied |
| `denied-guest-node/` | sev-guest marker held but meta-denied |
| `oversized-format/` | 131073-byte format file, past the 128 KiB read cap |
| `conflicting-flags-sev-tdx/` | sev-guest node with `sev sev_snp tdx_guest` flags |
| `conflicting-flags-tdx-sev/` | tdx_guest node with `sev tdx_guest` flags |
| `snp-device-6.1/` | release 6.1.0, sev-guest node and platform device, no `sev` flags, no vmpl |
| `snp-device-no-node/` | sev-guest platform device without the node |
| `snp-device-tdx-node/` | tdx_guest node and flag plus the sev-guest platform device |
| `snp-device-tdx-flag/` | `tdx_guest` flag plus the sev-guest platform device, no nodes |
| `snp-device-vmpl-bad/` | sev-guest node and platform device with a malformed vmpl |
| `snp-device-vmpl/` | sev-guest node and platform device with vmpl level 0 |
| `snp-device-vmpl-no-node/` | sev-guest platform device and vmpl level 0 without the node |
| `snp-device-flags/` | `snp-7.0` plus the sev-guest platform device |
| `snp-device-sev-classic/` | `sev-classic-7.0` plus the sev-guest platform device |
| `snp-vmpl-tdx-node/` | tdx_guest node and flag plus vmpl level 0 |
| `snp-vmpl-tdx-flag/` | `tdx_guest` flag plus vmpl level 0, no nodes |
| `snp-device-hyperv/` | sev-guest node and platform device on a VMBus guest |
| `hyperv-isolated-vbs/` | VMBus guest without nodes or flags; CPUID states VBS isolation and a paravisor |
| `hyperv-isolated-snp/` | the same with SNP isolation |
| `hyperv-isolated-tdx/` | the same with TDX isolation |
| `ready-validated/` | format bytes match `profiles-test` |
| `kernel-6.8/` | release 6.8.0, hooks present |
| `arch-mismatch/` | arch aarch64, release 7.0.0 |
| `malformed-release/` | release `not-a-kernel-release` |

## Profiles fixtures

| Directory | Shape |
|---|---|
| `profiles-test/` | manifest plus `test-validated.json`: validated, x86_64, min 7.0, recorded format, supported attempt-trace. Test device only, never admitted by `profiles/`. |
| `profiles-narrow-test/` | reference copy plus tool-minted `test-narrow-validated.json`: validated narrow gate shape (frozen tracing set, recorded format, CO-RE layouts) for the ready-validated fixture identity. Test device only, never admitted by `profiles/`. |
| `profiles-empty/` | empty manifest: no admitted profiles |
| `profiles-bad-manifest-blank/` | manifest with a blank line |
| `profiles-bad-manifest-dup/` | manifest with a duplicate entry |
| `profiles-bad-manifest-escape/` | manifest with a `..` path escape |
| `profiles-bad-doc/` | manifest naming a truncated JSON document |

## Meta fixtures

| Directory | Shape |
|---|---|
| `meta-bad-dup/` | duplicate `arch` key |
| `meta-bad-unknown-key/` | unknown key |
| `meta-bad-euid-alpha/` | non-decimal euid |
| `meta-bad-euid-huge/` | euid past 2**31-1 |
| `meta-bad-denied-relative/` | non-absolute denied entry |
| `meta-bad-tech/` | assertion outside the `snp`/`sev-classic`/`tdx` vocabulary |
| `meta-bad-arch-long/` | 33-byte arch (bound is 32) |
| `meta-bad-release-long/` | 129-byte release (bound is 128) |
| `meta-bad-denied-long/` | 257-byte denied entry (bound is 256) |
| `meta-bad-nul/` | NUL byte inside the release value |
| `meta-bad-utf8/` | invalid UTF-8 byte inside the release value |
| `meta-bad-cpuid/` | valid meta, `cpuid.txt` line with three registers |
| `meta-release-hostile/` | release with `/` plus a control byte (path-skip and sanitizer coverage) |
