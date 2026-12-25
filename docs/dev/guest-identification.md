<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Guest identification

`doctor` and `record` identify the guest from files the running kernel exposes,
never from its version.

`doctor`, a recording and a report name the guest type with one word: `none`
(no memory encryption), `sev`, `sev-es`, `sev-snp`, `tdx`, `hyper-v` or
`unknown`.

As root, an AMD guest is identified by the kernel's own variable `sev_status`, read
through `/proc/kcore`: it names SEV, SEV-ES or SEV-SNP and needs no device. When it
cannot be read, an SEV-SNP guest needs `/dev/sev-guest`, readable, plus
one of these. Flags that show `sev` without `sev_snp` are the exception: that
guest is `sev`, whatever the other two say.

| Evidence beside `/dev/sev-guest` | Where it exists |
| --- | --- |
| `sev_snp` in the `/proc/cpuinfo` flags | Kernels that leave the flag visible to a guest; many clear it |
| Level `0` to `3` in `/sys/devices/system/cpu/sev/vmpl` | Mainline since 6.11, and older distribution kernels with a backport, such as AlmaLinux 9 (5.14) |
| The platform device `/sys/devices/platform/sev-guest`, when there is no `vmpl` file | Mainline since 5.19, for example Amazon Linux 2023 with 6.1 |

The kernel creates the `vmpl` file and the platform device only when it runs as
an SNP guest. Loading the `sev-guest` module on another machine creates neither.
Both are the guest kernel's own statement, not attestation: they prove nothing
about the host, and a hostile guest kernel can fake them.

Incomplete or contradicting evidence is `unknown`, never a guess:

- `/dev/sev-guest` with none of the three, or with a `vmpl` file that cannot be
  read or holds something else, unless the flags settle it.
- The platform device or the `vmpl` file without `/dev/sev-guest`. Usually the
  `sev-guest` module is not loaded; load it with `sudo modprobe sev-guest`, or run
  as root.
- The `sev` flag without `sev_snp`, `/dev/sev-guest` or other SNP evidence, when
  a hypervisor is reported and `sev_status` was not read. SEV and SEV-ES guests have
  no such device, and a host can also offer SEV to a guest that starts encrypted
  guests. The mapping
  inventory, `exposure-context` and the census still record, with the platform
  label `unknown`; sources that need a guest type refuse.
- SNP evidence together with TDX evidence, or beside a `sev_status` that says less.
- An evidence file this user cannot read. Run the command as root.

`none` is inferred from the absence of all this evidence. A guest with plain
SEV or SEV-ES can look the same without root, so on a CPU that is not from Intel
`doctor` then adds the signal `guest-none:sev-not-excluded`, and [`memveil shared`](../shared.md#without-memory-encryption)
decides from the encryption mark in the page tables.

A Hyper-V guest whose own kernel shows this SNP evidence is recorded as
Hyper-V, not as plain SEV-SNP.

## Isolated Hyper-V guests

Behind a paravisor, as in Azure confidential VMs, the guest kernel may show no
SNP or TDX device and no flag. Hyper-V states the isolation type and the
paravisor in CPUID, in the same leaves Linux reads. `doctor` and `record` read
them on x86-64, without privilege, when the CPU reports a hypervisor and leaf
`0x40000000` carries Hyper-V's signature. Under any other signature they are
not read. KVM can present Hyper-V's signature to its guests; it states no
isolation, so nothing changes there.

| Signal in the JSON of `doctor` | Meaning |
| --- | --- |
| `hyperv-isolation:none` | No isolation stated; the guest is identified as before |
| `hyperv-isolation:sev-snp`, `:tdx` | SNP or TDX isolation stated |
| `hyperv-isolation:vbs` | VBS isolation stated. It is not memory encryption |
| `hyperv-isolation:unknown:N` | A type MemVeil does not know; `0` when a paravisor is stated without a type |
| `hyperv-isolation:unknown:unread` | Isolation stated, but Hyper-V does not offer the leaf with its type |
| `hyperv-paravisor:present`, `:absent` | Whether a paravisor is stated |

The hypervisor states this. It is not the guest kernel's own evidence and it is
not attested, so it never identifies a guest as SNP or TDX:

- A guest that would otherwise be `none` is `unknown`, and `doctor` names the
  stated isolation in its first line, as `memveil shared` does. A capture has environment mode
  `unknown`, detection `unverified`, and the report's environment line shows
  `hypervisor-isolation=...` with who stated it.
- A guest its own kernel identifies keeps its type and is recorded under the
  platform label `hyper-v`, also when `/sys/bus/vmbus` is missing. If the
  hypervisor states a different type, the guest is `unknown` with a conflict.

What such a guest can record:

- Attempts, lifecycle and copies, as on any Hyper-V guest.
- Exposure sources, among them `exposure-context` and `mapping-inventory`, under the
  platform label `hyper-v`; their conditions are the ones of an
  ordinary guest.
- Object lifetimes: what was shared and given back, and by which driver.
- The total of the memory that the host can read, from the list that the guest's
  kernel keeps of it. Mainline Linux has it since 6.18; without it the screen gives
  no total, with the reason `no-kernel-list`. Where the page tables have a mark too, both must be equal. See
  [the lines on Hyper-V](../shared.md#on-hyper-v).

This was tested on ordinary Hyper-V guests, on one with VBS isolation and no
paravisor, and with synthetic CPUID leaves. It has not been run on an Azure
confidential VM or any other Hyper-V guest with SEV-SNP or TDX.

With VBS isolation the guest's disk traffic goes through the bounce pool, and
MemVeil records it as in a confidential guest. The Hyper-V network driver has
shared buffers of its own: `memveil shared` shows their size and how many bytes the
network devices moved, but not each packet.

## Preflight facts of doctor

Below `Details`, `memveil doctor` also reports bounded preflight facts when
the host exposes them: lockdown mode, effective
module-signature enforcement, the module and kexec sysctls,
hibernation state, kdump image presence, and swap presence
with backing protection. Every fact is a typed observation
from world-readable status files, except the cipher of
dm-crypt, which only root can read; nothing is a safety
verdict, and nothing changes a kernel setting.

- Lockdown reports the same mode that the live checks read
  (`none`, `integrity`, `confidentiality`). Under
  `confidentiality` collection is impossible; the report
  carries that typed inability and attempts no bypass.
- Module-signature enforcement combines the sysfs
  parameter, the kernel config force option, and the
  command-line token. The sysfs parameter is runtime truth:
  a config force or command-line token alone never asserts
  enforcement without it. Any disagreement is `unknown`.
- Hibernation reports the `/sys/power/state`
  advertisement, the selected method, whether a resume
  target is configured (never the target itself), and the
  build option. Advertisement is not proof a transition
  would succeed.
- Kdump reports crash-image presence plus the reservation
  size. Presence reveals nothing about the second kernel's
  initramfs, filter, target, or whether a dump ever
  completed.
- Swap presence (`none`, `present`, `unknown`) and backing
  protection stay separate. The positive backing value
  needs a dm-crypt layer with a real cipher on every
  persistent swap branch. A null cipher counts as no
  encryption: the branch is `no_encryption_observed
  (null_cipher)`. Without root, or on a kernel that does not
  tell the cipher, swap on dm-crypt is `unknown
  (cipher_not_read)`. One path without encryption decides:
  its branch is `no_encryption_observed` and the whole is
  `no_guest_encryption_observed`, whatever is beside it.
  Only a branch whose layers could not all be followed is
  `unknown` even with such a path. The negative value
  means only this observed configuration fact, never
  plaintext, host-read, or hardware-encryption proof.
  Otherwise denied, unresolved, unsupported, or unproved
  branches keep the aggregate `unknown`. Each branch keeps
  its own fact. No configured swap, or
  RAM-only zram without writeback, yields a null backing
  with its reason.

Unknown or denied evidence never becomes an
encrypted/unencrypted assertion. Observed facts are `preflight ...`
notes in the JSON and plain words on the page; reports
without any observed fact have neither.
