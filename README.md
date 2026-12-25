<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil

**You rent a confidential VM. What can the host still read?**

A confidential VM encrypts its memory, but it must share some of it with the
host: buffers for disk and network data, and messages to the hypervisor. A
driver bug or a changed setting can share more. MemVeil runs inside the VM and
shows what is shared, with one command:

```sh
sudo memveil shared
```

A healthy guest, a real one with AMD SEV-SNP on AWS:

```text
Memory this guest shares with the host
AMD SEV-SNP, VMPL 0, kernel 7.0.0-1021-aws
State at the end of the recording, as the guest kernel sees it.

SHARED AT THE END     257.7 MiB of 3.85 GiB mapped RAM (6.5%)
  since the start     no change
  I/O bounce pool     256.0 MiB: in use 7.7 MiB, highest since start 11.8 MiB
  DMA pools           1.5 MiB, kernel reserve for device buffers
  kernel image        20 KiB
  other               192 KiB, owner not identified
    reserved          16 KiB, set aside by the kernel or not usable as memory
    kernel            176 KiB, in use by it or given back a moment ago

SHARED DURING THE RECORDING
  still shared        none: no new sharing was seen
  given back          none
  could not be undone none seen
  page tables         agree with the recorded calls

GIVEN BACK LATE       not measured: no workload was given

CONSOLE               the kernel's messages go to ttyS0: the host can read
                      them
HOST DEVICES          pci-bridge-0600, pci-bridge-0601, pci-display-0300,
                      pci-network-0200, pci-storage-0108,
                      pci-unclassified-0000: their drivers here take data from
                      the host
DISKS                 3 not encrypted by dm-crypt: the host can read their
                      blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p13 (ext4),
                      boot on nvme0n1p15 (vfat)
NETWORK               7 KiB received and 5 KiB sent while recording, by 1
                      device: the host can read what programs do not encrypt
DEVICE MEMORY         9 ranges listed, outside RAM and not in the total

This shows what the host CAN read. It cannot show what the host DID read.
It trusts the guest kernel. It is not attestation and not a verdict.
```

Most of the total is usually the I/O bounce pool: the kernel shares it at boot
and copies disk and network data through it. That is normal, and so is what the kernel itself
and its device drivers hold. [What the host can read](docs/shared.md) explains
every line.

### What a problem looks like

The same guest. A kernel module made for this test kept memory shared and gave a part of it back
too late:

```text
Memory this guest shares with the host
AMD SEV-SNP, VMPL 0, kernel 7.0.0-1021-aws
State at the end of the recording, as the guest kernel sees it.

SHARED AT THE END     257.7 MiB of 3.85 GiB mapped RAM (6.5%)
  since the start     +8 KiB (257.7 MiB -> 257.7 MiB): other +8 KiB
  I/O bounce pool     256.0 MiB: in use 7.8 MiB, highest since start 19.2 MiB
  DMA pools           1.5 MiB, kernel reserve for device buffers
  kernel image        20 KiB
  other               200 KiB, owner not identified
    reserved          16 KiB, set aside by the kernel or not usable as memory
    kernel            184 KiB, in use by it or given back a moment ago

SHARED DURING THE RECORDING
  by driver           memveil_shared_witness: 28 KiB shared, 20 KiB given
                      back, +8 KiB
  still shared        8 KiB in 2 ranges, each open for at least 7.97 s
    called from       witness_decrypt, module memveil_shared_witness, 8 KiB in
                      2 ranges
  given back          20 KiB, held for at most 2.83 s
  could not be undone none seen
  page tables         agree with the recorded calls

GIVEN BACK LATE       1 range, at most 4 KiB, 1.99-2.01 s after the workload
                      ended
COMMAND               ended with exit status 0, recorded for 6.00 s more

CONSOLE               the kernel's messages go to ttyS0: the host can read
                      them
HOST DEVICES          pci-bridge-0600, pci-bridge-0601, pci-display-0300,
                      pci-network-0200, pci-storage-0108,
                      pci-unclassified-0000: their drivers here take data from
                      the host
DISKS                 3 not encrypted by dm-crypt: the host can read their
                      blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p1 (ext4), boot on nvme0n1p13 (ext4),
                      boot on nvme0n1p15 (vfat)
NETWORK               0 KiB received and 0 KiB sent while recording, by 1
                      device: the host can read what programs do not encrypt
DEVICE MEMORY         9 ranges listed, outside RAM and not in the total

This shows what the host CAN read. It cannot show what the host DID read.
It trusts the guest kernel. It is not attestation and not a verdict.
```

With `--fail-if-kept 0` this ends with exit code 5. This recording is in
[examples/shared](examples/shared/README.md): `memveil shared --from examples/shared` shows it on
any computer, without root.

Look at what is `still shared` or `GIVEN BACK LATE`, at who did it (`called from`), and at
disks that dm-crypt, the disk encryption of the Linux kernel, does not encrypt. These are facts
to check, not faults: a driver keeps shared memory while it works.

## What it cannot show

- **What the host did read.** Reading shared memory leaves no trace in the VM.
- **A kernel that lies.** MemVeil believes the kernel of the VM. A hostile
  kernel can make every number look good, and no tool inside the VM can detect
  that.
- **Whether the VM is secure.** The result is not attestation and not a verdict.
- **What was in the memory.** MemVeil never records contents, and it blocks
  nothing.
- **Who shared memory earlier.** A name is shown only for what happens during the
  recording. What was shared before, for example at boot, is in the total without a name.
- **Everything that is shared.** The kernel can reach the same memory through
  more than one address. MemVeil reads the main list, the direct map. Memory
  that is marked as shared only under another address can be missing from the
  total. So can memory that the kernel maps as shared with `memremap()`: that
  makes no call that MemVeil watches.
- **What was shared below this kernel.** Memory that firmware, a paravisor or an SVSM shared
  before or below the kernel is not in the total.
- **What is left in the bounce pool.** The part that is not in use is shared too,
  and still holds old data until something overwrites it.
- **What was disclosed.** Shared does not mean disclosed: often it holds data that is
  encrypted already. Whether network traffic is encrypted the kernel cannot see.

A number that MemVeil cannot be sure of is shown as `unknown` with the reason,
never as zero.

## Where it works

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel lists the memory it shares, but nobody has tested them on a real guest.

- **Tested on AWS, with 0.6.0:** Ubuntu 22.04, 24.04 and 26.04, Red Hat Enterprise Linux 9,
  AlmaLinux 9 and 10, and Amazon Linux 2023. The total was the same as an
  independent count on each. Every system was tested with 4 GiB of memory, and
  Ubuntu 24.04 also with 128 GiB. 0.6.1 was tested again on Ubuntu 24.04 and
  AlmaLinux 9, 0.7.0 on Ubuntu 26.04 and AlmaLinux 9, with the same result.
- **Not tested:** AMD SEV and SEV-ES, Intel TDX and Azure on a real guest, more than
  128 GiB, and guests with several memory nodes (NUMA).
- **On Hyper-V** the total is the list that the guest's kernel keeps of all memory it
  opened to the host. Mainline Linux has that list since 6.18. Without it there is no
  total, and the program says so. It was tested on Fedora 44 with VBS isolation, page for
  page against an independent reader, and not on Azure.
- **On Intel TDX** the total appears only when the kernel's own count is equal.
- **An ordinary VM** has no memory encryption: the host can read all of it. The
  program says that in one line, or `unknown` when no hypervisor is reported, because a VM can
  hide it. It lists the disks on both.

[Support](docs/support.md) lists the kernels and what was compared on each.

## What other tools answer

| Tool | Answers |
| --- | --- |
| Attestation, such as `snpguest` | What was started, and with IMA or dm-verity which files were used. Not which memory a driver shared later |
| `bpftrace` | What you ask for, from now on |
| MemVeil | What is shared now, and what a change left behind |

### Is this more than a bpftrace script?

One line shows which kernel code shares memory from now on, in pages of 4 KiB:

```sh
sudo bpftrace -e 'fentry:set_memory_decrypted { @[kstack(8)] = sum(args->numpages); }'
```

If that is your question, use it. It counts what was asked for, also by calls
that fail or, in an ordinary VM, change nothing. It does not show how much is
shared in total, what was shared before it started, what was given back, or the
disks.

## Get it

One static file, no account, nothing to install:

```sh
file=memveil-0.7.0-linux-x86_64-musl
url=https://github.com/mingulov/memveil/releases/download/v0.7.0
curl -fsSLO "$url/$file" &&
curl -fsSLO "$url/SHA256SUMS" &&
sha256sum -c --ignore-missing SHA256SUMS &&
chmod +x "$file" &&
sudo "./$file" shared
```

It must print `OK`. If it prints `FAILED`, delete the file and download it again. This finds a
broken download, not a changed release. To see who built the file, use the GitHub CLI `gh`:

```sh
gh attestation verify "$file" --repo mingulov/memveil \
  --source-ref refs/tags/v0.7.0
```

[All downloads](docs/install.md) has more on this, and the archive with examples, the DEB
(`memveil_0.7.0-1_amd64.deb`) and the RPM (`memveil-0.7.0-1.x86_64.rpm`) of the
[release](https://github.com/mingulov/memveil/releases/tag/v0.7.0).

## Next

```sh
sudo memveil shared -- ./my-workload     # record while a command runs
sudo memveil shared --since DIR          # say what changed since a recording
```

`sudo memveil doctor` says what works on this machine, and what helps where it does not.

The command runs as the user who called `sudo`. Its name and arguments are never
stored. A recording holds no memory contents, keys or addresses, but it does hold names of
kernel functions and modules, and facts about the VM. [Read what is stored](docs/privacy.md)
before you share one.

| You want to | Page |
| --- | --- |
| Start, step by step | [First use](docs/first-run.md) |
| Understand a line of the screen | [What the host can read](docs/shared.md) |
| Use it in CI, on a timer, in a container, or test a driver | [Everyday use](docs/everyday.md) |
| See how much data goes through the bounce pool, and which code causes it | [Record I/O](docs/recording.md) |
| Read the results in a program | [For programs](docs/for-tools.md) |
| Know what was tested where | [Support](docs/support.md) |

[All pages](docs/README.md). `memveil record` has
[limits of its own](docs/recording.md#read-the-numbers): an attempt is not a completed
transfer, unmapping is not erasure, and exit code 0 can come with partial evidence.

## Build and test

The program is written in Rust and carries its eBPF programs inside. The
[build guide](docs/dev/build.md) names the pinned toolchains.

```sh
cargo build --release --locked
cargo test --workspace --locked
python3 -m pytest tests
```

[Release notes](docs/release-notes.md) · [Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Release process](RELEASING.md) · [Support policy](docs/policy.md)

## Licensing

MemVeil is GPL-3.0-or-later ([LICENSE](LICENSE)), except the eBPF
programs (`crates/ebpf/`, GPL-2.0-only), the shared
eBPF-side tables (`crates/ebpf-common/`,
GPL-2.0-or-later), and the test-only oracle kernel
modules (`tests/kernel/memveil_dma_oracle.c`,
`tests/kernel/memveil_sg_oracle.c`,
`tests/kernel/memveil_shared_witness.c`, and
`tests/kernel/Makefile`, GPL-2.0-only). License texts are in
`LICENSES/`. Every first-party source file carries an
SPDX header. What the program holds from others is in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
