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

This is the screen from a real AMD SEV-SNP guest on AWS, while a test command
ran:

```text
Memory this guest shares with the host        AMD SEV-SNP, kernel 5.14.0-741.27.1.el9_9.x86_64
State at the end of the recording, as the guest kernel sees it.

SHARED AT THE END     258.2 MiB of 3.85 GiB mapped RAM (6.6%)
  I/O bounce pool     256.0 MiB (8.0 MiB in use at the last reading)
  DMA pools           2.0 MiB, kernel reserve for device buffers
  kernel image        20 KiB
  other               192 KiB, owner not identified

SHARED DURING THE RECORDING
  not given back      8 KiB in 2 ranges, each open for at least 7.20 s
    called from       witness_share, module memveil_shared_witness, 8 KiB in 2 ranges
  given back          20 KiB, held for at most 2.82 s
  could not be undone none seen
  page tables         agree with the recorded calls

GIVEN BACK LATE       1 range, at most 4 KiB, 1.99-2.01 s after the workload ended
COMMAND               ended with exit status 7

DISKS                 3 not encrypted by dm-crypt: the host can read their blocks unless encrypted higher up
  no dm-crypt         root on nvme0n1p4 (xfs), boot on nvme0n1p2 (vfat), boot on nvme0n1p3 (xfs)
DEVICE MEMORY         8 ranges listed, outside RAM and not in the total

This shows what the host CAN read. It cannot show what the host DID read.
It trusts the guest kernel. It is not attestation and not a verdict.
Saved in /home/ec2-user/mvcmd1   Details: memveil report --metrics /home/ec2-user/mvcmd1
```

The test command used a kernel module made for this test, so `called from` names
that module. On your guest it names your drivers, or the line is missing.

Most of the total is usually the I/O bounce pool: the kernel shares it at boot
and copies disk and network data through it. That is normal. Look at what is
`not given back` or `GIVEN BACK LATE`, and at disks that dm-crypt, the disk
encryption of the Linux kernel, does not encrypt. These are facts to check, not
faults: a driver keeps shared memory while it works.
[What the host can read](docs/shared.md) explains every line.

## What it cannot show

- **What the host did read.** Reading shared memory leaves no trace in the VM.
- **A kernel that lies.** MemVeil believes the kernel of the VM. A hostile
  kernel can make every number look good, and no tool inside the VM can detect
  that.
- **Whether the VM is secure.** The result is not attestation and not a verdict.
- **What was in the memory.** MemVeil never records contents, and it blocks
  nothing.
- **Who shared memory earlier.** A name is shown only for memory that was shared
  during the recording and is still shared at its end. What was shared before,
  for example at boot, is in the total without a name.
- **Everything that is shared.** The kernel can reach the same memory through
  more than one address. MemVeil reads the main list, the direct map. Memory
  that is marked as shared only under another address can be missing from the
  total. So can memory that the kernel maps as shared with `memremap()`: that
  makes no call that MemVeil watches.
- **What is left in the bounce pool.** The part that is not in use is shared too,
  and still holds old data until something overwrites it.
- **Whether network traffic is encrypted.** The kernel cannot see that.

A number that MemVeil cannot be sure of is shown as `unknown` with the reason,
never as zero.

## Where it works

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.

- **Tested there, with 0.6.0:** Ubuntu 22.04, 24.04 and 26.04, Red Hat Enterprise Linux 9,
  AlmaLinux 9 and 10, and Amazon Linux 2023. The total was the same as an
  independent count on each. Every system was tested with 4 GiB of memory, and
  Ubuntu 24.04 also with 128 GiB. 0.6.1 was tested again on Ubuntu 24.04 and
  AlmaLinux 9, with the same result.
- **Not tested on real hardware:** more than 128 GiB, and guests with several
  memory nodes (NUMA).
- **On Hyper-V** the total is the list that the guest's kernel keeps of all memory it
  opened to the host. Mainline Linux has that list since 6.18. Without it there is no
  total, and the program says so. It was tested on Fedora 44 with VBS isolation, page for
  page against an independent reader, and not on Azure.
- **On Intel TDX** the total appears only when the kernel's own count is equal. It
  was not tested on a real guest.
- **An ordinary VM** has no memory encryption: the host can read all of it. The
  program says that in one line. On a CPU that is not from Intel this needs root
  and a kernel that lets it read the page tables. Where no hypervisor is
  reported the answer is `unknown`: real hardware has no host, but a VM can hide
  its hypervisor. It lists the disks on both.

[Support](docs/support.md) lists the kernels and what was compared on each.

## Is this more than a bpftrace script?

One line shows which kernel code shares memory from now on, in pages of 4 KiB:

```sh
sudo bpftrace -e 'fentry:set_memory_decrypted { @[kstack(8)] = sum(args->numpages); }'
```

If that is your question, use it. It counts what was asked for, also by calls
that fail or, in an ordinary VM, change nothing. It does not show how much is
shared in total, what was shared before it started, what was given back, or the
disks. `memveil shared` shows these where it is supported, and says what it does
not know.

## Get it

Every download holds the same program. It is static: it needs no other package
and no glibc version. The quickest way is the single file, and needs no account:

```sh
file=memveil-0.6.1-linux-x86_64-musl
url=https://github.com/mingulov/memveil/releases/download/v0.6.1
curl -fsSLO "$url/$file" &&
curl -fsSLO "$url/SHA256SUMS" &&
sha256sum -c --ignore-missing SHA256SUMS &&
chmod +x "$file" &&
sudo "./$file" shared
```

It must print `OK`. If it prints `FAILED`, delete the file and download it again.
`sha256sum` finds a broken download. It does not find a changed release, because
the list comes from the same place. To see who built the file, use the GitHub CLI
`gh`:

```sh
gh attestation verify "$file" --repo mingulov/memveil \
  --source-ref refs/tags/v0.6.1
```

This checks that the file was built from this repository for that release. It
needs `gh` 2.49 or newer, a network and a GitHub login. The `gh` packages of
Ubuntu 24.04 and Debian 13 are older. Any machine will do: check the file there
and copy it into the VM.

For another kind of download, set `file` to its name, run the same two `curl`
commands and `sha256sum`, and then:

| `file` | After the check |
|---|---|
| `memveil-0.6.1-linux-x86_64-musl.tar.gz` | `tar -xzf "$file"`, then `sudo ./bin/memveil shared` in the new directory. It also has the examples and schemas. That directory has the name of the single file, so do not unpack it beside that one. |
| `memveil_0.6.1-1_amd64.deb` | `sudo apt install "./$file"`, then `sudo memveil shared` |
| `memveil-0.6.1-1.x86_64.rpm` | `sudo dnf install "./$file"`, then `sudo memveil shared` |

The packages are not signed. The other files of the
[release](https://github.com/mingulov/memveil/releases/tag/v0.6.1) are
`SHA256SUMS` and the SBOM. See [packages](docs/install.md) and the
[portable quickstart](docs/portable-quickstart.md).

## Next steps

The commands from here on use an installed `memveil`. With the single file, write
`sudo "./$file" shared ...` instead, and in the directory of the archive
`sudo ./bin/memveil shared ...`.

```sh
sudo memveil shared -- ./my-workload     # record while a command runs
sudo memveil shared --output monday      # keep a recording under a name
sudo memveil shared --since monday       # say what changed since then
```

The command runs as the user who called `sudo`. Its name and arguments are never
stored. Each recording is a directory that the other commands can read, for
example `memveil report DIR`. It holds no memory contents, keys or
addresses, but it does hold names of kernel functions and modules, and facts
about the VM. [Read what is stored](docs/privacy.md) before you share one.

`sudo memveil doctor` says whether `memveil shared` works on this machine, what
`memveil record` can take, what it cannot and why, and what to do next. It loads
nothing. It runs without root too, and then says what root adds.

## Look deeper

MemVeil can also trace I/O through the bounce pool and compare two runs.

| Question | Where to look |
| --- | --- |
| What do the single steps behind `shared` say? | [First run](docs/first-run.md) |
| How much data did the kernel copy for a device, and when? | [SWIOTLB tracing](examples/lifecycle-copy/README.md) |
| What changed since an earlier recording? | [Compare two recordings](docs/comparison-context.md#what-changed-since-an-earlier-recording) |
| Is a recording within my limit? | [A limit on the JSON report](docs/observations-quick-tour.md#set-a-limit-on-the-json-report) |
| How does a program or a CI job read the results? | [Use MemVeil from a program](docs/for-tools.md) |
| Which queues did an ordinary guest use? | [DMA and virtio tracing](docs/ordinary-io.md) |

These sources have their own limits. [Support](docs/support.md#capabilities-by-mode)
says what each needs and where it was tested.

### Try it offline

The archive has recordings that you can read without root, a network or a
confidential VM:

```sh
./bin/memveil activity examples/lifecycle-copy --pool-windows
```

```sh
./bin/memveil report examples/real-capture
```

The first is a [recording of an ordinary VM](examples/lifecycle-copy/README.md).
Two samples in a row show 0 bytes of the bounce pool in use, and between them
the kernel made 190 copies through it: a sample shows one moment, not what
happened between two. The second is a
[recording of 30 disk requests](examples/real-capture/README.md).

### Which code causes the bounces

Without `--capability`, a recording also counts the bounces by the kernel function that
asked for the buffer, its module and the device. The report names the largest:

```text
caller virtblk_add_req in module virtio_blk for 0000:00:05.0: 7 attempts, 42.9 KiB (43960 bytes)
```

For hours or days, record only these counts. That writes nothing for each bounce, so
the recording stays small:

```sh
sudo memveil record --output ./callers --duration 86400 --capability bounce-callers
```

### Record other sources

```sh
sudo memveil record --output ./io-capture --duration 10 \
  --capability attempt-trace,mapping-lifecycle,copy-actual
```

`mapping-lifecycle` (how long a buffer was mapped) and `copy-actual` (what the
kernel really copied) need kernel functions that the mainline kernel has since
6.11. Some distributions have them in older kernels too. `--capability io` records
those of all four that can run and names the others.

Start your workload when `ready` appears. Then read the recording:

```sh
memveil report ./io-capture
```

- Exit 0 can come with partial evidence. Read the `verdict:` line, or use
  `report --strict` to get exit 4. `unavailable` and `withheld` mean unknown.
- An attempt is not a completed transfer, and unmapping is not erasure.
- eBPF tracing needs root and a kernel with BTF. The running kernel is checked,
  not its version. See [troubleshooting](docs/troubleshooting.md) and
  [permissions](docs/permissions.md).

## Build and test

The program is written in Rust and carries its eBPF programs inside. The
[build guide](docs/build.md) names the pinned toolchains.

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
