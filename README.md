<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil

**What does a confidential VM share with its host, and for how long?**

A confidential VM (CVM) can boot the kernel you expect and still share
more memory than your workload needs. Consider a virtual disk write.
Linux may copy data from private memory into a buffer the host can access.
That buffer may have existed since boot and may outlive the write.

**MemVeil helps you investigate unexpected memory sharing from inside
a Linux guest.** It uses eBPF and kernel counters to trace I/O and measure
mapping lifetimes without recording payloads. Compare runs after a kernel
or driver update, or check a capture against your own sharing policy.

[Download 0.6.0](https://github.com/mingulov/memveil/releases/tag/v0.6.0) ·
[Try the examples](#try-it-offline) ·
[Investigate a workload](docs/observations-quick-tour.md) ·
[Supported configurations](docs/support.md#capabilities-by-mode)

With 0.5.0 you can [assess one capture](docs/first-run.md) without a reference
or [compare a workload](docs/behavior-profile.md) across runs.

## Why MemVeil

Attestation checks what a confidential VM launched, not what it does afterwards.
After launch, the guest kernel and its drivers decide which memory the host can
read, and for how long. A correctly launched guest can still expose data:

- **By design.** Disk and network I/O passes through shared memory. The host can
  read it unless the guest encrypted it first, for example with dm-crypt or TLS.
- **By a bug.** A driver can share a buffer that holds secrets, or fail to make
  it private again.
- **By configuration.** Swap, crash dumps and hibernation can write guest memory
  to a disk the host can read.

MemVeil is defence in depth for that gap. It helps an operator see what is
shared, what changed after an update, what breaks their own rules, and what
could not be checked. It is built for an honest guest kernel that may have bugs.

### What MemVeil cannot tell you

- **Whether the kernel is lying.** A hostile kernel can feed consistent data to
  every hook and counter. Its captures would look clean and pass every policy.
  No tool inside the guest can detect that.
- **Whether the host read anything.** Reading shared memory leaves no trace in
  the guest. MemVeil can show that data was exposed, never that it was read.
- **Whether this VM is secure.** There is no overall verdict. An attestation
  report would not change these limits: it does not describe runtime behaviour.
- **What the data was.** MemVeil does not record contents, and it does not block
  anything.

## What can I verify today?

**0.5.0 is a research preview.** Start on an ordinary x86-64 Linux guest
or replay the bundled captures.
Live collection is being tested on AMD SEV-SNP. It is not yet qualified on SNP, TDX or Hyper-V confidential VMs.

A [TDX quote](https://docs.kernel.org/arch/x86/tdx.html), for example,
lets a verifier check a VM's measurements.
MemVeil does not perform guest attestation. It assumes a trusted guest
kernel and records selected operations at runtime.
A guest trace cannot establish what the host could read or did read.

| Question | What to look at |
| --- | --- |
| What changed for a named workload? | [Behavior profiles](docs/behavior-profile.md) save a reference, explain missing or changed measurements, and exercise an explicitly synthetic cleanup policy. |
| What was already present when tracing began? | [Census and inventory](docs/exposure-coverage.md) capture an initial view of selected mappings, pools and devices. |
| How much data did Linux copy for a device workload? | [SWIOTLB tracing](examples/lifecycle-copy/README.md) separates per-device bounce attempts, mapping lifetimes and guest-wide CPU copies in each direction. |
| Did a request to restore private memory fail? | [Conversion records](docs/conversion-journal.md) preserve requests and return codes on selected experimental configurations. Try the [synthetic TDX example](examples/tdx-interfaces/README.md). |
| Which queues and buffers did the guest use? | [Experimental DMA, virtio and DMA-BUF tracing](docs/ordinary-io.md) can show queue use and buffer lifetimes. A DMA-BUF can be shared within the guest alone. |
| Did a change violate a sharing policy? | [Compare compatible measurements](examples/observations-compare/README.md) or [check a policy](docs/observations-quick-tour.md#evaluate-a-policy). Missing observations stay explicit. |

## Try it offline

From the [unpacked bundle](#use), run either example without root, a
network connection or special hardware.

### Two identical snapshots, 200 copies in between

Linux can route device I/O through temporary buffers using
[SWIOTLB](https://docs.kernel.org/core-api/swiotlb.html). In a CVM, this
lets the guest copy data between private memory and a shared I/O buffer.
Linux can reuse memory in a shared pool for many transfers without
requesting a new private-to-shared conversion each time.

```sh
./bin/memveil activity examples/lifecycle-copy --pool-windows
```

In this [recording of an ordinary VM](examples/lifecycle-copy/README.md),
two consecutive samples both show **0 bytes** of the default pool in use.
Between their timestamps, the guest read 100 blocks from a disk and
MemVeil recorded **200 CPU copies**: 409,600 bytes into bounce buffers
and 409,600 bytes back.

The samples tell you how much space was in use at two instants. The copy
events tell you that data moved in between. This capture has partial
coverage: the copies are counted across the capture and cannot be
attributed to that pool or a particular device.

### A failed request to restore private memory (synthetic TDX)

```sh
./bin/memveil report examples/tdx-interfaces
```

Look at the `conversion-result` rows in this synthetic trace.
The share request returned `0`. The request to restore private memory
returned an error (`-5`). The final state of the pages remains unknown.
See the [confidential guest guide](docs/recipes/confidential-guest.md) for what
a real platform check requires.

## Use

On x86-64 Linux, start in a fresh directory. Download and verify the
static musl bundle with a recent, authenticated GitHub CLI. The archive
includes the executable, profiles, schemas and examples.
It runs without a host glibc loader or Rust toolchain.

```sh
asset=memveil-0.6.0-linux-x86_64-musl.tar.gz
gh release download v0.6.0 --repo mingulov/memveil --pattern "$asset" &&
gh attestation verify "$asset" --repo mingulov/memveil \
  --source-ref refs/tags/v0.6.0 &&
tar -xzf "$asset" &&
cd "${asset%.tar.gz}"
```

Now [replay the examples](#try-it-offline) or record your own workload.
From 0.6.0 the program is also [one file](docs/portable-quickstart.md#one-file):
download it, `chmod +x` and run. The [portable quickstart](docs/portable-quickstart.md)
shows other ways to run the bundle.

## Record a workload

Run `./bin/memveil doctor` for a passive check. On a supported test guest,
start a ten-second capture and run your workload in another terminal once
MemVeil prints `ready`. Choose a new output directory for each run.

```sh
sudo ./bin/memveil record --output ./io-capture --duration 10 \
  --capability attempt-trace,mapping-lifecycle,copy-actual
```

Once recording finishes, read the capture as your regular user.

```sh
./bin/memveil report ./io-capture
```

Mapping lifetimes and executed copies require BTF and kernel hooks with
the arguments the probes read (mainline has them from 6.11); the running
kernel is checked, not its version. For attempt tracing alone (mainline
has its tracepoint layout from 6.0), omit the `--capability` option and its value. MemVeil checks the
running kernel before attaching. See [profiles](docs/profiles.md) and
[troubleshooting](docs/troubleshooting.md) if a channel is unavailable.

BPF tracing requires root in the initial user namespace. The
`mapping-inventory` and `exposure-context` sources can run without root.
See [permissions and capture ownership](docs/permissions.md).

### Interpret the results

- **Coverage.** `record`, `report` and `top` can exit 0 with partial
  evidence. Read the `verdict:` line. Use `report --strict` in scripts to
  get exit 4 for incomplete evidence. Treat `unavailable` and `withheld`
  as unknown, even when no diagnostic fires.
- **Scope.** A bounce allocation can succeed even if DMA later fails.
  Unmapping ends a mapping. The pages can remain shared afterward,
  and the trace cannot establish erasure. A [device filter](docs/recording-selection.md)
  narrows bounce attempts only.
- **Privacy.** MemVeil records metadata without payloads,
  keys or raw addresses. Boot identifiers, PCI names, kernel hashes and
  DMA-BUF inode numbers can identify a system or workload.
  [Review the capture format](docs/privacy.md) before sharing files.

Use `top` to watch a workload or replay a capture over time. For a
repeatable experiment, follow the [idle and active storage
example](docs/ordinary-io.md#virtio-and-swiotlb). The [offline
tour](docs/observations-quick-tour.md) also shows how to check a virtio
queue policy and distinguish a measured zero from a missing observation.

## Other packages

These commands use the **0.6.0 packages**.
For published release files, verify each asset with `gh attestation verify FILE --repo mingulov/memveil --source-ref refs/tags/v0.6.0`
before installing or extracting it.

- [Debian and RPM](docs/install.md) install `memveil` on your PATH.
  For Debian, run `sudo dpkg -i memveil_0.6.0-1_amd64.deb`.

From 0.6.0 on, every download holds the same static program: the archive,
the single file, the DEB and the RPM.

## Build and test (from source)

The Rust CLI embeds the eBPF programs and loads them with Aya.
See the [build guide](docs/build.md) for the pinned Rust and nightly
toolchains, `bpf-linker` and system dependencies.

```sh
cargo build --release --locked
cargo test --workspace --locked
./tools/test --help
```

[Release notes](docs/release-notes.md) · [Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md) ·
[Changelog](CHANGELOG.md) · [Release process](RELEASING.md) ·
[Evidence retention](docs/evidence-retention.md) · [Support policy](docs/policy.md)

## Licensing

MemVeil is GPL-3.0-or-later ([LICENSE](LICENSE)), except the eBPF
programs (`crates/ebpf/`, GPL-2.0-only), the shared
eBPF-side tables (`crates/ebpf-common/`,
GPL-2.0-or-later), and the test-only oracle kernel
modules (`tests/kernel/memveil_dma_oracle.c`,
`tests/kernel/memveil_region_oracle.c`,
`tests/kernel/memveil_shared_witness.c`, and
`tests/kernel/Makefile`, GPL-2.0-only). License texts are in
`LICENSES/`. Every first-party source file carries an
SPDX header. Redistributed third-party components, with
their staged license texts, are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Crate licenses ship in
the bundle under `licenses/crates/`.
