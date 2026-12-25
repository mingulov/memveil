<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Everyday use

- [In CI](#in-ci)
- [Test a change of a driver](#test-a-change-of-a-driver)
- [Regularly](#regularly)
- [In a container](#in-a-container)
- [Compare before and after an update](#compare-before-and-after-an-update)
- [Report a problem](#report-a-problem)
- [Remove everything](#remove-everything)

The blocks use an installed `memveil`. [First use](first-run.md) has the ways to get it.

## In CI

One command records while your workload runs and turns a limit into an exit code:

```sh
sudo memveil shared --output run --strict --fail-if-grown 8M -- ./my-workload
```

| Limit | Fails when | Use it for |
| --- | --- | --- |
| `--fail-if-grown 0:MODULE` | This driver shares more after the command than before it | A change of a driver and back: new buffers may replace old ones |
| `--fail-if-grown 8M` | The total grew by more than 8 MiB since the start, or since the recording of `--since` | The whole guest |
| `--fail-if-kept 0` | Something that was shared while recording is still shared | What must leave nothing: loading and unloading a module, asking for a report of the guest |
| `--fail-if-kept 0:fn=NAME` | The kernel function NAME shared something that is still shared | A driver that is built into the kernel; the name can change with the kernel |
| `--fail-if-stray 0` | Shared memory is free, or belongs to programs, files or kernel objects | One look at a guest that runs, without a change |
| `--fail-if-plain FOLDER` | The disk below this folder is not encrypted by dm-crypt | The work folder of a job |
| `--fail-if-over 512M` | The total is more than 512 MiB | A plan for the memory of the guest |

Exit code 5 means over the limit, and 4 that nobody can tell, also when the command failed.
Never take 4 for a pass. [All codes](support.md#exit-codes) are in one table, and
[the limits](shared.md#options) in detail on the page of the screen.

- The last line on stderr is the reason for the exit code.
- `--strict` also ends with 4 when any line of the screen is `unknown`. Try it once by hand:
  on some guests one line always is.
- **Exit code 0 means that this limit holds in this recording.** It says nothing else about the
  machine.
- One recording can answer many limits, later and without root:
  `memveil shared --from run --fail-if-kept 0`.
- Keep the directory `run` as an artifact of the job.
- `--junit limits.xml` writes each limit as a test case, for the page of your CI. For GitHub there
  is [an action](for-tools.md#in-github-actions).

A work folder must be on an encrypted disk:

```sh
sudo memveil shared --output run --fail-if-plain /work -- ./my-workload
```

The path is not in the recording. `memveil shared --from run --fail-if-plain` asks it again.

For one disk and one swap area `lsblk`, `cryptsetup status` and `/proc/swaps` are enough.

## Test a change of a driver

The question: after I change a setting and change it back, does the driver share more than
before? The example is the receive buffer of the Hyper-V network driver. Three runs, in this
order:

```sh
sudo memveil shared --output same --fail-if-grown 0:hv_netvsc -- sudo ethtool -G eth0 rx 9362
```

The second `sudo` is needed: memveil runs the command as you, not as root. In a root shell leave
it away.

A change to the value that is set already. Nothing happens, so this **must** end with 4. It
shows that the test can fail to judge.

```sh
sudo memveil shared --output back --after 5 --fail-if-grown 0:hv_netvsc -- sudo sh -c \
  'ethtool -G eth0 rx 4096 && ethtool -G eth0 rx 9362'
```

There and back: a healthy driver ends with 0.

```sh
sudo memveil shared --from back --strict
```

The same recording again, with what was not known.

On a real guest, Hyper-V with VBS isolation, the three runs ended with 4, 0 and 0. The last lines
of the first two:

```text
memveil shared: --fail-if-grown 0:hv_netvsc: not judged: hv_netvsc shared nothing and gave nothing back while recording
```

```text
memveil shared: --fail-if-grown 0:hv_netvsc: ok: nothing more is shared
```

From the screen of the second:

```text
SHARED AT THE END     275.9 MiB of 3.95 GiB mapped RAM (6.8%)
  since the start     no change
SHARED DURING THE RECORDING
  by driver           hv_netvsc: 27.0 MiB shared, 27.0 MiB given back, no
                      change
  still shared        18.0 MiB in 13 ranges, each open for at least 5.86 s
  given back          9.0 MiB, held for at most 50 ms; 18.0 MiB more that was
                      shared before the recording
```

With both limits, `--from back --fail-if-grown 0:hv_netvsc --fail-if-kept 0:hv_netvsc` says:

```text
memveil shared: --fail-if-grown 0:hv_netvsc: ok: nothing more is shared
memveil shared: --fail-if-kept 0:hv_netvsc: over: 18.0 MiB (18870272 bytes) that was shared while recording is still shared
```

The second one is right too, but it is the wrong question here: a driver that replaced its
buffers holds new memory.

- Read the setting back after each step, for example with `ethtool -g eth0`. A driver can
  round a value or keep its own, and still report success.
- Do not compute the size that you expect from the setting: the driver rounds to pieces of its
  own. The start of the recording is the number to compare with.
- `--after`: drivers free memory in the background. In the guest above all of it came back
  within a second. It is an upper limit: the recording ends when all that was shared is back, so
  a long time costs nothing after a healthy change that leaves nothing new shared. What the
  driver shares after that end is not seen.
- Many drivers are built into the kernels of cloud images, such as NVMe on AWS and Azure and
  virtio on every Ubuntu kernel. They have no module name: use `vmlinux`, which is all such
  code.
- The network goes down for a moment. When you come in over it, start the command with
  `systemd-run`.

The same works with `modprobe -r X && modprobe X`, another MTU, `ethtool -L`, or a reset of an
NVMe disk. [In a test framework](for-tools.md#in-a-test-framework) has a whole example.

### A check that needs no test driver

On an AMD SEV-SNP guest the tool `snpguest` can ask for the certificates of the host. The
kernel shares a buffer for them and must take it back:

```sh
sudo memveil shared --fail-if-kept 0:sev_guest -- sudo snpguest certificates pem /tmp/certs
```

From a run on AWS, with `snpguest` 0.12.0:

```text
SHARED DURING THE RECORDING
  by driver           sev_guest: 4 KiB shared, 4 KiB given back, no change
  still shared        none
  given back          4 KiB, held for at most 9 ms
  could not be undone none seen
  page tables         agree with the recorded calls

GIVEN BACK LATE       none in the 262 ms after the workload ended
COMMAND               ended with exit status 0, recorded for 262 ms more of at
                      most 10.0 s

memveil shared: --fail-if-kept 0:sev_guest: ok: nothing that was shared while recording is still shared
```

A report without certificates, `snpguest report`, shares nothing new: there the limit is not judged,
exit code 4.

It shows that the program sees a short sharing. It also shows that **shared does not mean
disclosed**: the certificates are public. Often shared memory holds data that is encrypted
already.

## Regularly

`/etc/systemd/system/memveil.service`:

```ini
[Unit]
Description=Record what the host can read of this guest

[Service]
Type=oneshot
StateDirectory=memveil
WorkingDirectory=%S/memveil
ExecStart=/usr/bin/memveil shared --fail-if-stray 0
```

`/etc/systemd/system/memveil.timer`:

```ini
[Unit]
Description=Record every day what the host can read of this guest

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

`/etc/tmpfiles.d/memveil.conf` removes recordings that nobody touched for 30 days. Nothing
else removes them:

```text
e /var/lib/memveil - - - 30d
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now memveil.timer
```

Each run is a new directory in `/var/lib/memveil`, with the date in its name and usually
smaller than 200 KiB. The screen and the line of each limit are in
`journalctl -u memveil.service`. A limit that is over (5) or that nobody can judge (4) makes the
service `failed`, so your monitoring sees it.

These recordings belong to root. `sudo memveil` reads files with the rights of the user who
called `sudo`, and is refused. Read them in a root shell:

```sh
env -u SUDO_UID -u SUDO_GID memveil shared --from DIR
```

## In a container

It works in a privileged container of root, with the debug and tracing files of the machine:

```sh
sudo podman run --rm --privileged \
  -v /sys/kernel/debug:/sys/kernel/debug -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /sys/fs/bpf:/sys/fs/bpf -v "$PWD:/work" -w /work \
  docker.io/library/debian:13 ./memveil-0.6.1-linux-x86_64-musl \
  shared --output from-container
```

With `docker` it is the same line. The single file lies in the current directory, and the
recording comes there too and belongs to root. Run in December 2026 with podman on Fedora 44, on
Hyper-V with VBS isolation: the total and its parts were the same as on the machine itself.

- A container without `--privileged`, and one of rootless podman, cannot load the programs.
  Then only a part of the screen is there, and it says so.
- `DISKS`, `NOT DISKS` and `NETWORK` show the mounts and network devices of the container, not
  those of the machine. Run the program on the machine for them.
- Memory: `shared` needs about 52 MiB of the limit of the container, and recording I/O
  [more](recording.md#how-large-how-much-memory-how-fast). With less it refuses with
  `memcg-headroom` before it starts.
- The kernel is the one of the machine, so the numbers are about the whole guest, not about
  the container.

## Compare before and after an update

```sh
sudo memveil shared --output before
```

Update, start the machine again, and then:

```sh
sudo memveil shared --output after --since before
```

The block `CHANGED SINCE LAST` says what differs. `memveil report --since before after` prints
it again for two finished recordings, together with [the traffic](recording.md#compare-two-recordings).
An example from test data:

```text
CHANGED SINCE LAST
  platform       same
  kernel         changed  7.0.0-1019-aws -> 7.0.0-1021-aws
  configuration  changed  new module: nvme_tcp
  shared total   changed  +8.0 MiB (257.7 MiB -> 265.7 MiB)
                          I/O bounce pool: +8.0 MiB
  sharers        unknown  some calls were lost
```

| Part | Compared |
| --- | --- |
| platform | Type of the guest, on Hyper-V also with or without a paravisor, CPU family, hypervisor, RAM in whole GiB |
| kernel | Release, build id, hash of the configuration |
| configuration | Size of the I/O bounce pool, number of Hyper-V device channels, `swiotlb`, `mem_encrypt`, `iommu`, `kexec_load_disabled`, loaded modules, kinds of PCI and virtio devices |
| shared total | Memory shared at the end, and where it is |
| sharers | Kernel function and module of each share, and how much they did not give back |

- **Both recordings must be of one guest.** No machine id is stored, so another machine of the
  same type looks like the same one, and its differences like changes.
- It says what changed, not why, and not whether it is good or bad.
- Each part is judged on its own. `unknown` and `not compared` never mean `same`; the reason
  stands beside them, and `--strict` exits 4 for both.
- A sharer that is `not seen this time` has not ended: a recording sees only what happens
  while it runs. Take recordings of similar length and work. A new kernel can also give a
  function another name.
- A share without a full name can be anyone's. Then nobody is called `not seen`, and no
  amounts are compared.
- The total of the kernel's list on Hyper-V is never compared with one from page tables.
- Two guests of another type or RAM size cannot be compared: `shared --since` then shows the
  rest of the screen and exits 4, `report --since` only exits 4. `report --since` also refuses two
  recordings of one boot in the wrong order. After a new start of the machine the order is
  yours to check.
- Without memory encryption there is no total and no sharer: one line says so.
- Both need `census` and `object-lifetimes`, which `memveil shared` records. Record both as
  root.

## Report a problem

Open an [issue](https://github.com/mingulov/memveil/issues) with this, or write to the
maintainer of a driver:

```sh
sudo memveil pack DIR -o memveil-report.tar.gz
```

This one file has the recording DIR, what `memveil doctor` says about this machine, and a list of
both that you see before the file is written. It names no owner. Without a recording send the
output of `memveil version` and `sudo memveil doctor`. [More](recording.md#send-a-recording-to-somebody).

What is in a recording:

- the release of the kernel, hashes of its build, and the id of this boot;
- the names of all loaded kernel modules, also your own, and of kernel functions that shared
  memory;
- kinds and PCI addresses of devices, kernel names of disks such as `sda3`, their file systems;
- sizes, counts and times;
- **no memory contents, no keys, no memory addresses, no mount paths, no command lines, no host
  or user names.**

[Privacy](privacy.md) has the whole list. `memveil shared --from DIR` shows a recording on any
Linux, without root. `doctor` and messages on stderr can name paths: read them before you send
them. A security problem goes [another way](https://github.com/mingulov/memveil/blob/main/SECURITY.md).
An answer can take weeks.

## Remove everything

```sh
sudo apt remove memveil
```

```sh
sudo dnf remove memveil
```

Or delete the single file, or the directory of the archive. If you used the timer:

```sh
sudo systemctl disable --now memveil.timer
sudo rm /etc/systemd/system/memveil.service /etc/systemd/system/memveil.timer /etc/tmpfiles.d/memveil.conf
sudo systemctl daemon-reload
sudo rm -r /var/lib/memveil
```

Other recordings are where you put them, by default in directories named
`memveil-shared-DATE-TIME`. MemVeil never deletes, moves or sends one.

Nothing stays in the kernel: the probes go when the program ends. If `record` was killed while
it started, a directory with its tables can be left in the BPF file system. The next recording
removes it, and so does a new start of the machine. To look for one, and to remove it by hand
when no recording runs:

```sh
sudo find /sys/fs/bpf -maxdepth 1 -name 'memveil-*'
```

```sh
sudo rm -r /sys/fs/bpf/memveil-NAME
```
