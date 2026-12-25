<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# First use

You need a 64-bit x86 Linux guest that you control, and root in it for the full answer.
MemVeil installs nothing: it is one static file that needs no glibc, no other package and no
network.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel lists the memory it shares, but nobody has tested them on a real guest.

## Get it

```sh
file=memveil-0.6.1-linux-x86_64-musl
url=https://github.com/mingulov/memveil/releases/download/v0.6.1
curl -fsSLO "$url/$file" &&
curl -fsSLO "$url/SHA256SUMS" &&
sha256sum -c --ignore-missing SHA256SUMS &&
chmod +x "$file"
```

It must print `OK`. If it prints `FAILED`, delete the file and download it again. The archive
with examples and pages, the DEB, the RPM, and how to see who built a file are in
[all downloads](install.md).

The commands below use an installed `memveil`. With the single file write `"./$file"`
instead, and in the directory of the archive `./bin/memveil`.

## Ask what works here

```sh
sudo memveil doctor
```

It loads nothing and changes nothing. The first lines say what kind of guest this is and
whether `memveil shared` works, then what cannot be recorded, why, and what helps. The last
line is the next command. Exit code 3 means that `shared` cannot work here.

## See what the host can read

```sh
sudo memveil shared
```

It records for ten seconds and prints one screen. To record while something runs, put the
command behind `--`:

```sh
sudo memveil shared -- ./my-workload
```

The command runs as you, not as root. Its name and arguments are never stored.

| Block | In short |
| --- | --- |
| First lines | The kind of guest and the kernel |
| `SHARED AT THE END` | How much memory the host can read, and where it is. Most of it is usually the I/O bounce pool: the kernel shares that at boot and copies device data through it. That is normal |
| `SHARED DURING THE RECORDING` | What each driver shared and gave back while you watched |
| `GIVEN BACK LATE` | Memory that came back only after your command had ended |
| `DISKS`, `SWAP`, `NETWORK` | Data that leaves the guest: disks without dm-crypt, and bytes sent and received |
| `CONSOLE`, `CRASH DUMP`, `HOST DEVICES` | Other ways out of the guest, and the devices that the host provides |
| Last lines | What this cannot show, and where the recording is |

Look first at `by driver`, `could not be undone`, `GIVEN BACK LATE`, and disks without
dm-crypt. These are facts to check, not faults: a driver keeps shared memory while it works.
`unknown` never means zero; the reason stands beside it. [Every line of the screen](shared.md)
is explained on its own page.

An ordinary VM has no memory encryption. Its screen says in one line that the host can read
all of it, and still shows the disks and the network.

## Without root

`memveil shared` then shows the disks and says what root would add. The total and the lines
about sharing need root. Reading a recording never does.

## Next

| You want to | Go to |
| --- | --- |
| Understand a line of the screen | [What the host can read](shared.md) |
| Check it in CI, on a timer, in a container, or around an update | [Everyday use](everyday.md) |
| Test a change of a driver | [The same page](everyday.md#test-a-change-of-a-driver) |
| See how much data goes through the bounce pool, and why | [Record I/O](recording.md) |
| Read the results in a program | [Use MemVeil from a program](for-tools.md) |
| Know what a recording holds before you send it | [Privacy](privacy.md) |
| Solve a refusal | [Troubleshooting](troubleshooting.md) |

The archive and the packages have [two recordings](recording.md#try-it-on-an-example) to read
without root and without a confidential VM.
