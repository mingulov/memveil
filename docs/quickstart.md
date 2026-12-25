<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil quickstart (0.6.1)

To see what memory the host can read, run `sudo memveil shared` and read
[what the host can read](shared.md). That needs none of the steps below.

This page is for the next question: how a Linux guest moves data through
I/O buffers. Start with a simple question about your workload.
Which devices triggered bounce attempts? To measure actual copies
or mapping lifetimes, select those channels separately. The
[offline tour](observations-quick-tour.md) shows why the counts differ
and how to check for unexpected activity.

This guide uses an ordinary x86-64 Linux guest.
Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.
See the [capability table](support.md#capabilities-by-mode) for each source.

The archive below holds one static program: no host libc, compiler
or root is needed to replay offline. The [portable
quickstart](portable-quickstart.md) shows how to verify it.
The program also runs [as one downloaded
file](portable-quickstart.md#one-file), without the archive.
See [package installation](install.md) for Debian and RPM.

For a first run, inspect the host (step 2), record attempts (step 3) and replay
them offline (step 4).

## 1. Extract and check the version

    tar -xzf memveil-0.6.1-linux-x86_64-musl.tar.gz
    cd memveil-0.6.1-linux-x86_64-musl
    ./bin/memveil version        # memveil-0.6.1, exit 0
    ./bin/memveil help           # verb list, exit 0

`BUILD.json` records the source commit, the compilers and the SHA-256
digest of the program. The [support page](support.md#what-06x-was-tested-on)
lists what was tested.

## 2. Ask what works here

    sudo ./bin/memveil doctor    # exit 0: `shared` works, 3: it cannot

`doctor` loads nothing and changes nothing. The first line names the
version, the kernel and the type of the guest. Then it says whether
`memveil shared` works, what `record` takes, each source that cannot
be recorded with the reason and what helps, and the next command.
What this rests on is below `Details`: the signs of the guest type,
lockdown, signature enforcement, hibernation, the crash kernel and
swap; the [support page](support.md) has their meanings and limits.
`--format json` prints the same for [a program](for-tools.md#whether-memveil-shared-works-here).
Because nothing was loaded, the kernel can still refuse a recording;
`--load-check` tries that for the I/O sources. Without root it says what root
adds; the shipped example (step 5) needs no root, and step 4 needs a
capture of your own.

## 3. Record one capture (privileged, attempt-only)

Attempt tracing needs root (BPF load plus tracefs). BPF objects
are embedded in the binary with the loader statically
linked, so no flags or environment setup are needed
and plain `sudo` works:

    sudo ./bin/memveil record --output /tmp/cap1 --duration 10

Expected: `ready session=...`, then `end=duration
outcome=finalized exit=0`. On stderr `record` says where the recording is and which
command reads it, and names each source that ran and saw nothing or could read nothing.
`--duration` counts from the `ready` line. The recorded window can start before
it, so it can be longer by the time the start takes.
**Exit 0 does not mean complete measurement. Read the `verdict:` line, or pass `--strict` in scripts.**
Normal exit 0 includes finalized output with partial terminal evidence,
including zero-event and signal stops; inspect the recorded verdict. With
`--strict`, the exit is 4 when a source that you asked for is not complete, and stderr
says which and why. Exit 3 names the refusal reason
(a hook that this kernel lacks, privilege); exit 2 is a usage error; exit 1 is an error.

The running kernel is checked at every start. A source whose hooks do not fit it
refuses the recording with exit 3. See
[what the running kernel decides](support.md#what-the-running-kernel-decides).

To narrow one capture to a single device, pass its exact
observed name:

    sudo ./bin/memveil record --output /tmp/cap4 --device 0000:00:1f.2 \
        --duration 10

Only matching bounce attempts are kept; lifecycle/copy
records and global counters, pool samples, and
conversions are always retained. See
[recording selection](recording-selection.md) for the
full scope contract.

Captures are written mode 0700/0600. A capture recorded
under `sudo` is handed back to the invoking user
automatically, so replay it in place. Only when the
restore cannot run (a root shell without sudo's
identity variables, or a `cannot restore capture
ownership` warning on stderr), hand the capture to your
user before the unprivileged replay below:

    sudo tar -C /tmp -c cap1 | tar -C ~ -x
    chmod 700 ~/cap1 && chmod 600 ~/cap1/*

An idle machine usually records zero attempts with complete
counter snapshots: a valid-empty capture, visibly different
from an unavailable one. See `examples/real-capture/README.md`
for a capture with 30 real events.

## 4. Replay offline (unprivileged)

    ./bin/memveil report --format text /tmp/cap1
    ./bin/memveil report --format json /tmp/cap1
    ./bin/memveil report --format markdown /tmp/cap1

(If step 3 handed the capture off to `~/cap1`, replay that
path instead.)

Report reads local files only: no BPF, no kernel type data, no
network. Copy the capture directory to another machine (or
another user) and the same commands reproduce the same report.
Exit 0 means the report rendered and is valid; completeness
rides in the `verdict:` header line (`examples/lifecycle-copy` exits
0 with a partial verdict, because the end of its trace is not proven
quiet). Exit 4 appears only under `--strict`,
which demands a `complete` verdict; exit 2 is invalid input.

The report says what is missing:

- The `verdict:` line has the loss: exact (`loss 1.80%`), a lower bound
  (`loss at least 84.33%`), or `loss not known`. In JSON `loss_ratio_bps` is the
  same number in hundredths of a percent; the verdict name tells whether it is a
  lower bound. It is `null` when nothing is known, so that a script with a limit
  does not take that for "no loss". The number is cut, so `"0"` can also stand
  for a small loss, such as 1 of 131,385 records: the number of lost records is in
  `quality.detail.loss_count`. For a sample of the DMA records, the records that
  are not in it count as lost here, and all 65,536 that are in it as kept.
- When the recorder could not count its loss, every number that depends on it
  says `at least`. The counters of skipped probes still go into the ratio. Other
  numbers that stand only in the words of `quality.detail.reason` do not.
- The first line says when the recording ended early, for example at its size
  limit. JSON always has `end_reason`.
- `at least` before a number means that some calls or records are missing. The
  notes of the row say how many. In JSON the notes begin with `At least;`, and
  the confidence is `medium`. A 0 that proves nothing is `unavailable`.

Empty is not unavailable: an idle capture reports
`bounce_attempts = 0` with complete detail quality, while rows
without their event source render `unavailable` with a reason.
For incomplete files, check the [capture integrity guide](capture-integrity.md)
before attempting recovery. A finalized capture whose integrity check
fails is rejected.

## 5. Worked example

    ./bin/memveil report --format text examples/real-capture

The report shows 30 bounce attempts, 122,880 requested bytes, zero
recorded detail loss and a complete verdict.
Copy totals are unavailable because this run only traced attempts.
The recorded kernel, the check of its hooks and the scope describe that
capture, not the machine that reads it.
Duration uses the recorded window with exact integer arithmetic; JSON
retains full provenance hashes. Missing or conflicting values remain explicit.

    ./bin/memveil top --interval 1s examples/real-capture

This replays a finished capture in periodic prefixes; it does not follow a
new workload live. Each summary shows its own measured prefix duration.
Refreshes print the short verdict-plus-headlines block. With `--device`,
headlines stay global and the final block honors the filter.

## Limits

A pool sample reports usage at one instant. Identical samples can hide
copy activity between them. An open mapping at capture end can still be
in use. See [measurement windows](measurement-windows.md) and
[resource limits](resource-limits.md) before interpreting either result.

Recording writes private capture files. Check [capture contents](privacy.md)
before sharing them. MemVeil cannot establish what the host read or
whether a page became private again. See [support](support.md) for
coverage and [performance](performance.md) for measurements.
