<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil quickstart (0.6.0)

To see what memory the host can read, run `sudo memveil shared` and read
[what the host can read](shared.md). That needs none of the steps below.

This page is for the next question: how a Linux guest moves data through
I/O buffers. Start with a simple question about your workload.
Which devices triggered bounce attempts? To measure actual copies
or mapping lifetimes, select those channels separately. The
[offline tour](observations-quick-tour.md) shows why the counts differ
and how to check for unexpected activity.

This guide uses an ordinary x86-64 Linux guest.
Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
See the [capability table](support.md#capabilities-by-mode) for each source.

The archive below holds one static program: no host libc, compiler
or root is needed to replay offline. The [portable
quickstart](portable-quickstart.md) shows how to verify it.
The program also runs [as one downloaded
file](portable-quickstart.md#one-file), without the archive.
See [package installation](install.md) for Debian and RPM.

The first run needs no qualification: inspect the host
(step 2), record attempts (step 3), and replay offline
(step 4). Qualification (step 6) is optional, also for the
extra lifecycle/copy channels: it checks the sources on this
machine once and lets later recordings say so.

## 1. Extract and check the version

    tar -xzf memveil-0.6.0-linux-x86_64-musl.tar.gz
    cd memveil-0.6.0-linux-x86_64-musl
    ./bin/memveil version        # memveil-0.6.0, exit 0
    ./bin/memveil help           # verb list, exit 0

`BUILD.json` records the source commit and the SHA-256 digest of the
program and its BPF objects. The [release notes](release-notes.md) describe
the evidence available for each build.

## 2. Inspect the host (unprivileged, passive)

    ./bin/memveil doctor         # exit 0 ready, 3 unavailable, 2 error

Doctor loads no BPF and changes nothing. It reports the kernel
release, guest signals, the selected semantic profile, and
per-capability reasons, plus bounded preflight facts
(lockdown, signature enforcement, hibernation, kdump, swap
backing) when the host exposes them; see the support
envelope for their meanings and limits. The shipped reference profiles admit
kernels through live interface checks; a bound document
additionally needs its exact config/BTF/event-format/object
bindings to hold, and a rebuilt object can fail the binding.
Each unavailable capability carries a `fix:` line naming the
next action (`--json` renders the same report as JSON).
Passive availability is not actual attachment or qualification. A `denied
(privilege)` hook means: re-run under `sudo` for collection, or
stay unprivileged and replay the shipped example (step 5); step 4
needs a capture of your own.

## 3. Record one capture (privileged, attempt-only)

Attempt tracing needs root (BPF load plus tracefs). BPF objects
are embedded in the binary with the loader statically
linked, so no flags or environment setup are needed
and plain `sudo` works:

    sudo ./bin/memveil record --output /tmp/cap1 --duration 10

Expected: `ready session=...`, then `end=duration
outcome=finalized exit=0`.
`--duration` counts from the `ready` line. The recorded window can start before
it, so it can be longer by the time the start takes.
**Exit 0 does not mean complete measurement. Read the `verdict:` line, or pass `--strict` in scripts.**
Normal exit 0 includes finalized output with partial terminal evidence,
including zero-event and signal stops; inspect the recorded verdict. With
`--strict`, partial evidence returns 4. Exit 3 names the refusal reason
(profile, bridge, privilege); exit 2 is a usage error; exit 1 is an error.
`--object`, `--lc-object`, and `--cp-object` are optional
overrides for non-embedded artifacts, taken verbatim;
`--bridge` names the file bound into receipt checks.
Without them the embedded objects and the linked loader
run.

Attempt-only recording needs no qualification: without a
receipt it reports partial diagnostics instead of refusing.
Anything but the exact bound kernel and objects refuses with
exit 3 instead of recording an unverified channel. Exception:
an explicit `--profile` whose bindings note is unparseable
proceeds as unbound partial instead of refusing (see
[permissions](permissions.md)). On a
qualified host the receipt admits the channel as `local-auto`
(see step 6); a stale receipt loses that admission until
qualification is re-run, with attempt-only recording falling
back to partial.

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

    sudo cp -r /tmp/cap1 ~/cap1 && sudo chown -R $USER ~/cap1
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

Report reads local files only: no BPF, no BTF, no libbpf, no
network. Copy the capture directory to another machine (or
another user) and the same commands reproduce the same report.
Exit 0 means the report rendered and is valid; completeness
rides in the `verdict:` header line (`examples/lifecycle-copy` exits
0 with a partial verdict, because the end of its trace is not proven
quiet). Exit 4 appears only under `--strict`,
which demands a `complete` verdict; exit 2 is invalid input.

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
The captured kernel/profile decision and measured scope describe that
capture, not admission of the current reader host.
Duration uses the recorded window with exact integer arithmetic; JSON
retains full provenance hashes. Missing or conflicting values remain explicit.

    ./bin/memveil top --interval 1s examples/real-capture
    ./bin/memveil top --compact --interval 1s examples/real-capture

This replays a finished capture in periodic prefixes; it does not follow a
new workload live. Each summary shows its own measured prefix duration.
Refreshes print the short verdict-plus-headlines block; `--compact`
is accepted for compatibility and combines with `--device`
(headlines stay global, the final block honors the filter).

## 6. Advanced: qualify this machine (privileged)

Qualification now lives in [the bundle-only qualify
path](profiles.md#bundle-only-qualify-path-from-quickstart).
The receipt does not hash the memveil executable; re-run `qualify` after any reinstall/upgrade.

## Limits

A pool sample reports usage at one instant. Identical samples can hide
copy activity between them. An open mapping at capture end can still be
in use. See [measurement windows](measurement-windows.md) and
[resource limits](resource-limits.md) before interpreting either result.

Recording writes private capture files. Check [capture contents](privacy.md)
before sharing them. MemVeil cannot establish what the host read or
whether a page became private again. See [support](support.md) for
coverage and [performance](performance.md) for historical measurements.
