<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Permissions and privilege separation

Offline analysis needs only read access to a capture. On ordinary
Linux guests, `mapping-inventory` and `exposure-context` can also run
without root, and `census` runs with what this user may read, which is
often nothing: `doctor --capability census` says so in a note. Missing permissions can limit the information available
from individual sources. See [requirements](support.md#requirements).

## Per-verb requirements

| Verb | Needs | Touches |
|---|---|---|
| `doctor` | none by default | passive checks. The optional `--load-check` tries loading selected BPF objects without attaching. |
| `activity` | read access to input captures | offline analysis of saved records |
| `report` | read access to the capture directory | reads `session.json` + `events.ndjson` |
| `top DIR` (replay) | read access to the capture directory | same as `report`, repeatedly |
| `top --output` (live) | root: same admission as `record` | retains a capture while printing prefix summaries |
| `record` | root for BPF tracing. Selected snapshots can run without root | creates the capture directory and reads the selected sources |

`record` loads only the BPF programs inside the binary. No option and no file
names another program, hook or kernel structure.

## Capture ownership and file modes

Captures are created mode `0700` (directory) with mode `0600`
files (`session.json`, `events.ndjson`). A capture recorded
under `sudo` is handed back to the invoking user
automatically (a `cannot restore capture ownership`
warning means the restore failed); only a root run outside
`sudo` stays root-owned and needs a manual handoff before
unprivileged replay:

    sudo tar -C /tmp -c cap1 | tar -C ~ -x
    ./bin/memveil report --format text ~/cap1

`record` never follows an existing output path: the output
directory must not exist, and a refused run creates nothing.

## Running under sudo

The programs and the loader are inside the binary, so plain `sudo` works without
any environment setup:

    sudo ./bin/memveil record --output /tmp/cap1

## Refusals

A refusal before recording exits 3 and leaves no capture directory. It prints
the reason on stderr, each line starting with `memveil record:`. Where MemVeil
has a short name for the reason, a `code:` line follows, and where it knows a
remedy, a `fix:` line. [Troubleshooting](troubleshooting.md#codes) explains each
code.

`record` checks in this order and names the first failure:

1. Usage (exit 2), and a `--max-events-bytes` outside its range (exit 3).
2. The kernel gate: tracefs, lockdown, BPF tracing and BTF, with a `code:`
   line. Without root a run usually stops here, with `tracefs-denied`.
3. The hooks of each requested source: `format unreadable: ...`, `layout: ...`
   (a tracepoint field is missing or has another type or size; a field that only
   moved is read at its new place), a function that is missing, cannot be traced
   or takes other arguments.
4. For `object-lifetimes`, the guest: it must be identified as SEV-SNP or TDX.
5. The clock: a time namespace that shifts it, or that cannot be judged.
6. Loading and attaching the programs: the message gives the kernel's error,
   with a `code:` line where the error is a known one.

`doctor` reports the same availability passively (exit 3 with
per-hook reasons) without attaching anything. See
`troubleshooting.md` when a refusal surprises you.
