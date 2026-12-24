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
| `activity`, `compare` | read access to input captures | offline analysis of saved records |
| `report` | read access to the capture directory | reads `session.json` + `events.ndjson` |
| `top DIR` (replay) | read access to the capture directory | same as `report`, repeatedly |
| `top --output` (live) | root: same admission as `record` | retains a capture while printing prefix summaries |
| `record` | root for BPF tracing. Selected snapshots can run without root | creates the capture directory and reads the selected sources |

`record` loads the BPF programs inside the binary; `--object` uses another file
instead. `--profile` names one profile. Profiles come from the program's own
directory or from inside the program
(`<root>/bin/memveil` reads `<root>/profiles`), never from the
working directory. Without `--profile`, the first validated
profile whose hashes all match wins, then the first profile that passes the
live checks, else only attempts are recorded, with the grade `partial`. A named
`--profile` whose hashes do not match refuses. When its note with the hashes
cannot be read, nothing could be compared, so the recording goes on as partial
(`explicit <id> (unbound, no bindings)` for a `validated` profile,
`(reference, no bindings)` otherwise).

## Capture ownership and file modes

Captures are created mode `0700` (directory) with mode `0600`
files (`session.json`, `events.ndjson`). A capture recorded
under `sudo` is handed back to the invoking user
automatically (a `cannot restore capture ownership`
warning means the restore failed); only a root run outside
`sudo` stays root-owned and needs a manual handoff before
unprivileged replay:

    sudo cp -r /tmp/cap1 ~/cap1 && sudo chown -R $USER ~/cap1
    ./bin/memveil report --format text ~/cap1

`record` never follows an existing output path: the output
directory must not exist, and a refused run creates nothing.

## Running under sudo

The programs and the loader are inside the binary, so plain `sudo` works without
any environment setup. `--object` loads another BPF file:

    sudo ./bin/memveil record \
        --object /path/to/swiotlb_attempt.bpf.o --output /tmp/cap1

## Refusals

A refusal before recording exits 3, prints one line on stderr and leaves no
capture directory. `record` checks in this order and names the first failure:

1. Usage (exit 2), and a `--max-events-bytes` outside its range (exit 3).
2. Loading the profiles: `cannot load profiles: ...`.
3. A named `--profile`: `unknown --profile: <id>`, or
   `profile does not cover this kernel`.
4. Without `--profile`: `no profile covers this kernel`.
5. The program file named with `--object`: `object unreadable`,
   `object refused: ...` (not a BPF object) or `object ring too large`.
6. The hook: `format unreadable` (tracefs cannot be read, the usual refusal
   without root), `layout: ...` (a tracepoint field is missing or has another
   type or size) or `bad hook site`. A field that only moved is read at its
   new place.
7. A profile with recorded hashes: `binding failed: ...`.
8. Loading and attaching the programs: a failure or missing privilege is
   reported with its reason.

`doctor` reports the same availability passively (exit 3 with
per-hook reasons) without attaching anything. See
`troubleshooting.md` when a refusal surprises you.
