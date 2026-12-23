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
| `qualify` | root: live smoke collection | runs a smoke capture, writes the local receipt |

`record` loads the embedded BPF objects with the
statically linked loader: explicit `--bridge`/`--object`
win verbatim. `--profile`
optionally pins one semantic profile.
Profiles resolve from the executable location
(`<root>/bin/memveil` reads `<root>/profiles`), never from the
working directory. Without `--profile`, the first validated
profile passing full identity binding wins, then the first
reference profile whose receipt verifies, else the first
covering profile runs partial; an explicit `--profile` that
fails binding refuses. One distinct case is not a refusal:
an explicit profile whose bindings note is unparseable can
never have been identity-checked, so it proceeds as an
unbound partial (`explicit <id> (unbound, no bindings)` for
`validated` documents, `(reference, no bindings)` otherwise)
with "validated" reserved for successful binding checks.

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

No environment setup is needed: the embedded objects and
the linked loader run, so plain `sudo` works. `--bridge`
and `--object` are optional overrides for non-embedded
artifacts:

    sudo ./bin/memveil record --bridge /path/to/bridge-file \
        --object /path/to/swiotlb_attempt.bpf.o --output /tmp/cap1

## Refusal catalog

Every refusal exits 3, prints one stderr line, and leaves no
capture directory. `record` validates in gate order and names
the first failing gate, so a later problem hides behind an
earlier refusal:

1. Usage and `--max-events-bytes` budget (exit 2 for usage,
   exit 3 for an out-of-range budget).
2. Bridge binding: without `--bridge` the linked loader
   runs and bridge-bound receipt checks stay unverified;
   a local-auto receipt that needs a bridge hash refuses
   as `bridge unchecked: cannot verify receipts`.
3. Profiles load: `cannot load profiles: ...` when the
   shipped `profiles/` cannot be read.
4. Explicit `--profile`: `unknown --profile: <id>`, or
   `profile does not cover this kernel`.
5. Coverage: `no profile covers this kernel` without
   `--profile`.
6. Object: `object unreadable` (explicit path missing),
   `object refused: ...` (not a BPF object),
   `object ring too large`. Absent flags load the
   embedded objects; nothing refuses for a missing
   explicit path here (`qualify` and `bind-profile`
   refuse those instead).
7. Hook admission: `format unreadable` (tracefs not
   readable, the usual unprivileged refusal),
   `layout: ...` (unreadable layout; offset-only drift
   instead probes table offsets and binds against a
   re-authored profile), `bad hook site`.
8. Binding: `binding failed: ...` (an unparseable bindings
   note is not a refusal: it proceeds as an unbound
   partial, since no identity check could have run).
9. Live collection: bridge load, offset-table install,
   attach, and privilege failures surface as sanitized
   diagnostics once every gate above passes.

`doctor` reports the same availability passively (exit 3 with
per-hook reasons) without attaching anything. See
`troubleshooting.md` when a refusal surprises you.
