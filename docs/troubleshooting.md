<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Troubleshooting

Start with `memveil doctor`: it reports what this host can and
cannot do without attaching anything. A `record` refusal names
the first check that failed (see `permissions.md`); fix that one
before looking for a later problem.

## `record` refuses

| stderr | Meaning | Fix |
|---|---|---|
| `unknown --profile: ...` | typo or unshipped id | drop `--profile` for auto-select, or check `profiles/manifest.txt` |
| `object unreadable` | the `--object` file is missing | drop `--object`: the program carries its own |
| `object refused: ...` | the file is not a usable BPF object | drop `--object`; files of other tools are refused |
| `format unreadable` | tracefs cannot be read | run as root |
| `binding failed: ...` | the hashes of the named profile do not match | drop `--profile`, or use a profile for this kernel |
| `cannot load profiles: ...` | shipped profiles unreadable | without read permission, run with sudo; else keep `profiles/` beside `bin/` (`<root>/bin/memveil` reads `<root>/profiles`); profiles resolve from the executable, never the working directory |

A refused run exits 3 and creates nothing: there is no partial
capture to clean up.

## Reports look wrong

- Normal exit 0 means a valid capture/report was produced; inspect the
  verdict for completeness. A recording with lifecycle or copy records always
  ends partial (see `measurement-windows.md`), so `--strict` returns 4 on such a
  healthy capture. Exit 2 means invalid input.
  A report recovered with `--allow-partial` returns 4 even without `--strict`.
- Zeros versus unavailable: a valid empty capture replays
  `bounce_attempts = 0`; rows without usable evidence
  render `unavailable` with a reason, never zero. If a row
  you expect is unavailable, read its reason: the capture may
  carry no such source (default captures hold attempts plus
  pool samples; lifecycle/copy/conversion need their opt-in
  channels), or a recorded loss may have invalidated the
  accounting.
- Cut or changed input: `report` exits 2 when a line of a
  finished capture is cut, removed or changed, with and
  without `--allow-partial`. Copy the capture again.
- `no final session`: the recording was stopped before it
  could finish. `report --allow-partial` then shows the part
  up to the last checkpoint, and exits 4 (see
  [capture integrity](capture-integrity.md)).
- The check finds accidental changes. It does not find a
  change by someone who also rewrote the digest in
  `session.json`.
- `top` is slow on long windows: it sleeps `--interval`
  (minimum `1s`) between refreshes, so a ten-second window
  takes about ten seconds. The final summary matches
  `report` on the same capture.

## Silent hooks

- `hooks silent: <rule> (<left> > <right>)` in the detail
  quality: one hook fired and its counterpart did not, and no
  loss explains the difference (for example maps without
  copies). Check that no other tracer detached or replaced the
  probes and that tracing is not off (`kernel.ftrace_enabled=0`
  silences the attempt channel), then record again. If it stays,
  these hooks do not fire together on this kernel.
- `copy liveness unverified: lifecycle not captured` in
  detail quality: copies were recorded without mappings, so
  nothing can check them. Record mappings too
  (`--capability attempt-trace,mapping-lifecycle,copy-actual`).

## Startup and loading failures

- `memveil` prints nothing and exits 1: stdout is blocked
  (closed pipe, full disk). Free the sink and rerun; output
  is never silently dropped.
- `doctor` exits 3: collection is unavailable or unknown on
  this host. Read its reasons; they name the exact
  missing piece (BTF, tracefs, profile coverage).
