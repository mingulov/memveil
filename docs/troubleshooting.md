<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Troubleshooting

Start with `memveil doctor`: it reports what this host can and
cannot do without attaching anything. A `record` refusal names
the first check that failed (see `permissions.md`); fix that one
before looking for a later problem.

## `record` refuses

A refusal prints the reason on stderr. Where MemVeil has a short name for the
reason, a `code:` line follows, and where it knows a remedy, a `fix:` line.
Without root the usual refusal is:

```
memveil record: tracefs denied (privilege): /sys/kernel/tracing/events
memveil record: code: tracefs-denied
memveil record: fix: run as root: ...
```

Look up a `code:` in [the code table](#codes). The common refusals without a
code:

| stderr | Meaning | Fix |
|---|---|---|
| `unknown --profile: ...` | typo or unshipped id | drop `--profile` for auto-select, or check `profiles/manifest.txt` |
| `object unreadable` | the `--object` file is missing | drop `--object`: the program carries its own |
| `object refused: ...` | the file is not a usable BPF object | drop `--object`; files of other tools are refused |
| `format unreadable: ...` | the description of a tracepoint cannot be read | check that tracefs is mounted and run as root |
| `binding failed: ...` | the hashes of the named profile do not match | drop `--profile`, or use a profile for this kernel |
| `cannot load profiles: ...` | shipped profiles unreadable | without read permission, run with sudo; else keep `profiles/` beside `bin/` (`<root>/bin/memveil` reads `<root>/profiles`); profiles resolve from the executable, never the working directory |

A refused run exits 3 and creates nothing: there is no partial
capture to clean up.

## Codes

A code is the short name of one reason. `record` and `top` print it on a `code:`
line, and `doctor` shows it in `fix [...]` lines and as `reason_code` in
`--json`. The names of the last table are printed as the reason itself.

The kernel and this user:

| Code | Meaning | What to do |
|---|---|---|
| `tracefs-denied` | this user cannot read tracefs | run as root |
| `tracefs-not-mounted` | tracefs is not mounted | `mount -t tracefs nodev /sys/kernel/tracing` |
| `tracefs-hidden` | a tracepoint is missing, or lockdown hides tracefs | check `/sys/kernel/security/lockdown` and the tracefs mount |
| `lockdown-confidentiality` | kernel lockdown is in `confidentiality` mode | boot without it; `integrity` is fine |
| `no-bpf-tracing` | the kernel was built without BPF tracing | use a kernel with `CONFIG_FTRACE` and `CONFIG_BPF_EVENTS` |
| `no-bpf-privilege` | this user may not load BPF programs | run as root |
| `ftrace-disabled` | function tracing is switched off | `sysctl kernel.ftrace_enabled=1` |
| `ftrace-unknown` | `/proc/sys/kernel/ftrace_enabled` cannot be read | run as root; the file must hold `1` |
| `memcg-headroom` | the memory limit may be too small for the BPF maps | raise `memory.max` of the cgroup |

BTF, the description of types that the kernel carries:

| Code | Meaning | What to do |
|---|---|---|
| `btf-denied` | this user cannot read BTF | run as root |
| `btf-not-visible` | the kernel has BTF but it is hidden, as in some containers | run with the host `/sys` |
| `btf-absent-config` | the kernel was built without BTF | use a kernel with `CONFIG_DEBUG_INFO_BTF=y` |
| `btf-absent-unknown` | there is no BTF file | use a kernel with `CONFIG_DEBUG_INFO_BTF=y`, or make `/sys/kernel/btf` visible |
| `btf-unreadable` | BTF could not be read | read the message; run as root |
| `btf-too-large` | BTF is larger than MemVeil reads | this kernel cannot be used for this source |
| `btf-truncated` | the BTF data is cut short | use a kernel with complete BTF |
| `btf-malformed` | the BTF data is broken | use a kernel with complete BTF |
| `btf-split` | the BTF data needs a base that is not there | use a kernel with complete BTF |

The functions and fields that a source needs. These say that this source cannot
run on this kernel; drop it from `--capability`:

| Code | Meaning | What to do |
|---|---|---|
| `btf-hook-absent` | a function to hook is not in this kernel | drop the source |
| `btf-hook-not-in-btf` | the function exists but BTF does not describe it | drop the source |
| `btf-hook-missing` | the function is not in BTF, and `/proc/kallsyms` could not be read to say why | run as root to learn more |
| `hook-ambiguous` | the kernel lists the function more than once | drop the source |
| `signature-mismatch` | the function takes other arguments | drop the source |
| `signature-width` | an argument of the function has a size the probe cannot read | drop the source |
| `layout-missing` | a needed field of a kernel structure is absent | drop the source |
| `layout-kind` | the field has another type | drop the source |
| `layout-size` | the field has another size | drop the source |
| `layout-bitfield` | the field is a bit field | drop the source |
| `layout-ambiguous` | the field is found more than once | drop the source |

Loading the probe programs:

| Code | Meaning | What to do |
|---|---|---|
| `load-eperm` | the kernel did not permit the load | run as root; check lockdown |
| `load-enomem` | not enough memory to load | raise `memory.max` or the locked memory limit |
| `verifier-rejected` | the kernel refused a program | report it with the lines above and `uname -r` |
| `load-failed` | loading failed for another reason | read the message |
| `object-missing` | the program file named with an `--object` option cannot be used | leave the option out |

What was asked for:

| Code | Meaning | What to do |
|---|---|---|
| `no-record-channel` | the source cannot be recorded | leave it out |
| `mixed-envelope-unsupported` | these sources cannot record together | record them in separate runs |
| `unsupported` | `doctor`: the source cannot be recorded as asked | read the reason beside it |
| `profile` | `doctor`: no profile fits the request | read the reason beside it |
| `lifetimes_profile_not_admitted` | object lifetimes are not recorded here | read the reason; try without `--profile` |
| `dma_profile_not_admitted` | DMA paths are not recorded here | read the reason; where only virtio or scatter/gather is the problem, add `--profile linux-x86-64-dma-page-coherent` |
| `buffers_profile_not_admitted` | shared buffers are not recorded here | read the reason; try without `--profile` |
| `journal_exercise_failed` | `--exercise-sev-guest` cannot run or saw nothing | leave the option out |
| `workload-receipt-unavailable` | `--observe-after-ms` cannot be used here | pass the end signal on a stdin pipe; it does not work with the journal or host interfaces alone |
| `no-space` | the file system of the output is full | make room, or name a directory on another file system |
| `recorder-killed` | `shared`: the recording process was killed, mostly for lack of memory | raise `memory.max` of the cgroup, or free memory |
| `output-exists` | the directory for `shared --output` already exists | name a new one |
| `output-parent-missing` | the directory above it does not exist | create it, or name another one |
| `output-denied` | the directory cannot be created there | name a directory that you can write to |

The conversion journal, object lifetimes and host interfaces print these names
as the reason, usually with a `fix:` line:

| Code | Meaning | What to do |
|---|---|---|
| `journal_profile_not_admitted` | no journal profile fits | follow the `fix:` line |
| `journal_runtime_technology_not_bound` | the guest is not of the type the journal needs, such as SEV-SNP | use such a guest, or drop the source |
| `journal_peer_topology_not_bound` | the guest is arranged another way than the profile allows, such as behind a paravisor | drop the source |
| `journal_hooks_not_usable` | the functions the journal watches cannot be hooked here | drop the source |
| `journal_callers_not_admitted` | the profile does not allow `--journal-callers` | drop the option |
| `attempts_not_admitted` | attempts cannot be recorded with the journal here | record the journal alone |
| `host_profile_not_admitted` | no host interface profile fits | follow the `fix:` line |
| `host_runtime_technology_not_bound` | the guest is not of the type the profile needs | drop the source |
| `host_peer_topology_not_bound` | the guest is arranged another way than the profile allows | drop the source |
| `host_hooks_not_usable` | the needed functions cannot be hooked here | drop the source |
| `lifetimes_runtime_technology_not_bound` | the guest is not of the type object lifetimes need | drop the source |
| `lifetimes_peer_topology_not_bound` | the guest is arranged another way than the profile allows | drop the source |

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
  (default `1s`) between refreshes, so a ten-second window
  takes about ten seconds. A replay also takes milliseconds,
  such as `500ms`, and `--no-wait` skips the wait. Recording
  with `top --output` takes whole seconds. The final summary
  matches `report` on the same capture.

## Silent hooks

- `hooks silent: <rule> (<left> > <right>)` in the detail
  quality: one hook fired and its counterpart did not, and no
  loss explains the difference (for example maps without
  copies). Check that no other tracer detached or replaced the
  probes and that tracing is not off (`kernel.ftrace_enabled=0`
  silences the attempt channel), then record again. If it stays,
  these hooks do not fire together on this kernel.
- `copies missing, loss unknown (map->copy)` after another rule:
  mappings lack copies too, and nothing explains them. So the
  number of lost records is not known.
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
