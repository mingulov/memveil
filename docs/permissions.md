<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Permissions

| Command | Needs | Without root |
|---|---|---|
| `shared` | root for the total and for who shared | The disks, and what root would add. Some lines are `unknown` |
| `shared --from`, `report`, `activity` | Read access to the recording | Everything |
| `record` | root for eBPF tracing | `mapping-inventory`, `exposure-context` and a part of `census` |
| `doctor` | Nothing | Less detail. It attaches nothing; only `--load-check` loads the programs |

- Root means root of the machine: root of a container or of a user namespace cannot load the
  programs ([in a container](everyday.md#in-a-container)).
- `shared -- COMMAND` runs the command as the user who called `sudo`, and that user cannot
  become root again. [More about the command](shared.md#the-command).
- A user with `CAP_BPF`, `CAP_PERFMON`, `CAP_DAC_READ_SEARCH` and `CAP_SYSLOG` is not refused
  for lack of root, but no setup with capabilities only was tested.
- Only the BPF programs inside the binary are loaded, and no option names another one. `--hooks FILE`
  can name [other kernel functions](troubleshooting.md#a-kernel-renamed-a-function) for them to
  listen to. `sudo` needs no setup.
- MemVeil makes no network connection, runs no daemon and changes no setting.

## Capture ownership and file modes

Recordings are created mode `0700` (directory) with mode `0600`
files (`session.json`, `events.ndjson`). A recording made
under `sudo` is handed back to the invoking user
automatically (`cannot give the recording to the user`
means that this failed); only a root run outside
`sudo` stays root-owned and needs a manual handoff before
unprivileged replay:

    sudo tar -C /tmp -c cap1 | tar -C ~ -x
    memveil report ~/cap1

Under `sudo`, MemVeil reads a recording with the rights of the user who called it. One that
only root can read is refused then: in a root shell use `env -u SUDO_UID -u SUDO_GID memveil
report DIR`.

`record` never follows an existing output path: the output
directory must not exist, and a refused run creates nothing.

## Refusals

A refusal before recording exits 3 and leaves no capture directory. It prints
the reason on stderr, each line starting with `memveil record:`. Where MemVeil
has a short name for the reason, a `code:` line follows, and where it knows a
remedy, a `fix:` line. [Troubleshooting](troubleshooting.md#codes) explains each
code.

`record` checks in this order and names the first failure:

1. Usage, with exit 2.
2. The kernel gate: tracefs, lockdown, BPF tracing and BTF, with a `code:`
   line. Without root a run usually stops here, with `tracefs-denied`.
3. The hooks of each requested source: `format unreadable: ...`, `layout: ...`
   (a tracepoint field is missing or has another type or size; a field that only
   moved is read at its new place), a function that is missing, cannot be traced
   or takes other arguments.
4. For `object-lifetimes`, the guest: it must be identified as AMD SEV, SEV-ES, SEV-SNP or Intel TDX,
   or Hyper-V must state that it isolates it.
5. The clock: a time namespace that shifts it, or that cannot be judged.
6. Loading and attaching the programs: the message gives the kernel's error,
   with a `code:` line where the error is a known one.

`doctor` says the same without loading anything. With
`--capability LIST` it exits 3 when `record` refuses this list. See
[troubleshooting](troubleshooting.md) when a refusal surprises you.
