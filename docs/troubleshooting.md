<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Troubleshooting

Start with `sudo memveil doctor`: it says whether `memveil shared` works
here, what cannot be recorded, why and what helps, and loads nothing. A `record` refusal names
the first check that failed (see [the order](permissions.md#refusals)); fix that one
before looking for a later problem.

## `record` refuses

A refusal prints the reason on stderr. When the kernel's verifier refused a program,
the end of its log follows. Where MemVeil has a short name for the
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
| `format unreadable: ...` | the description of a tracepoint cannot be read | check that tracefs is mounted and run as root |

A refused run exits 3 ([all exit codes](support.md#exit-codes)) and creates nothing: there is no partial
capture to clean up.

## Codes

A code is the short name of one reason. `record` prints it on a `code:`
line, and `doctor` has it as `reason` in the JSON, with the words in `why`. Its page has the words too. The names of the last table are printed as the reason itself.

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

Only `doctor` says these, about `shared` and `record`:

| Code | Meaning | What to do |
|---|---|---|
| `needs-root` | what is missing can be read by root only | run as root |
| `page-tables-not-readable` | `shared` cannot count the total; the message says what is hidden or missing | follow the message; a missing symbol needs a kernel with `CONFIG_KALLSYMS_ALL=y` |
| `no-kernel-list`, `no-kernel-count` | `shared` cannot count the total: it takes it from the kernel, on Hyper-V from a list and on Intel TDX beside a count, and this kernel has none or hides it ([both](for-tools.md#why-there-is-no-total)) | update the kernel |
| `not-available` | a reason that has no code of its own | read the message |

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
| `btf-newer` | the BTF data has records that this program does not know, and the kernel does not say how long they are | update MemVeil |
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
| `layout-missing` | a needed field of a kernel structure is absent, or a tracepoint has another form | drop the source |
| `layout-kind` | the field has another type | drop the source |
| `layout-size` | the field has another size | drop the source |
| `layout-bitfield` | the field is a bit field | drop the source |
| `layout-ambiguous` | the field is found more than once | drop the source |

Loading the probe programs:

| Code | Meaning | What to do |
|---|---|---|
| `load-eperm` | the kernel did not permit the load | run as root; check lockdown |
| `load-enomem` | not enough memory to load | raise `memory.max` or the locked memory limit |
| `verifier-rejected` | the kernel refused a program; its last words follow the reason | report it with these lines and the output of `memveil doctor --format json` |
| `load-failed` | the kernel refused the program or its tables for another reason | read the message, and report it in the same way |
| `attach-failed` | the kernel loaded the program and refused to attach it | read the message, and report it in the same way |

What was asked for:

| Code | Meaning | What to do |
|---|---|---|
| `guest-unknown` | the type of this guest could not be told | read the reason beside it |
| `guest-not-supported` | object lifetimes need an identified AMD SEV or Intel TDX guest, or one that Hyper-V isolates | drop the source |
| `guest-signs-conflict` | the signs of the guest type contradict each other | read the reason; drop the source |
| `object-lifetimes-not-available` | object lifetimes are not recorded here: this kernel lacks a hook or a field | read the reason |
| `dma-paths-not-available` | DMA paths are not recorded here: this kernel lacks a hook for page maps or coherent allocations. Virtio that is not loaded does not refuse, see [DMA calls](recording.md#dma-calls-and-virtio-queues) | read the reason |
| `workload-receipt-unavailable` | `--observe-after-ms` cannot be used here | pass the end signal on a stdin pipe |
| `no-space` | the file system of the output has less than 18 MiB free, or it became full during the recording: then the exit code is 1 and what was recorded before is saved | make room, or name a directory on another file system |
| `memcg-headroom` | a memory limit (`memory.max` of a cgroup) leaves less than the recording needs; cached files count as free | raise the limit that the reason names |
| `output-not-private` | a new directory there would belong to another user or could be read by others: FAT, exFAT, a shared folder, NFS with `root_squash` | name a directory on a local disk |
| `recorder-killed` | `shared`: the recording process was killed, mostly for lack of memory | raise `memory.max` of the cgroup, or free memory |
| `output-exists` | the directory or the file that was named already exists | name a new one |
| `output-parent-missing` | the directory above it does not exist | create it, or name another one |
| `output-denied` | the directory or the file cannot be created there | name a directory that you can write to |
| `folder-missing` | a folder of `--fail-if-plain` or `--folder` is not there, or it is a file | name a directory that is there |
| `folder-denied` | such a folder cannot be opened | name a directory that this user can reach, or use root |
| `hooks-file-unreadable` | the file of `--hooks` is not there, cannot be read or is no regular file | name a file that this user can read |
| `hooks-file-wrong` | the file of `--hooks` is no JSON of the [form that is expected](#a-kernel-renamed-a-function), is larger than 64 KiB, or names a hook that MemVeil does not have | correct what the reason names |

## A kernel renamed a function

`this kernel has no set_memory_decrypted`, or another function: the kernel is built without it, or
a later one gave it a new name. **A new version of MemVeil is the better way**: it knows
what the new function does. Until there is one, a file can name it:

```json
{"set_memory_decrypted": ["NEW_NAME", "OTHER_NAME"]}
```

```sh
sudo memveil doctor --hooks names.json
sudo memveil shared --hooks names.json
```

The right side has the names to try before the usual one, in this order. `record` has the option too.
The left side is one of these functions: for sharing `set_memory_decrypted`,
`set_memory_encrypted`; for bounce buffers `__swiotlb_sync_single_for_cpu`,
`__swiotlb_sync_single_for_device`, `__swiotlb_tbl_unmap_single`, `swiotlb_bounce`, `swiotlb_map`,
`swiotlb_release_slots`, `swiotlb_tbl_map_single`; for DMA paths `dma_alloc_attrs`,
`dma_alloc_attrs_node`, `dma_free_attrs`, `dma_map_page_attrs`, `dma_map_phys`,
`dma_map_sg_attrs`, `dma_unmap_page_attrs`, `dma_unmap_phys`, `dma_unmap_sg_attrs`,
`virtqueue_add_inbuf`, `virtqueue_add_inbuf_cache_clean`, `virtqueue_add_inbuf_ctx`,
`virtqueue_add_inbuf_premapped`, `virtqueue_add_outbuf`, `virtqueue_add_outbuf_premapped`,
`virtqueue_add_sgs`, `virtqueue_get_buf`, `virtqueue_get_buf_ctx`, `virtqueue_kick`,
`virtqueue_kick_prepare`, `virtqueue_notify`, `vring_create_virtqueue`, `vring_del_virtqueue`.


- All checks of the kernel stay. A name that the kernel does not have, or with other arguments, is
  passed over. The one that is taken must be traceable, or the source is refused with the reason.
- **What a function does cannot be checked**, only its form: read the source of your kernel first.
- Is the usual function still there beside the new name, in any form? Its calls would not be seen,
  so the source is refused, or the part of it that has this hook is left out with a reason.
- `doctor`, `shared` and `report` say which hooks have another name, for example `NAMES OF HOOKS
  from a file: set_memory_decrypted is NEW_NAME here`. In a recording it is `hooks.names` in the
  evidence. Events keep the usual names.
- The file has at most 64 KiB. An unknown hook, a name that is there twice or an empty list is
  refused with exit code 2. Tracepoints cannot be renamed.

## Reports look wrong

- Normal exit 0 means a valid capture/report was produced; inspect the
  verdict for completeness. With `--strict` the exit is 4 when a source that you
  asked for is not complete, and stderr names the source and the reason:
  `memveil report: not complete: exposure-context: some records were lost`.
  A healthy recording of any source is complete. Exit 2 means invalid input.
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
  [capture integrity](https://github.com/mingulov/memveil/blob/main/docs/dev/capture-integrity.md)). The calls and
  queues of `dma-paths` and what `mapping-inventory` and
  `exposure-context` find are written only at the end, so they
  are not in it; the report says so.
- `the recording is still being written`: its writer runs, or was
  killed a moment ago. Try again when it has ended.
- A killed recording leaves the file `.finalization-reserve` (17 MiB)
  in its directory. `report --allow-partial` names it; you can delete it.
- `(os error 5)`: the disk cannot be read. The recording may be
  whole: keep it, and check the disk.
- The check finds accidental changes. It does not find a
  change by someone who also rewrote the digest in
  `session.json`.

## Silent hooks

- `hooks silent: <rule> (<left> > <right>)` in the detail
  quality: one hook fired and its counterpart did not, and no
  loss explains the difference (for example maps without
  copies). Check that no other tracer detached or replaced the
  probes and that tracing is not off (`kernel.ftrace_enabled=0`
  silences the attempt channel), then record again. If it stays,
  these hooks do not fire together on this kernel.
- `copies missing, loss unknown` after another rule:
  calls lack copies too, and nothing explains them. So the
  number of lost records is not known.
- `copy liveness unverified: lifecycle not captured` in
  detail quality: copies were recorded without mappings, so
  nothing can check them. Record mappings too
  (`--capability attempt-trace,mapping-lifecycle,copy-actual`).

## Startup and loading failures

- `cannot write stdout` and exit 1: the reader of a pipe is gone, or the disk is
  full. Free it and run again. `record` keeps its own exit code when the recording
  is whole and only its lines on stdout are lost.
- `doctor` exits 3: `memveil shared` cannot work here, or with `--capability`
  `record` refuses this list. The page says why and what helps.
