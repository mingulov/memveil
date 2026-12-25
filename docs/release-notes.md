<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil release notes

## 0.7.0 - Which driver keeps memory, a total on Hyper-V, and one lasting format

`sudo memveil shared` shows what the host can read of a confidential VM. New in this version:

- It says what each driver shared and gave back, and **it can fail a test** when a driver keeps
  memory: `--fail-if-grown`, `--fail-if-kept`, `--fail-if-plain` and more, with a file for CI.
- It has **a total on Hyper-V**, tested with VBS isolation, not on Azure.
- `memveil doctor` says in its first lines what works on this machine.
- A recording says which code causes the bounces, and `--one-of N` records a busy machine
  without losing the totals.
- Options, exit codes, names and the format of recordings
  [stay as they are](policy.md#what-is-stable-from-070-on) in every 0.7.x.

### What you must do

- **Recordings of 0.6.1 and earlier are not read.** Keep the program that made them, or record
  again.
- **Scripts** that read the JSON, or use an option that is gone: the two tables below have the old
  and the new name of each.
- **Exit code 5** means now that a limit of `memveil shared` was passed, 4 that it could not be
  judged or that `--strict` found something missing. [All codes](support.md#exit-codes).

### What is new

- **The pages are fewer and shorter.** [Start here](README.md). New: [everyday use](everyday.md)
  with CI, a change of a driver, a timer, a container, an update and the removal, and
  [record I/O](recording.md) for `record`, `report` and `activity`. They took the place of the
  two quickstarts, the quick tour, and the pages about ordinary I/O, measurement windows,
  recording selection and comparison. The pages for developers are in
  [docs/dev](https://github.com/mingulov/memveil/tree/main/docs/dev) and no longer in the packages.
- A user who is not root but has the needed capabilities (`CAP_BPF`,
  `CAP_PERFMON`, `CAP_DAC_READ_SEARCH`, `CAP_SYSLOG`) is no longer refused with
  `tracefs-denied`.
- **Recordings and JSON reports have one format, `0.7`.** 0.7.x never changes the
  files of a recording: every 0.7.x reads the recordings of every other 0.7.x. The JSON
  that a command prints can get new fields. Recordings of 0.6.1 and earlier are
  not read; [format compatibility](https://github.com/mingulov/memveil/blob/main/docs/dev/format-compatibility.md) has the formats of each
  release. The five [schemas](../schemas/README.md) have an address in `$id` and need
  no other file.
- **A source and a guest type have one word each**, the same in the options, the
  recording, the reports, `doctor` and the messages. The word of a source is its
  `--capability` word, with a part after a point where it has parts. There are no
  aliases. `--capability all` is refused: it recorded only the sources of the
  I/O bounce pool, which are now called `io`.
- **`memveil report DIR` answers.** For a recording that `memveil shared` made it prints
  the same screen as `memveil shared --from DIR`. For any other it prints the metrics as
  before, and when the screen can say something too, the last line names that command. The
  new `--metrics` prints the metrics of any recording. `--format json` and
  `--format markdown` are the report as before.
- **A recording says which code causes the bounces**: the kernel function, its module and
  the device, with attempts and bytes. The new source
  [`bounce-callers`](https://github.com/mingulov/memveil/blob/main/docs/dev/lifecycle-hooks.md#callers) counts them in the kernel. It runs by
  default beside `attempt-trace`. Alone it writes nothing for each bounce, so a recording
  of days stays small.
- **A busy machine can be recorded without loss**: `record --one-of N` stores 1 of N
  mappings, each with its copies and its release, and counts the others in the kernel. The
  [totals stay exact](recording.md#a-machine-that-is-too-fast); the lifetimes are of the kept
  mappings and say so; what was open at one moment has no value. A report of a recording
  that lost records names the option.
- **How long written files wait in memory before they go to a disk**: the new experimental
  source [`writeback-delay`](recording.md#how-long-files-wait-for-a-disk) of `record`. The
  report says for disks with dm-crypt and without it how many writes there were, and after how
  many seconds at most half of them, 9 of 10 and the longest came. It is about the kernel's
  writeback threads and `sync`; what a program writes out itself, as databases do with
  `fsync`, is not counted.
- **`DISKS` is the state at the end, as the screen says.** `memveil shared -- COMMAND`
  showed the mounts from before the command: a script that mounted a plain disk ended with
  `no mounted disk is visible from here`. The disks are now read again at the end. When
  they are not those of the start, a line `changed` says how many there were then.
- **`--strict` judges only the sources that you asked for.** A healthy recording of any
  source is now `complete`; before, one without attempts never was. When it is not, stderr
  says which source and why. `record --strict` with `copy-actual` alone can never pass and
  is refused before it starts. A setting that the kernel refused to show, or a list of
  disks that could not be read, is not complete either. Where the loss is not known there is no percentage.
- **`record --device NAME` that matched nothing says so**, with the names of the devices
  that it saw, and the report begins with the same.
- **`memveil report --since OLD NEW` compares the traffic**: attempts, mappings, copies and
  DMA calls, as totals and per second, and the ten devices that changed most. See
  [compare two recordings](recording.md#compare-two-recordings).
- Each metric of `report --format json` has `at_least`: true when the number is known to be
  too low.
- **`memveil doctor` answers whether `memveil shared` works here.** The first line has the
  version, the time, the kernel and the type of the guest. Then come `shared` and `record`
  with what they can show, each source that cannot be recorded with the reason and what
  helps, and a next command that works on this machine. The rest is below `Details` in plain
  words. The exit status is now about `shared`: 0 when it works, also in part, 3 when it
  cannot. With `--capability LIST` it is 3 when `record` refuses this list; `io` is
  each of the four sources that can run. The JSON has `shared`, `record` and `checked_at`
  ([for a program](for-tools.md#whether-memveil-shared-works-here)); `provenance`,
  `prechecks`, `summary` and `guest.asserted` are gone. It reads each large file of the
  kernel once, so it is faster.
- The name of a swap file is no longer in a recording or in the JSON of `doctor`: it is a name
  that you gave.
- The text report shows 20 lines of each source in the lists of exposure facts, objects and
  samples, and names the command that shows all.
- The JSON of `shared`, `report`, `activity` and `doctor` begins with `format`,
  `format_version` and `program_version`, and that of a recording says when it was made and
  for how long. `doctor --json` is now `doctor --format json`. In all, integers are strings
  and keys are snake_case. [Use MemVeil from a program](for-tools.md) says what a script can
  rely on.
- **The JSON of `memveil shared` has its final form.** Each fact is under its id:
  `.facts.shared_at_end.values.shared_bytes`. Facts of which there can be several, such as
  `disk`, are always lists. `screen_version` is gone, and there is a schema. On a machine
  without memory encryption the facts about sharing are `known` with the reason
  `no-memory-encryption`; before, they were `unknown` and `--strict` ended with 4. The type
  of the guest is a code, `.facts.guest.values.type`.
- `memveil shared` names the VMPL of an AMD SEV-SNP guest when the kernel shows it, and the
  recording keeps it: `.facts.guest.values.vmpl`, null when it is not known.
- On a guest of Hyper-V with a mark in the page tables (SEV-SNP or TDX) `memveil shared`
  compares the kernel's list with the page tables page by page: `list_and_page_tables` with
  `both_pages`, `only_list_pages` and `only_tables_pages`, and a line `kernel's list` when they differ. Tested
  with made-up data only.
- On Hyper-V `memveil shared` tells the device channels apart by class of device when the host
  can read those of one class and not of another; the JSON always has the list `device_channels`.
  Tested with made-up data only.
- **`memveil shared` has a total on Hyper-V.** In a guest that Hyper-V isolates (VBS, SEV-SNP
  or TDX) it reads the list that the kernel keeps of all memory it opened to the host
  (mainline Linux since 6.18), and says what it is for: the bounce pool, the network
  buffers, the message rings of the devices. It also says what was shared and not given
  back while recording, with the driver, and how many device channels the host cannot
  read. Tested on Fedora 44 with VBS isolation, page for page against an independent
  reader. Not tested on Azure. See [on Hyper-V](shared.md#on-hyper-v).
- **A recording says who gave back memory that was shared before it, and when**: the kernel
  function, its module, the calls and the pages (`exposure.sharing.returned_before`).
  `memveil shared` no longer says `time not known` for such memory: it counts as given back
  late only when it came back after the command, with the delay. In the JSON
  `given_back_late` has `old_pages_at_most`, `old_pages_at_least` and
  `old_longest_delay_at_least_ns` and `..._at_most_ns` in place of
  `pages_returned_without_a_share_seen`, which `given_back` still has.
- **`memveil shared` says what the recording itself changed**, without an earlier one: the
  new line `since the start` for the total and its places, and `by driver` for each kernel
  module, with what it shared and gave back. So a driver that shares more is seen also when
  another one shares less. `not given back` is now called `still shared`: it is new memory,
  and no fault. In the JSON `shared_at_start`, `by_driver` and `gave_back` are new, and
  `not_given_back` is now `still_shared`. With `--strict` the status is also 4 when the total at the
  start is not known. [What this recording changed](shared.md#what-this-recording-changed).
- **Two recordings of a guest on Hyper-V can be compared.** `--since` takes the type of the
  guest from what the hypervisor states, so `platform` is no longer `unknown` there and
  `--strict` can pass. Guests with and without a paravisor are refused as different, a total
  of the kernel's list is not compared with one of the page tables, and more or fewer device
  channels are a line of their own.
- `memveil shared` shows how many bytes the network devices received and sent while
  recording, and which kinds of devices the host gives the guest. When a driver sets its
  counters back meanwhile, the numbers are lower bounds.
- `memveil shared` has a line `SWAP` where a swap area is in use: how much was written to
  swap and read back while recording, and whether the host can read it. Confidential
  guests count these pages too now. In JSON the fact `swap` is always there.
- **`memveil shared --from DIR` shows a recording again**, without root, also on another
  machine. A recording now has the exit status or the signal of the command.
- **`memveil shared` can fail a test.** `--fail-if-grown SIZE` ends with status 5 when the
  total grew by more since the start of the recording, or since the recording of `--since`.
  `--fail-if-grown SIZE:MODULE` asks it of one driver, and `--fail-if-kept SIZE[:MODULE]`
  counts new memory that is still shared. When nobody can tell, the status is 4, also when
  the module did nothing, so a wrong name is never green. Both can be given again for
  another module, and each has its own verdict. `SIZE:fn=NAME` names a kernel function in
  place of a module, for drivers that are built into the kernel. A line on stderr and the list
  `checks` in the JSON say what each limit found.
- **`--after TIME` is an upper limit.** The recording ends as soon as all memory is back that was
  shared while it ran, but not before 200 milliseconds. With nothing new shared, after a failed
  call or with lost records it goes on for the whole time. The line `COMMAND`, and
  `recorded_after_ns` in the JSON, say how long it was.
- **`--fail-if-plain FOLDER`** ends with 5 when the disk below a folder is not encrypted by
  dm-crypt, and with 4 when nobody can tell. The recording keeps the answer and never the path.
- **`memveil pack DIR -o FILE.tar.gz`** puts a recording in one file, to send it to somebody, with
  what `memveil doctor` says about this machine and a list of what is inside. The list is printed
  before the file is written. [How](recording.md#send-a-recording-to-somebody).
- **Anybody can build the released program again** and compare the bytes: `tools/reproduce`.
  [How](install.md#who-built-it).
- **For test frameworks:** `--junit FILE` writes each limit as a test case. There is a
  [GitHub Action](for-tools.md#in-github-actions) that downloads a release, checks it and records
  while a command runs, and a tool class for LISA in
  [contrib/lisa](https://github.com/mingulov/memveil/tree/main/contrib/lisa).
- **`--hooks FILE`** for `shared`, `record` and `doctor` gives other names of kernel functions, for
  a later kernel that renamed one. All checks of the kernel stay, and the recording says which
  names were used. [How](troubleshooting.md#a-kernel-renamed-a-function).
- **A disk table that was changed and put back** while recording is seen where the kernel measures
  these tables (dm-IMA): `DISKS` has a line `tables`, and JSON `table_loads_measured`.
- **Fewer calls are uncertain.** The time of a reading of the page tables is now that of the reads
  alone, without what is prepared for them, so fewer calls fall into it.
- **Two limits need no earlier recording and no change.** `--fail-if-stray SIZE` ends with 5
  when more shared memory is free or in use by programs, files, kernel objects or page
  tables: what a driver gave away without making it private first. `--fail-if-over SIZE`
  limits the whole total.
- `memveil shared --strict` ends with 4 also when the command failed, and names what is
  unknown. `shared --since` and `report --since` with two recordings that cannot be compared end
  with 4, not 2: 2 is for a wrong option or a recording that cannot be read.
- No control character of a recording, and no mark that turns text around, reaches the
  terminal: the text outputs show U+FFFD in their place, the JSON outputs an
  escape such as `\u202e`. Before, U+0080 to U+009F and the marks for text direction
  went through.
- **Every `--help` has one form**: usage, what the command is for, examples, options, what
  needs more words, the exit codes and one link. No line is longer than 78 characters.
  `record --help` has a table of all sources with what each records and needs.
- **The exit codes of all commands are in [one table](support.md#exit-codes)**, also in each
  man page. The man pages have EXAMPLES, EXIT STATUS, FILES and SEE ALSO.
- **Tab completes more**: the names of the sources after `--capability`, also after a comma,
  the values of `--format`, also after `=`, and directories where a directory is wanted.
- **[What is stable from 0.7.0 on](policy.md#what-is-stable-from-070-on)** is written down:
  `shared`, `record`, `report` and `doctor` with their options, the exit codes, the schemas
  and the names of the sources. `activity`, `dma-paths` and
  `writeback-delay` are experimental; `object-lifetimes` no longer is.
- A wrong time for `--duration` or `--after` of `shared` is answered like that of `record`:
  `--after: 1x is no duration; write 10, 10s, 2m or 1h`.
- **All verbs read their options in one way.** `--name value` and `--name=value` work for
  each, `--` ends the options, and `-h` or `--help` anywhere before it prints the help. An
  unknown option, a missing value, a value for an option that takes none, and an option
  given twice are refused with status 2, one message and a pointer to the help. Before,
  the last of two won, and `report` or `doctor` with a word that is not UTF-8 could end
  with status 1 and no message. The path of a recording can have any bytes; a new
  `--output` must be UTF-8.
- **A wrong number is told in one way**, with status 2: `--max-events-bytes takes a number
  from 131072 to 4294967296, not 1`. Before, `record` ended with status
  3 for this option and did not name it. No number can have a sign, also not `--bins`.
- **All messages have one form**: `memveil VERB: ` begins every line, the reason comes
  first, then `code:` and `fix:` on lines of their own. Names of types of the program,
  such as `DurationError(message=...)`, are gone.
- **When the kernel refuses a probe, the message says which one and why**: the source, the
  kernel function and the kernel's error, for example `dma-paths: the kernel refused to
  attach to dma_map_page_attrs: Invalid argument (os error 22)`. New code `attach-failed`.
  Before, it could be `dma attach failed` and nothing more.
- Paths in messages are whole. Before, a filter cut them, also in the advice: `mount -t
  tracefs nodev tracing` could not work.
- The codes `lifetimes_runtime_technology_not_bound` and
  `lifetimes_peer_topology_not_bound` are now `guest-not-supported` and
  `guest-signs-conflict`: all codes have hyphens.
- `record` ends with `saved in DIR; read it with: memveil report DIR` on stderr, and names
  each source that ran and saw nothing or could read nothing. Its lines on stdout did not
  change. When records came too late to be stored, it says so.
- A report says of a source without records that it `ran and saw nothing`, or `ran and
  stored nothing` when records were lost or nobody can tell. Before, it said that the
  source was not in the recording.
- A wrong duration or choice is answered with what is right: `--duration: 1x is no
  duration; write 10, 10s, 2m or 1h`, `--format takes one of text, json, not yaml`.
- `memveil -V` prints the version, and `memveil help WORD` ends with status 2 when there is
  no such command.
- `activity` and `doctor` say when standard output cannot be written.

### New names, for scripts that read the output of 0.6.1

| 0.6.1 | 0.7.0 |
| --- | --- |
| `--capability all` | `--capability io` |
| `doctor --json` | `doctor --format json` |
| `bounce_attempts`, `mapping_lifecycle`, as capability names | `attempt-trace`, `mapping-lifecycle` |
| `copy_bytes`, `sync_requests`, `pool_stats`, as capability names | `copy-actual`, `copy-actual.sync-requests`, `pool-stats` |
| `sharing-census`, `direct-map-census` | `census.sharing`, `census.direct-map` |
| `object-lineage`, `dma-virtio-paths` | `object-lifetimes`, `dma-paths` |
| `mapping-inventory-scan`, `egress-controls` | `mapping-inventory`, `exposure-context` |
| `egress control timeline`, in the text of a report | `exposure-context timeline` |
| `object.*`, `lc.*`, `cp.*`, in the evidence | `attempt-trace.*`, `mapping-lifecycle.*`, `copy-actual.*` |
| `copy_attribution`, `liveness.attempt_masking`, in the evidence | `copy-actual.attribution`, `attempt-trace.liveness-masking` |
| `doctor-v0.1.1.schema.json` | `doctor-v0.7.schema.json` |
| `sev_es`, `sev_snp`, `snp`, as guest types | `sev-es`, `sev-snp` |
| `sev-classic`, as guest type | `sev` |
| `ordinary`, `ordinary-linux` | `none` |
| `tdx-standalone` | `tdx` |
| `unverified`, as platform label | `unknown` |
| `ordinary:*` signals of `doctor` | `guest-none:*` |
| `hyperv-isolation:snp` | `hyperv-isolation:sev-snp` |
| `schema_version`, `engine_version` of a report | `format` and `format_version`, `program_version` |
| `capabilities` of a report, an object by name | a list of `name`, `status`, `reason` |
| `capabilities[].id` of `doctor` | `capabilities[].name` |
| `reason_code`, `reason` and `remedy` in `capabilities[]` of `doctor` | `reason`, `why` and `fix` |
| `loss_ratio_bps` `"0"` in the `verdict` of `session.json`, when nobody knows whether records were lost | `null` |
| `partial_unknown_loss` in the `verdict` of `session.json`, for a healthy recording without event records, such as one of `shared` | `complete` |
| `format` of `activity`, `activity-v1` | `memveil-activity`, with `format_version` |
| counts in the JSON of `activity`, numbers | strings |
| a counter such as `dax-devices` as a JSON key | `dax_devices` |
| `privilege.euid` of `doctor`, a number | a string |
| evidence `lifecycle.mv_*_misses` | `mapping-lifecycle.mv_*_misses` |
| `length` of a `sync_request`, `length_bytes` and `length_bytes_reason` of an `exposure_fact` | `bytes`, `bytes_reason` |
| `wire_generation` of a mapping | `generation` |
| `origin_source` of an object | `source_id` |
| `class` in `observations.object_counts` of a report | `object_class` |
| `verified-prefix` in `activity` | `checkpoint_prefix` |
| `program_version` of `memveil-0.6.1` | the number alone, `0.7.0` |
| a function `unknown` in JSON | `null` |
| evidence `attempt.loss_check` | `attempt-trace.loss-check` |

The names of metrics, such as `bounce_attempts`, did not change.

- `session.json` says when it was recorded (`recorded_at`, UTC), which sources were
  asked for and which ran (`sources`), the duration that was set
  (`capture.requested_duration_ns`, absent when a workload ended the recording) and
  always why it ended (`capture.end_reason`). The end reason of a checkpoint is
  `in_progress`, before `checkpoint`; a report of a recovered recording says
  `cut_off`.
- A recording with a repeated coverage row, a repeated evidence id, two epochs of
  one source or a fact outside the coverage of its source is refused. Before,
  `report` read it.
- One damaged record of `object-lifetimes` or `dma-paths` that ended before it
  started made the whole recording unreadable. It is refused now, and the recording
  says that its records are not complete.
- `report` and `activity` say when and by which version a recording was made:
  `recorded  2026-12-25 04:10:00 UTC by memveil 0.7.0`. JSON has `recorded_at` and
  `recorded_by`.
- The memory check of `doctor` counts the maps of the programs that it would
  load. Before, it counted only files named with an option, so it could not
  report too little memory.
- [Who built a file](install.md#who-built-it) can be checked without a GitHub
  login: the release has its attestation as a file, `memveil.attestation.json`.
- The archive also has the man pages and the shell completions. The packages keep
  examples and schemas in `/usr/share/memveil/examples` and
  `/usr/share/memveil/schemas`, beside `docs`, with every schema.
- `memveil shared` gives the total on AMD SEV and SEV-ES guests, and on Intel TDX when
  the kernel's own count (Linux 6.10 and later) is equal to it. **Nobody has tested
  this on a real guest of these types**: the screen says so. Please tell us what you see.
- Root needs neither `/dev/sev-guest` nor the `sev-guest` module any more: the type of
  an AMD guest comes from the kernel's own status word.
- The total works with `kernel.kptr_restrict=2`, and where the kernel does not take
  the probe: the same walk then reads `/proc/kcore`.
- `memveil shared` says [what the pages of `other` are](shared.md#what-the-other-pages-are):
  free memory, memory of processes, files, or in use by the kernel. Free memory that is
  still shared is a fault that the total alone does not show.
- `kernel image` counts the pages that are really shared, not the size of the section.
- `memveil shared` shows the highest use of the I/O bounce pool, and gives
  [advice about its size](shared.md#the-size-of-the-bounce-pool) when the use speaks clearly.
- Two new lines of `memveil shared`: `CRASH DUMP` when a crash would write the memory of
  the guest out, and `CONSOLE` when the host gets the kernel's messages.
- `doctor` and `record` ask the same questions: what only the loader refused before is now
  refused before anything starts, such as a kernel whose rule for the length of a copy is
  not known.
- `memveil shared` counts the requests for a buffer in the bounce pool that the kernel
  refused. The probe keeps the number only, not the device or the size.
- When the kernel has made more bounce pools (Linux 6.6 and newer add one when the first
  is full), all of them are counted. Before, the total was not split then.
- Where a compiler copy of a DMA function hides releases, the open mappings are withheld
  instead of called `at least`.
- A dm-crypt volume that was made by hand with `dmsetup` counts as encrypted: as root the
  table of the device decides, not its UUID.
- On a machine without memory encryption `memveil shared` records for 1 second instead of
  10, because the answer does not change with time, and no longer tells to run it in an
  SEV-SNP guest. `--duration` still sets another time.
- When the kernel makes a pool larger, `called from` says `the I/O bounce pool grew` or
  `a DMA pool grew`. Before, it named the kernel's worker, `process_one_work`. For memory
  of the DMA heap that is shared with the host (Linux 7.1 and later) it says `a program
  asked for it through /dev/dma_heap`.
- Type data of the kernel with kinds of records that are newer than MemVeil no longer
  stops `shared` and most of `record`: such records are passed over. Where their length
  is not known the reason is `btf-newer`, and the fix is to update MemVeil.
- No line of `memveil shared` is wider than 78 columns but for paths and commands.
- `memveil.spdx.json` has an address for each crate (`pkg:cargo/NAME@VERSION`) that
  scanners understand, and names the compiler and the linker of the kernel programs.
- The running kernel alone decides what can be recorded. `record` and
  `doctor` ask in one place, so `doctor` gives the reason that `record` would give.
- `object-lifetimes` also records in a guest that Hyper-V isolates. Before, it was refused
  there. Tested with VBS isolation.
- A recording says which hooks it used and that they were `checked on this running
  kernel` (`hooks.check` in the evidence).
- One missing function no longer stops everything. `--capability io` records each of
  the three ordinary sources that can run, names the others with the reason and exits
  with 0. A refusal of sources that were asked for by name ends with what works:
  `without copy-actual: --capability attempt-trace,mapping-lifecycle`. `doctor` says
  `ready` or `unavailable` by the same rule.
- `dma-paths` records without its virtio queues, its scatter-gather maps or its direct
  maps when this kernel lacks a function for them. `record`, `doctor` and the report
  then say what is not counted.
- The virtio queues are also recorded where virtio is a kernel module, as in Debian 12.
  The module must be loaded when the recording starts.
  Linux before 6.6 cannot trace the function that makes a queue: there a queue made
  while recording counts as one that was there before.
- The virtio queues of the network card and the disk are recorded in full. Before,
  `dma-paths` missed what drivers add as single buffers, as buffers that they mapped
  themselves, and what they get back with a context.
- With `attempt-trace` and `dma-paths` in one recording, the report says how many calls
  of each DMA function bounced. Before, the two were matched by time and size, and most
  calls of a busy guest stayed unknown.
- The recorder keeps up better: records are written in blocks of up to 64 KiB, each at
  most 100 ms old, and checkpoints come often in the first seconds, then every 10. In a test with more
  records than can be stored it stored between 1.6 and 13 times as many as 0.6.1. On a
  quiet guest it wakes up 40 times a second and not 380 times.
- While `record` records as root, the kernel ends other processes first when
  memory runs out (`oom_score_adj` -500).
- `record` and `shared` look at the place before they load anything: whether the
  directory can be made and kept private, 18 MiB of room, and enough memory under the
  memory limits of its cgroup and all above it. Before, a refusal came after seconds of
  loading, left an empty directory, and could say `output exists` for a FAT disk.
- A recording can be stored on NFS and other file systems that know only a plain rename.
- A recording that ends with an error says why, in words, in its last line and in
  `session.json`: `cannot write the event file: No space left on device (os error 28);
  what was recorded before is saved`. With a file size limit (`ulimit -f`) too: before,
  the signal of the limit killed the program without a word.
- **A recording has one end.** Every source stops at the same moment, and what is still
  in the buffers is stored and not thrown away. Before, the hooks were removed one after
  the other and the end was taken after that: on Linux 6.12 a recording of 5 seconds
  beside two busy processes had a window of 31 seconds and records of 5, so every rate
  taken from it was wrong, and the records of the end counted as lost. Because
  nothing is lost at the end any more, the rows about open mappings now have values in
  recordings of a busy machine.
- The hooks are removed when the recording is complete. A kernel that is slow to do it
  delays only the exit, and `record` says so.
- A recording of mappings and copies can be `complete`, so `--strict` works with them.
  Before, it was always `partial`: nothing showed that every probe had finished, and a
  loss of 0 was only a lower bound.
- Mappings that the kernel skipped for our probe are recorded by a second one, as copies
  are. On Linux 7.0 to 7.4 a busy guest with several readers lost up to one mapping in ten.
- Every successful mapping counts, also with more than 32,768 open at one time. The table
  for them gets its size from the bounce pool (up to 1,048,576), and `report` follows
  262,144. Before, the totals stopped at 32,768 and looked measured.
- The totals of `dma-paths` are there on a busy guest too. Before, a call whose end the
  kernel skipped took them all away. Now the numbers say `at least`, and how many calls
  have no result.
- When a hundredth or more of the traffic is missing, a line says how much is there:
  `4 of 100 bounces are in this recording`. The line about an early end has the size and
  the duration that was set: `stopped early: the size limit was reached with 1.0 GiB
  (1073741824 bytes), after 48.02 s of 60.00 s`.
- The percentiles of lifetimes are less than 13 % too high. Before, they could be
  twice too high.
- A page of `object-lifetimes` is `restore-failed` only when a call failed. Where the
  probes missed a call it is `unknown`.
- A recording that is killed keeps the sharing calls of `object-lifetimes` up to its last
  checkpoint. What is written only at the end (`dma-paths`, `mapping-inventory`,
  `exposure-context`) is named in the recovered report. Before, a killed recording read as
  if nothing had been shared.
- `record` reads the session back before it says `finalized`. Before, a guest that shared
  and returned the same page more than 4,096 times could give a recording that ended with
  exit 0 and that `report` refused for ever.
- A recording whose directory was moved, replaced or deleted ends after the second failed
  checkpoint and says why. Before, it went on to its end and was lost. One whose
  `events.ndjson` was changed by another program is no longer called finalized.
- Samples of the bounce pool go on to the end of a long recording: after each 4,096 of
  them the time between two doubles. Before, they stopped after 68 minutes unless the pool
  was nearly full.
- A recording goes on when its `ready` line cannot be written (a closed pipe, a full
  disk behind stdout), and says so. Before, `record` crashed.
- `report`, `activity` and `--since` read everything that `record` can write, up
  to 4 GiB. Before, the default was 1 GiB, and `activity` could not go beyond it.
- A directory is said to be no recording only when the files are missing. A disk that
  cannot be read is named as such.
- What a killed start leaves in `/sys/fs/bpf` is removed by the next recording of
  mappings or copies, one minute later at the earliest.
- `record --device` with `dma-paths`: a DMA call is no longer called `direct` when its
  bounce may be one that the filter left out.
- `dma-paths` finds the map of each unmap, so its report has open mappings and how long
  the others lived. Before, every mapping counted as still open. A mapping made before
  the recording stays unknown, and so does one of memory that is mapped twice.
- `doctor` and the recording name the DMA and virtio functions of the running kernel
  that are not recorded. Before, the names came from a list in the program.
- When the compiler made a second copy of a traced function, `doctor` and the report
  name it, and the numbers of that source say `at least`. `object-lifetimes` refuses,
  as before.
- A recording of less than 1.25 seconds with dead copy probes no longer reads
  complete when it has only unmaps or syncs.
- Without BTF the reason is `no BTF visible: the kernel was built without it, or
  this /sys is not the one of the host`. In a container it is often the second.
- Attempts are refused when the tracepoint has no readable id. Before, `record`
  made a recording that it called partial.

| Gone | Use instead |
| --- | --- |
| `--profile` of `record` and `doctor` | Nothing: the running kernel decides. `memveil doctor` says for each source what fits. A kernel whose hooks differ needs a changed program |
| `--profiles-dir` of `record` and `doctor` | Nothing: the hooks are fixed in the program |
| The profile documents (the directory `profiles`, `linux-x86_64-7.0-reference` and the others, the exposure catalog), the schema `profile-v0.1.3` and the page about them | [What the running kernel decides](support.md#what-the-running-kernel-decides) and the [lifecycle hooks](https://github.com/mingulov/memveil/blob/main/docs/dev/lifecycle-hooks.md#signatures) |
| The profile `linux-x86-64-dma-page-coherent` | Nothing: `dma-paths` does it by itself. Without virtio in the kernel or in a loaded module it records without the virtio queues |
| `profile` in the JSON of `doctor`, its lines `profile`, `profile-source` and `profile-sha256`, the status `unsupported` and the code `profile` | `capabilities` has the status, the reason and the code of each source |
| The codes `lifetimes_profile_not_admitted` and `dma_profile_not_admitted` | `lifetimes-not-available` and `dma-paths-not-available` |
| `profile_id` and `grade` (`validated`, `candidate`, `partial`) in recordings and reports, and `profile.decision` in the evidence | `hooks` of each capability, and `hooks.check` in the evidence |
| In reports: `region_state`, `task_context`, `known_shared_region_bytes`, `known_private_region_bytes`, `unknown_region_bytes` | Nothing: no recorder wrote the data for them. [`memveil shared`](shared.md) shows what is shared |
| In ordinary reports: `conversion_requests`, `conversion_failures`, the finding `CONVERSION_FAILED` | Nothing: only a conversion journal had the data |
| `attestation` in `session.json` and the JSON report, `attestation_declared` in the first-run JSON | Nothing: the value was always the same. Text and Markdown reports still say that MemVeil performs no attestation |
| In `session.json`: `baseline.region_observations`, `capabilities.region_state`, `capabilities.task_context`, and in `stop` `writers_settled`, `in_flight_at_close`, `late_submits_drained`, `submit_after_drain`; the event `marker` | Nothing: each had one possible value |
| In `session.json`: `product.build`, `environment.asserted_mode`, `baseline`, `capabilities.conversion_results`, `quality.baseline`, `driver` and `identity_status` of a device; `atomicity` of a sample; `namespace`, `expected_boundary`, `alias_unknown` and `reuse_unknown` of an object | Nothing: each had one possible value, or repeated another field |
| In an `exposure_fact`: `clock_domain`, `parent_operation_id`, `object_token_reason` | Nothing: all times are of the clock of the window, the others were never written |
| In events: `source.measurement`, `return_code` of a map result, `unit` and `allocator` of a pool sample, `scope` and `epoch` of a counter reading, `native_result_reason`; in `session.json`: `capture.mode` and the word `verified` of a capability | Nothing: each had one possible value, or repeated another field. `synthetic` says whether the data is made up, and a capability that ran is `partial` |
| In `session.json`: `capture.finalized` | `capture.end_reason`: any word but `in_progress` is a finished recording |
| In `session.json` and in `observations.sources` of a JSON report: `capability` and `phase` of a coverage row | `source_id` says both |
| In events: `offset_known` and `offset` of a `sync_request`, `channel` of a `gap`, `uncertainty` of an `observed_interval`, the word `request` of `semantics` | Nothing: the offset was never known, a gap is always of the detail records, and the time of a reading lies between the start and the end of its interval, also for `mapping-inventory` |
| In an `exposure_fact`: `offset`, and other numbers in `length_bytes` | `entries` (scatter/gather entries of a map or unmap call), `device_index`, `queue_index` and `queue_size` (a virtio queue), `uses` (calls that used a queue). `bytes` of a queue is `null` with the reason `no-length` |
| In an `exposure_fact`: `length_bytes` of `"0"` for a thing without a length, or one that the kernel hid | `bytes` is `null`, with `bytes_reason` `no-length` or `withheld`. A report shows `size=unknown (withheld)` |
| `stop.open_mappings` in `session.json` | The row `open_mappings` of a report. The two could disagree, because only the report knows which records can be missing |
| `wire_identity` of a `map_result` and an `unmap`; `generation` of `"0"` in an `exposure_fact` | `generation` is absent or `null` when there is none |
| `scope` of a baseline sample, `commitment` in the `integrity` of a JSON report, `commitment_verified` and `finalized` in the JSON of `activity` | Nothing: each had one possible value, or repeated another field |
| `start_time` and `end_time` of a baseline sample, `start` and `end` of the `observed_interval` of a fact | `start_ns` and `end_ns`. The start of a sharing call whose entry was not seen is `null`; it was `0` |
| The name in `product.version` (`memveil-0.6.1`) | `product.version` is the number alone (`0.7.0`), `product.name` the name |
| `dropped=` in the reason of `quality.detail` | Nothing: it was always 0. Records that found no room in the ring are `submit_fail=` |
| Recordings of earlier releases (sessions 0.1.7, 0.3.2 and 0.3.4, events 0.1.2 and 0.3.0) | One format, `0.7`, for every kind of recording. The refusal (exit 2) names the program that made the recording: read it with that version |
| Reports 0.1.4 and 0.4.0 | One report format, `0.7`; `observations` is there when the recording has exposure sources |
| In `session.json`: `capture.commitment.version`, `capture.commitment.algorithm`, `capture.integrity.algorithm`, `capture.copy_capability_binding`, `transition_result` in the kinds, and `version`, `clock` and `supplier` of `workload_boundary` | Nothing: each had one possible value. `capture.commitment` is now the digest itself and covers the whole session |
| `--capability conversion-observe` | Nothing: it never recorded anything. The name is unknown now (exit 2) |
| `--capability shared-buffers` (the life of each DMA-BUF), its two profiles `linux-7.0.14-x86-buffers-*`, the source `heap-dmabuf-objects` and the example `ordinary-buffers-synthetic` | Nothing: no other source names a DMA-BUF. On a confidential guest [`memveil shared`](shared.md) still counts shared memory. To read an old recording of this source, keep the program that made it |
| `--capability host-interfaces` (GHCB calls, TDX conversions and #VE records, Hyper-V VMBus channels), its options `--host-object` and `--host-profile`, its profiles `linux-7.0.14-x86-host-*`, its four sources and the example `tdx-interfaces` | Nothing: no other source records these calls. `memveil shared` and `doctor` still say on which platform they run. To read an old recording of this source, keep the program that made it |
| `--capability conversion-journal` (each call that shares memory or makes it private), its source `conversion-requests`, its page and its profiles `linux-7.0.14-x86-journal-*` | `--capability object-lifetimes` records the same calls, and [`memveil shared`](shared.md) gives the sum. To read an old recording of this source, keep the program that made it |
| `--journal-callers` | `memveil shared` names the function and the module that shared the memory |
| `--journal-profile` | Nothing: the running kernel decides |
| `--journal-object` | Nothing: the probes are inside the program |
| `--object`, `--lc-object` and `--cp-object` of `record` and `doctor`, and the reason code `object-missing` | Nothing: `memveil` loads only the probes that it was built with. Build the program to try a changed probe |
| `--exercise-sev-guest` | Nothing: it checked only the probes of the conversion journal |
| `observations.scope` of a report, `subject_id` and `address_namespace` of its `observations.sources` | Nothing: the scope had one value, the others follow from `source_id` |
| Session 0.2.0 and 0.3.3, event 0.2.0, report 0.2.0 | Format `0.7`, like every recording |
| The code `mixed-envelope-unsupported` | Nothing: only the conversion journal and `host-interfaces` could not record with other sources |
| The scripts in `examples/ordinary-storage-io/` | `memveil shared -- COMMAND`, or `record` and a [read with `dd iflag=direct`](recording.md#dma-calls-and-virtio-queues) |
| The targets for replay rate and recording overhead in [performance](https://github.com/mingulov/memveil/blob/main/docs/dev/performance.md) | Nothing: no job measured them. A report of 600,000 attempts in at most 60 seconds and 256 MiB is still tested |
| `report --policy`, policy files of versions 0.2.0 and 0.3.0, their schemas and page, `examples/policies/`, and `policy_results` in the JSON report | `memveil report --format json` with `jq -e`: [a limit on the JSON report](recording.md#set-a-limit-on-the-json-report) |
| Exit status 5 for a policy violation | The exit status of `jq -e`. 5 means now that a limit of `memveil shared` was passed |
| Report 0.3.0 and its schema | Report `0.7` |
| `report --format conversion-timing` | [`memveil shared`](shared.md) says how much was returned and how long it was open. Nothing replaces the duration of each call |
| `report --format virtio-hook-mix`, and its counts in `exposure.baseline_samples` | Nothing: a report still says how many calls each queue had and in which interval |
| `report --format source-quality` and `--source`, `--source-profile`, `--require-channels` | `observations.sources` in `report --format json` has the quality of each source |
| `compare`, with the roles, workload names and epochs that it asked for | `memveil report --since OLD NEW` [says what changed](everyday.md#compare-before-and-after-an-update), and `shared --since OLD` records and says it. For one number, two JSON reports and `jq` |
| `profile save` and `profile compare`, stored references, and the declared context (`--context`, `--vary`, `--completed-bytes`, `--input-class`) | Keep the directory of the earlier recording and give it to `--since`. Write your settings down yourself |
| `report --assessment`, and its JSON with `kind` `first-run-assessment` | `memveil report DIR` for a recording of `memveil shared`, and `memveil shared --from DIR` for any other: the same questions as one screen, with `--format json` too. The bytes copied each way are in `memveil report --format json` (`copy_original_to_bounce_bytes`, `copy_bounce_to_original_bytes`). What it said about the crash-dump and hibernation settings and about DAX is in the samples of that JSON (`observations`) |
| `--long-lived-after` of `report`, the findings `LONG_LIVED_ALLOCATION` and `LONG_LIVED_NOT_EVALUATED`, and the rows `mapping_lifetime_threshold_ns`, `mapping_lifetime_observed_births`, `mapping_lifetime_at_least_lower_count`, `mapping_lifetime_at_least_upper_count`, `mapping_lifetime_unresolved_count` and `mapping_extent_time_qualified_pairs` | The rows `oldest_open_mapping_age_ns` and `open_mappings` of every report with mappings. On a confidential guest `memveil shared` says what was not given back and who shared it |
| `--max-line-bytes` and `--max-session-bytes` of `report` | Nothing: a lower limit could only make a good recording unreadable. The limits themselves stay: 65536 bytes for a line, 16777216 for `session.json` |
| `top` | `record`, then `memveil report DIR`, or `memveil activity DIR` for when it was busy. Nothing replaces the numbers while a recording runs. `memveil shared` says what the host can read |
| The page about behavior profiles | [Compare two recordings](everyday.md#compare-before-and-after-an-update) |
| The kernel programs as files: `bpf/` in the archive, `/usr/lib/memveil/` in the packages | Nothing: `memveil` always used the copy inside it |
| `MANIFEST.json` and the licence directories `licenses/` | `BUILD.json`, and one file with every licence text: `THIRD-PARTY-LICENSES.txt` |
| The made-up examples `ordinary-dma-synthetic`, `observations-compare` and `copy-profile-050` | `examples/real-capture` and `examples/lifecycle-copy`, recorded on a kernel |

### What was tested

Development builds of 0.7.0, in December 2026. The [table in support](support.md#what-was-tested)
has each place and kernel.

- AMD SEV-SNP on AWS, on Ubuntu 24.04 and 26.04 and on AlmaLinux 9 with FIPS mode and SELinux. The
  shared total was the same as the count of a test module.
- Hyper-V with VBS isolation, on Fedora 44. The total was the same as an independent reader of the
  kernel's list, page for page.
- Every change: all probe programs load on seven kernels from 5.14 to 7.4, and on Linux 6.12 and
  7.4 the numbers equal the kernel's own counters and the count of a test driver.
- Once, a daily build of the kernel after 7.4: the same checks passed.

### Known limits of 0.7.0

- **Nobody has tested it on Azure, Intel TDX, AMD SEV or SEV-ES**, with more than 128 GiB or
  with several memory nodes. What the program does there comes from the source of the kernel and
  from made-up data.
- It believes the kernel of the guest. [What that means](support.md#trust-model).
- When many programs do I/O at once on Linux 7.0 to 7.4, the kernel skips the probe for some
  mappings. The report says how many, and `at least` before these numbers.
- A machine that is too fast loses records of single mappings and copies, and the report says how
  many. The totals of the bounce buffers stay right.
- Memory that the kernel maps as shared with `memremap()` can be missing from the total.

## 0.6.1 - Corrected disks and numbers, and Linux 7.3 and 7.4

This version corrects answers of 0.6.0 that were wrong, removes old formats and
commands, and was tested on the released Linux 7.3 and 7.4. Everyone who uses
0.6.0 should update: it calls some disks encrypted that are not, and some numbers
in its reports are too high or too low.

### What you must do

- **Look at your disks again:** run `sudo memveil shared`.
- **Make ordinary recordings again,** or keep the 0.6.0 program to read the old
  ones. See [which recordings still open](#which-recordings-still-open).
- **Save references again** that `profile save` made from an ordinary
  recording.
- **Compare numbers that you noted** with the table
  [below](#numbers-that-were-wrong).
- **Take removed commands and options out of scripts.** See
  [the list](#removed).
- **Change policy files of version 0.1.0** to 0.2.0.

0.6.0 told you to run `qualify` again after an update. That advice no longer
holds.

### Disks

- 0.6.0 listed every LUKS volume as `dm-crypt`. But one with the cipher
  `cipher_null` writes plain text, and a drive that encrypts itself does not use
  dm-crypt. Now only a volume with a real cipher is `dm-crypt`.
- Reading the cipher needs root. Without it the volume is `cipher not read` and
  `--strict` exits 4. `doctor` says `cipher_not_read` for swap.
- An XFS or ext4 volume that keeps its log, journal or real-time data on a second
  device is `not known`.
- `NOT DISKS` lists storage that the host or the network serves, such as
  virtiofs, 9p and NFS.
- More than 64 mounts are counted in full.
- `doctor` says `no_guest_encryption_observed` as soon as one swap area has no
  encryption. The reason `mixed` is gone.

### Numbers that were wrong

"New report" means: run `report` of 0.6.1 on the old recording, if it
[still opens](#which-recordings-still-open). If not, record again.

| What 0.6.0 showed | What to do |
| --- | --- |
| Mappings counted twice with `dma-paths` and `mapping-lifecycle` in one recording: `successful_allocations`, `mapped_bytes_total`, the maps of `activity` (0.4.0 to 0.6.0) | New report |
| Copies and mappings of one device as 0 or too low, when not all were linked to a device (0.1.0 to 0.6.0) | New report: the row has no value and says why |
| Sizes of scatter/gather operations in `dma-paths`: lists of more than 64 entries were cut, chained lists were wrong | Record again: the wrong size is in the recording |
| Which disks are encrypted | Record again as root. A new report says only `cipher not read` |
| A peak use of the bounce pool of 0 on Linux 7.3 and 7.4 | New report: it leaves the peak out as `untracked`, and `compare` does not use it. For the real peak, boot with `track_hiwater` in the `swiotlb=` option and record again |
| `copy_private_pool_bytes` on an ordinary machine with Linux 7.3 or 7.4, which has no private pool | New report: the row has no value. The wrong mark stays in the old recording |
| Sync attribution as complete although all syncs or unmaps were lost | New report: `partial`, and it names what is missing. To get the records, record again |
| `loss >=0.00%` in the verdict, although the recorder knew of lost records | New report: for example `loss at least 84.33%`, or `loss not known`. When the recorder could not count its loss, all its numbers say `at least` |
| `failed_allocations = 0`, and mapping, copy and sync numbers that were too low without a word, when the kernel had skipped probes (Linux 7.0 to 7.4) | New report: `at least` with the number of missing calls, and no value for failed allocations |
| Use counts of virtio queues of a network card, which were too low (a busy one could look idle) | Record again |
| `dma-paths` numbers of a sample as if they were all: above 65,536 records only a sample is kept | New report: `at least`, and `sample: 65536 of N records`. The other records count as lost in the verdict |

### Which recordings still open

- **Recordings of `memveil shared` still open,** and so do those of the
  conversion journal and of exposure sources, such as `dma-paths` or `census`.
- **Ordinary recordings of 0.5.0 and 0.6.0 must be made again.** These hold only
  `attempt-trace`, `mapping-lifecycle` or `copy-actual`. `report` and `top` refuse
  them with exit 2, and `shared --since` before it records. 0.6.0 is the last
  version that reads them.
- **References that `profile save` made from such a recording** must be saved
  again, from a new recording. `profile compare` refuses the old ones with exit 2
  and `invalid profile replay capture`.
- **0.6.0 may refuse any recording of 0.6.1,** for example with `commitment
  mismatch`, or because it does not know a value. Read them with 0.6.1.
- A recording without its integrity data is refused with exit 2 and a message
  that names what is missing. See [format compatibility](https://github.com/mingulov/memveil/blob/main/docs/dev/format-compatibility.md).

### Removed

| Gone | Use instead |
| --- | --- |
| `qualify`, `bind-profile` | Nothing: `record` checks the running kernel at every start. Files in `/var/lib/memveil/receipts` are not read; you can delete them. A profile file that `bind-profile` of 0.6.0 made still works with `--profile`. A recording with the grade `local-auto` is refused |
| `profile residence`, `profile cleanup`, and the `state_residence` key of `profile compare` | `memveil shared -- COMMAND` says what was not given back |
| `--bridge`, `LMB_NATIVE_LIB` | Nothing: the option only stored the hash of a file |
| `top --compact` | Nothing: it did nothing |
| Policy files 0.1.0 | Set `schema_version` to `0.2.0`. In `applies_to`, replace `"profile": "P"` with `"source_profiles": {"SOURCE": "P"}`, with one entry for each source that the policy requires or judges. |
| Files for `--lc-object` and `--cp-object` built for an older version | Files built for this version |
| The examples `examples/exposure/` and `examples/cleanup-050`, and two policies | `examples/policies/` has the ones that can give a result |

### Unknown is now said as unknown

- On an ordinary VM `shared` gives one clear answer: the host can read all of its
  memory. Where no hypervisor is reported it says `unknown`, because a VM can hide
  its hypervisor.
- A `sev` flag alone is no longer taken for an ordinary guest. On a CPU that is
  not from Intel, only root can tell the two apart.
- A size that cannot be read whole is unknown, and so is a total with it.
- The first line of a report says when the recording stopped early, for example at
  its size limit.
- A policy rule that is proved violated is now `violates`, and `--strict` exits
  5, also when another source gave no evidence. A profile that does not match
  makes its rules `inconclusive` and no longer refuses the whole report.

**For scripts:** `length_bytes` and `mapped_bytes` in `events.ndjson` can be
`null`, with a reason beside them. `activity` has the new JSON field `map_level`.
`loss_ratio_bps` in a report is `null` when the loss is not known; it was 0. The
JSON of the report, the assessment and `activity` has `end_reason`; `activity`
also has `at_least`. `report --assessment` has the new reasons
`no-memory-encryption` and `encryption-not-known`, and its
`block-io-protection` has the new counts `null-cipher` and `cipher-not-read`. A
count that is not known is left out, so `dm-crypt` can be missing. The
`observer_context` block, and the evidence rows `bridge.sha256` and `bridge.abi`,
are no longer written.

### More machines can record

- Kernels without time namespaces, machines with a very large `/proc/cpuinfo` or
  `/proc/iomem`, and kernels that keep the fields for `shared-buffers` at another
  place.
- A recording of `mapping-inventory` or `exposure-context` that was killed can be
  recovered with `report --allow-partial`.
- A refusal names what is missing and what to do, also when the disk is full
  (`no-space`), and an unknown command is named. `report` and `top` no longer
  advise to take over the ownership of a directory that is no recording, such as
  `/etc`.

### What was tested

- Linux 7.3 and 7.4 in local VMs, with a development build of 0.6.1. Attempts,
  unmaps, copies and syncs were the same as an independent count. In these runs at
  most 0.2% of the mapping records were missing, and exactly that number was
  reported as lost. See [the runs](https://github.com/mingulov/memveil/blob/main/docs/dev/oracles.md#linux-73-and-74).
- Every change is now checked on two kernels: the numbers of a report must equal
  the kernel's own counters.
- 0.6.1 was tested on AWS SEV-SNP, on Ubuntu 24.04 and on AlmaLinux 9 with FIPS mode
  and SELinux. The shared totals were the same as an independent count.
- 0.6.1 was not tested again on Hyper-V: the results there are of 0.6.0. The table
  in [support](support.md#what-was-tested) names the version for each test
  on AWS and elsewhere.

### Known limits of 0.6.1

The [limits of 0.6.0](#known-limits-of-060) still hold. These are new on the list,
not new in the program:

- Memory that the kernel maps as shared with `memremap()` can be missing from the
  total. Unused parts of the bounce pool still hold old data.
- When many programs do I/O at once on Linux 7.0 to 7.4, the kernel skips the
  probe for some mappings. In one test with six readers 11% were missing. The
  report then says `at least` before these numbers, and how many calls are missing.
- On some kernels, seen on 6.12, removing the probes takes time: half a minute
  beside busy processes, more than a minute beside very long system calls. The
  window of the recording is then longer than you asked, and numbers per second are
  too low. With `dma-paths` or `object-lifetimes` the window was about twice as long
  as asked on 7.4 too.
- In a test with 2 CPUs and a RAM disk the recorder kept up with about 10,000
  bounced requests a second. With a slower disk it can be far less. The report says
  what was lost.
- In a container with a tight memory limit, the kernel can end the recording, or
  another program there because of it. Leave [enough memory](recording.md#how-large-how-much-memory-how-fast) free.
- A recording cannot be written to NFS. Use a local directory for `--output`.

### Inside

All bounce-buffer hooks of a recording now start together. Unused code and pages
about earlier builds are gone. The
[changelog](https://github.com/mingulov/memveil/blob/main/CHANGELOG.md) has the
full list.

## 0.6.0 - What the host can read, on one screen

On an AMD SEV-SNP guest, one command now says how much memory the host can read,
what was shared while it recorded and not given back, and which code shared that:

```sh
sudo memveil shared
```

This is a full release with the limits named below, not a certificate.

### What is new

- **`memveil shared`** records for ten seconds, or while a command runs
  (`-- COMMAND`), and prints [one screen](shared.md). What is not certain is
  `unknown`, with the reason.
- **The total.** How much of its memory the guest shares, and where that is: the
  I/O bounce pool, the DMA pools, the kernel image, and the rest. On every
  system tested on AWS the total was the same as an independent count. See
  [what was tested](support.md#what-was-tested).
- **Who shared it.** The kernel function and module that called for memory which
  was shared during the recording and is still shared at its end. Memory shared
  earlier, for example at boot, is in the total without a name.
- **What came back late,** after the command had ended.
- **What changed.** `--since DIR` compares with an earlier recording of the same
  guest: platform, kernel, configuration, total and who shares.
- **Which disks have no dm-crypt,** so that the host can read their blocks.
- **One static program in every download.** The single file works alone:
  download it, `chmod +x`, run.
- **More kernels.** The running kernel is checked instead of its version, so
  distribution kernels with backports work. SEV-SNP guests no longer need a
  profile made for their kernel build.

### What changed for you

- **One archive.** `memveil-VERSION.tar.gz` is gone. Use
  `memveil-VERSION-linux-x86_64-musl.tar.gz`.
- **No glibc requirement.** The DEB and the RPM need no other package, and the
  program runs on any 64-bit x86 CPU. The RPM installs on Enterprise Linux 9 and
  newer.
- **Older captures are not read.** Session formats 0.1.1 to 0.1.5, 0.3.0 and
  0.3.1 are refused, which includes ordinary recordings of 0.4.0 and older. Use
  0.5.0 to read them, or record again. A recording made by 0.5.0 itself can be
  read, but it lacks most of what `--since` compares. 0.5.0 cannot read
  recordings of 0.6.0 that hold the new parts. See
  [format compatibility](https://github.com/mingulov/memveil/blob/main/docs/dev/format-compatibility.md).
- **Profiles of your own must be made again.** Profile formats 0.1.1 and 0.1.2 are
  refused. `bind-profile` of 0.5.0 and older wrote 0.1.1 for most profiles. Run
  `bind-profile` again, then `qualify`. Run `qualify` again after this upgrade in
  any case. 0.5.0 is the last release that reads the old formats. The shipped
  profiles need nothing.
- **A cut recording is refused.** `report` checks that no line was removed, cut or
  changed, and exits 2 if one was. `--allow-partial` no longer accepts a cut last
  line. It only recovers the checked part of a recording that never finished.
- **More is stored.** A recording of `memveil shared` holds names of kernel
  functions, the names of all loaded modules, the CPU family, the hypervisor, the
  RAM size in GiB, four kernel settings, the kinds of devices, and the mounted
  disks with their device names and filesystems. Page numbers are held in memory
  while recording and never stored. The command you run is never stored. See
  [privacy](privacy.md).
- **`--duration` counts from the `ready` line,** no longer from the start.
- **Scripts:** the assessment's `pool-occupancy` row has `in-use-bytes` instead of
  `used-bytes`. The doctor JSON has `profile.source` and `profile.profile_sha256`,
  and no longer `eligible_floor` and `floor_reason`.
- **Profiles:** a program reads `../profiles` only from a `bin/` directory whose
  profiles belong to its owner or to root. Otherwise it uses its built-in ones.
  `--profile` with a shipped id always means the shipped profile; name a file
  with a path.

### Known limits of 0.6.0

- The shared total needs AMD SEV-SNP outside Hyper-V. On Intel TDX and on
  Hyper-V confidential VMs, such as those of Azure, the program gives no total
  and says why.
- On AWS every system was tested with 4 GiB of memory, and Ubuntu 24.04 also with
  128 GiB. More than 128 GiB and several memory nodes (NUMA) were not tested on
  real hardware. 5-level page tables were tested with an emulated CPU only.
- There is no total when reading the page tables takes more than 30 seconds.
- Memory that is marked as shared only under another address than the kernel's
  direct map can be missing from the total.
- Memory shared before the recording, for example at boot, has no name.
- A name says where the call came from, not who wanted the memory.
- The end of a command is known to about 10 ms. What comes back in that time is
  counted apart.
- `--since` cannot tell two machines of the same type apart, and refuses when the
  RAM size differs.
- On Amazon Linux 2023 with kernel 6.1 the conversion journal takes about 9 s to
  start. `ready` says when it listens. `memveil shared` does not use it.
- While a recording runs, sharing one page took about 20 to 25 microseconds
  longer than the 290 to 330 it takes otherwise.
- When `memveil record` with `mapping-lifecycle` or `copy-actual` is killed while
  it loads, a directory `/sys/fs/bpf/memveil-*` can stay until you remove it or
  the guest restarts. `memveil shared` does not use it.
- `doctor` looks for `memveil` on your own PATH. `sudo` can use another one; then
  give the full path.
- As before, MemVeil trusts the guest kernel, cannot show what the host did read,
  and performs no attestation.

### Fixes

- The total covers the memory of large guests. Before, reading the page tables
  stopped at 32 GiB. The limit is now 16 TiB; the largest guest tested had
  128 GiB. When reading takes more than 30 seconds, there is no total.
- Memory outside RAM is no longer counted. When the kernel hides its memory map,
  there is no total; before, 1 GiB was reported as complete.
- An SEV-SNP guest on a kernel without the `sev/vmpl` file, such as Amazon Linux
  2023 with 6.1, is identified. A confidential guest on Hyper-V is no longer
  called `ordinary`; that was tested with made-up CPUID data only. See
  [guest identification](support.md#guest-identification).
- The conversion journal names the direct caller on kernels that unwind by frame
  pointers, such as Ubuntu's, or says `unresolved`.
- The journal counts its losses from its own counters, says how long it listened,
  and is called synthetic only when it is.
- Every recording prints `ready` once all its sources listen.
- `report` reads a journal recorded together with attempts, lifecycle or copies.
  `record` and `top` refuse the combinations that could not be read, before they
  record.
- `census`, `object-lifetimes`, `mapping-inventory` and `exposure-context` work in
  one recording.
- `host-interfaces` and `dma-paths` keep an even sample of the whole recording when
  there are too many records, not only the first ones.
- Some probes that 6.12 kernels refused now load there.
- A capture that has more evidence items than fit says how many were dropped.
- `gh attestation verify` works on all six release files, `SHA256SUMS` and the SBOM
  included.

The [changelog](https://github.com/mingulov/memveil/blob/main/CHANGELOG.md) has
the full list.

## 0.5.0 — Workload behavior profiles for Linux x86-64

This research preview lets you save and compare local workload references.
For a first experiment, download `memveil-0.5.0-linux-x86_64-musl.tar.gz`
and follow [the first-run guide](https://github.com/mingulov/memveil/blob/v0.5.0/docs/first-run.md).
Live collection on SNP, TDX and Hyper-V confidential VMs remains unqualified.
Start with "Compare an owned workload". You can save a
reusable local reference, compare an update, and see an actionable reason
instead of a misleading zero when the source or metric is missing. Specify
which quality channels matter independently of whole-report strict mode.

A first run needs no reference: [assess one local capture](first-run.md) to
see witnessed facts, unavailable evidence and results of any explicit rules.
A directional copy policy can flag retained guest-wide
bytes above a declared cap. The current native source remains partial, so
an under-limit live observation is inconclusive. Device selection applies
only to attempts. Where a marked capture includes qualified DMA-BUF pairs,
assessment can report a final release after completion. This evidence
concerns references and cannot establish page state.

Declare [experiment context](everyday.md#compare-before-and-after-an-update) for live profile
comparisons. Missing or contradictory labels and mixed synthetic/live
inputs withhold numerical changes. The separate `profile residence` view reports coverage-qualified byte-time,
completed episode durations, repeated acquisition and open lower bounds.
Only explicit synthetic state models currently qualify for that view.

The optional native completion receipt records a guest-clock interval and the
last recorder-loop observation, not a host-independent deadline. The bounded
region policy distinguishes an observed restoration, a still-open obligation,
a failed conversion, and uncertainty. All six positive/negative policy
examples are **synthetic**. An ordinary Linux file read can demonstrate
receipt handling and partial inventory without measuring private/shared state.
Version 0.5.0 preserves existing event versions.
The older immutable schemas and unmarked recording behavior stay unchanged.

## 0.4.0 — Linux x86-64 R&D preview

Start with the static musl tarball. It includes the executable, reference
profiles, schemas, examples and license notices, and needs neither a host
glibc loader nor installed Rust. GNU tar, Debian and RPM packages are also
available. Build provenance applies to the downloaded files, not hardware
or capture completeness.

0.4.0 adds guest-side observation channels and offline comparisons.
The ordinary hookless mapping and egress context sources can run without
root. Live DMA and confidential-guest collection are not qualified by
this release; the bundled DMA, DMA-BUF, and TDX cases are synthetic replay
examples. Exit 0 can contain partial observations; use `report --strict`
when completeness is required.

| What changed since 0.3.0 | What the observation can establish | What it cannot establish |
|---|---|---|
| DMA paths and shared buffers | Distinguish observed DMA operations, virtio queue use, buffer creation and release on a matching ordinary guest. Ambiguous overlapping allocation identities are withheld. | A visible queue is not proof of traffic. DMA-BUF identity is not proof of shared origin. |
| Census, inventory and context | Preserve measured pool, mapping and registered-device counts. Resample guest controls; keep missing reads, missed ticks and unmeasured sources explicit. | Zero registered DAX devices is not a DAX-support verdict. Point samples do not prove absence across the window. |
| Journal, object lifetimes and guest interfaces | On specifically admitted configurations record source-scoped request/result and lifecycle evidence; replay existing captures without a device. | An observed wrapper return or guest-reported mode is not evidence of host access, encryption or successful re-privatization. |
| Offline compare and policy | Bind each side to an explicit workload, role and epoch; evaluate a scoped policy over verified evidence. A close-scan fact can now bind without editing or resealing its timestamps. | A refused comparison has no numeric delta. Missing evidence is not policy compliance. |

- `memveil report --format json CAPTURE` on exposure captures now includes
  named measurements, source windows/quality, and retained fact and object
  counts in report schema 0.4.0. Missing samples are not converted to zero.

The 0.4.0 ordinary-Linux preview retains the earlier attempt,
mapping-lifecycle, copy and pool channels. The [support table](support.md)
distinguishes candidate paths, admission requirements and platform limits.
An older trace replay proves reader compatibility, not a new live run.

## Earlier releases

### What 0.3.0 contained

- Everything in the 0.2.0 bundle: SWIOTLB bounce-attempt capture,
  mapping lifetimes, executed copies, pool samples, offline
  report/top/doctor, source/runtime packaging.
- `record --capability census`: hookless existing-sharing sweep
  with an honest late-attach baseline; unknown classes stay
  omitted, never zeroed.
- `record --capability mapping-inventory`: hookless MMIO/DAX/PCI
  snapshot scan persisted as `exposure_fact` event lines.
- Truncated-tail recovery verdicts and session admission for
  determined members (sequence order, session window, budgets,
  identities); see the support envelope for the exact rules.

## Known issues (0.3.0)

> **What this RnD release is — and is not**
>
> MemVeil 0.3.0 is a research-and-development preview for
> explaining SWIOTLB bounce behaviour and guest-view sharing
> from inside an ordinary x86-64 Linux guest.
> - **Not qualified on confidential VMs.** Collection is not
>   qualified on AMD SEV-SNP, Intel TDX, or Hyper-V
>   confidential guests. One historical SEV-SNP run exists
>   (older binary); TDX has not been run.
>   Ordinary-Linux results do not transfer. MemVeil performs
>   **no attestation** and its output is not evidence about
>   what a host or hypervisor did or could read**.
> - **Exposure facts are point samples.** A census sweep or
>   mapping scan never proves absence over the capture
>   window, and guest-view inventory is never hardware
>   truth. Compared values refuse across differing windows,
>   profiles, or bounded scans.
> - **Attempts are not copies.** `bounce_attempts` counts
>   tries; only the copy channel reports bytes actually
>   copied. **Unmapping is not erasure or re-privatization.**
> - **Exit 0 does not mean a complete measurement.**
>   `record`, `report`, and `top` exit 0 for valid output
>   with *partial* evidence; see the 0.2.0 notes below
>   for the full partial-evidence discipline, which
>   still applies.
>
> The hardened 0.3.0 ordinary-Linux preview does not
> qualify confidential collection; a later release must
> earn real SNP I/O and owned conversion/reversion
> evidence for its exact packaged bytes.

## MemVeil 0.2.0 notes (history)

Status: **attempt/lifecycle/copy development preview**. The version names
development bytes and schema compatibility, not a qualified full release.
The [capability table](support.md#capabilities-by-mode) is the support
contract for shipping collection, offline analysis, and laboratory work.

The 0.2.0 line rebuilt the userspace in Rust: collection, CLI, and reporting
come from the Cargo workspace, the BPF loader is statically linked,
and the inspection objects are embedded in the binary. The 0.1.0
bundle notes below stay as the history of that prerelease.

## Known issues

> **What this RnD release is — and is not**
>
> MemVeil 0.2.0 is a research-and-development preview for
> explaining SWIOTLB bounce behaviour from inside an ordinary
> x86-64 Linux guest. It records bounce *attempts* (try-counts
> and requested bytes), mapping lifetimes, and executed bounce
> copies, and replays captures offline. Read this before relying
> on any number it prints:
>
> - **Not qualified on confidential VMs.** Collection is not
>   qualified on AMD SEV-SNP, Intel TDX, or Hyper-V confidential
>   guests. One historical SEV-SNP run exists (older binary);
>   TDX has not been run. Ordinary-Linux results do not transfer.
>   MemVeil performs **no attestation** and its output is **not evidence about what a host or hypervisor did or could read**, and not a verdict on guest confidentiality.
>   `doctor`'s guest line (e.g. `guest: snp`) is a kernel-reported
>   signal, not platform proof.
> - **Attempts are not copies, and inner success is not DMA
>   success.** `bounce_attempts` counts tries; only the copy
>   channel reports bytes actually copied. A successful inner
>   allocation can still be followed by outer DMA failure.
>   **Unmapping is not erasure or re-privatization**: an
>   unmap/release ends a mapping lifetime; it says nothing about
>   later accessibility of the underlying pages.
> - **Exit 0 does not mean a complete measurement.** `record`,
>   `report`, and `top` exit 0 for valid output with *partial*
>   evidence (live terminal quality is partial by design). Read
>   the `verdict:` line, or pass `--strict` in scripts (exit 4
>   unless the verdict is `complete`). Rows shown as
>   `unavailable`/`withheld` mean "not measured" — never zero.
>   "No findings" means no diagnostic fired, not that the
>   condition was absent.
> - **Only the exact tested artifact is tested.** Kernel-matrix
>   results name one binary by hash (see release notes); the
>   matrix ran bundle mode of the canonical binary, byte-identical
>   to the `.deb` install (all three package binaries share one
>   sha256). Rows not listed as PASS carry no verdict;
>   the T5 and T8 campaigns measured all 20 matrix
>   kernels on this build — 8 T5-admitted rows plus 12
>   T8 rows (see `evidence/matrix/` in the evidence
>   archive).
>   A machine-local `qualify` receipt records that a smoke
>   capture worked on one host; it is not release qualification
>   and does not hash the memveil executable — re-run `qualify`
>   after any reinstall. Pool samples cannot diagnose sustained
>   pressure, and saturation (~153k records/s, lower pre-6.7)
>   degrades to partial/unknown rather than blocking.
> - **Metadata only, with fingerprints.** Captures contain
>   allowlisted measurement metadata only — no payload bytes,
>   keys, PINs, content hashes, raw addresses, full command
>   lines, or environment dumps (the shipped collector also never
>   writes process names/ids; the format reserves a
>   never-rendered execution-context block for other producers —
>   check a foreign capture before sharing it). Captures *do*
>   contain a per-boot identifier, device PCI names, and
>   kernel/build hashes: share a capture like you would share a
>   `dmesg` — deliberately, not anonymously.
> - **Privilege.** Recording needs root in the initial user
>   namespace (BPF load + tracefs); there is no supported
>   capabilities-only mode. Replay (`report`, `top DIR`) and
>   passive `doctor` are unprivileged and make no network
>   connections. This is an RnD prerelease: verify downloads with
>   the signed `SHA256SUMS.txt`; build from source if you need a
>   stronger chain — signed release custody returns at 1.x.

**Exit 0 does not mean complete measurement. Read the `verdict:` line, or pass `--strict` in scripts.**

Finalized session 0.1.4 captures now bind and verify literal event bytes,
counts, kinds and contiguous sequences. Report 0.1.4 exposes verified
bytes/events. Finalized corruption returns 2 with or without partial mode.
Legacy input remains readable with unverified arithmetic and no complete
channels; normal mode returns 0 and strict mode returns 4. This source change
does not qualify older packaged artifacts. See [capture integrity](https://github.com/mingulov/memveil/blob/main/docs/dev/capture-integrity.md).

New captures allocate a synced 17 MiB finalization reserve and publish a durable
empty checkpoint before readiness, then checkpoint every 10 seconds or 1,000
committed events. With no final session, `report --allow-partial DIR` verifies
and reports only the checkpoint prefix, returning 4. Final evidence always wins;
a corrupt final session never falls back. SIGHUP stops orderly and a lost final
stdout summary preserves the durable capture's exit and reports its path on
stderr. Full-filesystem and hard-power-cut qualification remain open; these
source changes do not qualify older packages.

One canonical binary: the bundle, `.deb`, and `.rpm`
binaries are byte-identical (sha256
`6fa00bfba2bbff4aecd5b8185a6d736b7170f12fbe26754fd51b97750395275d`);
matrix ran bundle mode of it, byte-identical to the
`.deb` install (matrix mode + binary hash per row in
`evidence/matrix/*/artifacts.json` in the evidence archive;
retained-`.deb` install journey receipt privately retained).

## What this bundle contains

- `record`: SWIOTLB bounce-attempt capture, requested bytes, attach-anchored
  window/deadline, and readable default-pool capacity/used/high-water
  samples at start, on a best-effort 1 s cadence (4,096 routine,
  then pressurized-only up to 64), and close,
  plus opt-in mapping-lifecycle and copy-actual channels on the admitted
  profile. Admission checks profile bindings, bridge, and privilege.
  Attempts are not outer DMA successes or actual copies.
- `report`: offline text/JSON/Markdown analysis. Lifecycle, copy, and mapping
  reducers consume the shipped channels on the admitted profile; region and
  pool reducers work only when input supplies their evidence. Allocation
  occupancy and byte-time are distinct from sharing lifetime.
- `top DIR`: periodic summaries of finished-capture replay prefixes.
  `top --output` observes live with provisional prefixes; the final
  answer always equals a replay of the retained capture.
- Human reports expose captured kernel/profile/scope and exact window
  duration. Missing/conflicting provenance remains explicit; an unbound
  capture remains unbound. Full hashes stay available in session/JSON.
- Passive `doctor`, and source/runtime tarball packaging with licenses
  and manifests. The runtime tarball ships the binary, runtime closure,
  BPF objects, profiles, docs, and example; versioned schemas in
  `schemas/` and the standalone build/test wrappers stay in the
  source tree.

## Evidence scope

The release payload is asserted per package by the
packaging suites: the engine binary plus the three BPF
inspection objects of the `.deb`, the `.rpm`, and the
runtime tarball, with payload-manifest and SPDX checks
over each. In-payload license texts cover compliance;
no committed byte-pin manifest exists (the collected
manifest's shape stands in until requalification pins
release bytes). Each artifact's `MANIFEST.json` binds
its own verified bytes.

The `.deb` entry set is the kernel-matrix-tested one. The
matrix ran bundle mode of the sealed 0.2.0 build (seal
`08bdeaed2e8646c28b1a6dda760ae9071f603816ab8e219600cb465749b890c9`,
source `bdf641c36addc345f3fb6d8bf925059c6f1fa714`)
whose `/usr/bin/memveil` is sha256
`6fa00bfba2bbff4aecd5b8185a6d736b7170f12fbe26754fd51b97750395275d`.
The AWS SEV-SNP run installed the older 0.1.0 `.deb`
(`ae2d3c13...`, historical).
The sealed artifacts, all from the one seal:

| Artifact | sha256 | Size |
| --- | --- | --- |
| `memveil-0.2.0.tar.gz` | `1421538887f8fc7673b5edcb55c6633ff6febec6d21257a181fcab4cd20d863e` | 1826844 |
| `memveil_0.2.0-1_amd64.deb` | `45e0085508fa24b5b1033616ee64e4ef576b6aa05db766fe33bc75e5fd3f9d6e` | 1273512 |
| `memveil-0.2.0-1.fc44.x86_64.rpm` | `439a32ee2f2fa11ce0636f5eccba52fac6bde098871178513bfd4389f00df0b7` | 1385858 |
| `memveil-source.tar.gz` | `b8226ace8d843d3cc06c2a94a0f243f889f762b9d564d90ed8cfa3cfcdd52280` | 3375252 |
| `memveil.spdx.json` | `3e253dd3b88ac9a41c9c6e1f1c0b74e0b611ce94492ec5ff348aa3a1f0ccee86` | 213354 |
| `memveil.provenance.json` | `62139c3687c0ab3de4714577d025209822b69e37e2ad7007856c9af6df4e6c6e` | 1638 |
| `qualification.json` | `44df17ac0897b102f96265b1bce9faf840868dad75a34851e699c682ed4ea058` | 758 |
| `qualification-evidence.tar.gz` | `16d320ff6ad15d20fd9c1fc3b9f6dc9f2c21000109c218310f4de7b8036cc7fe` | 303131684 |
| `tested-payload.sha256` | `5dff6a1737eca7fa7e80b2a0260e48657fc9340271f60e021d422014159de99a` | 37696 |

These six hashes are re-verified by the T5 campaign's
pre-VM gates (6/6 match `candidate.json`) and the
release lists them in `SHA256SUMS.txt`, which covers only
those six. The three export rows verify differently:
`tested-payload.sha256` regenerates byte-for-byte from the
sealed candidate (`tools/kernel-matrix --export-tested`),
and `qualification.json` binds the two signed gate receipts
(signatures check against `signer.pub`) plus the evidence
archive hash and size; compare all three against the release
assets on download.
The T8 full-repeat campaign completed the full 20-row matrix,
so this prerelease carries the full export (table above):
`tested-payload.sha256` (312 entries over bundle, `.deb` and
`.rpm`), `qualification.json` binding both gate receipts, and
`qualification-evidence.tar.gz` with the 20 row receipts.
Earlier development receipts and CI successes apply to their recorded
revisions, binaries, BPF objects and environments. They are historical
evidence, not a final re-gate of every later candidate. Laboratory lifecycle,
copy and oracle lanes compare decoded probe records or synthetic translated
reports; see [oracles](https://github.com/mingulov/memveil/blob/main/docs/dev/oracles.md). Shipping lifecycle/copy qualification
comes from the shipped-record VM gates on the admitted profile, not from
these laboratory comparisons. Historical replay/performance and coexistence
experiments likewise do not establish current-candidate live overhead or
pairing support; see [performance](https://github.com/mingulov/memveil/blob/main/docs/dev/performance.md).

For a candidate, retain exact source and dependency revisions, source/runtime
archive hashes, manifest verification, observed toolchain, binary/BPF/profile
identities, commands, expected/actual results and cleanup. Compiler-free
offline replay is a packaging boundary; collection additionally needs its
exact bound profile/environment and independent live oracle. Source-export
builds may produce different BPF bytes and fail recorded bindings.
Do not silently rewrite a profile hash to make them admitted.

## Open release gates and limits

- Periodic pressure sampling, live summary, proven writer settlement,
  and their independent operational qualification remain open. The
  original lifecycle-qualified preview and full confidential first
  release are not complete.
- Confidential scope is one exact run, not a qualification: a
  single SEV-SNP guest run exists (AWS c6a.large, Ubuntu
  7.0.0-1014-aws) and no TDX guest was run. The confidential
  gates are incomplete, no attestation is performed, offline
  region analysis and ordinary-Linux conversion calls do not
  prove a confidential transition, and observations are not
  host-access verdicts.
- SEV-SNP guests are detected through the `vmpl` node
  (`/sys/devices/system/cpu/sev/vmpl` beside the sev-guest
  node), fixture-proven and live-proven on that AWS guest: doctor
  reports `sev-vmpl:0`, matching the kernel's "SNP running at VMPL0".
- Pool samples are best-effort reads (start, 1 s cadence with
  4,096 routine samples then pressurized-only persists up to 64,
  missed ticks skipped, close) and cannot alone diagnose
  sustained pressure. The sampler never resets high-water; equal values
  share an allocator lifetime only if no reset occurred. Dynamic pools
  are outside the reader's scope; see [privacy](privacy.md).
- Live terminal quality stays partial: a finalized capture and a
  quiet ring do not prove writer settlement. The wired close-out
  (detach, 100 ms settle, bounded drain, 100 confirmation polls,
  counter sample, finalize) stamps `stop` evidence with the 5,000 ms
  budget as a completeness threshold; live runs stay partial with
  `quiescence unproven` because no kernel protocol proves settlement.
  `record`, `report`, and `top` exit 0 for a finalized capture with
  that partial verdict; `--strict` exits 4 unless the verdict is
  `complete`.
- CPU targets and ELF linkage minima are compatibility prerequisites,
  not tests of every claimed platform. See [support](support.md).
- Sustained saturation drains about 153,000 records/s
  (3,118,447 records in 20.33 s on a 4-vCPU guest). A
  busy capture above the 1 GiB default needs
  `report --max-events-bytes` to replay.
- Rows that refuse, with their codes: 6.0 and 6.6 refuse
  lifecycle and copy (need 6.11); BTF-less kernels
  refuse lifecycle and copy (`btf-absent-config`);
  confidentiality lockdown refuses everything (T5 row
  receipts `evidence/matrix/6.0/receipt.json`,
  `evidence/matrix/6.6/receipt.json`,
  `evidence/matrix/6.12.114-nobtf/receipt.json`,
  `evidence/matrix/7.0.14-lockdown/receipt.json`).
- Saturated busy runs can stop at the 4,194,304-record
  cap with bytes below the 4 GiB cap, which the gate
  accepts as a filled budget (no T5 row stopped at the
  cap; 6.11 stopped there in the earlier 0.1.0 run).
  Main-window captures can lose a few map or copy events
  to BPF trampoline recursion; memveil counts them as
  `recursion_missed` and reports detail partial (T5 7.0
  row: map SHORT-COVERED, 73 events declared as loss —
  `evidence/matrix/7.0/receipt.json`). Attempt loss before 6.7 is a lower bound:
  the 6.0 and 6.6 rows report partial with the
  lower-bound label in detail and aggregate.
- The 6.18.0 kernel leaves read maps unmapped (640,
  384, and 1152 across 0.1.0 runs); the product reports
  them open with the kernel-left-open note and the
  oracle agrees on every channel. This is a
  [known kernel issue](https://github.com/mingulov/memveil/blob/main/docs/dev/kernel-issues.md), not capture
  loss. 6.18.0 was not re-run in T5.
- The aggregate attempt claim covers the attempt
  hook's attached interval, stated in the aggregate
  scope text; the busy path allows a 2 s oracle edge
  gap while the main path keeps 1 s, and rows whose
  oracle samples stall fail closed.
- `forced` mirrors the kernel's swiotlb force bit and is
  not a confidential-guest signal; see
  [privacy](privacy.md).
- The BTF-less row proves attempt counts only; bytes
  stay unproven (`evidence/matrix/6.12.114-nobtf/receipt.json`).
- Passive doctor can read `ready (load not checked)`
  while the memcg precheck reports `memcg-headroom`
  unknown; only `doctor --load-check` or a record proves
  the load fits. Detection-scenario contract: 12/12 legs
  green on 3 sealed-bytes runs, with formal row receipt
  privately retained (run `20261123T121047Z`,
  receipt
  `f4d4a677c98da9cfc8351f0af41e7d9b5af54299f04a612ac247635e11dba611`;
  judge 12/12, validate/rederive/`--verify-out` PASS).

## Compatibility

Product `0.2.0` is not a format version: session, event,
and report `0.1.4` remains the write format (`0.1.5` with a
nameless device filter; event `0.1.2` unchanged). Current output
versions are report `0.1.4` (`0.2.0` for journal captures),
session `0.1.4`/`0.1.5`, and event `0.1.2`. Readers accept frozen session `0.1.1`/`0.1.2`/`0.1.3`/`0.1.4`/`0.1.5`/`0.2.0` and event
`0.1.1`/`0.1.2`/`0.2.0`. Reports are output only; there is no report-input reader.
Retained report schemas are reference contracts. Doctor emits `0.1.1`,
profiles accept `0.1.1`/`0.1.2`, and receipts remain `0.1.0`.

Session/report `0.1.4` implement integrity with event `0.1.2`
unchanged. Session/event/report `0.2.0` are the conversion
request/result journal line: readable, not produced (no admitted
journal profile). The hardened 0.2.0-era ordinary-Linux
preview did not qualify confidential collection; the 0.3.0
section above carries the current claim.
(The broader 0.3.0 security milestone named here at the time
was later rescoped: 0.3.0 ships census/mapping-inventory, and
the security families moved to the 0.4.0 backlog.)

Normal successful `record`, `report` and `top` output returns 0 even with
partial evidence; `--strict` returns 4 unless complete. Current legacy tail
recovery follows that rule, while unfinalized checkpoint recovery
always returns 4. Corrupt finalized integrity input returns 2 even
with the partial flag. Full current and planned reader rules live in
[format compatibility](https://github.com/mingulov/memveil/blob/main/docs/dev/format-compatibility.md) and the
[integrity exit table](https://github.com/mingulov/memveil/blob/main/docs/dev/capture-integrity.md#reader-and-report-behavior).
Captures replay offline without the recording host or native bridge. Current
legacy data has no integrity verification; arithmetic is not authenticity.

## Support

RnD prerelease; supported until the next 0.x; report
issues with your `memveil version` output plus the seal
ID above.
