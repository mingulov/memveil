<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Changelog

## Unreleased

Dependencies:

- Rust 1.101.0, `nightly-2026-06-25` for the kernel programs, `aya` 0.16.0, `aya-obj`
  0.6.0, `aya-ebpf` 0.3.0, `crc32fast` 1.5.6, `miniz_oxide` 0.9.1, `cargo-deny` 0.22.3.
  `aya` keeps its probes of kernel features to itself now: `src/bpf/module.rs` offers the
  type data of a program whole and, when refused, without the newer kinds.

Disks:

- `exposure-context` reads the disks at the start and at the end. The names and the counts
  are those of the end; the sample `block-stack-count-baseline` has the counts of the start.

`doctor`:

- The page and the exit code answer for `shared`, asked through the selections of `shared`
  and the admission of the recorder. The words are in `src/cli/doctor_page.rs`.
- The recorder and `doctor` read the symbols, the types and the list of traceable functions
  once for each run, and search them once for each source.
- Root of a user namespace counts as without the right to load programs.

`shared`:

- The opening sweep has a total by the rule of the closing one
  (`shared_total::total_at_start`), and `sharing::by_driver` sums the calls by module. JSON:
  `shared_at_start`, `by_driver`, `gave_back`.
- Limits are in `src/cli/limits.rs` and judge the recording, not the screen.
  `analysis::bounds` has what is certain and what is possible. JSON: `checks`.
- `--fail-if-stray` and `--fail-if-over`: `shared_total::stray` has the kinds.
- `tools/vm-numbers` checks the numbers of two test drivers and the exit code of each limit.

Help and man pages:

- `Verb` has the parts of a help text (`src/cli/options.rs`); a test holds width, length and
  the link. The sources are one table, `SOURCE_WORDS` in `src/model/exposure.rs`.
- `scripts/gen-completions.py` needs `--binary` and reads all from the help; it has no list of
  its own. `scripts/gen-man.py` sorts the help under the headings of man.
- The table of the exit codes in docs/support.md equals that of each man page (a test).

Reports:

- `--strict` judges the sources that were asked for and names what is missing.
- `record --strict` with `copy-actual` alone is refused with exit 2.
- `record --device` without a match names the devices that it saw (`filter.devices_seen`).
- `report --since` has a block `TRAFFIC`.
- Metric rows of the JSON report have `at_least`; the schema requires it.
- The text report cuts the lists of exposure facts, objects and samples after 20 rows of a source.

Formats:

- One schema file for each format; a test changes every field and asks the schema
  and the parser. The report schema gets `sum`, `recorded_at`, `recorded_by` and 13
  counters that reports already had. The reader refuses an exposure fact whose
  `source.hook` is no scan or hook, and an unassigned mapping that has an id.
- The oracle of the fuzz test computes the commitment from its own list of the fields.
  The two scripts in `examples/ordinary-observations` read the new format.
- One word for each source and guest type, from one table and one enum
  (`src/model/exposure.rs`, `src/model/guest.rs`). Report and doctor JSON share a
  head; their schemas are open to new fields.
- The doctor schema is `doctor-v0.7.schema.json`. The evidence names that begin with
  a source have hyphens: `attempt-trace.liveness-masking`, `dma-paths.not-recorded`,
  `copy-actual.unknown-layout`. `lifecycle.mv_*_misses` are
  `mapping-lifecycle.mv_*_misses`, and `attempt.loss_check` is `attempt-trace.loss-check`.
- One session, event and report format, `0.7`. The commitment covers the whole
  session. Another format is refused with the name of the program that made it.
- Fields and words that could hold only one value are out of recordings and
  reports. Queue events without a queue are named in the evidence.
- Also out: `source.measurement`, `capture.mode`, the return code of a map result,
  the unit and allocator of a pool sample, the scope and epoch of a counter
  reading, and `native_result_reason`. A capability is `partial` or
  `unavailable`. `stop.drain_completed` is required.
- Also out: `capture.finalized` (see `end_reason`), the offset of a sync request,
  `channel` of a gap, `uncertainty` of an interval, and `capability`, `phase`,
  `subject_id` and `address_namespace` of a coverage row: they follow from its
  `source_id`. The last two leave the report too. `product.version` is the number alone.
- `wire_generation` of a mapping is `generation`, and `wire_identity` is gone.
  A mapping without a generation has null, never 0, and the reader refuses a mapping
  ID that names another generation.
- The reader refuses what the recorder never writes: a null device filter, `matched`
  beside a device, a quality channel without `evidence_refs`, a pool peak that is null,
  0 or below the use, and `no-length` for a fact that has a length.
- In `exposure.sharing` the entry of a call and a function that are not known are null
  (they were `0` and `unknown`), and each range has a `sharer` (it could be null).
  `observations.scope` of a report is gone: it had one value.
- `exposure.sharing` has `returned_before`: who gave back pages without a share seen. It adds
  up to `returned_unseen_pages` and `failed_unseen_pages`. A new program, `mv_lt_enc_name`,
  reads the call stacks; a kernel that refuses it leaves the recording complete.
- Facts have no `offset`. The numbers of a DMA call or a queue have their own keys:
  `entries`, `device_index`, `queue_index`, `queue_size` and `uses`.
- The length of a fact and of a sync request is `bytes`, like that of a copy. A fact
  without a known length has `bytes: null` and one of five reasons in `bytes_reason`.
  Its `generation` is there only with an `object_token`.
- Each thing is said once: no `stop.open_mappings` (the report counts them), no `scope`
  of a baseline sample, no `commitment` in the integrity of a report. The JSON of
  `activity` has no `commitment_verified` and no `finalized`. A function that is not known is null everywhere.
- The reader refuses a session that does not agree with itself: a capability of a source
  that did not run, a `platform_cell` that is not the guest type, and an object whose
  class its source cannot have.
- The JSON of `memveil shared` is `memveil-shared` 0.7: facts are an object by id, and it
  has a schema, `shared-v0.7.schema.json`. All JSON of a recording has `duration_ns`.
- The JSON of `shared` always has the fact `swap`; the schema requires it.
- `workload_boundary.receipt` has `exit_status` and `signal`, both null when nobody said
  them. The line on stdin of `--observe-after-ms` can end in ` exit N` or ` signal N`.
- All times end in `_ns`. A lifetime call without a seen entry has `start_ns: null`.
- A mapping scan that could not run says `visited: 0`; it was 4.
- A session has its time of day, its sources, the duration that was set and always
  an end reason. A repeated coverage row or evidence id, a second epoch of a source
  and a fact without coverage are refused. `report` and `activity` show when and by what it was recorded.

Text of a recording:

- One function names the characters that no output may show as they are, for text,
  markdown, JSON and stderr. A test puts each into each text field of six recordings.

Command line:

- One parser (`src/cli/options.rs`) reads the options of all verbs from a table for each
  verb; the help lists them from the same table. Eight parsers went. `tests/options.rs`
  tries the same mistakes on every verb.
- One module prints every message (`src/say.rs`). The filter that cut paths out of
  messages is gone.
- What the kernel refuses is data with its error number (`src/bpf/refusal.rs`), not a text
  that other code took apart again. One type attaches the programs of all sources
  (`src/bpf/link.rs`).
- A test searches the sources for texts that show a value in the form of the source.

Recording:

- A device-mapper UUID is one of kpartx only as `part`, a number and `-`; any other name
  that begins with `part` is `unknown_mapper_type`.
- All sources end at one moment: the gates close, `src/bpf/wait.rs` waits for the
  running programs (an update of a map of maps), the rest of the buffers is stored for
  up to 5 s and the hooks go last. The skipped runs are read once. `detach_ns` in the
  evidence is `close_ns`.
- `mv_map_again`, a second exit program on `swiotlb_tbl_map_single`, records the mappings
  that the kernel skipped for `mv_map_result`. The claim table of the copies moved to
  `crates/ebpf/src/fallback.rs`; both use it.
- A flag of the lifecycle programs (`mv_map_fb`) says that a mapping failed and its
  release may be missing. Without it a detail loss of 0 is exact, and recordings of
  mappings can be complete.
- The table of open mappings gets its size from the bounce pool. A mapping without room
  in it counts in the totals; before, it was left out.
- `tools/vm-numbers` compares the rows about open mappings with a recount of the records,
  and has a case with six readers of one disk.
- The lifetime histogram has 8 steps for each power of two (`src/analysis/metrics.rs`).
- Sharing calls are stored at each checkpoint, and a checkpoint names what only the end
  writes (`sources.saved_at_end`, `exposure.objects_left_out`). The recorder parses its
  session before it publishes it, and leaves out the list of objects when that is too long.
- Two failed checkpoints in a row end a recording. The size of `events.ndjson` is
  compared at each checkpoint and at the end.
- The time between two pool samples doubles after each 4,096 of them, in place of a
  limit and 64 samples of a full pool after it.
- `dma-paths` no longer loses records that arrive while it waits for running calls, and
  reads the whole buffer at the end. Before, it read at most 10,000 records.
- The check for tracefs uses the rights that the program has, not those of the
  real user: capabilities without root are enough.
- The two scans of the guest (mappings, and swap, dump, hibernation and modules)
  build their facts directly, without a text and its reader between them.
- `record` starts once. Before, it started itself a second time to
  block the stop signals.
- `stop.open_mappings` counts one level: bounce allocations when their channel ran,
  else DMA calls.
- One function judges each source on the running kernel, for `record` and
  `doctor`.
- The total on Hyper-V comes from `hv_list_enc` of the kernel, walked with offsets from
  BTF through the probe or `/proc/kcore`; classes `vmbus-*` in the census sample.
- A `network-bytes` sample of `exposure-context`: sums of `rx_bytes` and `tx_bytes` of
  the interfaces with a device. No name of an interface is stored.
- `object-lifetimes` accepts guests that Hyper-V states to be isolated, and
  attempts need the id of the tracepoint.
- `all` records the sources that can run; a refusal names the request that works.
- The virtio queues, scatter-gather maps and direct maps of `dma-paths` are parts: a
  missing one is named and the rest records.
- The queue programs of `dma-paths` attach to the loaded module that has the virtio
  functions, with its own type data. `tools/vm-probe-load` proves it on Debian 12.
- A second copy of a traced function is named, and its numbers are lower bounds.
- Without any copy record all unmaps and syncs count for the check of silent hooks.
- The help of `shared` links its page on the web.
- The memory check of `doctor` counts the maps of the built-in programs.

The shared total:

- AMD SEV and SEV-ES guests, and Intel TDX guests where the kernel's own count is
  equal. The platform labels `sev` and `sev-es` are new.
- The type of an AMD guest is read from the kernel's `sev_status`, as root.
- `/proc/kcore` is the second way to the page tables, with the same walk.
- The kernel image's decrypted section is walked in its own mapping.
- The pages of `other` are counted by kind, from `/proc/kpageflags`.

Files of a release:

- `memveil.attestation.json` shows who built a file, without a login.
- The archive, the DEB and the RPM hold the same pages, examples, schemas, man pages
  and completions. Examples and schemas are beside `docs` in all three.
- The SBOM has a `pkg:cargo` address for each crate and names the eBPF compiler and
  linker.
- For contributors: `scripts/package.py` makes all files. It replaces four scripts and
  three crates.

Removed:

- `--profile`, `--profiles-dir`, the profile documents, their schema and page. The
  hooks are one table in the program; `profile_id` and `grade` are gone from
  recordings, reports and `doctor`.
- The options `--object`, `--lc-object` and `--cp-object`, the reason code
  `object-missing`, and the comparison of a program file's hash and ring size
  with a profile.
- The kernel programs as files for inspection, `MANIFEST.json` and `licenses/` in
  the packages.
- The source `shared-buffers` (DMA-BUF lifetimes): its probes, profiles, example
  and the question `dma-buf-handoff`.
- The source `host-interfaces` (TDX, Hyper-V VMBus, GHCB): its probes, options,
  profiles and example, and the object classes `buffer` and `channel`.
- The conversion journal (`conversion-journal`): its probes, options, profiles and
  file formats. `object-lifetimes` and `memveil shared` stay.
- A recording of one of these three sources is refused with the version that
  made it and can read it.
- `report --policy` with policy files, their schemas and examples, report 0.3.0,
  exit status 5, and `report --format conversion-timing`, `virtio-hook-mix` and
  `source-quality`.
- The commands `compare` and `profile`, stored references and declared context.
  `report --since` and `shared --since` stay.
- `report --assessment` and its JSON. `report` prints the screen of `shared` for a
  recording of `shared`, and `report --metrics` the metrics of any recording.
- `--long-lived-after`, `--max-line-bytes` and `--max-session-bytes` of `report`, two
  findings and six rows about mapping lifetimes.
- The command `top`, and with it the display filter `--device` of the renderers.
- The made-up examples. `real-capture` and `lifecycle-copy` stay.
- The example scripts in `examples/ordinary-storage-io/`.
- The targets for replay rate and recording overhead in `docs/performance.md`:
  nothing measured them.
- Fields, metrics and words that no recorder wrote or that had one possible value.
  The [release notes](docs/release-notes.md) list them.
- For contributors: `tools/test`, `tools/kernel-matrix`, `tools/emit-elf-fixtures`,
  `emit-btf-fixtures`, `emit-scan-fixtures`, `emit-journal-contracts`,
  `probe-inventory` and the AddressSanitizer lane. `CONTRIBUTING.md` has the
  commands that CI runs.

Inside:

- CI does not turn red without a fault: its test kernels stay in the archive, a
  new advisory only warns in a pull request, package lists of other vendors are
  not read, and downloads are tried again. Every lock file is checked, and only
  listed crates may have a build script.
- The eBPF programs load also when a newer compiler builds them, and a virtio queue
  whose creation ends with an error pointer counts as failed.
- On every change CI compares the numbers of `memveil shared` with a kernel module
  that shares memory itself, on two kernels, and checks how many probe programs
  load on RHEL 9 and 10 kernels, 6.1 and 7.4 too.

## 0.6.1

The [release notes](docs/release-notes.md) say what to do for each point that
needs it.

Disks and storage:

- `shared`, `report --assessment` and `doctor` ask the kernel for the cipher of a
  dm-crypt volume; `cipher_null` and drives that encrypt themselves are not
  listed as `dm-crypt`.
- Without root the cipher is `cipher not read`; `--strict` exits 4.
- `NOT DISKS` names filesystems served by the host or the network.
- An XFS or ext4 volume with a second device for its log, journal or real-time
  data is `not known`.
- More than 64 mounts are counted in full; a recording keeps up to 64 names of
  each kind.
- `doctor`: one swap area without encryption gives
  `no_guest_encryption_observed`; the reason `mixed` is gone.

Machines without memory encryption:

- `shared` and `report --assessment` give one answer there, with the reason
  `no-memory-encryption`. Without a reported hypervisor it is `unknown`, with the
  reason `encryption-not-known` where only the page tables could tell.
- A `sev` flag alone is `unknown` in `doctor`, not an ordinary guest.
- No `copy_private_pool_bytes` on a machine without private memory.

Numbers:

- Mapping totals count bounce allocations once when `dma-paths` and
  `mapping-lifecycle` are recorded together. `activity` has `map_level`.
- Copy and mapping rows of one device have no value when the recording did not
  link every record to a device.
- A bounce pool peak of 0, or below the use, is `untracked`. The
  `sharing-census` source of a full recording is then `partial`.
- `dma-paths` reads scatter/gather lists whole. A size that it cannot read is
  `null` with `length_bytes_reason` or `mapped_bytes_reason`.
- The live and peak mapping rows no longer lose their value because of a DMA
  release or a failed allocation.
- The verdict line has the known part of the loss, `loss at least 84.33%`, or
  `loss not known`; it was `loss >=0.00%`. `loss_ratio_bps` in a report is then
  `null`.
- Mapping, copy and sync rows say `at least` and how many calls are missing when
  the kernel skipped probes. Failed allocations then have no value.
- The first line of a report says when a recording stopped early. The JSON of the
  report, the assessment and `activity` has `end_reason`; `activity` has
  `at_least`.
- More than 65,536 DMA records are called a sample, with the kernel's own count of
  all calls when the recording has it.
- An untracked pool peak is left out of the census sample too: the report prints
  `untracked` and `compare` does not use it.
- The text of the mapping source counts the records of the bounce-buffer hooks
  only. The detail reason says `copies missing` where that is why no loss count
  is given.

Recording:

- All bounce-buffer hooks start together, and the window starts at the last one.
  A relation with a kind of record missing after a loss is `partial`.
- `shared-buffers` and `dma-paths` find kernel structure members in the type data
  of the running kernel and name what is missing.
- Kernels without time namespaces and `/proc/cpuinfo` or `/proc/iomem` above
  1 MiB work. `/sys/kernel/tracing` is tried before debugfs.
- Copy records of 48 bytes are not read; a record of a wrong size counts as
  `malformed`. Files for `--lc-object` and `--cp-object` must declare the maps of
  this version.
- Killed recordings of `mapping-inventory` and `exposure-context` can be
  recovered with `report --allow-partial`.

Formats:

- One ordinary format: session 0.1.7 with event 0.1.2. Session 0.1.6 and event
  0.1.1 are refused; 0.6.0 reads them.
- A recording without its metadata commitment, `quality.correlation.relations`
  or `stop.checkpoint_failures` is refused, with the name of what is missing.
- In a recording with a journal or exposure sources, a line in the version of an
  ordinary recording is refused.
- Exposure policy 0.1.0 is refused; 0.2.0 names one profile for each source.
- A profile that does not match makes the rules over that source `inconclusive`,
  or `unavailable` when a required source is missing too, and no longer refuses
  the report.
- A source without evidence no longer hides a proved policy violation.
- The event format has no `observer_context`, exposure facts no `importer-ref`,
  and the report schemas no `legacy_unverified`. Recordings have no
  `bridge.sha256` and `bridge.abi` rows; finished ones with them still open. The
  profile schema has `runtime_binding`.

Removed:

- `qualify`, `bind-profile` and receipts; a recording with the grade
  `local-auto` is refused.
- `profile residence`, `profile cleanup`, the state residence lines and the
  `state_residence` key of `profile compare`.
- `--bridge`, `LMB_NATIVE_LIB` and `top --compact`.
- `examples/cleanup-050`, `examples/exposure/`, and the closed-scope and
  lifecycle-boundary policies.
- The pages on the security walkthrough, the review backlog, running beside other
  observers, keeping test evidence and the recipe for one test kernel; the run
  logs of the exposure examples and the frozen 0.3.0 test cells file.

Messages:

- An unknown command is named before the usage text.
- `shared --output` refuses with `code:` and `fix:` lines, and says first what
  stops every recording, such as a directory on a network share.
- A full disk is refused with the code `no-space` and a fix.
- Root of a container is told that it needs root outside of it, not `sudo`.
- `report` and `top` never advise to take over a directory; paths are printed
  whole.
- Refusals say what is missing instead of naming kernel releases or libbpf. Where
  virtio is not built into the kernel they say so, and name the DMA profile for
  page and coherent mappings.
- `record` and `doctor` say what to change when a named profile does not take the
  request. `record --capability conversion-observe` prints its code.
- `compare`, `profile save` and `profile compare` name a missing metadata
  commitment as `report` does.
- The advice for a policy of another version starts with the version.
- [troubleshooting](docs/troubleshooting.md#codes) lists every refusal code.

Tests, pages and packages:

- Tested on Linux 7.3 and 7.4 in local VMs. CI compares the numbers of a report
  with the kernel's own counters on two kernels.
- The pages name two more limits: memory shared through `memremap()`, and old
  data in unused slots of the bounce pool.
- The pages for downloading start with a way that needs no account.
- Every link in the quickstart page of the archive works.

## 0.6.0

`sudo memveil shared` answers on one screen what memory the host can read, what
was given back or came back late, and what is not known, with the reason. `--
COMMAND` records while a command runs, as the user who called `sudo`; its words
are never stored. `--strict` exits 4 when a line is unknown. Memory that comes
back just as the command ends does not hide what comes back late. If the recorder
is killed, the screen names a command that reads what is left. See
[what the host can read](docs/shared.md). `doctor` names it as the next step.

The assessment opens with `shared-with-host`: how much mapped memory an AMD
SEV-SNP guest shares with the host at the end of a recording with `census`, or
the reason there is no total. It splits the total into the I/O bounce pool, the
DMA pools, the kernel image's decrypted section and the rest, or says why it
does not. Other guests are not supported there yet.
A complete sweep of `/proc/iomem` without a known device label is now a zero in
`mmio-extents`; a masked or empty file stays unknown.
See [first run](docs/first-run.md).

Recordings with `object-lifetimes` keep an exact account of memory shared and
returned: a return can cover part of a share or several shares. The assessment
of an SEV-SNP recording adds `not-given-back`, `given-back`, `given-back-late`
and `page-table-check`, which compares the calls with the page tables when
`census` is recorded too. It replaces a check that counted calls and could
report a difference where there was none. Any gap in the evidence makes a row
`unknown` with the reason. Page numbers stay in memory and are never stored.
A failed return counts also when the memory was shared before the recording, and
numbers that a failed return makes a lower bound end in `-at-least`.
Calls that begin just after the recording ends no longer withhold the account.
Memory shared or returned after the last reading of the page tables makes
`page-table-check` unknown, because the total misses it.
`not-given-back` lists the kernel functions and modules that shared what is still
shared, and says when the module in a call stack is no longer loaded. A name in doubt is
`unknown` with a reason. Captures store these names, never an address or offset.

`--journal-callers` no longer misses the function that called for the conversion.
On kernels that unwind by frame pointers, such as Ubuntu's, it was left out, and a
sample could be labelled from callers further up. One that cannot be proved is now
`unresolved`.

`memveil report --since OLD NEW` says what changed between two recordings of one
guest: platform, kernel, configuration, shared total and sharers. Each part is
judged on its own and is `unknown` with a reason when it cannot be compared.
Without a total the size of the bounce pool comes from the pool samples.
Recordings with an exposure source now store the CPU family, the hypervisor, RAM
in whole GiB, four kernel settings, the names of all loaded modules and the
kinds of devices; see [privacy](docs/privacy.md). `compare` no longer withholds
a finished sweep of the page tables because the session is not settled.
`memveil shared --since DIR` puts the same answer on its screen, and into its
JSON as values.
See [compare two recordings](docs/comparison-context.md).

The direct-map sweep refuses when the kernel masks `/proc/iomem`. It used to
sweep 1 GiB and call the result complete. It now covers exactly the RAM span,
up to 16 TiB instead of 32 GiB, takes one step per page-table entry instead of
one per page, supports 5-level page tables, and repeats a sweep that did not
add up. The assessment's source declarations show the closing sweep for
`direct-map-census` instead of `ambiguous-source`.

The conversion journal says it is synthetic only when it is, journal-only and
host-only captures keep the identified guest technology, and `report` reads a
journal recorded together with attempts, lifecycle or copies. `--device` with the
journal, and live `top` with the journal beside other sources, refuse before
recording. Journal verdicts count delivered records and take loss only from the
journal's counters, which a report names when nonzero. The assessment
pool row renames `used-bytes` to `in-use-bytes` and adds `pool-total-bytes`.

The single file works on its own: download it, `chmod +x`, run. The program
carries the shipped profiles and uses them when it is in no package. `doctor`
and captures name the source and the digest of the profile. A program reads
`../profiles` only from a `bin/` directory, and only if its owner or root put
them there. `--profile` with a shipped id never reads a file of that name in the
current directory. 

The first run works without root on confidential guests. When the attestation
device is readable only by root, `mapping-inventory` and `exposure-context`
record with the platform label `unverified` instead of refusing, and every
source that needs an identified platform names `sudo` in its refusal. See
[first run](docs/first-run.md) and
[format compatibility](docs/format-compatibility.md).

`dma-paths` records direct `dma_map_phys` and `dma_unmap_phys` calls where the
running kernel has them. Block devices on 7.0 map this way and were missed
while the source read `available`. Nested calls from the page wrappers count
once.

The `dma-virtio-paths` row is now `partial` (`channel-not-recorded`) when the
kernel has DMA entry points that no hook records. `doctor` and the capture name
them. Current kernels have at least one, so a policy that needs this source
complete will report the gap.

A DMA capture that is still busy when it closes ends as a partial capture with
exact totals. It used to exit 1 without a message.

On a busy device, `dma-paths` now keeps an even sample of the whole recording
when there are more than 65,536 records. It used to keep only the first ones,
which could all come from the first second. Totals stay exact.

The first-run assessment has two new rows. `block-io-protection` lists the
mounted filesystems and swap areas and says which reach their device through
dm-crypt, which do not, and which could not be followed. It needs no root.
`network-io-protection` is always unknown: the kernel cannot see whether an
application encrypts its traffic.

`doctor` no longer reports "no encryption observed" for swap on a device-mapper
device without a uuid: its type is readable only by root, so it is unknown. Swap
on LVM thin volumes and on md partitions is now followed to the disk.

The README and the support page explain why MemVeil exists and what it cannot
tell you. The first-run assessment prints its trust model in one line (JSON:
`trust_model`).

`conversion-journal` now runs on any SEV-SNP guest kernel that passes checks on
the running system: hook signatures, a single copy of each hook, the packaged
probe, and a successful attach. It used to need a profile for one exact kernel
build. A refusal names what is missing. TDX and Hyper-V guests still need a
profile.

`object-lifetimes` on SEV-SNP no longer needs `--profile`: with no profile
named, the packaged SNP profile is used when the running kernel has its hooks,
and the conversion wrappers must each exist once in the kernel. Guests that
are not identified as SEV-SNP refuse with `needs an identified SEV-SNP guest`.

`host-interfaces` on SEV-SNP no longer needs a profile either. With none named,
the running kernel is checked: `sev_es_ghcb_hv_call` exists once with the
expected signature, the `es_result` values match the ones the probe reads, and
the packaged object is used. A failed check refuses with
`host_hooks_not_usable` and names what is missing. Named profiles, TDX and
Hyper-V are unchanged.

The SEV-SNP host probe could not load: its object had two map sections with
one name, so the kernel refused its BTF, and the verifier refused its direct
read of the task start time. It now has one map section and reads the start
time through `bpf_probe_read_kernel`, like the TDX probe.

The SEV-SNP and TDX host probes and `shared-buffers` could not load on 6.12
kernels, and `object-lifetimes` could fail there too depending on how its
bounds check compiled: older verifiers refuse an offset added to the typed task
pointer. They now read the task address as a number, and load on 6.11, 6.12,
6.18 and 7.0 to 7.3.

The Hyper-V VMBus host probe could not load on any kernel: 16 of its 17
programs added a tracefs field offset with no upper bound to the tracepoint
context, which the verifier refuses. The offset is now bounded to the 2,048-byte
tracepoint record, and `doctor` and admission refuse a format whose fields sit
outside it.

`host-interfaces` on SEV-SNP and TDX now keeps an even sample of the whole
recording when there are more than 65,536 records. It used to keep only the
first ones, about 8 seconds of GHCB calls. Totals stay exact, and the capture
names the sample stride.

CI now loads every probe program through the kernel verifier, on the runner's
kernel and in VMs of pinned 6.0, 6.12 and 7.2 kernels. `tools/vm-probe-load`
runs the same check locally.

The host probes no longer wake the reader on each record. The reader polls,
so the wakeup did nothing, but on SEV-SNP and TDX its IPI is itself a host call:
it re-entered the probe while it ran, and the kernel skipped those nested calls.
A 40-second SEV-SNP recording missed about 9% of GHCB calls this way.

Capabilities no longer refuse by kernel version. The 6.11 floor for
lifecycle, copy, the conversion journal, object lifetimes, dma-paths,
shared-buffers and host-interfaces is gone: the live checks decide (hooks
in BTF with the expected arguments, one copy of each, and the profile's
bindings), so distribution kernels with backported hooks are no longer
refused by their version. On mainline 6.0 to 6.10, lifecycle and copy
still refuse, now naming the missing hook or the one with other
arguments. The probe-load test reports such hooks as `differs` and fails
on any other refusal.

The 6.0 floor for the whole program is gone too, and a profile covers a
kernel by architecture alone: `min_kernel` now only describes the
document. RHEL 9-family kernels (5.14 with backports) load every probe
and record attempts, lifecycle and copies; CentOS Stream 9 and Rocky 9
were checked in a VM. On mainline 5.15 every capability refuses at the
attempt tracepoint's layout check. `doctor` no longer reports
`eligible_floor` or `floor_reason`, and the `floor` reason code is gone.

`conversion-journal` used to take 10 to 15 seconds to start, while its window
had already begun: conversions in that time were missed, and a short capture
could miss all of them. Its probes now load in under a second on most kernels
(about 9 s on Amazon Linux 2023 with 6.1), and a journal
capture's window and `--duration` start once they are attached.

`record --exercise-sev-guest` checks the journal hooks with a real
conversion on SEV-SNP. Before the window it reloads the `sev-guest` module
under a short trial and needs the hooks to see at least one successful share and
one successful restore. If they miss them, `record` refuses with
`journal_exercise_failed`. A module that is built in or in use is left alone,
and the capture says so. The result is recorded as `journal.exercise`.

Old format versions are gone. Sessions 0.1.1 to 0.1.5, 0.3.0 and 0.3.1 and
profiles 0.1.1 and 0.1.2 are refused with exit 2: use memveil 0.5.0 to read
such a capture, or record it again. Every capture now needs its integrity
record, so `--allow-partial` only recovers a checkpoint and no longer accepts a
cut last line. The refusal of a profile names its format and says to make it
again with `bind-profile`. See
[format compatibility](docs/format-compatibility.md).

Copies and syncs are now matched to their mapping. Before, a disk workload left
every copy and sync event unpaired in the correlation, on any kernel. The copy
probe now reads the mapping generations the lifecycle probe keeps, so each copy
and sync record names its mapping, including the bounce inside a map or an unmap
call. Records that reach the reader before their mapping are held until it
arrives (up to 4,096). Copy records are now 56 bytes (MVCP v2).

The two probes share their tables through `/sys/fs/bpf`; the entries there are
removed as soon as both probes are loaded. Without a writable bpffs at that
path, copies are still recorded but left unpaired, and the provenance says why
(`copy_attribution`). See
[lifecycle hooks](docs/lifecycle-hooks.md).

A `host-interfaces` capture now records how many records the probe sent
(`emitted` in the `host-interfaces` provenance), read from the probe's
counters at close. Kept records plus detail drops equal it when the close
is clean, so a capture's total can be checked against the kernel. It is
absent when the final counters could not be read.

Whether attempt loss counts are exact is now checked on the running kernel,
not read from its version. Before the window, `record` loads a small trial
object that makes the kernel skip one probe program the way it skips the
attempt hook, then reads whether the skip was counted. The result is
recorded as `attempt.loss_check`. Counts are exact only when it was;
otherwise the quality rows say they are a lower bound. Distribution kernels that backported the counting now get exact counts,
and the version rule (exact from 6.7) is gone. `doctor` loads nothing, so it no
longer says either way. The package ships the trial object as
`loss_check.bpf.o`.

The conversion-journal probe now reads the task address as a number, like
the host probes. It used to add the start-time offset to the typed task
pointer, which some verifiers refuse; it loaded on newer kernels only
because of how its bounds check compiled. The journal profiles name the
helper it uses.

## 0.5.0

Add behavior profiles: portable local references,
per-metric explanations, independent source-quality gates, an optional committed
workload boundary, and six synthetic cleanup-policy controls. Existing
unmarked recordings and the whole-report strict verdict remain unchanged.

First-run assessment now includes qualified DMA-BUF handoff observations.
Add guest-wide directional byte caps, require
[matching context](docs/comparison-context.md) for live profile deltas,
and keep partial copy observations separate from complete totals.

## v0.4.0 -- 2026-12-19

See [0.4.0 release notes](docs/release-notes.md) for user-visible observations,
offline comparison and policy workflows, and the difference between exercised
and hardware-dependent paths. The current [release workflow](RELEASING.md)
describes the candidate artifacts.

## v0.2.0 -- 2026-11-23

RnD prerelease on sealed bytes (seal
`08bdeaed2e8646c28b1a6dda760ae9071f603816ab8e219600cb465749b890c9`,
source `bdf641c36addc345f3fb6d8bf925059c6f1fa714`;
per-row evidence in [support](docs/support.md)):

- `record`, `report`, and `top` exit 0 for
  valid captures and carry a `verdict` field;
  `--strict` restores a nonzero exit on
  materially incomplete evidence.
- Clearer reporting under load: pre-window
  release explanations, long-lived mapping
  non-evaluation notes, per-channel loss
  suffixes, and a larger writer identity
  budget.
- New `bind-profile` verb mints bound
  profile documents from live evidence.
- Pool sampling persists past the routine
  sample cap under pressure, with the
  thinning named in the session note.
- Release integrity: releases publish a real
  SBOM (`memveil.spdx.json`) plus unsigned
  build provenance (`memveil.provenance.json`,
  described as such) as prereleases without
  overwrite. The full tested-payload export
  follows the post-tag full-matrix repeat.
- Ratified kernel floors (attempt 6.0,
  lifecycle/copy 6.11, ceiling 7.3, BTF
  required) and the evolution and support
  policy.
- Rust userspace: collection, CLI, and
  reporting now build from the Cargo
  workspace, with the BPF loader statically
  linked and the inspection objects embedded
  in the binary.

## v0.1.0 -- 2026-10-24

Development prerelease: attempt, lifecycle,
and copy collection with offline
analysis/reporting, live and replay `top`,
passive `doctor`, local `qualify` receipts,
and standalone build/test/package wrappers.
Only the `.deb` binary ran on the kernel
matrix; details in
[release notes](docs/release-notes.md).
