<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Use MemVeil from a program

Four commands print JSON with `--format json`:

| Command | `format` | Form |
|---|---|---|
| `memveil shared` | `memveil-shared` | one line |
| `memveil report` | `memveil-report` | several lines |
| `memveil activity` | `memveil-activity` | one line |
| `memveil doctor` | `memveil-doctor` | several lines |

The [schemas](../schemas/README.md) of `shared`, `report` and `doctor` describe
their fields.

## What you can rely on

- Every document begins with `format`, `format_version` and `program_version`. The
  first three also have `recorded_at` (UTC), `session_id` and `duration_ns`.
- `format_version` is `0.7` in every 0.7.x. **Ignore fields, facts and reasons that you
  do not know**: a release can add some. It does not remove or rename any, except in the
  JSON of `activity`, which is experimental.
- Keys are written with `_`, and so are the words of `status` and `verdict`, such as
  `not_measured`. Codes, such as a `reason`, are written with `-`.
- Numbers of bytes, pages and nanoseconds are strings with decimal digits: they can be
  larger than what a JSON reader keeps exactly. The name says the unit, `bytes`, `pages`
  or `ns`; without one it is a count, a status or a signal.
- What is not known is never a zero. It has the status `unknown` and a `reason`, or is
  `null`.
- The text on the screen is for people and can change in any release. Do not parse it.

## The facts of `memveil shared`

```sh
sudo memveil shared --format json | jq -r .facts.shared_at_end.values.shared_bytes
```

Every fact is under its id, with a `status`, a `reason` and its `values`:

```json
{"status":"known","reason":"counted-in-the-page-tables","values":{"shared_bytes":"274415616","shared_pages":"66996"}}
```

Look at the `status` first: only a `known` fact is an answer. An `unknown` one can still
have numbers, and they say how large the part is that nobody could judge: the bytes of a
`called_from` without a name, the pages of `failed_returns`, the `count` of disks in
`not_named`. Two reasons are special:

- `no-memory-encryption`: an ordinary machine. The facts about sharing are `known`
  without a number, because its host can read everything.
- `no-host-reported`: the CPU names no hypervisor. On real hardware there is no host,
  but a virtual machine can hide it, so these facts are `unknown`.

These are lists, also when they are empty, because there can be several: `disk`,
`not_disk`, `not_named`, `other_kind`, `called_from`, `by_driver`, `gave_back`, `change`,
`device_channels`.

```sh
jq -r '.facts.disk[] | [.values.device, .reason] | @tsv' shared.json
```

A number with `"lower_bound":true` beside it is what is certain; the true one can be
higher.

`guest` has the `type` of the guest as a code, when it is known, and beside it `vmpl`, the
privilege level of an AMD SEV-SNP guest, `"0"` to `"3"`. It is null when the kernel does not
show it, and on every other guest. In the JSON of `report` a guest that only its hypervisor calls
isolated has `environment.mode` `unknown`: use `platform_cell` there, or `type` here.

`disks` has `table_loads_measured`: how many disk tables were loaded while recording, at least,
as the kernel measured it with dm-IMA. It is null when the kernel's list has no new one or could
not be read. **Null does not say that none was loaded**: by default the kernel measures none.

`hook_names` is there only when `--hooks` was given. `used` is a list of the hooks that attach to
another function, each as `HOOK=NAME`, and `not_used` one of those that keep their usual one.
`host_devices` has the list `types`, and `console` the list `names`.

On Hyper-V `list_and_page_tables` compares the kernel's list of shared pages with the marks in
the page tables, page by page: `both_pages`, `only_list_pages` and `only_tables_pages`. All three
are null, and the status is `not_measured`, with one of these reasons:
`no-kernel-list` (as before Linux 6.18), `no-mark-in-the-page-tables` (VBS isolation has none),
`not-compared` when there was no time for it or the reading had a gap, `sweep-incomplete` or
`capture-or-metadata-unverified`. When the two totals differ there is no total; when only the
pages differ, the total holds and `places` is unknown.

The list `device_channels` has the open channels to the host by `class` of device, such as
`network`, `scsi` or `other`, only on Hyper-V: `vmbus_channels`, and of how many the host cannot
read the messages (`vmbus_hidden_rings`) and the data (`vmbus_hidden_buffers`, left out when the
kernel does not say it). The sums are in `vmbus_rings`. An empty list means that there are no
channels, or no Hyper-V. When nobody could count them, the list has one entry with the status
`not_measured` and a reason: the one of the missing total, `devices-not-read`, or
`classes-not-recorded` for a recording of an older version.

Three facts say what this recording changed:

- `shared_at_start` is the total when the recording started: `shared_pages` and
  `shared_bytes`, and the places that are known, such as `bounce_pool_bytes` and
  `other_bytes`. `change_pages` and `change_bytes` are the end minus the start, with a minus
  sign when less is shared. With the reason `compared-without-the-kernel-image` the change
  leaves the image out, because only one of the totals has it. `places_not_compared` is there
  with a reason when only the total could be compared, and not all of its places.
- `by_driver` has an entry for each kernel module that shared or gave back memory: `shared_`,
  `given_back_` and `change_`, each as `pages` and `bytes`. `given_back_old_` is the part of
  `given_back_` that was shared before the recording. `exact` is false when
  the change is not certain, and `doubt` says why: `a-return-failed` or
  `not-seen-being-shared`.
  Code that is built into the kernel has `"built_in":true` in place of `module`. The reason
  `caller-not-known` stands for calls without a name, and `pool-grew` for a pool of the
  kernel, with the `function`. When the calls cannot be relied on, there is one `unknown` entry.
- `gave_back` names each `function` that gave back memory from before the recording, with its
  `module`, `calls`, `pages` and `bytes`. `failed_pages` are those whose return failed.

```sh
jq -r '.facts.by_driver[] | [.values.module // (if .values.built_in then "built in" else .reason end), .values.change_bytes] | @tsv' shared.json
```

With `--since` there is one fact for each part: `changed_platform`, `changed_kernel`,
`changed_configuration`, `changed_shared_total` and `changed_sharers`. A `known` one has the
reason `same` or `changed`, and the list `change` has each difference with its values. If the two
cannot be compared at all, there is one fact `changed_since_last` with the reason instead.

The fact `root` with the status `not_measured` is there when root would show more:
`the-shared-total-needs-root` when it would give the total, `root-can-show-more` when that is
not promised.

## Whether `memveil shared` works here

Ask `doctor` before a long run. It loads nothing into the kernel, and its exit status is
0 when `shared` works, also in part, and 3 when it cannot:

```sh
sudo memveil doctor --format json | jq -c '.shared | [.status, .reason, .missing]'
```

`status` is `works`, `works-in-part` or `does-not-work`. `parts` and `missing` hold
`total`, `callers` (who shares) and `disks`; on a machine without memory encryption
`answer` stands for the first two, and its sentence is under `answer`. `reason` has the
[codes](troubleshooting.md#codes) of what is missing, or `needs-root`,
`page-tables-not-readable`, `no-kernel-list` or `no-kernel-count`
([these two](#why-there-is-no-total)), or `not-available` for a reason without a code; `why` and
`fix` say it in words. Ask as the user who will run `shared`. `record` has the same
form with the sources as parts. With `--capability LIST` both are left out, and the exit
status is about these sources: 0 when `record` with this list runs, 3 when it refuses.

## In a test of your own

```sh
sudo memveil shared --output before -- ./my-workload
sudo memveil shared --output after --since before --fail-if-grown 8M --fail-if-kept 0 -- ./my-workload
```

Exit status 5 means that more memory is shared than you allow, 4 that nobody can tell,
also because the command itself failed or the module of a limit did nothing.
[All exit codes](support.md#exit-codes).

A test of one driver needs no earlier recording. This one passes when the driver shares no
more after the change than before it:

```sh
sudo memveil shared --fail-if-grown 0:hv_netvsc -- sudo sh -c 'ethtool -G eth0 rx 4096; ethtool -G eth0 rx 9362'
```

One look at a guest that runs, without a change to test:

```sh
sudo memveil shared --fail-if-stray 0 --fail-if-over 512M
```

`--fail-if-grown` and `--fail-if-kept` can be given again for another module, or with `0:fn=NAME` for a
kernel function. A line on stderr says what each limit found. The list `checks` in the JSON,
beside `facts`, has the same, in the order of the command line:

```sh
memveil shared --from run --format json --fail-if-grown 0:hv_netvsc | tail -n 1 | jq .checks
```

```json
[{"option":"--fail-if-grown","name":"hv_netvsc","allowed_bytes":"0","found_bytes":"0","possible_bytes":"0","verdict":"ok","why":null}]
```

`--fail-if-plain FOLDER` has the `name` `folder-1` for its first folder, and no sizes.

`verdict` is `ok`, `over` or `not-judged`. `why` says in words why nobody can tell, or what
the answer relies on, such as page tables that were not compared. `found_bytes` is what is
certain and `possible_bytes` what is possible, with a minus sign when less is shared, and
null when nobody can say. An entry can also have the `option` `--strict`, with the unknown fact as
`name`, `--since` when the two recordings cannot be compared, or `command` when it failed.
Without such a reason and without a limit the list is empty.

`--since` works between two machines of the same type that run the same image: it asks
for the same kind of guest and the same size of RAM, not for the same machine. Keep the
recording of a good run and compare every new build with it.

`memveil shared` ends with 0 also when the command failed. To pass the exit status of the
command on:

```sh
sudo memveil shared --format json --output run -- ./my-workload >run.txt
exit "$(tail -n 1 run.txt | jq -r '.facts.command.values.exit_status // "1"')"
```

The command writes to the same stream before the line of JSON, so that line is the last
one. A command that leaves something running in the background can write after it. To read
the facts later, from a file without other output, ask the recording:

```sh
memveil shared --from run --format json
```

It gives the same facts, needs no root when the files are yours, and changes nothing. Three
things only the first run knows: where the recording is, whether root would show more, and
what a command did that did not end. In the recording that is `end-not-recorded`.

## In GitHub Actions

The runner must be a confidential guest of your own. The runners of GitHub have no memory
encryption: a limit on shared memory cannot be judged there, and the step fails with 4. **Give at
least one such limit.** Without one the step can pass on the wrong machine, also with `--strict`.

```yaml
- uses: mingulov/memveil@v0.7.0
  id: record
  with:
    version: 0.7.0
    command: ./my-workload --fast
    limits: --strict --fail-if-grown 8M
- uses: actions/upload-artifact@v7
  if: ${{ !cancelled() }}
  with:
    name: recording
    path: |
      memveil-recording
      memveil-recording.xml
```

It needs x86-64 Linux, `sudo` without a password, `curl` and `gh`. It downloads the release, checks
its SHA-256 and who built it, and runs `sudo memveil shared` with your command.

| Input | Meaning |
|---|---|
| `version` | The release, from 0.7.0 on |
| `command` | Lines for `bash`, which stop at the first error. They run as the user of the runner, not as root, with its `PATH` |
| `limits` | `--strict` and any `--fail-if-...`, with blanks or new lines between the words; no word can have a blank inside |
| `output` | The new directory of the recording, else `memveil-recording`; the JUnit file has its name with `.xml` |

**`sudo` drops the variables of the job.** Set those that the command needs in the command itself:
`MODE=test ./my-workload`.

The directory must be new. A runner of your own can keep the files of the last job, so give each
run its own name: `output: memveil-${{ github.run_id }}-${{ github.run_attempt }}`, and the same
names under `path`. A recording that was cut off belongs to root: remove it with `sudo`.

The exit code of the step is that of `memveil shared`: 5 is over a limit, 4 not judged. It is 1
too when a download fails or is not the right one, and 2 for a wrong input. The outputs
`recording`, `junit` and `exit-code` are there also when a limit fails.

## In a test framework

A framework that reads JUnit files needs only `--junit FILE`: each limit is a test case.

[LISA](https://github.com/microsoft/lisa) is the example here. MemVeil needs no adapter: it is
one static file of about 7 MB, no package, no new start of the machine, and `sudo`. A run takes
as long as the command, at most the time of `--after`, and two looks at the page tables, 0.9 seconds
each in a guest with 4 GiB. `facts.command.values.recorded_after_ns` has the time after the command.

stdout has the screen, or the line of JSON. stderr has what each limit found, and **its last
line is the reason for the exit code**:

| Exit | Meaning | Result of the test |
|---|---|---|
| 0 | Judged, and within the limits | passed |
| 5 | Over a limit | failed |
| 4 | Not judged: the change did nothing, its command failed, or records are missing | Never passed: skipped with the last line as the reason, or failed when the change must work |
| 3 | This machine cannot be recorded | skipped |
| 1, 2 | An error, or wrong use | failed |

- When the change is one command, put it behind `--`.
- When it is made of steps of the test, start `memveil shared --duration 300` with the limit,
  wait for the line `recording for`, do the steps, end it with `pkill -INT -o memveil` and take
  the exit code. Nobody but your test then checks that the steps worked.
- Compare with the start of the same recording, not with an old one: after one leak every later
  test would be red.
- Keep `session.json` and the screen. The verdict is in `checks`, the balance of each driver in
  `facts.by_driver`.

```python
@TestSuiteMetadata(
    area="shared_memory",
    category="functional",
    description="A driver gives its old shared memory back after a change.",
)
class SharedMemory(TestSuite):
    def _judge(self, node: Node, log_path: Path, folder: PurePath, result: ExecutableResult) -> None:
        # The recording holds no memory contents and no addresses.
        node.shell.copy_back(folder / "session.json", log_path / "session.json")
        (log_path / "screen.txt").write_text(f"{result.stdout}\n{result.stderr}")
        verdict = (result.stderr.strip().splitlines() or ["no output"])[-1]
        if result.exit_code in (3, 4):
            raise SkippedException(verdict)
        assert_that(result.exit_code).described_as(verdict).is_equal_to(0)

    @TestCaseMetadata(description="A smaller receive buffer and back.", priority=3)
    def verify_steps(self, node: Node, log: Logger, log_path: Path) -> None:
        folder = node.working_path / "memveil-steps"
        recording = node.tools[MemVeil].run_async(
            f"shared --output {folder} --duration 300 --fail-if-grown 0:hv_netvsc",
            sudo=True, force_run=True,
        )
        recording.wait_output("recording for", timeout=60)
        for step in ("ethtool -G eth0 rx 4096", "ethtool -G eth0 rx 9362"):
            node.execute(step, shell=True, sudo=True, expected_exit_code=0)
        # -o: the oldest one, which passes the signal on.
        node.execute("pkill -INT -o memveil", shell=True, sudo=True, expected_exit_code=0)
        self._judge(node, log_path, folder, recording.wait_result(timeout=60))
```

The tool gets the file; [contrib/lisa](https://github.com/mingulov/memveil/tree/main/contrib/lisa)
has it as a module. Take its hash from `SHA256SUMS` of the release, because the download of
LISA does not check certificates:

```python
class MemVeil(Tool):
    URL = os.environ["MEMVEIL_URL"]
    SHA256 = os.environ["MEMVEIL_SHA256"]

    @property
    def command(self) -> str:
        return str(self.get_tool_path(use_global=True) / "memveil-linux-x86_64-musl")

    @property
    def can_install(self) -> bool:
        return True

    def _install(self) -> bool:
        folder = str(self.get_tool_path(use_global=True))
        name = "memveil-linux-x86_64-musl"
        self.node.tools[Wget].get(self.URL, folder, name, executable=True)
        self.node.execute(f"echo '{self.SHA256}  {self.command}' | sha256sum -c",
                          shell=True, expected_exit_code=0)
        return self._check_exists()
```

Both blocks need these lines at the top:

```python
import os
from pathlib import Path, PurePath
from assertpy import assert_that
from lisa import Logger, Node, SkippedException, TestCaseMetadata, TestSuite, TestSuiteMetadata
from lisa.base_tools import Wget
from lisa.executable import Tool
from lisa.util.process import ExecutableResult
```

This tool class and a longer form of the suite ran in December 2026 with LISA at commit 9211210b in
a local guest, with a test driver in place of `hv_netvsc`. **Nobody has run it on Azure**;
[what to expect there](support.md#azure). A driver that gave everything back passed, both as one
command and as steps. A driver that kept 32 KiB failed, and a change that did nothing was skipped:

```text
memveil shared: --fail-if-grown 0:driver_a: over: 32 KiB (32768 bytes) more is shared
memveil shared: --fail-if-grown 0:driver_a: not judged: driver_a shared nothing and gave nothing back while recording
```

## How long files wait for a disk

With the experimental source [`writeback-delay`](recording.md#how-long-files-wait-for-a-disk)
`memveil report --format json` has a sample of it in `observations.samples`. Its `note` says
which writes it is about: those of the kernel's writeback threads and of `sync`, not what a
program writes out itself, for example with `fsync`. So databases are missing.

| Key in `counts` | Meaning |
| --- | --- |
| `encrypted_...`, `not_encrypted_...`, `not_known_...` | The kind of disk: encrypted by dm-crypt, not encrypted, no disk or [not known](recording.md#how-long-files-wait-for-a-disk) |
| `..._writes` | Writes of files |
| `..._half_at_most_ms`, `..._nine_tenths_at_most_ms`, `..._longest_at_most_ms` | Half of the writes, 9 of 10 and all came at most so many milliseconds after the kernel's mark of the first change. The data can have waited longer: the kernel sets the mark again at times. Missing without a write, and when the length of a tick of the kernel is not known |
| `writes_past_table` | Writes in `not_known` because the table of 256 devices was full |
| `writes_not_counted` | Writes that are in no other count. Missing when the kernel does not say how many: then each count is a lower bound |

## Compare two recordings

Read the report of each as JSON and subtract the numbers yourself:

```sh
memveil report --format json OLD >old.json
memveil report --format json NEW >new.json
```

```sh
jq -s 'map([.metrics[] | select((.at_least | not) and .value and .dimensions.device_id == null and .dimensions.pool_id == null) | {(.name): (.value | tonumber)}] | add) | .[0] as $old | .[1] | with_entries(select($old[.key]) | .value -= $old[.key])' old.json new.json
```

Only rows with `"at_least":false` may be subtracted: another number is known to be too
low, so a difference says nothing. A `value` of null is not known, never 0. The windows can
differ in length; divide by `duration_ns` first to compare rates. Match devices by their
`name` in `device_catalog`, not by `device_id`, which each recording numbers anew.

## A recording of 1 of N mappings

`session.json` of a recording with `record --one-of N` has `capture.sample`. A program that
counts the lines of `events.ndjson` itself must add these numbers:

| Key | Meaning |
| --- | --- |
| `one_of` | N: 1 of N mappings is in the file, with its copies, sync requests and release |
| `left_out` | What was counted and not stored. `null` in a checkpoint, or when the counters could not be read: then the lines are a lower bound |
| `maps`, `map_bytes`, `unmaps` | Successful mappings, their bytes, and releases. A failed mapping is always in the file |
| `copies_to_device`, `copies_from_device`, each also with `_bytes` | Copies into and out of the bounce buffer |
| `copies_private_pool_bytes`, `copies_past_allocation` | The bytes in private pools and the copies past their allocation; the copies above have them too |
| `syncs` | Sync requests |
| `copies_of_unknown_length` | Copies whose length could not be read, in none of the others |

Do not multiply the lines by N instead. Records without the number of a mapping are always in
the file: of a failed mapping, of one from before the recording, and of one that found no room
in the probes' table. A copy to the device that belongs to no open mapping has a number of its
own, so 1 of N of these is there. When the evidence `copy-actual.attribution` is not `shared`, every copy
is there.

The totals of `memveil report --format json` have these numbers already; its rows about
lifetimes are of the kept mappings only. Without `--one-of` the key is not there.

## Why a fact is unknown

A `reason` is one of these codes. The screen says the same in words.

### Why there is no total

| Reason | Meaning |
|---|---|
| `capture-or-metadata-unverified` | The capture is not finished or its integrity data does not verify. |
| `no-memory-encryption` | The kernel reports no memory encryption. The host can read all memory of an ordinary VM. |
| `platform-not-supported` | The recording did not identify an AMD SEV or Intel TDX guest, and Hyper-V states no isolation. |
| `no-kernel-list` | A guest on Hyper-V whose kernel keeps no list of the memory it shares (mainline has one since Linux 6.18), or hides it. |
| `kernel-list-not-read` | A guest on Hyper-V whose kernel has that list, but it could not be read, was empty, or changed during each reading. Record again. |
| `no-kernel-count` | Intel TDX: the kernel has no count of shared pages to compare with (it exists since Linux 6.10), or its symbols are hidden. |
| `kernel-count-differs` | Intel TDX, and Hyper-V with SEV-SNP or TDX: the kernel counts another number of shared pages than the page tables show. |
| `encryption-not-known` | The kernel reports no memory encryption, but on this CPU a guest with plain SEV or SEV-ES can look the same, and the page tables were not read. Record with `sudo` and `census`, on a kernel that lists its page-table symbols. A killed recording does not name the CPU; record again. |
| `census-not-recorded` | The recording did not select `census`. |
| `sweep-incomplete` | The closing sweep is missing, has gaps, or its counts do not add up. An earlier sweep is never used instead. |
| `no-encrypted-pages-seen` | No page carries the encryption mark, so shared and private cannot be told apart. |

`sweep-incomplete` does not go away by recording again when the memory of the guest spans more
than 16 TiB with its holes, when 30 seconds were not enough to read its page tables, or when the
kernel hides what is needed: its list of symbols (`kernel.kptr_restrict` is 2, or no
`CONFIG_KALLSYMS_ALL=y`) and `/proc/kcore`, or its memory map. The recorder needs
`CAP_SYS_ADMIN` and `CAP_SYSLOG` for them.

### Why it is not known where the memory is

The fact `places` has the reason. The total and the kernel image still hold.

| Reason | Meaning |
|---|---|
| `more-than-one-pool` | The kernel uses more than one bounce pool: it adds some when the first is full. MemVeil counts up to 64, each by itself, but here one could not be read, one was added meanwhile, or the time was up. |
| `pool-range-not-found` | There is no default bounce pool, or the kernel's description of it could not be read or does not add up. The session evidence has a `bounce pool not found` line that says which. |
| `pool-differs` | The kernel's list and its page tables count the same total, but another part of it in the bounce pool. Only where both exist. |
| `pages-differ` | The same, and other pages differ: `list_and_page_tables` has how many. |
| `parts-exceed-total` | The parts together are larger than the memory the sweep found shared. |

Only the line `DMA pools` is `unknown` when debugfs is not mounted or kernel lockdown hides it;
those pages are then in `other`. Without the symbols of the kernel image its line is `unknown`,
and the total does not hold it.

### Why a line about sharing is unknown

| Reason | Meaning |
|---|---|
| `records-lost`, `table-full` | Not every call was recorded. |
| `call-start-unknown` | The start of a call was not recorded, for example because it was already running. |
| `call-at-the-window-edge` | A call was running when recording started or ended. |
| `overlapping-operations` | Two calls named the same page at the same time, so their order is unknown. |
| `share-failed` | A share failed. The kernel may have shared some of its pages. |
| `failed-call` | A call failed, and the kernel may have changed some of its pages. |
| `page-count-invalid` | A call named an impossible number of pages. |
| `other-mapping` | A call named pages outside the direct map, which can be the same memory at another address, or other memory the second time. |
| `direct-map-unknown` | The start of the direct map could not be read, so other mappings could not be told apart. |
| `too-many-ranges` | More than 4096 ranges were shared. |
| `page-tables-differ` | The page tables changed in a way the calls do not explain. The line `page tables` has the number of pages. |
| `workload-end-not-recorded`, `workload-end-rejected` | There is no usable end of a workload to compare with. |
| `shared-while-the-workload-ended` | A share overlaps the end of the workload and came back, so nobody knows whether it was shared before that end. No other range was certainly late. |

The fact about the page tables also has `sweep-missing`, `sweep-incomplete`,
`sweeps-differ-in-extent` and `sweep-outside-the-window` when a sweep is not usable,
`no-encrypted-pages-seen`, `operation-during-a-sweep` when a call ran meanwhile,
`changed-after-the-last-sweep` when memory was shared or returned after it, so that the total
misses it too, and `failed-call` when a failed call could explain a difference or came before or
after both sweeps.

### Why a name is unknown

`called from` names the first kernel function in the call stack that is not a common layer such
as `dma_alloc_attrs`, and the first module in the stack. It says where the call came from, not
why. A name in doubt is `unknown`. The pages are counted all the same:

| Reason | Meaning |
|---|---|
| `names-refused-by-the-kernel` | This kernel does not let the recorder read call stacks here. |
| `stack-not-read` | The call stack could not be read for this share or return. |
| `stack-not-kept` | More than 1024 different call stacks were seen, or this one could not be read back. |
| `direct-caller-not-known` | The function that called for the share or return itself could not be proved from the stack. No function further up is named instead. This also happens when another tracer hooks the return of the same function (function graph tracing, a kretprobe), or with a very low `kernel.perf_event_max_stack`. |
| `stack-too-deep` | The stack has more callers than are read: 16, or fewer with a low `kernel.perf_event_max_stack`. The first module can be beyond them. |
| `symbol-not-found` | A caller has no name in the kernel's symbol table. |
| `name-not-plain` | A name has unusual characters or is too long. |
| `only-shared-layers` | Only common layers are in the stack. |
| `module-function-not-known` | The module is known. The function is start-up or exit code, for which the kernel prints a common name. |

- `module unknown` with a reason means that the function is known, and that a module further up
  may be missing.
- For a function without a symbol of its own, as in stripped modules, the kernel prints the
  function before it. The module is right all the same.
- A function whose last step is the call can have left the stack already; then its caller is
  named. A module that was unloaded and loaded again counts as loaded.

## The JSON of `activity`

This command is experimental, and its JSON can change in any release. It has no schema. After
the head of a report:

| Key | Meaning |
| --- | --- |
| `basis` | `retained-events`: only events that are in the recording count |
| `recorded_by`, `synthetic` | The program that made the recording, and whether it is made up |
| `integrity` | `verified`, or `checkpoint_prefix` for a recovered part |
| `detail`, `detail_loss`, `terminal`, `end_reason` | Quality of the events, events known to be lost, quality of the end, why it ended |
| `map_level` | What the counts of maps count: `bounce`, `dma-api`, or `null` without a source of mappings |
| `one_of` | With `record --one-of N`: N, and `maps` are of 1 of N mappings, `copies` too when they are in `at_least`. Else `null` |
| `at_least` | Which of `attempts`, `copies` and `maps` are a lower bound |
| `peak_attempt_bin`, `peak_copy_bin`, `active_attempt_bins` | The first interval with the most, from 1, and how many intervals have attempts |
| `unlocated_detail_gaps` | Gaps without a place in time |
| `shortest_90pct_retained_span` | The shortest time that holds 90% of the attempts and of the copied bytes, as a range |
| `totals`, `bins` | The counts of all, and of each interval from `from_ns` to `until_ns` |
| `pool_windows` | With `--pool-windows`: the copies between two pool samples |
| `context_sampling` | When `exposure-context` ran: its samples in each interval |
