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
- Keys are written with `_`. Codes, such as a `reason`, are written with `-`.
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
`not_disk`, `not_named`, `other_kind`, `called_from`, `by_driver`, `gave_back`, `change`.

```sh
jq -r '.facts.disk[] | [.values.device, .reason] | @tsv' shared.json
```

A number with `"lower_bound":true` beside it is what is certain; the true one can be
higher.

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
([these two](first-run.md)), or `not-available` for a reason without a code; `why` and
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
sudo memveil shared --fail-if-grown 0:hv_netvsc -- sh -c 'ethtool -G eth0 rx 4096; ethtool -G eth0 rx 9362'
```

One look at a guest that runs, without a change to test:

```sh
sudo memveil shared --fail-if-stray 0 --fail-if-over 512M
```

A line on stderr says what each limit found. The list `checks` in the JSON, beside `facts`,
has the same:

```sh
memveil shared --from run --format json --fail-if-grown 0:hv_netvsc | tail -n 1 | jq .checks
```

```json
[{"option":"--fail-if-grown","name":"hv_netvsc","allowed_bytes":"0","found_bytes":"0","possible_bytes":"0","verdict":"ok","why":null}]
```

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
