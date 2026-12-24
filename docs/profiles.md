<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Profiles

A profile is a JSON document. It lists the kernel hooks that each
capability uses, with the exact tracepoint format or function signature
that the program was written against. The shipped profiles work on any
x86-64 kernel that passes the live checks below, so most users never
need to choose or write one.

## Where profiles come from

The program carries the shipped profile tree, byte for byte.
It uses the first of these that applies:

1. `--profiles-dir DIR`.
2. The packaged directory: `/usr/share/memveil/profiles` for
   `/usr/bin/memveil`, else `profiles/` beside the `bin/`
   directory that holds the program. A build in a source
   checkout uses the checkout's `profiles/`. The directory
   counts only if it belongs to the program's owner or to
   root, and others cannot write to it. If not, `doctor` and
   `record` say why it was not used.
3. The set inside the program.

A directory that was chosen but is missing, incomplete or
malformed refuses; the built-in set never replaces it.
MemVeil does not look at `profiles/` in the current
directory, or near a program outside a `bin/` directory.

`doctor` prints `profile-source` and `profile-sha256`; its JSON
has `profile.source` and `profile.profile_sha256`. With
`--profile` they describe the named document. A capture ends its
`profile.decision` evidence with both, such as
`; profile built-in sha256:...` (`journal.profile_id` and
`host.profile_id` do so when a journal or host profile was
named). The source is `built-in`, `directory` for a document the
manifest lists, or `file`. The profile id and digest do not
depend on the source, and `report` and `compare` treat such
captures as the same profile.

`--profile` takes the id of a shipped profile, else a file. Name
a file with a path, such as `./my-host.json`: a file in the
current directory never stands in for a shipped id. Ids under
`explicit/` work too, although the manifest leaves them out:
they are never selected automatically.

To add a profile of your own to the lone program, name it with
`--profile FILE`, or use `--profiles-dir` with a complete directory.

## How live checks decide

The kernel version is never a gate. A profile covers a kernel by
architecture; `identity.min_kernel` only names the oldest mainline
release it was written against. Before `record` and live `top` attach,
and when `doctor` reports, the running kernel is probed:

- the tracepoint exists, and its fields have the expected types;
- each hook function exists, can be traced, and has the recorded
  signature in the kernel's BTF;
- BTF describes the structures that the programs read.

A tracepoint field that only moved is accepted: its offset is read from
the running kernel. A changed type or size, a missing field or another
signature refuses, and the message names it. Nothing is stored between
runs, so a kernel upgrade needs no extra step.

`sudo memveil doctor` shows the result for each capability, the reason
for a refusal and a fix when there is one. Without root most checks are
`unknown`. `doctor --load-check` also loads the programs. The session
keeps the profile id, its digest and a grade:

| Grade | Meaning |
|---|---|
| `candidate` | the live checks passed under a shipped or your own profile |
| `partial` | no listed profile passed the checks, the profile you named with `--profile` failed a live check, or its recorded hashes could not be compared, for example because nothing attaches |
| `validated` | the profile has this status and all its recorded hashes match; no shipped profile has it |

A grade is not a support claim. See [support](support.md).

## Write a profile

Write one only when a kernel has another form of a hook and you have
read that kernel's source. Copy a shipped profile, such as
`profiles/linux-x86_64-7.0-reference.json`, and change:

1. `profile_id`: a new id. `status` stays `reference-unvalidated`, and
   capabilities stay `candidate`, or `unsupported` with no hooks.
2. `identity.source`: `origin` says where you checked the meaning of the
   hooks (`distro` for a distribution's kernel source), `revision` the
   release. Use `note` for free text.
3. `hooks`: for a `tracepoint`, `format_text` holds the bytes of its
   `format` file. For `tracing`, `signature` holds one line in the form
   `<ret> <name>(<params>)`; the needed functions are in
   [lifecycle hooks](lifecycle-hooks.md#signatures).
4. `notes`: what you read and what you did not check.

`census`, `mapping-inventory` and `exposure-context` attach no hook and
need no entry. A source checkout has the format in
`schemas/profile-v0.1.3.schema.json` and can check the shape:

    ./tools/validate-schemas --check-profile my-host.json

Then let the running kernel judge it:

    sudo memveil doctor --profile ./my-host.json
    sudo memveil record --profile ./my-host.json --output /tmp/cap1

To select it without `--profile`, put it first in `manifest.txt` of a
complete profiles directory and pass `--profiles-dir`. The file has one
name per line, with no blank line and no name twice. The first listed
profile that passes the live checks wins, so putting yours first gives it
priority, with two exceptions. A profile bound to another platform than this
guest's is judged after those for this one. For `object-lifetimes`, the
automatic choice takes only a `validated` profile or the shipped SEV-SNP one, so
name your own with `--profile`.

## Common refusals

| Message | What to do |
|---|---|
| `unknown --profile: ...` | correct the id, or write a path such as `./my-host.json` |
| `no profiles found: ...` | pass a complete `--profiles-dir`, or leave it out |
| `cannot load profiles: ...` | repair the named manifest line or document |
| `this kernel's function takes other arguments or returns another type` | that capability cannot run with this profile on this kernel |
| `missing field ...`, `field ...: want type ...` | this kernel's tracepoint differs; `attempt-trace` cannot run |
