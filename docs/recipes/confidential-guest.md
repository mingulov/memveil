# Checking conversion requests on a confidential guest

<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

This is a page for people who test MemVeil. A test kernel module allocates its
own pages, shares them and takes them back; MemVeil records the calls; the two
lists must agree. Nothing here sets up machines, spends money, changes system
settings or loads anything by itself. SEV-SNP, TDX, Hyper-V SNP and Hyper-V TDX
each need their own checks. Agreement of requests and results does not show that
memory stayed in a state, or what the host read.

The requirements are also in `tests/confidential/recipe.json`. The live checks
decide which kernel can record, not its version; BTF is required, and the
qualification ceiling is 7.4. Before a run on a real platform, read the source
of the kernel's conversion functions: what they call, how they fail part of the
way and how a whole range is restored.

## Safety and ordinary transport first

Read the owned oracle operation and safety contract in the "Test-only region
oracle module" section of `tests/kernel/README.md` in the source checkout.
Run its offline native failure matrix, obtain an independent allocation,
conversion, unwind and unload review, and build against the selected guest
headers. The ordinary guest runner then exercises per-CPU bpftrace counters,
zero-retention control, retained/revert and repeated normal load/unload.
Compiling against host headers is not a test in a guest.

The oracle owns one zeroed 1 to 256 page allocation and one test epoch per
load. It serializes nonnested native calls. A module reference pins any
potentially exposed allocation. Failed decryption triggers full-range restore;
failed restoration retains the allocation and module until guest reboot.
Never force unload. Never deliberately force a fatal SNP restore failure.
Injected failures belong to the offline stub tests only.

## Real platform prerequisites

Run `python3 tests/confidential/inventory.py /owned-export/inventory.json`
for the supported inventory checks. Its existing SNP/TDX inventory does not
admit Hyper-V variants. Each selected cell needs independent enabled-platform
proof, boot/kernel/config/BTF identity, permitted attachment, exact oracle and
program, and a profile and caller name checked against the kernel source.
A passing test on made-up data does not replace them.

During an authorized real run, start the separately admitted product collector
with caller processing before issuing oracle commands. Collect zero-retention
and retained/revert cases with unique epochs, preserve native ledger rows
before unload, and verify normal unload. Product observations must remain
independent of the native ledger. Their ordered `(direction, pages, result)`
tuples must agree one-to-one within the admitted module/caller scope.
Missing, duplicate, foreign, ambiguous, lost or censored observations fail.
A wrapper return must never be promoted to an allocation lifetime or
persistent-state observation.

## Checking the results

`tools/test confidential-ranges` and `tools/test confidential-real` check files
that you bring. They record nothing and they boot, load and set up nothing. No
program turns a journal capture into the `observations.json` file below yet, so
a run cannot be checked end to end today. `confidential-ranges` compares the
ordered requests of the test module; it does not follow one range through its
life.

Unarmed wrappers return 77 (SKIPPED). An armed wrapper with missing or invalid
required evidence returns 1 (FAIL), never a successful skip:

```sh
MEMVEIL_CONFIDENTIAL_RANGES=1 MEMVEIL_OWNED_EVIDENCE=/owned-export/evidence \
  tools/test confidential-ranges
MEMVEIL_CONFIDENTIAL_REAL=1 MEMVEIL_OWNED_EVIDENCE=/owned-export/evidence \
  tools/test confidential-real
```

The evidence directory contains these independently produced files:

| File | Required content |
|---|---|
| `admission.json` | `memveil-owned-admission/1`; exact mode, profile and bounded caller, `restore_contract=whole_range_native_success`, independent safety-review and ordinary transport digests |
| `native.json` | `memveil-owned-native/1`; zero-retention then retained/revert native cases, unique canonical decimal epoch/page/retention fields, exact sysfs ledger text and `cleanup=unloaded` |
| `observations.json` | `memveil-owned-observations/1`; separately extracted ordered product cases, capture digest, zero lost/censored/ambiguous/foreign counts, settled closure and admitted callers |
| `events.ndjson` | The independently retained product capture bytes whose digest the projection names |
| `transport.json` and `cycle-*.json` | Ordinary runner receipts and their referenced hashes, at least three zero-retention/retained cycles of the same oracle source |
| `safety-review.txt` | The independently reviewed safety argument bound by admission digest |

All three primary documents repeat the exact mode, profile, kernel release,
kernel source/config/BTF hashes, oracle source/module hashes, product hash
and profile hash. Ordinary and real modules may differ because they target
different kernels; their exact bytes are identified separately and their
oracle source must match.
Admission remains a reviewed input, not a signature or attestation generated by these validators.

A native case has exactly `epoch`, `pages`, `retained_seconds`, `ledger`
and `cleanup`. Observation `cases` is an array of two arrays; every row has
exactly `direction`, `pages`, signed integer `result` and `caller`.
The observation `quality` object has exactly `lost`, `censored`, `ambiguous`,
`foreign` (all canonical decimal `"0"`), `closure="settled"` and
`callers="admitted"`. The tests in
`tests/confidential/test_owned_qualification.py` give a complete authored
format example; they are synthetic validator tests, not guest evidence.
Extra fields and mismatched identities are rejected. The validator does not
independently rederive the projection from the capture: that adapter and its
provenance review remain necessary before any live qualification claim.

Do not retain PFNs, pointers, raw addresses, stack frames, task names,
payloads, content hashes or full kernel/boot logs. Capture-file hashes are
allowed. Keep the exact command, the file identities, the
outcomes, the independent counts, the losses and the cleanup with the record of
the test. Nothing on this page shows that a machine is supported. What was tested
on real guests is in
[support](../support.md#what-06x-was-tested-on).
