<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# First run on an unfamiliar guest

Use the 0.5.0 development bundle on an x86-64 Linux guest you control.
No earlier capture, network account, external verifier or attestation is
required. MemVeil trusts what the guest reports. It does not observe the
host, prove which pages the host accessed, or decide what sharing is allowed.

## Ask one question of this machine

From the unpacked bundle, check the two rootless sources, then record in a
**new** directory. Stop if the requested selection is refused. No automatic
fallback or privileged tracing is needed.

```sh
MV="./bin/memveil"
caps=mapping-inventory,exposure-context
work=$(mktemp -d)
"$MV" doctor --json --capability "$caps"
"$MV" record --capability "$caps" --duration 3 --output "$work/first"
"$MV" report --assessment "$work/first"
"$MV" report --assessment --format json "$work/first"
```

Look at the question, evidence, guest-clock bounds and next check, not just
the exit code. For example, two valid counter readings with no increase
can establish **zero increments in that interval**. An unreadable dump
control is **unknown**, not disabled. Counted MMIO labels with all ranges
redacted do not establish a byte footprint. Guest-wide retained copy
records may establish a lower bound when their source and semantics qualify;
no such records without a path witness do not establish zero traffic.

The source list separates what the capture declared from what was observed.
`not-recorded` does not mean this kernel lacks the feature. Run a separate
passive check, such as `"$MV" doctor --json --capability attempt-trace,copy-actual`,
to see current readiness and its reason. A passive match is not attachment;
attachment is not proof that this workload used the path. Do not equate
an ordinary guest's partial mapping inventory with SNP, TDX or Hyper-V
qualification. A sealed recording establishes local consistency, not external
appraisal of the guest or host.

Absent a policy, exit 0 means the descriptive report rendered. To see the
difference between a witnessed contradiction and an unanswerable rule,
use this **synthetic** offline example:

```sh
./bin/memveil report --assessment --strict --policy examples/policies/dma-queue-demo.json examples/ordinary-dma-synthetic
```

The recorded queue use contradicts `no-queue-use`; the peer-permission rule
remains inconclusive. The command exits 5. On a partial capture, ordinary
`--strict` can exit 4. A single observed event cannot satisfy an unrelated
rule. Choose your own rule and scope; a long-lived resource is not a
violation just because it is long-lived.

## Did anything stay shared?

```sh
./bin/memveil profile residence examples/cleanup-050/fast
./bin/memveil profile residence examples/cleanup-050/slow --format json
```

Both **synthetic** captures end with 4 KiB shared and 8 KiB private. The
completed acquired episodes have a byte-weighted p95 of 10 ms and 58 ms.
Over the same 80 ms observation window, total union shared byte-time is
384 and 576 KiB·ms respectively. This includes 320 KiB·ms from an already
shared baseline in each; neither baseline establishes when sharing began.
Open acquired episodes have an elapsed lower bound and do not enter
completed-duration percentiles. Repeated transitions into an already shared
state do not double-count the bytes. A capture with an unqualified state
source cannot report these numbers. Use an explicit deadline only when that
is the question; see [Compare an owned workload](behavior-profile.md).

A mapping can outlive its original file descriptor. This is a guest resource
lifetime, not proof of page residence, physical sharing or host access.
Likewise, summing size × duration of overlapping mappings measures aggregate
resource time, not the unique shared-range byte-time above.

## Optional local controls

If you want to test the observation setup, use the bundled
`examples/ordinary-storage-io/README.md`. Its `--local-controls SEED` mode
balances idle, two memory-only sizes and an owned direct-file read in two
blocks. Each run has the same configured cap, not necessarily the same
elapsed time; inspect actual windows and the path-specific witness. Completed
logical bytes alone are not DMA bytes. Do not subtract idle activity as if
it were attributable to a process. Saving a reference is optional.
