<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Exposure exercise examples (ordinary, provisional build)

## Run these policies on a 0.4 capture

The procedures and receipts below describe a specific **historical 0.2.0
exercise**. They are not the current capability list. The five authored
policy files remain useful templates. Each has the literal profile ID
`pinned-at-execution`: MemVeil deliberately refuses it with exit 2 if
the capture has a different profile. Choose the exact profile required
by your experiment before collecting; do not broaden a policy or repin
a failed real run to manufacture a match.

Here is a repeatable, hardware-free example from the unpacked bundle.
The included [synthetic reference](../observations-compare/README.md)
was authored with the profile `prof-1`. Copy the templates into a fresh
directory and substitute **only that known fixture profile**. The capture
and published source policies remain unchanged:

```sh
dir=$(mktemp -d)
for name in healthy-sharing seeded-sharing cleanup-quarantine pre-attach-baseline incomplete-observation; do
  sed 's/"pinned-at-execution"/"prof-1"/' "examples/exposure/$name/policy.json" > "$dir/$name.json"
  ./bin/memveil report --policy "$dir/$name.json" --format json examples/observations-compare/reference
done
```

All five commands exit 0 because the requested evaluation finished.
None declares the fixture compliant: healthy-sharing, seeded-sharing,
cleanup-quarantine, and incomplete-observation each report `unavailable`
for a missing source. Pre-attach-baseline reports `inconclusive` because
its required detail is incomplete. Add `--strict` to any of these five
commands and it exits 4. In a separately measured complete setting an
actual policy violation is reported even without `--strict`; strict mode
returns 5 for a proved violation. Preserve the source windows and the
per-rule result when reporting it.

## Historical ordinary guest exercise


> Confusion-risk banner: ordinary exercise on a provisional
> build. Ordinary evidence never qualifies a
> confidential-guest claim. No confidential example exists
> in this directory; every confidential-shaped variant is
> Unattempted in each case receipt (no confidential cell
> touched, no confidential example invented).

Five worked exercise cases plus the operator narrative in
`../../docs/security-walkthrough.md`. Each case is one
directory with a README (Files, Try-it, Expected),
an authored policy, a blank answer sheet, and a live-leg
receipt. End-to-end means `record` then `report` in
text, JSON, and Markdown; there are no other collection
verbs.

Provenance (shared by all five cases): provisional 0.2.0
exercise build (tarball sha256
`ffef51fcd5c8bab766747b33730c91b1021c21d4f30099bd4e80bfaf4fb41cb2`,
source `79110c0`); designated harnesses
`journal-harness-611` (Ubuntu 26.04, kernel 7.0.0-43-generic,
eligible: 6.11+) and `journal-harness-01` (Ubuntu
24.04.5, kernel 6.8.0-147-generic, below floor); live legs
EXECUTED (2026-11-29 on the granted
leases) — see the per-case live-leg receipts; receipt date
2026-11-29. The exercise tarball extracts to a nested
`memveil-0.2.0/` top directory: `cd` into it (or strip that
level on extraction) — that directory, the one directly
containing `bin/`, is the bundle root the case procedures
call `<bundle-root>`.

## Cases

- `healthy-sharing/README.md` — steady traffic, zero
  violation-like output, sharing-coverage probe.
- `seeded-sharing/README.md` — one seeded burst from an
  undeclared source; the finding is unverifiable on the
  exercise build.
- `cleanup-quarantine/README.md` — a retained object
  beside a released control; safe quarantine handling.
- `pre-attach-baseline/README.md` — baseline-coverage
  probe on the eligible harness, typed floor refusal on
  the below-floor harness.
- `incomplete-observation/README.md` — normal report
  stays partial, strict report exits 4, context-coverage
  probe refuses.

## Coverage linkage

Every coverage request below links to its exercise case
or to an explicit blocker. No row is silently skipped.
The historical exercise build served none of these requests: the
seven planned ids parse and refuse without a record
channel (exit 3),
`conversion-observe` refuses without a record channel
(exit 3, verified offline), and `conversion-journal`
refuses at the kernel floor on a below-floor host
(exit 3, floor leg). That refusal shape is verified
offline on
the current build (unprivileged build-host check, not
a lease leg) for all seven planned ids; each refuses
before any host binding with, for example:

```
memveil record: capability census has no record channel
memveil record: code: no-record-channel
```

The 2026-11-29 live legs below predate this contract:
planned ids refused as unknown (exit 2) then, and the
linked receipts record that earlier shape exactly.

| Coverage request | Exercise case | Live status |
| --- | --- | --- |
| `census` | `pre-attach-baseline/README.md` | Executed 2026-11-29: exit 2, exact refusal (see `pre-attach-baseline/live-leg-receipt.md`) |
| `object-lifetimes` | `cleanup-quarantine/README.md` | Executed 2026-11-29: exit 2, exact refusal (see `cleanup-quarantine/live-leg-receipt.md`) |
| `dma-paths` | `healthy-sharing/README.md`, `seeded-sharing/README.md` | Executed 2026-11-29: exit 2, exact refusal, both probes (see `healthy-sharing/live-leg-receipt.md` + `seeded-sharing/live-leg-receipt.md`) |
| `shared-buffers` | none (retention aspect rides with `cleanup-quarantine/README.md`; same exit-2 refusal class, verified offline) | Not run live: no dedicated leg in this exercise; representative exit-2 refusal verified offline |
| `host-interfaces` | none (representative exit-2 refusal, verified offline) | Not run live: no dedicated leg in this exercise; representative exit-2 refusal verified offline |
| `mapping-inventory` | none (representative exit-2 refusal, verified offline) | Not run live: no dedicated leg in this exercise; representative exit-2 refusal verified offline |
| `exposure-context` | `incomplete-observation/README.md` | Executed 2026-11-29: exit 2, exact refusal (see `incomplete-observation/live-leg-receipt.md`) |
| `conversion-journal` | `pre-attach-baseline/README.md` (floor leg) | Executed 2026-11-29: exit 3 floor refusal, bound release (see `pre-attach-baseline/live-leg-receipt.md`) |
| `conversion-observe` | none (exit-3 no-record-channel, verified offline) | Not run live: no dedicated leg in this exercise; exit-3 refusal verified offline |

The ordinary channels (`attempt-trace`, `mapping-lifecycle`,
`copy-actual`) are the carriers every case records with;
their held captures live under `../real-capture` and
`../lifecycle-copy`.

Reviewed before inclusion: procedure, policy, and receipt
text only; no capture bytes, no guest identifiers, no
payloads, keys, raw addresses, or host identifiers.
