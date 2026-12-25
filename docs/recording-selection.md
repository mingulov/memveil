<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Recording selection

`memveil record --output DIR --device NAME` narrows one
capture to a single device. The selector is an exact
literal device name: the observed raw name bytes must
equal `NAME` byte for byte, with no glob, prefix, case
folding, or whitespace trimming. Session-local ids such
as `d000001` are assigned during the capture and are not
valid capture selectors; presentation filters accept them.

## The three scopes

A device selector narrows only device-attributed detail.
Everything else keeps its own scope:

| Scope | Selector | What it narrows |
| --- | --- | --- |
| Device | `record --device NAME` | `bounce_attempt` events only |
| Table of callers | `record --device NAME` | The rows of `bounce-callers`: those of this device stay |
| Channel | `record --capability IDS` | Admits the lifecycle/copy channels as a whole; the `census`, `mapping-inventory`, and `exposure-context` channels select without the attempt base and record no attempts on exposure-only runs (the census sweep is hookless; its direct-map traversal needs BPF plus readable kallsyms and degrades per source) |
| Global | none | Counter snapshots, pool samples, conversions, gaps, markers |

Lifecycle and copy wire records carry no device
identity, so the device selector can never narrow them:
every admitted `map_result`, `unmap`, `copy`, and
`sync_request` record is retained, and every map keeps
its unmap completion evidence. Counters, pool samples,
and conversion results are pool- or guest-wide
measurements and are likewise always retained.

Matching runs per event before catalog interning, so a
device first observed late in the capture still matches
and dropped devices consume no catalog ids. A name that
never appears selects nothing: the capture still
finalizes, with zero device rows and the filter on
record as unmatched. Malformed (non-UTF8) names stay
rejected under a filter; they are never counted as
selection drops.

## Recorded metadata

A selector that matched a real PCI-scope device is
stored in the session capture filters
(`capture.filters.device`), and the detail quality scope
names the dropped-attempt count, for example
`3 bounce_attempt events; device selection 0000:00:1f.2
dropped 12 non-matching attempts`. Dropped attempts are
deliberate narrowing, not evidence loss: they stay out
of the loss totals.

Selectors hold 1..256 characters. A matched selector in
PCI name scope (`DDDD:BB:DD.F`) is stored exactly as
given. An unmatched selector persists no literal: it is
arbitrary untrusted text (the user may have typed
anything, including address-shaped input), so the
session records `capture.filters.matched: false` with
no `device` key instead, and the scope says `device
selection matched no devices`. At its end `record` says which devices it saw:
`--device nvme0n1 matched no device; seen: 0000:00:1f.2, 0000:00:03.0`, at most eight
names; devices that are no PCI devices are only counted. The session keeps this
in the evidence item `filter.devices_seen`. Such a recording is never complete, and
the report begins with `no device matched the filter, so no attempt was counted`.
A matched non-PCI
selector likewise keeps no literal (only PCI scope
names verbatim, as in the device catalog) and records
`capture.filters.matched: true` with no `device` key.
The scope phrase is itself bounded to 256 characters,
so a selector too long to name there is elided from
that phrase only (`3 bounce_attempt events; device
selection dropped 12 non-matching attempts`) while a
matched PCI filter keeps the literal selector.

## Replay

`memveil report DIR` and replay `memveil top DIR` read
the recorded selector from the session. Device-scoped
metric rows say `recorded devices (filter: NAME)` while
other global rows keep their
window-only scope, so the two views never read as one
scope. Report scopes keep the same 256-character bound
as the session scope phrase: a selector too long to
name there renders as `recorded devices (filtered)`,
and the exact selector is preserved in the report
limitations. An unmatched filter renders as `recorded
devices (filter matched no devices)` with a matching
report limitation. A matched non-PCI filter renders as
`recorded devices (filtered)` with a limitation noting
the withheld literal. A global counter next to a
narrowed detail channel compares as inconclusive rather
than agreeing or disagreeing. The `top --device NAME`
display filter composes with the recorded selector and
warns once when it matches no rows.
