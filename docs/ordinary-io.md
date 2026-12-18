<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Observe DMA and shared buffers on an ordinary guest

These experimental channels describe different things. Start in an
existing disposable Linux x86-64 guest, not on a production host.
Use the executable and the `profiles/` directory from the same bundle.
`doctor` is passive; a supported kernel version alone is not admission.
If `doctor` reports unavailable, keep the reason and do not interpret a
missing capture as zero activity.

To see both report forms without a guest or kernel attachment, replay the
bundled [synthetic DMA and virtio capture](../examples/ordinary-dma-synthetic/README.md)
or [synthetic DMA-BUF capture](../examples/ordinary-buffers-synthetic/README.md).
These separately sealed examples are authored metadata, not device results.

## Virtio and SWIOTLB

From the extracted bundle, set the executable and profile paths:

```sh
export PATH="$PWD/bin:$PATH"
profiles="$PWD/profiles"
```

Check readiness:

```sh
memveil doctor --profiles-dir "$profiles" --capability attempt-trace,dma-paths
```

Record separate idle and active windows:

```sh
memveil record --profiles-dir "$profiles" --profile linux-7.0.14-x86-dma-ordinary \
  --capability attempt-trace,dma-paths --duration 20 --output dma-idle
memveil record --profiles-dir "$profiles" --profile linux-7.0.14-x86-dma-ordinary \
  --capability attempt-trace,dma-paths --duration 20 --output dma-active
```

In the active run, use a second terminal and start a bounded ordinary
workload **after** `record` reports `ready`. For a read-only control on a
filesystem supporting direct I/O, read a prepared guest-owned file on
its scratch virtio disk: `dd if="$OWNED_TEST_FILE" of=/dev/null iflag=direct
bs=1M count=64 status=none`. Before and after each window, compare the
read-I/O and read-sector counters in `/sys/class/block/<scratch-device>/stat`
for the same device. Keep the same duration, device, and setup in the
idle control. Record workload failure separately; buffered I/O or a
file on a different device is not the same control.

After both windows finish, render their results:

```sh
memveil report --format text dma-idle
memveil report --format markdown dma-active
```

- A virtio queue generation can be retained without proved use. Use-hook
  calls combine observed add, completion, kick, and notify events, not
  I/O requests, bytes, or causal attribution to a process.
  The report shows up to four retained generations by capture-local
  queue number. A queue can have multiple generations. No retained use
  window is not proof of idle; windows without a usable displayed
  generation stay in the global retained counts. The queue numbers are
  display labels, not device IDs or stable identifiers across captures.
- `dma-paths` distinguishes mapping/allocation outcomes from observed
  unmap/free calls. Separately, `attempt-trace` counts SWIOTLB attempts;
  it does not count executed copies or prove successful DMA. Absence of
  a matching attempt is not proof of the physical DMA path. Missing or
  lost attempt coverage leaves the association unknown.
- Default-pool samples are point observations. Do not extrapolate a
  missing sample or treat byte movement as a private/shared conversion.

## Shared-buffer lifecycle

Check readiness:

```sh
memveil doctor --profiles-dir "$profiles" --capability shared-buffers
```

Record a workload window:

```sh
memveil record --profiles-dir "$profiles" --profile linux-7.0.14-x86-buffers-ordinary \
  --capability shared-buffers --duration 20 --output buffers-active
```

Use a system DMA heap and a workload which owns its buffers. The optional
source-tree fixture `tests/vm/fixtures/b6_hold.c` supplies a two-holder
control (`b6_hold w1`) and a buffer initially allocated before the window
(`b6_hold wpre 10`; start it before the recorder and verify readiness
before its delayed use). The source-tree VM harness also exercises an
importer attachment lifecycle. These fixtures are controls, not runtime
dependencies of the packaged CLI.

Render the recorded capture:

```sh
memveil report --format text buffers-active
```

Or replay it in the terminal:

```sh
memveil top buffers-active
```

Compare confirmed allocations, successful mappings, importer maps and
final releases. A first holder's close is not a last-reference release;
absence from a snapshot alone is not release. A transfer or mapping does
not prove shared origin, host access, or bytes copied. Ambiguous install
or export associations stay unresolved even when an export itself was
observed. Keep availability, source quality and withheld details with any
reported counts.

The two recipes create separate capture windows. Do not join their
session-local queue or buffer identifiers, or claim the captures ran
simultaneously. Read `session.json` and `events.ndjson` for source-level
records when exploring aggregate summaries.
