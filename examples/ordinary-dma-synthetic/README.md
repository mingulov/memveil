<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Synthetic DMA and virtio replay

This is a sealed **synthetic** capture: authored wire records and a
scripted clock drove the native collector and its production writer.
No device, DMA transaction, virtual machine, or kernel probe was run.
The session and literal event stream are integrity-bound, not attested.

From the unpacked portable bundle root:

```sh
bin/memveil report --format text examples/ordinary-dma-synthetic
bin/memveil report --format markdown examples/ordinary-dma-synthetic
```

For terminal replay:

```sh
bin/memveil top --compact --interval 1s examples/ordinary-dma-synthetic
```

Expect 3 map/allocation results (2 successful, 1 failed), 2 unmap/free
observations, and 1 linked SWIOTLB attempt (4,096 requested bytes).
Two operations have no matched bounce under covered telemetry. The first
virtio queue generation has 1 use window with 3 observed hook calls and
is retired; the second has no recorded use window. Unmap/free are
independent observations, not proof of a recovered mapping identity.
Hook calls are not I/O requests, bounce attempts are not executed copies,
and a covered nonmatch is not proof of a physical DMA path. Handles are
scoped to this synthetic session. The report verifies both the stream and
its metadata commitment.

For the design and deterministic native fixture test, see
`src/capture/ordinary_examples.rs` in a source checkout. Run
`cargo test --locked --lib native_ordinary_examples` to check both
examples' event streams and integrity. To stage refreshed files, set
`MEMVEIL_ORDINARY_FIXTURE_STAGE` to a new directory before that test.
The test refuses to overwrite an existing directory.
