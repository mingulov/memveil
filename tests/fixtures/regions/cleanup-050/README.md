<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Synthetic page model and legacy replay controls

This independent three-page model is test data, not a verifier. Its marker,
follow-up and uncertainty bounds are hypothetical model inputs and are **not
committed evidence**. The generated `0.1.1` captures deliberately retain the
legacy integrity-unverified and partial stop contracts. The tool must not turn
these into a qualified pass. Synthetic data never establishes live guest
state, host access, payload contents, or secret exposure.

The initial state is 4 KiB shared and 8 KiB private. The middle page is
restored before the model's operation ends at +10 ms. Restoring the last page
at +12 versus +60 ms gives identical 0.4 region summaries but 2 versus 50 ms
outstanding after that cut. The model's inclusive 10 ms deadline is only an
illustrative declared policy, not a universal safety threshold. Loss, pending,
failed, and uncertain controls exercise conservative outcomes. These model
expectations are not native timing-policy assertions on unverified data.

Run the independent model with:

```sh
python3 tests/cli/test_cleanup_reference.py
MEMVEIL_BIN=/path/to/installed/memveil python3 tests/cli/test_cleanup_native.py
```

Generate one legacy input in a new directory:

```sh
python3 tests/fixtures/regions/cleanup-050/generate.py fast /tmp/new-memveil-case
memveil report --format json /tmp/new-memveil-case
```

`synthetic-model-only.json` is a helper for the independent oracle; it is not
part of the native capture's integrity domain or a workload marker. A future
integrity-bound completion receipt and initial state require a separately
validated native fixture before any model result can be treated as an observed
measurement. No prior fixture has been resealed or relabelled.

## Rebuild the six v4 model inputs

The checked-in v4 examples are newly authored from the page model. They are
not upgraded legacy captures. `seal_fixture.rs` uses the project's native
encoder against a synthetic schema scaffold and never reads a source session
from a capture. Compile this helper with the pinned Rust toolchain against the
already-built `memveil` library from the same revision, supplying the Cargo
dependency search paths for that build. Then, for each of the six case names:

```sh
python3 tests/fixtures/regions/cleanup-050/generate_v4.py \
  --encoder /path/to/compiled-seal-fixture fast /tmp/new-v4-fast
```

Compare both resulting files to `examples/cleanup-050/fast/`. The v4
`uncertain` case models an exact +20 ms result and a +9 to +11 ms completion
interval. The unit test separately checks exact +10 ms completion with a +19
to +21 ms uncertain restoration. Both imply the same bounds but represent
different uncertainty sources.
