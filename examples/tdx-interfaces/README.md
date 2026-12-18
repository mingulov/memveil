# TDX interface observations: synthetic replay

These five authored transport records were fed through MemVeil's native host
collector and capture writer. They are **synthetic**, not a trace from a real TDX
guest. Replay needs no hardware, privilege or network access.

From the extracted bundle:

```sh
./bin/memveil report --format text examples/tdx-interfaces
./bin/memveil top examples/tdx-interfaces
```

Look for the separate `tdx-conversions` and `tdx-ve-metadata` coverage rows and
five retained exposure facts. The global verdict is partial; read the scoped
source rows rather than treating an absent ordinary channel as a clean zero:

- One share request/result pair, with native result `0`.
- One restore request/result pair, with native result `-5`.
- One separate VE observation, with native result `-1`.

The two conversion stages carry the requested direction, not an observed
memory state. The signed result belongs to the observed handler or wrapper;
it proves neither host access nor successful sharing or re-privatization. The
example has zero exposure objects. The text and Markdown reports show the
observations; the JSON report explains where to read the retained facts.

For development, generate a fresh copy with the same inert fixture from a
source checkout. The exporter refuses an existing output directory:

```sh
scratch=$(mktemp -d)
MEMVEIL_SYNTHETIC_TDX_EXAMPLE_OUT="$scratch/tdx" \
  cargo test --locked --test host_capture \
  tdx_capture_retains_requested_directions_and_separate_ve_source -- --exact
```

A newly generated capture carries the executable's own version label. The
checked-in sample was captured on the development line before the 0.4 version
bump and keeps that writer label; it does not represent the 0.3.0 release.
