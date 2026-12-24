<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Fuzz corpus provenance

No bulk corpus is committed. `run.py` retains the four original seed families
(attempts, nested lifecycle, detail/counter loss, and counter deltas), adds the
sealed complete/partial/empty captures, and derives a checkpoint from the sealed
complete capture. Seed N selects one of these eight families deterministically.
The checkpoint helper updates open-window metadata and preserves literal event
bytes; no frozen fixture is edited.

Twelve deterministic mutation operators exercise byte flips, truncation, line
drop/swap, duplicate keys, integer spelling/range, UTF-8, NUL, missing members,
and deep nesting. One case in five mutates metadata. Normal and strict modes
are sampled; checkpoint cases explicitly request recovery. `report_oracle.py`
checks every accepted report: its form against the shipped JSON schema, the
integrity against the recording, its quality and exit code, and the attempts
against its own count.

`test_fuzz.py` runs 200 seeds; CI runs it with the other Python tests. Each run
first needs right reports of unchanged recordings, so refusing every input
cannot pass. `test_oracle.py` changes real reports and proves that the oracle
rejects empty JSON, false arithmetic, integrity, schema, identity, provenance,
and completeness claims.

For more seeds:

    python3 tests/fuzz/run.py --seeds 5000 --start 200

A failed input and the oracle's reason stay under `build/fuzz-regressions/`, or
where `--regress` says; `--receipt FILE` keeps the hashes of the program and
the seeds, the seed range and the outcomes. The seeds are samples, not a
measure of how much of the parser they reach.
