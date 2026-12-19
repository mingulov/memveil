<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Synthetic cleanup decisions

These six explicitly synthetic, integrity-checked inputs demonstrate a
workload-relative policy decision for one model region. They do **not**
prove that any real guest shares or restores memory, that a host accessed
it, or that a workload is safe. The 10 ms limit below is an illustrative
operator-declared expectation, not a safety threshold. A local integrity
commitment establishes input consistency, not authenticity.

From an extracted portable bundle:

```sh
python3 examples/cleanup-050/run.py --memveil ./bin/memveil
```

Or inspect one JSON result and its strict exit code:

```sh
./bin/memveil profile cleanup examples/cleanup-050/slow \
  --expect temporary-private --deadline 10ms --format json --strict
```

Fast and slow have equal final region totals; their post-completion
retention differs. A detail gap is withheld, a continuously observed
pending span is censored rather than treated as a completed restoration,
a failed call leaves affected state unknown, and an uncertain interval
straddling the deadline remains inconclusive. The uncertainty case uses an
exact +20 ms model restoration and a +9 to +11 ms declared completion
interval; these are synthetic assumptions, not measured latency.

Strict exits are 0 for the fast in-limit model, 5 for proved late or pending
model cases, and 4 when evidence is inconclusive. Corrupt input exits 2.
The scripted runner expects all six results and exits 0 only when they match.
