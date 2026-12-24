<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Authored policy examples

Three small policies show the format that `docs/exposure-policy.md` explains:
a closed scope with one exception, a rule about released queues, and a
configuration rule. Each file says what it needs and what it can find. They name
the profile `synthetic-offline`, which no shipped capture has: put the profile of
each source of your capture there. Test cases for the same rules are under
`tests/exposure/fixtures/policy/` in the source tree.

The `request` records that `closed-scope.json` selects are not made by a
`dma-paths` recording today, so on a real recording it matches nothing.

## closed-scope.json

[closed-scope policy](closed-scope.json) admits nothing
except requests from the named device peer.

- prerequisites: platform cell `ordinary-linux`, workload
  "synthetic offline bundle with virtio queue requests".
- expected findings: an uncovered queue request is a
  violation; a request from the admitted device peer is a
  known deviation; an empty finalized capture with
  complete sources conforms.
- test cases: `case-conforms`, `case-deviates`,
  `case-violates-loss`, `case-inconclusive-peer`,
  `case-unavailable`.

## lifecycle-boundary.json

[lifecycle-boundary policy](lifecycle-boundary.json)
requires every selected queue to reach `released`.

- prerequisites: platform cell `ordinary-linux`, workload
  "synthetic offline bundle with queue lifetime records".
- expected findings: a queue still live at a finalized
  capture is a violation; released queues conform; an
  unfinalized capture is inconclusive, never teardown.
- test case: `case-boundary-ok`.

## config-deviation.json

[config-deviation policy](config-deviation.json) flags
configuration state records outside the authored
constraints.

- prerequisites: platform cell `ordinary-linux`, workload
  "synthetic offline bundle with configuration state
  records".
- expected findings: an unexpected configuration state
  record is a violation; the constraints never widen from
  observation.
- test case: `case-config-deviation`.

## dma-queue-demo.json: apply a real rule to a synthetic native capture

This policy pins the source profile already present in the shipped
`ordinary-dma-synthetic` capture. Neither input needs editing:

```sh
./bin/memveil report --policy examples/policies/dma-queue-demo.json \
  --format json examples/ordinary-dma-synthetic
```

The two rules deliberately ask different questions of the same captured
queue use. `no-queue-use` **violates**: a retained use fact proves at least
one use in the scoped window. `device-peer-permitted` admits that fact
under its named exception but remains **inconclusive**: the source's
detail loss is unknown, so there is no proof that every unseen use would
also have been permitted. Non-strict exit is 0; add `--strict` for exit
5 because a violation was proved. These are findings about authored
synthetic evidence, not an actual device, security incident or host.
