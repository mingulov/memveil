# Memveil report `attempts-3-session`

- summary: attempts 3, requested bytes 9 KiB (9216 bytes) in 3.00 s
- summary devices: dev-1 (testdev0): attempts 3, requested bytes 9 KiB (9216 bytes)
- summary pool: used unavailable of unavailable capacity
- summary scope: proves bounce attempts were counted; does not prove bytes were copied or DMA succeeded
- synthetic: yes
- recorded  2026-12-25 04:10:00 UTC by memveil 0.1.0
- engine: memveil-0.7.0-dev
- integrity: verified (verified bytes=954, events=3); literal capture bytes match SHA-256; no authenticity claim
- verdict: partial_unknown_loss (loss not known, 3 delivered)
- window: [1000000000,4000000000)
- duration: 3.000000000 s (3000000000 ns)
- environment: mode=unknown detection=unverified evidence=0
- MemVeil performs no attestation.
- recorded kernel.release: unavailable (no captured provenance)
- recorded hooks.check: unavailable (no captured provenance)
- recorded measurement\_scope: unavailable (no captured provenance)
- devices: 1

## Devices

| device_id | name |
| --- | --- |
| dev-1 | testdev0 |

## Capabilities

| capability | status | reason |
| --- | --- | --- |
| attempt-trace | partial | Fictional successful state for analyzer tests; this session is synthetic. |
| mapping-lifecycle | unavailable | No map\_result source in this fixture. |
| copy-actual | unavailable | No copy source in this fixture. |
| copy-actual.sync-requests | unavailable | No sync source in this fixture. |
| pool-stats | unavailable | No pool source in this fixture. |

## Quality

| channel | status | loss | scope | reason |
| --- | --- | --- | --- | --- |
| detail | complete_for_scope | 0 | 3 bounce\_attempt events | Authored fixture: no loss. |
| aggregate | unavailable | unknown | counter snapshots | No counter snapshots in this fixture. |
| correlation | complete_for_scope | 0 | correlated lifecycle events | all lifecycle events paired |
| baseline | not_applicable | unknown | attempt metrics | Attempt metrics need no baseline. |
| terminal | complete_for_scope | 0 | authored fixture finalization | Authored fixture: finalized. |

## Exposure

| source | capability | status | reason | cell | window | detail |
| --- | --- | --- | --- | --- | --- | --- |
| census.sharing | census | available | none | none | [10,20) | complete_for_scope/0 |

| object | generation | class | lifecycle | state |
| --- | --- | --- | --- | --- |

| sample | source | units | counts | visited | returned | detail |
| --- | --- | --- | --- | --- | --- | --- |
| sample-1 | census.sharing | bytes | pool-used-bytes=0 | 7 | 1 | partial/unknown |

## Metrics

| name | dimensions | value | unit | measurement | coverage | confidence | scope | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bounce\_attempts | all | 3 | count | observed | complete_for_scope | high | window \[1000000000,4000000000), all devices, detail channel | 3 detail events; no counter snapshots to compare. |
| bounce\_attempts | device=dev-1 | 3 | count | observed | complete_for_scope | high | window \[1000000000,4000000000), device dev-1, detail channel | All 3 attempts observed device dev-1. |
| requested\_bounce\_bytes | all | 9216 | bytes | observed | complete_for_scope | high | window \[1000000000,4000000000), all devices, detail channel | 4096 + 4096 + 1024 requested bytes across 3 attempts; allocation outcomes are unavailable in this fixture. |
| requested\_bounce\_bytes | device=dev-1 | 9216 | bytes | observed | complete_for_scope | high | window \[1000000000,4000000000), device dev-1, detail channel | 4096 + 4096 + 1024 requested bytes on device dev-1. |
| successful\_allocations | all | unavailable | count | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | mapping-lifecycle is not in this fixture. Attempts are not successes. |
| copy\_original\_to\_bounce\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | copy-actual is not in this fixture. |
| copy\_bounce\_to\_original\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | copy-actual is not in this fixture. |
| live\_observed\_allocation\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | mapping-lifecycle is not in this fixture. |
| observed\_mapping\_lifetime\_ns | all | unavailable | nanoseconds | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | mapping-lifecycle is not in this fixture. |
| conversion\_request\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No conversion source in this fixture. |
| pool\_used\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No pool source in this fixture. |
| pool\_capacity\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No pool source in this fixture. |
| pool\_hiwater\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No pool source in this fixture. |

## Findings

| severity | code | explanation | scope | limitations | refs |
| --- | --- | --- | --- | --- | --- |
| warning | CAPTURE_INCOMPLETE | Capture incomplete: census: a sweep of the page tables is missing. | window \[1000000000,4000000000) | Counts exclude missing evidence. Terminal completeness requires a proven settlement protocol; repeating a capture does not by itself establish settlement. | source:census |

## Limitations

- Synthetic fixture: every value is authored test data; no guest was booted and no hook attached.
- This analyzer reduces bounce attempts and counter deltas only; lifecycle, copy, sync, conversion, and pool metrics are unavailable.
- No counter snapshots: attempt totals rest on the detail channel alone.
