# Memveil report `attempts-3-session`

- summary: attempts 1, requested bytes 100 bytes in 3.00 s
- summary devices: dev-1 (a"b\\c\|d\_e\*f\[g\]h\`i&amp;&lt;j&gt;k): attempts 1, requested bytes 100 bytes
- summary pool: used unavailable of unavailable capacity
- summary scope: proves bounce attempts were counted; does not prove bytes were copied or DMA succeeded
- synthetic: yes
- engine: memveil-0.5.0
- integrity: legacy_unverified (verified bytes=0, events=0); arithmetic is unverified; completeness withheld; commitment=absent
- verdict: partial_unknown_loss (loss >=0.00%, 1 delivered)
- window: [1000000000,4000000000)
- duration: 3.000000000 s (3000000000 ns)
- environment: mode=unknown detection=unverified attestation=not_performed (recorded, not verified by memveil) evidence=0
- recorded kernel.release: unavailable (no captured provenance)
- recorded profile.decision: unavailable (no captured provenance)
- recorded measurement\_scope: unavailable (no captured provenance)
- devices: 1

## Devices

| device_id | name | driver | identity |
| --- | --- | --- | --- |
| dev-1 | a"b\\c\|d\_e\*f\[g\]h\`i&amp;&lt;j&gt;k | dr\\nv�e | resolved |

## Capabilities

| capability | status | grade | reason |
| --- | --- | --- | --- |
| bounce\_attempts | verified | none | Fictional successful state for analyzer tests; this session is synthetic. |
| mapping\_lifecycle | unavailable | none | No map\_result source in this fixture. |
| copy\_bytes | unavailable | none | No copy source in this fixture. |
| sync\_requests | unavailable | none | No sync source in this fixture. |
| conversion\_results | unavailable | none | No conversion source in this fixture. |
| region\_state | unavailable | none | No region source in this fixture. |
| pool\_stats | unavailable | none | No pool source in this fixture. |
| task\_context | unavailable | none | No observer context in this fixture. |

## Quality

| channel | status | loss | scope | reason |
| --- | --- | --- | --- | --- |
| detail | partial | 0 | 1 bounce\_attempt event | Capture integrity unverified; Authored fixture: no loss. |
| aggregate | unavailable | unknown | counter snapshots | Capture integrity unverified; No counter snapshots in this fixture. |
| correlation | partial | 0 | attempt counting | Capture integrity unverified; Attempt counting needs no cross-event correlation. |
| baseline | not_applicable | unknown | attempt metrics | Capture integrity unverified; Attempt metrics need no baseline. |
| terminal | partial | 0 | authored fixture finalization | Capture integrity unverified; Authored fixture: finalized. |

## Metrics

| name | dimensions | value | unit | measurement | coverage | confidence | scope | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bounce\_attempts | all | 1 | count | observed | partial | high | window \[1000000000,4000000000), all devices, detail channel | 1 detail event; no counter snapshots to compare. |
| bounce\_attempts | device=dev-1 | 1 | count | observed | partial | high | window \[1000000000,4000000000), device dev-1, detail channel | All 1 attempt observed device dev-1. |
| requested\_bounce\_bytes | all | 100 | bytes | observed | partial | high | window \[1000000000,4000000000), all devices, detail channel | 100 requested bytes across 1 attempt; allocation outcomes are unavailable in this fixture. |
| requested\_bounce\_bytes | device=dev-1 | 100 | bytes | observed | partial | high | window \[1000000000,4000000000), device dev-1, detail channel | 100 requested bytes on device dev-1. |
| successful\_allocations | all | unavailable | count | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No map\_result source in this fixture; attempts are not successes. |
| copy\_original\_to\_bounce\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No copy source in this fixture. |
| copy\_bounce\_to\_original\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No copy source in this fixture. |
| live\_observed\_allocation\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No lifecycle source in this fixture. |
| observed\_mapping\_lifetime\_ns | all | unavailable | nanoseconds | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No lifecycle source in this fixture. |
| conversion\_request\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No conversion source in this fixture. |
| known\_shared\_region\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No region source in this fixture. |
| pool\_used\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No pool source in this fixture. |
| pool\_capacity\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No pool source in this fixture. |
| pool\_hiwater\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1000000000,4000000000), all devices | No pool source in this fixture. |

## Findings

none

## Limitations

- Synthetic fixture: every value is authored test data; no guest was booted and no hook attached.
- This analyzer reduces bounce attempts and counter deltas only; lifecycle, copy, sync, conversion, region, pool, and task-context metrics are unavailable.
- No counter snapshots: attempt totals rest on the detail channel alone.
