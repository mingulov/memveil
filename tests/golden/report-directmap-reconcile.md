# Memveil report `synthetic-census-directmap-pair`

- summary: attempts withheld, requested bytes withheld in 0.01 s
- summary devices: none recorded
- summary pool: used unavailable of unavailable capacity
- summary scope: proves nothing (attempts uncounted); does not prove bouncing occurred, bytes moved, or DMA ran
- synthetic: yes
- engine: memveil-0.4.0
- integrity: verified (verified bytes=0, events=0); literal capture bytes match SHA-256; no authenticity claim; commitment=verified
- verdict: partial_unknown_loss (loss >=0.00%, 0 delivered)
- window: [10000000,20000000)
- duration: 0.010000000 s (10000000 ns)
- environment: mode=unknown detection=unverified attestation=not_performed (recorded, not verified by memveil) evidence=0
- recorded kernel.release: unavailable (no captured provenance)
- recorded profile.decision: unavailable (no captured provenance)
- recorded measurement\_scope: unavailable (no captured provenance)
- devices: 0

## Devices

| device_id | name | driver | identity |
| --- | --- | --- | --- |

## Capabilities

| capability | status | grade | reason |
| --- | --- | --- | --- |
| bounce\_attempts | unavailable | none | Synthetic control did not select this source. |
| mapping\_lifecycle | unavailable | none | Synthetic control did not select this source. |
| copy\_bytes | unavailable | none | Synthetic control did not select this source. |
| sync\_requests | unavailable | none | Synthetic control did not select this source. |
| conversion\_results | unavailable | none | Synthetic control did not select this source. |
| region\_state | unavailable | none | Synthetic control did not select this source. |
| pool\_stats | unavailable | none | Synthetic control did not select this source. |
| task\_context | unavailable | none | Synthetic control did not select this source. |

## Quality

| channel | status | loss | scope | reason |
| --- | --- | --- | --- | --- |
| detail | unavailable | unknown | attempt source did not run | Producer detail status unavailable (loss unknown); attempt source did not run. |
| aggregate | unavailable | unknown | counter snapshots | No counter snapshots in this fixture. |
| correlation | not_applicable | unknown | event relations | No related event channels. |
| baseline | not_applicable | unknown | attempt baseline | No attempt baseline asserted. |
| terminal | partial | unknown | capture finalization | Synthetic control does not assert live settlement. |

## Exposure

| source | capability | status | reason | profile | cell | window | detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| direct-map-census | census | available | none | synthetic-census-directmap | ordinary-linux | [11000000,12000000) | complete_for_scope/unknown |
| direct-map-census | census | available | none | synthetic-census-directmap | ordinary-linux | [18000000,19000000) | complete_for_scope/unknown |

| object | generation | class | lifecycle | state |
| --- | --- | --- | --- | --- |

| sample | source | units | atomicity | counts | visited | returned | detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| direct-map-baseline | direct-map-census | count | interval | direct-1g-leaves=1, direct-2m-leaves=1, direct-4k-slots=19, direct-enc-marked-slots=5, direct-unmapped-slots=3 | 262678 | 262678 | complete_for_scope/unknown |
| direct-map-close | direct-map-census | count | interval | direct-1g-leaves=1, direct-2m-leaves=1, direct-4k-slots=19, direct-enc-marked-slots=5, direct-unmapped-slots=3 | 262678 | 262678 | complete_for_scope/unknown |

| reconcile class | compatibility | delta | reason |
| --- | --- | --- | --- |
| direct-4k-slots | compatible | +0 |  |
| direct-2m-leaves | compatible | +0 |  |
| direct-1g-leaves | compatible | +0 |  |
| direct-unmapped-slots | compatible | +0 |  |
| direct-enc-marked-slots | compatible | +0 |  |

## Metrics

| name | dimensions | value | unit | measurement | coverage | confidence | scope | notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bounce\_attempts | all | unavailable | count | unavailable | unavailable | high | window \[10000000,20000000), all devices | No attempt source in this fixture. |
| requested\_bounce\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No attempt source in this fixture. |
| successful\_allocations | all | unavailable | count | unavailable | unavailable | high | window \[10000000,20000000), all devices | No map\_result source in this fixture; attempts are not successes. |
| copy\_original\_to\_bounce\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No copy source in this fixture. |
| copy\_bounce\_to\_original\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No copy source in this fixture. |
| live\_observed\_allocation\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No lifecycle source in this fixture. |
| observed\_mapping\_lifetime\_ns | all | unavailable | nanoseconds | unavailable | unavailable | high | window \[10000000,20000000), all devices | No lifecycle source in this fixture. |
| conversion\_request\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No conversion source in this fixture. |
| known\_shared\_region\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No region source in this fixture. |
| pool\_used\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No pool source in this fixture. |
| pool\_capacity\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No pool source in this fixture. |
| pool\_hiwater\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[10000000,20000000), all devices | No pool source in this fixture. |

## Findings

| severity | code | explanation | scope | limitations | refs |
| --- | --- | --- | --- | --- | --- |
| warning | CAPTURE_INCOMPLETE | Capture incomplete: Detail evidence incomplete: Producer detail status unavailable (loss unknown); attempt source did not run.; Terminal evidence incomplete: Synthetic control does not assert live settlement.. | window \[10000000,20000000) | Counts exclude missing evidence. Terminal completeness requires a proven settlement protocol; repeating a capture does not by itself establish settlement. | channel:detail, channel:terminal |
| warning | PROBE_UNAVAILABLE | Detail probe unavailable: Producer detail status unavailable (loss unknown); attempt source did not run. | window \[10000000,20000000) | The detail channel carries no measurements; rerun with the probe attached. |  |

## Limitations

- Synthetic fixture: every value is authored test data; no guest was booted and no hook attached.
- This analyzer reduces bounce attempts and counter deltas only; lifecycle, copy, sync, conversion, region, pool, and task-context metrics are unavailable.
- No counter snapshots: attempt totals rest on the detail channel alone.
