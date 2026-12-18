# Memveil report `cap-1569382260-192`

- summary: attempts withheld, requested bytes withheld in 25.18 s
- summary devices: none recorded
- summary pool: used 0 bytes of 64 MiB (67108864 bytes) capacity
- summary scope: proves nothing (attempts uncounted); does not prove bouncing occurred, bytes moved, or DMA ran
- synthetic: no
- engine: memveil-0.4.0
- integrity: verified (verified bytes=10901, events=26); literal capture bytes match SHA-256; no authenticity claim; commitment=absent
- verdict: partial_unknown_loss (loss >=0.00%, 0 delivered)
- window: [1573262255,26750788389)
- duration: 25.177526134 s (25177526134 ns)
- environment: mode=none detection=kernel_reported attestation=not_performed (recorded, not verified by memveil) evidence=15
- recorded kernel.release: 7.2.13-200.fc44.x86\_64
- recorded profile.decision: candidate linux-x86\_64-7.0-reference: live interfaces verified (profile unvalidated)
- recorded measurement\_scope: unavailable (no captured provenance)
- devices: 0

## Devices

| device_id | name | driver | identity |
| --- | --- | --- | --- |

## Capabilities

| capability | status | grade | reason |
| --- | --- | --- | --- |
| bounce\_attempts | unavailable | candidate | Attempt source not selected. |
| mapping\_lifecycle | unavailable | none | No map\_result source in this capture. |
| copy\_bytes | unavailable | none | No copy source in this capture. |
| sync\_requests | unavailable | none | No sync source in this capture. |
| conversion\_results | unavailable | none | No conversion source in this capture. |
| region\_state | unavailable | none | No region source in this capture. |
| pool\_stats | partial | none | default-pool debugfs samples at capture start and close plus 24 periodic samples (1s cadence) |
| task\_context | unavailable | none | No observer context in this capture. |

## Quality

| channel | status | loss | scope | reason |
| --- | --- | --- | --- | --- |
| detail | partial | unknown | attempt source did not run | Producer detail status partial (loss unknown); attempt source did not run. |
| aggregate | unavailable | unknown | counter snapshots | No counter snapshots in this capture. |
| correlation | not_applicable | unknown | correlated lifecycle events | no cross-event correlation in scope |
| baseline | not_applicable | unknown | attempt metrics | Attempt metrics need no baseline. |
| terminal | partial | unknown | capture finalization | stop partial: quiescence unproven |

## Exposure

| source | capability | status | reason | profile | cell | window | detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| sharing-census | census | partial | channel-not-recorded | linux-x86_64-7.0-reference | ordinary-linux | [1573262255,26750788389) | partial/unknown |
| direct-map-census | census | available | none | linux-x86_64-7.0-reference | ordinary-linux | [1573625349,1640625349) | complete_for_scope/unknown |
| direct-map-census | census | available | none | linux-x86_64-7.0-reference | ordinary-linux | [26574804240,26614804240) | complete_for_scope/unknown |

| object | generation | class | lifecycle | state |
| --- | --- | --- | --- | --- |

| sample | source | units | atomicity | counts | visited | returned | detail |
| --- | --- | --- | --- | --- | --- | --- | --- |
| census-sweep-bytes | sharing-census | bytes | interval | pool-capacity-bytes=67108864, pool-hiwater-bytes=0, pool-used-bytes=0 | 4 | 3 | partial/unknown |
| census-sweep-count | sharing-census | count | interval | (none) | 4 | 0 | partial/unknown |
| direct-map-baseline | direct-map-census | count | interval | direct-1g-leaves=0, direct-2m-leaves=2029, direct-4k-slots=9724, direct-enc-marked-slots=0, direct-unmapped-slots=262148 | 1310720 | 1310720 | complete_for_scope/unknown |
| direct-map-close | direct-map-census | count | interval | direct-1g-leaves=0, direct-2m-leaves=2029, direct-4k-slots=9724, direct-enc-marked-slots=0, direct-unmapped-slots=262148 | 1310720 | 1310720 | complete_for_scope/unknown |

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
| bounce\_attempts | all | unavailable | count | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No attempt source in this capture. |
| requested\_bounce\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No attempt source in this capture. |
| successful\_allocations | all | unavailable | count | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No map\_result source in this capture; attempts are not successes. |
| copy\_original\_to\_bounce\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No copy source in this capture. |
| copy\_bounce\_to\_original\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No copy source in this capture. |
| live\_observed\_allocation\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No lifecycle source in this capture. |
| observed\_mapping\_lifetime\_ns | all | unavailable | nanoseconds | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No lifecycle source in this capture. |
| conversion\_request\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No conversion source in this capture. |
| known\_shared\_region\_bytes | all | unavailable | bytes | unavailable | unavailable | high | window \[1573262255,26750788389), all devices | No region source in this capture. |
| pool\_used\_bytes | pool=swiotlb-default | 0 | bytes | observed | partial | high | window \[1573262255,26750788389); pool swiotlb-default | Latest available usage sample. |
| pool\_capacity\_bytes | pool=swiotlb-default | 67108864 | bytes | observed | partial | high | window \[1573262255,26750788389); pool swiotlb-default | Latest available capacity sample. |
| pool\_pressure\_samples | pool=swiotlb-default | 0 | count | observed | partial | high | window \[1573262255,26750788389); pool swiotlb-default | Consecutive qualifying samples (26 total, 0 invalid); pressure needs 3. |
| pool\_hiwater\_bytes | pool=swiotlb-default | 0 | bytes | observed | partial | high | window \[1573262255,26750788389); pool swiotlb-default; allocator lifetime, reset epoch unproved | Latest allocator high-water mark. Lifetime scope: the sampler never resets it, so the reset epoch is unproved. |

## Findings

| severity | code | explanation | scope | limitations | refs |
| --- | --- | --- | --- | --- | --- |
| warning | CAPTURE_INCOMPLETE | Capture incomplete: Detail evidence incomplete: Producer detail status partial (loss unknown); attempt source did not run.; Terminal evidence incomplete: stop partial: quiescence unproven. | window \[1573262255,26750788389) | Counts exclude missing evidence. Terminal completeness requires a proven settlement protocol; repeating a capture does not by itself establish settlement. | channel:detail, channel:terminal |

## Limitations

- This analyzer reduces bounce attempts, counter deltas, and observed lifecycle/pool scope; conversion, region, and task-context metrics are unavailable.
- No counter snapshots: attempt totals rest on the detail channel alone.
