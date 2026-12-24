<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Exposure policy examples

Five small policies, one directory each, with a page that says what the rule
does. They show the format; `docs/exposure-policy.md` explains it.

| Case | Rule | Source it needs |
| --- | --- | --- |
| [healthy-sharing](healthy-sharing/README.md) | no virtio queue request, with one exception | `dma-virtio-paths` |
| [seeded-sharing](seeded-sharing/README.md) | the same without the exception | `dma-virtio-paths` |
| [cleanup-quarantine](cleanup-quarantine/README.md) | every selected object is released | `object-lineage` |
| [incomplete-observation](incomplete-observation/README.md) | no state record, and a second source required | `egress-controls`, `sharing-census` |
| [pre-attach-baseline](pre-attach-baseline/README.md) | no sharing record | `sharing-census` |

Each policy names the profile `pinned-at-execution`, which no capture has. Put
the profile of each source of your capture there: it is `profile_id` under
`exposure.sources` in `session.json`. Also set `platform` to the platform of
your guest. Choose both before you look at the result; do not change a policy
afterwards to make a capture fit.

## Try all five without hardware

From the unpacked bundle. The [synthetic
reference](../observations-compare/README.md) was made with the profile
`prof-1`, so put that into copies of the policies:

```sh
dir=$(mktemp -d)
for name in healthy-sharing seeded-sharing cleanup-quarantine pre-attach-baseline incomplete-observation; do
  sed 's/"pinned-at-execution"/"prof-1"/g' "examples/exposure/$name/policy.json" > "$dir/$name.json"
  ./bin/memveil report --policy "$dir/$name.json" --format json examples/observations-compare/reference
done
```

All five commands exit 0: the rules were checked. None says that the capture
conforms. Four report `unavailable`, because a required source is missing.
`pre-attach-baseline` reports `inconclusive`, because its source is not
complete. With `--strict` all five exit 4, and a proved violation exits 5.

A rule that matches no record can report `conforms` when its source is complete.
Check in the case page that the rule can match what your recording holds.
