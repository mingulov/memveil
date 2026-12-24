<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Sharing that was there before

`policy.json` allows no sharing record of `sharing-census`, the source of
`--capability census`. A census counts the memory that is shared; it makes no
record for a single share, so this rule matches nothing.

What it shows: a capture without complete census detail is `inconclusive`. A
missing baseline is never read as "nothing was shared before". To see how much
is shared, use `memveil shared`.

With a recording of your own, put the profile of the source into a copy of the
policy:

```sh
sed 's/"pinned-at-execution"/"PROFILE_ID"/g' examples/exposure/pre-attach-baseline/policy.json > my-policy.json
./bin/memveil report --policy my-policy.json DIR
```

See the [other cases](../README.md).
