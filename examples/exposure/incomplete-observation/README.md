<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# A missing source is never a pass

`policy.json` allows no state record of `egress-controls` and also requires
`sharing-census`, which gives no record to any rule. It shows what a missing
source does.

A recording with `--capability exposure-context` has state records, for example
about disks, crash dumps and hibernation. So the rule is violated, even though
`sharing-census` is missing; the reason names the missing source too. Without
any record the result would be `unavailable`, never `conforms`.

With a recording of your own, put the profile of the source into a copy of the
policy:

```sh
sed 's/"pinned-at-execution"/"PROFILE_ID"/g' examples/exposure/incomplete-observation/policy.json > my-policy.json
./bin/memveil report --policy my-policy.json DIR
```

See the [other cases](../README.md).
