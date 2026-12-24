<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# No unexpected queue request

`policy.json` allows no virtio queue request and has no exception. It is the
rule of [healthy-sharing](../healthy-sharing/README.md) without the exception,
and like that one it matches no record of a real recording today.

With a recording of your own, put the profile of the source into a copy of the
policy:

```sh
sed 's/"pinned-at-execution"/"PROFILE_ID"/g' examples/exposure/seeded-sharing/policy.json > my-policy.json
./bin/memveil report --policy my-policy.json DIR
```

See the [other cases](../README.md).
