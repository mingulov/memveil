<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Every selected object is released

`policy.json` wants every selected object of `object-lineage` to reach the
status `released` before the recording ends.

The rule selects objects of the class `queue`. `object-lifetimes` records shared
ranges with the class `mapping`, so on a real recording this rule selects
nothing. To judge the shared ranges of an SEV-SNP guest, change `object_class`
to `mapping` and `platform` to `sev-snp`. This was not tried on a real guest.

An object that was not released is a fact, not yet a fault: a driver keeps
shared memory while it works.

With a recording of your own, put the profile of the source into a copy of the
policy:

```sh
sed 's/"pinned-at-execution"/"PROFILE_ID"/g' examples/exposure/cleanup-quarantine/policy.json > my-policy.json
./bin/memveil report --policy my-policy.json DIR
```

See the [other cases](../README.md).
