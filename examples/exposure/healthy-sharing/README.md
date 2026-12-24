<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# No unexpected queue request, with one exception

`policy.json` allows no virtio queue request, except from a device whose
`peer_class` is `host-device`. Such a request is a known deviation; any other is
a violation.

The rule selects records of `dma-virtio-paths` with `semantics` `request`.
Recordings have no such record today: their queue records are `lifecycle` and
`state`, and their mapping records `result`. So on a real recording this rule
matches nothing. It shows how a rule and an exception are written. For a rule
that finds something, see `dma-queue-demo.json` in `examples/policies`.

With a recording of your own, put the profile of the source into a copy of the
policy:

```sh
sed 's/"pinned-at-execution"/"PROFILE_ID"/g' examples/exposure/healthy-sharing/policy.json > my-policy.json
./bin/memveil report --policy my-policy.json DIR
```

See the [other cases](../README.md).
