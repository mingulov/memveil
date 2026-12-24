<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Policy examples

A policy is a small file that says which records a recording may hold. These
three show the format that `docs/exposure-policy.md` explains.

A policy does not tell you which memory your host can read. For that, run
`memveil shared`.

No recording of this version is complete enough for a policy result of
`conforms`. A real recording gives `violates`, `inconclusive` or `unavailable`,
so a policy can prove that something was there, not that it was absent.

## Use one with your own recording

Two of the files name the profile `pinned-at-execution`, which no recording
has. Put the profile of your recording there: it is `profile_id` under
`exposure.sources` in `session.json`. Set `platform` to the platform of your
guest. Choose both before you look at the result.

```sh
sudo memveil record --output DIR --capability exposure-context
```

```sh
sed 's/"pinned-at-execution"/"PROFILE_ID"/g' examples/policies/config-deviation.json > my-policy.json
```

```sh
memveil report --policy my-policy.json DIR
```

## config-deviation.json

[config-deviation policy](config-deviation.json) allows no configuration
record of the source `egress-controls`.

- prerequisites: platform cell `ordinary-linux`, a recording with
  `--capability exposure-context`.
- expected findings: a configuration record is a violation. Such a recording
  has several, about disks, crash dumps and hibernation for example, so it is
  violated. Without the source the result is `unavailable`.

## incomplete-observation.json

[incomplete-observation policy](incomplete-observation.json) has the same rule
and also requires the source `sharing-census`, which gives no record to any
rule. It shows what a missing source does.

- prerequisites: platform cell `ordinary-linux`, a recording that lacks a
  required source.
- expected findings: a recording with `--capability exposure-context` violates
  the rule, and the reason names the missing source too. Without any record the
  result is `unavailable`, never `conforms`.

## dma-queue-demo.json

[dma-queue-demo policy](dma-queue-demo.json) is made for the made-up recording
`ordinary-dma-synthetic` that ships with the package. Neither file needs a
change:

```sh
./bin/memveil report --policy examples/policies/dma-queue-demo.json \
  --format json examples/ordinary-dma-synthetic
```

- prerequisites: platform cell `ordinary-linux`, the recording above.
- expected findings: the rule `no-queue-use` is `violates`, because the
  recording holds a use of a virtio queue. The rule `device-peer-permitted`
  allows that use by an exception but stays `inconclusive`: records may have
  been lost, so other uses cannot be ruled out.

The command exits 0; with `--strict` it exits 5, because a violation was
proved. The recording is made up: this says nothing about a real device or
host.
