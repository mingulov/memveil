<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Worked example: memory that stays shared

```sh
memveil shared --from examples/shared
memveil shared --from examples/shared --fail-if-kept 0
```

Both work on any computer, without root. The second ends with exit code 5.

The recording is from an AMD SEV-SNP guest on AWS with Ubuntu 26.04 and 4 GiB of memory, made with
a development build of MemVeil 0.7.0. A kernel module made for this test did what a driver with
faults does:

| The module | Pages of 4 KiB | On the screen |
| --- | ---: | --- |
| shared a buffer and gave it back while the command ran | 4 | `given back` |
| shared two buffers and kept them | 2 | `still shared`, 8 KiB in 2 ranges |
| gave a buffer back about 2 seconds after the command had ended | 1 | `GIVEN BACK LATE` |

The module wrote its own list of what it did. It says the same: 7 pages shared, 5 given back. In
the same guest the module also counted the shared pages of the direct map, the kernel's main list,
before and after three other recordings: 65,968 each time. MemVeil's total was that number and the
5 pages of the line `kernel image`, which are shared through another mapping.

The command shows nothing about who read the memory. No tool inside the guest can.
