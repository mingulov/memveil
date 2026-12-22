<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Ordinary guest: two observation windows

Run this opt-in helper **inside an authorized disposable ordinary Linux guest** with a working MemVeil candidate and the privileges its `record` admission requires. It does not configure the host, mount devices, or change kernel settings. It runs `doctor`, records one idle window and a separate window containing a bounded 32 MiB write to a file it creates and removes under the new output directory, then renders text and JSON reports. Both capture windows are distinct, not simultaneous. A successful process exit does not establish complete measurement or prove a causal effect. Check each report's source status, gaps and terminal quality; the disk write need not produce a change in these observation families.

```sh
# Run as the user needed by your guest's record admission.
MEMVEIL=/path/to/bin/memveil \
MEMVEIL_PROFILES_DIR=/path/to/profiles \
bash ./examples/ordinary-observations/run.sh /path/to/guest-scratch/memveil-observation-example
```

The output path must not already exist. Choose an owned disk-backed scratch directory if you intend storage I/O: `/tmp` can be memory-backed. A completed file write alone does not establish block I/O. Omit `MEMVEIL_PROFILES_DIR` when the installed executable can locate its packaged profiles. Set `MEMVEIL_PROFILE` to a profile ID or path only if that explicit binding is required. `DURATION_SECONDS` defaults to 8 and accepts 4–300. Each recording caps event data at 8 MiB. The helper requires `bash`, Python 3, `dd`, `timeout`, `grep` and standard Linux utilities. It stops on admission or readiness failure; it never substitutes fixture data. Its artifacts and logs can contain operational metadata, so review them before sharing.

Use `doctor.txt`, `idle.report.txt` and `io.report.txt` first. The full captures are in `idle/` and `io/`. `workload-window.json` contains only relative times and the write size or an explicit refusal reason. `contained` means the completed write and sync were bracketed on the same monotonic clock inside the verified active capture's recorded window and before that window's start plus the requested duration. This is stricter than the recorder, which counts the duration from its `ready` line, so a slow start can leave a covered write unproven. It does not show that any source sampled during the write or observed its effects. If that timing cannot be established the helper exits 3 and leaves the available reports and reason; it does not substitute a successful control. The receipt is for timing only; keep raw captures and diagnostics private until reviewed. A missing source is not an observed zero, and separate samples do not imply simultaneous observation. The helper does not assert these intentionally different workloads are comparable: use `memveil compare` only with truthful explicit workload, role and epoch bindings and compatible sealed captures. A refused comparison or partial report is a result, not a successful measurement.

The helper has not been live-qualified on every kernel; a blocked environment should leave its refusal visible. It does not demonstrate confidential-guest behavior or host access.

## Put two owner states around one snapshot

This optional control uses one page of generated data on an owned scratch
filesystem. It requires Linux x86-64, Python 3.13 or newer and a filesystem
that supports Linux open-file-description (OFD) advisory locks. It uses
only the ordinary mapping/context capture; it does not raise privileges
or attach extra probes.

```sh
python3.13 ./examples/ordinary-observations/snapshot-control.py \
  --memveil ./bin/memveil --profiles-dir ./profiles \
  /path/to/your/guest-scratch
```

The example opens one generated file twice and creates two read-only views
at the same offset for each open. After closing the original descriptors,
it processes both, closes one view from each, then closes the last view
from only the first open. After native capture completion it checks the
remaining mark before explicitly closing that last view. The temporary
file and capture are removed; the command prints only the result and
capture-relative times.

Read the two parts of the result separately:

- `external_owner_control`: presence of the two marks for these specific
  opens, checked by the owner. The first mark can disappear while a view
  of the same file and offset remains held by the second open.
- `native_snapshot`: the actual verified mapping-inventory read span,
  available counts and source status. The span can be in the close tail,
  after the requested active window. The marks are **not** observations
  made by MemVeil, nor part of its verified capture. Neither half measures
  all references, physical page residency or erasure.

The example refuses with exit 3 if it cannot establish both the owner
sequence and its ordering around one usable native sweep. It does not
substitute a replay, treat missing counts as zero, or infer continuity
from the snapshot.
