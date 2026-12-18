<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Ordinary guest: two observation windows

Run this opt-in helper **inside an authorized disposable ordinary Linux guest** with a working MemVeil candidate and the privileges its `record` admission requires. It does not configure the host, mount devices, or change kernel settings. It runs `doctor`, records one idle window and a separate window containing a bounded 32 MiB write to a file it creates and removes under the new output directory, then renders text and JSON reports. Both capture windows are distinct, not simultaneous. A successful process exit does not establish complete measurement or prove a causal effect. Check each report's source status, gaps and terminal quality; the disk write need not produce a change in these observation families.

```sh
# Run as the user needed by your guest's record admission.
MEMVEIL=/path/to/bin/memveil \
MEMVEIL_PROFILES_DIR=/path/to/profiles \
bash ./examples/ordinary-observations/run.sh /tmp/memveil-observation-example
```

The output path must not already exist. Omit `MEMVEIL_PROFILES_DIR` when the installed executable can locate its packaged profiles. Set `MEMVEIL_PROFILE` to a profile ID or path only if that explicit binding is required. `DURATION_SECONDS` defaults to 8 and accepts 4–300. The helper requires `bash`, `dd`, `grep` and standard Linux utilities. It stops on admission or readiness failure; it never substitutes fixture data. Its artifacts and logs can contain operational metadata, so review them before sharing.

Use `doctor.txt`, `idle.report.txt` and `io.report.txt` first. The full captures are in `idle/` and `io/`. A missing source is not an observed zero, and separate samples do not imply simultaneous observation. The helper does not assert these intentionally different workloads are comparable: use `memveil compare` only with truthful explicit workload, role and epoch bindings and compatible sealed captures. A refused comparison or partial report is a result, not a successful measurement.

The helper has not been live-qualified on every kernel; a blocked environment should leave its refusal visible. It does not demonstrate confidential-guest behavior or host access.
