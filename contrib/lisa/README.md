<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# MemVeil in LISA

[LISA](https://github.com/microsoft/lisa) runs tests of Linux on virtual machines. `memveil.py` is
one tool class for it. It is no part of LISA, and MemVeil does not need it.

1. Put `memveil.py` beside your test suite.
2. Set the release, on the machine where LISA runs. The hash is in `SHA256SUMS` of the same release:

   ```sh
   export MEMVEIL_URL=https://github.com/mingulov/memveil/releases/download/vVERSION/memveil-VERSION-linux-x86_64-musl
   export MEMVEIL_SHA256=...
   ```

3. In a test:

   ```python
   from memveil import MemVeil

   result = node.tools[MemVeil].run(
       "shared --fail-if-kept 0 -- true", sudo=True, force_run=True)
   ```

Exit code 0 is a pass and 5 a failure. 3 and 4 are never a pass: raise `SkippedException` with the
last line of stderr. A whole test suite, and what each code means, is in
[Use MemVeil from a program](../../docs/for-tools.md#in-a-test-framework).

The tool downloads only that one file to the machine under test, and a file with another hash is not
used. Nothing is sent anywhere. A longer form of this class ran in a local guest, never on Azure.
