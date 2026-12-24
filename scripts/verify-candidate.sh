#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Check the build attestation of every file in DIR against REPO, once as
# GitHub keeps it and once from memveil.attestation.json, as users can.
# SOURCE_REF and SOURCE_DIGEST narrow the check to one ref or commit.
#
# Usage: scripts/verify-candidate.sh DIR REPO
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: verify-candidate.sh DIR REPO" >&2
  exit 2
fi
bundle=$1/memveil.attestation.json
rules=(--repo "$2" --signer-workflow "$2/.github/workflows/release.yml" --deny-self-hosted-runners)
if [ -n "${SOURCE_REF:-}" ]; then rules+=(--source-ref "$SOURCE_REF"); fi
if [ -n "${SOURCE_DIGEST:-}" ]; then rules+=(--source-digest "$SOURCE_DIGEST"); fi
test -s "$bundle" || { echo "verify-candidate: no $bundle" >&2; exit 1; }

checked=0
failed=0
for file in "$1"/*; do
  if [ "$file" = "$bundle" ]; then continue; fi
  checked=$((checked + 1))
  if gh attestation verify "$file" "${rules[@]}" >/dev/null \
      && gh attestation verify "$file" --bundle "$bundle" "${rules[@]}" >/dev/null; then
    echo "PASS ${file##*/}"
  else
    echo "FAIL ${file##*/}"
    failed=1
  fi
done
test "$checked" -gt 0 || { echo "verify-candidate: no files in $1" >&2; exit 1; }
exit "$failed"
