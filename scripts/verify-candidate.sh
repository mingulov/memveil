#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Check the build attestation of every file in DIR against REPO.
# SOURCE_REF and SOURCE_DIGEST narrow the check to one ref or commit.
#
# Usage: scripts/verify-candidate.sh DIR REPO
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: verify-candidate.sh DIR REPO" >&2
  exit 2
fi
dir=$1
repo=$2
rules=(--signer-workflow "$repo/.github/workflows/release.yml" --deny-self-hosted-runners)
if [ -n "${SOURCE_REF:-}" ]; then rules+=(--source-ref "$SOURCE_REF"); fi
if [ -n "${SOURCE_DIGEST:-}" ]; then rules+=(--source-digest "$SOURCE_DIGEST"); fi

shopt -s nullglob dotglob
files=("$dir"/*)
if [ "${#files[@]}" -eq 0 ]; then
  echo "verify-candidate: no files in $dir" >&2
  exit 1
fi
failed=0
for file in "${files[@]}"; do
  if gh attestation verify "$file" --repo "$repo" "${rules[@]}" >/dev/null; then
    echo "PASS ${file##*/}"
  else
    echo "FAIL ${file##*/}"
    failed=1
  fi
done
exit "$failed"
