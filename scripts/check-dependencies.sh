#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Check every Cargo.lock of the repository with cargo-deny:
#   scripts/check-dependencies.sh policy      bans, licenses, sources
#   scripts/check-dependencies.sh advisories  known holes, yanked crates
#
# "policy" depends only on the change itself. "advisories" can turn red
# without a change, so CI only warns about it in a pull request.
set -euo pipefail

case "$#:${1:-}" in
  1:policy) checks=(bans licenses sources) ;;
  1:advisories) checks=(advisories) ;;
  *) echo "usage: $0 policy|advisories" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."

# From Git, so that a new lock file is checked without an edit here.
locks=$(git ls-files --cached --others --exclude-standard -- \
  Cargo.lock '*/Cargo.lock')
if [[ -z $locks ]]; then
  echo "check-dependencies: no Cargo.lock found" >&2
  exit 1
fi
failed=()
while IFS= read -r lock; do
  dir=$(dirname "$lock")
  # A crate's own policy wins; the test tools follow the one at the root.
  policy=deny.toml
  if [[ -f $dir/deny.toml ]]; then policy=$dir/deny.toml; fi
  echo "== $lock ($policy): ${checks[*]}"
  cargo-deny --locked --manifest-path "$dir/Cargo.toml" \
    --config "$policy" check "${checks[@]}" || failed+=("$lock")
done <<<"$locks"
if ((${#failed[@]})); then
  if [[ $1 == advisories && ${GITHUB_EVENT_NAME:-} == pull_request ]]; then
    for lock in "${failed[@]}"; do
      echo "::warning file=$lock::advisory check failed for $lock:" \
        "only a warning here, an error on main"
    done
  fi
  echo "check-dependencies: failed: ${failed[*]}" >&2
  exit 1
fi
