#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Tell about a red weekly run in an issue: one open issue, a comment for each
# further run. Called by .github/workflows/weekly.yml with GH_REPO, RUN (the
# address of the run) and GITHUB_RUN_ID.
set -euo pipefail

work=$(mktemp -d)
cd "$work"

# The number of our issue with title $1 and state $2, if any.
find_issue() {
  # `--author` and `--app` of `gh` find nothing that a workflow wrote.
  gh issue list --state "$2" --search 'author:app/github-actions' \
    --limit 100 --json number,title | jq -r --arg title "$1" \
    'first(.[] | select(.title == $title) | .number) // empty'
}

gh api --paginate "repos/$GH_REPO/actions/runs/$GITHUB_RUN_ID/jobs" --jq \
  '.jobs[] | select(.conclusion | IN("failure", "cancelled", "timed_out"))
   | "- " + .name' > failed
{
  echo "$RUN"
  echo
  cat failed
  echo
  echo 'What to do: docs/dev/maintenance.md'
} > body

# About the next compiler once is enough, even when it is closed.
title='The newest nightly does not build kernel programs that load'
if grep -qx -- '- next-compiler' failed \
    && [ -z "$(find_issue "$title" all)" ]; then
  gh issue create --title "$title" --body-file body
fi
title='The weekly check is red'
if grep -qvx -- '- next-compiler' failed; then
  number=$(find_issue "$title" open)
  if [ -n "$number" ]; then
    gh issue comment "$number" --body-file body
  else
    gh issue create --title "$title" --body-file body
  fi
fi
