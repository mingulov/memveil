#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Install packages in a CI job: scripts/install-ci-packages.sh PACKAGE...
#
# Reads only Ubuntu's own package lists. The runner image also has lists of
# other vendors, and a fault there must not fail a job that needs none of
# them. Nothing in /etc/apt changes.
set -euo pipefail

if (($# == 0)); then
  echo "usage: $0 PACKAGE..." >&2
  exit 2
fi
lists=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -r $lists ]]; then
  echo "install-ci-packages: $lists is missing: not an Ubuntu system?" >&2
  exit 1
fi
root=()
if ((EUID != 0)); then root=(sudo); fi
apt=("${root[@]}" env DEBIAN_FRONTEND=noninteractive apt-get
  -o "Dir::Etc::sourcelist=$lists" -o Dir::Etc::sourceparts=-
  -o Acquire::Retries=5)

# A mirror in the middle of an update needs a fresh list, not only a retry.
tries=4
for ((try = 1; ; try++)); do
  if "${apt[@]}" update && "${apt[@]}" install -y --no-install-recommends "$@"; then
    exit 0
  fi
  if ((try == tries)); then break; fi
  echo "install-ci-packages: try $try of $tries failed" >&2
  sleep $((try * 15))
done
echo "install-ci-packages: gave up after $tries tries" >&2
exit 1
