#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# The work of action.yml: download a release, check it, and record while a
# command runs. Takes VERSION, COMMAND, LIMITS and OUTPUT from the
# environment. Exits as `memveil shared` does, with 2 for a wrong input and
# with 1 for a download that failed or is not the right one: it is never
# started.
set -euo pipefail

wrong() {
  echo "memveil action: $*" >&2
  exit 2
}

failed() {
  echo "memveil action: $*" >&2
  exit 1
}

version=${VERSION#v}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || wrong "version must be like 0.7.0"
case $version in
  0.[0-6].*) wrong "version must be 0.7.0 or newer" ;;
esac
[ "$(uname -sm)" = "Linux x86_64" ] || wrong "only Linux on x86-64 has a release"
[ -n "$COMMAND" ] || wrong "command is empty"
[[ $OUTPUT =~ ^[^-] && $OUTPUT != *$'\n'* ]] || wrong "output must be the name of a directory"
output=$OUTPUT
while [[ $output == */ ]]; do output=${output%/}; done
[ -n "$output" ] || wrong "output must be the name of a directory"

# Words, without what the shell does to them. No other option gets in.
read -r -d '' -a limits <<<"$LIMITS" || true
for word in "${limits[@]}"; do
  case $word in
    --strict | --fail-if-*) ;;
    -*) wrong "limits takes --strict and --fail-if-... only, not $word" ;;
  esac
done

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/memveil.XXXXXX")
name=memveil-$version-linux-x86_64-musl
base=https://github.com/mingulov/memveil/releases/download/v$version
for file in "$name" SHA256SUMS memveil.attestation.json; do
  curl -fsSL --retry 5 --retry-all-errors --connect-timeout 30 --max-time 300 \
    -o "$work/$file" "$base/$file" || failed "cannot download $file"
done
(cd "$work" && sha256sum -c --strict --ignore-missing SHA256SUMS) \
  || failed "the program is not the one of the release"
# The tag marks a release: test builds are attested too.
gh attestation verify "$work/$name" --repo mingulov/memveil \
  --source-ref "refs/tags/v$version" --bundle "$work/memveil.attestation.json" \
  || failed "nothing proves that the release workflow built the program"
chmod 0755 "$work" "$work/$name"

code=0
# sudo has a PATH of its own, without the tools of earlier steps.
sudo "$work/$name" shared --output "$output" --junit "$output.xml" \
  "${limits[@]}" -- env "PATH=$PATH" bash -eo pipefail -c "$COMMAND" || code=$?
{
  echo "recording=$output"
  echo "junit=$output.xml"
  echo "exit-code=$code"
} >>"$GITHUB_OUTPUT"
exit "$code"
