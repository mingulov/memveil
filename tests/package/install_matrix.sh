#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Install or unpack every release file in a clean container of each
# supported distribution, then run it there. Loads no eBPF.
#
# Usage: tests/package/install_matrix.sh DIST_DIR
# Prints "PASS IMAGE FILE" or "FAIL IMAGE FILE REASON" for each file;
# exits 1 on any FAIL. An image that cannot be pulled is a FAIL.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: install_matrix.sh DIST_DIR" >&2
  exit 2
fi
dist=$(cd "$1" && pwd)
if command -v podman >/dev/null; then engine=podman; else engine=docker; fi

shopt -s nullglob
debs=("$dist"/*.deb)
rpms=("$dist"/*.rpm)
archives=("$dist"/memveil-*-linux-x86_64-musl.tar.gz)
programs=("$dist"/memveil-*-linux-x86_64-musl)

# Runs in the container, with no network: a file that needs anything
# from outside fails. $1 is the kind, $2 the file, $3 the archive.
inside=$(cat <<'INSIDE'
set -eu
cd /tmp
case $1 in
  deb)
    apt-get install -y "/dist/$2"
    program=$(command -v memveil)
    example=/usr/share/memveil/docs/examples/real-capture ;;
  rpm)
    dnf install -y --disablerepo='*' "/dist/$2"
    program=$(command -v memveil)
    example=/usr/share/memveil/docs/examples/real-capture ;;
  archive)
    mkdir unpacked
    tar -xzf "/dist/$2" -C unpacked --strip-components=1
    program=/tmp/unpacked/bin/memveil
    example=/tmp/unpacked/examples/real-capture ;;
  program)
    cp "/dist/$2" memveil
    chmod 0755 memveil
    program=/tmp/memveil
    mkdir unpacked
    tar -xzf "/dist/$3" -C unpacked --strip-components=1
    example=/tmp/unpacked/examples/real-capture ;;
esac
want=$(sha256sum < "/dist/${3%.tar.gz}")
got=$(sha256sum < "$program")
test "$got" = "$want" || { echo "not the released program" >&2; exit 1; }
"$program" version > version.txt
grep '^memveil-' version.txt
"$program" report --format text "$example" > report.txt
grep 'bounce_attempts = 30' report.txt
INSIDE
)

failed=0
fail() {
  echo "FAIL $1 $2 $3"
  failed=1
}

check() {
  local image=$1 kind=$2 count=$3 file=${4:-} log
  if [ "$count" -ne 1 ]; then
    fail "$image" "$kind" "want one file, found $count"
    return
  fi
  file=${file##*/}
  if [ "$pulled" -ne 1 ]; then
    fail "$image" "$file" "cannot pull the image"
  elif log=$("$engine" run --rm --network none --volume "$dist:/dist:ro,z" \
      "docker.io/library/$image" sh -c "$inside" sh "$kind" "$file" "$archive" 2>&1); then
    echo "PASS $image $file"
  else
    fail "$image" "$file" "$(printf '%s\n' "$log" | tail -n 1)"
    printf '%s\n' "$log" | tail -n 20 >&2
  fi
}

archive=${archives[0]:-}
archive=${archive##*/}
for image in debian:13 ubuntu:22.04 ubuntu:26.04 fedora:45 almalinux:9 almalinux:10; do
  pulled=0
  if "$engine" pull --quiet "docker.io/library/$image" >/dev/null; then pulled=1; fi
  case $image in
    debian:*|ubuntu:*) check "$image" deb "${#debs[@]}" "${debs[@]}" ;;
    *) check "$image" rpm "${#rpms[@]}" "${rpms[@]}" ;;
  esac
  check "$image" archive "${#archives[@]}" "${archives[@]}"
  check "$image" program "${#programs[@]}" "${programs[@]}"
done
exit "$failed"
