#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Install or unpack every release file in a clean container of each
# supported distribution, then run it there. Loads no eBPF.
#
# Usage: tests/package/install_matrix.sh DIST_DIR [PREVIOUS_DIR]
# With PREVIOUS_DIR, the DEB and RPM of an older release, also install
# the old package, upgrade to the new one and remove it.
# Prints "PASS IMAGE FILE" or "FAIL IMAGE FILE REASON" for each file;
# exits 1 on any FAIL. An image that cannot be pulled is a FAIL.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ ! -d "$1" ] || [ ! -d "${2:-$1}" ]; then
  echo "usage: install_matrix.sh DIST_DIR [PREVIOUS_DIR]" >&2
  exit 2
fi
dist=$(cd "$1" && pwd)
previous=$(cd "${2:-$1}" && pwd)
if command -v podman >/dev/null; then engine=podman; else engine=docker; fi

shopt -s nullglob
debs=("$dist"/*.deb)
rpms=("$dist"/*.rpm)
archives=("$dist"/memveil-*-linux-x86_64-musl.tar.gz)
programs=("$dist"/memveil-*-linux-x86_64-musl)
old_debs=("$previous"/*.deb)
old_rpms=("$previous"/*.rpm)

# Runs in the container, with no network: a file that needs anything
# from outside fails. $1 is the kind, $2 the file, $3 the archive,
# $4 the older package of an upgrade.
inside=$(cat <<'INSIDE'
set -eu
cd /tmp
case $1 in
  upgrade-deb) apt-get install -y "/previous/$4" ;;
  upgrade-rpm) dnf install -y --disablerepo='*' "/previous/$4" ;;
esac
# Another version before than after shows that the upgrade is real.
case $1 in upgrade-*) before=$(memveil version) ;; esac
case $1 in
  deb|upgrade-deb)
    apt-get install -y "/dist/$2"
    program=$(command -v memveil)
    example=/usr/share/memveil/docs/examples/real-capture ;;
  rpm|upgrade-rpm)
    dnf install -y --disablerepo='*' "/dist/$2"
    program=$(command -v memveil)
    example=/usr/share/memveil/docs/examples/real-capture ;;
  archive)
    mkdir unpacked
    tar -xzf "/dist/$2" -C unpacked --strip-components=1
    program=/tmp/unpacked/bin/memveil
    example=/tmp/unpacked/examples/real-capture ;;
  program)
    mkdir empty
    cp "/dist/$2" empty/memveil
    chmod 0755 empty/memveil
    program=/tmp/empty/memveil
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
# doctor FILE SOURCE: a verdict from the profiles in SOURCE.
doctor() {
  rc=0
  "$1" doctor > doctor.txt 2>&1 || rc=$?
  grep '^verdict: ' doctor.txt || { cat doctor.txt >&2; echo "no verdict, exit $rc" >&2; exit 1; }
  case $rc in 0|3) ;; *) echo "doctor exit $rc" >&2; exit 1 ;; esac
  grep -x "profile-source: $2" doctor.txt
  grep '^profile-sha256: ' doctor.txt > "$2.sha"
}
case $1 in
  program)
    # The bare file, alone in its directory; then the same file unpacked.
    test "$(ls /tmp/empty)" = memveil
    cd /tmp/empty
    "$program" doctor > /tmp/lone.txt 2>&1 || true
    test "$(ls)" = memveil || { echo "doctor wrote a file" >&2; exit 1; }
    cd /tmp
    doctor "$program" built-in
    doctor /tmp/unpacked/bin/memveil directory
    test "$(cat built-in.sha)" = "$(cat directory.sha)" \
      || { echo "built-in and packaged profile differ" >&2; exit 1; } ;;
  *) doctor "$program" directory ;;
esac
case $1 in
  upgrade-*)
    after=$(memveil version)
    test "$before" != "$after" || { echo "no upgrade: $after before and after" >&2; exit 1; } ;;
esac
case $1 in
  upgrade-deb) apt-get remove -y memveil ;;
  upgrade-rpm) dnf remove -y --disablerepo='*' memveil ;;
  *) exit 0 ;;
esac
for left in /usr/bin/memveil /usr/lib/memveil /usr/share/memveil /var/lib/memveil; do
  test ! -e "$left" || { echo "$left is left after removal" >&2; exit 1; }
done
INSIDE
)

failed=0
fail() {
  echo "FAIL $1 $2 $3"
  failed=1
}

# check IMAGE KIND COUNT [FILE [OLD_FILE]]
check() {
  local image=$1 kind=$2 count=$3 file=${4:-} old=${5:-} name log
  if [ "$count" -ne 1 ]; then
    fail "$image" "$kind" "want one file, found $count"
    return
  fi
  file=${file##*/}
  old=${old##*/}
  name=${old:+$old -> }$file
  if [ "$pulled" -ne 1 ]; then
    fail "$image" "$name" "cannot pull the image"
  elif log=$("$engine" run --rm --network none --volume "$dist:/dist:ro,z" \
      --volume "$previous:/previous:ro,z" \
      "docker.io/library/$image" sh -c "$inside" sh "$kind" "$file" "$archive" "$old" 2>&1); then
    echo "PASS $image $name"
  else
    fail "$image" "$name" "$(printf '%s\n' "$log" | tail -n 1)"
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
  if [ "$#" -lt 2 ]; then continue; fi
  case $image in
    # 0.5.0 needs glibc 2.35, which this one lacks.
    almalinux:9) ;;
    debian:*|ubuntu:*) check "$image" upgrade-deb "${#old_debs[@]}" "${debs[0]:-}" "${old_debs[@]}" ;;
    *) check "$image" upgrade-rpm "${#old_rpms[@]}" "${rpms[0]:-}" "${old_rpms[@]}" ;;
  esac
done
exit "$failed"
