#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Two separate, opt-in windows on a disposable ordinary Linux guest.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
out=$1
if ! mkdir -- "$out"; then
    echo "Refusing to overwrite an existing output directory: $out" >&2
    exit 2
fi
out=$(cd -- "$out" && pwd -P)
memveil=${MEMVEIL:-memveil}
duration=${DURATION_SECONDS:-8}
if ! [[ $duration =~ ^[0-9]+$ ]] || ((duration < 4 || duration > 300)); then
    echo "DURATION_SECONDS must be an integer from 4 to 300" >&2
    exit 2
fi
common=(--capability mapping-inventory,exposure-context)
if [[ -n ${MEMVEIL_PROFILES_DIR:-} ]]; then
    common+=(--profiles-dir "$MEMVEIL_PROFILES_DIR")
fi
if [[ -n ${MEMVEIL_PROFILE:-} ]]; then
    common+=(--profile "$MEMVEIL_PROFILE")
fi
pid=
cleanup() {
    if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -f -- "$out/workload.tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$memveil" doctor "${common[@]}" > "$out/doctor.txt" 2> "$out/doctor.err" || {
    echo "Doctor refused the selected observations; see $out/doctor.*" >&2
    exit 3
}
"$memveil" record --output "$out/idle" --duration "$duration" "${common[@]}" > "$out/idle.stdout" 2> "$out/idle.stderr" || {
    echo "Idle capture failed; see $out/idle.stderr" >&2
    exit 3
}
if ! grep -q '^ready session=' "$out/idle.stdout"; then
    echo "Idle capture did not report readiness" >&2
    exit 3
fi
"$memveil" record --output "$out/io" --duration "$duration" "${common[@]}" > "$out/io.stdout" 2> "$out/io.stderr" &
pid=$!
ready=0
for ((i=0; i<30; i++)); do
    if grep -q '^ready session=' "$out/io.stdout" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 1
done
if ((ready == 0)); then
    echo "I/O capture did not report readiness; see $out/io.stderr" >&2
    exit 3
fi
# Only the disposable file under our own newly created directory is touched.
if ! kill -0 "$pid" 2>/dev/null; then
    echo "I/O capture ended before the workload began" >&2
    exit 3
fi
dd if=/dev/zero of="$out/workload.tmp" bs=1M count=32 conv=fdatasync status=none
rm -f -- "$out/workload.tmp"
if ! kill -0 "$pid" 2>/dev/null; then
    echo "I/O capture ended before the workload completed; overlap is unproven" >&2
    exit 3
fi
if ! wait "$pid"; then
    pid=
    echo "I/O capture failed; see $out/io.stderr" >&2
    exit 3
fi
pid=
for window in idle io; do
    "$memveil" report --format text "$out/$window" > "$out/$window.report.txt"
    "$memveil" report --format json "$out/$window" > "$out/$window.report.json"
done
printf 'Saved two separate windows in %s\n' "$out"
printf 'Read each report, including coverage and gaps; exit 0 does not imply completeness.\n'
