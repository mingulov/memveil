#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Two separate, opt-in windows on a disposable ordinary Linux guest.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
    echo "usage: $0 NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
memveil=${MEMVEIL:-memveil}
duration=${DURATION_SECONDS:-8}
if ! [[ $duration =~ ^[0-9]{1,3}$ ]] || ((10#$duration < 4 || 10#$duration > 300)); then
    echo "DURATION_SECONDS must be an integer from 4 to 300" >&2
    exit 2
fi
duration=$((10#$duration))
if ! command -v python3 >/dev/null || ! command -v timeout >/dev/null; then
    echo "This helper needs Python 3 and coreutils timeout" >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
out=$1
if ! mkdir -- "$out"; then
    echo "Refusing to overwrite an existing output directory: $out" >&2
    exit 2
fi
out=$(cd -- "$out" && pwd -P)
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
"$memveil" record --output "$out/idle" --duration "$duration" --max-events-bytes 8388608 "${common[@]}" > "$out/idle.stdout" 2> "$out/idle.stderr" || {
    echo "Idle capture failed; see $out/idle.stderr" >&2
    exit 3
}
if ! grep -q '^ready session=' "$out/idle.stdout"; then
    echo "Idle capture did not report readiness" >&2
    exit 3
fi
"$memveil" record --output "$out/io" --duration "$duration" --max-events-bytes 8388608 "${common[@]}" > "$out/io.stdout" 2> "$out/io.stderr" &
pid=$!
ready=0
# A first sweep of the guest's memory can come before ready.
stop=$((SECONDS + 120))
while ((SECONDS < stop)); do
    if grep -q '^ready session=' "$out/io.stdout" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.1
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
clock_now() {
    python3 -B -c 'import time; print(time.clock_gettime_ns(time.CLOCK_MONOTONIC))'
}
# External monotonic bounds include process startup and filesystem sync.
# PID liveness cannot prove the active capture window is still open.
before=$(clock_now) || exit 3
if ! timeout --kill-after=2s "${duration}s" dd if=/dev/zero of="$out/workload.tmp" bs=1M count=32 conv=fdatasync status=none; then
    echo "Owned scratch write failed or exceeded its time budget" >&2
    exit 3
fi
after=$(clock_now) || exit 3
rm -f -- "$out/workload.tmp"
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
if ! python3 -B "$here/check-window.py" "$out" "$before" "$after" "$duration" > "$out/workload-window.json"; then
    printf 'Workload timing unproven; see %s/workload-window.json and the retained reports.\n' "$out" >&2
    exit 3
fi
printf 'Saved two separate windows in %s\n' "$out"
printf 'Read each report, including coverage and gaps; exit 0 does not imply completeness.\n'
