#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-side row executor for the p10-host route.
#
# Runs inside the booted host-kernel guest (root) launched per
# tests/vm/p10-runbook.md. Usage:
#
#   bash /tmp/export/p10-guest-row.sh <row>
#
# <row> is attempt, lifecycle, copy, census, mapping, or
# refuse-<capability-id>. Captures record guest-local under
# /tmp/work and copy out to /tmp/export/out with oracle logs
# and input digests. This script never judges: the host
# judges from the exports. Any unexpected failure exits
# nonzero with the cause on stderr.
set -u
SHARE=/tmp/export
WORK=/tmp/work
OUT=$WORK/out
ROW=${1:?usage: p10-guest-row.sh '<row>'}

fail() {
    echo "p10-guest-row: FAIL: $*" >&2
    if [ -d "$OUT" ] && [ -d "$SHARE" ]; then
        mkdir -p "$SHARE/out" 2> /dev/null
        cp -r "$OUT" "$SHARE/out/$ROW-failed" 2> /dev/null
    fi
    exit 1
}

[ -d "$SHARE" ] || fail "share not mounted at $SHARE"
mkdir -p "$WORK" "$OUT" || fail "cannot create $WORK"
[ -f "$SHARE/memveil" ] || fail "staged binary missing"
[ -f "$SHARE/profiles/battery-profile.json" ] || \
    fail "staged profile missing"

# 1. Identity and input digests (recorded, judged host-side).
uname -r > "$OUT/identity-release" || fail "uname failed"
cat /proc/cmdline > "$OUT/identity-cmdline" || fail "cmdline failed"
if [ -f /sys/kernel/btf/vmlinux ]; then
    stat -c %s /sys/kernel/btf/vmlinux > "$OUT/identity-btf-bytes" \
        || fail "btf stat failed"
else
    echo "absent" > "$OUT/identity-btf-bytes"
fi
(
    cd "$SHARE" && sha256sum memveil memveil_dma_oracle.ko \
        profiles/battery-profile.json
) > "$OUT/input-digests" || fail "input digest failed"

case "$ROW" in
    attempt|lifecycle|copy)
        NEED_ORACLE=1
        ;;
    census|mapping)
        NEED_ORACLE=0
        ;;
    refuse-*)
        NEED_ORACLE=0
        ;;
    *)
        fail "unknown row $ROW"
        ;;
esac

# 2. DMA rows: start record, drive the workload inside its
# window, then snapshot. The oracle script runs at insmod, so
# insmod must land after record readiness, never before it.
CAP=$WORK/cap
RECORD_ARGV="$SHARE/memveil record --profile $SHARE/profiles/battery-profile.json --profiles-dir $SHARE/profiles"
if [ "$NEED_ORACLE" = 1 ]; then
    [ -f "$SHARE/memveil_dma_oracle.ko" ] || \
        fail "oracle module missing"
    TR=/sys/kernel/tracing
    [ -d "$TR/events/swiotlb" ] || \
        fail "swiotlb trace events absent"
    case "$ROW" in
        attempt) DURATION=20; CAPS="" ;;
        lifecycle) DURATION=25; CAPS="--capability mapping-lifecycle" ;;
        copy) DURATION=25; CAPS="--capability copy-actual" ;;
    esac
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration "$DURATION" --output "$CAP" $CAPS \
        > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
    REC=$!
    READY=0
    for _ in $(seq 60); do
        if grep -q "ready session=" "$OUT/record.stdout" \
                2> /dev/null; then
            READY=1
            break
        fi
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if [ "$READY" = 1 ]; then
        echo 0 > "$TR/tracing_on" || fail "tracing off failed"
        echo > "$TR/trace" || fail "trace clear failed"
        echo 1 > "$TR/events/swiotlb/swiotlb_bounced/enable" \
            || fail "tracepoint enable failed"
        echo 1 > "$TR/tracing_on" || fail "tracing on failed"
        insmod "$SHARE/memveil_dma_oracle.ko" mv_oracle_arm=1 \
            mv_oracle_ops=300 mv_oracle_delay_ms=20 \
            || fail "insmod oracle failed"
        for _ in $(seq 150); do
            if ! kill -0 "$REC" 2> /dev/null; then
                break
            fi
            sleep 1
        done
        if kill -0 "$REC" 2> /dev/null; then
            kill -9 "$REC" 2> /dev/null
            fail "record hung past its window"
        fi
        wait "$REC"
        echo "$?" > "$OUT/record.exit"
        echo 0 > "$TR/tracing_on" || fail "tracing off failed"
        echo 0 > "$TR/events/swiotlb/swiotlb_bounced/enable" \
            || fail "tracepoint disable failed"
        dmesg | grep "mv-oracle:" > "$OUT/oracle.log" \
            || fail "dmesg oracle snapshot failed"
        wc -l < "$TR/trace" > "$OUT/trace-lines" \
            || fail "trace line count failed"
        head -c 2000 "$TR/trace" > "$OUT/trace-head" \
            || fail "trace head failed"
        grep -c "swiotlb_bounced:" "$TR/trace" \
            > "$OUT/tracepoint-count" \
            || fail "tracepoint count failed"
        rmmod memveil_dma_oracle || fail "rmmod oracle failed"
    else
        wait "$REC"
        CODE=$?
        echo "$CODE" > "$OUT/record.exit"
        if [ "$CODE" != 3 ]; then
            fail "record exited $CODE before readiness: $(tail -c 300 "$OUT/record.stderr")"
        fi
    fi
else
    # 3. Snapshot and refusal rows: foreground record, no workload.
    case "$ROW" in
        census)
            # shellcheck disable=SC2086
            $RECORD_ARGV --duration 12 --output "$CAP" \
                --capability census \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            ;;
        mapping)
            # shellcheck disable=SC2086
            $RECORD_ARGV --duration 12 --output "$CAP" \
                --capability mapping-inventory \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            ;;
        refuse-*)
            # shellcheck disable=SC2086
            $RECORD_ARGV --duration 5 --output "$CAP" \
                --capability "${ROW#refuse-}" \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            ;;
    esac
    echo "$?" > "$OUT/record.exit"
fi

# 5. Copy out. The session/events pair copies only when the
# record produced it; refusal rows export stdio plus exit.
mkdir -p "$SHARE/out" || fail "cannot create share out dir"
cp -r "$OUT" "$SHARE/out/$ROW" || fail "copy-out failed"
if [ -f "$CAP/session.json" ]; then
    cp "$CAP/session.json" "$CAP/events.ndjson" \
        "$SHARE/out/$ROW/" 2> /dev/null \
        || fail "capture copy-out failed"
fi
echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
