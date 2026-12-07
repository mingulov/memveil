#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-side row executor for the p10-host route.
#
# Runs inside the booted host-kernel guest (root) launched per
# tests/vm/p10-runbook.md. Usage:
#
#   bash /tmp/export/p10-guest-row.sh <row>
#
# <row> is attempt, lifecycle, copy, census, mapping,
# refuse-<capability-id>, or
# refuse-mixed-<id>+<id>[+<id>...]. Captures record
# guest-local under /tmp/work and copy out to
# /tmp/export/out with oracle logs and input digests.
# Refusal and DMA rows run record under strace and
# export the raw strace.log plus attach-watch (bpf and
# perf_event_open call count) and output-watch (calls
# referencing the capture path) so the host can tell a
# clean refusal from a partial effect: at-exit output
# absence and zero ready lines alone cannot prove
# nothing attached or was created mid-run. Refusal rows
# additionally export output-state (absent versus
# present output dir, with session.json presence) and
# attach-state (ready-line count). This script never
# judges: the host judges from the exports. Any
# unexpected failure exits nonzero with the cause on
# stderr.
set -u
SHARE=/tmp/export
WORK=/tmp/work
OUT=$WORK/out
STRACE_CLASSES="bpf,perf_event_open,mkdir,mkdirat,openat"

fail() {
    echo "p10-guest-row: FAIL: $*" >&2
    if [ -d "$OUT" ] && [ -d "$SHARE" ]; then
        mkdir -p "$SHARE/out" 2> /dev/null
        cp -r "$OUT" "$SHARE/out/$ROW-failed" 2> /dev/null
    fi
    exit 1
}

check_digest() {
    # $1=value $2=label: exactly 64 hex chars, else fail.
    if [ "${#1}" -ne 64 ]; then
        fail "$2 digest malformed: wrong length"
    fi
    case "$1" in
        *[!0-9a-f]*) fail "$2 digest malformed: not hex" ;;
    esac
}

tracer_descendants() {
    # Print every descendant PID of $1 (children,
    # grandchildren, ...) via /proc, breadth-first (no
    # tool dependency: the stop path must not assume
    # procps in the guest). Stopping direct children
    # alone orphans grandchildren into failure copy-out.
    tracer=$1
    members=" $tracer "
    seen=" $tracer "
    descendants=""
    while [ -n "$members" ]; do
        frontier=$members
        members=""
        for stat in /proc/[0-9]*/stat; do
            [ -r "$stat" ] || continue
            line=$(cat "$stat" 2>/dev/null) || continue
            pid=${stat#/proc/}
            pid=${pid%%/*}
            # comm can hold spaces and parens: strip
            # through the last ')' before reading ppid.
            rest=${line##*)}
            rest=${rest# }
            rest=${rest#* }
            ppid=${rest%% *}
            [ -n "${ppid:-}" ] || continue
            case "$seen" in
                *" $pid "*) continue ;;
            esac
            case "$frontier" in
                *" $ppid "*) ;;
                *) continue ;;
            esac
            seen="$seen$pid "
            descendants="$descendants$pid "
            members="$members $pid "
        done
    done
    echo "$descendants"
}

proc_dead() {
    # $1=pid: true when the pid is gone or a zombie. A
    # zombie is already dead — only its parent's wait
    # reaps the entry — but kill -0 still sees it, so a
    # zombie must never read as a surviving recorder.
    pid=$1
    kill -0 "$pid" 2>/dev/null || return 0
    line=$(cat "/proc/$pid/stat" 2>/dev/null) || return 0
    rest=${line##*)}
    rest=${rest# }
    state=${rest%% *}
    [ "$state" = "Z" ]
}

stop_tracer_tree() {
    # $1=tracer pid: stop the tracer and its whole
    # tracee tree together. A bare kill of the strace
    # PID orphans the recorder into failure copy-out;
    # the descendants die first so no orphan survives.
    # Bounded poll; survivors fail the row. Zombies
    # read as dead. The reap runs only after the
    # survivor checks pass: reaping a live child would
    # block without bound.
    tracer=$1
    descendants=$(tracer_descendants "$tracer" 2>/dev/null) \
        || descendants=""
    for child in $descendants; do
        kill -9 "$child" 2>/dev/null || true
    done
    kill -9 "$tracer" 2>/dev/null || true
    for _ in $(seq 10); do
        alive=0
        proc_dead "$tracer" || alive=1
        for child in $descendants; do
            proc_dead "$child" || alive=1
        done
        [ "$alive" = 0 ] && break
        sleep 1
    done
    for child in $descendants; do
        if ! proc_dead "$child"; then
            fail "tracee $child survived tracer stop"
        fi
    done
    if ! proc_dead "$tracer"; then
        fail "tracer $tracer survived stop"
    fi
    wait "$tracer" 2>/dev/null || true
}

fail_after_launch() {
    # $1=cause: fail after the recorder launched. The
    # owned tracer tree stops first (bounded), so
    # failure copy-out never runs beside a live
    # recorder. Every failure between launch and the
    # normal reap routes through here.
    stop_tracer_tree "$REC"
    fail "$1"
}

export_strace_watches() {
    # Derived counts over the raw strace.log the host
    # judges beside. strace pads the pid-to-call gap,
    # so the call column match allows spaces; resumed
    # lines pair with an unfinished line that already
    # matched, so each call counts once. Output creation
    # matches the absolute capture path plus
    # dirfd-relative mkdir/open of its basename (Rust
    # issues mkdirat/openat against the parent fd).
    [ -f "$OUT/strace.log" ] || fail "strace produced no log"
    BPF_LINES=$(grep -cE "^[0-9]+ +(bpf|perf_event_open)\(" \
        "$OUT/strace.log" 2> /dev/null || true)
    echo "bpf_lines=$BPF_LINES" > "$OUT/attach-watch" \
        || fail "attach-watch failed"
    CAP_BASE=${CAP##*/}
    CAP_REFS=$(grep -cE "(mkdir|mkdirat|openat)\([^)]*\"$CAP_BASE\"|$CAP" \
        "$OUT/strace.log" 2> /dev/null || true)
    echo "cap_refs=$CAP_REFS" > "$OUT/output-watch" \
        || fail "output-watch failed"
}

# Sourcing hook for the offline failure-path tests: with
# the guard set, sourcing defines the functions above and
# returns before ROW/main (sourcing requires the guard).
# Executing ignores it: return fails outside a sourced
# context and the row runs on.
[ "${P10_GUEST_ROW_SOURCE_ONLY:-}" = 1 ] && return 0 2>/dev/null || true
ROW=${1:?usage: p10-guest-row.sh '<row>'}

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
    BTF_SUM=$(sha256sum /sys/kernel/btf/vmlinux) \
        || fail "btf digest failed"
    BTF_SUM=${BTF_SUM%% *}
    check_digest "$BTF_SUM" "btf"
    echo "$BTF_SUM" > "$OUT/identity-btf-sha256" \
        || fail "btf digest write failed"
else
    echo "absent" > "$OUT/identity-btf-bytes"
    echo "absent" > "$OUT/identity-btf-sha256"
fi
if [ -f /proc/config.gz ]; then
    CONFIG_SUM=$(sha256sum /proc/config.gz) \
        || fail "config digest failed"
    CONFIG_SUM=${CONFIG_SUM%% *}
    check_digest "$CONFIG_SUM" "config"
    echo "$CONFIG_SUM" > "$OUT/identity-config-sha256" \
        || fail "config digest write failed"
else
    echo "absent" > "$OUT/identity-config-sha256"
fi
(
    cd "$SHARE" && sha256sum memveil memveil_dma_oracle.ko \
        profiles/battery-profile.json profiles/manifest.txt \
        p10-guest-row.sh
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

case "$ROW" in
    census|mapping) ;;
    *) command -v strace >/dev/null 2>&1 \
        || fail "strace missing: attach/output unobservable" ;;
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
    strace -f -qq -e trace="$STRACE_CLASSES" -s 256 \
        -o "$OUT/strace.log" $RECORD_ARGV --duration "$DURATION" \
        --output "$CAP" $CAPS \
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
        echo 0 > "$TR/tracing_on" \
            || fail_after_launch "tracing off failed"
        echo > "$TR/trace" \
            || fail_after_launch "trace clear failed"
        echo 1 > "$TR/events/swiotlb/swiotlb_bounced/enable" \
            || fail_after_launch "tracepoint enable failed"
        echo 1 > "$TR/tracing_on" \
            || fail_after_launch "tracing on failed"
        if [ "$ROW" = "copy" ]; then
            insmod "$SHARE/memveil_dma_oracle.ko" mv_oracle_arm=1 \
                mv_oracle_ops=300 mv_oracle_delay_ms=20 \
                mv_oracle_witness=1 \
                || fail_after_launch "insmod oracle failed"
        else
            insmod "$SHARE/memveil_dma_oracle.ko" mv_oracle_arm=1 \
                mv_oracle_ops=300 mv_oracle_delay_ms=20 \
                || fail_after_launch "insmod oracle failed"
        fi
        for _ in $(seq 150); do
            if ! kill -0 "$REC" 2> /dev/null; then
                break
            fi
            sleep 1
        done
        if kill -0 "$REC" 2> /dev/null; then
            fail_after_launch "record hung past its window"
        fi
        wait "$REC"
        echo "$?" > "$OUT/record.exit"
        export_strace_watches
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
        dmesg | grep "mv-oracle:" > "$OUT/oracle-exit.log" \
            || fail "dmesg exit snapshot failed"
    else
        # Never reached readiness in 60s: a live tracer
        # tree is stopped (bounded) and fails the row; an
        # already-exited tracer is reaped and judged. The
        # reap below never blocks on a live recorder.
        if kill -0 "$REC" 2> /dev/null; then
            fail_after_launch "record never reached readiness"
        fi
        wait "$REC"
        CODE=$?
        echo "$CODE" > "$OUT/record.exit"
        export_strace_watches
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
        refuse-mixed-*)
            SEL="${ROW#refuse-mixed-}"
            case "$SEL" in
                *+*) ;;
                *) fail "mixed row needs '+'-joined ids: $ROW" ;;
            esac
            # shellcheck disable=SC2086
            strace -f -qq -e trace="$STRACE_CLASSES" -s 256 \
                -o "$OUT/strace.log" $RECORD_ARGV --duration 5 \
                --output "$CAP" \
                --capability "$(printf '%s' "$SEL" | tr '+' ',')" \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            ;;
        refuse-*)
            case "${ROW#refuse-}" in
                *+*) fail "use refuse-mixed- for '+'-joined ids: $ROW" ;;
            esac
            # shellcheck disable=SC2086
            strace -f -qq -e trace="$STRACE_CLASSES" -s 256 \
                -o "$OUT/strace.log" $RECORD_ARGV --duration 5 \
                --output "$CAP" \
                --capability "${ROW#refuse-}" \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            ;;
    esac
    echo "$?" > "$OUT/record.exit"
    case "$ROW" in
        refuse-*) export_strace_watches ;;
    esac
    # Refusal evidence: output absence plus attachment
    # absence. A present dir without session.json is a
    # partial effect, never a clean refusal; a ready line
    # would prove attachment happened.
    if [ -e "$CAP" ]; then
        {
            echo "PRESENT"
            find "$CAP" -mindepth 1 | sort
            if [ -f "$CAP/session.json" ]; then
                echo "session.json: present"
            else
                echo "session.json: absent"
            fi
        } > "$OUT/output-state" || fail "output-state failed"
    else
        echo "absent" > "$OUT/output-state" \
            || fail "output-state failed"
    fi
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail "attach-state failed"
fi

# 5. Copy out. The session/events pair copies only when the
# record produced it; refusal rows export stdio plus exit,
# output-state, attach-state, and the strace watches, and
# DMA rows add the same strace files beside their oracle logs.
mkdir -p "$SHARE/out" || fail "cannot create share out dir"
cp -r "$OUT" "$SHARE/out/$ROW" || fail "copy-out failed"
if [ -f "$CAP/session.json" ]; then
    cp "$CAP/session.json" "$CAP/events.ndjson" \
        "$SHARE/out/$ROW/" 2> /dev/null \
        || fail "capture copy-out failed"
fi
echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
