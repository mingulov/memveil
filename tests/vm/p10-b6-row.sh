#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-side B6 row executor for the p10-host route.
#
# Runs inside the booted host-kernel guest (root) launched per
# tests/vm/p10-runbook.md. Usage:
#
#   bash /tmp/export/p10-b6-row.sh <row>
#
# <row> is buf-w1, buf-w2, buf-w2s, buf-w3, buf-w4, buf-w5,
# buf-w6, buf-wpre, refuse-buffers-binding, refuse-matrix, or
# buf-over-budget. buf-w2 drives the dynamic oracle trigger
# (the attach true-leg); buf-w2s drives the static trigger
# (the static negative: the tracepoint fires yet the verdict
# reads static); buf-wpre allocates before record attaches
# (the pre-existing leg).
# Captures record guest-local under /tmp/work and copy out to
# /tmp/export/out with oracle logs and input digests.
# The buffers rows stage the buffers ordinary profile plus the
# battery profile (refusal rows need a non-declaring doc
# beside the admitted attempt control). Workload rows run
# record under strace and export the raw strace.log plus
# attach-watch (bpf and perf_event_open call count) and
# output-watch (calls referencing the capture path) so the
# host can tell a clean refusal from a partial effect.
# This script never judges: the host judges from the
# exports. Any unexpected failure exits nonzero with the
# cause on stderr.
set -u
SHARE=/tmp/export
WORK=/tmp/work
OUT=$WORK/out
STRACE_CLASSES="bpf,perf_event_open,mkdir,mkdirat,openat"
OWNED_TRACEES=""
ORACLE_LOADED=0
FAIL_COPY_OUT=1
ROW=${1:-}

recorder_live() {
    for pid in ${REC:-} ${OWNED_TRACEES:-}; do
        [ -n "$pid" ] || continue
        proc_dead "$pid" || return 0
    done
    return 1
}

fail() {
    echo "p10-b6-row: FAIL: $*" >&2
    if [ "${FAIL_COPY_OUT:-1}" != 1 ]; then
        echo "p10-b6-row: recorder unconfirmed stopped:" \
            "skipping failure copy-out" >&2
    elif recorder_live; then
        echo "p10-b6-row: recorder live: skipping failure" \
            "copy-out" >&2
    elif [ -d "$OUT" ] && [ -d "$SHARE" ]; then
        mkdir -p "$SHARE/out" 2> /dev/null
        cp -r "$OUT" "$SHARE/out/$ROW-failed" 2> /dev/null
    fi
    exit 1
}

row_fail() {
    fail "$1"
}

proc_dead() {
    # True when the pid is gone or a zombie: zombies read
    # as dead so a reaped recorder never blocks copy-out.
    [ -n "${1:-}" ] || return 0
    [ -d "/proc/$1" ] || return 0
    state=$(awk '{print $3}' "/proc/$1/stat" 2> /dev/null) || return 0
    [ "$state" = "Z" ]
}

guest_uptime() {
    awk '{print int($1)}' /proc/uptime 2> /dev/null || echo 0
}

check_digest() {
    case "$1" in
        ????????????????????????????????????????????????????????????????)
            ;;
        *)
            fail "$2 digest malformed: $1"
            ;;
    esac
}

case "$ROW" in
    buf-w1|buf-w2|buf-w2s|buf-w3|buf-w4|buf-w5|buf-w6|buf-wpre|refuse-buffers-binding|refuse-matrix|buf-over-budget) ;;
    *) fail "unknown row $ROW" ;;
esac

# 1. Stage check, identity, input digests.
mkdir -p "$WORK" "$OUT" || fail "work dir setup failed"
[ -x "$SHARE/memveil" ] || fail "staged memveil missing"
[ -f "$SHARE/memveil_dmabuf_oracle.ko" ] || fail "staged oracle missing"
BUF_PROFILE="$SHARE/profiles/linux-7.0.14-x86-buffers-ordinary.json"
[ -f "$BUF_PROFILE" ] || fail "staged buffers profile missing"
[ -f "$SHARE/profiles/manifest.txt" ] || fail "staged manifest missing"
[ -f "$SHARE/b6_hold.c" ] || fail "staged b6_hold.c missing"
[ -f "$SHARE/b6_udmabuf.c" ] || fail "staged b6_udmabuf.c missing"
case "$ROW" in
    refuse-buffers-binding)
        [ -f "$SHARE/profiles/linux-x86_64-7.0-reference.json" ] \
            || fail "staged battery profile missing"
        ;;
    refuse-matrix)
        [ -f "$SHARE/profiles/linux-x86_64-7.0-reference.json" ] \
            || fail "staged battery profile missing"
        [ -f "$SHARE/profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json" ] \
            || fail "staged journal snp missing"
        ;;
    buf-over-budget)
        [ -x "$SHARE/memveil-budget-harness" ] \
            || fail "staged harness missing"
        ;;
esac
command -v strace >/dev/null 2>&1 \
    || fail "strace missing: attach/output unobservable"
command -v cc >/dev/null 2>&1 \
    || fail "cc missing: holder fixtures unbuildable"
command -v bpftrace >/dev/null 2>&1 \
    || fail "bpftrace missing: hook counts unobservable"

KREL=$(uname -r) || fail "uname failed"
echo "$KREL" > "$OUT/identity-release" || fail "release write failed"
cat /proc/cmdline > "$OUT/identity-cmdline" 2> /dev/null \
    || fail "cmdline read failed"
if [ -f /sys/kernel/btf/vmlinux ]; then
    BTF_BYTES=$(stat -c %s /sys/kernel/btf/vmlinux) \
        || fail "btf size failed"
    echo "$BTF_BYTES" > "$OUT/identity-btf-bytes" \
        || fail "btf size write failed"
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
    cd "$SHARE" && sha256sum memveil memveil_dmabuf_oracle.ko \
        profiles/linux-7.0.14-x86-buffers-ordinary.json \
        profiles/manifest.txt p10-b6-row.sh b6_hold.c b6_udmabuf.c
) > "$OUT/input-digests" || fail "input digest failed"
case "$ROW" in
    refuse-buffers-binding)
        (cd "$SHARE" && sha256sum profiles/linux-x86_64-7.0-reference.json) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
    refuse-matrix)
        (cd "$SHARE" && sha256sum profiles/linux-x86_64-7.0-reference.json \
            profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
    buf-over-budget)
        (cd "$SHARE" && sha256sum memveil-budget-harness) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
esac

# Build the holder fixtures guest-local (the guest kernel
# headers define the heap/udmabuf ioctl numbers).
cc -O2 -o "$WORK/b6_hold" "$SHARE/b6_hold.c" \
    > "$OUT/holder-build.log" 2>&1 || fail "b6_hold build failed"
cc -O2 -o "$WORK/b6_udmabuf" "$SHARE/b6_udmabuf.c" \
    >> "$OUT/holder-build.log" 2>&1 || fail "b6_udmabuf build failed"

# 2. Shared workload helpers.
CAP=$WORK/cap
RECORD_ARGV="$SHARE/memveil record --profile $BUF_PROFILE --profiles-dir $SHARE/profiles"

await_ready() {
    # Await the `ready session=` line on the recorder
    # stdout (120 s); a pre-readiness exit banks the
    # refusal path, any other early exit fails the row.
    READY_OUT=$1
    READY_PID=$2
    for _ in $(seq 1 120); do
        grep -q "ready session=" "$READY_OUT" 2> /dev/null && return 0
        proc_dead "$READY_PID" && break
        sleep 1
    done
    if grep -q "ready session=" "$READY_OUT" 2> /dev/null; then
        return 0
    fi
    if proc_dead "$READY_PID"; then
        wait "$READY_PID"
        READY_RC=$?
        echo "$READY_RC" > "$OUT/record.exit"
        return 1
    fi
    row_fail "record not ready within 120 s"
}

start_bpftrace() {
    # Start a bpftrace count program in the background;
    # fail loudly when it exits during attach (an
    # unobserved workload proves nothing).
    BT_PROG=$1
    BT_OUT=$2
    timeout -s INT 300 bpftrace -e "$BT_PROG" > "$BT_OUT" 2>&1 &
    BT_PID=$!
    sleep 12
    proc_dead "$BT_PID" && row_fail "bpftrace exited during attach: see $BT_OUT"
    echo "$BT_PID"
}

stop_bpftrace() {
    # The tracer pid comes from command substitution, so it
    # is not this shell's child and `wait` cannot reap it:
    # poll for death instead, or the counts grep races the
    # map dump and lands empty.
    BT_PID=$1
    BT_OUT=$2
    kill -INT "$BT_PID" 2> /dev/null || true
    for _ in $(seq 1 30); do
        kill -0 "$BT_PID" 2> /dev/null || break
        sleep 1
    done
    sleep 2
    grep -E "^@[a-z_]+:" "$BT_OUT" > "$BT_OUT.counts" 2> /dev/null || true
}

dump_buffers_counters() {
    # Snapshot the buffers probe counters while record still
    # runs (after the workload, before close): binds
    # probe-side emission to userspace persistence. Call
    # only on rows that attached the buffers channel.
    # Indices: 0 entries, 1 exits, 2 matched, 3 unmatched,
    # 4 emitted, 5 ring drops, 6 operation exhaustion,
    # 7 buffer exhaustion, 8 token exhaustion,
    # 9 identity failure, 10 nesting exhaustion,
    # 11 overflow, 12 active, 13 next token,
    # 14 quarantined, 15 null completion, 16 unlinked use,
    # 17 edge exhaustion, 18 iterator runs, 19 truncated.
    command -v bpftool >/dev/null 2>&1 \
        || row_fail "bpftool missing: counters unobservable"
    CNT_ID=$(bpftool map list 2>/dev/null | grep "name mv_bf_counts" \
        | head -1 | sed 's/^ *//;s/:.*//')
    [ -n "$CNT_ID" ] \
        || row_fail "mv_bf_counts missing while record runs"
    bpftool map dump id "$CNT_ID" > "$OUT/$1" 2>&1 \
        || row_fail "counter dump failed"
}

oracle_snapshot() {
    # Snapshot the oracle dmesg ledger (op/outcome/count
    # lines, never addresses) into the named file.
    dmesg 2> /dev/null | grep "memveil_dmabuf_oracle:" \
        > "$OUT/$1" 2> /dev/null || true
}

insmod_oracle() {
    # insmod must land after record readiness, never
    # before it: the oracle binds at insmod.
    /sbin/insmod "$SHARE/memveil_dmabuf_oracle.ko" "$@" \
        >> "$OUT/insmod.log" 2>&1 || row_fail "insmod failed: $*"
    ORACLE_LOADED=1
}

rmmod_oracle() {
    [ "$ORACLE_LOADED" = 1 ] || return 0
    /sbin/rmmod memveil_dmabuf_oracle >> "$OUT/insmod.log" 2>&1 \
        || row_fail "rmmod failed"
    ORACLE_LOADED=0
}

tracefs_arm() {
    # Enable the five admitted dma_buf tracepoints and
    # clear the trace buffer for an independent per-event
    # count beside the BPF legs.
    TRACING=/sys/kernel/tracing
    [ -d "$TRACING/events/dma_buf" ] \
        || row_fail "dma_buf tracepoints absent"
    echo 0 > "$TRACING/tracing_on" 2> /dev/null || true
    echo > "$TRACING/trace" 2> /dev/null || row_fail "trace clear failed"
    echo 1 > "$TRACING/events/dma_buf/enable" \
        || row_fail "dma_buf enable failed"
    echo 1 > "$TRACING/tracing_on" 2> /dev/null || true
}

tracefs_snapshot() {
    # Count per-event lines in the trace buffer into the
    # named file (name count per line), then disable.
    TRACING=/sys/kernel/tracing
    echo 0 > "$TRACING/tracing_on" 2> /dev/null || true
    cp "$TRACING/trace" "$OUT/trace-raw.txt" 2> /dev/null || true
    {
        for ev in dma_buf_export dma_buf_fd dma_buf_get dma_buf_put dma_buf_dynamic_attach; do
            COUNT=$(grep -c "$ev:" "$OUT/trace-raw.txt" 2> /dev/null || true)
            printf "%s %s\n" "$ev" "${COUNT:-0}"
        done
    } > "$OUT/$1" || row_fail "tracefs count failed"
    echo 0 > "$TRACING/events/dma_buf/enable" 2> /dev/null || true
}

bufinfo_snapshot() {
    # Snapshot the dmabuf bufinfo inventory for the
    # observer-held-reference checks (host-judged).
    if [ -f /sys/kernel/debug/dma_buf/bufinfo ]; then
        cat /sys/kernel/debug/dma_buf/bufinfo > "$OUT/$1" 2> /dev/null \
            || echo "unreadable" > "$OUT/$1"
    else
        echo "absent" > "$OUT/$1"
    fi
}

export_strace_watches() {
    # Derived counts over the raw strace.log the host
    # judges beside (same shape as the P10 row script).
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

matrix_probe() {
    # One refusal-matrix cell: run the given record argv
    # under strace and bank per-selection exit, stdio,
    # output-state, attach-state, and strace watches under
    # the tag. The argv after the tag runs verbatim, so
    # profile legs vary per cell.
    TAG=$1
    CAP_TAG=$WORK/cap-matrix-$TAG
    shift
    echo "$*" > "$OUT/matrix-$TAG.argv"
    strace -f -o "$OUT/strace-matrix-$TAG.log" -e "trace=$STRACE_CLASSES" \
        "$@" > "$OUT/matrix-$TAG.stdout" 2> "$OUT/matrix-$TAG.stderr"
    echo "$?" > "$OUT/matrix-$TAG.exit"
    if [ -e "$CAP_TAG" ]; then
        {
            echo PRESENT
            find "$CAP_TAG" -mindepth 1 | sort
            if [ -f "$CAP_TAG/session.json" ]; then
                echo "session.json: present"
            else
                echo "session.json: absent"
            fi
        } > "$OUT/matrix-$TAG.output-state"
    else
        echo absent > "$OUT/matrix-$TAG.output-state"
    fi
    READY_LINES=$(grep -c "ready session=" "$OUT/matrix-$TAG.stdout" 2> /dev/null || true)
    echo "ready_lines=$READY_LINES" > "$OUT/matrix-$TAG.attach-state"
    BPF_LINES=$(grep -cE "^[0-9]+ +(bpf|perf_event_open)\(" \
        "$OUT/strace-matrix-$TAG.log" 2> /dev/null || true)
    echo "bpf_lines=$BPF_LINES" > "$OUT/matrix-$TAG.attach-watch"
    CAP_REFS=$(grep -cE "(mkdir|mkdirat|openat)\([^)]*cap-matrix-$TAG" \
        "$OUT/strace-matrix-$TAG.log" 2> /dev/null || true)
    echo "cap_refs=$CAP_REFS" > "$OUT/matrix-$TAG.output-watch"
}

copy_out_capture() {
    # Bank the recorder exit, then copy the capture plus
    # row exports to the share. A present capture dir with
    # session.json is required on workload rows.
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    [ -f "$CAP/session.json" ] || row_fail "no session.json in capture"
    [ -f "$CAP/events.ndjson" ] || row_fail "no events.ndjson in capture"
    cp "$CAP/session.json" "$OUT/session.json" || row_fail "session copy failed"
    cp "$CAP/events.ndjson" "$OUT/events.ndjson" || row_fail "events copy failed"
    export_strace_watches
    mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
    cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
}

# 3. Workload rows.
case "$ROW" in
    buf-w1)
        # W1 two-holder retention: system-heap alloc, two
        # mmaps, parent closes first, child mapping stays
        # valid, last close releases. Accept (host-side):
        # export x1, fd x1, mmap-ok x2, release x1 AFTER
        # last close; witness close-order + mapping value
        # agree; no get/put.
        W1_BT='fexit:dma_heap_ioctl { @ioctl_exit = count(); } fexit:dma_buf_mmap_internal { @mmap_exit = count(); } fexit:dma_buf_release { @release_exit = count(); } tracepoint:dma_buf:dma_buf_export { @tp_export = count(); } tracepoint:dma_buf:dma_buf_fd { @tp_fd = count(); } tracepoint:dma_buf:dma_buf_get { @tp_get = count(); } tracepoint:dma_buf:dma_buf_put { @tp_put = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W1_BT" "$OUT/w1.bt") || row_fail "bpftrace w1 attach failed"
        tracefs_arm
        "$WORK/b6_hold" w1 > "$OUT/holder.log" 2>&1 || row_fail "b6_hold w1 failed"
        tracefs_snapshot tracefs.counts
        stop_bpftrace "$BT_PID" "$OUT/w1.bt"
        dump_buffers_counters buffers-counters.dump
        copy_out_capture
        ;;
    buf-w2)
        # W2 attach cycle: holder alloc plus one kernel
        # get/attach/map/unmap/detach/put cycle through
        # the DYNAMIC oracle trigger. Accept: edge
        # ATTACHED gives MAPPED gives UNMAPPED gives
        # DETACHED on one edge token; is_dynamic=true;
        # witness nents=2 vs BPF boolean; balanced at
        # unload. The bpftrace leg histograms the
        # tracepoint is_dynamic arg itself (ground truth
        # beside the probe's consumed bit).
        W2_BT='fentry:dma_buf_detach { @detach_enter = count(); } fexit:dma_buf_dynamic_attach { @attach_exit = count(); } fexit:dma_buf_map_attachment { @map_exit = count(); } fexit:dma_buf_unmap_attachment { @unmap_exit = count(); } tracepoint:dma_buf:dma_buf_get { @tp_get = count(); } tracepoint:dma_buf:dma_buf_put { @tp_put = count(); } tracepoint:dma_buf:dma_buf_dynamic_attach { @tp_dyn = count(); @tp_dyn_is_dynamic[args->is_dynamic] = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W2_BT" "$OUT/w2.bt") || row_fail "bpftrace w2 attach failed"
        insmod_oracle mv_dmabuf_arm=1
        tracefs_arm
        "$WORK/b6_hold" w2 /proc/memveil_dmabuf_trigger_dyn > "$OUT/holder.log" 2>&1 \
            || row_fail "b6_hold w2 failed"
        tracefs_snapshot tracefs.counts
        oracle_snapshot oracle.log
        rmmod_oracle
        oracle_snapshot oracle-exit.log
        stop_bpftrace "$BT_PID" "$OUT/w2.bt"
        dump_buffers_counters buffers-counters.dump
        copy_out_capture
        ;;
    buf-w2s)
        # W2s static negative: holder alloc plus one
        # kernel cycle through the STATIC oracle trigger.
        # The dynamic-attach tracepoint fires on the
        # static path too (with is_dynamic=0), so the
        # accept is the mirror of buf-w2: one edge cycle
        # on one edge token, the attach verdict reading
        # static, tracefs dynamic_attach==1, witness
        # nents=2 vs BPF boolean, balanced at unload.
        W2S_BT='fentry:dma_buf_detach { @detach_enter = count(); } fexit:dma_buf_dynamic_attach { @attach_exit = count(); } fexit:dma_buf_map_attachment { @map_exit = count(); } fexit:dma_buf_unmap_attachment { @unmap_exit = count(); } tracepoint:dma_buf:dma_buf_get { @tp_get = count(); } tracepoint:dma_buf:dma_buf_put { @tp_put = count(); } tracepoint:dma_buf:dma_buf_dynamic_attach { @tp_dyn = count(); @tp_dyn_is_dynamic[args->is_dynamic] = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W2S_BT" "$OUT/w2s.bt") || row_fail "bpftrace w2s attach failed"
        insmod_oracle mv_dmabuf_arm=1
        tracefs_arm
        "$WORK/b6_hold" w2 /proc/memveil_dmabuf_trigger > "$OUT/holder.log" 2>&1 \
            || row_fail "b6_hold w2 static failed"
        tracefs_snapshot tracefs.counts
        oracle_snapshot oracle.log
        rmmod_oracle
        oracle_snapshot oracle-exit.log
        stop_bpftrace "$BT_PID" "$OUT/w2s.bt"
        dump_buffers_counters buffers-counters.dump
        copy_out_capture
        ;;
    buf-w3)
        # W3 generic negative: udmabuf alloc+mmap+release.
        # Accept: zero positives; tag-0 rows unknown;
        # release observed but object never BORN.
        W3_BT='fexit:dma_buf_mmap_internal { @mmap_exit = count(); } fexit:dma_buf_release { @release_exit = count(); } tracepoint:dma_buf:dma_buf_export { @tp_export = count(); } tracepoint:dma_buf:dma_buf_fd { @tp_fd = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W3_BT" "$OUT/w3.bt") || row_fail "bpftrace w3 attach failed"
        tracefs_arm
        "$WORK/b6_udmabuf" > "$OUT/holder.log" 2>&1 || row_fail "b6_udmabuf failed"
        tracefs_snapshot tracefs.counts
        stop_bpftrace "$BT_PID" "$OUT/w3.bt"
        dump_buffers_counters buffers-counters.dump
        copy_out_capture
        ;;
    buf-w4)
        # W4 scan neutrality: hold 2 bufs across 3
        # mid-window scans, release, then one empty close
        # scan. The holder starts after attach (attach
        # scan empty) and releases before close (close
        # scan empty); mid-window scans at 10/20/30 s see
        # both buffers. The 25 s hold ends ~5 s before the
        # 40 s window closes, leaving room for the live
        # counter dump. Accept: SCAN-AGREE per ino (x2x3);
        # bufinfo stable; post-release Total 0; empty
        # scan 0 lines.
        W4_BT='fexit:dma_buf_release { @release_exit = count(); } tracepoint:dma_buf:dma_buf_export { @tp_export = count(); } tracepoint:dma_buf:dma_buf_fd { @tp_fd = count(); }'
        bufinfo_snapshot bufinfo-before
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 40 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        tracefs_arm
        sleep 5
        # The holder starts before bpftrace: its 12 s
        # attach would otherwise push the hold past the
        # second mid-window scan. Tracefs (armed above)
        # observes the allocs; bpftrace observes the
        # releases.
        "$WORK/b6_hold" w4 27 > "$OUT/holder.log" 2>&1 &
        HOLDER=$!
        sleep 8
        bufinfo_snapshot bufinfo-during
        BT_PID=$(start_bpftrace "$W4_BT" "$OUT/w4.bt") || row_fail "bpftrace w4 attach failed"
        wait "$HOLDER" || row_fail "b6_hold w4 failed"
        # Dump while record still runs: the teardown below
        # (trace copy plus bpftrace stop) can outlast the
        # 40 s capture window.
        dump_buffers_counters buffers-counters.dump
        bufinfo_snapshot bufinfo-after-release
        tracefs_snapshot tracefs.counts
        stop_bpftrace "$BT_PID" "$OUT/w4.bt"
        copy_out_capture
        ;;
    buf-w5)
        # W5 mmap-failed: mmap with an over-size offset
        # must fail in-guest; the object stays LIVE (no
        # release). The holder runs after readiness and
        # holds past the window end, so no release lands
        # inside the window. Accept: mmap result -1
        # observed (C6); object LIVE; no release fact.
        W5_BT='fexit:dma_buf_mmap_internal { @mmap_exit = count(); } fexit:dma_buf_release { @release_exit = count(); } tracepoint:dma_buf:dma_buf_export { @tp_export = count(); } tracepoint:dma_buf:dma_buf_fd { @tp_fd = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W5_BT" "$OUT/w5.bt") || row_fail "bpftrace w5 attach failed"
        tracefs_arm
        "$WORK/b6_hold" w5 40 > "$OUT/holder.log" 2>&1 &
        HOLDER=$!
        wait "$REC"
        echo "$?" > "$OUT/record.exit"
        wait "$HOLDER" || row_fail "b6_hold w5 failed"
        tracefs_snapshot tracefs.counts
        stop_bpftrace "$BT_PID" "$OUT/w5.bt"
        # No counter dump: the record window ended before
        # the holder exited, so the maps are gone (no
        # live-session counters by design on this row).
        [ -f "$CAP/session.json" ] || row_fail "no session.json in capture"
        [ -f "$CAP/events.ndjson" ] || row_fail "no events.ndjson in capture"
        cp "$CAP/session.json" "$OUT/session.json" || row_fail "session copy failed"
        cp "$CAP/events.ndjson" "$OUT/events.ndjson" || row_fail "events copy failed"
        export_strace_watches
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
        ;;
    buf-wpre)
        # WPRE pre-existing leg: the holder allocates
        # BEFORE record attaches, so the birth
        # (export+fd) predates the window and only the
        # mmap use and the close release land inside it.
        # Accept: zero export/fd facts, a use-unknown
        # fact on the pre-existing line, one release
        # resolving that line terminal, and a single
        # released object. Scan get/put importer refs
        # may accompany (mid-window scans observe the
        # held buffer).
        WPRE_BT='fexit:dma_buf_mmap_internal { @mmap_exit = count(); } fexit:dma_buf_release { @release_exit = count(); } tracepoint:dma_buf:dma_buf_export { @tp_export = count(); } tracepoint:dma_buf:dma_buf_fd { @tp_fd = count(); }'
        "$WORK/b6_hold" wpre 25 > "$OUT/holder.log" 2>&1 &
        HOLDER=$!
        for _ in $(seq 1 30); do
            grep -q "B6_ALLOC heap=system len=4096 fd_ok=1" "$OUT/holder.log" 2> /dev/null && break
            proc_dead "$HOLDER" && row_fail "b6_hold wpre exited before alloc"
            sleep 1
        done
        grep -q "B6_ALLOC heap=system len=4096 fd_ok=1" "$OUT/holder.log" 2> /dev/null \
            || row_fail "b6_hold wpre never allocated"
        # Arm before record: the held buffer predates the
        # window, so the attach scan's puts must land in
        # tracefs too, or the put leg misaligns by the
        # pre-arm scans.
        tracefs_arm
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$WPRE_BT" "$OUT/wpre.bt") || row_fail "bpftrace wpre attach failed"
        wait "$HOLDER" || row_fail "b6_hold wpre failed"
        tracefs_snapshot tracefs.counts
        stop_bpftrace "$BT_PID" "$OUT/wpre.bt"
        dump_buffers_counters buffers-counters.dump
        copy_out_capture
        ;;
    buf-w6)
        # W6 ino-reuse: alloc, release, realloc. The
        # witness records both inos; the host judges a
        # same-ino recycle ((token, gen+1)) or two fresh
        # lineages with the old gen terminal.
        W6_BT='fexit:dma_buf_release { @release_exit = count(); } tracepoint:dma_buf:dma_buf_export { @tp_export = count(); } tracepoint:dma_buf:dma_buf_fd { @tp_fd = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 30 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W6_BT" "$OUT/w6.bt") || row_fail "bpftrace w6 attach failed"
        tracefs_arm
        "$WORK/b6_hold" w6 > "$OUT/holder.log" 2>&1 || row_fail "b6_hold w6 failed"
        tracefs_snapshot tracefs.counts
        stop_bpftrace "$BT_PID" "$OUT/w6.bt"
        dump_buffers_counters buffers-counters.dump
        copy_out_capture
        ;;
    refuse-buffers-binding)
        # Standalone + mixed shared-buffers against the
        # non-declaring battery profile: both refuse
        # buffers_profile_not_admitted with no output and
        # no attach, beside the admitted attempt control
        # on the same staged inputs.
        REF_ARGV="$SHARE/memveil record --profile $SHARE/profiles/linux-x86_64-7.0-reference.json --profiles-dir $SHARE/profiles"
        strace -f -o "$OUT/strace-standalone.log" -e "trace=$STRACE_CLASSES" \
            $REF_ARGV --capability shared-buffers --duration 5 --output "$WORK/cap-solo" \
            > "$OUT/refuse-standalone.stdout" 2> "$OUT/refuse-standalone.stderr"
        echo "$?" > "$OUT/refuse-standalone.exit"
        [ -d "$WORK/cap-solo" ] && echo present > "$OUT/refuse-standalone.output-state" \
            || echo absent > "$OUT/refuse-standalone.output-state"
        strace -f -o "$OUT/strace-mixed.log" -e "trace=$STRACE_CLASSES" \
            $REF_ARGV --capability attempt-trace,shared-buffers --duration 5 --output "$WORK/cap-mixed" \
            > "$OUT/refuse-mixed.stdout" 2> "$OUT/refuse-mixed.stderr"
        echo "$?" > "$OUT/refuse-mixed.exit"
        [ -d "$WORK/cap-mixed" ] && echo present > "$OUT/refuse-mixed.output-state" \
            || echo absent > "$OUT/refuse-mixed.output-state"
        # Admitted control: attempt-trace under the same
        # battery profile must attach and capture.
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $REF_ARGV --duration 8 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "control record exited pre-readiness"
        wait "$REC"
        echo "$?" > "$OUT/record.exit"
        [ -f "$CAP/session.json" ] || row_fail "control produced no session"
        cp "$CAP/session.json" "$OUT/control-session.json" || row_fail "control copy failed"
        READY_LINES=$(grep -c "ready session=" "$OUT/record.stdout" 2> /dev/null || true)
        echo "ready_lines=$READY_LINES" > "$OUT/attach-state"
        for tag in standalone mixed; do
            READY_LINES=$(grep -c "ready session=" "$OUT/refuse-$tag.stdout" 2> /dev/null || true)
            echo "ready_lines=$READY_LINES" > "$OUT/refuse-$tag.attach-state"
            BPF_LINES=$(grep -cE "^[0-9]+ +(bpf|perf_event_open)\(" \
                "$OUT/strace-$tag.log" 2> /dev/null || true)
            echo "bpf_lines=$BPF_LINES" > "$OUT/refuse-$tag.attach-watch"
        done
        export_strace_watches
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
        ;;
    refuse-matrix)
        # B6 refusal-matrix column on the ordinary host:
        # buffers solo/mixed against the battery profile
        # refuse case (i) with no attach and no create,
        # journal+buffers keeps refusing the mixed
        # envelope, and the admitted buffers control
        # attaches and captures on the staged inputs.
        BAT_ARGV="$SHARE/memveil record --profile $SHARE/profiles/linux-x86_64-7.0-reference.json --profiles-dir $SHARE/profiles"
        SCAN_ARGV="$SHARE/memveil record --profiles-dir $SHARE/profiles"
        J_SNP_ID="linux-7.0.14-x86-journal-snp"
        matrix_probe buffers-solo \
            $BAT_ARGV --capability shared-buffers --duration 5 \
            --output "$WORK/cap-matrix-buffers-solo"
        matrix_probe buffers-mixed \
            $BAT_ARGV --capability attempt-trace,shared-buffers --duration 5 \
            --output "$WORK/cap-matrix-buffers-mixed"
        matrix_probe buffers-journal-mixed \
            $SCAN_ARGV --profile $J_SNP_ID --capability conversion-journal,shared-buffers \
            --duration 5 --output "$WORK/cap-matrix-buffers-journal-mixed"
        matrix_probe buffers-default-solo \
            $SCAN_ARGV --capability shared-buffers --duration 5 \
            --output "$WORK/cap-matrix-buffers-default-solo"
        # Admitted control 1: attempt-trace under the
        # battery profile must attach and capture.
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $BAT_ARGV --duration 8 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "attempt control exited pre-readiness"
        wait "$REC"
        echo "$?" > "$OUT/record.exit"
        [ -f "$CAP/session.json" ] || row_fail "attempt control produced no session"
        cp "$CAP/session.json" "$OUT/control-attempt-session.json" \
            || row_fail "attempt control copy failed"
        # Admitted control 2: shared-buffers under the
        # buffers profile must attach and capture (no
        # workload: attach + clean window is the control).
        BUF_CAP=$WORK/cap-buffers-control
        strace -f -o "$OUT/strace-buffers-control.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability shared-buffers --duration 8 --output "$BUF_CAP" \
            > "$OUT/buffers-control.stdout" 2> "$OUT/buffers-control.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/buffers-control.stdout" "$REC" || row_fail "buffers control exited pre-readiness"
        wait "$REC"
        echo "$?" > "$OUT/buffers-control.exit"
        [ -f "$BUF_CAP/session.json" ] || row_fail "buffers control produced no session"
        cp "$BUF_CAP/session.json" "$OUT/control-buffers-session.json" \
            || row_fail "buffers control copy failed"
        READY_LINES=$(grep -c "ready session=" "$OUT/record.stdout" 2> /dev/null || true)
        echo "ready_lines=$READY_LINES" > "$OUT/attach-state"
        READY_LINES=$(grep -c "ready session=" "$OUT/buffers-control.stdout" 2> /dev/null || true)
        echo "ready_lines=$READY_LINES" > "$OUT/buffers-control.attach-state"
        export_strace_watches
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
        ;;
    buf-over-budget)
        # Harness over-budget: ordinary+journal+lifetimes
        # +dma+buffers with substituted over-budget
        # charges. Refuses the guard record with zero
        # loader markers; the fit control shows ordered
        # markers. The diag env arms the stderr timeline
        # (guard line plus markers); without it the
        # evidence is exit codes alone.
        MEMVEIL_BUDGET_DIAG=1 $SHARE/memveil-budget-harness --loaders ordinary,journal,lifetimes,dma,buffers \
            --override-charge ordinary=1073741824 \
            > "$OUT/harness-full.stdout" 2> "$OUT/harness-full.stderr"
        echo "$?" > "$OUT/harness-full.exit"
        MEMVEIL_BUDGET_DIAG=1 $SHARE/memveil-budget-harness --loaders ordinary,buffers \
            > "$OUT/harness-fit.stdout" 2> "$OUT/harness-fit.stderr"
        echo "$?" > "$OUT/harness-fit.exit"
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
        ;;
esac
