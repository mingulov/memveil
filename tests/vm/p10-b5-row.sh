#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest-side B5 row executor for the p10-host route.
#
# Runs inside the booted host-kernel guest (root) launched per
# tests/vm/p10-runbook.md. Usage:
#
#   bash /tmp/export/p10-b5-row.sh <row>
#
# <row> is dma-w1, dma-w2, dma-w3, dma-w4, dma-w5, dma-w6,
# refuse-dma-binding, refuse-matrix, or dma-over-budget.
# Captures record guest-local under /tmp/work and copy out to
# /tmp/export/out with oracle logs and input digests.
# The dma rows stage the dma ordinary profile plus the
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
    echo "p10-b5-row: FAIL: $*" >&2
    if [ "${FAIL_COPY_OUT:-1}" != 1 ]; then
        echo "p10-b5-row: recorder unconfirmed stopped:" \
            "skipping failure copy-out" >&2
    elif recorder_live; then
        echo "p10-b5-row: recorder live: skipping failure" \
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
    case "$1" in
        *[!0-9a-f]*)
            fail "$2 digest not hex: $1"
            ;;
    esac
}

[ -n "$ROW" ] || fail "usage: p10-b5-row.sh <row>"

case "$ROW" in
    dma-w1|dma-w2|dma-w3|dma-w4|dma-w5|dma-w6|refuse-dma-binding|refuse-matrix|dma-over-budget) ;;
    *) fail "unknown row $ROW" ;;
esac

# 1. Stage check, identity, input digests.
mkdir -p "$WORK" "$OUT" || fail "work dir setup failed"
[ -x "$SHARE/memveil" ] || fail "staged memveil missing"
[ -f "$SHARE/memveil_dma_oracle.ko" ] || fail "staged oracle missing"
DMA_PROFILE="$SHARE/profiles/linux-7.0.14-x86-dma-ordinary.json"
[ -f "$DMA_PROFILE" ] || fail "staged dma profile missing"
[ -f "$SHARE/profiles/manifest.txt" ] || fail "staged manifest missing"
case "$ROW" in
    refuse-dma-binding)
        [ -f "$SHARE/profiles/linux-x86_64-7.0-reference.json" ] \
            || fail "staged battery profile missing"
        ;;
    refuse-matrix)
        [ -f "$SHARE/profiles/linux-x86_64-7.0-reference.json" ] \
            || fail "staged battery profile missing"
        [ -f "$SHARE/profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json" ] \
            || fail "staged journal provisional missing"
        [ -f "$SHARE/profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json" ] \
            || fail "staged journal snp missing"
        [ -f "$SHARE/profiles/linux-7.0.14-x86-lifetimes-snp.json" ] \
            || fail "staged lifetimes profile missing"
        ;;
    dma-over-budget)
        [ -x "$SHARE/memveil-budget-harness" ] \
            || fail "staged harness missing"
        ;;
    dma-w5)
        [ -f "$SHARE/profiles/linux-7.0.14-x86-lifetimes-snp.json" ] \
            || fail "staged lifetimes profile missing"
        ;;
esac
case "$ROW" in
    dma-w1|dma-w5|dma-w6)
        [ -f "$SHARE/scratch-expect" ] \
            || fail "scratch identity missing for $ROW"
        ;;
esac
command -v strace >/dev/null 2>&1 \
    || fail "strace missing: attach/output unobservable"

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
    cd "$SHARE" && sha256sum memveil memveil_dma_oracle.ko \
        profiles/linux-7.0.14-x86-dma-ordinary.json \
        profiles/manifest.txt p10-b5-row.sh
) > "$OUT/input-digests" || fail "input digest failed"
case "$ROW" in
    refuse-dma-binding)
        (cd "$SHARE" && sha256sum profiles/linux-x86_64-7.0-reference.json) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
    refuse-matrix)
        (cd "$SHARE" && sha256sum profiles/linux-x86_64-7.0-reference.json \
            profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json \
            profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json \
            profiles/linux-7.0.14-x86-lifetimes-snp.json) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
    dma-over-budget)
        (cd "$SHARE" && sha256sum memveil-budget-harness) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
    dma-w5)
        # W5 stages both extras: one arm records both,
        # since bash takes only the first matching arm.
        (cd "$SHARE" && sha256sum profiles/linux-7.0.14-x86-lifetimes-snp.json scratch-expect) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
    dma-w1|dma-w6)
        (cd "$SHARE" && sha256sum scratch-expect) \
            >> "$OUT/input-digests" || fail "input digest failed"
        ;;
esac

# 2. Shared workload helpers.
CAP=$WORK/cap
RECORD_ARGV="$SHARE/memveil record --profile $DMA_PROFILE --profiles-dir $SHARE/profiles"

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

dump_dma_counters() {
    # Snapshot the dma probe counters while record still
    # runs (after the workload, before close): binds
    # probe-side emission to userspace persistence. Call
    # only on rows that attached the dma channel. Indices:
    # 0 entries, 1 exits, 2 matched, 3 unmatched,
    # 4 emitted, 5 ring drops, 6 op exhaustion,
    # 7 queue exhaustion, 8 token exhaustion,
    # 9 identity failure, 10 nesting exhaustion,
    # 11 overflow, 12 active, 13 next token,
    # 14 quarantined, 15 null completion, 16 unlinked use,
    # 17 dev exhaustion, 18 saturated num, 19 reserved.
    command -v bpftool >/dev/null 2>&1 \
        || row_fail "bpftool missing: counters unobservable"
    CNT_ID=$(bpftool map list 2>/dev/null | grep "name mv_dm_counts" \
        | head -1 | sed 's/^ *//;s/:.*//')
    [ -n "$CNT_ID" ] \
        || row_fail "mv_dm_counts missing while record runs"
    bpftool map dump id "$CNT_ID" > "$OUT/$1" 2>&1 \
        || row_fail "counter dump failed"
}

oracle_snapshot() {
    # Snapshot the oracle dmesg ledger (op/outcome/count
    # lines, never addresses) into the named file.
    dmesg 2> /dev/null | grep "mv-oracle:" | grep -E "op=|mapping=|script complete" \
        > "$OUT/$1" 2> /dev/null || true
}

insmod_oracle() {
    # insmod must land after record readiness, never
    # before it: the oracle script runs at insmod.
    /sbin/insmod "$SHARE/memveil_dma_oracle.ko" "$@" \
        >> "$OUT/insmod.log" 2>&1 || row_fail "insmod failed: $*"
    ORACLE_LOADED=1
}

rmmod_oracle() {
    [ "$ORACLE_LOADED" = 1 ] || return 0
    /sbin/rmmod memveil_dma_oracle >> "$OUT/insmod.log" 2>&1 \
        || row_fail "rmmod failed"
    ORACLE_LOADED=0
}

snapshot_sysfs_virtio() {
    # Driver-state oracle for bind-cycle rows: the
    # virtio_blk bound-device count before/after.
    ls /sys/bus/virtio/drivers/virtio_blk/ 2> /dev/null | grep -c "^virtio" \
        > "$OUT/$1" 2> /dev/null || echo 0 > "$OUT/$1"
}

acquire_scratch_disk() {
    # Bind the launcher-staged scratch disk into IO_DISK:
    # the only candidate is an unmounted, unpartitioned
    # whole disk at exactly the staged size whose stamped
    # token matches and which carries neither mounts nor
    # root on itself or any descendant.
    EXPECT_SIZE=$(sed -n 's/^size=//p' "$SHARE/scratch-expect" | head -n 1)
    EXPECT_TOKEN=$(sed -n 's/^token=//p' "$SHARE/scratch-expect" | head -n 1)
    [ -n "$EXPECT_SIZE" ] && [ -n "$EXPECT_TOKEN" ] \
        || row_fail "scratch-expect malformed"
    case "$EXPECT_TOKEN" in
        ''|*[!A-Za-z0-9-]*) row_fail "scratch token not a label" ;;
    esac
    [ "${#EXPECT_TOKEN}" -le 64 ] || row_fail "scratch token too long"
    IO_DISK=""
    for dev in /sys/block/vd* /sys/block/sd*; do
        [ -e "$dev" ] || continue
        name=$(basename "$dev")
        [ -e "/sys/block/$name/partition" ] && continue
        size512=$(cat "/sys/block/$name/size" 2> /dev/null) || continue
        bytes=$((size512 * 512))
        [ "$bytes" = "$EXPECT_SIZE" ] || continue
        # The launcher stamps the token at byte offset
        # 1MiB of the zeroed image with a NUL delimiter;
        # a longer stamp with this token as a prefix
        # never matches.
        cmp -s <(printf '%s\0' "$EXPECT_TOKEN") \
            <(dd if="/dev/$name" bs=1 skip=1048576 count=$((${#EXPECT_TOKEN} + 1)) 2>/dev/null) \
            || continue
        if grep -q "^/dev/$name " /proc/mounts 2> /dev/null; then
            continue
        fi
        if ls "/sys/block/$name/$name"* 1> /dev/null 2>&1; then
            continue
        fi
        # The root device never qualifies, on itself or
        # any descendant.
        ROOT_SRC=$(findmnt -no SOURCE / 2> /dev/null) || ROOT_SRC=""
        case "$ROOT_SRC" in
            "/dev/$name"|"/dev/$name"[0-9]*) continue ;;
        esac
        if [ -n "$IO_DISK" ]; then
            row_fail "several scratch candidates"
        fi
        IO_DISK=/dev/$name
    done
    [ -n "$IO_DISK" ] || row_fail "no scratch disk at size=$EXPECT_SIZE token=$EXPECT_TOKEN"
    echo "$IO_DISK size=$EXPECT_SIZE token=$EXPECT_TOKEN" > "$OUT/scratch-bound"
}

virtio_blk_device_of() {
    # Sysfs virtio device bound to a block disk (for the
    # unbind/bind cycle): empty when unresolvable.
    DISK_BASE=$(basename "$1")
    for vdev in /sys/bus/virtio/devices/virtio*; do
        [ -e "$vdev/block/$DISK_BASE" ] || continue
        basename "$vdev"
        return 0
    done
    echo ""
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
    dma-w1)
        # W1 queue lifecycle (persistent-queue ledger): dd traffic, then
        # unbind/bind the scratch virtio-blk driver, then
        # dd traffic again. Accept (host-side): create/del
        # 1:1 with the bind cycle, use counts > 0 on both
        # sides, rebind mints (token, gen+1).
        acquire_scratch_disk
        VDEV=$(virtio_blk_device_of "$IO_DISK")
        [ -n "$VDEV" ] || row_fail "no virtio device for $IO_DISK"
        echo "$VDEV" > "$OUT/unbind-device"
        snapshot_sysfs_virtio sysfs-virtio-before
        W1_BT='fentry:vring_create_virtqueue { @create = count(); } fexit:vring_create_virtqueue { @create_ret = count(); } fentry:vring_del_virtqueue { @del = count(); } fentry:virtqueue_add_sgs { @add_sgs = count(); } fentry:virtqueue_get_buf { @get_buf = count(); } fentry:virtqueue_kick { @kick = count(); } fentry:virtqueue_notify { @notify = count(); } tracepoint:dma:dma_alloc { @tp_alloc = count(); } tracepoint:dma:dma_free { @tp_free = count(); } tracepoint:dma:dma_map_sg { @tp_map_sg = count(); } tracepoint:dma:dma_unmap_sg { @tp_unmap_sg = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability dma-paths --duration 150 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W1_BT" "$OUT/w1.bt") || row_fail "bpftrace w1 attach failed"
        sync
        echo 1 > /proc/sys/vm/drop_caches
        dd if="$IO_DISK" of=/dev/null bs=1M count=128 iflag=direct \
            > "$OUT/dd-before.log" 2>&1 || row_fail "dd before failed"
        echo "$VDEV" > /sys/bus/virtio/drivers/virtio_blk/unbind \
            || row_fail "unbind $VDEV failed"
        echo "unbind uptime=$(guest_uptime)" > "$OUT/unbind.log"
        sleep 2
        echo "$VDEV" > /sys/bus/virtio/drivers/virtio_blk/bind \
            || row_fail "bind $VDEV failed"
        echo "bind uptime=$(guest_uptime)" > "$OUT/bind.log"
        sleep 2
        dd if="$IO_DISK" of=/dev/null bs=1M count=128 iflag=direct \
            > "$OUT/dd-after.log" 2>&1 || row_fail "dd after failed"
        snapshot_sysfs_virtio sysfs-virtio-after
        stop_bpftrace "$BT_PID" "$OUT/w1.bt"
        dump_dma_counters dma-counters.dump
        copy_out_capture
        ;;
    dma-w2)
        # W2 bounced ops (operation-path ledger): force-boot, oracle
        # scenario 0, ops=300, delay 20 ms. Accept:
        # 300 outer map + 300 unmap, 300 attempts, all
        # linked bounced, inner 300, tp 300, oracle 300.
        W2_BT='fentry:dma_map_page_attrs { @map_page = count(); } fexit:dma_map_page_attrs { @map_page_ret = count(); } fentry:dma_unmap_page_attrs { @unmap_page = count(); } fentry:dma_map_phys { @map_phys = count(); } tracepoint:dma:dma_map_phys { @tp_map_phys = count(); } tracepoint:dma:dma_unmap_phys { @tp_unmap_phys = count(); } tracepoint:swiotlb:swiotlb_bounced { @bounced = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability attempt-trace,dma-paths --duration 60 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W2_BT" "$OUT/w2.bt") || row_fail "bpftrace w2 attach failed"
        insmod_oracle mv_oracle_arm=1 mv_oracle_ops=300 mv_oracle_delay_ms=20
        oracle_snapshot oracle.log
        rmmod_oracle
        oracle_snapshot oracle-exit.log
        stop_bpftrace "$BT_PID" "$OUT/w2.bt"
        dump_dma_counters dma-counters.dump
        copy_out_capture
        ;;
    dma-w3)
        # W3 direct ops (operation-path ledger): NO-force boot, oracle
        # scenario 0, ops=300. Accept: 300 outer
        # completions, 0 attempts, all paired direct,
        # tp_map_phys 300, oracle 300.
        W3_BT='fentry:dma_map_page_attrs { @map_page = count(); } fexit:dma_map_page_attrs { @map_page_ret = count(); } fentry:dma_unmap_page_attrs { @unmap_page = count(); } fentry:dma_map_phys { @map_phys = count(); } fentry:dma_direct_map_sg { @direct_sg = count(); } tracepoint:dma:dma_map_phys { @tp_map_phys = count(); } tracepoint:dma:dma_sync_single_for_device { @tp_sync_dev = count(); } tracepoint:swiotlb:swiotlb_bounced { @bounced = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability attempt-trace,dma-paths --duration 60 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W3_BT" "$OUT/w3.bt") || row_fail "bpftrace w3 attach failed"
        insmod_oracle mv_oracle_arm=1 mv_oracle_ops=300 mv_oracle_delay_ms=5
        oracle_snapshot oracle.log
        rmmod_oracle
        oracle_snapshot oracle-exit.log
        stop_bpftrace "$BT_PID" "$OUT/w3.bt"
        dump_dma_counters dma-counters.dump
        copy_out_capture
        ;;
    dma-w4)
        # W4 sg + coherent (operation-path ledger): force-boot, oracle
        # scenarios 6/7 x N=50 each. Accept: sg map/unmap
        # 1:1 per cycle with tp agreement, alloc/free 1:1
        # with tp agreement, no auto-sharing on coherent.
        W4_BT='fentry:dma_map_sg_attrs { @map_sg = count(); } fexit:dma_map_sg_attrs { @map_sg_ret = count(); } fentry:dma_unmap_sg_attrs { @unmap_sg = count(); } fentry:dma_alloc_attrs { @alloc = count(); } fexit:dma_alloc_attrs { @alloc_ret = count(); } fentry:dma_free_attrs { @free = count(); } tracepoint:dma:dma_map_sg { @tp_map_sg = count(); } tracepoint:dma:dma_unmap_sg { @tp_unmap_sg = count(); } tracepoint:dma:dma_alloc { @tp_alloc = count(); } tracepoint:dma:dma_free { @tp_free = count(); } tracepoint:dma:dma_sync_sg_for_device { @tp_sync_sg_dev = count(); } tracepoint:dma:dma_sync_sg_for_cpu { @tp_sync_sg_cpu = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability attempt-trace,dma-paths --duration 90 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W4_BT" "$OUT/w4.bt") || row_fail "bpftrace w4 attach failed"
        insmod_oracle mv_oracle_arm=1 mv_oracle_scenario=6 mv_oracle_ops=50 mv_oracle_delay_ms=20
        oracle_snapshot oracle-sg.log
        rmmod_oracle
        insmod_oracle mv_oracle_arm=1 mv_oracle_scenario=7 mv_oracle_ops=50 mv_oracle_delay_ms=20
        oracle_snapshot oracle-coherent.log
        rmmod_oracle
        oracle_snapshot oracle-exit.log
        stop_bpftrace "$BT_PID" "$OUT/w4.bt"
        dump_dma_counters dma-counters.dump
        copy_out_capture
        ;;
    dma-w5)
        # W5 steady traffic (persistent-queue ledger): force-boot, dd
        # >=128 MB with the lifetimes leg probed separately
        # (ordinary refuses case ii, so no conversion
        # sensor covers the interval: the zero-conversion
        # leg stays BLOCKED). Accept: use counts > 0,
        # zero creates, zero outer dma/tp activity on the
        # queue-use legs; the conversion leg is BLOCKED,
        # never PASS-by-refusal.
        acquire_scratch_disk
        W5_BT='fentry:virtqueue_add_sgs { @add_sgs = count(); } fentry:virtqueue_get_buf { @get_buf = count(); } fentry:virtqueue_kick { @kick = count(); } fentry:virtqueue_notify { @notify = count(); } fentry:vring_create_virtqueue { @create = count(); } fentry:vring_del_virtqueue { @del = count(); } tracepoint:dma:dma_map_phys { @tp_map_phys = count(); } tracepoint:dma:dma_unmap_phys { @tp_unmap_phys = count(); } tracepoint:dma:dma_map_sg { @tp_map_sg = count(); } tracepoint:dma:dma_unmap_sg { @tp_unmap_sg = count(); } tracepoint:dma:dma_alloc { @tp_alloc = count(); } tracepoint:dma:dma_free { @tp_free = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability dma-paths --duration 90 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W5_BT" "$OUT/w5.bt") || row_fail "bpftrace w5 attach failed"
        sync
        echo 1 > /proc/sys/vm/drop_caches
        dd if="$IO_DISK" of=/dev/null bs=1M count=128 iflag=direct \
            > "$OUT/dd.log" 2>&1 || row_fail "dd failed"
        stop_bpftrace "$BT_PID" "$OUT/w5.bt"
        dump_dma_counters dma-counters.dump
        copy_out_capture
        # Lifetimes-leg probe: the ordinary host refuses
        # case (ii), so no conversion sensor covers the
        # traffic interval and the zero-conversion leg
        # stays BLOCKED (the queue-use legs judge on
        # their own evidence). The refusal below is the
        # sensor-absence evidence (never a capture).
        $SHARE/memveil record --profile "$SHARE/profiles/linux-7.0.14-x86-lifetimes-snp.json" \
            --profiles-dir "$SHARE/profiles" --capability object-lifetimes \
            --duration 5 --output "$WORK/lt-probe" \
            > "$OUT/lt-probe.stdout" 2> "$OUT/lt-probe.stderr"
        echo "$?" > "$OUT/lt-probe.exit"
        [ -d "$WORK/lt-probe" ] && echo present > "$OUT/lt-probe.output-state" \
            || echo absent > "$OUT/lt-probe.output-state"
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp "$OUT/lt-probe.stdout" "$OUT/lt-probe.stderr" "$OUT/lt-probe.exit" \
            "$OUT/lt-probe.output-state" "$SHARE/out/$ROW/" \
            || row_fail "lt probe copy-out failed"
        ;;
    dma-w6)
        # W6 teardown: W1's unbind half extended — after
        # del, T>=10 s of window with zero use on the
        # retired token, then the close handshake must
        # validate (available row, never zero-loss).
        acquire_scratch_disk
        VDEV=$(virtio_blk_device_of "$IO_DISK")
        [ -n "$VDEV" ] || row_fail "no virtio device for $IO_DISK"
        echo "$VDEV" > "$OUT/unbind-device"
        snapshot_sysfs_virtio sysfs-virtio-before
        W6_BT='fentry:vring_create_virtqueue { @create = count(); } fentry:vring_del_virtqueue { @del = count(); } fentry:virtqueue_add_sgs { @add_sgs = count(); } fentry:virtqueue_get_buf { @get_buf = count(); } fentry:virtqueue_kick { @kick = count(); } fentry:virtqueue_notify { @notify = count(); }'
        strace -f -o "$OUT/strace.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability dma-paths --duration 60 --output "$CAP" \
            > "$OUT/record.stdout" 2> "$OUT/record.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/record.stdout" "$REC" || row_fail "record exited pre-readiness"
        BT_PID=$(start_bpftrace "$W6_BT" "$OUT/w6.bt") || row_fail "bpftrace w6 attach failed"
        # W1's unbind half starts with the minting traffic:
        # without a use the deleted queue was never rowed
        # and the del lands unmatched (vacuous row).
        sync
        echo 1 > /proc/sys/vm/drop_caches
        dd if="$IO_DISK" of=/dev/null bs=1M count=128 iflag=direct \
            > "$OUT/dd-before.log" 2>&1 || row_fail "dd before failed"
        echo "$VDEV" > /sys/bus/virtio/drivers/virtio_blk/unbind \
            || row_fail "unbind $VDEV failed"
        echo "unbind uptime=$(guest_uptime)" > "$OUT/unbind.log"
        sleep 12
        echo "quiet-end uptime=$(guest_uptime)" >> "$OUT/unbind.log"
        snapshot_sysfs_virtio sysfs-virtio-after
        stop_bpftrace "$BT_PID" "$OUT/w6.bt"
        dump_dma_counters dma-counters.dump
        copy_out_capture
        ;;
    refuse-dma-binding)
        # Standalone + mixed dma-paths against the
        # non-declaring battery profile: both refuse
        # dma_profile_not_admitted with no output and no
        # attach, beside the admitted attempt control on
        # the same staged inputs.
        REF_ARGV="$SHARE/memveil record --profile $SHARE/profiles/linux-x86_64-7.0-reference.json --profiles-dir $SHARE/profiles"
        strace -f -o "$OUT/strace-standalone.log" -e "trace=$STRACE_CLASSES" \
            $REF_ARGV --capability dma-paths --duration 5 --output "$WORK/cap-solo" \
            > "$OUT/refuse-standalone.stdout" 2> "$OUT/refuse-standalone.stderr"
        echo "$?" > "$OUT/refuse-standalone.exit"
        [ -d "$WORK/cap-solo" ] && echo present > "$OUT/refuse-standalone.output-state" \
            || echo absent > "$OUT/refuse-standalone.output-state"
        strace -f -o "$OUT/strace-mixed.log" -e "trace=$STRACE_CLASSES" \
            $REF_ARGV --capability attempt-trace,dma-paths --duration 5 --output "$WORK/cap-mixed" \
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
        # Full standalone/mixed refusal matrix on the
        # ordinary host: every selection that must refuse
        # — still-unwired ids, the scan-stage observe
        # leg, both journal cases, both lifetimes cases
        # (solo, attempt-mixed, journal-mixed), and the
        # dma battery pair — each standalone and mixed
        # with per-selection no-attach + no-create
        # observations, beside two admitted controls
        # (attempt-trace and dma-paths) on the same
        # staged inputs. The host judges exit 3, the
        # selection-specific code, output absence, and
        # attach absence per cell.
        BAT_ARGV="$SHARE/memveil record --profile $SHARE/profiles/linux-x86_64-7.0-reference.json --profiles-dir $SHARE/profiles"
        SCAN_ARGV="$SHARE/memveil record --profiles-dir $SHARE/profiles"
        LT_PATH="$SHARE/profiles/linux-7.0.14-x86-lifetimes-snp.json"
        J_SNP_ID="linux-7.0.14-x86-journal-snp"
        matrix_probe unwired-shared-solo \
            $BAT_ARGV --capability shared-buffers --duration 5 \
            --output "$WORK/cap-matrix-unwired-shared-solo"
        matrix_probe unwired-shared-mixed \
            $BAT_ARGV --capability attempt-trace,shared-buffers --duration 5 \
            --output "$WORK/cap-matrix-unwired-shared-mixed"
        matrix_probe unwired-hostif-solo \
            $BAT_ARGV --capability host-interfaces --duration 5 \
            --output "$WORK/cap-matrix-unwired-hostif-solo"
        matrix_probe unwired-hostif-mixed \
            $BAT_ARGV --capability attempt-trace,host-interfaces --duration 5 \
            --output "$WORK/cap-matrix-unwired-hostif-mixed"
        matrix_probe observe-solo \
            $BAT_ARGV --capability conversion-observe --duration 5 \
            --output "$WORK/cap-matrix-observe-solo"
        matrix_probe observe-mixed \
            $BAT_ARGV --capability attempt-trace,conversion-observe --duration 5 \
            --output "$WORK/cap-matrix-observe-mixed"
        matrix_probe journal-default-solo \
            $SCAN_ARGV --capability conversion-journal --duration 5 \
            --output "$WORK/cap-matrix-journal-default-solo"
        matrix_probe journal-default-mixed \
            $SCAN_ARGV --capability attempt-trace,conversion-journal --duration 5 \
            --output "$WORK/cap-matrix-journal-default-mixed"
        matrix_probe journal-snp-solo \
            $SCAN_ARGV --profile $J_SNP_ID --capability conversion-journal --duration 5 \
            --output "$WORK/cap-matrix-journal-snp-solo"
        matrix_probe journal-snp-mixed \
            $SCAN_ARGV --profile $J_SNP_ID --capability attempt-trace,conversion-journal \
            --duration 5 --output "$WORK/cap-matrix-journal-snp-mixed"
        matrix_probe lifetimes-default-solo \
            $SCAN_ARGV --capability object-lifetimes --duration 5 \
            --output "$WORK/cap-matrix-lifetimes-default-solo"
        matrix_probe lifetimes-default-attempt \
            $SCAN_ARGV --capability attempt-trace,object-lifetimes --duration 5 \
            --output "$WORK/cap-matrix-lifetimes-default-attempt"
        matrix_probe lifetimes-snp-solo \
            $SCAN_ARGV --profile $LT_PATH --capability object-lifetimes --duration 5 \
            --output "$WORK/cap-matrix-lifetimes-snp-solo"
        matrix_probe lifetimes-snp-attempt \
            $SCAN_ARGV --profile $LT_PATH --capability attempt-trace,object-lifetimes \
            --duration 5 --output "$WORK/cap-matrix-lifetimes-snp-attempt"
        matrix_probe lifetimes-default-journal \
            $SCAN_ARGV --capability conversion-journal,object-lifetimes --duration 5 \
            --output "$WORK/cap-matrix-lifetimes-default-journal"
        matrix_probe lifetimes-snp-journal \
            $SCAN_ARGV --profile $LT_PATH --journal-profile $J_SNP_ID \
            --capability conversion-journal,object-lifetimes --duration 5 \
            --output "$WORK/cap-matrix-lifetimes-snp-journal"
        matrix_probe dma-solo \
            $BAT_ARGV --capability dma-paths --duration 5 \
            --output "$WORK/cap-matrix-dma-solo"
        matrix_probe dma-mixed \
            $BAT_ARGV --capability attempt-trace,dma-paths --duration 5 \
            --output "$WORK/cap-matrix-dma-mixed"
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
        # Admitted control 2: dma-paths under the dma
        # profile must attach and capture (no workload:
        # attach + clean window is the control).
        DMA_CAP=$WORK/cap-dma-control
        strace -f -o "$OUT/strace-dma-control.log" -e "trace=$STRACE_CLASSES" \
            $RECORD_ARGV --capability dma-paths --duration 8 --output "$DMA_CAP" \
            > "$OUT/dma-control.stdout" 2> "$OUT/dma-control.stderr" &
        REC=$!
        OWNED_TRACEES="$REC"
        await_ready "$OUT/dma-control.stdout" "$REC" || row_fail "dma control exited pre-readiness"
        wait "$REC"
        echo "$?" > "$OUT/dma-control.exit"
        [ -f "$DMA_CAP/session.json" ] || row_fail "dma control produced no session"
        cp "$DMA_CAP/session.json" "$OUT/control-dma-session.json" \
            || row_fail "dma control copy failed"
        READY_LINES=$(grep -c "ready session=" "$OUT/record.stdout" 2> /dev/null || true)
        echo "ready_lines=$READY_LINES" > "$OUT/attach-state"
        READY_LINES=$(grep -c "ready session=" "$OUT/dma-control.stdout" 2> /dev/null || true)
        echo "ready_lines=$READY_LINES" > "$OUT/dma-control.attach-state"
        export_strace_watches
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
        ;;
    dma-over-budget)
        # Harness over-budget: ordinary+dma plus the
        # full-set variant with substituted charges.
        # Both refuse the guard record with zero loader
        # markers; the fit control shows ordered markers.
        # The diag env arms the stderr timeline (guard
        # line plus markers); without it the evidence
        # is exit codes alone.
        MEMVEIL_BUDGET_DIAG=1 $SHARE/memveil-budget-harness --loaders ordinary,dma \
            --override-charge ordinary=1073741824 \
            > "$OUT/harness-dma.stdout" 2> "$OUT/harness-dma.stderr"
        echo "$?" > "$OUT/harness-dma.exit"
        MEMVEIL_BUDGET_DIAG=1 $SHARE/memveil-budget-harness --loaders ordinary,journal,lifetimes,dma \
            --override-charge ordinary=1073741824 \
            > "$OUT/harness-full.stdout" 2> "$OUT/harness-full.stderr"
        echo "$?" > "$OUT/harness-full.exit"
        MEMVEIL_BUDGET_DIAG=1 $SHARE/memveil-budget-harness --loaders ordinary,dma \
            > "$OUT/harness-fit.stdout" 2> "$OUT/harness-fit.stderr"
        echo "$?" > "$OUT/harness-fit.exit"
        mkdir -p "$SHARE/out/$ROW" || row_fail "share out failed"
        cp -r "$OUT/." "$SHARE/out/$ROW/" || row_fail "copy-out failed"
        ;;
esac
