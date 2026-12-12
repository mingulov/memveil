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
# context, context-transient, context-denied,
# context-gap-change, refuse-<capability-id>,
# refuse-mixed-<id>+<id>[+<id>...], refuse-journal-default,
# refuse-mixed-journal-default, refuse-journal-snp, or
# refuse-mixed-journal-snp. Captures record
# guest-local under /tmp/work and copy out to
# /tmp/export/out with oracle logs and input digests.
# The four journal rows pin the two ordinary-host journal
# refusals separately: the default provisional candidate
# refuses binding, while the explicit production profile
# (bound to this image) refuses at runtime technology.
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
# Tracee pids bound at launch (survive tracer death),
# oracle setup state, and the copy-out gate: a survivor
# branch sets FAIL_COPY_OUT=0 so failure exports never
# run beside a live recorder.
OWNED_TRACEES=""
ORACLE_LOADED=0
FAIL_COPY_OUT=1

recorder_live() {
    # True when any launch-bound recorder pid is alive
    # (zombies read as dead). Guards failure copy-out.
    for pid in ${REC:-} ${OWNED_TRACEES:-}; do
        [ -n "$pid" ] || continue
        proc_dead "$pid" || return 0
    done
    return 1
}

fail() {
    echo "p10-guest-row: FAIL: $*" >&2
    if [ "${FAIL_COPY_OUT:-1}" != 1 ]; then
        echo "p10-guest-row: recorder unconfirmed stopped:" \
            "skipping failure copy-out" >&2
    elif recorder_live; then
        echo "p10-guest-row: recorder live: skipping failure" \
            "copy-out" >&2
    elif [ -d "$OUT" ] && [ -d "$SHARE" ]; then
        mkdir -p "$SHARE/out" 2> /dev/null
        cp -r "$OUT" "$SHARE/out/$ROW-failed" 2> /dev/null
    fi
    exit 1
}

row_fail() {
    # Row failure after shared helpers run: workload
    # branches redefine this to their owned-resource
    # cleanup failure once they acquire state, so
    # oracle-snapshot failures past acquisition release
    # owned swap, mounts, and binds instead of
    # bypassing cleanup through the generic path.
    fail "$1"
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

direct_children() {
    # Print the direct child pids of $1 via /proc (same
    # comm-safe parse as the descendant walk).
    parent=$1
    for stat in /proc/[0-9]*/stat; do
        [ -r "$stat" ] || continue
        line=$(cat "$stat" 2>/dev/null) || continue
        pid=${stat#/proc/}
        pid=${pid%%/*}
        rest=${line##*)}
        rest=${rest# }
        rest=${rest#* }
        ppid=${rest%% *}
        [ -n "${ppid:-}" ] || continue
        if [ "$ppid" = "$parent" ]; then
            echo "$pid"
        fi
    done
}

bind_tracee_ownership() {
    # $1=tracer pid: snapshot the tracer's direct
    # children as owned tracees. The binding happens at
    # launch so the stop path still names the recorder
    # after the tracer dies and the kernel reparents it
    # (the /proc walk alone would miss the orphan). A
    # fast-exiting tracer binds the empty set.
    tracer=$1
    OWNED_TRACEES=""
    for _ in $(seq 20); do
        OWNED_TRACEES=$(direct_children "$tracer" \
            2>/dev/null | tr '\n' ' ') || OWNED_TRACEES=""
        [ -n "$OWNED_TRACEES" ] && return 0
        kill -0 "$tracer" 2>/dev/null || break
        sleep 0.1
    done
    OWNED_TRACEES=$(direct_children "$tracer" \
        2>/dev/null | tr '\n' ' ') || OWNED_TRACEES=""
}

stop_owned_tree() {
    # Stop the launch-bound tracees and their current
    # descendants (bounded). Survivors fail the row
    # without failure copy-out: the recorder is live.
    victims=""
    for owned in ${OWNED_TRACEES:-}; do
        victims="$victims $owned $(tracer_descendants \
            "$owned" 2>/dev/null || true)"
    done
    for victim in $victims; do
        kill -9 "$victim" 2>/dev/null || true
    done
    for _ in $(seq 10); do
        alive=0
        for victim in $victims; do
            proc_dead "$victim" || alive=1
        done
        [ "$alive" = 0 ] && break
        sleep 1
    done
    for victim in $victims; do
        if ! proc_dead "$victim"; then
            FAIL_COPY_OUT=0
            fail "tracee $victim survived after tracer exit"
        fi
    done
}

stop_tracer_tree() {
    # $1=tracer pid: stop the tracer and its whole
    # tracee tree together. A bare kill of the strace
    # PID orphans the recorder into failure copy-out;
    # the descendants die first so no orphan survives.
    # The launch-bound tracees join the walked
    # descendants, so a tracee reparented by an early
    # tracer death still stops. Bounded poll; survivors
    # fail the row without failure copy-out. Zombies
    # read as dead. The reap runs only after the
    # survivor checks pass: reaping a live child would
    # block without bound.
    tracer=$1
    descendants=$(tracer_descendants "$tracer" 2>/dev/null) \
        || descendants=""
    for owned in ${OWNED_TRACEES:-}; do
        descendants="$descendants $owned $(tracer_descendants \
            "$owned" 2>/dev/null || true)"
    done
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
            FAIL_COPY_OUT=0
            fail "tracee $child survived tracer stop"
        fi
    done
    if ! proc_dead "$tracer"; then
        FAIL_COPY_OUT=0
        fail "tracer $tracer survived stop"
    fi
    wait "$tracer" 2>/dev/null || true
}

fail_after_launch() {
    # $1=cause: fail after the recorder launched. The
    # owned tracer tree stops first (bounded), so
    # failure copy-out never runs beside a live
    # recorder; then the owned tracing and oracle setup
    # tears down best-effort (the single-use guest
    # carries no state to the next row, and the row
    # still fails with its cause). Every failure
    # between launch and the normal reap routes through
    # here.
    if [ -n "${REC:-}" ]; then
        stop_tracer_tree "$REC"
    fi
    if [ "${NEED_ORACLE:-0}" = 1 ] && [ -n "${TR:-}" ]; then
        echo 0 > "$TR/tracing_on" 2>/dev/null || true
        echo 0 > "$TR/events/swiotlb/swiotlb_bounced/enable" \
            2>/dev/null || true
        if [ "${ORACLE_LOADED:-0}" = 1 ]; then
            rmmod memveil_dma_oracle 2>/dev/null || true
        fi
    fi
    fail "$1"
}

snap_file() {
    # $1=path $2=out: snapshot a readable oracle file,
    # else record its DENIED/ABSENT marker. The host
    # judges captures against these snapshots with its
    # own classification, never the collector's.
    # Failures route through the row handler so workload
    # branches clean up owned state.
    if [ -r "$1" ]; then
        cp "$1" "$2" || row_fail "oracle snapshot failed: $1"
    elif [ -e "$1" ]; then
        echo "DENIED" > "$2" || row_fail "oracle marker failed: $1"
    else
        echo "ABSENT" > "$2" || row_fail "oracle marker failed: $1"
    fi
}

snap_bus_dir() {
    # $1=path $2=out: snapshot a bus device listing
    # (sorted names), else record its marker. A failed
    # read marks FAILED: the pipe status alone would
    # hide a dead ls behind sort's success and read as
    # an empty bus. ABSENT names a missing bus dir, an
    # empty file a successful empty listing; the host
    # judges the three apart.
    if [ -d "$1" ]; then
        tmp="$2.tmp"
        if ls "$1" > "$tmp" 2> /dev/null; then
            sort "$tmp" > "$2" \
                || row_fail "oracle listing failed: $1"
        else
            echo "FAILED" > "$2" \
                || row_fail "oracle marker failed: $1"
        fi
        rm -f "$tmp"
    else
        echo "ABSENT" > "$2" || row_fail "oracle marker failed: $1"
    fi
}

snap_mapping_inputs() {
    # $1=tag: snapshot every mapping-scan input for the
    # host-side oracle (iomem text plus PCI/DAX sysfs).
    snap_file /proc/iomem "$OUT/oracle-iomem-$1"
    snap_bus_dir /sys/bus/pci/devices "$OUT/oracle-pci-$1"
    snap_bus_dir /sys/bus/dax/devices "$OUT/oracle-dax-$1"
}

pool_counter_line() {
    # $1=file $2=label: one `label=value` line with
    # DENIED/ABSENT markers (snap_file semantics inline).
    if [ -r "$1" ]; then
        echo "$2=$(cat "$1" 2>/dev/null)"
    elif [ -e "$1" ]; then
        echo "$2=DENIED"
    else
        echo "$2=ABSENT"
    fi
}

snap_pool_inputs() {
    # $1=tag: snapshot the SWIOTLB debugfs pool counters
    # (used/nslabs/hiwater lines) for the host-side pool
    # oracle.
    {
        pool_counter_line /sys/kernel/debug/swiotlb/io_tlb_used used
        pool_counter_line /sys/kernel/debug/swiotlb/io_tlb_nslabs nslabs
        pool_counter_line /sys/kernel/debug/swiotlb/io_tlb_used_hiwater hiwater
    } > "$OUT/oracle-pool-$1" || row_fail "pool snapshot failed"
}

snap_directmap_inputs() {
    # $1=tag: snapshot the direct-map oracle inputs (the
    # kernel DirectMap accounting plus the System RAM
    # ranges the traversal plans from). No kallsyms
    # content ever exports: addresses stay in the guest.
    if grep DirectMap /proc/meminfo > "$OUT/oracle-directmap-$1" 2> /dev/null; then
        :
    else
        row_fail "directmap snapshot failed"
    fi
    if grep "System RAM" /proc/iomem > "$OUT/oracle-iomem-ram-$1" 2> /dev/null; then
        :
    else
        row_fail "iomem-ram snapshot failed"
    fi
}

snap_context_inputs() {
    # $1=tag: snapshot every context control file for
    # the host-side oracle.
    snap_file /proc/swaps "$OUT/oracle-swaps-$1"
    snap_file /sys/kernel/kexec_crash_loaded "$OUT/oracle-crash-loaded-$1"
    snap_file /sys/kernel/kexec_crash_size "$OUT/oracle-crash-size-$1"
    snap_file /proc/sys/kernel/kexec_load_disabled "$OUT/oracle-kexec-disabled-$1"
    snap_file /sys/power/state "$OUT/oracle-power-state-$1"
    snap_file /sys/power/disk "$OUT/oracle-power-disk-$1"
    snap_file /proc/sys/kernel/modules_disabled "$OUT/oracle-modules-disabled-$1"
    snap_file /sys/module/module/parameters/sig_enforce "$OUT/oracle-sig-enforce-$1"
}

guest_uptime() {
    # First /proc/uptime field: seconds since boot, the
    # timeline anchor beside the wall clock. A fresh
    # single-use guest never suspends, so uptime
    # differences equal monotonic differences within
    # jiffy granularity (ticks are whole seconds).
    cut -d' ' -f1 /proc/uptime
}

mounted_or_root() {
    # $1=node $2=root source: true when the whole disk
    # or any descendant (node plus partition digits) is
    # mounted or carries root. Comparing whole-device
    # names alone would pass a disk with a mounted or
    # root partition. P10_TEST_MOUNTS overrides the
    # mounts table for offline probes.
    node=$1 src=$2
    mounts=${P10_TEST_MOUNTS:-/proc/mounts}
    if grep -qE "^${node}([0-9].*)?[[:space:]]" "$mounts" 2> /dev/null; then
        return 0
    fi
    case "$src" in
        "$node"|"${node}"[0-9]*) return 0 ;;
    esac
    return 1
}

scratch_token_ok() {
    # $1=node $2=want: true when the node's
    # launcher-stamped device token matches exactly. The
    # launcher writes the token at byte offset 1MiB of
    # the zeroed staged image; the byte after the token
    # must be NUL, so a longer stamped token with this
    # token as a prefix never matches. Size alone cannot
    # bind the format, since a same-size stranger disk
    # with existing data would pass. Tokens are short
    # hyphenated labels; anything else never matches.
    node=$1 want=$2
    case "$want" in
        ''|*[!A-Za-z0-9-]*) return 1 ;;
    esac
    [ "${#want}" -le 64 ] || return 1
    cmp -s <(printf '%s\0' "$want") \
        <(dd if="$node" bs=1 skip=1048576 count=$((${#want} + 1)) 2>/dev/null)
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

hammer_worker() {
    # $1=REC pid: loop share/restore lifecycles while the
    # recorder lives (the oracle runs one lifecycle per
    # load, so each cycle reloads the module with a unique
    # epoch, drives share/restore, and unloads again).
    # Retains every cycle with its timed operation window
    # plus a confirmed-teardown proof; any load, command,
    # ledger, or unload failure fails loudly (never a
    # silent break). Exits 0 on a clean run with confirmed
    # teardown, 1 otherwise. Env knobs (defaults = live
    # guest paths) seam the module, sysfs, and outputs
    # for the offline probes.
    REC_PID=$1
    HAMMER_MOD=${HAMMER_MOD:-memveil_exposure_oracle}
    SYS=${HAMMER_SYS:-/sys/module/memveil_exposure_oracle/parameters}
    KO=${HAMMER_KO:-${SHARE:-/tmp/export}/memveil_exposure_oracle.ko}
    BASE=${HAMMER_EPOCH_BASE:-0}
    OPS=${HAMMER_OUT:-${OUT:-/tmp/work/out}/oracle-hammer-ops}
    STATUS=${HAMMER_STATUS:-${OUT:-/tmp/work/out}/oracle-hammer-status}
    PROOF=${HAMMER_TEARDOWN:-${OUT:-/tmp/work/out}/oracle-hammer-teardown}
    LEDGER=${HAMMER_LEDGER:-${OUT:-/tmp/work/out}/oracle-ledger-hammer}
    MAX=${HAMMER_MAX_CYCLES:-0}
    COUNT=0
    : > "$OPS" || return 1
    hammer_fail() {
        # $1=op: retain the failure line plus a failed
        # status naming the operation.
        echo "cycle=$COUNT epoch=$((BASE + COUNT)) op=$1 result=failed uptime=$(guest_uptime)" >> "$OPS" 2>/dev/null || true
        echo "status=failed op=$1 cycles=$COUNT" > "$STATUS" 2>/dev/null || true
        return 1
    }
    while kill -0 "$REC_PID" 2>/dev/null; do
        if [ "$MAX" != 0 ] && [ "$COUNT" -ge "$MAX" ]; then
            break
        fi
        EPOCH=$((BASE + COUNT))
        START=$(guest_uptime)
        insmod "$KO" mv_exposure_oracle_arm=1 \
            mv_exposure_oracle_epoch="$EPOCH" \
            mv_exposure_oracle_pages=16 2>/dev/null \
            || { hammer_fail insmod; return 1; }
        echo share > "$SYS/command" 2>/dev/null || {
            rmmod "$HAMMER_MOD" 2>/dev/null || true
            hammer_fail share
            return 1
        }
        echo restore > "$SYS/command" 2>/dev/null || {
            rmmod "$HAMMER_MOD" 2>/dev/null || true
            hammer_fail restore
            return 1
        }
        cat "$SYS/ledger" > "$LEDGER" 2>/dev/null || {
            rmmod "$HAMMER_MOD" 2>/dev/null || true
            hammer_fail ledger
            return 1
        }
        rmmod "$HAMMER_MOD" 2>/dev/null || { hammer_fail rmmod; return 1; }
        END=$(guest_uptime)
        echo "cycle=$COUNT epoch=$EPOCH start_uptime=$START end_uptime=$END result=ok" >> "$OPS" \
            || { hammer_fail ops-log; return 1; }
        COUNT=$((COUNT + 1))
    done
    # Confirmed teardown: the module dir must be gone (a
    # silent survivor would fake the lifecycle case).
    MODDIR=$(dirname "$SYS")
    if [ -e "$MODDIR" ]; then
        echo "teardown_uptime=$(guest_uptime) module_present=1" > "$PROOF" 2>/dev/null || true
        echo "status=failed op=teardown cycles=$COUNT" > "$STATUS" 2>/dev/null || true
        return 1
    fi
    echo "teardown_uptime=$(guest_uptime) module_present=0" > "$PROOF" || return 1
    echo "status=done cycles=$COUNT" > "$STATUS" || return 1
    return 0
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
[ -f "$SHARE/profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json" ] || \
    fail "staged journal candidate missing"
[ -f "$SHARE/profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json" ] || \
    fail "staged journal production profile missing"
[ -f "$SHARE/profiles/linux-7.0.14-x86-lifetimes-snp.json" ] || \
    fail "staged lifetimes SNP profile missing"
[ -f "$SHARE/memveil-budget-harness" ] || \
    fail "staged budget harness missing"
SNP_PROFILE_ID="linux-7.0.14-x86-journal-snp"
LT_PROFILE_PATH="profiles/linux-7.0.14-x86-lifetimes-snp.json"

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
    cd "$SHARE" && sha256sum memveil memveil-budget-harness memveil_dma_oracle.ko memveil_exposure_oracle.ko \
        profiles/battery-profile.json profiles/manifest.txt \
        profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json \
        profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json \
        profiles/linux-7.0.14-x86-lifetimes-snp.json \
        p10-guest-row.sh scratch-expect
) > "$OUT/input-digests" || fail "input digest failed"

case "$ROW" in
    attempt|lifecycle|copy)
        NEED_ORACLE=1
        ;;
    census|mapping|context|context-transient|context-denied|context-gap-change|census-pressure|census-directmap|census-directmap-denied|census-directmap-hammer)
        NEED_ORACLE=0
        ;;
    refuse-*)
        NEED_ORACLE=0
        ;;
    harness-over-budget|harness-fit|diag-record-attempt)
        NEED_ORACLE=0
        ;;
    *)
        fail "unknown row $ROW"
        ;;
esac

case "$ROW" in
    census|mapping|context|context-transient|context-denied|context-gap-change|census-pressure|census-directmap|census-directmap-denied|census-directmap-hammer) ;;
    *) command -v strace >/dev/null 2>&1 \
        || fail "strace missing: attach/output unobservable" ;;
esac

# 2. DMA rows: start record, drive the workload inside its
# window, then snapshot. The oracle script runs at insmod, so
# insmod must land after record readiness, never before it.
CAP=$WORK/cap
RECORD_ARGV="$SHARE/memveil record --profile $SHARE/profiles/battery-profile.json --profiles-dir $SHARE/profiles"
context_cleanup() {
    # Best-effort release of owned workload state after a
    # failure past scratch setup: the owned swaps bind
    # restores first, and only a confirmed restore clears
    # the bind state; a mount-table lookup failure is not
    # a confirmed restore and keeps it set. While the bind
    # is unconfirmed the masked table cannot prove the swap
    # state, so the owned swap releases without consulting
    # it and the cleanup stays explicitly unresolved. Then
    # the owned swap file is removed and the owned mount
    # goes down. Logs, never fails the row itself.
    # P10_TEST_SWAPS overrides the swaps table for offline
    # probes (like P10_TEST_MOUNTS for the mounts table).
    SWAPS_TBL=${P10_TEST_SWAPS:-/proc/swaps}
    MOUNTS_TBL=${P10_TEST_MOUNTS:-/proc/mounts}
    {
        if [ "${BIND_ACTIVE:-0}" = 1 ]; then
            umount /proc/swaps 2> /dev/null || true
            # grep 0 = the bind entry is present, 1 = a
            # confirmed absence, anything else = the lookup
            # itself failed: only a confirmed absence
            # clears the bind, never a lookup error.
            grep -q " /proc/swaps " "$MOUNTS_TBL" 2> /dev/null
            case "$?" in
                0)
                    echo "cleanup: swaps bind still active"
                    ;;
                1)
                    BIND_ACTIVE=0
                    echo "cleanup: swaps bind restored"
                    ;;
                *)
                    echo "cleanup: mount-table lookup failed"
                    ;;
            esac
        fi
        if [ -n "${SWAPFILE:-}" ]; then
            if [ "${BIND_ACTIVE:-0}" = 1 ]; then
                swapoff "$SWAPFILE" 2> /dev/null || true
                echo "cleanup: swap state unresolved under active bind"
            elif grep -qF "$SWAPFILE" "$SWAPS_TBL" 2> /dev/null; then
                swapoff "$SWAPFILE" 2> /dev/null || true
            fi
            rm -f "$SWAPFILE"
            if [ "${BIND_ACTIVE:-0}" = 1 ]; then
                echo "cleanup: swap still unresolved"
            elif grep -qF "$SWAPFILE" "$SWAPS_TBL" 2> /dev/null; then
                echo "cleanup: swap still active"
            fi
            if [ -e "$SWAPFILE" ]; then
                echo "cleanup: swapfile still present"
            fi
        fi
        if [ -n "${SCRATCH_MNT:-}" ]; then
            umount "$SCRATCH_MNT" 2> /dev/null || true
            if mountpoint -q "$SCRATCH_MNT" 2> /dev/null; then
                echo "cleanup: mount still up"
            fi
        fi
        echo "cleanup uptime=$(guest_uptime)"
    } >>"$OUT/cleanup.log" 2>&1 || true
}
fail_context() {
    # Workload failure past scratch setup: release owned
    # state, then fail the row.
    context_cleanup
    fail "$1"
}
acquire_scratch_disk() {
    # Select the launcher-staged scratch disk into
    # IO_DISK and note the bound identity. The share
    # names the staged virtual size plus the
    # launcher-stamped device token, and the only
    # candidate is an unmounted, unpartitioned whole
    # disk at exactly that size whose stamped token
    # matches and which carries neither mounts nor root
    # on itself or any descendant. Anything else
    # (missing identity, zero or several candidates,
    # mounted, partitioned, the root device, a token
    # mismatch) fails the row instead of formatting a
    # stranger. Pre-acquisition failures use the generic
    # path: nothing is owned yet.
    EXPECT_FILE=$SHARE/scratch-expect
    [ -f "$EXPECT_FILE" ] || fail "scratch identity missing: $EXPECT_FILE"
    EXPECT_SIZE=$(sed -n 's/^size=//p' "$EXPECT_FILE" | head -n 1)
    EXPECT_TOKEN=$(sed -n 's/^token=//p' "$EXPECT_FILE" | head -n 1)
    case "$EXPECT_SIZE" in
        ''|*[!0-9]*) fail "scratch identity malformed" ;;
    esac
    case "$EXPECT_TOKEN" in
        ''|*[!A-Za-z0-9-]*) fail "scratch token malformed" ;;
    esac
    ROOT_SRC=$(findmnt -n -o SOURCE / 2>/dev/null || true)
    CANDIDATES=""
    for node in /dev/vd[a-z] /dev/sd[a-z]; do
        [ -b "$node" ] || continue
        case "$node" in
            *[0-9]) continue ;;
        esac
        SIZE=$(blockdev --getsize64 "$node" 2>/dev/null || echo 0)
        [ "$SIZE" = "$EXPECT_SIZE" ] || continue
        if mounted_or_root "$node" "$ROOT_SRC"; then
            continue
        fi
        partitioned=0
        for part in "${node}"[0-9]*; do
            if [ -e "$part" ]; then
                partitioned=1
            fi
        done
        if [ "$partitioned" = 1 ]; then
            continue
        fi
        scratch_token_ok "$node" "$EXPECT_TOKEN" || continue
        CANDIDATES="$CANDIDATES $node"
    done
    # shellcheck disable=SC2086
    set -- $CANDIDATES
    [ "$#" = 1 ] || fail "io disk not uniquely identified:$CANDIDATES (root $ROOT_SRC)"
    IO_DISK=$1
    echo "$IO_DISK size=$EXPECT_SIZE token=$EXPECT_TOKEN" > "$OUT/io-disk" \
        || fail "io-disk note failed"
}
if [ "$ROW" = "context" ]; then
    # 2c. Context row: background mixed
    # mapping+exposure record with the swapfile workload
    # inside its window. The mapping re-measurement
    # shares this same window; the host judges both
    # channels against the oracle snapshots plus the
    # uptime-stamped timeline below. This branch owns
    # its copy-out and exits; the sections after it
    # never run for this row.
    SCRATCH_MNT=/tmp/scratch
    SWAPFILE=$SCRATCH_MNT/swapfile
    BIND_ACTIVE=0
    acquire_scratch_disk
    mkfs.ext4 -F -q "$IO_DISK" > "$OUT/mkfs.log" 2>&1 \
        || fail "mkfs $IO_DISK failed"
    mkdir -p "$SCRATCH_MNT" || fail "scratch mkdir failed"
    mount -t ext4 "$IO_DISK" "$SCRATCH_MNT" \
        || fail "scratch mount failed"
    row_fail() { fail_context "$1"; }
    # Oracle inputs before record.
    snap_mapping_inputs before
    snap_context_inputs before
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-before" \
        || fail_context "uptime note failed"
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 30 --output "$CAP" \
        --capability mapping-inventory,exposure-context \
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
    if [ "$READY" != 1 ]; then
        if kill -0 "$REC" 2> /dev/null; then
            stop_tracer_tree "$REC"
            fail_context "record never reached readiness"
        fi
        wait "$REC"
        fail_context "record exited $? before readiness: $(tail -c 300 "$OUT/record.stderr")"
    fi
    READY_UPTIME=$(guest_uptime)
    echo "ready uptime=$READY_UPTIME" > "$OUT/timeline" \
        || fail_context "timeline failed"
    # Settle, then create the swapfile and arm it
    # mid-window; every step logs its uptime beside the
    # wall clock so the host can place the resamples.
    # Transitions bracket with a pre and post stamp on
    # the same clock, so edge resamples judge against
    # the bracket instead of a single post-facto read.
    sleep 8
    echo "create uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    fallocate -l 256M "$SWAPFILE" 2> "$OUT/swap-create.log" \
        || fail_context "swapfile fallocate failed"
    chmod 600 "$SWAPFILE" || fail_context "swapfile chmod failed"
    mkswap "$SWAPFILE" > "$OUT/mkswap.log" 2>&1 \
        || fail_context "mkswap failed"
    echo "swapon-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    swapon "$SWAPFILE" 2> "$OUT/swapon.log" \
        || fail_context "swapon failed"
    echo "swapon uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    if [ "${P10_FAIL_WORKLOAD_AFTER_SWAPON:-}" = 1 ]; then
        stop_tracer_tree "$REC"
        fail_context "injected workload failure after swapon"
    fi
    cp /proc/swaps "$OUT/oracle-swaps-active-early" \
        || fail_context "active swaps snapshot failed"
    # Sample while the swap stays active.
    sleep 11
    echo "active uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-active-late" \
        || fail_context "active swaps snapshot failed"
    sleep 1
    echo "swapoff-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    swapoff "$SWAPFILE" 2> "$OUT/swapoff.log" \
        || fail_context "swapoff failed"
    echo "swapoff uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-after-off" \
        || fail_context "post-swapoff snapshot failed"
    # Cleanup verified: no residual test swap, file
    # removed. Either check failing fails the row.
    if grep -q "swapfile" "$OUT/oracle-swaps-after-off"; then
        stop_tracer_tree "$REC"
        fail_context "residual test swap after swapoff"
    fi
    rm -f "$SWAPFILE" || fail_context "swapfile removal failed"
    [ ! -e "$SWAPFILE" ] || fail_context "swapfile still present"
    echo "cleanup uptime=$(guest_uptime)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    for _ in $(seq 150); do
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if kill -0 "$REC" 2> /dev/null; then
        stop_tracer_tree "$REC"
        fail_context "record hung past its window"
    fi
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    # Oracle inputs after record.
    snap_mapping_inputs after
    snap_context_inputs after
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-after" \
        || fail_context "uptime note failed"
    if [ -e "$CAP" ]; then
        {
            echo "PRESENT"
            find "$CAP" -mindepth 1 | sort
            if [ -f "$CAP/session.json" ]; then
                echo "session.json: present"
            else
                echo "session.json: absent"
            fi
        } > "$OUT/output-state" || fail_context "output-state failed"
    else
        echo "absent" > "$OUT/output-state" \
            || fail_context "output-state failed"
    fi
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_context "attach-state failed"
    mkdir -p "$SHARE/out" || fail_context "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_context "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_context "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "context-transient" ]; then
    # 2t. Transient row: background mixed
    # mapping+exposure record with a swap active the
    # whole window and a malformed table bound over
    # /proc/swaps mid-window. The bound ticks skip
    # their swap control behind an explicit interval
    # gap with refused loss; no fact is fabricated for
    # the masked span. This branch owns its copy-out
    # and exits; the sections after it never run.
    SCRATCH_MNT=/tmp/scratch
    SWAPFILE=$SCRATCH_MNT/swapfile
    BIND_ACTIVE=0
    acquire_scratch_disk
    mkfs.ext4 -F -q "$IO_DISK" > "$OUT/mkfs.log" 2>&1 \
        || fail "mkfs $IO_DISK failed"
    mkdir -p "$SCRATCH_MNT" || fail "scratch mkdir failed"
    mount -t ext4 "$IO_DISK" "$SCRATCH_MNT" \
        || fail "scratch mount failed"
    row_fail() { fail_context "$1"; }
    printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\nthis is not a swaps row\n' \
        > "$WORK/bad-swaps" || fail_context "bad swaps body failed"
    snap_mapping_inputs before
    snap_context_inputs before
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-before" \
        || fail_context "uptime note failed"
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 30 --output "$CAP" \
        --capability mapping-inventory,exposure-context \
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
    if [ "$READY" != 1 ]; then
        if kill -0 "$REC" 2> /dev/null; then
            stop_tracer_tree "$REC"
            fail_context "record never reached readiness"
        fi
        wait "$REC"
        fail_context "record exited $? before readiness: $(tail -c 300 "$OUT/record.stderr")"
    fi
    echo "ready uptime=$(guest_uptime)" > "$OUT/timeline" \
        || fail_context "timeline failed"
    sleep 8
    fallocate -l 256M "$SWAPFILE" 2> "$OUT/swap-create.log" \
        || fail_context "swapfile fallocate failed"
    chmod 600 "$SWAPFILE" || fail_context "swapfile chmod failed"
    mkswap "$SWAPFILE" > "$OUT/mkswap.log" 2>&1 \
        || fail_context "mkswap failed"
    swapon "$SWAPFILE" 2> "$OUT/swapon.log" \
        || fail_context "swapon failed"
    echo "swapon uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-active" \
        || fail_context "active swaps snapshot failed"
    sleep 6
    echo "bind-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    mount --bind "$WORK/bad-swaps" /proc/swaps \
        2> "$OUT/bind.log" || fail_context "bind over swaps failed"
    BIND_ACTIVE=1
    echo "bind uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-bound" \
        || fail_context "bound swaps snapshot failed"
    if [ "${P10_FAIL_WORKLOAD_MASKED:-}" = 1 ]; then
        stop_tracer_tree "$REC"
        fail_context "injected masked failure inside bind"
    fi
    sleep 3
    echo "restore-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    umount /proc/swaps 2> "$OUT/restore.log" \
        || fail_context "swaps restore failed"
    BIND_ACTIVE=0
    echo "restore uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-restored" \
        || fail_context "restored swaps snapshot failed"
    sleep 4
    swapoff "$SWAPFILE" 2> "$OUT/swapoff.log" \
        || fail_context "swapoff failed"
    echo "swapoff uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-after-off" \
        || fail_context "post-swapoff snapshot failed"
    if grep -q "swapfile" "$OUT/oracle-swaps-after-off"; then
        stop_tracer_tree "$REC"
        fail_context "residual test swap after swapoff"
    fi
    rm -f "$SWAPFILE" || fail_context "swapfile removal failed"
    [ ! -e "$SWAPFILE" ] || fail_context "swapfile still present"
    echo "cleanup uptime=$(guest_uptime)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    for _ in $(seq 150); do
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if kill -0 "$REC" 2> /dev/null; then
        stop_tracer_tree "$REC"
        fail_context "record hung past its window"
    fi
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    snap_mapping_inputs after
    snap_context_inputs after
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-after" \
        || fail_context "uptime note failed"
    if [ -e "$CAP" ]; then
        {
            echo "PRESENT"
            find "$CAP" -mindepth 1 | sort
            if [ -f "$CAP/session.json" ]; then
                echo "session.json: present"
            else
                echo "session.json: absent"
            fi
        } > "$OUT/output-state" || fail_context "output-state failed"
    else
        echo "absent" > "$OUT/output-state" \
            || fail_context "output-state failed"
    fi
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_context "attach-state failed"
    mkdir -p "$SHARE/out" || fail_context "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_context "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_context "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "context-gap-change" ]; then
    # 2g. Gap-change row: background mixed
    # mapping+exposure record with a swapfile active
    # early, a malformed table bound over /proc/swaps
    # mid-window, and the swapoff driven *inside* the
    # masked span. The change between samples is
    # unobservable by construction: the masked ticks
    # skip their swap control behind an explicit
    # interval gap with refused loss, facts cover the
    # active side only, and nothing is fabricated for
    # the span. The restored snapshot proves the
    # change landed inside the mask (no swap after
    # restore). This branch owns its copy-out and
    # exits; the sections after it never run.
    SCRATCH_MNT=/tmp/scratch
    SWAPFILE=$SCRATCH_MNT/swapfile
    BIND_ACTIVE=0
    acquire_scratch_disk
    mkfs.ext4 -F -q "$IO_DISK" > "$OUT/mkfs.log" 2>&1 \
        || fail "mkfs $IO_DISK failed"
    mkdir -p "$SCRATCH_MNT" || fail "scratch mkdir failed"
    mount -t ext4 "$IO_DISK" "$SCRATCH_MNT" \
        || fail "scratch mount failed"
    row_fail() { fail_context "$1"; }
    printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\nthis is not a swaps row\n' \
        > "$WORK/bad-swaps" || fail_context "bad swaps body failed"
    snap_mapping_inputs before
    snap_context_inputs before
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-before" \
        || fail_context "uptime note failed"
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 30 --output "$CAP" \
        --capability mapping-inventory,exposure-context \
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
    if [ "$READY" != 1 ]; then
        if kill -0 "$REC" 2> /dev/null; then
            stop_tracer_tree "$REC"
            fail_context "record never reached readiness"
        fi
        wait "$REC"
        fail_context "record exited $? before readiness: $(tail -c 300 "$OUT/record.stderr")"
    fi
    echo "ready uptime=$(guest_uptime)" > "$OUT/timeline" \
        || fail_context "timeline failed"
    sleep 8
    fallocate -l 256M "$SWAPFILE" 2> "$OUT/swap-create.log" \
        || fail_context "swapfile fallocate failed"
    chmod 600 "$SWAPFILE" || fail_context "swapfile chmod failed"
    mkswap "$SWAPFILE" > "$OUT/mkswap.log" 2>&1 \
        || fail_context "mkswap failed"
    swapon "$SWAPFILE" 2> "$OUT/swapon.log" \
        || fail_context "swapon failed"
    echo "swapon uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-active" \
        || fail_context "active swaps snapshot failed"
    sleep 6
    echo "bind-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    mount --bind "$WORK/bad-swaps" /proc/swaps \
        2> "$OUT/bind.log" || fail_context "bind over swaps failed"
    BIND_ACTIVE=1
    echo "bind uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-bound" \
        || fail_context "bound swaps snapshot failed"
    sleep 1
    echo "swapoff-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    swapoff "$SWAPFILE" 2> "$OUT/swapoff.log" \
        || fail_context "swapoff failed"
    echo "swapoff uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    sleep 1
    echo "restore-pre uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    umount /proc/swaps 2> "$OUT/restore.log" \
        || fail_context "swaps restore failed"
    BIND_ACTIVE=0
    echo "restore uptime=$(guest_uptime) wall=$(date +%s)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    cp /proc/swaps "$OUT/oracle-swaps-restored" \
        || fail_context "restored swaps snapshot failed"
    if grep -q "swapfile" "$OUT/oracle-swaps-restored"; then
        stop_tracer_tree "$REC"
        fail_context "test swap survived the inside-mask swapoff"
    fi
    sleep 4
    cp /proc/swaps "$OUT/oracle-swaps-after-off" \
        || fail_context "post-swapoff snapshot failed"
    if grep -q "swapfile" "$OUT/oracle-swaps-after-off"; then
        stop_tracer_tree "$REC"
        fail_context "residual test swap after swapoff"
    fi
    rm -f "$SWAPFILE" || fail_context "swapfile removal failed"
    [ ! -e "$SWAPFILE" ] || fail_context "swapfile still present"
    echo "cleanup uptime=$(guest_uptime)" >> "$OUT/timeline" \
        || fail_context "timeline failed"
    for _ in $(seq 150); do
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if kill -0 "$REC" 2> /dev/null; then
        stop_tracer_tree "$REC"
        fail_context "record hung past its window"
    fi
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    snap_mapping_inputs after
    snap_context_inputs after
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-after" \
        || fail_context "uptime note failed"
    if [ -e "$CAP" ]; then
        {
            echo "PRESENT"
            find "$CAP" -mindepth 1 | sort
            if [ -f "$CAP/session.json" ]; then
                echo "session.json: present"
            else
                echo "session.json: absent"
            fi
        } > "$OUT/output-state" || fail_context "output-state failed"
    else
        echo "absent" > "$OUT/output-state" \
            || fail_context "output-state failed"
    fi
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_context "attach-state failed"
    mkdir -p "$SHARE/out" || fail_context "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_context "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_context "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "context-denied" ]; then
    # 2d. Denied row: foreground context-only record as
    # an unprivileged user with an unreadable file bound
    # over one control. The denied control reads
    # unknown with no loss; every other control reads
    # exact. This branch owns its copy-out and exits;
    # the sections after it never run.
    command -v setpriv > /dev/null 2>&1 \
        || fail "setpriv missing: privilege drop untestable"
    NOBODY_UID=$(id -u nobody 2>/dev/null || true)
    case "$NOBODY_UID" in
        ''|*[!0-9]*) fail "nobody user missing" ;;
    esac
    NOBODY_GID=$(id -g nobody 2>/dev/null || true)
    case "$NOBODY_GID" in
        ''|*[!0-9]*) fail "nobody group missing" ;;
    esac
    DENIED_CTL=/sys/power/state
    cp "$DENIED_CTL" "$OUT/oracle-power-state-premount" \
        || fail "premount snapshot failed"
    touch "$WORK/noperm" || fail "noperm body failed"
    chmod 000 "$WORK/noperm" || fail "noperm chmod failed"
    mount --bind "$WORK/noperm" "$DENIED_CTL" \
        2> "$OUT/bind.log" || fail "bind over control failed"
    denied_cleanup() {
        umount "$DENIED_CTL" 2> /dev/null || true
    }
    fail_denied() {
        denied_cleanup
        fail "$1"
    }
    row_fail() { fail_denied "$1"; }
    if setpriv --reuid "$NOBODY_UID" --regid "$NOBODY_GID" \
            --clear-groups cat "$DENIED_CTL" \
            > "$OUT/denied-probe-early" 2>&1; then
        fail_denied "control readable unprivileged: denial unproven"
    fi
    echo "probe-early uptime=$(guest_uptime)" > "$OUT/timeline" \
        || fail_denied "timeline failed"
    snap_mapping_inputs before
    snap_context_inputs before
    # The bound control copies out mode-000 (like its
    # source): make the snapshots host-readable.
    chmod 644 "$OUT/oracle-power-state-before" \
        || fail_denied "snapshot chmod failed"
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-before" \
        || fail_denied "uptime note failed"
    mkdir -p "$WORK/nobody-cap-parent" || fail_denied "denied parent failed"
    chown "$NOBODY_UID:$NOBODY_GID" "$WORK/nobody-cap-parent" \
        || fail_denied "denied chown failed"
    DENIED_CAP=$WORK/nobody-cap-parent/cap
    # shellcheck disable=SC2086
    setpriv --reuid "$NOBODY_UID" --regid "$NOBODY_GID" \
        --clear-groups $RECORD_ARGV --duration 12 \
        --output "$DENIED_CAP" --capability exposure-context \
        > "$OUT/record.stdout" 2> "$OUT/record.stderr"
    DENIED_CODE=$?
    if setpriv --reuid "$NOBODY_UID" --regid "$NOBODY_GID" \
            --clear-groups cat "$DENIED_CTL" \
            > "$OUT/denied-probe-late" 2>&1; then
        fail_denied "control readable unprivileged late: denial unproven"
    fi
    snap_mapping_inputs after
    snap_context_inputs after
    chmod 644 "$OUT/oracle-power-state-after" \
        || fail_denied "snapshot chmod failed"
    umount "$DENIED_CTL" 2> "$OUT/restore.log" \
        || fail_denied "control restore failed"
    # Compare snapshots, never a snapshot against the
    # live sysfs path: cmp of a regular file against a
    # live sysfs read flips nondeterministically.
    cp "$DENIED_CTL" "$OUT/oracle-power-state-restored" \
        || fail_denied "restored snapshot failed"
    cmp -s "$OUT/oracle-power-state-premount" \
        "$OUT/oracle-power-state-restored" \
        || fail_denied "control unrestored after unbind"
    echo "$DENIED_CODE" > "$OUT/record.exit"
    echo "uptime=$(guest_uptime)" > "$OUT/oracle-uptime-after" \
        || fail_denied "uptime note failed"
    if [ -e "$DENIED_CAP" ]; then
        {
            echo "PRESENT"
            find "$DENIED_CAP" -mindepth 1 | sort
            if [ -f "$DENIED_CAP/session.json" ]; then
                echo "session.json: present"
            else
                echo "session.json: absent"
            fi
        } > "$OUT/output-state" || fail_denied "output-state failed"
    else
        echo "absent" > "$OUT/output-state" \
            || fail_denied "output-state failed"
    fi
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_denied "attach-state failed"
    mkdir -p "$SHARE/out" || fail_denied "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_denied "copy-out failed"
    if [ -f "$DENIED_CAP/session.json" ]; then
        cp "$DENIED_CAP/session.json" "$DENIED_CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_denied "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "census-pressure" ]; then
    # 2e. Pressure row: background mixed attempt+census
    # record with the dma oracle workload inside its
    # window. The pool sweep re-qualifies on non-idle
    # truth: debugfs pool snapshots bracket the record,
    # and the tracepoint plus dmesg ledger judge the
    # event classes. This branch owns its copy-out and
    # exits; the sections after it never run.
    [ -f "$SHARE/memveil_dma_oracle.ko" ] || \
        fail "oracle module missing"
    TR=/sys/kernel/tracing
    [ -d "$TR/events/swiotlb" ] || \
        fail "swiotlb trace events absent"
    ORACLE_LOADED=0
    fail_pressure() {
        if [ "$ORACLE_LOADED" = 1 ]; then
            rmmod memveil_dma_oracle 2> /dev/null || true
        fi
        fail "$1"
    }
    row_fail() { fail_pressure "$1"; }
    snap_pool_inputs before
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 25 --output "$CAP" \
        --capability attempt-trace,census \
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
    if [ "$READY" != 1 ]; then
        if kill -0 "$REC" 2> /dev/null; then
            stop_tracer_tree "$REC"
            fail_pressure "record never reached readiness"
        fi
        wait "$REC"
        fail_pressure "record exited $? before readiness: $(tail -c 300 "$OUT/record.stderr")"
    fi
    echo 0 > "$TR/tracing_on" || fail_pressure "tracing off failed"
    echo > "$TR/trace" || fail_pressure "trace clear failed"
    echo 1 > "$TR/events/swiotlb/swiotlb_bounced/enable" \
        || fail_pressure "tracepoint enable failed"
    echo 1 > "$TR/tracing_on" || fail_pressure "tracing on failed"
    insmod "$SHARE/memveil_dma_oracle.ko" mv_oracle_arm=1 \
        mv_oracle_ops=300 mv_oracle_delay_ms=20 \
        || fail_pressure "insmod oracle failed"
    ORACLE_LOADED=1
    for _ in $(seq 150); do
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if kill -0 "$REC" 2> /dev/null; then
        fail_pressure "record hung past its window"
    fi
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    echo 0 > "$TR/tracing_on" || fail_pressure "tracing off failed"
    echo 0 > "$TR/events/swiotlb/swiotlb_bounced/enable" \
        || fail_pressure "tracepoint disable failed"
    dmesg | grep "mv-oracle:" > "$OUT/oracle.log" \
        || fail_pressure "dmesg oracle snapshot failed"
    grep -c "swiotlb_bounced:" "$TR/trace" \
        > "$OUT/tracepoint-count" \
        || fail_pressure "tracepoint count failed"
    # Pool truth before rmmod: the held mapping still pins
    # the final pool state the sweep read at close.
    snap_pool_inputs after
    rmmod memveil_dma_oracle || fail_pressure "rmmod oracle failed"
    ORACLE_LOADED=0
    dmesg | grep "mv-oracle:" > "$OUT/oracle-exit.log" \
        || fail_pressure "dmesg exit snapshot failed"
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_pressure "attach-state failed"
    mkdir -p "$SHARE/out" || fail_pressure "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_pressure "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_pressure "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "census-directmap" ]; then
    # 2f. Direct-map row: background census record with the
    # exposure oracle share/restore cycle inside its
    # window. DirectMap brackets plus the oracle ledger
    # judge the owned-cycle deltas host-side. This branch
    # owns its copy-out and exits; the sections after it
    # never run.
    [ -f "$SHARE/memveil_exposure_oracle.ko" ] || \
        fail "exposure oracle module missing"
    EXPOSURE_LOADED=0
    fail_directmap() {
        if [ "$EXPOSURE_LOADED" = 1 ]; then
            rmmod memveil_exposure_oracle 2> /dev/null || true
        fi
        fail "$1"
    }
    row_fail() { fail_directmap "$1"; }
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 25 --output "$CAP" \
        --capability census \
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
    if [ "$READY" != 1 ]; then
        if kill -0 "$REC" 2> /dev/null; then
            stop_tracer_tree "$REC"
            fail_directmap "record never reached readiness"
        fi
        wait "$REC"
        fail_directmap "record exited $? before readiness: $(tail -c 300 "$OUT/record.stderr")"
    fi
    EPOCH=$(date +%s%N)
    insmod "$SHARE/memveil_exposure_oracle.ko" mv_exposure_oracle_arm=1 \
        mv_exposure_oracle_epoch="$EPOCH" mv_exposure_oracle_pages=16 \
        || fail_directmap "insmod exposure oracle failed"
    EXPOSURE_LOADED=1
    SYS=/sys/module/memveil_exposure_oracle/parameters
    echo "epoch=$EPOCH" > "$OUT/oracle-epoch" \
        || fail_directmap "epoch note failed"
    # KFENCE sampling must read 0 on this row: the launcher
    # boots it off so background slab unmapping cannot move
    # slots under the owned cycle (isolation, documented in
    # the runbook; stock behavior is characterized on the
    # smoke row instead).
    cat /sys/module/kfence/parameters/sample_interval \
        > "$OUT/oracle-kfence" 2> /dev/null \
        || echo "absent" > "$OUT/oracle-kfence" \
        || fail_directmap "kfence note failed"
    snap_directmap_inputs before
    echo share > "$SYS/command" || fail_directmap "oracle share failed"
    echo "share uptime=$(guest_uptime)" > "$OUT/timeline" \
        || fail_directmap "timeline failed"
    snap_directmap_inputs share
    cat "$SYS/ledger" > "$OUT/oracle-ledger-share" \
        || fail_directmap "share ledger failed"
    echo restore > "$SYS/command" || fail_directmap "oracle restore failed"
    echo "restore uptime=$(guest_uptime)" >> "$OUT/timeline" \
        || fail_directmap "timeline failed"
    snap_directmap_inputs after
    cat "$SYS/ledger" > "$OUT/oracle-ledger-restore" \
        || fail_directmap "restore ledger failed"
    cp "$OUT/oracle-ledger-restore" "$OUT/oracle-ledger" \
        || fail_directmap "ledger export failed"
    for _ in $(seq 150); do
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if kill -0 "$REC" 2> /dev/null; then
        fail_directmap "record hung past its window"
    fi
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    rmmod memveil_exposure_oracle || fail_directmap "rmmod oracle failed"
    EXPOSURE_LOADED=0
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_directmap "attach-state failed"
    mkdir -p "$SHARE/out" || fail_directmap "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_directmap "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_directmap "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "census-directmap-hammer" ]; then
    # 2h. Hammer row: background census record with a tight
    # share/restore loop across the whole window, so the
    # close sweep runs under guaranteed concurrent
    # conversion attempts. BPF program/map snapshots
    # bracket the record for the lifecycle case (no
    # pinned progs or maps after either capture point).
    # This branch owns its copy-out and exits; the
    # sections after it never run.
    [ -f "$SHARE/memveil_exposure_oracle.ko" ] || \
        fail "exposure oracle module missing"
    command -v bpftool > /dev/null 2>&1 || \
        fail "bpftool missing: lifecycle untestable"
    fail_hammer() {
        rmmod memveil_exposure_oracle 2> /dev/null || true
        fail "$1"
    }
    row_fail() { fail_hammer "$1"; }
    bpftool prog list > "$OUT/oracle-bpf-prog-before" 2> /dev/null \
        || fail_hammer "bpf prog snapshot failed"
    bpftool map list > "$OUT/oracle-bpf-map-before" 2> /dev/null \
        || fail_hammer "bpf map snapshot failed"
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 25 --output "$CAP" \
        --capability census \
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
    if [ "$READY" != 1 ]; then
        if kill -0 "$REC" 2> /dev/null; then
            stop_tracer_tree "$REC"
            fail_hammer "record never reached readiness"
        fi
        wait "$REC"
        fail_hammer "record exited $? before readiness: $(tail -c 300 "$OUT/record.stderr")"
    fi
    BASE_EPOCH=$(date +%s%N)
    echo "epoch_base=$BASE_EPOCH" > "$OUT/oracle-epoch" \
        || fail_hammer "epoch note failed"
    cat /sys/module/kfence/parameters/sample_interval \
        > "$OUT/oracle-kfence" 2> /dev/null \
        || echo "absent" > "$OUT/oracle-kfence" \
        || fail_hammer "kfence note failed"
    snap_directmap_inputs before
    # Hammer until the record exits: the oracle runs one
    # share/restore lifecycle per load, so each cycle
    # reloads the module (unique epoch per load), drives
    # share/restore, and unloads again. Back-to-back
    # cycles across the window overlap the close sweep
    # with lifecycle churn (alloc, conversions, free,
    # load, unload) with certainty. The worker retains
    # timed successful operations plus teardown proof;
    # its exit status decides the row (never ignored).
    HAMMER_EPOCH_BASE=$BASE_EPOCH hammer_worker "$REC" &
    HAMMER=$!
    for _ in $(seq 150); do
        if ! kill -0 "$REC" 2> /dev/null; then
            break
        fi
        sleep 1
    done
    if kill -0 "$REC" 2> /dev/null; then
        kill "$HAMMER" 2> /dev/null || true
        fail_hammer "record hung past its window"
    fi
    wait "$REC"
    echo "$?" > "$OUT/record.exit"
    wait "$HAMMER"
    HAMMER_STATUS=$?
    if [ "$HAMMER_STATUS" != 0 ]; then
        fail_hammer "hammer worker failed (status $(cat "$OUT/oracle-hammer-status" 2>/dev/null || echo missing))"
    fi
    if ! grep -q "module_present=0" "$OUT/oracle-hammer-teardown" 2>/dev/null; then
        fail_hammer "hammer teardown unconfirmed"
    fi
    if [ ! -f "$OUT/oracle-hammer-ops" ]; then
        fail_hammer "hammer ops log missing"
    fi
    CYCLES=$(sed -n 's/^status=done cycles=\([0-9][0-9]*\)$/\1/p' \
        "$OUT/oracle-hammer-status" 2>/dev/null | head -n 1)
    if [ -z "$CYCLES" ]; then
        fail_hammer "hammer status unreadable"
    fi
    echo "hammer_cycles=$CYCLES" > "$OUT/oracle-hammer" \
        || fail_hammer "hammer summary failed"
    snap_directmap_inputs after
    cp "$OUT/oracle-ledger-hammer" "$OUT/oracle-ledger" \
        || fail_hammer "ledger export failed"
    rmmod memveil_exposure_oracle 2> /dev/null || true
    bpftool prog list > "$OUT/oracle-bpf-prog-after" 2> /dev/null \
        || fail_hammer "bpf prog snapshot failed"
    bpftool map list > "$OUT/oracle-bpf-map-after" 2> /dev/null \
        || fail_hammer "bpf map snapshot failed"
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_hammer "attach-state failed"
    mkdir -p "$SHARE/out" || fail_hammer "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_hammer "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_hammer "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
if [ "$ROW" = "census-directmap-denied" ]; then
    # 2g. Denied row: foreground census record with
    # kptr_restrict=2 hiding kallsyms addresses. The
    # traversal row reads unavailable with its denial
    # reason while the pool sweep beside it reads exact.
    # This branch owns its copy-out and exits; the
    # sections after it never run.
    KPTR=/proc/sys/kernel/kptr_restrict
    [ -f "$KPTR" ] || fail "kptr_restrict absent: denial untestable"
    KPTR_SAVED=$(cat "$KPTR" 2>/dev/null) || fail "kptr read failed"
    kptr_cleanup() {
        echo "$KPTR_SAVED" > "$KPTR" 2> /dev/null || true
    }
    fail_kptr() {
        kptr_cleanup
        fail "$1"
    }
    row_fail() { fail_kptr "$1"; }
    echo "kptr-before=$KPTR_SAVED" > "$OUT/oracle-kptr" \
        || fail_kptr "kptr note failed"
    echo 2 > "$KPTR" || fail_kptr "kptr_restrict=2 failed"
    grep -E " (init_top_pgt|page_offset_base|sme_me_mask)$" /proc/kallsyms \
        > "$OUT/oracle-kallsyms-hidden" 2> /dev/null \
        || fail_kptr "kallsyms hidden proof failed"
    # shellcheck disable=SC2086
    $RECORD_ARGV --duration 12 --output "$CAP" \
        --capability census \
        > "$OUT/record.stdout" 2> "$OUT/record.stderr"
    echo "$?" > "$OUT/record.exit"
    kptr_cleanup
    echo "kptr-after=$(cat "$KPTR" 2>/dev/null)" >> "$OUT/oracle-kptr" \
        || fail_kptr "kptr note failed"
    READY_COUNT=$(grep -c "ready session=" "$OUT/record.stdout" \
        2> /dev/null || true)
    echo "ready_lines=$READY_COUNT" > "$OUT/attach-state" \
        || fail_kptr "attach-state failed"
    mkdir -p "$SHARE/out" || fail_kptr "cannot create share out dir"
    cp -r "$OUT" "$SHARE/out/$ROW" || fail_kptr "copy-out failed"
    if [ -f "$CAP/session.json" ]; then
        cp "$CAP/session.json" "$CAP/events.ndjson" \
            "$SHARE/out/$ROW/" 2> /dev/null \
            || fail_kptr "capture copy-out failed"
    fi
    echo "p10-guest-row: $ROW done, record exit $(cat "$OUT/record.exit")"
    exit 0
fi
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
    bind_tracee_ownership "$REC"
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
        ORACLE_LOADED=1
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
        # bound tracees stop first: a tracee reparented
        # by the early tracer death is invisible to the
        # /proc walk, so judging the exit code without
        # stopping it could copy out beside a live
        # recorder. The reap below never blocks on a live
        # recorder.
        if kill -0 "$REC" 2> /dev/null; then
            fail_after_launch "record never reached readiness"
        fi
        stop_owned_tree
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
            # Direct-map inputs bracket the record like the
            # mapping row: the host span-binds the idle pair
            # against these independent snapshots. The
            # recorder exit banks before the after-snapshot.
            snap_directmap_inputs before
            # shellcheck disable=SC2086
            $RECORD_ARGV --duration 12 --output "$CAP" \
                --capability census \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            CODE=$?
            snap_directmap_inputs after
            ;;
        mapping)
            # Oracle inputs bracket the record: the host
            # judges the persisted facts against these
            # independent snapshots. The recorder exit
            # banks before the after-snapshot, never
            # after it: snapshotting first would report
            # the snapshot status as the record status.
            snap_mapping_inputs before
            # shellcheck disable=SC2086
            $RECORD_ARGV --duration 12 --output "$CAP" \
                --capability mapping-inventory \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            CODE=$?
            snap_mapping_inputs after
            ;;
        refuse-lifetimes-default|refuse-lifetimes-snp|refuse-mixed-lifetimes-default|refuse-mixed-lifetimes-snp|refuse-mixed-attempt-lifetimes-default|refuse-mixed-attempt-lifetimes-snp)
            # Pinned lifetimes refusals (explicit arms ahead of
            # the generic id rows): default rows omit
            # --profile so the reference scan refuses
            # binding, while SNP rows name the staged
            # lifetimes profile path so the runtime leg
            # refuses without SNP evidence on this
            # ordinary host. Journal-mixed rows pair the
            # journal with lifetimes; the journal leg binds
            # distinctly and refuses first. Attempt-mixed
            # rows pair attempt-trace with lifetimes; the
            # attempt leg binds (the diag-record-attempt
            # row is its admitted control) while the
            # lifetimes leg refuses with its own code.
            L_JPROFILE=""
            case "$ROW" in
                *-default) L_PROFILE="" ; L_JPROFILE="" ;;
                *) L_PROFILE="--profile $SHARE/$LT_PROFILE_PATH" ;;
            esac
            case "$ROW" in
                refuse-mixed-lifetimes-snp) L_JPROFILE="--journal-profile $SNP_PROFILE_ID" ; L_CAPS="conversion-journal,object-lifetimes" ;;
                refuse-mixed-lifetimes-*) L_CAPS="conversion-journal,object-lifetimes" ;;
                refuse-mixed-attempt-lifetimes-*) L_CAPS="attempt-trace,object-lifetimes" ;;
                *) L_CAPS="object-lifetimes" ;;
            esac
            # shellcheck disable=SC2086
            strace -f -qq -e trace="$STRACE_CLASSES" -s 256 \
                -o "$OUT/strace.log" "$SHARE/memveil" record \
                --profiles-dir "$SHARE/profiles" $L_PROFILE $L_JPROFILE \
                --duration 5 --output "$CAP" \
                --capability "$L_CAPS" \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            CODE=$?
            ;;
        harness-over-budget|harness-fit|diag-record-attempt)
            # Budget rows: the harness enters shared startup
            # below admission (no profiles, no attach, no
            # BPF), while the diag row records attempts with
            # the diagnostic mode armed. No workload, no
            # oracle, no strace: the stderr timelines are
            # the evidence, judged host-side.
            case "$ROW" in
                harness-over-budget)
                    MEMVEIL_BUDGET_DIAG=1 "$SHARE/memveil-budget-harness" \
                        --loaders ordinary,journal,lifetimes \
                        --override-charge ordinary=2147483648 \
                        > "$OUT/record.stdout" 2> "$OUT/record.stderr"
                    CODE=$?
                    ;;
                harness-fit)
                    MEMVEIL_BUDGET_DIAG=1 "$SHARE/memveil-budget-harness" \
                        --loaders ordinary,journal,lifetimes \
                        > "$OUT/record.stdout" 2> "$OUT/record.stderr"
                    CODE=$?
                    ;;
                diag-record-attempt)
                    # shellcheck disable=SC2086
                    MEMVEIL_BUDGET_DIAG=1 $RECORD_ARGV --duration 8 \
                        --output "$CAP" \
                        > "$OUT/record.stdout" 2> "$OUT/record.stderr"
                    CODE=$?
                    ;;
            esac
            ;;
        refuse-mixed-journal-default|refuse-mixed-journal-snp|refuse-journal-default|refuse-journal-snp)
            # Pinned journal refusals (explicit arms ahead of
            # the generic id rows): default rows omit
            # --profile so the staged provisional candidate
            # refuses binding, while production rows name
            # the profile id so the image-bound profile
            # refuses at runtime technology on this
            # ordinary host.
            case "$ROW" in
                *-snp) J_PROFILE="--profile $SNP_PROFILE_ID" ;;
                *) J_PROFILE="" ;;
            esac
            case "$ROW" in
                refuse-mixed-*) J_CAPS="attempt-trace,conversion-journal" ;;
                *) J_CAPS="conversion-journal" ;;
            esac
            # shellcheck disable=SC2086
            strace -f -qq -e trace="$STRACE_CLASSES" -s 256 \
                -o "$OUT/strace.log" "$SHARE/memveil" record \
                --profiles-dir "$SHARE/profiles" $J_PROFILE \
                --duration 5 --output "$CAP" \
                --capability "$J_CAPS" \
                > "$OUT/record.stdout" 2> "$OUT/record.stderr"
            CODE=$?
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
            CODE=$?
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
            CODE=$?
            ;;
    esac
    echo "$CODE" > "$OUT/record.exit"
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
