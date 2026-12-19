#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# One bounded ordinary-file direct I/O control, never raw block-device access.
set -euo pipefail
umask 077
readonly mib=64 bytes=67108864
cleanup_dir=
cleanup() {
    [[ -n $cleanup_dir ]] || return 0
    rm -f -- "$cleanup_dir/input.bin" "$cleanup_dir/prepared"
    rmdir -- "$cleanup_dir"
}
trap cleanup EXIT

refuse() { printf 'ordinary-storage-io: %s\n' "$*" >&2; exit 3; }
usage() {
    printf 'usage: %s prepare OWNED_SCRATCH | read PREPARED_DIRECTORY | preflight PREPARED_DIRECTORY CAPTURE_PARENT\n' "$0" >&2
    exit 2
}

# Query the actual path, not a guessed device name, and verify the
# reported mount and the file's device number describe the same mount.
mount_device() {
    local spec fs dev extra
    spec=$(findmnt -rn -o FSTYPE,MAJ:MIN --target "$1") ||
        refuse 'could not resolve storage mount'
    [[ $spec != *$'\n'* ]] || refuse 'storage mount is ambiguous'
    read -r fs dev extra <<<"$spec"
    # Btrfs assigns an anonymous st_dev to each subvolume. Check the
    # actual source independently, retaining only the filesystem ID.
    if [[ $fs == btrfs && -z $extra && $dev =~ ^0:[0-9]+$ ]]; then
        local source
        source=$(findmnt -rn --nofsroot -o SOURCE --target "$1") ||
            refuse 'cannot identify Btrfs backing device'
        [[ $source == /dev/* && $source != *$'\n'* && -b $source ]] ||
            refuse 'cannot verify Btrfs backing device'
        dev=$(stat -Lc '%Hd:%Ld' -- "$1")
        [[ $dev =~ ^0:[0-9]+$ && $(stat -fLc '%T' -- "$1") == btrfs ]] ||
            refuse 'cannot verify Btrfs subvolume'
    else
        [[ -n $fs && -z $extra && $dev =~ ^[1-9][0-9]*:[0-9]+$ &&
        $fs != tmpfs && $fs != ramfs && $fs != overlay ]] ||
        refuse 'select an owned directory on a block-backed mount (not tmpfs or overlay)'
    fi
    [[ $(stat -Lc '%Hd:%Ld' -- "$1") == "$dev" ]] ||
        refuse 'mounted device does not match the actual path'
    printf '%s\n' "$dev"
}

owned_directory() {
    [[ -d $1 && -O $1 && -w $1 ]] ||
        refuse 'use an existing writable scratch directory owned by this user'
    ( cd -- "$1" && pwd -P )
}

# Only these two counters are retained; checked as strings so neither the
# shell nor awk rounds a large observed unsigned value.
counter_u64() {
    local value=$1 LC_ALL=C
    [[ $value =~ ^(0|[1-9][0-9]*)$ ]] &&
        { (("${#value}" < 20)) || [[ ${#value} == 20 && ! $value > 18446744073709551615 ]]; }
}

diskstats_fields() {
    [[ -r /proc/diskstats ]] && command -v awk >/dev/null || return 1
    # Include one byte beyond the limit so a truncated file never supplies
    # evidence, even when the selected device occurs before the truncation.
    head -c 262145 -- /proc/diskstats 2>/dev/null |
        LC_ALL=C awk -v device="$1" '
            { size += length($0) + 1 }
            ($1 ":" $2) == device {
                matches++
                if (NF >= 14) {
                    reads = $4
                    sectors = $6
                }
            }
            END {
                if (size > 262144 || matches != 1 || reads == "" || sectors == "") exit 1
                printf "%s %s\n", reads, sectors
            }
        '
}

# Mounted block counters are optional and ambient. Print literal snapshots,
# not a delta assigned to this file (other consumers may use the device).
block_counts() {
    [[ $1 != 0:* ]] || return 1
    local path="/sys/dev/block/$1/stat" reads sectors rest fields source
    if [[ -r $path ]] && read -r reads _ sectors rest <"$path" &&
        counter_u64 "$reads" && counter_u64 "$sectors"; then
        source=sysfs
    else
        fields=$(diskstats_fields "$1") || return 1
        read -r reads sectors <<<"$fields"
        counter_u64 "$reads" && counter_u64 "$sectors" || return 1
        source=proc-diskstats
    fi
    printf 'reads=%s sectors=%s source=%s\n' "$reads" "$sectors" "$source"
}

prepared_identity() {
    local file="$1/input.bin" marker="$1/prepared" path marker_size dev identity
    for path in "$file" "$marker"; do
        [[ -f $path && ! -L $path && -O $path && -r $path ]] ||
            refuse 'use the unmodified private directory printed by prepare'
    done
    marker_size=$(stat -Lc '%s' -- "$marker") ||
        refuse 'cannot inspect the prepared marker'
    [[ $marker_size =~ ^[0-9]{1,3}$ ]] && ((10#$marker_size <= 128)) ||
        refuse 'prepared marker is not a storage-workload receipt'
    dev=$(mount_device "$file")
    identity=$(stat -Lc '%Hd:%Ld %i %s' -- "$file")
    [[ $identity == "$dev "* && $identity == *" $bytes" &&
        $(< "$marker") == "memveil-storage-v1 $identity" ]] ||
        refuse 'the prepared file changed mount, identity or size'
    printf '%s\n' "$identity"
}

case ${1-} in
    prepare)
        [[ $# == 2 ]] || usage
        scratch=$(owned_directory "$2")
        dev=$(mount_device "$scratch")
        work=$(mktemp -d -- "$scratch/memveil-storage.XXXXXXXX") ||
            refuse 'could not create private workload directory'
        cleanup_dir=$work
        file="$work/input.bin"
        dd if=/dev/zero of="$file" bs=1M count="$mib" conv=excl,fdatasync status=none ||
            refuse 'could not write the bounded test file'
        [[ $(mount_device "$file") == "$dev" ]] || refuse 'the test file changed mounts'
        identity=$(stat -Lc '%Hd:%Ld %i %s' -- "$file")
        [[ $identity == "$dev "* && $identity == *" $bytes" ]] ||
            refuse 'the test file is not the expected size and mount'
        printf 'memveil-storage-v1 %s\n' "$identity" >"$work/prepared"
        cleanup_dir=
        printf '%s\n' "$work"
        ;;
    read | preflight)
        if [[ $1 == preflight ]]; then
            [[ $# == 3 ]] || usage
        else
            [[ $# == 2 ]] || usage
        fi
        work=$(owned_directory "$2")
        identity=$(prepared_identity "$work")
        dev=${identity%% *}
        if [[ $1 == preflight ]]; then
            capture=$(owned_directory "$3")
            capture_dev=$(stat -Lc '%Hd:%Ld' -- "$capture") ||
                refuse 'could not identify capture parent device'
            [[ $capture_dev =~ ^[0-9]+:[0-9]+$ ]] ||
                refuse 'could not identify capture parent device'
            [[ $capture_dev != "$dev" ]] ||
                refuse "capture parent and workload share mounted device $dev; choose a different filesystem for capture"
            if [[ $dev == 0:* ]]; then
                [[ $(findmnt -rn -o FSTYPE --target "$capture") == tmpfs ]] ||
                    refuse 'use a separate tmpfs capture parent for a Btrfs workload'
            fi
            counters=unavailable
            if block_counts "$dev" >/dev/null; then
                counters=available
            fi
            # Distinct filesystem device numbers do not prove physical isolation.
            printf 'workload_mount_device=%s\ncapture_parent_device=%s\nmounted_block_counters=%s\n' \
                "$dev" "$capture_dev" "$counters"
            exit 0
        fi
        file="$work/input.bin"
        before=$(block_counts "$dev") || before=
        if ! read_result=$(LC_ALL=C dd if="$file" of=/dev/null iflag=direct,fullblock bs=1M count="$mib" 2>&1); then
            printf '%s\n' "$read_result" >&2
            refuse 'direct read failed; buffered I/O was not substituted'
        fi
        grep -Fxq "$mib+0 records out" <<<"$read_result" ||
            refuse 'direct read did not return all 64 MiB'
        [[ $(stat -Lc '%Hd:%Ld %i %s' -- "$file") == "$identity" ]] ||
            refuse 'the prepared file changed during direct read'
        after=$(block_counts "$dev") || after=
        printf '64 MiB direct read completed on mount device %s. This does not establish DMA or attribute device activity to the file.\n' "$dev"
        if [[ -n $before || -n $after ]]; then
            printf 'Ambient mounted block counters (not attributed): before %s; after %s.\n' \
                "${before:-unavailable}" "${after:-unavailable}"
        else
            printf 'Mounted block counters unavailable here; no device-counter result.\n'
        fi
        ;;
    *) usage ;;
esac
