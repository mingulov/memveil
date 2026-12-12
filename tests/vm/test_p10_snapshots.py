#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Failure-path pins for p10 oracle snapshots and scratch binding.

The mapping row brackets record with independent oracle
snapshots, and the context rows format a staged scratch
disk for their swapfile workloads. These pins keep the
failure properties: a failed bus listing marks FAILED
(never a silent empty success), the mapping branch banks
the recorder exit before the after-snapshot (never the
snapshot status), scratch selection binds to the
launcher-staged size plus the stamped device token
while rejecting mounted or root descendants,
snapshot failures past acquisition route through
owned-resource cleanup, transient cleanup restores
the owned swaps bind before releasing swap, and the
gap-change row drives its swapoff inside the masked
span. Functional probes source the real guest script
with P10_GUEST_ROW_SOURCE_ONLY=1; structural pins keep
the branch shapes. No boot, no privileges.
"""

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "tests" / "vm" / "p10-guest-row.sh"


def _script_text():
    return SCRIPT.read_text()


def _drive(body, timeout=60):
    proc = subprocess.run(
        ["bash", "-c", body],
        capture_output=True, text=True, timeout=timeout)
    return proc


def test_bus_snapshot_lists_sorted_names(tmp_path):
    bus = tmp_path / "bus"
    bus.mkdir()
    (bus / "0000:00:02.0").touch()
    (bus / "0000:00:01.0").touch()
    out = tmp_path / "listing"
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "snap_bus_dir '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, bus, out)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    assert out.read_text().split() == ["0000:00:01.0", "0000:00:02.0"]


def test_bus_snapshot_missing_dir_marks_absent(tmp_path):
    out = tmp_path / "listing"
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "snap_bus_dir '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, tmp_path / "no-such-bus", out)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    assert out.read_text() == "ABSENT\n"


def test_bus_snapshot_failed_read_marks_failed(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root reads through permission bits")
    if os.name != "posix":
        pytest.skip("POSIX permission probe")
    bus = tmp_path / "bus"
    bus.mkdir()
    (bus / "0000:00:01.0").touch()
    os.chmod(bus, 0)
    out = tmp_path / "listing"
    try:
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=probe\n"
            "source '%s'\n"
            "SHARE='%s'\n"
            "OUT='%s'\n"
            "snap_bus_dir '%s' '%s'\n"
            % (SCRIPT, tmp_path, tmp_path, bus, out)
        )
        proc = _drive(driver)
    finally:
        os.chmod(bus, stat.S_IRWXU)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    assert out.read_text() == "FAILED\n", \
        "a failed listing is explicit, never an empty success"


def test_mapping_branch_preserves_recorder_status():
    text = _script_text()
    start = text.index("        mapping)")
    branch = text[start:text.index("            ;;", start)]
    assert "snap_mapping_inputs after" in branch, branch
    assert "CODE=$?" in branch, \
        "the mapping branch banks the recorder exit: %s" % branch
    assert branch.index("CODE=$?") < \
        branch.index("snap_mapping_inputs after"), \
        "the bank lands before the after-snapshot: %s" % branch


def test_scratch_selection_requires_launcher_identity():
    assert "scratch-expect" in _script_text(), \
        "scratch selection binds to the launcher-staged identity"


def test_scratch_selection_rejects_mounted_descendants(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "/dev/vda1 / ext4 rw 0 0\n"
        "none /dev/shm tmpfs rw 0 0\n"
    )
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "mounted_or_root /dev/vda ''\n"
        % (SCRIPT, tmp_path, tmp_path, mounts)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "mounted_or_root /dev/vdb ''\n"
        % (SCRIPT, tmp_path, tmp_path, mounts)
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "an unmounted disk is not blocked: %s" % proc.stderr[-800:]


def test_scratch_selection_rejects_root_descendants(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text("none /dev/shm tmpfs rw 0 0\n")
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "mounted_or_root /dev/vda /dev/vda1\n"
        % (SCRIPT, tmp_path, tmp_path, mounts)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])


def test_context_failures_release_owned_workload_state():
    assert "fail_context" in _script_text(), \
        "workload failures past scratch setup release owned state"


def test_scratch_expect_carries_device_token():
    assert "token=" in _script_text(), \
        "scratch selection binds to the launcher-stamped device token"


def test_scratch_token_match_guards_format(tmp_path):
    token = "b1r2-probe-token"
    good = tmp_path / "disk-good"
    bad = tmp_path / "disk-bad"
    for path in (good, bad):
        with open(path, "wb") as handle:
            handle.write(b"\0" * (1048576 + 64))
    with open(good, "r+b") as handle:
        handle.seek(1048576)
        handle.write(token.encode())
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, good, token)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, bad, token)
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "an unstamped disk never formats: %s" % proc.stderr[-800:]
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, good, "b1r2-wrong-token")
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "a foreign token never formats: %s" % proc.stderr[-800:]


def test_snapshot_failures_route_through_owned_cleanup():
    text = _script_text()
    for name in ("snap_file() {", "snap_bus_dir() {"):
        start = text.index(name)
        end = text.index("\n}\n", start)
        body = text[start:end]
        assert "row_fail" in body, \
            "%s routes through owned-resource cleanup: %s" % (name, body)


def test_context_branches_fail_through_owned_cleanup():
    text = _script_text()
    assert "row_fail() { fail_context" in text, \
        "scratch workload branches fail through owned cleanup"
    assert "row_fail() { fail_denied" in text, \
        "the denied branch fails through bind cleanup"


def test_transient_cleanup_restores_bind_before_swap_release():
    text = _script_text()
    start = text.index("context_cleanup() {")
    body = text[start:text.index("\nfail_context()", start)]
    assert "BIND_ACTIVE" in body, \
        "cleanup tracks the owned swaps bind: %s" % body
    assert body.index("BIND_ACTIVE") < \
        body.index('grep -qF "$SWAPFILE" "$SWAPS_TBL"'), \
        "cleanup restores the bind before checking swap: %s" % body
    assert body.index("swaps bind still active") < \
        body.index("BIND_ACTIVE=0"), \
        "only a confirmed restore clears the bind: %s" % body


def test_masked_failure_witness_exists():
    assert "P10_FAIL_WORKLOAD_MASKED" in _script_text(), \
        "a failure witness inside the masked interval proves bind cleanup"


def test_gap_change_row_drives_swapoff_inside_mask():
    text = _script_text()
    guard = '[ "$ROW" = "context-gap-change" ]'
    assert guard in text, \
        "a between-samples change row proves gap handling on change"
    start = text.index(guard)
    branch = text[start:text.index("exit 0", start)]
    for key in ("bind-pre", "swapoff-pre", "restore-pre"):
        assert key in branch, "%s brackets the change: %s" % (key, branch[-500:])
    assert branch.index('"bind uptime=') < \
        branch.index('"swapoff-pre uptime=') < \
        branch.index('"restore-pre uptime='), \
        "swapoff lands inside the masked span: %s" % branch[-500:]


def test_scratch_token_rejects_prefix_collision(tmp_path):
    # A longer stamped token with the wanted token as a
    # prefix never matches: the row's own disk is the
    # only candidate, never a sibling row's disk whose
    # tag extends this row's tag.
    long_tok = "b1r2-context-transient"
    short_tok = "b1r2-context"
    long_disk = tmp_path / "disk-long"
    short_disk = tmp_path / "disk-short"
    for path in (long_disk, short_disk):
        with open(path, "wb") as handle:
            handle.write(b"\0" * (1048576 + 128))
    with open(long_disk, "r+b") as handle:
        handle.seek(1048576)
        handle.write(long_tok.encode())
    with open(short_disk, "r+b") as handle:
        handle.seek(1048576)
        handle.write(short_tok.encode())
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, long_disk, short_tok)
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "a longer stamped token matched its prefix: %s" % proc.stderr[-800:]
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, short_disk, long_tok)
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "a short stamp satisfied a longer want: %s" % proc.stderr[-800:]


def _fake_cleanup_bin(tmp_path, umount_code):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "umount").write_text(
        "#!/bin/sh\nexit %d\n" % umount_code)
    (bindir / "swapoff").write_text(
        "#!/bin/sh\necho \"$@\" >> \"$P10_TEST_SWAPOFF_LOG\"\nexit 0\n")
    os.chmod(bindir / "umount", 0o755)
    os.chmod(bindir / "swapoff", 0o755)
    return bindir


def _cleanup_func_file(tmp_path):
    # The shipped cleanup body, extracted verbatim from
    # the guest script (it lives below the source guard,
    # so sourcing alone never defines it).
    text = _script_text()
    start = text.index("context_cleanup() {")
    end = text.index("\nfail_context()", start)
    path = tmp_path / "cleanup-func.sh"
    path.write_text(text[start:end] + "\n")
    return path


def _drive_cleanup(tmp_path, out, bind_active, swapfile, mounts_text,
                   swaps_text, umount_code):
    mounts = tmp_path / "mounts"
    if mounts_text is None:
        # A missing table: the lookup itself fails (grep
        # error), distinct from a confirmed absence.
        if mounts.exists():
            mounts.unlink()
    else:
        mounts.write_text(mounts_text)
    swaps = tmp_path / "swaps"
    swaps.write_text(swaps_text)
    log = tmp_path / "swapoff.log"
    if log.exists():
        log.unlink()
    bindir = _fake_cleanup_bin(tmp_path, umount_code)
    funcfile = _cleanup_func_file(tmp_path)
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "BIND_ACTIVE=%s\n"
        "SWAPFILE='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "P10_TEST_SWAPS='%s'\n"
        "export P10_TEST_SWAPOFF_LOG='%s'\n"
        "PATH='%s:'\"$PATH\"\n"
        "context_cleanup\n"
        "echo \"bind_after=$BIND_ACTIVE\"\n"
        % (SCRIPT, funcfile, tmp_path, out, bind_active, swapfile,
           mounts, swaps, log, bindir)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    return proc, log


def test_context_cleanup_failed_unmount_keeps_unresolved_state(tmp_path):
    # If the swaps-bind unmount fails, cleanup keeps the
    # unresolved state, never consults the masked table,
    # and still releases the owned swap: the masked table
    # hides the file here, so a consult would skip the
    # release and leak both the bind and the swap.
    out = tmp_path / "out"
    out.mkdir()
    swapfile = tmp_path / "swapfile"
    swapfile.write_text("x")
    proc, log = _drive_cleanup(
        tmp_path, out, "1", swapfile,
        "none /proc/swaps tmpfs rw 0 0\n",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        1)
    text = (out / "cleanup.log").read_text()
    assert "swaps bind still active" in text, text
    assert "unresolved" in text, text
    assert "bind_after=1" in proc.stdout, proc.stdout
    assert log.exists() and str(swapfile) in log.read_text(), \
        "the release skipped under the masked table: %s" % text


def test_context_cleanup_restored_bind_consults_the_table(tmp_path):
    # A confirmed restore clears the bind state and the
    # table decides the release: a listed file swaps off.
    out = tmp_path / "out"
    out.mkdir()
    swapfile = tmp_path / "swapfile"
    swapfile.write_text("x")
    proc, log = _drive_cleanup(
        tmp_path, out, "1", swapfile,
        "none /dev/shm tmpfs rw 0 0\n",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        "%s file 65536 0 -2\n" % swapfile,
        0)
    text = (out / "cleanup.log").read_text()
    assert "swaps bind restored" in text, text
    assert "bind_after=0" in proc.stdout, proc.stdout
    assert log.exists() and str(swapfile) in log.read_text(), \
        "a listed file never released: %s" % text


def test_context_cleanup_restored_bind_skips_absent_swap(tmp_path):
    # A confirmed restore with the file absent from the
    # table releases nothing: the table is trustworthy
    # once the bind is confirmed gone.
    out = tmp_path / "out"
    out.mkdir()
    swapfile = tmp_path / "swapfile"
    swapfile.write_text("x")
    proc, log = _drive_cleanup(
        tmp_path, out, "1", swapfile,
        "none /dev/shm tmpfs rw 0 0\n",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        0)
    text = (out / "cleanup.log").read_text()
    assert "swaps bind restored" in text, text
    assert "bind_after=0" in proc.stdout, proc.stdout
    assert not log.exists(), \
        "an absent file still released: %s" % text


def test_context_cleanup_mount_lookup_failure_keeps_unresolved_state(
        tmp_path):
    # If the mount-table lookup itself fails, cleanup keeps
    # the bind unresolved and releases the owned swap
    # directly, never clearing the bind on an unconfirmed
    # read: a lookup error is not a confirmed absence. The
    # swaps table hides the file here, so consulting it
    # would skip the release and leak the swap.
    out = tmp_path / "out"
    out.mkdir()
    swapfile = tmp_path / "swapfile"
    swapfile.write_text("x")
    proc, log = _drive_cleanup(
        tmp_path, out, "1", swapfile,
        None,
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
        0)
    text = (out / "cleanup.log").read_text()
    assert "lookup failed" in text, text
    assert "swaps bind restored" not in text, text
    assert "unresolved" in text, text
    assert "bind_after=1" in proc.stdout, proc.stdout
    assert log.exists() and str(swapfile) in log.read_text(), \
        "the release skipped on a failed lookup: %s" % text


def test_journal_rows_pin_profile_selection_before_generic_arms():
    # The four journal rows match explicit arms ahead of the
    # generic id rows: production rows name the staged
    # profile id, default rows omit --profile, and mixed
    # rows pair the journal with the attempt channel.
    text = _script_text()
    explicit = "refuse-mixed-journal-default|refuse-mixed-journal-snp|" \
        "refuse-journal-default|refuse-journal-snp"
    assert explicit in text, "journal rows need explicit arms"
    generic = '        refuse-mixed-*)\n            SEL='
    assert text.index(explicit) < text.index(generic), \
        "explicit journal arms sort ahead of the generic mixed arm"
    branch = text[text.index(explicit):text.index(generic, text.index(explicit))]
    assert '"--profile $SNP_PROFILE_ID"' in branch, branch
    assert 'J_PROFILE=""' in branch, branch
    assert 'J_CAPS="attempt-trace,conversion-journal"' in branch, branch
    assert 'J_CAPS="conversion-journal"' in branch, branch


def test_lifetimes_rows_pin_selection_before_generic_arms():
    # The six lifetimes rows match explicit arms ahead of
    # the generic id rows: default rows omit --profile so
    # the reference scan refuses binding, SNP rows name the
    # staged lifetimes profile path so the runtime leg
    # refuses without SNP evidence, journal-mixed rows pair
    # the journal with lifetimes under a distinct
    # --journal-profile selection, and attempt-mixed rows
    # pair attempt-trace with lifetimes so the lifetimes
    # leg refuses with its own code beside a bound attempt
    # leg.
    text = _script_text()
    explicit = "refuse-lifetimes-default|refuse-lifetimes-snp|" \
        "refuse-mixed-lifetimes-default|refuse-mixed-lifetimes-snp|" \
        "refuse-mixed-attempt-lifetimes-default|refuse-mixed-attempt-lifetimes-snp"
    assert explicit in text, "lifetimes rows need explicit arms"
    generic = '        refuse-mixed-*)\n            SEL='
    assert text.index(explicit) < text.index(generic), \
        "explicit lifetimes arms sort ahead of the generic mixed arm"
    branch = text[text.index(explicit):text.index(generic, text.index(explicit))]
    assert 'L_PROFILE=""' in branch, branch
    assert '"--profile $SHARE/$LT_PROFILE_PATH"' in branch, branch
    assert '"--journal-profile $SNP_PROFILE_ID"' in branch, branch
    assert 'L_CAPS="conversion-journal,object-lifetimes"' in branch, branch
    assert 'L_CAPS="attempt-trace,object-lifetimes"' in branch, branch
    assert 'L_CAPS="object-lifetimes"' in branch, branch


def test_lifetimes_snp_path_matches_shipped_profile():
    # The script's lifetimes path names the shipped file: a
    # renamed profile without a script update fails here
    # instead of staging a file the rows never select.
    import re

    text = _script_text()
    match = re.search(r'^LT_PROFILE_PATH="([^"]+)"$', text, re.M)
    assert match, "script must pin LT_PROFILE_PATH"
    staged = REPO / match.group(1)
    assert staged.is_file(), "no shipped profile for %s" % match.group(1)


def test_input_digests_cover_lifetimes_profile_and_harness():
    # The guest re-records the staged lifetimes profile and
    # the harness binary beside the ordinary inputs, so the
    # host comparison binds the exact bytes the rows used.
    text = _script_text()
    assert "profiles/linux-7.0.14-x86-lifetimes-snp.json" in text
    assert "memveil-budget-harness" in text


def test_budget_rows_drive_harness_and_diag_record():
    # The budget rows run the staged harness below
    # admission (over-budget refusal plus fit timelines)
    # and one diagnostic-mode attempt record: no
    # workload, no oracle, stderr timelines judged
    # host-side.
    text = _script_text()
    assert "harness-over-budget|harness-fit|diag-record-attempt" in text
    assert "--override-charge ordinary=2147483648" in text
    assert "MEMVEIL_BUDGET_DIAG=1" in text


def test_journal_snp_id_matches_shipped_profile():
    # The script's production id names the shipped file: a
    # renamed profile without a script update fails here
    # instead of staging a file the rows never select.
    import re

    text = _script_text()
    match = re.search(r'^SNP_PROFILE_ID="([^"]+)"$', text, re.M)
    assert match, "script must pin SNP_PROFILE_ID"
    staged = REPO / "profiles" / "journal-candidates" / (match.group(1) + ".json")
    assert staged.is_file(), "no shipped profile for %s" % match.group(1)


def test_input_digests_cover_journal_candidates():
    # The guest re-records both staged journal profiles
    # beside the ordinary inputs, so the host comparison
    # binds the exact bytes the journal rows selected.
    text = _script_text()
    for name in ("linux-7.0.14-x86-journal-provisional.json",
                 "linux-7.0.14-x86-journal-snp.json"):
        assert "profiles/journal-candidates/%s" % name in text, name


def test_census_pressure_row_drives_dma_workload():
    # The pool sweep re-qualifies under real pool
    # pressure: mixed attempt-trace+census selection, the
    # dma oracle inside the window, and debugfs pool
    # snapshots bracketing the record for host-side
    # judging.
    text = _script_text()
    guard = '[ "$ROW" = "census-pressure" ]'
    assert guard in text, "missing census-pressure row"
    branch = text[text.index(guard):text.index("exit 0", text.index(guard))]
    assert "attempt-trace,census" in branch, branch[-600:]
    assert "memveil_dma_oracle.ko" in branch, branch[-600:]
    assert "snap_pool_inputs before" in branch, branch[-600:]
    assert "snap_pool_inputs after" in branch, branch[-600:]
    helper = text[text.index("snap_pool_inputs() {"):text.index(
        "snap_directmap_inputs() {")]
    assert "oracle-pool-$1" in helper, helper[-400:]
    assert "io_tlb_used_hiwater" in helper, helper[-400:]


def test_census_directmap_row_brackets_owned_cycle():
    # The direct-map row drives the owned share/restore
    # cycle inside a census window with DirectMap brackets
    # and the oracle ledger for host-side judging.
    text = _script_text()
    guard = '[ "$ROW" = "census-directmap" ]'
    assert guard in text, "missing census-directmap row"
    branch = text[text.index(guard):text.index("exit 0", text.index(guard))]
    assert "memveil_exposure_oracle.ko" in branch, branch[-600:]
    assert "snap_directmap_inputs before" in branch, branch[-600:]
    assert "snap_directmap_inputs after" in branch, branch[-600:]
    assert "oracle-ledger-share" in branch, branch[-600:]
    assert "oracle-ledger-restore" in branch, branch[-600:]
    assert "oracle-kfence" in branch, branch[-600:]
    helper = text[text.index("snap_directmap_inputs() {"):]
    helper = helper[:helper.index("\n}\n")]
    assert "oracle-directmap-$1" in helper, helper[-400:]
    assert "No kallsyms" in helper, helper[-400:]


def test_census_directmap_hammer_row_hammers_and_brackets_bpf():
    # The hammer row drives a share/restore loop across
    # the whole window (guaranteed overlap with the close
    # sweep) and brackets BPF program/map state for the
    # lifecycle case.
    text = _script_text()
    guard = '[ "$ROW" = "census-directmap-hammer" ]'
    assert guard in text, "missing census-directmap-hammer row"
    branch = text[text.index(guard):text.index("exit 0", text.index(guard))]
    assert "memveil_exposure_oracle.ko" in branch, branch[-600:]
    assert "oracle-hammer" in branch, branch[-600:]
    assert "oracle-bpf-prog-before" in branch, branch[-600:]
    assert "oracle-bpf-prog-after" in branch, branch[-600:]
    assert "oracle-bpf-map-before" in branch, branch[-600:]
    assert "oracle-bpf-map-after" in branch, branch[-600:]


def test_census_directmap_denied_row_withholds_kallsyms():
    # The denied row proves denied traversal reads
    # unknown (never zero) with the pool sweep exact
    # beside it.
    text = _script_text()
    guard = '[ "$ROW" = "census-directmap-denied" ]'
    assert guard in text, "missing census-directmap-denied row"
    branch = text[text.index(guard):text.index("exit 0", text.index(guard))]
    assert "kptr_restrict" in branch, branch[-600:]
    assert "oracle-kallsyms-hidden" in branch, branch[-600:]


def _hammer_stubs(tmp_path, insmod_ok=True):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    moddir = tmp_path / "mod"
    sysdir = moddir / "parameters"
    sysdir.mkdir(parents=True)
    (sysdir / "command").write_text("")
    (sysdir / "ledger").write_text(
        "epoch=1 ordinal=1 object=owned direction=shared pages=16 result=0\n")
    insmod = bindir / "insmod"
    # A load recreates the sysfs files like a real module
    # load (an unload removes the whole module dir).
    insmod.write_text(
        "#!/bin/bash\n"
        "if [ \"%s\" = 1 ]; then\n"
        "  mkdir -p '%s'\n"
        "  : > '%s/command'\n"
        "  printf 'epoch=1 ordinal=1 object=owned direction=shared pages=16 result=0\\n'"
        " > '%s/ledger'\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n" % (1 if insmod_ok else 0, sysdir, sysdir, sysdir))
    insmod.chmod(0o755)
    rmmod = bindir / "rmmod"
    rmmod.write_text(
        "#!/bin/bash\nrm -rf '%s'\nexit 0\n" % moddir)
    rmmod.chmod(0o755)
    return bindir, sysdir


def test_hammer_worker_retains_timed_successes(tmp_path):
    # The hammer worker retains every successful cycle with
    # its timed operation window plus a confirmed-teardown
    # proof. Fails while no timed worker exists.
    bindir, sysdir = _hammer_stubs(tmp_path)
    ops = tmp_path / "ops"
    status = tmp_path / "status"
    proof = tmp_path / "teardown"
    ledger = tmp_path / "ledger-hammer"
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "export PATH='%s':\"$PATH\"\n"
        "sleep 30 &\n"
        "REC=$!\n"
        "HAMMER_SYS='%s' HAMMER_KO='%s/x.ko' HAMMER_EPOCH_BASE=100 "
        "HAMMER_OUT='%s' HAMMER_STATUS='%s' HAMMER_TEARDOWN='%s' "
        "HAMMER_LEDGER='%s' HAMMER_MAX_CYCLES=3 "
        "hammer_worker \"$REC\"\n"
        "CODE=$?\n"
        "kill \"$REC\" 2>/dev/null || true\n"
        "exit \"$CODE\"\n"
        % (SCRIPT, bindir, sysdir, tmp_path, ops, status,
           proof, ledger)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    lines = ops.read_text().splitlines()
    assert len(lines) == 3, lines
    for num, line in enumerate(lines):
        assert "cycle=%d" % num in line, line
        assert "epoch=%d" % (100 + num) in line, line
        assert "result=ok" in line, line
        assert "start_uptime=" in line and "end_uptime=" in line, line
    assert "status=done" in status.read_text(), status.read_text()
    assert "cycles=3" in status.read_text(), status.read_text()
    assert "module_present=0" in proof.read_text(), proof.read_text()
    assert ledger.is_file(), "last-cycle ledger retained"


def test_hammer_worker_propagates_failures(tmp_path):
    # A worker whose load fails reports failure (never a
    # silent break): nonzero exit, a failed status naming
    # the operation, and the retained failure line. Fails
    # while no failing worker exists.
    bindir, sysdir = _hammer_stubs(tmp_path, insmod_ok=False)
    ops = tmp_path / "ops"
    status = tmp_path / "status"
    proof = tmp_path / "teardown"
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "export PATH='%s':\"$PATH\"\n"
        "sleep 30 &\n"
        "REC=$!\n"
        "HAMMER_SYS='%s' HAMMER_KO='%s/x.ko' HAMMER_EPOCH_BASE=100 "
        "HAMMER_OUT='%s' HAMMER_STATUS='%s' HAMMER_TEARDOWN='%s' "
        "HAMMER_MAX_CYCLES=3 "
        "hammer_worker \"$REC\"\n"
        "CODE=$?\n"
        "kill \"$REC\" 2>/dev/null || true\n"
        "exit \"$CODE\"\n"
        % (SCRIPT, bindir, sysdir, tmp_path, ops, status, proof)
    )
    proc = _drive(driver)
    assert proc.returncode == 1, (proc.returncode, proc.stderr[-800:])
    assert "status=failed" in status.read_text(), status.read_text()
    assert "op=insmod" in status.read_text(), status.read_text()
    assert "op=insmod" in ops.read_text(), ops.read_text()
    assert "result=failed" in ops.read_text(), ops.read_text()


def test_census_smoke_row_brackets_directmap_inputs():
    # The census smoke row brackets its record with
    # direct-map oracle snapshots like the mapping row,
    # so the host span-binds the idle pair against
    # independent truth. The recorder exit banks before
    # the after-snapshot (never the snapshot status).
    # Fails while the census branch records unbracketed.
    text = _script_text()
    start = text.index("        census)")
    branch = text[start:text.index("            ;;", start)]
    assert "snap_directmap_inputs before" in branch, branch
    assert "snap_directmap_inputs after" in branch, branch
    before = branch.index("snap_directmap_inputs before")
    record = branch.index("$RECORD_ARGV")
    banked = branch.index("CODE=$?")
    after = branch.index("snap_directmap_inputs after")
    assert before < record < banked < after, branch


def test_hammer_parent_propagates_worker_status():
    # The hammer parent banks the worker exit and fails the
    # row on worker failure (never `wait || true`), and
    # requires the timed ops log plus confirmed teardown
    # before crediting the row. Fails while the parent
    # ignores the worker status.
    text = _script_text()
    guard = '[ "$ROW" = "census-directmap-hammer" ]'
    assert guard in text, "missing census-directmap-hammer row"
    branch = text[text.index(guard):text.index("exit 0", text.index(guard))]
    assert 'wait "$HAMMER" 2>/dev/null || true' not in branch, \
        "parent still ignores the worker exit status"
    assert "oracle-hammer-ops" in branch, branch[-600:]
    assert "oracle-hammer-status" in branch, branch[-600:]
    assert "oracle-hammer-teardown" in branch, branch[-600:]
    assert "module_present=0" in branch, branch[-600:]
