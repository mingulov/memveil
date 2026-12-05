# SPDX-License-Identifier: GPL-3.0-or-later

"""Unit tests for the tarball packager's tag/swap machinery.

Covers validate_tag's namespace proof (finals never
dot-prefixed, scratch always is; `.tar.gz` suffix refused),
_publish_swap semantics (fresh publish, rebuild replacement,
rollback on dir/tarball failure), _rollback_publish,
_recover_crashed_swap (marker-gated rollback vs stale
cleaning), and _drop_path containment. The script is
imported by path; only the pure filesystem helpers run
here, never main().
"""

import importlib.util
import inspect
import os
import sys

import pytest

ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load_script():
    path = os.path.join(ROOT, "scripts", "package-tarball.py")
    spec = importlib.util.spec_from_file_location(
        "package_tarball_unit", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pkg = _load_script()


def test_validate_tag_rejects_leading_dot():
    for bad in (".stage-alpha", ".libgcc-alpha", ".tmp-x",
                ".trash-x", ".swap-x", ".hidden", "."):
        with pytest.raises(ValueError):
            pkg.validate_tag(bad)


def test_validate_tag_rejects_tarball_suffix():
    # `alpha.tar.gz` would collide as a directory tag with
    # `alpha`'s archive name.
    with pytest.raises(ValueError):
        pkg.validate_tag("alpha.tar.gz")
    with pytest.raises(ValueError):
        pkg.validate_tag(".tar.gz")


def test_validate_tag_accepts_plain():
    assert pkg.validate_tag("memveil-0.2.0") == "memveil-0.2.0"
    assert pkg.validate_tag("alpha") == "alpha"
    assert pkg.validate_tag("a.tar") == "a.tar"


def test_namespaces_disjoint():
    # Namespace proof: no valid tag can name scratch, and
    # no scratch name is a valid tag output.
    for tag in ("alpha", "memveil-0.2.0", "x"):
        pkg.validate_tag(tag)
        finals = {tag, tag + ".tar.gz"}
        scratch = {".stage-" + tag, ".libgcc-" + tag,
                   ".tmp-" + tag + ".tar.gz",
                   ".trash-" + tag,
                   ".trash-" + tag + ".tar.gz",
                   ".swap-" + tag}
        assert not finals & scratch
        for name in scratch:
            with pytest.raises(ValueError):
                pkg.validate_tag(name)


def _touch(path, data=b"x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def _read(path):
    with open(path, "rb") as handle:
        return handle.read()


def _names(out, tag="t"):
    return {
        "staged": os.path.join(out, ".stage-" + tag),
        "tmptar": os.path.join(out, ".tmp-" + tag + ".tar.gz"),
        "final": os.path.join(out, tag),
        "tarball": os.path.join(out, tag + ".tar.gz"),
        "trash": os.path.join(out, ".trash-" + tag),
        "trashtar": os.path.join(
            out, ".trash-" + tag + ".tar.gz"),
        "marker": os.path.join(out, ".swap-" + tag),
    }


def test_publish_swap_fresh(tmp_path):
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["staged"], "bin", "memveil"))
    _touch(n["tmptar"], b"tar-bytes")
    pkg._publish_swap(n["staged"], n["tmptar"], n["final"],
                      n["tarball"], n["trash"],
                      n["trashtar"], n["marker"])
    assert os.path.isfile(
        os.path.join(n["final"], "bin", "memveil"))
    assert _read(n["tarball"]) == b"tar-bytes"
    assert not os.path.lexists(n["staged"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert os.path.isfile(n["marker"])


def test_publish_swap_rebuild_replaces(tmp_path):
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    pkg._publish_swap(n["staged"], n["tmptar"], n["final"],
                      n["tarball"], n["trash"],
                      n["trashtar"], n["marker"])
    assert os.path.isfile(os.path.join(n["final"], "new"))
    assert not os.path.lexists(os.path.join(n["final"], "old"))
    assert _read(n["tarball"]) == b"new-tar"
    # Moved-aside priors wait in trash for post-verification.
    assert _read(os.path.join(n["trash"], "old")) == b"old"
    assert _read(n["trashtar"]) == b"old-tar"
    assert os.path.isfile(n["marker"])


def test_publish_swap_dir_failure_restores(tmp_path):
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    # Absent staged: the directory rename raises.
    _touch(n["tmptar"], b"new-tar")
    with pytest.raises(OSError):
        pkg._publish_swap(n["staged"], n["tmptar"],
                          n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    # Priors restored; the marker is dropped (rolled back).
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert not os.path.lexists(n["tarball"])
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["marker"])
    assert os.path.isfile(n["tmptar"])


def test_publish_swap_tarball_failure_restores(tmp_path):
    # When the tarball replace fails, the new dir is dropped
    # and both moved-aside priors are restored; the caller
    # never sees a mixed pair.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(os.path.join(n["staged"], "new"), b"new")
    # Absent tmptar: os.replace raises like any I/O failure.
    with pytest.raises(OSError):
        pkg._publish_swap(n["staged"], n["tmptar"],
                          n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["marker"])
    assert not os.path.lexists(n["staged"])


def test_rollback_publish_restores_pair(tmp_path):
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["tarball"], b"new-tar")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["marker"], b"swap\n")
    pkg._rollback_publish(n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(
        os.path.join(n["final"], "new"))
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["marker"])


def test_recover_crashed_swap_rolls_back(tmp_path):
    # Marker + staged absent: the directory rename ran, so
    # the live names are new; drop them and restore both
    # trashes. Covers the first-publish window too (no
    # trash: finals simply vanish, never half-published).
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["tarball"], b"new-tar")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(
        os.path.join(n["final"], "new"))
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_marker_with_staged_drops_temps(tmp_path):
    # Marker + staged present: the directory rename never
    # ran, so live names are old; a moved-aside trash is
    # restored, temps are dropped.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["staged"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_cleans_stale_temps(tmp_path):
    # No marker: drop stale temps only. Verified-publish
    # trash leftovers vanish; live finals are untouched.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "live"), b"live")
    _touch(n["tarball"], b"live-tar")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["tmptar"], b"stale")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "live")) == b"live"
    assert _read(n["tarball"]) == b"live-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["tmptar"])


def test_drop_path_missing_is_noop(tmp_path):
    # _drop_path has no containment of its own; safety rests
    # on call-site tag validation. Missing names are a noop.
    out = str(tmp_path)
    keep = os.path.join(out, "keep")
    _touch(os.path.join(keep, "f"), b"keep")
    pkg._drop_path(os.path.join(out, "nope"))
    pkg._drop_path(os.path.join(out, ".stage-x"))
    assert _read(os.path.join(keep, "f")) == b"keep"


def test_recover_w1_keeps_live_finals(tmp_path):
    # Crash after the marker write, before any rename:
    # staged temps go, live finals stay.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["staged"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_w3_post_keeps_old_tarball(tmp_path):
    # Crash between dir swap and tarball backup: the live
    # tarball is still OLD (no trashtar, tmptar present),
    # so only the new dir rolls back.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(
        os.path.join(n["final"], "new"))
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_verify_crash_rolls_back_to_old(tmp_path):
    # Crash between verify-pass and marker-drop: the new
    # pair is verified but unmarked-clean, so recovery
    # rolls back to priors (safe direction, documented).
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["tarball"], b"new-tar")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["marker"])


def test_recover_first_publish_crash_leaves_clean(tmp_path):
    # First-publish crash after the dir rename: no priors
    # exist, so the new dir simply vanishes; no finals.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert not os.path.lexists(n["final"])
    assert not os.path.lexists(n["tarball"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_mid_rollback_keeps_restored(tmp_path):
    # Crash inside rollback after the dir restore: entry
    # trash consumed plus live dir proves restored-OLD, so
    # it stays while the tarball side completes.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["marker"], b"rollback:11\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["marker"])


def test_recover_rollback_first_publish_drops(tmp_path):
    # First-publish rollback records no entry trashes, so
    # live names are always NEW and drop unconditionally;
    # nothing OLD can exist to keep.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["tarball"], b"new-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"rollback:00\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert not os.path.lexists(n["final"])
    assert not os.path.lexists(n["tarball"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_rollback_dir_keeps_tarball(tmp_path):
    # A dir-only rollback never touches the tarball: it was
    # never moved (its backup is what failed).
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"rollback-dir:1\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(
        os.path.join(n["final"], "new"))
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_rollback_dir_first_publish_drops(tmp_path):
    # Dir-only rollback with no entry trash: no priors ever
    # existed, so the live dir is NEW and drops.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["tarball"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"rollback-dir:0\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert not os.path.lexists(n["final"])
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_recover_restoring_completes_restores(tmp_path):
    # The restoring phase never drops: drops already ran,
    # so repeating one could delete a restored final.
    # Conditional renames make retries idempotent.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"restoring\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])
    # Idempotent: a second run over restored finals keeps
    # them (trashes consumed, renames skipped).
    _touch(n["marker"], b"restoring\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"], n["tarball"],
        n["trash"], n["trashtar"], n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["marker"])


def test_recover_kept_refuses_untouched(tmp_path):
    # A kept marker refuses loudly and touches nothing.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["trash"], "old"), b"old")
    _touch(n["marker"], b"kept\n")
    with pytest.raises(SystemExit):
        pkg._recover_crashed_swap(
            n["staged"], n["tmptar"], n["final"],
            n["tarball"], n["trash"], n["trashtar"],
            n["marker"])
    assert _read(os.path.join(n["trash"], "old")) == b"old"
    assert _read(n["marker"]) == b"kept\n"


def test_publish_swap_tarball_backup_failure(tmp_path,
                                             monkeypatch):
    # E2: when the old-tarball backup rename fails, the new
    # dir is dropped and the moved-aside dir restored; the
    # old tarball never moved.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    real_rename = os.rename

    def fail_backup(src, dst):
        if dst == n["trashtar"]:
            raise OSError("E2 backup failure")
        return real_rename(src, dst)

    monkeypatch.setattr(os, "rename", fail_backup)
    with pytest.raises(OSError):
        pkg._publish_swap(n["staged"], n["tmptar"],
                          n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["marker"])


def test_publish_swap_restore_failure_preserves(tmp_path,
                                                monkeypatch):
    # A failed restore raises _RestoreFailed with trash and
    # marker kept for the operator (never cleaned).
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    real_rename = os.rename

    def fail_restore(src, dst):
        if src == n["trash"] and dst == n["final"]:
            raise OSError("restore failure")
        if src == n["staged"] and dst == n["final"]:
            raise OSError("dir rename failure")
        return real_rename(src, dst)

    monkeypatch.setattr(os, "rename", fail_restore)
    with pytest.raises(pkg._RestoreFailed):
        pkg._publish_swap(n["staged"], n["tmptar"],
                          n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    assert _read(os.path.join(n["trash"], "old")) == b"old"
    assert os.path.isfile(n["marker"])
    assert not os.path.lexists(n["final"])


def test_publish_swap_replace_stuck_dir_preserves(tmp_path,
                                                  monkeypatch):
    # Replace failure plus a stuck NEW-dir drop: the full
    # rollback refuses with _RestoreFailed and rollback bits
    # kept. The OLD trash survives (never stale-cleaned),
    # and recovery refuses loudly instead of deleting the
    # only OLD copy.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    real_drop = pkg._drop_path

    def fail_replace(src, dst):
        raise OSError("replace failure")

    def stuck_dir(path):
        if path == n["final"]:
            return
        return real_drop(path)

    monkeypatch.setattr(os, "replace", fail_replace)
    monkeypatch.setattr(pkg, "_drop_path", stuck_dir)
    with pytest.raises(pkg._RestoreFailed):
        pkg._publish_swap(n["staged"], n["tmptar"],
                          n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    assert _read(n["marker"]) == b"rollback:11\n"
    assert _read(os.path.join(n["trash"], "old")) == b"old"
    assert _read(n["trashtar"]) == b"old-tar"
    assert _read(os.path.join(n["final"], "new")) == b"new"
    assert not os.path.lexists(n["tarball"])
    with pytest.raises(SystemExit):
        pkg._recover_crashed_swap(
            n["staged"], n["tmptar"], n["final"],
            n["tarball"], n["trash"], n["trashtar"],
            n["marker"])
    assert _read(os.path.join(n["trash"], "old")) == b"old"
    assert _read(n["trashtar"]) == b"old-tar"


def test_publish_swap_replace_stuck_marker_keeps(tmp_path,
                                                 monkeypatch):
    # Replace failure plus a stuck marker drop after
    # successful restores: the rollback bits disambiguate
    # the retry, so recovery keeps the restored OLD pair
    # instead of mistaking it for NEW.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    real_drop = pkg._drop_path

    def fail_replace(src, dst):
        raise OSError("replace failure")

    def stuck_marker(path):
        if path == n["marker"]:
            return
        return real_drop(path)

    monkeypatch.setattr(os, "replace", fail_replace)
    monkeypatch.setattr(pkg, "_drop_path", stuck_marker)
    with pytest.raises(OSError):
        pkg._publish_swap(n["staged"], n["tmptar"],
                          n["final"], n["tarball"],
                          n["trash"], n["trashtar"],
                          n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert _read(n["marker"]) == b"rollback:11\n"
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"],
        n["tarball"], n["trash"], n["trashtar"],
        n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"


def test_recover_archive_only_crash_drops_new_dir(tmp_path):
    # Archive-only crash after the tarball backup (no prior
    # dir, so no trash): the live dir is NEW and must drop
    # even with trashtar present — keeping it would leave a
    # mixed NEW-dir/OLD-tarball pair.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["final"], "new"), b"new")
    _touch(n["trashtar"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    pkg._recover_crashed_swap(
        n["staged"], n["tmptar"], n["final"],
        n["tarball"], n["trash"], n["trashtar"],
        n["marker"])
    assert not os.path.lexists(n["final"])
    assert _read(n["tarball"]) == b"old-tar"
    assert not os.path.lexists(n["trash"])
    assert not os.path.lexists(n["trashtar"])
    assert not os.path.lexists(n["tmptar"])
    assert not os.path.lexists(n["marker"])


def test_drop_temps_unless_preserved(tmp_path):
    # Preserved runs keep staged/tmptar as swap-branch
    # evidence; clean runs drop them; Nones are safe.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(n["tmptar"], b"new-tar")
    pkg._drop_temps_unless_preserved(
        True, n["staged"], n["tmptar"])
    assert os.path.isfile(
        os.path.join(n["staged"], "new"))
    assert os.path.isfile(n["tmptar"])
    pkg._drop_temps_unless_preserved(
        False, n["staged"], n["tmptar"])
    assert not os.path.lexists(n["staged"])
    assert not os.path.lexists(n["tmptar"])
    pkg._drop_temps_unless_preserved(False, None, None)
    pkg._drop_temps_unless_preserved(True, None, None)


def test_recover_stuck_marker_after_restore_refuses(tmp_path,
                                                    monkeypatch):
    # The stuck-marker corner: staged-present recovery
    # restored OLD, the marker drop sticks, and kept goes
    # unrecorded — main preserves staged/tmptar, so the
    # retry still sees staged-present and refuses loudly
    # with finals untouched instead of misreading swap as
    # staged-absent NEW.
    out = str(tmp_path)
    n = _names(out)
    _touch(os.path.join(n["staged"], "new"), b"new")
    _touch(os.path.join(n["final"], "old"), b"old")
    _touch(n["tarball"], b"old-tar")
    _touch(n["tmptar"], b"new-tar")
    _touch(n["marker"], b"swap\n")
    real_drop = pkg._drop_path

    def stuck_marker(path):
        if path == n["marker"]:
            return
        return real_drop(path)

    monkeypatch.setattr(pkg, "_drop_path", stuck_marker)
    with pytest.raises(SystemExit):
        pkg._recover_crashed_swap(
            n["staged"], n["tmptar"], n["final"],
            n["tarball"], n["trash"], n["trashtar"],
            n["marker"])
    assert _read(os.path.join(n["final"], "old")) == b"old"
    assert _read(n["tarball"]) == b"old-tar"
    assert os.path.isfile(
        os.path.join(n["staged"], "new"))
    assert os.path.isfile(n["tmptar"])
    assert _read(n["marker"]) == b"swap\n"


def test_main_finally_routes_temps_through_preserve():
    # White-box: main() never runs here, so the finally
    # wiring is pinned by source. Staged/tmptar must drop
    # only through the preserve helper keyed on
    # preserve_trash — a bare drop would reintroduce the
    # stuck-marker corner (evidence dropped, OLD finals
    # misread as NEW on retry).
    src = inspect.getsource(pkg.main)
    tail = src.rsplit("finally:", 1)[1]
    assert "_drop_temps_unless_preserved(" in tail, \
        "finally must route temps through the preserve helper"
    assert "preserve_trash, staged, tmptar" in tail, \
        "preserve helper must key on preserve_trash"
    assert "_drop_path(staged)" not in tail, \
        "bare staged drop in finally reintroduces the corner"
    assert "_drop_path(tmptar)" not in tail, \
        "bare tmptar drop in finally reintroduces the corner"
