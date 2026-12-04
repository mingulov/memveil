# SPDX-License-Identifier: GPL-3.0-or-later

"""Unit tests for the tarball packager's tag/swap machinery.

Covers validate_tag's namespace proof (finals never
dot-prefixed, scratch always is), _drop_candidates
containment, and _publish_swap semantics: fresh publish,
rebuild replacement, pre-swap failures keeping priors,
and temp cleanup. The script is imported by path; only
the pure filesystem helpers run here, never main().
"""

import importlib.util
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
                ".trash-x", ".hidden", "."):
        with pytest.raises(ValueError):
            pkg.validate_tag(bad)


def test_validate_tag_accepts_plain():
    assert pkg.validate_tag("memveil-0.2.0") == "memveil-0.2.0"
    assert pkg.validate_tag("alpha") == "alpha"


def test_namespaces_disjoint():
    # Namespace proof: no valid tag can name scratch, and
    # no scratch name is a valid tag output.
    for tag in ("alpha", "memveil-0.2.0", "x"):
        pkg.validate_tag(tag)
        finals = {tag, tag + ".tar.gz"}
        scratch = {".stage-" + tag, ".libgcc-" + tag,
                   ".tmp-" + tag + ".tar.gz", ".trash-" + tag}
        assert not finals & scratch
        for name in scratch:
            with pytest.raises(ValueError):
                pkg.validate_tag(name)


def _touch(path, data=b"x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def test_publish_swap_fresh(tmp_path):
    out = str(tmp_path)
    staged = os.path.join(out, ".stage-t")
    _touch(os.path.join(staged, "bin", "memveil"))
    tmptar = os.path.join(out, ".tmp-t.tar.gz")
    _touch(tmptar, b"tar-bytes")
    final = os.path.join(out, "t")
    tarball = os.path.join(out, "t.tar.gz")
    trash = os.path.join(out, ".trash-t")
    pkg._publish_swap(staged, tmptar, final, tarball, trash)
    assert os.path.isfile(os.path.join(final, "bin", "memveil"))
    with open(tarball, "rb") as handle:
        assert handle.read() == b"tar-bytes"
    assert not os.path.lexists(staged)
    assert not os.path.lexists(tmptar)
    assert not os.path.lexists(trash)


def test_publish_swap_rebuild_replaces(tmp_path):
    out = str(tmp_path)
    final = os.path.join(out, "t")
    tarball = os.path.join(out, "t.tar.gz")
    _touch(os.path.join(final, "old"), b"old")
    _touch(tarball, b"old-tar")
    staged = os.path.join(out, ".stage-t")
    _touch(os.path.join(staged, "new"), b"new")
    tmptar = os.path.join(out, ".tmp-t.tar.gz")
    _touch(tmptar, b"new-tar")
    trash = os.path.join(out, ".trash-t")
    pkg._publish_swap(staged, tmptar, final, tarball, trash)
    assert os.path.isfile(os.path.join(final, "new"))
    assert not os.path.lexists(os.path.join(final, "old"))
    with open(tarball, "rb") as handle:
        assert handle.read() == b"new-tar"
    # Moved-aside priors wait in trash for the caller to drop.
    assert os.path.isfile(os.path.join(trash, "old"))
    pkg._drop_path(trash)
    assert not os.path.lexists(trash)


def test_publish_swap_restores_on_dir_failure(tmp_path):
    out = str(tmp_path)
    final = os.path.join(out, "t")
    _touch(os.path.join(final, "old"), b"old")
    staged = os.path.join(out, ".stage-missing")
    tmptar = os.path.join(out, ".tmp-t.tar.gz")
    _touch(tmptar, b"new-tar")
    tarball = os.path.join(out, "t.tar.gz")
    trash = os.path.join(out, ".trash-t")
    with pytest.raises(OSError):
        pkg._publish_swap(staged, tmptar, final, tarball,
                          trash)
    # Priors restored; nothing half-published.
    with open(os.path.join(final, "old"), "rb") as handle:
        assert handle.read() == b"old"
    assert not os.path.lexists(tarball)
    assert not os.path.lexists(trash)
    assert os.path.isfile(tmptar)


def test_publish_swap_tarball_failure_restores(tmp_path):
    # F12-R1: when the tarball replace fails, the new dir
    # is dropped and the moved-aside priors are restored;
    # the caller never sees a mixed pair.
    out = str(tmp_path)
    final = os.path.join(out, "t")
    tarball = os.path.join(out, "t.tar.gz")
    _touch(os.path.join(final, "old"), b"old")
    _touch(tarball, b"old-tar")
    staged = os.path.join(out, ".stage-t")
    _touch(os.path.join(staged, "new"), b"new")
    tmptar = os.path.join(out, ".tmp-t.tar.gz")
    # Absent tmptar: os.replace raises like any I/O failure.
    trash = os.path.join(out, ".trash-t")
    with pytest.raises(OSError):
        pkg._publish_swap(staged, tmptar, final, tarball,
                          trash)
    with open(os.path.join(final, "old"), "rb") as handle:
        assert handle.read() == b"old"
    with open(tarball, "rb") as handle:
        assert handle.read() == b"old-tar"
    assert not os.path.lexists(trash)
    assert not os.path.lexists(staged)


def test_recover_crashed_swap_rolls_back(tmp_path):
    # F12-R2: final + trash + tmptar all present means a
    # crash between dir swap and tarball replace; the new
    # dir is dropped and the moved-aside finals restored.
    out = str(tmp_path)
    final = os.path.join(out, "t")
    _touch(os.path.join(final, "new"), b"new")
    trash = os.path.join(out, ".trash-t")
    _touch(os.path.join(trash, "old"), b"old")
    tmptar = os.path.join(out, ".tmp-t.tar.gz")
    _touch(tmptar, b"new-tar")
    pkg._recover_crashed_swap(final, tmptar, trash)
    with open(os.path.join(final, "old"), "rb") as handle:
        assert handle.read() == b"old"
    assert not os.path.lexists(
        os.path.join(final, "new"))
    assert not os.path.lexists(trash)
    assert not os.path.lexists(tmptar)


def test_recover_cleans_stale_temps(tmp_path):
    # Other combinations only clean temps: stale tmptar
    # alone vanishes, and trash restores when the live
    # name is free.
    out = str(tmp_path)
    final = os.path.join(out, "t")
    tmptar = os.path.join(out, ".tmp-t.tar.gz")
    trash = os.path.join(out, ".trash-t")
    _touch(tmptar, b"stale")
    pkg._recover_crashed_swap(final, tmptar, trash)
    assert not os.path.lexists(tmptar)
    _touch(os.path.join(trash, "old"), b"old")
    pkg._recover_crashed_swap(final, tmptar, trash)
    with open(os.path.join(final, "old"), "rb") as handle:
        assert handle.read() == b"old"
    assert not os.path.lexists(trash)


def test_drop_candidates_never_escapes(tmp_path):
    out = str(tmp_path)
    outside = os.path.join(str(tmp_path), "outside")
    _touch(os.path.join(outside, "keep"), b"keep")
    pkg._drop_candidates(out, "..")
    pkg._drop_candidates(out, ".stage-x")
    with open(os.path.join(outside, "keep"), "rb") as handle:
        assert handle.read() == b"keep"


def test_drop_candidates_removes_pair(tmp_path):
    out = str(tmp_path)
    final = os.path.join(out, "t")
    tarball = os.path.join(out, "t.tar.gz")
    _touch(os.path.join(final, "bin", "memveil"))
    _touch(tarball, b"tar")
    pkg._drop_candidates(out, "t")
    assert not os.path.lexists(final)
    assert not os.path.lexists(tarball)
