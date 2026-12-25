#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The pinned kernels and the tools that boot them. No guest starts here."""

import json
import re
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/vm"))
import vm_kernels as vk

LOCK = json.loads(vk.LOCK.read_text())


def _load(path):
    loader = SourceFileLoader(re.sub(r"\W", "_", path), str(ROOT / path))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


@pytest.fixture
def row(tmp_path, monkeypatch):
    """A row whose kernel is in the cache and right."""
    monkeypatch.setattr(vk.Path, "home", lambda: tmp_path)
    row = {"id": "9.9", "release": "9.9.0-test",
           "source": {"vng_version": "v9.9"}}
    modules = vk.cache_base(row) / "usr/lib/modules" / row["release"]
    (modules / "kernel").mkdir(parents=True)
    (modules / "kernel/a.ko").write_text("module")
    (modules / "kernel/link").symlink_to("a.ko")
    (vk.cache_base(row) / "boot").mkdir()
    Path(vk.image(row)).write_text("kernel")
    row["source"].update(vmlinuz_sha256=vk.sha_file(vk.image(row)),
                         modules_manifest_sha256=vk.modules_sha(modules))
    row["modules"] = modules
    return row


def test_a_right_kernel_is_taken(row):
    assert vk.fault(row) is None
    # depmod writes this one in the guest.
    (row["modules"] / "modules.dep").write_text("new")
    assert vk.fault(row) is None


@pytest.mark.parametrize("name,text", [
    ("kernel/a.ko", "other"), ("kernel/b.ko", ""), ("modules.order", "x")])
def test_other_modules_are_refused(row, name, text):
    (row["modules"] / name).write_text(text)
    assert "another hash" in vk.fault(row)


def test_another_or_no_image_is_refused(row):
    Path(vk.image(row)).write_text("other")
    assert "another hash" in vk.fault(row)
    Path(vk.image(row)).unlink()
    assert vk.fault(row).startswith("no ")


def test_a_package_with_another_hash_is_refused(tmp_path):
    source, dest = tmp_path / "source", tmp_path / "dest"
    source.write_text("package")
    vk.fetch_package(source.as_uri(), vk.sha_file(source), str(dest))
    assert dest.read_text() == "package"
    with pytest.raises(vk.HostError, match="another hash"):
        vk.fetch_package(source.as_uri(), "0" * 64, str(dest))
    assert not dest.exists()
    with pytest.raises(vk.HostError, match="download"):
        vk.fetch_package((tmp_path / "gone").as_uri(), "0" * 64, str(dest), tries=1)


def test_an_unknown_row_is_refused():
    only = LOCK["load_only"][0]["id"]
    assert vk.lock_rows([only], load=True)[0]["id"] == only
    for ident in (only, "no-such"):
        with pytest.raises(SystemExit):
            vk.lock_rows([ident])


def _version(row):
    return tuple(map(int, row["release"].split("-")[0].split(".")))


@pytest.mark.parametrize("row", LOCK["kernels"], ids=lambda row: row["id"])
def test_the_archive_will_keep_each_row(row):
    """See the note in the lock file."""
    assert "multiples of 5" in LOCK["note"]
    assert (_version(row)[2] % 5 != 0) == ("kept_because" in row["source"])
    assert row["source"]["vng_version"] == "v" + row["release"].split("-")[
        0].removesuffix(".0")


@pytest.mark.parametrize("row", LOCK["kernels"] + LOCK["load_only"],
                         ids=lambda row: row["id"])
def test_each_row_says_what_loads(row):
    want = row["probe_load"]
    if isinstance(want, str):
        assert want
        return
    assert set(want) == {"loaded", "detached", "absent", "differs"}
    assert want["loaded"] > 0
    for names in (want["detached"], want["absent"], want["differs"]):
        assert names == sorted(set(names)) and all(names)


def _ci_rows(text, defaults):
    """Lock row ids that the VM tools boot in one workflow."""
    reader = _load("tests/provenance/test_provenance.py")
    ids = set()
    matrix = {row for line in re.findall(r"^ *kernel: \[(.*)\]$", text, re.M)
              for row in re.findall(r'"([^"]+)"', line)}
    for _, script in reader.workflow_scripts(text):
        for words in reader.shell_commands(script):
            for tool, rows in defaults.items():
                if "tools/" + tool not in words:
                    continue
                named, images = set(), False
                args = iter(words[words.index("tools/" + tool) + 1:])
                for arg in args:
                    if arg in ("$ACCEL", "--no-kvm"):
                        continue
                    if arg.startswith("-"):
                        images |= arg.startswith("--kernel")
                        if "=" not in arg:
                            next(args, None)
                    else:
                        named |= matrix if arg == "$KERNEL" else {arg}
                ids |= named or (set() if images else set(rows))
    return ids


def test_ci_rows_are_read_from_a_workflow():
    defaults = {"vm-probe-load": ("6.0", "7.4"), "vm-numbers": ("6.12",)}

    def rows(script):
        return _ci_rows("jobs:\n  x:\n    strategy:\n      matrix:\n"
                        '        kernel: ["6.1", "7.2"]\n'
                        "    steps:\n      - run: |\n"
                        "          %s\n" % script, defaults)

    assert rows("tools/vm-probe-load $ACCEL --log-dir 7.1 6.6 7.2") == {
        "6.6", "7.2"}
    assert rows("tools/vm-probe-load --no-kvm --log-dir logs") == {
        "6.0", "7.4"}
    assert rows("sudo tools/vm-numbers --program p # 7.3") == {"6.12"}
    assert rows("tools/vm-probe-load --kernel image") == set()
    assert rows("tools/vm-probe-load \\\n            7.3") == {"7.3"}
    assert rows("tools/vm-probe-load $ROWS") == {"$ROWS"}
    assert rows('tools/vm-numbers --program p "$KERNEL"') == {"6.1", "7.2"}
    assert rows("# tools/vm-probe-load 7.3") == set()


def test_ci_uses_only_kernels_that_stay():
    """A living series drops its kernels: CI must not need one."""
    defaults = {name: _load("tools/" + name).DEFAULT_ROWS
                for name in ("vm-probe-load", "vm-numbers",
                             "vm-root-tests")}
    ids = set()
    for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        ids |= _ci_rows(path.read_text(), defaults)
    assert ids
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    matrix = re.search(r"^ *kernel: \[(.*)\]$", text, re.M).group(1)
    assert re.findall(r'"([^"]+)"', matrix) == list(defaults["vm-numbers"])
    rows = {row["id"]: row for row in LOCK["kernels"] + LOCK["load_only"]}
    for ident in sorted(ids):
        assert ident in rows, "CI names an unknown row %s" % ident
        reason = rows[ident]["source"].get("kept_because")
        assert reason is None or "finished series" in reason, ident


@pytest.mark.parametrize("good_try", [1, 2, 3, None])
def test_a_broken_kernel_download_is_tried_again(
        tmp_path, monkeypatch, good_try):
    """vng skips a file that exists, so a broken one must go first."""
    row = {"id": "x", "release": "6.12.5-generic",
           "source": {"vng_version": "v6.12.5"}}
    monkeypatch.setenv("HOME", str(tmp_path))
    base, image = vk.cache_base(row), Path(vk.image(row))
    calls = []

    def download(*_args, **_kwargs):
        calls.append(1)
        if not image.exists():
            image.parent.mkdir(parents=True, exist_ok=True)
            package = base / "image.deb"
            assert not package.exists()
            good = len(calls) == good_try
            package.write_text("")
            image.write_text("good" if good else "broken")

    def fault(_row):
        good = image.exists() and image.read_text() == "good"
        return None if good else "another hash"

    monkeypatch.setattr(vk.subprocess, "run", download)
    monkeypatch.setattr(vk.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(vk, "fault", fault)
    if good_try is None:
        with pytest.raises(RuntimeError, match="another hash"):
            vk.ensure_row("vng", row)
        assert len(calls) == vk.DOWNLOAD_TRIES
        return
    assert vk.ensure_row("vng", row) == str(image)
    assert len(calls) == good_try
    vk.ensure_row("vng", row)
    assert len(calls) == good_try


def test_probe_load_defaults_reach_the_newest_archive_row():
    tool = _load("tools/vm-probe-load")
    rows = vk.lock_rows(tool.DEFAULT_ROWS, load=True)
    assert all("probe_load" in row for row in rows)
    assert [row["id"] for row in rows[-2:]] == ["7.3", "7.4"]
    assert _version(rows[-1]) == max(map(_version, LOCK["kernels"]))


LOADS = {"loaded": 2, "detached": [], "absent": ["dma mv_c"],
         "differs": ["copy mv_d"]}
LOSS_LINE = "loss-check: exact: this kernel counted it\n"


def _load_log(**changes):
    """What the load test prints on a kernel that fits LOADS."""
    what = {"a": "loaded", "b": "loaded", "c": "absent", "d": "differs",
            **changes}
    kinds = {"c": "dma", "d": "copy"}
    lines = ["probe-load: %s mv_%s fentry/f_%s: %s (why)\n"
             % (kinds.get(name, "dma"), name, name, state)
             for name, state in what.items() if state]
    counts = [list(what.values()).count(state)
              for state in ("loaded", "detached", "absent", "differs",
                            "refused")]
    return "".join(lines) + (
        "probe-load: total loaded %d detached %d absent %d differs %d "
        "refused %d\n"
        % tuple(counts)) + LOSS_LINE


def test_the_names_of_the_programs_decide():
    tool = _load("tools/vm-probe-load")
    row = {"id": "x", "probe_load": LOADS}
    assert tool.judge(row, _load_log()) is None
    # The sums are the same: one program for another.
    text = tool.judge(row, _load_log(a="absent", c="loaded"))
    assert "now absent: dma mv_a; no longer detached, absent or different: " \
        "dma mv_c" in text
    assert "is a fault, unless this kernel lacks the function" in text
    assert "now differs: dma mv_b" in tool.judge(row, _load_log(b="differs"))
    assert "now detached: dma mv_b" in tool.judge(row, _load_log(b="detached"))
    assert "now refused: dma mv_b" in tool.judge(row, _load_log(b="refused"))
    # One more program that loads.
    text = tool.judge(row, _load_log(e="loaded"))
    assert "expected 2 loaded; all others as before" in text
    assert "--update-lock" in text
    assert "no probe_load" in tool.judge({"id": "x"}, _load_log())
    assert tool.judge({"id": "x", "probe_load": "mostly refused"},
                      _load_log()) == "expected: mostly refused"


@pytest.mark.parametrize("out,code,word", [
    (_load_log(), 0, "PASS x"),
    (_load_log(a="absent", c="loaded"), 1, "now absent: dma mv_a"),
    # A damaged or missing line with the totals, a lost line of a program.
    (_load_log().replace("total loaded", "tot"), 1, "no line with the totals"),
    ("", 1, "no line with the totals"),
    (_load_log().replace("mv_a fentry/f_a: loaded", ""), 1, "do not add up"),
    (_load_log().replace(LOSS_LINE, ""), 1, "loss check missing")])
@pytest.mark.parametrize("kind", ["archive", "rpm", "deb"])
def test_the_probe_load_fails_on_another_count(
        monkeypatch, capsys, kind, out, code, word):
    tool = _load("tools/vm-probe-load")
    row = {"id": "x", "release": "6.12.0-generic", "probe_load": LOADS,
           "source": {"kind": kind}}
    monkeypatch.setattr(tool, "build_test", lambda: "/no/test")
    monkeypatch.setattr(tool.vk, "lock_rows", lambda ids, load: [row])
    monkeypatch.setattr(tool.vk, "ensure_row", lambda vng, row: "/no/kernel")
    monkeypatch.setattr(tool, "boot", lambda *a, **k: (True, out))
    monkeypatch.setattr(tool, "boot_small", lambda *a, **k: (True, out))
    assert tool.main(["x"]) == code
    assert word in capsys.readouterr().out


@pytest.mark.parametrize("out,code", [
    (_load_log(a="absent", c="loaded"), 0),
    (_load_log().replace("total loaded", "tot"), 1),
    (_load_log().replace("mv_a fentry/f_a: loaded", ""), 1),
    (_load_log().replace(LOSS_LINE, ""), 1),
    (_load_log().replace("mv_a fentry/f_a: loaded", "").replace(
        LOSS_LINE, ""), 1),
    (_load_log().replace("check: exact", "check: lower bound"), 1),
    (_load_log(a="refused"), 1)])
def test_update_lock_writes_only_an_output_that_passes(
        monkeypatch, tmp_path, out, code):
    tool = _load("tools/vm-probe-load")
    path = tmp_path / "kernels.lock.json"
    before = tool.vk.LOCK.read_text()
    path.write_text(before)
    row = {"id": "7.4", "release": "7.4.0-generic", "probe_load": LOADS,
           "source": {"kind": "archive"}}
    monkeypatch.setattr(tool.vk, "LOCK", path)
    monkeypatch.setattr(tool, "build_test", lambda: "/no/test")
    monkeypatch.setattr(tool.vk, "lock_rows", lambda ids, load: [row])
    monkeypatch.setattr(tool.vk, "ensure_row", lambda vng, row: "/no/kernel")
    monkeypatch.setattr(tool, "boot", lambda *a, **k: (True, out))
    assert tool.main(["--update-lock", "7.4"]) == code
    assert (path.read_text() == before) == (code == 1)


def test_the_root_tests_say_not_checked_without_a_kernel(monkeypatch, capsys):
    tool = _load("tools/vm-root-tests")

    def down(*_args):
        raise vk.HostError("package fetch exits 22")

    monkeypatch.setattr(tool.vk, "ensure_row", down)
    monkeypatch.setattr(tool, "build", lambda targets: {})
    assert tool.main(["7.4"]) == 3
    assert "NOT CHECKED 7.4: package fetch exits 22" in capsys.readouterr().out


def test_a_package_server_that_is_down_is_not_a_failed_load(
        monkeypatch, capsys):
    tool = _load("tools/vm-probe-load")
    row = {"id": "x", "release": "1", "source": {"kind": "rpm"}}
    monkeypatch.setattr(tool, "build_test", lambda: "/no/test")
    monkeypatch.setattr(tool.vk, "lock_rows", lambda ids, load: [row])

    def down(*_args, **_kwargs):
        raise vk.HostError("package fetch exits 22")

    monkeypatch.setattr(tool, "boot_small", down)
    assert tool.main(["x"]) == 3
    out = capsys.readouterr().out
    assert "NOT CHECKED x: package fetch exits 22" in out
    assert "0 failed, 1 not checked" in out and "FAIL" not in out


def test_update_lock_writes_what_the_kernel_did(tmp_path):
    tool = _load("tools/vm-probe-load")
    path = tmp_path / "kernels.lock.json"
    path.write_text(tool.vk.LOCK.read_text())
    before = json.loads(path.read_text())
    got = dict(LOADS, refused=[])
    for ident in ("7.4", "el9", "6.0"):
        tool.update_lock(path, ident, got)
    after = json.loads(path.read_text())
    for old, new in zip(before["kernels"] + before["load_only"],
                        after["kernels"] + after["load_only"]):
        if old["id"] in ("7.4", "el9", "6.0"):
            assert new.pop("probe_load") == LOADS
            old.pop("probe_load", None)
        assert old == new
    with pytest.raises(SystemExit):
        tool.update_lock(path, "7", got)


def test_the_root_tests_are_found_in_the_sources(tmp_path):
    tool = _load("tools/vm-root-tests")
    tests = tool.root_tests()
    assert set(tests) == {"lib", "bpf_session", "chain", "shared_cli"}
    assert sum(map(len, tests.values())) >= 19
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    mark = '#[ignore = "needs root: tools/vm-root-tests runs it"]\n'
    (tmp_path / "src/a.rs").write_text(
        "    #[test]\n    " + mark + "    fn one() {}\n"
        '    #[ignore = "slow"]\n    fn two() {}\n')
    (tmp_path / "tests/b.rs").write_text(mark + "fn three() {}\n")
    assert tool.root_tests(tmp_path) == {"lib": ["one"], "b": ["three"]}


def test_a_root_test_that_fails_or_is_missing_fails():
    tool = _load("tools/vm-root-tests")
    tests = {"chain": ["a"], "lib": ["b", "c"]}
    done = "test result: ok. %d passed; 0 failed; 0 ignored; 0 measured\n"
    good = "== chain\n" + done % 1 + "== lib\n" + done % 2
    assert tool.judge(tests, good) == []
    for bad in (good + "thread b panicked at x\n", "", good.replace("2 passed",
                "1 passed"), good.replace("ok. 1", "FAILED. 1"),
                "== chain\n" + done % 1, "== lib\n" + done % 2):
        assert tool.judge(tests, bad), bad


@pytest.mark.parametrize("name", ["vm-probe-load", "vm-sweep"])
def test_a_guest_gets_no_input_and_a_full_machine(name, monkeypatch):
    """An inherited socket hangs a guest; microvm does not boot with 2G."""
    tool, calls = _load("tools/" + name), []

    def start(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(tool.subprocess, "run", start)
    if name == "vm-sweep":
        monkeypatch.setattr(tool, "build_test", lambda _: "/test")
        tool.main([__file__])
    else:
        tool.boot("vng", "/kernel", "/test")
    [(cmd, kwargs)] = calls
    assert cmd[0] == "vng" and "--disable-microvm" in cmd
    assert kwargs["stdin"] == subprocess.DEVNULL
