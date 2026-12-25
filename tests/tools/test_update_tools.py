# SPDX-License-Identifier: GPL-3.0-or-later
"""The tools that move a version write every place, and nothing by guess."""

import importlib.util
import re
import shutil
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from support import versions


def load(name):
    loader = SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def copy(files, target):
    for rel in files:
        (target / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, target / rel)


def test_set_version_leaves_only_the_headings(tmp_path, monkeypatch, capsys):
    tables = (versions.VERSION_COPIES, versions.PUBLISHED_COPIES,
              versions.VERSION_TOML)
    copy({rel for table in tables for rel, _ in table}
         | {"Cargo.toml", "Cargo.lock", "CHANGELOG.md",
            "tests/support/versions.py"}, tmp_path)
    tool = load("set-version")
    monkeypatch.setattr(tool, "ROOT", str(tmp_path))
    monkeypatch.setattr(versions, "ROOT", str(tmp_path))
    tool.main(["9.8.7"])
    left = capsys.readouterr().out.split("For you:\n")[1].splitlines()
    assert [line.split()[1].rstrip(":") for line in left] == [
        "docs/release-notes.md", "CHANGELOG.md"], left
    # A development version leaves the download commands at the release.
    monkeypatch.setattr(versions, "LAST_PUBLISHED", "9.8.7")
    tool.main(["9.9.0-dev"])
    left = capsys.readouterr().out.split("For you:\n")[1]
    assert "copy" not in left and "Cargo" not in left, left
    with pytest.raises(SystemExit):
        tool.main(["9.9"])


def test_set_toolchain_moves_every_place(tmp_path, monkeypatch):
    files = ("rust-toolchain.toml", "crates/ebpf/rust-toolchain.toml",
             "build.rs", "mise.toml", "scripts/package.py",
             "packaging/runtime/SOURCES.md")
    copy(files, tmp_path)
    old = re.search(r'"(.*)"', (tmp_path / files[0]).read_text())[1]
    tool = load("set-toolchain")
    monkeypatch.setattr(tool, "ROOT", tmp_path)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: None)
    monkeypatch.setattr(tool, "packager", lambda: SimpleNamespace(
        TARGET="t", linked_runtime=lambda _: ("1.9.9", "99.1.0")))
    monkeypatch.setattr(tool, "rustc",
                        lambda *a: "commit-hash: %s\n" % ("a" * 40))
    monkeypatch.setattr(tool, "libunwind_commit", lambda _: "b" * 40)
    tool.main(["--rust", "9.8.7", "--ebpf", "nightly-2099-01-02",
               "--linker", "9.9.9"])
    text = {rel: (tmp_path / rel).read_text() for rel in files}
    assert not [rel for rel in files if old in text[rel]]
    assert "nightly-2099-01-02" in text["crates/ebpf/rust-toolchain.toml"]
    assert '"9.9.9"' in text["build.rs"]
    for rel in files[-2:]:
        for new in ("9.8.7", "1.9.9", "99.1.0", "b" * 40):
            assert new in text[rel], (rel, new)
    assert "a" * 40 in text["packaging/runtime/SOURCES.md"]


def test_kernel_row_takes_only_what_stays():
    tool = load("kernel-row")
    for version in ("v7.5", "v7.5.10"):
        assert tool.refusal(version, "") is None
    for version in ("v7.5.11", "v7.5-rc1", "7.5", "v7.5.x", ""):
        assert tool.refusal(version, "")
    assert tool.refusal("v7.5.11", "the last of its series") is None

    def page(*names):
        return "".join('<a href="%s/">' % name for name in names)

    assert tool.newest(page("v7.9.10", "v7.10", "v7.10-rc7", "v7.9")) \
        == ["v7.10"]
    assert tool.newest(page("v7.10.2", "v7.11-rc1", "v7.11-rc2")) \
        == ["v7.10.2", "v7.11-rc2"]


def test_kernel_row_pins_the_packages_of_the_archive():
    tool = load("kernel-row")
    names = ["linux-headers-7.5.0-070500-generic_7.5.0-070500.1_amd64.deb",
             "linux-headers-7.5.0-070500_7.5.0-070500.1_all.deb",
             "linux-image-unsigned-7.5.0-070500-generic_7.5.0_amd64.deb",
             "linux-modules-7.5.0-070500-generic_7.5.0-070500.1_amd64.deb"]
    sums = tool.checksums("# Checksums-Sha1:\n%s  x.deb\n" % ("1" * 40)
                          + "".join("%s  %s\n" % (str(i) * 64, name)
                                    for i, name in enumerate(names)))
    assert sorted(sums) == names
    row = tool.new_row("v7.5", sums, "", True)
    assert (row["id"], row["release"]) == ("7.5", "7.5.0-070500-generic")
    assert [h["sha256"][0] for h in row["source"]["headers"]] == ["1", "0"]
    rows = [{"id": "7.4"}, {"id": "7.10"}, {"id": "7.5", "release": "old"}]
    assert [r["id"] for r in tool.place(rows, row)] == ["7.4", "7.5", "7.10"]
    assert tool.place(rows, row)[1] is row


GH = '''#!/bin/sh
echo "$*" >> "$LOG"
case "$1 $2" in
  "issue list") cat "$ISSUES" ;;
  "api --paginate") printf '%s\\n' "$JOBS" ;;
esac
'''


@pytest.mark.parametrize("ref, results, opens", [
    ("refs/heads/main", ["success", "failure"], True),
    ("refs/heads/main", ["cancelled", "success"], True),
    ("refs/heads/main", ["success", "success"], False),
    # Somebody tries the workflow on a branch.
    ("refs/heads/work", ["failure", "failure"], False),
    ("refs/tags/main", ["failure", "failure"], False),
])
def test_only_a_red_week_of_main_opens_an_issue(ref, results, opens):
    loader = SourceFileLoader(
        "provenance", str(ROOT / "tests/provenance/test_provenance.py"))
    reader = importlib.util.module_from_spec(
        importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(reader)
    text = (ROOT / ".github/workflows/weekly.yml").read_text()
    job = reader.workflow_jobs(text)["report"]
    rule = job["if"].strip().removeprefix("${{").removesuffix("}}")
    for old, new in (("!cancelled()", "True"), ("github.ref", "ref"),
                     ("needs.*.result", "results"),
                     ("&&", " and "), ("||", " or ")):
        assert old in rule
        rule = rule.replace(old, new)
    names = {"ref": ref, "results": results,
             "contains": lambda values, one: one in values}
    assert eval(" ".join(rule.split()), {"__builtins__": {}}, names) is opens


@pytest.mark.parametrize("jobs, issues, said", [
    # The first red run, the next one, and one after the issue was closed.
    ("- install", "[]", ["create --title The weekly check is red"]),
    ("- install", '[{"number": 7, "title": "Other"},'
                  ' {"number": 8, "title": "The weekly check is red"}]',
     ["comment 8"]),
    ("- next-compiler", "[]", ["create --title The newest nightly"]),
    ("- next-compiler", '[{"number": 9, "title": "The newest nightly does'
                        ' not build kernel programs that load"}]', []),
    ("- ci / tests\n- next-compiler", "[]",
     ["create --title The newest nightly",
      "create --title The weekly check is red"]),
])
def test_a_red_week_is_told_once(tmp_path, jobs, issues, said):
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin/gh"
    fake.write_text(GH)
    fake.chmod(0o755)
    (tmp_path / "issues").write_text(issues)
    subprocess.run([ROOT / "scripts/weekly-issue.sh"], check=True, env={
        "PATH": "%s:/usr/bin:/bin" % (tmp_path / "bin"),
        "TMPDIR": str(tmp_path), "LOG": str(tmp_path / "log"),
        "ISSUES": str(tmp_path / "issues"), "JOBS": jobs,
        "GH_REPO": "a/b", "RUN": "https://example.org/1",
        "GITHUB_RUN_ID": "1"})
    calls = (tmp_path / "log").read_text().splitlines()
    done = [call.removeprefix("issue ") for call in calls
            if call.startswith(("issue create", "issue comment"))]
    assert len(done) == len(said), calls
    for call, want in zip(done, said):
        assert call.startswith(want), call
