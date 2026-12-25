# SPDX-License-Identifier: GPL-3.0-or-later
"""The rules of a release: its files, its tag, its page, who may publish."""

import hashlib
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "scripts/release-rules.py"
MATRIX = ROOT / "tests/package/install_matrix.sh"
WORKFLOW = (ROOT / ".github/workflows/release.yml").read_text()
HASH = "0123456789abcdef" * 4
STATIC = "memveil-0.6.0-linux-x86_64-musl"
FILES = (STATIC, STATIC + ".tar.gz", "memveil_0.6.0-1_amd64.deb",
         "memveil-0.6.0-1.x86_64.rpm", "memveil.spdx.json", "SHA256SUMS")


def job(name):
    text = WORKFLOW.split("\n  %s:\n" % name)[1]
    return re.split(r"\n  \w", text)[0]


def rules(*args, text=""):
    return subprocess.run([sys.executable, str(RULES), *map(str, args)],
                          input=text, text=True, capture_output=True)


def release(directory, files=FILES):
    """Files with content, and a SHA256SUMS that fits."""
    directory.mkdir()
    sums = ""
    for name in files:
        if name != "SHA256SUMS":
            (directory / name).write_text(name + "\n")
            sums += "%s  %s\n" % (hashlib.sha256(
                (name + "\n").encode()).hexdigest(), name)
    if "SHA256SUMS" in files:
        (directory / "SHA256SUMS").write_text(sums)
    return directory


def with_stub(directory, name, script, *command):
    """Run a command with a stand-in for one program."""
    directory.mkdir(exist_ok=True)
    (directory / name).write_text("#!/bin/sh\n%s\n" % script)
    (directory / name).chmod(0o755)
    return subprocess.run(
        [str(part) for part in command], text=True, capture_output=True,
        env={**os.environ, "PATH": "%s:%s" % (directory, os.environ["PATH"])})


def test_a_release_is_exactly_these_files(tmp_path):
    good = release(tmp_path / "good")
    assert rules("check-assets", "0.6.0", good).returncode == 0
    (good / "memveil.attestation.json").write_text("{}")
    assert rules("check-assets", "0.6.0", good).returncode == 0
    for name in FILES:
        less = release(tmp_path / ("without-" + name),
                       [one for one in FILES if one != name])
        assert rules("check-assets", "0.6.0", less).returncode == 1, name
    (good / "more.txt").write_text("")
    assert "more.txt" in rules("check-assets", "0.6.0", good).stderr
    for name in ("attestation", "publish"):
        assert "check-assets \"$VERSION\" dist/artifacts" in job(name)


def test_the_checksums_name_the_other_five_files(tmp_path):
    for label, change in (
            ("directory", lambda sums: sums.replace("  mem", "  dist/mem", 1)),
            ("missing", lambda sums: sums.split("\n", 1)[1]),
            ("itself", lambda sums: sums + HASH + "  SHA256SUMS\n"),
            ("wrong", lambda sums: HASH + sums[64:])):
        path = release(tmp_path / label) / "SHA256SUMS"
        path.write_text(change(path.read_text()))
        done = rules("check-assets", "0.6.0", path.parent)
        assert done.returncode == 1 and "SHA256SUMS" in done.stderr, label


def test_only_a_suffix_makes_a_prerelease():
    for tag, want in (("v0.6.0", "false"), ("v0.6.0-pre", "true"),
                      ("v0.6.0-rc.1", "true")):
        assert rules("prerelease", tag).stdout == want + "\n"
    for tag in ("0.6.0", "v0.6", "v0.6.0 -pre", "v0.6.0-", "v0.6.0\nv1", ""):
        assert rules("prerelease", tag).returncode == 1, tag


def test_the_tag_names_the_one_program(tmp_path):
    line = "program-sha256: %s\n" % HASH
    assert rules("program-hash", text="MemVeil\n\n" + line).stdout \
        == HASH + "\n"
    for message in ("MemVeil 0.6.0\n", "", line + line,
                    line + "program-sha256: abc\n", line.replace("0", "", 1),
                    line.replace("\n", "0\n"), line.replace("0", "g", 1),
                    line.replace("a", "A"), line.replace("\n", " x\n"),
                    "  " + line, "see " + line):
        done = rules("program-hash", text=message)
        assert (done.returncode, done.stdout) == (1, ""), message
    program = tmp_path / "memveil"
    program.write_text("program\n")
    good = "program-sha256: %s\n" % hashlib.sha256(
        program.read_bytes()).hexdigest()
    assert rules("program-hash", program, text=good).returncode == 0
    assert "differs" in rules("program-hash", program, text=line).stderr
    # Compared before anything is attested, and again before publishing.
    build = job("build")
    assert build.index("release-rules.py program-hash \"dist/") \
        < build.index("actions/attest-build-provenance@")
    assert "release-rules.py program-hash \"$program\"" in job("publish")


def test_a_tag_must_be_on_main(tmp_path):
    def git(where, *args):
        return subprocess.run(
            ["git", "-c", "user.name=T", "-c", "user.email=t@example.com",
             "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            cwd=where, check=True, text=True, capture_output=True
        ).stdout.strip()

    origin = tmp_path / "origin"
    for name, text in (("Cargo.toml", 'version = "0.6.0"\n'),
                       ("docs/release-notes.md", "## 0.6.0\n\nNew.\n"),
                       ("scripts/release-rules.py", RULES.read_text())):
        (origin / name).parent.mkdir(parents=True, exist_ok=True)
        (origin / name).write_text(text)
    git(origin, "init", "-q", "-b", "main")
    git(origin, "add", ".")
    git(origin, "commit", "-q", "-m", "one")
    script = "\n".join(
        line[10:] for line in re.search(
            r"id: rule\n        run: \|\n((?:          .*\n|\n)+)",
            WORKFLOW)[1].splitlines())

    def verdict(name):
        """The step of the workflow, for the tag as it is now."""
        clone = tmp_path / name
        clone.mkdir()
        git(clone, "init", "-q")
        git(clone, "remote", "add", "origin", str(origin))
        git(clone, "fetch", "-q", "--no-tags", "origin", "refs/tags/v0.6.0")
        git(clone, "checkout", "-q", "FETCH_HEAD")
        return subprocess.run(
            ["bash", "-c", script], cwd=clone, text=True, capture_output=True,
            env={**os.environ, "GITHUB_SHA": git(clone, "rev-parse", "HEAD"),
                 "GITHUB_EVENT_NAME": "push", "GITHUB_REF_TYPE": "tag",
                 "GITHUB_REF_NAME": "v0.6.0",
                 "GITHUB_REF": "refs/tags/v0.6.0",
                 "GITHUB_REPOSITORY": "owner/repo",
                 "GITHUB_ENV": str(tmp_path / "env"),
                 "GITHUB_OUTPUT": str(tmp_path / "output")})

    def tag():
        git(origin, "tag", "-f", "-a", "v0.6.0", "-m",
            "MemVeil 0.6.0\n\nprogram-sha256: " + HASH)

    tag()
    assert verdict("tip").returncode == 0, verdict("tip-again").stderr
    git(origin, "commit", "-q", "--allow-empty", "-m", "two")
    assert verdict("older").returncode == 0
    git(origin, "checkout", "-q", "-b", "side")
    git(origin, "commit", "-q", "--allow-empty", "-m", "three")
    tag()
    done = verdict("side")
    assert done.returncode == 1 and "not on main" in done.stdout


def test_the_release_page_shows_one_version_with_working_links(tmp_path):
    page = tmp_path / "release-notes.md"
    page.write_text(
        "# Notes\n\n## 0.6.0 (new)\n\nSee [a](shared.md), "
        "[b\nc](support.md#x-y),\n[d](../README.md), "
        "[e](https://example.com/x.md) and [f](#g).\n\n### More\n\nm\n\n"
        "## 0.6.0-rc.1\n\ncandidate\n\n## 0.5.0\n\nold\n")

    def notes(tag):
        return rules("notes", tag, "owner/repo", page)

    base = "https://github.com/owner/repo/blob/v0.6.0/"
    assert notes("v0.6.0").stdout == (
        "See [a]({0}docs/shared.md), [b\nc]({0}docs/support.md#x-y),\n"
        "[d]({0}README.md), [e](https://example.com/x.md) and "
        "[f]({0}docs/release-notes.md#g).\n\n### More\n\nm\n").format(base)
    assert notes("v0.6.0-rc.1").stdout == "candidate\n"
    assert "/v0.6.0-pre/docs/shared.md" in notes("v0.6.0-pre").stdout
    for tag in ("v0.6.1", "v0.6.00", "0.6.0"):
        assert notes(tag).returncode == 1, tag
    # Every link of the newest version leads to a file here.
    real = ROOT / "docs/release-notes.md"
    version = tomllib.loads(
        (ROOT / "Cargo.toml").read_text())["package"]["version"]
    text = rules("notes", "v" + version, "owner/repo", real).stdout
    assert text
    base = base.replace("v0.6.0", "v" + version)
    for link in re.findall(r"\]\(([^)]+)\)", text):
        assert link.startswith("https://"), link
        if link.startswith(base):
            path = link[len(base):].partition("#")[0]
            assert (ROOT / path).is_file(), link


def test_only_a_pushed_tag_can_publish():
    assert "if: github.event_name == 'push' && github.ref_type == 'tag'" \
        in job("publish")
    assert "needs: [build, install, attestation]" in job("publish")
    # Each right exists only in the job that uses it.
    for name, rights in (("build", ["attestations", "id-token"]),
                         ("install", []), ("attestation", []),
                         ("publish", ["contents"])):
        assert re.findall(r"^ +([\w-]+): write$", job(name), re.M) \
            == rights, name
    # Nothing from outside reaches a shell line as an expression.
    for line in WORKFLOW.splitlines():
        if "${{" in line:
            assert re.match(r" +(- )?[\w-]+: ", line) \
                and "run:" not in line, line


def test_users_are_told_to_check_the_tag():
    # A candidate from a branch is attested too: only the tag tells.
    assert "--source-ref $GITHUB_REF" in job("publish")
    found = 0
    for name in ("README.md", "docs/install.md",
                 "docs/portable-quickstart.md"):
        text = (ROOT / name).read_text().replace("\\\n", " ")
        for line in text.splitlines():
            if "gh attestation verify " in line and "--repo" in line:
                found += 1
                assert "--source-ref refs/tags/v" in line, (name, line)
    assert found >= 3


def test_the_candidate_check_looks_at_every_file(tmp_path):
    script = ROOT / "scripts/verify-candidate.sh"
    files = release(tmp_path / "dist")
    stub = tmp_path / "bin"
    log = tmp_path / "log"
    ask = 'echo "$@" >> %s' % log
    # Without the attestation that users get, nothing passes.
    assert with_stub(stub, "gh", ask, script, files, "o/r").returncode == 1
    (files / "memveil.attestation.json").write_text("{}")
    done = with_stub(stub, "gh", ask, script, files, "o/r")
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    for name in FILES:
        mine = [line for line in calls if "/%s " % name in line]
        assert len(mine) == 2, calls
        assert ["--bundle" in line for line in mine] == [False, True]
    done = with_stub(stub, "gh", 'case "$3" in *.spdx.json) exit 1;; esac',
                     script, files, "o/r")
    assert done.returncode == 1
    assert "FAIL memveil.spdx.json" in done.stdout


def test_the_install_matrix_reports_every_failure(tmp_path):
    files = release(tmp_path / "dist")
    stub = tmp_path / "bin"
    done = with_stub(stub, "podman", "exit 0", MATRIX, files)
    lines = done.stdout.splitlines()
    assert done.returncode == 0 and len(lines) == 18, done
    assert all(line.startswith("PASS ") for line in lines)
    (stub / "sleep").write_text("#!/bin/sh\n")
    (stub / "sleep").chmod(0o755)
    done = with_stub(stub, "podman",
                     'case "$*" in "pull "*fedora*) exit 1;; esac',
                     MATRIX, files)
    assert done.returncode == 1
    assert done.stdout.count("FAIL fedora:45 ") == 3
    assert done.stdout.count("PASS ") == 15
    done = with_stub(stub, "podman",
                     'case $1 in run) echo broken >&2; exit 3;; esac',
                     MATRIX, files)
    assert done.returncode == 1 and done.stdout.count("FAIL ") == 18
    old = release(tmp_path / "old", ["memveil_0.5.0-1_amd64.deb"])
    done = with_stub(stub, "podman", "exit 0", MATRIX, files, old)
    assert done.returncode == 1  # no RPM of the old release
    assert "PASS debian:13 memveil_0.5.0-1_amd64.deb -> " in done.stdout
    assert "FAIL fedora:45 upgrade-rpm want one file, found 0" in done.stdout
    (files / "memveil_0.6.0-1_amd64.deb").unlink()
    done = with_stub(stub, "podman", "exit 0", MATRIX, files)
    assert done.returncode == 1 and done.stdout.count("FAIL ") == 3


@pytest.mark.parametrize("report,doctor,want", (
    ("exit 0", "echo 'shared   works here'; exit 3", "PASS"),
    ("exit 1", "echo 'shared   works here'; exit 3", "FAIL"),
    ("exit 0", "exit 3", "FAIL"),
    ("exit 0", "echo 'shared   works here'; exit 4", "FAIL"),
    ("exit 0", "echo 'shared   works here'; touch \"${0%/*}/left\"", "FAIL")))
def test_the_install_matrix_sees_what_the_program_does(
        tmp_path, report, doctor, want):
    """The script of the container, run here with its paths moved."""
    files = tmp_path / "dist"
    (tmp_path / "top/bin").mkdir(parents=True)
    program = tmp_path / "top/bin/memveil"
    program.write_text(
        "#!/bin/sh\necho memveil-0.6.0\necho ' bounce_attempts = 30'\n"
        "case $1 in report) %s;; doctor) %s;; esac\n" % (report, doctor))
    program.chmod(0o755)
    files.mkdir()
    (files / STATIC).write_bytes(program.read_bytes())
    subprocess.run(["tar", "-czf", files / (STATIC + ".tar.gz"), "-C",
                    tmp_path, "top"], check=True)
    done = with_stub(tmp_path / "bin", "podman", """
test "$1" = run || exit 0
tmp=$(mktemp -d %s/run.XXXXXX)
script=$(printf '%%s' "${12}" | sed "s#/tmp#$tmp#g; s#/dist/#%s/#g")
exec sh -c "$script" sh "${14}" "${15}" "${16}"
""" % (tmp_path, files), MATRIX, files)
    for name in (STATIC, STATIC + ".tar.gz"):
        assert re.search(r"^%s debian:13 %s( |$)" % (want, re.escape(name)),
                         done.stdout, re.M), done
