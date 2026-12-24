#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The pinned kernels of kernels.lock.json: download and check by hash."""

import fcntl
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

DOWNLOAD_TRIES = 3
DOWNLOAD_PAUSE = 10
DOWNLOAD_LIMIT = 900
LOCK = Path(__file__).resolve().with_name("kernels.lock.json")


class HostError(ValueError):
    """A kernel or a package cannot be had on this machine."""


def lock_rows(ids, load=False):
    """Rows of the lock file by id; load_only ones only for a load."""
    lock = json.loads(LOCK.read_text())
    rows = {row["id"]: row for row in lock["kernels"]
            + (lock["load_only"] if load else [])}
    for ident in ids:
        if ident not in rows:
            raise SystemExit("no kernel %r in %s" % (ident, LOCK.name))
    return [rows[ident] for ident in ids]


def newest_row():
    """The mainline row with the highest version."""
    return max(json.loads(LOCK.read_text())["kernels"],
               key=lambda row: [int(part) for part in row["id"].split(".")])


def cache_base(row):
    """Where vng keeps the kernel of a row."""
    return Path.home() / ".cache/virtme-ng" / row["source"][
        "vng_version"] / "amd64"


def packages():
    """The directory for downloaded packages."""
    home = os.environ.get("MV_KCACHE") or Path.home() / ".cache/memveil-kernels"
    path = Path(home, "_debs")
    path.mkdir(parents=True, exist_ok=True)
    return path


def image(row):
    """The kernel image of a row, booted by path."""
    return str(cache_base(row) / "boot" / ("vmlinuz-" + row["release"]))


def sha_file(path):
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def modules_sha(root):
    """One hash over the modules, links included.

    Without the files that depmod writes anew when a guest starts.
    """
    shipped = {"modules.builtin", "modules.builtin.modinfo", "modules.order"}
    lines = []
    for path in sorted(Path(root).rglob("*")):
        rel = path.relative_to(root)
        if (len(rel.parts) == 1 and rel.name.startswith("modules.")
                and rel.name not in shipped):
            continue
        if path.is_symlink():
            lines.append("symlink:%s  %s\n" % (os.readlink(path), rel))
        elif path.is_file():
            lines.append("%s  %s\n" % (sha_file(path), rel))
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def fault(row):
    """What is wrong with the cached kernel of a row, or None."""
    base, source = cache_base(row), row["source"]
    if not os.path.isfile(image(row)):
        return "no %s" % image(row)
    if sha_file(image(row)) != source["vmlinuz_sha256"]:
        return "%s has another hash than the lock file" % image(row)
    for lib in ("lib", "usr/lib"):
        modules = base / lib / "modules" / row["release"]
        if modules.is_dir():
            if modules_sha(modules) == source["modules_manifest_sha256"]:
                return None
            return "%s has another hash than the lock file" % modules
    return "no modules in %s" % base


def fetch_package(url, sha, dest, tries=5):
    """Download one pinned package, or take the one that is there."""
    if os.path.isfile(dest) and sha_file(dest) == sha:
        return
    done = subprocess.run(
        ["curl", "-sSfL", "--retry", str(tries - 1), "--retry-all-errors",
         "--connect-timeout", "30", "--speed-limit", "50000",
         "--speed-time", "60", "-o", dest, url],
        stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=1200)
    if done.returncode != 0:
        raise HostError("download of %s: %s" % (url, done.stderr.strip()))
    if sha_file(dest) != sha:
        os.unlink(dest)
        raise HostError("%s has another hash than the lock file" % url)


def drop_partial_download(base):
    """Drop the whole download of this version before the next try: vng
    takes a file that exists for a complete one."""
    for path in (*Path(base).glob("*.deb"), *Path(base).glob("boot/vmlinuz*")):
        path.unlink()


def ensure_row(vng, row):
    """Download the kernel of a row if needed, check its hashes, and
    return the verified kernel image path (booted by path, so vng
    never resolves the version tag again)."""
    base = cache_base(row)
    base.parent.mkdir(parents=True, exist_ok=True)
    # Two runs must not delete each other's files.
    with open(str(base) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return fetch_row(vng, row)


def fetch_row(vng, row):
    """ensure_row under the lock of the version."""
    why = fault(row)
    deadline = time.monotonic() + DOWNLOAD_LIMIT
    for attempt in range(1, DOWNLOAD_TRIES + 1):
        if why is None:
            break
        if attempt > 1:
            print("%s: download try %d failed: %s"
                  % (row["id"], attempt - 1, why), flush=True)
            time.sleep(DOWNLOAD_PAUSE * (attempt - 1))
            drop_partial_download(cache_base(row))
        subprocess.run([vng, "--run", row["source"]["vng_version"],
                        "--dry-run"],
                       capture_output=True, text=True,
                       stdin=subprocess.DEVNULL, timeout=max(
                           1, deadline - time.monotonic()))
        why = fault(row)
    if why is not None:
        raise RuntimeError(why)
    return image(row)
