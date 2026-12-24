# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared dev-bundle lookup for the packaging runtime suites."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def dev_tarball():
    """Dev bundle tarball: named, else the newest built one.

    MV_BUNDLE_TARBALL wins when set (an explicit tarball
    override); otherwise the newest tarball the packaging
    suites built. Fails closed with the remedy when
    neither exists.
    """
    named = os.environ.get("MV_BUNDLE_TARBALL", "")
    if named:
        assert os.path.isfile(named), \
            "MV_BUNDLE_TARBALL is not a file: %s" % named
        return Path(named)
    haystack = ROOT / "target" / "package-test" / "tarball"
    found = sorted(haystack.glob("memveil-*.tar.gz"),
                   key=lambda path: path.stat().st_mtime) \
        if haystack.is_dir() else []
    assert found, \
        "no dev bundle tarball: run cargo test --locked " \
        "-p memveil-package-tests first"
    return found[-1]
