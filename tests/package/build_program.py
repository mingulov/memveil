#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the static program as a release does, into the target directory.

build_program.py TARGET_DIR. The tests of the packages take it from there,
and so do the Python tests, with the helper that seals changed recordings.
"""
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "package_tarball", ROOT / "scripts/package-tarball.py")
tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tools)
for name in ("memveil", "memveil-seal"):
    print(tools.build_release_binary(str(ROOT), sys.argv[1], name))
