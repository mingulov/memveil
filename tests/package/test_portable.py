# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the portable ELF and package source-selection contracts."""

import importlib.util

import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGER = ROOT / "scripts/package-portable.py"


class PortableElfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.tmp = pathlib.Path(td.name)
        source = cls.tmp / "main.c"
        source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        # Glibc startup objects may require x86-64-v2 even when the source
        # does not. Use a freestanding Linux exit stub to test exactly the
        # requested CPU level, independently of the distro's libc.
        start = cls.tmp / "start.S"
        start.write_text(
            '.text\n.globl _start\n_start:\n  mov $60, %eax\n  xor %edi, %edi\n  syscall\n'
            '.section .note.GNU-stack,"",@progbits\n',
            encoding="utf-8",
        )
        variants = {
            "static": ["-nostdlib", "-static", start],
            "static-pie": ["-nostdlib", "-static-pie", start],
            "dynamic": [source],
            "v2": ["-nostdlib", "-static", "-Wl,-z,x86-64-v2", start],
            "v3": ["-nostdlib", "-static", "-Wl,-z,x86-64-v3", start],
            "library": ["-shared", "-fPIC", "-nostdlib", source],
        }
        for name, flags in variants.items():
            subprocess.run(["cc", "-fuse-ld=bfd", *flags, "-o", cls.tmp / name], check=True)
        (cls.tmp / "junk").write_bytes(b"not an ELF\n")

    def validate(self, name):
        return subprocess.run(
            [sys.executable, PACKAGER, "--check-elf", self.tmp / name],
            text=True,
            capture_output=True,
        )

    def test_static_executable_and_static_pie(self):
        for name in ("static", "static-pie"):
            with self.subTest(name=name):
                result = self.validate(name)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_dynamic_or_v3(self):
        for name, reason in (("dynamic", "PT_INTERP"), ("v2", "x86-64-v2"), ("v3", "x86-64-v3")):
            with self.subTest(name=name):
                result = self.validate(name)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

    def test_refuses_other_input(self):
        for name in ("library", "junk"):
            with self.subTest(name=name):
                result = self.validate(name)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not a Linux x86-64 executable", result.stderr)


class TrackedPackageTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name) / "source"
        self.root.mkdir()
        self.out = self.root.parent / "bundle"
        self.git("init", "-q")
        (self.root / ".gitignore").write_text("*.local.md\n", encoding="utf-8")
        (self.root / "examples" / "nested").mkdir(parents=True)
        (self.root / "examples" / "README.md").write_bytes(b"public example\n")
        command = self.root / "examples" / "nested" / "run.sh"
        command.write_bytes(b"#!/bin/sh\nexit 0\n")
        command.chmod(0o755)
        self.commit()
        spec = importlib.util.spec_from_file_location("package_portable", PACKAGER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.package = module.bundle_tools()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", self.root, "-c", "commit.gpgsign=false", "-c",
             "core.hooksPath=/dev/null", "-c", "user.name=Packaging Test", "-c",
             "user.email=packaging-test@example.invalid", *args], text=True,
        ).strip()

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "Package source fixture")
        self.head = self.git("rev-parse", "HEAD")

    def test_only_tracked_package_files_are_included(self):
        (self.root / "examples" / "notes.local.md").write_bytes(b"Local build note\n")
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.package.stage_tracked_tree(self.root, self.head, "examples", self.out)
        files = sorted(str(p.relative_to(self.out)) for p in self.out.rglob("*") if p.is_file())
        self.assertEqual(files, ["README.md", "nested/run.sh"])
        self.assertEqual((self.out / "README.md").read_bytes(), b"public example\n")
        self.assertEqual((self.out / "nested/run.sh").stat().st_mode & 0o777, 0o755)

    def test_tracked_symlinks_are_refused(self):
        (self.root / "examples" / "alias.md").symlink_to("README.md")
        self.commit()
        with self.assertRaisesRegex(ValueError, "not a regular Git blob"):
            self.package.stage_tracked_tree(self.root, self.head, "examples", self.out)


if __name__ == "__main__":
    unittest.main()
