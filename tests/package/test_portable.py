# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the portable validator against real, independently linked ELF files."""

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


if __name__ == "__main__":
    unittest.main()
