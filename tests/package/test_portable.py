# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the portable ELF and package source-selection contracts."""

import hashlib
import importlib.util
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PACKAGER = ROOT / "scripts/package-portable.py"


class PortableGuideTests(unittest.TestCase):
    def load(self, name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_every_link_of_the_archive_resolves(self):
        packager = self.load("package_portable", PACKAGER)
        verifier = self.load("verify_portable", ROOT / "tests/package/verify_portable.py")
        with tempfile.TemporaryDirectory() as td:
            bundle = pathlib.Path(td)
            for name in packager.PAGE_TREES:
                shutil.copytree(ROOT / name, bundle / name)
            guide = (ROOT / "docs/portable-quickstart.md").read_text(encoding="utf-8")
            (bundle / "QUICKSTART.md").write_text(packager.root_guide(guide), encoding="utf-8")
            self.assertEqual(verifier.dead_links(bundle), [])
            # A dead link is found.
            (bundle / "QUICKSTART.md").write_text(guide, encoding="utf-8")
            self.assertIn("QUICKSTART.md -> install.md", verifier.dead_links(bundle))

    def test_guide_links_move_with_the_page(self):
        guide = self.load("package_portable", PACKAGER).root_guide
        for link, moved in (
            ("install.md", "docs/install.md"),
            ("profiles.md#a-b", "docs/profiles.md#a-b"),
            ("../examples/a/README.md", "examples/a/README.md"),
            ("#one-file", "#one-file"),
            ("https://example.org/a.md", "https://example.org/a.md"),
        ):
            with self.subTest(link=link):
                self.assertEqual(guide(f"[a\nb]({link})"), f"[a\nb]({moved})")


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
        roster = self.package.stage_tracked_tree(self.root, self.head, "examples", self.out)
        self.assertEqual(roster, {
            "README.md": hashlib.sha256(b"public example\n").hexdigest(),
            "nested/run.sh": hashlib.sha256(b"#!/bin/sh\nexit 0\n").hexdigest(),
        })
        files = sorted(str(p.relative_to(self.out)) for p in self.out.rglob("*") if p.is_file())
        self.assertEqual(files, ["README.md", "nested/run.sh"])
        self.assertEqual((self.out / "README.md").read_bytes(), b"public example\n")
        self.assertEqual((self.out / "nested/run.sh").stat().st_mode & 0o777, 0o755)

    def test_relocated_portable_toolchain_paths(self):
        repo = self.root
        home = self.root.parent / "home"
        cargo = self.root.parent / "cargo-store"
        rustup = self.root.parent / "rustup-store"
        env = {"HOME": str(home), "CARGO_HOME": str(cargo),
               "RUSTUP_HOME": str(rustup), "OTHER_CACHE": "/unrelated"}
        self.assertEqual(set(self.package.portable_toolchain_remaps(env, str(repo))), {
            f"--remap-path-prefix={cargo}=/build-cargo",
            f"--remap-path-prefix={rustup}=/build-rustup",
        })
        env.update(CARGO_HOME=str(home / ".cargo"), RUSTUP_HOME="rustup")
        self.assertEqual(self.package.portable_toolchain_remaps(env, str(repo)), [])

    def test_gnu_report_schema_pins_one_path(self):
        schemas = self.root / "schemas"
        (schemas / "elsewhere").mkdir(parents=True)
        name = "report-v0.4.0.schema.json"
        payload = b'{"value":"shipped schema"}\n'
        (schemas / name).write_bytes(payload)
        (schemas / "elsewhere" / name).write_bytes(b"nested duplicate\n")
        self.commit()
        rel, digest = self.package.stage_gnu_schema(self.root, self.head, self.out, name)
        self.assertEqual(rel, f"docs/schemas/{name}")
        self.assertEqual((self.out / rel).read_bytes(), payload)
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(list((self.out / "docs/schemas").iterdir()), [self.out / rel])
        export = self.root.parent / "export-bundle"
        self.assertEqual(self.package.stage_gnu_schema(self.root, "export", export, name),
                         (rel, digest))
        self.assertEqual((export / rel).read_bytes(), payload)

    def test_tracked_symlinks_are_refused(self):
        (self.root / "examples" / "alias.md").symlink_to("README.md")
        self.commit()
        with self.assertRaisesRegex(ValueError, "not a regular Git blob"):
            self.package.stage_tracked_tree(self.root, self.head, "examples", self.out)


if __name__ == "__main__":
    unittest.main()
