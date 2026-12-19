# SPDX-License-Identifier: GPL-3.0-or-later
"""Inert process-contract cases for the scoped ordinary storage workload."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "examples/ordinary-storage-io/run.sh"
FAKE = r'''
import json, os, sys
from pathlib import Path

name = Path(sys.argv[0]).name
args = sys.argv[1:]
if name == 'findmnt':
    print(os.environ.get('TEST_MOUNT', 'ext4 4242:4242'))
elif name == 'stat':
    target = Path(args[-1])
    record = target.stat()
    if args[1] == '%Hd:%Ld':
        if str(target) == os.environ.get('TEST_CAPTURE_PARENT'):
            print(os.environ.get('TEST_CAPTURE_DEV', '0:39'))
        else:
            print(os.environ.get('TEST_FILE_DEV', '4242:4242'))
    elif args[1] == '%s':
        print(record.st_size)
    elif args[1] == '%Hd:%Ld %i %s':
        print(os.environ.get('TEST_FILE_DEV', '4242:4242'), record.st_ino, record.st_size)
    else:
        sys.exit('unexpected stat format')
elif name == 'head':
    flags, count, sep, path = args
    if flags != '-c' or sep != '--' or path != '/proc/diskstats':
        sys.exit('unexpected bounded diskstats read')
    fixture = os.environ.get('TEST_DISKSTATS')
    if Path(os.environ['TEST_READ_FINISHED']).is_file():
        fixture = os.environ.get('TEST_DISKSTATS_AFTER', fixture)
    if fixture:
        with Path(fixture).open('rb') as f:
            sys.stdout.buffer.write(f.read(int(count)))
elif name == 'dd':
    with Path(os.environ['TEST_LOG']).open('a') as f:
        f.write(json.dumps(args)+'\n')
    outfile = next(arg[3:] for arg in args if arg.startswith('of='))
    if outfile != '/dev/null':
        with Path(outfile).open('xb') as f:
            f.truncate(64*1024*1024)
    elif os.environ.get('TEST_READ') == 'unsupported':
        sys.exit('direct file read unavailable')
    else:
        print(('63' if os.environ.get('TEST_READ') == 'short' else '64')
               + '+0 records out', file=sys.stderr)
        Path(os.environ['TEST_READ_FINISHED']).touch()
else:
    sys.exit('unexpected executable')
'''


class OrdinaryStorage(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        mock = self.root / "tools"
        mock.mkdir()
        common = mock / "fake"
        common.write_text(f"#!{sys.executable}\n{FAKE}")
        common.chmod(0o755)
        for name in ("findmnt", "stat", "head", "dd"):
            (mock / name).symlink_to(common)
        self.log = self.root / "dd.log"
        self.env = {
            **os.environ, "PATH": f"{mock}:{os.environ['PATH']}",
            "TEST_LOG": str(self.log), "TEST_READ_FINISHED": str(self.root / "read-finished"),
        }

    def invoke(self, *args, **changes):
        return subprocess.run(
            ["bash", str(SCRIPT), *map(str, args)], capture_output=True, text=True,
            env={**self.env, **changes}, check=False,
        )

    def calls(self):
        return [json.loads(row) for row in self.log.read_text().splitlines()] if self.log.exists() else []

    def prepare(self):
        result = self.invoke("prepare", self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        directory = Path(result.stdout.strip())
        self.assertEqual(directory.parent, self.root)
        return directory

    def test_prepare_limits_and_success_does_not_claim_device_activity(self):
        directory = self.prepare()
        self.assertEqual((directory / "input.bin").stat().st_size, 64*1024*1024)
        self.assertTrue((directory / "prepared").is_file())
        out = self.invoke("read", directory)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("64 MiB direct read", out.stdout)
        self.assertIn("block counters unavailable", out.stdout)
        self.assertIn("does not establish DMA", out.stdout)
        created, read = self.calls()
        self.assertIn("count=64", created)
        self.assertIn("conv=excl,fdatasync", created)
        self.assertIn("iflag=direct,fullblock", read)
        self.assertIn("of=/dev/null", read)
        self.assertIn("count=64", read)

    def test_virtual_btrfs_device_requires_verified_block_source(self):
        out = self.invoke("prepare", self.root, TEST_MOUNT="btrfs 0:36", TEST_FILE_DEV="0:36")
        self.assertEqual(out.returncode, 3)
        self.assertIn("Btrfs backing device", out.stderr)
        self.assertEqual(self.calls(), [])

    def test_memory_filesystem_and_device_mismatch_refuse_before_write(self):
        out = self.invoke("prepare", self.root, TEST_MOUNT="tmpfs 0:39")
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("block-backed mount", out.stderr)
        out = self.invoke("prepare", self.root, TEST_FILE_DEV="8:2")
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("mounted device does not match", out.stderr)
        self.assertEqual(self.calls(), [])

    def test_preflight_separate_parent_reports_metadata_without_workload(self):
        directory = self.prepare()
        capture = self.root / "capture parent"
        capture.mkdir()
        entries = sorted(directory.iterdir())
        out = self.invoke("preflight", directory, capture,
                          TEST_CAPTURE_PARENT=str(capture))
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.splitlines(), [
            "workload_mount_device=4242:4242",
            "capture_parent_device=0:39",
            "mounted_block_counters=unavailable",
        ])
        self.assertEqual(list(capture.iterdir()), [])
        self.assertEqual(sorted(directory.iterdir()), entries)
        self.assertEqual(len(self.calls()), 1)

    def test_preflight_refuses_shared_device_even_in_another_directory(self):
        directory = self.prepare()
        capture = self.root / "unrelated name"
        capture.mkdir()
        out = self.invoke("preflight", directory, capture)
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("capture parent and workload share mounted device 4242:4242", out.stderr)
        self.assertEqual(out.stdout, "")
        self.assertEqual(list(capture.iterdir()), [])
        self.assertEqual(len(self.calls()), 1)

    def test_preflight_requires_existing_parent_and_identified_device(self):
        directory = self.prepare()
        capture = self.root / "new capture parent"
        out = self.invoke("preflight", directory, capture)
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertFalse(capture.exists())
        self.assertIn("owned by this user", out.stderr)
        capture.mkdir()
        out = self.invoke("preflight", directory, capture,
                          TEST_CAPTURE_PARENT=str(capture), TEST_CAPTURE_DEV="unknown")
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("could not identify capture parent device", out.stderr)
        self.assertEqual(len(self.calls()), 1)

    def test_preflight_refuses_invalid_fixture_without_reading_it(self):
        directory = self.prepare()
        capture = self.root / "capture parent"
        capture.mkdir()
        (directory / "prepared").write_text("wrong fixture")
        out = self.invoke("preflight", directory, capture,
                          TEST_CAPTURE_PARENT=str(capture))
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("changed mount, identity or size", out.stderr)
        self.assertEqual(out.stdout, "")
        self.assertEqual(len(self.calls()), 1)

    def test_replaced_fixture_is_not_read(self):
        directory = self.prepare()
        unrelated = self.root / "unrelated.txt"
        unrelated.write_text("unchanged")
        (directory / "input.bin").unlink()
        (directory / "input.bin").symlink_to(unrelated)
        out = self.invoke("read", directory)
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertEqual(unrelated.read_text(), "unchanged")

    def test_same_size_replacement_fails_prepared_identity_check(self):
        directory = self.prepare()
        replacement = directory / "replacement"
        with replacement.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        replacement.replace(directory / "input.bin")
        out = self.invoke("read", directory)
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("changed mount, identity or size", out.stderr)
        self.assertEqual(len(self.calls()), 1)

    def test_marker_read_is_bounded_before_workload(self):
        directory = self.prepare()
        (directory / "prepared").write_text("x" * 129)
        out = self.invoke("read", directory)
        self.assertEqual(out.returncode, 3, out.stderr)
        self.assertIn("storage-workload receipt", out.stderr)
        self.assertEqual(len(self.calls()), 1)

    def diskstats(self, rows, name="diskstats"):
        path = self.root / name
        path.write_text(rows)
        return str(path)

    def test_proc_counters_recover_exact_owned_mount_and_preserve_u64(self):
        directory = self.prepare()
        capture = self.root / "capture parent"
        capture.mkdir()
        fixture = self.diskstats(
            "4242 42420 irrelevant 99 0 98 0 0 0 0 0 0 0 0\n"
            "4242 4242 never-print-name 18446744073709551615 0 0 0 0 0 0 0 0 0 0\n"
        )
        preflight = self.invoke("preflight", directory, capture,
                                TEST_CAPTURE_PARENT=str(capture), TEST_DISKSTATS=fixture)
        self.assertEqual(preflight.returncode, 0, preflight.stderr)
        self.assertEqual(preflight.stdout.splitlines()[-1], "mounted_block_counters=available")
        self.assertEqual(len(self.calls()), 1)
        result = self.invoke("read", directory, TEST_DISKSTATS=fixture)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("before reads=18446744073709551615 sectors=0 source=proc-diskstats", result.stdout)
        self.assertIn("after reads=18446744073709551615 sectors=0 source=proc-diskstats", result.stdout)
        self.assertIn("not attributed", result.stdout)
        self.assertNotIn("never-print-name", result.stdout)
        self.assertNotIn("irrelevant", result.stdout)

    def test_retains_observed_before_when_after_is_unavailable(self):
        directory = self.prepare()
        result = self.invoke(
            "read", directory,
            TEST_DISKSTATS=self.diskstats("4242 4242 hidden 0 0 0 0 0 0 0 0 0 0 0\n"),
            TEST_DISKSTATS_AFTER=self.diskstats("", "diskstats-after"),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("before reads=0 sectors=0 source=proc-diskstats; after unavailable", result.stdout)

    def test_proc_counters_refuse_ambiguous_malformed_and_oversized_input(self):
        directory = self.prepare()
        selected = "4242 4242 hidden 1 0 2 0 0 0 0 0 0 0 0\n"
        valid = self.diskstats(selected, "valid-diskstats")
        rows = {
            "duplicate": selected + selected,
            "short": "4242 4242 hidden 1 0 2\n",
            "overflow": selected.replace(" 1 ", " 18446744073709551616 "),
            "nondecimal": selected.replace(" 1 ", " NaN "),
            "budget": selected + "9999 1 ignored 0 0 0 0 0 0 0 0 0 0 0\n" * 8000,
        }
        for name, row in rows.items():
            with self.subTest(name=name):
                (self.root / "read-finished").unlink(missing_ok=True)
                result = self.invoke("read", directory, TEST_DISKSTATS=self.diskstats(row),
                                     TEST_DISKSTATS_AFTER=valid)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("before unavailable; after reads=1 sectors=2 source=proc-diskstats",
                              result.stdout)
                self.assertNotIn("ignored", result.stdout)

    def test_no_buffered_fallback_and_short_direct_read_refused(self):
        for failure in ("unsupported", "short"):
            with self.subTest(failure=failure):
                directory = self.prepare()
                before = len(self.calls())
                out = self.invoke("read", directory, TEST_READ=failure)
                self.assertEqual(out.returncode, 3, out.stderr)
                self.assertTrue("direct read" in out.stderr)
                self.assertEqual(len(self.calls()), before+1)
                self.assertNotIn("64 MiB direct read", out.stdout)
                self.assertIn("iflag=direct,fullblock", self.calls()[-1])


if __name__ == "__main__":
    unittest.main()
