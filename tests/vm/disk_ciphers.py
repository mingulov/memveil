#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check what `memveil shared` says about disks in a throwaway VM.

Run by hand: python3 tests/vm/disk_ciphers.py [--memveil PATH]
[--kernel IMAGE] [--force-9p]. Boots a kernel with virtme-ng and makes
simulated SCSI disks inside that VM only: LUKS2 with a null cipher, LUKS2
with AES, the same with integrity, a linear mapping under a LUKS2 name, and
dm-crypt with a known key. The witnesses are a known text searched on the
disk below and `dmsetup measure`. Needs vng, cryptsetup, dmsetup and /dev/kvm.

Exit 0 when every check passes, 1 when one fails, 2 on bad usage.
"""

import argparse
import fcntl
import json
import mmap
import os
import shlex
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path("/tmp/disk-ciphers")
MARKER = b"DISK-CIPHERS-KNOWN-TEXT-7301"
KEY = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f"
PASS = "ALL CHECKS PASSED"
FAILED = []


def run(*cmd, **kw):
    done = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if done.returncode:
        raise SystemExit("%s: %s" % (" ".join(cmd), done.stderr.strip()))
    return done.stdout


def check(what, ok):
    print("%s  %s" % ("ok  " if ok else "FAIL", what), flush=True)
    if not ok:
        FAILED.append(what)


def disks(count):
    """Names of the simulated disks, once all of them are there."""
    run("modprobe", "scsi_debug", "dev_size_mb=64",
        "add_host=%d" % count, "per_host_store=1")
    for _ in range(100):
        found = [path.parent.parent.name
                 for path in Path("/sys/block").glob("*/device/model")
                 if path.read_text().strip() == "scsi_debug"]
        if len(found) == count:
            return sorted(found)
        time.sleep(0.1)
    raise SystemExit("no simulated disks")


def on_disk(name):
    """Whether the known text is on the disk itself, past any cache."""
    size = 1 << 20
    page = mmap.mmap(-1, size)
    fd = os.open("/dev/" + name, os.O_RDONLY | os.O_DIRECT)
    try:
        tail = b""
        while got := os.readv(fd, [page]):
            data = tail + page[:got]
            if MARKER in data:
                return True
            tail = data[-len(MARKER):]
        return False
    finally:
        os.close(fd)


def status_reply(mapping):
    """The raw reply to the query that the program sends."""
    size = 16 << 10
    numbers = Path("/sys/block/%s/dev" % mapping).read_text()
    major, minor = map(int, numbers.split(":"))
    reply = bytearray(size)
    struct.pack_into("=7I", reply, 0, 4, 0, 0, size, 312, 0, 0)
    struct.pack_into("=I", reply, 28, 1 << 19)
    struct.pack_into("=Q", reply, 40, minor & 0xff | major << 8
                     | (minor & ~0xff) << 12)
    with open("/dev/mapper/control", "rb") as control:
        fcntl.ioctl(control, 0xc138fd0c, reply)
    return bytes(reply)


def screen(memveil, name, as_nobody=False):
    """Text and JSON facts of one short recording."""
    out = []
    for form in ("text", "json"):
        where = "/tmp/disk-ciphers-%s-%s" % (name, form)
        cmd = [memveil, "shared", "--duration", "1", "--output", where]
        cmd += ["--format", "json"] if form == "json" else []
        if as_nobody:
            cmd = ["setpriv", "--reuid=65534", "--regid=65534",
                   "--clear-groups", "--", *cmd]
        out.append(run(*cmd, cwd="/"))
    text, last = out[0], out[1].strip().splitlines()[-1]
    print("--- %s\n%s---" % (name, text), flush=True)
    return text, json.loads(last)["facts"]


def reasons(facts):
    """Reason by device; the swap area shares its device with nobody."""
    return {fact["values"]["device"]: (fact["status"], fact["reason"])
            for fact in facts if fact["id"] == "disk"}


def guest(memveil):
    WORK.mkdir()
    # Where every user can read it; one file is the whole program.
    memveil = shutil.copy(memveil, WORK / "memveil")
    secret = WORK / "passphrase"
    secret.write_text("test-pass")
    luks = ["--batch-mode", "--type", "luks2", "--pbkdf", "pbkdf2",
            "--pbkdf-force-iterations", "1000", "--key-file", str(secret)]
    null = ["--cipher", "cipher_null-ecb", "--key-size", "256"]
    below = dict(zip(("null", "aes", "sealed", "linear", "key", "swap"),
                     disks(6)))
    for name, extra in (("null", null), ("aes", []),
                        ("sealed", ["--integrity", "hmac-sha256"]),
                        ("swap", null)):
        disk = "/dev/" + below[name]
        run("cryptsetup", "luksFormat", *luks, *extra, disk)
        run("cryptsetup", "open", "--key-file", str(secret), disk,
            "dc-" + name)
    sectors = run("blockdev", "--getsz", "/dev/" + below["key"]).strip()
    # What cryptsetup makes for a drive that encrypts itself.
    run("dmsetup", "create", "dc-linear", "--uuid", "CRYPT-LUKS2-dc-linear",
        "--table", "0 %s linear /dev/%s 0" % (sectors, below["linear"]))
    run("dmsetup", "create", "dc-key", "--uuid", "CRYPT-PLAIN-dc-key",
        "--table", "0 %s crypt aes-xts-plain64 %s 0 /dev/%s 0"
        % (sectors, KEY, below["key"]))
    layer = {}
    for name in below:
        for _ in range(100):
            if os.path.exists("/dev/mapper/dc-" + name):
                break
            time.sleep(0.1)
        layer[name] = os.path.basename(
            os.path.realpath("/dev/mapper/dc-" + name))
        if name == "swap":
            run("mkswap", "/dev/" + layer[name])
            run("swapon", "/dev/" + layer[name])
            continue
        run("mkfs.ext4", "-q", "/dev/" + layer[name])
        (WORK / name).mkdir()
        run("mount", "/dev/" + layer[name], str(WORK / name))
        (WORK / name / "file").write_bytes(MARKER * 200)
    os.sync()

    want = {"null": ("known", "null-cipher"), "aes": ("known", "dm-crypt"),
            "sealed": ("known", "dm-crypt"),
            "linear": ("known", "no-dm-crypt"), "key": ("known", "dm-crypt"),
            "swap": ("known", "null-cipher")}
    text, facts = screen(memveil, "root")
    got = reasons(facts)
    for name, expected in want.items():
        check("%s is %s" % (name, expected[1]),
              got.get(layer[name]) == expected)
        if name != "swap":
            plain = expected[1] != "dm-crypt"
            check("the known text is %son the disk below %s"
                  % ("" if plain else "not ", name),
                  on_disk(below[name]) == plain)
    check("the screen counts three open volumes",
          "3 not encrypted by dm-crypt" in text)

    for name in ("null", "aes", "sealed", "key"):
        said = run("dmsetup", "measure", "dc-" + name)
        check("dmsetup measure agrees on %s" % name,
              ("cipher_null" in said) == (name == "null")
              and "cipher_string=" in said)
    check("dmsetup measure shows no dm-crypt target for linear",
          "target_name=linear" in run("dmsetup", "measure", "dc-linear"))

    reply = status_reply(layer["key"])
    check("the reply names the cipher", b"cipher_string=aes-xts" in reply)
    check("the key is not in the reply", bytes.fromhex(KEY) not in reply
          and KEY.encode() not in reply.lower())
    check("control: the table form shows the key",
          KEY in run("dmsetup", "table", "--showkeys", "dc-key"))

    root = run("findmnt", "-no", "FSTYPE", "/").split()[-1]
    served = [fact["values"] for fact in facts if fact["id"] == "not-disk"]
    print("root filesystem: %s" % root)
    if root in ("virtiofs", "9p"):
        check("the root filesystem is named as served by the host",
              {"use": "root", "filesystem": root} in served
              and "root (%s)" % root in text)
    else:
        check("an overlay is not listed", root not in text)

    text, facts = screen(memveil, "nobody", as_nobody=True)
    got = reasons(facts)
    for name in ("null", "aes", "sealed", "key"):
        check("%s is not read without root" % name,
              got.get(layer[name]) == ("unknown", "cipher-not-read"))
    check("the screen says what is missing",
          "needs root to read its cipher" in text)
    for name in below:
        stored = [path for path in Path("/tmp").glob("disk-ciphers-*/*")
                  if ("dc-" + name).encode() in path.read_bytes()]
        check("no recording holds the mapping name of %s" % name, not stored)
    print("%d failed: %s" % (len(FAILED), FAILED) if FAILED else PASS)
    return 1 if FAILED else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--memveil", default=str(ROOT / "target/release/memveil"))
    ap.add_argument("--kernel", help="kernel image (default: the running one)")
    ap.add_argument("--vng", default="vng", help="virtme-ng launcher")
    ap.add_argument("--force-9p", action="store_true",
                    help="serve the root filesystem over 9p")
    ap.add_argument("--in-guest", action="store_true",
                    help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    memveil = os.path.abspath(args.memveil)
    if args.in_guest:
        # Never on a machine with disks of its own.
        if "virtme" not in Path("/proc/cmdline").read_text():
            raise SystemExit("--in-guest runs only in a virtme-ng VM")
        return guest(memveil)
    cmd = [args.vng, "-r", *([args.kernel] if args.kernel else []),
           "--disable-microvm", "--memory", "2G", "--user", "root",
           *(["--force-9p"] if args.force_9p else []), "--",
           shlex.join(["python3", str(Path(__file__).resolve()),
                       "--in-guest", "--memveil", memveil])]
    done = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=900)
    print(done.stdout + done.stderr, end="")
    return 0 if done.returncode == 0 and PASS in done.stdout else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
