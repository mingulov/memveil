#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stdout-error checks: blocked/closed stdout must fail loudly.

Drives the built memveil binary with stdout to /dev/full: every
verb that renders to stdout must exit 1 with a stderr reason
instead of reporting success for bytes nobody received. Also
covers closed-stdout (EPIPE-style) delivery.
"""

import fcntl
import os
import subprocess
import time
from pathlib import Path

TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(TESTS)
from support.program import PROGRAM
BIN = PROGRAM
ATTEMPTS = os.path.join(REPO, "tests", "fixtures", "attempts")


def check(name, cond, detail=""):
    assert cond, "%s %s" % (name, detail)


def full(argv):
    with open("/dev/full", "wb") as sink:
        return subprocess.run([BIN] + argv, stdout=sink,
                              stderr=subprocess.PIPE)


def test_output_that_nobody_receives_is_an_error():
    p = full(["report", ATTEMPTS])
    check("report-full", p.returncode == 1, "exit %d" % p.returncode)
    check("report-full-stderr", p.stderr != b"")

    p = full(["report", "--format", "json", ATTEMPTS])
    check("report-json-full", p.returncode == 1,
          "exit %d" % p.returncode)

    p = full(["activity", ATTEMPTS])
    check("activity-full", p.returncode == 1, "exit %d" % p.returncode)
    check("activity-full-stderr", p.stderr != b"")

    p = full(["doctor"])
    check("doctor-full", p.returncode == 1, "exit %d" % p.returncode)

    p = full(["version"])
    check("version-full", p.returncode == 1, "exit %d" % p.returncode)

    p = full(["help"])
    check("help-full", p.returncode == 1, "exit %d" % p.returncode)

    r, w = os.pipe()
    os.close(r)
    child = subprocess.Popen([BIN, "report", ATTEMPTS], stdout=w,
                             stderr=subprocess.PIPE)
    os.close(w)
    _, err = child.communicate()
    # SIGPIPE is ignored; checked delivery reports the output error.
    check("report-closed-pipe", child.returncode == 1 and b"cannot write stdout" in err,
          "exit %d" % child.returncode)


def test_a_blocked_report_ends_when_its_reader_goes():
    read_fd, write_fd = os.pipe2(os.O_NONBLOCK)
    child = None
    try:
        while True:
            try:
                os.write(write_fd, b'x' * 4096)
            except BlockingIOError:
                break
        fcntl.fcntl(write_fd, fcntl.F_SETFL, 0)
        child = subprocess.Popen([BIN, 'report', '--format', 'json', ATTEMPTS],
                                 stdout=write_fd, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 120
        while 'pipe_write' not in Path('/proc/%d/wchan' % child.pid).read_text():
            assert child.poll() is None and time.monotonic() < deadline
            time.sleep(0.01)
        os.close(read_fd)
        read_fd = -1
        _, err = child.communicate(timeout=120)
        assert child.returncode == 1
        assert b'cannot write stdout' in err
    finally:
        if read_fd >= 0:
            os.close(read_fd)
        os.close(write_fd)
        if child is not None and child.poll() is None:
            child.kill()
            child.communicate(timeout=120)
