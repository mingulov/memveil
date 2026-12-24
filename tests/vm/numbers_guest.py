#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest half of tools/vm-numbers: make known traffic, record, count.

Runs as root in a throwaway virtme-ng guest. Loads the two DMA test
modules while the finished program records, and lets the kernel's own
trace histograms count the same calls. It judges nothing: every file
goes to the export directory and the host compares them. A step that
fails is named in failed.txt.
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

TRACE = Path("/sys/kernel/tracing")
EVENT = "mvnumbers/bounce"
# Arguments of swiotlb_bounce(dev, tlb_addr, size, dir, ...).
KPROBE = "p:%s swiotlb_bounce len=$arg3:u64 dir=$arg4:u32\n" % EVENT
HISTS = {
    "attempts": (TRACE / "events/swiotlb/swiotlb_bounced",
                 "hist:keys=dev_name:vals=size"),
    "copies": (TRACE / "events" / EVENT, "hist:keys=dir:vals=len"),
}
CHANNELS = "attempt-trace,mapping-lifecycle,copy-actual,dma-paths"
OPS = 64
READY_S = 600
STOP_S = 600


def run(args, log):
    """Run one command; its output and exit code go to files."""
    with open(log, "w") as out, open(log + ".err", "w") as err:
        code = subprocess.run(args, stdin=subprocess.DEVNULL,
                              stdout=out, stderr=err).returncode
    Path(log + ".exit").write_text("%d\n" % code)
    return code


def wait_ready(proc, log):
    end = time.monotonic() + READY_S
    while time.monotonic() < end:
        if "ready session=" in Path(log).read_text():
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.1)
    return False


def load(module, *params):
    name = Path(module).stem
    for args in (["insmod", module, *params], ["rmmod", name]):
        proc = subprocess.run(args, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError("%s of %s: %s" % (
                args[0], name, proc.stderr.strip()
                or "exit %d" % proc.returncode))


def main(argv):
    try:
        return measure(argv)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        Path(argv[2], "failed.txt").write_text("%s\n" % exc)
        raise


def measure(argv):
    program, modules, out, duration = argv
    work = Path("/tmp/numbers")
    work.mkdir(mode=0o700)
    steps = open(os.path.join(out, "steps.txt"), "w", buffering=1)
    start = time.monotonic()

    def step(name):
        steps.write("%.1f %s\n" % (time.monotonic() - start, name))

    Path(out, "release.txt").write_text(os.uname().release + "\n")
    if not (TRACE / "kprobe_events").exists():
        subprocess.run(["mount", "-t", "tracefs", "tracefs", str(TRACE)],
                       check=True)
    if not os.path.ismount("/sys/fs/bpf"):
        # Copies get their mapping through a bpffs link.
        subprocess.run(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"],
                       check=True)
    # Device discovery after the start of the guest also copies.
    subprocess.run(["udevadm", "settle", "--timeout=60"], check=False)
    # The kernel polls an emulated DVD drive, and each poll bounces.
    for drive in Path("/sys/block").glob("sr*"):
        (drive / "device/delete").write_text("1\n")
    (TRACE / "kprobe_events").write_text(KPROBE)
    for event, trigger in HISTS.values():
        (event / "trigger").write_text(trigger + "\n")
        (event / "enable").write_text("1\n")
    step("counters on")

    log = os.path.join(out, "record.log")
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", str(work / "capture"),
             "--duration", duration, "--capability", CHANNELS],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if not wait_ready(proc, log):
            # The program's own failure: the host must judge it.
            Path(log + ".exit").write_text(
                "not ready, exit code %s\n" % proc.poll())
            Path(out, "done.txt").write_text("done\n")
            return 0
        step("recording ready")
        for event, trigger in HISTS.values():
            # Opening it to truncate would remove the trigger.
            with open(event / "trigger", "a") as handle:
                handle.write(trigger + ":clear\n")
        load(os.path.join(modules, "memveil_dma_oracle.ko"),
             "mv_oracle_arm=1", "mv_oracle_ops=%d" % OPS)
        load(os.path.join(modules, "memveil_sg_oracle.ko"),
             "mv_sg_oracle_arm=1")
        Path(out, "traffic.txt").write_text(
            "inside\n" if proc.poll() is None else "late\n")
        step("traffic done")
        code = proc.wait(timeout=STOP_S)
        # At the end: other devices that bounced meanwhile are recorded too.
        for name, (event, _) in HISTS.items():
            text = (event / "hist").read_text()
            Path(out, name + ".hist").write_text(text)
        shutil.copy(TRACE / "kprobe_profile",
                    os.path.join(out, "kprobe_profile.txt"))
    Path(log + ".exit").write_text("%d\n" % code)
    step("recording done")
    run(["dmesg"], os.path.join(out, "dmesg.txt"))
    run([program, "report", "--format", "json", str(work / "capture")],
        os.path.join(out, "report.json"))
    step("report done")
    run([program, "shared", "--duration", "1", "--output",
         str(work / "shared")], os.path.join(out, "shared.txt"))
    step("shared done")
    shutil.copytree(work / "capture", os.path.join(out, "capture"))
    subprocess.run(["chmod", "-R", "a+rX", out], check=True)
    Path(out, "done.txt").write_text("done\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
