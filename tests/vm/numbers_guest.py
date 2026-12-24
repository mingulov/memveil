#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest half of tools/vm-numbers: make known traffic, record, count.

Runs as root in a throwaway virtme-ng guest. Loads the two DMA test
modules while the finished program records, and lets the kernel's own
trace histograms count the same calls. It judges nothing: every file
goes to the export directory and the host compares them. A step that
fails is named in failed.txt.

Two more recordings follow. One gets more traffic than it can store. For
the other the guest looks like one with memory encryption, and a module
shares and returns pages: see pretend_encryption().
"""

import json
import os
import shutil
import signal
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
# Rounds of the burst; each maps 2177 bounce slots.
BURST = 100
# Bytes; tests/vm/numbers_check.py has the sum in pages.
DMA_POOLS = {"pool_size_dma": 12288, "pool_size_kernel": 8192}
WITNESS = "memveil_shared_witness"
WITNESS_FILES = Path("/sys/module", WITNESS, "parameters")
# Shared before the recording; the recording sees only returns of it.
BEFORE = ("share 0 8", "large 6")
DURING = ("share 1 4", "return 1 0 2", "share 2 1", "again 2", "large 5",
          "share 3 16", "return 3 0 16", "return 0 0 3", "share 4 5")
# After the end of the command that ran the lines above.
LATE = ("return 4 0 5",)


def ended(proc, end):
    """The exit code of the program, or that it had to be killed."""
    try:
        return "%d\n" % proc.wait(max(0, end - time.monotonic()))
    except subprocess.TimeoutExpired:
        proc.kill()
        return "still running at the time limit\n"


def run(args, log, end):
    """Run the program; its output and exit code go to files."""
    with open(log, "w") as out, open(log + ".err", "w") as err:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=out, stderr=err)
        Path(log + ".exit").write_text(ended(proc, end))


def wait_ready(proc, log, end):
    while time.monotonic() < end:
        if "ready session=" in Path(log).read_text():
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.1)
    return False


def skipped_runs(pid):
    """The kernel's count of skipped runs of each BPF program of pid."""
    found = {}
    for fd in Path("/proc/%d/fd" % pid).iterdir():
        if os.readlink(fd) != "anon_inode:bpf-prog":
            continue
        text = Path("/proc/%d/fdinfo" % pid, fd.name).read_text()
        fields = dict(line.split(":", 1) for line in text.splitlines())
        found[int(fields["prog_id"])] = int(fields["recursion_misses"])
    return "".join("%d %d\n" % row for row in sorted(found.items()))


def load(module, *params):
    name = Path(module).stem
    for args in (["insmod", module, *params], ["rmmod", name]):
        proc = subprocess.run(args, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError("%s of %s: %s" % (
                args[0], name, proc.stderr.strip()
                or "exit %d" % proc.returncode))


def replace_file(path, text):
    """Show the text in the place of a file of the kernel."""
    copy = Path("/tmp", Path(path).name + ".shown")
    copy.write_text(text)
    subprocess.run(["mount", "--bind", str(copy), path], check=True)


def pretend_encryption():
    """Make this guest look like one with memory encryption.

    The program then answers as on such a guest, and nothing in it knows
    better: a CPU flag and a device say what the guest is, and the variable
    with the mark is one of the module, which holds the no-execute bit. The
    module takes that bit from pages that it shares and sets it again.
    """
    cpu = Path("/proc/cpuinfo").read_text().split("\n")
    replace_file("/proc/cpuinfo", "\n".join(
        line + " sev sev_es sev_snp" if line.startswith("flags") else line
        for line in cpu))
    symbols = Path("/proc/kallsyms").read_text().split("\n")
    mask = [line.split()[0] for line in symbols
            if line.endswith("[%s]" % WITNESS)
            and line.split()[2] == "witness_mask"]
    if len(mask) != 1:
        raise RuntimeError("the kernel does not list witness_mask")
    replace_file("/proc/kallsyms", "\n".join(
        "%s d sme_me_mask" % mask[0] if line.endswith(" sme_me_mask")
        else line for line in symbols))
    Path("/dev/sev-guest").touch()
    # Such a guest shares these pools. Here a few pages of the module stand
    # for them: the program takes the size from these files.
    for pool in Path("/sys/kernel/debug/dma_pools").glob("pool_size_*"):
        replace_file(str(pool), "%d\n" % DMA_POOLS.get(pool.name, 0))


def image_section():
    """Bounds of the part of the kernel image that such a guest shares."""
    found = kernel_symbols()
    start = found.get("__start_bss_decrypted")
    end = found.get("__start_bss_decrypted_unused",
                    found.get("__end_bss_decrypted"))
    return (start, end) if start and start != end else None


def kernel_symbols():
    """Addresses of the kernel's own symbols by name."""
    found = {}
    for line in Path("/proc/kallsyms").read_text().split("\n"):
        fields = line.split()
        if len(fields) == 3:
            found.setdefault(fields[2], fields[0])
    return found


def witness(command):
    (WITNESS_FILES / "command").write_text(command)


def measure_shared(program, module, out, end):
    """Record `memveil shared` while the module shares known pages."""
    subprocess.run(["insmod", module, "arm=1", "pretend=1"],
                   stdin=subprocess.DEVNULL, check=True)
    section = image_section()
    pool = "pool " + kernel_symbols()["io_tlb_default_mem"]
    pretend_encryption()
    for command in ("walk", *BEFORE, pool):
        witness(command)
    run([program, "shared", "--duration", "1", "--output",
         "/tmp/numbers/before"], os.path.join(out, "before.txt"), end)
    witness("walk")
    lines = ["echo '%s' > %s/command" % (command, WITNESS_FILES)
             for command in DURING]
    late = ["echo '%s' > %s/command" % (command, WITNESS_FILES)
            for command in LATE]
    # The last share must be well before the end of the command.
    script = " && ".join(["sleep 0.5", *lines, "sleep 0.5"])
    script += " && { (sleep 1; %s) > /dev/null 2>&1 & }" % " && ".join(late)
    run([program, "shared", "--format", "json", "--after", "5", "--output",
         "/tmp/numbers/witnessed", "--since", "/tmp/numbers/before", "--", "sh", "-c", script],
        os.path.join(out, "witnessed.json"), end)
    witness("walk")
    shutil.copy("/sys/kernel/debug/swiotlb/io_tlb_nslabs",
                os.path.join(out, "nslabs.txt"))
    shutil.copy("/proc/meminfo", os.path.join(out, "meminfo.txt"))
    if section:
        witness("image %s %s" % section)
    shutil.copy(WITNESS_FILES / "ledger", os.path.join(out, "ledger.txt"))


def measure_overload(program, module, out, end):
    """Make more traffic than the recorder can store.

    It gets no CPU meanwhile, so its buffer runs full on every machine.
    """
    log = os.path.join(out, "overload.log")
    capture = "/tmp/numbers/overload"
    event, trigger = HISTS["attempts"]
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", capture, "--duration", "8",
             "--capability", "attempt-trace"],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if not wait_ready(proc, log, end):
            Path(log + ".exit").write_text("not ready, exit code " +
                                           ended(proc, end))
            return
        with open(event / "trigger", "a") as handle:
            handle.write(trigger + ":clear\n")
        proc.send_signal(signal.SIGSTOP)
        try:
            load(module, "mv_sg_oracle_arm=1",
                 "mv_sg_oracle_rounds=%d" % BURST)
        finally:
            proc.send_signal(signal.SIGCONT)
        code = ended(proc, end)
        Path(out, "overload.hist").write_text((event / "hist").read_text())
    Path(log + ".exit").write_text(code)
    for name, args in (("overload.json", ["--format", "json"]),
                       ("overload.txt", [])):
        run([program, "report", *args, capture], os.path.join(out, name), end)
    stored = 0
    with open(os.path.join(capture, "events.ndjson")) as events:
        for line in events:
            stored += json.loads(line)["kind"] == "bounce_attempt"
    Path(out, "overload.stored").write_text("%d\n" % stored)


def main(argv):
    try:
        return measure(argv)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        Path(argv[2], "failed.txt").write_text("%s\n" % exc)
        raise


def measure(argv):
    program, modules, out, duration, limit = argv
    # The program must end before the guest does, else nobody judges it.
    end = time.monotonic() + int(limit)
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
        if not wait_ready(proc, log, end):
            # The program's own failure: the host must judge it.
            Path(log + ".exit").write_text("not ready, exit code " +
                                           ended(proc, end))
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
        try:
            misses = skipped_runs(proc.pid)
        except OSError as exc:
            # It ended early: traffic.txt or its exit code says so.
            misses = "%s\n" % exc
        Path(out, "misses.txt").write_text(misses)
        code = ended(proc, end)
        # At the end: other devices that bounced meanwhile are recorded too.
        for name, (event, _) in HISTS.items():
            text = (event / "hist").read_text()
            Path(out, name + ".hist").write_text(text)
        shutil.copy(TRACE / "kprobe_profile",
                    os.path.join(out, "kprobe_profile.txt"))
    Path(log + ".exit").write_text(code)
    step("recording done")
    with open(os.path.join(out, "dmesg.txt"), "w") as sink:
        subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, stdout=sink,
                       check=True)
    run([program, "report", "--format", "json", str(work / "capture")],
        os.path.join(out, "report.json"), end)
    step("report done")
    run([program, "shared", "--duration", "1", "--output",
         str(work / "shared")], os.path.join(out, "shared.txt"), end)
    step("shared done")
    measure_overload(program, os.path.join(modules, "memveil_sg_oracle.ko"),
                     out, end)
    step("overload done")
    measure_shared(program, os.path.join(modules, WITNESS + ".ko"), out, end)
    step("sharing done")
    # A killed recording may have left none.
    if (work / "capture").exists():
        shutil.copytree(work / "capture", os.path.join(out, "capture"))
    subprocess.run(["chmod", "-R", "a+rX", out], check=True)
    Path(out, "done.txt").write_text("done\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
