#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest half of tools/vm-numbers: make known traffic, record, count.

Runs as root in a throwaway virtme-ng guest. Loads the two DMA test
modules while the finished program records, and lets the kernel's own
trace histograms count the same calls. It judges nothing: every file
goes to the export directory and the host compares them. A step that
fails is named in failed.txt.

More recordings follow: one of mappings made before it and of one that
fails, one with a mapping that stays and with copies that the kernel cuts
short, one while the bounce buffer is in use, one of the queues of a real virtio network card
and disk, one that is stopped and one that is killed in the middle
of traffic, one that gets more traffic than it can store, the same with 1 of
8 mappings, eight that end in
each way to see what stays in the kernel, and some in a guest that looks
like one with memory encryption, first of AMD and then of Intel, while a
module shares and returns pages: see pretend_encryption(). In the first of
them two drivers also change what they share, and the limits of `memveil
shared` are asked about it. Last come the reasons to refuse.
"""

import ctypes
import json
import mmap
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import numbers_check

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
THREE = "attempt-trace,mapping-lifecycle,copy-actual"
OPS = 64
# Rounds of the burst; each maps 2177 bounce slots.
BURST = 100
# Bytes; tests/vm/numbers_check.py has the sum in pages.
DMA_POOLS = {"pool_size_dma": 12288, "pool_size_kernel": 8192}
# Fewer rounds: a sample keeps every attempt, and their buffer must hold them.
SAMPLED = 30
# Rounds of the traffic that a recording is stopped in.
ROUNDS = 1000
# Recordings that are started and ended to see what they leave.
CYCLES = 8
POOL = Path("/sys/kernel/debug/swiotlb")
WITNESS = "memveil_shared_witness"
WITNESS_FILES = Path("/sys/module", WITNESS, "parameters")
# Shared before the recording; the recording sees only returns of it.
BEFORE = ("share 0 8", "large 6")
DURING = ("share 1 4", "return 1 0 2", "share 2 1", "again 2", "large 5",
          "share 3 16", "return 3 0 16", "return 0 0 3", "share 4 5")
# After the end of the command that ran the lines above.
LATE = ("return 4 0 5",)


# What drivers call to work with a virtio queue. A get that returns nothing is
# not counted.
QUEUE_CALLS = ("virtqueue_add_sgs", "virtqueue_add_outbuf",
               "virtqueue_add_inbuf", "virtqueue_add_inbuf_ctx",
               "virtqueue_add_outbuf_premapped",
               "virtqueue_add_inbuf_premapped",
               "virtqueue_add_inbuf_cache_clean", "virtqueue_kick",
               "virtqueue_kick_prepare", "virtqueue_notify")
QUEUE_GETS = ("virtqueue_get_buf", "virtqueue_get_buf_ctx")
QUEUES = TRACE / "events/memveil_queues"
# The kernel's own events for the calls with one DMA address, since Linux 6.12.
DMA_EVENTS = [TRACE / "events/dma" / name for name in (
    "dma_map_page", "dma_map_phys", "dma_unmap_page", "dma_unmap_phys")]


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


def peak_memory(pid):
    """The most memory that the process had, in KiB; None once it ended."""
    try:
        text = Path("/proc/%d/status" % pid).read_text()
    except OSError:
        return None
    found = re.search(r"^VmHWM:\s+(\d+) kB", text, re.M)
    return int(found[1]) if found else None


# Files of the kernel that show something else now.
SHOWN = []


def load(module, *params):
    name = Path(module).stem
    for args in (["insmod", module, *params], ["rmmod", name]):
        proc = subprocess.run(args, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError("%s of %s: %s" % (
                args[0], name, proc.stderr.strip()
                or "exit %d" % proc.returncode))


def show_files_again():
    """Undo replace_file() and forget the devices."""
    for path in SHOWN:
        subprocess.run(["umount", path], check=True)
    SHOWN.clear()
    for _, device, _ in KINDS.values():
        Path(device).unlink(missing_ok=True)


def replace_file(path, text):
    """Show the text in the place of a file of the kernel."""
    copy = Path("/tmp", Path(path).name + ".shown")
    copy.write_bytes(text if isinstance(text, bytes) else text.encode())
    subprocess.run(["mount", "--bind", str(copy), path], check=True)
    SHOWN.append(path)


# For each kind of guest: its CPU flags, its device, and which variable of the
# module stands for which one of the kernel.
KINDS = {
    1: ("sev sev_es sev_snp", "/dev/sev-guest",
        {"sme_me_mask": "witness_mask", "sev_status": "witness_status"}),
    2: ("tdx_guest", "/dev/tdx_guest",
        {"cc_mask": "witness_mask", "nr_shared": "witness_nr_shared"}),
}


def pretend_encryption(kind):
    """Make this guest look like one with memory encryption.

    The program then answers as on such a guest, and nothing in it knows
    better: a CPU flag and a device say what the guest is, and the variables
    with the mark, and with what the kernel says itself, are those of the
    module. The module changes the mark of the pages that it shares.
    """
    flags, device, variables = KINDS[kind]
    cpu = Path("/proc/cpuinfo").read_text().split("\n")
    replace_file("/proc/cpuinfo", "\n".join(
        line + " " + flags if line.startswith("flags") else line
        for line in cpu))
    symbols = Path("/proc/kallsyms").read_text().split("\n")
    ours = {line.split()[2]: line.split()[0] for line in symbols
            if line.endswith("[%s]" % WITNESS)}
    shown = []
    for line in symbols:
        fields = line.split()
        name = variables.get(fields[2]) if len(fields) == 3 else None
        shown.append("%s d %s" % (ours[name], fields[2]) if name else line)
    replace_file("/proc/kallsyms", "\n".join(shown))
    Path(device).touch()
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


def ask(program, capture, limits, log, end):
    """Ask each limit about a finished recording."""
    for number, (option, value) in enumerate(limits):
        run([program, "shared", "--from", capture, "--format", "json", option,
             value], "%s-limit-%d.json" % (log, number), end)


def kcore_walk(log, *options):
    """Count the shared pages without memveil and without the module."""
    script = Path(__file__).with_name("kcore_walk.py")
    with open(log, "w") as sink:
        subprocess.run([sys.executable, str(script), *options],
                       stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)


def page_numbers(area, count):
    """The numbers of the first pages of an area of this process."""
    start = ctypes.addressof(ctypes.c_char.from_buffer(area))
    with open("/proc/self/pagemap", "rb") as pages:
        pages.seek(start // 4096 * 8)
        entries = struct.unpack("%dQ" % count, pages.read(8 * count))
    return [entry & (1 << 55) - 1 for entry in entries]


def measure_kinds(program, out, end):
    """Record while pages are shared whose owner is known.

    Three pages of this process, two of a file, one of a slab, one page table,
    and a block of 1024 pages that is free. It is the last use of the module.
    """
    witness("kinds")
    process = mmap.mmap(-1, 3 * 4096, flags=mmap.MAP_PRIVATE)
    process.write(b"x" * 3 * 4096)
    kept = Path("/tmp/numbers/kept-file")
    kept.write_bytes(b"x" * 2 * 4096)
    with open(kept, "r+b") as handle:
        file = mmap.mmap(handle.fileno(), 2 * 4096)
    # The pages must be there and stay where they are.
    if ctypes.CDLL(None, use_errno=True).mlockall(1):
        raise OSError(ctypes.get_errno(), "mlockall")
    for page in page_numbers(process, 3) + page_numbers(file, 2):
        witness("page %d" % page)
    run([program, "shared", "--format", "json", "--duration", "1", "--output",
         "/tmp/numbers/kinds"], os.path.join(out, "kinds.json"), end)
    witness("walk")
    shutil.copy(WITNESS_FILES / "ledger", os.path.join(out, "kinds-ledger.txt"))
    if Path("/tmp/numbers/kinds/session.json").exists():
        shutil.copy("/tmp/numbers/kinds/session.json",
                    os.path.join(out, "kinds-session.json"))
    try:
        limits = numbers_check.kinds_limits(out)
    except (numbers_check.Missing, KeyError, TypeError, ValueError):
        # The host names what is wrong, and that these answers are missing.
        limits = []
    ask(program, "/tmp/numbers/kinds", limits, os.path.join(out, "kinds"), end)
    show_files_again()
    subprocess.run(["rmmod", WITNESS], stdin=subprocess.DEVNULL, check=True)


def measure_shared(program, module, out, end):
    """Record `memveil shared` while the module shares known pages.

    The module stays for measure_drivers() and measure_kinds().
    """
    subprocess.run(["insmod", module, "arm=1", "pretend=1"],
                   stdin=subprocess.DEVNULL, check=True)
    section = image_section()
    pool = "pool " + kernel_symbols()["io_tlb_default_mem"]
    pretend_encryption(1)
    opened = ["open %s %s" % section] if section else []
    for command in ("walk", *BEFORE, pool, *opened):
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
    kcore_walk(os.path.join(out, "kcore.txt"), "--mark", "%x" % (1 << 63))


def driver_files(driver):
    return Path("/sys/module", driver, "parameters")


def measure_drivers(program, modules, out, end):
    """Record while two drivers change what they share, then ask the limits.

    The module of measure_shared() is still there: it gives the mark, and it
    walks the page tables before the cases and after each. Two copies of it are
    the drivers. This comes before measure_kinds(), which leaves pages with a
    wrong mark that a driver could get.
    """
    for name in numbers_check.DRIVERS:
        subprocess.run(["insmod", os.path.join(modules, name + ".ko"),
                        "arm=1", "pretend=1"],
                       stdin=subprocess.DEVNULL, check=True)
    for driver in numbers_check.DRIVERS:
        (driver_files(driver) / "command").write_text(
            numbers_check.DRIVER_START)
    witness("walk")
    for name, case in numbers_check.DRIVER_CASES.items():
        steps, late = ([
            "echo '%s' > %s/command" % (command, driver_files(driver))
            for driver, command in part] for part in (case.steps, case.late))
        script = " && sleep 0.2 && ".join(["true", *steps])
        if late:
            # Memory that was shared just as the command ended is not sorted.
            script += " && sleep 0.2" if steps else ""
            script += " && { (sleep %s; %s) > /dev/null 2>&1 & }" % (
                case.pause, " && ".join(late))
        capture = "/tmp/numbers/drivers-" + name
        log = os.path.join(out, "drivers-" + name)
        run([program, "shared", "--format", "json", "--after",
             str(case.after), "--output", capture, "--", "sh", "-c",
             script], log + ".json", end)
        witness("walk")
        ask(program, capture, case.limits, log, end)
    for name in (WITNESS, *numbers_check.DRIVERS):
        shutil.copy(driver_files(name) / "ledger",
                    os.path.join(out, "drivers-%s.txt" % name))
    for name in numbers_check.DRIVERS:
        subprocess.run(["rmmod", name], stdin=subprocess.DEVNULL, check=True)


def measure_tdx(program, module, mapper, out, end):
    """Record as a guest with Intel TDX, whose kernel counts too.

    First with the right count, then with one that is wrong by one page.
    """
    subprocess.run(["insmod", module, "arm=1", "pretend=2"],
                   stdin=subprocess.DEVNULL, check=True)
    pool = "pool " + kernel_symbols()["io_tlb_default_mem"]
    pretend_encryption(2)
    for command in (*BEFORE, pool, "walk"):
        witness(command)
    for name in ("tdx", "tdx-miscount"):
        run([program, "shared", "--format", "json", "--duration", "1",
             "--output", "/tmp/numbers/" + name],
            os.path.join(out, name + ".json"), end)
        if name == "tdx":
            witness("walk")
            kcore_walk(os.path.join(out, "tdx-kcore.txt"), "--tdx")
            witness("miscount")
    shutil.copy(WITNESS_FILES / "ledger", os.path.join(out, "tdx-ledger.txt"))
    # Last: the kernel makes the pool larger when it refuses a request.
    script = "insmod %s mv_oracle_arm=1 mv_oracle_scenario=8 && rmmod %s" % (
        mapper, Path(mapper).stem)
    run([program, "shared", "--format", "json", "--output",
         "/tmp/numbers/refused-maps", "--", "sh", "-c", script],
        os.path.join(out, "refused-maps.json"), end)
    with open(os.path.join(out, "refused-maps.dmesg"), "w") as sink:
        subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, stdout=sink,
                       check=True)
    show_files_again()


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
        memory = 0
        while proc.poll() is None and time.monotonic() < end:
            memory = peak_memory(proc.pid) or memory
            time.sleep(0.1)
        Path(out, "overload.memory").write_text("%d\n" % memory)
        code = ended(proc, end)
        Path(out, "overload.hist").write_text((event / "hist").read_text())
    Path(log + ".exit").write_text(code)
    for name, args in (("overload.json", ["--format", "json"]),
                       ("overload.txt", ["--metrics"])):
        run([program, "report", *args, capture], os.path.join(out, name), end)
    stored = 0
    with open(os.path.join(capture, "events.ndjson")) as events:
        for line in events:
            stored += json.loads(line)["kind"] == "bounce_attempt"
    Path(out, "overload.stored").write_text("%d\n" % stored)


def measure_sampled(program, module, out, end):
    """Record 1 of 8 mappings of traffic whose copies alone would not fit.

    The recorder gets no CPU meanwhile. The kernel counts every call.
    """
    log = os.path.join(out, "sampled.log")
    capture = "/tmp/numbers/sampled"
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", capture, "--duration", "8",
             "--capability", THREE, "--one-of", str(numbers_check.ONE_OF)],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if not wait_ready(proc, log, end):
            Path(log + ".exit").write_text("not ready, exit code " +
                                           ended(proc, end))
            return
        for event, trigger in HISTS.values():
            with open(event / "trigger", "a") as handle:
                handle.write(trigger + ":clear\n")
        proc.send_signal(signal.SIGSTOP)
        try:
            load(module, "mv_sg_oracle_arm=1",
                 "mv_sg_oracle_rounds=%d" % SAMPLED)
        finally:
            proc.send_signal(signal.SIGCONT)
        code = ended(proc, end)
        for name, (event, _) in HISTS.items():
            text = (event / "hist").read_text()
            Path(out, "sampled-%s.hist" % name).write_text(text)
    Path(log + ".exit").write_text(code)
    with open(os.path.join(out, "sampled.dmesg"), "w") as sink:
        subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, stdout=sink,
                       check=True)
    run([program, "report", "--format", "json", capture],
        os.path.join(out, "sampled.json"), end)
    shutil.copy(os.path.join(capture, "session.json"),
                os.path.join(out, "sampled-session.json"))
    with open(os.path.join(capture, "events.ndjson")) as events:
        stored = numbers_check.stored_calls(map(json.loads, events))
    Path(out, "sampled-stored.json").write_text(json.dumps(stored))


def count(event):
    """The kernel's count of bounces since the last clear."""
    return sum(int(hits) for hits in re.findall(
        r"^\{.*hitcount: +(\d+)", (event / "hist").read_text(), re.M))


def fill(pipe):
    """Fill a pipe, through a file of its own that does not wait."""
    fd = os.open("/proc/self/fd/%d" % pipe, os.O_WRONLY | os.O_NONBLOCK)
    try:
        while True:
            os.write(fd, b"\n" * 4096)
    except BlockingIOError:
        pass
    finally:
        os.close(fd)


def measure_edges(program, module, out, end):
    """Record the end of an older mapping, and a mapping that fails.

    The module keeps its last mapping until it is unloaded.
    """
    log = os.path.join(out, "edges.log")
    capture = "/tmp/numbers/edges"
    subprocess.run(["insmod", module, "mv_oracle_arm=1"], check=True,
                   stdin=subprocess.DEVNULL)
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", capture, "--duration", "5",
             "--capability", CHANNELS],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if wait_ready(proc, log, end):
            subprocess.run(["rmmod", Path(module).stem], check=True)
            load(module, "mv_oracle_arm=1", "mv_oracle_fail_op=1")
            Path(out, "edges.in-time").write_text(
                "%s\n" % (proc.poll() is None))
        Path(log + ".exit").write_text(ended(proc, end))
    run([program, "report", "--format", "json", capture],
        os.path.join(out, "edges.json"), end)
    shutil.copy(capture + "/events.ndjson", os.path.join(out, "edges.ndjson"))
    with open(os.path.join(out, "edges.dmesg"), "w") as sink:
        subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, stdout=sink,
                       check=True)


def measure_kept(program, module, out, end):
    """Record short copies, and a mapping that outlives the recording.

    Scenario 3 asks for 4096 bytes of a mapping of 1024, scenario 4 for a
    copy after the unmap. The script then keeps its last mapping.
    """
    log = os.path.join(out, "kept.log")
    capture = "/tmp/numbers/kept"
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", capture, "--duration", "4",
             "--capability", THREE],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        ready = wait_ready(proc, log, end)
        if ready:
            for scenario in (3, 4):
                load(module, "mv_oracle_arm=1", "mv_oracle_witness=1",
                     "mv_oracle_scenario=%d" % scenario)
            subprocess.run(["insmod", module, "mv_oracle_arm=1"], check=True,
                           stdin=subprocess.DEVNULL)
            Path(out, "kept.in-time").write_text("%s\n" % (proc.poll() is None))
        Path(log + ".exit").write_text(ended(proc, end))
    if ready:
        # The kernel shows the last line of the module only after this.
        subprocess.run(["rmmod", Path(module).stem], check=True)
        with open(os.path.join(out, "kept.dmesg"), "w") as sink:
            subprocess.run(["dmesg"], stdin=subprocess.DEVNULL, stdout=sink,
                           check=True)
    run([program, "report", "--format", "json", capture],
        os.path.join(out, "kept.json"), end)
    for name in ("events.ndjson", "session.json"):
        shutil.copy(os.path.join(capture, name),
                    os.path.join(out, "kept-" + name))


def pool_slots(name):
    return int((POOL / name).read_text())


def measure_pool(program, module, keeper, out, end):
    """Record traffic while another module keeps a mapping in the pool."""
    log = os.path.join(out, "pool.log")
    event, trigger = HISTS["attempts"]
    subprocess.run(["insmod", keeper, "mv_oracle_arm=1"], check=True,
                   stdin=subprocess.DEVNULL)
    used = []
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", "/tmp/numbers/pool", "--duration",
             "3", "--capability", "attempt-trace"],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if wait_ready(proc, log, end):
            with open(event / "trigger", "a") as handle:
                handle.write(trigger + ":clear\n")
            load(module, "mv_sg_oracle_arm=1")
            Path(out, "pool.count").write_text("%d\n" % count(event))
            # The last sample is taken between the first and last of these.
            while proc.poll() is None and time.monotonic() < end:
                used.append(pool_slots("io_tlb_used"))
                time.sleep(0.05)
        Path(log + ".exit").write_text(ended(proc, end))
    used.append(pool_slots("io_tlb_used"))
    Path(out, "pool.slots").write_text("%d %d %d\n" % (
        pool_slots("io_tlb_nslabs"), min(used), max(used)))
    subprocess.run(["rmmod", Path(keeper).stem], check=True)
    run([program, "report", "--metrics", "/tmp/numbers/pool"],
        os.path.join(out, "pool.txt"), end)


def queue_events():
    """Let the kernel count each call by device and queue; the triggers."""
    known = (TRACE / "available_filter_functions").read_text().split("\n")
    found = {}
    for name in QUEUE_CALLS + QUEUE_GETS:
        if name not in known:
            continue
        gets = name in QUEUE_GETS
        shape = "f:%s/%s %s%s dev=%s->vdev->index:u32 queue=%s->index:u32%s\n"
        # The first argument has either name.
        for vq in ("_vq", "vq"):
            line = shape % (QUEUES.name, name, name, "%return" if gets else "",
                            vq, vq, " got=$retval" if gets else "")
            try:
                # Mode "a" of open() seeks, which this file refuses.
                handle = os.open(TRACE / "dynamic_events",
                                 os.O_WRONLY | os.O_APPEND)
                with os.fdopen(handle, "wb", 0) as sink:
                    sink.write(line.encode())
                break
            except OSError:
                continue
        else:
            raise RuntimeError("no event for " + name)
        found[name] = ("hist:keys=dev,queue", " if got != 0" if gets else "")
    return found


def dma_pairs(text):
    """(maps, unmaps, unmaps of one of these maps) of the kernel's events."""
    live, seen = {}, [0, 0, 0]
    for call, dev, address in re.findall(
            r": dma_(map|unmap)_p\w+: (\S+) .*?dma_addr=(\w+)", text):
        key = (dev, address)
        if call == "map":
            seen[0] += 1
            live[key] = live.get(key, 0) + 1
        else:
            seen[1] += 1
            seen[2] += live.pop(key, 0) == 1
    return seen


def measure_queues(program, out, end):
    """Send packets and read a disk through real virtio devices.

    Both devices go through the DMA API, as in a confidential guest.
    """
    device = {kind: list(Path("/sys/bus/virtio/drivers").glob(place))
              for kind, place in (("net", "virtio_net/virtio*/net/*"),
                                  ("block", "virtio_blk/virtio*/block/*"),
                                  ("console", "virtio_console/virtio*/driver"))}
    card = device["net"][0].name
    Path("/proc/sys/net/ipv6/conf", card, "disable_ipv6").write_text("1\n")
    for args in (("link", "set", card, "up"),
                 ("addr", "add", "10.0.2.15/24", "dev", card)):
        subprocess.run(["ip", *args], check=True, stdin=subprocess.DEVNULL)
    events = queue_events()
    log = os.path.join(out, "queues.log")
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", "/tmp/numbers/queues",
             "--duration", "3", "--capability", "attempt-trace,dma-paths"],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if wait_ready(proc, log, end):
            dma = [event for event in DMA_EVENTS if event.exists()]
            (TRACE / "trace").write_text("")
            # Never cleared: a call at that moment can count for another queue.
            for name, (trigger, only) in events.items():
                (QUEUES / name / "trigger").write_text(trigger + only + "\n")
                (QUEUES / name / "enable").write_text("1\n")
            for event in dma:
                (event / "enable").write_text("1\n")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                for _ in range(30):
                    sock.sendto(bytes(1000), ("10.0.2.2", 9))
                    time.sleep(0.01)
            disk = os.open("/dev/" + device["block"][0].name,
                           os.O_RDONLY | os.O_DIRECT)
            with mmap.mmap(-1, 4096) as page:
                for at in range(100):
                    os.preadv(disk, [page], at * 4096)
            os.close(disk)
            # The console calls virtqueue_kick, the other two do not.
            os.write(1, b"queues\n")
        Path(log + ".exit").write_text(ended(proc, end))
    for event in dma:
        (event / "enable").write_text("0\n")
    trace = (TRACE / "trace").read_text()
    # A second witness, for when a number is wrong; without any address.
    Path(out, "queues-trace.txt").write_text("".join(
        "%s %s %s.%s %s\n" % (*row, "empty" if got == "0x0" else "")
        for *row, got in re.findall(
            r" (\d+\.\d+): (virtqueue_\w+): .*?dev=(\d+) queue=(\d+)"
            r"(?: got=(\w+))?", trace)))
    pairs = dma_pairs(trace) if dma else None
    rows = []
    for name in events:
        text = (QUEUES / name / "hist").read_text()
        rows += [[name, *map(int, row)] for row in re.findall(
            r"\{ dev: +(\d+), queue: +(\d+) \} hitcount: +(\d+)", text)]
        (QUEUES / name / "enable").write_text("0\n")
    numbers = {kind: [int(re.search(r"/virtio(\d+)", str(
        path.parent.resolve()))[1]) for path in paths]
               for kind, paths in device.items()}
    Path(out, "queues.json").write_text(json.dumps(
        {"devices": numbers, "calls": rows, "dma": pairs}))
    subprocess.run(["ip", "link", "set", card, "down"], check=True,
                   stdin=subprocess.DEVNULL)
    shutil.copy("/tmp/numbers/queues/events.ndjson",
                os.path.join(out, "queues-events.ndjson"))
    run([program, "report", "--metrics", "/tmp/numbers/queues"],
        os.path.join(out, "queues-report.txt"), end)


def measure_busy(program, out, end):
    """Read an NVMe disk with six programs at once.

    Its interrupts take the CPU from a program inside our probe, and then the
    kernel skips that probe for all others on that CPU.
    """
    disk = next(Path("/sys/block").glob("nvme*n1")).name
    log = os.path.join(out, "busy.log")
    capture = "/tmp/numbers/busy"
    with open(log, "w") as sink:
        proc = subprocess.Popen(
            [program, "record", "--output", capture, "--duration", "120",
             "--capability",
             "mapping-lifecycle,copy-actual,bounce-callers"],
            stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if wait_ready(proc, log, end):
            event, trigger = HISTS["attempts"]
            with open(event / "trigger", "a") as handle:
                handle.write(trigger + ":clear\n")
            readers = [subprocess.Popen(
                ["dd", "if=/dev/" + disk, "of=/dev/null", "bs=1M",
                 "iflag=direct"], stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL) for _ in range(6)]
            codes = [reader.wait(max(1, end - time.monotonic()))
                     for reader in readers]
            proc.send_signal(signal.SIGINT)
            code = ended(proc, end)
            Path(out, "busy.hist").write_text((event / "hist").read_text())
            Path(out, "busy.readers").write_text("%s\n" % sum(codes))
        else:
            code = "not ready, exit code " + ended(proc, end)
    Path(log + ".exit").write_text(code)
    shutil.copy(os.path.join(capture, "session.json"),
                os.path.join(out, "busy-session.json"))
    run([program, "report", "--format", "json", capture],
        os.path.join(out, "busy.json"), end)


def saved_attempts(capture):
    """How many bounces the last checkpoint covers."""
    session = json.loads((capture / "checkpoint.json").read_text())
    return int(session["capture"]["integrity"]["kinds"]["bounce_attempt"])


def measure_stop(program, module, out, end, kill):
    """End a recording while records arrive, with a signal or by a kill.

    The stopped one also has a reader that does not read: its last line
    waits, and the recording must be whole before that.
    """
    name = "killed" if kill else "stopped"
    capture = Path("/tmp/numbers", name)
    event, trigger = HISTS["attempts"]
    reader, writer = os.pipe()
    with open(os.path.join(out, name + ".err"), "w") as err:
        proc = subprocess.Popen(
            [program, "record", "--output", str(capture), "--duration", "600",
             "--capability", "attempt-trace"],
            stdin=subprocess.DEVNULL, stdout=writer, stderr=err)
    said = b""
    os.set_blocking(reader, False)
    while (b"ready session=" not in said and proc.poll() is None
           and time.monotonic() < end):
        try:
            said += os.read(reader, 4096)
        except BlockingIOError:
            time.sleep(0.05)
    with open(event / "trigger", "a") as handle:
        handle.write(trigger + ":clear\n")
    traffic = subprocess.Popen(
        ["insmod", module, "mv_sg_oracle_arm=1",
         "mv_sg_oracle_rounds=%d" % ROUNDS], stdin=subprocess.DEVNULL)
    events = capture / "events.ndjson"
    while (time.monotonic() < end and proc.poll() is None
           and events.stat().st_size < 1 << 20):
        time.sleep(0.02)
    while (kill and time.monotonic() < end and proc.poll() is None
           and not saved_attempts(capture)):
        time.sleep(0.02)
    facts = {"before": count(event)}
    if kill:
        proc.kill()
    else:
        fill(writer)
        proc.send_signal(signal.SIGINT)
        while (time.monotonic() < end and proc.poll() is None
               and not (capture / "session.json").exists()):
            time.sleep(0.02)
        time.sleep(0.5)
        facts["waits"] = proc.poll() is None
        facts["whole"] = (capture / "session.json").exists()
        os.set_blocking(reader, True)
        os.close(writer)
        while os.read(reader, 65536):
            pass
    facts["traffic"] = traffic.poll() is None
    facts["exit"] = ended(proc, end).strip()
    facts["after"] = count(event)
    facts["pins"] = os.listdir("/sys/fs/bpf")
    traffic.wait()
    subprocess.run(["rmmod", Path(module).stem], check=True)
    facts["stored"] = (events.read_bytes().count(b"\n")
                       if events.exists() else 0)
    Path(out, name + ".json").write_text(json.dumps(facts))
    run([program, "report", "--metrics", str(capture)],
        os.path.join(out, name + "-whole.txt"), end)
    run([program, "report", "--format", "json", "--allow-partial",
         str(capture)], os.path.join(out, name + "-report.json"), end)


def in_kernel():
    """The ids of all BPF programs, maps and links, and what is pinned."""
    call = ctypes.CDLL(None, use_errno=True).syscall
    found = {"pins": os.listdir("/sys/fs/bpf")}
    # BPF_{PROG,MAP,LINK}_GET_NEXT_ID; bpf is system call 321.
    for name, command in (("programs", 11), ("maps", 12), ("links", 31)):
        attr = (ctypes.c_uint32 * 3)()
        found[name] = []
        while call(321, command, ctypes.byref(attr), 12) == 0:
            found[name].append(attr[1])
            attr[0] = attr[1]
        if ctypes.get_errno() != 2:
            raise RuntimeError("cannot list BPF %s: errno %d"
                               % (name, ctypes.get_errno()))
    return found


def measure_cycles(program, module, out, end):
    """Start and end many recordings; nothing of them may stay.

    In turn: a stop, a kill, a stop during the start, and a full disk.
    """
    disk = Path("/tmp/numbers/disk")
    disk.mkdir()
    facts = {"before": in_kernel(), "during": [], "ends": []}
    for cycle in range(CYCLES):
        kind = ("stop", "kill", "early", "full")[cycle % 4]
        log = "/tmp/numbers/cycle-%d.log" % cycle
        capture = "/tmp/numbers/cycle-%d" % cycle
        if kind == "full":
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=40m",
                            "tmpfs", str(disk)], check=True)
            capture = str(disk / "capture")
        with open(log, "w") as sink:
            proc = subprocess.Popen(
                [program, "record", "--output", capture, "--duration", "600",
                 "--capability", THREE],
                stdin=subprocess.DEVNULL, stdout=sink, stderr=sink)
        if kind == "early":
            time.sleep(0.5 * (cycle // 4 + 1))
        elif wait_ready(proc, log, end):
            facts["during"].append(len(in_kernel()["programs"]))
        if kind == "full":
            try:
                with open(disk / "rest", "wb", buffering=0) as rest:
                    while True:
                        rest.write(bytes(1 << 20))
            except OSError:
                pass
            load(module, "mv_sg_oracle_arm=1")
        elif kind == "kill":
            proc.kill()
        else:
            proc.send_signal(signal.SIGINT)
        facts["ends"].append([kind, ended(proc, end).strip(),
                              Path(log).read_text()[-400:]])
        if kind == "full":
            run([program, "report", "--format", "json", capture],
                os.path.join(out, "full-disk.json"), end)
            subprocess.run(["umount", str(disk)], check=True)
    # The kernel frees them a little after the program ends.
    limit = min(end, time.monotonic() + 30)
    while in_kernel() != facts["before"] and time.monotonic() < limit:
        time.sleep(0.1)
    facts["after"] = in_kernel()
    Path(out, "cycles.json").write_text(json.dumps(facts))


# Another real user with root's rights, and the other way round.
AS_ROOT = ("setpriv", "--ruid", "65534", "--euid", "0", "--clear-groups")
NOT_ROOT = ("setpriv", "--ruid", "0", "--euid", "65534", "--clear-groups")
# A user who has only the rights that a recording needs.
RIGHTS = ("setpriv", "--reuid", "65534", "--clear-groups", "--inh-caps",
          "+bpf,+perfmon,+dac_read_search,+syslog", "--ambient-caps",
          "+bpf,+perfmon,+dac_read_search,+syslog")


def newer_types():
    """The kernel's type data as a later kernel can write it.

    One record more of each kind that came with Linux 7.4, at the end.
    """
    data = Path("/sys/kernel/btf/vmlinux").read_bytes()
    header, start, size, text, text_size = struct.unpack_from("<5I", data, 4)
    types = data[header + start:header + start + size]
    for kind, words in ((20, 1 + 2), (21, 2), (22, 2 * 3)):
        types += struct.pack("<%dI" % (3 + words), 0, kind << 24 | 2,
                             *[0] * (1 + words))
    text = data[header + text:header + text + text_size]
    return data[:4] + struct.pack("<5I", 24, 0, len(types), len(types),
                                  len(text)) + types + text


def refusals(program, out, end):
    """Take away what a recording needs, one after the other."""
    # Another user cannot read other directories.
    program = shutil.copy(program, "/tmp/memveil-program")
    # An error must go to fd 2, wherever this name points.
    os.unlink("/dev/stderr")
    os.symlink("/tmp/not-stderr", "/dev/stderr")

    def ask(name, *before):
        for way in numbers_check.ways(name):
            more = ["--load-check"] if way == "load" else []
            run([*before, program, "doctor", "--format", "json", *more,
                 "--capability", THREE],
                os.path.join(out, "doctor-%s-%s.json" % (name, way)), end)

    def refuse(name, *before):
        ask(name, *before)
        capture = "/tmp/refused-" + name
        run([*before, program, "record", "--output", capture, "--duration",
             "1", "--capability", THREE],
            os.path.join(out, "refused-%s.txt" % name), end)
        Path(out, "refused-%s.left" % name).write_text(
            "%s\n" % os.path.exists(capture))

    ask("ready")
    ask("ready-other-user", *AS_ROOT)
    ask("ready-rights-only", *RIGHTS)
    replace_file("/sys/kernel/btf/vmlinux", newer_types())
    ask("ready-newer-types")
    subprocess.run(["umount", "/sys/kernel/btf/vmlinux"], check=True)
    refuse("not-root", *NOT_ROOT)
    refuse("no-privilege", "setpriv", "--bounding-set", "-all",
           "--inh-caps", "-all")
    # The kernel shows tracefs below debugfs too.
    for path in (TRACE, "/sys/kernel/debug"):
        subprocess.run(["umount", "-R", "-l", str(path)], check=True)
    refuse("no-tracefs")
    subprocess.run(["mount", "-t", "tracefs", "tracefs", str(TRACE)],
                   check=True)
    for name, path, text in (
            ("no-ftrace", "/proc/sys/kernel/ftrace_enabled", "0\n"),
            ("no-types", "/sys/kernel/btf/vmlinux", "")):
        replace_file(path, text)
        refuse(name)
        subprocess.run(["umount", path], check=True)
    # Only a new start of the guest takes this back.
    Path("/sys/kernel/security/lockdown").write_text("confidentiality\n")
    refuse("lockdown")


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
    measure_sampled(program, os.path.join(modules, "memveil_sg_oracle.ko"),
                    out, end)
    step("sampled done")
    measure_edges(program, os.path.join(modules, "memveil_dma_oracle.ko"),
                  out, end)
    step("edges done")
    measure_kept(program, os.path.join(modules, "memveil_dma_oracle.ko"),
                 out, end)
    step("kept done")
    measure_pool(program, os.path.join(modules, "memveil_sg_oracle.ko"),
                 os.path.join(modules, "memveil_dma_oracle.ko"), out, end)
    step("pool done")
    measure_queues(program, out, end)
    step("queues done")
    measure_busy(program, out, end)
    step("busy done")
    for kill in (False, True):
        measure_stop(program, os.path.join(modules, "memveil_sg_oracle.ko"),
                     out, end, kill)
        step("killed" if kill else "stopped")
    measure_cycles(program, os.path.join(modules, "memveil_sg_oracle.ko"),
                   out, end)
    step("cycles done")
    measure_shared(program, os.path.join(modules, WITNESS + ".ko"), out, end)
    step("sharing done")
    measure_drivers(program, modules, out, end)
    step("drivers done")
    measure_kinds(program, out, end)
    step("kinds done")
    measure_tdx(program, os.path.join(modules, WITNESS + ".ko"),
                os.path.join(modules, "memveil_dma_oracle.ko"), out, end)
    step("tdx done")
    refusals(program, out, end)
    step("refusals done")
    # A killed recording may have left none.
    if (work / "capture").exists():
        shutil.copytree(work / "capture", os.path.join(out, "capture"))
    subprocess.run(["chmod", "-R", "a+rX", out], check=True)
    Path(out, "done.txt").write_text("done\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
