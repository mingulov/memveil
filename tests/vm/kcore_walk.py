#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Count the pages that an encrypted guest shares with its host.

A second way to the first number of `memveil shared`, for anybody who wants to
check it. It uses nothing of memveil and loads nothing into the kernel: it
reads the page tables of the guest from /proc/kcore, with Python's standard
library. Run it as root in the guest, right after a recording:

    sudo python3 kcore_walk.py

It walks the kernel's map of all memory from the first to the last page of
RAM. On AMD SEV a page without the encryption mark is shared. On Intel TDX
(--tdx) a page with the mark is, and the kernel's own count is printed too.
The part of the kernel image that `memveil shared` lists as `kernel image` is
shared through another map, so it is not in this number: subtract it there.
Page-table entries are read and nothing else; no address is printed.
"""

import argparse
import os
import re
import struct
import sys

PRESENT = 0x101  # present, or no access from user space (_PAGE_PROTNONE)
LARGE = 0x80
ADDRESS = 0x000FFFFFFFFFF000


class Core:
    """/proc/kcore: an ELF file whose segments are kernel memory."""

    def __init__(self, path="/proc/kcore"):
        self.fd = os.open(path, os.O_RDONLY)
        head = os.pread(self.fd, 64, 0)
        at, = struct.unpack_from("<Q", head, 32)
        size, count = struct.unpack_from("<HH", head, 54)
        table = os.pread(self.fd, size * count, at)
        self.segments, self.note = [], {}
        for i in range(count):
            kind, _, offset, vaddr, paddr, length, _, _ = struct.unpack_from(
                "<IIQQQQQQ", table, i * size)
            if kind == 1:
                self.segments.append((vaddr, paddr, offset, length))
            elif kind == 4:
                self.read_note(os.pread(self.fd, length, offset))

    def read_note(self, notes):
        at = 0
        while at + 12 <= len(notes):
            name_len, length, _ = struct.unpack_from("<III", notes, at)
            name = notes[at + 12:at + 12 + name_len]
            at += 12 + (name_len + 3 & ~3)
            text = notes[at:at + length]
            at += length + 3 & ~3
            if name == b"VMCOREINFO\0":
                lines = text.decode("latin-1").splitlines()
                self.note = dict(line.split("=", 1) for line in lines
                                 if "=" in line)

    def read(self, addr, size):
        for vaddr, _, offset, length in self.segments:
            if vaddr <= addr and addr + size <= vaddr + length:
                return os.pread(self.fd, size, offset + addr - vaddr)
        raise SystemExit("kcore_walk: a table is not in /proc/kcore")

    def direct_map(self, ram):
        """Address of physical page 0 in the kernel's map of all memory."""
        starts = [vaddr - paddr for vaddr, paddr, _, _ in self.segments
                  if any(a <= paddr < b for a, b in ram)]
        # The kernel image is in RAM too, and mapped far above.
        return min(starts)


def ram_ranges():
    found = []
    with open("/proc/iomem") as lines:
        for line in lines:
            match = re.match(r"([0-9a-f]+)-([0-9a-f]+) : System RAM$", line)
            if match:
                first, last = (int(text, 16) for text in match.groups())
                # Whole pages.
                found.append((first + 4095 & ~4095, last + 1 & ~4095))
    if not found or found[-1][1] == 0:
        raise SystemExit("kcore_walk: /proc/iomem hides the memory: be root")
    return found


def variable(core, name):
    """The value of a variable of the kernel."""
    with open("/proc/kallsyms") as lines:
        for line in lines:
            fields = line.split()
            if len(fields) == 3 and fields[2] == name:
                return struct.unpack("<Q", core.read(int(fields[0], 16), 8))[0]
    raise SystemExit("kcore_walk: the kernel does not list " + name)


def walk(core, ram, mark):
    """Pages that are mapped, and those of them with the mark."""
    base = core.direct_map(ram)
    shifts = [39, 30, 21, 12]
    if core.note.get("NUMBER(pgtable_l5_enabled)") == "1":
        shifts.insert(0, 48)
    tables = {}

    def table(addr):
        if addr not in tables:
            tables[addr] = struct.unpack("<512Q", core.read(addr, 4096))
        return tables[addr]

    root = int(core.note["SYMBOL(init_top_pgt)"], 16)
    mapped = marked = 0
    at, end = ram[0][0], ram[-1][1]
    while at < end:
        entries = table(root)
        for shift in shifts:
            entry = entries[base + at >> shift & 511]
            leaf = shift == 12 or (shift <= 30 and entry & LARGE)
            if leaf or not entry & PRESENT:
                break
            entries = table(base + (entry & ADDRESS & ~mark))
        after = min((at >> shift) + 1 << shift, end)
        if entry & PRESENT:
            pages = after - at >> 12
            mapped += pages
            marked += pages if entry & mark else 0
        at = after
    return mapped, marked


def main(argv):
    ap = argparse.ArgumentParser(
        description="Count the pages that this guest shares with its host.")
    ap.add_argument("--tdx", action="store_true", help="on Intel TDX")
    ap.add_argument("--mark", type=lambda text: int(text, 16),
                    help="the mark of private pages, for a test")
    args = ap.parse_args(argv)
    core, ram = Core(), ram_ranges()
    if args.tdx:
        mark = variable(core, "cc_mask")
        before = variable(core, "nr_shared")
        mapped, shared = walk(core, ram, mark)
        after = variable(core, "nr_shared")
        print("mapped=%d shared=%d kernel=%s" % (
            mapped, shared, before if before == after else "changed"))
        return 0
    mark = args.mark or int(core.note.get("NUMBER(sme_mask)", 0)) % 2 ** 64
    if not mark:
        raise SystemExit("kcore_walk: this kernel has no mark of private pages")
    mapped, marked = walk(core, ram, mark)
    print("mapped=%d shared=%d" % (mapped, mapped - marked))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
