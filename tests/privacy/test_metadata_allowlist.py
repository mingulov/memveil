#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Metadata-allowlist audit: no payload channel exists to misuse.

Statically audits the product tree: schemas expose no
payload/key/address/cmdline/environment property; the eBPF
probes read only their frozen per-file kernel sites (checked
probe reads plus one map-slot volatile load) with no
user-memory, skb, debug, or perf-output helper; Rust reads
only allowlisted environment names (SUDO_UID and SUDO_GID ownership-only for sudo
capture hand-back, never persisted or attested, plus the
MEMVEIL_* test-child coordination namespace) and no /proc
cmdline or environ file; and the CLI flag set exactly
matches the frozen inventory (any new flag fails here until
reviewed).
"""

import glob
import json
import contextlib
import copy
import io
import os
import re
import sys
import tempfile

TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(TESTS)
RUST = REPO

FORBIDDEN_PROPS = {
    "payload", "payload_bytes", "key", "key_material", "private_key",
    "password", "pin", "content_hash", "sha256", "raw_address",
    "virtual_address", "dma_address", "phys_addr", "command_line",
    "cmdline", "environ", "env_dump", "environment_dump", "hostname",
    "username", "ip_address", "mac_address",
    # Who was running: no schema names a process or thread.
    "comm", "pid", "tgid", "observer_context",
}

# --strict: parse_report_args/parse_record_args select partial-evidence exit policy.
# These existing selectors add no collection, environment or payload source.
ALLOWED_FLAGS = {
    "--allow-partial", "--capability",
    "--device", "--duration", "--format", "--help", "--load-check",
    "--max-events-bytes", "--output", "--strict",
    # Existing public selectors of the activity presentation.
    "--bins", "--pool-windows",
    # observe-after is bounded guest time via a checked local pipe.
    # --metrics chooses the text of the same checked report.
    "--metrics", "--observe-after-ms",
    # Keeps fewer records, chosen by a number that the probes count themselves.
    "--one-of",
    # How long `shared` records after its command ended. The command itself
    # comes after `--` and reaches no capture.
    "--after",
    # Names an earlier capture directory; the path is opened and never stored.
    "--since",
    # Shows such a directory again and records nothing.
    "--from",
    # Limits for the exit status: a size, and the name of a module to compare.
    "--fail-if-grown", "--fail-if-kept",
    "--fail-if-over", "--fail-if-stray",
    # A folder whose disk is looked at. The path finds the mount and is never
    # stored; the capture has a number and encrypted, plain or unknown.
    "--fail-if-plain", "--folder",
    # A file with names of kernel functions. The capture has the names that a
    # hook used, and they are names that this kernel has.
    "--hooks",
    # A new file for test frameworks with the verdicts of the limits. The
    # path is never stored.
    "--junit",
}

# SUDO_UID/SUDO_GID reviewed 2026-10-11: read once by
# record's sudo ownership hand-back to learn the invoking
# user's ids. They select no artifact, enter no capture,
# report, provenance, or receipt, and are never
# attested; any other use fails review here.
# `shared` reads the same two to start its command as that user,
# and to open the capture of --since with that user's rights only.
# PATH: `shared` looks its command up there and names no result;
# `doctor` looks whether it finds this program and `sudo` there.
# MEMVEIL_* is the test-child coordination namespace.
ALLOWED_ENV = {"PATH", "SUDO_UID", "SUDO_GID"}

FORBIDDEN_BPF = (
    "bpf_probe_read_user", "bpf_probe_read_compat",
    "bpf_probe_write_user", "bpf_printk", "bpf_trace_printk",
    "perf_event_output", "bpf_skb_", "bpf_xdp_",
    "bpf_get_current_comm", "get_current_comm", "virt_to_phys",
    "bpf_probe_read_kernel_str", "bpf_d_path",
)


def check(name, cond, detail=""):
    if not cond:
        print("FAIL %s %s" % (name, detail))
        sys.exit(1)
    print("ok %s" % name)


VAR_LIT_RE = r'(?:std::env::|env::)var(?:_os)?\(\s*"([A-Z0-9_]+)"'
VAR_IDENT_RE = r'(?:std::env::|env::)var(?:_os)?\(\s*([A-Z][A-Z0-9_]*)\s*\)'
CONST_RE = r'const\s+([A-Z][A-Z0-9_]*)\s*:\s*&str\s*=\s*"([A-Z0-9_]+)"'


def env_names_in(code):
    """Environment names read by Rust code: direct literals plus
    const-indirected sentinels resolved from their definitions."""
    names = set(re.findall(VAR_LIT_RE, code))
    consts = dict(re.findall(CONST_RE, code))
    for ident in re.findall(VAR_IDENT_RE, code):
        if ident in consts:
            names.add(consts[ident])
    return names


def self_check_extractor():
    # Every read spelling must be audited: a forbidden name
    # in any form has to surface here otherwise env-frozen
    # below would pass it silently.
    direct = ('let a = std::env::var("MEMVEIL_DIRECT");\n'
              'let b = env::var("FORBIDDEN_DIRECT");\n'
              'let c = std::env::var_os("FORBIDDEN_OS");')
    check("env-pattern-direct",
          env_names_in(direct) == {"MEMVEIL_DIRECT", "FORBIDDEN_DIRECT",
                                   "FORBIDDEN_OS"},
          sorted(env_names_in(direct)))
    indirect = ('const SENTINEL: &str = "MEMVEIL_INDIRECT";\n'
                'if std::env::var(SENTINEL).is_ok() {}\n'
                'const OTHER: &str = "FORBIDDEN_INDIRECT";\n'
                'let _ = env::var(OTHER);')
    check("env-pattern-indirect",
          env_names_in(indirect) == {"MEMVEIL_INDIRECT",
                                     "FORBIDDEN_INDIRECT"},
          sorted(env_names_in(indirect)))


def schema_props(path):
    names = set()
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "properties" and isinstance(v, dict):
                    names.update(v.keys())
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(json.load(open(path)))
    return names


def forbidden_props(path):
    return sorted(schema_props(path) & FORBIDDEN_PROPS)


def self_check_schema_walker():
    # A name deep inside arrays and conditions must still be found.
    hidden = {"properties": {"comm": {"type": "string"}}}
    nested = {"properties": {"rows": {"items": {"allOf": [{"then": hidden}]}}}}
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "made-up.schema.json")
        with open(path, "w") as handle:
            json.dump(nested, handle)
        found = forbidden_props(path)
    check("schema-walker-finds-nested-name", found == ["comm"], found)


# An address or a page of memory in hex, a path, or a mail address.
PRIVATE_VALUE = re.compile(r"0x[0-9a-f]{6}|\bffff[0-9a-f]{8}|(^|[\s:=(])/[A-Za-z]|@[A-Za-z]")


def private_in(doc):
    """Forbidden names and values in one recorded JSON document."""
    bad = []
    def walk(o):
        if isinstance(o, dict):
            bad.extend(k for k in o if k in FORBIDDEN_PROPS)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str) and PRIVATE_VALUE.search(o):
            bad.append(o)
    walk(doc)
    return bad


def audit_recorded_examples():
    # The shipped examples that were recorded on a real machine.
    planted = {"a": [{"comm": "x"}, "at 0xffff888100000000", "read /home/me", "me@host"]}
    check("recorded-example-audit-finds-planted", len(private_in(planted)) == 4,
          private_in(planted))
    audited = []
    for path in sorted(glob.glob(os.path.join(REPO, "examples", "*", "session.json"))):
        with open(path) as handle:
            session = json.load(handle)
        if session["synthetic"]:
            continue
        with open(os.path.join(os.path.dirname(path), "events.ndjson")) as handle:
            docs = [session] + [json.loads(line) for line in handle]
        name = os.path.basename(os.path.dirname(path))
        bad = [b for doc in docs for b in private_in(doc)]
        check("recorded-example-%s" % name, not bad, bad[:5])
        audited.append(name)
    check("recorded-examples-present", audited == ["lifecycle-copy", "real-capture", "shared"], audited)


def audit_flags(flags):
    check("flags-frozen", flags == ALLOWED_FLAGS,
          "extra %s missing %s"
          % (sorted(flags - ALLOWED_FLAGS), sorted(ALLOWED_FLAGS - flags)))


def self_check_flag_audit():
    for changed in (ALLOWED_FLAGS | {'--dump-payload'}, ALLOWED_FLAGS - {'--strict'}):
        rejected = False
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                audit_flags(changed)
            except SystemExit as exc:
                rejected = exc.code == 1
        check('flags-sensitivity', rejected, 'flag inventory mutation was accepted')


def stack_as_names(code):
    # A stack is read once and printed as symbol names without offsets
    # (`%ps`, in frames.rs), into a kernel map. A ring record carries a hash
    # of that text, never a frame.
    stacks = len(re.findall(r"bpf_get_stack\s*\(", code))
    prints = len(re.findall(r"bpf_snprintf\s*\(", code))
    formats = re.findall(r'b"(%[^"]*)"', code)
    return (stacks, prints, formats) == (1, 1, ["%ps\\0"])


def audit_stack(base, code):
    check("bpf-stack", stack_as_names(code), base)
    for old, new in (("%ps", "%pS"), ("%ps", "%px"),
                     ("bpf_get_stack(", "bpf_get_stack(x); bpf_get_stack("),
                     ("bpf_snprintf(", "bpf_snprintf(x); bpf_snprintf(")):
        mutant = code.replace(old, new)
        check("bpf-stack-sensitivity",
              mutant != code and not stack_as_names(mutant), new)


def fact_shape(node):
    # Every exposure source shares this closed event envelope.
    fields = set("""evidence_id source_id epoch operation_id
        kind direction object_token generation bytes bytes_reason
        entries device_index queue_index queue_size uses
        native_result caller_class peer_class observed_interval semantics quality""".split())
    return (node.get("additionalProperties") is False
            and set(node.get("properties", {})) == fields)


def audit_fact_event():
    with open(os.path.join(REPO, "schemas", "event-v0.7.schema.json")) as handle:
        event = json.load(handle)
    nodes = [arm["then"]["properties"]["data"] for arm in event["allOf"]
             if arm.get("if", {}).get("properties", {}).get("kind", {}).get("const")
             == "exposure_fact"]
    check("fact-envelope-frozen", len(nodes) == 1 and fact_shape(nodes[0]))
    mutated = copy.deepcopy(nodes[0])
    mutated["properties"]["unreviewed"] = {"type": "string"}
    check("fact-field-drift-rejected", not fact_shape(mutated))


def strip_line_comments(text):
    return "\n".join(
        line for line in text.split("\n")
        if not re.match(r"\s*//", line))


def main():
    self_check_extractor()
    self_check_flag_audit()
    self_check_schema_walker()
    audit_recorded_examples()
    schemas = sorted(glob.glob(os.path.join(REPO, "schemas", "*.json")))
    check("schemas-present", len(schemas) == 5, "%d files" % len(schemas))
    for path in schemas:
        bad = forbidden_props(path)
        check("schema-%s" % os.path.basename(path), not bad,
              "forbidden %s" % bad)
    progs = sorted(glob.glob(os.path.join(
        RUST, "crates", "ebpf", "src", "*.rs")) + glob.glob(os.path.join(
        RUST, "crates", "ebpf", "src", "bin", "*.rs")))
    check("bpf-present", len(progs) >= 1)
    # Frozen per-file audit: (bpf_probe_read_kernel_buf,
    # bpf_probe_read_kernel, read_volatile) call sites in code
    # (full-line comments stripped; string literals carry no
    # primitive names). Attempt reads the device name through
    # one checked buffer read; copy reads kernel words through
    # three checked width readers plus the trampoline frame
    # pointer from its own BPF stack (used only as a claim-map
    # key, never emitted); common carries one map-slot
    # volatile load (shared-map access, not a kernel read);
    # gate reads only its own map slot;
    # lifecycle reads nothing (fentry args only); channel
    # bins wire programs and maps without reads. A new probe
    # file, or a new read in an old file, fails here until
    # reviewed. The direct-map
    # bin reads table-entry words (never frame contents)
    # and the default bounce pool's range and list links
    # through one checked width reader; only class counts,
    # the pool's size and state, the cursor, and status
    # cross the maps (the range stays on the probe's
    # stack; gap evidence
    # carries sizes and reasons only: slot numbers are
    # guest frame numbers and never persist, while
    # kallsyms addresses never persist either). In a guest
    # that Hyper-V isolates it also gives the program one
    # word at an address that the program names: links and
    # numbers of the kernel's list of shared pages, and
    # sizes and states of its device channels. Of these
    # only counts of pages and channels are stored. The
    # lifetimes bin reads two u64 (task birth at the
    # host-resolved tabled offset, and the direct map's
    # base) through two checked width readers; the first
    # page of each range crosses the ring with tokens,
    # generations, counts, timestamps, and results. Page
    # and base stay in process memory while recording:
    # never stored, logged, or shown. A program of its own
    # takes the caller's stack of a share, which is no read
    # site here: the stack audit above pins it. The dma
    # bin reads queue-identity words (vdev/queue
    # indices at host-resolved tabled offsets) through
    # five checked width reads; pairing keys stay in
    # kernel maps and only tokens, generations, counts,
    # timestamps, sizes, and results cross the ring.
    read_sites = {
        "attempt.rs": (1, 0, 0),
        "copy.rs": (0, 3, 0),
        # The word of the trampoline that tells one call from another; it stays
        # in the probes' own table.
        "fallback.rs": (0, 1, 0),
        "lifecycle.rs": (0, 0, 0),
        # The words above a program's context and the call before the caller
        # they name; both stay in the probe (`direct_caller`).
        "common.rs": (0, 2, 1),
        "gate.rs": (0, 0, 0),
        "frames.rs": (0, 0, 0),
        "bin/attempt.rs": (0, 0, 0),
        # It counts by device and stack, both as names, and sends no record.
        "bin/callers.rs": (0, 0, 0),
        "bin/copy.rs": (0, 0, 0),
        "bin/lifecycle.rs": (0, 0, 0),
        "bin/direct_map.rs": (0, 1, 0),
        "bin/lifetimes.rs": (0, 2, 0),
        "bin/dma.rs": (0, 5, 0),
        # One byte of its own map, to make the kernel skip a kprobe.
        "bin/loss_check.rs": (1, 0, 0),
        # It counts by the name of the backing device and sends no record.
        "bin/writeback.rs": (0, 0, 0),
    }
    # One text each: the name of a device in the record of the tracepoint. The
    # second goes to user space in a map, which finds the kind of the disk by it.
    texts_of = ("bin/callers.rs", "bin/writeback.rs")
    got_files = sorted(
        os.path.relpath(p, os.path.join(RUST, "crates", "ebpf", "src"))
        for p in progs)
    check("bpf-files-frozen", got_files == sorted(read_sites),
          got_files)
    audit_fact_event()
    with open(os.path.join(RUST, "crates", "ebpf", "src", "frames.rs")) as file:
        frames = strip_line_comments(file.read())
    for path in progs:
        base = os.path.relpath(
            path, os.path.join(RUST, "crates", "ebpf", "src"))
        text = open(path).read()
        code = strip_line_comments(text)
        if base in ("bin/lifetimes.rs", "bin/callers.rs"):
            audit_stack(base, code + frames)
        elif base != "frames.rs":
            check("bpf-no-stack", "bpf_get_stack" not in code
                  and "bpf_snprintf" not in code, base)
        for token in FORBIDDEN_BPF:
            if base in texts_of and token == "bpf_probe_read_kernel_str":
                continue
            check("bpf-no-%s" % token.replace("bpf_", ""),
                  token not in text, base)
        buf = len(re.findall(r"bpf_probe_read_kernel_buf\s*\(", code))
        krnl = len(re.findall(r"bpf_probe_read_kernel\s*\(", code))
        volat = len(re.findall(r"read_volatile\s*\(", code))
        check("bpf-read-sites",
              (buf, krnl, volat) == read_sites[base],
              "%s has %d+%d+%d sites" % (base, buf, krnl, volat))
        texts = len(re.findall(r"bpf_probe_read_kernel_str\s*\(", code))
        check("bpf-text-sites", texts == (base in texts_of),
              "%s has %d" % (base, texts))

    flags = set()
    for path in glob.glob(os.path.join(RUST, "src", "cli", "*.rs")):
        # Product code only: unit tests live inline below
        # `mod tests` and name bogus flags for refusal pins.
        # (Fail-closed: product code after a tests module
        # would drop real flags and trip flags-frozen.)
        product = open(path).read().split("\nmod tests {")[0]
        flags.update(re.findall(r'"(--[a-z0-9-]+)"', product))
    audit_flags(flags)

    env_names = set()
    proc_hits = []
    for path in glob.glob(os.path.join(RUST, "src", "**", "*.rs"),
                          recursive=True):
        text = open(path).read()
        # Code and string literals only: line comments may
        # name the paths they refuse to read.
        code = strip_line_comments(text)
        env_names.update(env_names_in(code))
        for token in ("/proc/self/cmdline", "/proc/self/environ",
                      "/proc/self/mem", "BEGIN PRIVATE", "getpass"):
            if token in code:
                proc_hits.append("%s:%s" % (path, token))
    foreign = sorted(n for n in env_names
                     if n not in ALLOWED_ENV
                     and not n.startswith("MEMVEIL_"))
    check("env-frozen", not foreign, "extra %s" % foreign)
    check("no-proc-mem", not proc_hits, "; ".join(proc_hits[:5]))


def test_no_channel_for_private_data():
    assert not main()
