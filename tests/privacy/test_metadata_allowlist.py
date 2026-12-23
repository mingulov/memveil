#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Metadata-allowlist audit: no payload channel exists to misuse.

Statically audits the product tree: schemas expose no
payload/key/address/cmdline/environment property; the eBPF
probes read only their frozen per-file kernel sites (checked
probe reads plus one map-slot volatile load) with no
user-memory, skb, debug, or perf-output helper; Rust reads
only allowlisted environment names (LMB_NATIVE_LIB read
then ignored for artifact selection, MEMVEIL_SIGBLK for the
signal guard, SUDO_UID and SUDO_GID ownership-only for sudo
capture hand-back, never persisted or attested, plus the
MEMVEIL_* test-child coordination namespace) and no /proc
cmdline or environ file; and the CLI flag set exactly
matches the frozen inventory (any new flag fails here until
reviewed). Exits nonzero on the first violation.
"""

import glob
import json
import contextlib
from collections import Counter
import copy
import io
import os
import re
import runpy
import sys

TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(TESTS)
RUST = REPO

# Registered schema filenames, the single source of truth shared
# with the schema self-test (tools/validate-schemas pins each
# file's $id to its name). Schema identity below always verifies
# against this set; a document's own $id is never trusted.
VALIDATOR = runpy.run_path(os.path.join(REPO, "tools", "validate-schemas"))
# Reserved contract-review schemas (provenance gate's
# reserved pins): shipped for offline validation while
# current readers still refuse them. Registered here so
# their verified identity resolves; the observer
# exemption still covers event schemas alone.
RESERVED_SCHEMA_FILES = frozenset({
    "confidential-guest-manifest-v1.schema.json",
    "confidential-range-manifest-v1.schema.json",
    "event-v0.2.0.schema.json",
    "report-v0.2.0.schema.json",
    "session-v0.2.0.schema.json",
})
REGISTERED_SCHEMA_FILES = (frozenset(VALIDATOR["SCHEMA_FILES"])
                           | RESERVED_SCHEMA_FILES)
_REGISTERED_DOCS = {}


def _matches_registered(name, doc):
    """True when `doc` equals the registered file `name` on
    disk: an unattested identity claim verifies only as the
    genuine registered content, never by $id alone. Missing
    or unreadable files verify nothing (fail closed)."""
    if name not in REGISTERED_SCHEMA_FILES:
        return False
    if name not in _REGISTERED_DOCS:
        try:
            with open(os.path.join(REPO, "schemas", name)) as handle:
                _REGISTERED_DOCS[name] = json.load(handle)
        except (OSError, ValueError):
            return False
    return doc == _REGISTERED_DOCS[name]

FORBIDDEN_PROPS = {
    "payload", "payload_bytes", "key", "key_material", "private_key",
    "password", "pin", "content_hash", "sha256", "raw_address",
    "virtual_address", "dma_address", "phys_addr", "command_line",
    "cmdline", "environ", "env_dump", "environment_dump", "hostname",
    "username", "ip_address", "mac_address",
}

# comm/pid/tgid reviewed 2026-11-22: the event schema's
# reserved observer_context block names the observing
# execution context (cpu/pid/tgid/comm/cgroup_id under
# relation execution_context_only). The shipped collector
# never sets it, no renderer emits it (pinned by the canary
# suites), and foreign captures re-persist it verbatim, so
# these three names are allowed ONLY inside that block, in
# event schemas. Any new identity-shaped name, any of these
# names outside the block, any change to the block's frozen
# shape, or the block appearing in any non-event schema
# fails review here.
REVIEWED_ALLOWED_PROPS = {"comm", "pid", "tgid"}
OBSERVER_FROZEN_PROPS = {"cpu", "pid", "tgid", "comm", "cgroup_id", "relation"}

# The reviewed observer block lives at exactly these schema
# path segments: the walker compares segment vectors, never a
# joined string, so only equality exempts and a "/" inside a
# key cannot collide with the reviewed path.
OBSERVER_EXACT_PATH = ("properties", "observer_context")
OBSERVER_PARENT_PATH = ("properties",)


def event_schema(schema_id):
    """True for event schemas: the leak exemption covers the
    reviewed slot there only. `schema_id` is always a verified
    registered filename (or ""), never a document's own $id, so
    an unreviewed schema claiming an event- ID still fails. Any
    other schema gaining an observer_context block fails, even a
    byte-identical one, because that block was never reviewed
    for that schema. The exemption cannot smuggle new names:
    the unscoped freeze below still demands the byte-identical
    node."""
    return schema_id.startswith("event-")

# The frozen observer block, byte-identical in every event
# schema carrying it: property inventory, value bounds, and
# the relation const. Any drift fails review here.
OBSERVER_FROZEN = {
    "additionalProperties": False,
    "description": "Execution context only, unless a separate "
                   "adapter proves ownership.",
    "properties": {
        "cgroup_id": {"$ref": "#/$defs/opaque_id"},
        "comm": {"maxLength": 64, "type": "string"},
        "cpu": {"maximum": 1048575, "minimum": 0,
                "type": "integer"},
        "pid": {"maximum": 4194304, "minimum": 0,
                "type": "integer"},
        "relation": {"const": "execution_context_only"},
        "tgid": {"maximum": 4194304, "minimum": 0,
                 "type": "integer"},
    },
    "required": ["relation"],
    "type": "object",
}

# --profiles-dir reviewed 2026-10-11: a profile/receipt
# directory selector (read by doctor/record, read and
# written by qualify). It adds no data source, no
# payload/cmdline/environ access, and no exfiltration
# channel; the invoking operator chooses which profile
# set to trust, exactly like --profile/--object.
# --compact: cli/top.rs parse_top_args selects presentation only.
# --full: cli/top.rs parse_top_args selects full per-refresh
# reports instead of headlines. Both add no collection,
# environment or payload source.
# --strict: parse_report_args/parse_top_args/parse_record_args select partial-evidence exit policy.
# --profile-id: cli/bind.rs parse_bind_args names the profile being generated.
# These existing selectors add no collection, environment or payload source.
# --journal-object: cli/record.rs + cli/qualify.rs + cli/doctor.rs
# (+ top live forwarding) select the journal object override
# for an explicit path. --journal-callers: the same parsers
# enable bounded caller classification. Both require
# conversion-journal (parse-time refusal otherwise), add no
# data source beyond the journal channel, and never export
# addresses, frames, or task names.
ALLOWED_FLAGS = {
    "--allow-partial", "--bridge", "--capability", "--cp-object",
    "--device", "--duration", "--format", "--full", "--help",
    "--interval", "--json", "--lc-object", "--load-check",
    "--long-lived-after", "--max-events-bytes", "--max-line-bytes",
    "--max-session-bytes", "--object", "--output", "--profile",
    "--profiles-dir", "--compact", "--strict", "--profile-id",
    "--journal-object", "--journal-callers", "--journal-profile",
    # Existing public selectors: profile/object for a packaged hook, exact
    # source/metric/role/context names, report policy and replay presentation.
    "--host-object", "--host-profile", "--bins", "--compare-at", "--metric",
    "--left-epoch", "--left-role", "--left-workload", "--right-epoch",
    "--right-role", "--right-workload", "--no-wait", "--policy",
    "--pool-windows", "--refresh-range", "--show-samples",
    # 0.5 opt-in controls. No arbitrary commands, capture paths or payload:
    # observe-after is bounded guest time via a checked local pipe; quality
    # selects registered source channels; profile context is caller-declared.
    # --assessment renders scoped observations from the existing checked report.
    "--assessment", "--completed-bytes", "--context", "--deadline", "--epoch", "--expect", "--explain",
    "--input-class", "--observe-after-ms", "--require-channels",
    "--source", "--source-profile", "--vary", "--workload",
    # Reloads the sev-guest module before the window under trial journal
    # probes; records only share and restore counts, never their pages.
    "--exercise-sev-guest",
    # How long `shared` records after its command ended. The command itself
    # comes after `--` and reaches no capture.
    "--after",
    # Names an earlier capture directory; the path is opened and never stored.
    "--since",
}

# SUDO_UID/SUDO_GID reviewed 2026-10-11: read once by
# record's sudo ownership hand-back to learn the invoking
# user's ids. They select no artifact, enter no capture,
# report, provenance, or receipt, and are never
# attested; any other use fails review here.
# `shared` reads the same two to start its command as that user,
# and to open the capture of --since with that user's rights only.
# PATH: `shared` looks its command up there and names no result;
# `doctor` looks whether it finds this program there.
# LMB_NATIVE_LIB is read then ignored (the statically linked
# loader takes no environment-selected bridge); MEMVEIL_SIGBLK
# arms the signal guard; MEMVEIL_* is otherwise the
# test-child coordination namespace.
ALLOWED_ENV = {"LMB_NATIVE_LIB", "MEMVEIL_SIGBLK", "PATH", "SUDO_UID", "SUDO_GID"}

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
    direct = ('let a = std::env::var("LMB_NATIVE_LIB");\n'
              'let b = env::var("FORBIDDEN_DIRECT");\n'
              'let c = std::env::var_os("FORBIDDEN_OS");')
    check("env-pattern-direct",
          env_names_in(direct) == {"LMB_NATIVE_LIB", "FORBIDDEN_DIRECT",
                                   "FORBIDDEN_OS"},
          sorted(env_names_in(direct)))
    indirect = ('const SENTINEL: &str = "MEMVEIL_SIGBLK";\n'
                'if std::env::var(SENTINEL).is_ok() {}\n'
                'const OTHER: &str = "FORBIDDEN_INDIRECT";\n'
                'let _ = env::var(OTHER);')
    check("env-pattern-indirect",
          env_names_in(indirect) == {"MEMVEIL_SIGBLK",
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


def schema_blocks(doc, origin=None):
    """Every (path segments, property-name set, object node,
    verified schema id) for object schemas carrying properties,
    so identity-shaped names can be contained to their reviewed
    block and the block's frozen shape (bounds and consts
    included) can be pinned, not just its key inventory. The
    reviewed slot is pinned even when shapeless, so a
    present-but-propertyless observer node fails the freeze
    loudly instead of passing vacuously by never entering the
    walk. `origin` is the registered filename the document was
    read from; without one the document's own $id verifies
    only when it names a registered file whose on-disk content
    the document equals, so an unreviewed schema claiming an
    event- ID — registered or not — is never exempt."""
    found = []
    if origin is None:
        claimed = doc.get("$id", "") if isinstance(doc, dict) else ""
        verified = claimed if _matches_registered(claimed, doc) else ""
    else:
        verified = origin if origin in REGISTERED_SCHEMA_FILES else ""
    def walk(o, path):
        if isinstance(o, dict):
            if isinstance(o.get("properties"), dict):
                found.append((path, set(o["properties"].keys()),
                              o, verified))
            if path == OBSERVER_PARENT_PATH and "observer_context" in o:
                child = o["observer_context"]
                if not (isinstance(child, dict)
                        and isinstance(child.get("properties"), dict)):
                    found.append((OBSERVER_EXACT_PATH, set(),
                                  child, verified))
            for k, v in o.items():
                walk(v, path + (k,))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + (i,))
    walk(doc, ())
    return found


def observer_frozen_ok(blocks):
    return all(node == OBSERVER_FROZEN
               for where, props, node, schema in blocks
               if where == OBSERVER_EXACT_PATH)


def observer_leaked(blocks):
    return sorted({n for where, props, node, schema in blocks
                   if not (where == OBSERVER_EXACT_PATH
                           and event_schema(schema))
                   for n in props & REVIEWED_ALLOWED_PROPS})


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


def journal_inventory(code):
    helpers = set(re.findall(r"\b(bpf_[a-z0-9_]+)\s*\(", code))
    expected = {"bpf_get_current_task", "bpf_probe_read_kernel",
                "bpf_ktime_get_ns", "bpf_get_stack",
                "bpf_get_smp_processor_id"}
    return (helpers == expected
            and code.count("bpf_probe_read_kernel(") == 1
            and code.count("bpf_get_stack(") == 1
            and "mv_jr_offs" in code
            and "reserve_bytes(" in code
            and ".submit(0)" in code
            and "NO_ADDRESSES" in code
            and "NO_FRAMES" in code
            and "NO_TASK_NAMES" in code)


def audit_journal_inventory(code):
    check("journal-helper-field-inventory", journal_inventory(code))
    for mutant in (code + "\nbpf_unknown_helper();",
                   code.replace("bpf_probe_read_kernel(",
                                "bpf_probe_read_user("),
                   code.replace("reserve_bytes(", "reserve_bytes_x("),
                   code + "\nbpf_probe_read_kernel(extra);"):
        check("journal-inventory-sensitivity", not journal_inventory(mutant))


def audit_buffers_user_reads(code):
    # The buffers ioctl legs bind the UAPI-fixed allocation
    # struct (len at entry, fd result at exit) through
    # exactly two checked user reads at the frozen offsets;
    # any third user read, or a read off those offsets,
    # fails here until reviewed.
    sites = [line for line in code.splitlines()
             if re.search(r"bpf_probe_read_user\s*\(", line)]
    check("bpf-buffers-user-reads", len(sites) == 2,
          "%d sites" % len(sites))
    for site in sites:
        check("bpf-buffers-user-offset",
              "MV_BF_ALLOC_LEN_OFF" in site
              or "MV_BF_ALLOC_FD_OFF" in site,
              site.strip()[:80])


def lifetimes_stack(code):
    # The caller's stack is read once and printed as symbol names without
    # offsets (`%ps`), into a kernel map. The ring record carries a hash of
    # that text, never a frame.
    stacks = len(re.findall(r"bpf_get_stack\s*\(", code))
    prints = len(re.findall(r"bpf_snprintf\s*\(", code))
    formats = re.findall(r'b"(%[^"]*)"', code)
    return (stacks, prints, formats) == (1, 1, ["%ps\\0"])


def audit_lifetimes_stack(code):
    check("bpf-lifetimes-stack", lifetimes_stack(code))
    for old, new in (("%ps", "%pS"), ("%ps", "%px"),
                     ("bpf_get_stack(", "bpf_get_stack(x); bpf_get_stack("),
                     ("bpf_snprintf(", "bpf_snprintf(x); bpf_snprintf(")):
        mutant = code.replace(old, new)
        check("bpf-lifetimes-stack-sensitivity",
              mutant != code and not lifetimes_stack(mutant), new)


# Three host-facing producers, reviewed as guest-side metadata only. In
# particular no GHCB page, VE argument, VMBus payload/GUID, raw IDs or address
# is covered. This pins source inventory, not verifier or hardware approval.
HOST_HELPERS = {
    "bin/host_ghcb.rs": {"bpf_ktime_get_ns": 2, "bpf_get_smp_processor_id": 2,
                         "bpf_get_current_task": 1,
                         "bpf_probe_read_kernel": 1},
    "bin/host_tdx.rs": {"bpf_ktime_get_ns": 3, "bpf_get_current_task": 1,
                        "bpf_probe_read_kernel": 1, "func_arg_cnt": 5},
    "bin/host_vmbus.rs": {"bpf_ktime_get_ns": 1},
}
HOST_CONTEXT = {
    "bin/host_ghcb.rs": {"ret()": 1},
    "bin/host_tdx.rs": {"arg(0)": 4, "arg(1)": 4, "arg(2)": 4,
                        "ret()": 3, "as_ptr()": 5},
    "bin/host_vmbus.rs": {"read_at::<T>(offasusize)": 1},
}
VMBUS_U32_SLOTS = set("""
    ONOFFER_RELID RESCIND_RELID OPEN_RELID OPEN_GPADL OPEN_RESULT_RELID
    OPEN_RESULT_STATUS CLOSE_RELID RELEASE_RELID HEADER_RELID HEADER_GPADL
    BODY_GPADL CREATED_RELID CREATED_GPADL CREATED_STATUS TEARDOWN_RELID
    TEARDOWN_GPADL TORNDOWN_GPADL MODIFY_RELID MODIFY_RESP_RELID MODIFY_RESP_STATUS
""".split())
VMBUS_I32_SLOTS = set("""
    OPEN_RET CLOSE_RET RELEASE_RET HEADER_RET BODY_RET TEARDOWN_RET
    NEGOTIATE_RET REQUEST_RET MODIFY_RET TL_CONNECT_RET
""".split())
HOST_WIRE_FIELDS = tuple(tuple(field.split(":")) for field in """
    u32:MAGIC u16:VERSION u16:KIND u16:FLAGS u16:SOURCE u64:SEQ u64:ENTRY_NS
    u64:EXIT_NS u64:TOKEN u64:GENERATION u64:EPOCH i32:PAGES i32:RESULT u16:AUX
""".split())
HOST_WIRE_VALUES = {
    "bin/host_ghcb.rs": ["""MV_HT_GHCB_USE MV_HT_FLAG_MATCHED|MV_HT_FLAG_HAS_RESULT
        MV_HT_SOURCE_GHCB sequence entry_ns exit_ns op 0 epoch 0 result 0"""],
    "bin/host_tdx.rs": ["""emit.kind MV_HT_FLAG_MATCHED|MV_HT_FLAG_HAS_RESULT
        MV_HT_SOURCE_TDX_CONVERSIONS sequence emit.entry_ns emit.exit_ns emit.op
        0 emit.epoch emit.pages emit.result emit.aux""",
        """MV_HT_VE_OBSERVE MV_HT_FLAG_HAS_RESULT MV_HT_SOURCE_TDX_VE sequence
        0 now op 0 epoch 0 result 0"""],
    "bin/host_vmbus.rs": ["""emit.kind ifemit.has_result{MV_HT_FLAG_HAS_RESULT}else{0}
        MV_HT_SOURCE_VMBUS ctl.seq ctl.now ctl.now emit.token emit.generation
        ctl.epoch 0 ifemit.has_result{emit.result}else{0} emit.aux"""],
}


def compact_code(text):
    return re.sub(r"\s+", "", text)


def host_inventory(base, code):
    helpers = Counter(re.findall(
        r"\b(bpf_[a-z0-9_]+|func_arg_cnt)\s*(?:::<[^>]+>)?\s*\(", code))
    accesses = Counter(compact_code(call) for call in re.findall(
        r"\bctx\s*\.\s*(\w+(?:\s*::\s*<[^>]+>)?\s*\([^()]*\))", code))
    if helpers != HOST_HELPERS[base] or accesses != HOST_CONTEXT[base]:
        return False
    if base != "bin/host_vmbus.rs":
        # Both pairing paths consult only the BTF-resolved task birth word.
        if "bpf_probe_read_kernel(task.wrapping_add(off)as*constu64)" not in compact_code(code):
            return False
    else:
        slots = Counter(re.findall(r"\bmv_read_([ui]32)\(ctx, SLOT_([A-Z_]+)\)", code))
        expected = Counter((width, name) for width, names in
                           (("u32", VMBUS_U32_SLOTS), ("i32", VMBUS_I32_SLOTS))
                           for name in names)
        if slots != expected:
            return False
    writers = code.split("let mut payload = [0u8; MV_HT_LEN];")[1:]
    nr = len(HOST_WIRE_VALUES[base])
    if (len(writers) != nr or code.count(".reserve_bytes(") != nr
            or code.count(".submit(") != nr
            or len(re.findall(r"\bpayload\b", code)) != nr * (len(HOST_WIRE_FIELDS) + 2)):
        return False
    for writer, values in zip(writers, HOST_WIRE_VALUES[base]):
        puts = re.findall(r"\bput_(u16|u32|u64|i32)\(\s*&mut payload,\s*"
                          r"MV_HT_OFF_([A-Z_]+),\s*(.*?)\);", writer, re.S)
        if tuple(row[:2] for row in puts) != HOST_WIRE_FIELDS:
            return False
        if ([compact_code(row[2]).rstrip(",") for row in puts]
                != ["MV_HT_MAGIC", "MV_HT_VERSION", *values.split()]):
            return False
        if not re.search(r"MV_HOST\.reserve_bytes\(MV_HT_LEN, 0\).*?"
                         r"wire\.copy_from_slice\(&payload\);\s*(?://[^\n]*\n\s*)*"
                         r"wire\.submit\(BPF_RB_NO_WAKEUP as u64\);",
                         writer, re.S):
            return False
    return True


def host_record_shape(common):
    record = re.search(r"#\[repr\(C, packed\)\]\s*pub struct HostRecord\s*\{([^}]+)\}",
                       strip_line_comments(common))
    fields = (*HOST_WIRE_FIELDS, ("u16", "RESERVED"))
    if (record is None or re.findall(r"pub (\w+): (\w+),", record[1])
            != [(name.lower(), width) for width, name in fields]):
        return False
    offset = 0
    for width, name in fields:
        if f"pub const MV_HT_OFF_{name}: usize = {offset};" not in common:
            return False
        offset += int(width[1:]) // 8
    return offset == 72 and "pub const MV_HT_LEN: usize = 72;" in common


def host_fact_shape(node):
    # Host facts share this closed event envelope with other exposure sources.
    fields = set("""evidence_id source_id epoch operation_id parent_operation_id
        parent_operation_id_reason kind direction object_token object_token_reason
        generation offset length_bytes native_result native_result_reason caller_class
        peer_class clock_domain observed_interval semantics quality""".split())
    return (node.get("additionalProperties") is False
            and set(node.get("properties", {})) == fields)


def audit_host_wire_and_event():
    with open(os.path.join(RUST, "crates", "ebpf-common", "src", "lib.rs")) as handle:
        common = handle.read()
    check("host-wire-record-frozen", host_record_shape(common))
    check("host-wire-field-drift-rejected", not host_record_shape(common.replace(
        "pub struct HostRecord {", "pub struct HostRecord {\n    pub unreviewed: u64,")))
    check("host-wire-offset-drift-rejected", not host_record_shape(common.replace(
        "pub const MV_HT_OFF_RESULT: usize = 64;", "pub const MV_HT_OFF_RESULT: usize = 60;")))
    with open(os.path.join(REPO, "schemas", "event-v0.3.0.schema.json")) as handle:
        event = json.load(handle)
    nodes = [arm["then"]["properties"]["data"] for arm in event["allOf"]
             if arm.get("if", {}).get("properties", {}).get("kind", {}).get("const")
             == "exposure_fact"]
    check("host-fact-envelope-frozen", len(nodes) == 1 and host_fact_shape(nodes[0]))
    mutated = copy.deepcopy(nodes[0])
    mutated["properties"]["unreviewed"] = {"type": "string"}
    check("host-fact-field-drift-rejected", not host_fact_shape(mutated))


def audit_host_inventory(base, code):
    check("host-helper-read-wire-frozen", host_inventory(base, code), base)
    for mutant in (code + "\nbpf_unreviewed_read();",
                   code + "\nctx.read_at::<u64>(off as usize);",
                   code.replace("MV_HT_OFF_TOKEN,", "MV_HT_OFF_RESERVED,"),
                   re.sub(r"(MV_HT_OFF_TOKEN,\s*)[^,]+,", r"\1unreviewed_value,", code)):
        check("host-inventory-drift-rejected", not host_inventory(base, mutant), base)


def self_check_observer_audit():
    # Synthetic stand-ins declare their schema identity like
    # real files: the leak exemption covers registered event
    # schemas only, so the event-shaped controls carry a
    # registered event id.
    eid = "event-v0.1.2.schema.json"
    frozen = copy.deepcopy(OBSERVER_FROZEN)
    clean = {"$id": eid,
             "properties": {"observer_context": frozen,
                            "data": {"properties": {"device_id": {}}}}}
    check("observer-clean-accepted",
          observer_frozen_ok(schema_blocks(clean, origin=eid))
          and observer_leaked(schema_blocks(clean, origin=eid)) == [])
    check("observer-name-inventory",
          set(OBSERVER_FROZEN["properties"])
          == OBSERVER_FROZEN_PROPS)
    grown = {"$id": eid,
             "properties": {"observer_context":
                            dict(copy.deepcopy(OBSERVER_FROZEN),
                                 properties=dict(
                                     OBSERVER_FROZEN["properties"],
                                     uid={}))}}
    check("observer-growth-rejected",
          not observer_frozen_ok(schema_blocks(grown, origin=eid)))
    stray = {"$id": eid,
             "properties": {"observer_context": frozen,
                            "data": {"properties": {"comm": {}}}}}
    check("observer-stray-rejected",
          observer_leaked(schema_blocks(stray, origin=eid)) == ["comm"])
    # A same-named block in an unreviewed location is not
    # the reviewed block: its identity names leak.
    smuggled = {"$id": eid,
                "properties": {"extra": {"properties":
                                         {"observer_context":
                                          copy.deepcopy(
                                              OBSERVER_FROZEN)}}}}
    smuggled_blocks = schema_blocks(smuggled, origin=eid)
    check("observer-smuggled-path-rejected",
          observer_leaked(smuggled_blocks) != []
          and not (observer_frozen_ok(smuggled_blocks)
                   and not observer_leaked(smuggled_blocks)))
    # The freeze covers values, not just key names: a
    # retargeted relation const fails the frozen check.
    mutated = {"$id": eid,
               "properties": {"observer_context":
                              copy.deepcopy(OBSERVER_FROZEN)}}
    mutated["properties"]["observer_context"][
        "properties"]["relation"]["const"] = "origin"
    mutated_blocks = schema_blocks(mutated, origin=eid)
    check("observer-const-rejected",
          not observer_frozen_ok(mutated_blocks)
          and not (observer_frozen_ok(mutated_blocks)
                   and not observer_leaked(mutated_blocks)))
    # A present-but-shapeless observer node fails loudly
    # instead of passing vacuously: property-less objects
    # and non-objects alike never equal the frozen node.
    for slot in ({"type": "object"}, True):
        shapeless = {"$id": eid,
                     "properties": {"observer_context": slot}}
        shapeless_blocks = schema_blocks(shapeless, origin=eid)
        check("observer-shapeless-rejected",
              not observer_frozen_ok(shapeless_blocks)
              and not (observer_frozen_ok(shapeless_blocks)
                       and not observer_leaked(shapeless_blocks)))
    # The exemption covers event schemas only: a
    # byte-identical block in any other schema leaks its
    # reviewed names, because that block was never reviewed
    # for that schema.
    foreign = {"$id": "doctor-v0.1.1.schema.json",
               "properties": {"observer_context":
                              copy.deepcopy(OBSERVER_FROZEN)}}
    foreign_blocks = schema_blocks(foreign, origin="doctor-v0.1.1.schema.json")
    check("observer-foreign-schema-rejected",
          observer_leaked(foreign_blocks) != []
          and not (observer_frozen_ok(foreign_blocks)
                   and not observer_leaked(foreign_blocks)))
    # An unreviewed schema claiming an event- ID is never
    # exempt: identity verifies against registered filenames,
    # never the document's own $id.
    spoofed = {"$id": "event-selfcheck.schema.json",
               "properties": {"observer_context":
                              copy.deepcopy(OBSERVER_FROZEN)}}
    spoofed_blocks = schema_blocks(spoofed)
    check("observer-spoofed-id-rejected",
          observer_leaked(spoofed_blocks) != []
          and not (observer_frozen_ok(spoofed_blocks)
                   and not observer_leaked(spoofed_blocks)))
    # A copied registered $id verifies nothing without the
    # registered content: the claim must equal the file.
    copied = {"$id": eid,
              "properties": {"observer_context":
                             copy.deepcopy(OBSERVER_FROZEN)}}
    copied_blocks = schema_blocks(copied)
    check("observer-copied-id-rejected",
          observer_leaked(copied_blocks) != []
          and not (observer_frozen_ok(copied_blocks)
                   and not observer_leaked(copied_blocks)))
    # The genuine registered content verifies unattested: the
    # fallback admits the reviewed file itself.
    genuine = json.load(open(os.path.join(REPO, "schemas", eid)))
    genuine_blocks = schema_blocks(genuine)
    check("observer-genuine-registered-accepted",
          observer_frozen_ok(genuine_blocks)
          and not observer_leaked(genuine_blocks))
    # A key containing "/" cannot collide with the reviewed
    # path: segment vectors compare, never joined strings, so
    # the smuggled block's names leak even though the genuine
    # block beside it stays frozen and exempt.
    slashed = {"$id": eid,
               "properties": {"observer_context":
                              copy.deepcopy(OBSERVER_FROZEN)},
               "properties/observer_context":
                   copy.deepcopy(OBSERVER_FROZEN)}
    slashed_blocks = schema_blocks(slashed, origin=eid)
    check("observer-slashed-key-rejected",
          observer_leaked(slashed_blocks) != []
          and not (observer_frozen_ok(slashed_blocks)
                   and not observer_leaked(slashed_blocks)))


def strip_line_comments(text):
    return "\n".join(
        line for line in text.split("\n")
        if not re.match(r"\s*//", line))


def main():
    self_check_extractor()
    self_check_flag_audit()
    self_check_observer_audit()
    schemas = sorted(glob.glob(os.path.join(REPO, "schemas", "*.json")))
    check("schemas-present", len(schemas) >= 5, "%d files" % len(schemas))
    for path in schemas:
        props = schema_props(path)
        bad = sorted(props & FORBIDDEN_PROPS)
        check("schema-%s" % os.path.basename(path), not bad,
              "forbidden %s" % bad)
        blocks = schema_blocks(json.load(open(path)),
                              origin=os.path.basename(path))
        check("schema-observer-frozen-%s" % os.path.basename(path),
              observer_frozen_ok(blocks), "observer_context drifted")
        leaked = observer_leaked(blocks)
        check("schema-identity-contained-%s" % os.path.basename(path),
              not leaked, "reviewed names outside observer_context: %s" % leaked)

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
    # lifecycle reads nothing (fentry args only); channel
    # bins wire programs and maps without reads. A new probe
    # file, or a new read in an old file, fails here until
    # reviewed. The journal bin reads one u64 (task birth at
    # the host-resolved tabled offset) through one checked
    # width reader; pairing keys stay in kernel maps and no
    # address, frame, or task name reaches the ring (pinned
    # by the journal inventory audit below). The direct-map
    # bin reads table-entry words (never frame contents)
    # and the default bounce pool's range and list links
    # through one checked width reader; only class counts,
    # the pool's size and state, the cursor, and status
    # cross the maps (the range stays on the probe's
    # stack; gap evidence
    # carries sizes and reasons only: slot numbers are
    # guest frame numbers and never persist, while
    # kallsyms addresses never persist either). The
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
    # timestamps, sizes, and results cross the ring. The
    # shared-buffers bin reads dmabuf identity words
    # (file/inode chain to ino, exporter-name compares,
    # task birth, scan sizes) through two checked buffer
    # reads plus eleven checked width reads, and binds the
    # UAPI-fixed allocation struct (len at entry, fd result
    # at exit) through exactly two checked user reads
    # (pinned by the buffers user-read audit below);
    # attachment pointers and pairing keys stay in kernel
    # maps and only tokens, generations, ino identities,
    # tags, sizes, counts, timestamps, and boolean results
    # cross the ring. GHCB and TDX each have one task-birth word
    # (a checked-width read), and VMBus uses only
    # its two typed tracepoint slot readers (separately frozen above).
    read_sites = {
        "attempt.rs": (1, 0, 0),
        "copy.rs": (0, 4, 0),
        "lifecycle.rs": (0, 0, 0),
        # The words above a program's context and the call before the caller
        # they name; both stay in the probe (`direct_caller`).
        "common.rs": (0, 2, 1),
        "bin/attempt.rs": (0, 0, 0),
        "bin/copy.rs": (0, 0, 0),
        "bin/lifecycle.rs": (0, 0, 0),
        "bin/conversion_journal.rs": (0, 1, 0),
        "bin/direct_map.rs": (0, 1, 0),
        "bin/lifetimes.rs": (0, 2, 0),
        "bin/dma.rs": (0, 5, 0),
        "bin/shared_buffers.rs": (2, 11, 0),
        "bin/host_ghcb.rs": (0, 1, 0),
        "bin/host_tdx.rs": (0, 1, 0),
        "bin/host_vmbus.rs": (0, 0, 0),
        # One byte of its own map, to make the kernel skip a kprobe.
        "bin/loss_check.rs": (1, 0, 0),
    }
    got_files = sorted(
        os.path.relpath(p, os.path.join(RUST, "crates", "ebpf", "src"))
        for p in progs)
    check("bpf-files-frozen", got_files == sorted(read_sites),
          got_files)
    audit_host_wire_and_event()
    for path in progs:
        base = os.path.relpath(
            path, os.path.join(RUST, "crates", "ebpf", "src"))
        text = open(path).read()
        if base == "bin/conversion_journal.rs":
            audit_journal_inventory(text)
        if base == "bin/shared_buffers.rs":
            audit_buffers_user_reads(strip_line_comments(text))
        if base == "bin/lifetimes.rs":
            audit_lifetimes_stack(strip_line_comments(text))
        for token in FORBIDDEN_BPF:
            if base == "bin/shared_buffers.rs" \
                    and token == "bpf_probe_read_user":
                continue
            check("bpf-no-%s" % token.replace("bpf_", ""),
                  token not in text, base)
        code = strip_line_comments(text)
        if base in HOST_HELPERS:
            audit_host_inventory(base, code)
        buf = len(re.findall(r"bpf_probe_read_kernel_buf\s*\(", code))
        krnl = len(re.findall(r"bpf_probe_read_kernel\s*\(", code))
        volat = len(re.findall(r"read_volatile\s*\(", code))
        check("bpf-read-sites",
              (buf, krnl, volat) == read_sites[base],
              "%s has %d+%d+%d sites" % (base, buf, krnl, volat))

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


if __name__ == "__main__":
    main()
