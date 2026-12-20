#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Journal gate: controlled owned request/result legs plus lease-gated harness legs.

Offline legs run on the build host without privileges: typed
admission refusals through the built binary, exact one-to-one
direction/pages/result tuple agreement against the native
ledger under one test-attributed caller label (the label is
taken from the pinned packaged profile, never observed from
two sources), gate transition/revert/reprobe rules, overflow
and safe-leak bounds, late-attach exclusion, terminal
censoring, unavailable-state and privacy negatives, and the
per-CPU second-count parser shared with the guest collector.

Live legs run ONLY on the two leased ordinary harnesses named by
MEMVEIL_JOURNAL_LEASE (eligible, 6.11+) and
MEMVEIL_JOURNAL_LEASE_SUBFLOOR (below-floor refusal). Without its
lease a live leg prints a BLOCKED receipt and skips without
attempting anything: guest legs never fail for a missing lease,
never hang (every remote command carries timeouts), never
provision, and never touch any other machine. Rows above the
held leases are BLOCKED with per-row receipts, never silently
skipped.

Unattempted live legs pytest-skip after printing their BLOCKED
receipt: a skip is never a pass. Missing required inputs fail.
"""

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "confidential"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "cli"))

from owned_region import compare_observations, parse_counts, parse_ledger  # noqa: E402
from memveil_bin import resolve_memveil_bin  # noqa: E402
import journal_guest  # noqa: E402

REPO = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FROZEN_CODE = "journal_profile_not_admitted"
# These legs test the provisional profile's gates, so they name it.
PROVISIONAL_ID = "linux-7.0.14-x86-journal-provisional"
# Branch 2 (packaged profile present, below-floor host): the floor
# gate refuses before the status gate runs.
FLOOR_FIX = "needs kernel 6.11+"
# Branch 3 (packaged profile present, eligible host, unadmitted).
UNADMITTED_FIX = "profile is not admitted for this host"
# Branch 1 (no profile file where discovery looks): pinned by the
# missing-profiles-dir offline leg, never by a live leg.
DISCOVERY_FIX = "candidate profile unavailable for this host"
UNKNOWN_FIX = "floor unknown"
LEASE_VAR = "MEMVEIL_JOURNAL_LEASE"
SUBFLOOR_VAR = "MEMVEIL_JOURNAL_LEASE_SUBFLOOR"
MODULE_VAR = "MEMVEIL_JOURNAL_ORACLE_MODULE"
GUEST_ENV = "MEMVEIL_JOURNAL_GUEST"
# Host-side serial guard: one gate run per harness at a time.
# Fixed path under /tmp (never TMPDIR): two processes with
# different TMPDIR values must still serialize on one lock.
GATE_LOCK_PATH = "/tmp/memveil-journal-gate.lock"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
# Worker receipt names, derived from the producers that emit
# them (read-only references): the owned transport writes
# `cycle-{cycle}-{retained}.json` per cycle
# (`owned_region.transport`, the appended cycle dict's
# `target.name`), and the guest collector writes
# `percpu-cycle.json` for the per-CPU second-count pass
# (`journal_guest.run_per_cpu_pass`). Anchored, no path
# separators — a name outside this shape refuses before any
# fetch, so no guest string ever reaches the remote path.
RECEIPT_NAME_RX = re.compile(
    r"(?:cycle-[0-9]+-[0-3]|percpu-cycle)\.json\Z")

# Claimed journal rows: eligible minors from the 6.11 floor
# through the 7.3 ceiling, plus the below-floor reference.
JOURNAL_ROWS = ("6.11", "6.12", "6.18", "7.0", "7.1", "7.2", "7.3")
SUBFLOOR_ROW = "6.8"

# Gate request lifecycle: one machine per epoch, terminal
# states never restart (a reprobe is a fresh machine).
GATE_STATES = ("idle", "requested", "resulted", "reverted")
_NEXT = {("idle", "request"): "requested",
         ("requested", "result"): "resulted",
         ("requested", "revert"): "reverted",
         ("resulted", "revert"): "reverted"}


def transition(state, event):
    """One gate step; protocol violations raise KeyError."""
    return _NEXT[(state, event)]


def close_machine(state):
    """Closing report: unreverted requests stay outstanding, loudly."""
    if state in ("requested", "resulted"):
        return "outstanding:" + state
    if state in ("idle", "reverted"):
        return "settled"
    raise ValueError("unknown gate state")


def validate_request(pages, epoch):
    """Bounds for one controlled request; overflow refuses."""
    if not isinstance(pages, int) or not 1 <= pages <= 256:
        raise ValueError("pages outside 1..256")
    if not isinstance(epoch, int) or not 1 <= epoch < 2**64:
        raise ValueError("epoch outside 1..2^64-1")
    return (pages, epoch)


# Terminal censor patterns: pointers, key material
# (marker PLUS value, including the JSON-quoted
# `"key": "value"` shape in both quote styles, and
# a quoted value after a bare `key` marker in both
# quote styles — inner spaces and escapes
# included — plus an UNTERMINATED quoted value in
# both quote styles, which consumes to the end of
# the line), process-id paths (the pid plus any
# tail — a tail can carry another pid, so the
# whole token redacts), and IPv4 literals never
# reach gate output. Every pattern consumes its
# whole forbidden token: a marker that matched
# while its value survived would print the very
# material the censor exists to remove. The JSON
# shapes run FIRST: the bare key pattern would
# otherwise eat the marker and stop at the
# closing quote, leaving the quoted value behind.
# Terminated quoted values match before their
# unterminated fallbacks, so `key="a" trailing`
# still redacts only the value while `key="a b`
# (no closing quote) redacts to end of line. The
# unterminated fallbacks scan ESCAPE-AWARE: a
# backslash-quote pair (`\\.` alternative first)
# consumes as content, so only an UNESCAPED
# matching quote ends the span — an escaped quote
# in an unterminated value (`key="first \"
# TEST_VALUE`) no longer stops the fallback and
# leaks the remainder.
FORBIDDEN_PATTERNS = (r"0[xX][0-9a-fA-F]{4,}",
                      r'''(?i)"key"\s*:\s*(?:"(?:[^"\\]|\\.)*"|"(?:\\.|[^"\n])*|\S*)''',
                      r'''(?i)'key'\s*:\s*(?:'(?:[^'\\]|\\.)*'|'(?:\\.|[^'\n])*|\S*)''',
                      r'''(?i)\bkey\b\s*(?:[:=]\s*)?(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|"(?:\\.|[^"\n])*|'(?:\\.|[^'\n])*|\S*)''',
                      r"/proc/[0-9]+(?:/\S*)?",
                      r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_CENSOR_RX = [re.compile(pattern) for pattern in FORBIDDEN_PATTERNS]


def censor(text):
    """Redact forbidden terminal tokens; clean text is unchanged."""
    for found in _CENSOR_RX:
        text = found.sub("[redacted]", text)
    return text


def _scrub_stream(value):
    """One guest stream censored; bytes round-trip losslessly."""
    if isinstance(value, bytes):
        return censor(value.decode(
            "utf-8", "surrogateescape")).encode(
                "utf-8", "surrogateescape")
    return censor(value)


def scrub_guest_proc(proc):
    """Censor-at-receipt: scrub held guest output before any assert runs.

    Raw guest bytes must never sit in a pytest-visible
    variable past the call site: a failing assert prints
    the held object's repr (and `--tb=long` prints every
    frame's locals), so every guest call scrubs its
    result — BOTH stdout and stderr — immediately,
    before any assert that could fail. Bytes-mode
    streams round-trip losslessly: only redacted spans
    change.

    Exact-bytes discipline: text consumers read the
    scrubbed stdout (every legitimate consumed shape
    is pinned censor-identical, so scrubbing cannot
    flip a verdict); the bytes fetch helpers instead
    bind their digests over the raw bytes BEFORE
    scrubbing and parse those same digest-bound
    bytes, so a forbidden-looking token in a
    legitimate receipt can never cause a false
    refusal.

    Sanitize-on-raise discipline: a failing frame
    must never retain raw guest bytes — bind, then
    scrub, then (on failure) sanitize-and-raise.
    Every `except` path around guest-byte
    parsing/verification/digest-binding scrubs the
    held guest objects (mutating `proc.stdout`/
    `proc.stderr` changes what the traceback shows),
    rebinds raw byte/string locals to
    censored-or-empty values, and re-raises the SAME
    type and message with `from None` (the fresh
    raise cuts the stdlib parse frames — which hold
    the raw document in unsanitizable locals — out
    of the printed traceback). Digest-then-parse
    ordering is kept: digests bind over raw bytes
    BEFORE any scrubbing.
    """
    proc.stdout = _scrub_stream(proc.stdout)
    proc.stderr = _scrub_stream(proc.stderr)
    return proc


def _refusal_stream_markers(stdout, stderr):
    """Refusal-marker scan over RAW (pre-censor) guest streams.

    Returns (claimed_attach, claimed_shared): whether the raw
    refusal output names `attached` (any case) or carries
    `shared_bytes`. Runs BEFORE `scrub_guest_proc`: censoring
    turns `key=<marker>` into `[redacted]`, so a post-scrub
    scan passes a failed refusal. The raw strings live only
    in this frame (gone on return); callers keep the two
    booleans and assert them with messages carrying no
    guest bytes at all, so raw guest output never reaches
    pytest output (the censor-at-receipt rule holds).
    """
    combined = "%s%s" % (stdout, stderr)
    return ("attached" in combined.lower(),
            "shared_bytes" in combined)


def _raw_refusal_kernel_digest(raw_stderr):
    """sha256 of `(this kernel: X)` parsed from RAW refusal stderr.

    Pre-scrub binding for the floor-fix kernel
    check: the caller passes the RAW refusal
    stderr (the same sanctioned window as the
    marker scan above), and only the digest (or
    None) leaves this frame — raw guest bytes
    never sit in a leg-local past the scrub call
    site (the censor-at-receipt rule). A missing
    fix line or a missing/unparseable suffix
    yields None WITHOUT refusing: the leg's own
    exit-code/stdout/needle checks run first, and
    the suffix-presence refusal keeps its exact
    original position and message below.
    """
    fix_line = next((line for line in raw_stderr.splitlines()
                     if FLOOR_FIX in line), None)
    if fix_line is None:
        return None
    suffix = re.search(r"\(this kernel: ([^()]*)\)", fix_line)
    if not suffix:
        return None
    return hashlib.sha256(
        suffix.group(1).encode("utf-8")).hexdigest()


def _raw_export_release_digest(raw_text):
    """sha256 of `kernel_release` parsed from RAW export bytes.

    Pre-scrub binding for the eligible leg's
    export/probe release check: the caller passes
    the RAW export read (the same sanctioned
    window), and only the digest leaves this
    frame. Parses with duplicate-key rejection
    like the leg's own parse (a conflicting
    export refuses here, fail-closed); a short
    or unshaped export refuses TYPED. Sanitize-on-
    raise: every failure below rebinds the raw
    locals and re-raises the same type/message
    with `from None` (see `scrub_guest_proc`).
    """
    try:
        assert len(raw_text) <= 1048576, \
            "guest export exceeds bound"
        doc = _parse_export_json(raw_text)
        release = doc.get("kernel_release") \
            if isinstance(doc, dict) else None
        if not isinstance(release, str) or not release:
            raise AssertionError(
                "export kernel_release is missing or empty")
    except AssertionError as exc:
        message = str(exc)
        raw_text = ""
        doc = None
        release = ""
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        raw_text = ""
        doc = None
        raise ValueError(message) from None
    except Exception:
        # Class closure: ANY unexpected failure above
        # sanitizes and re-raises as a NAMED ValueError —
        # never a bare stdlib exception, and never the
        # original message (it can carry guest bytes).
        # `BaseException` (`KeyboardInterrupt`/
        # `SystemExit`) is never caught here.
        raw_text = ""
        doc = None
        release = ""
        raise ValueError(
            "export kernel release binding hit an unexpected error"
        ) from None
    return hashlib.sha256(
        release.encode("utf-8")).hexdigest()


def count_events(records):
    """Per-tuple occurrence counts over caller-labelled records."""
    out = {}
    for record in records:
        key = (record["caller"], record["ordinal"], record["direction"],
               record["pages"], record["result"])
        out[key] = out.get(key, 0) + 1
    return out


def compare_counts(first, second):
    """Count-oracle agreement: missing, foreign, and mismatches."""
    only_first = set(first) - set(second)
    only_second = set(second) - set(first)
    mismatched = {key for key in set(first) & set(second)
                  if first[key] != second[key]}
    return {"missing": sorted(only_first),
            "foreign": sorted(only_second),
            "count_mismatch": sorted(mismatched)}


def compare_tuples(native_text, epoch, pages, observations, caller):
    """The gate comparison entry: exact native/observation agreement."""
    native = parse_ledger(native_text, epoch, pages)
    compare_observations(native, observations, caller)
    return native


class BlockedReceipt(Exception):
    """A live leg has no lease: receipt text, never an attempt."""


_LEASE_USER_RX = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.~-]*")
_LEASE_HOST_RX = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*")
_LEASE_RX = re.compile(r"(%s)@([^@: \t\[\]]+):([0-9]+)"
                       % _LEASE_USER_RX.pattern)
_LEASE_V6_RX = re.compile(
    r"(%s)@\[([0-9A-Fa-f:.]+)\]:([0-9]+)"
    % _LEASE_USER_RX.pattern)
# Ports are ASCII digits (`[0-9]` matches ASCII only), bounded in
# length BEFORE int() so a megabyte of digits refuses typed
# instead of escaping as a ValueError; leading zeros parse by
# value (`02224` == `2224`).
_LEASE_PORT_MAXLEN = 6


def _valid_lease_port(port):
    """Bounded port check: length first, then 1..65535 by value."""
    return len(port) <= _LEASE_PORT_MAXLEN and 1 <= int(port) <= 65535


def _valid_lease_host_v6(host):
    """Bracketed-host check: a colon plus a syntactic IPv6 address.

    The stdlib `ipaddress` module validates WITHOUT resolution
    (no DNS, no network): `[:::]` is malformed, never a lease.
    A bracketed value without a colon is not the IPv6 form.
    """
    if ":" not in host:
        return False
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return True


def _valid_lease_host(host):
    """Unbracketed-host check: IPv4 literal or LDH hostname.

    IPv4 literals validate via the stdlib `ipaddress`
    module WITHOUT resolution (no DNS, no network);
    anything else must be dot-separated LDH labels
    (letters/digits/hyphens, every label starting and
    ending alphanumeric — no leading dash, no empty
    labels, no whitespace, no shell metacharacters).
    A colon cannot reach here (the split keeps it).
    """
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        pass
    else:
        return True
    return len(host) <= 253 and \
        _LEASE_HOST_RX.fullmatch(host) is not None


def _parse_lease_tuple(var):
    """Quiet parse of one lease var: (user, host, port) or None.

    Accepts `user@host:port` and the bracketed IPv6 form
    `user@[ipv6]:port` (the brackets are not part of the
    host; the bracketed host must be a syntactic IPv6
    address). Every component validates strictly BEFORE
    any ssh call: the user matches
    `[A-Za-z0-9_.][A-Za-z0-9_.~-]*` (no `@`, no leading
    dash, no whitespace/globs/quotes/shell metacharacters),
    the unbracketed host is an IPv4 literal or an LDH
    hostname (no leading dash), the port keeps the
    bounded 1..65535 rule. In particular no component
    may start with `-`: a lease value becomes the
    `user@host` ssh operand, so a leading dash would be
    an ssh option injection (`-oProxyCommand=...` is
    malformed, never a lease). Anything else is not a
    lease (the typed BLOCKED receipt is printed by
    parse_lease).
    """
    raw = os.environ.get(var, "")
    match = _LEASE_RX.fullmatch(raw)
    if match:
        user, host, port = match.groups()
        if not _valid_lease_host(host):
            return None
    else:
        match = _LEASE_V6_RX.fullmatch(raw)
        if not match:
            return None
        user, host, port = match.groups()
        if not _valid_lease_host_v6(host):
            return None
    if not _valid_lease_port(port):
        return None
    return (user, host, port)


def parse_lease(var):
    """Parse one lease, or None with a typed BLOCKED receipt.

    Three-way: UNSET/EMPTY yields the `no lease` receipt;
    MALFORMED (anything set-but-unparseable — bad shape,
    bad user, bad host, bad port) yields a `malformed
    lease` receipt naming the component (never echoing
    the value); well-formed yields the lease tuple. A
    typo'd granted lease is therefore distinguishable
    from an unset one, and `require_lease` fails the leg
    loudly on malformed — never silently unattempted.
    """
    lease = _parse_lease_tuple(var)
    if lease is not None:
        return lease
    raw = os.environ.get(var, "")
    if not raw:
        print("vm-journal: %s: BLOCKED: no lease "
              "(want %s=user@host:port); unattempted" % (var, var))
        return None
    match = _LEASE_RX.fullmatch(raw) or _LEASE_V6_RX.fullmatch(raw)
    if match and not _valid_lease_port(match.group(3)):
        print("vm-journal: %s: BLOCKED: malformed lease port; "
              "unattempted" % var)
        return None
    v6match = _LEASE_V6_RX.fullmatch(raw)
    if v6match and not _valid_lease_host_v6(v6match.group(2)):
        print("vm-journal: %s: BLOCKED: malformed lease address; "
              "unattempted" % var)
        return None
    hostmatch = _LEASE_RX.fullmatch(raw)
    if hostmatch and not _valid_lease_host(hostmatch.group(2)):
        print("vm-journal: %s: BLOCKED: malformed lease host; "
              "unattempted" % var)
        return None
    print("vm-journal: %s: BLOCKED: malformed lease; "
          "unattempted" % var)
    return None


# Loopback spellings that name the same host. Hosts normalize
# in three steps: (a) the `ipaddress` fast path; (b) on
# failure, `getaddrinfo` with AI_NUMERICHOST — NUMERIC ONLY,
# never touching DNS — which folds `inet_aton` spellings
# (`127.1`, `2130706433`, `0x7f.0.0.1`) onto their address;
# (c) on failure, the existing case-insensitive SPELLING
# comparison (documented, unchanged — every such spelling
# already passed the strict LDH lease-host check). NO
# plain-DNS resolution anywhere: `getaddrinfo` appears in
# this file ONLY with AI_NUMERICHOST (pinned by the
# numeric-normalization leg), so normalization is
# packet-quiet by construction. Parsed addresses compare
# equal across spellings (compressed/expanded, case
# variants), with IPv4-mapped IPv6 unmapped first
# (`::ffff:127.0.0.1` names `127.0.0.1`); the whole
# loopback range unifies via `is_loopback` (`127.0.0.0/8`,
# `::1`, mapped forms) together with the `localhost` name —
# and the UNSPECIFIED addresses (`0.0.0.0`, `::`, and every
# numeric spelling resolving onto them such as `0`/`00`)
# unify into the SAME "local" group: on Linux a connect()
# to the unspecified address reaches a loopback listener,
# so an unspecified lease endpoint names the loopback
# harness. Wider DNS aliases are OUT OF SCOPE: distinct
# non-local spellings compare distinct even when they
# might resolve alike.
_LOOPBACK_NAMES = frozenset({"localhost"})


def _normalize_lease_endpoint(lease):
    """Endpoint identity for duplicate comparison.

    The check answers "same harness?", and the harness
    is identified by host+port ONLY: the username plays
    no role in identity (the same harness under a
    different user is still one harness). User validation
    stays as input validation — only well-formed parsed
    tuples reach here (the lease parser strictly
    validates every component first) — it just does not
    enter the comparison.

    Ports compare as integers (`02224` and `2224` spell one
    SSH port); hosts normalize as parsed IP addresses when
    they parse — `ipaddress` first, then numeric-only
    `getaddrinfo` (AI_NUMERICHOST: no DNS, ever) — with
    IPv4-mapped IPv6 unmapped first, and as lower-cased
    spellings otherwise; the loopback range (`is_loopback`),
    the unspecified addresses (`is_unspecified`, which
    connect() routes to loopback), and the `localhost`
    name unify into one "local" group.
    """
    _, host, port = lease
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
        try:
            infos = socket.getaddrinfo(host, port,
                                       flags=socket.AI_NUMERICHOST)
            addr = ipaddress.ip_address(infos[0][4][0])
        except (socket.gaierror, ValueError, IndexError):
            addr = None
    if addr is None:
        host_key = ("name", host.lower())
    else:
        if isinstance(addr, ipaddress.IPv6Address) and \
                addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        host_key = ("ip", addr)
    if (host_key[0] == "name" and host_key[1] in _LOOPBACK_NAMES) \
            or (host_key[0] == "ip" and (host_key[1].is_loopback
                                         or host_key[1].is_unspecified)):
        host_key = "local"
    return (host_key, int(port))


def refuse_duplicate_lease(lease, other_var):
    """Upfront duplicate-endpoint refusal for one live leg.

    When the other lease var names the same endpoint, fail
    loudly: two legs must never share one harness. The
    endpoint key is host+port only — the same harness
    under a different user still refuses. A missing
    or malformed other lease is not a duplicate (the owning
    leg reports its own BLOCKED receipt).
    """
    other = _parse_lease_tuple(other_var)
    if other is not None:
        assert _normalize_lease_endpoint(other) != \
            _normalize_lease_endpoint(lease), \
            "both journal lease vars name the same endpoint; " \
            "refusing to run two legs on one harness"


def require_lease(var):
    """Lease tuple, BlockedReceipt, or loud malformed refusal.

    Unset/empty yields BlockedReceipt; set-but-malformed
    raises ValueError. A malformed granted lease fails
    the leg — never a
    quiet unattempted pass: the live legs catch ONLY
    BlockedReceipt, so this ValueError (naming the
    variable, never echoing its value) is a nonzero
    verdict. Raised BEFORE any ssh call.
    """
    lease = parse_lease(var)
    if lease is not None:
        return lease
    if os.environ.get(var, ""):
        raise ValueError(
            "refusing malformed journal lease in %s: set but "
            "unparseable; fix or unset the variable" % var)
    raise BlockedReceipt(var)


# Remote-argv fail-closed rule: ssh JOINS argv with
# spaces for the remote shell, so joining plus
# re-splitting must be the identity on what is sent
# — and space-free is NOT enough (glob characters
# would expand, quotes would regroup words, a regex
# element would never reach the tool intact). Hence
# two shapes only: a single-element argv passes
# VERBATIM (the caller pre-built one shell command
# with `shell_join`, used ONLY for commands needing
# shell syntax); any other argv is validated
# element-wise and REFUSED (a loud ValueError, no
# SSH call) unless every element is shell-safe: no
# whitespace, no glob characters (`*?[{`), no
# quotes, no `` $`!()|&;<> ``, no backslash (it
# would escape the joining space and fuse words),
# no `#` (it would start a remote comment and drop
# the rest of the command), no `~` (it would expand
# to a home path). An empty argv, or a non-string
# or empty element, refuses the same way (joining
# would drop it silently, collapsing the command).
_SHELL_UNSAFE_RX = re.compile(r"[\s*?\[{'\"`$!()|&;<>\\#~]")


def shell_join(argv):
    """One pre-built remote command from words: quote each, join.

    The single-element argv shape (see the rule
    above): quoting every word makes the joined
    string re-split into exactly these words on the
    remote shell.
    """
    return " ".join(shlex.quote(word) for word in argv)


def _require_shell_safe_argv(remote_argv):
    """Enforce the fail-closed argv rule; refuse loudly, before any SSH."""
    if not remote_argv:
        raise ValueError("refusing empty remote argv: "
                         "no remote command to run")
    if len(remote_argv) == 1:
        element = remote_argv[0]
        if isinstance(element, str) and element:
            return
        raise ValueError(
            "refusing single-element remote argv that is not a "
            "nonempty command string: %r" % (element,))
    for element in remote_argv:
        if not isinstance(element, str) or not element or \
                _SHELL_UNSAFE_RX.search(element):
            raise ValueError(
                "refusing remote argv with an element needing shell "
                "quoting: %r (pre-build the command with shell_join "
                "and send one element)" % (element,))


def _ssh_command_shape(remote_argv):
    """Lane-owned command word naming the probe in refusals.

    Multi-element argv names its command word
    directly; a single pre-built element names its
    first word. Every call site builds argv from
    lane-owned words (the only guest-derived argv
    content — receipt names — rides at later
    positions), and the refusal message censors the
    label anyway, so zero guest bytes interpolate.
    Callers validate first (the fail-closed argv
    rule), so the word always exists.
    """
    first = remote_argv[0]
    if len(remote_argv) == 1:
        first = first.split()[0]
    return first


def _exec_ssh(lease, remote_argv, timeout, text_mode, stdin, shape):
    """The ONE ssh exec site: argv build, subprocess, clean failures.

    All three ssh call sites (`run_ssh`,
    `run_ssh_bytes`, `ship_tree`) run through here —
    no other `subprocess.run(["ssh", ...])` may
    exist. `stdin` is explicit (bytes, an open file,
    or DEVNULL): the `run_ssh` pair passes DEVNULL,
    `ship_tree` streams its open tarball. Bytes
    stdin travels as `input` (a file slot cannot
    carry bytes); every other value passes as
    `stdin` unchanged.

    Timeout: a FRESH scrubbed `TimeoutExpired`
    raises `from None` (the traceback-scrub rule —
    the original traceback's `subprocess.py` frames
    hold raw partial guest output as locals). Type,
    cmd, and timeout are unchanged; only the
    traceback is clean.

    Decode: guest bytes the gate consumes as text
    MUST be valid UTF-8 — undecodable bytes are
    malformed evidence, not data — so a text-mode
    `UnicodeDecodeError` refuses NAMED `from None`
    (a static message naming the lane-owned command
    shape; zero guest bytes interpolated), cutting
    the stdlib decode frames out of the printed
    traceback. surrogateescape/replace-and-continue
    is deliberately NOT used: silent mojibake in
    release strings, listings, or digests would
    corrupt verdicts. Bytes mode never decodes, so
    it never takes this path (its strict
    `json.loads(bytes)` failures surface through the
    fetch sanitize wraps instead).
    """
    user, host, port = lease
    argv = ["ssh", "-p", port, "-o", "BatchMode=yes",
           "-o", "ConnectTimeout=10", "-o", "ForwardAgent=no",
           "-o", "ForwardX11=no", "%s@%s" % (user, host)] \
        + list(remote_argv)
    if isinstance(stdin, (bytes, bytearray)):
        extra = {"input": bytes(stdin)}
    else:
        extra = {"stdin": stdin}
    # Guest text evidence is defined as UTF-8,
    # independent of host locale: pin the decode
    # explicitly whenever text mode is used (strict —
    # the default `errors="strict"`, never overridden
    # here), so the named refusal below fires on
    # malformed guest bytes under EVERY locale. Without
    # this, `text=True` decodes with the locale's
    # preferred encoding: a latin-1 host would silently
    # decode invalid bytes (the forbidden
    # sanitize-and-continue) while a C host would
    # falsely refuse valid non-ASCII UTF-8. Bytes mode
    # never decodes, so it takes no encoding.
    try:
        return subprocess.run(
            argv, capture_output=True, text=text_mode,
            encoding="utf-8" if text_mode else None,
            timeout=timeout, **extra)
    except subprocess.TimeoutExpired as exc:
        # Fresh raise, clean traceback: the original
        # traceback's `subprocess.py` frames hold the raw
        # partial guest output as locals (`stdout`,
        # `stderr`, `stdout_seq`, `stderr_seq`, `data`),
        # which `-l --tb=long` would print. Scrubbing
        # `exc.stdout`/`exc.stderr` alone leaves those
        # inner frames intact, so the partial streams
        # scrub through the censor and a FRESH
        # `TimeoutExpired` (same cmd/timeout) raises
        # `from None` — its traceback starts HERE, with
        # no stdlib frame left to leak. The TYPE is
        # unchanged, so callers still see
        # `TimeoutExpired` (transport-failure identity
        # kept); only the traceback is clean. Partial
        # output on timeout arrives undecided (bytes or
        # str) — `_scrub_stream` handles both.
        out = exc.stdout
        err = exc.stderr
        if out is not None:
            out = _scrub_stream(out)
        if err is not None:
            err = _scrub_stream(err)
        raise subprocess.TimeoutExpired(
            exc.cmd, exc.timeout, output=out,
            stderr=err) from None
    except UnicodeDecodeError:
        # Named refusal, clean traceback (see the
        # docstring): the stdlib decode frames hold
        # the raw guest bytes (`data`, `stdout`,
        # `stderr`), so the bare `UnicodeDecodeError`
        # never escapes — a static message naming the
        # command SHAPE raises `from None` instead.
        # The shape label is lane-owned and censored;
        # no guest byte interpolates. Refusing (not
        # sanitizing-and-continuing) is the verdict
        # rule: undecodable bytes are malformed
        # evidence, and mojibake-tolerant decoding
        # would corrupt release/listing/digest
        # comparisons silently.
        raise ValueError(
            "refusing malformed guest text output from %s: "
            "not valid UTF-8" % censor(shape)) from None


def run_ssh(lease, remote_argv, timeout=120):
    """One bounded remote command; never provisions, never hangs.

    The fail-closed argv rule applies (see above):
    single pre-built elements pass verbatim, every
    other argv validates element-wise first.
    """
    _require_shell_safe_argv(remote_argv)
    return _exec_ssh(lease, remote_argv, timeout, True,
                     subprocess.DEVNULL,
                     _ssh_command_shape(remote_argv))


def run_ssh_bytes(lease, remote_argv, timeout=120):
    """One bounded remote command with raw-byte stdout.

    Text mode translates newlines (CRLF becomes LF) before the
    caller ever sees the bytes, so a digest verified over
    text-mode stdout proves nothing about the guest bytes. The
    fetch helpers use this bytes mode and hash stdout exactly
    as received, then JSON-decode from those same bytes.

    The fail-closed argv rule applies (see above):
    single pre-built elements pass verbatim, every
    other argv validates element-wise first.
    """
    _require_shell_safe_argv(remote_argv)
    return _exec_ssh(lease, remote_argv, timeout, False,
                     subprocess.DEVNULL,
                     _ssh_command_shape(remote_argv))


def guest_read_argv(path, sudo):
    """Remote argv to read one guest file.

    Privileged legs (collect ran under sudo, so its exports and
    __pycache__ are root-owned) read through `sudo -n cat`;
    unprivileged legs use plain `cat`.
    """
    if sudo:
        return ["sudo", "-n", "cat", path]
    return ["cat", path]


def guest_refusal_absence_argv(remote):
    """Remote argv proving a refusal left no output behind.

    One `shell_join`-built element (the `!` word needs
    shell syntax): `test ! -e X -a ! -L X` over the
    refusal target. A symlink — even dangling — is
    residue (`test ! -e` alone passes a dangling link),
    so the probe also refuses `-L`. Exit 0 means truly
    absent; both live legs share this one shape.
    """
    target = "%s/refused" % remote
    return [shell_join(["test", "!", "-e", target,
                        "-a", "!", "-L", target])]


# Attach-observer line rule: a pid column, padding, then a
# bpf( or perf_event_open( call. Resumed lines start
# `<...` after the pid, so an unfinished/resumed pair
# counts once, via the unfinished line — the P10 guest
# row's `export_strace_watches` rule verbatim.
_STRACE_ATTACH_RE = re.compile(
    r"^[0-9]+ +(?:bpf|perf_event_open)\(", re.MULTILINE)


def count_strace_watches(log_text, cap_path):
    """Count attach/output activity in a traced refusal run.

    Mirrors the P10 guest row's `export_strace_watches`
    counting rules over an `strace -f -qq -e
    trace=bpf,perf_event_open,mkdir,mkdirat,openat` log:
    `bpf_lines` counts `bpf(`/`perf_event_open(` call lines
    (an unfinished/resumed pair counts once, via the
    unfinished line); `cap_refs` counts mkdir/mkdirat/openat
    lines referencing the capture path, absolute or
    dirfd-relative by basename (both sides escaped
    literally, so dots in the path cannot over-match).
    Returns the `(bpf_lines, cap_refs)` pair.
    """
    bpf_lines = len(_STRACE_ATTACH_RE.findall(log_text))
    base = cap_path.rsplit("/", 1)[-1]
    cap_re = re.compile(
        r"(?:mkdir|mkdirat|openat)\([^)]*\"" + re.escape(base) +
        r"\"|" + re.escape(cap_path))
    cap_refs = sum(1 for line in log_text.splitlines()
                   if cap_re.search(line))
    return (bpf_lines, cap_refs)


# Canned during-run traces for the mocked subfloor
# scripts below (remote `/tmp/memveil-journal-gate`): the
# trigger proofs trip their observer, the refusal trace
# stays quiet but tracer-live.
_MOCK_PROBE_LOG = (
    "101  mkdirat(AT_FDCWD, "
    "\"/tmp/memveil-journal-gate/observer-probe\", 0777) = 0\n"
)
_MOCK_BPFTOOL_LOG = (
    "102  bpf(BPF_PROG_GET_NEXT_ID, {id=0}, 12) = 0\n"
)
_MOCK_REFUSAL_TRACE = (
    "103  openat(AT_FDCWD, \"/proc/sys/kernel/osrelease\", "
    "O_RDONLY|O_CLOEXEC) = 3\n"
    "103  openat(AT_FDCWD, \"/tmp/memveil-journal-gate/profiles/"
    "journal-candidates/linux-7.0.14-x86-journal-provisional.json\", "
    "O_RDONLY|O_CLOEXEC) = 4\n"
)


# Claimed-dir infix: the verified removal renames `<remote>`
# to `<remote>-claimed-<token>` before deleting it, and the
# claim-time orphan listing matches that exact shape. Both
# sides share this constant so the matcher cannot drift
# from the rename it guards. Tokens are
# `secrets.token_hex(16)` (32 lowercase hex).
CLAIMED_DIR_INFIX = "-claimed-"
CLAIMED_TOKEN_RE = r"[0-9a-f]{32}"


def guest_verified_cleanup_argv(remote_dir, sudo, token):
    """Remote argv removing the gate dir ONLY on verified ownership.

    ONE remote invocation — a single `sh -c` script — that (a)
    reads `<remote>/.gate-ownership` and requires the expected
    claim `token`, (b) renames the dir to a unique claimed name
    (the claim token suffix makes the rename target fresh, and
    a pre-existing claimed path refuses instead of merging),
    (c) re-verifies the token inside the RENAMED dir, and only
    then (d) removes the renamed path. Any step failing prints
    a loud refusal and exits nonzero with NOTHING removed: the
    rename makes post-rename swaps irrelevant (only the
    renamed path is ever deleted) and the re-check closes the
    check/rename gap to a single command with no network round
    trip inside it.

    Privileged legs (the remote dir holds root-owned collect
    outputs) run the same single script through `sudo -n`;
    unprivileged legs run it plain.

    ssh JOINS argv with spaces instead of preserving argument
    boundaries, so this argv is ONE `shell_join`-built
    element (the fail-closed argv rule's verbatim shape):
    `sh -c` (or `sudo -n sh -c`) plus the quoted script,
    which joining leaves intact for the remote shell to
    parse (the same shape as the claim-time sentinel
    write).
    """
    quoted_dir = shlex.quote(remote_dir)
    claimed = "%s%s%s" % (remote_dir, CLAIMED_DIR_INFIX, token)
    quoted_claimed = shlex.quote(claimed)
    quoted_token = shlex.quote(token)
    quoted_sentinel = shlex.quote(
        "%s/%s" % (remote_dir, GATE_SENTINEL_NAME))
    quoted_claimed_sentinel = shlex.quote(
        "%s/%s" % (claimed, GATE_SENTINEL_NAME))
    script = (
        "actual=$(cat %s 2>/dev/null) || "
        "{ echo 'vm-journal: gate ownership sentinel unreadable; "
        "refusing removal' >&2; exit 3; }\n"
        "[ \"$actual\" = %s ] || "
        "{ echo 'vm-journal: gate ownership token mismatch; "
        "refusing removal' >&2; exit 3; }\n"
        "if test -e %s -o -L %s; then "
        "echo 'vm-journal: gate claimed path already exists; "
        "refusing removal' >&2; exit 3; fi\n"
        "mv %s %s || "
        "{ echo 'vm-journal: gate ownership claim rename failed; "
        "refusing removal' >&2; exit 3; }\n"
        "actual=$(cat %s 2>/dev/null) || "
        "{ echo 'vm-journal: gate ownership re-read failed; "
        "refusing removal' >&2; exit 3; }\n"
        "[ \"$actual\" = %s ] || "
        "{ echo 'vm-journal: gate ownership token mismatch after "
        "claim; refusing removal' >&2; exit 3; }\n"
        "rm -rf %s || "
        "{ echo 'vm-journal: gate removal failed; residue may "
        "remain' >&2; exit 3; }\n"
        % (quoted_sentinel, quoted_token,
           quoted_claimed, quoted_claimed,
           quoted_dir, quoted_claimed,
           quoted_claimed_sentinel, quoted_token,
           quoted_claimed))
    if sudo:
        return [shell_join(["sudo", "-n", "sh", "-c", script])]
    return [shell_join(["sh", "-c", script])]


@contextlib.contextmanager
def gate_serial_lock(timeout=60, path=None):
    """Host-side inter-process serial guard for the harness legs.

    Held for the whole live leg so two gate runs never share one
    harness concurrently. Bounded wait, then a loud failure: the
    leg fails instead of silently serializing forever. `path`
    selects the lock file (default: the production fixed path);
    the offline lock test uses its own tmp-dir path so the
    lease-free suite never contends with a legitimate live run,
    while live legs keep the production path.
    """
    lock_path = GATE_LOCK_PATH if path is None else path
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise AssertionError(
                        "journal gate is already running (lock %s "
                        "held); refusing concurrent harness use"
                        % lock_path)
                time.sleep(0.2)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


class StaleDirRefusal(AssertionError):
    """The remote gate dir is not ours: refuse, preserve, never clean."""


def require_remote_dir_absent(lease, remote_dir):
    """Up-front stale-dir fast path: never adopt, never delete unknown dirs.

    `test -e X -o -L X` exits 0 when the path is present —
    symlinks count as present, so a dangling symlink is a
    stale entry (refuse loudly, entry preserved) — and 1 when
    it is absent (proceed); any other status is an SSH/probe
    failure, not a verdict. This probe is a fast path ONLY:
    the authoritative guard is the exclusive mkdir in
    claim_remote_dir, which closes the probe-to-create race.
    """
    proc = run_ssh(lease, ["test", "-e", remote_dir, "-o", "-L",
                           remote_dir], timeout=60)
    proc = scrub_guest_proc(proc)
    if proc.returncode == 0:
        raise StaleDirRefusal(
            "remote gate dir already exists on guest; refusing to "
            "adopt or delete an unknown dir: %s" % remote_dir)
    assert proc.returncode == 1, \
        "guest gate-dir probe failed: %s" % proc.stderr[-200:]


# Gate ownership sentinel: written at claim time with a fresh
# unique token, re-read at every later ownership
# confirmation. The token binds the adopted dir to THIS
# leg's claim: a swapped-in replacement carries no (or a
# wrong) token and refuses loudly instead of being adopted
# or deleted. The sentinel is NEVER part of the shipment set
# (`ship_tree` verifies only its named files, so the extra
# entry coexists with hash verification without disturbing
# it) and is written BEFORE shipment so the post-shipment
# confirmation already covers the whole extraction window.
GATE_SENTINEL_NAME = ".gate-ownership"

# Claim tokens by remote dir: the expected token for the
# next ownership confirmation of a dir THIS process
# claimed. A dir with no record here was never claimed by
# this leg and can never confirm.
_gate_tokens = {}


def gate_sentinel_argv(token, remote_dir):
    """Remote argv writing the gate ownership sentinel.

    ssh JOINS argv with spaces instead of preserving argument
    boundaries, so a `["sh", "-c", script]` triple arrives as
    `sh -c <script words...>` and `-c` consumes only the first
    word (the live claim then fails with an unwritable
    sentinel). This argv is therefore ONE `shell_join`-built
    element — `sh -c` plus the quoted script — which joining
    leaves intact for the remote shell to parse. The token is
    hex-only (fresh `secrets.token_hex(16)` from the claim),
    so the script carries no quoting-sensitive bytes beyond
    the fixed gate path.
    """
    script = ("printf '%%s' '%s' > '%s/%s'"
              % (token, remote_dir, GATE_SENTINEL_NAME))
    return [shell_join(["sh", "-c", script])]


def orphan_claimed_listing_argv(remote_dir):
    """Remote argv listing exact-shape orphan claimed-dirs.

    ONE pipeline-free find invocation as a single
    `shell_join`-built element — no `sh -c` wrapper,
    no pipeline, no grep. A pipeline would need
    pipefail/PIPESTATUS to observe find's exit code, and
    NEITHER exists on every guest shell, while NUL bytes
    cannot live in shell variables either. `find` the parent at
    depth exactly one with `-regextype posix-extended
    -regex <full-path pattern> -print0`, where the
    pattern is the FULL literal path
    `<parent>/<base>-claimed-` + 32 hex (Python
    `re.escape`-quoted; the 32-hex class is the only
    wildcard). GNU findutils `-regex` full-matches the
    whole path, so a newline-containing name can never
    match (no `\n` in the pattern); find exits nonzero
    on errors (an unreadable or missing parent is a
    probe failure, never clean).

    The command goes the pre-built route (not plain
    multi-element argv) because the pattern element is
    NOT shell-safe: its brackets would expand as a
    pathname glob under ssh joining before find ever
    saw the regex (space-free is not enough — a
    near-match file in the remote cwd would silently
    replace the pattern and hide a real orphan).
    Quoting every word keeps the joined string
    re-splitting into exactly these words. Matches stay
    hex/ASCII-safe, so non-UTF8 parent bytes never
    reach the wire; the local matcher re-verifies every
    NUL-separated entry as defense in depth. A parent
    vanishing mid-listing lists empty or fails, but the
    exclusive mkdir right after then fails loudly — the
    listing is a detector, the mkdir the guard. GNU
    findutils only; no guest python3 at claim time.
    """
    parent = os.path.dirname(remote_dir)
    pattern = "%s/%s%s%s" % (
        re.escape(parent),
        re.escape(os.path.basename(remote_dir)),
        re.escape(CLAIMED_DIR_INFIX),
        CLAIMED_TOKEN_RE)
    return [shell_join(
        ["find", parent,
         "-mindepth", "1", "-maxdepth", "1",
         "-regextype", "posix-extended",
         "-regex", pattern,
         "-print0"])]


def _orphan_claimed_names(listing, basename):
    """Tight local re-match over a NUL-separated parent listing.

    The remote `find -print0` emits matching FULL paths;
    each NUL-separated entry is basename-stripped and
    re-matched against the exact rename shape
    (`<base>-claimed-` + 32 lowercase hex, shared with
    the removal builder): unrelated parent entries never
    match, whatever the remote `-regex` passed through.
    Entries split on NUL (the remote `-print0`
    delimiter), never on newlines: an entry with an
    embedded newline stays one entry and fullmatch
    rejects it.
    """
    shape = re.compile(re.escape(basename) + CLAIMED_DIR_INFIX
                       + CLAIMED_TOKEN_RE)
    names = []
    for entry in listing.split("\x00"):
        name = os.path.basename(entry)
        if shape.fullmatch(name):
            names.append(name)
    return sorted(names)


def refuse_orphan_claimed_dirs(lease, remote_dir):
    """Refuse the claim when orphaned claimed-dirs linger beside it.

    Interruption between the verified removal's
    rename-to-claimed step and its final remove leaves
    `<base>-claimed-<token>` dirs behind; the stale-dir
    probe only checks the ORIGINAL path, so without this
    listing the next claim would proceed and orphans
    would accumulate silently. The remote find lists
    only exact-shape full paths and the local matcher
    re-verifies every NUL-separated entry; any
    surviving orphan refuses the claim loudly
    (StaleDirRefusal, entries named with the
    manual-removal command shape) — never
    auto-deleted: unknown dirs are manual cleanup, same
    as the stale-dir rule. A failed listing is a probe
    failure, not a verdict.
    """
    parent = os.path.dirname(remote_dir)
    proc = run_ssh(lease, orphan_claimed_listing_argv(remote_dir),
                   timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "guest gate-dir orphan listing failed: %s" % proc.stderr[-200:]
    orphans = _orphan_claimed_names(proc.stdout,
                                    os.path.basename(remote_dir))
    if orphans:
        entries = ["%s/%s" % (parent, name) for name in orphans]
        raise StaleDirRefusal(
            "orphaned claimed gate dirs from an interrupted removal "
            "on guest; refusing new claim beside them (manual cleanup "
            "only: verify each entry is ours first, then e.g. `rm -rf "
            "-- %s` on the guest; never adopted, never auto-deleted): "
            "%s" % (entries[0], ", ".join(entries)))


def claim_remote_dir(lease, remote_dir):
    """Exclusive creation as creation+ownership (no TOCTOU adoption).

    Orphan claimed-dirs from an interrupted removal refuse
    first (see above); then ONE `mkdir` WITHOUT `-p`:
    success means this leg created the dir (the caller marks
    adoption immediately, before any extraction); ANY
    failure — an entry raced the probe, permissions, a
    missing parent — is a typed stale-dir refusal with the
    entry preserved, nothing adopted, and no cleanup
    attempted. Right after the exclusive `mkdir`, a
    sentinel file carrying a fresh unique token lands inside
    the claimed dir; the token is recorded for the later
    ownership confirmations and returned. If the sentinel
    write fails, the claim removes what it just made only
    when the token round-trips (an unreadable sentinel
    refuses removal, leaving a loud stale-dir refusal for
    the next run rather than deleting an unprovable dir)
    and refuses (adopting nothing).
    """
    refuse_orphan_claimed_dirs(lease, remote_dir)
    proc = run_ssh(lease, ["mkdir", remote_dir], timeout=60)
    proc = scrub_guest_proc(proc)
    if proc.returncode != 0:
        raise StaleDirRefusal(
            "remote gate dir already exists on guest; refusing to "
            "adopt or delete an unknown dir: %s (exclusive mkdir "
            "failed: %s)" % (remote_dir,
                             proc.stderr[-200:].strip()))
    token = secrets.token_hex(16)
    proc = run_ssh(lease,
                   gate_sentinel_argv(token, remote_dir),
                   timeout=60)
    proc = scrub_guest_proc(proc)
    if proc.returncode != 0:
        _best_effort_cleanup(lease, remote_dir, sudo=False,
                             leg="gate claim", token=token)
        raise AssertionError(
            "gate ownership sentinel unwritable; claim refused: %s"
            % remote_dir)
    _gate_tokens[remote_dir] = token
    return token


def require_remote_dir_adopted(lease, remote_dir):
    """Real-directory probe (necessary, never sufficient, for ownership).

    `test -d X -a ! -L X` exits 0 only for a real directory
    (a symlink — even one pointing at a directory — is not
    adoptable). Exit 1 is the refusal; any other non-zero
    status is an SSH/probe failure, not a verdict. A real
    directory alone proves NOTHING about ownership (a
    swapped-in replacement passes); only the sentinel-token
    confirmation in `confirm_remote_dir_adopted` binds the
    entry to this leg's claim.
    """
    # The `!` word is not shell-safe, so this probe goes the
    # pre-built single-element route (fail-closed argv rule).
    proc = run_ssh(lease, [shell_join(
        ["test", "-d", remote_dir, "-a", "!",
         "-L", remote_dir])], timeout=60)
    proc = scrub_guest_proc(proc)
    if proc.returncode == 1:
        raise StaleDirRefusal(
            "guest gate dir is not an adopted real directory; "
            "refusing to use or delete it: %s" % remote_dir)
    assert proc.returncode == 0, \
        "guest gate-dir adoption probe failed: %s" % proc.stderr[-200:]


def _read_gate_token(lease, remote_dir):
    """Re-read the gate ownership sentinel; None when unreadable.

    The sentinel-read path for ownership CONFIRMATION (the
    caller compares the returned bytes to the claim token it
    holds); removals instead verify inside their single
    remote command. A nonzero `cat` (missing sentinel,
    swapped dir) yields None — never an exception — so
    every confirmation refuses the same way.
    """
    proc = run_ssh(lease, ["cat", "%s/%s" % (remote_dir,
                                             GATE_SENTINEL_NAME)],
                   timeout=60)
    proc = scrub_guest_proc(proc)
    if proc.returncode != 0:
        return None
    return proc.stdout


def _require_gate_token(lease, remote_dir):
    """Sentinel-token ownership confirmation: ours only if SAME token.

    Re-reads the sentinel this leg's claim wrote and requires
    the recorded token byte-for-byte. A replacement dir (no
    sentinel or a wrong token) — or a dir this process never
    claimed — refuses loudly and is NEVER removed; ANY
    confirmation failure un-adopts, including an unreadable
    sentinel (unprovable ownership must not reach `finally`
    cleanup, which deletes).
    """
    want = _gate_tokens.get(remote_dir)
    if want is None:
        raise StaleDirRefusal(
            "guest gate dir was never claimed by this leg; "
            "refusing to use or delete it: %s" % remote_dir)
    if _read_gate_token(lease, remote_dir) != want:
        raise StaleDirRefusal(
            "guest gate dir ownership token mismatch (swapped "
            "under us?); refusing to use or delete it: %s"
            % remote_dir)


def confirm_remote_dir_adopted(lease, remote_dir, adopted):
    """Post-shipment recheck; a foreign entry un-adopts (never deleted).

    The leg claimed the dir before extraction, so adoption is
    already marked when this runs. If the entry is no longer
    OUR real directory — not a real directory anymore, or the
    sentinel token no longer matches this leg's claim
    (swapped under us) — clear adoption and refuse: `finally`
    cleanup must never delete an entry this leg no longer
    owns. Real-dir probe failures keep adoption (the dir is
    still ours; only the recheck failed); sentinel
    confirmation failures never do (unprovable ownership must
    not reach deletion).
    """
    try:
        require_remote_dir_adopted(lease, remote_dir)
        _require_gate_token(lease, remote_dir)
    except StaleDirRefusal:
        if adopted is not None:
            del adopted[:]
        raise


def _best_effort_cleanup(lease, remote_dir, sudo, leg, token):
    """Finally-block guest cleanup: warnings only, never masks failures.

    Removal is a SINGLE verified remote command (verify the
    claim `token`, rename to a claimed name, re-verify inside
    the renamed dir, remove the renamed path): there is no
    read-then-remove gap for a swap to land in, so a
    replacement dir survives and only the verified own dir is
    ever deleted. A refusal (or no token at all) warns loudly
    and removes NOTHING.
    """
    if token is None:
        print("vm-journal: %s: WARNING: no gate claim token; "
              "refusing removal; residue may remain" % leg)
        return
    try:
        proc = run_ssh(
            lease,
            guest_verified_cleanup_argv(remote_dir, sudo, token),
            timeout=60)
        proc = scrub_guest_proc(proc)
    except Exception as exc:
        print("vm-journal: %s: WARNING: guest cleanup raised %s; "
              "residue may remain" % (leg, type(exc).__name__))
    else:
        if proc.returncode != 0:
            print("vm-journal: %s: WARNING: guest cleanup refused "
                  "removal (exit %d: %s); residue may remain"
                  % (leg, proc.returncode,
                     proc.stderr[-200:].strip()
                     or "no remote detail"))


def _remove_owned_dir(lease, remote_dir, sudo, token):
    """Mid-leg removal of the leg's own dir; ownership verified.

    Removal is a SINGLE verified remote command (verify the
    claim `token`, rename to a claimed name, re-verify inside
    the renamed dir, remove the renamed path): a swapped-in
    replacement raises StaleDirRefusal and is NEVER deleted
    (adoption stays set, so the entry point's `finally`
    re-verifies and refuses too). A successful removal
    returns the cleanup proc; the caller clears adoption so
    `finally` cannot issue a second removal.
    """
    if token is None:
        raise StaleDirRefusal(
            "guest gate dir has no claim token; refusing to use "
            "or delete it: %s" % remote_dir)
    proc = run_ssh(
        lease, guest_verified_cleanup_argv(remote_dir, sudo, token),
        timeout=60)
    proc = scrub_guest_proc(proc)
    if proc.returncode != 0:
        raise StaleDirRefusal(
            "guest gate dir ownership verification failed "
            "(exit %d: %s); refusing to use or delete it: %s"
            % (proc.returncode, proc.stderr[-200:].strip()
               or "no remote detail", remote_dir))
    return proc


def _resolve_ship_path(path):
    """One shipment input dereferenced to a regular file.

    Symlinks (e.g. a build-tree link to the release binary) resolve
    to their target bytes so the archive carries bytes, never a
    dangling link. Anything that is not a regular file refuses.
    """
    resolved = os.path.realpath(path)
    if not os.path.isfile(resolved):
        raise ValueError("shipment input is not a regular file: %s"
                         % path)
    return resolved


def ship_tree(lease, files, remote_dir, timeout=180):
    """Extract into the CLAIMED remote dir; hash-verify every file.

    The caller creates the dir with claim_remote_dir
    (exclusive mkdir) and marks adoption BEFORE calling, so
    extraction + hash verification run inside the adopted dir
    and any failure here is cleaned by the entry point's
    `finally`. This step creates nothing: no `mkdir -p`, no
    adoption of raced entries.
    """
    import tarfile
    import hashlib

    with tempfile.TemporaryDirectory() as tmp:
        bundle = os.path.join(tmp, "ship.tar.gz")
        with tarfile.open(bundle, "w:gz") as archive:
            for name, path in files:
                archive.add(_resolve_ship_path(path), arcname=name)
        with open(bundle, "rb") as stream:
            proc = _exec_ssh(
                lease, ["tar xzf - -C '%s'" % remote_dir],
                timeout, True, stream, "guest shipment")
            proc = scrub_guest_proc(proc)
        if proc.returncode:
            raise ValueError("guest shipment failed: %s"
                             % proc.stderr[-300:])
    for name, path in files:
        want = hashlib.sha256(
            Path(_resolve_ship_path(path)).read_bytes()).hexdigest()
        proc = run_ssh(lease, ["sha256sum", "%s/%s" % (remote_dir, name)],
                       timeout=60)
        proc = scrub_guest_proc(proc)
        fields = proc.stdout.split()
        if proc.returncode or not fields or fields[0] != want:
            raise ValueError("shipped file differs on guest: %s" % name)


def binary_under_test():
    """The release binary; missing inputs fail, never skip."""
    try:
        binary = resolve_memveil_bin()
    except SystemExit:
        raise AssertionError("binary selector refused MEMVEIL_BIN")
    assert os.path.isfile(binary) and os.access(binary, os.X_OK), \
        "binary under test is missing (run cargo build --release first)"
    return binary


def packaged_profile():
    """The packaged journal-candidate profile, status pinned."""
    path = os.path.join(REPO, "profiles", "journal-candidates",
                        "linux-7.0.14-x86-journal-provisional.json")
    with open(path, encoding="utf-8") as stream:
        profile = json.load(stream)
    assert profile["status"] == "unadmitted", \
        "packaged profile is not unadmitted"
    return profile


def owned_caller(profile):
    owned = sorted(key for key, value in profile["caller_labels"].items()
                   if value == "owned")
    assert owned, "packaged profile names no owned caller"
    # Pinned pair, never silent re-picking: the frozen
    # provisional profile admits exactly these two owned
    # callers, and the gate test-attributes the first. Any
    # drift (a renamed, added, or removed owned caller) fails
    # closed here instead of silently relabelling every
    # agreement leg. A literal single-owned-caller assertion
    # is unsatisfiable — the frozen profile admits two — so
    # this pin plus the caller-equality check in
    # verify_worker_receipt is the fail-closed equivalent:
    # exactly one pinned label is ever attributed.
    assert owned == ["mv_command_set [memveil_region_oracle]",
                     "mv_restore [memveil_region_oracle]"], \
        "packaged profile owned callers drifted from the pinned pair"
    return owned[0]


# Component bound mirrored from the product parser
# (src/platform/evidence.rs TRIPLE_BOUND): overflow makes the
# release unparseable rather than wrapping.
TRIPLE_BOUND = 2147483647


def kernel_triple(release):
    """Leading major.minor parse mirroring the product parser.

    ASCII digits only; each component bounded by
    TRIPLE_BOUND; overflow, or a dot without preceding
    digits, makes the release unparseable (False) — never a
    raised ValueError, so the typed live-leg refusal holds.
    """
    parts, acc, have = [], 0, False
    failed = False
    for char in release:
        if "0" <= char <= "9":
            digit = ord(char) - ord("0")
            if acc > (TRIPLE_BOUND - digit) // 10:
                failed = True
                break
            acc = acc * 10 + digit
            have = True
        elif char == "." and len(parts) < 2:
            if not have:
                failed = True
                break
            parts.append(acc)
            acc, have = 0, False
        else:
            break
    if failed or not have:
        return (False, 0, 0)
    parts.append(acc)
    while len(parts) < 3:
        parts.append(0)
    return (True, parts[0], parts[1])


def floor_eligible(release):
    ok, major, minor = kernel_triple(release)
    return ok and (major > 6 or (major == 6 and minor >= 11))


def check_guest_release(release, want_eligible):
    """Typed live-leg release gate: unparseable refuses before any verdict.

    An unparseable release is a distinct upfront refusal, never
    folded into the floor verdict (an empty/garbage release is
    not below-floor, and must not fail deep with no cleanup).
    """
    ok, _, _ = kernel_triple(release)
    assert ok, "guest release is unparseable; refusing live leg"
    if want_eligible:
        assert floor_eligible(release), \
            "eligible-harness lease names a below-floor kernel"
    else:
        assert not floor_eligible(release), \
            "subfloor lease names an eligible kernel"


def _file_sha256(path):
    """Host-side digest of one shipped byte input."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _require_canonical_epoch(value):
    """One canonical nonzero decimal u64 epoch (native contract).

    ASCII digits only, no leading zeros or signs
    (`str(int(s)) == s`), value 1..2^64-1. Anything else is a
    loud host-verdict refusal. The length bound runs before
    int() so a megabyte of digits refuses typed instead of
    escaping as a ValueError. Sanitize-on-raise: the raw
    value rebinds before raising, so `-l --tb=long`
    frames stay clean (see `scrub_guest_proc`).
    """
    try:
        if isinstance(value, str) and 1 <= len(value) <= 20 \
                and value.isascii() and value.isdigit():
            number = int(value)
            if str(number) == value and 1 <= number < 2**64:
                return value
        # Guest-derived epochs reach this diagnostic, so the
        # shown value censors first: a JSON-escaped pointer
        # that decoded during parsing must never print raw.
        shown = censor(value) \
            if isinstance(value, str) and len(value) <= 32 \
            else "<%s>" % type(value).__name__
        raise AssertionError(
            "epoch %r is not a canonical nonzero decimal u64"
            % (shown,))
    except AssertionError as exc:
        message = str(exc)
        value = ""
        shown = ""
        raise AssertionError(message) from None


def _canonical_u64_ok(value):
    """True for a canonical decimal u64 string (zero allowed).

    Lane-owned boolean check (no guest data in any message):
    ASCII digits, no leading zeros, range 0..2^64-1. The
    length bound runs before int() so a megabyte of digits
    refuses typed.
    """
    return (isinstance(value, str) and 1 <= len(value) <= 20
            and value.isascii() and value.isdigit()
            and str(int(value)) == value
            and int(value) < 2**64)


# Concrete-state keys, CLOSED set from the frozen journal
# contracts (read-only oracle): report-v0.2.0
# properties.journal pins `shared_bytes`/`unreverted_ranges`
# null-only, and session-v0.2.0 properties.journal pins
# `region_identity`/`region_state` null-only (the persistent
# identity/state the contracts never establish); both pin
# `state_reason` to the `request_only_source` const. No
# other frozen-contract key denotes concrete conversion
# state: counts and reasons are measurements, `state_reason`
# is the unavailability reason (not a value),
# `closure_evidence` is governed by closure (not the state
# claim), and `region_state` elsewhere is a capability
# channel NAME (report/session v0.1.x/v0.3.0), not a
# value key. The set was re-derived from both schemas
# for the recursive sweep: no fifth key, so the set
# neither grows nor shrinks. The export model
# (owned_qualification exact() field sets for
# transport/cycles/cases, journal_guest collect() for the
# outer export) admits NONE of these keys at any level —
# not even null — so an export that claims state
# unavailable while carrying one, with ANY value, is
# contradictory and refuses.
CONCRETE_STATE_KEYS = frozenset({"shared_bytes", "unreverted_ranges",
                                 "region_identity", "region_state"})

# Closed outer-export shape, derived from the collector
# that builds it (`journal_guest.collect`, read-only
# reference): the lane owns the
# `memveil-journal-gate-export/1` schema, so any
# top-level key outside this exact set refuses
# structurally. Nested transport/worker receipts keep
# the recursive sweep rather than closed-shape: their
# producers (owned_region transport/worker) evolve
# separately, so the gate judges their state claims,
# not their exact field sets.
EXPORT_TOP_LEVEL_KEYS = frozenset({"schema", "test_only",
                                    "kernel_release", "pages",
                                    "transport_sha256", "transport",
                                    "per_cpu", "state_claim"})

# Requested retention profile, derived from the owned
# transport contract (READ-ONLY
# `tests/confidential/owned_region.py`, `transport`):
# lines 229-230 loop `for cycle in
# range(args.cycles): for retained in (0,
# args.retain_seconds)` and line 244 appends each
# entry's `retained_seconds` as `str(retained)` in
# loop order. The gate requests `--cycles 3
# --retain-seconds 1` (the live-leg collect
# invocation), so the six transport cycles MUST
# carry exactly `["0", "1", "0", "1", "0", "1"]` in
# this order — the contract orders them, so the
# comparison is order-sensitive, and the receipt
# names pair the same way (`cycle-{cycle}-{retained}.json`).
EXPECTED_TRANSPORT_RETENTION = ("0", "1", "0", "1", "0", "1")

# Per-CPU pass retention, derived from the guest
# collector (`tests/vm/journal_guest.py`,
# `run_per_cpu_pass`): the seventh worker cycle runs
# with `--retain-seconds 0`, so its fetched receipt
# MUST carry `retained_seconds == "0"` (pinned
# through the live leg's synthetic-cycle call to
# `verify_worker_receipt`).
PER_CPU_RETAINED_SECONDS = "0"

# Required nested key sets, derived from the
# producers that build them (read-only
# references, same method as the outer closed
# set): the transport top level from the owned
# transport (`owned_region.transport`, the
# `transport.json` save dict: schema, status,
# semantics, kernel_release, btf_sha256,
# module_sha256, runner_sha256,
# oracle_source_sha256, pages, cycles,
# bpftrace_version, bpftrace_sha256,
# shared_hook_blind_spot, state_claim), the
# per-CPU section from
# `journal_guest.run_per_cpu_pass` (its return
# dict), each transport cycle from the owned
# transport (`owned_region.transport`, the
# appended cycle dict), each worker receipt from
# the owned worker (`owned_region.worker`, the
# saved receipt dict). A missing key refuses
# NAMED (lane-owned names render inline), so no
# `KeyError` escapes the verdicts. Unknown EXTRA
# nested keys still refuse only through the
# state sweep (producers evolve separately):
# presence is required, closed shape is not.
TRANSPORT_TOP_LEVEL_REQUIRED_KEYS = frozenset({
    "schema", "status", "semantics", "kernel_release",
    "btf_sha256", "module_sha256", "runner_sha256",
    "oracle_source_sha256", "pages", "cycles",
    "bpftrace_version", "bpftrace_sha256",
    "shared_hook_blind_spot", "state_claim"})
PER_CPU_REQUIRED_KEYS = frozenset({"epoch", "pages", "counts",
                                   "sums", "tracer_stdout",
                                   "tracer_sha256",
                                   "receipt_sha256", "receipt",
                                   "cleanup", "native_rows"})
TRANSPORT_CYCLE_REQUIRED_KEYS = frozenset({"epoch",
                                           "retained_seconds",
                                           "counts", "receipt_sha256",
                                           "receipt"})
WORKER_RECEIPT_REQUIRED_KEYS = frozenset({"epoch", "pages", "rows",
                                          "cleanup",
                                          "retained_seconds",
                                          "status", "start_ns",
                                          "end_ns"})


def _refuse_concrete_state(section, where):
    """Contradictory-state refusal for one export section.

    The caller has already pinned the governing
    `state_claim` to `unavailable`: every closed-set key
    present here — concrete, null, or empty — refuses,
    since the export model demands these keys ABSENT
    (exact field sets admit no null-valued extras).
    The check is a precomputed boolean: pytest's own
    explanation for `assert key not in section` would
    re-emit the whole guest section — the message names
    only the lane-owned key + section name.
    Sanitize-on-raise: the guest section rebinds before
    raising, so `-l --tb=long` frames stay clean (see
    `scrub_guest_proc`).
    """
    try:
        for key in sorted(CONCRETE_STATE_KEYS):
            absent = key not in section
            assert absent, \
                "export claims state unavailable but carries %s in %s" \
                % (key, where)
    except AssertionError as exc:
        message = str(exc)
        section = {}
        raise AssertionError(message) from None


# Bounded state-tree depth: the export model nests at most a
# handful of levels (section/cycle/counts/buckets sit no
# deeper than five in the clean sample), so a cap of 64 is
# far above any schema-legal shape while far below the
# interpreter's recursion limit: anything deeper is hostile
# or corrupt evidence, never a legal export. The walk below
# is iterative (an explicit stack — no `sys.getrecursionlimit`
# reliance), so the cap is a verdict rule, not a crash
# guard: descent past it refuses NAMED (section + depth).
_STATE_TREE_MAX_DEPTH = 64


def _refuse_concrete_state_tree(node, where):
    """Contradictory-state refusal over the WHOLE export tree.

    The fixed-level sweep above names the known sections;
    this walk refuses a closed-set key at ANY depth
    (a `details` object smuggling `region_state` refuses
    here). Presence refuses with any value — concrete,
    null, or empty — since the model demands ABSENT.
    `where` is a dotted descent path for the diagnostic.
    The path accumulates GUEST keys, so it censors
    before interpolating: a JSON-escaped pointer that
    decoded during parsing must never print raw (the
    closed-set key itself is a lane-owned constant).
    The walk is iterative over an explicit stack and
    depth-capped (`_STATE_TREE_MAX_DEPTH`, root at depth
    zero): a node deeper than the cap refuses NAMED with
    the section and the censored path — never a bare
    `RecursionError` naming no section. Children push in
    reverse so the pop order matches the old depth-first
    sorted walk (the first refusal reported is unchanged).
    Sanitize-on-raise: the guest node, the guest-keyed
    path, and the stack rebind before raising, so `-l
    --tb=long` frames stay clean (see `scrub_guest_proc`).
    """
    try:
        stack = [(node, where, 0)]
        while stack:
            node, where, depth = stack.pop()
            if depth > _STATE_TREE_MAX_DEPTH:
                raise AssertionError(
                    "export state tree exceeds maximum depth %d at %s"
                    % (_STATE_TREE_MAX_DEPTH, censor(where)))
            if isinstance(node, dict):
                for key in sorted(node):
                    if key in CONCRETE_STATE_KEYS:
                        raise AssertionError(
                            "export claims state unavailable but carries "
                            "%s at %s" % (key, censor(where)))
                for key in reversed(sorted(node)):
                    child = node[key]
                    if isinstance(child, (dict, list)):
                        stack.append(
                            (child, "%s.%s" % (where, key), depth + 1))
            elif isinstance(node, list):
                for pos in reversed(range(len(node))):
                    item = node[pos]
                    if isinstance(item, (dict, list)):
                        stack.append(
                            (item, "%s[%d]" % (where, pos), depth + 1))
    except AssertionError as exc:
        message = str(exc)
        node = {}
        where = ""
        depth = 0
        key = ""
        child = None
        pos = 0
        item = None
        stack = []
        raise AssertionError(message) from None


def _canonical_exported_counts(claimed):
    """Strict int-keyed form of the exported per-CPU counts.

    The collector emits `{map: {cpu-string: int}}`
    (`run_per_cpu_pass`); the host reparse yields
    `{map: {cpu-int: int}}` (`parse_per_cpu`). This
    helper canonicalizes the EXPORTED side to the
    same int-keyed form so the verdict compares
    exactly (same maps, same buckets, same values).
    Bucket spelling follows the reparse rule
    (ASCII digits, no leading zeros, no aliases);
    counts are exact non-negative ints (`type(x)
    is int`: `True`/`2.0` are not counts). Anything
    unshaped refuses NAMED here — never a bare
    `TypeError`/`KeyError` — with a static message
    (guest map names and bucket spellings never
    interpolate). Sanitize-on-raise: the guest
    holdings rebind before raising, so `-l
    --tb=long` frames stay clean (see
    `scrub_guest_proc`).
    """
    try:
        if type(claimed) is not dict:
            raise AssertionError(
                "per-CPU exported counts are not a map")
        canonical = {}
        for name, buckets in claimed.items():
            if type(buckets) is not dict or not buckets:
                raise AssertionError(
                    "per-CPU exported counts carry a map "
                    "without keyed buckets")
            parsed = {}
            for cpu, value in buckets.items():
                # The length bound runs before int() so a
                # megabyte of digits refuses NAMED instead
                # of escaping as a stdlib ValueError from
                # the digit limit.
                if not isinstance(cpu, str) or not cpu.isascii() \
                        or not cpu.isdigit() or len(cpu) > 20 \
                        or type(value) is not int or value < 0:
                    raise AssertionError(
                        "per-CPU exported counts carry a "
                        "malformed bucket")
                number = int(cpu)
                if str(number) != cpu or number in parsed:
                    raise AssertionError(
                        "per-CPU exported counts carry a "
                        "non-canonical or aliased bucket")
                parsed[number] = value
            canonical[name] = parsed
        return canonical
    except AssertionError as exc:
        message = str(exc)
        claimed = {}
        canonical = {}
        name = ""
        buckets = {}
        parsed = {}
        cpu = ""
        value = 0
        raise AssertionError(message) from None


def verify_exports(exports, pages, tracer_version, expected_digests):
    """Host verdict over guest exports; the host never trusts guests.

    expected_digests binds the guest's claims to the bytes the
    host shipped hash-verified: module_sha256 (oracle module),
    runner_sha256 (owned_region.py), oracle_source_sha256 (oracle
    C source). btf_sha256 is guest-measured (asserted present and
    well-formed only); every per-cycle receipt_sha256 is asserted
    present and well-formed here and verified over fetched bytes
    by the live leg. The transport-bytes digest and the
    per-CPU (seventh) receipt binding are asserted present and
    well-formed here and verified over fetched bytes by the
    live leg. Sanitize-on-raise: a refusal rebinds the
    guest-holding locals and re-raises the SAME
    type/message with `from None`, so `-l --tb=long`
    frames stay clean (see `scrub_guest_proc`).
    """
    try:
        # Diagnostic rule for this verdict (and the worker
        # verdict below): pytest renders assertion operands
        # on failure, so every assert over guest-derived
        # data checks a PRECOMPUTED boolean — never a raw
        # comparison — and its message is static or
        # interpolates only lane-owned constants and
        # censor()-passed short strings. Raw guest bytes
        # (including JSON-escape-decoded tokens the wire
        # censor never saw) can then reach no diagnostic.
        # Only provably token-free operands (ints, lens,
        # validated-canonical digit strings, lane-owned
        # names) assert inline — and EVERY assert below
        # carries a static named message regardless:
        # token-free operands keep the diagnostic clean,
        # but only a message names the refusal outside
        # pytest's rewriting (a bare `assert x` raises an
        # empty AssertionError to a plain-script caller).
        #
        # Required top-level keys FIRST (before any
        # subscript): a missing key refuses NAMED here, so
        # no `KeyError` may escape to the caller. The set
        # is the exact set the collector emits
        # (`journal_guest.collect` — the same source as the
        # closed set above); the missing NAMES come from
        # that lane-owned constant, never from the guest —
        # so the rendered list asserts inline.
        # The export is an object FIRST (before any
        # `set()`/subscript): a null export refuses NAMED —
        # never a bare `TypeError`.
        exports_shaped = isinstance(exports, dict)
        assert exports_shaped, \
            "the journal export is not an object"
        missing = sorted(EXPORT_TOP_LEVEL_KEYS - set(exports))
        assert not missing, \
            "export is missing required top-level key(s): %s" % \
            ",".join(missing)
        # The test-only marker pins EXACTLY True (`is`,
        # never `==`: `1 == True`). The message names the
        # marker without interpolating the guest value.
        marker_exact = exports["test_only"] is True
        assert marker_exact, \
            "export test_only marker is not exactly true"
        # `kernel_release` present (pinned above) and
        # nonempty, so the shape stands alone; the live
        # leg keeps its separate leased-release equality
        # check. No guest value interpolates here either.
        release_present = isinstance(exports["kernel_release"], str) \
            and bool(exports["kernel_release"])
        assert release_present, \
            "export kernel_release is missing or empty"
        schema_ok = exports["schema"] == "memveil-journal-gate-export/1"
        assert schema_ok, \
            "export schema is not memveil-journal-gate-export/1"
        claim_ok = exports["state_claim"] == "unavailable"
        assert claim_ok, "export state claim is not unavailable"
        _refuse_concrete_state(exports, "the top-level export")
        pages_ok = exports["pages"] == str(pages)
        assert pages_ok, \
            "export pages disagree with the controlled pages"
        transport_digest_ok = isinstance(
            exports.get("transport_sha256"), str) and bool(HEX64.match(
                exports["transport_sha256"]))
        assert transport_digest_ok, \
            "transport receipt digest missing or malformed"
        transport = exports["transport"]
        # The transport section is an object FIRST
        # (before any `set()`/subscript): a null
        # section refuses NAMED — never a bare
        # `TypeError`.
        transport_shaped = isinstance(transport, dict)
        assert transport_shaped, \
            "the transport section is not an object"
        # Required transport keys FIRST (before any
        # subscript): a missing key refuses NAMED, so
        # no `KeyError` escapes. The names come from
        # the lane-owned constant, never the guest.
        missing_transport = sorted(
            TRANSPORT_TOP_LEVEL_REQUIRED_KEYS - set(transport))
        assert not missing_transport, \
            "the transport section is missing required key(s): %s" % \
            ",".join(missing_transport)
        transport_schema_ok = transport["schema"] == \
            "memveil-owned-transport/1"
        assert transport_schema_ok, \
            "transport schema is not memveil-owned-transport/1"
        transport_status_ok = transport["status"] == "PASS"
        assert transport_status_ok, "transport status is not PASS"
        semantics_ok = transport["semantics"] == \
            "ordinary_noop_transport_only"
        assert semantics_ok, \
            "transport semantics are not ordinary_noop_transport_only"
        transport_claim_ok = transport["state_claim"] == "unavailable"
        assert transport_claim_ok, \
            "transport state claim is not unavailable"
        # The transport names the kernel it ran on: it
        # MUST equal the outer export's release EXACTLY
        # (internal consistency — a transport from
        # another kernel refuses even when every other
        # field verifies). Both sides are pinned
        # nonempty strings by now (the outer release
        # above, the required keys here), so `==` is
        # exact string equality. Precomputed boolean,
        # static message: neither side interpolates.
        transport_kernel_ok = transport["kernel_release"] == \
            exports["kernel_release"]
        assert transport_kernel_ok, \
            "transport kernel release disagrees with the export " \
            "kernel release"
        _refuse_concrete_state(transport, "the transport receipt")
        transport_pages_ok = transport["pages"] == str(pages)
        assert transport_pages_ok, \
            "transport pages disagree with the controlled pages"
        tracer_ok = transport["bpftrace_version"] == tracer_version
        assert tracer_ok, \
            "transport tracer version disagrees with the expected version"
        blind_spot_ok = transport["shared_hook_blind_spot"] is True
        assert blind_spot_ok, "transport blind-spot flag is not true"
        module_digest_ok = transport.get("module_sha256") == \
            expected_digests["module_sha256"]
        assert module_digest_ok, \
            "transport module digest does not match the shipped module"
        runner_digest_ok = transport.get("runner_sha256") == \
            expected_digests["runner_sha256"]
        assert runner_digest_ok, \
            "transport runner digest does not match the shipped runner"
        source_digest_ok = transport.get("oracle_source_sha256") == \
            expected_digests["oracle_source_sha256"]
        assert source_digest_ok, \
            "transport oracle-source digest does not match the shipped source"
        btf_ok = isinstance(transport.get("btf_sha256"), str) and \
            bool(HEX64.match(transport["btf_sha256"]))
        assert btf_ok, "guest btf digest missing or malformed"
        bpftrace_ok = isinstance(
            transport.get("bpftrace_sha256"), str) and bool(HEX64.match(
                transport["bpftrace_sha256"]))
        assert bpftrace_ok, \
            "guest bpftrace digest missing or malformed"
        tracer_digest_ok = transport.get("bpftrace_sha256") == \
            expected_digests["bpftrace_sha256"]
        assert tracer_digest_ok, \
            "transport tracer digest does not match the controller measurement"
        epochs = set()
        cycles = transport["cycles"]
        # The cycles field is a list FIRST (before any
        # `len()`): a null field refuses NAMED — never a
        # bare `TypeError` — and the count rule carries its
        # message (no empty AssertionError). Precomputed
        # booleans throughout: pytest introspection must
        # never render the guest cycles in the `E` lines.
        cycles_shaped = isinstance(cycles, list)
        assert cycles_shaped, \
            "the transport cycles field is not a list"
        cycles_sized = 6 <= len(cycles) <= 20 and \
            len(cycles) % 2 == 0
        assert cycles_sized, \
            "transport cycle count is not an even number from six to twenty"
        for pos, item in enumerate(cycles):
            # Each cycle is an object FIRST (before any
            # `set()`/subscript): a null entry refuses
            # NAMED — never a bare `TypeError`.
            item_shaped = isinstance(item, dict)
            assert item_shaped, \
                "a transport cycle is not an object"
            # Required per-cycle keys FIRST (before any
            # subscript): a missing key refuses NAMED, so
            # no `KeyError` escapes. The names come from
            # the lane-owned constant, never the guest.
            missing_cycle = sorted(
                TRANSPORT_CYCLE_REQUIRED_KEYS - set(item))
            assert not missing_cycle, \
                "a transport cycle is missing required key(s): %s" % \
                ",".join(missing_cycle)
            epoch = _require_canonical_epoch(item["epoch"])
            # Canonical digit strings render token-free (the
            # helper validated the shape), so the
            # dup-check asserts inline — with its NAMED
            # message: the check plus the offending cycle
            # index (a lane int, never the guest value).
            assert epoch not in epochs, \
                "transport cycle %d repeats an earlier cycle epoch" \
                % pos
            epochs.add(epoch)
            _refuse_concrete_state(item, "a transport cycle")
            counts_ok = item["counts"] == {key: "1" for key in
                                           ("shared_entry",
                                            "private_entry",
                                            "shared_exit",
                                            "private_exit")}
            assert counts_ok, \
                "transport cycle counts are not the pinned one-count sequence"
            cycle_digest_ok = isinstance(
                item.get("receipt_sha256"), str) and bool(HEX64.match(
                    item["receipt_sha256"]))
            assert cycle_digest_ok, \
                "per-cycle receipt digest missing or malformed"
            # The receipt NAME validates here too (before
            # any fetch consumes it): a non-string or
            # off-shape name refuses NAMED — never a bare
            # `TypeError` from the fetch's match. The
            # shape is the fetch's accepted union (either
            # producer's name), so anything verifying
            # here fetches without a name refusal.
            cycle_receipt_ok = isinstance(
                item.get("receipt"), str) and bool(
                    RECEIPT_NAME_RX.match(item["receipt"]))
            assert cycle_receipt_ok, \
                "per-cycle receipt name missing or malformed"
        # Requested retention profile: per-cycle receipt
        # agreement (checked by the live leg) is not
        # enough — the six cycles must carry the EXACT
        # order-sensitive sequence the gate requested
        # (`EXPECTED_TRANSPORT_RETENTION`). Wrong, missing
        # (`.get` yields None, never a `KeyError`), extra,
        # swapped, or non-string retention all refuse. The
        # found values are guest-derived, so the comparison
        # is a precomputed boolean and each value censors
        # (short strings) or collapses to its type name
        # before reaching the diagnostic.
        found = [item.get("retained_seconds") for item in cycles]
        profile_ok = list(found) == list(EXPECTED_TRANSPORT_RETENTION)
        assert profile_ok, \
            "transport retention profile is not the requested " \
            "immediate/retained sequence: got [%s], want [%s]" % (
                ",".join(censor(value)
                          if isinstance(value, str) and len(value) <= 32
                          else "<%s>" % type(value).__name__
                          for value in found),
                ",".join(EXPECTED_TRANSPORT_RETENTION))
        second = exports["per_cpu"]
        # The per-CPU section is an object FIRST
        # (before any `set()`/subscript): a null
        # section refuses NAMED — never a bare
        # `TypeError`.
        second_shaped = isinstance(second, dict)
        assert second_shaped, \
            "the per-CPU section is not an object"
        # Required per-CPU keys FIRST (before any
        # subscript): a missing key refuses NAMED, so no
        # `KeyError` escapes. The names come from the
        # lane-owned constant, never the guest.
        missing_second = sorted(
            PER_CPU_REQUIRED_KEYS - set(second))
        assert not missing_second, \
            "the per-CPU section is missing required key(s): %s" % \
            ",".join(missing_second)
        _refuse_concrete_state(second, "the per-CPU section")
        _require_canonical_epoch(second["epoch"])
        # Canonical digit string (validated just above):
        # renders token-free, asserts inline — with its
        # NAMED message naming the per-CPU epoch slot
        # (the slot is unique, so the message is static).
        assert second["epoch"] not in epochs, \
            "per-CPU epoch repeats a transport cycle epoch"
        second_pages_ok = second.get("pages") == str(pages)
        assert second_pages_ok, \
            "per-CPU pass pages disagree with the controlled pages"
        second_receipt_ok = second.get("receipt") == "percpu-cycle.json"
        assert second_receipt_ok, \
            "per-CPU receipt name is not the pinned worker receipt"
        second_digest_ok = isinstance(
            second.get("receipt_sha256"), str) and bool(HEX64.match(
                second["receipt_sha256"]))
        assert second_digest_ok, \
            "per-CPU receipt digest missing or malformed"
        # The per-CPU pass runs after the transport's own
        # digest check, so its section carries the tracer
        # identity re-measured after that pass: it must be
        # well-formed and equal the controller's own
        # pre-collection measurement, like the transport
        # digest above.
        second_tracer_ok = isinstance(
            second.get("tracer_sha256"), str) and bool(HEX64.match(
                second["tracer_sha256"]))
        assert second_tracer_ok, \
            "per-CPU tracer digest missing or malformed"
        second_tracer_match_ok = second.get("tracer_sha256") == \
            expected_digests["bpftrace_sha256"]
        assert second_tracer_match_ok, \
            "per-CPU tracer digest does not match the controller " \
            "measurement"
        second_cleanup_ok = second["cleanup"] == "unloaded"
        assert second_cleanup_ok, "per-CPU cleanup is not unloaded"
        sums_ok = second["sums"] == {"@journal_req": "2",
                                     "@journal_res": "2"}
        assert sums_ok, \
            "per-CPU sums are not the pinned two-count sequence"
        reparsed = journal_guest.parse_per_cpu(second["tracer_stdout"])
        resummed = {name: str(sum(buckets.values()))
                    for name, buckets in reparsed.items()}
        reparse_ok = resummed == second["sums"]
        assert reparse_ok, \
            "host reparse disagrees with guest per-CPU sums"
        # The exported `counts` map must EQUAL the
        # host-reparsed per-CPU map EXACTLY (same maps,
        # same buckets, same values — canonical
        # int-keyed form on both sides): sums alone
        # cannot catch a contradictory per-CPU
        # breakdown, and the host never trusts the
        # guest's own rollup. The comparison is a
        # precomputed boolean with a static message
        # (guest counts never interpolate).
        claimed_counts = _canonical_exported_counts(second["counts"])
        counts_exact_ok = claimed_counts == reparsed
        assert counts_exact_ok, \
            "exported per-CPU counts disagree with the host " \
            "reparsed tracer stream"
        native_rows_ok = second["native_rows"] == 2
        assert native_rows_ok, "per-CPU native-row count is not two"
        # Whole-tree sweep AFTER the fixed-level verdicts (their
        # section-naming messages stay): a closed-set key nested
        # anywhere — however deep — refuses, since the export
        # model demands these keys ABSENT at every level.
        _refuse_concrete_state_tree(exports, "export")
        # Closed outer shape: the lane owns this schema, so an
        # unknown top-level section refuses structurally — even
        # one carrying no state key yet. The section names are
        # guest-derived, so the check is a precomputed boolean
        # and each name censors before interpolating.
        unknown = sorted(set(exports) - EXPORT_TOP_LEVEL_KEYS)
        shape_closed = not unknown
        assert shape_closed, \
            "export carries unknown top-level section(s): %s" % \
            ",".join(censor(key) for key in unknown)
        return sorted(epochs) + [second["epoch"]]
    except AssertionError as exc:
        # Sanitize-on-raise (see `scrub_guest_proc`): every
        # verdict above checks guest-derived data, so a
        # refusal rebinds the guest-holding locals and
        # re-raises the SAME type/message with `from None`
        # — `-l --tb=long` frames stay clean (booleans,
        # lane constants, and canonical epochs only).
        message = str(exc)
        exports = {}
        transport = {}
        cycles = []
        pos = 0
        item = {}
        epoch = ""
        found = []
        second = {}
        claimed_counts = {}
        reparsed = {}
        resummed = {}
        unknown = []
        epochs = set()
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        exports = {}
        transport = {}
        cycles = []
        pos = 0
        item = {}
        epoch = ""
        found = []
        second = {}
        claimed_counts = {}
        reparsed = {}
        resummed = {}
        unknown = []
        epochs = set()
        raise ValueError(message) from None
    except RecursionError:
        # Belt-and-braces: an over-deep structure below this
        # verdict (a hostile parse, a stdlib descent) collapses
        # here into a NAMED malformed-evidence refusal — never
        # a bare RecursionError naming no section. Catching is
        # safe: the failing descent already unwound to this
        # frame, and this handler neither recurses nor
        # allocates beyond small constants and one static
        # message (no guest interpolation).
        exports = {}
        transport = {}
        cycles = []
        pos = 0
        item = {}
        epoch = ""
        found = []
        second = {}
        claimed_counts = {}
        reparsed = {}
        resummed = {}
        unknown = []
        epochs = set()
        raise ValueError(
            "journal export is malformed: nesting exceeds bounds"
        ) from None
    except Exception:
        # Class closure: ANY unexpected guest-data failure
        # (a `TypeError`/`KeyError`/`AttributeError`/
        # `IndexError` from an adversarial shape the
        # fixed-level checks did not name) sanitizes and
        # re-raises as a NAMED ValueError — never a bare
        # stdlib exception, and never the original message
        # (a `KeyError` message IS the missing key:
        # guest-derived, so it never interpolates).
        # `BaseException` (`KeyboardInterrupt`/
        # `SystemExit`) is never caught here. No
        # `BlockedReceipt` source exists inside this
        # verdict (it never touches leases), so no
        # BLOCKED verdict can reach this handler.
        exports = {}
        transport = {}
        cycles = []
        pos = 0
        item = {}
        epoch = ""
        found = []
        second = {}
        claimed_counts = {}
        reparsed = {}
        resummed = {}
        unknown = []
        epochs = set()
        raise ValueError(
            "journal export verification hit an unexpected error"
        ) from None


def _unique_json_object(pairs):
    """Duplicate-rejecting JSON object hook (every level).

    A repeated key refuses loudly instead of collapsing to
    the last value: conflicting evidence (e.g. two `cleanup`
    outcomes in one worker receipt) must never verify.
    The offending key is censored before it reaches the
    diagnostic: guest keys can be pointer-shaped, and a
    raw key in the error would print the very material
    the censor exists to remove. This one hook serves
    every lane parse path (outer export, worker
    receipts, transport body), so the censored shape is
    uniform.
    """
    result = {}
    for key, value in pairs:
        if key in result:
            # Sanitize-on-raise: the raw key/value
            # locals rebind BEFORE the raise, so the
            # failing frame retains only the censored
            # diagnostic (see `scrub_guest_proc`).
            censored = censor(key)
            pairs = []
            result = {}
            key = ""
            value = None
            raise ValueError(
                "duplicate JSON key: " + censored)
        result[key] = value
    return result


def _parse_export_json(text):
    """Parse outer journal-gate.json with duplicate-key rejection.

    The single outer-export parse path: every level rejects
    repeated keys (the worker/transport fetches already do),
    so conflicting `cleanup` outcomes refuse instead of
    collapsing to the last value. Sanitize-on-raise: the
    raw text rebinds and the same message re-raises as a
    plain ValueError with `from None` (a stdlib
    JSONDecodeError normalizes to ValueError here — same
    message, never a bare subtype — and its unsanitizable
    parse frames leave the printed traceback).
    """
    try:
        return json.loads(text, object_pairs_hook=_unique_json_object)
    except ValueError as exc:
        message = str(exc)
        text = ""
        raise ValueError(message) from None
    except RecursionError:
        # Belt-and-braces (see `verify_exports`): an
        # over-deep document collapses into a NAMED
        # malformed-evidence refusal — never a bare
        # RecursionError naming no section. Catching is
        # safe: the failing descent already unwound to
        # this frame, and this handler neither recurses
        # nor allocates beyond one static message.
        text = ""
        raise ValueError(
            "journal export text is malformed: nesting exceeds bounds"
        ) from None
    except Exception:
        # Class closure (see `verify_exports`): ANY
        # unexpected parse failure sanitizes and
        # re-raises as a NAMED ValueError — never a bare
        # stdlib exception, and never the original
        # message. `BaseException` is never caught here.
        text = ""
        raise ValueError(
            "journal export text is malformed: unexpected parse error"
        ) from None


def fetch_guest_receipt(lease, remote_dir, name, want_sha256):
    """Fetch one worker receipt by validated name; verify its digest.

    Names are constrained to the worker receipt shapes
    (cycle-<n>-<m>.json for the transport cycles,
    percpu-cycle.json for the per-CPU second-count pass);
    anything else refuses before any SSH. A non-string
    name refuses the same way: the match never sees an
    unvalidated value, so no bare `TypeError` escapes.
    Size-bounded like the export read; the digest is
    verified over the raw fetched bytes (bytes-mode SSH,
    no newline translation) before parsing from those
    same bytes with duplicate-key rejection at every
    level.
    """
    # The name validates BEFORE any match or SSH (see
    # above): both guest-derived parameters rebind
    # before the raise (sanitize-on-raise at the entry
    # itself).
    if not isinstance(name, str) or not RECEIPT_NAME_RX.match(name):
        name = ""
        want_sha256 = ""
        raise ValueError("refusing unexpected guest receipt name")
    proc = run_ssh_bytes(lease, guest_read_argv(
        "%s/out/%s" % (remote_dir, name), sudo=True), timeout=60)
    raw = proc.stdout
    try:
        proc = scrub_guest_proc(proc)
        # The receipt name originates from the guest export,
        # so it censors before interpolating (the fullmatch
        # above already constrains it to an inert charset —
        # censoring is identity there — but the rule holds
        # literally: guest-derived content never prints raw).
        assert proc.returncode == 0, \
            "guest receipt unreadable: %s" % censor(name)
        assert len(raw) <= 65536, \
            "guest receipt exceeds bound: %s" % censor(name)
        found = hashlib.sha256(raw).hexdigest()
        assert found == want_sha256, \
            "worker receipt differs on guest: %s" % censor(name)
        return json.loads(raw,
                          object_pairs_hook=_unique_json_object)
    except AssertionError as exc:
        # Sanitize-on-raise (see `scrub_guest_proc`):
        # the digest binds over the raw bytes BEFORE
        # any scrubbing, and every failure below
        # rebinds the raw locals and re-raises the
        # same type/message with `from None`.
        message = str(exc)
        raw = b""
        name = ""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        raw = b""
        name = ""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise ValueError(message) from None
    except RecursionError:
        # Belt-and-braces (see `verify_exports`): an
        # over-deep receipt collapses into a NAMED
        # malformed-evidence refusal — never a bare
        # RecursionError naming no section. Catching is
        # safe: the failing descent already unwound to
        # this frame, and this handler neither recurses
        # nor allocates beyond small constants and one
        # static message.
        raw = b""
        name = ""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise ValueError(
            "guest receipt text is malformed: nesting exceeds bounds"
        ) from None
    except Exception:
        # Class closure (see `verify_exports`): ANY
        # unexpected fetch failure sanitizes and
        # re-raises as a NAMED ValueError — never a bare
        # stdlib exception, and never the original
        # message. `BaseException` is never caught here.
        # The SSH call itself sits OUTSIDE this `try`:
        # transport failures (`TimeoutExpired`, `OSError`)
        # are lane failures with their own identity, not
        # guest-data handling, so they still propagate
        # as-is. No `BlockedReceipt` source exists
        # inside this fetch (it never touches leases).
        raw = b""
        name = ""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise ValueError(
            "guest receipt fetch hit an unexpected error"
        ) from None


def fetch_transport_bytes(lease, remote_dir, want_sha256):
    """Fetch transport.json bytes; verify the digest; parse.

    Fixed name (no caller-supplied path component), read
    through `sudo -n cat` like the other privileged collect
    outputs, size-bounded like the export read; the digest is
    verified over the raw fetched bytes (bytes-mode SSH, no
    newline translation) before parsing from those same bytes
    with duplicate-key rejection at every level.
    """
    proc = run_ssh_bytes(lease, guest_read_argv(
        "%s/out/transport.json" % remote_dir, sudo=True), timeout=60)
    raw = proc.stdout
    try:
        proc = scrub_guest_proc(proc)
        assert proc.returncode == 0, \
            "guest transport receipt unreadable"
        assert len(raw) <= 1048576, \
            "guest transport receipt exceeds bound"
        found = hashlib.sha256(raw).hexdigest()
        assert found == want_sha256, \
            "transport receipt differs on guest"
        return json.loads(raw,
                          object_pairs_hook=_unique_json_object)
    except AssertionError as exc:
        # Sanitize-on-raise (see `scrub_guest_proc`):
        # the digest binds over the raw bytes BEFORE
        # any scrubbing, and every failure below
        # rebinds the raw locals and re-raises the
        # same type/message with `from None`.
        message = str(exc)
        raw = b""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        raw = b""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise ValueError(message) from None
    except RecursionError:
        # Belt-and-braces (see `verify_exports`): an
        # over-deep transport body collapses into a NAMED
        # malformed-evidence refusal — never a bare
        # RecursionError naming no section. Catching is
        # safe: the failing descent already unwound to
        # this frame, and this handler neither recurses
        # nor allocates beyond small constants and one
        # static message.
        raw = b""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise ValueError(
            "guest transport text is malformed: nesting exceeds bounds"
        ) from None
    except Exception:
        # Class closure (see `verify_exports` and
        # `fetch_guest_receipt`): ANY unexpected fetch
        # failure sanitizes and re-raises as a NAMED
        # ValueError — never a bare stdlib exception,
        # and never the original message. `BaseException`
        # is never caught here. The SSH call itself sits
        # OUTSIDE this `try`, so transport failures keep
        # their own identity; no `BlockedReceipt`
        # source exists inside this fetch.
        raw = b""
        want_sha256 = ""
        proc = scrub_guest_proc(proc)
        raise ValueError(
            "guest transport fetch hit an unexpected error"
        ) from None


def verify_worker_receipt(receipt, cycle, pages, caller):
    """Exact per-cycle tuple agreement from fetched native rows.

    receipt is the parsed worker receipt fetched from the guest
    (the owned_region.worker shape: epoch/pages/rows/cleanup/
    retained_seconds/status/start_ns/end_ns); cycle is the
    transport cycle entry naming it. The start/end stamps are
    the worker-measured interval on the capture clock; the
    verdict pins them canonical and ordered. Ordinal is the
    1-based row position per the
    worker's native contract (shared first, private second);
    the test-attributed comparison runs through the same gate
    entry as the offline tuple leg.

    Attribution honesty: the caller label is TEST-ATTRIBUTED,
    not independently observed twice. The label must equal the
    gate's single pinned label from the packaged profile
    (anything else — including labels observed nowhere —
    refuses); both sides of the comparison then carry that one
    label by construction. The INDEPENDENT content this proves
    is the direction/pages/result exact sequences, epoch
    distinctness, digest binding of the fetched bytes, and the
    bpftrace second counts — never two-source caller
    observation.

    The export-verdict diagnostic rule applies here too:
    pytest renders assertion operands on failure, so every
    assert over the fetched receipt/cycle checks a
    PRECOMPUTED boolean with a static message — raw guest
    bytes can reach no diagnostic. The epoch equality
    compares two helper-validated canonical digit strings
    (provably token-free) and asserts inline; the caller
    equality compares profile/test-authored labels (not
    guest data) and asserts inline; both carry NAMED
    static messages regardless (an empty AssertionError
    names nothing outside pytest's rewriting).
    Sanitize-on-raise: a
    refusal rebinds the guest-holding locals and
    re-raises the SAME type/message with `from None`,
    so `-l --tb=long` frames stay clean (see
    `scrub_guest_proc`).
    """
    try:
        # Required receipt keys FIRST (before any
        # subscript): a missing key refuses NAMED, so no
        # `KeyError` escapes. The names come from the
        # lane-owned constant, never the guest. The
        # exact-shape check below then guards only
        # against unknown EXTRA keys.
        # The receipt and its cycle entry are objects
        # FIRST (before any `set()`/subscript/`.get`): a
        # null receipt or cycle refuses NAMED — never a
        # bare `TypeError`/`AttributeError`.
        receipt_shaped = isinstance(receipt, dict)
        assert receipt_shaped, \
            "fetched worker receipt is not an object"
        cycle_shaped = isinstance(cycle, dict)
        assert cycle_shaped, \
            "worker receipt cycle entry is not an object"
        missing_receipt = sorted(
            WORKER_RECEIPT_REQUIRED_KEYS - set(receipt))
        assert not missing_receipt, \
            "fetched worker receipt is missing required key(s): %s" % \
            ",".join(missing_receipt)
        shape_ok = set(receipt) == set(WORKER_RECEIPT_REQUIRED_KEYS)
        assert shape_ok, \
            "fetched worker receipt is not the pinned field set"
        status_ok = receipt["status"] == "PASS"
        assert status_ok, "fetched worker receipt status is not PASS"
        cleanup_ok = receipt["cleanup"] == "unloaded"
        assert cleanup_ok, "fetched worker receipt cleanup is not unloaded"
        _require_canonical_epoch(receipt["epoch"])
        # `.get` on the cycle side: the live leg runs
        # `verify_exports` (which now requires every
        # per-cycle key) before fetching receipts, but a
        # short cycle must still refuse TYPED here — a
        # missing epoch fails the canonical helper and a
        # missing retention fails the equality below,
        # never a bare `KeyError`.
        _require_canonical_epoch(cycle.get("epoch"))
        # The epoch slots disagree: the receipt slot
        # against its cycle slot (both helper-validated
        # canonical strings — token-free — so the
        # comparison asserts inline, with its NAMED
        # message naming the two slots, never a value).
        assert receipt["epoch"] == cycle.get("epoch"), \
            "fetched worker receipt epoch disagrees with its cycle epoch"
        pages_ok = receipt["pages"] == str(pages)
        assert pages_ok, \
            "fetched worker receipt pages disagree with the controlled pages"
        retained_ok = receipt["retained_seconds"] == \
            cycle.get("retained_seconds")
        assert retained_ok, \
            "fetched worker receipt retention disagrees with its cycle"
        start_ok = _canonical_u64_ok(receipt["start_ns"])
        assert start_ok, \
            "fetched worker receipt start is not canonical nanoseconds"
        end_ok = _canonical_u64_ok(receipt["end_ns"])
        assert end_ok, \
            "fetched worker receipt end is not canonical nanoseconds"
        interval_ok = int(receipt["start_ns"]) <= \
            int(receipt["end_ns"])
        assert interval_ok, \
            "fetched worker receipt interval does not order"
        rows = receipt["rows"]
        # Precomputed booleans with static messages: pytest
        # introspection renders assert OPERANDS, so a guest
        # operand must never sit in an assert expression —
        # the row VALUES would print in the `E` lines (and
        # `-l` would print the raw `receipt` local too; the
        # sanitize-on-raise wrapper below rebinds it).
        rows_shaped = type(rows) is list and len(rows) == 2
        assert rows_shaped, \
            "fetched native rows are not the pinned two-row sequence"
        for row in rows:
            # Strict native-row typing: `==` alone is unsound here
            # (`False == 0` and `0.0 == 0` are True), and `isinstance`
            # is WRONG for the same reason (`isinstance(True, int)`
            # is True). Only exact types pass. The verdict is a
            # precomputed boolean (see above): the guest row
            # never sits in the assert expression.
            row_shaped = type(row) is list and len(row) == 3
            assert row_shaped, \
                "fetched native row shape mismatch"
            direction, row_pages, result = row
            direction_ok = type(direction) is str and \
                direction in ("shared", "private")
            assert direction_ok, \
                "fetched native row direction is not admitted"
            row_pages_ok = type(row_pages) is str and \
                row_pages == str(pages)
            assert row_pages_ok, "fetched native row pages mismatch"
            result_ok = type(result) is int and result == 0
            assert result_ok, \
                "fetched native row result is not exact integer zero"
        sequence_ok = [row[0] for row in rows] == ["shared", "private"]
        assert sequence_ok, \
            "fetched native rows are not the exact owned sequence"
        expected = owned_caller(packaged_profile())
        assert caller == expected, \
            "caller label is not the gate's single pinned owned label"
        native = [(row[0], row[1], row[2]) for row in rows]
        compare_observations(native, [
            {"direction": "shared", "pages": str(pages), "result": 0,
             "caller": caller},
            {"direction": "private", "pages": str(pages), "result": 0,
             "caller": caller},
        ], caller)
        return native
    except AssertionError as exc:
        # Sanitize-on-raise (see `scrub_guest_proc`): every
        # verdict above checks guest-derived data, so a
        # refusal rebinds the guest-holding locals and
        # re-raises the SAME type/message with `from None`
        # — `-l --tb=long` frames stay clean (booleans,
        # lane constants, and canonical epochs only).
        message = str(exc)
        receipt = {}
        cycle = {}
        rows = []
        row = []
        direction = ""
        row_pages = ""
        result = 0
        native = []
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        receipt = {}
        cycle = {}
        rows = []
        row = []
        direction = ""
        row_pages = ""
        result = 0
        native = []
        raise ValueError(message) from None
    except RecursionError:
        # Belt-and-braces (see `verify_exports`): an
        # over-deep structure below this verdict collapses
        # here into a NAMED malformed-evidence refusal —
        # never a bare RecursionError naming no section.
        # Catching is safe: the failing descent already
        # unwound to this frame, and this handler neither
        # recurses nor allocates beyond small constants
        # and one static message (no guest interpolation).
        receipt = {}
        cycle = {}
        rows = []
        row = []
        direction = ""
        row_pages = ""
        result = 0
        native = []
        raise ValueError(
            "fetched worker receipt is malformed: nesting exceeds bounds"
        ) from None
    except Exception:
        # Class closure (see `verify_exports`): ANY
        # unexpected guest-data failure sanitizes and
        # re-raises as a NAMED ValueError — never a bare
        # stdlib exception, and never the original
        # message. `BaseException` is never caught here.
        # No `BlockedReceipt` source exists inside this
        # verdict (it never touches leases).
        receipt = {}
        cycle = {}
        rows = []
        row = []
        direction = ""
        row_pages = ""
        result = 0
        native = []
        raise ValueError(
            "worker receipt verification hit an unexpected error"
        ) from None


def test_offline_admission_refuses_before_output():
    binary = binary_under_test()
    with tempfile.TemporaryDirectory() as tmp:
        for verb in ("record", "top", "qualify"):
            target = os.path.join(tmp, verb)
            proc = subprocess.run(
                [binary, verb, "--output", target,
                 "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID],
                capture_output=True, text=True, encoding="utf-8",
                cwd=REPO, timeout=120)
            assert proc.returncode == 3, proc.stderr[-300:]
            assert FROZEN_CODE in proc.stderr
            # `lexists`: a dangling symlink is residue too
            # (`exists` passes it, like `test ! -e`).
            assert not os.path.lexists(target), \
                "%s created output on refusal" % verb


def test_offline_host_row_refusal_names_its_gate():
    binary = binary_under_test()
    release = os.uname().release
    ok, _, _ = kernel_triple(release)
    # The profiles dir passes EXPLICITLY (the checkout
    # packaged profiles): this leg tests the host row
    # against THE packaged profile, so discovery must
    # not follow the binary location — an out-of-tree
    # copy of the same bytes probes the same profile
    # and names the same gate (location-independent by
    # construction).
    profiles = os.path.join(REPO, "profiles")
    with tempfile.TemporaryDirectory() as tmp:
        target = os.path.join(tmp, "row")
        proc = subprocess.run(
            [binary, "record", "--output", target,
             "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID,
             "--profiles-dir", profiles],
            capture_output=True, text=True, encoding="utf-8",
            cwd=REPO, timeout=120)
    assert proc.returncode == 3
    assert FROZEN_CODE in proc.stderr
    if not ok:
        assert UNKNOWN_FIX in proc.stderr
    elif floor_eligible(release):
        assert UNADMITTED_FIX in proc.stderr
    else:
        assert FLOOR_FIX in proc.stderr
    print("vm-journal: host row %s refuses typed" % release)


def test_offline_host_row_out_of_tree_binary_matches(
        monkeypatch, tmp_path):
    """An out-of-tree binary copy names the same host-row gate.

    Shape test (no new live legs): with MEMVEIL_BIN
    pointing at a byte-identical binary copy outside the
    checkout, the explicit `--profiles-dir` probe refuses
    on the SAME branch as the in-tree host-row leg — the
    discovery branch can no longer mask the
    packaged-profile gates.
    """
    binary = binary_under_test()
    copied = tmp_path / "memveil-copy"
    shutil.copy(binary, copied)
    os.chmod(copied, 0o755)
    monkeypatch.setenv("MEMVEIL_BIN", str(copied))
    assert binary_under_test() == str(copied)
    release = os.uname().release
    ok, _, _ = kernel_triple(release)
    profiles = os.path.join(REPO, "profiles")
    target = tmp_path / "row-copy"
    proc = subprocess.run(
        [str(copied), "record", "--output", str(target),
         "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID,
         "--profiles-dir", profiles],
        capture_output=True, text=True, encoding="utf-8",
        cwd=REPO, timeout=120)
    assert proc.returncode == 3
    assert FROZEN_CODE in proc.stderr
    # Same branch rule as the host-row leg above.
    if not ok:
        assert UNKNOWN_FIX in proc.stderr
    elif floor_eligible(release):
        assert UNADMITTED_FIX in proc.stderr
    else:
        assert FLOOR_FIX in proc.stderr
    assert not os.path.lexists(target), \
        "out-of-tree host-row refusal created output"
    print("vm-journal: out-of-tree host row %s refuses typed" % release)


def test_offline_missing_profiles_dir_refusal_names_discovery():
    """Branch 1: no profile file where discovery looks refuses typed."""
    binary = binary_under_test()
    with tempfile.TemporaryDirectory() as tmp:
        empty = os.path.join(tmp, "profiles")
        os.mkdir(empty)
        target = os.path.join(tmp, "row")
        proc = subprocess.run(
            [binary, "record", "--output", target,
             "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID,
             "--profiles-dir", empty],
            capture_output=True, text=True, encoding="utf-8",
            cwd=REPO, timeout=120)
        assert proc.returncode == 3
        assert FROZEN_CODE in proc.stderr
        assert DISCOVERY_FIX in proc.stderr
        # `lexists`: a dangling symlink is residue too
        # (`exists` passes it, like `test ! -e`).
        assert not os.path.lexists(target), \
            "discovery refusal created output"
    print("vm-journal: missing profiles dir refuses typed (branch 1)")


def test_offline_serial_owned_tuples_exact():
    caller = owned_caller(packaged_profile())
    pages, epoch = validate_request(16, 41)
    native_text = (
        "epoch=41 ordinal=1 direction=shared pages=16 result=0\n"
        "epoch=41 ordinal=2 direction=private pages=16 result=0\n")
    native = compare_tuples(native_text, epoch, pages, [
        {"direction": "shared", "pages": "16", "result": 0,
         "caller": caller},
        {"direction": "private", "pages": "16", "result": 0,
         "caller": caller},
    ], caller)
    assert native == [("shared", "16", 0), ("private", "16", 0)]


def test_offline_tuple_mismatches_reject():
    caller = owned_caller(packaged_profile())
    good = ("epoch=41 ordinal=1 direction=shared pages=16 result=0\n"
            "epoch=41 ordinal=2 direction=private pages=16 result=0\n")
    rows = [{"direction": "shared", "pages": "16", "result": 0,
             "caller": caller},
            {"direction": "private", "pages": "16", "result": 0,
             "caller": caller}]
    with pytest.raises(ValueError):
        compare_tuples("epoch=41 ordinal=1 direction=shared pages=16 "
                       "result=0\n", 41, 16, rows[:1], caller)
    with pytest.raises(ValueError):
        compare_tuples(good, 41, 16, rows + [rows[0]], caller)
    foreign = [dict(row) for row in rows]
    foreign[0]["caller"] = "unlisted-caller"
    with pytest.raises(ValueError):
        compare_tuples(good, 41, 16, foreign, caller)
    ambiguous = [dict(row) for row in rows]
    ambiguous[1]["result"] = 1
    with pytest.raises(ValueError):
        compare_tuples(good, 41, 16, ambiguous, caller)


def test_offline_transitions_revert_and_reprobe():
    assert transition("idle", "request") == "requested"
    assert transition("requested", "result") == "resulted"
    assert transition("resulted", "revert") == "reverted"
    assert transition("requested", "revert") == "reverted"
    with pytest.raises(KeyError):
        transition("resulted", "request")
    with pytest.raises(KeyError):
        transition("requested", "request")
    with pytest.raises(KeyError):
        transition("idle", "result")
    with pytest.raises(KeyError):
        transition("reverted", "revert")
    reprobe = transition("idle", "request")
    assert reprobe == "requested"


def test_offline_concurrent_epochs_stay_independent():
    first = transition("idle", "request")
    second = transition("idle", "request")
    first = transition(first, "result")
    assert (first, second) == ("resulted", "requested")
    assert transition(first, "revert") == "reverted"
    assert transition(second, "revert") == "reverted"


def test_offline_overflow_and_safe_leak():
    for bad_pages in (0, 257, -1, "4", None):
        with pytest.raises(ValueError):
            validate_request(bad_pages, 1)
    for bad_epoch in (0, 2**64, -1, "1"):
        with pytest.raises(ValueError):
            validate_request(4, bad_epoch)
    assert close_machine("requested") == "outstanding:requested"
    assert close_machine("resulted") == "outstanding:resulted"
    assert close_machine("idle") == "settled"
    assert close_machine("reverted") == "settled"
    with pytest.raises(ValueError):
        close_machine("result")


def test_offline_late_attach_excludes_pre_window():
    binary = binary_under_test()
    fixture = os.path.join(REPO, "tests", "fixtures", "journal",
                           "pre-attach")
    proc = subprocess.run([binary, "report", "--format", "json", fixture],
                          capture_output=True, text=True, encoding="utf-8",
                          cwd=REPO, timeout=120)
    assert proc.returncode == 0, proc.stderr[-300:]
    report = json.loads(proc.stdout)
    assert report["journal"]["requests"] == "0"
    assert report["journal"]["shared_bytes"] is None
    assert report["journal"]["unreverted_ranges"] is None
    assert report["quality"]["baseline"]["status"] == "unavailable"
    assert report["quality"]["terminal"]["status"] == "unavailable"


def test_offline_terminal_censoring():
    dirty = ("pc=0xdeadbeef key=sekret /proc/1234/maps from 10.0.3.2 "
             "epoch=41 pages=16")
    assert censor(dirty) == ("pc=[redacted] [redacted] "
                             "[redacted] from [redacted] "
                             "epoch=41 pages=16")
    # Every key-material separator fully consumes its value:
    # neither the marker nor the value may survive.
    assert censor("key=TEST_VALUE") == "[redacted]"
    assert censor("key:TEST_VALUE") == "[redacted]"
    assert censor("key TEST_VALUE") == "[redacted]"
    assert censor("KEY=TEST_VALUE") == "[redacted]"
    # Spaced separators and the bare marker redact whole too.
    assert censor("key: TEST_VALUE") == "[redacted]"
    assert censor("key = TEST_VALUE") == "[redacted]"
    assert censor("key:  v") == "[redacted]"
    assert censor("Key :  V") == "[redacted]"
    assert censor("key") == "[redacted]"
    # The JSON-quoted shape redacts whole — quotes, marker,
    # separator, and value — in both quote styles, with
    # optional spacing and any value spelling (quoted,
    # empty, numeric, null, unquoted, or quote-escaped):
    # a quoted value must never survive its marker.
    assert censor('"key": "TEST_VALUE"') == "[redacted]"
    assert censor("'key': 'TEST_VALUE'") == "[redacted]"
    assert censor('"KEY" : "v"') == "[redacted]"
    assert censor("'Key':  'V'") == "[redacted]"
    assert censor('"key": ""') == "[redacted]"
    assert censor('"key": 7') == "[redacted]"
    assert censor('"key": null') == "[redacted]"
    assert censor('"key": TEST_VALUE') == "[redacted]"
    assert censor('"key": "a\\"b"') == "[redacted]"
    assert "TEST_VALUE" not in censor('"key": "TEST_VALUE"')
    # A quoted value after a bare `key` marker redacts whole —
    # quotes, marker, separator, and value — in both quote
    # styles, with inner spaces and escapes: a spaced value
    # must never survive its marker.
    assert censor('key="first TEST_VALUE"') == "[redacted]"
    assert censor("key='first TEST_VALUE'") == "[redacted]"
    assert censor('key = "a b c"') == "[redacted]"
    assert censor('KEY: "a b"') == "[redacted]"
    assert censor('key="a\\"b c"') == "[redacted]"
    assert censor("key='a\\'b c'") == "[redacted]"
    assert censor('key=""') == "[redacted]"
    assert censor("key=''") == "[redacted]"
    assert censor('key="a" trailing') == "[redacted] trailing"
    assert censor("key='a' trailing") == "[redacted] trailing"
    # An unterminated quote still redacts the bare remainder
    # (fail-closed): the value never survives unquoted.
    assert censor('key="abc') == "[redacted]"
    assert censor("key='abc") == "[redacted]"
    assert "TEST_VALUE" not in censor('key="first TEST_VALUE"')
    # An unterminated quote with INNER SPACES redacts to
    # the end of the line in both quote styles: no
    # closing quote means the whole remainder is value.
    assert censor('key="first TEST_VALUE') == "[redacted]"
    assert censor("key='first TEST_VALUE") == "[redacted]"
    assert censor('key="a b c') == "[redacted]"
    assert censor("key='a b c") == "[redacted]"
    assert censor('KEY: "a b') == "[redacted]"
    # The JSON shapes fail closed the same way: an
    # unterminated quoted value redacts to end of line.
    assert censor('"key": "abc def') == "[redacted]"
    assert censor("'key': 'abc def") == "[redacted]"
    assert censor('"key": "a') == "[redacted]"
    # An ESCAPED quote inside an unterminated value
    # does not end the span (either style, bare or
    # JSON): the fallback scans escape-aware, so the
    # remainder still redacts whole.
    assert censor(r'key="first \" TEST_VALUE') == "[redacted]"
    assert censor(r"key='first \' TEST_VALUE") == "[redacted]"
    assert censor(r'"key": "first \" TEST_VALUE') == "[redacted]"
    assert censor(r"'key': 'first \' TEST_VALUE") == "[redacted]"
    # An escaped quote inside a TERMINATED value
    # still closes at the real (unescaped) quote:
    # only the value redacts, trailing text survives.
    assert censor(r'key="a\"b" trailing') == "[redacted] trailing"
    assert censor(r"key='a\'b' trailing") == "[redacted] trailing"
    # Backslash-before-closing-quote edges: an even
    # run closes (the quote is unescaped), an odd
    # run escapes it (the value runs to end of
    # line), and a trailing lone backslash is value
    # content, not a terminator.
    assert censor(r'key="a\\" trailing') == "[redacted] trailing"
    assert censor(r"key='a\\' trailing") == "[redacted] trailing"
    assert censor(r'key="a\\\" trailing') == "[redacted]"
    assert censor(r"key='a\\\' trailing") == "[redacted]"
    assert censor('key="abc\\') == "[redacted]"
    assert censor("key='abc\\") == "[redacted]"
    # The unterminated fallback stops at the newline: a
    # later line is not the value (while a TERMINATED
    # quote still spans lines exactly as before).
    assert censor('key="abc\nnext') == "[redacted]\nnext"
    assert censor("key='abc\nnext") == "[redacted]\nnext"
    assert censor('key="a\nb"') == "[redacted]"
    # Near-words are not the marker: the leading boundary stays.
    assert censor("monkey=sekret") == "monkey=sekret"
    assert censor("keyboard") == "keyboard"
    # The JSON shape is marker-specific: ordinary quoted
    # pairs are not key material and pass through.
    assert censor('"monkey": "x"') == '"monkey": "x"'
    assert censor('{"receipt": "cycle-0-0.json"}') == \
        '{"receipt": "cycle-0-0.json"}'
    assert "TEST_VALUE" not in censor("key=TEST_VALUE")
    assert "sekret" not in censor(dirty)
    assert "deadbeef" not in censor(dirty)
    assert "1234" not in censor(dirty)
    assert "10.0.3.2" not in censor(dirty)
    # A proc tail carrying another pid redacts whole, and a
    # bare pid path redacts exactly (no surviving pid); a
    # pid-less proc path carries no pid and stays.
    assert censor("/proc/1234/task/1235/stack") == "[redacted]"
    assert censor("/proc/1234") == "[redacted]"
    assert censor("/proc/cpuinfo") == "/proc/cpuinfo"
    # Adversarial mini-audit pins: uppercase pointer forms
    # redact; sub-pointer-width tokens are not addresses;
    # over-wide IPv4 redacts fail-closed; short dotted
    # forms are not literals; a trailing port is a
    # separate token and survives.
    assert censor("0xDEADBEEF") == "[redacted]"
    assert censor("0XDEADBEEF") == "[redacted]"
    assert censor("0x12") == "0x12"
    assert censor("999.999.999.999") == "[redacted]"
    assert censor("10.1") == "10.1"
    assert censor("10.0.3.2:80") == "[redacted]:80"
    assert censor("ip=10.0.0.1") == "ip=[redacted]"
    # Refusal needles pass through byte-identical:
    # scrubbing held guest stderr can never flip a
    # refusal verdict.
    for needle in (FROZEN_CODE, UNADMITTED_FIX, FLOOR_FIX,
                   DISCOVERY_FIX, UNKNOWN_FIX):
        assert censor(needle) == needle, needle
    clean = "epoch=41 pages=16 result=0 caller=owned"
    assert censor(clean) == clean


def test_offline_unavailable_state_and_losses_explicit():
    binary = binary_under_test()
    fixture = os.path.join(REPO, "tests", "fixtures", "journal",
                           "success")
    proc = subprocess.run([binary, "report", "--format", "json", fixture],
                          capture_output=True, text=True, encoding="utf-8",
                          cwd=REPO, timeout=120)
    assert proc.returncode == 0, proc.stderr[-300:]
    report = json.loads(proc.stdout)
    assert report["journal"]["shared_bytes"] is None
    assert report["journal"]["unreverted_ranges"] is None
    assert report["journal"]["state_reason"] == "request_only_source"
    for name, channel in report["quality"].items():
        assert channel.get("status"), name
        assert "reason" in channel, name
        if channel.get("loss_count") == "0":
            assert channel["status"] == "complete_for_scope", name
            assert channel["reason"], name
    pointer = re.compile(r"0x[0-9a-fA-F]{4,}")
    assert not pointer.search(json.dumps(report))
    for args in (["report", fixture],
                 ["report", "--format", "markdown", fixture]):
        proc = subprocess.run([binary] + args, capture_output=True,
                              text=True, encoding="utf-8",
                              cwd=REPO, timeout=120)
        assert proc.returncode == 0
        assert not pointer.search(proc.stdout)


def test_offline_second_oracle_agrees_and_never_substitutes():
    caller = owned_caller(packaged_profile())
    native_text = ("epoch=9 ordinal=1 direction=shared pages=4 result=0\n"
                   "epoch=9 ordinal=2 direction=private pages=4 result=0\n")
    native = parse_ledger(native_text, 9, 4)
    tracer = ('{"type": "attached_probes", "data": {"probes": 4}}\n'
              '{"type": "map", "data": {"@shared_entry": 1, '
              '"@private_entry": 1, "@shared_exit": 1, '
              '"@private_exit": 1}}\n')
    counts = parse_counts(tracer)
    assert counts == {key: "1" for key in
                      ("shared_entry", "private_entry", "shared_exit",
                       "private_exit")}
    assert len(native) == 2
    first = count_events([
        {"caller": caller, "ordinal": 1, "direction": "shared",
         "pages": 4, "result": 0},
        {"caller": caller, "ordinal": 2, "direction": "private",
         "pages": 4, "result": 0}])
    second = count_events([
        {"caller": caller, "ordinal": 1, "direction": "shared",
         "pages": 4, "result": 0}])
    verdict = compare_counts(first, second)
    assert verdict["foreign"] == [] and verdict["count_mismatch"] == []
    assert len(verdict["missing"]) == 1
    with pytest.raises(ValueError):
        parse_ledger(tracer, 9, 4)
    with pytest.raises(ValueError):
        parse_counts(native_text)


def test_offline_guest_self_check_and_off_harness_refusal():
    guest = os.path.join(REPO, "tests", "vm", "journal_guest.py")
    proc = run_child_python([guest, "--self-check"],
                            timeout=120, cwd=REPO, stdin=None)
    assert proc.returncode == 0, proc.stderr[-500:]
    proc = run_child_python(
        [guest, "--collect", "--module", "absent.ko",
         "--output", "absent", "--pages", "4", "--cycles", "3",
         "--retain-seconds", "1"],
        timeout=60, cwd=REPO, stdin=None, remove=(GUEST_ENV,))
    assert proc.returncode != 0
    assert GUEST_ENV in proc.stderr


def test_offline_lease_shapes_or_blocked(capsys):
    saved = dict(os.environ)
    try:
        os.environ[LEASE_VAR] = "tester@harness.example:2244"
        assert parse_lease(LEASE_VAR) == ("tester", "harness.example",
                                          "2244")
        capsys.readouterr()
        # Bracketed IPv6 parses (brackets are not the host);
        # leading-zero ports parse by value.
        os.environ[LEASE_VAR] = "tester@[2001:db8::2]:2244"
        assert parse_lease(LEASE_VAR) == ("tester", "2001:db8::2",
                                          "2244")
        os.environ[LEASE_VAR] = "tester@[2001:db8::1]:02244"
        assert parse_lease(LEASE_VAR) == ("tester", "2001:db8::1",
                                          "02244")
        os.environ[LEASE_VAR] = "tester@[2001:DB8::AB]:2244"
        assert parse_lease(LEASE_VAR) == ("tester", "2001:DB8::AB",
                                          "2244")
        capsys.readouterr()
        # Three-way: UNSET/EMPTY yields the `no lease`
        # receipt; MALFORMED (set-but-unparseable) yields
        # a `malformed lease` receipt — never `no lease`
        # — and `require_lease` fails LOUDLY on it (the
        # live leg verdict is nonzero, never a quiet
        # unattempted pass).
        for bad in ("nope", "bogus", "user@host", "tester@192.0.2.1",
                    "-oProxyCommand=x@h:22", "-user@host:22",
                    "user@-host:22", "user@host:0",
                    "user@host:99999", "user@host:22:extra",
                    "user name@host:22", "user@:22",
                    "user@host:abc", "user@host:65536",
                    "user@[2001:db8::1]:0",
                    "user@[2001:db8::1]:99999",
                    "user@[zzz]:2244", "user@[12345]:2244",
                    "user@[:::]:2244",
                    "user@[1:2:3:4:5:6:7:8:9]:2244",
                    "user@2001:db8::1:2244"):
            os.environ[LEASE_VAR] = bad
            assert parse_lease(LEASE_VAR) is None, bad
            out = capsys.readouterr().out
            assert "malformed lease" in out, bad
            assert "no lease" not in out, bad
            with pytest.raises(ValueError, match="malformed"):
                require_lease(LEASE_VAR)
            capsys.readouterr()
        # Overlong ports refuse typed (BLOCKED receipt), never
        # with an escaping ValueError from unbounded int().
        for bad in ("user@host:" + "0" * 5000 + "2244",
                    "user@[2001:db8::1]:" + "0" * 5000,
                    "user@host:65536"):
            os.environ[LEASE_VAR] = bad
            assert parse_lease(LEASE_VAR) is None, bad
            assert "malformed lease port" in \
                capsys.readouterr().out, bad
        # Invalid bracketed addresses refuse typed (BLOCKED
        # receipt), never with an escaping ValueError.
        for bad in ("user@[:::]:2244",
                    "user@[2001:db8:::1]:2244",
                    "user@[1:2:3:4:5:6:7:8:9]:2244"):
            os.environ[LEASE_VAR] = bad
            assert parse_lease(LEASE_VAR) is None, bad
            assert "malformed lease address" in \
                capsys.readouterr().out, bad
        # Invalid unbracketed hosts refuse typed (BLOCKED
        # receipt naming the host).
        for bad in ("user@-host:22", "user@host-:22",
                    "user@my_host:22", "user@.host:22",
                    "user@a..b:22"):
            os.environ[LEASE_VAR] = bad
            assert parse_lease(LEASE_VAR) is None, bad
            assert "malformed lease host" in \
                capsys.readouterr().out, bad
        # Empty and unset yield the `no lease` receipt
        # and BlockedReceipt (quiet unattempted).
        os.environ[LEASE_VAR] = ""
        assert parse_lease(LEASE_VAR) is None
        assert "no lease" in capsys.readouterr().out
        with pytest.raises(BlockedReceipt):
            require_lease(LEASE_VAR)
        capsys.readouterr()
        del os.environ[LEASE_VAR]
        assert parse_lease(LEASE_VAR) is None
        assert "no lease" in capsys.readouterr().out
        with pytest.raises(BlockedReceipt):
            require_lease(LEASE_VAR)
    finally:
        os.environ.clear()
        os.environ.update(saved)


def test_offline_lease_strict_charset_and_argv_crosscheck(monkeypatch):
    """Strict lease charsets; parser-strictness implies argv-safety.

    Well-formed leases (plain, IPv4, bracketed IPv6,
    leading-zero ports) still parse; every
    malformed shape refuses: bad users (leading dash or
    tilde, whitespace, shell metacharacters, empty),
    bad hosts (leading/trailing dash, empty labels,
    underscores, whitespace, metacharacters, empty),
    bad ports, and the ssh option-injection shape
    (`-o...`). The fail-closed-argv-rule unsafe-word
    battery refuses as whole lease values AND embedded
    in every component slot — with exactly one
    documented exception:
    mid-word tilde in the user slot (`a~b`), which the
    required user charset admits and which is argv-safe
    (tilde expands only at word start; lease components
    travel only as local subprocess argv, never through
    a shell). Every parsed `user@host` operand starts
    alphanumeric (no ssh option injection), carries no
    whitespace, and trips the fail-closed argv rule at most
    on a non-leading user tilde.
    """
    good = (
        ("tester@harness.example:2244",
         ("tester", "harness.example", "2244")),
        ("tester@192.0.2.1:2244",
         ("tester", "192.0.2.1", "2244")),
        ("tester@host.example:2244",
         ("tester", "host.example", "2244")),
        ("tester@[2001:db8::2]:2244",
         ("tester", "2001:db8::2", "2244")),
        ("tester@[2001:db8::1]:02244",
         ("tester", "2001:db8::1", "02244")),
        ("tester@[::ffff:192.0.2.1]:2244",
         ("tester", "::ffff:192.0.2.1", "2244")),
        ("u-ser.n_a@h9.x-y.example:1",
         ("u-ser.n_a", "h9.x-y.example", "1")),
        ("a~b@host:22", ("a~b", "host", "22")),
    )
    for value, want in good:
        monkeypatch.setenv(LEASE_VAR, value)
        assert _parse_lease_tuple(LEASE_VAR) == want, value
        user, host, port = want
        element = "%s@%s" % (user, host)
        assert element[0] != "-", value
        assert not any(part[:1] == "-" for part in want), value
        assert " " not in element and "\t" not in element, value
        assert _SHELL_UNSAFE_RX.search(host) is None, value
        assert _SHELL_UNSAFE_RX.search(port) is None, value
        hit = _SHELL_UNSAFE_RX.search(user)
        if hit is None:
            continue
        assert hit.group(0) == "~", value
        assert user[0] != "~", value
    malformed = (
        # Bad users: leading dash/tilde, metacharacters,
        # whitespace, empty.
        "-user@host:22", "~user@host:22", "us er@host:22",
        "u\ts@host:22",
        "u*s@host:22", "u?s@host:22", "u[s@host:22",
        "u{s@host:22", "u's@host:22", 'u"s@host:22',
        "u`s@host:22", "u$s@host:22", "u!s@host:22",
        "u(s@host:22", "u)s@host:22", "u|s@host:22",
        "u&s@host:22", "u;s@host:22", "u<s@host:22",
        "u>s@host:22", "u\\s@host:22", "#s@host:22",
        "u#s@host:22", "@host:22",
        # Bad hosts: leading/trailing dash, empty labels,
        # underscores, whitespace, metacharacters, empty,
        # and bracketed non-IPv6.
        "user@-host:22", "user@host-:22", "user@.host:22",
        "user@host.:22", "user@a..b:22", "user@my_host:22",
        "user@ho st:22", "user@:22", "user@[192.0.2.1]:22",
        # Option-injection shapes.
        "-oProxyCommand=x@h:22", "-ofoo@h:22",
        # Bad shapes and ports.
        "bogus", "user@host", "user@host:", "user@host:0",
        "user@host:99999", "user@host:22:extra",
    )
    for value in malformed:
        monkeypatch.setenv(LEASE_VAR, value)
        assert _parse_lease_tuple(LEASE_VAR) is None, value
    # Fail-closed-argv cross-check: every unsafe word refuses as a
    # whole lease value and embedded in each slot.
    unsafe = ["has space", "has\ttab", "star*", "glob?",
              "open[", "open{", "it's", 'say"hi', "a`b",
              "a$b", "a!b", "a(b", "a)b", "a|b", "a&b",
              "a;b", "a<b", "a>b", "", "[0-9a-f]{32}",
              "a\\b", "\\", "#word", "#", "mid#hash", "~",
              "~user/x", "a~b"]
    for word in unsafe:
        monkeypatch.setenv(LEASE_VAR, word)
        assert _parse_lease_tuple(LEASE_VAR) is None, word
        monkeypatch.setenv(LEASE_VAR, "user@%s:22" % word)
        assert _parse_lease_tuple(LEASE_VAR) is None, word
        monkeypatch.setenv(LEASE_VAR, "user@host:%s" % word)
        assert _parse_lease_tuple(LEASE_VAR) is None, word
        monkeypatch.setenv(LEASE_VAR, "%s@host:22" % word)
        if word == "a~b":
            assert _parse_lease_tuple(LEASE_VAR) == \
                ("a~b", "host", "22")
        else:
            assert _parse_lease_tuple(LEASE_VAR) is None, word


def _sample_digests():
    """Fixed expected digests matching the clean sample export."""
    return {"module_sha256": "11" * 32,
            "runner_sha256": "22" * 32,
            "oracle_source_sha256": "33" * 32,
            "bpftrace_sha256": "77" * 32}


def _sample_exports():
    counts = {key: "1" for key in
              ("shared_entry", "private_entry", "shared_exit",
               "private_exit")}
    # The clean sample carries the EXACT requested
    # retention profile (`EXPECTED_TRANSPORT_RETENTION`)
    # with the contract's receipt names
    # (`cycle-{cycle}-{retained}.json`): the positive
    # legs prove the exact profile verifies.
    cycles = [{"epoch": str(100 + pos),
               "retained_seconds": retained,
               "counts": dict(counts),
               "receipt_sha256": "ab" * 32,
               "receipt": "cycle-%d-%s.json" % (pos // 2, retained)}
              for pos, retained in
              enumerate(EXPECTED_TRANSPORT_RETENTION)]
    tracer_stdout = (
        '{"type": "attached_probes", "data": {"probes": 4}}\n'
        '{"type": "map", "data": {"@journal_req": {"0": 2}}}\n'
        '{"type": "map", "data": {"@journal_res": {"1": 2}}}\n')
    transport = {
        "schema": "memveil-owned-transport/1",
        "status": "PASS",
        "semantics": "ordinary_noop_transport_only",
        "state_claim": "unavailable",
        # The sample transport names the same kernel
        # as the outer export (internal consistency:
        # the verdict binds the two exactly).
        "kernel_release": "7.0.0-43-generic",
        "pages": "4",
        "bpftrace_version": _tracer_lock_version(),
        "bpftrace_sha256": "77" * 32,
        "shared_hook_blind_spot": True,
        "btf_sha256": "44" * 32,
        "cycles": cycles,
    }
    transport.update(_sample_digests())
    return {
        "schema": "memveil-journal-gate-export/1",
        "test_only": True,
        "kernel_release": "7.0.0-43-generic",
        "state_claim": "unavailable",
        "pages": "4",
        "transport_sha256": "55" * 32,
        "transport": transport,
        "per_cpu": {
            "epoch": "999",
            "pages": "4",
            "cleanup": "unloaded",
            "tracer_sha256": "77" * 32,
            # The exported per-CPU breakdown in the
            # collector's canonical form (`{map:
            # {cpu-string: int}}`): it MUST equal the
            # host reparse of `tracer_stdout` exactly
            # (`@journal_req` bucket 0 holds 2,
            # `@journal_res` bucket 1 holds 2).
            "counts": {"@journal_req": {"0": 2},
                       "@journal_res": {"1": 2}},
            "sums": {"@journal_req": "2", "@journal_res": "2"},
            "tracer_stdout": tracer_stdout,
            "receipt_sha256": "66" * 32,
            "receipt": "percpu-cycle.json",
            "native_rows": 2,
        },
    }


def test_offline_export_verdict_accepts_clean_rejects_dirty():
    exports = _sample_exports()
    epochs = verify_exports(exports, 4, _tracer_lock_version(),
                            _sample_digests())
    assert len(epochs) == 7
    dirty = _sample_exports()
    dirty["per_cpu"]["cleanup"] = "quarantined_reboot_required"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), _sample_digests())
    dirty = _sample_exports()
    dirty["state_claim"] = "shared"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), _sample_digests())
    dirty = _sample_exports()
    dirty["per_cpu"]["sums"] = {"@journal_req": "3", "@journal_res": "2"}
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), _sample_digests())
    dirty = _sample_exports()
    dirty["transport"]["cycles"][0]["counts"]["shared_entry"] = "2"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), _sample_digests())
    dirty = _sample_exports()
    del dirty["transport"]["cycles"][0]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), _sample_digests())


def test_offline_export_verdict_rejects_wrong_or_missing_digests():
    clean = _sample_exports()
    expected = _sample_digests()
    assert len(verify_exports(clean, 4, _tracer_lock_version(),
                              expected)) == 7
    for field in ("module_sha256", "runner_sha256",
                  "oracle_source_sha256"):
        dirty = _sample_exports()
        dirty["transport"][field] = "ff" * 32
        with pytest.raises(AssertionError):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)
        dirty = _sample_exports()
        del dirty["transport"][field]
        with pytest.raises(AssertionError):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["transport"]["btf_sha256"] = "zz" + "00" * 31
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport"]["btf_sha256"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["transport"]["cycles"][2]["receipt_sha256"] = "not-a-digest"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport"]["cycles"][2]["receipt_sha256"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["transport_sha256"] = "invalid"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport_sha256"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"]["receipt_sha256"] = "invalid"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["per_cpu"]["receipt_sha256"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_export_verdict_rejects_tracer_digest_mismatch():
    # The exported tracer identity must equal the
    # controller's own pre-collection measurement, not
    # merely carry the right shape: a valid-shape digest
    # naming other bytes refuses, as does a missing one.
    clean = _sample_exports()
    expected = _sample_digests()
    assert len(verify_exports(clean, 4, _tracer_lock_version(),
                              expected)) == 7
    dirty = _sample_exports()
    dirty["transport"]["bpftrace_sha256"] = "ff" * 32
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport"]["bpftrace_sha256"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_export_verdict_rejects_per_cpu_tracer_drift():
    # The per-CPU pass runs after the transport's own
    # digest check, so the export carries the tracer
    # identity re-measured after that pass: a digest
    # naming other bytes than the controller measurement
    # refuses, as do a missing or malformed one.
    clean = _sample_exports()
    expected = _sample_digests()
    assert len(verify_exports(clean, 4, _tracer_lock_version(),
                              expected)) == 7
    dirty = _sample_exports()
    dirty["per_cpu"]["tracer_sha256"] = "ff" * 32
    with pytest.raises(AssertionError,
                       match="per-CPU tracer digest does not match"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"].pop("tracer_sha256", None)
    with pytest.raises(AssertionError,
                       match="per-CPU section is missing required key"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"]["tracer_sha256"] = "zz" + "00" * 31
    with pytest.raises(AssertionError,
                       match="per-CPU tracer digest missing or malformed"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_per_cpu_pass_refuses_tracer_drift(monkeypatch,
                                                    tmp_path):
    # The drift helper and the export verdict pins prove
    # their own boundaries; this test drives the real
    # `run_per_cpu_pass` with a stubbed tracer invocation
    # that swaps the measured bytes mid-call (like a tracer
    # replaced between the pre-collection binding and the
    # post-pass re-verification) and requires the pass
    # itself to refuse before producing any export.
    # Substituting the bound digest at the call site fails
    # here. The control (no swap) proves the stub satisfies
    # the worker/tracer contract, so the refusal pins drift
    # alone.
    import owned_region
    from subprocess import CompletedProcess

    pages = 4
    tracer = tmp_path / "bpftrace"
    tracer.write_bytes(b"tracer-bytes-v1")
    bound = owned_region.digest(tracer)
    output = tmp_path / "out"
    output.mkdir()
    stdout = (
        '{"type": "attached_probes", "data": {"probes": 4}}\n'
        '{"type": "map", "data": {"@journal_req": {"0": 1, "3": 1}}}\n'
        '{"type": "map", "data": {"@journal_res": {"0": 2}}}\n')

    def stubbed_run(swap):
        def run(argv, **kwargs):
            if swap:
                tracer.write_bytes(b"tracer-bytes-v2")
            receipt = {"status": "PASS", "cleanup": "unloaded",
                       "rows": [["shared", str(pages), 0],
                                ["private", str(pages), 0]]}
            (output / "percpu-cycle.json").write_text(
                json.dumps(receipt), encoding="utf-8")
            return CompletedProcess(argv, 0, stdout, "")
        return run

    monkeypatch.setattr(journal_guest.subprocess, "run",
                        stubbed_run(True))
    with pytest.raises(ValueError, match="tracer bytes changed"):
        journal_guest.run_per_cpu_pass(
            owned_region, tmp_path / "mod.ko", output, pages,
            str(tracer), bound)
    # Control: the same stub without the swap returns the
    # export carrying the re-measured (unchanged) digest.
    tracer.write_bytes(b"tracer-bytes-v1")
    monkeypatch.setattr(journal_guest.subprocess, "run",
                        stubbed_run(False))
    passed = journal_guest.run_per_cpu_pass(
        owned_region, tmp_path / "mod.ko", output, pages,
        str(tracer), bound)
    assert passed["tracer_sha256"] == bound
    assert passed["sums"] == {"@journal_req": "2",
                              "@journal_res": "2"}


def _owned_region_standalone_command():
    # The documented standalone transport command: the one
    # ```sh block in the kernel README invoking
    # owned_region.py outside the worker path.
    text = os.path.join(REPO, "tests", "kernel", "README.md")
    with open(text, encoding="utf-8") as stream:
        readme = stream.read()
    for block in readme.split("```sh")[1:]:
        command = block.split("```")[0]
        if "owned_region.py" in command and "--worker" not in command:
            return command
    raise AssertionError("standalone transport command missing")


def test_owned_region_readme_documents_absolute_tracer():
    # The standalone transport command must carry the
    # measured absolute tracer input: the runner refuses a
    # missing, relative, or bare-name tracer before any
    # collection.
    command = _owned_region_standalone_command()
    assert "--tracer /" in command, command


def test_owned_region_help_requires_absolute_tracer():
    # The transport CLI help states the absolute-path
    # requirement, not just a bare executable name. The
    # probe routes through the module's one child-Python
    # helper, like every other child spawn here.
    script = sys.modules["owned_region"].__file__
    proc = run_child_python([script, "--help"], timeout=60)
    assert proc.returncode == 0
    assert "--tracer" in proc.stdout
    assert "absolute" in proc.stdout, proc.stdout


# Canned `strace -f -qq -e
# trace=bpf,perf_event_open,mkdir,mkdirat,openat` bytes in
# real strace format: one bpf call, one perf_event_open
# call, one unfinished/resumed bpf pair (counted once),
# one absolute-path openat, one absolute-path mkdir, and
# one dirfd-relative mkdirat of the capture basename.
_SAMPLE_STRACE_WATCHES = (
    "101  openat(AT_FDCWD, \"/tmp/g/refused\", "
    "O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)\n"
    "101  mkdir(\"/tmp/g/refused\", 0777) = 0\n"
    "102  bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_ARRAY, "
    "key_size=4, value_size=8, max_entries=6}, 72) = 3\n"
    "103  perf_event_open({type=PERF_TYPE_TRACEPOINT, "
    "size=112}, -1, 0, -1, 0) = 4\n"
    "104  bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_TRACING, "
    "insn_cnt=7}, 100 <unfinished ...>\n"
    "104  <... bpf resumed> )             = 5\n"
    "105  mkdirat(4, \"refused\", 0777) = 0\n"
)


def test_offline_strace_watch_counter_counts_both_observers():
    # The during-run observers trigger on real strace
    # shapes: three attach calls (the unfinished/resumed
    # pair counts once) and three capture-path references
    # (absolute openat, absolute mkdir, dirfd-relative
    # mkdirat of the basename).
    assert count_strace_watches(
        _SAMPLE_STRACE_WATCHES, "/tmp/g/refused") == (3, 3)


def test_offline_strace_watch_counter_quiet_is_zero():
    # A quiet trace counts zero on both observers, and an
    # unrelated path never counts as the capture path.
    assert count_strace_watches("", "/tmp/g/refused") == (0, 0)
    assert count_strace_watches(
        "101  mkdir(\"/tmp/g/other\", 0777) = 0\n",
        "/tmp/g/refused") == (0, 0)


def test_offline_tracer_resolution_binds_canonical_bytes(tmp_path):
    # The guest-side resolver takes an explicit absolute
    # path to its canonical regular file (a symlink
    # resolves to its target); missing, relative, empty,
    # and non-regular tracers refuse before any collection.
    import owned_region
    target = tmp_path / "bpftrace"
    target.write_bytes(b"fake-tracer")
    assert owned_region.resolve_tracer(str(target)) == \
        target.resolve()
    link = tmp_path / "link"
    link.symlink_to(target)
    assert owned_region.resolve_tracer(str(link)) == \
        target.resolve()
    for bad in (None, "", "relative/bpftrace",
                str(tmp_path / "missing"), str(tmp_path)):
        with pytest.raises(ValueError):
            owned_region.resolve_tracer(bad)


def test_offline_export_verdict_binds_transport_kernel():
    """The transport names the kernel it ran on — exactly.

    A transport receipt naming another kernel than the
    outer export refuses (internal consistency), and a
    transport WITHOUT a kernel release refuses NAMED
    (never a bare `KeyError`): the gate binds the
    transport's own `kernel_release` to the export's.
    A matching transport verifies to seven epochs
    (the clean positive every verdict leg shares).
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    dirty = _sample_exports()
    dirty["transport"]["kernel_release"] = "6.8.0-147-generic"
    with pytest.raises(AssertionError,
                       match="transport kernel release disagrees"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport"]["kernel_release"]
    with pytest.raises(AssertionError,
                       match="transport section is missing "
                             "required key.*kernel_release"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_export_verdict_names_malformed_nested_sections():
    """Malformed nested evidence refuses NAMED, one level deeper.

    A null `per_cpu` section, a transport missing its
    `schema`, and an `attached_probes` row with null
    `data` each refuse with the section/field NAMED —
    never a bare `TypeError`/`KeyError`/`AttributeError`.
    Clean exports still verify to seven epochs.
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    dirty = _sample_exports()
    dirty["per_cpu"] = None
    with pytest.raises(AssertionError,
                       match="per-CPU section is not an object"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport"]["schema"]
    with pytest.raises(AssertionError,
                       match="transport section is missing "
                             "required key.*schema"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"]["tracer_stdout"] = \
        '{"type":"attached_probes","data":null}\n'
    with pytest.raises(ValueError,
                       match="attached_probes row data is not "
                             "an object"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_export_verdict_refuses_malformed_receipt_names():
    """A non-string or off-shape cycle receipt name refuses NAMED.

    Every per-cycle `receipt` must be a string in the
    collector's receipt-name shape before any fetch
    consumes it: null, numbers, booleans, lists, dicts,
    and off-shape strings (path escapes, bad suffixes,
    unknown names) each refuse with the name check
    NAMED — never a bare `TypeError` from the fetch's
    match. The check mirrors the fetch's accepted union
    (either producer's name), so the other producer's
    well-formed name still verifies; clean exports
    verify to seven epochs.
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    for bad in (None, 0, 1.5, True, ["cycle-1-1.json"],
                {"name": "cycle-1-1.json"}, "../transport.json",
                "/abs/cycle-1-1.json", "cycle-1-1.json;rm",
                "cycle-1-9.json", "transport.json", "", "cycle.json"):
        dirty = _sample_exports()
        dirty["transport"]["cycles"][1]["receipt"] = bad
        with pytest.raises(AssertionError,
                           match="per-cycle receipt name missing "
                                 "or malformed"):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # The first cycle refuses the same way (position-independent).
    dirty = _sample_exports()
    dirty["transport"]["cycles"][0]["receipt"] = None
    with pytest.raises(AssertionError,
                       match="per-cycle receipt name missing "
                             "or malformed"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # The fetch's accepted union verifies: the per-CPU
    # producer's well-formed name in a cycle is odd but
    # fetchable, so the verdict (which gates the fetch)
    # accepts it.
    union = _sample_exports()
    union["transport"]["cycles"][1]["receipt"] = "percpu-cycle.json"
    assert len(verify_exports(union, 4, _tracer_lock_version(),
                              expected)) == 7


def test_offline_export_verdict_refuses_malformed_bpftrace_digest():
    """The transport bpftrace digest pins 64-hex like its siblings.

    `bpftrace_sha256` follows the same discipline as the
    other guest-measured digests (the btf shape check):
    a missing, non-string, or off-shape value refuses
    NAMED. A deleted field refuses at the required-keys
    check; clean exports still verify to seven epochs.
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    for bad in (None, 0, True, ["77" * 32], "zz" + "00" * 31,
                "77" * 31, "77" * 33, "AB" * 32, ""):
        dirty = _sample_exports()
        dirty["transport"]["bpftrace_sha256"] = bad
        with pytest.raises(AssertionError,
                           match="guest bpftrace digest missing "
                                 "or malformed"):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["transport"]["bpftrace_sha256"]
    with pytest.raises(AssertionError,
                       match="transport section is missing "
                             "required key.*bpftrace_sha256"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_export_verdict_refuses_concrete_state_when_unavailable():
    """An unavailable state claim tolerates no concrete state keys.

    The closed set (`shared_bytes`, `unreverted_ranges`,
    `region_identity`, `region_state` — every
    concrete-state key the frozen journal contracts
    name) refuses at EVERY level of the export (top,
    transport, per_cpu, cycles) when the governing
    claim is `unavailable`: presence with a concrete
    value, null, or an empty value all refuse, since
    the export model demands these keys ABSENT (exact
    field sets admit no null-valued extras). The
    cycle sweep is position-independent (first and
    last items pinned); clean exports still verify to
    seven epochs.
    """
    expected = _sample_digests()

    def section(doc, where, pos=0):
        if where == "top":
            return doc
        if where == "transport":
            return doc["transport"]
        if where == "per_cpu":
            return doc["per_cpu"]
        return doc["transport"]["cycles"][pos]

    for key in sorted(CONCRETE_STATE_KEYS):
        for where in ("top", "transport", "per_cpu", "cycles"):
            dirty = _sample_exports()
            section(dirty, where)[key] = "7"
            with pytest.raises(AssertionError,
                               match="claims state unavailable"):
                verify_exports(dirty, 4, _tracer_lock_version(),
                               expected)
    # The cycle sweep covers every item, not just the first.
    dirty = _sample_exports()
    section(dirty, "cycles", -1)["shared_bytes"] = "7"
    with pytest.raises(AssertionError, match="a transport cycle"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # Null and empty values refuse too: the model says
    # ABSENT, so explicit null/empty is not absence.
    for value in (None, "", {}, []):
        for where in ("top", "transport", "per_cpu", "cycles"):
            dirty = _sample_exports()
            section(dirty, where)["region_state"] = value
            with pytest.raises(AssertionError,
                               match="claims state unavailable"):
                verify_exports(dirty, 4, _tracer_lock_version(),
                               expected)
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7


def test_offline_export_verdict_refuses_nested_concrete_state():
    """Closed-set keys refuse at ANY depth; unknown top-level refuses.

    The whole-tree sweep refuses a state key nested
    inside an extra object at several depths (the
    reported per-CPU `details` shape, a transport
    grandchild, a mid-list cycle great-grandchild, a
    null-valued smuggle) — presence with any value
    refuses, since the model demands ABSENT. An
    unknown top-level section refuses STRUCTURALLY
    even with no state key in it. Clean exports still
    verify to seven epochs.
    """
    expected = _sample_digests()
    dirty = _sample_exports()
    dirty["per_cpu"]["details"] = {"region_state": "shared"}
    with pytest.raises(AssertionError,
                       match="claims state unavailable"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["transport"]["extra"] = {"deep": {"shared_bytes": "1"}}
    with pytest.raises(AssertionError,
                       match="claims state unavailable"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["transport"]["cycles"][2]["note"] = {
        "deeper": {"region_identity": None}}
    with pytest.raises(AssertionError,
                       match="claims state unavailable"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"]["details"] = {"unreverted_ranges": []}
    with pytest.raises(AssertionError,
                       match="claims state unavailable"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["details"] = {"note": "no state key here"}
    with pytest.raises(AssertionError,
                       match="unknown top-level section"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7


def test_offline_state_tree_depth_cap_bounds_nesting():
    """Deep-but-clean nesting verifies below the cap, refuses past it.

    The export state-tree walk is iterative and depth-capped
    (root at depth zero): clean nesting at several depths —
    including the cap-1/cap boundary — verifies, while
    nesting past the cap refuses NAMED (section + depth),
    never with a bare RecursionError. The reported wire
    shape (deep arrays under an extra transport key) refuses
    the same way after parsing, and a state key nested just
    inside the cap still refuses with the state message.
    """
    expected = _sample_digests()
    cap = _STATE_TREE_MAX_DEPTH

    def nested(depth):
        # The `extra` array sits at depth 2, one wrap per
        # level after: the deepest visited node is `depth`.
        nest = "clean"
        for _ in range(depth - 2):
            nest = [nest]
        dirty = _sample_exports()
        dirty["transport"]["extra"] = [nest]
        return dirty

    for depth in (3, 10, cap - 1, cap):
        assert len(verify_exports(nested(depth), 4,
                                  _tracer_lock_version(),
                                  expected)) == 7
    for depth in (cap + 1, 100, 3000):
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(nested(depth), 4, _tracer_lock_version(),
                           expected)
        assert "export state tree" in str(excinfo.value)
        assert "exceeds maximum depth" in str(excinfo.value)
    # The reported wire shape refuses named after parsing.
    wire = json.dumps(_sample_exports()).replace(
        '"cycles":',
        '"extra": ' + "[" * 3000 + "]" * 3000 + ', "cycles":', 1)
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(_parse_export_json(wire), 4,
                       _tracer_lock_version(), expected)
    assert "exceeds maximum depth" in str(excinfo.value)
    # A state key just inside the cap still refuses by name.
    dirty = _sample_exports()
    nest = {"region_state": "shared"}
    for _ in range(cap - 3):
        nest = [nest]
    dirty["transport"]["extra"] = [nest]
    with pytest.raises(AssertionError,
                       match="claims state unavailable"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_overdeep_evidence_refuses_named(monkeypatch):
    """Over-deep evidence collapses into NAMED malformed refusals.

    A document past the interpreter's own parse depth raises
    RecursionError inside `json.loads`; every verifier entry
    point converts an escaping RecursionError into a named
    malformed-evidence refusal instead. A real over-deep
    input proves the outer parse (found adaptively — the
    threshold is a build property); the size-bounded
    receipt/transport/per-CPU paths and the two verdict
    backstops prove their conversion wiring with a raised
    RecursionError (their bounds admit no real overflowing
    input within the suite).
    """
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    # Real over-deep text through the outer parse: some depth
    # overflows on every build (the C stack is finite), so the
    # probe climbs until the conversion fires — then pins it.
    converted = None
    for depth in (200000, 500000, 1000000, 2000000):
        candidate = "[" * depth + "]" * depth
        try:
            parsed = _parse_export_json(candidate)
        except ValueError as exc:
            converted = str(exc)
            break
        del parsed
        del candidate
    assert converted == \
        "journal export text is malformed: nesting exceeds bounds"
    # Wiring: a RecursionError below the bounded parses
    # converts (the receipt/per-CPU 64 KiB bounds and the
    # transport 1 MiB bound admit no real overflowing input).
    real_loads = json.loads

    def boom(*args, **kwargs):
        raise RecursionError("synthetic test overflow")

    body = b'{"epoch": "101"}'
    monkeypatch.setattr(
        module, "run_ssh_bytes",
        lambda lease, argv, timeout=120: CompletedProcess(
            argv, 0, body, b""))
    monkeypatch.setattr(json, "loads", boom)
    with pytest.raises(ValueError) as excinfo:
        fetch_guest_receipt(None, "/unused", "cycle-0-0.json",
                            hashlib.sha256(body).hexdigest())
    assert str(excinfo.value) == \
        "guest receipt text is malformed: nesting exceeds bounds"
    with pytest.raises(ValueError) as excinfo:
        fetch_transport_bytes(
            None, "/unused", hashlib.sha256(body).hexdigest())
    assert str(excinfo.value) == \
        "guest transport text is malformed: nesting exceeds bounds"
    with pytest.raises(ValueError) as excinfo:
        journal_guest.parse_per_cpu(
            '{"type": "map", "data": {"@journal_req": {"0": 1}}}\n')
    assert str(excinfo.value) == \
        "per-CPU tracer output is malformed: nesting exceeds bounds"
    monkeypatch.setattr(json, "loads", real_loads)
    # Wiring: the two verdict backstops convert a RecursionError
    # from anywhere below into the named malformed refusal.
    monkeypatch.setattr(
        module, "_refuse_concrete_state_tree", boom)
    with pytest.raises(ValueError) as excinfo:
        verify_exports(_sample_exports(), 4,
                       _tracer_lock_version(), _sample_digests())
    assert str(excinfo.value) == \
        "journal export is malformed: nesting exceeds bounds"
    monkeypatch.setattr(module, "_require_canonical_epoch", boom)
    with pytest.raises(ValueError) as excinfo:
        verify_worker_receipt(
            _sample_worker_receipt(),
            {"epoch": "101", "retained_seconds": "0"}, 4,
            owned_caller(packaged_profile()))
    assert str(excinfo.value) == \
        "fetched worker receipt is malformed: nesting exceeds bounds"


def test_offline_unexpected_verifier_errors_convert_named(monkeypatch):
    """Unexpected verifier failures convert to NAMED ValueErrors.

    Class closure: when guest-data handling below a
    verifier/fetch entry point raises outside
    `AssertionError`/`ValueError`/`RecursionError` (a
    `TypeError`/`KeyError`/`AttributeError`/`IndexError`
    from an adversarial shape), the entry point
    sanitizes its guest holdings and re-raises a NAMED
    ValueError — never the bare exception, and never
    its message (which can carry guest bytes). Each of
    the four types proves its conversion at a wired
    entry point; `BaseException` still propagates
    (`KeyboardInterrupt` is never swallowed); the
    live-leg verification block converts the same way
    while a `BlockedReceipt` passes through
    unconverted (a verdict, never evidence).
    """
    from subprocess import CompletedProcess

    module = sys.modules[__name__]

    def boom(exc):
        def raiser(*args, **kwargs):
            raise exc
        return raiser

    real_loads = json.loads
    real_parse = module._parse_export_json
    real_epoch = module._require_canonical_epoch
    # Wiring: a bare stdlib failure below each fetch
    # converts (the fetch digest must pass so the
    # parse below it is reached).
    body = b'{"epoch": "101"}'
    monkeypatch.setattr(
        module, "run_ssh_bytes",
        lambda lease, argv, timeout=120: CompletedProcess(
            argv, 0, body, b""))
    monkeypatch.setattr(
        json, "loads",
        boom(AttributeError("boom 0xdeadbeef")))
    with pytest.raises(ValueError) as excinfo:
        fetch_guest_receipt(None, "/unused", "cycle-0-0.json",
                            hashlib.sha256(body).hexdigest())
    assert str(excinfo.value) == \
        "guest receipt fetch hit an unexpected error"
    monkeypatch.setattr(
        json, "loads", boom(IndexError("boom 0xdeadbeef")))
    with pytest.raises(ValueError) as excinfo:
        fetch_transport_bytes(
            None, "/unused", hashlib.sha256(body).hexdigest())
    assert str(excinfo.value) == \
        "guest transport fetch hit an unexpected error"
    monkeypatch.setattr(
        json, "loads", boom(TypeError("boom 0xdeadbeef")))
    with pytest.raises(ValueError) as excinfo:
        _parse_export_json('{"schema": "memveil-journal-gate-export/1"}')
    assert str(excinfo.value) == \
        "journal export text is malformed: unexpected parse error"
    monkeypatch.setattr(json, "loads", real_loads)
    # Wiring: the verdict backstops convert a bare
    # failure from anywhere below into the named refusal.
    monkeypatch.setattr(
        module, "_refuse_concrete_state_tree",
        boom(TypeError("boom 0xdeadbeef")))
    with pytest.raises(ValueError) as excinfo:
        verify_exports(_sample_exports(), 4,
                       _tracer_lock_version(), _sample_digests())
    assert str(excinfo.value) == \
        "journal export verification hit an unexpected error"
    monkeypatch.setattr(
        module, "_require_canonical_epoch",
        boom(KeyError("boom 0xdeadbeef")))
    with pytest.raises(ValueError) as excinfo:
        verify_worker_receipt(
            _sample_worker_receipt(),
            {"epoch": "101", "retained_seconds": "0"}, 4,
            owned_caller(packaged_profile()))
    assert str(excinfo.value) == \
        "worker receipt verification hit an unexpected error"
    # Wiring: the pre-scrub release binding converts.
    monkeypatch.setattr(
        module, "_parse_export_json",
        boom(AttributeError("boom 0xdeadbeef")))
    with pytest.raises(ValueError) as excinfo:
        _raw_export_release_digest(
            '{"kernel_release": "7.0.0-43-generic"}')
    assert str(excinfo.value) == \
        "export kernel release binding hit an unexpected error"
    monkeypatch.setattr(module, "_parse_export_json", real_parse)
    # `BaseException` is never swallowed: a
    # `KeyboardInterrupt` below the verdict propagates
    # (the epoch helper restores first, so the verdict
    # reaches the patched tree sweep).
    monkeypatch.setattr(module, "_require_canonical_epoch", real_epoch)
    monkeypatch.setattr(
        module, "_refuse_concrete_state_tree",
        boom(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        verify_exports(_sample_exports(), 4,
                       _tracer_lock_version(), _sample_digests())
    # The live-leg verification block converts the same
    # way: a mocked eligible run whose verdict raises
    # bare fails with the block's NAMED ValueError.
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))

    def routed_run_ssh(scripted):
        def routed(lease, remote_argv, timeout=120):
            if len(remote_argv) == 1 and \
                    remote_argv[0].startswith(("find ", "sh -c ")):
                return subprocess.CompletedProcess([], 0, "", "")
            if remote_argv[0] == "cat" and remote_argv[1].endswith(
                    "/" + GATE_SENTINEL_NAME):
                return subprocess.CompletedProcess(
                    [], 0, module._gate_tokens[
                        "/tmp/memveil-journal-gate"], "")
            return next(scripted)
        return routed

    import io

    monkeypatch.setattr(module, "run_ssh", routed_run_ssh(
        iter(list(_mocked_positive_replies()))))
    monkeypatch.setattr(module, "verify_exports",
                        boom(TypeError("boom 0xdeadbeef")))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(ValueError) as excinfo:
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
    assert str(excinfo.value) == \
        "live journal verification hit an unexpected error"
    assert "live positive legs: PASS" not in buf.getvalue()
    # ... while a BLOCKED verdict passes through
    # unconverted (a verdict, never evidence).
    monkeypatch.setattr(module, "run_ssh", routed_run_ssh(
        iter(list(_mocked_positive_replies()))))
    monkeypatch.setattr(module, "verify_exports",
                        boom(BlockedReceipt("synthetic test block")))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(BlockedReceipt):
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
    assert "live positive legs: PASS" not in buf.getvalue()


def test_offline_transport_failures_keep_identity(monkeypatch):
    """SSH transport failures keep their identity past the live block.

    A `TimeoutExpired` (hung guest) or `FileNotFoundError`
    (missing `ssh`) from a mid-leg fetch propagates with its
    OWN type — never converted to the named shape-bug
    ValueError (a hung guest is not a guest-data bug). The
    timeout's partial guest payload (stdout/stderr) still
    scrubs through the censor; the OS error re-raises
    byte-identical. The handler order (transport handlers
    BEFORE the generic catch-all, `BlockedReceipt`
    passthrough above both) is pinned by parsing this
    module, so a reorder fails here.
    """
    import ast
    import io
    from subprocess import CompletedProcess

    module = sys.modules[__name__]

    # Handler order first: the verification block in
    # `_positive_owned_cycles` must list its handlers
    # AssertionError, ValueError, BlockedReceipt,
    # TimeoutExpired, OSError, then the generic
    # catch-all — transport BEFORE the catch-all, the
    # BLOCKED passthrough above both.
    with open(os.path.abspath(__file__), encoding="utf-8") as stream:
        tree = ast.parse(stream.read())
    funcs = [node for node in ast.walk(tree)
             if isinstance(node, ast.FunctionDef)
             and node.name == "_positive_owned_cycles"]
    assert len(funcs) == 1
    blocks = [node for node in ast.walk(funcs[0])
              if isinstance(node, ast.Try) and len(node.handlers) > 2]
    assert len(blocks) == 1, \
        "the verification block must stay one try"
    kinds = []
    for handler in blocks[0].handlers:
        if handler.type is None:
            kinds.append("Exception")
        elif isinstance(handler.type, ast.Name):
            kinds.append(handler.type.id)
        elif isinstance(handler.type, ast.Attribute) and \
                isinstance(handler.type.value, ast.Name):
            kinds.append(handler.type.value.id + "." +
                         handler.type.attr)
        else:
            kinds.append("?")
    assert kinds == ["AssertionError", "ValueError", "BlockedReceipt",
                     "subprocess.TimeoutExpired", "OSError",
                     "Exception"], kinds

    # Mocked eligible run whose exports verify, so the
    # mid-leg fetches (and their transport failures) are
    # reached: the sample export's ship digests rebind to
    # the files the leg hashes, and the transport body
    # rebinds to its own digest.
    exports = _sample_exports()
    transport = exports["transport"]
    transport["module_sha256"] = _file_sha256(
        os.path.abspath(__file__))
    transport["runner_sha256"] = _file_sha256(
        os.path.join(REPO, "tests", "confidential",
                     "owned_region.py"))
    transport["oracle_source_sha256"] = _file_sha256(
        os.path.join(REPO, "tests", "kernel",
                     "memveil_region_oracle.c"))
    tbody = json.dumps(transport).encode()
    exports["transport_sha256"] = hashlib.sha256(tbody).hexdigest()
    replies = list(_mocked_positive_replies())
    for pos, scripted in enumerate(replies):
        if "journal-gate-export" in scripted.stdout:
            replies[pos] = CompletedProcess(
                [], 0, json.dumps(exports), "")
    scripted = iter(replies)
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))

    def routed(lease, remote_argv, timeout=120):
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith(("find ", "sh -c ")):
            return CompletedProcess([], 0, "", "")
        if remote_argv[0] == "cat" and remote_argv[1].endswith(
                "/" + GATE_SENTINEL_NAME):
            return CompletedProcess(
                [], 0, module._gate_tokens[
                    "/tmp/memveil-journal-gate"], "")
        return next(scripted)

    monkeypatch.setattr(module, "run_ssh", routed)

    def boom_bytes(exc):
        def raiser(lease, remote_argv, timeout=120):
            raise exc
        return raiser

    # A timeout on a cycle-receipt fetch (the transport
    # fetch succeeds first): the SAME type re-raises,
    # with the same cmd/args — only the guest payload
    # attributes scrub.
    ssh_cmd = ["ssh", "-p", "2244", "tester@192.0.2.1",
               "sudo", "-n", "cat", "receipt"]
    hung = subprocess.TimeoutExpired(
        ssh_cmd, 60,
        output=b"partial guest dump 0xdeadbeef trailing",
        stderr=b"route via 10.9.8.7 failed")

    def receipt_boom(lease, remote_argv, timeout=120):
        if remote_argv[-1].endswith("transport.json"):
            return CompletedProcess(remote_argv, 0, tbody, b"")
        raise hung

    monkeypatch.setattr(module, "run_ssh_bytes", receipt_boom)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(subprocess.TimeoutExpired) as excinfo:
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
    assert "live positive legs: PASS" not in buf.getvalue()
    assert type(excinfo.value) is subprocess.TimeoutExpired
    assert excinfo.value.cmd == ssh_cmd
    assert excinfo.value.timeout == 60
    assert isinstance(excinfo.value.stdout, bytes)
    assert b"0xdeadbeef" not in excinfo.value.stdout
    assert b"[redacted]" in excinfo.value.stdout
    assert b"partial guest dump" in excinfo.value.stdout
    assert b"10.9.8.7" not in excinfo.value.stderr
    assert b"[redacted]" in excinfo.value.stderr

    # A missing `ssh` on the transport fetch propagates
    # UNCHANGED: same type, same errno/filename/message —
    # never the named shape-bug ValueError.
    missing = FileNotFoundError(2, "No such file or directory",
                                "ssh")
    monkeypatch.setattr(module, "run_ssh_bytes",
                        boom_bytes(missing))
    scripted = iter(list(replies))
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(FileNotFoundError) as excinfo:
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
    assert "live positive legs: PASS" not in buf.getvalue()
    assert type(excinfo.value) is FileNotFoundError
    assert excinfo.value.errno == 2
    assert excinfo.value.filename == "ssh"
    assert str(excinfo.value) == str(missing)


def test_offline_real_subprocess_timeout_scrubs_traceback(tmp_path):
    """A REAL subprocess timeout leaks no raw guest bytes under --tb=long.

    The identity leg above raises a hand-built
    `TimeoutExpired` with no stdlib frames, so it cannot
    see the inner-frame exposure: a real timeout's
    traceback holds the raw partial guest output in
    `subprocess.py` locals (`stdout`, `stderr`,
    `stdout_seq`, `stderr_seq`, `data`), which `-l
    --tb=long` prints. This leg times out a REAL
    subprocess through BOTH `run_ssh` helpers — a
    fakebin `ssh` first on PATH prints
    runtime-generated address/IP-like lines, then sleeps
    past a 1-second timeout — and lets both timeouts
    propagate under `-l --tb=long`. The outer leg
    requires BOTH inner tests to fail with
    `TimeoutExpired` (type preserved, same cmd/timeout,
    payload scrubbed — asserted inside before the
    re-raise, which also proves the fake actually ran)
    and the runtime-generated secrets to appear NOWHERE
    in the full inner output. Staging runs once at inner
    import inside a helper that is deleted afterwards,
    so no inner frame ever holds a secret local — only
    the witness file and the fake script on disk do, and
    neither is printed.
    """
    scratch = tmp_path / "test_real_timeout_traceback.py"
    scratch.write_text(
        "import os\n"
        "import secrets\n"
        "import subprocess\n"
        "from pathlib import Path\n"
        "\n"
        "import pytest\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "\n"
        "def _stage_fake_ssh():\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        '    ip = "10.%d.%d.%d" % (secrets.randbelow(200) + 1,\n'
        "                          secrets.randbelow(256),\n"
        "                          secrets.randbelow(256))\n"
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_timeout.txt")\n'
        '    witness.write_text(value + "\\n" + ip + "\\n",\n'
        '                         encoding="utf-8")\n'
        '    fakebin = Path(__file__).with_name("fakebin_timeout")\n'
        "    fakebin.mkdir(exist_ok=True)\n"
        '    script = fakebin / "ssh"\n'
        "    lines = [\n"
        '        "#!/bin/sh",\n'
        '        "echo \'partial guest dump %s trailing\'" % value,\n'
        '        "echo \'route via %s failed\' >&2" % ip,\n'
        '        "exec sleep 30",\n'
        "    ]\n"
        '    script.write_text("\\n".join(lines) + "\\n",\n'
        '                        encoding="utf-8")\n'
        "    os.chmod(str(script), 0o755)\n"
        "    os.environ[\"PATH\"] = str(fakebin) + os.pathsep + \\\n"
        '        os.environ["PATH"]\n'
        "\n"
        "\n"
        "_stage_fake_ssh()\n"
        "del _stage_fake_ssh\n"
        "\n"
        "\n"
        "def test_text_helper_timeout_traceback_is_clean():\n"
        "    try:\n"
        '        j.run_ssh(("x", "unused", "1"), ["uname", "-r"],\n'
        "                  timeout=1)\n"
        "    except subprocess.TimeoutExpired as exc:\n"
        "        Path(__file__).with_name(\n"
        '            "result_timeout_text.txt").write_text(\n'
        "                type(exc).__name__, encoding=\"utf-8\")\n"
        "        assert type(exc) is subprocess.TimeoutExpired\n"
        "        assert exc.timeout == 1\n"
        '        assert exc.cmd[-2:] == ["uname", "-r"]\n'
        "        # Partial output on timeout arrives\n"
        "        # undecided (bytes) even in text mode:\n"
        "        # communicate() raises before decoding.\n"
        '        assert b"[redacted]" in exc.stdout\n'
        "        raise\n"
        '    raise AssertionError("a hung ssh must time out")\n'
        "\n"
        "\n"
        "def test_bytes_helper_timeout_traceback_is_clean():\n"
        "    try:\n"
        '        j.run_ssh_bytes(("x", "unused", "1"),\n'
        '                        ["uname", "-r"], timeout=1)\n'
        "    except subprocess.TimeoutExpired as exc:\n"
        "        Path(__file__).with_name(\n"
        '            "result_timeout_bytes.txt").write_text(\n'
        "                type(exc).__name__, encoding=\"utf-8\")\n"
        "        assert type(exc) is subprocess.TimeoutExpired\n"
        "        assert exc.timeout == 1\n"
        '        assert exc.cmd[-2:] == ["uname", "-r"]\n'
        '        assert b"[redacted]" in exc.stdout\n'
        "        raise\n"
        '    raise AssertionError("a hung ssh must time out")\n',
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts=",
         "-q", "-l", "--tb=long", "-p", "no:cacheprovider",
         str(scratch)],
        timeout=300, cwd=REPO,
        overrides={"PYTHONPATH": os.path.join(REPO, "tests", "vm"),
                   "PYTHONDONTWRITEBYTECODE": "1"},
        remove=(LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS"))
    out = proc.stdout + proc.stderr
    # Both inner tests must FAIL (the timeouts really
    # fired through the helper path — a fast return
    # would fail them with AssertionError instead,
    # which the per-test result files below would
    # catch); the FAILED lines name both tests, and
    # each result file pins the raised TYPE
    # (`TimeoutExpired` preserved).
    assert proc.returncode == 1, \
        "the inner timeout leg must fail both tests:\n%s" % out[-2000:]
    assert "2 failed" in out, \
        "both inner timeout tests must run and fail:\n%s" % out[-2000:]
    failed = [line for line in out.splitlines()
              if line.startswith("FAILED")]
    assert len(failed) == 2, \
        "both inner timeout tests must report FAILED:\n%s" % out[-2000:]
    assert any("test_text_helper_timeout_traceback_is_clean" in line
               for line in failed)
    assert any("test_bytes_helper_timeout_traceback_is_clean" in line
               for line in failed)
    for name in ("result_timeout_text.txt",
                 "result_timeout_bytes.txt"):
        assert (tmp_path / name).read_text(
            encoding="utf-8").strip() == \
            "TimeoutExpired", name
    witnessed = (tmp_path / "secret_witness_timeout.txt").read_text(
        encoding="utf-8").split()
    assert len(witnessed) == 2, \
        "the inner leg must witness its secrets"
    assert witnessed[0].startswith("0x") and len(witnessed[0]) == 10
    assert len(witnessed[1].split(".")) == 4
    for secret in witnessed:
        assert secret not in out, \
            "raw guest value leaked into the failing output"


def test_offline_shipment_timeout_scrubs_traceback(tmp_path):
    """A hung shipment leaks no raw guest bytes on either surface.

    The real-subprocess leg above drives only the two
    `run_ssh` helpers; `ship_tree` called `ssh`
    DIRECTLY, so a hung shipment raised the original
    TimeoutExpired with stdlib frames intact (2 raw
    hits under `-q -s`, 7 under `-l --tb=long`).
    This leg times out a REAL shipment subprocess
    through the shared helper — a fakebin `ssh`
    first on PATH prints runtime-generated
    address/IP-like lines, then sleeps past a
    1-second timeout — and lets it propagate under
    BOTH surfaces (`-q -s` AND `-l --tb=long`).
    Each surface requires the failure with
    `TimeoutExpired` (type preserved, same
    cmd/timeout, payload scrubbed — asserted inside
    before the re-raise, which also proves the fake
    actually ran) and the runtime-generated secrets
    to appear NOWHERE in the full output. Staging
    runs once at inner import inside a helper that
    is deleted afterwards, so no inner frame ever
    holds a secret local.
    """
    scratch = tmp_path / "test_ship_timeout_traceback.py"
    scratch.write_text(
        "import os\n"
        "import secrets\n"
        "import subprocess\n"
        "from pathlib import Path\n"
        "\n"
        "import pytest\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "\n"
        "def _stage_fake_ssh():\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        '    ip = "10.%d.%d.%d" % (secrets.randbelow(200) + 1,\n'
        "                          secrets.randbelow(256),\n"
        "                          secrets.randbelow(256))\n"
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_ship_timeout.txt")\n'
        '    witness.write_text(value + "\\n" + ip + "\\n",\n'
        '                         encoding="utf-8")\n'
        '    fakebin = Path(__file__).with_name("fakebin_ship_timeout")\n'
        "    fakebin.mkdir(exist_ok=True)\n"
        '    script = fakebin / "ssh"\n'
        "    lines = [\n"
        '        "#!/bin/sh",\n'
        '        "echo \'partial guest dump %s trailing\'" % value,\n'
        '        "echo \'route via %s failed\' >&2" % ip,\n'
        '        "exec sleep 30",\n'
        "    ]\n"
        '    script.write_text("\\n".join(lines) + "\\n",\n'
        '                        encoding="utf-8")\n'
        "    os.chmod(str(script), 0o755)\n"
        "    os.environ[\"PATH\"] = str(fakebin) + os.pathsep + \\\n"
        '        os.environ["PATH"]\n'
        "\n"
        "\n"
        "_stage_fake_ssh()\n"
        "del _stage_fake_ssh\n"
        "\n"
        "\n"
        "def test_ship_tree_timeout_traceback_is_clean(tmp_path):\n"
        '    target = tmp_path / "a.txt"\n'
        '    target.write_text("x", encoding="utf-8")\n'
        "    try:\n"
        '        j.ship_tree(("x", "unused", "1"),\n'
        '                      [("a.txt", str(target))],\n'
        '                      "/tmp/memveil-journal-gate", timeout=1)\n'
        "    except subprocess.TimeoutExpired as exc:\n"
        "        Path(__file__).with_name(\n"
        '            "result_ship_timeout.txt").write_text(\n'
        "                type(exc).__name__, encoding=\"utf-8\")\n"
        "        assert type(exc) is subprocess.TimeoutExpired\n"
        "        assert exc.timeout == 1\n"
        '        assert exc.cmd[-1].startswith("tar xzf - -C ")\n'
        '        assert b"[redacted]" in exc.stdout\n'
        "        raise\n"
        '    raise AssertionError("a hung shipment must time out")\n',
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    child_overrides = {
        "PYTHONPATH": os.path.join(REPO, "tests", "vm"),
        "PYTHONDONTWRITEBYTECODE": "1"}
    child_remove = (LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS")
    for extra, surface in ((["-q", "-s"], "plain"),
                            (["-q", "-l", "--tb=long"], "long")):
        proc = run_child_python(
            ["-m", "pytest", "-o", "addopts="]
            + extra + ["-p", "no:cacheprovider", str(scratch)],
            timeout=300, cwd=REPO, overrides=child_overrides,
            remove=child_remove)
        out = proc.stdout + proc.stderr
        # The inner test must FAIL (the timeout really
        # fired through the shipment path — a fast
        # return would fail it with AssertionError
        # instead, which the result file below would
        # catch); the result file pins the raised TYPE
        # (`TimeoutExpired` preserved).
        assert proc.returncode == 1, \
            "the inner shipment leg must fail (%s):\n%s" % (
                surface, out[-2000:])
        assert "1 failed" in out, \
            "the inner shipment test must run and fail (%s):\n%s" % (
                surface, out[-2000:])
        failed = [line for line in out.splitlines()
                  if line.startswith("FAILED")]
        assert len(failed) == 1 and \
            "test_ship_tree_timeout_traceback_is_clean" in failed[0], \
            "the inner shipment test must report FAILED " \
            "(%s):\n%s" % (surface, out[-2000:])
        assert (tmp_path / "result_ship_timeout.txt").read_text(
            encoding="utf-8").strip() == "TimeoutExpired", surface
        witnessed = (tmp_path /
                     "secret_witness_ship_timeout.txt").read_text(
                         encoding="utf-8").split()
        assert len(witnessed) == 2, \
            "the inner leg must witness its secrets (%s)" % surface
        assert witnessed[0].startswith("0x") and \
            len(witnessed[0]) == 10
        assert len(witnessed[1].split(".")) == 4
        for secret in witnessed:
            assert secret not in out, \
                "raw guest value leaked into the failing output " \
                "(%s)" % surface


def test_offline_invalid_guest_utf8_refuses_named(tmp_path):
    """Invalid guest UTF-8 refuses NAMED on either surface, never leaks.

    Text-mode ssh used to let `UnicodeDecodeError`
    escape from inside `communicate()`, with raw
    guest bytes in the stdlib frames (1 raw hit
    under the dispatcher flags, 4 under `-l
    --tb=long`). The shared exec helper now refuses
    NAMED instead: guest output the gate consumes as
    text MUST be valid UTF-8, so undecodable bytes
    are malformed evidence — never
    sanitized-and-continued (mojibake-tolerant
    decoding would corrupt release/listing/digest
    verdicts silently). This leg drives a fakebin
    `ssh` emitting invalid UTF-8 (a
    runtime-generated address/IP line plus a 0xff
    byte) on stdout ONLY, stderr ONLY, and BOTH —
    plus a shipment through the same helper — and
    lets each refusal propagate under BOTH surfaces.
    Each surface requires all four failures with the
    NAMED ValueError (the EXACT type asserted inside
    — no `UnicodeDecodeError` escapes — with the
    command shape and UTF-8 named, proven by result
    files before each re-raise) and the
    runtime-generated secrets NOWHERE in the full
    output. Staging runs once at inner import inside
    a helper that is deleted afterwards, so no inner
    frame ever holds a secret local.
    """
    scratch = tmp_path / "test_bad_utf8_traceback.py"
    scratch.write_text(
        "import os\n"
        "import secrets\n"
        "import subprocess\n"
        "from pathlib import Path\n"
        "\n"
        "import pytest\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "\n"
        "def _stage_fake_ssh():\n"
        '    addr = "0x" + secrets.token_hex(4)\n'
        '    ip = "10.%d.%d.%d" % (secrets.randbelow(200) + 1,\n'
        "                          secrets.randbelow(256),\n"
        "                          secrets.randbelow(256))\n"
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_bad_utf8.txt")\n'
        '    witness.write_text(addr + "\\n" + ip + "\\n",\n'
        '                         encoding="utf-8")\n'
        '    base = Path(__file__).with_name("fakebin_bad_utf8")\n'
        "    base.mkdir(exist_ok=True)\n"
        '    clean_out = "guest dump clean trailing"\n'
        '    clean_err = "route ok"\n'
        '    bad_out = "guest dump %s \\\\377 trailing" % addr\n'
        '    bad_err = "route via %s \\\\377 failed" % ip\n'
        "    for name, out_line, err_line in (\n"
        '            ("out", bad_out, clean_err),\n'
        '            ("err", clean_out, bad_err),\n'
        '            ("both", bad_out, bad_err)):\n'
        "        slot = base / name\n"
        "        slot.mkdir(exist_ok=True)\n"
        '        script = slot / "ssh"\n'
        "        script.write_text(\n"
        "            \"#!/bin/sh\\n\"\n"
        "            \"printf '%s\\\\n'\\n\" % out_line +\n"
        "            \"printf '%s\\\\n' >&2\\n\" % err_line +\n"
        "            \"exit 0\\n\", encoding=\"utf-8\")\n"
        "        os.chmod(str(script), 0o755)\n"
        "\n"
        "\n"
        "_stage_fake_ssh()\n"
        "del _stage_fake_ssh\n"
        "\n"
        "\n"
        "def _run_case(which, result):\n"
        "    saved = os.environ[\"PATH\"]\n"
        "    os.environ[\"PATH\"] = str(\n"
        "        Path(__file__).with_name(\"fakebin_bad_utf8\")\n"
        "        / which) + os.pathsep + saved\n"
        "    try:\n"
        "        j.run_ssh((\"x\", \"unused\", \"1\"), [\"uname\", \"-r\"],\n"
        "                  timeout=5)\n"
        "    except ValueError as exc:\n"
        "        assert type(exc) is ValueError\n"
        "        assert \"uname\" in str(exc)\n"
        "        assert \"UTF-8\" in str(exc)\n"
        "        Path(__file__).with_name(result).write_text(\n"
        "            type(exc).__name__ + \"\\n\" + str(exc),\n"
        "            encoding=\"utf-8\")\n"
        "        raise\n"
        "    finally:\n"
        "        os.environ[\"PATH\"] = saved\n"
        "    raise AssertionError(\n"
        "        \"invalid guest UTF-8 must refuse named\")\n"
        "\n"
        "\n"
        "def test_bad_utf8_stdout_refuses_named():\n"
        "    _run_case(\"out\", \"result_bad_utf8_out.txt\")\n"
        "\n"
        "\n"
        "def test_bad_utf8_stderr_refuses_named():\n"
        "    _run_case(\"err\", \"result_bad_utf8_err.txt\")\n"
        "\n"
        "\n"
        "def test_bad_utf8_both_refuses_named():\n"
        "    _run_case(\"both\", \"result_bad_utf8_both.txt\")\n"
        "\n"
        "\n"
        "def test_bad_utf8_shipment_refuses_named(tmp_path):\n"
        "    saved = os.environ[\"PATH\"]\n"
        "    os.environ[\"PATH\"] = str(\n"
        "        Path(__file__).with_name(\"fakebin_bad_utf8\")\n"
        "        / \"both\") + os.pathsep + saved\n"
        "    try:\n"
        "        target = tmp_path / \"a.txt\"\n"
        "        target.write_text(\"x\", encoding=\"utf-8\")\n"
        "        j.ship_tree((\"x\", \"unused\", \"1\"),\n"
        "                    [(\"a.txt\", str(target))],\n"
        "                    \"/tmp/memveil-journal-gate\", timeout=30)\n"
        "    except ValueError as exc:\n"
        "        assert type(exc) is ValueError\n"
        "        assert \"guest shipment\" in str(exc)\n"
        "        assert \"UTF-8\" in str(exc)\n"
        "        Path(__file__).with_name(\n"
        "            \"result_bad_utf8_ship.txt\").write_text(\n"
        "                type(exc).__name__ + \"\\n\" + str(exc),\n"
        "                encoding=\"utf-8\")\n"
        "        raise\n"
        "    finally:\n"
        "        os.environ[\"PATH\"] = saved\n"
        "    raise AssertionError(\n"
        "        \"invalid shipment UTF-8 must refuse named\")\n",
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    child_overrides = {
        "PYTHONPATH": os.path.join(REPO, "tests", "vm"),
        "PYTHONDONTWRITEBYTECODE": "1"}
    child_remove = (LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS")
    for extra, surface in ((["-q", "-s"], "plain"),
                            (["-q", "-l", "--tb=long"], "long")):
        proc = run_child_python(
            ["-m", "pytest", "-o", "addopts="]
            + extra + ["-p", "no:cacheprovider", str(scratch)],
            timeout=300, cwd=REPO, overrides=child_overrides,
            remove=child_remove)
        out = proc.stdout + proc.stderr
        # All four inner tests must FAIL with the
        # NAMED refusal (a clean passthrough would
        # fail them with AssertionError instead,
        # which the per-test result files below
        # would catch); each result file pins the
        # raised TYPE (`ValueError`, never the
        # `UnicodeDecodeError` subtype) and the
        # shape-naming message.
        assert proc.returncode == 1, \
            "the inner bad-UTF-8 leg must fail (%s):\n%s" % (
                surface, out[-2000:])
        assert "4 failed" in out, \
            "all four inner tests must run and fail (%s):\n%s" % (
                surface, out[-2000:])
        failed = [line for line in out.splitlines()
                  if line.startswith("FAILED")]
        assert len(failed) == 4, \
            "all four inner tests must report FAILED (%s):\n%s" % (
                surface, out[-2000:])
        for short in ("stdout", "stderr", "both"):
            assert any("test_bad_utf8_%s_refuses_named" % short
                       in line for line in failed), (surface, short)
        assert any("test_bad_utf8_shipment_refuses_named" in line
                   for line in failed), surface
        for name, shape in (("result_bad_utf8_out.txt", "uname"),
                            ("result_bad_utf8_err.txt", "uname"),
                            ("result_bad_utf8_both.txt", "uname"),
                            ("result_bad_utf8_ship.txt",
                             "guest shipment")):
            text = (tmp_path / name).read_text(encoding="utf-8")
            assert text.startswith("ValueError\n"), (surface, name)
            assert shape in text and "UTF-8" in text, (surface, name)
        assert "ValueError: refusing malformed guest text output" \
            in out, \
            "the named refusal must surface (%s):\n%s" % (
                surface, out[-2000:])
        witnessed = (tmp_path /
                     "secret_witness_bad_utf8.txt").read_text(
                         encoding="utf-8").split()
        assert len(witnessed) == 2, \
            "the inner leg must witness its secrets (%s)" % surface
        assert witnessed[0].startswith("0x") and \
            len(witnessed[0]) == 10
        assert len(witnessed[1].split(".")) == 4
        for secret in witnessed:
            assert secret not in out, \
                "raw guest value leaked into the failing output " \
                "(%s)" % surface


def _latin1_test_locale():
    """One installed latin-1 locale name, or fail loudly.

    The forced-locale legs need a REAL single-byte latin
    locale: invalid guest bytes must decode silently
    without the pin, which only a latin decoding does
    (`C` is ASCII and cannot stand in). Candidates come
    from `locale -a`; each is verified to decode as
    latin-1 (preferred encoding outside UTF-8) before
    use. With none installed the legs FAIL — this module
    never skips, and a skipped locale leg would mask
    exactly this bug class.
    """
    proc = subprocess.run(
        ["locale", "-a"], capture_output=True, text=True,
        encoding="utf-8", timeout=60)
    assert proc.returncode == 0, proc.stderr[-300:]
    names = [line.strip() for line in proc.stdout.splitlines()
             if line.strip()]
    latin = [name for name in names
             if "iso88591" in name.lower()
             or "iso885915" in name.lower()
             or "latin1" in name.lower()]
    # Plain ISO-8859-1 first (strict latin-1 before
    # latin-9 and other single-byte spellings).
    latin.sort(key=lambda name: "iso885915" in name.lower())
    found = None
    for name in latin:
        # The forced locale governs the preferred
        # encoding; stdio stays helper-pinned UTF-8.
        probe = run_child_python(
            ["-c",
             "import locale,sys;"
             "sys.stdout.write(locale.getpreferredencoding(False))"],
            timeout=60,
            overrides={"LC_ALL": name, "PYTHONUTF8": "0",
                       "PYTHONCOERCECLOCALE": "0"})
        if probe.returncode != 0:
            continue
        codec = "".join(char for char in probe.stdout.upper()
                        if char.isalnum())
        if codec.startswith("ISO8859"):
            found = name
            break
    assert found is not None, \
        "no usable latin-1 locale: `locale -a` names none that " \
        "decodes as ISO-8859-1/15 (this module never skips; " \
        "install one *-iso88591 system locale to run the " \
        "forced-locale legs)"
    return found


def test_offline_invalid_guest_utf8_refuses_named_under_latin1(tmp_path):
    """The named UTF-8 refusal holds under a latin-1 host locale.

    `run_ssh` decodes guest text as strict UTF-8 NO MATTER
    the host locale: a disposable child under a REAL
    latin-1 locale (LC_ALL plus UTF-8 mode off, verified
    above) still refuses invalid guest bytes with the
    NAMED refusal — never the silent latin-1 decode
    (sanitize-and-continue) the locale default would
    give. The child asserts coercion is off, drives one
    remote command through a fake `ssh`, and prints one
    marker; the parent pins the exit and the marker.
    """
    latin1 = _latin1_test_locale()
    fakebin = tmp_path / "fakebin_latin1_utf8"
    fakebin.mkdir()
    (fakebin / "ssh").write_text(
        "#!/bin/sh\n"
        "printf 'guest dump 0xffff888012345678 \\377 trailing\\n'\n"
        "printf 'route via 10.9.8.7 failed\\n' >&2\n"
        "exit 0\n",
        encoding="utf-8")
    os.chmod(str(fakebin / "ssh"), 0o755)
    probe = (
        "import os\n"
        "import sys\n"
        "assert sys.flags.utf8_mode == 0, sys.flags\n"
        "assert os.environ.get(\"LC_ALL\"), os.environ.get(\"LC_ALL\")\n"
        "import test_journal as j\n"
        "try:\n"
        "    p = j.run_ssh((\"x\", \"unused\", \"1\"),\n"
        "                  [\"uname\", \"-r\"], timeout=5)\n"
        "except ValueError as exc:\n"
        "    assert type(exc) is ValueError\n"
        "    assert \"uname\" in str(exc)\n"
        "    assert \"UTF-8\" in str(exc)\n"
        "    print(\"NAMED-UTF8-REFUSAL\")\n"
        "else:\n"
        "    print(\"NO-REFUSAL: \" + ascii(p.stdout))\n"
        "    raise SystemExit(1)\n")
    # The forced locale governs the preferred
    # encoding + utf8_mode; stdio stays
    # helper-pinned UTF-8.
    proc = run_child_python(
        ["-B", "-c", probe],
        timeout=120, cwd=REPO,
        overrides={
            "PYTHONPATH": os.pathsep.join(
                (os.path.join(REPO, "tests", "vm"),
                 os.path.join(REPO, "tests", "confidential"))),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUTF8": "0",
            "PYTHONCOERCECLOCALE": "0",
            "LC_ALL": latin1,
            "PATH": str(fakebin) + os.pathsep + os.environ["PATH"]})
    assert proc.returncode == 0, proc.stderr[-1000:]
    assert proc.stdout.splitlines() == ["NAMED-UTF8-REFUSAL"], \
        proc.stdout


def test_offline_valid_guest_utf8_decodes_under_c_locale(tmp_path):
    """Valid non-ASCII guest UTF-8 decodes under a C host locale.

    The pinned decode cuts both ways: under LC_ALL=C with
    UTF-8 mode off (ASCII host decoding), a valid UTF-8
    release string with non-ASCII characters still
    decodes to the EXACT string — never the false "not
    valid UTF-8" refusal the locale default would give.
    Same disposable-child shape as the latin-1 leg above.
    """
    fakebin = tmp_path / "fakebin_c_valid_utf8"
    fakebin.mkdir()
    (fakebin / "ssh").write_text(
        "#!/bin/sh\n"
        "printf \"7.0.0-43-g\\303\\251n\\303\\251ric\\n\"\n"
        "exit 0\n",
        encoding="utf-8")
    os.chmod(str(fakebin / "ssh"), 0o755)
    probe = (
        "import os\n"
        "import sys\n"
        "assert sys.flags.utf8_mode == 0, sys.flags\n"
        "assert os.environ.get(\"LC_ALL\") == \"C\"\n"
        "import test_journal as j\n"
        "p = j.run_ssh((\"x\", \"unused\", \"1\"),\n"
        "              [\"uname\", \"-r\"], timeout=5)\n"
        "assert p.stdout == \"7.0.0-43-g\\u00e9n\\u00e9ric\\n\","
        " ascii(p.stdout)\n"
        "print(\"DECODED-UTF8\")\n")
    # The forced locale governs the preferred
    # encoding + utf8_mode; stdio stays
    # helper-pinned UTF-8.
    proc = run_child_python(
        ["-B", "-c", probe],
        timeout=120, cwd=REPO,
        overrides={
            "PYTHONPATH": os.pathsep.join(
                (os.path.join(REPO, "tests", "vm"),
                 os.path.join(REPO, "tests", "confidential"))),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUTF8": "0",
            "PYTHONCOERCECLOCALE": "0",
            "LC_ALL": "C",
            "PATH": str(fakebin) + os.pathsep + os.environ["PATH"]})
    assert proc.returncode == 0, proc.stderr[-1000:]
    assert proc.stdout.splitlines() == ["DECODED-UTF8"], proc.stdout


def test_offline_invalid_utf8_bytes_fetch_refuses_sanitized(monkeypatch):
    """Invalid UTF-8 in bytes fetches refuses as plain ValueError.

    Bytes-mode ssh never decodes, so undecodable
    guest bytes reach the fetch helpers intact: the
    digest still binds over the RAW bytes first (a
    wrong digest refuses with the mismatch, never a
    parse error), and the strict `json.loads(bytes)`
    decode failure surfaces through the sanitize
    wraps as a PLAIN ValueError — `type is
    ValueError`, the `UnicodeDecodeError` subtype
    never escapes — with its traceback cut `from
    None`. Both fetch helpers pin this.
    """
    import types

    module = sys.modules[__name__]
    lease = ("tester", "harness.example", "2244")
    raw = b'{"rows": [["shared", "4", 0]], "note": "\xff\xfe"}'
    want = hashlib.sha256(raw).hexdigest()

    def bad_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0, stdout=raw,
                                     stderr=b"")

    monkeypatch.setattr(module, "run_ssh_bytes", bad_run_ssh_bytes)
    with pytest.raises(ValueError) as excinfo:
        module.fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                                   want)
    assert type(excinfo.value) is ValueError
    assert "decode" in str(excinfo.value)
    with pytest.raises(ValueError) as excinfo:
        module.fetch_transport_bytes(lease, "/tmp/gate", want)
    assert type(excinfo.value) is ValueError
    assert "decode" in str(excinfo.value)
    # Digest-before-parse: a wrong digest refuses with
    # the mismatch, never a parse error.
    with pytest.raises(AssertionError, match="differs on guest"):
        module.fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                                   "00" * 32)
    with pytest.raises(AssertionError, match="differs on guest"):
        module.fetch_transport_bytes(lease, "/tmp/gate", "00" * 32)


def test_offline_shipment_stdin_streams_exact_bytes(monkeypatch, tmp_path):
    """The shared ssh helper streams stdin bytes exactly.

    `ship_tree` keeps its stdin-streaming shape
    through the shared helper: a shipment through a
    capturing fakebin `ssh` delivers the tarball
    byte-exact (opened as gzip-tar, the member
    matches the binary-clean payload —
    invalid-UTF-8 rich — byte for byte; the checksum
    phase is scripted as in the checksum leg, since
    this leg pins stdin plumbing, not hash
    verification). Bytes stdin travels the `input`
    path unchanged (a round-trip through the helper
    returns the blob byte-identical); DEVNULL stays
    the default (every other leg exercises it).
    """
    import tarfile
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    # File-stdin path: a shipment through a capturing
    # fakebin `ssh` delivers the tarball byte-exact.
    payload = tmp_path / "payload.bin"
    data = bytes(range(256)) * 4
    payload.write_bytes(data)
    fakebin = tmp_path / "fakebin_ship_capture"
    fakebin.mkdir()
    capture = tmp_path / "captured-stdin.tar.gz"
    script = fakebin / "ssh"
    script.write_text("#!/bin/sh\ncat > '%s'\nexit 0\n" % capture,
                      encoding="utf-8")
    os.chmod(str(script), 0o755)
    monkeypatch.setenv("PATH",
                       str(fakebin) + os.pathsep + os.environ["PATH"])
    want = hashlib.sha256(data).hexdigest()

    def scripted_run_ssh(lease, remote_argv, timeout=120):
        assert remote_argv[0] == "sha256sum"
        return CompletedProcess(remote_argv, 0,
                                "%s  payload.bin\n" % want, "")

    monkeypatch.setattr(module, "run_ssh", scripted_run_ssh)
    module.ship_tree(("tester", "harness.example", "2244"),
                     [("payload.bin", str(payload))], "/unused",
                     timeout=60)
    with tarfile.open(str(capture), "r:gz") as archive:
        member = archive.getmember("payload.bin")
        assert member.isreg()
        assert archive.extractfile(member).read() == data
    # Bytes-stdin path: the helper feeds bytes via
    # `input` unchanged.
    catbin = tmp_path / "fakebin_cat"
    catbin.mkdir()
    catscript = catbin / "ssh"
    catscript.write_text("#!/bin/sh\ncat\nexit 0\n",
                         encoding="utf-8")
    os.chmod(str(catscript), 0o755)
    monkeypatch.setenv("PATH",
                       str(catbin) + os.pathsep + os.environ["PATH"])
    blob = b"bytes-stdin-round-trip \x00\x01\x02 ok"
    proc = module._exec_ssh(("x", "unused", "1"), ["cat"], 10, False,
                            blob, "cat")
    assert proc.returncode == 0
    assert proc.stdout == blob


def test_offline_deep_refusal_retains_no_raw_guest_bytes(tmp_path):
    """The depth-cap refusal leaves no raw guest bytes in ANY frame.

    A too-deep export carrying a runtime-generated
    pointer-shaped secret as the key ABOVE the over-deep
    descent refuses NAMED with the key censored in the
    path; the raised traceback retains the secret in NO
    frame's locals (the inner test stages its own bytes,
    deletes them, and walks every production frame
    intact). The inner pytest runs under `-l --tb=long`;
    the outer leg requires green with the secret nowhere
    in its full output.
    """
    scratch = tmp_path / "test_deep_refusal_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "import pytest\n"
        "import secrets\n"
        "import traceback\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def _assert_frames_clean(tb, witness):\n"
        "    secret = Path(witness).read_text(\n"
        "        encoding=\"utf-8\").strip()\n"
        '    assert secret.startswith("0x") and len(secret) == 10\n'
        "    for frame, _ in traceback.walk_tb(tb):\n"
        "        for name, value in frame.f_locals.items():\n"
        "            assert secret not in repr(value), \\\n"
        '                (frame.f_code.co_name, name)\n'
        "\n"
        "def test_deep_refusal_sanitizes():\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_deep.txt")\n'
        "    witness.write_text(value, encoding=\"utf-8\")\n"
        "    exports = j._sample_exports()\n"
        '    nest = "deep"\n'
        "    for _ in range(j._STATE_TREE_MAX_DEPTH + 5):\n"
        "        nest = [nest]\n"
        '    exports["transport"]["extra"] = {value: nest}\n'
        "    try:\n"
        "        j.verify_exports(exports, 4,\n"
        "                         j._tracer_lock_version(),\n"
        "                         j._sample_digests())\n"
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("over-deep export must refuse")\n'
        '    assert "exceeds maximum depth" in message\n'
        "    assert value not in message\n"
        '    assert "[redacted]" in message\n'
        "    del value, witness, exports, nest, message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_deep.txt"))\n'
        "    del tb\n",
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts=",
         "-q", "-s", "-l", "--tb=long", "-p", "no:cacheprovider",
         str(scratch)],
        timeout=300, cwd=REPO,
        overrides={"PYTHONPATH": os.path.join(REPO, "tests", "vm"),
                   "PYTHONDONTWRITEBYTECODE": "1"},
        remove=(LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS"))
    assert proc.returncode == 0, \
        "the inner deep-refusal leg must pass:\n%s" % proc.stdout[-2000:]
    value = (tmp_path / "secret_witness_deep.txt").read_text(
        encoding="utf-8").strip()
    assert len(value) == 10, "the inner leg must witness its secret"
    assert value not in proc.stdout + proc.stderr, \
        "raw guest value leaked into the failing output"


def test_offline_export_diagnostics_omit_guest_bytes():
    """Refusal diagnostics never print raw guest-derived bytes.

    Every message built from export content censors
    first: a JSON-escaped pointer that decoded during
    parsing (`\\u0030\\u00781234` -> `0x1234`) appears
    NOWHERE raw — not in the recursive-state key path,
    not in the unknown-section list, not in the epoch
    refusal, and not in the retention-profile refusal.
    Clean exports still verify to seven epochs.
    """
    expected = _sample_digests()
    # Decoded-pointer key path (the reported shape).
    dirty = _sample_exports()
    dirty["per_cpu"]["0x1234"] = {"region_state": "shared"}
    wire = json.dumps(dirty).replace(
        "0x1234", r"\u0030\u00781234")
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(_parse_export_json(censor(wire)), 4,
                       _tracer_lock_version(), expected)
    assert "0x1234" not in str(excinfo.value)
    assert "[redacted]" in str(excinfo.value)
    # Unknown-section names censor too.
    dirty = _sample_exports()
    dirty["0x9999abcd"] = {"note": "no state key here"}
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "unknown top-level section" in str(excinfo.value)
    assert "0x9999abcd" not in str(excinfo.value)
    # Epoch refusals censor the shown value.
    dirty = _sample_exports()
    dirty["transport"]["cycles"][0]["epoch"] = "0x1234"
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "0x1234" not in str(excinfo.value)
    # Retention-profile refusals censor the found values.
    dirty = _sample_exports()
    dirty["transport"]["cycles"][1]["retained_seconds"] = \
        "key=sekret"
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "retention profile" in str(excinfo.value)
    assert "sekret" not in str(excinfo.value)
    # Previously bare comparisons across both verdicts
    # render no raw value either: pytest's operand
    # explanation is gone with the boolean shape, and
    # each static message names only its section.
    caller = owned_caller(packaged_profile())
    export_cases = (
        ("schema", "0xdeadbeef", "export schema is not"),
        ("pages", "0x4", "export pages disagree"),
        ("state_claim", "key=sekret", "export state claim"),
    )
    for field, poison, fragment in export_cases:
        dirty = _sample_exports()
        dirty[field] = poison
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
        assert fragment in str(excinfo.value)
        assert poison not in str(excinfo.value)
    transport_cases = (
        ("status", "key=sekret", "transport status is not"),
        ("semantics", "0xdeadbeef", "transport semantics"),
        ("module_sha256", "0x" + "ab" * 31,
         "transport module digest does not match"),
    )
    for field, poison, fragment in transport_cases:
        dirty = _sample_exports()
        dirty["transport"][field] = poison
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
        assert fragment in str(excinfo.value)
        assert poison not in str(excinfo.value)
    dirty = _sample_exports()
    dirty["transport"]["cycles"][0]["counts"][
        "shared_entry"] = "0x1"
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "cycle counts are not the pinned" in str(excinfo.value)
    assert "0x1" not in str(excinfo.value)
    second_cases = (
        ("cleanup", "0xdeadbeef", "per-CPU cleanup is not"),
        ("native_rows", "0x2", "per-CPU native-row count"),
    )
    for field, poison, fragment in second_cases:
        dirty = _sample_exports()
        dirty["per_cpu"][field] = poison
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
        assert fragment in str(excinfo.value)
        assert poison not in str(excinfo.value)
    dirty = _sample_exports()
    dirty["per_cpu"]["sums"] = {"@journal_req": "0x2",
                                "@journal_res": "2"}
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "per-CPU sums are not the pinned" in str(excinfo.value)
    assert "0x2" not in str(excinfo.value)
    worker_cycle = {"epoch": "101", "retained_seconds": "0"}
    worker_cases = (
        ("status", "0x1", "receipt status is not PASS"),
        ("pages", "key=sekret", "receipt pages disagree"),
        ("cleanup", "0xdeadbeef", "receipt cleanup is not"),
    )
    for field, poison, fragment in worker_cases:
        receipt = _sample_worker_receipt()
        receipt[field] = poison
        with pytest.raises(AssertionError) as excinfo:
            verify_worker_receipt(receipt, worker_cycle, 4,
                                  caller)
        assert fragment in str(excinfo.value)
        assert poison not in str(excinfo.value)
    receipt = _sample_worker_receipt()
    receipt["rows"][0][0] = "0xshared"
    with pytest.raises(AssertionError) as excinfo:
        verify_worker_receipt(receipt, worker_cycle, 4,
                              caller)
    assert "direction is not admitted" in str(excinfo.value)
    assert "0xshared" not in str(excinfo.value)
    receipt = _sample_worker_receipt()
    receipt["rows"][1][2] = "0x0"
    with pytest.raises(AssertionError) as excinfo:
        verify_worker_receipt(receipt, worker_cycle, 4,
                              caller)
    assert "result is not exact integer zero" in \
        str(excinfo.value)
    assert "0x0" not in str(excinfo.value)
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7


def test_offline_nested_evidence_refusals_name_their_section():
    """Every malformed nested shape refuses NAMED — never bare.

    The final systematic sweep: `transport.cycles`
    must be a list (None/dict/str refuse naming the
    field), every cycle must be an object, the cycle
    count rule carries its message (no empty
    AssertionError), `per_cpu.tracer_stdout` must be
    text (None/number refuse in the shared parser so
    host+guest agree), and every other field access in
    the verdicts guards its shape (null export,
    receipt, or cycle; garbage tracer lines; obscene
    bucket ids) — no bare TypeError/KeyError/
    AttributeError and no empty message escapes.
    Clean exports and receipts still verify.
    """
    expected = _sample_digests()
    tracer = _tracer_lock_version()

    def refuses_naming(mutate, fragment):
        dirty = _sample_exports()
        mutate(dirty)
        with pytest.raises((AssertionError, ValueError)) as excinfo:
            verify_exports(dirty, 4, tracer, expected)
        assert str(excinfo.value), "refusal must carry a message"
        assert fragment in str(excinfo.value), str(excinfo.value)

    # The reported shapes: null/wrong-type cycles and
    # null/wrong-type tracer output.
    refuses_naming(
        lambda dirty: dirty["transport"].update(cycles=None),
        "transport cycles field is not a list")
    refuses_naming(
        lambda dirty: dirty["transport"].update(cycles={}),
        "transport cycles field is not a list")
    refuses_naming(
        lambda dirty: dirty["transport"].update(cycles="abcd"),
        "transport cycles field is not a list")
    refuses_naming(
        lambda dirty: dirty["transport"].update(cycles=[None]),
        "transport cycle count is not an even number")
    refuses_naming(
        lambda dirty: dirty["per_cpu"].update(tracer_stdout=None),
        "per-CPU tracer output is not text")
    refuses_naming(
        lambda dirty: dirty["per_cpu"].update(tracer_stdout=7),
        "per-CPU tracer output is not text")
    # Null cycle entries (the count passes, the entry
    # guard fires) and garbage tracer lines refuse
    # naming their section too.
    refuses_naming(
        lambda dirty: dirty["transport"].update(
            cycles=[None] * 6),
        "a transport cycle is not an object")
    refuses_naming(
        lambda dirty: dirty["per_cpu"].update(
            tracer_stdout="not json\n"),
        "invalid tracer document")
    refuses_naming(
        lambda dirty: dirty["per_cpu"].update(tracer_stdout=""),
        "incomplete per-CPU counts")
    # Obscene bucket ids refuse NAMED on both sides of
    # the per-CPU comparison (host reparse AND exported
    # counts) instead of escaping from unbounded int().
    refuses_naming(
        lambda dirty: dirty["per_cpu"].update(
            tracer_stdout=dirty["per_cpu"]["tracer_stdout"].replace(
                '"0":', '"%s":' % ("9" * 5000), 1)),
        "invalid per-CPU bucket")
    refuses_naming(
        lambda dirty: dirty["per_cpu"]["counts"][
            "@journal_req"].update({"9" * 5000: 1}),
        "malformed bucket")
    # Null/shapeless verdict inputs refuse NAMED.
    for shapeless in (None, 7, "export", [1], [{"a": 1}]):
        with pytest.raises((AssertionError, ValueError)) as excinfo:
            verify_exports(shapeless, 4, tracer, expected)
        assert "journal export is not an object" in str(excinfo.value)
    caller = owned_caller(packaged_profile())
    cycle = {"epoch": "101", "retained_seconds": "0"}
    for shapeless in (None, 7, "receipt", [1]):
        with pytest.raises((AssertionError, ValueError)) as excinfo:
            verify_worker_receipt(shapeless, cycle, 4, caller)
        assert "worker receipt is not an object" in \
            str(excinfo.value)
    for shapeless in (None, 7, "cycle", [1]):
        with pytest.raises((AssertionError, ValueError)) as excinfo:
            verify_worker_receipt(
                _sample_worker_receipt(), shapeless, 4, caller)
        assert "cycle entry is not an object" in str(excinfo.value)
    # The shared parser refuses non-text identically
    # when called directly (host+guest agreement).
    for shapeless in (None, 7, b"bytes", ["x"]):
        with pytest.raises(ValueError,
                           match="tracer output is not text"):
            journal_guest.parse_per_cpu(shapeless)
    # Clean positives: the sweep refuses nothing valid.
    assert len(verify_exports(_sample_exports(), 4, tracer,
                              expected)) == 7
    native = verify_worker_receipt(
        _sample_worker_receipt(), cycle, 4, caller)
    assert native == [("shared", "4", 0), ("private", "4", 0)]


def test_offline_export_verdict_pins_requested_retention():
    """The six cycles match the requested retention profile.

    Order-sensitive `["0", "1", "0", "1", "0", "1"]`
    (`EXPECTED_TRANSPORT_RETENTION`, derived from the
    owned transport contract for the gate's `--cycles 3
    --retain-seconds 1` request): all-zero retention
    refuses even with agreeing worker receipts, a
    swapped pair refuses, and missing/extra/non-string
    retention refuses. The exact profile verifies to
    seven epochs.
    """
    expected = _sample_digests()
    assert [cycle["retained_seconds"] for cycle in
            _sample_exports()["transport"]["cycles"]] == \
        ["0", "1", "0", "1", "0", "1"]
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    # All-zero retention refuses (the reported shape).
    dirty = _sample_exports()
    for cycle in dirty["transport"]["cycles"]:
        cycle["retained_seconds"] = "0"
    with pytest.raises(AssertionError,
                       match="retention profile"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # A swapped immediate/retained pair refuses (ordered).
    dirty = _sample_exports()
    dirty["transport"]["cycles"][0]["retained_seconds"] = "1"
    dirty["transport"]["cycles"][1]["retained_seconds"] = "0"
    with pytest.raises(AssertionError,
                       match="retention profile"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # Missing retention refuses NAMED at the
    # per-cycle required-key check (before the
    # profile comparison runs); extra and
    # non-string retention refuse at the profile.
    dirty = _sample_exports()
    del dirty["transport"]["cycles"][3]["retained_seconds"]
    with pytest.raises(AssertionError,
                       match="missing required key"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["transport"]["cycles"][0]["retained_seconds"] = 0
    with pytest.raises(AssertionError,
                       match="retention profile"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    extra = dict(dirty["transport"]["cycles"][0])
    extra["epoch"] = "200"
    dirty["transport"]["cycles"].append(extra)
    dirty["transport"]["cycles"].append(
        dict(extra, epoch="201"))
    with pytest.raises(AssertionError,
                       match="retention profile"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_epoch_uniqueness_refusals_name_check_and_position():
    """Duplicate-epoch and epoch-mismatch refusals are NAMED.

    A repeated cycle epoch, a per-CPU epoch repeating a
    cycle epoch, and a receipt/cycle epoch mismatch each
    refuse with a static message naming the check plus the
    offending position structurally (cycle index, epoch
    slot) — never the guest value, and never an empty
    AssertionError to a plain-script caller. Clean verdicts
    still pass.
    """
    expected = _sample_digests()
    # In-process the named refusal is present (pytest's own
    # rewriting appends its operand explanation here — the
    # exact-message pin below runs without rewriting).
    dirty = _sample_exports()
    dirty["transport"]["cycles"][1]["epoch"] = "100"
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "transport cycle 1 repeats an earlier cycle epoch" in \
        str(excinfo.value)
    dirty = _sample_exports()
    dirty["per_cpu"]["epoch"] = "100"
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "per-CPU epoch repeats a transport cycle epoch" in \
        str(excinfo.value)
    caller = owned_caller(packaged_profile())
    with pytest.raises(AssertionError) as excinfo:
        verify_worker_receipt(
            _sample_worker_receipt(),
            {"epoch": "102", "retained_seconds": "0"}, 4, caller)
    assert "fetched worker receipt epoch disagrees with its " \
        "cycle epoch" in str(excinfo.value)
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    # Plain-script exactness: without pytest's rewriting the
    # three messages are EXACTLY these (never empty).
    probe = (
        "import test_journal as j\n"
        "out = []\n"
        "e = j._sample_exports()\n"
        'e["transport"]["cycles"][1]["epoch"] = "100"\n'
        "try:\n"
        "    j.verify_exports(e, 4, j._tracer_lock_version(),\n"
        "                     j._sample_digests())\n"
        "except AssertionError as x:\n"
        "    out.append(str(x))\n"
        "e = j._sample_exports()\n"
        'e["per_cpu"]["epoch"] = "100"\n'
        "try:\n"
        "    j.verify_exports(e, 4, j._tracer_lock_version(),\n"
        "                     j._sample_digests())\n"
        "except AssertionError as x:\n"
        "    out.append(str(x))\n"
        "try:\n"
        "    j.verify_worker_receipt(j._sample_worker_receipt(),\n"
        '        {"epoch": "102", "retained_seconds": "0"}, 4,\n'
        "        j.owned_caller(j.packaged_profile()))\n"
        "except AssertionError as x:\n"
        "    out.append(str(x))\n"
        'print("\\n".join(out))\n')
    proc = run_child_python(
        ["-B", "-c", probe],
        timeout=120, cwd=REPO,
        overrides={
            "PYTHONPATH": os.pathsep.join(
                (os.path.join(REPO, "tests", "vm"),
                 os.path.join(REPO, "tests", "confidential"))),
            "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 0, proc.stderr[-500:]
    assert proc.stdout.splitlines() == [
        "transport cycle 1 repeats an earlier cycle epoch",
        "per-CPU epoch repeats a transport cycle epoch",
        "fetched worker receipt epoch disagrees with its cycle epoch",
    ]


def test_offline_verifier_asserts_all_carry_messages():
    """EVERY assert in the verifier functions carries a message.

    Mechanical closure of the empty-message audit gap: a
    bare `assert x` raises an empty AssertionError outside
    pytest's rewriting, and operand safety (token-free
    rendering) never exempts an assert from its message.
    This leg parses the gate module plus the shared guest
    parser and fails on any messageless assert inside the
    named verifier functions.
    """
    import ast

    gate = os.path.join(REPO, "tests", "vm", "test_journal.py")
    guest = os.path.join(REPO, "tests", "vm", "journal_guest.py")
    verifiers = {
        "test_journal.py": {
            "_refuse_concrete_state",
            "_refuse_concrete_state_tree",
            "_canonical_exported_counts",
            "_require_canonical_epoch",
            "verify_exports",
            "verify_worker_receipt",
            "_parse_export_json",
            "fetch_guest_receipt",
            "fetch_transport_bytes",
            "_unique_json_object",
            "_raw_export_release_digest",
        },
        "journal_guest.py": {"parse_per_cpu"},
    }
    bare = []
    for path, names in ((gate, verifiers["test_journal.py"]),
                        (guest, verifiers["journal_guest.py"])):
        with open(path, encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and \
                    node.name in names:
                for child in ast.walk(node):
                    if isinstance(child, ast.Assert) and \
                            child.msg is None:
                        bare.append("%s:%d:%s" % (
                            os.path.basename(path), child.lineno,
                            node.name))
    assert not bare, \
        "messageless asserts in verifier functions: %s" % ",".join(bare)


def test_offline_export_verdict_requires_closed_shape_and_marker():
    """Missing keys refuse named; test_only pins exactly True.

    Every required top-level key (the exact set the
    collector emits) refuses NAMED when deleted — no
    `KeyError` escapes — `test_only` accepts only the
    exact `True` singleton (`1`/`"true"`/None refuse),
    and `kernel_release` must be present and nonempty.
    Clean exports still verify to seven epochs.
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    for key in sorted(EXPORT_TOP_LEVEL_KEYS):
        dirty = _sample_exports()
        del dirty[key]
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
        assert "missing required top-level key" in \
            str(excinfo.value)
        assert key in str(excinfo.value)
    for bad in (False, None, 0, 1, "true", "True", 1.0, [], {}):
        dirty = _sample_exports()
        dirty["test_only"] = bad
        with pytest.raises(AssertionError,
                           match="test_only marker is not exactly true"):
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
    # The marker refusal names the marker without
    # rendering the guest value (boolean shape).
    dirty = _sample_exports()
    dirty["test_only"] = "0x1"
    with pytest.raises(AssertionError) as excinfo:
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    assert "0x1" not in str(excinfo.value)
    for bad in ("", None, 0, False, [], {}):
        dirty = _sample_exports()
        dirty["kernel_release"] = bad
        with pytest.raises(AssertionError,
                           match="kernel_release is missing or empty"):
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)


def test_offline_export_verdict_requires_nested_keys():
    """Every required nested key refuses NAMED when deleted.

    The O3 required-key discipline extends INTO the
    nested sections: each required per-CPU key (the
    exact set `run_per_cpu_pass` emits), each
    required per-cycle key (the exact set the owned
    transport appends), and each required worker
    receipt key (the exact set the owned worker
    saves) refuses with its NAME in the message —
    no `KeyError` escapes either verdict (the
    `pytest.raises(AssertionError)` shape proves
    it: a `KeyError` would fail the leg). Clean
    exports still verify to seven epochs.
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    for key in sorted(PER_CPU_REQUIRED_KEYS):
        dirty = _sample_exports()
        del dirty["per_cpu"][key]
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
        assert "missing required key" in str(excinfo.value)
        assert key in str(excinfo.value)
    for key in sorted(TRANSPORT_CYCLE_REQUIRED_KEYS):
        dirty = _sample_exports()
        del dirty["transport"]["cycles"][2][key]
        with pytest.raises(AssertionError) as excinfo:
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)
        assert "missing required key" in str(excinfo.value)
        assert key in str(excinfo.value)
    caller = owned_caller(packaged_profile())
    cycle = {"epoch": "101", "retained_seconds": "0"}
    for key in sorted(WORKER_RECEIPT_REQUIRED_KEYS):
        receipt = _sample_worker_receipt()
        del receipt[key]
        with pytest.raises(AssertionError) as excinfo:
            verify_worker_receipt(receipt, cycle, 4, caller)
        assert "missing required key" in str(excinfo.value)
        assert key in str(excinfo.value)
    # A short cycle refuses TYPED at the worker
    # verdict too (never `KeyError`): a missing
    # epoch fails the canonical helper, a missing
    # retention fails the retention equality.
    with pytest.raises(AssertionError):
        verify_worker_receipt(_sample_worker_receipt(),
                              {"retained_seconds": "0"}, 4,
                              caller)
    with pytest.raises(AssertionError):
        verify_worker_receipt(_sample_worker_receipt(),
                              {"epoch": "101"}, 4, caller)


def test_offline_export_verdict_compares_percpu_counts_to_stream():
    """Exported per-CPU counts must equal the reparsed stream.

    The pinned sums plus the host reparse are not
    enough: a contradictory exported `counts` map
    (99 requests against a stream reporting 2)
    refuses NAMED, as do a foreign map, an
    aliased bucket, and an unshaped counts value —
    while the clean breakdown verifies. The
    counts/sums/stream triple cannot disagree in
    any direction: sums-vs-pins, reparse-vs-sums,
    and counts-vs-reparse each refuse.
    """
    expected = _sample_digests()
    assert len(verify_exports(_sample_exports(), 4,
                              _tracer_lock_version(),
                              expected)) == 7
    # The reported shape: exported counts
    # contradict the reparsed tracer stream.
    dirty = _sample_exports()
    dirty["per_cpu"]["counts"] = {"@journal_req": {"0": 99},
                                  "@journal_res": {"0": 0}}
    with pytest.raises(AssertionError,
                       match="counts disagree with the host "
                             "reparsed"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # Same totals, wrong breakdown: sums agree
    # with the stream, counts do not.
    dirty = _sample_exports()
    dirty["per_cpu"]["counts"] = {"@journal_req": {"0": 1,
                                                   "1": 1},
                                  "@journal_res": {"1": 2}}
    with pytest.raises(AssertionError,
                       match="counts disagree with the host "
                             "reparsed"):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    # A foreign map, an aliased bucket, and an
    # unshaped counts value each refuse.
    for counts in ({"@journal_req": {"0": 2},
                    "@journal_res": {"1": 2},
                    "@foreign": {"0": 1}},
                   {"@journal_req": {"0": 1, "00": 1},
                    "@journal_res": {"1": 2}},
                   {"@journal_req": {"0": 2},
                    "@journal_res": {"1": "2"}},
                   ["@journal_req", "@journal_res"]):
        dirty = _sample_exports()
        dirty["per_cpu"]["counts"] = counts
        with pytest.raises(AssertionError):
            verify_exports(dirty, 4, _tracer_lock_version(),
                           expected)


def test_offline_export_verdict_rejects_bad_percpu_binding():
    expected = _sample_digests()
    clean = _sample_exports()
    assert len(verify_exports(clean, 4, _tracer_lock_version(),
                              expected)) == 7
    dirty = _sample_exports()
    dirty["per_cpu"]["receipt"] = "cycle-0-0.json"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"]["receipt"] = "../transport.json"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["per_cpu"]["receipt"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    dirty["per_cpu"]["pages"] = "8"
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)
    dirty = _sample_exports()
    del dirty["per_cpu"]["pages"]
    with pytest.raises(AssertionError):
        verify_exports(dirty, 4, _tracer_lock_version(), expected)


def test_offline_export_verdict_rejects_noncanonical_epochs():
    expected = _sample_digests()
    bad_epochs = ("not-an-epoch", "", "0", "00", "01", "+1", " 1",
                  "1 ", "1.0", "0x1", "²", str(2**64), "9" * 21,
                  "0" * 5000 + "1", 101, None)
    for bad in bad_epochs:
        dirty = _sample_exports()
        dirty["transport"]["cycles"][0]["epoch"] = bad
        with pytest.raises(AssertionError):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)
        dirty = _sample_exports()
        dirty["per_cpu"]["epoch"] = bad
        with pytest.raises(AssertionError):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)
    good = _sample_exports()
    good["transport"]["cycles"][0]["epoch"] = str(2**64 - 1)
    good["per_cpu"]["epoch"] = "1"
    assert len(verify_exports(good, 4, _tracer_lock_version(),
                              expected)) == 7


def test_offline_per_cpu_parse_refuses_aliased_buckets():
    expected = _sample_digests()
    clean = _sample_exports()
    assert len(verify_exports(clean, 4, _tracer_lock_version(),
                              expected)) == 7
    for stdout in (
            # "0" and "00" alias to one bucket: the later value
            # must not silently overwrite the earlier count.
            '{"type":"map","data":{"@journal_req":{"0":99,"00":2}}}\n'
            '{"type":"map","data":{"@journal_res":{"0":2}}}\n',
            # Repeated literal keys refuse during the JSON
            # parse itself, before any bucket check runs.
            '{"type":"map","data":{"@journal_req":{"0":99,"0":2}}}\n'
            '{"type":"map","data":{"@journal_res":{"0":2}}}\n',
            # Non-canonical decimal spellings refuse.
            '{"type":"map","data":{"@journal_req":{"01":2}}}\n'
            '{"type":"map","data":{"@journal_res":{"0":2}}}\n',
            # Non-ASCII digits are not decimal CPU ids.
            '{"type":"map","data":{"@journal_req":{"²":2}}}\n'
            '{"type":"map","data":{"@journal_res":{"0":2}}}\n'):
        dirty = _sample_exports()
        dirty["per_cpu"]["tracer_stdout"] = stdout
        with pytest.raises(ValueError):
            verify_exports(dirty, 4, _tracer_lock_version(), expected)


def _sample_worker_receipt(pages=4, epoch="101", retained="0"):
    return {"epoch": epoch, "pages": str(pages),
            "rows": [["shared", str(pages), 0],
                     ["private", str(pages), 0]],
            "cleanup": "unloaded", "retained_seconds": retained,
            "status": "PASS", "start_ns": "1000",
            "end_ns": "2000"}


def test_offline_worker_receipt_verdict_pins_exact_sequences():
    caller = owned_caller(packaged_profile())
    cycle = {"epoch": "101", "retained_seconds": "0"}
    native = verify_worker_receipt(
        _sample_worker_receipt(), cycle, 4, caller)
    assert native == [("shared", "4", 0), ("private", "4", 0)]
    bad_rows = _sample_worker_receipt()
    bad_rows["rows"][1][2] = 1
    with pytest.raises(AssertionError):
        verify_worker_receipt(bad_rows, cycle, 4, caller)
    swapped = _sample_worker_receipt()
    swapped["rows"] = [swapped["rows"][1], swapped["rows"][0]]
    with pytest.raises(AssertionError):
        verify_worker_receipt(swapped, cycle, 4, caller)
    short = _sample_worker_receipt()
    short["rows"] = short["rows"][:1]
    with pytest.raises(AssertionError):
        verify_worker_receipt(short, cycle, 4, caller)
    for field, value in (("status", "FAIL"),
                         ("cleanup", "quarantined_reboot_required"),
                         ("epoch", "102"), ("pages", "8"),
                         ("retained_seconds", "1")):
        dirty = _sample_worker_receipt()
        dirty[field] = value
        with pytest.raises(AssertionError):
            verify_worker_receipt(dirty, cycle, 4, caller)
    extra = _sample_worker_receipt()
    extra["foreign"] = "field"
    with pytest.raises(AssertionError):
        verify_worker_receipt(extra, cycle, 4, caller)


def test_offline_worker_receipt_strict_rows_and_pinned_caller(
        monkeypatch):
    caller = owned_caller(packaged_profile())
    cycle = {"epoch": "101", "retained_seconds": "0"}
    # Non-integer results refuse: bool/float/str/None are not 0.
    for bad_result in (False, True, 0.0, 1.0, "0", None):
        dirty = _sample_worker_receipt()
        dirty["rows"][0][2] = bad_result
        with pytest.raises(AssertionError):
            verify_worker_receipt(dirty, cycle, 4, caller)
    # Non-string or off-value pages refuse (the worker contract
    # carries pages as the exact decimal string).
    for bad_pages in (4, 4.0, True, None):
        dirty = _sample_worker_receipt()
        dirty["rows"][1][1] = bad_pages
        with pytest.raises(AssertionError):
            verify_worker_receipt(dirty, cycle, 4, caller)
    # Unknown directions refuse (closed shared/private set).
    for bad_direction in ("sideways", "", None, 0, "SHARED"):
        dirty = _sample_worker_receipt()
        dirty["rows"][0][0] = bad_direction
        with pytest.raises(AssertionError):
            verify_worker_receipt(dirty, cycle, 4, caller)
    # Wrong row shapes refuse: tuples, short/long rows, and
    # short/long row lists are not the pinned sequence.
    good_row = ["shared", "4", 0]
    for bad_rows in ((good_row, ["private", "4", 0]),
                     [("shared", "4", 0), ["private", "4", 0]],
                     [["shared", "4"], ["private", "4", 0]],
                     [["shared", "4", 0, 0], ["private", "4", 0]],
                     [["shared", "4", 0]],
                     [["shared", "4", 0], ["private", "4", 0],
                      ["shared", "4", 0]],
                     "shared/private",
                     {"shared": 0}):
        dirty = _sample_worker_receipt()
        dirty["rows"] = bad_rows
        with pytest.raises(AssertionError):
            verify_worker_receipt(dirty, cycle, 4, caller)
    # Unattributed caller labels refuse — including labels
    # observed nowhere and the profile's second owned label,
    # which is admitted but is not the gate's single pinned
    # attributed label.
    for bad_caller in ("no_observed_caller", "owned", "",
                       "mv_restore [memveil_region_oracle]"):
        with pytest.raises(AssertionError):
            verify_worker_receipt(_sample_worker_receipt(), cycle, 4,
                                  bad_caller)
    verify_worker_receipt(_sample_worker_receipt(), cycle, 4, caller)
    # Multi-owned-caller profiles refuse: a synthetic doc
    # admitting two owned callers trips the pinned-pair guard
    # both directly and through the receipt verifier.
    synthetic = {"caller_labels": {"alpha": "owned", "beta": "owned"}}
    with pytest.raises(AssertionError):
        owned_caller(synthetic)
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "packaged_profile", lambda: synthetic)
    with pytest.raises(AssertionError):
        verify_worker_receipt(_sample_worker_receipt(), cycle, 4,
                              caller)


def test_offline_worker_receipt_rejects_noncanonical_epochs():
    caller = owned_caller(packaged_profile())
    for bad in ("not-an-epoch", "", "0", "00", "01", "+1",
                str(2**64), "9" * 21, 101, None):
        receipt = _sample_worker_receipt(epoch=bad)
        cycle = {"epoch": bad, "retained_seconds": "0"}
        with pytest.raises(AssertionError):
            verify_worker_receipt(receipt, cycle, 4, caller)
    receipt = _sample_worker_receipt(epoch=str(2**64 - 1))
    cycle = {"epoch": str(2**64 - 1), "retained_seconds": "0"}
    verify_worker_receipt(receipt, cycle, 4, caller)


def test_offline_worker_receipt_rejects_bad_intervals():
    caller = owned_caller(packaged_profile())
    cycle = {"epoch": "101", "retained_seconds": "0"}
    for field, bad in (("start_ns", "x"), ("start_ns", "01"),
                       ("start_ns", str(2**64)),
                       ("start_ns", 1000), ("start_ns", None),
                       ("end_ns", "x"), ("end_ns", "01"),
                       ("end_ns", str(2**64)),
                       ("end_ns", 2000), ("end_ns", None)):
        receipt = _sample_worker_receipt()
        receipt[field] = bad
        with pytest.raises(AssertionError):
            verify_worker_receipt(receipt, cycle, 4, caller)
    swapped = _sample_worker_receipt()
    swapped["start_ns"], swapped["end_ns"] = "2000", "1000"
    with pytest.raises(AssertionError):
        verify_worker_receipt(swapped, cycle, 4, caller)
    verify_worker_receipt(_sample_worker_receipt(), cycle, 4,
                          caller)


def test_offline_per_cpu_receipt_pins_zero_retention():
    """The seventh (per-CPU) receipt pins zero retention.

    The guest runs the per-CPU worker with
    `--retain-seconds 0`, and the live leg verifies the
    fetched seventh receipt through
    `verify_worker_receipt` against a synthetic
    `PER_CPU_RETAINED_SECONDS` cycle: zero verifies, any
    other (or missing) retention refuses, exactly like
    the six transport cycles.
    """
    caller = owned_caller(packaged_profile())
    assert PER_CPU_RETAINED_SECONDS == "0"
    cycle = {"epoch": "999",
             "retained_seconds": PER_CPU_RETAINED_SECONDS}
    verify_worker_receipt(
        _sample_worker_receipt(pages=4, epoch="999",
                               retained="0"),
        cycle, 4, caller)
    for bad in ("1", "2", "", "0 "):
        receipt = _sample_worker_receipt(pages=4, epoch="999",
                                         retained=bad)
        with pytest.raises(AssertionError):
            verify_worker_receipt(receipt, cycle, 4, caller)
    receipt = _sample_worker_receipt(pages=4, epoch="999",
                                     retained="0")
    del receipt["retained_seconds"]
    with pytest.raises(AssertionError):
        verify_worker_receipt(receipt, cycle, 4, caller)


def test_offline_receipt_fetch_validates_name_and_digest(monkeypatch):
    import types

    calls = []

    def fake_run_ssh_bytes(lease, remote_argv, timeout=120):
        calls.append(remote_argv)
        body = json.dumps(_sample_worker_receipt()).encode("utf-8")
        return types.SimpleNamespace(returncode=0, stdout=body,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        fake_run_ssh_bytes)
    lease = ("tester", "harness.example", "2244")
    for bad in ("../transport.json", "/abs/cycle-0-0.json",
                "cycle-0-0.json;rm", "cycle-0-9.json", "transport.json",
                "", "cycle.json"):
        with pytest.raises(ValueError,
                           match="refusing unexpected guest receipt name"):
            fetch_guest_receipt(lease, "/tmp/gate", bad, "ab" * 32)
    # Non-string names refuse NAMED the same way — never a
    # bare `TypeError` from the match — and before any SSH.
    for bad in (None, 0, 1.5, True, ["cycle-0-0.json"],
                {"name": "cycle-0-0.json"}):
        with pytest.raises(ValueError,
                           match="refusing unexpected guest receipt name"):
            fetch_guest_receipt(lease, "/tmp/gate", bad, "ab" * 32)
    assert calls == [], "bad receipt names must refuse before any SSH"
    body = json.dumps(_sample_worker_receipt()).encode("utf-8")
    want = hashlib.sha256(body).hexdigest()
    receipt = fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                                  want)
    assert receipt["rows"] == [["shared", "4", 0],
                               ["private", "4", 0]]
    assert calls == [["sudo", "-n", "cat",
                      "/tmp/gate/out/cycle-0-0.json"]]
    seventh = fetch_guest_receipt(lease, "/tmp/gate",
                                  "percpu-cycle.json", want)
    assert seventh["rows"] == [["shared", "4", 0],
                               ["private", "4", 0]]
    assert calls[-1] == ["sudo", "-n", "cat",
                         "/tmp/gate/out/percpu-cycle.json"]
    with pytest.raises(AssertionError):
        fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                            "ff" * 32)

    def failing_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=1, stdout=b"",
                                     stderr=b"denied")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        failing_run_ssh_bytes)
    with pytest.raises(AssertionError):
        fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                            want)

    def oversized_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0,
                                     stdout=b"x" * 65537, stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        oversized_run_ssh_bytes)
    with pytest.raises(AssertionError):
        fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                            want)


def test_offline_receipt_fetch_hashes_raw_bytes(monkeypatch):
    import types

    lf_body = (json.dumps(_sample_worker_receipt()) + "\n").encode(
        "utf-8")
    crlf_body = (json.dumps(_sample_worker_receipt()) + "\r\n").encode(
        "utf-8")
    want_lf = hashlib.sha256(lf_body).hexdigest()
    lease = ("tester", "harness.example", "2244")

    def crlf_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0, stdout=crlf_body,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        crlf_run_ssh_bytes)
    with pytest.raises(AssertionError, match="differs on guest"):
        fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                            want_lf)
    with pytest.raises(AssertionError, match="differs on guest"):
        fetch_guest_receipt(lease, "/tmp/gate", "percpu-cycle.json",
                            want_lf)

    def lf_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0, stdout=lf_body,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        lf_run_ssh_bytes)
    receipt = fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                                  want_lf)
    assert receipt["rows"] == [["shared", "4", 0],
                               ["private", "4", 0]]


def test_offline_receipt_fetch_binds_digest_before_scrubbing(
        monkeypatch):
    """The bytes path verifies raw bytes, never scrubbed ones.

    A receipt carrying a forbidden-looking token (here a
    `key=` pair in a guest-measured string field) still
    verifies when its digest matches — the digest binds
    the raw fetched bytes BEFORE scrubbing — and the
    parsed content keeps its exact bytes. (Shape
    validation of the parsed receipt is the separate
    worker-receipt verdict's job, not the fetch's.)
    """
    import types

    body = dict(_sample_worker_receipt())
    body["tracer_note"] = "key=sensor-reading/10.0.3.2"
    raw = json.dumps(body, sort_keys=True).encode("utf-8")
    assert censor(raw.decode("utf-8")) != raw.decode("utf-8"), \
        "the regression body must carry a forbidden-looking token"
    want = hashlib.sha256(raw).hexdigest()
    seen = []

    def token_run_ssh_bytes(lease, remote_argv, timeout=120):
        proc = types.SimpleNamespace(returncode=0, stdout=raw,
                                     stderr=b"")
        seen.append(proc)
        return proc

    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        token_run_ssh_bytes)
    receipt = fetch_guest_receipt(("tester", "harness.example", "2244"),
                                  "/tmp/gate", "cycle-0-0.json", want)
    assert receipt["tracer_note"] == "key=sensor-reading/10.0.3.2"
    assert receipt["rows"] == [["shared", "4", 0],
                               ["private", "4", 0]]
    assert seen[0].stdout != raw, \
        "the held proc must be scrubbed even as the fetch binds raw"


def test_offline_transport_fetch_verifies_digest(monkeypatch):
    import types

    calls = []
    body = json.dumps(_sample_exports()["transport"]).encode("utf-8")
    want = hashlib.sha256(body).hexdigest()

    def fake_run_ssh_bytes(lease, remote_argv, timeout=120):
        calls.append(remote_argv)
        return types.SimpleNamespace(returncode=0, stdout=body,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        fake_run_ssh_bytes)
    lease = ("tester", "harness.example", "2244")
    fetched = fetch_transport_bytes(lease, "/tmp/gate", want)
    assert fetched == _sample_exports()["transport"]
    assert calls == [["sudo", "-n", "cat",
                      "/tmp/gate/out/transport.json"]]
    with pytest.raises(AssertionError):
        fetch_transport_bytes(lease, "/tmp/gate", "ff" * 32)

    def failing_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=1, stdout=b"",
                                     stderr=b"denied")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        failing_run_ssh_bytes)
    with pytest.raises(AssertionError):
        fetch_transport_bytes(lease, "/tmp/gate", want)

    def oversized_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0,
                                     stdout=b"x" * 1048577,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        oversized_run_ssh_bytes)
    with pytest.raises(AssertionError):
        fetch_transport_bytes(lease, "/tmp/gate", want)


def test_offline_transport_fetch_hashes_raw_bytes(monkeypatch):
    import types

    lf_body = (json.dumps(_sample_exports()["transport"]) + "\n").encode(
        "utf-8")
    crlf_body = (json.dumps(
        _sample_exports()["transport"]) + "\r\n").encode("utf-8")
    want_lf = hashlib.sha256(lf_body).hexdigest()
    lease = ("tester", "harness.example", "2244")

    def crlf_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0, stdout=crlf_body,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        crlf_run_ssh_bytes)
    with pytest.raises(AssertionError, match="differs on guest"):
        fetch_transport_bytes(lease, "/tmp/gate", want_lf)

    def lf_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0, stdout=lf_body,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        lf_run_ssh_bytes)
    fetched = fetch_transport_bytes(lease, "/tmp/gate", want_lf)
    assert fetched == _sample_exports()["transport"]


def test_offline_fetched_receipts_reject_duplicate_keys(monkeypatch):
    """Conflicting fetched evidence refuses instead of collapsing.

    A worker receipt carrying two `cleanup` outcomes — or a
    transport body with a repeated key at the top level or in
    a nested cycle map — refuses with a duplicate-key error
    even though its digest verifies; clean receipts still
    parse.
    """
    import types

    bodies = {}

    def scripted_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0,
                                     stdout=bodies[remote_argv[-1]],
                                     stderr=b"")

    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        scripted_run_ssh_bytes)
    lease = ("tester", "harness.example", "2244")
    cycle = _sample_exports()["transport"]["cycles"][0]
    clean = json.dumps(
        _sample_worker_receipt(epoch=cycle["epoch"])).encode("utf-8")
    bodies["/tmp/gate/out/cycle-0-0.json"] = clean
    receipt = fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                                  hashlib.sha256(clean).hexdigest())
    assert receipt["cleanup"] == "unloaded"
    conflicted = clean.replace(
        b'"cleanup":',
        b'"cleanup": "quarantined_reboot_required", "cleanup":', 1)
    assert conflicted != clean
    bodies["/tmp/gate/out/cycle-0-0.json"] = conflicted
    with pytest.raises(ValueError, match="duplicate JSON key"):
        fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                            hashlib.sha256(conflicted).hexdigest())
    transport = json.dumps(
        _sample_exports()["transport"]).encode("utf-8")
    bodies["/tmp/gate/out/transport.json"] = transport
    fetched = fetch_transport_bytes(
        lease, "/tmp/gate", hashlib.sha256(transport).hexdigest())
    assert fetched["status"] == "PASS"
    top_dup = transport.replace(
        b'"status": "PASS"', b'"status": "FAIL", "status": "PASS"', 1)
    assert top_dup != transport
    bodies["/tmp/gate/out/transport.json"] = top_dup
    with pytest.raises(ValueError, match="duplicate JSON key"):
        fetch_transport_bytes(
            lease, "/tmp/gate",
            hashlib.sha256(top_dup).hexdigest())
    nested_dup = transport.replace(
        b'"epoch": "100"', b'"epoch": "999", "epoch": "100"', 1)
    assert nested_dup != transport
    bodies["/tmp/gate/out/transport.json"] = nested_dup
    with pytest.raises(ValueError, match="duplicate JSON key"):
        fetch_transport_bytes(
            lease, "/tmp/gate",
            hashlib.sha256(nested_dup).hexdigest())


def test_offline_outer_export_rejects_duplicate_keys():
    """Conflicting outer-export evidence refuses; clean verifies.

    The outer `journal-gate.json` parse rejects repeated keys
    at the top level and nested (the conflicting-`cleanup`
    shape): a `quarantined_reboot_required` followed by
    `unloaded` must refuse, never collapse. Clean exports
    still parse and verify to seven epochs.
    """
    clean = json.dumps(_sample_exports())
    epochs = verify_exports(_parse_export_json(clean), 4,
                            _tracer_lock_version(), _sample_digests())
    assert len(epochs) == 7
    nested_dup = clean.replace(
        '"cleanup":',
        '"cleanup": "quarantined_reboot_required", "cleanup":', 1)
    assert nested_dup != clean
    with pytest.raises(ValueError, match="duplicate JSON key"):
        _parse_export_json(nested_dup)
    # The first `"pages"` in the dumped export is the
    # top-level one (transport/per_cpu pages come later).
    top_dup = clean.replace('"pages": ', '"pages": "9", "pages": ', 1)
    assert top_dup != clean
    with pytest.raises(ValueError, match="duplicate JSON key"):
        _parse_export_json(top_dup)


def test_offline_duplicate_key_errors_censor_pointer_keys(monkeypatch):
    """Duplicate-key diagnostics never print raw guest key bytes.

    Guest keys can be pointer-shaped: the diagnostic
    censors the offending key on every lane parse path
    (outer export, worker receipts, transport body —
    one shared hook, one censored shape). Benign keys
    still name themselves (no over-redaction).
    """
    import types

    raw = b'{"0x1234": 1, "0x1234": 2}'
    with pytest.raises(ValueError,
                       match="duplicate JSON key") as excinfo:
        _parse_export_json(raw.decode("utf-8"))
    assert "duplicate JSON key: [redacted]" in str(excinfo.value)
    assert "0x1234" not in str(excinfo.value)

    def pointer_run_ssh_bytes(lease, remote_argv, timeout=120):
        return types.SimpleNamespace(returncode=0, stdout=raw,
                                     stderr=b"")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh_bytes",
                        pointer_run_ssh_bytes)
    lease = ("tester", "harness.example", "2244")
    want = hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError,
                       match="duplicate JSON key") as excinfo:
        fetch_guest_receipt(lease, "/tmp/gate", "cycle-0-0.json",
                            want)
    assert "0x1234" not in str(excinfo.value)
    with pytest.raises(ValueError,
                       match="duplicate JSON key") as excinfo:
        fetch_transport_bytes(lease, "/tmp/gate", want)
    assert "0x1234" not in str(excinfo.value)
    with pytest.raises(ValueError,
                       match=r"duplicate JSON key: cleanup"):
        _parse_export_json('{"cleanup": 1, "cleanup": 2}')
    with pytest.raises(ValueError,
                       match=r"duplicate JSON key: \[redacted\]"):
        _parse_export_json('{"key": 1, "key": 2}')


def test_offline_symlinked_shipment_ships_bytes():
    import tarfile
    import hashlib

    with tempfile.TemporaryDirectory() as tmp:
        payload = os.path.join(tmp, "payload.bin")
        data = b"symlink-shipment-regression\x00\x01\x02" * 64
        Path(payload).write_bytes(data)
        link = os.path.join(tmp, "memveil")
        os.symlink(payload, link)
        resolved = _resolve_ship_path(link)
        assert os.path.isfile(resolved)
        assert not os.path.islink(resolved)
        bundle = os.path.join(tmp, "ship.tar.gz")
        with tarfile.open(bundle, "w:gz") as archive:
            archive.add(resolved, arcname="memveil")
        with tarfile.open(bundle, "r:gz") as archive:
            member = archive.getmember("memveil")
            assert member.type == tarfile.REGTYPE
            assert member.isreg()
            shipped = archive.extractfile(member).read()
        assert hashlib.sha256(shipped).hexdigest() == \
            hashlib.sha256(data).hexdigest()
        with pytest.raises(ValueError):
            _resolve_ship_path(os.path.join(tmp, "missing"))
        with pytest.raises(ValueError):
            _resolve_ship_path(tmp)


def test_offline_shipment_empty_checksum_is_a_named_failure(
        monkeypatch, tmp_path):
    """An unreadable checksum is a failed verification, not a crash.

    A zero-rc `sha256sum` reply with empty (or
    whitespace-only) stdout raises the SAME named
    digest-mismatch ValueError as a hash mismatch —
    never a bare IndexError. A matching checksum
    ships clean; a mismatched one raises the same
    named failure.
    """
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"checksum-failure-regression" * 64)
    want = hashlib.sha256(payload.read_bytes()).hexdigest()
    lease = ("tester", "harness.example", "2244")
    files = [("payload.bin", str(payload))]
    monkeypatch.setattr(
        subprocess, "run",
        lambda *args, **kwargs: CompletedProcess([], 0, "", ""))
    checksums = iter([])

    def scripted_run_ssh(lease, remote_argv, timeout=120):
        assert remote_argv[0] == "sha256sum"
        return CompletedProcess(remote_argv, 0, next(checksums), "")

    monkeypatch.setattr(module, "run_ssh", scripted_run_ssh)
    for stdout in ("", "   \n"):
        checksums = iter([stdout])
        with pytest.raises(ValueError, match="differs on guest"):
            ship_tree(lease, files, "/unused")
    checksums = iter(["%s  payload.bin\n" % ("00" * 32)])
    with pytest.raises(ValueError, match="differs on guest"):
        ship_tree(lease, files, "/unused")
    checksums = iter(["%s  payload.bin\n" % want])
    ship_tree(lease, files, "/unused")


def test_offline_flat_tree_guest_root_resolves():
    import importlib.util
    import shutil

    staged = (("journal_guest.py",
               os.path.join(REPO, "tests", "vm", "journal_guest.py")),
              ("owned_region.py",
               os.path.join(REPO, "tests", "confidential",
                            "owned_region.py")),
              ("kernels.lock.json",
               os.path.join(REPO, "tests", "vm", "kernels.lock.json")))
    with tempfile.TemporaryDirectory() as tmp:
        for name, src in staged:
            shutil.copy(src, os.path.join(tmp, name))
        spec = importlib.util.spec_from_file_location(
            "flat_journal_guest", os.path.join(tmp, "journal_guest.py"))
        flat = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(flat)
        stage = Path(tmp).resolve()
        assert flat.guest_root() == stage
        assert flat.owned_region_dir() == stage
        assert flat.shipped_lock_path() == stage / "kernels.lock.json"
        lock = json.loads(
            flat.shipped_lock_path().read_text(encoding="utf-8"))
        assert lock["tools"]["bpftrace"] == _tracer_lock_version()
        owned = flat.load_owned_region()
        assert callable(owned.parse_ledger)
        assert callable(owned.transport)
    assert journal_guest.guest_root() == Path(REPO).resolve()
    assert journal_guest.shipped_lock_path() == \
        Path(REPO).resolve() / "tests" / "vm" / "kernels.lock.json"


def test_offline_owned_region_flat_shipped_files_resolve():
    import importlib.util
    import shutil

    import owned_region as nested_owned

    staged = (("owned_region.py",
               os.path.join(REPO, "tests", "confidential",
                            "owned_region.py")),
              ("kernels.lock.json",
               os.path.join(REPO, "tests", "vm", "kernels.lock.json")),
              ("memveil_region_oracle.c",
               os.path.join(REPO, "tests", "kernel",
                            "memveil_region_oracle.c")))
    with tempfile.TemporaryDirectory() as tmp:
        stage_dir = os.path.join(tmp, "stage")
        os.mkdir(stage_dir)
        for name, src in staged:
            shutil.copy(src, os.path.join(stage_dir, name))
        # Planted decoys beside the flat stage, at the parent-tree
        # paths the unconstrained nested-first lookup preferred: a
        # bogus lock and a bogus oracle source that must NOT win.
        decoy_lock_dir = os.path.join(tmp, "vm")
        os.mkdir(decoy_lock_dir)
        Path(os.path.join(decoy_lock_dir, "kernels.lock.json")).write_text(
            '{"tools": {"bpftrace": "bogus-tracer"}}', encoding="utf-8")
        decoy_kernel_dir = os.path.join(tmp, "kernel")
        os.mkdir(decoy_kernel_dir)
        Path(os.path.join(decoy_kernel_dir,
                          "memveil_region_oracle.c")).write_text(
            "/* planted decoy: not the shipped oracle source */\n",
            encoding="utf-8")
        spec = importlib.util.spec_from_file_location(
            "flat_owned_region",
            os.path.join(stage_dir, "owned_region.py"))
        flat = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(flat)
        stage = Path(stage_dir).resolve()
        assert flat.shipped_file("vm", "kernels.lock.json") == \
            stage / "kernels.lock.json"
        assert flat.shipped_file("kernel", "memveil_region_oracle.c") == \
            stage / "memveil_region_oracle.c"
        lock = json.loads(flat.shipped_file(
            "vm", "kernels.lock.json").read_text(encoding="utf-8"))
        assert lock["tools"]["bpftrace"] == _tracer_lock_version()
        source = flat.shipped_file(
            "kernel", "memveil_region_oracle.c").read_text(
                encoding="utf-8")
        assert "planted decoy" not in source
    assert nested_owned.shipped_file("vm", "kernels.lock.json") == \
        Path(REPO).resolve() / "tests" / "vm" / "kernels.lock.json"
    assert nested_owned.shipped_file("kernel", "memveil_region_oracle.c") == \
        Path(REPO).resolve() / "tests" / "kernel" / \
        "memveil_region_oracle.c"


def test_offline_owned_guest_knob_sets_caller_env():
    saved = os.environ.get(journal_guest.OWNED_GUEST_ENV)
    os.environ.pop(journal_guest.OWNED_GUEST_ENV, None)
    try:
        journal_guest.enter_owned_guest()
        assert os.environ.get(journal_guest.OWNED_GUEST_ENV) == "1"
    finally:
        if saved is None:
            os.environ.pop(journal_guest.OWNED_GUEST_ENV, None)
        else:
            os.environ[journal_guest.OWNED_GUEST_ENV] = saved


def test_offline_privileged_guest_argv_runs_through_sudo():
    export = "/tmp/memveil-journal-gate/out/journal-gate.json"
    remote = "/tmp/memveil-journal-gate"
    token = "0f" * 16
    assert guest_read_argv(export, sudo=True) == \
        ["sudo", "-n", "cat", export]
    assert guest_read_argv(export, sudo=False) == ["cat", export]
    # The verified removal is ONE join-proof element in both
    # modes: plain `sh -c <quoted script>`, privileged `sudo
    # -n sh -c <quoted script>`, with the verify/rename/
    # re-verify/remove steps inside the single script.
    for sudo in (False, True):
        argv = guest_verified_cleanup_argv(remote, sudo, token)
        assert len(argv) == 1, "removal must be one argv element"
        head = "sudo -n sh -c " if sudo else "sh -c "
        assert argv[0].startswith(head), argv
        script = argv[0][len(head):]
        assert script.startswith("'"), "script must be quoted"
        for step in ("gate-ownership", "claimed-", "rm -rf",
                     "-claimed-%s" % token):
            assert step in argv[0], step


def test_offline_gate_serial_lock_refuses_second_holder(tmp_path):
    # Tmp-dir lock path: this lease-free leg runs independently
    # of any live run holding the production lock, while
    # contention on the SAME path still refuses loudly.
    lock = str(tmp_path / "gate-test.lock")
    with gate_serial_lock(timeout=5, path=lock):
        with pytest.raises(AssertionError, match="already running"):
            with gate_serial_lock(timeout=1, path=lock):
                pass
    with gate_serial_lock(timeout=5, path=lock):
        pass


def test_offline_stale_remote_dir_refuses_upfront(monkeypatch):
    import types

    seen = []

    def exiting_run_ssh(code):
        def fake(lease, remote_argv, timeout=120):
            seen.append(remote_argv)
            return types.SimpleNamespace(returncode=code, stdout="",
                                         stderr="probe-stderr")
        return fake
    lease = ("tester", "harness.example", "2244")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh",
                        exiting_run_ssh(0))
    with pytest.raises(AssertionError, match="already exists"):
        require_remote_dir_absent(lease, "/tmp/memveil-journal-gate")
    assert seen == [["test", "-e", "/tmp/memveil-journal-gate",
                     "-o", "-L", "/tmp/memveil-journal-gate"]]
    monkeypatch.setattr(sys.modules[__name__], "run_ssh",
                        exiting_run_ssh(1))
    require_remote_dir_absent(lease, "/tmp/memveil-journal-gate")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh",
                        exiting_run_ssh(255))
    with pytest.raises(AssertionError, match="probe failed"):
        require_remote_dir_absent(lease, "/tmp/memveil-journal-gate")
    seen.clear()
    monkeypatch.setattr(sys.modules[__name__], "run_ssh",
                        exiting_run_ssh(1))
    with pytest.raises(AssertionError, match="not an adopted real"):
        require_remote_dir_adopted(lease, "/tmp/memveil-journal-gate")
    assert seen == [[shell_join(
        ["test", "-d", "/tmp/memveil-journal-gate",
         "-a", "!", "-L", "/tmp/memveil-journal-gate"])]]
    monkeypatch.setattr(sys.modules[__name__], "run_ssh",
                        exiting_run_ssh(0))
    require_remote_dir_adopted(lease, "/tmp/memveil-journal-gate")
    monkeypatch.setattr(sys.modules[__name__], "run_ssh",
                        exiting_run_ssh(255))
    with pytest.raises(AssertionError, match="probe failed"):
        require_remote_dir_adopted(lease, "/tmp/memveil-journal-gate")


def test_offline_gate_lock_path_is_fixed(monkeypatch):
    monkeypatch.setenv("TMPDIR", "/nowhere-else")
    assert GATE_LOCK_PATH == "/tmp/memveil-journal-gate.lock"


def test_offline_stale_refusal_skips_cleanup(monkeypatch):
    import contextlib
    import types

    seen = []

    def stale_run_ssh(lease, remote_argv, timeout=120):
        seen.append(remote_argv)
        if remote_argv[0] == "test":
            return types.SimpleNamespace(returncode=0, stdout="",
                                         stderr="")
        if remote_argv[:2] == ["uname", "-r"]:
            return types.SimpleNamespace(
                returncode=0,
                stdout=os.environ.get("VM_JOURNAL_SELFTEST_RELEASE",
                                      "6.8.0-147-generic"),
                stderr="")
        if remote_argv[:2] == ["command", "-v"]:
            return types.SimpleNamespace(returncode=0,
                                         stdout="/usr/bin/bpftrace",
                                         stderr="")
        if remote_argv[:2] == ["readlink", "-f"]:
            return types.SimpleNamespace(returncode=0,
                                         stdout="/usr/bin/bpftrace",
                                         stderr="")
        if remote_argv[0] == "sha256sum":
            return types.SimpleNamespace(
                returncode=0,
                stdout="%s  /usr/bin/bpftrace" % ("77" * 32),
                stderr="")
        if remote_argv[1:] == ["--version"]:
            return types.SimpleNamespace(returncode=0,
                                         stdout=_tracer_lock_version(),
                                         stderr="")
        return types.SimpleNamespace(returncode=0, stdout="ordinary",
                                     stderr="")
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "run_ssh", stale_run_ssh)
    monkeypatch.setattr(module, "gate_serial_lock",
                        lambda timeout=60: contextlib.nullcontext())
    monkeypatch.setattr(module, "binary_under_test", lambda: "unused")
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@harness.example:2243")
    monkeypatch.delenv(LEASE_VAR, raising=False)
    monkeypatch.setenv("VM_JOURNAL_SELFTEST_RELEASE",
                       "6.8.0-147-generic")
    with pytest.raises(AssertionError, match="already exists"):
        test_live_floor_refusal_on_subfloor_harness()
    assert seen[0] == ["uname", "-r"]
    assert seen[1] == ["test", "-e", "/tmp/memveil-journal-gate",
                       "-o", "-L", "/tmp/memveil-journal-gate"]
    assert [argv for argv in seen
            if len(argv) == 1 and "rm -rf" in argv[0]] == [], \
        "stale-dir refusal must not delete the unadopted dir"
    seen.clear()
    monkeypatch.setenv(LEASE_VAR, "tester@harness.example:2244")
    monkeypatch.delenv(SUBFLOOR_VAR, raising=False)
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))
    monkeypatch.setenv("VM_JOURNAL_SELFTEST_RELEASE",
                       "7.0.0-43-generic")
    with pytest.raises(AssertionError, match="already exists"):
        test_live_positive_owned_cycles_on_eligible_harness()
    assert [argv for argv in seen
            if len(argv) == 1 and "rm -rf" in argv[0]] == [], \
        "stale-dir refusal must not delete the unadopted dir"


def test_offline_absence_probe_treats_symlinks_as_present(
        tmp_path, monkeypatch):
    import types

    module = sys.modules[__name__]
    seen = []

    def recording_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        if any("-d" in word for word in remote_argv):
            return types.SimpleNamespace(returncode=0, stdout="",
                                         stderr="")
        return types.SimpleNamespace(returncode=1, stdout="",
                                     stderr="")

    monkeypatch.setattr(module, "run_ssh", recording_run_ssh)
    lease = ("tester", "harness.example", "2244")
    remote = "/tmp/memveil-journal-gate"
    require_remote_dir_absent(lease, remote)
    require_remote_dir_adopted(lease, remote)
    absence_argv, adoption_argv = seen

    def local_exit(argv, path):
        if len(argv) == 1:
            # The pre-built single-element shape: joining is
            # the identity on it, so run it as one shell
            # command (what the remote shell sees).
            return subprocess.run(
                argv[0].replace(remote, str(path)), shell=True,
                capture_output=True, timeout=60).returncode
        return subprocess.run(
            [word if word != remote else str(path) for word in argv],
            capture_output=True, timeout=60).returncode

    # The exact helper argv shapes, executed locally: a dangling
    # symlink is present (stale) but never adoptable.
    dangling = tmp_path / "dangling"
    dangling.symlink_to("missing")
    assert local_exit(absence_argv, dangling) == 0
    assert local_exit(adoption_argv, dangling) == 1
    assert dangling.is_symlink(), "probe must preserve the stale entry"
    real = tmp_path / "real"
    real.mkdir()
    assert local_exit(absence_argv, real) == 0
    assert local_exit(adoption_argv, real) == 0
    link_to_dir = tmp_path / "linkdir"
    link_to_dir.symlink_to(real, target_is_directory=True)
    assert local_exit(absence_argv, link_to_dir) == 0
    assert local_exit(adoption_argv, link_to_dir) == 1
    missing = tmp_path / "missing"
    assert local_exit(absence_argv, missing) == 1
    assert local_exit(adoption_argv, missing) == 1


def test_offline_adoption_marks_cleanup_after_verify(monkeypatch):
    import contextlib
    import types

    module = sys.modules[__name__]
    seen = []
    adopt_code = {"code": 0}

    def scripted_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        if remote_argv[:2] == ["uname", "-r"]:
            return types.SimpleNamespace(
                returncode=0, stdout="6.8.0-147-generic", stderr="")
        if remote_argv[0] == "test" and "-o" in remote_argv:
            return types.SimpleNamespace(returncode=1, stdout="",
                                         stderr="")
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("test ") and \
                "-d" in remote_argv[0]:
            # The pre-built adoption probe (single element).
            return types.SimpleNamespace(
                returncode=adopt_code["code"], stdout="", stderr="")
        if remote_argv[0] == "cat" and remote_argv[1].endswith(
                "/" + GATE_SENTINEL_NAME):
            # The sentinel this leg's claim recorded: the
            # ownership confirmation must see its own token.
            return types.SimpleNamespace(
                returncode=0,
                stdout=module._gate_tokens[
                    "/tmp/memveil-journal-gate"],
                stderr="")
        if remote_argv[:2] == ["ls", "/sys/module"]:
            return types.SimpleNamespace(
                returncode=0, stdout="module_a module_b", stderr="")
        if remote_argv[:2] == ["command", "-v"]:
            return types.SimpleNamespace(
                returncode=0, stdout="/usr/bin/tool", stderr="")
        if "record" in remote_argv:
            return types.SimpleNamespace(returncode=0, stdout="",
                                         stderr="")
        if remote_argv[0] == "strace":
            return types.SimpleNamespace(returncode=0, stdout="",
                                         stderr="")
        if remote_argv[0] == "cat" and \
                remote_argv[1].endswith("/probe.log"):
            return types.SimpleNamespace(
                returncode=0, stdout=_MOCK_PROBE_LOG, stderr="")
        if remote_argv[0] == "cat" and \
                remote_argv[1].endswith("/bpftool.log"):
            return types.SimpleNamespace(
                returncode=0, stdout=_MOCK_BPFTOOL_LOG, stderr="")
        if remote_argv[0] == "cat" and \
                remote_argv[1].endswith("/strace.log"):
            return types.SimpleNamespace(
                returncode=0, stdout=_MOCK_REFUSAL_TRACE, stderr="")
        return types.SimpleNamespace(returncode=0, stdout="",
                                     stderr="")

    monkeypatch.setattr(module, "run_ssh", scripted_run_ssh)
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "gate_serial_lock",
                        lambda timeout=60: contextlib.nullcontext())
    monkeypatch.setattr(module, "binary_under_test", lambda: "unused")
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@harness.example:2243")
    monkeypatch.delenv(LEASE_VAR, raising=False)

    # Adoption verification fails: refuse before marking adoption,
    # so the entry point runs no cleanup over the unadopted dir.
    adopt_code["code"] = 1
    with pytest.raises(AssertionError, match="not an adopted real"):
        test_live_floor_refusal_on_subfloor_harness()
    assert [argv for argv in seen
            if len(argv) == 1 and "rm -rf" in argv[0]] == [], \
        "refused adoption must not delete the unadopted dir"

    # Adopted, then a mid-leg failure: `finally` cleanup runs over
    # the dir this leg created.
    seen.clear()
    adopt_code["code"] = 0
    with pytest.raises(AssertionError, match="did not refuse"):
        test_live_floor_refusal_on_subfloor_harness()
    assert guest_verified_cleanup_argv(
        "/tmp/memveil-journal-gate", sudo=False,
        token=module._gate_tokens[
            "/tmp/memveil-journal-gate"]) in seen, \
        "adopted dir must be cleaned on mid-leg failure"


def _mock_lease_free_entry(monkeypatch):
    """Lease-free entry-point mocks: no lease, no lock, no binary."""
    import contextlib

    module = sys.modules[__name__]
    monkeypatch.setattr(module, "require_lease",
                        lambda var: ("x", "unused", "1"))
    monkeypatch.setattr(module, "refuse_duplicate_lease",
                        lambda *args: None)
    monkeypatch.setattr(module, "gate_serial_lock",
                        lambda timeout=60: contextlib.nullcontext())
    monkeypatch.setattr(module, "binary_under_test", lambda: "unused")


def run_child_python(argv, *, timeout, overrides=None, remove=(),
                     cwd=None, stdin=subprocess.DEVNULL):
    """Run a child Python with UTF-8 stdio pinned by construction.

    The ONLY `sys.executable` spawn in this module
    (inner pytest, `-c` probes, `journal_guest.py`):
    every caller routes through here, so there is no
    caller-side env to rebind, hoist, or mutate — the
    use-before-binding, branch-order, and
    method-mutation bypass shapes are inexpressible.
    The env builds from `os.environ`, applies caller
    `overrides`, drops `remove` names, and pins
    `PYTHONIOENCODING=utf-8` LAST, so no override or
    removal can unset it; the parent decodes
    `encoding="utf-8"` to match (a UTF-8 pair —
    Python tracebacks render UTF-8 regardless of the
    ambient locale, so the same-locale exception for
    LOCALE-encoded tool diagnostics never applies to
    Python-child stdio). There is deliberately NO raw
    `env` parameter: an `env` passthrough would
    reintroduce the bypass. No locale forcing here,
    by design: the forced-locale legs pass `LC_ALL`
    via `overrides` to govern the preferred encoding
    + `utf8_mode`, and only the incidental stdio
    channel is test-defined. Fresh dict per call,
    like `_standin_env`.
    """
    env = dict(os.environ)
    env.update(overrides or {})
    for var in remove:
        env.pop(var, None)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, *argv],
        stdin=stdin, capture_output=True, text=True,
        encoding="utf-8", timeout=timeout, cwd=cwd, env=env)


def _standin_env():
    """C-locale env for shell stand-ins (real local tools).

    Stand-ins simulate UTF-8 guest transport, but they
    execute REAL local tools (`mkdir`/`find`/`cat`/...)
    whose diagnostics are translated and encoded in
    the host locale: under a translated non-UTF-8 host
    locale the strict UTF-8 pin would choke on tool
    stderr with a bare UnicodeDecodeError. Forcing
    LC_ALL=C keeps tool messages ASCII (hence
    UTF-8-decodable) on every host. LANGUAGE needs no
    scrubbing: gettext ignores it when the locale is C.
    """
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    return env


def test_offline_shell_standins_force_c_locale(monkeypatch, tmp_path):
    """Shell stand-ins run real tools under LC_ALL=C, always.

    The stand-ins simulate UTF-8 guest transport but
    execute REAL local tools, whose diagnostics are
    translated + host-locale-encoded: without a forced
    C locale the strict UTF-8 pin dies with a bare
    UnicodeDecodeError under translated non-UTF-8 host
    locales. Three deterministic pins (no installed
    locale needed): the env builder forces LC_ALL=C
    over hostile ambient locale variables; every
    text-mode shell stand-in in this module passes
    that env (AST census below); and a failing tool
    run through the builder emits C-locale diagnostics
    under hostile ambient locale variables.
    """
    import ast
    from subprocess import run

    monkeypatch.setenv("LC_ALL", "xx_YY.bogus")
    monkeypatch.setenv("LANG", "xx_YY.bogus")
    monkeypatch.setenv("LANGUAGE", "xx:yy")
    monkeypatch.setenv("MV_STANDIN_SENTINEL", "flows-through")
    env = _standin_env()
    assert env["LC_ALL"] == "C"
    assert env["MV_STANDIN_SENTINEL"] == "flows-through"
    missing = tmp_path / "no-such-dir"
    proc = run("find %s" % missing, shell=True,
               capture_output=True, text=True, encoding="utf-8",
               timeout=60, env=_standin_env())
    assert proc.returncode != 0
    assert "No such file or directory" in proc.stderr, \
        proc.stderr[:200]
    with open(os.path.abspath(__file__), encoding="utf-8") as stream:
        tree = ast.parse(stream.read())
    pinned = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        keywords = {key.arg: key.value for key in node.keywords
                    if key.arg is not None}
        shell = keywords.get("shell")
        text = keywords.get("text")
        if not (isinstance(shell, ast.Constant)
                and shell.value is True
                and isinstance(text, ast.Constant)
                and text.value is True):
            continue
        pinned += 1
        env_value = keywords.get("env")
        assert isinstance(env_value, ast.Call) and \
            isinstance(env_value.func, ast.Name) and \
            env_value.func.id == "_standin_env", \
            "text-mode shell stand-in without _standin_env() " \
            "at line %d" % node.lineno
    assert pinned >= 12, \
        "stand-in census collapsed: %d (want >= 12)" % pinned


def test_offline_child_python_spawns_pin_utf8_stdio(monkeypatch):
    """Every child-Python spawn pins UTF-8 stdio via one helper.

    Each `sys.executable` child (inner pytest, `-c`
    probes, `journal_guest.py`) must run through
    `run_child_python`, which builds the env itself
    and pins `PYTHONIOENCODING=utf-8` LAST, after
    caller overrides, with the parent decoding
    `encoding="utf-8"`: without the pin a hostile
    ambient `PYTHONIOENCODING` makes the child emit
    UTF-16, which turns leak-check legs vacuous (the
    secret can never match) and collapses positive
    assertions. Five deterministic pins (no hostile
    ambient needed): a marker probe through the
    helper still decodes exactly under a hostile
    ambient value; the ambient env flows through
    the helper; caller overrides apply; a hostile
    pin override still loses to the helper's last
    pin; and an AST census requires the module's
    single `sys.executable` reference to sit inside
    the helper's own `run()` call, with the pin
    stored after every override/removal merge (the
    tripwire count guards a silently empty scan).
    """
    import ast

    monkeypatch.setenv("PYTHONIOENCODING", "utf-16")
    monkeypatch.setenv("MV_CHILD_SENTINEL", "flows-through")
    probe = run_child_python(
        ["-c", "print('CHILD-STDIO-MARKER')"], timeout=60)
    assert probe.returncode == 0, probe.stderr[-500:]
    assert probe.stdout.splitlines() == ["CHILD-STDIO-MARKER"], \
        probe.stdout[:200]
    flow = run_child_python(
        ["-c", "import os; print(os.environ.get('MV_CHILD_SENTINEL'))"],
        timeout=60)
    assert flow.returncode == 0, flow.stderr[-500:]
    assert flow.stdout.splitlines() == ["flows-through"], \
        flow.stdout[:200]
    pinned = run_child_python(
        ["-c", "import os; print(os.environ.get('MV_CHILD_SENTINEL')); "
               "print(os.environ.get('PYTHONIOENCODING'))"],
        timeout=60,
        overrides={"MV_CHILD_SENTINEL": "override-wins",
                   "PYTHONIOENCODING": "utf-16"})
    assert pinned.returncode == 0, pinned.stderr[-500:]
    assert pinned.stdout.splitlines() == ["override-wins", "utf-8"], \
        pinned.stdout[:200]
    with open(os.path.abspath(__file__), encoding="utf-8") as stream:
        tree = ast.parse(stream.read())
    # Structural invariant: exactly one helper owns
    # child-Python spawning, so there is no
    # caller-side env to attack — the
    # use-before-binding, branch-order, and
    # method-mutation bypass shapes are inexpressible
    # (no `env=` to rebind, hoist, or mutate). The
    # census pins the structure: the helper takes no
    # raw `env` parameter (an `env` passthrough would
    # reintroduce the bypass); the module's single
    # `sys.executable` reference sits inside the
    # helper's own `run()` call (text + UTF-8 decode,
    # env built in-helper); every override/removal
    # merge precedes the stdio pin; the pin precedes
    # the `run()` call. The floor is exact: adding OR
    # removing a spawn without updating the helper
    # fails.
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    helpers = [node for node in ast.walk(tree)
               if isinstance(node, ast.FunctionDef)
               and node.name == "run_child_python"]
    assert len(helpers) == 1, \
        "want exactly one run_child_python helper, found %d" \
        % len(helpers)
    helper = helpers[0]
    given = list(helper.args.args) \
        + list(helper.args.posonlyargs) \
        + list(helper.args.kwonlyargs)
    params = [arg.arg for arg in given]
    for extra in (helper.args.vararg, helper.args.kwarg):
        if extra is not None:
            params.append(extra.arg)
    assert "env" not in params, \
        "run_child_python must take no raw env parameter"
    runs = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_run = (isinstance(func, ast.Attribute)
                  and func.attr == "run") \
            or (isinstance(func, ast.Name)
                and func.id == "run")
        if not is_run:
            continue
        has_child = any(
            isinstance(child, ast.Attribute)
            and child.attr == "executable"
            and isinstance(child.value, ast.Name)
            and child.value.id == "sys"
            for child in ast.walk(node))
        if has_child:
            runs.append(node)
    assert len(runs) == 1, \
        "want exactly one child-Python run() call, found %d" \
        % len(runs)
    spawn = runs[0]
    scope = spawn
    while scope is not helper and scope is not tree:
        scope = parents[scope]
    assert scope is helper, \
        "child-Python run() outside run_child_python " \
        "at line %d" % spawn.lineno
    keywords = {key.arg: key.value for key in spawn.keywords
                if key.arg is not None}
    text = keywords.get("text")
    assert isinstance(text, ast.Constant) \
        and text.value is True, \
        "child-Python spawn without text=True " \
        "at line %d" % spawn.lineno
    codec = keywords.get("encoding")
    assert isinstance(codec, ast.Constant) \
        and codec.value == "utf-8", \
        "child-Python spawn without encoding=utf-8 " \
        "at line %d" % spawn.lineno
    holder = keywords.get("env")
    assert isinstance(holder, ast.Name), \
        "child-Python spawn without an in-helper env name " \
        "at line %d" % spawn.lineno
    target = holder.id
    bound = [node for node in ast.walk(helper)
             if isinstance(node, ast.Name)
             and node.id == target
             and isinstance(node.ctx, ast.Store)]
    assert bound, \
        "child-Python env name never bound in run_child_python"

    def pin_key(node):
        key = node.slice
        if type(key).__name__ == "Index":
            key = key.value
        if isinstance(key, ast.Constant):
            return key.value
        return None

    pins = []
    merges = []
    for node in ast.walk(helper):
        if isinstance(node, ast.Subscript) \
                and isinstance(node.ctx, ast.Store) \
                and isinstance(node.value, ast.Name) \
                and node.value.id == target \
                and pin_key(node) == "PYTHONIOENCODING":
            pins.append(node)
        elif isinstance(node, ast.Call) \
                and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("update", "pop") \
                and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == target:
            merges.append(node)
    assert len(pins) == 1, \
        "want exactly one stdio pin store, found %d" % len(pins)
    pin = pins[0]
    stored = parents[pin]
    assert isinstance(stored, ast.Assign) \
        and isinstance(stored.value, ast.Constant) \
        and stored.value.value == "utf-8", \
        "stdio pin must store utf-8 at line %d" % pin.lineno
    assert merges, \
        "no override/removal merge in run_child_python"
    pin_pos = (pin.lineno, pin.col_offset)
    for merge in merges:
        assert (merge.lineno, merge.col_offset) < pin_pos, \
            "env merge after the stdio pin at line %d" % merge.lineno
    assert pin_pos < (spawn.lineno, spawn.col_offset), \
        "stdio pin after the run() call at line %d" % spawn.lineno
    # Reference-count rule: EVERY `sys.executable`
    # reference in the module must sit inside the
    # helper's own `run()` call — a direct spawn
    # outside the helper fails even though the
    # helper itself may look fine. The floor is
    # exact: adding OR removing a spawn without
    # updating the helper fails.
    refs = [child for child in ast.walk(tree)
            if isinstance(child, ast.Attribute)
            and child.attr == "executable"
            and isinstance(child.value, ast.Name)
            and child.value.id == "sys"]
    for ref in refs:
        scope = ref
        while scope is not spawn and scope is not tree:
            scope = parents[scope]
        assert scope is spawn, \
            "sys.executable reference outside the helper " \
            "run() at line %d" % ref.lineno
    assert len(refs) == len(runs) == 1, \
        "child-Python census drift: %d references vs %d " \
        "checked (want 1 == 1)" % (len(refs), len(runs))


def test_offline_failed_shipment_cleans_adopted_dir(
        monkeypatch, tmp_path):
    """A mid-shipment failure leaves no residue: adoption precedes it.

    The exclusive mkdir claim runs locally (the remote path is
    rewritten into tmp); the mocked shipment then drops a
    `partial` file and fails hash verification. The entry
    point's `finally` must remove the adopted dir wholesale.
    """
    from subprocess import CompletedProcess, run

    module = sys.modules[__name__]
    gate = tmp_path / "gate"
    _mock_lease_free_entry(monkeypatch)

    def local_run_ssh(lease, remote_argv, timeout=120):
        if remote_argv[0] == "uname":
            return CompletedProcess(remote_argv, 0,
                                    "6.8.0-147-generic", "")
        # ssh-style joining: ssh joins argv with spaces for the
        # remote shell, so the local stand-in joins too and runs
        # through the shell (the single-element quoted sentinel
        # write executes; space-free argv is unaffected).
        joined = " ".join(
            word.replace("/tmp/memveil-journal-gate", str(gate))
            for word in remote_argv)
        # Hermetic orphan listing: the claim step checks
        # and lists the fixed parent (/tmp) through the
        # exact-shape find — rewrite that parent into tmp
        # so the leg never depends on ambient host state.
        joined = joined.replace(" /tmp ", " %s " % tmp_path)
        return run(joined, shell=True, capture_output=True,
                   text=True, encoding="utf-8", timeout=timeout,
                   env=_standin_env())

    def failing_ship(lease, files, remote_dir, timeout=180):
        (gate / "partial").touch()
        raise ValueError("shipped file differs on guest: memveil")

    monkeypatch.setattr(module, "run_ssh", local_run_ssh)
    monkeypatch.setattr(module, "ship_tree", failing_ship)
    with pytest.raises(ValueError, match="differs on guest"):
        test_live_floor_refusal_on_subfloor_harness()
    # `lexists`: a dangling symlink is residue too.
    assert not os.path.lexists(gate), \
        "failed shipment left residue"


def test_offline_mkdir_race_refuses_without_cleanup(
        monkeypatch, tmp_path):
    """TOCTOU: an entry appearing between probe and mkdir refuses.

    The raced entry (carrying a sentinel file) survives
    intact: the leg adopts nothing, ships nothing, and attempts
    no cleanup over the unknown entry.
    """
    from subprocess import CompletedProcess, run

    module = sys.modules[__name__]
    gate = tmp_path / "gate"
    seen = []
    shipped = []
    _mock_lease_free_entry(monkeypatch)

    def racing_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        if remote_argv[0] == "uname":
            return CompletedProcess(remote_argv, 0,
                                    "6.8.0-147-generic", "")
        # ssh-style joining (what ssh does with the argv on the
        # remote side): join with spaces, run through the shell.
        joined = " ".join(
            word.replace("/tmp/memveil-journal-gate", str(gate))
            for word in remote_argv)
        # Hermetic orphan listing (see above): the fixed
        # parent rewrites into tmp (the bare parent word
        # and the full-path `-regex` both rewrite, so the
        # find still matches the rewritten parent).
        joined = joined.replace(" /tmp ", " %s " % tmp_path)
        if remote_argv[0] == "mkdir":
            # The race: a foreign entry lands after the probe
            # passed, so the exclusive claim fails EEXIST.
            gate.mkdir()
            (gate / "sentinel").write_text("foreign", encoding="utf-8")
        return run(joined, shell=True, capture_output=True,
                   text=True, encoding="utf-8", timeout=timeout,
                   env=_standin_env())

    def noting_ship(*args):
        shipped.append(True)

    monkeypatch.setattr(module, "run_ssh", racing_run_ssh)
    monkeypatch.setattr(module, "ship_tree", noting_ship)
    with pytest.raises(StaleDirRefusal, match="already exists"):
        test_live_floor_refusal_on_subfloor_harness()
    assert shipped == [], "refused claim must never ship"
    assert [argv for argv in seen
            if len(argv) == 1 and "rm -rf" in argv[0]] == [], \
        "refused claim must attempt no cleanup"
    assert (gate / "sentinel").read_text(
        encoding="utf-8") == "foreign"


def test_offline_orphan_matcher_pins_the_rename_shape():
    """The orphan matcher accepts only the exact rename shape.

    `<base>-claimed-` + 32 lowercase hex matches; wrong
    prefixes, non-hex/short/long/uppercase tokens, the
    dotted lookalike (the removal renames with dashes,
    never dots), the bare infix, odd names, and
    embedded-newline decoys never do. Entries arrive as
    NUL-separated FULL paths (the remote `find -print0`
    wire shape), never newline-split: each entry is
    basename-stripped and fullmatched, so a decoy stays
    one entry and fullmatch rejects it (basename-only
    strings match identically — the strip is a
    pass-through for them).
    """
    module = sys.modules[__name__]
    listing = "\x00".join([
        "gate-claimed-%s" % ("ab" * 16),
        "gate-claimed-%s" % ("00" * 16),
        "/tmp/gate-claimed-%s" % ("12" * 16),
        "gate-claimed-xyz",
        "/tmp/gate-claimed-xyz",
        "gate-claimed-%s" % ("ab" * 15),
        "gate-claimed-%s0" % ("ab" * 16),
        "gate-claimed-%s" % ("AB" * 16),
        "gate.claimed.%s" % ("ab" * 16),
        "/tmp/gate.claimed.%s" % ("ab" * 16),
        "other-claimed-%s" % ("ab" * 16),
        "gate-claimed",
        "gate-claimedx%s" % ("ab" * 16),
        "syslog",
        "gate-claimed-ab\u00e9",
        "x\ngate-claimed-%s" % ("de" * 16),
        "/tmp/x\ngate-claimed-%s" % ("de" * 16),
        "gate-claimed-%s\ntail" % ("cd" * 16),
    ])
    assert module._orphan_claimed_names(listing, "gate") == [
        "gate-claimed-%s" % ("00" * 16),
        "gate-claimed-%s" % ("12" * 16),
        "gate-claimed-%s" % ("ab" * 16)]
    assert module._orphan_claimed_names("", "gate") == []
    assert module._orphan_claimed_names(listing, "other") == [
        "other-claimed-%s" % ("ab" * 16)]


def test_offline_orphan_claimed_dirs_refuse_new_claim(
        monkeypatch, tmp_path):
    """Orphan claimed-dirs from an interrupted removal refuse the claim.

    The stale-dir probe only checks the original path, so
    the claim step lists the parent first (the exact
    remote listing shape, executed locally): exact-shape
    orphans refuse loudly with the entries named plus
    the manual-removal command shape — never
    auto-deleted — and the exclusive mkdir is never
    reached. Near-miss siblings a loose match would trip
    on sit beside the orphans and must not appear, and
    neither may the fragment of an entry with an
    embedded newline (the NUL-delimited scan keeps it
    one entry).
    """
    from subprocess import run

    module = sys.modules[__name__]
    gate = tmp_path / "gate"
    parent = str(tmp_path)
    orphans = sorted(["gate-claimed-%s" % ("ab" * 16),
                      "gate-claimed-%s" % ("00" * 16)])
    for orphan in orphans:
        (tmp_path / orphan).mkdir()
    (tmp_path / ("gate.claimed.%s" % ("ab" * 16))).mkdir()
    (tmp_path / "gate-claimed-xyz").mkdir()
    decoy = "x\ngate-claimed-%s" % ("de" * 16)
    (tmp_path / decoy).mkdir()
    seen = []

    def listing_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        assert len(remote_argv) == 1 and \
            remote_argv[0].startswith("find ") and \
            "-regextype" in remote_argv[0], remote_argv
        # ssh-style joining is the identity on one
        # pre-built element: run exactly the joined form.
        return run(" ".join(remote_argv), shell=True,
                   capture_output=True, text=True, encoding="utf-8",
                   timeout=timeout, env=_standin_env())

    monkeypatch.setattr(module, "run_ssh", listing_run_ssh)
    with pytest.raises(StaleDirRefusal,
                       match="orphaned claimed gate dirs") as excinfo:
        module.claim_remote_dir(None, str(gate))
    message = str(excinfo.value)
    for orphan in orphans:
        assert "%s/%s" % (parent, orphan) in message, \
            "refusal must name every orphan"
    assert "rm -rf -- %s/%s" % (parent, orphans[0]) in message, \
        "refusal must show the manual-removal command shape"
    assert "gate.claimed." not in message
    assert "gate-claimed-xyz" not in message
    assert "de" * 16 not in message, \
        "the newline decoy's fragment must never report as an orphan"
    assert "auto-deleted" in message
    assert [argv for argv in seen if "mkdir" in argv[0]] == [], \
        "refused claim must never reach the exclusive mkdir"
    for orphan in orphans:
        assert (tmp_path / orphan).is_dir(), \
            "refused orphans must be preserved, never deleted"
    assert (tmp_path / decoy).is_dir(), \
        "the newline decoy must survive the refusal"


def test_offline_claim_ignores_unrelated_parent_entries(
        monkeypatch, tmp_path):
    """Unrelated parent entries never block the claim.

    Only the exact rename shape refuses: the dotted
    lookalike, non-hex tokens, a foreign base, the
    bare infix, and an embedded-newline decoy sit in
    the parent as real entries (the exact remote
    listing shape, executed locally) and the claim
    still proceeds — as it does over an empty parent.
    """
    import types
    from subprocess import run

    module = sys.modules[__name__]
    gate = tmp_path / "gate"
    near_misses = [
        "gate.claimed.%s" % ("ab" * 16),
        "gate-claimed-xyz",
        "other-claimed-%s" % ("ab" * 16),
        "gate-claimed",
        "x\ngate-claimed-%s" % ("de" * 16),
    ]
    for entry in near_misses:
        (tmp_path / entry).mkdir()
    seen = []

    def listing_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("find "):
            # ssh-style joining is the identity on one
            # pre-built element: run exactly the joined form.
            return run(" ".join(remote_argv), shell=True,
                       capture_output=True, text=True, encoding="utf-8",
                       timeout=timeout, env=_standin_env())
        return types.SimpleNamespace(returncode=0, stdout="",
                                     stderr="")

    monkeypatch.setattr(module, "run_ssh", listing_run_ssh)
    first = module.claim_remote_dir(None, str(gate))
    assert len(first) == 32, "claim must return the fresh token"
    for entry in near_misses:
        (tmp_path / entry).rmdir()
    second = module.claim_remote_dir(None, str(gate))
    assert len(second) == 32
    assert first != second, "claim tokens must be unique per claim"
    assert [argv for argv in seen
            if len(argv) == 1 and
            argv[0].startswith("find ")] != [], \
        "claim must list the parent first"
    assert ["mkdir", str(gate)] in seen, \
        "clean parents must reach the exclusive mkdir"


def test_offline_orphan_scan_ignores_newline_decoy(monkeypatch):
    """The orphan scan splits on NUL: newline decoys never match.

    Mocked transport returning crafted NUL-separated full
    paths through the real claim entry: a
    newline-embedded decoy (`<parent>/x\\n<base>-claimed-
    <hex>`, passed through raw as if find let it by —
    the local matcher is defense in depth) is ignored —
    the claim proceeds to the exclusive mkdir — while a
    real orphan in the same stream refuses naming ONLY
    it. Near-misses and an empty parent proceed. The
    listing argv is one pre-built pipeline-free find
    command (no wrapper shell, no pipeline).
    """
    import types

    module = sys.modules[__name__]
    gate = "/tmp/memveil-nul-gate"
    base = "memveil-nul-gate"
    parent = os.path.dirname(gate)
    real = "%s/%s-claimed-%s" % (parent, base, "ab" * 16)
    decoy = "%s/x\n%s-claimed-%s" % (parent, base, "de" * 16)
    near = "%s/%s-claimed-xyz" % (parent, base)
    listing = {"out": ""}
    seen = []

    def crafted_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("find "):
            return types.SimpleNamespace(
                returncode=0, stdout=listing["out"], stderr="")
        return types.SimpleNamespace(returncode=0, stdout="",
                                     stderr="")

    monkeypatch.setattr(module, "run_ssh", crafted_run_ssh)

    def listing_argv():
        found = [argv for argv in seen
                 if len(argv) == 1 and
                 argv[0].startswith("find ")]
        assert len(found) == 1, \
            "the claim must list the parent exactly once"
        assert "-regextype" in found[0][0] and \
            "-regex" in found[0][0] and "-print0" in found[0][0], \
            "the listing stays a null-delimited exact-shape find"
        assert found[0] == [shell_join(shlex.split(found[0][0]))], \
            "the listing is one shell_join-built element"
        return found[0]

    # Decoy + near-miss only: both ignored, mkdir reached.
    listing["out"] = "%s\x00%s\x00" % (decoy, near)
    seen.clear()
    token = module.claim_remote_dir(None, gate)
    assert len(token) == 32
    listing_argv()
    assert ["mkdir", gate] in seen, \
        "a decoy-only parent must reach the exclusive mkdir"
    # The prompt's repro shape: decoy + real orphan +
    # near-miss in one stream — ONLY the real orphan
    # reports.
    listing["out"] = "%s\x00%s\x00%s\x00" % (decoy, real, near)
    seen.clear()
    with pytest.raises(StaleDirRefusal,
                       match="orphaned claimed gate dirs") as excinfo:
        module.claim_remote_dir(None, gate)
    message = str(excinfo.value)
    assert real in message, \
        "the refusal must name the real orphan"
    assert "de" * 16 not in message, \
        "the newline decoy's fragment must never report"
    assert near not in message
    listing_argv()
    assert [argv for argv in seen if argv[:1] == ["mkdir"]] == [], \
        "a refused claim must never reach the exclusive mkdir"
    # Empty parent: clean, mkdir reached.
    listing["out"] = ""
    seen.clear()
    module.claim_remote_dir(None, gate)
    assert ["mkdir", gate] in seen, \
        "an empty parent must reach the exclusive mkdir"


def test_offline_orphan_scan_failed_listing_is_a_probe_failure(
        monkeypatch, tmp_path):
    """A failed orphan listing is a probe failure, never clean.

    An existing parent allowing lookup+creation but denying
    enumeration (mode 300): `find` fails, so the listing
    argv — the exact remote shape, executed locally —
    exits nonzero and the claim raises a probe failure
    (the listing check's AssertionError), never a
    verdict: the exclusive mkdir is never reached even
    though an orphan sits in the unreadable parent. The
    parent mode restores in a `finally` so tmp cleanup
    never strands on a failed leg.
    """
    from subprocess import run

    module = sys.modules[__name__]
    gate = tmp_path / "gate"
    (tmp_path / ("gate-claimed-%s" % ("ab" * 16))).mkdir()
    seen = []

    def listing_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        assert len(remote_argv) == 1 and \
            remote_argv[0].startswith("find "), remote_argv
        # ssh-style joining is the identity on one
        # pre-built element: run exactly the joined form.
        return run(" ".join(remote_argv), shell=True,
                   capture_output=True, text=True, encoding="utf-8",
                   timeout=timeout, env=_standin_env())

    monkeypatch.setattr(module, "run_ssh", listing_run_ssh)
    os.chmod(tmp_path, 0o300)
    try:
        with pytest.raises(AssertionError,
                           match="orphan listing failed"):
            module.claim_remote_dir(None, str(gate))
    finally:
        os.chmod(tmp_path, 0o700)
    assert [argv for argv in seen if "mkdir" in argv[0]] == [], \
        "a failed listing must never reach the exclusive mkdir"


def test_offline_orphan_scan_missing_parent_is_a_probe_failure(
        monkeypatch, tmp_path):
    """A missing parent fails the orphan listing, never reads clean.

    The exact find argv, executed locally against a
    parent that does not exist: find exits nonzero with
    no candidates, so the claim raises the listing probe
    failure (AssertionError) and the exclusive mkdir is
    never reached.
    """
    from subprocess import run

    module = sys.modules[__name__]
    gate = tmp_path / "missing-parent" / "gate"
    seen = []

    def listing_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        assert len(remote_argv) == 1 and \
            remote_argv[0].startswith("find "), remote_argv
        # ssh-style joining is the identity on one
        # pre-built element: run exactly the joined form.
        return run(" ".join(remote_argv), shell=True,
                   capture_output=True, text=True, encoding="utf-8",
                   timeout=timeout, env=_standin_env())

    monkeypatch.setattr(module, "run_ssh", listing_run_ssh)
    with pytest.raises(AssertionError,
                       match="orphan listing failed"):
        module.claim_remote_dir(None, str(gate))
    assert [argv for argv in seen if "mkdir" in argv[0]] == [], \
        "a failed listing must never reach the exclusive mkdir"


def test_offline_orphan_find_survives_joining_with_near_match(
        monkeypatch, tmp_path):
    """The orphan find survives ssh joining beside a near-match glob file.

    The `-regex` pattern carries brackets, so a sibling
    named `gate-claimed-a{32}` would replace the UNQUOTED
    pattern under joining (the remote shell expanding
    the glob) and hide a real orphan. The pre-built
    single element quotes the pattern: joined exactly
    as ssh joins and run through the local shell, the
    scan still reports ONLY the real orphan, and the
    claim refuses naming it.
    """
    from subprocess import run

    module = sys.modules[__name__]
    gate = tmp_path / "gate"
    orphan = "gate-claimed-%s" % ("ab" * 16)
    (tmp_path / orphan).mkdir()
    (tmp_path / "gate-claimed-a{32}").mkdir()
    argv = module.orphan_claimed_listing_argv(str(gate))
    assert len(argv) == 1, \
        "the orphan listing is one pre-built element"
    assert argv == [shell_join(shlex.split(argv[0]))], \
        "the orphan listing is shell_join-built"
    proc = run(" ".join(argv), shell=True,
               capture_output=True, text=True, encoding="utf-8",
               timeout=60, env=_standin_env())
    assert proc.returncode == 0, proc.stderr[-300:]
    assert module._orphan_claimed_names(
        proc.stdout, "gate") == [orphan]

    def joining_run_ssh(lease, remote_argv, timeout=120):
        return run(" ".join(remote_argv), shell=True,
                   capture_output=True, text=True, encoding="utf-8",
                   timeout=timeout, env=_standin_env())

    monkeypatch.setattr(module, "run_ssh", joining_run_ssh)
    with pytest.raises(StaleDirRefusal,
                       match="orphaned claimed gate dirs") as excinfo:
        module.claim_remote_dir(None, str(gate))
    assert orphan in str(excinfo.value)
    assert "a{32}" not in str(excinfo.value)


def test_offline_swapped_gate_dir_refuses_and_survives(
        monkeypatch, tmp_path):
    """Ownership is the claim token, not any real directory.

    The post-shipment confirmation accepts the claimed dir
    (the sentinel round-trips through real local commands)
    but refuses a swapped-in replacement: adoption clears,
    the foreign marker survives, and a real dir this leg
    never claimed can never confirm.
    """
    from subprocess import run

    module = sys.modules[__name__]
    # ssh-style joining: the local stand-in joins argv with
    # spaces and runs it through the shell, exactly what ssh
    # does with the argv on the remote side.
    monkeypatch.setattr(
        module, "run_ssh",
        lambda lease, remote_argv, timeout=120: run(
            " ".join(remote_argv), shell=True,
            capture_output=True, text=True, encoding="utf-8",
            timeout=timeout, env=_standin_env()))
    gate = tmp_path / "gate"
    first = claim_remote_dir(None, str(gate))
    other = tmp_path / "other"
    assert claim_remote_dir(None, str(other)) != first, \
        "claim tokens must be unique per claim"
    adopted = [True]
    confirm_remote_dir_adopted(None, str(gate), adopted)
    assert adopted == [True]
    assert (gate / GATE_SENTINEL_NAME).read_text(
        encoding="utf-8") == first
    gate.rename(tmp_path / "displaced")
    gate.mkdir()
    marker = gate / "foreign"
    marker.touch()
    with pytest.raises(StaleDirRefusal, match="token mismatch"):
        confirm_remote_dir_adopted(None, str(gate), adopted)
    assert adopted == [], "refused swap must clear adoption"
    assert marker.is_file(), "refused replacement must survive"
    stranger = tmp_path / "stranger"
    stranger.mkdir()
    stranger_adopted = [True]
    with pytest.raises(StaleDirRefusal, match="never claimed"):
        confirm_remote_dir_adopted(None, str(stranger),
                                   stranger_adopted)
    assert stranger_adopted == []


def test_offline_cleanup_reverifies_token_before_removal(
        monkeypatch, tmp_path, capsys):
    """The single verified removal deletes only the verified own dir.

    Removal is ONE remote command (verify the claim token,
    rename to a claimed name, re-verify inside the renamed
    dir, remove the renamed path), so a swap has no
    read-then-remove gap to land in: a pre-existing
    replacement refuses in both the best-effort and the
    mid-leg removal paths, and a swap landing exactly when
    the removal command is issued (the reported read/remove
    race, mocked per the reported shape) survives too — for
    BOTH the plain and sudo cleanup paths. The leg's own dir
    is removed by exactly one remote invocation (a second
    cleanup refuses), and a wrong token or a missing
    sentinel refuses without removing anything.
    """
    from subprocess import run

    module = sys.modules[__name__]
    seen = []
    swap_target = {"gate": None}

    def counting_run_ssh(lease, remote_argv, timeout=120):
        # ssh-style joining: the local stand-in joins argv
        # with spaces and runs it through the shell, exactly
        # what ssh does with the argv on the remote side. The
        # sudo shape runs unprivileged locally (the `sudo -n`
        # prefix is stripped; the quoted script underneath
        # must parse identically).
        seen.append(list(remote_argv))
        if len(remote_argv) == 1 and "rm -rf" in remote_argv[0]:
            gate = swap_target["gate"]
            if gate is not None:
                swap_target["gate"] = None
                gate.rename(gate.with_name(
                    gate.name + "-displaced"))
                gate.mkdir()
                (gate / "foreign").touch()
        joined = " ".join(remote_argv)
        if joined.startswith("sudo -n "):
            joined = joined[len("sudo -n "):]
        return run(joined, shell=True,
                   capture_output=True, text=True, encoding="utf-8",
                   timeout=timeout, env=_standin_env())

    def issued_removals():
        return [argv for argv in seen
                if len(argv) == 1 and "rm -rf" in argv[0]]

    monkeypatch.setattr(module, "run_ssh", counting_run_ssh)

    for sudo in (False, True):
        tag = "sudo" if sudo else "plain"

        # A replacement swapped in after confirmation: both
        # removal paths refuse and the foreign marker survives.
        gate = tmp_path / ("gate-" + tag)
        token = claim_remote_dir(None, str(gate))
        adopted = [True]
        confirm_remote_dir_adopted(None, str(gate), adopted)
        gate.rename(tmp_path / ("displaced-" + tag))
        gate.mkdir()
        marker = gate / "foreign"
        marker.touch()
        before = len(issued_removals())
        _best_effort_cleanup(None, str(gate), sudo=sudo,
                             leg="selftest", token=token)
        assert marker.is_file(), \
            "swapped dir must survive cleanup (%s)" % tag
        assert gate.is_dir()
        with pytest.raises(StaleDirRefusal,
                           match="refusing to use or delete it"):
            _remove_owned_dir(None, str(gate), sudo=sudo,
                              token=token)
        assert marker.is_file(), \
            "swapped dir must survive mid-leg removal (%s)" % tag
        assert len(issued_removals()) == before + 2, \
            "each refused cleanup issues its single command"
        assert "refusing removal" in capsys.readouterr().out

        # The reported read/remove race: the swap lands when
        # the removal command is issued. The single command
        # still refuses on the replacement's token.
        for helper in (_best_effort_cleanup, _remove_owned_dir):
            raced = tmp_path / ("raced-%s-%s"
                                % (tag, helper.__name__))
            raced_token = claim_remote_dir(None, str(raced))
            swap_target["gate"] = raced
            if helper is _best_effort_cleanup:
                helper(None, str(raced), sudo, "selftest",
                       raced_token)
            else:
                with pytest.raises(
                        StaleDirRefusal,
                        match="refusing to use or delete it"):
                    helper(None, str(raced), sudo,
                           raced_token)
            assert (raced / "foreign").is_file(), \
                "mid-cleanup swap must survive (%s %s)" % (
                    tag, helper.__name__)
            assert raced.is_dir()
        assert "refusing removal" in capsys.readouterr().out

        # The leg's own dir is removed by exactly one remote
        # invocation; a second cleanup refuses.
        own = tmp_path / ("own-" + tag)
        own_token = claim_remote_dir(None, str(own))
        base = len(seen)
        _best_effort_cleanup(None, str(own), sudo=sudo,
                             leg="selftest", token=own_token)
        # `lexists`: a dangling symlink is residue too.
        assert not os.path.lexists(own), "own dir must be removed"
        assert len(seen) == base + 1, \
            "own-dir removal must be a single remote command"
        _best_effort_cleanup(None, str(own), sudo=sudo,
                             leg="selftest", token=own_token)
        assert "refusing removal" in capsys.readouterr().out
        own_mid = tmp_path / ("own-mid-" + tag)
        own_mid_token = claim_remote_dir(None, str(own_mid))
        base = len(seen)
        _remove_owned_dir(None, str(own_mid), sudo=sudo,
                          token=own_mid_token)
        # `lexists`: a dangling symlink is residue too.
        assert not os.path.lexists(own_mid)
        assert len(seen) == base + 1, \
            "mid-leg removal must be a single remote command"
        with pytest.raises(StaleDirRefusal):
            _remove_owned_dir(None, str(own_mid), sudo=sudo,
                              token=own_mid_token)

        # A wrong token refuses without removing anything.
        drifted = tmp_path / ("drifted-" + tag)
        drifted_token = claim_remote_dir(None, str(drifted))
        wrong = "00" * 16 if drifted_token != "00" * 16 \
            else "ff" * 16
        _best_effort_cleanup(None, str(drifted), sudo=sudo,
                             leg="selftest", token=wrong)
        assert drifted.is_dir(), \
            "token mismatch must refuse removal (%s)" % tag
        with pytest.raises(StaleDirRefusal,
                           match="token mismatch"):
            _remove_owned_dir(None, str(drifted), sudo=sudo,
                              token=wrong)
        assert drifted.is_dir()
        assert "refusing removal" in capsys.readouterr().out

        # A missing sentinel refuses removal too.
        bare = tmp_path / ("bare-" + tag)
        bare_token = claim_remote_dir(None, str(bare))
        (bare / GATE_SENTINEL_NAME).unlink()
        _best_effort_cleanup(None, str(bare), sudo=sudo,
                             leg="selftest", token=bare_token)
        assert bare.is_dir(), \
            "missing-sentinel dir must survive (%s)" % tag
        assert "refusing removal" in capsys.readouterr().out


def test_offline_sentinel_command_survives_ssh_joining(
        monkeypatch, tmp_path):
    """The claim-time sentinel write survives ssh argv-joining.

    ssh joins remote argv with single spaces for the remote
    shell, so the stand-in joins the EXACT argv the real claim
    helper sends and runs the joined string through the local
    `sh`: the sentinel file must land carrying the exact token
    bytes (regression leg for the live-claim `sh -c`
    mis-execution, where joining split the script and `-c`
    consumed only its first word).
    """
    from subprocess import run

    module = sys.modules[__name__]
    seen = []
    gate = tmp_path / "gate"

    def joining_run_ssh(lease, remote_argv, timeout=120):
        seen.append(list(remote_argv))
        return run(" ".join(remote_argv), shell=True,
                   capture_output=True, text=True, encoding="utf-8",
                   timeout=timeout, env=_standin_env())

    monkeypatch.setattr(module, "run_ssh", joining_run_ssh)
    token = claim_remote_dir(None, str(gate))
    assert [argv for argv in seen if len(argv) == 1] != [], \
        "sentinel write must be one join-proof argv element"
    assert (gate / GATE_SENTINEL_NAME).read_bytes() == \
        token.encode("ascii")
    # Every pre-built command the claim issues is one
    # `shell_join`-built element: the canonical join of
    # its re-split words is itself.
    for argv in seen:
        if len(argv) == 1:
            assert argv == [shell_join(shlex.split(argv[0]))], argv


def test_offline_ssh_argv_rule_refuses_unsafe(monkeypatch):
    """The fail-closed argv rule: unsafe argv never reaches SSH.

    Every multi-element argv carrying whitespace, glob
    characters, quotes, shell metacharacters, a
    backslash, a hash, or a tilde refuses with a loud
    ValueError BEFORE any subprocess starts (the
    recorder proves no SSH call happens); empty argv,
    empty elements, and non-string elements refuse the
    same way. Safe multi-element argv and single
    pre-built elements pass through with the ssh prefix
    intact. Both `run_ssh` variants enforce the rule.
    """
    from subprocess import CompletedProcess

    calls = []

    def recording_subprocess_run(argv, **kwargs):
        calls.append(argv)
        return CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", recording_subprocess_run)
    lease = ("tester", "harness.example", "2244")
    unsafe = ["has space", "has\ttab", "star*", "glob?",
              "open[", "open{", "it's", 'say"hi', "a`b",
              "a$b", "a!b", "a(b", "a)b", "a|b", "a&b",
              "a;b", "a<b", "a>b", "", "[0-9a-f]{32}",
              "a\\b", "\\", "#word", "#", "mid#hash", "~",
              "~user/x", "a~b"]
    for helper in (run_ssh, run_ssh_bytes):
        for bad in unsafe:
            with pytest.raises(ValueError, match="needing shell"):
                helper(lease, ["echo", bad], timeout=5)
        with pytest.raises(ValueError, match="empty remote argv"):
            helper(lease, [], timeout=5)
        with pytest.raises(ValueError, match="needing shell"):
            helper(lease, ["echo", 7], timeout=5)
        with pytest.raises(ValueError, match="not a nonempty"):
            helper(lease, [""], timeout=5)
        with pytest.raises(ValueError, match="not a nonempty"):
            helper(lease, [7], timeout=5)
    assert calls == [], "refused argv must never reach SSH"
    # Safe shapes pass with the ssh prefix intact.
    for helper in (run_ssh, run_ssh_bytes):
        proc = helper(lease, ["uname", "-r"], timeout=5)
        assert proc.returncode == 0
        proc = helper(lease, ["echo", "a=b=c"], timeout=5)
        assert proc.returncode == 0
        command = shell_join(
            ["find", "/tmp/gate", "-regex", "[0-9a-f]{32}"])
        proc = helper(lease, [command], timeout=5)
        assert proc.returncode == 0
    assert len(calls) == 6
    for argv in calls:
        assert argv[:12] == ["ssh", "-p", "2244", "-o",
                             "BatchMode=yes", "-o",
                             "ConnectTimeout=10", "-o",
                             "ForwardAgent=no", "-o",
                             "ForwardX11=no",
                             "tester@harness.example"]
    assert calls[0][12:] == ["uname", "-r"]
    assert calls[2][12:] == [shell_join(
        ["find", "/tmp/gate", "-regex", "[0-9a-f]{32}"])]


def test_offline_ssh_argv_rule_admits_real_call_site_shapes(
        monkeypatch, tmp_path):
    """Every legitimate call-site argv passes the extended rule.

    The positive matrix over the real call-site shapes:
    fixed probes, claim/sentinel/verify words, both
    `guest_read_argv` shapes, the collect invocation
    (fixed paths, flags, hex-free words, `VAR=value`,
    resolved `--tracer`), the tracer resolution probes,
    the strace observer shapes, and the harnessed
    strace-wrapped `record` refusal — each over the
    fixed live remote dir AND a tmp dir, through BOTH
    helpers, with the recorder proving each reaches SSH
    (a refusal here would be a false refusal of a leg's
    own command). All five single-prebuilt commands
    pass verbatim with their metacharacters intact.
    """
    from subprocess import CompletedProcess

    calls = []

    def recording_subprocess_run(argv, **kwargs):
        calls.append(argv)
        return CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(subprocess, "run", recording_subprocess_run)
    lease = ("tester", "harness.example", "2244")
    token = "ab" * 16
    multi = []
    for remote in ("/tmp/memveil-journal-gate", str(tmp_path / "gate")):
        multi.extend([
            ["test", "-e", remote, "-o", "-L", remote],
            ["mkdir", remote],
            ["cat", "%s/%s" % (remote, GATE_SENTINEL_NAME)],
            ["sha256sum", "%s/memveil" % remote],
            guest_read_argv("%s/out/cycle-0-0.json" % remote,
                            sudo=False),
            guest_read_argv("%s/out/transport.json" % remote,
                            sudo=True),
            ["uname", "-r"],
            ["cat", "/proc/cpuinfo"],
            ["command", "-v", "bpftrace"],
            ["readlink", "-f", "/usr/bin/bpftrace"],
            ["sha256sum", "/usr/bin/bpftrace"],
            ["/usr/bin/bpftrace", "--version"],
            ["command", "-v", "strace"],
            ["command", "-v", "bpftool"],
            ["ls", "/sys/module"],
            ["sudo", "-n", "env", "%s=1" % GUEST_ENV, "python3",
             "%s/journal_guest.py" % remote, "--collect",
             "--module", "%s/oracle.ko" % remote,
             "--output", "%s/out" % remote,
             "--pages", "4", "--cycles", "3",
             "--retain-seconds", "1",
             "--tracer", "/usr/bin/bpftrace"],
            ["strace", "-f", "-qq", "-e",
             "trace=mkdir,mkdirat,openat",
             "-o", "%s/probe.log" % remote,
             "mkdir", "%s/observer-probe" % remote],
            ["rmdir", "%s/observer-probe" % remote],
            ["strace", "-f", "-qq", "-e",
             "trace=bpf,perf_event_open",
             "-o", "%s/bpftool.log" % remote,
             "bpftool", "prog", "show"],
            guest_read_argv("%s/strace.log" % remote,
                            sudo=False),
            ["strace", "-f", "-qq", "-e",
             "trace=bpf,perf_event_open,mkdir,mkdirat,openat",
             "-s", "256", "-o", "%s/strace.log" % remote,
             "%s/memveil" % remote, "record",
             "--output", "%s/refused" % remote,
             "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID,
             "--profiles-dir", "%s/profiles" % remote],
        ])
    gate = "/tmp/memveil-journal-gate"
    single = [gate_sentinel_argv(token, gate),
              guest_verified_cleanup_argv(gate, False, token),
              guest_verified_cleanup_argv(gate, True, token),
              orphan_claimed_listing_argv(gate),
              guest_refusal_absence_argv(gate)]
    for argv in single:
        assert len(argv) == 1
    count = 0
    for helper in (run_ssh, run_ssh_bytes):
        for argv in multi + single:
            proc = helper(lease, list(argv), timeout=5)
            assert proc.returncode == 0, argv
            count += 1
    assert len(calls) == count, \
        "every legitimate argv must reach SSH"
    for argv in calls:
        assert argv[0] == "ssh"
        assert argv[-1] != ""


def test_offline_shell_join_quotes_and_round_trips(tmp_path):
    """`shell_join` builds single elements that re-split exactly.

    Words needing quotes (spaces, globs, quotes,
    metacharacters) round-trip through the shell
    byte-exact — including the refusal-absence probe
    shape — and every pre-built remote command
    (sentinel, cleanup in both privilege shapes,
    orphan find, absence probe) is one canonical
    `shell_join`-built element.
    """
    from subprocess import run

    tricky = "a b*c?d'e\"f$g!h(i)j|k&l;m<n>o\\p"
    assert shlex.split(shell_join(["printf", "%s", tricky])) == \
        ["printf", "%s", tricky]
    proc = run(shell_join(["printf", "%s", tricky]),
               shell=True, capture_output=True, text=True,
               encoding="utf-8", timeout=60, env=_standin_env())
    assert proc.returncode == 0
    assert proc.stdout == tricky
    local = tmp_path / "gate"
    local.mkdir()
    probe = guest_refusal_absence_argv(str(local))[0]
    assert "test" in shlex.split(probe)
    target = local / "refused"
    # Absent passes; a file, a dangling symlink, and a
    # live symlink all fail — any link is residue.
    assert run(probe, shell=True, capture_output=True,
               timeout=60).returncode == 0
    target.touch()
    assert run(probe, shell=True, capture_output=True,
               timeout=60).returncode == 1
    target.unlink()
    target.symlink_to("missing")
    assert run(probe, shell=True, capture_output=True,
               timeout=60).returncode == 1
    assert target.is_symlink(), "probe must preserve the residue"
    target.unlink()
    real = local / "real"
    real.touch()
    target.symlink_to(real)
    assert run(probe, shell=True, capture_output=True,
               timeout=60).returncode == 1
    gate = "/tmp/memveil-journal-gate"
    token = "ab" * 16
    for argv in (gate_sentinel_argv(token, gate),
                guest_verified_cleanup_argv(gate, False, token),
                guest_verified_cleanup_argv(gate, True, token),
                orphan_claimed_listing_argv(gate),
                guest_refusal_absence_argv(gate)):
        assert len(argv) == 1
        assert argv == [shell_join(shlex.split(argv[0]))], argv


def test_offline_absence_checks_treat_symlinks_as_residue(tmp_path):
    """The local no-output predicate sees dangling links as residue.

    The refusal-output and cleanup assertions use
    `os.path.lexists` (not `exists`): a dangling symlink
    left behind fails the check instead of passing it —
    the local twin of the remote probe's `-L` refusal.
    """
    target = tmp_path / "target"
    assert not os.path.lexists(target)
    target.symlink_to("missing")
    assert not os.path.exists(target)
    assert os.path.lexists(target)
    assert target.is_symlink()
    target.unlink()
    target.touch()
    assert os.path.lexists(target)


def test_offline_unparseable_release_refuses_before_floor_verdict():
    for bad in ("", "garbage", "6..8", ".", "x.y.z", "².11.0",
                "6.².0", "999999999999999.0.0", "6.999999999999999.0",
                "2147483648.0.0"):
        with pytest.raises(AssertionError, match="unparseable"):
            check_guest_release(bad, want_eligible=True)
        with pytest.raises(AssertionError, match="unparseable"):
            check_guest_release(bad, want_eligible=False)
    # Oversized and non-ASCII releases are unparseable data,
    # never escaping ValueErrors from the typed gate.
    assert kernel_triple("999999999999999.0.0") == (False, 0, 0)
    assert kernel_triple("².11.0") == (False, 0, 0)
    assert kernel_triple("")[0] is False
    assert kernel_triple("2147483647.11.0") == (True, 2147483647, 11)
    assert kernel_triple("7.0.0-43-generic") == (True, 7, 0)
    with pytest.raises(AssertionError, match="below-floor"):
        check_guest_release("6.8.0-147-generic", want_eligible=True)
    with pytest.raises(AssertionError, match="eligible"):
        check_guest_release("7.0.0-43-generic", want_eligible=False)
    check_guest_release("7.0.0-43-generic", want_eligible=True)
    check_guest_release("6.8.0-147-generic", want_eligible=False)


def _tracer_lock_version():
    with open(os.path.join(REPO, "tests", "vm", "kernels.lock.json"),
              encoding="utf-8") as stream:
        return json.load(stream)["tools"]["bpftrace"]


def _guest_files(binary, module=None):
    files = [
        ("journal_guest.py",
         os.path.join(REPO, "tests", "vm", "journal_guest.py")),
        ("owned_region.py",
         os.path.join(REPO, "tests", "confidential", "owned_region.py")),
        ("kernels.lock.json",
         os.path.join(REPO, "tests", "vm", "kernels.lock.json")),
        ("memveil_region_oracle.c",
         os.path.join(REPO, "tests", "kernel",
                       "memveil_region_oracle.c")),
        ("profiles/manifest.txt",
         os.path.join(REPO, "profiles", "manifest.txt")),
        ("profiles/journal-candidates/"
         "linux-7.0.14-x86-journal-provisional.json",
         os.path.join(REPO, "profiles", "journal-candidates",
                       "linux-7.0.14-x86-journal-provisional.json")),
        ("memveil", binary),
    ]
    if module is not None:
        files.append(("oracle.ko", module))
    return files


def test_live_positive_owned_cycles_on_eligible_harness():
    try:
        lease = require_lease(LEASE_VAR)
    except BlockedReceipt:
        print("vm-journal: live positive legs: BLOCKED: no eligible "
              "harness lease; unattempted")
        pytest.skip("no eligible harness lease; unattempted")
    refuse_duplicate_lease(lease, SUBFLOOR_VAR)
    remote = "/tmp/memveil-journal-gate"
    with gate_serial_lock():
        adopted = []
        claim = []
        try:
            _positive_owned_cycles(lease, remote, adopted, claim)
        finally:
            if adopted:
                _best_effort_cleanup(
                    lease, remote, sudo=True,
                    leg="live positive legs",
                    token=claim[0] if claim else None)


def _positive_owned_cycles(lease, remote, adopted=None, claim=None):
    """Eligible-harness owned cycles; marks adoption for cleanup.

    `adopted` is an out-flag owned by the entry point: it is
    set immediately after the exclusive mkdir claim (so any
    remote dir from there on is ours), and the entry point
    skips `finally` cleanup when a refusal fired before
    adoption — a refused unknown dir is never deleted. A
    post-shipment recheck un-adopts a swapped entry, and the
    leg's own successful removal clears the flag so `finally`
    never removes twice. `claim` is an out-list receiving
    the claim token for the entry point's `finally`
    cleanup. Every removal in this leg (the mid-leg success
    removal and the entry point's `finally`) is a single
    verified remote command (verify, rename to a claimed
    name, re-verify, remove): a post-confirmation swap
    survives.
    """
    module = os.environ.get(MODULE_VAR)
    assert module, \
        "lease held but %s names no oracle module" % MODULE_VAR
    assert os.path.isfile(module) and not os.path.islink(module), \
        "oracle module input is not a regular file"
    binary = binary_under_test()
    pages = 4
    proc = run_ssh(lease, ["uname", "-r"], timeout=60)
    # RAW release binding BEFORE scrubbing: the
    # export/probe release check below compares raw
    # equality via digests (comparing censored
    # releases would false-pass two kernels
    # differing only inside a censored span). Only
    # the digest stays in this frame — never the
    # raw bytes.
    raw_release_digest = hashlib.sha256(
        proc.stdout.strip().encode("utf-8")).hexdigest()
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "guest release unreadable"
    release = proc.stdout.strip()
    check_guest_release(release, want_eligible=True)
    proc = run_ssh(lease, ["cat", "/proc/cpuinfo"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0
    assert not {"sev", "sev_snp", "tdx_guest"} & set(proc.stdout.split()), \
        "eligible-harness lease names a confidential guest"
    # The tracer resolves and measures BEFORE collection:
    # absolute path, canonical form, and the sha256 of those
    # bytes, all controller-measured. The version probe runs
    # the resolved executable (never a bare command name),
    # and the same path feeds --collect, so both tracer
    # paths execute the measured bytes. The exported
    # identity must equal this measurement exactly (see
    # verify_exports). Paths, digests, and the lock version
    # pass the censor byte-identical, so text consumers read
    # the scrubbed streams.
    proc = run_ssh(lease, ["command", "-v", "bpftrace"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "guest tracer missing"
    tracer_path = proc.stdout.strip()
    assert tracer_path.startswith("/"), \
        "guest tracer path is not absolute"
    proc = run_ssh(lease, ["readlink", "-f", tracer_path], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "guest tracer unresolvable"
    tracer_resolved = proc.stdout.strip()
    assert tracer_resolved.startswith("/"), \
        "guest tracer canonical path is not absolute"
    proc = run_ssh(lease, ["sha256sum", tracer_resolved], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "guest tracer unmeasurable"
    tracer_words = proc.stdout.strip().split()
    assert len(tracer_words) == 2 and \
        HEX64.match(tracer_words[0]), \
        "guest tracer digest malformed"
    tracer_digest = tracer_words[0]
    proc = run_ssh(lease, [tracer_resolved, "--version"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0
    assert proc.stdout.strip() == _tracer_lock_version(), \
        "guest tracer drifts from the repository lock"
    require_remote_dir_absent(lease, remote)
    token = claim_remote_dir(lease, remote)
    if adopted is not None:
        adopted.append(True)
    if claim is not None:
        claim.append(token)
    ship_tree(lease, _guest_files(binary, module), remote)
    confirm_remote_dir_adopted(lease, remote, adopted)
    proc = run_ssh(lease, ["ls", "/sys/module"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "guest module listing failed: %s" % proc.stderr[-200:]
    assert "memveil_region_oracle" not in proc.stdout.split(), \
        "guest already carries the oracle module"
    proc = run_ssh(lease,
                   ["sudo", "-n", "env",
                    "%s=1" % GUEST_ENV, "python3",
                    "%s/journal_guest.py" % remote, "--collect",
                    "--module", "%s/oracle.ko" % remote,
                    "--output", "%s/out" % remote,
                    "--pages", str(pages), "--cycles", "3",
                    "--retain-seconds", "1",
                    "--tracer", tracer_resolved],
                   timeout=600)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "guest collection failed: %s" % censor(proc.stderr[-500:])
    proc = run_ssh(lease, guest_read_argv(
        "%s/out/journal-gate.json" % remote, sudo=True), timeout=60)
    # RAW export/probe binding BEFORE scrubbing
    # (same sanctioned window as the refusal marker
    # scans): only the boolean stays in this frame.
    # Sanitize-on-raise: the binding parses the RAW
    # read, so a conflicting export refuses here
    # with `proc` still raw — scrub it BEFORE the
    # raise re-fires (see `scrub_guest_proc`).
    try:
        export_matches_probed = _raw_export_release_digest(
            proc.stdout) == raw_release_digest
    except AssertionError as exc:
        message = str(exc)
        proc = scrub_guest_proc(proc)
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        proc = scrub_guest_proc(proc)
        raise ValueError(message) from None
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0 and len(proc.stdout) <= 1048576
    exports = _parse_export_json(proc.stdout)
    expected = {
        "module_sha256": _file_sha256(_resolve_ship_path(module)),
        "runner_sha256": _file_sha256(_resolve_ship_path(
            os.path.join(REPO, "tests", "confidential",
                         "owned_region.py"))),
        "oracle_source_sha256": _file_sha256(_resolve_ship_path(
            os.path.join(REPO, "tests", "kernel",
                         "memveil_region_oracle.c"))),
        "bpftrace_sha256": tracer_digest,
    }
    # Caller-frame sanitize discipline (one frame up from the
    # verdict wraps): every fallible call below reads
    # guest-derived evidence, so ANY refusal first rebinds this
    # frame's guest holdings — the parsed export and its
    # epochs, the fetched transport, each cycle/receipt pair,
    # the per-CPU section and its receipt — and re-raises the
    # SAME type/message with `from None`, so `-l --tb=long`
    # prints no raw guest value from this frame. An
    # unexpected (non-`AssertionError`/`ValueError`,
    # non-transport) failure re-raises as a NAMED
    # ValueError instead (class closure — never the
    # original message, which can carry guest bytes);
    # `BlockedReceipt` passes through unconverted (a
    # verdict, never evidence), and SSH transport
    # failures (`TimeoutExpired`, `OSError`) keep their
    # own identity below — a hung guest is never a
    # shape bug.
    # `expected`, `caller`, and the boolean verdicts are
    # lane-owned and stay; `proc` is already scrubbed at
    # every site below and re-scrubs (idempotent) for
    # robustness. Names created inside the block pre-bind
    # empty so the handler rebinds total names only.
    epochs = []
    fetched_transport = {}
    cycle = {}
    receipt = {}
    second = {}
    percpu = {}
    try:
        epochs = verify_exports(exports, pages, _tracer_lock_version(),
                                expected)
        assert len(epochs) == 7
        # Precomputed boolean (the verdict diagnostic rule):
        # the export/probe release check compares RAW
        # equality — the digest binding ran over the RAW
        # export bytes before scrubbing, against the RAW
        # probe binding above (comparing censored
        # releases would false-pass two kernels
        # differing only inside a censored span). The
        # message names the check without
        # interpolating either side.
        assert export_matches_probed, \
            "export kernel release disagrees with the probed guest"
        caller = owned_caller(packaged_profile())
        fetched_transport = fetch_transport_bytes(
            lease, remote, exports["transport_sha256"])
        transport_bound = fetched_transport == exports["transport"]
        assert transport_bound, \
            "embedded transport differs from fetched transport.json bytes"
        for cycle in exports["transport"]["cycles"]:
            receipt = fetch_guest_receipt(lease, remote,
                                          cycle["receipt"],
                                          cycle["receipt_sha256"])
            verify_worker_receipt(receipt, cycle, pages, caller)
        second = exports["per_cpu"]
        percpu = fetch_guest_receipt(lease, remote,
                                     second["receipt"],
                                     second["receipt_sha256"])
        # The guest runs the per-CPU worker with retain-seconds 0
        # (`PER_CPU_RETAINED_SECONDS`); the seventh receipt gets
        # the same exact test-attributed tuple-sequence
        # verification as the six transport cycles, pinning its
        # retention to the expected zero alongside the tuples.
        verify_worker_receipt(
            percpu,
            {"epoch": second["epoch"],
             "retained_seconds": PER_CPU_RETAINED_SECONDS},
            pages, caller)
        rows_bound = len(percpu["rows"]) == second["native_rows"]
        assert rows_bound, \
            "per-CPU fetched rows disagree with the export claim"
    except AssertionError as exc:
        message = str(exc)
        proc = scrub_guest_proc(proc)
        exports = {}
        epochs = []
        fetched_transport = {}
        cycle = {}
        receipt = {}
        second = {}
        percpu = {}
        raise AssertionError(message) from None
    except ValueError as exc:
        message = str(exc)
        proc = scrub_guest_proc(proc)
        exports = {}
        epochs = []
        fetched_transport = {}
        cycle = {}
        receipt = {}
        second = {}
        percpu = {}
        raise ValueError(message) from None
    except BlockedReceipt:
        # BLOCKED is a verdict, never evidence: it
        # passes through unconverted (no guest data is
        # at stake, and converting it would forge a
        # failure from an unattempted leg).
        raise
    except subprocess.TimeoutExpired as exc:
        # Transport failure, not guest-data handling: a
        # hung guest (or a wedged SSH) keeps its OWN
        # identity — converting it to the named
        # shape-bug ValueError below would make it
        # indistinguishable from adversarial guest data.
        # The exception's partial guest payload
        # (stdout/stderr) scrubs through the censor
        # first; then the SAME exception re-raises
        # unchanged (same type, same cmd/args — only the
        # payload attributes change). This frame's guest
        # holdings still rebind (the traceback stays
        # clean) exactly like the other handlers.
        proc = scrub_guest_proc(proc)
        exports = {}
        epochs = []
        fetched_transport = {}
        cycle = {}
        receipt = {}
        second = {}
        percpu = {}
        if exc.stdout is not None:
            exc.stdout = _scrub_stream(exc.stdout)
        if exc.stderr is not None:
            exc.stderr = _scrub_stream(exc.stderr)
        raise
    except OSError:
        # Transport failure, not guest-data handling: a
        # missing `ssh` binary (or any other local exec
        # failure) re-raises UNCHANGED — no message
        # rewrite, no conversion to the shape-bug
        # ValueError below. No scrubbing is needed: an
        # OSError from the local exec carries no guest
        # payload by construction (it names only the
        # local command that failed to start). That
        # holds only while the raise site is the local
        # `subprocess` call itself — were a
        # guest-derived string ever interpolated into
        # the failing path or argv, the message would
        # need censoring here first. This frame's guest
        # holdings still rebind (the traceback stays
        # clean) exactly like the other handlers; the
        # exception itself is untouched.
        proc = scrub_guest_proc(proc)
        exports = {}
        epochs = []
        fetched_transport = {}
        cycle = {}
        receipt = {}
        second = {}
        percpu = {}
        raise
    except Exception:
        # Class closure (see `verify_exports`): ANY
        # unexpected failure above sanitizes this
        # frame's guest holdings and re-raises as a
        # NAMED ValueError — never a bare stdlib
        # exception, and never the original message.
        # `BaseException` (`KeyboardInterrupt`/
        # `SystemExit`) is never caught here.
        proc = scrub_guest_proc(proc)
        exports = {}
        epochs = []
        fetched_transport = {}
        cycle = {}
        receipt = {}
        second = {}
        percpu = {}
        raise ValueError(
            "live journal verification hit an unexpected error"
        ) from None
    proc = run_ssh(lease, ["%s/memveil" % remote, "record",
                           "--output", "%s/refused" % remote,
                           "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID,
                           "--profiles-dir", "%s/profiles" % remote],
                   timeout=120)
    claimed_attach, claimed_shared = _refusal_stream_markers(
        proc.stdout, proc.stderr)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 3, \
        "harness journal path did not refuse: exit %d" % proc.returncode
    assert proc.stdout == "", \
        "harness refusal printed to stdout: %r" % proc.stdout[:200]
    assert FROZEN_CODE in proc.stderr
    assert UNADMITTED_FIX in proc.stderr
    # The marker scan ran over the RAW streams above (a
    # `key=<marker>` refusal censors to `[redacted]`, so a
    # post-scrub scan would pass it); only the booleans
    # survive — the messages carry no guest bytes at all,
    # since bare markers pass the censor byte-identical by
    # design and any excerpt would re-emit them.
    assert not claimed_attach, "harness refusal claims attach"
    assert not claimed_shared, \
        "harness refusal claims shared state"
    proc = run_ssh(lease, guest_refusal_absence_argv(remote),
                   timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "refusal created guest output"
    proc = run_ssh(lease, ["ls", "/sys/module"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "guest module listing failed: %s" % proc.stderr[-200:]
    assert "memveil_region_oracle" not in proc.stdout.split(), \
        "oracle module survived guest cleanup"
    # The leg removes its own dir through the single verified
    # command: a post-confirmation swap raises instead of
    # being deleted. Then clear adoption so the entry point's
    # `finally` cannot issue a second removal.
    _remove_owned_dir(lease, remote, sudo=True, token=token)
    if adopted is not None:
        del adopted[:]
    # PASS prints only after the whole leg succeeds (refusal +
    # residue + cleanup included), never before late assertions.
    print("vm-journal: live positive legs: PASS: 7 epochs agree "
          "(test-attributed label; exact fetched native-row "
          "sequences; digests bound); state unavailable")


def test_live_floor_refusal_on_subfloor_harness():
    """Typed refusal on the below-floor harness: the floor gate.

    The gate ships the packaged profile bytes to the guest and
    points `record` at them with `--profiles-dir`, so discovery
    reads the shipped file; the floor gate then refuses below
    the 6.11 floor before the status gate runs (branch 2), with
    exit 3 + the frozen code + the floor fix line. The refusal
    runs under strace: no attach calls and no capture-path
    creation may appear during the run, and both observers
    prove they can trigger first (traced mkdir, traced
    bpftool query). No shared-state claim.
    """
    try:
        lease = require_lease(SUBFLOOR_VAR)
    except BlockedReceipt:
        print("vm-journal: live floor-refusal legs: BLOCKED: no "
              "below-floor harness lease; unattempted")
        pytest.skip("no below-floor harness lease; unattempted")
    refuse_duplicate_lease(lease, LEASE_VAR)
    remote = "/tmp/memveil-journal-gate"
    with gate_serial_lock():
        adopted = []
        claim = []
        try:
            _subfloor_refusal(lease, remote, adopted, claim)
        finally:
            if adopted:
                _best_effort_cleanup(
                    lease, remote, sudo=False,
                    leg="live floor-refusal legs",
                    token=claim[0] if claim else None)


def _prove_strace_observers_trigger(lease, remote):
    """Live trigger proof for both during-run observers.

    Runs inside the claimed remote dir, before the refusal
    run: a traced `mkdir` of a probe dir must trip the
    output observer for that path (then the probe is
    removed), and a traced `bpftool prog show` must trip
    the attach observer. The bpftool exit code is ignored:
    even an unprivileged query issues the syscall, and the
    trace — not the query result — is the observable. Only
    the counts survive; no trace excerpt interpolates.
    """
    probe = "%s/observer-probe" % remote
    proc = run_ssh(lease, ["strace", "-f", "-qq", "-e",
                           "trace=mkdir,mkdirat,openat",
                           "-o", "%s/probe.log" % remote,
                           "mkdir", probe],
                   timeout=60)
    assert proc.returncode == 0, \
        "observer probe mkdir failed"
    proc = run_ssh(lease, guest_read_argv(
        "%s/probe.log" % remote, sudo=False), timeout=60)
    assert proc.returncode == 0 and len(proc.stdout) <= 1048576
    _, probe_refs = count_strace_watches(proc.stdout, probe)
    proc = scrub_guest_proc(proc)
    assert probe_refs >= 1, \
        "output observer cannot trigger"
    proc = run_ssh(lease, ["rmdir", probe], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "observer probe removal failed"
    proc = run_ssh(lease, ["strace", "-f", "-qq", "-e",
                           "trace=bpf,perf_event_open",
                           "-o", "%s/bpftool.log" % remote,
                           "bpftool", "prog", "show"],
                   timeout=60)
    proc = run_ssh(lease, guest_read_argv(
        "%s/bpftool.log" % remote, sudo=False), timeout=60)
    assert proc.returncode == 0 and len(proc.stdout) <= 1048576
    bpf_lines, _ = count_strace_watches(proc.stdout, probe)
    proc = scrub_guest_proc(proc)
    assert bpf_lines >= 1, \
        "attach observer cannot trigger"


def _subfloor_refusal(lease, remote, adopted=None, claim=None):
    """Below-floor typed refusal; marks adoption for cleanup.

    `adopted` is an out-flag owned by the entry point: it is
    set immediately after the exclusive mkdir claim (so any
    remote dir from there on is ours), and the entry point
    skips `finally` cleanup when a refusal fired before
    adoption — a refused unknown dir is never deleted. A
    post-shipment recheck un-adopts a swapped entry, and the
    leg's own successful removal clears the flag so `finally`
    never removes twice. `claim` is an out-list receiving
    the claim token for the entry point's `finally`
    cleanup. Every removal in this leg (the mid-leg success
    removal and the entry point's `finally`) is a single
    verified remote command (verify, rename to a claimed
    name, re-verify, remove): a post-confirmation swap
    survives.
    """
    binary = binary_under_test()
    proc = run_ssh(lease, ["uname", "-r"], timeout=60)
    # RAW release binding BEFORE scrubbing: the
    # suffix check below compares raw equality via
    # digests (comparing censored releases would
    # false-pass two kernels differing only inside
    # a censored span). Only the digest stays in
    # this frame — never the raw bytes.
    raw_release_digest = hashlib.sha256(
        proc.stdout.strip().encode("utf-8")).hexdigest()
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "guest release unreadable"
    release = proc.stdout.strip()
    check_guest_release(release, want_eligible=False)
    require_remote_dir_absent(lease, remote)
    token = claim_remote_dir(lease, remote)
    if adopted is not None:
        adopted.append(True)
    if claim is not None:
        claim.append(token)
    ship_tree(lease, _guest_files(binary), remote)
    confirm_remote_dir_adopted(lease, remote, adopted)
    # During-run observers need their tools on the guest: no
    # strace means attach/output is unobservable, and no
    # bpftool means the attach observer's live trigger is
    # unprovable — both fail loudly, never pass blind.
    proc = run_ssh(lease, ["command", "-v", "strace"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "strace missing: attach/output unobservable"
    proc = run_ssh(lease, ["command", "-v", "bpftool"], timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, \
        "bpftool missing: attach observer unprovable"
    _prove_strace_observers_trigger(lease, remote)
    before = run_ssh(lease, ["ls", "/sys/module"], timeout=60)
    before = scrub_guest_proc(before)
    assert before.returncode == 0
    proc = run_ssh(lease, ["strace", "-f", "-qq", "-e",
                           "trace=bpf,perf_event_open,mkdir,mkdirat,openat",
                           "-s", "256", "-o",
                           "%s/strace.log" % remote,
                           "%s/memveil" % remote, "record",
                           "--output", "%s/refused" % remote,
                           "--capability", "conversion-journal",
             "--profile", PROVISIONAL_ID,
                           "--profiles-dir", "%s/profiles" % remote],
                   timeout=120)
    claimed_attach, claimed_shared = _refusal_stream_markers(
        proc.stdout, proc.stderr)
    # RAW suffix binding BEFORE scrubbing (same
    # sanctioned window as the marker scan): the
    # comparison below is raw equality via digests.
    raw_suffix_digest = _raw_refusal_kernel_digest(proc.stderr)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 3, \
        "subfloor journal path did not refuse: exit %d" % proc.returncode
    assert proc.stdout == "", \
        "subfloor refusal printed to stdout: %r" % proc.stdout[:200]
    assert FROZEN_CODE in proc.stderr
    # Branch 2: the floor gate refuses before the status gate runs.
    assert FLOOR_FIX in proc.stderr
    # The refusal's `(this kernel: X)` suffix binds to the
    # probed guest release by RAW equality (digest to
    # digest): a refusal naming any other kernel refuses
    # here — even one differing from the probe ONLY
    # inside a censored span (censoring both sides first
    # would false-pass that shape). The presence refusal
    # keeps its exact original position and message (a
    # missing/unparseable suffix refuses here since the
    # binary always emits it); the raw binding above
    # agrees with the scrubbed parse whenever the
    # needles are present (needles and parens pass the
    # censor byte-identical), so a None binding always
    # coincides with this refusal. Censored forms appear
    # ONLY in the failure message (raw guest bytes never
    # interpolate); the scrubbed-side parse stays as the
    # display source.
    fix_line = next(line for line in proc.stderr.splitlines()
                    if FLOOR_FIX in line)
    suffix = re.search(r"\(this kernel: ([^()]*)\)", fix_line)
    assert suffix, \
        "subfloor refusal fix line names no guest kernel"
    suffix_matches = raw_suffix_digest is not None and \
        raw_suffix_digest == raw_release_digest
    assert suffix_matches, \
        "subfloor refusal names kernel %r, not the probed " \
        "guest %r" % (censor(suffix.group(1)), censor(release))
    # The marker scan ran over the RAW streams above (a
    # `key=<marker>` refusal censors to `[redacted]`, so a
    # post-scrub scan would pass it); only the booleans
    # survive — the messages carry no guest bytes at all,
    # since bare markers pass the censor byte-identical by
    # design and any excerpt would re-emit them.
    assert not claimed_attach, "subfloor refusal claims attach"
    assert not claimed_shared, \
        "subfloor refusal claims shared state"
    # During-run observation: the fetched trace must show no
    # attach calls and no capture-path creation while the
    # refusal ran — a post-exit absence check alone cannot
    # prove either (output could be removed before it, and a
    # BPF attach need not change the module list). The count
    # runs over the RAW fetch (paths censor); only the two
    # integers survive into the messages below. Tracer-live:
    # the log must carry observed syscalls, so a zero count
    # means a quiet tracee, never an empty trace. The openat
    # marker is guaranteed by the refusal path itself, which
    # reads the shipped profile (discovery) and the release
    # file (evidence) before refusing.
    proc = run_ssh(lease, guest_read_argv(
        "%s/strace.log" % remote, sudo=False), timeout=60)
    assert proc.returncode == 0 and len(proc.stdout) <= 1048576
    raw_trace = proc.stdout
    proc = scrub_guest_proc(proc)
    assert raw_trace, "subfloor trace captured no syscalls"
    assert "openat(" in raw_trace, \
        "subfloor trace captured no tracee syscalls"
    bpf_lines, cap_refs = count_strace_watches(
        raw_trace, "%s/refused" % remote)
    assert bpf_lines == 0, \
        "subfloor refusal attached during the run"
    assert cap_refs == 0, \
        "subfloor refusal created output during the run"
    proc = run_ssh(lease, guest_refusal_absence_argv(remote),
                   timeout=60)
    proc = scrub_guest_proc(proc)
    assert proc.returncode == 0, "refusal created guest output"
    after = run_ssh(lease, ["ls", "/sys/module"], timeout=60)
    after = scrub_guest_proc(after)
    assert after.returncode == 0, \
        "guest module listing failed: %s" % after.stderr[-200:]
    assert after.stdout == before.stdout, "guest module set changed"
    # The leg removes its own dir through the single verified
    # command: a post-confirmation swap raises instead of
    # being deleted. Then clear adoption so the entry point's
    # `finally` cannot issue a second removal.
    _remove_owned_dir(lease, remote, sudo=False, token=token)
    if adopted is not None:
        del adopted[:]
    print("vm-journal: live floor-refusal legs: PASS: typed exit-3 "
          "refusal; no attach during the run; no output during "
          "the run; both observers trigger-proved; no "
          "shared-state claim")


def test_matrix_rows_carry_lease_or_blocked_verdicts():
    # Pinned row set: adding or removing a journal row without
    # updating this guard must fail (the JOURNAL_ROWS constant
    # alone cannot prove the inventory is complete).
    expected = {"6.11", "6.12", "6.18", "7.0", "7.1", "7.2", "7.3",
                "6.8"}
    assert set(JOURNAL_ROWS) | {SUBFLOOR_ROW} == expected
    held = {var for var in (LEASE_VAR, SUBFLOOR_VAR)
            if parse_lease(var) is not None}
    if LEASE_VAR in held and SUBFLOOR_VAR in held:
        assert _normalize_lease_endpoint(
            _parse_lease_tuple(LEASE_VAR)) != _normalize_lease_endpoint(
            _parse_lease_tuple(SUBFLOOR_VAR)), \
            "both journal lease vars name the same endpoint; " \
            "refusing duplicate lease-held rows"
    table = {}
    for row in JOURNAL_ROWS:
        # "lease-held" names only the lease state: the live legs
        # run separately (this guard never executes them).
        table[row] = "lease-held" \
            if row == "7.0" and LEASE_VAR in held else "BLOCKED"
    table[SUBFLOOR_ROW] = "lease-held" if SUBFLOOR_VAR in held \
        else "BLOCKED"
    assert set(table) == expected
    assert set(table.values()) <= {"lease-held", "BLOCKED"}
    for row in list(JOURNAL_ROWS) + [SUBFLOOR_ROW]:
        print("vm-journal: row %s: %s" % (row, table[row]))


def test_offline_row_guard_labels_lease_held_rows(monkeypatch, capsys):
    monkeypatch.setenv(LEASE_VAR, "tester@harness.example:2244")
    monkeypatch.delenv(SUBFLOOR_VAR, raising=False)
    test_matrix_rows_carry_lease_or_blocked_verdicts()
    out = capsys.readouterr().out
    assert "row 7.0: lease-held" in out
    assert "row 7.0: live" not in out
    for row in ("6.11", "6.12", "6.18", "7.1", "7.2", "7.3", "6.8"):
        assert "row %s: BLOCKED" % row in out
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@harness.example:2243")
    monkeypatch.delenv(LEASE_VAR, raising=False)
    test_matrix_rows_carry_lease_or_blocked_verdicts()
    out = capsys.readouterr().out
    assert "row 6.8: lease-held" in out
    assert "row 6.8: live" not in out


def test_offline_duplicate_lease_endpoints_refused(monkeypatch, capsys):
    module = sys.modules[__name__]

    def _never_exec(*args, **kwargs):
        raise RuntimeError(
            "the duplicate battery is pure parsing and "
            "normalization; it must never exec ssh or any "
            "subprocess")

    # Never-dials guard: every endpoint below is parsed and
    # compared only — if any path here ever reached an exec,
    # the test fails above instead of dialing anything.
    monkeypatch.setattr(subprocess, "run", _never_exec)
    monkeypatch.setattr(module, "run_ssh", _never_exec)
    monkeypatch.setattr(module, "run_ssh_bytes", _never_exec)
    monkeypatch.setattr(module, "ship_tree", _never_exec)
    monkeypatch.setenv(LEASE_VAR, "tester@127.0.0.1:2244")
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@127.0.0.1:2244")
    with pytest.raises(AssertionError, match="same endpoint"):
        test_matrix_rows_carry_lease_or_blocked_verdicts()
    capsys.readouterr()
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@127.0.0.1:2243")
    test_matrix_rows_carry_lease_or_blocked_verdicts()
    out = capsys.readouterr().out
    assert "row 7.0: lease-held" in out
    assert "row 6.8: lease-held" in out
    lease = ("tester", "127.0.0.1", "2244")
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@127.0.0.1:2244")
    with pytest.raises(AssertionError, match="same endpoint"):
        refuse_duplicate_lease(lease, SUBFLOOR_VAR)
    with pytest.raises(AssertionError, match="same endpoint"):
        refuse_duplicate_lease(lease, LEASE_VAR)
    monkeypatch.delenv(SUBFLOOR_VAR, raising=False)
    refuse_duplicate_lease(lease, SUBFLOOR_VAR)
    monkeypatch.setenv(SUBFLOOR_VAR, "not-a-lease")
    refuse_duplicate_lease(lease, SUBFLOOR_VAR)
    monkeypatch.setenv(SUBFLOOR_VAR, "tester@127.0.0.1:2243")
    refuse_duplicate_lease(lease, SUBFLOOR_VAR)
    # Normalized duplicates refuse in BOTH the row guard and
    # the live-leg upfront check: leading-zero ports, host
    # case variants, numeric-IP spellings, local spellings
    # (loopback plus unspecified, which connect() routes
    # to loopback), and username variants (the user plays
    # no role in identity — the same harness under a
    # different user, alone or combined with a spelling
    # variant, is still one harness) name one endpoint.
    # Anchor values: the HOST spellings are load-bearing
    # (loopback/unspecified/numeric-IP equivalence is
    # exactly what this battery pins), while the user
    # (`tester`, `root`, `other`) and ports (`2244`,
    # `2243`) are arbitrary non-lab values — no pair here
    # names a live lease endpoint.
    duplicates = (
        ("tester@127.0.0.1:2244", "root@127.0.0.1:2244"),
        ("tester@127.0.0.1:2244", "TESTER@127.0.0.1:2244"),
        ("root@127.0.0.1:2244", "other@127.0.0.1:2244"),
        ("tester@127.0.0.1:2244", "root@localhost:02244"),
        ("TESTER@[::1]:2244", "tester@127.0.0.1:2244"),
        ("tester@127.0.0.1:2244", "tester@127.0.0.1:02244"),
        ("tester@127.0.0.1:2244", "tester@127.0.0.2:2244"),
        ("tester@127.0.0.1:2244", "tester@127.1:2244"),
        ("tester@127.0.0.1:2244", "tester@2130706433:2244"),
        ("tester@127.0.0.1:2244", "tester@0x7f.0.0.1:2244"),
        ("tester@127.0.0.1:2244", "tester@0.0.0.0:2244"),
        ("tester@127.0.0.1:2244", "tester@0:2244"),
        ("tester@127.0.0.1:2244", "tester@00:2244"),
        ("tester@127.0.0.1:2244", "tester@[::]:2244"),
        ("tester@[::1]:2244", "tester@[::]:2244"),
        ("tester@localhost:2244", "tester@0.0.0.0:2244"),
        ("tester@127.0.0.1:2244",
         "tester@[::ffff:127.0.0.2]:2244"),
        ("tester@host-a.example:2244",
         "tester@HOST-A.EXAMPLE:2244"),
        ("tester@127.0.0.1:2244", "tester@localhost:2244"),
        ("tester@LOCALHOST:2244", "tester@localhost:2244"),
        ("tester@LocalHost:02244", "tester@127.0.0.1:2244"),
        ("tester@127.0.0.1:2244", "tester@[::1]:2244"),
        ("tester@[::1]:2244", "tester@localhost:2244"),
        ("tester@[::1]:02244", "tester@127.0.0.1:2244"),
        ("tester@127.0.0.1:2244",
         "tester@[0:0:0:0:0:0:0:1]:2244"),
        ("tester@[::1]:2244",
         "tester@[0:0:0:0:0:0:0:1]:2244"),
        ("tester@127.0.0.1:2244",
         "tester@[::ffff:127.0.0.1]:2244"),
        ("tester@[::1]:2244",
         "tester@[::FFFF:127.0.0.1]:2244"),
        ("tester@[2001:DB8::1]:2244",
         "tester@[2001:db8::1]:2244"),
    )
    for first, second in duplicates:
        monkeypatch.setenv(LEASE_VAR, first)
        monkeypatch.setenv(SUBFLOOR_VAR, second)
        with pytest.raises(AssertionError, match="same endpoint"):
            test_matrix_rows_carry_lease_or_blocked_verdicts()
        capsys.readouterr()
        with pytest.raises(AssertionError, match="same endpoint"):
            refuse_duplicate_lease(_parse_lease_tuple(LEASE_VAR),
                                   SUBFLOOR_VAR)
    # Distinct endpoints pass: different ports and
    # non-loopback hosts (usernames alone never
    # distinguish — those pairs moved to `duplicates`).
    distinct = (
        ("tester@127.0.0.1:2244", "tester@127.0.0.1:2243"),
        ("tester@host-a.example:2244", "tester@host-b.example:2244"),
        ("tester@[::1]:2244", "tester@[::1]:2243"),
        ("tester@[2001:db8::1]:2244", "tester@[2001:db8::2]:2244"),
        ("tester@192.0.2.1:2244", "tester@192.0.2.2:2244"),
        ("tester@[::1]:2244", "tester@[::2]:2244"),
        ("tester@[2001:db8::1]:2244",
         "tester@host-a.example:2244"),
    )
    for first, second in distinct:
        monkeypatch.setenv(LEASE_VAR, first)
        monkeypatch.setenv(SUBFLOOR_VAR, second)
        test_matrix_rows_carry_lease_or_blocked_verdicts()
        out = capsys.readouterr().out
        assert "row 7.0: lease-held" in out
        assert "row 6.8: lease-held" in out
        refuse_duplicate_lease(_parse_lease_tuple(LEASE_VAR),
                               SUBFLOOR_VAR)


def test_offline_numeric_hosts_resolve_without_dns():
    """Numeric-IP normalization never touches DNS.

    `getaddrinfo` appears in this module ONLY with
    AI_NUMERICHOST (numeric resolution without packets):
    this leg parses the module and fails on any other use —
    or on none (the normalization must exist). The
    duplicate battery above proves the behavior (numeric
    spellings unify, distinct non-loopback IPs pass, LDH
    names keep spelling comparison).
    """
    import ast

    with open(os.path.abspath(__file__), encoding="utf-8") as stream:
        tree = ast.parse(stream.read())
    calls = [node for node in ast.walk(tree)
             if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute)
             and node.func.attr == "getaddrinfo"]
    assert calls, "numeric normalization must use getaddrinfo"
    for call in calls:
        flags = [key.value for key in call.keywords
                 if key.arg == "flags"]
        assert len(flags) == 1 and \
            isinstance(flags[0], ast.Attribute) and \
            flags[0].attr == "AI_NUMERICHOST", \
            "getaddrinfo without AI_NUMERICHOST at line %d" % \
            call.lineno


def test_offline_unattempted_live_legs_skip_without_lease(
        monkeypatch, capsys):
    """Unattempted live legs skip, never pass.

    Leaseless, each live leg still prints its typed BLOCKED
    receipt (the per-leg receipt trail), then skips instead
    of returning green: an unattempted leg is SKIP, never
    PASS. Malformed leases keep failing loudly through
    require_lease (pinned elsewhere); this leg pins only
    the unset path.
    """
    monkeypatch.delenv(LEASE_VAR, raising=False)
    monkeypatch.delenv(SUBFLOOR_VAR, raising=False)
    with pytest.raises(pytest.skip.Exception):
        test_live_positive_owned_cycles_on_eligible_harness()
    with pytest.raises(pytest.skip.Exception):
        test_live_floor_refusal_on_subfloor_harness()
    captured = capsys.readouterr().out
    assert "live positive legs: BLOCKED" in captured
    assert "live floor-refusal legs: BLOCKED" in captured


def test_offline_dispatcher_shape_shows_blocked_receipts(
        monkeypatch, tmp_path):
    """The registered gate surfaces BLOCKED receipts, not just a count.

    Runs the dispatcher command shape (`tools/test vm-journal`
    runs pytest with `-q -s`) leaseless over the three
    receipt-printing legs and requires the BLOCKED markers in
    the captured output with exit 0: pytest captures passing
    tests' stdout, so without `-s` the gate reported its pass
    count with zero BLOCKED lines. The same captured output
    must carry NO live PASS receipt (a leaseless run can
    never pass a live leg). Node selection keeps this
    probe non-recursive (it never selects itself); the leases
    are mocked (unset), never the output. A registration
    guard ties the hardcoded shape to the real `tools/test`
    line so the two cannot drift apart. The pass COUNT
    comes from exact receipt-line counts — never the
    pytest summary line, whose rendering ambient
    addopts reshape — and the child's environment is
    sanitized so ambient addopts cannot reach it.
    """
    gate = os.path.abspath(__file__)
    nodes = ["%s::%s" % (gate, case) for case in (
        "test_live_positive_owned_cycles_on_eligible_harness",
        "test_live_floor_refusal_on_subfloor_harness",
        "test_matrix_rows_carry_lease_or_blocked_verdicts")]
    monkeypatch.delenv(LEASE_VAR, raising=False)
    monkeypatch.delenv(SUBFLOOR_VAR, raising=False)
    # Deterministic child shape: the child pytest must
    # not inherit ambient addopts (a hostile
    # `PYTEST_ADDOPTS` such as `-q` reshapes its
    # output), so the child's environment drops the
    # variable AND its own args clear config-file
    # addopts — `-o addopts=` alone does NOT clear
    # the env var, hence both halves. The child also
    # drops every MEMVEIL_VM_* arming variable: it is a
    # receipt-shape probe, not a qualification run, and
    # the vm conftest fails armed sessions that skip.
    armed = sorted(
        var for var in os.environ if var.startswith("MEMVEIL_VM_"))
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts="] +
        nodes + ["-q", "-s"],
        timeout=300, cwd=str(tmp_path),
        remove=tuple(armed) + ("PYTEST_ADDOPTS",))
    assert proc.returncode == 0, proc.stderr[-1000:]
    for marker in ("live positive legs: BLOCKED",
                   "live floor-refusal legs: BLOCKED",
                   "row 7.0: BLOCKED",
                   "row 6.8: BLOCKED"):
        assert marker in proc.stdout, marker
    # Exact receipt counts replace the pytest summary
    # line: the summary rendering is addopts-sensitive
    # by design, while the gate's own receipt lines
    # are its stable contract — one leg receipt per
    # live leg plus one row receipt per pinned row
    # proves all three legs ran exactly once (no
    # duplicated or missing leg).
    assert proc.stdout.count("live positive legs: BLOCKED") == 1
    assert proc.stdout.count(
        "live floor-refusal legs: BLOCKED") == 1
    rows = [line for line in proc.stdout.splitlines()
            if line.startswith("vm-journal: row ")
            and line.endswith(": BLOCKED")]
    assert len(rows) == 8, rows
    for absent in ("live positive legs: PASS",
                   "live floor-refusal legs: PASS"):
        assert absent not in proc.stdout, absent
    with open(os.path.join(REPO, "tools", "test"),
              encoding="utf-8") as stream:
        registration = stream.read()
    lines = [text for text in registration.splitlines()
             if "tests/vm/test_journal.py" in text
             and "pytest" in text]
    assert len(lines) == 1, "one vm-journal pytest line expected"
    assert " -s" in lines[0], \
        "the vm-journal registration must stream receipts"


@pytest.mark.parametrize("hostile", ("-q", "-x", "-k nomatch"))
def test_offline_dispatcher_shape_ignores_hostile_addopts(
        monkeypatch, tmp_path, hostile):
    """The dispatcher shape stays green under hostile ambient addopts.

    A hostile `PYTEST_ADDOPTS` in the ambient environment
    (`-q` suppresses the child summary; `-k nomatch`
    deselects every child node) must not fail the
    dispatcher-shape leg: the child sanitizes its
    environment, and the leg counts receipt lines
    instead of reading the summary. Each hostile value
    runs the full dispatcher leg above unmodified.
    """
    monkeypatch.setenv("PYTEST_ADDOPTS",
                       "%s -p no:cacheprovider" % hostile)
    test_offline_dispatcher_shape_shows_blocked_receipts(
        monkeypatch, tmp_path)


def _mocked_positive_replies(stdout="", probe_code=0, refusal_err=None,
                             probe_release="7.0.0-43-generic",
                             export_release="7.0.0-43-generic"):
    """Reply script for a mocked eligible-leg run.

    Mirrors the live leg's remote-command order: release,
    cpuinfo, tracer resolution (path, canonical form,
    measurement, version), stale-dir probe (absent),
    exclusive mkdir claim, shipment (mocked out: no remote
    command), adoption verification, module listing,
    collection, export read, refusal, refusal-absence probe,
    final module listing. The sentinel write (after the
    claim), the orphan claimed-dir listing (clean parent),
    the sentinel re-read (after adoption verification), and
    the single verified removal are routed by argv, not
    scripted here: the re-read must return the token the
    claim recorded. The transport-bytes fetch and the
    per-cycle/per-CPU receipt fetches stay mocked out by the
    caller (fetch-level behavior has its own legs). The
    refusal stderr defaults to the clean typed shape;
    callers probing the marker scan pass `refusal_err`.
    The probe/export releases default to the matching
    plain pair; callers probing the raw release binding
    pass hex-suffixed pairs. The mocked measurement names
    the sample export's tracer digest, so the controller
    comparison agrees.
    """
    from subprocess import CompletedProcess

    def reply(out="", err="", code=0):
        return CompletedProcess([], code, out, err)

    exports = _sample_exports()
    exports["kernel_release"] = export_release
    if refusal_err is None:
        refusal_err = FROZEN_CODE + "\n" + UNADMITTED_FIX
    return iter([
        reply(probe_release),
        reply("ordinary"),
        reply("/usr/bin/bpftrace"),
        reply("/usr/bin/bpftrace"),
        reply("%s  /usr/bin/bpftrace" % ("77" * 32)),
        reply(_tracer_lock_version()),
        reply("", "", 1),
        reply(),
        reply(),
        reply("module_a module_b"),
        reply(),
        reply(json.dumps(exports)),
        reply(stdout, refusal_err, 3),
        reply(),
        reply("module_a module_b", "module probe failed",
              probe_code),
    ])


def test_offline_refusal_residue_covers_stdout_and_probe_rc(
        monkeypatch, capsys):
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "verify_exports",
                        lambda *a: range(7))
    monkeypatch.setattr(module, "fetch_transport_bytes",
                        lambda *a: _sample_exports()["transport"])
    monkeypatch.setattr(module, "fetch_guest_receipt",
                        lambda *a: {"rows": [["shared", "4", 0],
                                             ["private", "4", 0]]})
    monkeypatch.setattr(module, "verify_worker_receipt",
                        lambda *a: None)
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))

    def run_clean_shape(monkeypatch, replies, adopted=None):
        seen = []

        def routed_run_ssh(lease, remote_argv, timeout=120):
            seen.append(list(remote_argv))
            if len(remote_argv) == 1 and \
                    "rm -rf" in remote_argv[0]:
                # The single verified removal (no scripted
                # reply): success removes the leg's own dir.
                return subprocess.CompletedProcess([], 0, "", "")
            if len(remote_argv) == 1 and \
                    remote_argv[0].startswith("find "):
                # Orphan claimed-dir listing (no scripted
                # reply): a clean parent lists nothing.
                return subprocess.CompletedProcess([], 0, "", "")
            if len(remote_argv) == 1 and \
                    remote_argv[0].startswith("sh -c "):
                # Claim-time sentinel write (no scripted reply).
                return subprocess.CompletedProcess([], 0, "", "")
            if remote_argv[0] == "cat" and remote_argv[1].endswith(
                    "/" + GATE_SENTINEL_NAME):
                # Ownership re-read: the claim's own token.
                return subprocess.CompletedProcess(
                    [], 0, module._gate_tokens[
                        "/tmp/memveil-journal-gate"], "")
            return next(replies)

        monkeypatch.setattr(module, "run_ssh", routed_run_ssh)
        _positive_owned_cycles(("x", "unused", "1"),
                               "/tmp/memveil-journal-gate",
                               adopted)
        return seen

    # Mocked-receipt rule: only a real (unmocked)
    # execution may print a production live receipt line
    # (`vm-journal: live ... PASS/BLOCKED`) to real
    # stdout; mocked executions capture the leg body's
    # stdout in a buffer and assert on the buffer. (An
    # uncaptured mocked PASS would surface in `-s` gate
    # runs as a live receipt no lease ever backed.)
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(AssertionError, match="stdout"):
            run_clean_shape(
                monkeypatch,
                _mocked_positive_replies(
                    stdout="attached shared_bytes"))
    assert "live positive legs: PASS" not in buf.getvalue()
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(AssertionError, match="listing failed"):
            run_clean_shape(monkeypatch,
                            _mocked_positive_replies(probe_code=255))
    assert "live positive legs: PASS" not in buf.getvalue()
    adopted = []
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        seen = run_clean_shape(monkeypatch, _mocked_positive_replies(),
                               adopted)
    assert buf.getvalue().count("live positive legs: PASS") == 1
    assert capsys.readouterr().out == "", \
        "a mocked leg must print no production receipt to real stdout"
    # The leg removed its own dir exactly once: one cleanup
    # command, and adoption cleared so `finally` stays quiet.
    assert adopted == [], "leg's own removal must clear adoption"
    assert [argv for argv in seen
            if len(argv) == 1 and "rm -rf" in argv[0]] == [
        guest_verified_cleanup_argv(
            "/tmp/memveil-journal-gate", sudo=True,
            token=module._gate_tokens[
                "/tmp/memveil-journal-gate"])], \
        "successful leg must issue a single removal"


@pytest.mark.parametrize("marker", ("attached", "shared_bytes"))
@pytest.mark.parametrize("shape", ("key", "bare"))
def test_offline_positive_refusal_scans_raw_stderr(
        monkeypatch, marker, shape):
    """A marker in the eligible refusal stderr refuses — raw scan.

    The eligible leg's marker twin of the subfloor leg
    above: `key=<marker>` and bare `<marker>` in the
    mocked branch-3 refusal stderr refuse (the scan runs
    over the RAW streams, before censoring), and the
    failure message carries no guest bytes. The clean
    shape passes (the residue leg's passing shape
    covers it — confirmed green alongside).
    """
    import io

    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "verify_exports",
                        lambda *a: range(7))
    monkeypatch.setattr(module, "fetch_transport_bytes",
                        lambda *a: _sample_exports()["transport"])
    monkeypatch.setattr(module, "fetch_guest_receipt",
                        lambda *a: {"rows": [["shared", "4", 0],
                                             ["private", "4", 0]]})
    monkeypatch.setattr(module, "verify_worker_receipt",
                        lambda *a: None)
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))
    if shape == "key":
        refusal_err = "%s\n%s\nkey=%s" % (FROZEN_CODE,
                                          UNADMITTED_FIX, marker)
    else:
        refusal_err = "%s\n%s\n%s" % (FROZEN_CODE, UNADMITTED_FIX,
                                      marker)
    replies = _mocked_positive_replies(refusal_err=refusal_err)

    def routed_run_ssh(lease, remote_argv, timeout=120):
        if len(remote_argv) == 1 and \
                "rm -rf" in remote_argv[0]:
            return subprocess.CompletedProcess([], 0, "", "")
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("find "):
            return subprocess.CompletedProcess([], 0, "", "")
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("sh -c "):
            return subprocess.CompletedProcess([], 0, "", "")
        if remote_argv[0] == "cat" and remote_argv[1].endswith(
                "/" + GATE_SENTINEL_NAME):
            return subprocess.CompletedProcess(
                [], 0, module._gate_tokens[
                    "/tmp/memveil-journal-gate"], "")
        return next(replies)

    monkeypatch.setattr(module, "run_ssh", routed_run_ssh)
    # Mocked-receipt rule (see the residue leg): the leg
    # body runs under a captured stdout, so a production
    # receipt can never reach real stdout from a mocked
    # path.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(AssertionError) as excinfo:
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
    assert marker not in str(excinfo.value)
    assert "live positive legs: PASS" not in buf.getvalue()


def test_offline_mocked_entry_refuses_duplicate_export(monkeypatch):
    """The live leg's export read rejects conflicting evidence.

    Duplicate `cleanup` outcomes in the fetched export bytes
    refuse at the leg's own parse — the mocked entry point
    must fail closed instead of verifying collapsed
    evidence.
    """
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))
    replies = list(_mocked_positive_replies())
    for pos, reply in enumerate(replies):
        if "journal-gate-export" in reply.stdout:
            duped = reply.stdout.replace(
                '"cleanup":',
                '"cleanup": "quarantined_reboot_required", '
                '"cleanup":', 1)
            assert duped != reply.stdout
            replies[pos] = subprocess.CompletedProcess(
                [], 0, duped, "")
            break
    else:
        raise AssertionError("mocked replies carry no export read")
    scripted = iter(replies)

    def routed_run_ssh(lease, remote_argv, timeout=120):
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("find "):
            # Orphan claimed-dir listing: a clean parent.
            return subprocess.CompletedProcess([], 0, "", "")
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("sh -c "):
            return subprocess.CompletedProcess([], 0, "", "")
        if remote_argv[0] == "cat" and remote_argv[1].endswith(
                "/" + GATE_SENTINEL_NAME):
            return subprocess.CompletedProcess(
                [], 0, module._gate_tokens[
                    "/tmp/memveil-journal-gate"], "")
        return next(scripted)

    monkeypatch.setattr(module, "run_ssh", routed_run_ssh)
    # Mocked-receipt rule (see the residue leg): the leg
    # body runs under a captured stdout, so a production
    # receipt can never reach real stdout from a mocked
    # path. The raise fires before any receipt, so the
    # buffer stays receipt-free.
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(ValueError, match="duplicate JSON key"):
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
    assert "live positive legs: PASS" not in buf.getvalue()


@pytest.mark.parametrize("probe, export, verdict", (
    ("7.0.0-build-0x1234", "7.0.0-build-0x5678", "refuse"),
    ("7.0.0-build-0x1234", "7.0.0-build-0x1234", "pass"),
))
def test_offline_positive_release_binding_compares_raw_kernels(
        monkeypatch, capsys, probe, export, verdict):
    """The export/probe release check compares RAW releases.

    The eligible twin of the subfloor raw-kernel leg:
    an export naming a kernel that differs from the
    probe ONLY inside a censored span refuses (the old
    censored comparison passed this shape), while
    identical hex-suffixed releases pass the binding
    and the mocked leg completes. Mocked transports,
    no lease.
    """
    import io

    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "verify_exports",
                        lambda *a: range(7))
    monkeypatch.setattr(module, "fetch_transport_bytes",
                        lambda *a: _sample_exports()["transport"])
    monkeypatch.setattr(module, "fetch_guest_receipt",
                        lambda *a: {"rows": [["shared", "4", 0],
                                             ["private", "4", 0]]})
    monkeypatch.setattr(module, "verify_worker_receipt",
                        lambda *a: None)
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))
    replies = _mocked_positive_replies(probe_release=probe,
                                       export_release=export)

    def routed_run_ssh(lease, remote_argv, timeout=120):
        if len(remote_argv) == 1 and \
                "rm -rf" in remote_argv[0]:
            return subprocess.CompletedProcess([], 0, "", "")
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("find "):
            return subprocess.CompletedProcess([], 0, "", "")
        if len(remote_argv) == 1 and \
                remote_argv[0].startswith("sh -c "):
            return subprocess.CompletedProcess([], 0, "", "")
        if remote_argv[0] == "cat" and remote_argv[1].endswith(
                "/" + GATE_SENTINEL_NAME):
            return subprocess.CompletedProcess(
                [], 0, module._gate_tokens[
                    "/tmp/memveil-journal-gate"], "")
        return next(replies)

    monkeypatch.setattr(module, "run_ssh", routed_run_ssh)
    # Mocked-receipt rule (see the residue leg): the leg
    # body runs under a captured stdout, so a production
    # receipt can never reach real stdout from a mocked
    # path.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if verdict == "pass":
            _positive_owned_cycles(("x", "unused", "1"),
                                   "/tmp/memveil-journal-gate")
        else:
            with pytest.raises(AssertionError,
                               match="disagrees with the probed "
                                     "guest"):
                _positive_owned_cycles(("x", "unused", "1"),
                                       "/tmp/memveil-journal-gate")
    if verdict == "pass":
        assert buf.getvalue().count(
            "live positive legs: PASS") == 1
    else:
        assert "live positive legs: PASS" not in buf.getvalue()
    assert capsys.readouterr().out == "", \
        "a mocked leg must print no production receipt to real stdout"


def test_offline_subfloor_residue_covers_stdout(monkeypatch):
    import types

    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ship_tree", lambda *a: None)
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")

    def run_shape(monkeypatch, stdout, adopted=None):
        replies = iter([
            types.SimpleNamespace(returncode=0,
                                  stdout="6.8.0-147-generic",
                                  stderr=""),
            types.SimpleNamespace(returncode=1, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            # Observer tools present, then the trigger
            # proofs (traced mkdir trips the output
            # observer; traced bpftool trips the attach
            # observer).
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0,
                                  stdout=_MOCK_PROBE_LOG,
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0,
                                  stdout=_MOCK_BPFTOOL_LOG,
                                  stderr=""),
            types.SimpleNamespace(returncode=0,
                                  stdout="module_a module_b",
                                  stderr=""),
            types.SimpleNamespace(returncode=3, stdout=stdout,
                                  stderr=FROZEN_CODE + "\n" +
                                  FLOOR_FIX + " (this kernel: "
                                  "6.8.0-147-generic)"),
            # The refusal trace: quiet but tracer-live.
            types.SimpleNamespace(returncode=0,
                                  stdout=_MOCK_REFUSAL_TRACE,
                                  stderr=""),
            types.SimpleNamespace(returncode=0, stdout="",
                                  stderr=""),
            types.SimpleNamespace(returncode=0,
                                  stdout="module_a module_b",
                                  stderr=""),
        ])
        seen = []

        def routed_run_ssh(lease, remote_argv, timeout=120):
            seen.append(list(remote_argv))
            if len(remote_argv) == 1 and \
                    "rm -rf" in remote_argv[0]:
                # The single verified removal (no scripted
                # reply): success removes the leg's own dir.
                return types.SimpleNamespace(returncode=0, stdout="",
                                             stderr="")
            if len(remote_argv) == 1 and \
                    remote_argv[0].startswith("find "):
                # Orphan claimed-dir listing (no scripted
                # reply): a clean parent lists nothing.
                return types.SimpleNamespace(returncode=0, stdout="",
                                             stderr="")
            if len(remote_argv) == 1 and \
                    remote_argv[0].startswith("sh -c "):
                # Claim-time sentinel write (no scripted reply).
                return types.SimpleNamespace(returncode=0, stdout="",
                                             stderr="")
            if remote_argv[0] == "cat" and remote_argv[1].endswith(
                    "/" + GATE_SENTINEL_NAME):
                # Ownership re-read: the claim's own token.
                return types.SimpleNamespace(
                    returncode=0,
                    stdout=module._gate_tokens[
                        "/tmp/memveil-journal-gate"],
                    stderr="")
            return next(replies)

        monkeypatch.setattr(module, "run_ssh", routed_run_ssh)
        _subfloor_refusal(("x", "unused", "1"),
                          "/tmp/memveil-journal-gate", adopted)
        return seen

    # Mocked-receipt rule (see the positive residue
    # leg): mocked executions capture the leg body's
    # stdout and assert receipts in the buffer — never
    # real stdout.
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with pytest.raises(AssertionError, match="stdout"):
            run_shape(monkeypatch, "attached shared_bytes")
    assert "live floor-refusal legs: PASS" not in buf.getvalue()
    adopted = []
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        seen = run_shape(monkeypatch, "", adopted)
    assert buf.getvalue().count(
        "live floor-refusal legs: PASS") == 1
    # The leg removed its own dir exactly once: one cleanup
    # command, and adoption cleared so `finally` stays quiet.
    assert adopted == [], "leg's own removal must clear adoption"
    assert [argv for argv in seen
            if len(argv) == 1 and "rm -rf" in argv[0]] == [
        guest_verified_cleanup_argv(
            "/tmp/memveil-journal-gate", sudo=False,
            token=module._gate_tokens[
                "/tmp/memveil-journal-gate"])], \
        "successful leg must issue a single removal"


@pytest.mark.parametrize("marker", ("attached", "shared_bytes"))
@pytest.mark.parametrize("shape", ("key", "bare", "clean"))
def test_offline_subfloor_refusal_scans_raw_stderr(
        monkeypatch, capsys, marker, shape):
    """A marker in mocked refusal stderr refuses — even `key=<marker>`.

    Censoring turns `key=<marker>` into `[redacted]`, so
    the leg scans the RAW refusal streams: both the
    `key=<marker>` and the bare `<marker>` refusal
    shapes refuse. The failure message carries no
    guest bytes at all (bare markers pass the censor
    byte-identical by design, so no excerpt can
    appear). A clean refusal passes.
    """
    import io
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    # The binary always emits the `(this kernel: X)`
    # suffix on the fix line, so every mocked refusal
    # carries the suffix bound to the mocked probe —
    # the marker shapes still refuse on their markers.
    fix = "%s (this kernel: 6.8.0-147-generic)" % FLOOR_FIX
    if shape == "key":
        stderr = "%s\n%s\nkey=%s" % (FROZEN_CODE, fix,
                                     marker)
    elif shape == "bare":
        stderr = "%s\n%s\n%s" % (FROZEN_CODE, fix, marker)
    else:
        stderr = "%s\n%s" % (FROZEN_CODE, fix)
    replies = iter([
        CompletedProcess([], 0, "6.8.0-147-generic", ""),
        # Observer tools present, then the trigger proofs
        # trip their observer (canned traces below).
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, _MOCK_PROBE_LOG, ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, _MOCK_BPFTOOL_LOG, ""),
        CompletedProcess([], 0, "module_a module_b", ""),
        CompletedProcess([], 3, "", stderr),
        # The refusal trace: quiet but tracer-live.
        CompletedProcess([], 0, _MOCK_REFUSAL_TRACE, ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "module_a module_b", ""),
    ])
    monkeypatch.setattr(module, "run_ssh",
                        lambda *args, **kwargs: next(replies))
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")
    for name in ("require_remote_dir_absent", "ship_tree",
                 "confirm_remote_dir_adopted"):
        monkeypatch.setattr(module, name, lambda *args: None)
    monkeypatch.setattr(module, "claim_remote_dir",
                        lambda *args: "token")
    monkeypatch.setattr(module, "_remove_owned_dir",
                        lambda *args, **kwargs: None)
    # Mocked-receipt rule (see the positive residue leg):
    # the leg body runs under a captured stdout, so a
    # production receipt can never reach real stdout from
    # a mocked path.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if shape == "clean":
            module._subfloor_refusal(("x", "unused", "1"),
                                     "/tmp/memveil-journal-gate")
        else:
            with pytest.raises(AssertionError) as excinfo:
                module._subfloor_refusal(("x", "unused", "1"),
                                         "/tmp/memveil-journal-gate")
    if shape == "clean":
        assert buf.getvalue().count(
            "live floor-refusal legs: PASS") == 1
    else:
        assert marker not in str(excinfo.value)
        assert "live floor-refusal legs: PASS" not in \
            buf.getvalue()
    assert capsys.readouterr().out == "", \
        "a mocked leg must print no production receipt to real stdout"


@pytest.mark.parametrize("suffix, verdict", (
    (" (this kernel: 6.8.0-147-generic)", "pass"),
    (" (this kernel: 9.9.9-wrong)", "refuse-mismatch"),
    ("", "refuse-missing"),
    (" (this kernel: 6.8.0-147-generic", "refuse-unparseable"),
))
def test_offline_subfloor_refusal_binds_probed_kernel(
        monkeypatch, capsys, suffix, verdict):
    """The floor-fix suffix must name the probed guest kernel.

    The binary always emits `(this kernel: X)` on the
    fix line; the leg binds X to the `uname -r` probe by
    exact string equality. A mismatched kernel, a missing
    suffix, and an unparseable (unterminated) suffix all
    refuse; the matching suffix passes. Mocked
    transports, no lease.
    """
    import io
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    replies = iter([
        CompletedProcess([], 0, "6.8.0-147-generic\n", ""),
        # Observer tools present, then the trigger proofs
        # trip their observer (canned traces below).
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, _MOCK_PROBE_LOG, ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, _MOCK_BPFTOOL_LOG, ""),
        CompletedProcess([], 0, "module_a module_b", ""),
        CompletedProcess([], 3, "",
                         "%s\n%s%s" % (FROZEN_CODE, FLOOR_FIX,
                                       suffix)),
        # The refusal trace: quiet but tracer-live.
        CompletedProcess([], 0, _MOCK_REFUSAL_TRACE, ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "module_a module_b", ""),
    ])
    monkeypatch.setattr(module, "run_ssh",
                        lambda *args, **kwargs: next(replies))
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")
    for name in ("require_remote_dir_absent", "ship_tree",
                 "confirm_remote_dir_adopted"):
        monkeypatch.setattr(module, name, lambda *args: None)
    monkeypatch.setattr(module, "claim_remote_dir",
                        lambda *args: "token")
    monkeypatch.setattr(module, "_remove_owned_dir",
                        lambda *args, **kwargs: None)
    # Mocked-receipt rule (see the positive residue leg):
    # the leg body runs under a captured stdout, so a
    # production receipt can never reach real stdout from
    # a mocked path.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if verdict == "pass":
            module._subfloor_refusal(("x", "unused", "1"),
                                     "/tmp/memveil-journal-gate")
        elif verdict == "refuse-mismatch":
            with pytest.raises(AssertionError,
                               match="not the probed guest"):
                module._subfloor_refusal(("x", "unused", "1"),
                                         "/tmp/memveil-journal-gate")
        else:
            with pytest.raises(AssertionError,
                               match="names no guest kernel"):
                module._subfloor_refusal(("x", "unused", "1"),
                                         "/tmp/memveil-journal-gate")
    if verdict == "pass":
        assert buf.getvalue().count(
            "live floor-refusal legs: PASS") == 1
    else:
        assert "live floor-refusal legs: PASS" not in \
            buf.getvalue()
    assert capsys.readouterr().out == "", \
        "a mocked leg must print no production receipt to real stdout"


@pytest.mark.parametrize("probe, named, verdict", (
    ("6.8.0-build-0x1234", "6.8.0-build-0x5678", "refuse"),
    ("6.8.0-build-0x1234", "6.8.0-build-0x1234", "pass"),
))
def test_offline_subfloor_refusal_compares_raw_kernels(
        monkeypatch, capsys, probe, named, verdict):
    """The suffix binding compares RAW releases, not censored ones.

    Two kernels differing ONLY inside a censored span
    (`...-0x1234` vs `...-0x5678`, both censoring to
    `...-[redacted]`) refuse — the reported shape —
    while identical hex-suffixed releases pass. The
    refusal message carries censored forms only: no
    raw release bytes. Mocked transports, no lease.
    """
    import io
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    replies = iter([
        CompletedProcess([], 0, probe + "\n", ""),
        # Observer tools present, then the trigger proofs
        # trip their observer (canned traces below).
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, _MOCK_PROBE_LOG, ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, _MOCK_BPFTOOL_LOG, ""),
        CompletedProcess([], 0, "module_a module_b", ""),
        CompletedProcess([], 3, "",
                         "%s\n%s (this kernel: %s)"
                         % (FROZEN_CODE, FLOOR_FIX, named)),
        # The refusal trace: quiet but tracer-live.
        CompletedProcess([], 0, _MOCK_REFUSAL_TRACE, ""),
        CompletedProcess([], 0, "", ""),
        CompletedProcess([], 0, "module_a module_b", ""),
    ])
    monkeypatch.setattr(module, "run_ssh",
                        lambda *args, **kwargs: next(replies))
    monkeypatch.setattr(module, "binary_under_test",
                        lambda: "unused")
    for name in ("require_remote_dir_absent", "ship_tree",
                 "confirm_remote_dir_adopted"):
        monkeypatch.setattr(module, name, lambda *args: None)
    monkeypatch.setattr(module, "claim_remote_dir",
                        lambda *args: "token")
    monkeypatch.setattr(module, "_remove_owned_dir",
                        lambda *args, **kwargs: None)
    # Mocked-receipt rule (see the positive residue leg):
    # the leg body runs under a captured stdout, so a
    # production receipt can never reach real stdout from
    # a mocked path.
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        if verdict == "pass":
            module._subfloor_refusal(("x", "unused", "1"),
                                     "/tmp/memveil-journal-gate")
        else:
            with pytest.raises(AssertionError) as excinfo:
                module._subfloor_refusal(("x", "unused", "1"),
                                         "/tmp/memveil-journal-gate")
    if verdict == "pass":
        assert buf.getvalue().count(
            "live floor-refusal legs: PASS") == 1
    else:
        assert "not the probed guest" in str(excinfo.value)
        assert "0x1234" not in str(excinfo.value)
        assert "0x5678" not in str(excinfo.value)
        assert "[redacted]" in str(excinfo.value)
        assert "live floor-refusal legs: PASS" not in \
            buf.getvalue()
    assert capsys.readouterr().out == "", \
        "a mocked leg must print no production receipt to real stdout"


def test_offline_collection_failure_scrubs_held_guest_output(monkeypatch):
    """A failed collection never leaves raw guest bytes pytest-visible.

    The censor-at-receipt rule: the held result is
    scrubbed — BOTH stdout and stderr — right after
    the guest call, before any assert that could fail
    and print the object repr — so the raised message
    AND the held streams carry no raw value (the
    inverted near-miss shape: mocked `key=TEST_VALUE`
    on either stream, failing assert, nothing raw
    surviving anywhere the failure can show).
    """
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    proc = CompletedProcess([], 1, "", "key=TEST_VALUE")
    scrub_guest_proc(proc)
    assert proc.stderr == "[redacted]"
    assert "TEST_VALUE" not in repr(proc)
    proc = CompletedProcess([], 1, "key=TEST_VALUE", "generic error")
    scrub_guest_proc(proc)
    assert proc.stdout == "[redacted]"
    assert proc.stderr == "generic error"
    assert "TEST_VALUE" not in repr(proc)
    raw = CompletedProcess([], 1, b"", b"key=TEST_VALUE")
    scrub_guest_proc(raw)
    assert raw.stderr == b"[redacted]"
    raw = CompletedProcess([], 1, b"key=TEST_VALUE", b"generic error")
    scrub_guest_proc(raw)
    assert raw.stdout == b"[redacted]"
    assert "TEST_VALUE" not in repr(raw)
    monkeypatch.setenv(MODULE_VAR, os.path.abspath(__file__))
    monkeypatch.setattr(module, "binary_under_test", lambda: "unused")
    for name in ("require_remote_dir_absent", "ship_tree",
                 "confirm_remote_dir_adopted"):
        monkeypatch.setattr(module, name, lambda *args: None)
    monkeypatch.setattr(module, "claim_remote_dir",
                        lambda *args: "a" * 32)

    def reply(lease, argv, timeout):
        if argv[:2] == ["sudo", "-n"]:
            return CompletedProcess(argv, 1, "", "key=TEST_VALUE")
        return CompletedProcess(argv, 0, next(replies), "")

    replies = iter(["7.0.0-43-generic", "ordinary",
                    "/usr/bin/bpftrace", "/usr/bin/bpftrace",
                    "%s  /usr/bin/bpftrace" % ("77" * 32),
                    _tracer_lock_version(), ""])
    monkeypatch.setattr(module, "run_ssh", reply)
    with pytest.raises(AssertionError) as excinfo:
        module._positive_owned_cycles(None, "/unused")
    assert "guest collection failed" in str(excinfo.value)
    assert "TEST_VALUE" not in str(excinfo.value)

    def stdout_reply(lease, argv, timeout):
        if argv[:2] == ["sudo", "-n"]:
            return CompletedProcess(argv, 1, "key=TEST_VALUE",
                                    "generic error")
        return CompletedProcess(argv, 0, next(replies), "")

    replies = iter(["7.0.0-43-generic", "ordinary",
                    "/usr/bin/bpftrace", "/usr/bin/bpftrace",
                    "%s  /usr/bin/bpftrace" % ("77" * 32),
                    _tracer_lock_version(), ""])
    monkeypatch.setattr(module, "run_ssh", stdout_reply)
    with pytest.raises(AssertionError) as excinfo:
        module._positive_owned_cycles(None, "/unused")
    assert "guest collection failed" in str(excinfo.value)
    assert "TEST_VALUE" not in str(excinfo.value)


def test_offline_failed_collection_prints_no_raw_guest_bytes(tmp_path):
    """The FULL failing-collection output carries no raw guest value.

    A mocked collection fails with a runtime-generated
    secret on guest stderr; the inner pytest runs with
    `-s --tb=long` for maximum leakage surface
    (assertion rewrites plus every frame's locals, plus
    echoed test source). The secret is generated at
    runtime — never a source literal — so echoed source
    cannot mask a leak: the inner run must fail (the
    collection did) with the censored receipt, and the
    secret value nowhere.
    """
    scratch = tmp_path / "test_collection_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "from subprocess import CompletedProcess\n"
        "import pytest\n"
        "import secrets\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def test_failed_collection(monkeypatch):\n"
        '    value = "S3CR3T" + secrets.token_hex(8)\n'
        "    Path(__file__).with_name(\n"
        '        "secret_witness.txt").write_text(\n'
        '            value, encoding="utf-8")\n'
        "    monkeypatch.setenv(j.MODULE_VAR, __file__)\n"
        '    monkeypatch.setattr(j, "binary_under_test",\n'
        '                        lambda: "unused")\n'
        '    for name in ("require_remote_dir_absent", "ship_tree",\n'
        '                 "confirm_remote_dir_adopted"):\n'
        "        monkeypatch.setattr(j, name, lambda *args: None)\n"
        '    monkeypatch.setattr(j, "claim_remote_dir",\n'
        '                        lambda *args: "a" * 32)\n'
        '    replies = iter(["7.0.0-43-generic", "ordinary",\n'
        '                    "/usr/bin/bpftrace",\n'
        '                    "/usr/bin/bpftrace",\n'
        '                    "77" * 32 + "  /usr/bin/bpftrace",\n'
        '                    j._tracer_lock_version(), ""])\n'
        "    def reply(lease, argv, timeout):\n"
        '        if argv[:2] == ["sudo", "-n"]:\n'
        '            return CompletedProcess(argv, 1, "",\n'
        '                                    "key=" + value)\n'
        "        return CompletedProcess(argv, 0,\n"
        "                                next(replies), \"\")\n"
        '    monkeypatch.setattr(j, "run_ssh", reply)\n'
        '    j._positive_owned_cycles(None, "/unused")\n',
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts=",
         "-q", "-s", "--tb=long", "-p", "no:cacheprovider",
         str(scratch)],
        timeout=300, cwd=REPO,
        overrides={"PYTHONPATH": os.path.join(REPO, "tests", "vm"),
                   "PYTHONDONTWRITEBYTECODE": "1"},
        remove=(LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS"))
    assert proc.returncode != 0, \
        "the inner collection leg must fail"
    assert "guest collection failed" in proc.stdout
    value = (tmp_path / "secret_witness.txt").read_text(
        encoding="utf-8").strip()
    assert len(value) == 22, "the inner leg must witness its secret"
    assert value not in proc.stdout + proc.stderr, \
        "raw guest value leaked into the failing output"


def test_offline_failed_collection_stdout_prints_no_raw_guest_bytes(
        tmp_path):
    """The FULL failing-collection output carries no raw STDOUT value.

    The stdout twin of the stderr leg above: a mocked
    collection fails with a runtime-generated secret on
    guest STDOUT (plain stderr). The inner pytest runs
    twice — under `--tb=short` AND `--tb=long` — for
    maximum leakage surface (assertion rewrites, every
    frame's locals, echoed test source). The secret is
    generated at runtime — never a source literal — so
    echoed source cannot mask a leak: each inner run
    must fail (the collection did) with the censored
    receipt, and the secret value nowhere.
    """
    scratch = tmp_path / "test_collection_stdout_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "from subprocess import CompletedProcess\n"
        "import pytest\n"
        "import secrets\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def test_failed_collection(monkeypatch):\n"
        '    value = "S3CR3T" + secrets.token_hex(8)\n'
        "    Path(__file__).with_name(\n"
        '        "secret_witness.txt").write_text(\n'
        '            value, encoding="utf-8")\n'
        "    monkeypatch.setenv(j.MODULE_VAR, __file__)\n"
        '    monkeypatch.setattr(j, "binary_under_test",\n'
        '                        lambda: "unused")\n'
        '    for name in ("require_remote_dir_absent", "ship_tree",\n'
        '                 "confirm_remote_dir_adopted"):\n'
        "        monkeypatch.setattr(j, name, lambda *args: None)\n"
        '    monkeypatch.setattr(j, "claim_remote_dir",\n'
        '                        lambda *args: "a" * 32)\n'
        '    replies = iter(["7.0.0-43-generic", "ordinary",\n'
        '                    "/usr/bin/bpftrace",\n'
        '                    "/usr/bin/bpftrace",\n'
        '                    "77" * 32 + "  /usr/bin/bpftrace",\n'
        '                    j._tracer_lock_version(), ""])\n'
        "    def reply(lease, argv, timeout):\n"
        '        if argv[:2] == ["sudo", "-n"]:\n'
        '            return CompletedProcess(argv, 1,\n'
        '                                    "key=" + value,\n'
        '                                    "generic error")\n'
        "        return CompletedProcess(argv, 0,\n"
        "                                next(replies), \"\")\n"
        '    monkeypatch.setattr(j, "run_ssh", reply)\n'
        '    j._positive_owned_cycles(None, "/unused")\n',
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    child_overrides = {
        "PYTHONPATH": os.path.join(REPO, "tests", "vm"),
        "PYTHONDONTWRITEBYTECODE": "1"}
    child_remove = (LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS")
    for tb_flag in ("--tb=short", "--tb=long"):
        proc = run_child_python(
            ["-m", "pytest", "-o", "addopts=",
             "-q", "-s", tb_flag, "-p", "no:cacheprovider",
             str(scratch)],
            timeout=300, cwd=REPO, overrides=child_overrides,
            remove=child_remove)
        assert proc.returncode != 0, \
            "the inner collection leg must fail (%s)" % tb_flag
        assert "guest collection failed" in proc.stdout, tb_flag
        value = (tmp_path / "secret_witness.txt").read_text(
            encoding="utf-8").strip()
        assert len(value) == 22, \
            "the inner leg must witness its secret (%s)" % tb_flag
        assert value not in proc.stdout + proc.stderr, \
            "raw guest stdout value leaked into the failing output " \
            "(%s)" % tb_flag


def test_offline_failed_release_parse_retains_no_raw_guest_bytes(
        tmp_path):
    """A failing release parse leaves no raw guest bytes in ANY frame.

    A mocked eligible leg reads a conflicting export
    carrying a runtime-generated pointer-shaped secret;
    the leg must refuse with the duplicate-key refusal
    AND the raised traceback must retain the secret in
    NO frame's locals (the inner test walks every
    frame). The inner pytest runs with `-l --tb=long`
    for maximum leakage surface; the secret is
    generated at runtime — never a source literal —
    so echoed source cannot mask a leak. The outer
    leg requires the inner run green with the secret
    value nowhere in its full output.
    """
    scratch = tmp_path / "test_release_parse_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "from subprocess import CompletedProcess\n"
        "import pytest\n"
        "import secrets\n"
        "import traceback\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def _assert_frames_clean(tb, witness):\n"
        "    secret = Path(witness).read_text(\n"
        "        encoding=\"utf-8\").strip()\n"
        '    assert secret.startswith("0x") and len(secret) == 10\n'
        "    for frame, _ in traceback.walk_tb(tb):\n"
        "        for name, value in frame.f_locals.items():\n"
        "            assert secret not in repr(value), \\\n"
        '                (frame.f_code.co_name, name)\n'
        "\n"
        "def test_release_parse_sanitizes(monkeypatch):\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness.txt")\n'
        "    witness.write_text(value, encoding=\"utf-8\")\n"
        "    monkeypatch.setenv(j.MODULE_VAR, __file__)\n"
        '    monkeypatch.setattr(j, "binary_under_test",\n'
        '                        lambda: "unused")\n'
        '    for name in ("require_remote_dir_absent", "ship_tree",\n'
        '                 "confirm_remote_dir_adopted"):\n'
        "        monkeypatch.setattr(j, name, lambda *args: None)\n"
        '    monkeypatch.setattr(j, "claim_remote_dir",\n'
        '                        lambda *args: "a" * 32)\n'
        "    export = '{\"kernel_release\":\"7.0.0-43-generic\","
        '\"x\":\"%s\",\"x\":0}\' % value\n'
        '    script = ["7.0.0-43-generic", "ordinary",\n'
        '              "/usr/bin/bpftrace", "/usr/bin/bpftrace",\n'
        '              "77" * 32 + "  /usr/bin/bpftrace",\n'
        '              j._tracer_lock_version(), "", "", export]\n'
        "    replies = iter(CompletedProcess([], 0, out, \"\")\n"
        "                     for out in script)\n"
        '    monkeypatch.setattr(j, "run_ssh",\n'
        "                        lambda *args, **kwargs: "
        "next(replies))\n"
        "    try:\n"
        '        j._positive_owned_cycles(None, "/unused")\n'
        "    except ValueError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("conflicting export must refuse")\n'
        '    assert "duplicate JSON key" in message\n'
        "    del value, witness, export, script, replies, message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness.txt"))\n'
        "    del tb\n",
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts=",
         "-q", "-s", "-l", "--tb=long", "-p", "no:cacheprovider",
         str(scratch)],
        timeout=300, cwd=REPO,
        overrides={"PYTHONPATH": os.path.join(REPO, "tests", "vm"),
                   "PYTHONDONTWRITEBYTECODE": "1"},
        remove=(LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS"))
    assert proc.returncode == 0, \
        "the inner release-parse leg must pass:\n%s" % proc.stdout[-2000:]
    value = (tmp_path / "secret_witness.txt").read_text(
        encoding="utf-8").strip()
    assert len(value) == 10, "the inner leg must witness its secret"
    assert value not in proc.stdout + proc.stderr, \
        "raw guest value leaked into the failing output"


def test_offline_failed_worker_fetch_retains_no_raw_guest_bytes(
        tmp_path):
    """A failing worker fetch leaves no raw guest bytes in ANY frame.

    The digest-mismatch path AND the conflicting-body
    path (matching digest, duplicate keys) each carry a
    runtime-generated pointer-shaped secret; each must
    refuse with its own refusal AND retain the secret
    in NO frame's locals (each inner test walks every
    frame). The inner pytest runs with `-l --tb=long`
    for maximum leakage surface; the outer leg requires
    the inner run green with both secret values nowhere
    in its full output.
    """
    scratch = tmp_path / "test_worker_fetch_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "from subprocess import CompletedProcess\n"
        "import hashlib\n"
        "import pytest\n"
        "import secrets\n"
        "import traceback\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def _assert_frames_clean(tb, witness):\n"
        "    secret = Path(witness).read_text(\n"
        "        encoding=\"utf-8\").strip()\n"
        '    assert secret.startswith("0x") and len(secret) == 10\n'
        "    for frame, _ in traceback.walk_tb(tb):\n"
        "        for name, value in frame.f_locals.items():\n"
        "            assert secret not in repr(value), \\\n"
        '                (frame.f_code.co_name, name)\n'
        "\n"
        "def test_worker_fetch_digest_mismatch_sanitizes(monkeypatch):\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_digest.txt")\n'
        "    witness.write_text(value, encoding=\"utf-8\")\n"
        '    body = (\'{"epoch":"101","pages":"4","rows":[],\'\n'
        '            \'"cleanup":"x","retained_seconds":"0",\'\n'
        '            \'"status":"x","note":"%s"}\' % value).encode(\n'
        '                "utf-8")\n'
        "    def reply(lease, argv, timeout=120):\n"
        '        return CompletedProcess(argv, 0, body, b"")\n'
        '    monkeypatch.setattr(j, "run_ssh_bytes", reply)\n'
        "    try:\n"
        '        j.fetch_guest_receipt(None, "/unused",\n'
        '                                "cycle-0-0.json", "00" * 32)\n'
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("digest mismatch must refuse")\n'
        '    assert "worker receipt differs on guest" in message\n'
        "    del value, witness, body, reply, message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_digest.txt"))\n'
        "    del tb\n"
        "\n"
        "def test_worker_fetch_parse_failure_sanitizes(monkeypatch):\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_parse.txt")\n'
        "    witness.write_text(value, encoding=\"utf-8\")\n"
        '    body = (\'{"epoch":"101","note":"%s","note":0}\'\n'
        '            % value).encode("utf-8")\n'
        "    want = hashlib.sha256(body).hexdigest()\n"
        "    def reply(lease, argv, timeout=120):\n"
        '        return CompletedProcess(argv, 0, body, b"")\n'
        '    monkeypatch.setattr(j, "run_ssh_bytes", reply)\n'
        "    try:\n"
        '        j.fetch_guest_receipt(None, "/unused",\n'
        '                                "cycle-0-0.json", want)\n'
        "    except ValueError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("conflicting receipt must refuse")\n'
        '    assert "duplicate JSON key" in message\n'
        "    del value, witness, body, want, reply, message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_parse.txt"))\n'
        "    del tb\n",
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts=",
         "-q", "-s", "-l", "--tb=long", "-p", "no:cacheprovider",
         str(scratch)],
        timeout=300, cwd=REPO,
        overrides={"PYTHONPATH": os.path.join(REPO, "tests", "vm"),
                   "PYTHONDONTWRITEBYTECODE": "1"},
        remove=(LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS"))
    assert proc.returncode == 0, \
        "the inner worker-fetch legs must pass:\n%s" % proc.stdout[-2000:]
    for witness in ("secret_witness_digest.txt",
                    "secret_witness_parse.txt"):
        value = (tmp_path / witness).read_text(
            encoding="utf-8").strip()
        assert len(value) == 10, \
            "the inner leg must witness its secret (%s)" % witness
        assert value not in proc.stdout + proc.stderr, \
            "raw guest value leaked into the failing output " \
            "(%s)" % witness


def test_offline_failed_transport_fetch_retains_no_raw_guest_bytes(
        tmp_path):
    """A failing transport fetch leaves no raw guest bytes in ANY frame.

    The transport twin of the worker-fetch leg above:
    the digest-mismatch path AND the conflicting-body
    path (matching digest, duplicate keys) each carry a
    runtime-generated pointer-shaped secret; each must
    refuse with its own refusal AND retain the secret
    in NO frame's locals (each inner test walks every
    frame). The inner pytest runs with `-l --tb=long`
    for maximum leakage surface; the outer leg requires
    the inner run green with both secret values nowhere
    in its full output.
    """
    scratch = tmp_path / "test_transport_fetch_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "from subprocess import CompletedProcess\n"
        "import hashlib\n"
        "import pytest\n"
        "import secrets\n"
        "import traceback\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def _assert_frames_clean(tb, witness):\n"
        "    secret = Path(witness).read_text(\n"
        "        encoding=\"utf-8\").strip()\n"
        '    assert secret.startswith("0x") and len(secret) == 10\n'
        "    for frame, _ in traceback.walk_tb(tb):\n"
        "        for name, value in frame.f_locals.items():\n"
        "            assert secret not in repr(value), \\\n"
        '                (frame.f_code.co_name, name)\n'
        "\n"
        "def test_transport_fetch_digest_mismatch_sanitizes(\n"
        "        monkeypatch):\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_digest.txt")\n'
        "    witness.write_text(value, encoding=\"utf-8\")\n"
        '    body = (\'{"schema":"x","note":"%s"}\'\n'
        '            % value).encode("utf-8")\n'
        "    def reply(lease, argv, timeout=120):\n"
        '        return CompletedProcess(argv, 0, body, b"")\n'
        '    monkeypatch.setattr(j, "run_ssh_bytes", reply)\n'
        "    try:\n"
        '        j.fetch_transport_bytes(None, "/unused", "00" * 32)\n'
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("digest mismatch must refuse")\n'
        '    assert "transport receipt differs on guest" in message\n'
        "    del value, witness, body, reply, message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_digest.txt"))\n'
        "    del tb\n"
        "\n"
        "def test_transport_fetch_parse_failure_sanitizes(\n"
        "        monkeypatch):\n"
        '    value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(\n"
        '        "secret_witness_parse.txt")\n'
        "    witness.write_text(value, encoding=\"utf-8\")\n"
        '    body = (\'{"schema":"x","note":"%s","note":0}\'\n'
        '            % value).encode("utf-8")\n'
        "    want = hashlib.sha256(body).hexdigest()\n"
        "    def reply(lease, argv, timeout=120):\n"
        '        return CompletedProcess(argv, 0, body, b"")\n'
        '    monkeypatch.setattr(j, "run_ssh_bytes", reply)\n'
        "    try:\n"
        '        j.fetch_transport_bytes(None, "/unused", want)\n'
        "    except ValueError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("conflicting receipt must refuse")\n'
        '    assert "duplicate JSON key" in message\n'
        "    del value, witness, body, want, reply, message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_parse.txt"))\n'
        "    del tb\n",
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    proc = run_child_python(
        ["-m", "pytest", "-o", "addopts=",
         "-q", "-s", "-l", "--tb=long", "-p", "no:cacheprovider",
         str(scratch)],
        timeout=300, cwd=REPO,
        overrides={"PYTHONPATH": os.path.join(REPO, "tests", "vm"),
                   "PYTHONDONTWRITEBYTECODE": "1"},
        remove=(LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS"))
    assert proc.returncode == 0, \
        "the inner transport-fetch legs must pass:\n%s" % proc.stdout[-2000:]
    for witness in ("secret_witness_digest.txt",
                    "secret_witness_parse.txt"):
        value = (tmp_path / witness).read_text(
            encoding="utf-8").strip()
        assert len(value) == 10, \
            "the inner leg must witness its secret (%s)" % witness
        assert value not in proc.stdout + proc.stderr, \
            "raw guest value leaked into the failing output " \
            "(%s)" % witness


def test_offline_failed_worker_rows_retain_no_raw_guest_bytes(tmp_path):
    """Failing row/cycle verdicts leave no raw guest bytes in ANY frame.

    Four mocked eligible-leg runs fail, each carrying a
    runtime-generated pointer-shaped secret: a poisoned
    receipt `cleanup`, a poisoned receipt row, a worker
    receipt outside the pinned field set, and a
    three-cycle transport export. Each must refuse with
    its own NAMED refusal AND retain the secret in NO
    frame's locals. Every inner test drives the REAL
    `_positive_owned_cycles` (mocked SSH) and walks the
    REAL failing frames WITHOUT deleting the driver's
    copy first: the test's own staging lives in a
    module-level box (never in test-frame locals), so
    only the derived diagnostic deletes before the walk
    while every production frame is walked intact. The
    inner pytest runs THREE times — under default flags,
    `-l --tb=long`, and `-l --tb=long -vv` — for all
    leakage surfaces; each secret is generated at runtime
    — never a source literal — so echoed source cannot
    mask a leak. The outer leg requires the inner run
    green with every secret value nowhere in its full
    output, on all surfaces.
    """
    scratch = tmp_path / "test_worker_rows_receipt.py"
    scratch.write_text(
        "from pathlib import Path\n"
        "from subprocess import CompletedProcess\n"
        "import hashlib\n"
        "import json\n"
        "import os\n"
        "import pytest\n"
        "import secrets\n"
        "import traceback\n"
        "\n"
        'pytest.register_assert_rewrite("test_journal")\n'
        "import test_journal as j\n"
        "\n"
        "def _assert_frames_clean(tb, witness):\n"
        "    secret = Path(witness).read_text(\n"
        "        encoding=\"utf-8\").strip()\n"
        '    assert secret.startswith("0x") and len(secret) == 10\n'
        "    for frame, _ in traceback.walk_tb(tb):\n"
        "        for name, value in frame.f_locals.items():\n"
        "            assert secret not in repr(value), \\\n"
        '                (frame.f_code.co_name, name)\n'
        "\n"
        "class Box: pass\n"
        "BOX = Box()\n"
        "# Staging lives in BOX (never in test-frame locals),\n"
        "# and the builders below RETURN before the driver\n"
        "# runs — so no walked frame holds repro staging.\n"
        "\n"
        "def _prepare(witness_name, poison):\n"
        '    BOX.value = "0x" + secrets.token_hex(4)\n'
        "    witness = Path(__file__).with_name(witness_name)\n"
        "    witness.write_text(BOX.value, encoding=\"utf-8\")\n"
        "    exports = j._sample_exports()\n"
        '    t = exports["transport"]\n'
        '    t["module_sha256"] = j._file_sha256(\n'
        "        os.path.abspath(j.__file__))\n"
        '    t["runner_sha256"] = j._file_sha256(os.path.join(\n'
        '        j.REPO, "tests", "confidential", "owned_region.py"))\n'
        '    t["oracle_source_sha256"] = j._file_sha256(os.path.join(\n'
        '        j.REPO, "tests", "kernel",\n'
        '        "memveil_region_oracle.c"))\n'
        "    bad = j._sample_worker_receipt(epoch=\"100\")\n"
        '    if poison == "cleanup":\n'
        '        bad["cleanup"] = BOX.value\n'
        '    elif poison == "rows":\n'
        '        bad["rows"] = [["shared", "4", 0],\n'
        '                       [BOX.value, "4", 0]]\n'
        '    elif poison == "shape":\n'
        '        bad["note"] = BOX.value\n'
        '    elif poison == "cycles":\n'
        '        t["cycles"] = t["cycles"][:3]\n'
        '        for item in t["cycles"]:\n'
        '            item["epoch"] = BOX.value\n'
        "    BOX.bad = json.dumps(bad).encode()\n"
        '    t["cycles"][0]["receipt_sha256"] = hashlib.sha256(\n'
        "        BOX.bad).hexdigest()\n"
        "    BOX.tbody = json.dumps(t).encode()\n"
        '    exports["transport_sha256"] = hashlib.sha256(\n'
        "        BOX.tbody).hexdigest()\n"
        "    BOX.export_text = json.dumps(exports)\n"
        "    BOX.replies = list(j._mocked_positive_replies())\n"
        "    for pos, r in enumerate(BOX.replies):\n"
        '        if "journal-gate-export" in r.stdout:\n'
        "            BOX.replies[pos] = CompletedProcess(\n"
        "                [], 0, BOX.export_text, \"\")\n"
        "    BOX.it = iter(BOX.replies)\n"
        "\n"
        "def _route(monkeypatch):\n"
        '    monkeypatch.setattr(j, "ship_tree", lambda *a: None)\n'
        '    monkeypatch.setattr(j, "binary_under_test",\n'
        '                        lambda: "unused")\n'
        "    monkeypatch.setenv(j.MODULE_VAR,\n"
        "                       os.path.abspath(j.__file__))\n"
        "    def routed(lease, argv, timeout=120):\n"
        '        if len(argv) == 1 and argv[0].startswith(\n'
        '                ("find ", "sh -c ")):\n'
        '            return CompletedProcess([], 0, "", "")\n'
        '        if argv[0] == "cat" and argv[1].endswith(\n'
        '                "/" + j.GATE_SENTINEL_NAME):\n'
        "            return CompletedProcess(\n"
        "                [], 0, j._gate_tokens[\n"
        '                    "/tmp/memveil-journal-gate"], "")\n'
        "        return next(BOX.it)\n"
        "    def routed_bytes(lease, argv, timeout=120):\n"
        '        if argv[-1].endswith("transport.json"):\n'
        "            return CompletedProcess(argv, 0, BOX.tbody, b\"\")\n"
        "        return CompletedProcess(argv, 0, BOX.bad, b\"\")\n"
        '    monkeypatch.setattr(j, "run_ssh", routed)\n'
        '    monkeypatch.setattr(j, "run_ssh_bytes", routed_bytes)\n'
        "\n"
        "def test_caller_frame_cleanup_secret_sanitizes(monkeypatch):\n"
        '    _prepare("secret_witness_caller.txt", "cleanup")\n'
        "    _route(monkeypatch)\n"
        "    try:\n"
        '        j._positive_owned_cycles(("x", "unused", "1"),\n'
        '                                 "/tmp/memveil-journal-gate")\n'
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("poisoned cleanup must refuse")\n'
        '    assert "cleanup is not unloaded" in message\n'
        "    del message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_caller.txt"))\n'
        "    del tb\n"
        "\n"
        "def test_caller_frame_rows_secret_sanitizes(monkeypatch):\n"
        '    _prepare("secret_witness_rows.txt", "rows")\n'
        "    _route(monkeypatch)\n"
        "    try:\n"
        '        j._positive_owned_cycles(("x", "unused", "1"),\n'
        '                                 "/tmp/memveil-journal-gate")\n'
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("poisoned row must refuse")\n'
        '    assert "direction is not admitted" in message\n'
        "    del message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_rows.txt"))\n'
        "    del tb\n"
        "\n"
        "def test_caller_frame_field_set_refusal_sanitizes(monkeypatch):\n"
        '    _prepare("secret_witness_shape.txt", "shape")\n'
        "    _route(monkeypatch)\n"
        "    try:\n"
        '        j._positive_owned_cycles(("x", "unused", "1"),\n'
        '                                 "/tmp/memveil-journal-gate")\n'
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("extra key must refuse")\n'
        '    assert "not the pinned field set" in message\n'
        "    del message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_shape.txt"))\n'
        "    del tb\n"
        "\n"
        "def test_caller_frame_cycles_refusal_sanitizes(monkeypatch):\n"
        '    _prepare("secret_witness_cycles.txt", "cycles")\n'
        "    _route(monkeypatch)\n"
        "    try:\n"
        '        j._positive_owned_cycles(("x", "unused", "1"),\n'
        '                                 "/tmp/memveil-journal-gate")\n'
        "    except AssertionError as exc:\n"
        "        tb = exc.__traceback__\n"
        "        message = str(exc)\n"
        "    else:\n"
        '        raise AssertionError("three cycles must refuse")\n'
        '    assert "even number from six to twenty" in message\n'
        "    del message\n"
        "    _assert_frames_clean(tb, Path(__file__).with_name(\n"
        '        "secret_witness_cycles.txt"))\n'
        "    del tb\n",
        encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    child_overrides = {
        "PYTHONPATH": os.path.join(REPO, "tests", "vm"),
        "PYTHONDONTWRITEBYTECODE": "1"}
    child_remove = (LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS")
    witnesses = ("secret_witness_caller.txt",
                 "secret_witness_rows.txt",
                 "secret_witness_shape.txt",
                 "secret_witness_cycles.txt")
    for surface, extra in (("default", []),
                           ("locals-long", ["-l", "--tb=long"]),
                           ("locals-long-vv",
                            ["-l", "--tb=long", "-vv"])):
        proc = run_child_python(
            ["-m", "pytest", "-o", "addopts=",
             "-q", "-s"] + extra + ["-p", "no:cacheprovider",
                                    str(scratch)],
            timeout=300, cwd=REPO, overrides=child_overrides,
            remove=child_remove)
        assert proc.returncode == 0, \
            "the inner rows legs must pass (%s):\n%s" % (
                surface, proc.stdout[-2000:])
        for witness in witnesses:
            value = (tmp_path / witness).read_text(
                encoding="utf-8").strip()
            assert len(value) == 10, \
                "the inner leg must witness its secret " \
                "(%s/%s)" % (surface, witness)
            assert value not in proc.stdout + proc.stderr, \
                "raw guest value leaked into the failing output " \
                "(%s/%s)" % (surface, witness)


def test_offline_nonstr_receipt_refuses_named_with_clean_frames(tmp_path):
    """Non-string cycle receipts refuse NAMED with clean frames.

    Five mocked eligible-leg runs fail, each carrying a
    non-string cycle receipt (null, a number, a boolean,
    a list, a dict — the driver-level repro shapes) plus
    a runtime-generated pointer-shaped secret smuggled
    in an extra transport key. Each must refuse with the
    NAMED receipt-name refusal AND retain the secret in
    NO frame's locals. Every inner test drives the REAL
    `_positive_owned_cycles` (mocked SSH) and walks the
    REAL failing frames WITHOUT deleting the driver's
    copy first: the test's own staging lives in a
    module-level box (never in test-frame locals), so
    only the derived diagnostic deletes before the walk
    while every production frame is walked intact. The
    inner pytest runs THREE times — under default flags,
    `-l --tb=long`, and `-l --tb=long -vv` — for all
    leakage surfaces; each secret is generated at
    runtime — never a source literal — so echoed source
    cannot mask a leak. The outer leg requires the
    inner run green with every secret value nowhere in
    its full output, on all surfaces.
    """
    cases = (("none", "None"), ("number", "0"),
             ("boolean", "True"), ("list", '["x"]'),
             ("dict", '{"k": "v"}'))
    parts = [
        "from pathlib import Path",
        "from subprocess import CompletedProcess",
        "import hashlib",
        "import json",
        "import os",
        "import pytest",
        "import secrets",
        "import traceback",
        "",
        'pytest.register_assert_rewrite("test_journal")',
        "import test_journal as j",
        "",
        "def _assert_frames_clean(tb, witness):",
        "    secret = Path(witness).read_text(",
        "        encoding=\"utf-8\").strip()",
        '    assert secret.startswith("0x") and len(secret) == 10',
        "    for frame, _ in traceback.walk_tb(tb):",
        "        for name, value in frame.f_locals.items():",
        "            assert secret not in repr(value), \\",
        "                (frame.f_code.co_name, name)",
        "",
        "class Box: pass",
        "BOX = Box()",
        "# Staging lives in BOX (never in test-frame locals),",
        "# and the builders below RETURN before the driver",
        "# runs — so no walked frame holds repro staging.",
        "",
        "def _prepare(witness_name, bad_receipt):",
        '    BOX.value = "0x" + secrets.token_hex(4)',
        "    witness = Path(__file__).with_name(witness_name)",
        "    witness.write_text(BOX.value, encoding=\"utf-8\")",
        "    exports = j._sample_exports()",
        '    t = exports["transport"]',
        '    t["module_sha256"] = j._file_sha256(',
        "        os.path.abspath(j.__file__))",
        '    t["runner_sha256"] = j._file_sha256(os.path.join(',
        '        j.REPO, "tests", "confidential", "owned_region.py"))',
        '    t["oracle_source_sha256"] = j._file_sha256(os.path.join(',
        '        j.REPO, "tests", "kernel",',
        '        "memveil_region_oracle.c"))',
        '    t["cycles"][1]["receipt"] = bad_receipt',
        '    t["extra_note"] = BOX.value',
        "    bad = j._sample_worker_receipt(epoch=\"100\")",
        "    BOX.bad = json.dumps(bad).encode()",
        "    BOX.tbody = json.dumps(t).encode()",
        '    exports["transport_sha256"] = hashlib.sha256(',
        "        BOX.tbody).hexdigest()",
        "    BOX.export_text = json.dumps(exports)",
        "    BOX.replies = list(j._mocked_positive_replies())",
        "    for pos, r in enumerate(BOX.replies):",
        '        if "journal-gate-export" in r.stdout:',
        "            BOX.replies[pos] = CompletedProcess(",
        "                [], 0, BOX.export_text, \"\")",
        "    BOX.it = iter(BOX.replies)",
        "",
        "def _route(monkeypatch):",
        '    monkeypatch.setattr(j, "ship_tree", lambda *a: None)',
        '    monkeypatch.setattr(j, "binary_under_test",',
        '                        lambda: "unused")',
        "    monkeypatch.setenv(j.MODULE_VAR,",
        "                       os.path.abspath(j.__file__))",
        "    def routed(lease, argv, timeout=120):",
        "        if len(argv) == 1 and argv[0].startswith(",
        '                ("find ", "sh -c ")):',
        '            return CompletedProcess([], 0, "", "")',
        '        if argv[0] == "cat" and argv[1].endswith(',
        '                "/" + j.GATE_SENTINEL_NAME):',
        "            return CompletedProcess(",
        "                [], 0, j._gate_tokens[",
        '                    "/tmp/memveil-journal-gate"], "")',
        "        return next(BOX.it)",
        "    def routed_bytes(lease, argv, timeout=120):",
        '        if argv[-1].endswith("transport.json"):',
        "            return CompletedProcess(argv, 0, BOX.tbody, b\"\")",
        "        return CompletedProcess(argv, 0, BOX.bad, b\"\")",
        '    monkeypatch.setattr(j, "run_ssh", routed)',
        '    monkeypatch.setattr(j, "run_ssh_bytes", routed_bytes)',
        "",
    ]
    for stem, literal in cases:
        parts.extend([
            "def test_nonstr_receipt_%s_refuses_named(monkeypatch):"
            % stem,
            '    _prepare("secret_witness_receipt_%s.txt", %s)'
            % (stem, literal),
            "    _route(monkeypatch)",
            "    try:",
            '        j._positive_owned_cycles(("x", "unused", "1"),',
            '                                 "/tmp/memveil-journal-gate")',
            "    except AssertionError as exc:",
            "        tb = exc.__traceback__",
            "        message = str(exc)",
            "    else:",
            '        raise AssertionError('
            '"non-string receipt must refuse")',
            '    assert "per-cycle receipt name missing or malformed" '
            "in message",
            "    del message",
            "    _assert_frames_clean(tb, Path(__file__).with_name(",
            '        "secret_witness_receipt_%s.txt"))' % stem,
            "    del tb",
            "",
        ])
    scratch = tmp_path / "test_nonstr_receipt_frames.py"
    scratch.write_text("\n".join(parts), encoding="utf-8")
    # The child pytest must not inherit ambient
    # addopts (see the dispatcher-shape leg): drop
    # the env var and clear config-file addopts in
    # the child's own args.
    child_overrides = {
        "PYTHONPATH": os.path.join(REPO, "tests", "vm"),
        "PYTHONDONTWRITEBYTECODE": "1"}
    child_remove = (LEASE_VAR, SUBFLOOR_VAR, "PYTEST_ADDOPTS")
    witnesses = tuple("secret_witness_receipt_%s.txt" % stem
                      for stem, _ in cases)
    for surface, extra in (("default", []),
                           ("locals-long", ["-l", "--tb=long"]),
                           ("locals-long-vv",
                            ["-l", "--tb=long", "-vv"])):
        proc = run_child_python(
            ["-m", "pytest", "-o", "addopts=",
             "-q", "-s"] + extra + ["-p", "no:cacheprovider",
                                    str(scratch)],
            timeout=300, cwd=REPO, overrides=child_overrides,
            remove=child_remove)
        assert proc.returncode == 0, \
            "the inner receipt legs must pass (%s):\n%s" % (
                surface, proc.stdout[-2000:])
        for witness in witnesses:
            value = (tmp_path / witness).read_text(
                encoding="utf-8").strip()
            assert len(value) == 10, \
                "the inner leg must witness its secret " \
                "(%s/%s)" % (surface, witness)
            assert value not in proc.stdout + proc.stderr, \
                "raw guest value leaked into the failing output " \
                "(%s/%s)" % (surface, witness)


def test_offline_scrub_preserves_consumed_guest_shapes():
    """Scrubbed stdout still carries every legitimate consumed shape.

    Text consumers read scrubbed stdout, so each shape a
    leg consumes — releases, tracer version, cpuinfo
    flags, module listings, orphan names, claim tokens,
    checksum lines, the export JSON, and the refusal
    needles — is pinned censor-identical: scrubbing can
    neither flip a verdict nor hide a negative needle.
    """
    from subprocess import CompletedProcess

    shapes = [
        "7.0.0-43-generic",
        "6.8.0-147-generic",
        _tracer_lock_version(),
        "processor : 0\nflags : fpu vme pse tsc\n",
        "module_a module_b",
        "memveil_region_oracle",
        "/tmp/memveil-journal-gate-claimed-%s\x00" % ("ab" * 16),
        "gate-claimed-%s" % ("ab" * 16),
        "cd" * 16,
        "%s  memveil\n" % ("e3" * 32),
        "attached shared_bytes",
        "shared_bytes",
        json.dumps(_sample_exports(), sort_keys=True),
        json.dumps(_sample_worker_receipt(), sort_keys=True),
    ]
    for shape in shapes:
        assert censor(shape) == shape, shape[:60]
        proc = CompletedProcess([], 0, shape, "")
        scrub_guest_proc(proc)
        assert proc.stdout == shape, shape[:60]
    # A present confidential flag survives the scrub: the
    # ordinary-guest negative cannot go blind.
    flagged = "flags : fpu sev_snp tdx_guest\n"
    assert censor(flagged) == flagged
    assert {"sev", "sev_snp", "tdx_guest"} & \
        set(censor(flagged).split())
    # Bytes mode preserves the same shapes losslessly.
    for shape in shapes:
        raw = CompletedProcess([], 0, shape.encode("utf-8"), b"")
        scrub_guest_proc(raw)
        assert raw.stdout == shape.encode("utf-8"), shape[:60]
