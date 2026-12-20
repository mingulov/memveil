#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Late-attach conversion checks on the packaged journal profile.

Offline reduction semantics run offline: attaching after
conversions already happened must separate already-shared pool
baseline from new conversions, allocation release from
reprivatization, and known observed subsets from guest-wide
totals. Ordinary legs run here: the external range manifest is
validated against the frozen range-manifest schema and bound to
the packaged journal-candidate profile plus the late-attach
required case set; the built binary must refuse
conversion-journal collection with the frozen admission code
before creating any output; the frozen pre-attach capture must
render zero requests with pre-window conversions excluded and
baseline/terminal unknown; synthetic owned-native ledgers must
agree exactly with caller-labelled observations; and rendered
reports must leave persistent identity, outstanding ranges, and
state unions explicitly unavailable.

The live late-attach flow on an admitted guest stays gated:
without an admitted target it is reported absent and
unattempted, never probed.

Requires MEMVEIL_CONFIDENTIAL_LATE_ATTACH=1 plus
MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST naming the external
manifest. Unarmed runs exit 77; armed runs with missing or
invalid inputs fail. The manifest is consumed read-only and no
leg writes into the product checkout.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIDENTIAL = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(CONFIDENTIAL))
sys.path.insert(0, CONFIDENTIAL)
sys.path.insert(0, os.path.join(REPO, "tests", "cli"))
sys.path.insert(0, os.path.join(REPO, "tools"))

from owned_qualification import read_json  # noqa: E402
from owned_region import compare_observations, parse_ledger  # noqa: E402
from memveil_bin import resolve_memveil_bin  # noqa: E402
from manifest import load_manifest  # noqa: E402

LABEL = "confidential-late-attach"
ARMING = "MEMVEIL_CONFIDENTIAL_LATE_ATTACH"
MANIFEST_VAR = "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST"
FROZEN_MANIFEST = "late-manifest.json"
FROZEN_CODE = "journal_profile_not_admitted"
PROVISIONAL_ID = "linux-7.0.14-x86-journal-provisional"
FLOOR_FIX = "needs kernel 6.11+"
UNADMITTED_FIX = "profile is not admitted for this host"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")

# Closed shape mirrored from the frozen range-manifest schema
# (schemas/confidential-range-manifest-v1.schema.json): the
# schema file is the oracle and is never edited here.
RANGE_FIELDS = frozenset({
    "contract", "candidate_manifest_sha256", "profile_id",
    "required_cases", "synthetic", "source_commit",
    "config_sha256", "btf_sha256", "oracle_source_commit",
    "oracle_module_sha256", "ordinary_transport_receipt_sha256",
})
SHA_FIELDS = (
    "candidate_manifest_sha256", "config_sha256", "btf_sha256",
    "oracle_module_sha256", "ordinary_transport_receipt_sha256",
)

# Cases this wrapper implements, read from the leg functions
# below (never guessed): `leg_pre_window_absent`
# (pre-window-absent), `leg_baseline_unknown`
# (baseline-unknown), `leg_late_owned_tuples`
# (late-owned-tuples), and `leg_unavailable_state`
# (request-only-state). The live-late-attach-flow cell in
# `main` is a harness cell, not a manifest case. An
# unrunnable required case is a manifest/implementation
# mismatch, never a silent skip (same philosophy as the
# stale-dir rule): frozen ⊆ manifest ⊆ known.
KNOWN_CASES = frozenset({
    "pre-window-absent", "baseline-unknown",
    "late-owned-tuples", "request-only-state",
})

# How each KNOWN_CASE is evidenced in this wrapper's
# output (read by the coverage meta-leg, never guessed):
# ordinary cases by their PASS leg line (four cases,
# four same-purpose legs; the live-late-attach-flow
# cell is a harness cell, not a manifest case).
# Every known case MUST appear here — a case with no
# leg and no receipt is the silent-case hole, never a
# quiet pass.
CASE_COVERAGE = {
    "pre-window-absent": (
        "leg", "%s: leg pre-window-absent: PASS" % LABEL),
    "baseline-unknown": (
        "leg", "%s: leg baseline-unknown: PASS" % LABEL),
    "late-owned-tuples": (
        "leg", "%s: leg late-owned-tuples: PASS" % LABEL),
    "request-only-state": (
        "leg", "%s: leg unavailable-state: PASS" % LABEL),
}


def fail(reason):
    print("FAIL %s: %s" % (LABEL, reason))
    return 1


def _sanitize_reason(text):
    """FAIL-line reason: bounded printable run, no control bytes."""
    cleaned = "".join(
        char if 32 <= ord(char) < 127 else "?" for char in str(text))
    return cleaned[:200]


def read_external_manifest(path):
    raw = Path(path)
    if raw.is_symlink() or not raw.is_file():
        raise ValueError("manifest is not a regular file")
    if raw.stat().st_size > 65536:
        raise ValueError("manifest exceeds document bound")
    data = raw.read_bytes()

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate manifest key")
            result[key] = value
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def validate_range_manifest(doc):
    if not isinstance(doc, dict) or set(doc) != RANGE_FIELDS:
        raise ValueError("manifest fields or shape mismatch")
    if doc["contract"] != "memveil-confidential-range/1":
        raise ValueError("manifest contract mismatch")
    for field in SHA_FIELDS:
        if not isinstance(doc[field], str) or not HEX64.match(doc[field]):
            raise ValueError("manifest digest field invalid")
    if not isinstance(doc["source_commit"], str) or not HEX40.match(
            doc["source_commit"]):
        raise ValueError("manifest source commit invalid")
    if not isinstance(doc["oracle_source_commit"], str) or not HEX40.match(
            doc["oracle_source_commit"]):
        raise ValueError("manifest oracle source invalid")
    if not isinstance(doc["profile_id"], str) or not 1 <= len(
            doc["profile_id"]) <= 128:
        raise ValueError("manifest profile id invalid")
    if ".." in doc["profile_id"] or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]*", doc["profile_id"]):
        raise ValueError(
            "manifest profile id escapes the packaged profile dir")
    cases = doc["required_cases"]
    # The per-element check runs BEFORE the set
    # construction: an unhashable element (a list)
    # refuses with the NAMED reason instead of
    # surfacing a raw `TypeError` from `set()`.
    if (not isinstance(cases, list) or not 1 <= len(cases) <= 16
            or any(not isinstance(case, str) or len(case) > 64
                   for case in cases)
            or len(set(cases)) != len(cases)):
        raise ValueError("manifest required cases invalid")
    if not isinstance(doc["synthetic"], bool):
        raise ValueError("manifest synthetic flag invalid")


def _load_bound_candidate(data):
    """Validate sha-bound bytes through the candidate loader.

    The wrapper's manifest-bound bytes are copied to a
    private file (`mkstemp`: `O_EXCL`, `0o600`, fixed system
    temp dir) and the existing candidate loader parses THOSE
    bytes: a swap of the shared manifest file after the
    wrapper's read cannot change what is validated or bound.
    No `expected_digest` is needed — the bytes are already
    bound and the private file cannot be swapped. The
    loader's returned document is the single parsed source
    for every binding check; the tmp file is removed
    afterwards, best-effort, without masking failures.
    """
    fd, tmp = tempfile.mkstemp(prefix="mv-candidate-",
                               dir=tempfile.gettempdir())
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        try:
            return load_manifest(Path(tmp))
        except ValueError as exc:
            raise ValueError(
                "candidate manifest rejected by the candidate "
                "loader: %s" % exc)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def bind_candidate_or_synthetic(doc, binary):
    candidate = os.environ.get("MV_CANDIDATE_MANIFEST")
    if not candidate:
        if doc["synthetic"] is not True:
            raise ValueError(
                "non-synthetic manifest needs candidate inputs")
        return "synthetic-dev", None
    raw = Path(candidate)
    if raw.is_symlink() or not raw.is_file():
        raise ValueError("candidate manifest unreadable")
    data = raw.read_bytes()
    if len(data) > 1048576:
        raise ValueError("candidate manifest exceeds bound")
    if hashlib.sha256(data).hexdigest() != doc["candidate_manifest_sha256"]:
        raise ValueError("manifest does not bind this candidate")
    # Single-read validation: the loader parses the private
    # copy of these exact bytes, and its returned document is
    # the single parsed source below — no parse-then-reload.
    # The loader guarantees the sealed shape (dict, source
    # commit, files closure), so only the manifest/binary
    # bindings are checked here.
    parsed = _load_bound_candidate(data)
    if parsed["source"]["commit"] != doc["source_commit"]:
        raise ValueError("manifest does not bind candidate source")
    files = parsed["files"]
    want = files.get("bin/memveil")
    if not isinstance(want, str) or not HEX64.match(want):
        raise ValueError("candidate closure does not bind bin/memveil")
    with open(binary, "rb") as stream:
        found = hashlib.sha256(stream.read()).hexdigest()
    if found != want:
        raise ValueError(
            "binary under test is outside the candidate closure")
    return "candidate-bound", files


def _inside_root(resolved, root):
    """True when a resolved path stays inside its root (never escapes)."""
    return resolved == root or resolved.startswith(root + os.sep)


def packaged_profile_path(binary, profile_id):
    """Root-contained packaged profile path plus bundle-mode flag.

    The profile consumed is the one beside the binary under
    test when the binary lives in a bundle layout
    (`dirname(binary)/../profiles/journal-candidates/<id>.json`
    present); otherwise the checkout `REPO/profiles/...`. The
    binary path resolves through symlinks first, so a linked
    binary binds the bundle holding the executed bytes.

    Either way the resolved path must stay inside the root the
    lookup started in: a bundle lookup must resolve INSIDE the
    binary's bundle dir (bundle mode), and the checkout lookup
    must resolve to exactly the checkout file (checkout mode).
    A symlink escaping its root — a bundle profile pointing at
    the checkout bytes, or any resolution leaving both roots —
    refuses loudly instead of silently reclassifying the run.
    """
    bundle_root = os.path.realpath(
        str(Path(os.path.realpath(binary)).parent.parent))
    bundle_path = os.path.join(
        bundle_root, "profiles", "journal-candidates",
        profile_id + ".json")
    checkout_path = os.path.join(
        os.path.realpath(REPO), "profiles", "journal-candidates",
        profile_id + ".json")
    if os.path.lexists(bundle_path):
        resolved = os.path.realpath(bundle_path)
        if not _inside_root(resolved, bundle_root):
            raise ValueError(
                "packaged profile escapes its bundle root; refusing "
                "to reclassify a bundle run as a checkout run")
        return Path(resolved), True
    resolved = os.path.realpath(checkout_path)
    if resolved != checkout_path:
        raise ValueError(
            "packaged profile escapes the checkout; refusing to "
            "consume bytes outside the packaged profile dir")
    return Path(resolved), False


def packaged_profiles_dir(binary, profile_id):
    """Resolved profiles dir for the admission legs' explicit probe.

    Bundle-first per `packaged_profile_path` (the same
    resolution, reused — never forked): the admission
    legs probe the SAME packaged bytes this run
    validated, with `--profiles-dir` pointing at the
    resolved dir. Implicit discovery would follow the
    BINARY location instead — an out-of-tree copy of
    the same bytes would refuse on the discovery
    branch rather than the packaged-profile gates
    (the ordinary-slice pin rationale: the wrapper
    proves packaged-profile behavior).
    """
    profile_path, _ = packaged_profile_path(binary, profile_id)
    return str(Path(profile_path).parent.parent)


def bind_closure_object(binary, bundle_mode, files):
    """Candidate-bound BPF object binding in BOTH modes; never skipped.

    When candidate-bound, the run verifies the packaged journal
    BPF object bytes against the candidate closure's
    `bpf/conversion_journal.bpf.o` entry in every mode: the
    bundle object for bundle runs, the checkout object for
    checkout runs. The object path follows the same root rule
    as the profile (bundle lookups stay inside the bundle dir,
    the checkout lookup resolves to exactly the checkout
    file); a removed object, an escaping symlink, or a missing
    closure entry refuses. Checkout trees carry no packaged
    object file, so checkout candidate-bound runs refuse here:
    candidate binding is a whole-closure claim and no mode may
    skip the object half of it.
    """
    if files is None:
        return
    key = "bpf/conversion_journal.bpf.o"
    want = files.get(key)
    if not isinstance(want, str) or not HEX64.match(want):
        raise ValueError(
            "candidate closure does not bind the packaged BPF object")
    if bundle_mode:
        root = os.path.realpath(
            str(Path(os.path.realpath(binary)).parent.parent))
    else:
        root = os.path.realpath(REPO)
    path = os.path.join(root, "bpf", "conversion_journal.bpf.o")
    resolved = os.path.realpath(path)
    if not _inside_root(resolved, root):
        raise ValueError(
            "packaged BPF object escapes its root; refusing to bind "
            "bytes outside the packaged object dir")
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError(
            "packaged BPF object is missing or not a regular file")
    found = hashlib.sha256(Path(resolved).read_bytes()).hexdigest()
    if found != want:
        raise ValueError(
            "packaged BPF object bytes differ from the candidate "
            "closure")


def _read_profile_bytes(path):
    """Single guarded read of the packaged profile bytes.

    The same guards as the shared evidence reader (no
    symlink, a regular file, the 64 KiB bound): the
    returned bytes are the only profile bytes this run
    digests or parses — no parse-then-re-read.
    """
    raw = Path(path)
    if raw.is_symlink() or not raw.is_file() or \
            raw.stat().st_size > 65536:
        raise ValueError("evidence file missing or outside bounds")
    return raw.read_bytes()


def parse_json_bytes(data):
    """Parse already-read bytes with duplicate-key refusal.

    The duplicate-key hook mirrors the shared evidence
    reader: a repeated key refuses loudly instead of
    collapsing to the last value.
    """
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate evidence key")
            result[key] = value
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def packaged_candidate_id():
    """The journal-candidate id the binary's default legs consume.

    Parsed from the `JOURNAL_CANDIDATE_ID` constant the binary
    honors (`src/platform/journal_profile.rs` in this
    checkout — the admission legs below run WITHOUT
    `--profile`, so they probe exactly this default
    profile). This lane exercises THE packaged provisional
    profile; an alternate id would split the validated
    file from the probed default. A future lane may relax
    this by threading `--profile` through the admission
    legs — out of scope here.
    """
    path = os.path.join(REPO, "src", "platform",
                        "journal_profile.rs")
    with open(path, encoding="utf-8") as stream:
        source = stream.read()
    found = re.findall(
        r"^pub const JOURNAL_CANDIDATE_ID: &str = \"([^\"]+)\";$",
        source, re.MULTILINE)
    if len(found) != 1 or ".." in found[0] or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]*", found[0]):
        raise ValueError(
            "packaged candidate id is not declared exactly once")
    return found[0]


def bind_profile_and_cases(doc, binary, files):
    profile_id = doc["profile_id"]
    if ".." in profile_id or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]*", profile_id):
        raise ValueError(
            "manifest profile id escapes the packaged profile dir")
    profile_path, bundle_mode = packaged_profile_path(binary,
                                                      profile_id)
    # Single-read binding: these bytes are the ONLY profile
    # bytes this run digests or parses — the closure digest
    # below and this parse consume the same read, so a swap
    # between them cannot verify original bytes while
    # parsing tampered ones.
    profile_bytes = _read_profile_bytes(profile_path)
    profile = parse_json_bytes(profile_bytes)
    if profile.get("profile_id") != profile_id:
        raise ValueError(
            "packaged profile id does not match manifest profile id")
    # Ordinary-slice pin (an additional check after the F1
    # containment + identity comparison above, which stay as
    # defense in depth): the admission legs run the binary
    # default, so the manifest must name THE packaged
    # candidate id — anything else validated one file while
    # probing another.
    if profile_id != packaged_candidate_id():
        raise ValueError(
            "manifest profile id is not the packaged candidate id "
            "(ordinary-slice pin: alternate ids need a --profile "
            "lane)")
    if profile.get("contract") != "memveil-journal-profile/1":
        raise ValueError("packaged profile contract mismatch")
    if profile.get("evidence_class") != "source_reviewed_provisional":
        raise ValueError("packaged profile evidence class mismatch")
    if profile.get("effect") != "request_only":
        raise ValueError("packaged profile is not request-only")
    if profile.get("status") != "unadmitted":
        raise ValueError(
            "packaged profile status is %r, want unadmitted"
            % profile.get("status"))
    frozen = read_json(
        Path(REPO) / "tests" / "fixtures" / "journal" / FROZEN_MANIFEST)
    missing = [case for case in frozen["required_cases"]
               if case not in doc["required_cases"]]
    if missing:
        raise ValueError("manifest lacks required cases")
    unknown = [case for case in doc["required_cases"]
               if case not in KNOWN_CASES]
    if unknown:
        raise ValueError(
            "manifest names required cases outside the implemented set")
    owned = sorted(key for key, value in profile["caller_labels"].items()
                   if value == "owned")
    if not owned:
        raise ValueError("packaged profile names no owned caller")
    if files is not None:
        key = "profiles/journal-candidates/%s.json" % profile_id
        want = files.get(key)
        if not isinstance(want, str) or not HEX64.match(want):
            raise ValueError(
                "candidate closure does not bind the packaged profile")
        found = hashlib.sha256(profile_bytes).hexdigest()
        if found != want:
            raise ValueError(
                "packaged profile bytes differ from the candidate "
                "closure")
    bind_closure_object(binary, bundle_mode, files)
    return profile, owned[0], bundle_mode


def run_binary(binary, args, timeout=120):
    return subprocess.run([binary] + args, capture_output=True, text=True,
                          encoding="utf-8", cwd=REPO, timeout=timeout)


def leg_admission_refusals(binary, profiles_dir):
    with tempfile.TemporaryDirectory() as tmp:
        for verb in ("record", "top", "qualify"):
            target = os.path.join(tmp, verb)
            proc = run_binary(binary, [verb, "--output", target,
                                       "--capability", "conversion-journal",
                                       "--profile", PROVISIONAL_ID,
                                       "--profiles-dir", profiles_dir])
            if proc.returncode != 3 or FROZEN_CODE not in proc.stderr:
                raise ValueError(
                    "%s journal selection did not refuse typed" % verb)
            # Packaged-profile gates only: the floor gate
            # (branch 2) below the 6.11 floor, the status gate
            # (branch 3) on eligible hosts. The missing-file
            # discovery refusal is NOT accepted here: it would
            # mask a missing input as a pass. The profiles
            # dir passes EXPLICITLY (the resolved packaged
            # dir — bundle-first), so an out-of-tree binary
            # copy probes the same packaged profile.
            if verb in ("record", "top") and \
                    FLOOR_FIX not in proc.stderr and \
                    UNADMITTED_FIX not in proc.stderr:
                raise ValueError(
                    "%s refusal names no documented gate" % verb)
            # `lexists`: a dangling symlink is residue too
            # (`exists` passes it, like `test ! -e`).
            if os.path.lexists(target):
                raise ValueError(
                    "%s created output on refusal" % verb)
    print("%s: leg admission-refusals: PASS" % LABEL)


def leg_pre_window_absent(binary):
    fixture = os.path.join(REPO, "tests", "fixtures", "journal",
                           "pre-attach")
    proc = run_binary(binary, ["report", "--format", "json", fixture])
    if proc.returncode != 0:
        raise ValueError("pre-attach fixture did not render: %s"
                         % proc.stderr[-200:])
    report = json.loads(proc.stdout)
    journal = report["journal"]
    if journal["requests"] != "0" or journal["successes"] != "0":
        raise ValueError("pre-attach render shows requests")
    if report["metrics"] or report["findings"]:
        raise ValueError("pre-attach render shows metrics/findings")
    if not any("pre-attach conversions are excluded" in line
               for line in report["limitations"]):
        raise ValueError("pre-attach exclusion is not disclosed")
    if journal["shared_bytes"] is not None:
        raise ValueError("pre-attach shared range state is not null")
    if journal["unreverted_ranges"] is not None:
        raise ValueError("pre-attach outstanding ranges are not null")
    print("%s: leg pre-window-absent: PASS" % LABEL)


def leg_baseline_unknown(binary):
    fixture = os.path.join(REPO, "tests", "fixtures", "journal",
                           "pre-attach")
    proc = run_binary(binary, ["report", "--format", "json", fixture])
    if proc.returncode != 0:
        raise ValueError("pre-attach fixture did not render")
    report = json.loads(proc.stdout)
    baseline = report["quality"]["baseline"]
    terminal = report["quality"]["terminal"]
    if baseline["status"] != "unavailable" or not baseline["reason"]:
        raise ValueError("baseline is not explicitly unknown")
    if terminal["status"] != "unavailable" or not terminal["reason"]:
        raise ValueError("terminal is not explicitly unproved")
    print("%s: leg baseline-unknown: PASS" % LABEL)


def leg_late_owned_tuples(caller):
    ledger = ("epoch=23 ordinal=1 direction=shared pages=2 result=0\n"
              "epoch=23 ordinal=2 direction=private pages=2 result=0\n")
    native = parse_ledger(ledger, 23, 2)
    if native != [("shared", "2", 0), ("private", "2", 0)]:
        raise ValueError("native tuple sequence mismatch")
    compare_observations(native, [
        {"direction": "shared", "pages": "2", "result": 0,
         "caller": caller},
        {"direction": "private", "pages": "2", "result": 0,
         "caller": caller},
    ], caller)
    print("%s: leg late-owned-tuples: PASS" % LABEL)


def leg_unavailable_state(binary):
    fixture = os.path.join(REPO, "tests", "fixtures", "journal", "success")
    proc = run_binary(binary, ["report", "--format", "json", fixture])
    if proc.returncode != 0:
        raise ValueError("success fixture did not render")
    report = json.loads(proc.stdout)
    journal = report["journal"]
    if journal["shared_bytes"] is not None:
        raise ValueError("rendered shared range state is not null")
    if journal["unreverted_ranges"] is not None:
        raise ValueError("rendered outstanding ranges are not null")
    if journal["state_reason"] != "request_only_source":
        raise ValueError("rendered state reason mismatch")
    pointer = re.compile(r"0x[0-9a-fA-F]{4,}")
    if pointer.search(json.dumps(report)):
        raise ValueError("json render leaks a pointer")
    print("%s: leg unavailable-state: PASS" % LABEL)


def main():
    if os.environ.get(ARMING) != "1":
        print("%s: SKIP: requires %s=1 with an external range "
              "manifest" % (LABEL, ARMING))
        return 77
    manifest_path = os.environ.get(MANIFEST_VAR)
    if not manifest_path:
        return fail("armed but %s is unset" % MANIFEST_VAR)
    try:
        try:
            binary = resolve_memveil_bin()
        except SystemExit:
            raise ValueError("binary selector refused MEMVEIL_BIN")
        if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
            raise ValueError("binary under test is missing")
        doc = read_external_manifest(manifest_path)
        validate_range_manifest(doc)
        print("%s: leg manifest-shape: PASS" % LABEL)
        mode, files = bind_candidate_or_synthetic(doc, binary)
        print("%s: leg manifest-binding: PASS (%s)" % (LABEL, mode))
        profile, caller, bundle_mode = bind_profile_and_cases(
            doc, binary, files)
        if bundle_mode and files is not None:
            binding = "; bundle-bound"
        elif bundle_mode:
            binding = "; bundle-unbound"
        else:
            binding = ""
        print("%s: leg packaged-profile: PASS (%s unadmitted%s)"
              % (LABEL, profile["profile_id"], binding))
        profiles_dir = packaged_profiles_dir(binary, doc["profile_id"])
        leg_admission_refusals(binary, profiles_dir)
        leg_pre_window_absent(binary)
        leg_baseline_unknown(binary)
        leg_late_owned_tuples(caller)
        leg_unavailable_state(binary)
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            subprocess.SubprocessError) as exc:
        return fail("missing, invalid or mismatched evidence (%s: %s)"
                    % (type(exc).__name__, _sanitize_reason(exc)))
    print("%s: cell live-late-attach-flow: ABSENT: no admitted "
          "confidential target provided; unattempted" % LABEL)
    print("%s: PASS: 8 ordinary legs green; pre-window absent and "
          "baseline unknown; 1 cell leg absent/unattempted" % LABEL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
