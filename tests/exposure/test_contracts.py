#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Sealed exposure record contracts: seal gating, containment, settlement.

Offline contract checks over the exposure fixtures in
``fixtures/contracts/``. Every helper here is pure standard
library code over persisted bytes: facts replay only from
the sealed event lines, an unsealed snapshot can never
satisfy a rule, duplicate evidence and mixed epochs are
rejected, and a snapshot without terminal evidence stays
partial. The Rust modules implement the same contract;
this file is their independent oracle.
"""

import bisect
import hashlib
import json
import os
import re

import jsonschema
import pytest

TESTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(TESTS)
FIX = os.path.join(TESTS, "exposure", "fixtures", "contracts")

U64MAX = 18446744073709551615
U64RE = re.compile(r"(0|[1-9][0-9]{0,19})")
HEX64RE = re.compile(r"[0-9a-f]{64}")
OPAQUE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

FROZEN_SEMANTICS = ("request", "result", "inventory", "lifecycle",
                    "state", "native_rejection")
FROZEN_PEER = ("none-observed", "host-device", "device-or-subsystem",
               "device", "host-hypervisor", "host-tdx-module",
               "host-or-paravisor")
FROZEN_PHASE = ("boot", "pre_attach", "observed")
FROZEN_STATUS = ("available", "partial", "unavailable",
                 "not_applicable", "disabled")
FROZEN_SUBJECT = ("guest-kernel-memory-management", "guest-direct-map",
                  "guest-kernel-allocator", "guest-driver-virtio",
                  "guest-driver-dma", "guest-kernel-cc-platform",
                  "guest-kernel-vmbus", "guest-configuration",
                  "capture-evidence")
FROZEN_CELL = ("ordinary-linux", "sev-snp", "tdx-standalone",
               "hyper-v")
FROZEN_REASON = ("none", "channel-not-recorded", "adapter-unimplemented", "no-safe-source",
                 "lease-pending", "access-denied", "hook-absent",
                 "cell-unselected", "quarantined",
                 "not-applicable-platform")
FROZEN_CLOCK = ("guest_monotonic_active", "guest_boottime_elapsed",
                "external_trusted_interval")
WINDOW_CLOCK_DOMAIN = "guest_monotonic_active"
FROZEN_NAMESPACE = ("guest_virtual", "guest_physical", "session_token",
                    "interface_register", "channel_relid", "not_applicable")
FROZEN_OBJECT_CLASS = ("queue", "buffer", "channel", "mapping",
                       "heap_object")
FROZEN_LIFECYCLE = ("created", "live", "released", "quarantined",
                    "unknown")
FROZEN_UNITS = ("bytes", "count", "unknown")
FROZEN_POLICY_RESULT = ("conforms", "deviates_known", "violates",
                        "inconclusive", "unavailable")
FROZEN_COMPATIBILITY = ("compatible", "incompatible", "unavailable")
FROZEN_MEASUREMENT = ("observed", "derived", "estimated")
FROZEN_CORRELATION = ("direct", "unpaired")
QUALITY_CHANNELS = ("detail", "aggregate", "identity", "baseline",
                    "terminal")
SESSION_CHANNELS = ("detail", "aggregate", "correlation", "baseline",
                    "terminal")

INTEGRITY_KEYS = ("algorithm", "events_bytes", "line_count",
                  "first_seq", "last_seq", "events_sha256", "kinds")
SEAL_KINDS = ("bounce_attempt", "map_result", "unmap", "copy",
              "sync_request", "transition_result", "pool_sample",
              "gap", "marker", "counter_snapshot", "exposure_fact")

# Snapshot event-line bound in bytes, content plus terminator. Matches
# the capture reader's line bound exactly: one snapshot entry carries
# exactly one physical line under the same 64 KiB budget.
SNAPSHOT_MAX_LINE_BYTES = 65536

# Each catalog source with its owning capability.
SOURCE_CAPABILITIES = {
    "sharing-census": "census",
    "object-lineage": "object-lifetimes",
    "dma-virtio-paths": "dma-paths",
    "heap-dmabuf-objects": "shared-buffers",
    "ghcb-exceptions": "host-interfaces",
    "tdx-conversions": "host-interfaces",
    "tdx-ve-metadata": "host-interfaces",
    "vmbus-channels": "host-interfaces",
    "mapping-inventory-scan": "mapping-inventory",
    "egress-controls": "exposure-context",
    "conversion-requests": "conversion-journal",
}

COVERAGE_SOURCE_REQUIRED = ("source_id", "capability", "profile_id",
                            "subject_id", "platform_cell",
                            "address_namespace", "phase", "status",
                            "reason", "window", "quality")
EXPOSURE_FACT_REQUIRED = ("evidence_id", "source_id", "epoch",
                          "operation_id", "kind", "direction",
                          "generation", "offset", "length_bytes",
                          "native_result", "caller_class", "peer_class",
                          "clock_domain", "observed_interval",
                          "semantics", "quality")


class DuplicateKeyError(ValueError):
    """One JSON object repeats a key; the seal path refuses these."""


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise DuplicateKeyError("duplicate key %r" % key)
        obj[key] = value
    return obj


I64RE = re.compile(r"-?(0|[1-9][0-9]*)")
MAX_JSON_DEPTH = 64


def _strict_int(text):
    """A bare integer exactly like the Rust seal parser: no leading
    zeros, no fraction or exponent (those never reach this hook),
    and within i64. ``-0`` parses to 0, as in Rust."""
    if not I64RE.fullmatch(text):
        raise ValueError("non-canonical integer %r" % text)
    number = int(text)
    if not I64MIN <= number <= I64MAX:
        raise ValueError("integer %r outside i64" % text)
    return number


def _refuse_float(text):
    raise ValueError("non-integer number %r" % text)


def _refuse_constant(text):
    raise ValueError("unknown constant %r" % text)


def _walk_strict(node):
    """Refuse lone surrogates and depth over 64, like the Rust parser.

    The walk is iterative so a hostile nesting level refuses
    instead of exhausting the interpreter stack. The root counts
    as depth 0 and each nesting level adds one: a value at depth
    65 refuses, exactly matching the Rust depth check.
    """
    stack = [(node, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("value too deep")
        if isinstance(value, str):
            for char in value:
                if 0xD800 <= ord(char) <= 0xDFFF:
                    raise ValueError("lone surrogate in string")
        elif isinstance(value, dict):
            for key, item in value.items():
                for char in key:
                    if 0xD800 <= ord(char) <= 0xDFFF:
                        raise ValueError("lone surrogate in key")
                stack.append((item, depth + 1))
        elif isinstance(value, list):
            for item in value:
                stack.append((item, depth + 1))


def loads_strict(text):
    """Parse JSON exactly like the seal's Rust parser.

    Duplicate keys, floats, exponents, unknown constants,
    non-canonical or overflowing integers, lone surrogates,
    and nesting past 64 refuse; anything the Rust parser
    rejects raises ``ValueError`` here.
    """
    try:
        parsed = json.loads(text, object_pairs_hook=_unique_object,
                            parse_int=_strict_int,
                            parse_float=_refuse_float,
                            parse_constant=_refuse_constant)
    except RecursionError as err:
        raise ValueError("value too deep") from err
    _walk_strict(parsed)
    return parsed


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as handle:
        return loads_strict(handle.read())


def check_u64(value, where):
    assert isinstance(value, str), "%s must be a decimal string" % where
    assert U64RE.fullmatch(value), "%s not canonical: %r" % (where, value)
    number = int(value)
    assert number <= U64MAX, "%s overflows u64" % where
    return number


def check_opaque_id(value, where):
    assert isinstance(value, str), "%s must be a string" % where
    assert OPAQUE_RE.fullmatch(value), \
        "%s not an opaque id: %r" % (where, value)


def check_quality(quality, where):
    assert isinstance(quality, dict), "%s must be an object" % where
    assert set(quality.keys()) == set(QUALITY_CHANNELS), \
        "%s channels" % where
    for channel in QUALITY_CHANNELS:
        node = quality[channel]
        assert isinstance(node, dict), \
            "%s.%s must be an object" % (where, channel)
        assert set(node.keys()) == {"status", "loss_count"}, \
            "%s.%s leaves" % (where, channel)
        assert node["status"] in ("complete_for_scope", "partial",
                                  "unavailable"), \
            "%s.%s status" % (where, channel)
        loss = node["loss_count"]
        if loss is not None:
            check_u64(loss, "%s.%s.loss_count" % (where, channel))


def check_session_quality(quality):
    assert set(quality.keys()) == set(SESSION_CHANNELS), \
        "session quality keeps the capture channels"
    assert quality["terminal"]["status"] in ("complete_for_scope",
                                             "partial", "unavailable",
                                             "not_applicable")


def terminal_reading(session):
    """The session terminal (status, loss-count-or-None) pair.

    Mirrors the Rust terminal reader exactly: the terminal block
    carries a string status plus a canonical-or-null loss count,
    and anything else raises instead of settling on a guess.
    """
    try:
        quality = session["quality"]
        terminal = quality["terminal"]
        status = terminal["status"]
        loss = terminal["loss_count"]
    except (KeyError, TypeError):
        raise ValueError("terminal block must carry status and loss")
    if not isinstance(status, str):
        raise ValueError("terminal status must be a string")
    if loss is None:
        return status, None
    try:
        return status, check_u64(loss, "terminal loss_count")
    except AssertionError as err:
        raise ValueError("terminal loss_count: %s" % err)


def snapshot_settled(session):
    """True only for a settled capture, mirroring Rust exactly.

    Settlement needs a complete terminal with known-zero loss
    on a finalized capture; anything else (including unknown
    loss) settles nothing. Malformed terminal blocks and
    non-boolean finalization raise like the Rust readers.
    """
    status, loss = terminal_reading(session)
    try:
        finalized = session["capture"]["finalized"]
    except (KeyError, TypeError):
        raise ValueError("capture must carry finalized")
    if not isinstance(finalized, bool):
        raise ValueError("finalized must be a boolean")
    return status == "complete_for_scope" and loss == 0 and finalized


def check_source_capability(entry):
    """The source's capability must be its catalog owner."""
    assert isinstance(entry["source_id"], str), "source id must be a string"
    assert entry["source_id"] in SOURCE_CAPABILITIES, "unknown source"
    assert SOURCE_CAPABILITIES[entry["source_id"]] == entry["capability"], \
        "source mismatch"


def check_missing_sources(entry):
    """Missing sources name catalog entries, never free slugs."""
    missing = entry["missing_sources"]
    assert isinstance(missing, list), "missing_sources must be an array"
    for source in missing:
        assert isinstance(source, str), "missing source must be a string"
        assert source in SOURCE_CAPABILITIES, \
            "unknown missing source %r" % source


def check_detail_gaps(entry):
    """Detail gaps name catalog entries, never free slugs."""
    gaps = entry["detail_gaps"]
    assert isinstance(gaps, list), "detail_gaps must be an array"
    for source in gaps:
        assert isinstance(source, str), "detail gap must be a string"
        assert source in SOURCE_CAPABILITIES, \
            "unknown detail gap %r" % source


def check_policy_result_arrays(entry):
    """Policy-result array fields hold string arrays, never scalars.

    Mirrors the report schema: each of the four fields is an
    array of strings, so a bare string refuses here as it does
    in the schema and in the Rust normalizer.
    """
    for field in ("evidence_ids", "missing_sources", "detail_gaps",
                  "exceptions_applied"):
        values = entry[field]
        assert isinstance(values, list), "%s must be an array" % field
        for value in values:
            assert isinstance(value, str), \
                "%s holds strings only" % field
    check_missing_sources(entry)
    check_detail_gaps(entry)


EXPOSURE_FACT_OPTIONAL = ("parent_operation_id",
                            "parent_operation_id_reason", "object_token",
                            "object_token_reason", "native_result_reason",
                            "length_bytes_reason")
I64MIN = -(2**63)
I64MAX = 2**63 - 1


def check_maybe_pairing(fact, base, where):
    """An absent key carries no reason; a null needs one; a value none."""
    reason_key = base + "_reason"
    valued = base in fact
    reasoned = reason_key in fact
    if not valued:
        assert not reasoned, "%s strays without %s" % (reason_key, base)
        return
    value = fact[base]
    if value is None:
        assert reasoned, "%s null needs %s" % (base, reason_key)
    else:
        assert isinstance(value, str), "%s must be a string" % where
        check_opaque_id(value, where)
        assert not reasoned, "%s strays beside a value" % reason_key
    if reasoned:
        check_opaque_id(fact[reason_key], reason_key)


def fact_fields_valid(fact):
    """True when every exposure-fact field keeps its frozen shape.

    Mirrors the event schema and the Rust snapshot path: the
    required keys are present, nothing unknown rides along, u64
    leaves are canonical, identifiers are bounded, closed labels
    stay in their frozen sets, the observed interval orders
    start before end, quality channels are well-formed, and each
    nullable leaf pairs with its reason key exactly when null.
    """
    try:
        if not isinstance(fact, dict):
            return False
        allowed = set(EXPOSURE_FACT_REQUIRED) | set(EXPOSURE_FACT_OPTIONAL)
        if set(fact.keys()) - allowed:
            return False
        for field in EXPOSURE_FACT_REQUIRED:
            assert field in fact, "missing fact field %s" % field
        check_opaque_id(fact["evidence_id"], "evidence_id")
        if fact["source_id"] not in SOURCE_CAPABILITIES:
            return False
        check_u64(fact["epoch"], "epoch")
        check_opaque_id(fact["operation_id"], "operation_id")
        check_opaque_id(fact["kind"], "kind")
        check_opaque_id(fact["direction"], "direction")
        check_u64(fact["generation"], "generation")
        check_u64(fact["offset"], "offset")
        if "length_bytes_reason" in fact:
            assert fact["length_bytes"] is None, "reason beside a length"
            check_opaque_id(fact["length_bytes_reason"],
                            "length_bytes_reason")
        else:
            check_u64(fact["length_bytes"], "length_bytes")
        check_opaque_id(fact["caller_class"], "caller_class")
        assert fact["peer_class"] in FROZEN_PEER, "unknown peer class"
        assert fact["clock_domain"] in FROZEN_CLOCK
        interval = fact["observed_interval"]
        assert isinstance(interval, dict), "interval must be an object"
        assert set(interval.keys()) == {"start", "end", "uncertainty"}, \
            "interval leaves"
        start = check_u64(interval["start"], "interval.start")
        end = check_u64(interval["end"], "interval.end")
        check_u64(interval["uncertainty"], "interval.uncertainty")
        assert start <= end, "interval start past end"
        assert fact["semantics"] in FROZEN_SEMANTICS
        check_quality(fact["quality"], "fact quality")
        check_maybe_pairing(fact, "parent_operation_id", "parent")
        check_maybe_pairing(fact, "object_token", "object token")
        native = fact["native_result"]
        reasoned = "native_result_reason" in fact
        if native is None:
            assert reasoned, "null native result needs a reason"
        else:
            assert isinstance(native, int) \
                and not isinstance(native, bool), "native type"
            assert I64MIN <= native <= I64MAX, "native range"
            assert not reasoned, "native reason strays beside a value"
        if reasoned:
            check_opaque_id(fact["native_result_reason"],
                            "native_result_reason")
    except (AssertionError, KeyError, TypeError):
        return False
    return True


ENVELOPE_FIELDS = ("schema_version", "session_id", "seq", "ts_ns",
                   "kind", "source", "data")
SOURCE_FIELDS = ("hook", "backend", "profile_id", "measurement",
                 "correlation")

EXPOSURE_CONTRACT = "exposure"
LEGACY_CONTRACT = "legacy"
EXPOSURE_SESSION_VERSION = "0.3.2"
COMBINED_SESSION_VERSION = "0.3.3"
LEGACY_SESSION_VERSIONS = ("0.1.6", "0.1.7")
LEGACY_LINE_VERSIONS = ("0.1.1", "0.1.2")
SOURCE_BOUNDS = (("hook", 256), ("backend", 64), ("profile_id", 128))


def snapshot_contract(session):
    """The event-line contract a session selects, or None when unknown.

    A 0.3.2 session or a combined 0.3.3 session
    selects the exposure contract; a 0.1.x session selects
    the legacy contract. The seal validates
    every line under the session's contract, so legacy captures
    verify under legacy rules while 0.3.0 lines keep the new
    checks, and neither side admits the other's version. A
    combined session's exposure leg binds facts exactly like
    an exposure-only capture; any journal or legacy line
    fails the seal, so policy never evaluates over evidence
    it cannot bind.
    """
    version = session.get("schema_version")
    if version in (EXPOSURE_SESSION_VERSION, COMBINED_SESSION_VERSION):
        return EXPOSURE_CONTRACT
    if version in LEGACY_SESSION_VERSIONS:
        return LEGACY_CONTRACT
    return None


def is_u64_text(value):
    """True for a canonical u64 decimal string within range."""
    return isinstance(value, str) and U64RE.fullmatch(value) is not None \
        and int(value) <= U64MAX


def is_opaque_text(value):
    """True for a bounded opaque identifier."""
    return isinstance(value, str) \
        and OPAQUE_RE.fullmatch(value) is not None


def is_bare_int(value):
    """True for a bare JSON integer within i64 range, never a boolean.

    Mirrors the Rust parser, which canonicalizes bare integers to
    i64 text: anything past the range never parses there, so it
    refuses here too.
    """
    return isinstance(value, int) and not isinstance(value, bool) \
        and I64MIN <= value <= I64MAX


def is_sized_text(value, limit):
    """True for a non-empty string within the schema length bound."""
    return isinstance(value, str) and 1 <= len(value) <= limit


def source_bounds_valid(source):
    """True when hook, backend and profile_id keep their bounds."""
    try:
        for field, limit in SOURCE_BOUNDS:
            if not is_sized_text(source[field], limit):
                return False
    except (KeyError, TypeError):
        return False
    return True


def observer_context_valid(value):
    """True when a legacy observer context keeps its schema shape.

    The relation is fixed; cpu, pid, tgid, comm and cgroup_id are
    optional bounded leaves. Only legacy lines carry one.
    """
    try:
        if not isinstance(value, dict):
            return False
        allowed = {"cpu", "pid", "tgid", "comm", "cgroup_id",
                   "relation"}
        if set(value.keys()) - allowed:
            return False
        if value.get("relation") != "execution_context_only":
            return False
        for field, limit in (("cpu", 1048575), ("pid", 4194304),
                             ("tgid", 4194304)):
            if field in value:
                number = value[field]
                if not is_bare_int(number):
                    return False
                if not 0 <= number <= limit:
                    return False
        if "comm" in value:
            comm = value["comm"]
            if not isinstance(comm, str) or len(comm) > 64:
                return False
        if "cgroup_id" in value:
            check_opaque_id(value["cgroup_id"], "cgroup_id")
    except (AssertionError, KeyError, TypeError):
        return False
    return True


def event_envelope_valid(event, contract):
    """True when one event envelope keeps its canonical shape.

    The seven envelope keys are present with nothing unknown,
    except that a legacy line may carry a validated observer
    context; the version is the session's contract, the timestamp
    is a canonical u64, and the source carries its five string
    leaves within their bounds with frozen labels. Sequence and
    session checks stay with the seal loop, as in Rust; the caller
    owns kind membership.
    """
    try:
        if not isinstance(event, dict):
            return False
        keys = set(event.keys())
        if contract == EXPOSURE_CONTRACT:
            if keys != set(ENVELOPE_FIELDS):
                return False
            if event["schema_version"] != "0.3.0":
                return False
        elif contract == LEGACY_CONTRACT:
            if event.get("schema_version") not in LEGACY_LINE_VERSIONS:
                return False
            allowed = set(ENVELOPE_FIELDS) | {"observer_context"}
            if keys - allowed or not set(ENVELOPE_FIELDS) <= keys:
                return False
            if "observer_context" in event and not observer_context_valid(
                    event["observer_context"]):
                return False
        else:
            return False
        if not isinstance(event["session_id"], str):
            return False
        check_u64(event["ts_ns"], "ts_ns")
        source = event["source"]
        if not isinstance(source, dict):
            return False
        if set(source.keys()) != set(SOURCE_FIELDS):
            return False
        if not source_bounds_valid(source):
            return False
        if source["measurement"] not in FROZEN_MEASUREMENT:
            return False
        if source["correlation"] not in FROZEN_CORRELATION:
            return False
    except (AssertionError, KeyError, TypeError):
        return False
    return True


def fact_envelope_valid(event, contract):
    """True when an exposure-fact line keeps its canonical envelope.

    Exposure facts exist only under the exposure contract.
    Otherwise mirrors the Rust normalizer's envelope checks plus
    the seal path's frozen source labels: the seven envelope keys
    are present with nothing unknown, the version is the exposure
    contract, the timestamp is a canonical u64, and the source
    carries its five string leaves within their bounds with frozen
    labels. Sequence and session checks stay with the seal loop,
    as in Rust.
    """
    if contract != EXPOSURE_CONTRACT:
        return False
    if not isinstance(event, dict):
        return False
    return event.get("kind") == "exposure_fact" \
        and event_envelope_valid(event, contract)


def bounce_payload_valid(data, devices=frozenset()):
    """True when a bounce-attempt payload keeps its schema shape.

    The payload carries exactly the four schema leaves: two opaque
    identifiers, a canonical byte count, and a bare flag. The
    device must also belong to the session catalog, mirroring the
    capture reader's membership refusal.
    """
    try:
        if set(data.keys()) != {"device_id", "requested_bytes",
                                "forced", "operation_id"}:
            return False
        check_opaque_id(data["device_id"], "device_id")
        if data["device_id"] not in devices:
            return False
        check_u64(data["requested_bytes"], "requested_bytes")
        if not isinstance(data["forced"], bool):
            return False
        check_opaque_id(data["operation_id"], "operation_id")
    except (AssertionError, KeyError, TypeError):
        return False
    return True


def map_result_valid(data):
    """True when a map-result payload keeps its schema shape."""
    try:
        if set(data.keys()) - {"mapped_bytes_reason"} != {
                "operation_id", "success", "mapping_id", "return_code",
                "mapped_bytes", "wire_generation", "wire_identity"}:
            return False
        if not is_opaque_text(data["operation_id"]):
            return False
        success = data["success"]
        if not isinstance(success, bool):
            return False
        mapping = data["mapping_id"]
        if mapping is not None and not is_opaque_text(mapping):
            return False
        native = data["return_code"]
        if native is not None and not is_bare_int(native):
            return False
        mapped = data["mapped_bytes"]
        if mapped is not None and not is_u64_text(mapped):
            return False
        generation = data["wire_generation"]
        if generation is not None and not is_u64_text(generation):
            return False
        identity = data["wire_identity"]
        if identity is not None \
                and identity not in ("known", "unassigned"):
            return False
        # A success of unknown length says why.
        reasoned = "mapped_bytes_reason" in data
        if reasoned and (not success or not is_opaque_text(
                data["mapped_bytes_reason"])):
            return False
        sized = (mapped is None) == reasoned
        if success and identity != "unassigned":
            if not is_opaque_text(mapping) or not sized:
                return False
        if success and identity == "unassigned":
            if mapping is not None or not sized:
                return False
        if not success:
            if mapping is not None or mapped is not None \
                    or identity is not None:
                return False
        if generation is None and identity is not None:
            return False
        if identity is None and generation is not None \
                and (success or generation != "0"):
            return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def unmap_valid(data):
    """True when an unmap payload keeps its schema shape."""
    try:
        if set(data.keys()) != {"mapping_id", "wire_generation",
                                "wire_identity"}:
            return False
        mapping = data["mapping_id"]
        if mapping is not None and not is_opaque_text(mapping):
            return False
        generation = data["wire_generation"]
        if generation is not None and not is_u64_text(generation):
            return False
        identity = data["wire_identity"]
        if identity is not None and identity not in ("known", "miss"):
            return False
        if generation is None and identity is not None:
            return False
        if identity is None and generation is not None:
            return False
        if mapping is None and identity != "miss":
            return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def copy_valid(data, source, line_version):
    """True when a copy payload keeps its schema shape.

    Copies require observed measurement. The pool-private and
    offset flags exist from line version 0.1.2 on; a 0.1.1 copy
    carrying them refuses.
    """
    try:
        allowed = {"operation_id", "mapping_id", "direction", "bytes"}
        if line_version != "0.1.1":
            allowed |= {"pool_private", "offset_past_allocation"}
        keys = set(data.keys())
        if keys - allowed \
                or not {"operation_id", "mapping_id", "direction",
                        "bytes"} <= keys:
            return False
        if not isinstance(source, dict):
            return False
        if source.get("measurement") != "observed":
            return False
        if not is_opaque_text(data["operation_id"]):
            return False
        mapping = data["mapping_id"]
        if mapping is not None and not is_opaque_text(mapping):
            return False
        if data["direction"] not in ("original_to_bounce",
                                     "bounce_to_original"):
            return False
        if not is_u64_text(data["bytes"]):
            return False
        for flag in ("pool_private", "offset_past_allocation"):
            if flag in data and data[flag] is not True:
                return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def sync_request_valid(data):
    """True when a sync-request payload keeps its schema shape."""
    try:
        if set(data.keys()) != {"operation_id", "mapping_id",
                                "offset_known", "offset", "length"}:
            return False
        if not is_opaque_text(data["operation_id"]):
            return False
        mapping = data["mapping_id"]
        if mapping is not None and not is_opaque_text(mapping):
            return False
        known = data["offset_known"]
        if not isinstance(known, bool):
            return False
        offset = data["offset"]
        if offset is not None and not is_u64_text(offset):
            return False
        if not is_u64_text(data["length"]):
            return False
        if known and not is_u64_text(offset):
            return False
        if not known and offset is not None:
            return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def transition_result_valid(data):
    """True when a transition-result payload keeps its schema shape."""
    try:
        required = {"region_id", "requested_state", "success",
                    "return_code", "offset", "length"}
        allowed = required | {"address_space", "resolution",
                              "generation"}
        keys = set(data.keys())
        if keys - allowed or not required <= keys:
            return False
        if not is_opaque_text(data["region_id"]):
            return False
        if data["requested_state"] not in ("shared", "private"):
            return False
        if not isinstance(data["success"], bool):
            return False
        native = data["return_code"]
        if native is not None and not is_bare_int(native):
            return False
        if not is_u64_text(data["offset"]):
            return False
        if not is_u64_text(data["length"]):
            return False
        if "address_space" in data and data["address_space"] not in (
                "guest_physical", "kernel_virtual", "iova",
                "identity_only"):
            return False
        if "resolution" in data \
                and data["resolution"] not in ("resolved", "unresolved"):
            return False
        if "generation" in data:
            generation = data["generation"]
            if not is_bare_int(generation):
                return False
            if not 1 <= generation <= I64MAX:
                return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def pool_sample_valid(data):
    """True when a pool-sample payload keeps its schema shape."""
    try:
        required = {"pool_id", "used_bytes", "capacity_bytes", "unit"}
        allowed = required | {"allocator", "unit_bytes",
                              "hiwater_bytes", "reason"}
        keys = set(data.keys())
        if keys - allowed or not required <= keys:
            return False
        if not is_opaque_text(data["pool_id"]):
            return False
        for field in ("used_bytes", "capacity_bytes"):
            if data[field] is not None \
                    and not is_u64_text(data[field]):
                return False
        if data["unit"] not in ("bytes", "count", "unknown"):
            return False
        if "allocator" in data \
                and not is_opaque_text(data["allocator"]):
            return False
        if "unit_bytes" in data \
                and not is_u64_text(data["unit_bytes"]):
            return False
        if "hiwater_bytes" in data:
            hiwater = data["hiwater_bytes"]
            if hiwater is not None and not is_u64_text(hiwater):
                return False
        if "reason" in data and data["reason"] not in (
                "denied", "absent", "unparseable"):
            return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def gap_valid(data):
    """True when a gap payload keeps its schema shape."""
    try:
        if set(data.keys()) != {"channel", "lost_count", "reason",
                                "window_start_ns", "window_end_ns"}:
            return False
        if data["channel"] not in ("detail", "aggregate", "correlation",
                                   "baseline", "terminal"):
            return False
        lost = data["lost_count"]
        if lost is not None and not is_u64_text(lost):
            return False
        if not is_sized_text(data["reason"], 512):
            return False
        if not is_u64_text(data["window_start_ns"]):
            return False
        if not is_u64_text(data["window_end_ns"]):
            return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def counter_snapshot_valid(data, devices=frozenset()):
    """True when a counter-snapshot payload keeps its schema shape.

    A scoped device must also belong to the session catalog,
    mirroring the capture reader; an unscoped device needs no
    membership.
    """
    try:
        if set(data.keys()) != {"counter_id", "epoch", "scope", "value",
                                "unit"}:
            return False
        if not is_sized_text(data["counter_id"], 128):
            return False
        if not is_u64_text(data["epoch"]):
            return False
        scope = data["scope"]
        if not isinstance(scope, dict):
            return False
        keys = set(scope.keys())
        if keys - {"device_id", "profile_id"} \
                or "profile_id" not in keys:
            return False
        if "device_id" in scope:
            device = scope["device_id"]
            if device is not None and not is_opaque_text(device):
                return False
            if isinstance(device, str) and device not in devices:
                return False
        if not is_sized_text(scope["profile_id"], 128):
            return False
        if not is_u64_text(data["value"]):
            return False
        if not is_sized_text(data["unit"], 32):
            return False
    except (AttributeError, KeyError, TypeError):
        return False
    return True


def legacy_payload_valid(kind, data, source, line_version,
                         devices=frozenset()):
    """True when a legacy payload keeps its per-kind schema shape.

    Every legacy kind carries exactly its schema leaves; a copy
    additionally requires observed measurement, and its two
    toggle flags exist from line version 0.1.2 on. Mirrors the
    event schemas and the Rust snapshot path. Device-carrying
    payloads name catalog devices.
    """
    if not isinstance(data, dict):
        return False
    if kind == "marker":
        return set(data.keys()) == {"text"} \
            and is_sized_text(data["text"], 256)
    if kind == "bounce_attempt":
        return bounce_payload_valid(data, devices)
    if kind == "map_result":
        return map_result_valid(data)
    if kind == "unmap":
        return unmap_valid(data)
    if kind == "copy":
        return copy_valid(data, source, line_version)
    if kind == "sync_request":
        return sync_request_valid(data)
    if kind == "transition_result":
        return transition_result_valid(data)
    if kind == "pool_sample":
        return pool_sample_valid(data)
    if kind == "gap":
        return gap_valid(data)
    if kind == "counter_snapshot":
        return counter_snapshot_valid(data, devices)
    return False


def non_fact_fields_valid(event, contract, devices=frozenset()):
    """True when a non-fact line keeps its envelope payload shape.

    The kind is a legacy seal kind, the envelope keeps its
    canonical shape under the session's contract with bounded
    source strings and frozen labels, and the object ``data``
    payload keeps its per-kind schema shape. Mirrors the event
    schemas and the Rust snapshot path. Device-carrying payloads
    name catalog devices.
    """
    try:
        if not isinstance(event, dict):
            return False
        kind = event.get("kind")
        if kind == "exposure_fact" or kind not in SEAL_KINDS:
            return False
        if not event_envelope_valid(event, contract):
            return False
        return legacy_payload_valid(kind, event.get("data"),
                                    event.get("source"),
                                    event.get("schema_version"),
                                    devices)
    except (AttributeError, TypeError):
        return False


def facts_from_lines(snapshot):
    """Replay exposure facts from the sealed lines only.

    No sidecar supplies policy evidence: every fact comes
    from an ``exposure_fact`` line of the sealed stream.
    Lines parse strictly, so a duplicated key refuses here
    as it does at the seal.
    """
    facts = []
    for line in snapshot["event_lines"]:
        event = loads_strict(line)
        if event["kind"] == "exposure_fact":
            facts.append(event["data"])
    return facts


def integrity_self_consistent(integrity):
    unknown = sorted(set(integrity.keys()) - set(INTEGRITY_KEYS))
    if unknown:
        raise ValueError("unknown integrity field %r" % unknown[0])
    assert integrity["algorithm"] == "sha256"
    check_u64(integrity["events_bytes"], "events_bytes")
    lines = check_u64(integrity["line_count"], "line_count")
    kinds = integrity["kinds"]
    if not isinstance(kinds, dict):
        raise ValueError("kinds must be an object")
    for name in SEAL_KINDS:
        if name == "exposure_fact":
            continue
        assert name in kinds, "missing integrity kind %r" % name
    total = 0
    for name, value in sorted(kinds.items()):
        if name not in SEAL_KINDS:
            raise ValueError("unknown integrity kind %r" % name)
        total += check_u64(value, "kinds")
    assert total == lines, "kind sum differs from line_count"
    assert HEX64RE.fullmatch(integrity["events_sha256"]), "digest shape"
    first = integrity["first_seq"]
    last = integrity["last_seq"]
    if lines == 0:
        assert first is None and last is None, "empty stream keeps no bounds"
        assert integrity["events_bytes"] == "0", "empty stream keeps no bytes"
        assert integrity["events_sha256"] == EMPTY_SHA256, "empty digest"
    else:
        assert first == "0", "span starts at zero"
        assert check_u64(last, "last_seq") == lines - 1, "span ends at N-1"
        assert int(integrity["events_bytes"]) >= lines, "bytes cover lines"


def coverage_key(entry):
    """The (source, subject, phase, window) identity of a coverage entry.

    Missing or mistyped leaves decode as None, so two entries that
    both omit a leaf still collide: an unkeyed entry never slips
    past the duplicate gate by being malformed.
    """
    if not isinstance(entry, dict):
        return None
    window = entry.get("window")
    if isinstance(window, dict):
        start = window.get("start_ns")
        end = window.get("end_ns")
    else:
        start = end = None

    def leaf(value):
        return value if isinstance(value, str) else None

    return (leaf(entry.get("source_id")), leaf(entry.get("subject_id")),
            leaf(entry.get("phase")), leaf(start), leaf(end))


def duplicate_coverage_error(sources):
    """The first repeated coverage identity, or None when unique."""
    seen = set()
    for entry in sources:
        key = coverage_key(entry)
        if key is None:
            continue
        if key in seen:
            return "duplicate coverage %r" % (key,)
        seen.add(key)
    return None


def seal_verified(snapshot):
    """True only when the committed seal matches the literal bytes.

    An absent integrity object verifies false; a present non-object,
    a non-object kinds table, or an unknown integrity field or kind
    raises, mirroring the Rust snapshot path. A well-formed seal that
    mismatches the bytes, that leaves a census kind uncommitted, or
    whose fact identities break containment, verifies false. The
    session carries its string session id even when the stream is
    empty, and its version selects the exposure or legacy line
    contract; an unknown contract verifies false. Coverage entries
    repeat no (source, subject, phase, window) identity: a repeated
    identity verifies false on every ordering, so conflicting
    availability never resolves by position. Every line ends in a
    newline, carries its position as its sequence number, and
    belongs to the snapshot's own session; one entry holds exactly
    one physical line under the reader's 64 KiB bound. Checks run
    in Rust's exact order: shape raises first (snapshot, session,
    session id, lines, per-line framing/sequence interleaved,
    capture object, integrity shape), then content flags
    (contract, window, duplicates, lines, digest). Framing and integrity-shape
    violations raise ahead of any content failure; a missing
    session, session id, capture, or lines array raises like
    Rust's snapshot errors. A foreign-session line, a duplicated
    key, a malformed line, an exposure fact whose envelope, source
    labels or fields fail validation, or a non-fact line whose
    envelope, source labels or payload loses its shape verifies
    false, like a containment break: none can support a verdict.
    Every line timestamp proves capture-window membership (start
    inclusive, end exclusive), mirroring Rust. Window-frame fact
    intervals stay inside the half-open window; facts on other
    closed domains skip the comparison as incommensurable. Each
    fact line binds to a coverage row with its source and profile
    over its timestamp, and device-carrying payloads name catalog
    devices.
    """
    if not isinstance(snapshot, dict):
        raise ValueError("snapshot must be an object")
    session = snapshot.get("session")
    if not isinstance(session, dict):
        raise ValueError("session must be an object")
    expected_session = session.get("session_id")
    if not isinstance(expected_session, str):
        raise ValueError("session_id must be a string")
    lines = snapshot.get("event_lines")
    if not isinstance(lines, list):
        raise ValueError("event_lines must be an array")
    # Framing and sequence interleave per line, exactly like
    # Rust: each line frames, parses, then proves its position
    # before the next line frames. Lines that fail to parse
    # (duplicated keys or malformed JSON) defer as None: Rust
    # verifies those false, never errors. Unknown kinds defer
    # too: Rust treats them as content failures, so only known
    # kinds can raise on sequence.
    events = []
    for position, line in enumerate(lines):
        if not isinstance(line, str):
            raise ValueError("line %d must be a string" % position)
        if not line.endswith("\n"):
            raise ValueError("line %d lacks trailing newline" % position)
        if len(line.split("\n")) != 2:
            raise ValueError("line %d holds extra newline" % position)
        if len(line.encode("utf-8")) > SNAPSHOT_MAX_LINE_BYTES:
            raise ValueError("line %d too large" % position)
        try:
            event = loads_strict(line)
        except DuplicateKeyError:
            events.append(None)
            continue
        except ValueError:
            events.append(None)
            continue
        events.append(event)
        if not isinstance(event, dict):
            continue
        if event.get("kind") not in SEAL_KINDS:
            continue
        if event.get("seq") != str(position):
            raise ValueError("line %d sequence mismatch" % position)
    capture = session.get("capture")
    if not isinstance(capture, dict):
        raise ValueError("capture must be an object")
    # Contract and window set content flags here but apply after
    # integrity, exactly like Rust: a bad window never hides an
    # integrity error.
    contract = snapshot_contract(session)
    window_ok = True
    start = end = baseline = None
    if contract is None:
        window_ok = False
    else:
        try:
            window = capture["window"]
            start = check_u64(window["start_ns"], "window start")
            end = check_u64(window["end_ns"], "window end")
            if start > end:
                window_ok = False
            elif "baseline_start_ns" in window:
                baseline = check_u64(window["baseline_start_ns"],
                                     "window baseline")
                if baseline > start:
                    window_ok = False
        except (AssertionError, KeyError, TypeError):
            window_ok = False
    missing = object()
    integrity = capture.get("integrity", missing)
    if integrity is missing:
        return False
    if not isinstance(integrity, dict):
        raise ValueError("integrity must be an object")
    try:
        integrity_self_consistent(integrity)
    except (AssertionError, KeyError, TypeError) as err:
        raise ValueError("malformed integrity: %s" % err)
    if not window_ok:
        return False
    # Pass 3: coverage and content fail false. Each source maps to
    # its (profile, window) rows; rows with a missing, malformed,
    # or reversed window keep their profile claim but bind no
    # timestamp, degrading to profile-only matching like Rust.
    exposure = session.get("exposure")
    coverage = {}
    if isinstance(exposure, dict) \
            and isinstance(exposure.get("sources"), list):
        if duplicate_coverage_error(exposure["sources"]) is not None:
            return False
        for entry in exposure["sources"]:
            if not isinstance(entry, dict):
                continue
            source = entry.get("source_id")
            profile = entry.get("profile_id")
            if not isinstance(source, str) \
                    or not isinstance(profile, str):
                continue
            rows = coverage.setdefault(source, [])
            row_window = entry.get("window")
            span = None
            if isinstance(row_window, dict):
                try:
                    wstart = check_u64(row_window["start_ns"],
                                       "coverage window")
                    wend = check_u64(row_window["end_ns"],
                                     "coverage window")
                except (AssertionError, KeyError, TypeError):
                    wstart = wend = None
                if wstart is not None and wstart <= wend:
                    span = (wstart, wend)
            rows.append((profile, span))
    # Per-profile merged spans precompute once per snapshot:
    # binding binary-searches instead of rescanning rows per
    # fact, like the Rust index. Windowless fallbacks hash
    # claimed profiles per source for the same reason.
    windowed = {}
    claimed = {}
    for source, rows in coverage.items():
        claimed[source] = set(
            profile for (profile, _) in rows if profile is not None)
        by_profile = {}
        for (profile, span) in rows:
            if span is not None:
                by_profile.setdefault(profile, []).append(span)
        merged = {}
        for profile, spans in by_profile.items():
            spans.sort()
            runs = []
            for (wstart, wend) in spans:
                if runs and wstart <= runs[-1][1]:
                    runs[-1][1] = max(runs[-1][1], wend)
                else:
                    runs.append([wstart, wend])
            merged[profile] = (
                [start for (start, _) in runs],
                [(start, end) for (start, end) in runs],
            )
        windowed[source] = merged
    devices = set()
    catalog = session.get("device_catalog")
    if isinstance(catalog, dict) \
            and isinstance(catalog.get("devices"), list):
        for item in catalog["devices"]:
            if isinstance(item, dict) \
                    and isinstance(item.get("device_id"), str):
                devices.add(item["device_id"])
    for event in events:
        if event is None or not isinstance(event, dict):
            return False
        if event.get("session_id") != expected_session:
            return False
        try:
            stamp = check_u64(event["ts_ns"], "ts_ns")
        except (AssertionError, KeyError, TypeError):
            return False
        floor = start
        if event.get("kind") == "counter_snapshot" \
                and baseline is not None:
            floor = baseline
        if not floor <= stamp < end:
            return False
        if event.get("kind") == "exposure_fact":
            data = event.get("data")
            if not fact_envelope_valid(event, contract):
                return False
            if not fact_fields_valid(data):
                return False
            if data.get("clock_domain") == WINDOW_CLOCK_DOMAIN:
                interval = data.get("observed_interval") or {}
                try:
                    first = check_u64(interval["start"], "interval")
                    last = check_u64(interval["end"], "interval")
                except (AssertionError, KeyError, TypeError):
                    return False
                if not start <= first <= last < end:
                    return False
            rows = coverage.get(data.get("source_id"))
            if rows is None:
                # An unlisted source binds nothing: like Rust, a
                # fact must not smuggle a second profile past
                # run-context derivation.
                return False
            source = event.get("source")
            got = source.get("profile_id") \
                if isinstance(source, dict) else None
            by_profile = windowed[data.get("source_id")]
            if by_profile:
                hit = False
                if got in by_profile:
                    starts, spans = by_profile[got]
                    at = bisect.bisect_right(starts, stamp) - 1
                    hit = at >= 0 and stamp < spans[at][1]
                if not hit:
                    return False
            elif got not in claimed[data.get("source_id")]:
                return False
        elif not non_fact_fields_valid(event, contract, devices):
            return False
    literal = "".join(snapshot["event_lines"]).encode("utf-8")
    if hashlib.sha256(literal).hexdigest() != integrity["events_sha256"]:
        return False
    if int(integrity["events_bytes"]) != len(literal):
        return False
    if int(integrity["line_count"]) != len(snapshot["event_lines"]):
        return False
    # The tail reuses the parsed events: every line parsed by
    # now (anything else returned false above), so the census
    # and the evidence checks re-read no bytes.
    census = {}
    for event in events:
        kind = event["kind"]
        census[kind] = census.get(kind, 0) + 1
    if contract != EXPOSURE_CONTRACT \
            and "exposure_fact" in integrity["kinds"]:
        return False
    for kind, value in integrity["kinds"].items():
        if census.get(kind, 0) != int(value):
            return False
    facts = [event["data"] for event in events
             if event["kind"] == "exposure_fact"]
    if duplicate_evidence_error(facts) is not None:
        return False
    return cross_epoch_error(facts) is None


def duplicate_evidence_error(facts):
    seen = set()
    for fact in facts:
        handle = fact["evidence_id"]
        if handle in seen:
            return "duplicate evidence_id %r" % handle
        seen.add(handle)
    return None


def cross_epoch_error(facts):
    epochs = {}
    for fact in facts:
        epochs.setdefault(fact["source_id"], set()).add(fact["epoch"])
    mixed = sorted(source for source, values in epochs.items()
                   if len(values) > 1)
    if mixed:
        return "cross-epoch source %r" % mixed[0]
    return None


def source_quality_usable(quality):
    """True when a coverage quality block validates with usable evidence.

    The block keeps exactly the five exposure channels, each with a
    frozen status and a null-or-canonical loss count; one unknown
    channel or invalid loss fails the whole block, never just that
    channel. Usability then follows the channel rule: a settled or
    partial channel carries evidence, anything else does not.
    """
    try:
        check_quality(quality, "source quality")
    except (AssertionError, KeyError, TypeError):
        return False
    return any(quality[channel]["status"] in ("complete_for_scope",
                                              "partial")
               for channel in QUALITY_CHANNELS)


def source_row_valid(entry):
    """True when a coverage row passes the full model validation.

    Mirrors ``CoverageSource::validate`` check for check: exactly
    the eleven coverage leaves with nothing unknown, a catalog
    source with its owning capability, an opaque profile, a frozen
    subject, cell, namespace, phase, status and reason, an ordered
    canonical window of exactly start and end, and a quality block
    of exactly the five exposure channels. Anything else fails
    closed: the row carries no usable evidence.
    """
    try:
        if not isinstance(entry, dict):
            return False
        assert set(entry.keys()) == set(COVERAGE_SOURCE_REQUIRED), \
            "coverage source shape"
        assert entry["source_id"] in SOURCE_CAPABILITIES, \
            "unknown source"
        check_source_capability(entry)
        check_opaque_id(entry["profile_id"], "profile_id")
        assert entry["subject_id"] in FROZEN_SUBJECT, "subject"
        assert entry["platform_cell"] in FROZEN_CELL, "cell"
        assert entry["address_namespace"] in FROZEN_NAMESPACE, \
            "namespace"
        assert entry["phase"] in FROZEN_PHASE, "phase"
        assert entry["status"] in FROZEN_STATUS, "status"
        assert entry["reason"] in FROZEN_REASON, "reason"
        window = entry["window"]
        assert isinstance(window, dict), "window must be an object"
        assert set(window.keys()) == {"start_ns", "end_ns"}, \
            "window leaves"
        start = check_u64(window["start_ns"], "window.start_ns")
        end = check_u64(window["end_ns"], "window.end_ns")
        assert start <= end, "window start past end"
        check_quality(entry["quality"], "source quality")
    except (AssertionError, KeyError, TypeError):
        return False
    return True


def source_evidence_state(entry):
    """Complete, incomplete, or absent for one required source entry.

    An available source carries usable evidence only when the row
    validates fully and its quality block validates with a usable
    channel; without either the availability claim stays
    unconfirmed. A partial source carries usable evidence only
    when the row validates and at least one quality channel stays
    usable; a partial source with no usable channel is incomplete
    evidence, never satisfaction. Anything else (a missing entry,
    an unavailable, disabled, not-applicable or unknown status) is
    absent, and stays inconclusive.
    """
    if entry is None:
        return "absent"
    status = entry.get("status")
    window = (entry.get("window") or {}) if isinstance(entry, dict) else {}
    try:
        nonempty = check_u64(window["start_ns"], "window") < check_u64(
            window["end_ns"], "window")
    except (AssertionError, KeyError, TypeError):
        nonempty = False
    # A zero-width row observes no window and vouches nothing,
    # however its channels read; validity still allows it, but
    # usability does not. Mirrors the Rust coverage reader.
    usable = nonempty and source_row_valid(entry) \
        and source_quality_usable(entry.get("quality"))
    if status == "available":
        return "complete" if usable else "absent"
    if status != "partial":
        return "absent"
    return "complete" if usable else "incomplete"


def combined_source_state(entries, source):
    """Worst-first evidence state across every row for one source.

    Every coverage row carrying the source id classifies on its
    own; the rows combine worst-first, so a denied or incomplete
    row dominates usable ones and satisfaction needs every row
    usable, identically in every row order. A source with no row
    is absent. Mirrors the Rust evidence combination exactly: no
    first-match or last-match divergence.
    """
    states = [source_evidence_state(entry) for entry in entries
              if isinstance(entry, dict)
              and entry.get("source_id") == source]
    if not states:
        return "absent"
    if "absent" in states:
        return "absent"
    if "incomplete" in states:
        return "incomplete"
    return "complete"


def require_scope_shape(session):
    """Coverage rows in scope-reading shape, or raise like Rust.

    Mirrors the Rust scope readers exactly: a missing exposure
    block or sources array raises, as does a row naming a
    source without a string status. Non-dict rows and rows
    without a string id skip silently on both sides.
    """
    exposure = session.get("exposure")
    if not isinstance(exposure, dict):
        raise ValueError("exposure must be an object")
    sources = exposure.get("sources")
    if not isinstance(sources, list):
        raise ValueError("sources must be an array")
    for entry in sources:
        if not isinstance(entry, dict):
            continue
        if not isinstance(entry.get("source_id"), str):
            continue
        if not isinstance(entry.get("status"), str):
            raise ValueError("source status must be a string")
    return sources


def _scope_folded(snapshot):
    """Shared per-source fold for the scope and attest mirrors.

    Returns (settled, start, end, have_window, session_clear,
    gaps_clear, order, states, platforms, profiles) where each
    state carries the worst-first (rank, status, usable)
    candidate, the all-rows-complete flag, and the
    per-(subject, phase) span groups, and the run-context
    lists carry the distinct string cells and profiles of
    rows with a string id (exactly like the Rust fold).
    Raises on malformed scope inputs like the Rust readers.
    """
    session = snapshot.get("session")
    if not isinstance(session, dict):
        raise ValueError("session must be an object")
    settled = snapshot_settled(session)
    capture = session.get("capture") or {}
    window = capture.get("window") or {}
    try:
        start = check_u64(window["start_ns"], "window")
        end = check_u64(window["end_ns"], "window")
        baseline = check_u64(window["baseline_start_ns"], "window") \
            if "baseline_start_ns" in window else None
        # Mirrors the Rust session-window rule exactly: a
        # reversed window is incoherent, and a baseline cut
        # past window start fails the window closed.
        have_window = not (start > end or
                            (baseline is not None and baseline > start))
    except (AssertionError, KeyError, TypeError):
        start, end, have_window = 0, 0, False
    sources = require_scope_shape(session)
    try:
        lines = snapshot["event_lines"]
    except (KeyError, TypeError):
        raise ValueError("event_lines must be an array")
    if not isinstance(lines, list):
        raise ValueError("event_lines must be an array")
    detail = session.get("quality", {}).get("detail") \
        if isinstance(session.get("quality"), dict) else None
    session_clear = isinstance(detail, dict) \
        and detail.get("status") == "complete_for_scope" \
        and detail.get("loss_count") == "0"
    gaps_clear = have_window and _detail_gaps_clear(lines, start, end)
    states = {}
    order = []
    platforms = []
    profiles = []
    for entry in sources:
        if not isinstance(entry, dict):
            continue
        sid = entry.get("source_id")
        if not isinstance(sid, str):
            continue
        cell = entry.get("platform_cell")
        if isinstance(cell, str) and cell not in platforms:
            platforms.append(cell)
        profile = entry.get("profile_id")
        if isinstance(profile, str) and profile not in profiles:
            profiles.append(profile)
        if sid not in states:
            order.append(sid)
            states[sid] = {"worst": None, "complete": True,
                           "groups": {}}
        fold = states[sid]
        usable = _row_usable(entry)
        rank = _evidence_rank(entry.get("status"), usable)
        candidate = (rank, entry.get("status"), usable)
        if fold["worst"] is None or candidate < fold["worst"]:
            fold["worst"] = candidate
        span = _detail_span(entry)
        subject = entry.get("subject_id")
        phase = entry.get("phase")
        key = (subject if isinstance(subject, str) else "",
               phase if isinstance(phase, str) else "")
        fold["groups"].setdefault(key, [])
        if span is None:
            fold["complete"] = False
        else:
            fold["groups"][key].append(span)
    return (settled, start, end, have_window, session_clear,
            gaps_clear, order, states, platforms, profiles)


def _fold_covered(fold, start, end, have_window):
    """True when every observed group covers the window."""
    return have_window and bool(fold["groups"]) and all(
        _spans_cover(spans, start, end)
        for spans in fold["groups"].values())


def scope_bits(snapshot):
    """(settled, {source: (usable, detail)}) mirroring Rust scope readers.

    Independent reimplementation of `snapshot_scope_inputs`:
    settlement from terminal, finalization and loss; usability
    worst-first; detail from complete rows with known-zero loss
    covering the capture window per (subject, phase), gated by
    session detail and sealed detail gaps. Raises on malformed
    scope inputs like the Rust readers. This mirror exists so
    derivation bugs fail here, not just in Rust tests.
    """
    (settled, start, end, have_window, session_clear,
     gaps_clear, order, states, _, _) = _scope_folded(snapshot)
    out = {}
    for sid in order:
        fold = states[sid]
        _, _, usable = fold["worst"]
        covered = _fold_covered(fold, start, end, have_window)
        out[sid] = (usable,
                    fold["complete"] and covered
                    and session_clear and gaps_clear)
    return settled, out


def _attest_folded(folded):
    """Attestation bits over one shared fold (see `attest_bits`)."""
    (settled, start, end, have_window, session_clear,
     gaps_clear, order, states, _, _) = folded
    out = {}
    for sid in order:
        if sid not in SOURCE_CAPABILITIES:
            raise ValueError(
                "source %r is outside the catalog" % sid)
        fold = states[sid]
        _, status, usable = fold["worst"]
        attested = status in ("available", "partial") and usable
        covered = _fold_covered(fold, start, end, have_window)
        detail = fold["complete"] and covered \
            and session_clear and gaps_clear
        if detail and not attested:
            raise ValueError(
                "source %r claims complete detail "
                "without usable evidence" % sid)
        out[sid] = (attested, detail)
    return settled, out


def attest_bits(snapshot):
    """(settled, {source: (usable, detail)}) mirroring Rust attestation.

    `scope_bits` plus the `VerifiedScope::attest` per-source
    rule: catalog sources only, usability needs a present
    source with an available or partial status and usable
    quality, and complete detail without usable evidence
    refuses instead of degrading. Raises like the Rust
    attestation.
    """
    return _attest_folded(_scope_folded(snapshot))


def require_bundle_admission(snapshot):
    """Refuse exactly the bundles Rust refuses before evaluation.

    Mirrors `from_snapshot` admission after the seal, in the
    same order: event lines, sole platform and profile run
    context, terminal vocabulary, opaque ids, then per-source
    catalog membership and the attestation rule. The fold
    runs once and serves every check below; verdict bits
    stay with the combined source states. Callers run the
    shape, version, and objects guards first.
    """
    session = snapshot.get("session")
    if not isinstance(session, dict):
        raise ValueError("session must be an object")
    exposure = session.get("exposure")
    if not isinstance(exposure, dict):
        raise ValueError("exposure must be an object")
    sources = exposure.get("sources")
    if not isinstance(sources, list):
        raise ValueError("sources must be an array")
    folded = _scope_folded(snapshot)
    (_, _, _, _, _, _, _, _, platforms, profiles) = folded
    # Rust admission order: sole run context, terminal
    # vocabulary, id shapes, then per-source catalog and
    # attestation.
    if len(platforms) != 1:
        raise ValueError("platform_cell must be unanimous")
    if len(profiles) != 1:
        raise ValueError("profile_id must be unanimous")
    quality = session.get("quality")
    terminal = quality.get("terminal") \
        if isinstance(quality, dict) else None
    if isinstance(terminal, dict) \
            and isinstance(terminal.get("status"), str):
        if terminal["status"] not in FROZEN_CHANNEL_STATUS:
            raise ValueError(
                "terminal status outside the frozen statuses")
    try:
        check_opaque_id(session.get("session_id"), "session_id")
        check_opaque_id(platforms[0], "platform_cell")
        check_opaque_id(profiles[0], "profile_id")
    except AssertionError as err:
        raise ValueError("run context id must be opaque: %s" % err)
    _attest_folded(folded)


def _row_usable(entry):
    """One row usable, mirroring `decode_coverage_row` exactly."""
    window = entry.get("window") or {}
    try:
        nonempty = check_u64(window["start_ns"], "window") < \
            check_u64(window["end_ns"], "window")
    except (AssertionError, KeyError, TypeError):
        return False
    return bool(nonempty) and source_row_valid(entry) \
        and source_quality_usable(entry.get("quality"))


def _evidence_rank(status, usable):
    """Worst-first rank, mirroring `evidence_rank` exactly."""
    if status == "available":
        return 2 if usable else 0
    if status == "partial":
        return 2 if usable else 1
    return 0


def _detail_span(entry):
    """The observed span of a detail-complete row, when it is one.

    Mirrors `decode_coverage_row` exactly: valid row, nonempty
    window, detail complete with known-zero loss.
    """
    window = entry.get("window") or {}
    try:
        start = check_u64(window["start_ns"], "window")
        end = check_u64(window["end_ns"], "window")
    except (AssertionError, KeyError, TypeError):
        return None
    if not start < end:
        return None
    if not source_row_valid(entry):
        return None
    quality = entry.get("quality") or {}
    detail = quality.get("detail") or {}
    if detail.get("status") != "complete_for_scope":
        return None
    try:
        if check_u64(detail.get("loss_count"), "loss") != 0:
            return None
    except (AssertionError, KeyError, TypeError):
        return None
    return (start, end)


def _spans_cover(spans, start, end):
    """True when spans cover [start, end), mirroring Rust."""
    if not start < end:
        return False
    covered = start
    for (wstart, wend) in sorted(spans):
        if wstart > covered:
            return False
        covered = max(covered, wend)
        if covered >= end:
            return True
    return covered >= end


def _detail_gaps_clear(lines, start, end):
    """No blocking in-window detail gap, mirroring Rust."""
    for line in lines:
        if not isinstance(line, str):
            continue
        try:
            event = loads_strict(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get("kind") != "gap":
            continue
        data = event.get("data")
        if not isinstance(data, dict) or not gap_valid(data):
            continue
        if data.get("channel") != "detail":
            continue
        lost = data.get("lost_count")
        if lost is not None and lost == "0":
            continue
        try:
            wstart = check_u64(data["window_start_ns"], "gap")
            wend = check_u64(data["window_end_ns"], "gap")
        except (AssertionError, KeyError, TypeError):
            continue
        if not wstart < wend or (wstart < end and start < wend):
            return False
    return True


def require_exposure_version(session):
    """Refuse non-exposure sessions like the Rust version gate.

    A legacy session carrying an exposure section is not an
    exposure capture, however its own seal verifies.
    """
    if session.get("schema_version") not in (EXPOSURE_SESSION_VERSION,
                                             COMBINED_SESSION_VERSION):
        raise ValueError("snapshot is not the exposure session version")


FROZEN_BOUNDARY_TYPE = ("revert_boundary", "declared_duration")
FROZEN_CHANNEL_STATUS = ("complete_for_scope", "partial",
                         "unavailable", "not_applicable")
UNCERTAINTY_FLAGS = ("alias_unknown", "reuse_unknown",
                      "loss_unknown", "events_missed")


def require_objects_shape(session):
    """Session objects in bundle-reading shape, or raise like Rust.

    Mirrors the Rust objects reader exactly, in its two-phase
    order: entry shapes first (uncertainty block, boundary
    shape, string fields, canonical generation, evidence
    array), then closed vocabularies (token, class,
    namespace, origin, lifecycle, state, handles, boundary
    type). An absent expected boundary is fine. Entry counts
    stay uncapped like the Rust read (no row cap at runtime).
    """
    exposure = session.get("exposure")
    if not isinstance(exposure, dict):
        raise ValueError("exposure must be an object")
    objects = exposure.get("objects")
    if not isinstance(objects, list):
        raise ValueError("objects must be an array")
    try:
        for entry in objects:
            if not isinstance(entry, dict):
                raise ValueError("object must be an object")
            _require_object_entry_shape(entry)
            _require_object_entry_vocab(entry)
    except AssertionError as err:
        raise ValueError("malformed objects entry: %s" % err)


def _require_object_entry_shape(entry):
    """One entry's JSON shapes, in Rust field order."""
    flags = entry.get("uncertainty")
    if not isinstance(flags, dict):
        raise ValueError("uncertainty must be an object")
    for name in UNCERTAINTY_FLAGS:
        if not isinstance(flags.get(name), bool):
            raise ValueError(
                "uncertainty flag %r must be a boolean" % name)
    if "expected_boundary" in entry:
        boundary = entry["expected_boundary"]
        if not isinstance(boundary, dict):
            raise ValueError("expected_boundary must be an object")
        for field in ("boundary_type", "reference"):
            if not isinstance(boundary.get(field), str):
                raise ValueError(
                    "expected_boundary.%s must be a string" % field)
    if not isinstance(entry.get("object_token"), str):
        raise ValueError("object_token must be a string")
    check_u64(entry.get("generation"), "generation")
    for field in ("object_class", "namespace", "origin_source",
                  "lifecycle_status", "state"):
        if not isinstance(entry.get(field), str):
            raise ValueError("%s must be a string" % field)
    handles = entry.get("state_evidence")
    if not isinstance(handles, list):
        raise ValueError("state_evidence must be an array")
    for handle in handles:
        if not isinstance(handle, str):
            raise ValueError("state_evidence must hold strings")


def _check_frozen(value, vocab, field, label):
    """One closed-vocabulary leaf, or raise like Rust."""
    if not isinstance(value, str) or value not in vocab:
        raise ValueError("%s outside frozen %s" % (field, label))


def _check_catalog(value):
    """One catalog leaf, or raise like Rust."""
    if not isinstance(value, str) or value not in SOURCE_CAPABILITIES:
        raise ValueError("origin_source outside the catalog")


# One entry's closed vocabularies in Rust's exact check
# order: each row names the field, the check kind, and the
# frozen set when one applies. Every row guards unhashable
# values first, so malformed leaves refuse as ValueError
# however this phase is reached.
OBJECT_VOCAB_ORDER = (
    ("object_token", "opaque", None),
    ("object_class", "frozen", (FROZEN_OBJECT_CLASS, "classes")),
    ("namespace", "frozen", (FROZEN_NAMESPACE, "namespaces")),
    ("origin_source", "catalog", None),
    ("lifecycle_status", "frozen", (FROZEN_LIFECYCLE, "states")),
    ("state", "opaque", None),
)


def _require_object_entry_vocab(entry):
    """One entry's closed vocabularies, in Rust check order."""
    for field, kind, extra in OBJECT_VOCAB_ORDER:
        value = entry.get(field)
        if kind == "opaque":
            check_opaque_id(value, field)
        elif kind == "catalog":
            _check_catalog(value)
        else:
            vocab, label = extra
            _check_frozen(value, vocab, field, label)
    for handle in entry.get("state_evidence"):
        check_opaque_id(handle, "state_evidence")
    if "expected_boundary" in entry:
        boundary = entry["expected_boundary"]
        if boundary.get("boundary_type") not in FROZEN_BOUNDARY_TYPE:
            raise ValueError("boundary_type outside frozen types")
        check_opaque_id(boundary.get("reference"), "reference")


def _admitted_snapshot(snapshot):
    """(session, settled, sources) after the guard chain, else None.

    Runs the seal once plus every refusal guard in bundle
    order (shapes, version, objects, admission); malformed
    inputs raise exactly as before, unsealed ones yield None
    so callers keep their weaker verdict.
    """
    if not seal_verified(snapshot):
        return None
    session = snapshot.get("session")
    if not isinstance(session, dict):
        raise ValueError("session must be an object")
    settled = snapshot_settled(session)
    sources = require_scope_shape(session)
    require_exposure_version(session)
    require_objects_shape(session)
    require_bundle_admission(snapshot)
    return session, settled, sources


def _rule_body_satisfied(snapshot, settled, sources, required_sources):
    """Satisfaction once the guards have passed."""
    if not required_sources:
        return False
    if not settled:
        return False
    for source in required_sources:
        if combined_source_state(sources, source) != "complete":
            return False
    facts = facts_from_lines(snapshot)
    if not facts:
        return False
    for source in required_sources:
        if not any(fact["source_id"] == source for fact in facts):
            return False
    # The seal already gates containment; these stay as a second layer.
    if duplicate_evidence_error(facts) is not None:
        return False
    return cross_epoch_error(facts) is None


def _states_incomplete(sources, required_sources):
    """Incomplete states once the guards have passed."""
    if not required_sources:
        return False
    states = [combined_source_state(sources, source)
              for source in required_sources]
    return "absent" not in states and "incomplete" in states


def rule_satisfied(snapshot, required_sources):
    """A rule is satisfied only by sealed, settled, covering evidence.

    Every required source needs complete evidence, and usable
    metadata alone never satisfies: every required source needs at
    least one sealed fact whose ``source_id`` equals it. Refusal
    order mirrors the Rust bundle path: seal, terminal and
    finalization shape, scope shape, version gate, objects
    shapes, run-context and attestation admission, then the
    vacuous and settled checks, so malformed inputs refuse on
    both sides instead of degrading here.
    """
    admitted = _admitted_snapshot(snapshot)
    if admitted is None:
        return False
    _, settled, sources = admitted
    return _rule_body_satisfied(snapshot, settled, sources,
                                required_sources)


def evidence_incomplete(snapshot, required_sources):
    """True when sealed, settled evidence leaves a source incomplete.

    Every required source is present, and at least one carries
    incomplete evidence: partial status with no usable quality
    channel. Unsealed, unsettled, or absent-source snapshots never
    qualify; they keep their weaker verdict.
    """
    admitted = _admitted_snapshot(snapshot)
    if admitted is None:
        return False
    _, _, sources = admitted
    return _states_incomplete(sources, required_sources)


def snapshot_verdict(snapshot, required_sources):
    """Satisfied, partial, incomplete, or inconclusive; never vacuous.

    The seal and admission run once: a False from the guards
    keeps the exact weak verdicts (and KeyError paths) the
    two-call version produced.
    """
    admitted = _admitted_snapshot(snapshot)
    if admitted is None:
        session = snapshot["session"]
        if not snapshot_settled(session):
            return "partial"
        return "inconclusive"
    _, settled, sources = admitted
    if _rule_body_satisfied(snapshot, settled, sources,
                            required_sources):
        return "satisfied"
    if not settled:
        return "partial"
    if _states_incomplete(sources, required_sources):
        return "incomplete"
    return "inconclusive"


def test_unsealed_snapshot_cannot_satisfy_rule():
    required = ["sharing-census"]
    sealed = load("sealed_snapshot.json")
    assert seal_verified(sealed), "positive control must verify"
    assert rule_satisfied(sealed, required), "positive control satisfies"
    assert snapshot_verdict(sealed, required) == "satisfied"
    unsealed = load("unsealed_snapshot.json")
    assert not seal_verified(unsealed), "seal must be absent"
    assert not rule_satisfied(unsealed, required), \
        "unsealed evidence satisfies no rule"
    assert snapshot_verdict(unsealed, required) != "satisfied"


def test_duplicate_source_and_cross_epoch_evidence_rejected():
    clean = facts_from_lines(load("sealed_snapshot.json"))
    assert clean, "positive control replays facts"
    assert duplicate_evidence_error(clean) is None
    assert cross_epoch_error(clean) is None
    duplicate = facts_from_lines(load("duplicate_evidence.json"))
    assert duplicate_evidence_error(duplicate) is not None, \
        "reused evidence handle must be rejected"
    mixed = facts_from_lines(load("cross_epoch_evidence.json"))
    assert cross_epoch_error(mixed) is not None, \
        "one source across two epochs must be rejected"
    assert not rule_satisfied(load("duplicate_evidence.json"),
                              ["sharing-census"])
    assert not rule_satisfied(load("cross_epoch_evidence.json"),
                              ["sharing-census"])
    assert not seal_verified(load("duplicate_evidence.json")), \
        "duplicate evidence cannot verify"
    assert not seal_verified(load("cross_epoch_evidence.json")), \
        "mixed epochs cannot verify"


def test_snapshot_path_refuses_unknown_and_non_object_integrity():
    sealed = load("sealed_snapshot.json")
    bogus = json.loads(json.dumps(sealed))
    bogus["session"]["capture"]["integrity"]["bogus"] = "0"
    with pytest.raises(ValueError):
        seal_verified(bogus)
    kinds = json.loads(json.dumps(sealed))
    kinds["session"]["capture"]["integrity"]["kinds"]["bogus"] = "1"
    with pytest.raises(ValueError):
        seal_verified(kinds)
    null = json.loads(json.dumps(sealed))
    null["session"]["capture"]["integrity"] = None
    with pytest.raises(ValueError):
        seal_verified(null)
    assert not seal_verified(load("unsealed_snapshot.json")), \
        "absent integrity stays merely unsealed"


def test_snapshot_lines_carry_position_and_trailing_newline():
    sealed = load("sealed_snapshot.json")
    shifted = json.loads(json.dumps(sealed))
    line = json.loads(shifted["event_lines"][0])
    line["seq"] = "5"
    shifted["event_lines"][0] = json.dumps(line) + "\n"
    with pytest.raises(ValueError):
        seal_verified(shifted)
    stripped = json.loads(json.dumps(sealed))
    stripped["event_lines"][0] = stripped["event_lines"][0].rstrip("\n")
    with pytest.raises(ValueError):
        seal_verified(stripped)


def test_snapshot_lines_split_and_bound_physical_lines():
    sealed = load("sealed_snapshot.json")
    split = json.loads(json.dumps(sealed))
    split["event_lines"][0] = split["event_lines"][0] + "\n"
    with pytest.raises(ValueError):
        seal_verified(split)
    entry = sealed["event_lines"][0]
    pad = SNAPSHOT_MAX_LINE_BYTES - len(entry.encode("utf-8"))
    assert pad > 0, "fixture entry fits the bound"
    oversize = json.loads(json.dumps(sealed))
    oversize["event_lines"][0] = " " * (pad + 1) + entry
    with pytest.raises(ValueError):
        seal_verified(oversize)
    capped = json.loads(json.dumps(sealed))
    capped["event_lines"][0] = " " * pad + entry
    assert not seal_verified(capped), "edited bytes must fail the seal"


def resealed_line0(raw_line):
    """The sealed snapshot with line 0 replaced and the seal recomputed.

    The replacement keeps the line count and sequence span; the
    digest and byte count follow the new bytes, so only the
    line's own content (or its unreadable kind) can fail the seal.
    """
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    lines = snapshot["event_lines"]
    assert raw_line.endswith("\n") and raw_line.count("\n") == 1
    lines[0] = raw_line
    raw = "".join(lines).encode("utf-8")
    snapshot["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    return snapshot


def resealed_mutation(mutator):
    """The sealed snapshot with line 0 mutated and the seal recomputed."""
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    event = json.loads(snapshot["event_lines"][0])
    assert event["kind"] == "exposure_fact"
    mutator(event)
    return resealed_line0(json.dumps(event, separators=(",", ":")) + "\n")


def test_foreign_session_fact_cannot_satisfy_rule():
    def foreign(event):
        event["session_id"] = "other-session"

    mutated = resealed_mutation(foreign)
    assert not seal_verified(mutated), \
        "foreign-session fact must fail the seal"
    assert not rule_satisfied(mutated, ["sharing-census"]), \
        "foreign-session evidence never satisfies"
    assert snapshot_verdict(mutated, ["sharing-census"]) == "inconclusive"


def test_out_of_window_line_fails_the_seal():
    def shift(stamp):
        def apply(event):
            event["ts_ns"] = stamp
        return apply

    for stamp, label in (("999999999", "before start"),
                         ("4000000000", "end is exclusive")):
        assert not seal_verified(resealed_mutation(shift(stamp))), \
            "line %s must fail the seal" % label
    for stamp, label in (("1000000000", "start is inclusive"),
                         ("3999999999", "inside window")):
        assert seal_verified(resealed_mutation(shift(stamp))), \
            "line %s must verify" % label


def test_fact_interval_and_profile_bind_to_session():
    def stretch(event):
        event["data"]["observed_interval"]["end"] = "9000000000"

    assert not seal_verified(resealed_mutation(stretch)), \
        "observation past capture end cannot verify"

    def touch(event):
        event["data"]["observed_interval"]["end"] = "4000000000"

    assert not seal_verified(resealed_mutation(touch)), \
        "interval ending exactly at capture end cannot verify"

    def reprofile(event):
        event["source"]["profile_id"] = "other-profile"

    assert not seal_verified(resealed_mutation(reprofile)), \
        "line profile must match its coverage claim"

    def retime(event):
        event["data"]["clock_domain"] = "guest_boottime_elapsed"
        event["data"]["observed_interval"]["start"] = "9000000000"
        event["data"]["observed_interval"]["end"] = "9000000100"

    assert seal_verified(resealed_mutation(retime)), \
        "cross-clock facts skip the window comparison"


def test_unlisted_source_fact_fails_the_seal():
    # A fact from a source with no coverage rows binds nothing:
    # it must not smuggle a second profile past run-context
    # derivation. Mirrors the Rust seal test twin.
    def unlisted(event):
        event["data"]["source_id"] = "dma-virtio-paths"
        event["source"]["profile_id"] = "second-profile"

    assert not seal_verified(resealed_mutation(unlisted)), \
        "unlisted-source fact must fail the seal"


def test_strict_parsing_matches_rust_parser():
    # Direct parser parity: every literal the Rust seal parser
    # refuses raises here, and every boundary it accepts parses.
    # (Rust-side acceptance rides on the positive suite: the
    # parser is private, so only refusal is observable there.)
    assert loads_strict("0") == 0
    assert loads_strict("-0") == 0
    assert loads_strict(str(2**63 - 1)) == 2**63 - 1
    assert loads_strict(str(-(2**63))) == -(2**63)
    assert loads_strict('{"a": [true, null, "x"]}') == \
        {"a": [True, None, "x"]}
    assert loads_strict('"\\ud83d\\ude00"') == "\U0001F600"
    nested = []
    for _ in range(63):
        nested = [nested]
    assert loads_strict("[" * 64 + "]" * 64) == nested
    assert loads_strict("[" * 65 + "]" * 65) == [nested]
    scalar = 0
    for _ in range(64):
        scalar = [scalar]
    assert loads_strict("[" * 64 + "0" + "]" * 64) == scalar
    for literal in ("0.0", "1e3", "1E5", "1e+300", "NaN", "Infinity",
                    "-Infinity", "01", "-01", str(2**63),
                    str(-(2**63) - 1), '"\\ud800"', '"\\udfff"',
                    '{"\\ud800": 0}', "[" * 66 + "]" * 66,
                    "[" * 65 + "0" + "]" * 65,
                    '{"a": 0, "a": 1}'):
        with pytest.raises(ValueError):
            loads_strict(literal)


def test_noncanonical_line_numbers_fail_the_seal():
    # Each counterexample mirrors a Rust seal test over the same
    # re-sealed bytes: the digest matches, so only the strict
    # parse refusal can fail the seal on either side.
    def float_native(event):
        event["data"]["native_result"] = 0.0

    assert not seal_verified(resealed_mutation(float_native)), \
        "float line must fail the seal"

    def exponent_native(event):
        event["data"]["native_result"] = 1e300

    mutated = resealed_mutation(exponent_native)
    assert "1e+300" in mutated["event_lines"][0]
    assert not seal_verified(mutated), \
        "exponent line must fail the seal"

    def nan_native(event):
        event["data"]["native_result"] = float("nan")

    mutated = resealed_mutation(nan_native)
    assert ":NaN," in mutated["event_lines"][0]
    assert not seal_verified(mutated), \
        "NaN line must fail the seal"

    def inf_native(event):
        event["data"]["native_result"] = float("inf")

    mutated = resealed_mutation(inf_native)
    assert ":Infinity," in mutated["event_lines"][0]
    assert not seal_verified(mutated), \
        "Infinity line must fail the seal"

    snapshot = load("sealed_snapshot.json")
    event = json.loads(snapshot["event_lines"][0])
    dumped = json.dumps(event, separators=(",", ":"))
    assert '"native_result":0,' in dumped
    leading = dumped.replace('"native_result":0,',
                             '"native_result":01,', 1)
    assert not seal_verified(resealed_line0(leading + "\n")), \
        "leading-zero line must fail the seal"

    def big_native(event):
        event["data"]["native_result"] = 2**63

    assert not seal_verified(resealed_mutation(big_native)), \
        "overflowing line must fail the seal"

    def neg_big_native(event):
        event["data"]["native_result"] = -(2**63) - 1

    assert not seal_verified(resealed_mutation(neg_big_native)), \
        "underflowing line must fail the seal"


def test_lone_surrogate_line_fails_the_seal():
    def surrogate_hook(event):
        event["source"]["hook"] = "\ud800"

    mutated = resealed_mutation(surrogate_hook)
    assert "\\ud800" in mutated["event_lines"][0]
    assert not seal_verified(mutated), \
        "lone-surrogate line must fail the seal"


def test_deep_line_fails_the_seal():
    # Mirrors the Rust seal twin: the envelope
    # is otherwise well-formed (valid kind and sequence), so
    # depth is the refusal under test. (Content would fail next
    # if the limit were lifted; the exact boundary pins live in
    # test_strict_parsing_matches_rust_parser instead.)
    event = json.loads(load("sealed_snapshot.json")["event_lines"][0])
    event["data"] = {"nest": json.loads("[" * 65 + "]" * 65)}
    line = json.dumps(event, separators=(",", ":")) + "\n"
    with pytest.raises(ValueError, match="too deep"):
        loads_strict(line)
    assert not seal_verified(resealed_line0(line)), \
        "line nested past 64 must fail the seal"


def test_sequence_raise_precedes_later_framing():
    # Framing and sequence interleave per line like Rust: the
    # line-0 sequence mismatch raises before line-1 framing runs.
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    lines = snapshot["event_lines"]
    first = json.loads(lines[0])
    first["seq"] = "9"
    lines[0] = json.dumps(first, separators=(",", ":")) + "\n"
    lines[1] = lines[1][:-1]
    with pytest.raises(ValueError, match="line 0 sequence"):
        seal_verified(snapshot)


def test_malformed_terminal_loss_raises():
    snapshot = load("sealed_snapshot.json")
    assert terminal_reading(snapshot["session"]) == \
        ("complete_for_scope", 0)
    snapshot["session"]["quality"]["terminal"]["loss_count"] = "bogus"
    with pytest.raises(ValueError, match="loss"):
        terminal_reading(snapshot["session"])
    with pytest.raises(ValueError, match="loss"):
        snapshot_verdict(snapshot, ["sharing-census"])


def test_settlement_needs_zero_loss_and_finalization():
    # Mirrors the Rust settled rule on both verdict paths: a
    # complete terminal with known-zero loss on a finalized
    # capture settles; reported, unknown, or missing loss and
    # an open capture do not.
    snapshot = load("sealed_snapshot.json")
    assert snapshot_settled(snapshot["session"])
    assert snapshot_verdict(snapshot, ["sharing-census"]) == "satisfied"
    terminal = snapshot["session"]["quality"]["terminal"]
    for loss, label in (("1", "reported loss"),
                        (None, "unknown loss")):
        terminal["loss_count"] = loss
        assert not snapshot_settled(snapshot["session"]), label
        assert snapshot_verdict(snapshot, ["sharing-census"]) \
            == "partial", label
    terminal["loss_count"] = "0"
    snapshot["session"]["capture"]["finalized"] = False
    assert not snapshot_settled(snapshot["session"]), "open capture"
    assert snapshot_verdict(snapshot, ["sharing-census"]) == "partial"
    snapshot["session"]["capture"]["finalized"] = "yes"
    with pytest.raises(ValueError, match="finalized"):
        snapshot_settled(snapshot["session"])


def test_unfinalized_fixture_stays_unsettled_in_oracle():
    snapshot = load("sealed_unfinalized_stream.json")
    assert seal_verified(snapshot), "open capture still seals"
    assert not snapshot_settled(snapshot["session"])
    assert not rule_satisfied(snapshot, ["sharing-census"])
    assert snapshot_verdict(snapshot, ["sharing-census"]) == "partial"


def test_session_block_float_refuses():
    with open(os.path.join(FIX, "sealed_snapshot.json"),
              encoding="utf-8") as handle:
        text = handle.read()
    assert text.count('"line_count": "3"') == 1
    floated = text.replace('"line_count": "3"', '"line_count": 3.0')
    with pytest.raises(ValueError):
        loads_strict(floated)


def test_session_block_depth_refuses_on_both_sides():
    # Mirrors the Rust seal twin: depth past
    # the limit refuses the whole snapshot parse.
    with open(os.path.join(FIX, "sealed_snapshot.json"),
              encoding="utf-8") as handle:
        text = handle.read()
    assert text.count('"session": {') == 1
    deep = text.replace(
        '"session": {',
        '"session": {"probe": ' + "[" * 65 + "]" * 65 + ",", 1)
    with pytest.raises(ValueError, match="too deep"):
        loads_strict(deep)


def test_coverage_binding_needs_profile_and_window():
    multi = load("multi_usable_sources.json")
    assert seal_verified(multi), "positive control must verify"
    assert snapshot_verdict(multi, ["sharing-census"]) == "satisfied"
    swapped = json.loads(json.dumps(multi))
    rows = swapped["session"]["exposure"]["sources"]
    assert len(rows) == 2
    rows[0]["profile_id"] = "other-profile"
    assert not seal_verified(swapped), \
        "swapping the covering row's profile must fail the seal"
    assert snapshot_verdict(swapped, ["sharing-census"]) != "satisfied"
    windowless = json.loads(json.dumps(load("sealed_snapshot.json")))
    row = windowless["session"]["exposure"]["sources"][0]
    del row["window"]
    assert seal_verified(windowless), \
        "windowless rows degrade to profile-only binding"
    row["profile_id"] = "other-profile"
    assert not seal_verified(windowless), \
        "windowless rows still check the profile"


def test_seal_failures_dominate_in_rust_order():
    sealed = load("sealed_snapshot.json")
    # An unknown integrity field raises even when a line would
    # already fail content checks.
    tainted = json.loads(json.dumps(sealed))
    line = json.loads(tainted["event_lines"][0])
    line["ts_ns"] = "999999999"
    tainted["event_lines"][0] = json.dumps(line) + "\n"
    tainted["session"]["capture"]["integrity"]["bogus"] = "0"
    with pytest.raises(ValueError):
        seal_verified(tainted)
    # A framing break raises even when duplicated coverage would
    # already fail content checks.
    dupe = json.loads(json.dumps(load("duplicate_sources.json")))
    dupe["event_lines"][0] = dupe["event_lines"][0].rstrip("\n")
    with pytest.raises(ValueError):
        seal_verified(dupe)
    # Malformed lines verify false, never raise: Rust returns
    # Ok(false) for lines its parser rejects.
    broken = json.loads(json.dumps(sealed))
    broken["event_lines"][0] = "{not json}\n"
    assert not seal_verified(broken), \
        "malformed lines must fail the seal, not raise"
    # Framing raises ahead of session checks: a reversed capture
    # window plus an unterminated line raises like Rust.
    bad_window = json.loads(json.dumps(sealed))
    bad_window["session"]["capture"]["window"] = {
        "start_ns": "4000000000", "end_ns": "1000000000"}
    bad_window["event_lines"][0] = \
        bad_window["event_lines"][0].rstrip("\n")
    with pytest.raises(ValueError):
        seal_verified(bad_window)
    # A missing session id raises like Rust's snapshot error.
    no_id = json.loads(json.dumps(sealed))
    del no_id["session"]["session_id"]
    with pytest.raises(ValueError):
        seal_verified(no_id)
    # A reversed capture window plus an unknown integrity field
    # raises: integrity shape dominates the window flag.
    bad_both = json.loads(json.dumps(sealed))
    bad_both["session"]["capture"]["window"] = {
        "start_ns": "4000000000", "end_ns": "1000000000"}
    bad_both["session"]["capture"]["integrity"]["bogus"] = "0"
    with pytest.raises(ValueError):
        seal_verified(bad_both)
    # A missing capture object raises like Rust.
    no_capture = json.loads(json.dumps(sealed))
    del no_capture["session"]["capture"]
    with pytest.raises(ValueError):
        seal_verified(no_capture)
    # An unknown kind with a wrong sequence verifies false:
    # Rust treats unknown kinds as content failures, never
    # sequence errors.
    strange = json.loads(json.dumps(sealed))
    line = json.loads(strange["event_lines"][0])
    line["kind"] = "frobnicate"
    line["seq"] = "5"
    strange["event_lines"][0] = json.dumps(line) + "\n"
    assert not seal_verified(strange), \
        "unknown kinds fail content, never framing"


def test_device_membership_binds_like_the_reader():
    control = load("sealed_with_bounce.json")
    assert seal_verified(control), "valid bounce control must verify"
    unlisted = json.loads(json.dumps(control))
    unlisted["session"]["device_catalog"]["devices"] = []
    assert not seal_verified(unlisted), \
        "bounce naming an unlisted device must fail the seal"
    scoped = resealed_kind_event(
        "counter_snapshot",
        {"counter_id": "swiotlb.bounce_attempts", "epoch": "7",
         "scope": {"device_id": "unknown-device",
                   "profile_id": "p-1"},
         "value": "42", "unit": "count"})
    scoped["session"]["device_catalog"]["devices"] = []
    assert not seal_verified(scoped), \
        "counter naming an unlisted device must fail the seal"


def test_malformed_fact_fields_cannot_satisfy_rule():
    def mistyped(event):
        event["data"]["native_result"] = "0"

    mutated = resealed_mutation(mistyped)
    assert not seal_verified(mutated), \
        "mistyped fact field must fail the seal"
    assert not rule_satisfied(mutated, ["sharing-census"]), \
        "malformed fact evidence never satisfies"
    assert snapshot_verdict(mutated, ["sharing-census"]) == "inconclusive"


def test_persisted_foreign_and_malformed_snapshots_refused():
    required = ["sharing-census"]
    foreign = load("foreign_session.json")
    assert not seal_verified(foreign), \
        "persisted foreign-session snapshot must fail the seal"
    assert snapshot_verdict(foreign, required) == "inconclusive"
    malformed = load("malformed_fact.json")
    assert not seal_verified(malformed), \
        "persisted malformed-fact snapshot must fail the seal"
    assert snapshot_verdict(malformed, required) == "inconclusive"
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        for line in malformed["event_lines"]:
            jsonschema.validate(json.loads(line), schema)


def test_persisted_unknown_enum_snapshots_refused():
    required = ["sharing-census"]
    schema = load_schema("event-v0.3.0.schema.json")
    for name in ("invalid_semantics.json", "invalid_clock_domain.json"):
        snapshot = load(name)
        assert not seal_verified(snapshot), \
            "persisted %s must fail the seal" % name
        assert snapshot_verdict(snapshot, required) == "inconclusive"
        with pytest.raises(jsonschema.ValidationError):
            for line in snapshot["event_lines"]:
                jsonschema.validate(json.loads(line), schema)


def test_unknown_fact_enums_cannot_satisfy_rule():
    def mistyped_semantics(event):
        event["data"]["semantics"] = "guess"

    def mistyped_clock(event):
        event["data"]["clock_domain"] = "wall_clock"

    for mutator, label in ((mistyped_semantics, "semantics"),
                           (mistyped_clock, "clock domain")):
        mutated = resealed_mutation(mutator)
        assert not seal_verified(mutated), \
            "unknown %s must fail the seal" % label
        assert not rule_satisfied(mutated, ["sharing-census"]), \
            "unknown-%s evidence never satisfies" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_every_frozen_fact_enum_verifies():
    def relabel(field, value):
        def apply(event):
            event["data"][field] = value
        return apply

    for semantics in FROZEN_SEMANTICS:
        mutated = resealed_mutation(relabel("semantics", semantics))
        assert seal_verified(mutated), \
            "frozen semantics %r must verify" % semantics
    for clock in FROZEN_CLOCK:
        mutated = resealed_mutation(relabel("clock_domain", clock))
        assert seal_verified(mutated), \
            "frozen clock domain %r must verify" % clock


def test_every_frozen_peer_and_source_verifies():
    def relabel(field, value):
        def apply(event):
            event["data"][field] = value
        return apply

    for peer in FROZEN_PEER:
        mutated = resealed_mutation(relabel("peer_class", peer))
        assert seal_verified(mutated), \
            "frozen peer class %r must verify" % peer
    rows = {entry["source_id"]
            for entry in load("sealed_snapshot.json")
            ["session"]["exposure"]["sources"]}
    for source in SOURCE_CAPABILITIES:
        mutated = resealed_mutation(relabel("source_id", source))
        if source in rows:
            assert seal_verified(mutated), \
                "rowed catalog source %r must verify" % source
        else:
            assert not seal_verified(mutated), \
                "rowless catalog source %r must fail binding" % source


def test_unknown_peer_and_reversed_interval_cannot_satisfy_rule():
    def bad_peer(event):
        event["data"]["peer_class"] = "unknown-peer"

    def reversed_interval(event):
        event["data"]["observed_interval"]["start"] = "2000000000"

    for mutator, label in ((bad_peer, "peer class"),
                           (reversed_interval, "interval order")):
        mutated = resealed_mutation(mutator)
        assert not seal_verified(mutated), \
            "unknown %s must fail the seal" % label
        assert not rule_satisfied(mutated, ["sharing-census"]), \
            "unknown-%s evidence never satisfies" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_unknown_source_quality_and_stray_reason_cannot_satisfy():
    def bad_source(event):
        event["data"]["source_id"] = "unknown-source"

    def bad_quality(event):
        event["data"]["quality"]["detail"]["status"] = "unknown-quality"

    def stray_reason(event):
        event["data"]["parent_operation_id_reason"] = "unknown-parent"

    for mutator, label in ((bad_source, "source"),
                           (bad_quality, "quality status"),
                           (stray_reason, "stray reason")):
        mutated = resealed_mutation(mutator)
        assert not seal_verified(mutated), \
            "unknown %s must fail the seal" % label
        assert not rule_satisfied(mutated, ["sharing-census"]), \
            "unknown-%s evidence never satisfies" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_fact_identifier_and_interval_shapes_cannot_satisfy():
    def empty_id(event):
        event["data"]["evidence_id"] = ""

    def null_interval(event):
        event["data"]["observed_interval"] = None

    def native_without_reason(event):
        event["data"]["native_result"] = None

    for mutator, label in ((empty_id, "evidence id"),
                           (null_interval, "interval shape"),
                           (native_without_reason, "native reason")):
        mutated = resealed_mutation(mutator)
        assert not seal_verified(mutated), \
            "malformed %s must fail the seal" % label
        assert not rule_satisfied(mutated, ["sharing-census"]), \
            "malformed-%s evidence never satisfies" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_fact_envelope_must_keep_its_canonical_shape():
    def bad_version(event):
        event["schema_version"] = "0.1.1"

    def bad_timestamp(event):
        event["ts_ns"] = "01"

    def bad_source(event):
        del event["source"]["correlation"]

    for mutator, label in ((bad_version, "schema version"),
                           (bad_timestamp, "timestamp"),
                           (bad_source, "source")):
        mutated = resealed_mutation(mutator)
        assert not seal_verified(mutated), \
            "malformed %s must fail the seal" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def resealed_marker(payload):
    """The sealed snapshot with the marker payload replaced.

    A payload of ``None`` drops ``data`` entirely; the seal is
    recomputed so only the shape gate can refuse.
    """
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    lines = snapshot["event_lines"]
    for index, line in enumerate(lines):
        event = json.loads(line)
        if event["kind"] != "marker":
            continue
        if payload is None:
            del event["data"]
        else:
            event["data"] = payload
        lines[index] = json.dumps(event, separators=(",", ":")) + "\n"
    raw = "".join(lines).encode("utf-8")
    snapshot["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    return snapshot


def test_malformed_marker_payloads_cannot_verify():
    assert seal_verified(resealed_marker({"text": "census sealed"})), \
        "valid marker must verify"
    assert seal_verified(resealed_marker({"text": "x" * 256})), \
        "bounded marker must verify"
    payloads = (None, "nope", {}, {"text": ""}, {"text": "x" * 257},
                {"text": "census sealed", "extra": "nope"})
    for payload in payloads:
        mutated = resealed_marker(payload)
        assert not seal_verified(mutated), \
            "malformed marker %r must fail the seal" % (payload,)
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_rule_needs_facts_from_each_required_source():
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    lines = snapshot["event_lines"]
    for index, line in enumerate(lines):
        event = json.loads(line)
        if event["kind"] == "exposure_fact":
            event["data"]["source_id"] = "egress-controls"
            lines[index] = json.dumps(event, separators=(",", ":")) + "\n"
    raw = "".join(lines).encode("utf-8")
    snapshot["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    assert not seal_verified(snapshot), \
        "facts from a rowless source fail binding"
    assert not rule_satisfied(snapshot, ["sharing-census"]), \
        "facts from another source never satisfy"
    assert snapshot_verdict(snapshot, ["sharing-census"]) == "inconclusive"


def resealed_marker_event(mutator):
    """The sealed snapshot with the whole marker event mutated.

    Unlike :func:`resealed_marker`, the mutation sees the full
    envelope, so envelope breaks (a dropped timestamp, a stray
    source key) can be resealed; only the shape gates can refuse.
    """
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    lines = snapshot["event_lines"]
    for index, line in enumerate(lines):
        event = json.loads(line)
        if event["kind"] != "marker":
            continue
        mutator(event)
        lines[index] = json.dumps(event, separators=(",", ":")) + "\n"
    raw = "".join(lines).encode("utf-8")
    snapshot["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    return snapshot


def resealed_bounce(mutator):
    """The bounce control snapshot with the bounce line mutated.

    The seal is recomputed so only the payload gates can refuse.
    """
    snapshot = json.loads(json.dumps(load("sealed_with_bounce.json")))
    lines = snapshot["event_lines"]
    for index, line in enumerate(lines):
        event = json.loads(line)
        if event["kind"] != "bounce_attempt":
            continue
        mutator(event)
        lines[index] = json.dumps(event, separators=(",", ":")) + "\n"
    raw = "".join(lines).encode("utf-8")
    snapshot["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    return snapshot


def snapshot_from_reader(name):
    """A snapshot dict converted from a reader fixture directory."""
    directory = os.path.join(REPO, "tests", "fixtures", "reader", name)
    with open(os.path.join(directory, "session.json"),
              encoding="utf-8") as handle:
        session = json.load(handle, object_pairs_hook=_unique_object)
    with open(os.path.join(directory, "events.ndjson"),
              encoding="utf-8") as handle:
        lines = handle.read().splitlines(keepends=True)
    return {"session": session, "event_lines": lines}


def resealed_snapshot_lines(snapshot, mutator, index):
    """A copy of the snapshot with one event line mutated, resealed.

    Unlike the sealed-control helpers, the snapshot and the line
    index are explicit, so legacy snapshots can be mutated too.
    The seal is recomputed; the kind census is the caller's.
    """
    out = json.loads(json.dumps(snapshot))
    lines = out["event_lines"]
    event = json.loads(lines[index])
    mutator(event)
    lines[index] = json.dumps(event, separators=(",", ":")) + "\n"
    raw = "".join(lines).encode("utf-8")
    out["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    return out


# One schema-valid payload per legacy event kind, shared by the
# per-kind controls. Each control is validated against the event
# schema in-test, so a stale payload fails loudly, never silently.
VALID_LEGACY_PAYLOADS = {
    "bounce_attempt": {"device_id": "dev-1", "requested_bytes": "4096",
                       "forced": True, "operation_id": "op-9"},
    "map_result": {"operation_id": "op-1", "success": True,
                   "mapping_id": "m-1", "return_code": 0,
                   "mapped_bytes": "4096", "wire_generation": "3",
                   "wire_identity": "known"},
    "unmap": {"mapping_id": "m-1", "wire_generation": "3",
              "wire_identity": "known"},
    "copy": {"operation_id": "op-1", "mapping_id": "m-1",
             "direction": "original_to_bounce", "bytes": "512"},
    "sync_request": {"operation_id": "op-1", "mapping_id": "m-1",
                     "offset_known": True, "offset": "128",
                     "length": "512"},
    "transition_result": {"region_id": "r-1", "requested_state": "shared",
                          "success": True, "return_code": 0,
                          "offset": "0", "length": "4096"},
    "pool_sample": {"pool_id": "swiotlb", "used_bytes": "1024",
                    "capacity_bytes": "4096", "unit": "bytes"},
    "gap": {"channel": "detail", "lost_count": "3", "reason": "ring full",
            "window_start_ns": "100", "window_end_ns": "200"},
    "marker": {"text": "census sealed"},
    "counter_snapshot": {"counter_id": "swiotlb.bounce_attempts",
                         "epoch": "7", "scope": {"profile_id": "p-1"},
                         "value": "42", "unit": "count"},
}


def resealed_kind_event(kind, data, source_mutator=None):
    """The sealed snapshot with the marker line retargeted, resealed.

    The marker line becomes ``kind`` carrying ``data`` (and an
    optionally retouched source); the kind census follows, so only
    the shape gates can refuse.
    """
    def retarget(event):
        event.update(kind=kind, data=data)
        if source_mutator is not None:
            source_mutator(event["source"])

    snapshot = resealed_marker_event(retarget)
    if kind != "marker":
        snapshot["session"]["capture"]["integrity"]["kinds"].update(
            {kind: "1", "marker": "0"})
    if kind in ("bounce_attempt", "counter_snapshot"):
        # The seal binds devices to the catalog like the reader;
        # the resealed control vouches the devices it names.
        named = set()
        if kind == "bounce_attempt" \
                and isinstance(data.get("device_id"), str):
            named.add(data["device_id"])
        scope = data.get("scope")
        if isinstance(scope, dict) \
                and isinstance(scope.get("device_id"), str):
            named.add(scope["device_id"])
        devices = snapshot["session"]["device_catalog"]["devices"]
        for device in sorted(named):
            devices.append({"device_id": device, "name": "probe",
                            "identity_status": "resolved"})
    return snapshot


def test_empty_reasons_cannot_verify():
    def empty_parent(event):
        event["data"]["parent_operation_id_reason"] = ""

    def empty_object(event):
        event["data"]["object_token_reason"] = ""

    def empty_native(event):
        event["data"]["native_result_reason"] = ""

    for mutator, label in ((empty_parent, "parent"),
                           (empty_object, "object"),
                           (empty_native, "native")):
        mutated = resealed_mutation(mutator)
        assert not seal_verified(mutated), \
            "empty %s reason must fail the seal" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"
    persisted = load("empty_reason.json")
    assert not seal_verified(persisted), \
        "persisted empty reason must fail the seal"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "inconclusive"
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        for line in persisted["event_lines"]:
            jsonschema.validate(json.loads(line), schema)


def test_duplicate_event_keys_cannot_verify():
    persisted = load("duplicate_seq.json")
    assert not seal_verified(persisted), \
        "duplicated seq must fail the seal"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "inconclusive"
    with pytest.raises(DuplicateKeyError):
        loads_strict(persisted["event_lines"][0])
    assert loads_strict('{"a":"1"}') == {"a": "1"}


def test_incomplete_seal_census_cannot_verify():
    persisted = load("missing_census_kind.json")
    with pytest.raises(ValueError):
        seal_verified(persisted)
    with pytest.raises(ValueError):
        snapshot_verdict(persisted, ["sharing-census"])
    schema = session_schema_for(persisted["session"])
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(persisted["session"], schema)


def test_null_fact_quality_refused_cleanly():
    persisted = load("null_fact_quality.json")
    assert not seal_verified(persisted), \
        "null fact quality must fail the seal"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "inconclusive"
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        for line in persisted["event_lines"]:
            jsonschema.validate(json.loads(line), schema)


def test_non_fact_lines_keep_their_envelope():
    persisted = load("marker_missing_ts.json")
    assert not seal_verified(persisted), \
        "marker without ts_ns must fail the seal"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "inconclusive"
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        for line in persisted["event_lines"]:
            jsonschema.validate(json.loads(line), schema)

    def drop_ts(event):
        del event["ts_ns"]

    def bad_ts(event):
        event["ts_ns"] = "01"

    def bad_version(event):
        event["schema_version"] = "0.1.1"

    def drop_source_key(event):
        del event["source"]["correlation"]

    for mutator, label in ((drop_ts, "timestamp"),
                           (bad_ts, "timestamp shape"),
                           (bad_version, "schema version"),
                           (drop_source_key, "source")):
        mutated = resealed_marker_event(mutator)
        assert not seal_verified(mutated), \
            "marker with malformed %s must fail the seal" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"
    control = json.loads(load("sealed_snapshot.json")["event_lines"][2])
    assert control["kind"] == "marker"
    assert non_fact_fields_valid(control, EXPOSURE_CONTRACT), \
        "valid marker must verify"
    control["kind"] = "frobnicate"
    assert not non_fact_fields_valid(control, EXPOSURE_CONTRACT), \
        "unknown kind verifies nowhere"


def test_bounce_attempt_payload_validated():
    control = load("sealed_with_bounce.json")
    assert seal_verified(control), "valid bounce control must verify"
    assert rule_satisfied(control, ["sharing-census"])
    assert snapshot_verdict(control, ["sharing-census"]) == "satisfied"
    persisted = load("empty_bounce.json")
    assert not seal_verified(persisted), \
        "empty bounce payload must fail the seal"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "inconclusive"
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        for line in persisted["event_lines"]:
            jsonschema.validate(json.loads(line), schema)

    def drop_device(event):
        del event["data"]["device_id"]

    def mistype_forced(event):
        event["data"]["forced"] = "false"

    def mistype_bytes(event):
        event["data"]["requested_bytes"] = "01"

    def extra_key(event):
        event["data"]["extra"] = "nope"

    def empty_data(event):
        event["data"] = {}

    for mutator, label in ((drop_device, "device"),
                           (mistype_forced, "forced flag"),
                           (mistype_bytes, "byte count"),
                           (extra_key, "extra key"),
                           (empty_data, "empty payload")):
        mutated = resealed_bounce(mutator)
        assert not seal_verified(mutated), \
            "bounce with malformed %s must fail the seal" % label
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_source_labels_come_from_frozen_sets():
    persisted = load("guess_measurement.json")
    assert not seal_verified(persisted), \
        "guessed measurement must fail the seal"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "inconclusive"
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        for line in persisted["event_lines"]:
            jsonschema.validate(json.loads(line), schema)

    def mislabel(leaf, value):
        def apply(event):
            event["source"][leaf] = value
        return apply

    for leaf, value in (("measurement", "guess"),
                        ("correlation", "guess"),
                        ("measurement", ""),
                        ("correlation", "")):
        mutated = resealed_mutation(mislabel(leaf, value))
        assert not seal_verified(mutated), \
            "fact with %s %r must fail the seal" % (leaf, value)
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"
    for leaf in ("measurement", "correlation"):
        mutated = resealed_marker_event(mislabel(leaf, "guess"))
        assert not seal_verified(mutated), \
            "marker with guessed %s must fail the seal" % leaf
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"
    for measurement in FROZEN_MEASUREMENT:
        for correlation in FROZEN_CORRELATION:
            def apply(event):
                event["source"]["measurement"] = measurement
                event["source"]["correlation"] = correlation

            mutated = resealed_mutation(apply)
            assert seal_verified(mutated), \
                "frozen labels %r/%r must verify" % (measurement,
                                                    correlation)


def test_legacy_snapshots_verify_under_legacy_rules():
    for name in ("sealed-complete", "sealed-partial", "sealed-empty"):
        snapshot = snapshot_from_reader(name)
        assert seal_verified(snapshot), \
            "legacy %s must verify under legacy rules" % name
    assert seal_verified(load("legacy_sealed.json")), \
        "persisted legacy snapshot must verify"


def test_legacy_census_rejects_exposure_fact_key():
    tainted = json.loads(json.dumps(load("legacy_sealed.json")))
    tainted["session"]["capture"]["integrity"]["kinds"][
        "exposure_fact"] = "0"
    assert not seal_verified(tainted), \
        "legacy census cannot name exposure facts"


def test_baseline_cut_parses_and_binds_counters():
    snapshot = load("sealed_snapshot.json")
    snapshot["session"]["capture"]["window"][
        "baseline_start_ns"] = "999999999"
    assert seal_verified(snapshot), \
        "vouched baseline cut keeps the seal"
    late = json.loads(json.dumps(load("sealed_snapshot.json")))
    late["session"]["capture"]["window"][
        "baseline_start_ns"] = "1000000001"
    assert not seal_verified(late), \
        "baseline past start must fail"

    def shift(event):
        event["ts_ns"] = "999999999"

    early = resealed_mutation(shift)
    early["session"]["capture"]["window"][
        "baseline_start_ns"] = "999999999"
    assert not seal_verified(early), \
        "non-counter below start fails despite the cut"


def test_counter_below_start_needs_baseline_cut():
    base = json.loads(json.dumps(load("legacy_sealed.json")))
    line = json.loads(base["event_lines"][0])
    line["ts_ns"] = "999999999"
    line["kind"] = "counter_snapshot"
    line["data"] = {"counter_id": "swiotlb.bounce_attempts",
                    "epoch": "7",
                    "scope": {"profile_id": "p-1"},
                    "value": "42", "unit": "count"}
    base["event_lines"][0] = json.dumps(line, separators=(",", ":")) + "\n"
    kinds = base["session"]["capture"]["integrity"]["kinds"]
    kinds["bounce_attempt"] = "2"
    kinds["counter_snapshot"] = "1"
    raw = "".join(base["event_lines"]).encode("utf-8")
    base["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    assert not seal_verified(base), \
        "counter below start needs the cut"
    base["session"]["capture"]["window"][
        "baseline_start_ns"] = "999999999"
    assert seal_verified(base), \
        "counter at the baseline cut verifies"


def test_filtered_session_keeps_legacy_contract():
    assert snapshot_contract(
        load("legacy_sealed.json")["session"]) == "legacy"
    filtered = json.loads(json.dumps(load("legacy_sealed.json")))
    filtered["session"]["schema_version"] = "0.1.7"
    assert snapshot_contract(filtered["session"]) == "legacy"
    assert seal_verified(filtered), \
        "0.1.7 keeps the legacy contract"


def test_combined_session_selects_exposure_contract_and_binds():
    mixed = load("sealed_mixed_journal.json")
    assert snapshot_contract(mixed["session"]) == "exposure"
    require_exposure_version(mixed["session"])
    assert seal_verified(mixed), "combined bundle verifies"


def test_unknown_session_contract_refuses():
    assert snapshot_contract(
        load("sealed_snapshot.json")["session"]) == "exposure"
    assert snapshot_contract(
        load("legacy_sealed.json")["session"]) == "legacy"
    forged = json.loads(json.dumps(load("sealed_snapshot.json")))
    forged["session"]["schema_version"] = "9.9.9"
    assert snapshot_contract(forged["session"]) is None
    assert not seal_verified(forged), \
        "unknown contract must fail the seal"
    assert snapshot_verdict(forged, ["sharing-census"]) == "inconclusive"
    missing = json.loads(json.dumps(load("sealed_snapshot.json")))
    del missing["session"]["schema_version"]
    assert snapshot_contract(missing["session"]) is None
    assert not seal_verified(missing), \
        "missing contract must fail the seal"


def test_legacy_per_kind_payloads_validated():
    schema = load_schema("event-v0.3.0.schema.json")
    for kind, data in sorted(VALID_LEGACY_PAYLOADS.items()):
        control = resealed_kind_event(kind, json.loads(json.dumps(data)))
        jsonschema.validate(json.loads(control["event_lines"][2]), schema)
        assert seal_verified(control), "valid %s must verify" % kind
        assert snapshot_verdict(control, ["sharing-census"]) == "satisfied"
        mutated = resealed_kind_event(kind, {"bogus": "x"})
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(json.loads(mutated["event_lines"][2]),
                                schema)
        assert not seal_verified(mutated), \
            "bogus %s must fail the seal" % kind
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


CONDITIONAL_PAYLOADS = {
"valid": [
    ("map_result", {"operation_id": "op-1", "success": True,
                    "mapping_id": None, "return_code": 0,
                    "mapped_bytes": "4096", "wire_generation": "3",
                    "wire_identity": "unassigned"}),
    ("map_result", {"operation_id": "op-1", "success": True,
                    "mapping_id": "m-1", "return_code": 0,
                    "mapped_bytes": None,
                    "mapped_bytes_reason": "scatter-list-too-long",
                    "wire_generation": "3",
                    "wire_identity": "known"}),
    ("map_result", {"operation_id": "op-1", "success": False,
                    "mapping_id": None, "return_code": -12,
                    "mapped_bytes": None, "wire_generation": "0",
                    "wire_identity": None}),
    ("map_result", {"operation_id": "op-1", "success": False,
                    "mapping_id": None, "return_code": None,
                    "mapped_bytes": None, "wire_generation": None,
                    "wire_identity": None}),
    ("unmap", {"mapping_id": None, "wire_generation": "3",
               "wire_identity": "miss"}),
    ("unmap", {"mapping_id": "m-1", "wire_generation": None,
               "wire_identity": None}),
    ("sync_request", {"operation_id": "op-1", "mapping_id": None,
                      "offset_known": False, "offset": None,
                      "length": "512"}),
    ("transition_result", {"region_id": "r-1",
                           "requested_state": "private",
                           "success": False, "return_code": None,
                           "offset": "0", "length": "4096",
                           "address_space": "iova",
                           "resolution": "unresolved",
                           "generation": 2}),
    ("pool_sample", {"pool_id": "swiotlb", "used_bytes": None,
                     "capacity_bytes": None, "unit": "unknown",
                     "reason": "denied"}),
    ("gap", {"channel": "terminal", "lost_count": None,
             "reason": "dropped", "window_start_ns": "100",
             "window_end_ns": "200"}),
    ("counter_snapshot", {"counter_id": "c", "epoch": "0",
                          "scope": {"device_id": "dev-1",
                                    "profile_id": "p-1"},
                          "value": "0", "unit": "u"}),
    ("copy", {"operation_id": "op-1", "mapping_id": "m-1",
              "direction": "bounce_to_original", "bytes": "512",
              "pool_private": True,
              "offset_past_allocation": True}),
],
"invalid": [
    ("map_result", {"operation_id": "op-1", "success": True,
                    "mapping_id": "m-1", "return_code": 0,
                    "mapped_bytes": None, "wire_generation": "3",
                    "wire_identity": "known"}),
    ("map_result", {"operation_id": "op-1", "success": True,
                    "mapping_id": "m-1", "return_code": 0,
                    "mapped_bytes": "4096",
                    "mapped_bytes_reason": "scatter-list-too-long",
                    "wire_generation": "3",
                    "wire_identity": "known"}),
    ("map_result", {"operation_id": "op-1", "success": False,
                    "mapping_id": None, "return_code": -12,
                    "mapped_bytes": None,
                    "mapped_bytes_reason": "scatter-list-too-long",
                    "wire_generation": "0", "wire_identity": None}),
    ("map_result", {"operation_id": "op-1", "success": True,
                    "mapping_id": None, "return_code": 0,
                    "mapped_bytes": "4096", "wire_generation": "3",
                    "wire_identity": "known"}),
    ("map_result", {"operation_id": "op-1", "success": False,
                    "mapping_id": "m-1", "return_code": 0,
                    "mapped_bytes": None, "wire_generation": None,
                    "wire_identity": None}),
    ("map_result", {"operation_id": "op-1", "success": True,
                    "mapping_id": "m-1", "return_code": 0,
                    "mapped_bytes": "4096", "wire_generation": None,
                    "wire_identity": "known"}),
    ("unmap", {"mapping_id": None, "wire_generation": "3",
               "wire_identity": "known"}),
    ("unmap", {"mapping_id": "m-1", "wire_generation": "3",
               "wire_identity": None}),
    ("sync_request", {"operation_id": "op-1", "mapping_id": "m-1",
                      "offset_known": True, "offset": None,
                      "length": "512"}),
    ("sync_request", {"operation_id": "op-1", "mapping_id": "m-1",
                      "offset_known": False, "offset": "128",
                      "length": "512"}),
    ("transition_result", {"region_id": "r-1",
                           "requested_state": "shared",
                           "success": True, "return_code": 0,
                           "offset": "0", "length": "4096",
                           "generation": 0}),
    ("pool_sample", {"pool_id": "swiotlb", "used_bytes": "1",
                     "capacity_bytes": "2", "unit": "pages"}),
    ("gap", {"channel": "detail", "lost_count": "3", "reason": "",
             "window_start_ns": "100", "window_end_ns": "200"}),
    ("counter_snapshot", {"counter_id": "c", "epoch": "0",
                          "scope": {}, "value": "0", "unit": "u"}),
    ("copy", {"operation_id": "op-1", "mapping_id": "m-1",
              "direction": "sideways", "bytes": "512"}),
    ("copy", {"operation_id": "op-1", "mapping_id": "m-1",
              "direction": "original_to_bounce", "bytes": "512",
              "pool_private": False}),
]}


def test_legacy_conditional_payloads_validated():
    schema = load_schema("event-v0.3.0.schema.json")
    valid = CONDITIONAL_PAYLOADS["valid"]
    invalid = CONDITIONAL_PAYLOADS["invalid"]
    for kind, data in valid:
        control = resealed_kind_event(kind, data)
        jsonschema.validate(json.loads(control["event_lines"][2]), schema)
        assert seal_verified(control), \
            "valid %s %r must verify" % (kind, data)
    for kind, data in invalid:
        mutated = resealed_kind_event(kind, data)
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(json.loads(mutated["event_lines"][2]),
                                schema)
        assert not seal_verified(mutated), \
            "invalid %s %r must fail the seal" % (kind, data)
        assert snapshot_verdict(mutated, ["sharing-census"]) == \
            "inconclusive"


def test_legacy_copy_requires_observed_measurement():
    def derived(source):
        source["measurement"] = "derived"

    payload = json.loads(json.dumps(VALID_LEGACY_PAYLOADS["copy"]))
    mutated = resealed_kind_event("copy", payload, derived)
    schema = load_schema("event-v0.3.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(json.loads(mutated["event_lines"][2]), schema)
    assert not seal_verified(mutated), \
        "derived copy must fail the seal"
    assert snapshot_verdict(mutated, ["sharing-census"]) == "inconclusive"
    control = resealed_kind_event(
        "copy", json.loads(json.dumps(VALID_LEGACY_PAYLOADS["copy"])))
    assert seal_verified(control), "observed copy must verify"


def test_legacy_copy_extras_follow_line_version():
    extras = json.loads(json.dumps(VALID_LEGACY_PAYLOADS["copy"]))
    extras.update(pool_private=True, offset_past_allocation=True)
    modern = resealed_kind_event("copy", dict(extras))
    assert seal_verified(modern), "0.3.0 copy extras must verify"
    tainted = json.loads(json.dumps(load("legacy_sealed.json")))
    lines = tainted["event_lines"]
    event = json.loads(lines[0])
    event.update(kind="copy", data=dict(extras))
    lines[0] = json.dumps(event, separators=(",", ":")) + "\n"
    tainted["session"]["capture"]["integrity"]["kinds"].update(
        copy="1", bounce_attempt="2")
    raw = "".join(lines).encode("utf-8")
    tainted["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(json.loads(tainted["event_lines"][0]),
                            load_schema("event-v0.1.1.schema.json"))
    assert not seal_verified(tainted), \
        "0.1.1 copy extras must fail the seal"
    upgraded = json.loads(json.dumps(tainted))
    event = json.loads(upgraded["event_lines"][0])
    event["schema_version"] = "0.1.2"
    upgraded["event_lines"][0] = \
        json.dumps(event, separators=(",", ":")) + "\n"
    raw = "".join(upgraded["event_lines"]).encode("utf-8")
    upgraded["session"]["capture"]["integrity"].update(
        events_bytes=str(len(raw)),
        events_sha256=hashlib.sha256(raw).hexdigest())
    jsonschema.validate(json.loads(upgraded["event_lines"][0]),
                        load_schema("event-v0.1.2.schema.json"))
    assert seal_verified(upgraded), "0.1.2 copy extras must verify"


def test_source_string_bounds_enforced():
    schema = load_schema("event-v0.3.0.schema.json")
    for field, limit in (("hook", 256), ("backend", 64),
                         ("profile_id", 128)):
        for value, label in (("", "empty"),
                             ("x" * (limit + 1), "overlong")):
            def apply(event, field=field, value=value):
                event["source"][field] = value

            mutated = resealed_mutation(apply)
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(json.loads(mutated["event_lines"][0]),
                                    schema)
            assert not seal_verified(mutated), \
                "fact with %s %s must fail the seal" % (label, field)
            assert snapshot_verdict(mutated, ["sharing-census"]) == \
                "inconclusive"
            marked = resealed_marker_event(apply)
            assert not seal_verified(marked), \
                "marker with %s %s must fail the seal" % (label, field)
            assert snapshot_verdict(marked, ["sharing-census"]) == \
                "inconclusive"
        for value in ("x", "x" * limit):
            def apply(event, field=field, value=value):
                event["source"][field] = value

            mutated = resealed_mutation(apply)
            if field == "profile_id":
                mutated["session"]["exposure"]["sources"].append(
                    {"source_id": "sharing-census",
                     "profile_id": value,
                     "subject_id": "bounds-probe",
                     "window": {"start_ns": "1000000000",
                                "end_ns": "4000000000"}})
            assert seal_verified(mutated), \
                "fact with bounded %s must verify" % field
            assert seal_verified(resealed_marker_event(apply)), \
                "marker with bounded %s must verify" % field


def test_empty_seal_requires_session_id():
    snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
    snapshot["event_lines"] = []
    integrity = snapshot["session"]["capture"]["integrity"]
    integrity.update(events_bytes="0", line_count="0", first_seq=None,
                     last_seq=None, events_sha256=EMPTY_SHA256,
                     kinds=dict.fromkeys(integrity["kinds"], "0"))
    assert seal_verified(snapshot), "empty control must verify"
    del snapshot["session"]["session_id"]
    with pytest.raises(ValueError):
        seal_verified(snapshot)
    assert seal_verified(load("sealed_empty_stream.json")), \
        "persisted empty stream must verify"
    assert seal_verified(load("sealed_mixed_profiles.json")), \
        "mixed profiles keep the byte seal; run-context unanimity is the scope's verdict, not the seal's"
    assert snapshot_verdict(load("sealed_empty_zero_window.json"),
                            ["sharing-census"]) == "inconclusive", \
        "zero-width rows vouch no usability"


def test_empty_window_matches_nothing_but_coheres():
    base = json.loads(json.dumps(load("sealed_snapshot.json")))
    base["event_lines"] = []
    integrity = base["session"]["capture"]["integrity"]
    integrity.update(events_bytes="0", line_count="0", first_seq=None,
                     last_seq=None, events_sha256=EMPTY_SHA256,
                     kinds=dict.fromkeys(integrity["kinds"], "0"))
    window = base["session"]["capture"]["window"]
    window.update(start_ns="100", end_ns="100")
    assert seal_verified(base), "empty stream under empty window verifies"
    bad = json.loads(json.dumps(base))
    bad["session"]["capture"]["window"].update(start_ns="200", end_ns="100")
    assert not seal_verified(bad), "reversed window must fail"


def test_incomplete_required_evidence_yields_incomplete():
    persisted = load("incomplete_source.json")
    assert seal_verified(persisted), "incomplete evidence still seals"
    assert not rule_satisfied(persisted, ["sharing-census"]), \
        "incomplete evidence never satisfies"
    assert snapshot_verdict(persisted, ["sharing-census"]) == "incomplete"
    jsonschema.validate(persisted["session"],
                        session_schema_for(persisted["session"]))
    event_schema = load_schema("event-v0.3.0.schema.json")
    for line in persisted["event_lines"]:
        jsonschema.validate(json.loads(line), event_schema)
    mutated = json.loads(json.dumps(load("sealed_snapshot.json")))
    source = mutated["session"]["exposure"]["sources"][0]
    source.update(status="partial", reason="access-denied")
    for channel in source["quality"].values():
        channel.update(status="unavailable", loss_count=None)
    assert seal_verified(mutated)
    assert snapshot_verdict(mutated, ["sharing-census"]) == "incomplete"
    usable = json.loads(json.dumps(load("sealed_snapshot.json")))
    usable["session"]["exposure"]["sources"][0].update(
        status="partial", reason="access-denied")
    assert snapshot_verdict(usable, ["sharing-census"]) == "satisfied", \
        "partial source with usable quality still satisfies"


def test_legacy_observer_context_validated():
    context = {"cpu": 3, "pid": 100, "tgid": 100, "comm": "memveil",
               "cgroup_id": "cgroup-1",
               "relation": "execution_context_only"}
    snapshot = resealed_snapshot_lines(
        load("legacy_sealed.json"),
        lambda event: event.update(
            observer_context=json.loads(json.dumps(context))), 0)
    jsonschema.validate(json.loads(snapshot["event_lines"][0]),
                        load_schema("event-v0.1.1.schema.json"))
    assert seal_verified(snapshot), "legacy context must verify"
    bad = resealed_snapshot_lines(
        load("legacy_sealed.json"),
        lambda event: event.update(
            observer_context={"relation": "owner"}), 0)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(json.loads(bad["event_lines"][0]),
                            load_schema("event-v0.1.1.schema.json"))
    assert not seal_verified(bad), \
        "bad legacy context must fail the seal"
    modern = resealed_marker_event(
        lambda event: event.update(
            observer_context=json.loads(json.dumps(context))))
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(json.loads(modern["event_lines"][2]),
                            load_schema("event-v0.3.0.schema.json"))
    assert not seal_verified(modern), \
        "0.3.0 line with observer context must fail the seal"


def test_persisted_shape_refusals_refused():
    schema = load_schema("event-v0.3.0.schema.json")
    for name in ("bad_gap_payload.json", "empty_hook.json"):
        persisted = load(name)
        assert not seal_verified(persisted), \
            "%s must fail the seal" % name
        assert snapshot_verdict(persisted, ["sharing-census"]) == \
            "inconclusive"
        with pytest.raises(jsonschema.ValidationError):
            for line in persisted["event_lines"]:
                jsonschema.validate(json.loads(line), schema)


def test_malformed_row_status_refuses_on_both_sides():
    # Mirrors the Rust scope twin: a row
    # naming a source without a string status refuses the
    # verdict path instead of degrading to a verdict.
    for mutate, label in ((lambda row: row.pop("status"),
                           "missing status"),
                          (lambda row: row.update(status=5),
                           "numeric status")):
        snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
        rows = snapshot["session"]["exposure"]["sources"]
        assert len(rows) == 1
        mutate(rows[0])
        with pytest.raises(ValueError, match="status"):
            rule_satisfied(snapshot, ["sharing-census"])
        with pytest.raises(ValueError, match="status"):
            snapshot_verdict(snapshot, ["sharing-census"])


def test_legacy_session_refuses_verdict_with_shape_error():
    snapshot = load("legacy_sealed.json")
    assert seal_verified(snapshot), "legacy seal verifies its lines"
    with pytest.raises(ValueError, match="exposure"):
        rule_satisfied(snapshot, ["sharing-census"])
    with pytest.raises(ValueError, match="exposure"):
        snapshot_verdict(snapshot, ["sharing-census"])


def test_verdict_guards_precede_settled_and_vacuous_checks():
    # Refusal order mirrors Rust: malformed scope inputs raise
    # even on an unsettled capture or an empty required scope,
    # and a legacy version refuses even with an exposure
    # section present.
    snapshot = json.loads(json.dumps(load("sealed_unfinalized_stream.json")))
    rows = snapshot["session"]["exposure"]["sources"]
    assert len(rows) == 1
    rows[0]["status"] = 5
    with pytest.raises(ValueError, match="status"):
        rule_satisfied(snapshot, ["sharing-census"])
    with pytest.raises(ValueError, match="status"):
        snapshot_verdict(snapshot, ["sharing-census"])
    with pytest.raises(ValueError, match="status"):
        rule_satisfied(snapshot, [])
    legacy = load("sealed_legacy_exposure.json")
    assert seal_verified(legacy), "legacy seal verifies its lines"
    with pytest.raises(ValueError, match="exposure session version"):
        rule_satisfied(legacy, ["sharing-census"])
    with pytest.raises(ValueError, match="exposure session version"):
        snapshot_verdict(legacy, ["sharing-census"])


def test_version_gate_precedes_record_content_on_both_sides():
    # Refusal order is seal, shapes, version, content: a legacy
    # bundle with malformed objects raises at the version gate
    # (mirrors the Rust bundle test twin), while
    # the same malformed objects on a current bundle raise at
    # the objects read instead of satisfying.
    legacy = json.loads(json.dumps(load("sealed_legacy_exposure.json")))
    assert seal_verified(legacy), "legacy seal verifies its lines"
    legacy["session"]["exposure"]["objects"] = [5]
    with pytest.raises(ValueError, match="exposure session version"):
        rule_satisfied(legacy, ["sharing-census"])
    with pytest.raises(ValueError, match="exposure session version"):
        snapshot_verdict(legacy, ["sharing-census"])
    current = json.loads(json.dumps(load("sealed_snapshot.json")))
    assert seal_verified(current), "control seals"
    current["session"]["exposure"]["objects"] = [5]
    with pytest.raises(ValueError, match="object"):
        rule_satisfied(current, ["sharing-census"])
    with pytest.raises(ValueError, match="object"):
        snapshot_verdict(current, ["sharing-census"])
    # Entry content mirrors the Rust object reader: an empty
    # entry, a bad-vocabulary entry, and an explicit null
    # boundary refuse like Rust (absence stays fine).
    good_entry = load("sealed_snapshot.json")["session"]["exposure"][
        "objects"][0]
    assert "expected_boundary" in good_entry
    nulled = json.loads(json.dumps(load("sealed_snapshot.json")))
    nulled["session"]["exposure"]["objects"][0]["expected_boundary"] = None
    with pytest.raises(ValueError, match="object"):
        rule_satisfied(nulled, ["sharing-census"])
    missing = json.loads(json.dumps(load("sealed_snapshot.json")))
    del missing["session"]["exposure"]["objects"][0]["expected_boundary"]
    assert rule_satisfied(missing, ["sharing-census"]), \
        "absent boundary stays fine"
    emptied = json.loads(json.dumps(load("sealed_snapshot.json")))
    emptied["session"]["exposure"]["objects"] = [{}]
    with pytest.raises(ValueError):
        rule_satisfied(emptied, ["sharing-census"])
    # Single-field taints identical to the Rust twin: only the
    # named leaf differs from the sealed control.
    bad_origin = json.loads(json.dumps(load("sealed_snapshot.json")))
    bad_origin["session"]["exposure"]["objects"][0][
        "origin_source"] = "no-such-source"
    with pytest.raises(ValueError, match="origin_source"):
        rule_satisfied(bad_origin, ["sharing-census"])
    # Unhashable vocabulary values refuse as ValueError, never
    # escaping as TypeError from the membership checks.
    for field in ("object_class", "namespace", "origin_source",
                  "lifecycle_status"):
        mutated = json.loads(json.dumps(load("sealed_snapshot.json")))
        mutated["session"]["exposure"]["objects"][0][field] = []
        with pytest.raises(ValueError):
            rule_satisfied(mutated, ["sharing-census"])
    # Mistyped leaves refuse like the Rust bundle test of the
    # same name: a numeric token and a numeric generation.
    mistyped = json.loads(json.dumps(load("sealed_snapshot.json")))
    mistyped["session"]["exposure"]["objects"][0]["object_token"] = 5
    with pytest.raises(ValueError):
        rule_satisfied(mistyped, ["sharing-census"])
    mistyped = json.loads(json.dumps(load("sealed_snapshot.json")))
    mistyped["session"]["exposure"]["objects"][0]["generation"] = 1
    with pytest.raises(ValueError):
        rule_satisfied(mistyped, ["sharing-census"])
    # Compound vocabulary defects report Rust's check order:
    # origin before lifecycle (mirrors the Rust twin).
    compound = json.loads(json.dumps(load("sealed_snapshot.json")))
    compound["session"]["exposure"]["objects"][0][
        "origin_source"] = "no-such-source"
    compound["session"]["exposure"]["objects"][0][
        "lifecycle_status"] = "no-such-status"
    with pytest.raises(ValueError, match="origin_source"):
        rule_satisfied(compound, ["sharing-census"])
    # Guard order matches Rust shapes-before-content: a
    # malformed terminal block plus malformed objects
    # reports the terminal first (mirrors the Rust twin).
    doubly = json.loads(json.dumps(load("sealed_snapshot.json")))
    doubly["session"]["quality"]["terminal"]["status"] = []
    doubly["session"]["exposure"]["objects"] = [5]
    with pytest.raises(ValueError, match="terminal status"):
        rule_satisfied(doubly, ["sharing-census"])
    with pytest.raises(ValueError, match="terminal status"):
        evidence_incomplete(doubly, ["sharing-census"])


def test_scope_mirror_matches_rust_bits():
    # Bit-equality with the Rust scope readers (see the Rust
    # twin of this test): (settled, {source: (usable,
    # detail)}) per fixture, hand-derived from the bytes.
    cases = [
        ("sealed_snapshot.json", True, {"sharing-census": (True, True)}),
        ("sealed_empty_stream.json", True, {"sharing-census": (True, True)}),
        ("sealed_detail_denied.json", True, {"sharing-census": (True, False)}),
        ("sealed_empty_detail_denied.json", True,
         {"sharing-census": (True, False)}),
        ("sealed_unfinalized_stream.json", False,
         {"sharing-census": (True, True)}),
        ("sealed_gap_detail_lost.json", True,
         {"sharing-census": (True, False)}),
        ("sealed_gap_detail_unknown.json", True,
         {"sharing-census": (True, False)}),
        ("sealed_gap_detail_zero.json", True, {"sharing-census": (True, True)}),
        ("missing_terminal.json", False, {"sharing-census": (True, True)}),
        ("duplicate_sources.json", True, {"sharing-census": (False, False)}),
        ("mixed_sources.json", True, {"sharing-census": (False, False)}),
        ("multi_usable_sources.json", True, {"sharing-census": (True, True)}),
    ]
    for (name, settled, sources) in cases:
        got = scope_bits(load(name))
        assert got == (settled, sources), "%s bits %r" % (name, got)
        attested = attest_bits(load(name))
        assert attested == (settled, sources), \
            "%s attested bits %r" % (name, attested)


def test_scope_mirror_window_rules():
    # The window rule mirrors the Rust session window exactly:
    # a reversed window is incoherent and a baseline cut past
    # window start fails the window closed (detail false,
    # usability untouched). Mirrors the Rust twin of this test.
    control = load("sealed_empty_stream.json")
    window = control["session"]["capture"]["window"]
    start = int(window["start_ns"])
    end = int(window["end_ns"])
    assert start <= end
    assert scope_bits(control) == \
        (True, {"sharing-census": (True, True)})
    reversed_window = json.loads(json.dumps(control))
    reversed_window["session"]["capture"]["window"]["start_ns"] = str(end)
    reversed_window["session"]["capture"]["window"]["end_ns"] = str(start)
    assert scope_bits(reversed_window) == \
        (True, {"sharing-census": (True, False)})
    late_baseline = json.loads(json.dumps(control))
    late_baseline["session"]["capture"]["window"][
        "baseline_start_ns"] = str(start + 1)
    assert scope_bits(late_baseline) == \
        (True, {"sharing-census": (True, False)})
    ok_baseline = json.loads(json.dumps(control))
    ok_baseline["session"]["capture"]["window"][
        "baseline_start_ns"] = str(start)
    assert scope_bits(ok_baseline) == \
        (True, {"sharing-census": (True, True)})


def test_scope_mirror_session_channel_branches():
    # The 7A session-channel branches, pinned on both sides
    # (mirrors the Rust twin of this test): a partial, lossy,
    # or missing session detail channel fails detail for
    # every source while usability stays untouched.
    control = load("sealed_empty_stream.json")
    assert scope_bits(control) == \
        (True, {"sharing-census": (True, True)})
    variants = []
    partial = json.loads(json.dumps(control))
    partial["session"]["quality"]["detail"]["status"] = "partial"
    partial["session"]["quality"]["detail"]["loss_count"] = "7"
    variants.append(("partial/7", partial))
    null_loss = json.loads(json.dumps(control))
    null_loss["session"]["quality"]["detail"]["loss_count"] = None
    variants.append(("complete/null", null_loss))
    nonzero = json.loads(json.dumps(control))
    nonzero["session"]["quality"]["detail"]["loss_count"] = "3"
    variants.append(("complete/3", nonzero))
    missing = json.loads(json.dumps(control))
    del missing["session"]["quality"]["detail"]
    variants.append(("missing block", missing))
    for (label, snapshot) in variants:
        assert scope_bits(snapshot) == \
            (True, {"sharing-census": (True, False)}), label


def test_scope_mirror_group_cover_branches():
    # The 7A per-group cover branches, pinned on both sides
    # (mirrors the Rust twin of this test): jointly covering
    # rows settle detail only within one (subject, phase)
    # group; a split subject or a split phase leaves every
    # group short of the window.
    control = load("multi_usable_sources.json")
    assert scope_bits(control) == \
        (True, {"sharing-census": (True, True)})
    rows = control["session"]["exposure"]["sources"]
    assert len(rows) == 2
    split_subject = json.loads(json.dumps(control))
    split_subject["session"]["exposure"]["sources"][1][
        "subject_id"] = "guest-kernel-allocator"
    assert scope_bits(split_subject) == \
        (True, {"sharing-census": (True, False)}), "split subject"
    split_phase = json.loads(json.dumps(control))
    split_phase["session"]["exposure"]["sources"][1][
        "phase"] = "observed"
    assert scope_bits(split_phase) == \
        (True, {"sharing-census": (True, False)}), "split phase"


def test_attest_mirror_refuses_contradiction():
    # Complete detail without usable evidence refuses like the
    # Rust attestation (mirrors the Rust twin of this test): a
    # row with an unavailable status but complete channels
    # seals yet never attests.
    control = load("sealed_empty_stream.json")
    rows = control["session"]["exposure"]["sources"]
    assert len(rows) == 1
    assert scope_bits(control) == \
        (True, {"sharing-census": (True, True)})
    assert attest_bits(control) == \
        (True, {"sharing-census": (True, True)})
    tainted = json.loads(json.dumps(control))
    tainted["session"]["exposure"]["sources"][0]["status"] = \
        "unavailable"
    assert scope_bits(tainted) == \
        (True, {"sharing-census": (True, True)})
    with pytest.raises(ValueError, match="without usable evidence"):
        attest_bits(tainted)


def test_verdict_path_enforces_bundle_admission():
    # Bundle admission runs inside the verdict path, not just
    # the standalone mirror (mirrors the Rust twin of this
    # test): contradiction, unknown sources, mixed run
    # context, and non-opaque ids refuse instead of
    # degrading to a verdict.
    control = load("sealed_empty_stream.json")
    assert snapshot_verdict(control, ["sharing-census"]) == \
        "inconclusive"
    rows = control["session"]["exposure"]["sources"]
    assert len(rows) == 1
    contradiction = json.loads(json.dumps(control))
    contradiction["session"]["exposure"]["sources"][0][
        "status"] = "unavailable"
    assert seal_verified(contradiction)
    with pytest.raises(ValueError, match="without usable evidence"):
        rule_satisfied(contradiction, ["sharing-census"])
    with pytest.raises(ValueError, match="without usable evidence"):
        snapshot_verdict(contradiction, ["sharing-census"])
    unknown = json.loads(json.dumps(control))
    unknown["session"]["exposure"]["sources"][0][
        "source_id"] = "no-such-source"
    assert seal_verified(unknown)
    with pytest.raises(ValueError, match="outside the catalog"):
        rule_satisfied(unknown, ["sharing-census"])
    with pytest.raises(ValueError, match="outside the catalog"):
        snapshot_verdict(unknown, ["sharing-census"])
    mixed = json.loads(json.dumps(control))
    second = json.loads(json.dumps(rows[0]))
    second["subject_id"] = "guest-kernel-allocator"
    second["platform_cell"] = "sev-snp"
    mixed["session"]["exposure"]["sources"].append(second)
    assert seal_verified(mixed)
    with pytest.raises(ValueError, match="must be unanimous"):
        rule_satisfied(mixed, ["sharing-census"])
    with pytest.raises(ValueError, match="must be unanimous"):
        snapshot_verdict(mixed, ["sharing-census"])
    shapeless = json.loads(json.dumps(control))
    shapeless["session"]["exposure"]["sources"][0][
        "platform_cell"] = "has space"
    assert seal_verified(shapeless)
    with pytest.raises(ValueError, match="must be opaque"):
        rule_satisfied(shapeless, ["sharing-census"])
    with pytest.raises(ValueError, match="must be opaque"):
        snapshot_verdict(shapeless, ["sharing-census"])


def test_admission_ignores_id_less_rows_like_rust():
    # Rows without a string source id never reach run
    # context on either side (mirrors the Rust twin): an
    # id-less row carrying a second platform changes
    # nothing, while an id-less only row leaves no
    # platform to attest and refuses.
    control = load("sealed_empty_stream.json")
    extra = json.loads(json.dumps(control))
    extra["session"]["exposure"]["sources"].append(
        {"platform_cell": "sev-snp", "profile_id": "other-profile"})
    assert seal_verified(extra)
    assert snapshot_verdict(extra, ["sharing-census"]) == \
        "inconclusive"
    assert snapshot_verdict(control, ["sharing-census"]) == \
        snapshot_verdict(extra, ["sharing-census"])
    lonely = json.loads(json.dumps(control))
    lonely["session"]["exposure"]["sources"][0]["source_id"] = []
    assert seal_verified(lonely)
    with pytest.raises(ValueError, match="must be unanimous"):
        rule_satisfied(lonely, ["sharing-census"])
    with pytest.raises(ValueError, match="must be unanimous"):
        snapshot_verdict(lonely, ["sharing-census"])


def test_admission_refuses_unknown_terminal_status():
    # Terminal vocabulary gates admission like Rust
    # attestation (mirrors the Rust twin): an unknown
    # terminal status refuses instead of degrading to a
    # verdict.
    control = load("sealed_empty_stream.json")
    tainted = json.loads(json.dumps(control))
    tainted["session"]["quality"]["terminal"]["status"] = \
        "bogus-status"
    assert seal_verified(tainted)
    with pytest.raises(ValueError, match="frozen statuses"):
        rule_satisfied(tainted, ["sharing-census"])
    with pytest.raises(ValueError, match="frozen statuses"):
        snapshot_verdict(tainted, ["sharing-census"])


def test_persisted_source_scope_needs_matching_facts():
    snapshot = load("source_scope.json")
    assert not seal_verified(snapshot), \
        "unlisted facts fail the seal"
    assert not rule_satisfied(snapshot, ["sharing-census"]), \
        "facts from another source never satisfy"
    assert snapshot_verdict(snapshot, ["sharing-census"]) == "inconclusive"


def test_missing_terminal_evidence_is_partial():
    required = ["sharing-census"]
    assert snapshot_verdict(load("sealed_snapshot.json"),
                            required) == "satisfied"
    unsettled = load("missing_terminal.json")
    assert unsettled["session"]["quality"]["terminal"]["status"] \
        != "complete_for_scope"
    assert snapshot_verdict(unsettled, required) == "partial"
    assert not rule_satisfied(unsettled, required), \
        "unsettled evidence never satisfies"


def test_schema_files_wellformed():
    names = ("session-v0.3.2.schema.json",
             "event-v0.3.0.schema.json",
             "report-v0.3.0.schema.json", "policy-v0.1.0.schema.json")
    for name in names:
        with open(os.path.join(REPO, "schemas", name),
                  encoding="utf-8") as handle:
            doc = json.load(handle)
        assert doc["$schema"] == \
            "https://json-schema.org/draft/2020-12/schema", name
        assert doc["$id"] == name, name
    session = load("sealed_snapshot.json")["session"]
    assert session["schema_version"] == "0.3.2"


def test_fixture_records_match_frozen_shapes():
    snapshot = load("sealed_snapshot.json")
    session = snapshot["session"]
    for entry in session["exposure"]["sources"]:
        for field in COVERAGE_SOURCE_REQUIRED:
            assert field in entry, "coverage source field %s" % field
        check_source_capability(entry)
        assert entry["phase"] in FROZEN_PHASE
        assert entry["status"] in FROZEN_STATUS
        assert entry["address_namespace"] in FROZEN_NAMESPACE
        check_u64(entry["window"]["start_ns"], "window.start_ns")
        check_u64(entry["window"]["end_ns"], "window.end_ns")
        check_quality(entry["quality"], "coverage source quality")
    check_session_quality(session["quality"])
    facts = facts_from_lines(snapshot)
    assert facts, "positive control carries facts"
    for fact in facts:
        for field in EXPOSURE_FACT_REQUIRED:
            assert field in fact, "exposure fact field %s" % field
        check_u64(fact["epoch"], "epoch")
        check_u64(fact["generation"], "generation")
        check_u64(fact["offset"], "offset")
        check_u64(fact["length_bytes"], "length_bytes")
        assert fact["semantics"] in FROZEN_SEMANTICS
        assert fact["clock_domain"] in FROZEN_CLOCK
        check_quality(fact["quality"], "fact quality")
        native = fact["native_result"]
        reason = fact.get("native_result_reason")
        assert (native is None) == (reason is not None), \
            "null native result needs a typed reason"


def test_coverage_pairing_and_missing_sources_follow_catalog():
    snapshot = load("sealed_snapshot.json")
    for entry in snapshot["session"]["exposure"]["sources"]:
        check_source_capability(entry)
    mixed = json.loads(json.dumps(snapshot))
    mixed["session"]["exposure"]["sources"][0]["capability"] = \
        "host-interfaces"
    with pytest.raises(AssertionError):
        check_source_capability(
            mixed["session"]["exposure"]["sources"][0])
    report = load("report_valid.json")
    for entry in report["policy_results"]:
        check_missing_sources(entry)
    unknown = json.loads(json.dumps(report))
    unknown["policy_results"][0]["missing_sources"] = ["unknown-source"]
    with pytest.raises(AssertionError):
        check_missing_sources(unknown["policy_results"][0])


def test_policy_file_shape():
    policy = load("policy_valid.json")
    assert policy["schema"] == "policy"
    assert policy["schema_version"] == "0.1.0"
    for field in ("policy_id", "subject_scope", "applies_to",
                  "required_sources", "clock", "role_bindings",
                  "rules", "exceptions"):
        assert field in policy, "policy field %s" % field
    assert policy["clock"] in FROZEN_CLOCK
    assert 1 <= len(policy["policy_id"]) <= 64
    assert len(policy["rules"]) >= 1
    for rule in policy["rules"]:
        for field in ("rule_id", "selector", "permitted", "limit"):
            assert field in rule, "rule field %s" % field
        assert 1 <= len(rule["rule_id"]) <= 64
    assert len(policy["exceptions"]) == 0


def load_schema(name):
    with open(os.path.join(REPO, "schemas", name),
              encoding="utf-8") as handle:
        return json.load(handle)


def session_schema_for(session):
    """The session schema document for one session's own line."""
    version = session.get("schema_version")
    assert version == "0.3.2", version
    return load_schema("session-v%s.schema.json" % version)


def test_all_fixtures_validate_against_schemas():
    session_schema = load_schema("session-v0.3.2.schema.json")
    event_schema = load_schema("event-v0.3.0.schema.json")
    report_schema = load_schema("report-v0.3.0.schema.json")
    policy_schema = load_schema("policy-v0.1.0.schema.json")
    sealed_names = ("sealed_snapshot.json", "duplicate_evidence.json",
                    "cross_epoch_evidence.json", "missing_terminal.json",
                    "foreign_session.json", "sealed_with_bounce.json",
                    "source_scope.json")
    for name in sealed_names:
        snapshot = load(name)
        jsonschema.validate(snapshot["session"],
                            session_schema_for(snapshot["session"]))
        assert snapshot["event_lines"], "%s carries lines" % name
        for line in snapshot["event_lines"]:
            jsonschema.validate(json.loads(line), event_schema)
    unsealed = load("unsealed_snapshot.json")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(unsealed["session"], session_schema)
    for line in unsealed["event_lines"]:
        jsonschema.validate(json.loads(line), event_schema)
    jsonschema.validate(load("report_valid.json"), report_schema)
    jsonschema.validate(load("policy_valid.json"), policy_schema)
    with open(os.path.join(REPO, "tests", "fixtures", "reader",
                           "exposure-030", "session.json"),
              encoding="utf-8") as handle:
        jsonschema.validate(json.load(handle), session_schema)
    with open(os.path.join(REPO, "tests", "fixtures", "reader",
                           "mapping-030", "session.json"),
              encoding="utf-8") as handle:
        jsonschema.validate(json.load(handle), session_schema)


def test_policy_json_golden_validates_against_report_schema():
    # The pinned policy JSON bytes stay valid report 0.3.0:
    # the Rust golden pins the bytes, this pins the contract.
    # Policy documents ride the exposure report line, which
    # drops the commitment echo the 0.1.4 shape carries.
    with open(os.path.join(REPO, "tests", "golden",
                           "report-policy.json"),
              encoding="utf-8") as handle:
        doc = json.load(handle)
    assert doc["schema_version"] == "0.3.0", doc["schema_version"]
    assert "policy_results" in doc, sorted(doc.keys())
    assert "commitment" not in doc.get("integrity", {}), \
        doc.get("integrity")
    jsonschema.validate(doc, load_schema("report-v0.3.0.schema.json"))


def test_observation_report_schema_preserves_unknown_and_policy_scope():
    with open(os.path.join(REPO, "tests", "golden",
                           "report-observations-policy.json"),
              encoding="utf-8") as handle:
        doc = json.load(handle)
    schema = load_schema("report-v0.4.0.schema.json")
    jsonschema.validate(doc, schema)
    assert doc["observations"]["scope"] == "capture-wide"
    assert doc["observations"]["samples"][0]["counts"] == {"pool-used-bytes": "0"}
    assert doc["integrity"]["commitment"] == "verified"
    assert any(x["result"] == "violates" for x in doc["policy_results"])
    bad = json.loads(json.dumps(doc))
    bad["observations"]["samples"][0]["counts"]["unreviewed-counter"] = "0"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, schema)
    bad = json.loads(json.dumps(doc))
    bad["observations"]["sources"][0]["quality"]["detail"]["loss_count"] = 0
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, schema)


def test_schema_valid_oversized_policy_exists_for_reader_cap():
    # The 1 MiB file cap is reader-only: this document passes
    # the policy schema, while the Rust reader refuses a
    # same-shape oversized document as too-big (see
    # reader_enforces_document_bounds, which builds its own
    # 1025-findings input rather than sharing these bytes).
    doc = json.loads(json.dumps(load("policy_valid.json")))
    doc["expected_findings"] = ["x" * 1024 for _ in range(1025)]
    text = json.dumps(doc, separators=(",", ":"))
    assert len(text.encode("utf-8")) > 1024 * 1024
    policy_schema = load_schema("policy-v0.1.0.schema.json")
    jsonschema.validate(doc, policy_schema)


def test_comparison_delta_follows_compatibility():
    schema = load_schema("report-v0.3.0.schema.json")

    def check(comparison, valid):
        report = load("report_valid.json")
        report["comparisons"] = [comparison]
        if valid:
            jsonschema.validate(report, schema)
        else:
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(report, schema)

    base = load("report_valid.json")["comparisons"][0]
    check(dict(base), True)
    null_delta = dict(base)
    null_delta["delta"] = None
    null_delta["delta_reason"] = "uncomputable"
    check(null_delta, True)
    incompatible = dict(base)
    incompatible["compatibility"] = "incompatible"
    del incompatible["delta"]
    check(incompatible, True)
    bad_null = dict(incompatible)
    bad_null["delta"] = None
    bad_null["delta_reason"] = "uncomputable"
    check(bad_null, False)
    bad_valued = dict(incompatible)
    bad_valued["delta"] = 3
    check(bad_valued, False)
    bad_absent = dict(base)
    del bad_absent["delta"]
    check(bad_absent, False)


def test_stray_reason_without_value_refused():
    schema = load_schema("event-v0.3.0.schema.json")
    for key in ("parent_operation_id", "object_token"):
        event = json.loads(load("sealed_snapshot.json")["event_lines"][0])
        event["data"].pop(key, None)
        event["data"][key + "_reason"] = "unknown"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(event, schema)
        paired = json.loads(load("sealed_snapshot.json")["event_lines"][0])
        paired["data"][key] = None
        paired["data"][key + "_reason"] = "unknown"
        jsonschema.validate(paired, schema)
    report_schema = load_schema("report-v0.3.0.schema.json")
    report = load("report_valid.json")
    comparison = report["comparisons"][0]
    comparison.update(compatibility="incompatible",
                      delta_reason="unknown")
    del comparison["delta"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(report, report_schema)


def test_signed_fields_bounded_to_i64():
    schema = load_schema("event-v0.3.0.schema.json")

    def check_event(value, valid):
        event = json.loads(load("sealed_snapshot.json")["event_lines"][0])
        event["data"]["native_result"] = value
        if valid:
            jsonschema.validate(event, schema)
        else:
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(event, schema)

    check_event(2**63 - 1, True)
    check_event(-(2**63), True)
    check_event(2**63, False)
    check_event(-(2**63) - 1, False)
    report_schema = load_schema("report-v0.3.0.schema.json")

    def check_delta(value, valid):
        report = load("report_valid.json")
        report["comparisons"][0]["delta"] = value
        if valid:
            jsonschema.validate(report, report_schema)
        else:
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(report, report_schema)

    check_delta(2**63 - 1, True)
    check_delta(-(2**63), True)
    check_delta(2**63, False)
    check_delta(-(2**63) - 1, False)


POLICY_MAX_BYTES = 1048576
POLICY_MAX_RULES = 1024
POLICY_MAX_EXCEPTIONS_PER_RULE = 64


def check_policy_bounds(policy, raw):
    """Enforce the published policy-file bounds on bytes and counts.

    Shapes stay with the schema; the loader refuses oversize files,
    an empty or overfull rule list, and any rule carrying more than
    64 exceptions.
    """
    if len(raw) > POLICY_MAX_BYTES:
        raise ValueError("policy file exceeds 1 MiB")
    rules = policy["rules"]
    if not 1 <= len(rules) <= POLICY_MAX_RULES:
        raise ValueError("rule count out of bounds")
    if not policy["required_sources"]:
        raise ValueError("required sources must not be empty")
    per_rule = {}
    for entry in policy["exceptions"]:
        handle = entry["rule_id"]
        per_rule[handle] = per_rule.get(handle, 0) + 1
    for handle in sorted(per_rule):
        if per_rule[handle] > POLICY_MAX_EXCEPTIONS_PER_RULE:
            raise ValueError("rule %r exceeds 64 exceptions" % handle)
    return (len(rules), len(policy["exceptions"]))


def test_policy_bounds_enforced():
    with open(os.path.join(FIX, "policy_valid.json"), "rb") as handle:
        raw = handle.read()
    policy = json.loads(raw.decode("utf-8"))
    assert check_policy_bounds(policy, raw) == (1, 0)
    with pytest.raises(ValueError):
        check_policy_bounds(policy, b"x" * (POLICY_MAX_BYTES + 1))
    empty = json.loads(json.dumps(policy))
    empty["rules"] = []
    with pytest.raises(ValueError):
        check_policy_bounds(empty, b"{}")
    exc = {"exception_id": "e", "rule_id": "r",
           "field": "peer_class", "values": ["v"],
           "reason": "w"}
    flood = json.loads(json.dumps(policy))
    flood["exceptions"] = [dict(exc) for _ in range(65)]
    with pytest.raises(ValueError):
        check_policy_bounds(flood, b"{}")
    capped = json.loads(json.dumps(policy))
    capped["exceptions"] = [dict(exc) for _ in range(64)]
    assert check_policy_bounds(capped, b"{}") == (1, 64)
    schema = load_schema("policy-v0.1.0.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(empty, schema)


def test_policy_obligation_shape_matches_reader():
    schema = load_schema("policy-v0.1.0.schema.json")
    good = load("policy_valid.json")
    good["rules"][0]["selector"] = {"object_class": "queue"}
    good["rules"][0]["obligation"] = {"status": "released"}
    jsonschema.validate(good, schema)
    good["rules"][0]["obligation"] = {
        "status": "live", "within": "60",
        "clock": "guest_monotonic_active"}
    jsonschema.validate(good, schema)
    bad_shapes = [
        {"boundary_type": "revert_boundary", "reference": "x"},
        {"status": "gone"},
        {"status": "live", "within": "60"},
        {"status": "live", "within": "01"},
    ]
    for shape in bad_shapes:
        mutated = json.loads(json.dumps(good))
        mutated["rules"][0]["obligation"] = shape
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)
    # Placement matches the reader both ways: obligation rules
    # refuse fact fields, fact rules refuse object_class.
    misplaced = json.loads(json.dumps(good))
    misplaced["rules"][0]["selector"] = {"capability": "dma-paths"}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(misplaced, schema)
    fact = load("policy_valid.json")
    fact["rules"][0]["selector"] = {"object_class": "queue"}
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(fact, schema)


def test_policy_ids_reject_trailing_newline():
    schema = load_schema("policy-v0.1.0.schema.json")
    good = load("policy_valid.json")
    cases = [
        (["policy_id"], "closed-scope\n"),
        (["rules", 0, "selector", "source_id"], "dma-virtio-paths\n"),
        (["rules", 0, "rule_id"], "no-unexpected-queue\n"),
    ]
    for path, bad in cases:
        mutated = json.loads(json.dumps(good))
        node = mutated
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = bad
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)
    for bindings in ({"k\n": "v"}, {"k": "v\n"}):
        mutated = json.loads(json.dumps(good))
        mutated["role_bindings"] = bindings
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)


def test_policy_integers_reject_trailing_newline():
    schema = load_schema("policy-v0.1.0.schema.json")
    good = load("policy_valid.json")
    mutated = json.loads(json.dumps(good))
    mutated["rules"][0]["limit"]["max"] = "0\n"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(mutated, schema)


def test_policy_capability_accepts_composed_source():
    schema = load_schema("policy-v0.1.0.schema.json")
    good = load("policy_valid.json")
    good["rules"][0]["selector"]["capability"] = "conversion-journal"
    jsonschema.validate(good, schema)


def test_policy_exception_shape_matches_reader():
    schema = load_schema("policy-v0.1.0.schema.json")
    good = load("policy_valid.json")
    good["exceptions"] = [
        {"exception_id": "admitted-device-path",
         "rule_id": "no-unexpected-queue",
         "field": "peer_class", "values": ["host-device"],
         "reason": "admitted device path"}]
    jsonschema.validate(good, schema)
    bad_shapes = [
        # Retired constraint shape.
        [{"rule_id": "r", "constraint": "c", "reason": "w"}],
        # Colon halves break rule:exception references.
        [{"exception_id": "e:x", "rule_id": "r",
          "field": "peer_class", "values": ["v"],
          "reason": "w"}],
        # Deferred field vocabulary.
        [{"exception_id": "e", "rule_id": "r",
          "field": "kind", "values": ["v"], "reason": "w"}],
        # Empty values.
        [{"exception_id": "e", "rule_id": "r",
          "field": "peer_class", "values": [], "reason": "w"}],
    ]
    for shape in bad_shapes:
        mutated = json.loads(json.dumps(good))
        mutated["exceptions"] = shape
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)


def test_policy_result_arrays_reject_scalar_strings():
    schema = load_schema("report-v0.3.0.schema.json")
    report = load("report_valid.json")
    check_policy_result_arrays(report["policy_results"][0])
    scalars = {"evidence_ids": "ev-1",
               "missing_sources": "sharing-census",
               "detail_gaps": "dma-virtio-paths",
               "exceptions_applied": "rule-1"}
    for field, scalar in scalars.items():
        mutated = json.loads(json.dumps(report))
        mutated["policy_results"][0][field] = scalar
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)
        with pytest.raises(AssertionError):
            check_policy_result_arrays(mutated["policy_results"][0])


def test_exceptions_applied_pair_shape():
    schema = load_schema("report-v0.3.0.schema.json")
    good = load("report_valid.json")
    good["policy_results"][0]["exceptions_applied"] = [
        "no-unexpected-queue:admitted-device-path"]
    jsonschema.validate(good, schema)
    for bad in ("rule-1", "rule-1:exc-9:extra", ":exc-9",
                "rule-1:", "rule 1:exc-9"):
        mutated = json.loads(json.dumps(good))
        mutated["policy_results"][0]["exceptions_applied"] = [bad]
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)
    # Bound parity with model is_exception_ref: two 64-halves
    # plus the colon (129) validate; a 65-half does not.
    wide = json.loads(json.dumps(good))
    wide["policy_results"][0]["exceptions_applied"] = [
        "r" * 64 + ":" + "e" * 64]
    jsonschema.validate(wide, schema)
    for bad in ("r" * 65 + ":e", "r:" + "e" * 65, "r:e\n"):
        mutated = json.loads(json.dumps(good))
        mutated["policy_results"][0]["exceptions_applied"] = [bad]
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)


def test_policy_result_closed_fields():
    schema = load_schema("report-v0.3.0.schema.json")
    good = load("report_valid.json")
    entry = good["policy_results"][0]
    entry["missing_sources"] = ["sharing-census"]
    entry["detail_gaps"] = ["dma-virtio-paths"]
    jsonschema.validate(good, schema)
    for field, bad in (("missing_sources", ["future-source"]),
                       ("missing_sources", ["sharing-census\n"]),
                       ("detail_gaps", ["future-source"]),
                       ("detail_gaps", ["dma-virtio-paths\n"]),
                       ("reason", "line one\nline two"),
                       ("rule_id", "r-1\n")):
        mutated = json.loads(json.dumps(good))
        mutated["policy_results"][0][field] = bad
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(mutated, schema)
    for field, fill in (("evidence_ids", "ev-1"),
                         ("missing_sources", "sharing-census"),
                         ("detail_gaps", "dma-virtio-paths"),
                         ("exceptions_applied", "r:e")):
        capped = json.loads(json.dumps(good))
        capped["policy_results"][0][field] = [fill] * 4096
        jsonschema.validate(capped, schema)
        capped["policy_results"][0][field] = [fill] * 4097
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(capped, schema)


def test_report_records_shape():
    report = load("report_valid.json")
    assert report["schema_version"] == "0.3.0"
    assert report["policy_results"], "report carries policy results"
    for entry in report["policy_results"]:
        for field in ("rule_id", "scope_id", "result", "evidence_ids",
                      "missing_sources", "detail_gaps",
                      "exceptions_applied",
                      "clock_domain", "reason"):
            assert field in entry, "policy result field %s" % field
        assert entry["result"] in FROZEN_POLICY_RESULT
        check_missing_sources(entry)
        check_detail_gaps(entry)
        assert entry["clock_domain"] in FROZEN_CLOCK
    assert report["comparisons"], "report carries comparisons"
    for entry in report["comparisons"]:
        for field in ("metric_id", "compatibility", "reason",
                      "left_evidence", "right_evidence", "unit",
                      "scope", "quality"):
            assert field in entry, "comparison field %s" % field
        assert entry["compatibility"] in FROZEN_COMPATIBILITY
        check_quality(entry["quality"], "comparison quality")


def denied_source_entry(source):
    """A partial access-denied copy of a coverage source entry."""
    denied = json.loads(json.dumps(source))
    denied.update(status="partial", reason="access-denied")
    for channel in denied["quality"].values():
        channel.update(status="unavailable", loss_count=None)
    return denied


def test_available_source_requires_valid_quality():
    required = ["sharing-census"]
    assert snapshot_verdict(load("sealed_snapshot.json"),
                            required) == "satisfied"
    persisted = load("available_no_quality.json")
    assert seal_verified(persisted), \
        "the seal covers event lines, not session shape"
    assert not rule_satisfied(persisted, required), \
        "available evidence without quality never satisfies"
    assert snapshot_verdict(persisted, required) == "inconclusive"
    assert source_evidence_state(
        persisted["session"]["exposure"]["sources"][0]) == "absent"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(persisted["session"],
                            session_schema_for(persisted["session"]))
    tainted = json.loads(json.dumps(load("sealed_snapshot.json")))
    quality = tainted["session"]["exposure"]["sources"][0]["quality"]
    quality["made-up"] = {"status": "complete_for_scope",
                          "loss_count": "0"}
    assert not rule_satisfied(tainted, required), \
        "unknown quality channel never supplies usability"
    assert snapshot_verdict(tainted, required) == "inconclusive"
    assert source_evidence_state(
        tainted["session"]["exposure"]["sources"][0]) == "absent"
    tainted = json.loads(json.dumps(load("sealed_snapshot.json")))
    tainted["session"]["exposure"]["sources"][0]["quality"]["detail"] = \
        {"status": "partial", "loss_count": "not-a-count"}
    assert set(tainted["session"]["exposure"]["sources"][0]["quality"]) \
        == set(QUALITY_CHANNELS), "bad loss keeps the channel keys"
    assert not rule_satisfied(tainted, required), \
        "invalid loss count never supplies usability"
    assert snapshot_verdict(tainted, required) == "inconclusive"


def test_partial_source_with_only_bogus_quality_is_incomplete():
    required = ["sharing-census"]
    persisted = load("partial_bogus_quality.json")
    assert seal_verified(persisted), "bogus quality still seals"
    assert not rule_satisfied(persisted, required), \
        "bogus quality never satisfies"
    assert snapshot_verdict(persisted, required) == "incomplete"
    assert source_evidence_state(
        persisted["session"]["exposure"]["sources"][0]) == "incomplete"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(persisted["session"],
                            session_schema_for(persisted["session"]))
    tainted = json.loads(json.dumps(load("sealed_snapshot.json")))
    denied = denied_source_entry(
        tainted["session"]["exposure"]["sources"][0])
    denied["quality"]["detail"] = {"status": "partial",
                                   "loss_count": "not-a-count"}
    assert set(denied["quality"]) == set(QUALITY_CHANNELS), \
        "bad loss keeps the channel keys"
    tainted["session"]["exposure"]["sources"][0] = denied
    assert seal_verified(tainted)
    assert snapshot_verdict(tainted, required) == "incomplete", \
        "invalid loss never supplies usability"
    mixed = json.loads(json.dumps(load("sealed_snapshot.json")))
    entry = mixed["session"]["exposure"]["sources"][0]
    entry.update(status="partial", reason="access-denied")
    entry["quality"]["made-up"] = {"status": "complete_for_scope",
                                   "loss_count": "0"}
    assert snapshot_verdict(mixed, required) == "incomplete", \
        "one unknown channel fails the whole quality block"
    mixed_loss = json.loads(json.dumps(load("sealed_snapshot.json")))
    entry = mixed_loss["session"]["exposure"]["sources"][0]
    entry.update(status="partial", reason="access-denied")
    entry["quality"]["aggregate"] = {"status": "partial",
                                     "loss_count": "not-a-count"}
    assert set(entry["quality"]) == set(QUALITY_CHANNELS), \
        "bad loss keeps the channel keys"
    assert snapshot_verdict(mixed_loss, required) == "incomplete", \
        "one invalid loss fails the whole quality block"
    usable = json.loads(json.dumps(load("sealed_snapshot.json")))
    usable["session"]["exposure"]["sources"][0].update(
        status="partial", reason="access-denied")
    assert snapshot_verdict(usable, required) == "satisfied", \
        "partial source with valid usable quality still satisfies"


def test_duplicate_coverage_sources_refused():
    required = ["sharing-census"]
    persisted = load("duplicate_sources.json")
    jsonschema.validate(persisted["session"],
                        session_schema_for(persisted["session"]))
    assert not seal_verified(persisted), \
        "denied-first duplicate sources must fail the seal"
    assert snapshot_verdict(persisted, required) == "inconclusive"
    flipped = json.loads(json.dumps(load("sealed_snapshot.json")))
    sources = flipped["session"]["exposure"]["sources"]
    sources.append(denied_source_entry(sources[0]))
    assert not seal_verified(flipped), \
        "available-first duplicate sources must fail the seal"
    assert snapshot_verdict(flipped, required) == "inconclusive"
    twins = json.loads(json.dumps(load("sealed_snapshot.json")))
    sources = twins["session"]["exposure"]["sources"]
    sources.append(json.loads(json.dumps(sources[0])))
    assert not seal_verified(twins), \
        "identical duplicate sources must fail the seal"
    assert snapshot_verdict(twins, required) == "inconclusive"
    split_window = json.loads(json.dumps(load("sealed_snapshot.json")))
    sources = split_window["session"]["exposure"]["sources"]
    other = denied_source_entry(sources[0])
    other["window"] = {"start_ns": "4000000000", "end_ns": "5000000000"}
    sources.append(other)
    jsonschema.validate(split_window["session"],
                        session_schema_for(split_window["session"]))
    assert seal_verified(split_window), \
        "same source over disjoint windows is not a duplicate"
    split_subject = json.loads(json.dumps(load("sealed_snapshot.json")))
    sources = split_subject["session"]["exposure"]["sources"]
    other = denied_source_entry(sources[0])
    other["subject_id"] = "guest-kernel-memory-management"
    sources.append(other)
    jsonschema.validate(split_subject["session"],
                        session_schema_for(split_subject["session"]))
    assert seal_verified(split_subject), \
        "same source over disjoint subjects is not a duplicate"


def test_legacy_return_codes_bounded_to_i64():
    required = ["sharing-census"]
    persisted = load("overflow_return_code.json")
    jsonschema.validate(json.loads(persisted["event_lines"][2]),
                        load_schema("event-v0.3.0.schema.json"))
    assert not seal_verified(persisted), \
        "map return_code past i64 must fail the seal"
    assert snapshot_verdict(persisted, required) == "inconclusive"
    kinds = {
        "map_result": {"operation_id": "op-1", "success": False,
                       "mapping_id": None, "mapped_bytes": None,
                       "wire_generation": None, "wire_identity": None},
        "transition_result": {"region_id": "r-1",
                              "requested_state": "shared",
                              "success": False, "offset": "0",
                              "length": "4096"},
    }
    for kind, base in kinds.items():
        for value in (2**63, -(2**63) - 1):
            data = dict(base, return_code=value)
            mutated = resealed_kind_event(kind, data)
            assert not seal_verified(mutated), \
                "%s return_code %r must fail the seal" % (kind, value)
            assert snapshot_verdict(mutated, required) == "inconclusive"
        for value in (2**63 - 1, -(2**63)):
            data = dict(base, return_code=value)
            control = resealed_kind_event(kind, data)
            assert seal_verified(control), \
                "%s return_code %r must verify" % (kind, value)
            assert snapshot_verdict(control, required) == "satisfied"


def test_multi_row_sources_combine_worst_first():
    required = ["sharing-census"]
    for axis in ("window", "subject", "phase"):
        for label, denied_first in (("available-first", False),
                                    ("denied-first", True)):
            snapshot = json.loads(json.dumps(load("sealed_snapshot.json")))
            rows = snapshot["session"]["exposure"]["sources"]
            available = rows[0]
            denied = denied_source_entry(available)
            if axis == "window":
                available["window"]["end_ns"] = "2000000000"
                denied["window"]["start_ns"] = "2000000000"
            elif axis == "subject":
                denied["subject_id"] = "guest-kernel-memory-management"
            else:
                denied["phase"] = "observed"
            rows[:] = [denied, available] if denied_first \
                else [available, denied]
            jsonschema.validate(
                snapshot["session"],
                session_schema_for(snapshot["session"]))
            assert seal_verified(snapshot), \
                "%s %s distinct rows must verify" % (axis, label)
            assert snapshot_verdict(snapshot, required) == "incomplete", \
                "%s %s: the denied row dominates" % (axis, label)
    usable = load("multi_usable_sources.json")
    jsonschema.validate(usable["session"],
                        session_schema_for(usable["session"]))
    assert seal_verified(usable), "disjoint usable rows verify"
    assert snapshot_verdict(usable, required) == "satisfied", \
        "every row usable still satisfies"
    mixed = load("mixed_sources.json")
    jsonschema.validate(mixed["session"],
                        session_schema_for(mixed["session"]))
    assert seal_verified(mixed), "disjoint mixed rows verify"
    assert snapshot_verdict(mixed, required) == "incomplete"
    absent_mix = json.loads(json.dumps(load("sealed_snapshot.json")))
    rows = absent_mix["session"]["exposure"]["sources"]
    other = denied_source_entry(rows[0])
    other.update(status="unavailable", reason="no-safe-source")
    other["window"] = {"start_ns": "4000000000",
                       "end_ns": "5000000000"}
    rows.append(other)
    assert seal_verified(absent_mix)
    assert snapshot_verdict(absent_mix, required) == "inconclusive"
    rows.reverse()
    assert seal_verified(absent_mix)
    assert snapshot_verdict(absent_mix, required) == "inconclusive", \
        "an unavailable row dominates in either order"


def test_invalid_source_metadata_cannot_satisfy():
    required = ["sharing-census"]
    for case in ("missing-key", "reversed-window", "wrong-capability"):
        tainted = json.loads(json.dumps(load("sealed_snapshot.json")))
        source = tainted["session"]["exposure"]["sources"][0]
        if case == "missing-key":
            del source["subject_id"]
        elif case == "reversed-window":
            source["window"] = {"start_ns": "2000000000",
                                "end_ns": "1000000000"}
        else:
            source["capability"] = "host-interfaces"
        assert seal_verified(tainted), \
            "%s keeps the byte seal" % case
        assert not rule_satisfied(tainted, required), \
            "%s never satisfies" % case
        assert snapshot_verdict(tainted, required) == "inconclusive"
        assert source_evidence_state(source) == "absent"
    tainted = json.loads(json.dumps(load("sealed_snapshot.json")))
    denied = denied_source_entry(
        tainted["session"]["exposure"]["sources"][0])
    denied["window"] = {"start_ns": "2000000000",
                        "end_ns": "1000000000"}
    tainted["session"]["exposure"]["sources"][0] = denied
    assert seal_verified(tainted)
    assert snapshot_verdict(tainted, required) == "incomplete", \
        "invalid metadata never supplies usability"


def test_unknown_coverage_fields_cannot_satisfy():
    required = ["sharing-census"]
    control = load("sealed_snapshot.json")
    assert source_row_valid(
        control["session"]["exposure"]["sources"][0]), \
        "positive control row stays valid"
    assert snapshot_verdict(control, required) == "satisfied"
    for case in ("extra-row-field", "extra-window-field"):
        tainted = json.loads(json.dumps(load("sealed_snapshot.json")))
        source = tainted["session"]["exposure"]["sources"][0]
        if case == "extra-row-field":
            source["unexpected"] = "synthetic"
        else:
            source["window"]["unexpected"] = "synthetic"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(tainted["session"],
                                session_schema_for(tainted["session"]))
        assert not source_row_valid(source), \
            "%s row must refuse the unknown key" % case
        assert seal_verified(tainted), \
            "%s keeps the byte seal" % case
        assert not rule_satisfied(tainted, required), \
            "%s never satisfies" % case
        assert snapshot_verdict(tainted, required) == "inconclusive"
        assert source_evidence_state(source) == "absent"
    for name in ("coverage_extra_field.json",
                 "coverage_extra_window_field.json"):
        persisted = load(name)
        assert seal_verified(persisted), \
            "%s keeps the byte seal" % name
        assert not source_row_valid(
            persisted["session"]["exposure"]["sources"][0]), \
            "%s persisted row must refuse" % name
        assert not rule_satisfied(persisted, required), \
            "%s never satisfies" % name
        assert snapshot_verdict(persisted, required) == "inconclusive"
        assert source_evidence_state(
            persisted["session"]["exposure"]["sources"][0]) == "absent"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(persisted["session"],
                                session_schema_for(persisted["session"]))


@pytest.mark.parametrize("version", ["0.3.2", "0.3.3"])
def test_sharing_section_schema(version):
    schema = load_schema("session-v%s.schema.json" % version)
    check = jsonschema.Draft202012Validator(
        {"$ref": "#/$defs/sharing", "$defs": schema["$defs"]})
    section = {
        "complete": True, "reason": "complete",
        "ranges": [{
            "range_id": "r-1", "pages": "4", "returned_pages": "1",
            "failed_pages": "0",
            "opened": {"entry_ns": "10", "exit_ns": "20"},
            "last_return": {"entry_ns": "30", "exit_ns": "40"},
            "sharer": None}],
        "shared_pages": "4", "returned_pages": "1",
        "returned_unseen_pages": "3", "failed_unseen_pages": "0",
        "crosscheck": "differs",
        "crosscheck_reason": "compared", "crosscheck_pages": "-2"}
    check.validate(section)
    exposure = schema["properties"]["exposure"]
    assert exposure["properties"]["sharing"] == {"$ref": "#/$defs/sharing"}
    assert "sharing" not in exposure["required"]
    first = section["ranges"][0]
    named = {"function": "ena_setup", "module": "ena",
             "module_loaded_at_end": True, "reason": "named"}
    check.validate(dict(section, ranges=[dict(first, sharer=named)]))
    named = {"function": "snp_msg_alloc", "module": "sev-guest_2",
             "module_loaded_at_end": False, "reason": "named"}
    unnamed = {"function": "unknown", "module": None,
               "module_loaded_at_end": None, "reason": "stack-too-deep"}
    skipped = dict(unnamed, reason="direct-caller-not-known")
    for sharer in (named, unnamed, skipped):
        check.validate(dict(section, ranges=[dict(first, sharer=sharer)]))
    for change in ({"function": "f-g"}, {"function": "0x10"},
                   {"function": "f\x1b"}, {"function": "f" * 129},
                   {"function": None}, {"module": "m.n"},
                   {"module": "m" * 65}, {"module": ""},
                   {"module_loaded_at_end": "no"},
                   {"reason": "deep"}, {"reason": ""},
                   {"address": "7"}):
        assert not check.is_valid(dict(section, ranges=[
            dict(first, sharer=dict(named, **change))])), change
    for bad in (dict(section, start_page="7"),
                dict(section, reason="page 7"),
                dict(section, crosscheck_pages="+2"),
                dict(section, crosscheck_pages=2),
                dict(section, ranges=[dict(first, address="7")]),
                dict(section, ranges=[dict(first, sharer=dict(
                    named, module="ffffffff81000000"))]),
                dict(section, ranges=[dict(first, sharer=dict(
                    named, module="0xabc"))]),
                dict(section, ranges=[dict(first, sharer=dict(
                    named, function="ffffffff81000000"))]),
                dict(section, ranges=[dict(first, sharer={
                    "function": "f+0x10", "module": None,
                    "module_loaded_at_end": None, "reason": "named"})])):
        assert not check.is_valid(bad)


@pytest.mark.parametrize("version", ["0.3.2", "0.3.3"])
def test_guest_facts_section_schema(version):
    schema = load_schema("session-v%s.schema.json" % version)
    check = jsonschema.Draft202012Validator(
        {"$ref": "#/$defs/guest_facts", "$defs": schema["$defs"]})
    options = {"swiotlb": "65536,force", "mem_encrypt": "not-set",
               "iommu": "pt", "kexec_load_disabled": "0"}
    section = {
        "cpu_family": "AuthenticAMD-25", "hypervisor": "kvm",
        "ram_class_gib": "4", "options": options,
        "modules": ["ena", "sev_guest"],
        "device_types": ["pci-network-0200", "virtio-block"]}
    check.validate(section)
    check.validate(dict.fromkeys(section))
    exposure = schema["properties"]["exposure"]
    assert exposure["properties"]["guest_facts"] == {
        "$ref": "#/$defs/guest_facts"}
    assert "guest_facts" not in exposure["required"]
    for bad in (dict(section, serial="7"),
                dict(section, ram_class_gib="0"),
                dict(section, cpu_family="SomebodyElse-6"),
                dict(section, cpu_family="AuthenticAMD"),
                dict(section, modules=["ffffffff81000000"]),
                dict(section, modules=["0xabc"]),
                dict(section, device_types=["ffffffff81000000"]),
                dict(section, hypervisor="mine"),
                dict(section, options=dict(options, root="x")),
                dict(section, options=dict(options, iommu="secret")),
                dict(section, options=dict(options, mem_encrypt="1")),
                dict(section, modules=["/lib/a"]),
                dict(section, modules=[]),
                dict(section, device_types=["0000:00:01.0"])):
        assert not check.is_valid(bad)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
