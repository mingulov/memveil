#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Committed Step-4 campaign judge for the shared-buffers surface.

Reads shipping-format session files only (session.json exposure
block plus events.ndjson exposure_fact lines) beside the
independent witness (holder stdout, oracle dmesg, tracefs
dma_buf counts). Printing a value is never asserting it:
every check below asserts from files, and any failure exits
nonzero naming each violated check.

Workloads W1-W6 follow the frozen guest row design; the
M-series wrong-holder mutants are retained executable
transformations, and each must FAIL the judged run (see
``test_buffers_judge.py``, which pins every kill).

Usage:
    buffers_judge.py <w1|w2|w2s|w3|w4|w5|w6|wpre> --session S \\
        --events E --witness W --tracefs T [--oracle O] \\
        [--mutant M1..M20]

Exit 0 judges PASS; exit 1 judges FAIL with reasons on stdout.
"""

import json
import os
import re
import sys

JUDGE_VERSION = "0.4.1-b6.6"

SOURCE = "heap-dmabuf-objects"

# The five quality channels every source row carries on
# the wire; the names validate before the block flattens.
QUALITY_CHANNELS = ("detail", "aggregate", "identity",
                    "baseline", "terminal")

KIND_BUFFER = "buffer-transition"
KIND_EDGE = "buffer-edge-transition"
KIND_SCAN = "buffer-scan-agreement"

# BPF kind numbers (evidence_id bfb/bfe-<kind>-<ino>-<ordinal>).
K_IOCTL_ALLOC = 1
K_EXPORT = 2
K_FD_INSTALL = 3
K_MMAP = 4
K_RELEASE = 5
K_GET = 6
K_PUT = 7
K_ATTACH = 8
K_DETACH = 9
K_MAP = 10
K_UNMAP = 11

# Preserve historical inputs without accepting reversed new labels.
TYPED_REFERENCE = {K_GET: "ref-get-observed", K_PUT: "ref-put-observed"}

# Verdicts that assert a positive observation (everything else
# is unknown-family, use-qualified, or scan-level).
POSITIVES = frozenset([
    "born", "alloc-confirmed", "live-observation", "use-observed",
    "released", "importer-ref", *TYPED_REFERENCE.values(), "edge-attached",
    "edge-attached-dynamic", "edge-attached-pre-existing",
    "edge-mapped", "edge-unmapped", "edge-detached",
])

# Edge lifecycle verdict order (attach has no success verdict of
# its own: the edge exists once any edge fact carries its token).
EDGE_ORDER = ("edge-mapped", "edge-unmapped", "edge-detached")


class Judgment:
    """Collecting verdict: failures name checks, never values alone."""

    def __init__(self):
        self.failures = []

    def check(self, name, ok, detail=""):
        if not ok:
            if detail:
                self.failures.append("%s: %s" % (name, detail))
            else:
                self.failures.append(name)

    def passed(self):
        return not self.failures


def load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_facts(path):
    """Exposure facts from shipping-format event lines."""
    facts = []
    with open(path, encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            if event.get("kind") != "exposure_fact":
                continue
            fact = dict(event.get("data", {}))
            fact["_seq"] = event.get("seq", 0)
            fact["_hook"] = event.get("source", {}).get("hook", "")
            fact["_lineno"] = lineno
            facts.append(fact)
    return facts


def buffers_facts(facts):
    return [f for f in facts if f.get("source_id") == SOURCE]


def _coerce_int(value, default=0):
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def normalize_facts(facts):
    """Idempotent shipping-shape normalization.

    Real NDJSON facts carry u64-as-string numerics, a nested
    observed_interval, and a flattened object_token string;
    fixtures use ints, flat stamps, and Maybe dicts. Checks
    below only see the fixture shape.
    """
    for fact in facts:
        for key in ("offset", "generation", "length_bytes",
                    "observed_start", "observed_end", "_seq"):
            if key in fact:
                fact[key] = _coerce_int(fact[key])
        # A missing native result stays missing (never a
        # success), and a carried but nonnumeric one stays
        # nonnumeric (never coerced to zero-pass): only a
        # numeric value coerces.
        if fact.get("native_result") is not None:
            fact["native_result"] = _coerce_int(
                fact["native_result"], default=None)
        interval = fact.get("observed_interval")
        if isinstance(interval, dict):
            if "observed_start" not in fact:
                fact["observed_start"] = _coerce_int(
                    interval.get("start", 0))
            if "observed_end" not in fact:
                fact["observed_end"] = _coerce_int(
                    interval.get("end", 0))
    return facts


def normalize_session(session):
    """Idempotent session normalization (see normalize_facts)."""
    exposure = session.get("exposure", {})
    for obj in exposure.get("objects", []):
        if "generation" in obj:
            obj["generation"] = _coerce_int(obj["generation"])
    for source in exposure.get("sources", []):
        quality = source.get("quality")
        if isinstance(quality, dict):
            # The channel names validate before the block
            # flattens: a renamed or missing channel no
            # longer proves its leg loss-free, so the block
            # reads as loss and the observed names stay on
            # the row for the explicit check.
            if set(quality) != set(QUALITY_CHANNELS):
                source["quality"] = []
                source["_quality_names_rejected"] = \
                    sorted(quality)
                continue
            channels = []
            for channel in quality.values():
                if not isinstance(channel, dict):
                    continue
                loss = channel.get("loss", channel.get("loss_count"))
                if isinstance(loss, str):
                    loss = _coerce_int(loss, default=None) \
                        if loss.strip().lstrip("-").isdigit() else loss
                channels.append({"status": channel.get("status"),
                                 "loss": loss})
            source["quality"] = channels
    return session


def token_of(fact):
    # Real NDJSON facts carry the flattened string form;
    # the structured Maybe form survives only in older
    # fixtures and mutant rewrites.
    tok = fact.get("object_token")
    if isinstance(tok, dict):
        if tok.get("present") and tok.get("value"):
            return tok["value"]
        return None
    return tok or None


def evidence_parts(fact):
    """(prefix, kind, ino, ordinal) from the evidence handle."""
    text = fact.get("evidence_id", "")
    match = re.match(r"^(bfb|bfe|bfs)-([0-9a-z-]+)-([0-9]+)-([0-9]+)$",
                     text)
    if not match:
        return (None, None, None, None)
    prefix, kind, ino, ordinal = match.groups()
    try:
        kind = int(kind)
    except ValueError:
        pass
    return (prefix, kind, int(ino), int(ordinal))


def parse_witness(path):
    """Holder stdout witness tuples (B6_* lines only)."""
    out = {"alloc": [], "fstat": [], "mmap": [], "close": [],
           "after_close": [], "cycle": [], "done": []}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("B6_"):
                continue
            name, _, rest = line.partition(" ")
            fields = {}
            for piece in rest.split():
                if "=" in piece:
                    key, _, value = piece.partition("=")
                    fields[key] = value
            if name == "B6_ALLOC":
                out["alloc"].append(fields)
            elif name == "B6_FSTAT":
                out["fstat"].append(fields)
            elif name == "B6_MMAP":
                out["mmap"].append(fields)
            elif name == "B6_CLOSE":
                out["close"].append(fields)
            elif name == "B6_AFTER_CLOSE":
                out["after_close"].append(fields)
            elif name == "B6_ATTACH_CYCLE":
                out["cycle"].append(fields)
            elif name == "B6_DONE":
                out["done"].append(fields)
    return out


def parse_oracle(path):
    """Oracle dmesg ledger lines (op/outcome/count, never addresses)."""
    ops = []
    balanced = []
    if path is None:
        return {"ops": ops, "balanced": balanced}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            mark = "memveil_dmabuf_oracle:"
            if mark not in line:
                continue
            fields = {}
            for piece in line.split(mark, 1)[1].split():
                if "=" in piece:
                    key, _, value = piece.partition("=")
                    fields[key.strip(",")] = value.strip(",")
            if "op" in fields:
                ops.append(fields)
            if "balanced" in fields:
                balanced.append(fields)
    return {"ops": ops, "balanced": balanced}


def parse_tracefs(path):
    """Tracefs dma_buf per-event counts (name count per line)."""
    counts = {}
    if path is None:
        return counts
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                counts[parts[0]] = int(parts[1])
    return counts


def session_loss(session):
    """True when the buffers source row reports loss or a refusal.

    The complete source row is required: a session with no
    buffers row at all, or a row without the full
    five-channel quality block, reads as loss, never as
    loss-free.
    """
    exposure = session.get("exposure", {})
    seen = False
    for source in exposure.get("sources", []):
        if source.get("source_id", source.get("source", "")) != SOURCE:
            continue
        seen = True
        if source.get("status") not in ("available",):
            return True
        quality = source.get("quality", [])
        if not isinstance(quality, list):
            return True
        if len(quality) != 5:
            return True
        for channel in quality:
            loss = channel.get("loss")
            if loss is not None and loss != 0:
                return True
            if channel.get("status") != "complete_for_scope":
                return True
    return not seen


def check_no_loss(judgment, session):
    judgment.check("loss-free", not session_loss(session),
                   "source row reports loss or refusal")
    check_quality_names(judgment, session)


def check_quality_names(judgment, session):
    """Every buffers quality block kept its five names.

    Normalization flattens the wire dict before the
    checks run, so a renamed channel would survive as an
    anonymous five-channel row; the rejected names fail
    here instead, beside the loss they already read as.
    """
    for source in session.get("exposure", {}).get("sources",
                                                 []):
        if source.get("source_id",
                      source.get("source", "")) != SOURCE:
            continue
        rejected = source.get("_quality_names_rejected")
        judgment.check(
            "quality-names-exact",
            rejected is None,
            "channels %s vs %s" % (rejected,
                                   sorted(QUALITY_CHANNELS)))


def check_identity_contract(judgment, facts, witness,
                            bind_holder=True):
    """Per-row BPF ino joins the witness; token lineages stay whole.

    Holder binding pairs births with holder buffers, so rows
    without a birth (pre-existing use) opt out of that leg
    while keeping continuity and witness membership.
    """
    witness_inos = set()
    witness_order = []
    for row in witness.get("fstat", []):
        try:
            ino = int(row.get("ino", ""))
        except (TypeError, ValueError):
            continue
        witness_inos.add(ino)
        witness_order.append(ino)
    by_token = {}
    for fact in facts:
        token = token_of(fact)
        if token is None:
            continue
        by_token.setdefault(
            (token, fact.get("generation", 0)), []).append(fact)
    judgment.check("identity-witness-present", bool(witness_inos),
                   "no B6_FSTAT ino in witness")
    for (token, generation), rows in sorted(by_token.items()):
        inos = {row.get("offset") for row in rows}
        judgment.check(
            "identity-ino-continuity",
            len(inos) == 1,
            "%s gen %s spans inos %s" % (token, generation,
                                         sorted(inos)))
        for ino in inos:
            judgment.check(
                "identity-ino-witnessed",
                ino in witness_inos,
                "%s gen %s ino %s outside witness %s"
                % (token, generation, ino, sorted(witness_inos)))
    if bind_holder:
        check_holder_binding(judgment, facts, witness_order)


def check_holder_binding(judgment, facts, witness_order):
    """Each born lineage binds one holder buffer, in order.

    Set membership alone cannot see a full ino exchange
    between two live objects (every lineage stays whole
    and every ino stays witnessed), so births pair with
    holder buffers positionally: the holder allocates
    sequentially and prints one B6_FSTAT per alloc, and
    the exports fire in that same order, so the i-th
    birth (by export stamp) carries the i-th fstat ino.
    """
    births = {}
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        _, kind, _, _ = evidence_parts(fact)
        if kind != K_EXPORT or fact.get("direction") != "born":
            continue
        token = token_of(fact)
        if token is None:
            continue
        key = (token, fact.get("generation", 0))
        stamp = fact.get("observed_start", 0)
        births[key] = min(births.get(key, stamp), stamp)
    ordered = sorted(births, key=lambda key: births[key])
    judgment.check(
        "identity-ino-holder-bound",
        len(ordered) == len(witness_order) and bool(ordered),
        "%d births vs %d fstats" % (len(ordered),
                                    len(witness_order)))
    if len(ordered) != len(witness_order):
        return
    lineage_ino = {}
    for fact in facts:
        token = token_of(fact)
        if token is None:
            continue
        key = (token, fact.get("generation", 0))
        if key in births:
            lineage_ino.setdefault(key, set()).add(
                fact.get("offset"))
    for key, want in zip(ordered, witness_order):
        inos = lineage_ino.get(key, set())
        judgment.check(
            "identity-ino-holder-bound",
            inos == {want},
            "%s gen %s binds inos %s vs holder %s"
            % (key[0], key[1], sorted(inos), want))


def check_edge_binding(judgment, facts):
    """Each edge token binds exactly one object lineage."""
    binding = {}
    for fact in facts:
        if fact.get("kind") != KIND_EDGE:
            continue
        edge = token_of(fact)
        if edge is None:
            continue
        prefix, kind, ino, _ = evidence_parts(fact)
        judgment.check("edge-evidence-shape", prefix == "bfe",
                       fact.get("evidence_id", ""))
        binding.setdefault(edge, set()).add(ino)
    for edge, inos in sorted(binding.items()):
        judgment.check("edge-single-object", len(inos) == 1,
                       "%s spans inos %s" % (edge, sorted(inos)))


def kinds_of(rows):
    kinds = []
    for fact in rows:
        _, kind, _, _ = evidence_parts(fact)
        kinds.append(kind)
    return kinds


def session_lineages(session):
    """(token, generation) workload lineages from session objects."""
    out = set()
    for obj in session.get("exposure", {}).get("objects", []):
        if obj.get("origin_source") == SOURCE:
            out.add((obj.get("object_token"),
                     _coerce_int(obj.get("generation", 0))))
    return out


def check_exact_object_tuples(judgment, facts, allowed, lineages):
    """Every object row carries an exact (kind, verdict) tuple
    on a session lineage: a failed leg or a foreign lineage
    fails instead of hiding behind kind counts."""
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        _, kind, _, _ = evidence_parts(fact)
        direction = fact.get("direction")
        # A typed hook must match that exact kind and the same
        # workload position that admitted the historical fact.
        expected = direction
        if direction is not None and TYPED_REFERENCE.get(kind) == direction:
            expected = "importer-ref"
        judgment.check(
            "exact-object-tuple",
            (kind, expected) in allowed,
            "kind %s verdict %s" % (kind, direction))
        token = token_of(fact)
        if token is not None:
            judgment.check(
                "exact-object-lineage",
                (token, fact.get("generation", 0)) in lineages,
                "%s gen %s outside %s"
                % (token, fact.get("generation", 0),
                   sorted(lineages)))


def check_exact_edge_tuples(judgment, facts, generations,
                            attach_verdict):
    """Every edge row carries an exact (kind, verdict) tuple
    on a session generation: a failed map or a row on a
    foreign generation fails instead of hiding behind kind
    counts."""
    allowed = {(K_ATTACH, attach_verdict),
               (K_MAP, "edge-mapped"),
               (K_UNMAP, "edge-unmapped"),
               (K_DETACH, "edge-detached")}
    for fact in facts:
        if fact.get("kind") != KIND_EDGE:
            continue
        _, kind, _, _ = evidence_parts(fact)
        judgment.check(
            "exact-edge-tuple",
            (kind, fact.get("direction")) in allowed,
            "kind %s verdict %s" % (kind,
                                    fact.get("direction")))
        judgment.check(
            "exact-edge-generation",
            fact.get("generation", 0) in generations,
            "kind %s gen %s outside %s"
            % (kind, fact.get("generation", 0),
               sorted(generations)))


def workload_births(facts):
    """Born birth facts (export kind, born verdict, minted)."""
    return [f for f in facts
            if f.get("kind") == KIND_BUFFER
            and evidence_parts(f)[1] == K_EXPORT
            and f.get("direction") == "born"
            and token_of(f) is not None]


def check_edge_workload_lineage(judgment, facts, birth):
    """Every edge row rides the workload birth's lineage.

    The birth (holder-bound by the identity contract) is
    the workload's exact session object, so its generation
    and ino gate every edge row directly. A decoy session
    object on another generation never licenses foreign
    edges: the gate reads the birth, not the session set.
    """
    want_gen = birth.get("generation", 0)
    want_ino = birth.get("offset")
    for fact in facts:
        if fact.get("kind") != KIND_EDGE:
            continue
        _, kind, _, _ = evidence_parts(fact)
        judgment.check(
            "exact-edge-lineage",
            fact.get("generation", 0) == want_gen
            and fact.get("offset") == want_ino,
            "kind %s gen %s ino %s vs birth gen %s ino %s"
            % (kind, fact.get("generation", 0),
               fact.get("offset"), want_gen, want_ino))


def check_edge_native_results(judgment, facts):
    """Every successful edge verdict carries native 0.

    The verdict names success; the carried native result
    must agree with it. A failed native result on a
    success verdict fails, as does a missing one.
    """
    for fact in facts:
        if fact.get("kind") != KIND_EDGE:
            continue
        if fact.get("direction") not in (
                "edge-attached", "edge-attached-dynamic",
                "edge-attached-pre-existing", "edge-mapped",
                "edge-unmapped", "edge-detached"):
            continue
        _, kind, _, _ = evidence_parts(fact)
        judgment.check(
            "exact-edge-native-present",
            fact.get("native_result") is not None,
            "kind %s verdict %s native missing or malformed"
            % (kind, fact.get("direction")))
        judgment.check(
            "exact-edge-native-result",
            fact.get("native_result") == 0,
            "kind %s verdict %s native %s"
            % (kind, fact.get("direction"),
               fact.get("native_result")))


def check_exact_fact_lineages(judgment, facts, session):
    """Every minted buffer fact rides a session lineage."""
    lineages = session_lineages(session)
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        token = token_of(fact)
        if token is None:
            continue
        judgment.check(
            "exact-fact-lineage",
            (token, fact.get("generation", 0)) in lineages,
            "%s gen %s outside %s"
            % (token, fact.get("generation", 0),
               sorted(lineages)))


def check_object_counts(judgment, token, generation, rows,
                        witness_mmaps, expect_released):
    kinds = kinds_of([r for r in rows
                      if r.get("kind") == KIND_BUFFER])
    judgment.check("count-export-once",
                   kinds.count(K_EXPORT) == 1,
                   "%s has %d exports" % (token,
                                          kinds.count(K_EXPORT)))
    judgment.check("count-fd-once",
                   kinds.count(K_FD_INSTALL) == 1,
                   "%s has %d fd-installs" % (token,
                                              kinds.count(K_FD_INSTALL)))
    judgment.check("count-mmap-witness",
                   kinds.count(K_MMAP) == witness_mmaps,
                   "%s has %d mmaps vs %d witnessed"
                   % (token, kinds.count(K_MMAP), witness_mmaps))
    want_release = 1 if expect_released else 0
    judgment.check("count-release-exact",
                   kinds.count(K_RELEASE) == want_release,
                   "%s has %d releases vs %d expected"
                   % (token, kinds.count(K_RELEASE), want_release))


def check_edge_counts(judgment, edge, rows, expect_full_cycle):
    kinds = kinds_of(rows)
    judgment.check("count-attach-once",
                   kinds.count(K_ATTACH) == 1,
                   "%s has %d attaches" % (edge,
                                           kinds.count(K_ATTACH)))
    for kind, name in ((K_MAP, "map"), (K_UNMAP, "unmap"),
                       (K_DETACH, "detach")):
        count = kinds.count(kind)
        if expect_full_cycle:
            judgment.check("count-edge-%s-once" % name, count == 1,
                           "%s has %d %s" % (edge, count, name))
        else:
            judgment.check("count-edge-%s-bounded" % name, count <= 1,
                           "%s has %d %s" % (edge, count, name))


def check_object_ordering(judgment, token, rows):
    """export < fd < first-use < release by (entry, exit) stamps."""
    stamps = {}
    for fact in rows:
        if fact.get("kind") != KIND_BUFFER:
            continue
        _, kind, _, _ = evidence_parts(fact)
        if not isinstance(kind, int):
            continue
        stamp = (fact.get("observed_start", 0),
                 fact.get("observed_end", 0))
        stamps.setdefault(kind, []).append(stamp)
    first = {kind: min(values) for kind, values in stamps.items()}
    pairs = [(K_EXPORT, K_FD_INSTALL), (K_FD_INSTALL, K_MMAP),
             (K_MMAP, K_RELEASE), (K_EXPORT, K_RELEASE)]
    for before, after in pairs:
        if before in first and after in first:
            judgment.check(
                "order-kind-%d-before-%d" % (before, after),
                first[before] < first[after],
                "%s kinds out of order" % token)
    # The release lands after the LAST use ends, not just
    # after it starts: a release attributed to the first
    # close (after first use, before last use ends) fails
    # here while the first-use pair above still passes.
    if K_MMAP in stamps and K_RELEASE in stamps:
        last_use_end = max(end for _, end in stamps[K_MMAP])
        first_release_start = min(
            start for start, _ in stamps[K_RELEASE])
        judgment.check(
            "order-last-use-before-release",
            last_use_end < first_release_start,
            "%s release at %d vs last use end %d"
            % (token, first_release_start, last_use_end))


def check_edge_ordering(judgment, edge, rows):
    stamps = {}
    for fact in rows:
        _, kind, _, _ = evidence_parts(fact)
        if not isinstance(kind, int):
            continue
        stamp = (fact.get("observed_start", 0),
                 fact.get("observed_end", 0))
        stamps.setdefault(kind, []).append(stamp)
    first = {kind: min(values) for kind, values in stamps.items()}
    chain = [K_ATTACH, K_MAP, K_UNMAP, K_DETACH]
    present = [kind for kind in chain if kind in first]
    for before, after in zip(present, present[1:]):
        judgment.check("order-edge-%d-before-%d" % (before, after),
                       first[before] < first[after],
                       "%s edge out of order" % edge)


def check_release_after_last_close(judgment, witness, facts):
    closes = witness.get("close", [])
    orders = sorted(row.get("order", "") for row in closes)
    judgment.check("witness-close-order", orders == ["1", "2"],
                   "close orders %s" % orders)
    # Every close row carries a pre-close CLOCK_MONOTONIC
    # stamp (t=); the release fact must land after the
    # last one, on the same clock the probe stamps.
    close_ts = []
    for row in closes:
        try:
            stamp = int(row.get("t", ""))
        except (TypeError, ValueError):
            stamp = 0
        close_ts.append(stamp)
    judgment.check("witness-close-stamps-present",
                   bool(closes) and all(ts > 0 for ts in close_ts),
                   "close stamps %s" % close_ts)
    releases = [f for f in facts
                if f.get("kind") == KIND_BUFFER
                and evidence_parts(f)[1] == K_RELEASE]
    # The release lands after the last close: the holder
    # prints B6_AFTER_CLOSE (mapping valid post-first-close)
    # before its last close, and B6_DONE only at the end, so
    # a release fact must exist and the witness must show a
    # retained mapping plus a clean two-close exit.
    judgment.check("release-observed", len(releases) == 1,
                   "%d release facts" % len(releases))
    if close_ts and all(ts > 0 for ts in close_ts):
        for fact in releases:
            judgment.check(
                "release-after-last-close-stamp",
                fact.get("observed_start", 0) > max(close_ts),
                "release at %d vs last close %d"
                % (fact.get("observed_start", 0),
                   max(close_ts)))
    retained = [row for row in witness.get("after_close", [])
                if row.get("retained") == "1"]
    judgment.check("witness-retained-after-first-close",
                   len(retained) >= 1, "no retained mapping row")
    done = [row for row in witness.get("done", [])
            if row.get("exit") == "0"]
    judgment.check("witness-clean-exit", len(done) == 1,
                   "holder did not exit 0")


def check_zero_positives(judgment, facts):
    positives = [f for f in facts
                 if f.get("direction") in POSITIVES]
    judgment.check("negative-zero-positives", not positives,
                   "%d positive facts" % len(positives))
    # The C2 unknown-origin fact keeps its frozen typed
    # token (never positive, never zero); everything else in
    # a negative row stays unminted.
    minted = [f for f in facts
              if token_of(f) is not None
              and f.get("direction") != "unknown-origin"]
    judgment.check("negative-nothing-minted", not minted,
                   "%d facts carry tokens" % len(minted))


def check_no_merged_scan_rows(judgment, facts):
    for fact in facts:
        prefix, _, _, _ = evidence_parts(fact)
        kind = fact.get("kind")
        if kind == KIND_SCAN:
            judgment.check("scan-row-shape", prefix == "bfs",
                           fact.get("evidence_id", ""))
        elif kind in (KIND_BUFFER, KIND_EDGE):
            judgment.check("event-row-unmerged", prefix in ("bfb", "bfe"),
                           fact.get("evidence_id", ""))
        else:
            judgment.check("row-kind-known", False, kind)


def check_no_auto_release(judgment, facts, session):
    disagrees = [f for f in facts
                 if f.get("direction") == "scan-disagree"]
    judgment.check("disagree-row-present", len(disagrees) >= 1,
                   "no scan-disagree row")
    for fact in disagrees:
        token = token_of(fact)
        if token is None:
            continue
        for obj in session.get("exposure", {}).get("objects", []):
            if obj.get("object_token") != token:
                continue
            if obj.get("generation") != fact.get("generation", 0):
                continue
            judgment.check(
                "disagree-object-live",
                obj.get("state") == "live",
                "%s state %s" % (token, obj.get("state")))


def check_tracefs_agreement(judgment, facts, tracefs, session):
    """Tracefs dma_buf counts agree with BPF per-kind counts.

    Fail-closed: a missing event count fails its check, so
    a broken tracefs capture never passes vacuously.
    """
    kinds = kinds_of([f for f in facts
                      if f.get("kind") in (KIND_BUFFER, KIND_EDGE)])
    mapping = (("dma_buf_export", K_EXPORT),
               ("dma_buf_fd", K_FD_INSTALL),
               ("dma_buf_get", K_GET))
    for event, kind in mapping:
        if event not in tracefs:
            judgment.check("tracefs-%s-agrees" % event, False,
                           "tracefs missing %s" % event)
            continue
        judgment.check("tracefs-%s-agrees" % event,
                       tracefs[event] == kinds.count(kind),
                       "tracefs %d vs BPF %d"
                       % (tracefs[event], kinds.count(kind)))
    if "dma_buf_put" not in tracefs:
        judgment.check("tracefs-dma_buf_put-agrees", False,
                       "tracefs missing dma_buf_put")
        return
    # The put leg carries an observer correction: every scan
    # puts one reference per held buffer (measured: puts equal
    # buffers times non-empty scans with no matching gets),
    # and the close scan runs after detach, so its puts land
    # in tracefs only. The correction counts session-live
    # buffers (live at close); any other miss still fails.
    # Kernel mechanism (drivers/dma-buf/dma-buf.c): the
    # iterator takes file references (file_ref_get,
    # untraced) and releases them with dma_buf_put, which
    # traces; only dma_buf_get traces the get leg. Scan
    # puts are therefore genuinely asymmetric.
    live = [o for o in session.get("exposure", {}).get("objects", [])
            if o.get("origin_source") == SOURCE
            and o.get("state") in ("live", "pre-existing")]
    judgment.check("tracefs-dma_buf_put-agrees",
                   tracefs["dma_buf_put"]
                   == kinds.count(K_PUT) + len(live),
                   "tracefs %d vs BPF %d + %d live"
                   % (tracefs["dma_buf_put"], kinds.count(K_PUT),
                      len(live)))


def check_w4_scan_cardinality(judgment, facts, witness_inos):
    """Per-scan agreement cardinality: each of the three
    scans agrees once per held buffer. The evidence ordinal
    carries the scan index (index * 1000000 + row), so six
    copies of one row fail here while the bare count still
    passes."""
    agrees = [f for f in facts
              if f.get("kind") == KIND_SCAN
              and f.get("direction") == "scan-agree"]
    by_scan = {}
    for fact in agrees:
        _, _, ino, ordinal = evidence_parts(fact)
        if ordinal is None:
            continue
        by_scan.setdefault(ordinal // 1000000, []).append(ino)
    judgment.check("w4-per-scan-cardinality",
                   len(by_scan) == 3,
                   "%d agreeing scans" % len(by_scan))
    for index in sorted(by_scan):
        judgment.check(
            "w4-per-scan-cardinality",
            sorted(by_scan[index]) == sorted(witness_inos),
            "scan %d inos %s vs witness %s"
            % (index, sorted(by_scan[index]),
               sorted(witness_inos)))


def witness_alloc_len_by_ino(witness):
    """Holder alloc lengths keyed by ino, or None.

    The holder allocates sequentially and prints one
    B6_ALLOC line per alloc beside one B6_FSTAT per
    buffer, so the i-th alloc length pairs the i-th
    fstat ino. Any other shape pairs nothing.
    """
    allocs = [row.get("len", "")
              for row in witness.get("alloc", [])]
    inos = [row.get("ino", "")
            for row in witness.get("fstat", [])]
    if not allocs or len(allocs) != len(inos):
        return None
    try:
        return {int(ino): int(length)
                for ino, length in zip(inos, allocs)}
    except (TypeError, ValueError):
        return None


def check_w4_scan_lineage_and_size(judgment, facts, session,
                                   witness):
    """Every scan agreement matches lineage and size.

    Each agreeing row carries its session lineage
    (token plus generation), the birth lineage for its
    witnessed ino, and the holder-witnessed alloc length
    for that ino: a foreign lineage, a lineage that is
    not the ino's birth, or a wrong size fails, within
    every scan alike. Rows on an ino without a birth
    (pre-existing use) keep session-membership gating
    only.
    """
    lineages = session_lineages(session)
    births = {}
    for birth in workload_births(facts):
        births.setdefault(birth.get("offset"), set()).add(
            (token_of(birth), birth.get("generation", 0)))
    alloc_len = witness_alloc_len_by_ino(witness)
    judgment.check("w4-witness-alloc-paired",
                   alloc_len is not None,
                   "alloc rows do not pair fstat rows")
    for fact in facts:
        if fact.get("kind") != KIND_SCAN:
            continue
        if fact.get("direction") != "scan-agree":
            continue
        token = token_of(fact)
        judgment.check(
            "w4-scan-lineage-bound",
            token is not None
            and (token, fact.get("generation", 0))
            in lineages,
            "%s gen %s outside %s"
            % (token, fact.get("generation", 0),
               sorted(lineages)))
        birth = births.get(fact.get("offset"))
        judgment.check(
            "w4-scan-birth-bound",
            token is not None
            and (birth is None
                 or (token, fact.get("generation", 0))
                 in birth),
            "%s gen %s ino %s outside birth %s"
            % (token, fact.get("generation", 0),
               fact.get("offset"),
               sorted(birth)
               if birth is not None else birth))
        want = alloc_len.get(fact.get("offset")) \
            if alloc_len is not None else None
        judgment.check(
            "w4-scan-size-matches-witness",
            want is not None
            and fact.get("length_bytes") == want,
            "ino %s size %s vs witness %s"
            % (fact.get("offset"),
               fact.get("length_bytes"), want))


def group_by_object(facts):
    by_token = {}
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        token = token_of(fact)
        if token is None:
            continue
        by_token.setdefault(
            (token, fact.get("generation", 0)), []).append(fact)
    return by_token


def group_by_edge(facts):
    by_edge = {}
    for fact in facts:
        if fact.get("kind") != KIND_EDGE:
            continue
        edge = token_of(fact)
        if edge is None:
            continue
        by_edge.setdefault(edge, []).append(fact)
    return by_edge


def judge_w1(session, facts, witness, oracle, tracefs):
    """Two-holder retention to last-ref."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_identity_contract(judgment, facts, witness)
    check_no_merged_scan_rows(judgment, facts)
    check_exact_fact_lineages(judgment, facts, session)
    check_release_after_last_close(judgment, witness, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    objects = group_by_object(facts)
    judgment.check("w1-single-object", len(objects) == 1,
                   "%d objects" % len(objects))
    witness_mmaps = len(witness.get("mmap", []))
    judgment.check("w1-witness-two-mmaps", witness_mmaps == 2,
                   "%d mmap rows" % witness_mmaps)
    for (token, generation), rows in sorted(objects.items()):
        check_object_counts(judgment, token, generation, rows,
                            witness_mmaps, True)
        check_object_ordering(judgment, token, rows)
    gets = [f for f in facts
            if f.get("kind") == KIND_BUFFER
            and evidence_parts(f)[1] in (K_GET, K_PUT)]
    judgment.check("w1-no-get-put", not gets,
                   "%d get/put facts" % len(gets))
    return judgment


def judge_w2(session, facts, witness, oracle, tracefs):
    """One kernel attach cycle, balanced at unload."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_identity_contract(judgment, facts, witness)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    edges = group_by_edge(facts)
    judgment.check("w2-single-edge", len(edges) == 1,
                   "%d edges" % len(edges))
    for edge, rows in sorted(edges.items()):
        check_edge_counts(judgment, edge, rows, True)
        check_edge_ordering(judgment, edge, rows)
    check_edge_binding(judgment, facts)
    lineages = session_lineages(session)
    check_exact_object_tuples(
        judgment, facts,
        {(K_EXPORT, "born"),
         (K_FD_INSTALL, "alloc-confirmed"),
         (K_GET, "importer-ref"),
         (K_PUT, "importer-ref"),
         (K_RELEASE, "released")},
        lineages)
    check_exact_edge_tuples(
        judgment, facts,
        {generation for _, generation in lineages},
        "edge-attached-dynamic")
    births = workload_births(facts)
    judgment.check("w2-single-birth", len(births) == 1,
                   "%d births" % len(births))
    if births:
        judgment.check(
            "w2-birth-in-session",
            (token_of(births[0]),
             births[0].get("generation", 0)) in lineages,
            "%s gen %s outside %s"
            % (token_of(births[0]),
               births[0].get("generation", 0),
               sorted(lineages)))
        check_edge_workload_lineage(judgment, facts, births[0])
    check_edge_native_results(judgment, facts)
    objects = group_by_object(facts)
    judgment.check("w2-single-object", len(objects) == 1,
                   "%d objects" % len(objects))
    for (token, generation), rows in sorted(objects.items()):
        check_object_counts(judgment, token, generation, rows,
                            0, True)
    attaches = [f for f in facts
                if f.get("kind") == KIND_EDGE
                and evidence_parts(f)[1] == K_ATTACH]
    judgment.check("w2-single-attach", len(attaches) == 1,
                   "%d attach facts" % len(attaches))
    for fact in attaches:
        judgment.check("w2-dynamic-true",
                       fact.get("direction")
                       == "edge-attached-dynamic",
                       fact.get("direction", ""))
    judgment.check(
        "w2-tracefs-dynamic-attach-once",
        tracefs.get("dma_buf_dynamic_attach") == 1,
        "tracefs %s" % tracefs.get("dma_buf_dynamic_attach"))
    cycles = witness.get("cycle", [])
    judgment.check("w2-witness-cycle", len(cycles) == 1,
                   "%d cycle rows" % len(cycles))
    if cycles:
        judgment.check("w2-trigger-ok",
                       cycles[0].get("trigger") == "ok",
                       cycles[0])
    oracle_ops = {}
    for row in oracle.get("ops", []):
        oracle_ops[row.get("op")] = row
    for step in ("get", "attach", "map", "unmap", "detach",
                 "put"):
        row = oracle_ops.get(step, {})
        judgment.check("w2-oracle-%s-ok" % step,
                       row.get("outcome") == "ok", row)
    judgment.check("w2-oracle-nents",
                   oracle_ops.get("map", {}).get("nents") == "2",
                   oracle_ops.get("map", {}))
    oracle_balanced = [row for row in oracle.get("balanced", [])
                       if row.get("balanced") == "1"]
    judgment.check("w2-oracle-balanced", len(oracle_balanced) >= 1,
                   "oracle never balanced")
    dynamic = [row for row in oracle.get("balanced", [])
               if row.get("scenario") == "w2"
               and row.get("mode") == "dynamic"
               and row.get("balanced") == "1"]
    judgment.check("w2-oracle-dynamic-cycle", len(dynamic) >= 1,
                   "oracle ran no dynamic cycle")
    return judgment


def judge_w2s(session, facts, witness, oracle, tracefs):
    """One static kernel attach cycle, balanced at unload.

    The mirror of W2: the dynamic-attach tracepoint fires
    on the static path too (with is_dynamic=0), so the
    tracepoint count still reads one while the attach
    verdict reads static.
    """
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_identity_contract(judgment, facts, witness)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    edges = group_by_edge(facts)
    judgment.check("w2s-single-edge", len(edges) == 1,
                   "%d edges" % len(edges))
    for edge, rows in sorted(edges.items()):
        check_edge_counts(judgment, edge, rows, True)
        check_edge_ordering(judgment, edge, rows)
    check_edge_binding(judgment, facts)
    lineages = session_lineages(session)
    check_exact_object_tuples(
        judgment, facts,
        {(K_EXPORT, "born"),
         (K_FD_INSTALL, "alloc-confirmed"),
         (K_GET, "importer-ref"),
         (K_PUT, "importer-ref"),
         (K_RELEASE, "released")},
        lineages)
    check_exact_edge_tuples(
        judgment, facts,
        {generation for _, generation in lineages},
        "edge-attached")
    births = workload_births(facts)
    judgment.check("w2s-single-birth", len(births) == 1,
                   "%d births" % len(births))
    if births:
        judgment.check(
            "w2s-birth-in-session",
            (token_of(births[0]),
             births[0].get("generation", 0)) in lineages,
            "%s gen %s outside %s"
            % (token_of(births[0]),
               births[0].get("generation", 0),
               sorted(lineages)))
        check_edge_workload_lineage(judgment, facts, births[0])
    check_edge_native_results(judgment, facts)
    objects = group_by_object(facts)
    judgment.check("w2s-single-object", len(objects) == 1,
                   "%d objects" % len(objects))
    for (token, generation), rows in sorted(objects.items()):
        check_object_counts(judgment, token, generation, rows,
                            0, True)
    attaches = [f for f in facts
                if f.get("kind") == KIND_EDGE
                and evidence_parts(f)[1] == K_ATTACH]
    judgment.check("w2s-single-attach", len(attaches) == 1,
                   "%d attach facts" % len(attaches))
    for fact in attaches:
        judgment.check("w2s-static-true",
                       fact.get("direction") == "edge-attached",
                       fact.get("direction", ""))
    judgment.check(
        "w2s-tracefs-dynamic-attach-once",
        tracefs.get("dma_buf_dynamic_attach") == 1,
        "tracefs %s" % tracefs.get("dma_buf_dynamic_attach"))
    cycles = witness.get("cycle", [])
    judgment.check("w2s-witness-cycle", len(cycles) == 1,
                   "%d cycle rows" % len(cycles))
    if cycles:
        judgment.check("w2s-trigger-ok",
                       cycles[0].get("trigger") == "ok",
                       cycles[0])
    oracle_ops = {}
    for row in oracle.get("ops", []):
        oracle_ops[row.get("op")] = row
    for step in ("get", "attach", "map", "unmap", "detach",
                 "put"):
        row = oracle_ops.get(step, {})
        judgment.check("w2s-oracle-%s-ok" % step,
                       row.get("outcome") == "ok", row)
    judgment.check("w2s-oracle-nents",
                   oracle_ops.get("map", {}).get("nents") == "2",
                   oracle_ops.get("map", {}))
    static = [row for row in oracle.get("balanced", [])
              if row.get("scenario") == "w2-static"
              and row.get("mode") == "static"
              and row.get("balanced") == "1"]
    judgment.check("w2s-oracle-static-cycle", len(static) >= 1,
                   "oracle ran no static cycle")
    return judgment


def judge_w3(session, facts, witness, oracle, tracefs):
    """Generic negative: udmabuf stays fully unknown."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_zero_positives(judgment, facts)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    # Release observed but the object never born: a
    # release-kind fact exists with no minted identity.
    releases = [f for f in facts
                if f.get("kind") == KIND_BUFFER
                and evidence_parts(f)[1] == K_RELEASE]
    judgment.check("w3-release-observed", len(releases) >= 1,
                   "no release fact")
    for fact in releases:
        judgment.check("w3-release-unminted",
                       token_of(fact) is None,
                       fact.get("evidence_id", ""))
    witness_inos = set()
    for row in witness.get("fstat", []):
        try:
            witness_inos.add(int(row.get("ino", "")))
        except (TypeError, ValueError):
            pass
    judgment.check("w3-witness-ino-present", bool(witness_inos),
                   "no B6_FSTAT ino in witness")
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        judgment.check(
            "w3-fact-ino-witnessed",
            fact.get("offset") in witness_inos,
            "ino %s outside witness %s"
            % (fact.get("offset"), sorted(witness_inos)))
    return judgment


def judge_w4(session, facts, witness, oracle, tracefs):
    """Scan neutrality: scans agree, retain, and leak nothing."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_identity_contract(judgment, facts, witness)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    scans = [f for f in facts if f.get("kind") == KIND_SCAN]
    agrees = [f for f in scans
              if f.get("direction") == "scan-agree"]
    # Two buffers over three scans: six per-ino agreements,
    # then one empty scan after release (no rows at all).
    judgment.check("w4-six-agreements", len(agrees) == 6,
                   "%d scan-agree rows" % len(agrees))
    witness_inos = []
    for row in witness.get("fstat", []):
        try:
            witness_inos.append(int(row.get("ino", "")))
        except (TypeError, ValueError):
            pass
    check_w4_scan_cardinality(judgment, facts, witness_inos)
    check_w4_scan_lineage_and_size(judgment, facts, session,
                                   witness)
    check_exact_object_tuples(
        judgment, facts,
        {(K_EXPORT, "born"),
         (K_FD_INSTALL, "alloc-confirmed"),
         (K_PUT, "importer-ref"),
         (K_RELEASE, "released")},
        session_lineages(session))
    disagrees = [f for f in scans
                 if f.get("direction") == "scan-disagree"]
    judgment.check("w4-no-disagreement", not disagrees,
                   "%d scan-disagree rows" % len(disagrees))
    objects = group_by_object(facts)
    judgment.check("w4-two-objects", len(objects) == 2,
                   "%d objects" % len(objects))
    for (token, generation), rows in sorted(objects.items()):
        check_object_counts(judgment, token, generation, rows,
                            0, True)
    done = [row for row in witness.get("done", [])
            if row.get("exit") == "0"]
    judgment.check("w4-holder-survives-scans", len(done) >= 1,
                   "holder did not survive scans")
    return judgment


def judge_w5(session, facts, witness, oracle, tracefs):
    """Mmap-failed: result -1, object stays live."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_identity_contract(judgment, facts, witness)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    check_exact_fact_lineages(judgment, facts, session)
    failed = [f for f in facts
              if f.get("direction") == "use-failed"]
    judgment.check("w5-failure-observed", len(failed) >= 1,
                   "no use-failed row")
    witness_failed = [row for row in witness.get("mmap", [])
                      if row.get("result", "0") not in ("0", "")]
    judgment.check("w5-witness-saw-failure", len(witness_failed) >= 1,
                   "holder mmap never failed")
    objects = session.get("exposure", {}).get("objects", [])
    buffers = [o for o in objects
               if o.get("origin_source") == SOURCE]
    judgment.check("w5-single-object", len(buffers) == 1,
                   "%d objects" % len(buffers))
    for obj in buffers:
        judgment.check("w5-object-live", obj.get("state") == "live",
                       "state %s" % obj.get("state"))
    releases = [f for f in facts
                if f.get("kind") == KIND_BUFFER
                and evidence_parts(f)[1] == K_RELEASE]
    judgment.check("w5-no-release", not releases,
                   "%d release facts" % len(releases))
    return judgment


def judge_w6(session, facts, witness, oracle, tracefs):
    """Ino reuse: recycle mints gen+1, old gen stays terminal."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    check_exact_fact_lineages(judgment, facts, session)
    fstat_rows = witness.get("fstat", [])
    judgment.check("w6-two-fstat-rows", len(fstat_rows) == 2,
                   "%d fstat rows" % len(fstat_rows))
    witness_inos = set()
    for row in fstat_rows:
        try:
            witness_inos.add(int(row.get("ino", "")))
        except (TypeError, ValueError):
            pass
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        judgment.check(
            "w6-fact-ino-witnessed",
            fact.get("offset") in witness_inos,
            "ino %s outside witness %s"
            % (fact.get("offset"), sorted(witness_inos)))
    objects = session.get("exposure", {}).get("objects", [])
    buffers = [o for o in objects
               if o.get("origin_source") == SOURCE]
    by_token = {}
    for obj in buffers:
        by_token.setdefault(obj.get("object_token"), []).append(obj)
    # The witness decides the branch: one distinct ino means
    # the kernel recycled it (one token, gen steps one, old
    # gen terminal); two distinct inos mean two fresh tokens.
    if len(witness_inos) == 1:
        judgment.check("w6-single-recycled-token",
                       len(by_token) == 1,
                       "%d tokens" % len(by_token))
        for token, objs in sorted(by_token.items()):
            gens = sorted(obj.get("generation", 0)
                          for obj in objs)
            judgment.check("w6-gen-steps-one",
                           len(gens) == 2
                           and gens[1] == gens[0] + 1, gens)
            states = {obj.get("generation"): obj.get("state")
                      for obj in objs}
            if gens:
                judgment.check("w6-old-gen-terminal",
                               states.get(gens[0]) == "released",
                               states)
    elif len(witness_inos) == 2:
        judgment.check("w6-two-fresh-tokens", len(buffers) == 2,
                       "%d objects" % len(buffers))
        for obj in buffers:
            judgment.check(
                "w6-fresh-gen-one",
                obj.get("generation") == 1,
                "%s gen %s" % (obj.get("object_token"),
                               obj.get("generation")))
    else:
        judgment.check("w6-witness-inos-sane", False,
                       sorted(witness_inos))
    # Both allocations closed before DONE, so every object
    # group bears its release beside export/fd.
    for (token, generation), rows in sorted(
            group_by_object(facts).items()):
        check_object_counts(judgment, token, generation, rows,
                            0, True)
    return judgment


def judge_wpre(session, facts, witness, oracle, tracefs):
    """Pre-existing use: birth predates the window, use resolves."""
    judgment = Judgment()
    check_no_loss(judgment, session)
    check_identity_contract(judgment, facts, witness,
                            bind_holder=False)
    check_no_merged_scan_rows(judgment, facts)
    check_tracefs_agreement(judgment, facts, tracefs, session)
    kinds = kinds_of([f for f in facts
                      if f.get("kind") == KIND_BUFFER])
    judgment.check("wpre-no-export", kinds.count(K_EXPORT) == 0,
                   "%d export facts" % kinds.count(K_EXPORT))
    judgment.check("wpre-no-fd-install",
                   kinds.count(K_FD_INSTALL) == 0,
                   "%d fd-install facts"
                   % kinds.count(K_FD_INSTALL))
    uses = [f for f in facts
            if f.get("direction") == "use-unknown"]
    judgment.check("wpre-use-observed", len(uses) >= 1,
                   "no use-unknown row")
    mmap_uses = [f for f in uses
                 if evidence_parts(f)[1] == K_MMAP]
    judgment.check("wpre-mmap-witnessed", len(mmap_uses) >= 1,
                   "no mmap-kind use row")
    # The use needs the actual holder mmap witness: the
    # holder mapped successfully in-window.
    holder_mmaps = [row for row in witness.get("mmap", [])
                    if row.get("result", "") == "0"]
    judgment.check("wpre-holder-mmap-witnessed",
                   len(holder_mmaps) >= 1,
                   "holder logged no successful mmap")
    # The use needs its lineage: an unminted use row
    # proves no object.
    lineages = session_lineages(session)
    for fact in mmap_uses:
        token = token_of(fact)
        judgment.check(
            "wpre-use-linked",
            token is not None
            and (token, fact.get("generation", 0))
            in lineages,
            "%s gen %s outside %s"
            % (token, fact.get("generation", 0),
               sorted(lineages)))
    releases = [f for f in facts
                if f.get("kind") == KIND_BUFFER
                and evidence_parts(f)[1] == K_RELEASE]
    judgment.check("wpre-single-release", len(releases) == 1,
                   "%d release facts" % len(releases))
    for fact in releases:
        judgment.check(
            "wpre-release-linked",
            fact.get("direction") == "released"
            and token_of(fact) is not None,
            "%s token %s" % (fact.get("direction"),
                             token_of(fact)))
    check_exact_object_tuples(
        judgment, facts,
        {(K_PUT, "unknown-unlinked-put"),
         (K_MMAP, "use-unknown"),
         (K_RELEASE, "released")},
        session_lineages(session))
    edges = [f for f in facts
             if f.get("kind") == KIND_EDGE]
    judgment.check("wpre-no-edges", not edges,
                   "%d edge facts" % len(edges))
    objects = session.get("exposure", {}).get("objects", [])
    buffers = [o for o in objects
               if o.get("origin_source") == SOURCE]
    judgment.check("wpre-single-object", len(buffers) == 1,
                   "%d objects" % len(buffers))
    for obj in buffers:
        judgment.check("wpre-object-released",
                       obj.get("state") == "released",
                       "state %s" % obj.get("state"))
    done = [row for row in witness.get("done", [])
            if row.get("exit") == "0"]
    judgment.check("wpre-holder-done", len(done) == 1,
                   "holder did not exit 0")
    return judgment


JUDGES = {"w1": judge_w1, "w2": judge_w2, "w2s": judge_w2s,
          "w3": judge_w3, "w4": judge_w4, "w5": judge_w5,
          "w6": judge_w6, "wpre": judge_wpre}


def copy_model(session, facts):
    return (json.loads(json.dumps(session)),
            json.loads(json.dumps(facts)))


def mutant_m1_first_close_release(session, facts, witness):
    """Release attributed to the FIRST close (kill: ordering).

    The release lands at the literal first-close witness
    stamp: before the last use ends and before the last
    close, so both the last-use leg and the close-stamp leg
    fail while first-use ordering still passes.
    """
    session, facts = copy_model(session, facts)
    stamps = []
    for row in witness.get("close", []):
        try:
            stamps.append(int(row.get("t", "")))
        except (TypeError, ValueError):
            pass
    assert stamps, "M1 needs close stamps"
    first_close = min(stamps)
    moved = False
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        if evidence_parts(fact)[1] != K_RELEASE:
            continue
        fact["observed_start"] = first_close
        fact["observed_end"] = first_close
        moved = True
    assert moved, "M1 needs a release fact"
    return session, facts


def _swap_fact_ino(fact, ino_first, ino_second):
    offset = fact.get("offset")
    if offset == ino_first:
        fact["offset"] = ino_second
    elif offset == ino_second:
        fact["offset"] = ino_first
    else:
        return
    prefix, kind, _, ordinal = evidence_parts(fact)
    if prefix is not None and ordinal is not None:
        kind_text = kind if isinstance(kind, int) else kind
        fact["evidence_id"] = "%s-%s-%d-%d" % (
            prefix, kind_text, fact["offset"], ordinal)


def mutant_m2_ino_swap(session, facts, witness):
    """Ino swapped between two live objects (kill: identity)."""
    session, facts = copy_model(session, facts)
    tokens = sorted({token_of(f) for f in facts
                     if token_of(f) is not None})
    assert len(tokens) >= 2, "M2 needs two live objects"
    first, second = tokens[0], tokens[1]
    ino_first = ino_second = None
    for fact in facts:
        if token_of(fact) == first and ino_first is None:
            ino_first = fact.get("offset")
        if token_of(fact) == second and ino_second is None:
            ino_second = fact.get("offset")
    assert ino_first != ino_second, "M2 needs distinct inos"
    # A FULL exchange: every row of each object carries the
    # other's ino. Both lineages stay internally whole and
    # every ino stays witnessed, so only the holder-binding
    # leg (births paired with holder buffers in order) sees
    # it.
    for fact in facts:
        if token_of(fact) in (first, second):
            _swap_fact_ino(fact, ino_first, ino_second)
    return session, facts


def mutant_m3_drop_attach(session, facts, witness):
    """Attach event dropped, edge unbalanced (kill: counts)."""
    session, facts = copy_model(session, facts)
    kept = [f for f in facts
            if not (f.get("kind") == KIND_EDGE
                    and evidence_parts(f)[1] == K_ATTACH)]
    assert len(kept) < len(facts), "M3 needs an attach fact"
    return session, kept


def mutant_m4_duplicate_export(session, facts, witness):
    """Export duplicated without release (kill: counts)."""
    session, facts = copy_model(session, facts)
    for fact in facts:
        if fact.get("kind") == KIND_BUFFER \
                and evidence_parts(fact)[1] == K_EXPORT:
            clone = json.loads(json.dumps(fact))
            _, kind, ino, ordinal = evidence_parts(fact)
            clone["evidence_id"] = "bfb-%d-%d-%d" % (
                kind, ino, ordinal + 9000)
            clone["_seq"] = fact.get("_seq", 0) + 1000000
            facts.append(clone)
            return session, facts
    raise AssertionError("M4 needs an export fact")


def mutant_m5_merge_scan_row(session, facts, witness):
    """Scan row merged into an event line (kill: row shape)."""
    session, facts = copy_model(session, facts)
    for fact in facts:
        if fact.get("kind") == KIND_SCAN:
            fact["kind"] = KIND_BUFFER
            return session, facts
    raise AssertionError("M5 needs a scan fact")


def mutant_m6_promote_udmabuf(session, facts, witness):
    """Udmabuf row promoted to tag 1 (kill: zero positives)."""
    session, facts = copy_model(session, facts)
    for fact in facts:
        if fact.get("kind") != KIND_BUFFER:
            continue
        if token_of(fact) is not None:
            continue
        fact["direction"] = "born"
        fact["object_token"] = {"present": True,
                                "value": "tok-99",
                                "reason": ""}
        fact["generation"] = 1
        return session, facts
    raise AssertionError("M6 needs an unminted buffer fact")


def mutant_m7_failed_map(session, facts, witness):
    """Map leg failed (kill: edge verdict tuples)."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_EDGE \
                and evidence_parts(fact)[1] == K_MAP:
            fact["direction"] = "edge-map-failed"
            moved = True
    assert moved, "M7 needs a map fact"
    return session, facts


def mutant_m8_wrong_generation_edges(session, facts, witness):
    """All edge rows moved to a foreign generation
    (kill: edge generation)."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_EDGE:
            fact["generation"] = \
                _coerce_int(fact.get("generation", 0)) + 8
            moved = True
    assert moved, "M8 needs edge facts"
    return session, facts


def mutant_m9_unlinked_release(session, facts, witness):
    """Release unlinked from its lineage (kill: linked release)."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_BUFFER \
                and evidence_parts(fact)[1] == K_RELEASE:
            fact["direction"] = "unknown-unlinked-release"
            fact["object_token"] = {"present": False,
                                    "value": None,
                                    "reason": ""}
            fact["generation"] = 0
            moved = True
    assert moved, "M9 needs a release fact"
    return session, facts


def mutant_m10_get_for_mmap_use(session, facts, witness):
    """Mmap use rewritten as a get (kill: mmap witness)."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_BUFFER \
                and evidence_parts(fact)[1] == K_MMAP:
            _, _, ino, ordinal = evidence_parts(fact)
            fact["evidence_id"] = "bfb-%d-%d-%d" % (K_GET, ino,
                                                    ordinal)
            moved = True
    assert moved, "M10 needs a mmap fact"
    return session, facts


def mutant_m11_scan_copies_of_one(session, facts, witness):
    """Six scan agreements collapsed onto one row
    (kill: per-scan cardinality). The bare six-count still
    passes; only the per-scan shape sees it."""
    session, facts = copy_model(session, facts)
    first = None
    for fact in facts:
        if fact.get("kind") == KIND_SCAN \
                and fact.get("direction") == "scan-agree":
            if first is None:
                first = json.loads(json.dumps(fact))
            else:
                fact["offset"] = first["offset"]
                fact["evidence_id"] = first["evidence_id"]
                fact["object_token"] = json.loads(json.dumps(
                    first["object_token"]))
                fact["generation"] = first["generation"]
    assert first is not None, "M11 needs a scan-agree fact"
    return session, facts


def mutant_m12_drop_buffers_source(session, facts, witness):
    """Buffers source row removed (kill: loss-free)."""
    session, facts = copy_model(session, facts)
    sources = session.get("exposure", {}).get("sources", [])
    kept = [item for item in sources
            if item.get("source_id",
                        item.get("source", "")) != SOURCE]
    assert len(kept) < len(sources), \
        "M12 needs a buffers source row"
    session["exposure"]["sources"] = kept
    return session, facts


def copy_witness(witness):
    return json.loads(json.dumps(witness))


def mutant_m13_drop_holder_mmap_witness(session, facts,
                                        witness):
    """Holder mmap witness removed (kill: holder mmap).

    The mmap use row still stands, but the independent
    holder log no longer shows a successful mmap.
    """
    session, facts = copy_model(session, facts)
    witness = copy_witness(witness)
    assert witness.get("mmap"), "M13 needs witness mmap rows"
    witness["mmap"] = []
    return session, facts, witness


def mutant_m14_unlink_mmap_use(session, facts, witness):
    """Mmap use unlinked from its lineage (kill: use
    linked). The kind still reads mmap, but the row no
    longer names the session object."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_BUFFER \
                and evidence_parts(fact)[1] == K_MMAP:
            token = fact.get("object_token")
            if isinstance(token, dict):
                fact["object_token"] = {"present": False,
                                        "value": None,
                                        "reason": ""}
            else:
                fact["object_token"] = ""
            moved = True
    assert moved, "M14 needs a mmap fact"
    return session, facts


def mutant_m15_foreign_edges_with_decoy(session, facts,
                                        witness):
    """All edge rows moved to generation 91 with a decoy
    session object on 91 (kill: edge lineage). The
    session-set gate still passes; only the birth-bound
    gate sees it."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_EDGE:
            fact["generation"] = 91
            moved = True
    assert moved, "M15 needs edge facts"
    session.setdefault("exposure", {}).setdefault(
        "objects", []).append({
            "object_token": "tok-91",
            "generation": 91,
            "object_class": "dmabuf",
            "namespace": "session_token",
            "origin_source": SOURCE,
            "lifecycle_status": "released",
            "state": "released",
            "state_evidence": ["bfl-tok-91-91"],
        })
    return session, facts


def mutant_m16_failed_native_on_map(session, facts, witness):
    """Successful map verdict with a failed native result
    (kill: edge native result)."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_EDGE \
                and evidence_parts(fact)[1] == K_MAP:
            fact["native_result"] = -1
            moved = True
    assert moved, "M16 needs a map fact"
    return session, facts


def mutant_m17_foreign_scan_lineage_and_size(session, facts,
                                             witness):
    """All scan agreements moved to generation 99 with size
    1 (kill: scan lineage). The per-scan shape still
    passes; only the lineage and size gates see it."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_SCAN \
                and fact.get("direction") == "scan-agree":
            fact["generation"] = 99
            fact["length_bytes"] = 1
            moved = True
    assert moved, "M17 needs a scan-agree fact"
    return session, facts


def mutant_m18_decoy_scan_lineage(session, facts, witness):
    """One ino's scan agreements moved to a decoy session
    object on generation 99 (kill: scan birth). The
    session-membership gate still passes; only the
    birth-bound gate sees it."""
    session, facts = copy_model(session, facts)
    inos = sorted({fact.get("offset")
                   for fact in facts
                   if fact.get("kind") == KIND_SCAN
                   and fact.get("direction") == "scan-agree"})
    assert inos, "M18 needs scan-agree facts"
    first = inos[0]
    for fact in facts:
        if fact.get("kind") == KIND_SCAN \
                and fact.get("direction") == "scan-agree" \
                and fact.get("offset") == first:
            token = fact.get("object_token")
            if isinstance(token, dict):
                token["value"] = "tok-99"
            else:
                fact["object_token"] = "tok-99"
            fact["generation"] = 99
    session.setdefault("exposure", {}).setdefault(
        "objects", []).append({
            "object_token": "tok-99",
            "generation": 99,
            "object_class": "dmabuf",
            "namespace": "session_token",
            "origin_source": SOURCE,
            "lifecycle_status": "released",
            "state": "released",
            "state_evidence": ["bfl-tok-99-99"],
        })
    return session, facts


def mutant_m19_renamed_terminal_channel(session, facts,
                                        witness):
    """Buffers quality rebuilt on the wire with the terminal
    channel renamed to decoy (kill: quality names). The
    five-channel shape still passes; only the name gate
    sees it."""
    session, facts = copy_model(session, facts)
    renamed = False
    for source in session.get("exposure", {}).get("sources",
                                                 []):
        if source.get("source_id",
                      source.get("source", "")) != SOURCE:
            continue
        quality = source.get("quality", [])
        assert isinstance(quality, list) \
            and len(quality) == 5, \
            "M19 needs a five-channel quality block"
        wire = {}
        for name, channel in zip(QUALITY_CHANNELS, quality):
            loss = channel.get("loss")
            wire[name] = {
                "status": channel.get("status"),
                "loss_count": (None if loss is None
                               else str(loss))}
        wire["decoy"] = wire.pop("terminal")
        source["quality"] = wire
        renamed = True
    assert renamed, "M19 needs a buffers source row"
    return normalize_session(session), facts


def mutant_m20_nonnumeric_map_result(session, facts, witness):
    """A successful map verdict carrying a nonnumeric native
    result on the wire (kill: native present). Coercing it
    to zero would pass; only the strict gate sees it."""
    session, facts = copy_model(session, facts)
    moved = False
    for fact in facts:
        if fact.get("kind") == KIND_EDGE \
                and evidence_parts(fact)[1] == K_MAP:
            fact["native_result"] = "bogus"
            moved = True
    assert moved, "M20 needs a map fact"
    return session, normalize_facts(facts)


MUTANTS = {"M1": mutant_m1_first_close_release,
           "M2": mutant_m2_ino_swap,
           "M3": mutant_m3_drop_attach,
           "M4": mutant_m4_duplicate_export,
           "M5": mutant_m5_merge_scan_row,
           "M6": mutant_m6_promote_udmabuf,
           "M7": mutant_m7_failed_map,
           "M8": mutant_m8_wrong_generation_edges,
           "M9": mutant_m9_unlinked_release,
           "M10": mutant_m10_get_for_mmap_use,
           "M11": mutant_m11_scan_copies_of_one,
           "M12": mutant_m12_drop_buffers_source,
           "M13": mutant_m13_drop_holder_mmap_witness,
           "M14": mutant_m14_unlink_mmap_use,
           "M15": mutant_m15_foreign_edges_with_decoy,
           "M16": mutant_m16_failed_native_on_map,
           "M17": mutant_m17_foreign_scan_lineage_and_size,
           "M18": mutant_m18_decoy_scan_lineage,
           "M19": mutant_m19_renamed_terminal_channel,
           "M20": mutant_m20_nonnumeric_map_result}

# Each mutant's kill assertion: the check that must fail.
MUTANT_KILLS = {"M1": "order-last-use-before-release",
                "M2": "identity-ino-holder-bound",
                "M3": "count-attach-once",
                "M4": "count-export-once",
                "M5": "event-row-unmerged",
                "M6": "negative-zero-positives",
                "M7": "exact-edge-tuple",
                "M8": "exact-edge-generation",
                "M9": "wpre-release-linked",
                "M10": "wpre-mmap-witnessed",
                "M11": "w4-per-scan-cardinality",
                "M12": "loss-free",
                "M13": "wpre-holder-mmap-witnessed",
                "M14": "wpre-use-linked",
                "M15": "exact-edge-lineage",
                "M16": "exact-edge-native-result",
                "M17": "w4-scan-lineage-bound",
                "M18": "w4-scan-birth-bound",
                "M19": "quality-names-exact",
                "M20": "exact-edge-native-present"}


def judge(workload, session, facts, witness, oracle, tracefs,
          mutant=None):
    facts = normalize_facts(buffers_facts(facts))
    session = normalize_session(session)
    if mutant is not None:
        mutated = MUTANTS[mutant](session, facts, witness)
        # Witness mutants return the witness too; the rest
        # keep the (session, facts) shape.
        if len(mutated) == 3:
            session, facts, witness = mutated
        else:
            session, facts = mutated
    judgment = JUDGES[workload](session, facts, witness, oracle,
                                tracefs)
    return judgment


def main(argv):
    args = argv[1:]
    if not args or args[0] not in JUDGES:
        sys.stderr.write(
            "usage: buffers_judge.py <w1|w2|w2s|w3|w4|w5|w6|wpre> "
            "--session S --events E --witness W --tracefs T "
            "[--oracle O] [--mutant M1..M20]\n")
        return 2
    workload = args[0]
    opts = {"--oracle": None, "--tracefs": None, "--mutant": None}
    rest = args[1:]
    while rest:
        flag = rest.pop(0)
        if flag not in ("--session", "--events", "--witness",
                        "--oracle", "--tracefs", "--mutant"):
            sys.stderr.write("unknown flag: %s\n" % flag)
            return 2
        if not rest:
            sys.stderr.write("missing value: %s\n" % flag)
            return 2
        opts[flag] = rest.pop(0)
    for flag in ("--session", "--events", "--witness", "--tracefs"):
        if opts.get(flag) is None:
            sys.stderr.write("missing required %s\n" % flag)
            return 2
    if opts["--mutant"] is not None \
            and opts["--mutant"] not in MUTANTS:
        sys.stderr.write("unknown mutant: %s\n" % opts["--mutant"])
        return 2
    for flag in ("--session", "--events", "--witness", "--tracefs"):
        if not os.path.isfile(opts[flag]):
            sys.stderr.write("missing file: %s\n" % opts[flag])
            return 2
    session = load_json(opts["--session"])
    facts = load_facts(opts["--events"])
    witness = parse_witness(opts["--witness"])
    oracle = parse_oracle(opts.get("--oracle"))
    tracefs = parse_tracefs(opts.get("--tracefs"))
    judgment = judge(workload, session, facts, witness, oracle,
                     tracefs, opts.get("--mutant"))
    print("buffers-judge %s workload=%s mutant=%s: %s"
          % (JUDGE_VERSION, workload, opts.get("--mutant"),
             "PASS" if judgment.passed() else "FAIL"))
    for failure in judgment.failures:
        print("FAIL %s" % failure)
    return 0 if judgment.passed() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
