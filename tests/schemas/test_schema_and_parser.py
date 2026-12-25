# SPDX-License-Identifier: GPL-3.0-or-later
"""The schemas of a recording and the parser of the program say the same.

Every field of every recording in the fixtures is changed in turn: missing,
of another type, with an unknown neighbour, with other words. The schema and
the parser must agree on each result. What only the parser can check is
listed with its reason, and a reason that nothing needs any more is a fault.
"""
from collections import Counter
import copy
import hashlib
import json
import subprocess

from support import recording
from support.program import ROOT
from support.seal import sealer

# What the parser refuses and a schema cannot say: part of its message, why.
ONLY_PARSER = {
    ": overflow": "a number above 2^64-1",
    "invalid signed count": "a number outside 64 bits with sign",
    "sum differs from line_count": "a sum",
    "add: overflow": "a sum",
    "invalid empty stream": "a sum: no line and no byte go together",
    "invalid sequence bounds or byte count": "a sum",
    "ranges do not add up": "a sum",
    "returns do not add up": "a sum",
    "page overflow": "a sum",
    "more pages returned than shared": "two numbers compared",
    "invalid page count": "two numbers compared",
    "invalid interval": "the order of two times",
    "start after end": "the order of two times",
    "below the use": "two numbers compared",
    "start past end": "the order of two times",
    "baseline after start": "the order of two times",
    "invalid active window or follow-up": "the order of times, and a limit",
    "invalid receipt interval": "the order of times",
    "over scan bound": "a number above a limit",
    "above visited": "two numbers compared",
    "not a UTC time": "the days of a month",
    "unknown name, or not in order": "the order of a list",
    "invalid list of names": "the order of a list",
    "unknown range id": "the names count up from r-1",
    "duplicate device_id": "one device in two entries",
    "exposure.sources: duplicate": "one coverage row twice",
    "did not run": "two lists compared",
    "not the guest type of environment.mode": "two fields compared",
    "generation is not the one in mapping_id": "two fields compared",
    "device is not in the catalog": "two lists compared",
    "rows are not in order": "the order of a list",
    "bytes without a call": "two numbers compared",
    "a part is more than all": "two numbers compared",
    "two rows for one function": "one caller in two rows",
    "one caller twice": "one caller in two entries",
    "returns out of order": "the order of times",
    "the number of returns does not fit": "two numbers compared",
}
# Another JSON type, or another word, for each value.
OTHERS = (None, True, False, 0, 7, -1, 1.5, "", "0", "1", "7", "007", "-1",
          "9999999999999999999", "18446744073709551615",
          "99999999999999999999", "2026-02-30T00:00:00Z", "no-such-word", "unknown",
          "a b", "x" * 2000, "deadbeefdeadbeef", "0xffffffff", "a:b", "A:b",
          [], ["no-such-word"], [7], {}, {"no_such_field": "1"})
# How often one change of one field is tried, over all recordings.
TRIES = 2


def _objects(name, pick):
    """The recordings of the fixtures and the package that both sides accept."""
    out = []
    for top in ("tests/fixtures", "tests/package"):
        for path in sorted((ROOT / top).rglob(name)):
            for line in pick(path.read_bytes()):
                try:
                    out.append(recording.parse(line))
                except (ValueError, RecursionError):
                    pass
    return [doc for doc in out if isinstance(doc, dict)
            and doc.get("schema_version") == "0.7"]


def _made_up(sessions, events):
    """Sections and fields that no recording of the fixtures has."""
    session = copy.deepcopy(next(doc for doc in sessions if "exposure" in doc
                                 and doc["capture"]["end_reason"] != "in_progress"))
    start = int(session["capture"]["window"]["start_ns"])
    names = {"function": "set_memory_decrypted", "module": "virtio_net",
             "module_loaded_at_end": True, "reason": "named"}
    call = {"entry_ns": "10", "exit_ns": "20"}
    session["boot_id"] = "boot-1"
    session["capture"]["requested_duration_ns"] = "1000"
    session["capture"]["window"]["baseline_start_ns"] = str(start)
    session["exposure"]["sharing"] = {
        "complete": True, "reason": "complete", "shared_pages": "4",
        "returned_pages": "2", "returned_unseen_pages": "5",
        "failed_unseen_pages": "3", "crosscheck": "differs",
        "crosscheck_reason": "compared", "crosscheck_pages": "-3",
        "ranges": [
            {"range_id": "r-1", "pages": "3", "returned_pages": "2",
             "failed_pages": "1", "opened": call, "last_return": call,
             "sharer": names},
            {"range_id": "r-2", "pages": "1", "returned_pages": "0",
             "failed_pages": "0", "opened": {"entry_ns": None, "exit_ns": "20"},
             "last_return": None,
             "sharer": {"function": None, "module": None,
                        "module_loaded_at_end": None,
                        "reason": "stack-not-read"}}],
        "returned_before": [
            {"caller": names, "calls": "2", "pages": "5", "failed_pages": "1",
             "first": call, "last": call},
            {"caller": {"function": None, "module": None,
                        "module_loaded_at_end": None,
                        "reason": "stack-not-kept"},
             "calls": "0", "pages": "0", "failed_pages": "2",
             "first": None, "last": None}]}
    session["exposure"]["guest_facts"] = {
        "cpu_family": "AuthenticAMD-25", "hypervisor": "kvm",
        "ram_class_gib": "8", "modules": ["dm_mod", "virtio_net"],
        "options": {"swiotlb": "65536,force,track_hiwater", "mem_encrypt": "on",
                    "iommu": "not-set", "kexec_load_disabled": "0"},
        "device_types": ["pci-0200", "virtio-1"], "consoles": ["ttyS0"],
        "crash_dump": "not-armed"}
    session["environment"]["mode"] = "sev-snp"
    for source in session["exposure"]["sources"]:
        source["platform_cell"] = "sev-snp"
    session["exposure"]["guest_facts"]["vmpl"] = "2"
    device = {"device_id": "d-callers", "name": "0000:00:05.0"}
    session["device_catalog"]["devices"].append(device)
    source = {"name": "bounce-callers", "requested": False, "ran": True}
    at = sum(one["name"] in ("attempt-trace", "mapping-lifecycle", "copy-actual")
             for one in session["sources"])
    session["sources"].insert(at, source)
    session["bounce_callers"] = {"missed_calls": "2", "rows": [
        {"device_id": "d-callers", "function": "virtblk_add_req",
         "module": "virtio_blk", "reason": "named", "attempts": "7",
         "bytes": "43960"},
        {"device_id": None, "function": None, "module": None,
         "reason": "stack-not-kept", "attempts": "2", "bytes": "90"}]}
    unread = copy.deepcopy(session)
    unread["bounce_callers"]["missed_calls"] = None
    unread["exposure"]["guest_facts"] = dict.fromkeys(
        session["exposure"]["guest_facts"])
    del unread["exposure"]["guest_facts"]["vmpl"]
    unread["exposure"]["sharing"].update(
        complete=False, reason="table-full", crosscheck="unknown",
        crosscheck_reason="table-full", crosscheck_pages=None)
    empty = copy.deepcopy(session)
    seal = empty["capture"]["integrity"]
    seal.update(events_bytes="0", line_count="0", first_seq=None, last_seq=None,
                events_sha256=hashlib.sha256(b"").hexdigest(),
                kinds=dict.fromkeys(seal["kinds"], "0"))
    pool = copy.deepcopy(next(doc for doc in events if doc["kind"] == "pool_sample"))
    pool["data"].update(refused_requests="3", reason="untracked",
                        unit_bytes="2048")
    hooks = []
    for hook in ("dma-paths:operations", "fexit:dma_map_page_attrs", "fentry:dma_unmap_phys"):
        fact = copy.deepcopy(next(doc for doc in events
                                  if doc["kind"] == "exposure_fact"))
        fact["source"]["hook"] = hook
        hooks.append(fact)
    late = copy.deepcopy(hooks[0])
    late["data"].update(source_id="object-lifetimes", kind="lifetime-op")
    late["data"]["observed_interval"]["start_ns"] = None
    hooks.append(late)
    return [empty, session, unread], [pool, *hooks]


def _told(cases):
    """What the parser says of each (family, document)."""
    lines = "".join("%s %s\n" % (family, json.dumps(doc)) for family, doc in cases)
    done = subprocess.run([sealer(), "--check"], input=lines.encode(),
                          capture_output=True, check=True, timeout=100)
    said = done.stdout.decode().splitlines()
    assert len(said) == len(cases)
    return said


def _accepts(family, doc):
    name = "%s-v0.7.schema.json" % family
    return recording.VALIDATORS[name].is_valid(doc)


def _places(schema, root):
    """The schema itself and everything that it says of the same value."""
    out, todo = [], [schema]
    while todo:
        one = todo.pop()
        if not isinstance(one, dict):
            continue
        out.append(one)
        if "$ref" in one:
            todo.append(root["$defs"][one["$ref"].rsplit("/", 1)[1]])
        for key in ("allOf", "anyOf"):
            todo += one.get(key, [])
        todo += [one[key] for key in ("then", "else") if key in one]
    return out


def _step(places, key, root):
    """The schemas of one member or item of a value."""
    out = []
    for one in places:
        if isinstance(key, int):
            found = one.get("items")
        else:
            found = one.get("properties", {}).get(key)
        if found is not None:
            out += _places(found, root)
    return out


def _words(places):
    return {word for one in places
            for word in [*one.get("enum", []), *([one["const"]] if "const" in one else [])]
            if isinstance(word, str)}


def _walk(value, places, root, path=()):
    """(path, value, words of the schema) of a document and of all in it."""
    yield path, value, _words(places)
    members = (value.items() if isinstance(value, dict)
               else enumerate(value) if isinstance(value, list) else ())
    for key, one in members:
        yield from _walk(one, _step(places, key, root), root, (*path, key))


def _with(doc, path, change):
    """A copy of the document with a change where the path ends."""
    if not path:
        doc = copy.copy(doc)
        return change(doc)
    out = top = copy.copy(doc)
    for key in path[:-1]:
        out[key] = copy.copy(out[key])
        out = out[key]
    out[path[-1]] = change(copy.copy(out[path[-1]]))
    return top


def _drop(key):
    def change(value):
        del value[key]
        return value
    return change


def _changes(path, value, words):
    """(name, changed document maker) for one place."""
    for number, other in enumerate((*OTHERS, *sorted(words))):
        yield "%s #%d" % (json.dumps(other)[:40], number), path, lambda _, o=other: o
    if isinstance(value, dict):
        yield "unknown neighbour", path, lambda v: {**v, "no_such_field": "1"}
        for key in value:
            yield "without " + key, path, _drop(key)
    if isinstance(value, list) and value:
        yield "last item twice", path, lambda v: [*v, copy.deepcopy(v[-1])]
        yield "first item gone", path, lambda v: v[1:]


def _cases(family, docs):
    """(name, changed document) for every place of the documents."""
    root = recording.SCHEMAS["%s-v0.7.schema.json" % family]
    tried = Counter()
    for doc in docs:
        for path, value, words in _walk(doc, _places(root, root), root):
            place = (doc.get("kind"), doc.get("data", {}).get("kind"), *("[]" if isinstance(key, int) else key
                                        for key in path))
            for name, where, change in _changes(path, value, words):
                kind = (place, type(value), name)
                tried[kind] += 1
                if tried[kind] <= TRIES:
                    yield "%s %s: %s" % (family, "/".join(map(str, place)), name), \
                        _with(doc, where, change)


def _pairs():
    """The recordings of each family that the parser takes, made-up ones first."""
    sessions = [doc for name in ("session.json", "checkpoint.json")
                for doc in _objects(name, lambda data: [data])]
    events = _objects("events.ndjson", bytes.splitlines)
    more = _made_up(sessions, events)
    for family, docs, made in (("session", sessions, more[0]),
                               ("event", events, more[1])):
        assert _told([(family, doc) for doc in made]) == ["ok"] * len(made)
        said = _told([(family, doc) for doc in docs])
        yield family, made + [doc for doc, one in sorted(
            zip(docs, said), key=lambda pair: len(str(pair[0]))) if one == "ok"]


def test_schema_and_parser_agree():
    differ, needed = [], set()
    for family, docs in _pairs():
        for doc in docs:
            assert _accepts(family, doc), "the parser takes it, the schema not"
        cases = list(_cases(family, docs))
        for (name, doc), said in zip(cases, _told([(family, doc) for _, doc in cases])):
            if _accepts(family, doc) == (said == "ok"):
                continue
            why = [part for part in ONLY_PARSER if part in said]
            needed.update(why)
            if not why:
                differ.append("%s: the parser says %s" % (name, said))
    assert not differ, "%d differences:\n%s" % (len(differ), "\n".join(differ[:60]))
    assert needed == set(ONLY_PARSER), "reasons that nothing needs"


def _named(schema, root, path=(), seen=()):
    """Every field that a schema names, by its path."""
    for one in _places(schema, root):
        if id(one) in seen:
            continue
        for key, sub in one.get("properties", {}).items():
            yield (*path, key)
            yield from _named(sub, root, (*path, key), (*seen, id(one)))
        if "items" in one:
            yield from _named(one["items"], root, path, (*seen, id(one)))


def test_the_recordings_have_every_field_of_the_schemas():
    """So the test above leaves out no field."""
    for family, docs in _pairs():
        root = recording.SCHEMAS["%s-v0.7.schema.json" % family]
        have = {tuple(key for key in path if not isinstance(key, int))
                for doc in docs for path, _, _ in _walk(doc, [], root)}
        assert set(_named(root, root)) - have == set(), family
