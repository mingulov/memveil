# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/validate-schemas repeats the words and keys of the schema
files by hand. Every list in a check_enum or check_keys call and the
event kinds must be those of the schemas, and every word list of a
schema must have its check.

Not compared: METRIC_UNITS and the names in METRIC_SOURCES (the
schemas have no list of metrics), number limits, text patterns, and
words that the tool compares outside of these calls."""
import ast
import importlib.machinery
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "validate-schemas"

ENVIRONMENT = "/properties/environment"
CATALOG = "/$defs/device_catalog"
CAPTURE = "/properties/capture"
BASELINE = "/properties/baseline"
REGION = BASELINE + "/properties/region_observations/items"
CAPABILITY = "/$defs/capability"
SOURCE = "/properties/source"
METRIC = "/properties/metrics/items"
FINDING = "/properties/findings/items"
CHANNEL = ("/$defs/channel", "/$defs/correlation_channel")
IDENTITY = "/properties/identity"
HOOK = "/properties/hooks/items/anyOf/"
PROFILE_CAP = "/properties/capabilities/items"
LAYOUT = ("/properties/layouts/items/anyOf/0",
          "/properties/layouts/items/anyOf/1")
KERNEL = "/properties/kernel"
GUEST = "/properties/guest"
CHOSEN = "/properties/profile"
PRECHECK = "/properties/prechecks/items"
LOAD = "/properties/load/items"

# Function, event or hook kind and checked object in the tool, then
# the schema families and the places of that object in them. An
# event kind stands for the data rules of that kind.
OBJECTS = {
    ("check_channel_body", None, "channel"): ("session report", CHANNEL),
    ("check_channel", None, "channel"): ("session report", CHANNEL[:1]),
    ("check_quality", None, "quality"): (
        "session report", ("/properties/quality",)),
    ("check_quality", None, "channel"): ("session report", CHANNEL[1:]),
    ("check_quality", None, "rel"): (
        "session report", (CHANNEL[1] + "/properties/relations",)),
    ("check_device_catalog", None, "catalog"): (
        "session report", (CATALOG,)),
    ("check_device_catalog", None, "device"): (
        "session report", (CATALOG + "/properties/devices/items",)),
    ("check_environment", None, "environment"): (
        "session report", (ENVIRONMENT,)),
    ("check_environment", None, "item"): (
        "session report", ("/$defs/evidence_item",)),
    ("check_stop", None, "stop"): ("session", ("/$defs/stop_state",)),
    ("check_verdict", None, "obj"): (
        "session report", ("/$defs/verdict",)),
    ("check_integrity", None, "value"): (
        "session", (CAPTURE + "/properties/integrity",)),
    ("check_integrity", None, "value['kinds']"): (
        "session", (CAPTURE + "/properties/integrity/properties/kinds",)),
    ("check_commitment", None, "value"): (
        "session", (CAPTURE + "/properties/commitment",)),
    ("check_session", None, "obj"): ("session", ("",)),
    ("check_session", None, "product"): (
        "session", ("/properties/product",)),
    ("check_session", None, "capture"): ("session", (CAPTURE,)),
    ("check_session", None, "window"): (
        "session", (CAPTURE + "/properties/window",)),
    ("check_session", None, "filters"): (
        "session", (CAPTURE + "/properties/filters",)),
    ("check_session", None, "baseline"): ("session", (BASELINE,)),
    ("check_session", None, "obs"): ("session", (REGION,)),
    ("check_session", None, "capabilities"): (
        "session", ("/properties/capabilities",)),
    ("check_session", None, "capability"): ("session", (CAPABILITY,)),
    ("check_report_capabilities", None, "caps"): (
        "report", ("/properties/capabilities",)),
    ("check_report_capabilities", None, "entry"): (
        "report", (CAPABILITY,)),
    ("check_source", None, "source"): ("event", (SOURCE,)),
    ("check_context", None, "context"): (
        "event", ("/properties/observer_context",)),
    ("check_data", "bounce_attempt", "data"): ("event", ("",)),
    ("check_data", "map_result", "data"): ("event", ("",)),
    ("check_data", "unmap", "data"): ("event", ("",)),
    ("check_data", "copy", "data"): ("event", ("",)),
    ("check_data", "sync_request", "data"): ("event", ("",)),
    ("check_data", "transition_result", "data"): ("event", ("",)),
    ("check_data", "pool_sample", "data"): ("event", ("",)),
    ("check_data", "gap", "data"): ("event", ("",)),
    ("check_data", "marker", "data"): ("event", ("",)),
    ("check_data", "counter_snapshot", "data"): ("event", ("",)),
    ("check_data", "counter_snapshot", "scope"): (
        "event", ("/properties/scope",)),
    ("check_event", None, "obj"): ("event", ("",)),
    ("compare_report_obj", None, "obj"): ("report", ("",)),
    ("compare_report_obj", None, "integrity"): (
        "report", ("/properties/integrity",)),
    ("compare_report_obj", None, "metric"): ("report", (METRIC,)),
    ("compare_report_obj", None, "dimensions"): (
        "report", (METRIC + "/properties/dimensions",)),
    ("compare_report_obj", None, "finding"): ("report", (FINDING,)),
    ("check_profile", None, "obj"): ("profile", ("",)),
    ("check_profile", None, "ident"): ("profile", (IDENTITY,)),
    ("check_profile", None, "binding"): (
        "profile", ("/properties/runtime_binding",)),
    ("check_profile", None, "source"): (
        "profile", (IDENTITY + "/properties/source",)),
    ("check_profile", "tracepoint", "hook"): ("profile", (HOOK + "0",)),
    ("check_profile", "tracing", "hook"): ("profile", (HOOK + "1",)),
    ("check_profile", None, "cap"): ("profile", (PROFILE_CAP,)),
    ("check_profile_layouts", None, "item"): ("profile", LAYOUT),
    ("check_doctor", None, "obj"): ("doctor", ("",)),
    ("check_doctor", None, "obj['provenance']"): (
        "doctor", ("/properties/provenance",)),
    ("check_doctor", None, "kernel"): ("doctor", (KERNEL,)),
    ("check_doctor", None, "btf"): (
        "doctor", (KERNEL + "/properties/btf",)),
    ("check_doctor", None, "lockdown"): (
        "doctor", (KERNEL + "/properties/lockdown",)),
    ("check_doctor", None, "guest"): ("doctor", (GUEST,)),
    ("check_doctor", None, "profile"): ("doctor", (CHOSEN,)),
    ("check_doctor", None, "cap"): ("doctor", (PROFILE_CAP,)),
    ("check_doctor", None, "priv"): (
        "doctor", ("/properties/privilege",)),
    ("check_doctor", None, "pre"): ("doctor", (PRECHECK,)),
    ("check_doctor", None, "entry"): ("doctor", (LOAD,)),
}
# The tool compares reports of a whole recording only: one status and
# one commitment, and no bytes that were not verified.
REPORT_INTEGRITY = ("compare_report_obj", None, "integrity")
WHOLE_ONLY = {"unverified_bytes"}
UNCHECKED = {"/properties/integrity/properties/status",
             "/properties/integrity/properties/commitment"}
# The program writes this word and the schema files lack it. Once they
# have it, the test fails until the word is taken out of here.
NEW_WORDS = {}


def load_tool():
    loader = importlib.machinery.SourceFileLoader(
        "validate_schemas_lists", str(TOOL))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


tool = load_tool()
FILES = {name: json.loads((ROOT / "schemas" / name).read_text())
         for name in tool.SCHEMA_FILES}


def calls():
    """(name, function, kind, arguments, names) of each list check."""
    out = []

    def walk(node, function, kind, names):
        if isinstance(node, ast.FunctionDef):
            function, names = node.name, dict(vars(tool))
            for item in ast.walk(node):
                if isinstance(item, ast.Assign) \
                        and isinstance(item.value, ast.Tuple) \
                        and all(isinstance(word, ast.Constant)
                                for word in item.value.elts) \
                        and isinstance(item.targets[0], ast.Name):
                    # The longest: a version may take fewer keys.
                    name = item.targets[0].id
                    value = [ast.literal_eval(item.value), ()]
                    value.append(names.get(name, ()))
                    names[name] = max(value, key=len)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id in ("check_enum", "check_keys"):
            out.append((node.func.id, function, kind, node.args, names))
        if isinstance(node, ast.If):
            test, inner = node.test, kind
            if isinstance(test, ast.Compare) \
                    and ast.unparse(test.left) == "kind" \
                    and isinstance(test.ops[0], ast.Eq):
                inner = ast.literal_eval(test.comparators[0])
            walk(test, function, kind, names)
            for item in node.body:
                walk(item, function, inner, names)
            for item in node.orelse:
                walk(item, function, kind, names)
            return
        for item in ast.iter_child_nodes(node):
            walk(item, function, kind, names)

    walk(ast.parse(TOOL.read_text()), None, None, {})
    return out


def value_of(node, names):
    return eval(compile(ast.Expression(node), str(TOOL), "eval"), names)


def pointer(doc, path):
    for part in path.split("/")[1:]:
        doc = doc[int(part) if isinstance(doc, list) else part]
    return doc


def places(function, kind, subject):
    """(schema file, pointer) of one checked object."""
    families, paths = OBJECTS[function, kind, subject]
    for name, doc in FILES.items():
        if name.split("-")[0] not in families.split():
            continue
        prefix = ""
        if function == "check_data":
            prefix, = [
                "/allOf/%d/then/properties/data" % num
                for num, rule in enumerate(doc["allOf"])
                if rule["if"]["properties"]["kind"]["const"] == kind]
        for path in paths:
            yield name, prefix + path


def words_at(doc, path):
    """The words of one field, with the pointers of their lists."""
    found, where = set(), set()

    def visit(node, at):
        if "enum" in node:
            found.update(node["enum"])
            where.add(at)
        elif "const" in node:
            found.add(node["const"])
        for num, option in enumerate(node.get("anyOf", ())):
            visit(option, "%s/anyOf/%d" % (at, num))

    visit(pointer(doc, path), path)
    return found - {None}, where


def split_field(function, node):
    """Object and field of a checked value: channel['status']."""
    if isinstance(node, ast.Name):
        # The one value that is checked under a name of its own.
        assert (function, node.id) == ("check_data", "wident")
        return "data", "wire_identity"
    return ast.unparse(node.value), ast.literal_eval(node.slice)


def test_word_lists_are_those_of_the_schemas():
    checked = set()
    for name, function, kind, args, names in calls():
        if name != "check_enum":
            continue
        subject, field = split_field(function, args[0])
        key = (function, kind, subject)
        want = set()
        for file, path in places(*key):
            path += "/properties/" + field
            found, where = words_at(FILES[file], path)
            assert found, (file, path)
            want |= found
            checked |= {(file, at) for at in where}
        new = NEW_WORDS.get(key + (field,), set())
        got = set(value_of(args[1], names)) - {None}
        assert new <= got, key + (field,)
        assert not new & want, "now in the schemas: %s" % (new & want)
        assert got - new == want, key + (field,)

    # The kinds of an event, by name in the tool.
    for file, doc in FILES.items():
        if file.startswith("event-"):
            path = "/properties/kind"
            assert set(tool.KINDS) == set(pointer(doc, path)["enum"])
            checked.add((file, path))
    assert set().union(*tool.METRIC_SOURCES.values()) <= set(tool.KINDS)
    assert set(tool.METRIC_SOURCES) <= set(tool.METRIC_UNITS)

    # And no word list of a schema is left without a check.
    def lists(node, path):
        if isinstance(node, dict):
            if isinstance(node.get("enum"), list):
                yield path
            for key, item in node.items():
                yield from lists(item, path + "/" + key)
        elif isinstance(node, list):
            for num, item in enumerate(node):
                yield from lists(item, "%s/%d" % (path, num))

    missing = {(file, path) for file, doc in FILES.items()
               for path in lists(doc, "")} - checked
    assert {path for _, path in missing} <= UNCHECKED, sorted(missing)


def test_key_lists_are_those_of_the_schemas():
    got = {}
    for name, function, kind, args, names in calls():
        if name != "check_keys":
            continue
        required = set(value_of(args[1], names))
        every = required | set(value_of(args[2], names))
        key = (function, kind, ast.unparse(args[0]))
        # Two calls for one object: one per schema version.
        old = got.get(key, (required, set()))
        got[key] = (old[0] & required, old[1] | every)
    for key, (required, every) in got.items():
        nodes = [pointer(FILES[file], path) for file, path in places(*key)]
        assert nodes, key
        if key == REPORT_INTEGRITY:
            every = every | WHOLE_ONLY
        assert every == set().union(
            *(node["properties"] for node in nodes)), key
        assert required == set.intersection(
            *(set(node.get("required", ())) for node in nodes)), key
