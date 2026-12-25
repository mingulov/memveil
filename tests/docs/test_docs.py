#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Docs gate: links resolve, commands exist, text stays public.

Scans README.md, AGENTS.md, the root governance files,
docs/**, and examples/**. Every local link in user-facing
Markdown resolves to a file and, for anchored links, a heading; every documented `memveil <verb>`
names a verb from the usage line in program.rs and every flag
beside it exists in that verb's built --help; no document
carries placeholder markers; the support envelope and
the agent instructions carry the identical ratified floor
sentence; every literal copy of the product version equals
the root Cargo.toml version; and every released version
the policy names resolves to a git tag. The claim-vs-receipt
audit stays in the preview-package lane; this lane does
not duplicate it.
"""

import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
from support.links import dead_links, repository_links, slug
from support.program import PROGRAM
from support.versions import version_copies, version_forms

BIN = PROGRAM

FORBIDDEN = (
    "TODO", "FIXME", "XXX",
)

# Resolved absence claims: each once contradicted the support
# capability table (shipped periodic pool samples,
# lifecycle/copy channels, shared bridge use). They must never
# come back; the table stays the single support contract.
# Matching runs on normalized text (lowercase, collapsed
# whitespace, no backticks) so rewrapping or restyling cannot
# smuggle a stale claim past the gate.
STALE_ABSENCE = (
    "start/end samples",
    "only record loads it",
)

STALE_PROXIMITY_RE = re.compile(
    r"lifecycle.{0,80}separate from shipping")

# The ratified floor sentence, normalized form (see
# normalize): support.md and AGENTS.md must carry the
# identical statement so the two audiences cannot drift.
FLOOR_SENTENCE = (
    "supported collection: the live checks decide, never "
    "the release; qualification ceiling 7.4, btf required."
)


def normalize(text):
    return re.sub(r"\s+", " ", text).lower().replace("`", "")


def fence_spans(text):
    # Line scanner for fenced code blocks: backtick or tilde
    # runs of three or more, up to three leading spaces, and
    # a matching close with a spaces/tabs-only tail. Only
    # ASCII blanks count anywhere: Python's \s also matches
    # Unicode whitespace that Markdown treats as content.
    spans = []
    lines = text.split("\n")
    offsets = []
    pos = 0
    for line in lines:
        offsets.append(pos)
        pos += len(line) + 1
    i = 0
    while i < len(lines):
        opened = re.match(r"^ {0,3}(`{3,}|~{3,})", lines[i])
        if not opened:
            i += 1
            continue
        start = offsets[i]
        fence = opened.group(1)
        if fence[0] == "`" and "`" in lines[i][opened.end():]:
            # Backtick info strings cannot contain backticks:
            # not a fence at all.
            i += 1
            continue
        close_re = r"^ {0,3}(%s{%d,})[ \t]*$" % (
            re.escape(fence[0]), len(fence))
        j = i + 1
        while j < len(lines) and not re.match(close_re, lines[j]):
            j += 1
        if j < len(lines):
            spans.append((start, offsets[j] + len(lines[j])))
            i = j + 1
        else:
            spans.append((start, len(text)))
            i = j
    return spans


def unsupported_section(text):
    # Headings allow up to three spaces; a leading tab is
    # already a code block, so only spaces count here.
    # Fenced code blocks never open or close a section.
    # ASCII blanks only: Unicode whitespace is content.
    spans = fence_spans(text)

    def outside(pos):
        return all(not (start <= pos < end)
                   for start, end in spans)

    starts = [match.start() for match in
              re.finditer(r"(?im)^ {0,3}##[ \t]+unsupported\b", text)
              if outside(match.start())]
    if not starts:
        return ""
    bounds = [match.start() for match in
              re.finditer(r"(?m)^ {0,3}##[ \t]+", text)
              if match.start() > starts[0]
              and outside(match.start())]
    end = bounds[0] if bounds else len(text)
    return text[starts[0]:end]


EXPECTED_ACTIVITY_ROW = ("  activity  find the busiest times of a recording"
                         " (experimental)")
EXPECTED_RECORD_ROW = "  record    record bounces, copies, shares and more; needs root"


def verb_line(text, verb):
    for line in text.split("\n"):
        if line.startswith("  %s " % verb):
            return line
    return ""

VERB_RE = re.compile(r"memveil\s+([a-z][a-z-]*)")
FLAG_RE = re.compile(r"--[a-z][a-z-]*")
CODE_RE = re.compile(r"```.*?```|`[^`\n]+`", re.S)
BACKTICK_RE = re.compile(r"`([^`\n]+)`")



# Where the source makes a refusal code: a family prefix, a code
# field, a named reason constant, or the code argument of the two
# refusal helpers. Not seen: a new code outside the families that
# reaches the user another way, such as through a variable, another
# function, or a constant whose name has another ending.
CODE_PATTERNS = (
    r'"((?:btf|hook|layout|signature|ftrace|tracefs|load|attach|lockdown)'
    r'-[a-z]+(?:-[a-z]+)*|no-bpf-[a-z]+|memcg-headroom'
    r'|verifier-rejected)"',
    r'(?:refusal_code|reason_code|code)\s*[:=]\s*"([a-z_-]+)"',
    r'const (?:[A-Z_]+NOT_AVAILABLE|GUEST_[A-Z_]+): &str =\s*"([a-z-]+)"',
    # The reason may hold commas and semicolons inside its strings.
    r'\b(?:refuse_scan_code|live_refuse_code)\('
    r'(?:"(?:[^"\\]|\\.)*"|[^";])*?,\s*"([a-z_-]+)",?\s*\)',
    r'\bRefusal::new\(\s*\w+,\s*"([a-z-]+)"',
    # Reason, code, fix; and a whole message in one string.
    r'\brefuse\(\s*(?:format!\()?"(?:[^"\\]|\\.)*"\)?,\s*"([a-z-]+)"',
    r'\bcode: ([a-z-]+)\\n',
)
# Matches that are never printed as a refusal: an option, a status, a test
# value, and a fact of `shared` with its reason.
UNUSED_CODES = {"load-check", "available", "no-hook", "hook-names",
                "hook-names-differ"}
# `doctor` attaches nothing, starts no recorder and writes no recording.
NOT_IN_DOCTOR = {"attach-failed", "folder-denied", "folder-missing",
                 "hooks-file-unreadable", "hooks-file-wrong",
                 "recorder-killed", "no-space", "output-denied",
                 "output-exists", "output-not-private", "output-parent-missing",
                 "workload-receipt-unavailable"}
# The catalog of measurement sources has reason words of its own.
NOT_REFUSALS = os.path.join("src", "model", "exposure.rs")


def source_codes():
    """Every refusal code that the program's source can print."""
    found = set()
    for path in glob.glob(os.path.join(ROOT, "src", "**", "*.rs"),
                          recursive=True):
        if path.endswith("_tests.rs") or path.endswith(NOT_REFUSALS):
            continue
        with open(path, encoding="utf-8") as handle:
            text = handle.read().split("\n#[cfg(test)]\nmod ")[0]
        for pattern in CODE_PATTERNS:
            found.update(re.findall(pattern, text))
    return found - UNUSED_CODES


def doctor_codes():
    """The codes that the JSON of `doctor` can have."""
    with open(os.path.join(ROOT, "schemas", "doctor-v0.7.schema.json"),
              encoding="utf-8") as handle:
        schema = json.load(handle)
    rows = schema["properties"]["capabilities"]["items"]
    answer = schema["$defs"]["answer"]["properties"]["reason"]["items"]
    return {*rows["properties"]["reason_code"]["enum"],
            *answer["anyOf"][1]["enum"]}


def documented_codes():
    """The first column of the tables under "## Codes"."""
    with open(os.path.join(ROOT, "docs", "troubleshooting.md"),
              encoding="utf-8") as handle:
        section = handle.read().split("\n## Codes\n")[1]
    section = section.split("\n## ")[0]
    return set(re.findall(r"^\| `([a-z_-]+)` \|", section, re.MULTILINE))


def check(name, cond, detail=""):
    if not cond:
        print("FAIL %s %s" % (name, detail))
        sys.exit(1)
    print("ok %s" % name)


def doc_files():
    found = [os.path.join(ROOT, "README.md"),
             os.path.join(ROOT, "AGENTS.md"),
             os.path.join(ROOT, "SECURITY.md"),
             os.path.join(ROOT, "CONTRIBUTING.md"),
             os.path.join(ROOT, "RELEASING.md"),
             os.path.join(ROOT, "CHANGELOG.md"),
             os.path.join(ROOT, "schemas", "README.md")]
    found += sorted(glob.glob(os.path.join(ROOT, "docs", "**", "*.md"),
                              recursive=True))
    found += sorted(glob.glob(os.path.join(ROOT, "examples", "**",
                                           "*.md"), recursive=True))
    return found


def git_tags():
    """Tag set, or None when ROOT owns no git tree.

    A foreign parent repository's tags must never
    satisfy the policy check: ownership is by top
    level, with symlinks resolved on both sides.
    """
    try:
        top = subprocess.run(
            ["git", "-C", ROOT, "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True)
        if top.returncode != 0:
            return None
        if os.path.realpath(top.stdout.strip()) != \
                os.path.realpath(ROOT):
            return None
        proc = subprocess.run(
            ["git", "-C", ROOT, "tag", "--list"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return set(proc.stdout.split())


def main():
    docs = doc_files()
    check("docs-present", len(docs) >= 8, "%d docs" % len(docs))

    usage_src = open(os.path.join(
        ROOT, "src", "program.rs")).read()
    match = re.search(r"usage: memveil <([^>]+)>", usage_src)
    check("verbs-from-source", bool(match))
    verbs = set(match.group(1).split("|"))
    check("verbs-known", verbs == {
        "shared", "record", "report", "activity", "doctor", "pack", "help",
        "version"},
        " ".join(sorted(verbs)))

    odd = version_forms()
    check("version-forms", not odd, "; ".join(odd))
    copy_errors = version_copies()
    check("version-copies", not copy_errors,
          "; ".join(copy_errors[:5]))

    help_text = {}
    for verb in sorted(verbs):
        if verb in ("help", "version"):
            continue
        proc = subprocess.run([BIN, verb, "--help"],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        check("help-%s" % verb, proc.returncode == 0)
        help_text[verb] = proc.stdout
    proc = subprocess.run([BIN, "--help"], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    check("help-top-level", proc.returncode == 0)
    dash_help = proc.stdout
    proc = subprocess.run([BIN, "help"], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True)
    check("help-verb", proc.returncode == 0)
    verb_help = proc.stdout
    top_help = dash_help + verb_help

    bad_links = []
    bad_verbs = []
    bad_flags = []
    bad_refs = []
    stale = []
    for path in docs:
        rel = os.path.relpath(path, ROOT)
        text = open(path, encoding="utf-8").read()
        norm = normalize(text)
        for phrase in STALE_ABSENCE:
            if phrase in norm:
                stale.append("%s: %r" % (rel, phrase))
        if STALE_PROXIMITY_RE.search(norm):
            stale.append("%s: lifecycle/shipping separation" % rel)
        # The Unsupported section must not re-list shipped
        # capabilities; positive mentions anywhere else stay
        # legitimate.
        unsupported = normalize(unsupported_section(text))
        for term in ("periodic pool", "live summary"):
            if term in unsupported:
                stale.append("%s: unsupported lists %r" % (rel, term))
        bad_links += dead_links(path, ROOT)
        bad_links += repository_links(path, ROOT)
        # House convention is backticked paths, not inline links:
        # a backticked span naming a Markdown file must resolve
        # beside the doc or at the repo root.
        for span in BACKTICK_RE.findall(text):
            if not span.endswith(".md"):
                continue
            if "/" not in span and span in (
                    "README.md", "AGENTS.md"):
                continue
            # Package documentation and its examples have different
            # roots in the source tree. Check the source files even
            # on machines with an older installed copy of MemVeil.
            prefix = "/usr/share/memveil/"
            if span.startswith(prefix):
                targets = [os.path.join(ROOT, span[len(prefix):])]
            else:
                targets = [os.path.join(os.path.dirname(path), span),
                           os.path.join(ROOT, span)]
                if span.count("/") == 1 and span.endswith("/README.md"):
                    targets.append(os.path.join(ROOT, "examples", span))
            if not any(os.path.isfile(target) for target in targets):
                bad_links.append("%s -> `%s`" % (rel, span))
        for span in CODE_RE.findall(text):
            for verb in VERB_RE.findall(span):
                if verb not in verbs:
                    bad_verbs.append("%s: memveil %s" % (rel, verb))
                    continue
                if verb in ("help", "version"):
                    continue
                known = set(FLAG_RE.findall(
                    help_text.get(verb, ""))) | {"--help"}
                if verb == "record":
                    known |= set(FLAG_RE.findall(top_help))
                for flag in FLAG_RE.findall(span):
                    if flag not in known:
                        bad_flags.append(
                            "%s: memveil %s %s" % (rel, verb, flag))
        lineno = 0
        for line in text.split("\n"):
            lineno += 1
            for token in FORBIDDEN:
                if token in line:
                    bad_refs.append(
                        "%s:%d: %s" % (rel, lineno, token))
    check("links-resolve", not bad_links, "; ".join(bad_links[:5]))
    check("verbs-exist", not bad_verbs, "; ".join(bad_verbs[:5]))
    check("flags-exist", not bad_flags, "; ".join(bad_flags[:5]))
    check("no-private-refs", not bad_refs, "; ".join(bad_refs[:5]))
    check("no-stale-absence", not stale, "; ".join(stale[:5]))
    for rel in ("docs/support.md", "AGENTS.md"):
        with open(os.path.join(ROOT, rel),
                  encoding="utf-8") as handle:
            found = FLOOR_SENTENCE in normalize(handle.read())
        check("floor-sentence-%s" % slug(rel), found, rel)
    versions = set()
    for rel in ("docs/policy.md", "CHANGELOG.md"):
        with open(os.path.join(ROOT, rel),
                  encoding="utf-8") as handle:
            versions.update(re.findall(r"v\d+\.\d+\.\d+",
                                       handle.read()))
    versions = sorted(versions)
    check("policy-names-versions", len(versions) >= 1,
          "no vX.Y.Z named")
    tags = git_tags()
    if tags is None:
        print("ok policy-tags-resolve "
              "(not an owning checkout; skipped)")
    else:
        missing = [v for v in versions if v not in tags]
        check("policy-tags-resolve", not missing,
              "; ".join(missing))
    help_norm = normalize(dash_help + "\n" + verb_help)
    help_stale = [phrase for phrase in STALE_ABSENCE
                  if phrase in help_norm]
    check("help-no-stale-absence", not help_stale,
          "; ".join(help_stale[:5]))
    for tag, out in (("dash", dash_help), ("verb", verb_help)):
        check("help-%s-activity-row" % tag,
              verb_line(out, "activity") == EXPECTED_ACTIVITY_ROW,
              repr(out[:160]))
        check("help-%s-record-row" % tag,
              verb_line(out, "record") == EXPECTED_RECORD_ROW,
              repr(out[:160]))

    printed, listed = source_codes(), documented_codes()
    check("refusal-codes-documented", printed == listed,
          "not in troubleshooting.md: %s; not in the source: %s"
          % (sorted(printed - listed), sorted(listed - printed)))
    allowed = doctor_codes()
    check("doctor-codes-in-its-schema", listed - allowed == NOT_IN_DOCTOR,
          "not in the schema: %s" % sorted((listed - allowed) ^ NOT_IN_DOCTOR))

    print("docs: %d files checked" % len(docs))
    return 0


def test_the_pages():
    assert not main()
