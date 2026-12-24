#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Docs gate: links resolve, commands exist, text stays public.

Scans README.md, AGENTS.md, the root governance files,
docs/**, and examples/**. Every local link in user-facing
Markdown resolves to a file and, for anchored links, a heading; every documented `memveil <verb>`
names a verb from the usage line in main.rs and every flag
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
import os
import re
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "build", "memveil")

FORBIDDEN = (
    "TODO", "FIXME", "XXX",
)

# Resolved absence claims: each once contradicted the support
# capability table (shipped periodic pool samples, live top,
# lifecycle/copy channels, shared bridge use). They must never
# come back; the table stays the single support contract.
# Matching runs on normalized text (lowercase, collapsed
# whitespace, no backticks) so rewrapping or restyling cannot
# smuggle a stale claim past the gate.
STALE_ABSENCE = (
    "a live summary is still missing",
    "live top is not implemented",
    "start/end samples",
    "only record loads it",
    "replay-only top",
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


EXPECTED_TOP_ROW = ("  top           watch live, or replay a capture"
                    " over time")
EXPECTED_RECORD_ROW = "  record        capture selected guest activity (root for eBPF tracing)"


def verb_line(text, verb):
    for line in text.split("\n"):
        if line.startswith("  %s " % verb):
            return line
    return ""

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
VERB_RE = re.compile(r"memveil\s+([a-z][a-z-]*)")
FLAG_RE = re.compile(r"--[a-z][a-z-]*")
CODE_RE = re.compile(r"```.*?```|`[^`\n]+`", re.S)
BACKTICK_RE = re.compile(r"`([^`\n]+)`")

# Literal copies of the product version: (relative path,
# regex with exactly one version group). The root
# Cargo.toml [package] version is the truth, and every
# pattern must match at least once, so a reworded copy
# fails loudly instead of escaping the gate. Format
# versions (session/event/report/profile/doctor),
# history (CHANGELOG, older %changelog entries, recorded
# captures), and the internal 0.0.0 crate versions are
# separate namespaces and are not copies.

# A version, with the pre-release suffix either spelling. The release
# script takes any suffix; these are the ones in use.
VERSION = r"\d+\.\d+\.\d+(?:[-~](?:dev|pre(?:\.\d+)?|rc\.\d+))?"

# The last published release: what download and install
# text names while the tree is a pre-release. A final
# version in Cargo.toml supersedes it, so every published
# copy must then move to that version.
LAST_PUBLISHED = "0.6.1"

# Copies of the tree's own version.
VERSION_COPIES = (
    ("THIRD-PARTY-NOTICES.md",
     r"# Third-party notices \(memveil (" + VERSION + r")\)"),
    ("docs/build.md",
     r"dist/memveil-(" + VERSION + r")"),
    ("docs/install.md",
     r"dist/memveil-(" + VERSION + r")"),
    ("packaging/rpm/memveil.spec",
     r"dist/memveil-(" + VERSION + r")"),
    # Test and assertion copies: the 0.2.0 bump left
    # these stale while the gate stayed green, so they
    # are pinned here like every other literal copy.
    ("tests/scaffold.rs",
     r"memveil-(" + VERSION + r")\\n"),
    ("tools/test",
     r"memveil-(" + VERSION + r")"),
    ("src/analysis/attempts.rs",
     r"ENGINE_VERSION, \"memveil-(" + VERSION + r")\""),
    ("tests/golden/report-attempts.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-conversion-uncertain.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-copy-before-failure.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-directmap-reconcile.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-escape.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-exposure.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-gen-lineage.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-lifecycle-nested.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-mapping.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-pool-pressure.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-region-union.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-attempts.md",
     r"- engine: memveil-(" + VERSION + r")"),
    ("tests/golden/report-directmap-reconcile.md",
     r"- engine: memveil-(" + VERSION + r")"),
    ("tests/golden/report-escape.md",
     r"- engine: memveil-(" + VERSION + r")"),
    ("tests/golden/report-exposure.md",
     r"- engine: memveil-(" + VERSION + r")"),
    ("tests/golden/report-mapping.md",
     r"- engine: memveil-(" + VERSION + r")"),
    # Dev-bundle version pins: the 0.2.0 bundle rename left
    # these on 0.1.1, so they are pinned like the rest.
    ("tests/vm/guest_lifecycle.py",
     r"BUNDLE_VERSION = \"(" + VERSION + r")\""),
    ("tests/vm/guest_lifecycle.py",
     r"dist/memveil-(" + VERSION + r")\.tar\.gz"),
    ("tests/vm/test_bundle.py",
     r"BUNDLE_VERSION = \"(" + VERSION + r")\""),
    ("tests/vm/test_bundle.py",
     r"memveil-(" + VERSION + r")"),
)

# The tree's version as RPM and DEB carry it: ~SUFFIX.
PACKAGE_COPIES = (
    ("docs/oracles.md",
     r"dist/memveil_(" + VERSION + r")-1_amd64\.deb"),
    ("packaging/rpm/memveil.spec",
     r"^Version:\s+(" + VERSION + r")\s*$"),
)

# Copies naming what people can download today.
PUBLISHED_COPIES = (
    ("README.md",
     r"memveil_(" + VERSION + r")-1_amd64\.deb"),
    ("docs/install.md",
     r"memveil_(" + VERSION + r")-1_amd64\.deb"),
    ("docs/install.md",
     r"# or memveil-(" + VERSION + r")-1\.x86_64\.rpm$"),
    ("docs/install.md",
     r"/releases/download/v(" + VERSION + r")$"),
    ("docs/install.md",
     r"--source-ref refs/tags/v(" + VERSION + r")"),
    ("docs/portable-quickstart.md",
     r"--source-ref refs/tags/v(" + VERSION + r")"),
    ("README.md",
     r"--source-ref refs/tags/v(" + VERSION + r")$"),
    ("docs/install.md",
     r"memveil-(" + VERSION + r")-1\*\.x86_64\.rpm"),
    ("docs/install.md",
     r"# memveil-(" + VERSION + r")-1"),
    ("docs/quickstart.md",
     r"^# .* \((" + VERSION + r")\)$"),
    ("docs/quickstart.md",
     r"tar -xzf memveil-(" + VERSION + r")-linux-x86_64-musl\.tar\.gz"),
    ("docs/quickstart.md",
     r"cd memveil-(" + VERSION + r")-linux-x86_64-musl"),
    ("docs/quickstart.md",
     r"# memveil-(" + VERSION + r"), exit 0"),
    ("docs/support.md",
     r"^# .* \((" + VERSION + r")\)$"),
    ("README.md",
     r"/releases/download/v(" + VERSION + r")$"),
    ("README.md",
     r"file=memveil-(" + VERSION + r")-linux-x86_64-musl$"),
    ("README.md",
     r"`memveil-(" + VERSION + r")-linux-x86_64-musl\.tar\.gz`"),
    ("README.md",
     r"`memveil-(" + VERSION + r")-1\.x86_64\.rpm`"),
    ("docs/portable-quickstart.md",
     r"file=memveil-(" + VERSION + r")-linux-x86_64-musl$"),
    ("docs/portable-quickstart.md",
     r"file=memveil-(" + VERSION + r")-linux-x86_64-musl\.tar\.gz`"),
    ("docs/portable-quickstart.md",
     r"/releases/download/v(" + VERSION + r")$"),
    ("docs/portable-quickstart.md",
     r"^version=(" + VERSION + r")$"),
    ("docs/first-run.md",
     r"^Use the (" + VERSION + r") bundle"),
    ("README.md",
     r"/releases/tag/v(" + VERSION + r")\)"),
    ("docs/support.md",
     r"^(" + VERSION + r") is a full release"),
    ("docs/release-notes.md",
     # Only the newest one: older sections keep their own limits.
     r"\A(?s:.*?)^### Known limits of (" + VERSION + r")$"),
)

# TOML copies of the product version: (relative path,
# dotted key path into the parsed document).
VERSION_TOML = (
    ("crates/release-entry/Cargo.toml",
     ("package", "version")),
    ("crates/remap-flags/Cargo.toml",
     ("package", "version")),
    ("Cargo.toml",
     ("dev-dependencies", "memveil-release-entry", "version")),
    ("Cargo.toml",
     ("dev-dependencies", "memveil-remap-flags", "version")),
    ("Cargo.toml",
     ("build-dependencies", "memveil-remap-flags", "version")),
)

# Cargo.lock [[package]] entries tracking the product
# version (the 0.0.0 workspace members are not copies).
VERSION_LOCK_CRATES = (
    "memveil", "memveil-release-entry", "memveil-remap-flags",
)


# Where the source makes a refusal code: a family prefix, a code
# field, a named reason constant, or the code argument of the two
# refusal helpers. Not seen: a new code outside the families that
# reaches the user another way, such as through a variable, another
# function, or a constant whose name has another ending.
CODE_PATTERNS = (
    r'"((?:btf|hook|layout|signature|ftrace|tracefs|load|lockdown)'
    r'-[a-z]+(?:-[a-z]+)*|no-bpf-[a-z]+|memcg-headroom'
    r'|verifier-rejected|object-missing)"',
    r'(?:refusal_code|reason_code|code)\s*[:=]\s*"([a-z_-]+)"',
    r'const [A-Z_]+(?:NOT_ADMITTED|NOT_BOUND|NOT_USABLE|FAILED|REFUSED): '
    r'&str =\s*"([a-z]+(?:_[a-z]+)+)"',
    # The reason may hold commas and semicolons inside its strings.
    r'\b(?:refuse_scan_code|live_refuse_code)\('
    r'(?:"(?:[^"\\]|\\.)*"|[^";])*?,\s*"([a-z_-]+)",?\s*\)',
)
# Matches that are never printed as a refusal: an option, a status and a
# test value.
UNUSED_CODES = {"load-check", "available", "no-hook"}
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


def version_forms():
    """Every version that RELEASING.md names fits VERSION."""
    with open(os.path.join(ROOT, "RELEASING.md"), encoding="utf-8") as handle:
        named = set(re.findall(r"\b\d+\.\d+\.\d+-[0-9A-Za-z.]*[0-9A-Za-z]",
                               handle.read()))
    return sorted(v for v in named if not re.fullmatch(VERSION, v)) \
        if named else ["RELEASING.md names no pre-release"]


def release_heads(rel, title, draft, truth, published):
    """Error strings for the newest headings of one history page.

    A pre-release tree may open with one draft section, named
    exactly as given. The next heading, or the first one in a
    final tree, is the published version.
    """
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        text = handle.read()
    if not re.match(r"(?:<!--.*-->\n)?# %s\n\n## " % title, text):
        return ["%s: no section right after its title" % rel]
    heads = re.findall(r"^## (.*)$", text, re.MULTILINE)
    if "-" in truth and heads[0] == draft:
        heads = heads[1:]
    found = re.match("(" + VERSION + r")(?: - .*)?$",
                     heads[0] if heads else "")
    if found is None or found.group(1) != published:
        return ["%s: newest release is %r, want %s"
                % (rel, heads[0] if heads else "", published)]
    return []


def version_copies():
    """Error strings for version copies != the Cargo truth.

    Needs no built binary: pure file reads, so it runs
    before the help-text checks below.
    """
    errors = []
    with open(os.path.join(ROOT, "Cargo.toml"), "rb") as handle:
        truth = tomllib.load(handle)["package"]["version"]
    if not re.fullmatch(VERSION, truth or "") or "~" in truth:
        return ["Cargo.toml [package] version %r is not X.Y.Z"
                " or X.Y.Z-SUFFIX" % (truth,)]
    package = truth.replace("-", "~", 1)
    published = LAST_PUBLISHED if "-" in truth else truth
    for rel, keys in VERSION_TOML:
        with open(os.path.join(ROOT, rel), "rb") as handle:
            found = tomllib.load(handle)
        for key in keys:
            found = found.get(key) \
                if isinstance(found, dict) else None
        if found != truth:
            errors.append("%s %s is %r, want %s"
                          % (rel, ".".join(keys), found, truth))
    with open(os.path.join(ROOT, "Cargo.lock"), "rb") as handle:
        lock = tomllib.load(handle)
    locked = {}
    for entry in lock.get("package", []):
        if isinstance(entry, dict):
            locked[entry.get("name")] = entry.get("version")
    for name in VERSION_LOCK_CRATES:
        if locked.get(name) != truth:
            errors.append("Cargo.lock %s is %r, want %s"
                          % (name, locked.get(name), truth))
    for copies, want in ((VERSION_COPIES, truth),
                         (PACKAGE_COPIES, package),
                         (PUBLISHED_COPIES, published)):
        for rel, pattern in copies:
            with open(os.path.join(ROOT, rel),
                      encoding="utf-8") as handle:
                found = re.findall(pattern, handle.read(),
                                   re.MULTILINE)
            if not found:
                errors.append("%s: no match for %r"
                              % (rel, pattern))
            for match in found:
                if match != want:
                    errors.append("%s: copy %r, want %s"
                                  % (rel, match, want))
    draft = truth.partition("-")[0] + " (in development)"
    errors += release_heads("docs/release-notes.md",
                            "MemVeil release notes", draft,
                            truth, published)
    errors += release_heads("CHANGELOG.md", "Changelog",
                            "Unreleased", truth, published)
    # The spec changelog is newest-first: only its head
    # entry tracks the product version; older entries are
    # history and stay frozen.
    with open(os.path.join(ROOT, "packaging", "rpm",
                           "memveil.spec"),
              encoding="utf-8") as handle:
        _head, _sep, tail = handle.read().partition(
            "%changelog")
    match = re.search(r"^\* .* - (" + VERSION + r")-1\s*$",
                      tail, re.MULTILINE)
    if match is None:
        errors.append("memveil.spec: no %changelog head entry")
    elif match.group(1) != package:
        errors.append("memveil.spec %%changelog head is %s, "
                      "want %s" % (match.group(1), package))
    return errors


def doc_files():
    found = [os.path.join(ROOT, "README.md"),
             os.path.join(ROOT, "AGENTS.md"),
             os.path.join(ROOT, "SECURITY.md"),
             os.path.join(ROOT, "CONTRIBUTING.md"),
             os.path.join(ROOT, "RELEASING.md"),
             os.path.join(ROOT, "CHANGELOG.md")]
    found += sorted(glob.glob(os.path.join(ROOT, "docs", "**", "*.md"),
                              recursive=True))
    found += sorted(glob.glob(os.path.join(ROOT, "examples", "**",
                                           "*.md"), recursive=True))
    return found


def slug(text):
    text = text.strip().lower()
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return text.replace(" ", "-")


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


def headings_of(path):
    slugs = set()
    for line in open(path, encoding="utf-8"):
        match = re.match(r"#{1,6}\s+(.*)", line)
        if match:
            title = re.sub(r"`([^`]*)`", r"\1", match.group(1))
            slugs.add(slug(title))
    return slugs


def dead_links(path, root):
    """The local links of one Markdown file that lead nowhere."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    rel = os.path.relpath(path, root)
    dead = []
    for target in LINK_RE.findall(text):
        if re.match(r"(https?://|mailto:)", target):
            continue
        file_part, _, anchor = target.partition("#")
        resolved = path if not file_part else os.path.normpath(
            os.path.join(os.path.dirname(path), file_part))
        if not os.path.isfile(resolved):
            dead.append("%s -> %s" % (rel, target))
        elif anchor and anchor not in headings_of(resolved):
            dead.append("%s -> %s (no heading)" % (rel, target))
    return dead


def main():
    docs = doc_files()
    check("docs-present", len(docs) >= 8, "%d docs" % len(docs))

    usage_src = open(os.path.join(
        ROOT, "src", "main.rs")).read()
    match = re.search(r"usage: memveil <([^>]+)>", usage_src)
    check("verbs-from-source", bool(match))
    verbs = set(match.group(1).split("|"))
    check("verbs-known", verbs == {
        "shared", "record", "report", "compare", "activity", "top", "doctor",
        "profile", "help", "version"},
        " ".join(sorted(verbs)))

    odd = version_forms()
    check("version-forms", not odd, "; ".join(odd))
    copy_errors = version_copies()
    check("version-copies", not copy_errors,
          "; ".join(copy_errors[:5]))

    if not os.path.isfile(BIN):
        print("FAIL docs: missing %s (run cargo build --release first)" % BIN)
        sys.exit(1)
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
            prefix = "/usr/share/memveil/docs/"
            if span.startswith(prefix):
                suffix = span[len(prefix):]
                source = suffix if suffix.startswith("examples/") else \
                    os.path.join("docs", suffix)
                targets = [os.path.join(ROOT, source)]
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
        check("help-%s-top-row" % tag,
              verb_line(out, "top") == EXPECTED_TOP_ROW,
              repr(out[:160]))
        check("help-%s-record-row" % tag,
              verb_line(out, "record") == EXPECTED_RECORD_ROW,
              repr(out[:160]))

    printed, listed = source_codes(), documented_codes()
    check("refusal-codes-documented", printed == listed,
          "not in troubleshooting.md: %s; not in the source: %s"
          % (sorted(printed - listed), sorted(listed - printed)))

    print("docs: %d files checked" % len(docs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
