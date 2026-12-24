# SPDX-License-Identifier: GPL-3.0-or-later
"""Every place that names the product version, and the check that they agree.

tests/docs/test_docs.py runs the check; tools/set-version writes the places.
"""

import os
import re
import tomllib

ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))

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
    ("src/analysis/attempts.rs",
     r"ENGINE_VERSION, \"memveil-(" + VERSION + r")\""),
    ("tests/golden/report-attempts.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-copy-before-failure.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-directmap-reconcile.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-escape.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-exposure.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-lifecycle-nested.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-mapping.txt",
     r"engine memveil-(" + VERSION + r")\)"),
    ("tests/golden/report-pool-pressure.txt",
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
)

# The tree's version as RPM and DEB carry it: ~SUFFIX.
PACKAGE_COPIES = (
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
     r"^`memveil-(" + VERSION + r")-1\.x86_64\.rpm`:$"),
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
     ("dev-dependencies", "memveil", "version")),
    ("crates/package-tests/Cargo.toml",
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
