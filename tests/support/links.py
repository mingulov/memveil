# SPDX-License-Identifier: GPL-3.0-or-later
"""The links of a Markdown page. Needs no built program."""
import os
import re

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
# How a page of a package names a file that is only in the repository.
HERE = "https://github.com/mingulov/memveil/blob/main/"


def slug(text):
    text = text.strip().lower()
    text = re.sub(r"[^a-z0-9 _-]", "", text)
    return text.replace(" ", "-")


def headings_of(path):
    slugs = set()
    for line in open(path, encoding="utf-8"):
        match = re.match(r"#{1,6}\s+(.*)", line)
        if match:
            title = re.sub(r"`([^`]*)`", r"\1", match.group(1))
            slugs.add(slug(title))
    return slugs


def for_users(path, root):
    """Whether the packages have this page: they have no docs/dev."""
    rel = os.path.relpath(path, root)
    return rel.startswith(("docs/", "examples/", "schemas/")) \
        and not rel.startswith("docs/dev/")


def repository_links(path, root):
    """Links of one page that work in the repository and not on the web or in
    a package: a page of a package to a file that no package has, and a web
    address of this repository without its file or heading."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    rel = os.path.relpath(path, root)
    bad = []
    for target in LINK_RE.findall(text):
        file_part, _, anchor = target.partition("#")
        if target.startswith(HERE):
            want = os.path.join(root, file_part[len(HERE):])
            if not os.path.isfile(want) or \
                    anchor and anchor not in headings_of(want):
                bad.append("%s -> %s" % (rel, target))
        elif file_part and "://" not in target and for_users(path, root):
            want = os.path.normpath(
                os.path.join(os.path.dirname(path), file_part))
            if not for_users(want, root):
                bad.append("%s -> %s (not in the packages)" % (rel, target))
    return bad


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
