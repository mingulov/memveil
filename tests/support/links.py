# SPDX-License-Identifier: GPL-3.0-or-later
"""The links of a Markdown page. Needs no built program."""
import os
import re

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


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
