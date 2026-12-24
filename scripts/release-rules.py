#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The release rules the workflow applies, as testable commands.

    release-rules.py check-assets VERSION DIR
        DIR holds exactly the six release files, with or without
        their attestation, and SHA256SUMS names the other five with
        their real hashes.
    release-rules.py prerelease TAG
        Print true for vX.Y.Z-SUFFIX and false for vX.Y.Z.
    release-rules.py program-hash [PROGRAM]
        Read a tag message on stdin and print the hash in its one
        "program-sha256: HEX" line. With PROGRAM, also refuse
        unless that file has this hash.
    release-rules.py notes TAG REPOSITORY FILE
        Print this version's section of FILE for the release page,
        with links that work outside the repository. A pre-release
        without a section of its own gets the one of its version.

Exit 0 when the rule holds, 1 with the reason when it does not.
"""

import hashlib
import os
import posixpath
import re
import sys

TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?")
HASH_LINE = re.compile(r"program-sha256: ([0-9a-f]{64})")
LINK = re.compile(r"\]\((?![a-z][a-z0-9+.-]*:)([^)\s]+)")
ATTESTATION = "memveil.attestation.json"
SUMS_LINE = re.compile(r"([0-9a-f]{64})  ([^/\s]+)")


def refuse(reason):
    raise SystemExit("release-rules: " + reason)


def sha256(path):
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def asset_patterns(version):
    """One pattern per release file.

    GitHub turns "~" in a file name into ".", so the packages
    carry a pre-release version with "." in their file names.
    """
    static = re.escape("memveil-%s-linux-x86_64-musl" % version)
    package = re.escape(version.replace("-", ".", 1))
    return (static, static + r"\.tar\.gz",
            "memveil_" + package + r"-1_amd64\.deb",
            "memveil-" + package + r"-1\.x86_64\.rpm",
            r"memveil\.spdx\.json", "SHA256SUMS")


def check_assets(version, directory):
    names = sorted(os.listdir(directory))
    left = list(names)
    for pattern in asset_patterns(version):
        found = [name for name in left if re.fullmatch(pattern, name)]
        if len(found) != 1:
            refuse("want one file like %s, found %d" % (pattern, len(found)))
        path = os.path.join(directory, found[0])
        if os.path.islink(path) or not os.path.isfile(path):
            refuse("not a regular file: " + found[0])
        left.remove(found[0])
    if ATTESTATION in left:
        left.remove(ATTESTATION)
        names.remove(ATTESTATION)
    if left:
        refuse("not a release file: " + ", ".join(left))
    listed = {}
    with open(os.path.join(directory, "SHA256SUMS"), encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            match = SUMS_LINE.fullmatch(line)
            if match is None or match.group(2) in listed:
                refuse("bad SHA256SUMS line: %r" % line)
            listed[match.group(2)] = match.group(1)
    names.remove("SHA256SUMS")
    if sorted(listed) != names:
        refuse("SHA256SUMS does not name exactly the other five files")
    for name in names:
        if sha256(os.path.join(directory, name)) != listed[name]:
            refuse("SHA256SUMS differs for " + name)


def prerelease(tag):
    match = TAG.fullmatch(tag)
    if match is None:
        refuse("not a version tag: %r" % tag)
    return match.group(1) is not None


def program_hash(message):
    """The hash of the one program a tag message names."""
    lines = [line for line in message.splitlines() if "program-sha256" in line]
    if len(lines) != 1:
        refuse("want one program-sha256 line in the tag message, found %d"
               % len(lines))
    match = HASH_LINE.fullmatch(lines[0])
    if match is None:
        refuse("bad program-sha256 line in the tag message")
    return match.group(1)


def notes(tag, repository, text):
    """One version's notes, each relative link made absolute."""
    prerelease(tag)
    version = tag[1:]
    for name in (version, version.split("-")[0]):
        found = re.findall(r"^## %s(?: [^\n]*)?\n(.*?)(?=^## |\Z)" % re.escape(name),
                           text, re.M | re.S)
        if len(found) > 1:
            refuse("more than one section for " + name)
        if found and found[0].strip():
            break
    else:
        refuse("no release notes for " + version)

    def absolute(match):
        path, mark, anchor = match.group(1).partition("#")
        path = posixpath.normpath("docs/" + (path or "release-notes.md"))
        if path.startswith("../"):
            refuse("link leaves the repository: " + match.group(1))
        return "](https://github.com/%s/blob/%s/%s" % (
            repository, tag, path + mark + anchor)

    return LINK.sub(absolute, found[0]).strip()


def main(argv):
    command, args = (argv[0] if argv else ""), argv[1:]
    if command == "check-assets" and len(args) == 2:
        check_assets(*args)
    elif command == "prerelease" and len(args) == 1:
        print("true" if prerelease(args[0]) else "false")
    elif command == "program-hash" and len(args) <= 1:
        named = program_hash(sys.stdin.read())
        if args and sha256(args[0]) != named:
            refuse("the built program differs from the one the tag names")
        print(named)
    elif command == "notes" and len(args) == 3:
        with open(args[2], encoding="utf-8") as handle:
            print(notes(args[0], args[1], handle.read()))
    else:
        refuse("unknown command; see the docstring")


if __name__ == "__main__":
    main(sys.argv[1:])
