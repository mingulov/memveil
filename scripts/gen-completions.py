#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Render static memveil shell completions from frozen sets.

The FROZEN_* sets below are the completion source. They are
pinned a second time, as independent literals, in the
generator test suite, which also proves them against the
live --help texts: a new verb, flag, or --format value fails
naming the exact token until the generator AND the test pins
are updated together. The -h alias is completed everywhere
--help is; it appears in no --help text, so a live -h guard
in the test pins (not the text comparisons) binds it.

Usage: scripts/gen-completions.py --out DIR
  --out DIR   directory receiving `memveil` (bash) and
              `_memveil` (zsh)

Deterministic: same bytes on every run. `--flag=value` needs
no handling: the parser only accepts space-separated values.

Deliberate deviation from the retired Mojo-authored generator:
bash per-verb variables sanitize hyphens to underscores in the
stem (`bind-profile` becomes `_memveil_flags_bind_profile`).
The old Mojo output emitted the hyphenated stem verbatim, which
is not a valid bash identifier: sourcing it prints
`command not found` and the verb's flags never complete.
Completions are generated UX, not wire format, so byte-parity
with the old output is not required; the completed tokens stay
identical.
"""

import os
import sys

FROZEN_VERBS = ("shared", "record", "report", "compare", "profile", "activity",
                "top", "doctor", "qualify", "bind-profile", "help", "version")
FROZEN_TOP_FLAGS = ("--help", "--version", "-h")
FROZEN_FLAGS = {
    "shared": ("--after", "--duration", "--format", "--help", "--output",
               "--since", "--strict", "-h"),
    "record": ("--bridge", "--capability", "--cp-object",
               "--device", "--duration", "--exercise-sev-guest", "--help", "--host-object",
               "--host-profile", "--journal-callers",
               "--journal-object", "--journal-profile", "--lc-object",
               "--max-events-bytes", "--object", "--observe-after-ms", "--output",
               "--profile", "--profiles-dir", "--strict", "-h"),
    "report": ("--allow-partial", "--assessment", "--format", "--help",
               "--long-lived-after", "--max-events-bytes",
               "--max-line-bytes", "--max-session-bytes",
               "--policy", "--require-channels", "--since", "--source",
               "--source-profile", "--strict", "-h"),
    "compare": ("--explain", "--format", "--help", "--left-epoch", "--left-role",
                "--left-workload", "--metric", "--right-epoch",
                "--right-role", "--right-workload", "--show-samples", "-h"),
    "profile": ("--completed-bytes", "--context", "--deadline", "--epoch", "--expect", "--format", "--help", "--input-class", "--metric", "--output", "--strict", "--vary", "--workload", "-h"),
    "activity": ("--allow-partial", "--bins", "--format", "--help",
                 "--pool-windows", "-h"),
    "top": ("--allow-partial", "--bridge", "--capability",
            "--compact", "--compare-at", "--cp-object", "--device",
            "--duration", "--full", "--help", "--host-object",
            "--host-profile", "--interval", "--journal-callers",
            "--journal-object", "--journal-profile",
            "--lc-object", "--long-lived-after",
            "--max-events-bytes", "--max-line-bytes",
            "--max-session-bytes", "--no-wait", "--object", "--output",
            "--profile", "--profiles-dir", "--refresh-range", "--strict", "-h"),
    "doctor": ("--bridge", "--capability", "--cp-object",
               "--help", "--host-object", "--host-profile",
               "--journal-callers", "--journal-object",
               "--json", "--lc-object", "--load-check",
               "--object", "--profile", "--profiles-dir", "-h"),
    "qualify": ("--bridge", "--capability", "--cp-object",
                "--help", "--journal-callers", "--journal-object",
                "--lc-object", "--object",
                "--output", "--profile", "--profiles-dir", "-h"),
    "bind-profile": ("--capability", "--cp-object", "--help",
                     "--lc-object", "--object", "--output",
                     "--profile", "--profile-id", "--profiles-dir",
                     "-h"),
}
FROZEN_FORMAT_VALUES = {
    "shared": ("text", "json"),
    "report": ("text", "json", "markdown", "conversion-timing", "virtio-hook-mix", "source-quality"),
    "compare": ("text", "json"),
    "profile": ("text", "json"),
    "activity": ("text", "json"),
}
FROZEN_NOVALUE_FLAGS = ("--assessment", "--explain", "--help", "--allow-partial", "--compact", "--full",
                          "--json", "--load-check", "--strict",
                          "--journal-callers", "--exercise-sev-guest", "--show-samples",
                          "--no-wait", "--pool-windows", "-h")

# One-line zsh descriptions; flag presence (not these words)
# is what the drift guard pins.
_ZSH_DESC = {
    "-h": "show help",
    "--after": "seconds to record after the command ended",
    "--assessment": "summarize the guest evidence and remaining questions",
    "--allow-partial": "drop a truncated final record",
    "--bins": "number of equal time bins",
    "--bridge": "explicit bridge path",
    "--capability": "extra channel ids",
    "--compact": "short verdict headlines",
    "--completed-bytes": "caller-declared completed logical bytes",
    "--context": "caller-declared experiment context KEY=ID (repeatable)",
    "--compare-at": "compare file order and event time at this replay cut",
    "--cp-object": "copy channel object",
    "--deadline": "temporary-region cleanup deadline",
    "--device": "device rows to show",
    "--expect": "scoped cleanup expectation",
    "--duration": "capture seconds",
    "--epoch": "caller-asserted epoch",
    "--explain": "explain comparison and next checks",
    "--exercise-sev-guest": "check the journal hooks by reloading sev-guest",
    "--format": "output format",
    "--full": "full report per refresh",
    "--help": "show help",
    "--host-object": "host channel object",
    "--host-profile": "host leg profile",
    "--input-class": "caller-declared input class",
    "--interval": "refresh interval",
    "--journal-callers": "journal caller labels",
    "--journal-object": "journal channel object",
    "--journal-profile": "journal leg profile",
    "--json": "print the JSON report",
    "--lc-object": "lifecycle channel object",
    "--left-epoch": "left epoch",
    "--left-role": "left logical role",
    "--left-workload": "left workload id",
    "--load-check": "load objects without attaching",
    "--long-lived-after": "long-lived finding age",
    "--max-events-bytes": "total work cap",
    "--max-line-bytes": "per-record cap",
    "--max-session-bytes": "session file cap",
    "--metric": "metric id to compare",
    "--no-wait": "skip replay refresh waits",
    "--object": "attempt channel object",
    "--observe-after-ms": "requested observation time after the workload receipt",
    "--output": "capture directory",
    "--policy": "authored policy file",
    "--pool-windows": "include retained pool sample windows",
    "--profile": "profile id or path",
    "--profile-id": "minted profile id",
    "--profiles-dir": "profiles directory",
    "--refresh-range": "capture-relative replay refresh range",
    "--right-epoch": "right epoch",
    "--right-role": "right logical role",
    "--right-workload": "right workload id",
    "--show-samples": "include independently retained sample counts",
    "--since": "earlier capture directory",
    "--source": "exact source id for source-quality",
    "--source-profile": "exact source profile id for source-quality",
    "--require-channels": "required source-quality channels",
    "--strict": "exit 4 unless complete",
    "--vary": "caller-declared changed factor",
    "--workload": "caller-asserted workload name",
}


def fail(message):
    print("gen-completions: %s" % message, file=sys.stderr)
    sys.exit(1)


def render_bash():
    lines = [
        "# bash completion for memveil "
        "(generated by scripts/gen-completions.py; do not edit).",
        '_memveil_verbs="%s"' % " ".join(FROZEN_VERBS),
        '_memveil_top_flags="%s"' % " ".join(FROZEN_TOP_FLAGS),
    ]
    for verb in sorted(FROZEN_FLAGS):
        lines.append('_memveil_flags_%s="%s"' % (
            verb.replace("-", "_"), " ".join(FROZEN_FLAGS[verb])))
    for verb in sorted(FROZEN_FORMAT_VALUES):
        lines.append('_memveil_formats_%s="%s"' % (
            verb, " ".join(FROZEN_FORMAT_VALUES[verb])))
    lines.extend([
        "_memveil() {",
        "    local cur verb prev flags formats",
        "    COMPREPLY=()",
        '    cur="${COMP_WORDS[COMP_CWORD]:-}"',
        '    if [ "${COMP_CWORD}" -eq 1 ]; then',
        '        if [[ "$cur" == -* ]]; then',
        "            COMPREPLY=( $(compgen -W "
        '"$_memveil_top_flags" -- "$cur") )',
        "        else",
        "            COMPREPLY=( $(compgen -W "
        '"$_memveil_verbs" -- "$cur") )',
        "        fi",
        "        return 0",
        "    fi",
        '    verb="${COMP_WORDS[1]:-}"',
        '    case "$verb" in',
    ])
    for verb in sorted(FROZEN_FLAGS):
        formats = ('; formats="$_memveil_formats_%s"' % verb
                   if verb in FROZEN_FORMAT_VALUES else "")
        lines.append('        %s) flags="$_memveil_flags_%s"%s ;;'
                     % (verb, verb.replace("-", "_"), formats))
    lines.extend([
        "        *) return 0 ;;",
        "    esac",
        '    if [[ "$cur" == -* ]]; then',
        "        COMPREPLY=( $(compgen -W "
        '"$flags" -- "$cur") )',
        "        return 0",
        "    fi",
        '    prev="${COMP_WORDS[COMP_CWORD-1]:-}"',
        '    if [ "$prev" = "--format" ] && [ -n "${formats:-}" ]; then',
        "        COMPREPLY=( $(compgen -W "
        '"$formats" -- "$cur") )',
        "        return 0",
        "    fi",
        "    return 0",
        "}",
        "complete -F _memveil -o default memveil",
        "",
    ])
    return "\n".join(lines)


def _zsh_opt(verb, flag):
    desc = _ZSH_DESC[flag]
    if flag == "--format":
        # Two colons: _arguments reads `opt[descr]:name:action`,
        # so the enum must sit in the action slot. A single
        # colon parks the values in the message and completes
        # nothing.
        return "'--format[%s]:format:(%s)'" % (
            desc, " ".join(FROZEN_FORMAT_VALUES[verb]))
    if flag in FROZEN_NOVALUE_FLAGS:
        return "'%s[%s]'" % (flag, desc)
    return "'%s[%s]:value:_files'" % (flag, desc)


def render_zsh():
    lines = [
        "#compdef memveil",
        "# zsh completion for memveil "
        "(generated by scripts/gen-completions.py; do not edit).",
        "_memveil() {",
        "    local -a verbs",
        "    verbs=(%s)" % " ".join(FROZEN_VERBS),
        "    if (( CURRENT == 2 )); then",
        "        _describe -t verbs 'memveil verb' verbs",
        "        _arguments -s -S '--help[top-level help]' "
        "'--version[engine version]' '-h[top-level help]'",
        "        return",
        "    fi",
        '    case "$words[2]" in',
    ]
    for verb in sorted(FROZEN_FLAGS):
        lines.append("        %s)" % verb)
        lines.append("            _arguments -s -S \\")
        opts = [_zsh_opt(verb, flag)
                for flag in FROZEN_FLAGS[verb]]
        opts.append("'*::file:_files'")
        for opt in opts[:-1]:
            lines.append("                %s \\" % opt)
        lines.append("                %s" % opts[-1])
        lines.append("            ;;")
    lines.extend([
        "        help|version) ;;",
        "        *) _message 'unknown verb' ;;",
        "    esac",
        "}",
        '_memveil "$@"',
        "",
    ])
    return "\n".join(lines)


def main(argv):
    out_dir = None
    args = list(argv)
    while args:
        opt = args.pop(0)
        if opt in ("--help", "-h"):
            print(__doc__)
            return 0
        if opt == "--out" and args:
            out_dir = args.pop(0)
            continue
        fail("unknown option: %s" % opt)
    if not out_dir:
        fail("--out DIR is required")
    for verb in sorted(FROZEN_FLAGS):
        for flag in FROZEN_FLAGS[verb]:
            if flag not in _ZSH_DESC:
                fail("no zsh description for %s %s" % (verb, flag))
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "memveil"), "w") as handle:
        handle.write(render_bash())
    with open(os.path.join(out_dir, "_memveil"), "w") as handle:
        handle.write(render_zsh())
    print("gen-completions: bash+zsh -> %s" % out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
