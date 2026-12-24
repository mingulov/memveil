#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Provenance gate: licenses, pins, versions, and packager inputs.

Every first-party source file carries an SPDX identifier from a
known set with its license text staged; Cargo pins the exact
toolchain and dependency closure; the engine, spec, and
toolchain versions agree; and every static input the Rust
build and packagers need from this tree exists. Each schema
family ships its current contract plus any retained
(superseded but still shipped) versions pinned below. Exits
nonzero on the first failure. Standard library only.
`test_provenance.py --selftest` exercises the schema-file rule.

The file inventory comes from Git only when this source root
owns its Git top level; a standalone source archive (outside
any repository, or nested under an unrelated one) enumerates
the complete validated tree inventory instead, so a foreign
parent's ignore rules can never shrink the checked set.
`test_provenance.py --list-files` prints the enumerated set.
Both Git calls run with repository, index, and
configuration overrides removed from the environment,
so foreign GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE,
or GIT_CONFIG_* values can neither spoof ownership
nor shrink the enumerated file set.
"""

import glob
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))

sys.path.insert(0, os.path.join(ROOT, "tools"))
import source_inventory  # noqa: E402

KNOWN_IDS = {
    "GPL-3.0-or-later": "LICENSE",
    "GPL-2.0-only": "LICENSES/GPL-2.0-only.txt",
    "GPL-2.0-or-later": "LICENSES/GPL-2.0-or-later.txt",
}

CODE_SUFFIXES = (
    ".rs", ".c", ".h", ".py", ".sh", ".md", ".yml", ".yaml",
)
CODE_BASENAMES = ("Makefile", "CMakeLists.txt", "Dockerfile")
SKIP_DIRS = ("build", "dist", "target", ".pixi", "__pycache__",
             ".pytest_cache", ".git", ".mypy_cache")

HEX64 = re.compile(r"^[0-9a-f]{64}$")

STATIC_INPUTS = [
    "LICENSE",
    "LICENSES/GPL-2.0.txt",
    "LICENSES/GPL-2.0-only.txt", "LICENSES/GPL-2.0-or-later.txt",
    "docs/quickstart.md", "docs/support.md", "docs/privacy.md",
    "examples/real-capture/events.ndjson",
    "examples/real-capture/session.json",
    "examples/lifecycle-copy/events.ndjson",
    "examples/lifecycle-copy/session.json",
    "profiles/manifest.txt",
    "Cargo.toml", "Cargo.lock",
    "deny.toml",
    "build.rs", "src/lib.rs", "src/main.rs",
    "crates/ebpf/Cargo.toml", "crates/ebpf/Cargo.lock",
    "crates/ebpf/rust-toolchain.toml",
    "crates/ebpf/deny.toml",
    "crates/ebpf-common/Cargo.toml",
    "packaging/deb/control.in",
    "packaging/deb/copyright",
    "packaging/deb/lintian-overrides",
    "packaging/rpm/memveil.spec",
    "packaging/GPL-3.0.txt",
    "packaging/RUNTIME.LIBRARY.EXCEPTION",
    "rust-toolchain.toml", "mise.toml",
]


def check(name, cond, detail=""):
    if not cond:
        print("FAIL %s %s" % (name, detail))
        sys.exit(1)
    print("ok %s" % name)


def git_env():
    """Environment for Git calls: repository, index, and
    configuration overrides removed, so neither the
    ownership comparison nor the file set can be
    relocated or shrunk from the environment."""
    return {key: value for key, value in os.environ.items()
            if not key.startswith("GIT_")}


def owns_git_root(path):
    """True when path is its own canonical Git top level.

    A source archive nested under an unrelated repository must
    never inherit that parent's identity or ignore rules.
    """
    try:
        proc = subprocess.run(
            ["git", "-C", path, "rev-parse", "--show-toplevel"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=git_env())
    except FileNotFoundError:
        return False
    return (proc.returncode == 0 and bool(proc.stdout.strip())
            and os.path.realpath(proc.stdout.strip())
            == os.path.realpath(path))


def tracked_files():
    proc = subprocess.run(
        ["git", "ls-files", "-c", "-o", "--exclude-standard", "-z"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=git_env())
    if proc.returncode != 0:
        print("FAIL provenance: git ls-files failed")
        sys.exit(1)
    return [rel for rel in
            proc.stdout.decode("utf-8", "surrogateescape").split("\0")
            if rel]


def archive_files():
    """Complete file set from the explicit tree inventory."""
    try:
        inventory = source_inventory.take_tree_inventory(ROOT)
    except OSError as exc:
        print("FAIL provenance: tree inventory failed: %s" % exc)
        sys.exit(1)
    return sorted(entry["path"]
                  for entry in inventory.get("files", [])
                  if entry.get("kind") in ("file", "symlink"))


def enumerated_files():
    """(files, mode): Git only for an owning checkout."""
    if owns_git_root(ROOT):
        return tracked_files(), "git"
    return archive_files(), "archive"


def is_code(rel):
    parts = rel.split("/")
    if any(part in SKIP_DIRS for part in parts[:-1]):
        return False
    # Generated expected outputs: byte-compared against binary
    # stdout by the reports suite, so a header would break them.
    # They inherit the repository default license (LICENSE).
    if parts[0] == "tests" and len(parts) > 1 and parts[1] == "golden":
        return False
    base = parts[-1]
    if parts[0] == "tools":
        return True
    if base in CODE_BASENAMES or base.startswith("Dockerfile"):
        return True
    return base.endswith(CODE_SUFFIXES)


def spdx_of(path):
    with open(path, "rb") as handle:
        head = handle.read(4096).decode("utf-8", "replace")
    match = re.search(r"SPDX-License-Identifier:\s*([^\n]+)", head)
    if not match:
        return None
    found = match.group(1).strip()
    for tail in ("*/", "-->"):
        if found.endswith(tail):
            found = found[:-len(tail)].strip()
    return found


# Schema families: filename prefix, current-version lock key,
# retained-versions lock key. The session family uses the bare
# schema_version key. A family without a retained key ships only
# its current contract.
SCHEMA_FAMILIES = (
    ("event-v", "event_schema_version", "event_retained_versions"),
    ("profile-v", "profile_schema_version",
     "profile_retained_versions"),
    ("doctor-v", "doctor_schema_version",
     "doctor_retained_versions"),
    ("report-v", "report_schema_version",
     "report_retained_versions"),
    ("session-v", "schema_version", "schema_retained_versions"),
    ("policy-v", "policy_schema_version",
     "policy_retained_versions"),
)

# Shipped schema pins (cutover: carried verbatim from the retired
# toolchain lock's product contracts; product, schema, and
# toolchain versions stay independent by policy, not by format).
# Reserved schema versions: files may ship for contract review and
# offline validation while current readers still refuse them. A reserved
# pin without its file, or a file matching no current/retained/reserved
# pin, fails exactly like any other schema drift.
RESERVED_SCHEMAS = {
    "confidential-guest-manifest": ["1"],
    "confidential-range-manifest": ["1"],
}

# The journal line: readers accept it, and record produces it on guests
# that pass the checks on the running kernel. The runtime pin below
# (journal-02-readable-*) proves the acceptance; without it the
# inventory alone cannot tell readable from reserved.
READABLE_SCHEMAS = {
    "session": ["0.2.0"],
    "event": ["0.2.0"],
}

# The CLI emits different report contracts depending on capture scope:
# ordinary, journal-only, or policy without exposure observations.
# New exposure observations use the current 0.4.0 contract.
CONDITIONAL_REPORT_SCHEMAS = {"report": ["0.1.4", "0.2.0", "0.3.0"]}

# Current pins the newest emitted version; retained pins every other
# accepted version, including 0.1.7 and 0.1.2, the ordinary format.
# The readable 0.2.0 journal line is pinned separately below.
SCHEMA_CONTRACTS = {
    "schema_version": "0.3.4",
    "event_schema_version": "0.3.0",
    "event_retained_versions": ["0.1.2"],
    "profile_schema_version": "0.1.3",
    "profile_retained_versions": [],
    "doctor_schema_version": "0.1.1",
    "doctor_retained_versions": [],
    "report_schema_version": "0.4.0",
    "report_retained_versions": [],
    "schema_retained_versions": ["0.3.3", "0.3.2", "0.1.7"],
    "policy_schema_version": "0.3.0",
    "policy_retained_versions": ["0.2.0"],
}


def schema_file_status(basenames, contracts):
    """(bad, missing, inconsistent) for schema files against the pins.

    bad: files matching no pinned (current, retained, reserved
    or readable/conditionally emitted) version for their own family, including unknown
    families. missing: pinned current, retained, reserved or
    readable/conditionally emitted versions with no file. inconsistent: retained,
    reserved, readable or conditionally emitted pins that are malformed or repeat an
    already pinned version.
    """
    current = contracts["schema_version"]
    present = set(basenames)
    bad = []
    missing = []
    inconsistent = []
    pinned_by_prefix = {}
    for prefix, cur_key, ret_key in SCHEMA_FAMILIES:
        pinned = {"%s" % contracts.get(cur_key, current)}
        raw = contracts.get(ret_key, [])
        if not isinstance(raw, list):
            inconsistent.append("%s: not a list" % ret_key)
            raw = []
        for entry in raw:
            if not isinstance(entry, str) or not entry:
                inconsistent.append(
                    "%s: %r not a version" % (ret_key, entry))
            elif entry in pinned:
                inconsistent.append(
                    "%s: %s repeats a pin" % (ret_key, entry))
            else:
                pinned.add(entry)
        pinned_by_prefix[prefix] = pinned
    for label, table in (("RESERVED_SCHEMAS", RESERVED_SCHEMAS),
                         ("READABLE_SCHEMAS", READABLE_SCHEMAS),
                         ("CONDITIONAL_REPORT_SCHEMAS", CONDITIONAL_REPORT_SCHEMAS)):
        for family, versions in sorted(table.items()):
            prefix = "%s-v" % family
            pinned = pinned_by_prefix.setdefault(prefix, set())
            if not isinstance(versions, list):
                inconsistent.append(
                    "%s[%s]: not a list" % (label, family))
                continue
            for entry in versions:
                if not isinstance(entry, str) or not entry:
                    inconsistent.append(
                        "%s[%s]: %r not a version"
                        % (label, family, entry))
                elif entry in pinned:
                    inconsistent.append(
                        "%s[%s]: %s repeats a pin"
                        % (label, family, entry))
                else:
                    pinned.add(entry)
    for prefix, pinned in sorted(pinned_by_prefix.items()):
        for version in sorted(pinned):
            name = "%s%s.schema.json" % (prefix, version)
            if name not in present:
                missing.append(name)
    for base in basenames:
        match = None
        for prefix in pinned_by_prefix:
            if base.startswith(prefix):
                match = prefix
                break
        if match is None:
            bad.append(base)
        elif (not base.endswith(".schema.json")
              or base[len(match):-len(".schema.json")]
              not in pinned_by_prefix[match]):
            bad.append(base)
    return sorted(bad), sorted(missing), sorted(inconsistent)


def piped_shell_in_workflow(text):
    """Distinguish a YAML run-block marker from an actual shell pipeline."""
    scripts = re.sub(r"(?m)^[ \t]*(?:-[ \t]+)?run:[ \t]*\|[ \t]*$", "", text)
    return re.search(r"\|\s*(bash|sh)(\s|$|;|&)", scripts)


def runner_is_known(workflow, runner):
    if workflow == "portable.yml":
        return runner == "ubuntu-24.04"
    return runner in ("ubuntu-26.04", "[self-hosted, Linux, X64]")


def yaml_entries(text):
    """(line number, indent, key, value) of each mapping entry.

    Enough YAML for workflow files, without a YAML module: comments
    and quotes are removed, and a block scalar or a value that goes on
    in the next lines is one value.
    """
    key_re = re.compile(
        r"""^(\s*(?:-\s+)*)("[^"]*"|'[^']*'|[\w.-]+)\s*:(?:\s+(.*))?$""")
    lines = text.splitlines()
    out = []
    at = 0
    while at < len(lines):
        match = key_re.match(lines[at])
        at += 1
        if not match:
            continue
        lineno, indent = at, len(match.group(1))
        value = (match.group(3) or "").strip()
        block = re.match(r"([|>])[-+\d]*\s*(#.*)?$", value)
        value = re.sub(r"(^|\s)#.*$", "", value).strip() \
            if value[:1] not in ("'", '"') else value
        if block or value:
            # More text of this value is deeper than its key.
            more = []
            while at < len(lines) and (
                    not lines[at].strip()
                    or len(lines[at]) - len(lines[at].lstrip()) > indent):
                more.append(lines[at])
                at += 1
            if block:
                value = ("\n" if block.group(1) == "|" else " ").join(more)
            else:
                value = " ".join([value] + [part.strip() for part in more])
                quoted = re.match(r"""(["'])(.*)\1\s*(#.*)?$""", value)
                value = quoted.group(2) if quoted else value
        out.append((lineno, indent, match.group(2).strip("\"'"), value))
    return out


def workflow_jobs(text):
    """{job: {key: value}} of a workflow; {} when none can be read."""
    jobs, inside, job_indent, key_indent = {}, False, None, None
    for _, indent, key, value in yaml_entries(text):
        if indent == 0:
            inside = key == "jobs"
        elif inside:
            if job_indent is None:
                job_indent = indent
            if indent == job_indent:
                keys = jobs[key] = {}
                key_indent = None
            else:
                key_indent = key_indent or indent
                if indent == key_indent:
                    keys[key] = value
    return jobs


def workflow_scripts(text):
    """(line number, script) of each `run:` that holds a script."""
    return [(lineno, value) for lineno, _, key, value in yaml_entries(text)
            if key == "run" and value]


def shell_commands(script):
    """Words of each command, also inside $( ) and backticks.

    Knows quotes, comments, line continuations and here-documents, so
    that only real commands and real options count.
    """
    script = re.sub(r"\$\{\{.*?\}\}", "EXPRESSION", script)
    out, words, word, inner, heredocs = [], [], None, [], []
    at, quoted = 0, False

    def end_word():
        nonlocal word
        if word is not None:
            words.append(word)
        word = None

    def end_command():
        nonlocal words
        end_word()
        if words:
            out.append(words)
        words = []

    while at < len(script):
        char = script[at]
        at += 1
        if char == "\\":
            if script[at:at + 1] != "\n":
                word = (word or "") + script[at:at + 1]
            at += 1
        elif char == '"':
            quoted = not quoted
            word = word or ""
        elif char == "'" and not quoted:
            end = script.find("'", at)
            end = len(script) if end < 0 else end
            word = (word or "") + script[at:end]
            at = end + 1
        elif char == "`" or script.startswith("$(", at - 1):
            if char == "`":
                end = script.find("`", at)
                end = len(script) if end < 0 else end
                start = at
            else:
                start = end = at + 1
                depth = 1
                while end < len(script):
                    depth += {"(": 1, ")": -1}.get(script[end], 0)
                    if not depth:
                        break
                    end += 1
            inner.append(script[start:end])
            word = (word or "") + "$()"
            at = end + 1
        elif quoted:
            word = (word or "") + char
        elif char == "#" and word is None:
            end = script.find("\n", at)
            at = len(script) if end < 0 else end
        elif char == "\n":
            end_command()
            for tag in heredocs:
                while at < len(script):
                    end = script.find("\n", at)
                    end = len(script) if end < 0 else end
                    line = script[at:end].strip()
                    at = end + 1
                    if line == tag:
                        break
            heredocs = []
        elif script.startswith("<<<", at - 1):
            end_word()
            at += 2
        elif script.startswith("<<", at - 1):
            end_word()
            match = re.compile(r"<-?\s*[\"']?(\w+)[\"']?").match(script, at)
            if match:
                heredocs.append(match.group(1))
            at = match.end() if match else at + 1
        elif char == "&" and (script[at - 2:at - 1] in ("<", ">")
                              or script[at:at + 1] == ">"):
            word = (word or "") + char
        elif char in ";&|()":
            end_command()
        elif char.isspace():
            end_word()
        else:
            word = (word or "") + char
    end_command()
    for part in inner:
        out += shell_commands(part)
    for command in list(out):
        for shell, flag, part in zip(command, command[1:], command[2:]):
            if os.path.basename(shell) in ("sh", "bash") \
                    and re.fullmatch(r"-\w*c", flag):
                out += shell_commands(part)
    return out


def command_fault(words):
    """Why one command can fail for a server's short fault, or ""."""
    if words[0] in ("echo", "printf", "command", "type", "which"):
        return ""
    names = [os.path.basename(word) for word in words]
    for name in ("apt", "apt-get", "aptitude"):
        if name in names and {"update", "install", "upgrade", "full-upgrade",
                              "dist-upgrade"} & set(
                                  names[names.index(name) + 1:]):
            return "use scripts/install-ci-packages.sh"
    if "wget" in names:
        return "use curl with --retry, not wget"
    if "curl" in names:
        options = words[names.index("curl") + 1:]
        for option in ("--retry", "--connect-timeout", "--max-time"):
            if not any(name == option and re.fullmatch(r"[1-9]\d*", value)
                       for name, value in zip(options, options[1:])):
                return "curl without %s N" % option
    return ""


def workflow_faults(text):
    """What lets a job hang, or fail for a server's short fault."""
    faults = []
    jobs = workflow_jobs(text)
    if not jobs:
        faults.append("no jobs found")
    for name, keys in jobs.items():
        # GitHub allows no time limit on a call of another workflow.
        if keys.get("uses"):
            continue
        if not re.fullmatch(r"[1-9]\d*|\$\{\{.*\}\}",
                            keys.get("timeout-minutes", "")):
            faults.append("job %s has no timeout-minutes" % name)
    for lineno, script in workflow_scripts(text):
        for words in shell_commands(script):
            fault = command_fault(words)
            if fault:
                faults.append("run at line %d: %s" % (lineno, fault))
    return faults


def run_selftest():
    """Exercise the schema-file rule against the pins and tree."""
    contracts = SCHEMA_CONTRACTS
    real = sorted(os.path.basename(path) for path in glob.glob(
        os.path.join(ROOT, "schemas", "*.json")))
    results = []

    def check(label, cond, detail=""):
        results.append((bool(cond), "%s%s" % (
            label, (": %s" % detail) if detail and not cond else "")))

    check("yaml-run-marker-is-not-pipeline",
          not piped_shell_in_workflow("        run: |\n          bash scripts/example.sh\n"))
    check("inline-piped-shell-fails",
          bool(piped_shell_in_workflow("run: tool | bash -s\n")))
    check("multiline-piped-shell-fails",
          bool(piped_shell_in_workflow("run: |\n  tool |\n    sh -s\n")))
    check("portable-only-reviewed-runner",
          runner_is_known("portable.yml", "ubuntu-24.04")
          and not runner_is_known("portable.yml", "[self-hosted, Linux, X64]")
          and not runner_is_known("release.yml", "ubuntu-24.04"))
    curl = "curl -fsS --retry 5 --connect-timeout 30 --max-time 300"
    good = ("on: push\ndefaults:\n  run:\n    shell: bash\n"
            "jobs:\n  one:\n    runs-on: x\n    timeout-minutes: 5\n"
            "    steps:\n      - run: %s https://example.org\n"
            "  two:\n    timeout-minutes: 5\n    steps:\n"
            "      - run: scripts/install-ci-packages.sh jq\n" % curl)
    script = "scripts/install-ci-packages.sh jq"
    url = curl + " https://example.org"
    limit = "  two:\n    timeout-minutes: 5\n"
    for label, old, new in (
            ("guarded", "", ""),
            ("timeout-with-comment", limit,
             "  two: # b\n    timeout-minutes: 5 # why\n"),
            ("jobs-with-comment", "\njobs:\n", "\njobs: # c\n"),
            ("quoted-job", limit, '  "two":\n    "timeout-minutes": 5\n'),
            ("defaults-after-jobs", good[-1],
             "\ndefaults:\n  run:\n    shell: bash\n"),
            ("curl-over-lines", "- run: " + url,
             "- run: |\n          curl -fsS \\\n            --retry 5 \\\n"
             "            --connect-timeout 30 --max-time 300 \\\n"
             "            'https://example.org/?a=1&b=2;c'"),
            ("folded-curl", "- run: " + url,
             "- run: >-\n          curl --retry 5 --connect-timeout 30\n"
             "          --max-time 300 https://example.org"),
            ("step-name-with-apt", "- run: " + script,
             "- name: apt install and curl x\n        run: " + script),
            ("comment-and-text-with-apt", "- run: " + script,
             "- run: |\n          # apt-get install x\n"
             "          echo \"apt install x\"\n          cat <<'EOF'\n"
             "          curl it's\n          EOF\n          " + script),
            ("called-workflow", limit + "    steps:\n      - run: " + script,
             "  two:\n    uses: ./.github/workflows/x.yml")):
        text = good[:-1] + new if label == "defaults-after-jobs" \
            else good.replace(old, new) if old else good
        check("workflow-%s-passes" % label,
              (not old or text != good) and not workflow_faults(text),
              "; ".join(workflow_faults(text)))
    for label, old, new in (
            ("job-without-timeout", limit, "  two:\n"),
            ("commented-job-without-timeout", limit, "  two: # note\n"),
            ("quoted-job-without-timeout", limit, '  "two":\n'),
            ("timeout-only-in-comment", limit,
             "  two:\n    # timeout-minutes: 5\n"),
            ("timeout-only-in-step", limit + "    steps:\n",
             "  two:\n    steps:\n      - timeout-minutes: 5\n"),
            ("zero-timeout", limit, "  two:\n    timeout-minutes: 0\n"),
            ("apt-get", script, "sudo apt-get -y install jq"),
            ("apt-get-with-option", script, "apt-get -o X=1 install jq"),
            ("apt-in-list", script, "true && sudo env A=b apt install jq"),
            ("apt-in-shell", script, "bash -ec 'apt-get update'"),
            ("apt-in-block", script, "|\n          true\n          apt update"),
            ("curl-without-retry", " --retry 5", ""),
            ("curl-retry-in-comment", url,
             url.replace(" --retry 5", "") + " # --retry 5"),
            ("curl-retry-in-next-command", url,
             url.replace(" --retry 5", "") + "; echo --retry 5"),
            ("curl-retry-all-errors-only", "--retry 5",
             "--retry-all-errors"),
            ("curl-without-connect-timeout", " --connect-timeout 30", ""),
            ("curl-without-max-time", " --max-time 300", ""),
            ("curl-in-substitution", script,
             'x="$(curl https://example.org)"'),
            ("wget", script, "wget https://example.org")):
        text = good.replace(old, new)
        check("workflow-%s-fails" % label,
              text != good and len(workflow_faults(text)) == 1,
              repr(workflow_faults(text)))
    check("workflow-without-jobs-fails", bool(workflow_faults("on: push\n")))
    bad, missing, inconsistent = schema_file_status(real, contracts)
    check("known-set-passes",
          not bad and not missing and not inconsistent,
          "; ".join(bad + missing + inconsistent))
    bad, _, _ = schema_file_status(
        real + ["session-v9.9.9.schema.json"], contracts)
    check("stray-unpinned-fails", bad == ["session-v9.9.9.schema.json"],
          "; ".join(bad))
    bad, _, _ = schema_file_status(
        real + ["event-v0.1.0.schema.json"], contracts)
    check("unpinned-version-other-family-fails",
          bad == ["event-v0.1.0.schema.json"], "; ".join(bad))
    bad, _, _ = schema_file_status(
        real + ["audit-v0.1.1.schema.json"], contracts)
    check("unknown-family-fails", bad == ["audit-v0.1.1.schema.json"],
          "; ".join(bad))
    dropped = "session-v%s.schema.json" % contracts["schema_version"]
    _, missing, _ = schema_file_status(
        [base for base in real if base != dropped], contracts)
    check("missing-current-fails", missing == [dropped],
          "; ".join(missing))
    retained = contracts["schema_retained_versions"]
    check("pins-have-retained-fixture", bool(retained), repr(retained))
    if retained:
        dropped = "session-v%s.schema.json" % retained[0]
        _, missing, _ = schema_file_status(
            [base for base in real if base != dropped], contracts)
        check("missing-retained-fails", missing == [dropped],
              "; ".join(missing))
    repeat = dict(contracts)
    repeat["schema_retained_versions"] = [contracts["schema_version"]]
    _, _, inconsistent = schema_file_status(real, repeat)
    check("retained-repeats-current-fails", len(inconsistent) == 1,
          "; ".join(inconsistent))
    malformed = dict(contracts)
    malformed["report_retained_versions"] = "0.1.0"
    _, _, inconsistent = schema_file_status(real, malformed)
    check("retained-malformed-fails", len(inconsistent) == 1,
          "; ".join(inconsistent))
    bad, _, _ = schema_file_status(
        real + ["policy-v9.9.9.schema.json"], contracts)
    check("reserved-other-version-fails",
          bad == ["policy-v9.9.9.schema.json"], "; ".join(bad))
    for version in [contracts["report_schema_version"], *CONDITIONAL_REPORT_SCHEMAS["report"]]:
        dropped = f"report-v{version}.schema.json"
        _, missing, _ = schema_file_status([name for name in real if name != dropped], contracts)
        check(f"missing-emitted-report-{version}-fails", missing == [dropped], "; ".join(missing))
    repeat = dict(contracts, report_schema_version="0.2.0")
    _, _, inconsistent = schema_file_status(real, repeat)
    check("conditional-report-repeats-current-fails", len(inconsistent) == 1, "; ".join(inconsistent))
    dropped = "confidential-guest-manifest-v1.schema.json"
    _, missing, _ = schema_file_status(
        [base for base in real if base != dropped], contracts)
    check("missing-reserved-fails", missing == [dropped],
          "; ".join(missing))
    return results


def _cargo_version(text):
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    return match.group(1) if match else ""


def _package_version(engine):
    """An engine version as the package scripts write it."""
    spec = importlib.util.spec_from_file_location(
        "memveil_package_deb",
        os.path.join(ROOT, "scripts", "package-deb.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.package_version(engine)


def _toolchain_channel(text):
    match = re.search(r'^channel\s*=\s*"([^"]+)"', text, re.M)
    return match.group(1) if match else ""


def main(argv):
    if argv and argv not in (["--list-files"], ["--selftest"]):
        print("usage: test_provenance.py [--list-files|--selftest]",
              file=sys.stderr)
        return 2
    if argv == ["--selftest"]:
        results = run_selftest()
        failed = 0
        for passed, message in results:
            print(("ok " if passed else "FAIL ") + message)
            if not passed:
                failed += 1
        print("provenance-selftest: %d passed, %d failed, %d total"
              % (len(results) - failed, failed, len(results)))
        return 1 if failed else 0
    files, mode = enumerated_files()
    if argv == ["--list-files"]:
        for rel in sorted(files):
            print(rel)
        return 0
    print("provenance: inventory mode %s (%d files)"
          % (mode, len(files)))
    check("file-inventory-nonempty", len(files) > 100,
          "got %d" % len(files))
    present = set(files)
    omitted = [rel for rel in STATIC_INPUTS if rel not in present]
    check("inventory-required-present", not omitted,
          "; ".join(omitted[:5]))

    offenders = []
    seen_ids = set()
    for rel in sorted(files):
        if not is_code(rel):
            continue
        found = spdx_of(os.path.join(ROOT, rel))
        if found is None:
            offenders.append(rel + " (missing)")
        elif found not in KNOWN_IDS:
            offenders.append(rel + " (unknown id %s)" % found)
        else:
            seen_ids.add(found)
    check("spdx-coverage", not offenders, "; ".join(offenders[:5]))

    for ident in sorted(seen_ids):
        staged = os.path.join(ROOT, KNOWN_IDS[ident])
        check("license-text-%s" % ident, os.path.isfile(staged), staged)
    check("license-default", os.path.isfile(os.path.join(ROOT, "LICENSE")))

    with open(os.path.join(ROOT, "Cargo.toml")) as handle:
        product_version = _cargo_version(handle.read())
    check("cargo-version", bool(product_version), product_version)
    with open(os.path.join(ROOT, "rust-toolchain.toml")) as handle:
        host_channel = _toolchain_channel(handle.read())
    with open(os.path.join(
            ROOT, "crates", "ebpf", "rust-toolchain.toml")) as handle:
        ebpf_channel = _toolchain_channel(handle.read())
    check("toolchain-pinned", bool(host_channel) and bool(ebpf_channel),
          "%s / %s" % (host_channel, ebpf_channel))
    with open(os.path.join(ROOT, "mise.toml")) as handle:
        mise = handle.read()
    mise_rust = re.search(r'^rust\s*=\s*"([^"]+)"', mise, re.M)
    check("toolchain-mise-agrees",
          bool(mise_rust) and mise_rust.group(1) == host_channel,
          mise_rust.group(1) if mise_rust else "no rust pin")
    with open(os.path.join(ROOT, "build.rs")) as handle:
        build_rs = handle.read()
    bpf_toolchain = re.search(
        r'BPF_TOOLCHAIN[^\n"]*"([^"\n]+)"', build_rs)
    check("toolchain-ebpf-agrees-build",
          bool(bpf_toolchain) and bpf_toolchain.group(1) == ebpf_channel,
          bpf_toolchain.group(1) if bpf_toolchain else "no BPF pin")
    for rel in ("Cargo.lock", "crates/ebpf/Cargo.lock",
                "deny.toml", "crates/ebpf/deny.toml"):
        path = os.path.join(ROOT, rel)
        check("pinfile-" + rel.replace("/", "-"),
              os.path.isfile(path) and os.path.getsize(path) > 0, rel)

    workflows = sorted(glob.glob(os.path.join(
        ROOT, ".github", "workflows", "*.y*ml")))
    check("ci-workflows-present", len(workflows) >= 1,
          "found %d" % len(workflows))
    uses_pattern = re.compile(
        r"^\s*(?:-\s*)?uses:\s*(\S+)(?:\s+#\s*(.*?))?\s*$")
    ref_pattern = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
    tag_pattern = re.compile(r"^v\d+\.\d+\.\d+$")
    for path in workflows:
        base = os.path.basename(path)
        with open(path) as handle:
            text = handle.read()
        refs = []
        for lineno, line in enumerate(text.splitlines(), 1):
            match = uses_pattern.match(line)
            if match:
                refs.append((lineno, match.group(1),
                             (match.group(2) or "").strip()))
        check("ci-actions-pinned-%s" % base,
              len(refs) >= 1
              and all(ref_pattern.match(ref) for _, ref, _ in refs)
              and all(tag_pattern.match(tag) for _, _, tag in refs),
              "; ".join("line %d: %s%s" % (lineno, ref,
                                           " #%s" % tag if tag else "")
                        for lineno, ref, tag in refs)[:200])
        piped_shell = piped_shell_in_workflow(text)
        check("ci-no-piped-installers-%s" % base,
              not piped_shell
              and "pixi.sh/install.sh" not in text,
              piped_shell.group(0).strip() if piped_shell else "")
        runners = re.findall(r"^\s*runs-on:\s*(.+?)\s*$",
                             text, re.M)
        check("ci-runners-known-%s" % base,
              len(runners) >= 1
              and all(runner_is_known(base, run) for run in runners),
              "; ".join(runners)[:120])
        faults = workflow_faults(text)
        check("ci-jobs-guarded-%s" % base, not faults,
              "; ".join(faults[:5]))

    notices_path = os.path.join(ROOT, "THIRD-PARTY-NOTICES.md")
    check("notices-present", os.path.isfile(notices_path))
    with open(notices_path) as handle:
        notices = handle.read()
    lowered = notices.lower()
    check("notices-no-placeholders",
          "todo" not in lowered and "tbd" not in lowered
          and "xxx" not in lowered)

    contracts = SCHEMA_CONTRACTS
    schemas = sorted(glob.glob(os.path.join(ROOT, "schemas", "*.json")))
    check("schemas-present", len(schemas) >= 4, str(len(schemas)))
    bad, missing, inconsistent = schema_file_status(
        [os.path.basename(path) for path in schemas], contracts)
    check("schemas-versioned", not bad, "; ".join(bad[:5]))
    check("schemas-pinned-present", not missing, "; ".join(missing[:5]))
    check("schemas-retained-consistent", not inconsistent,
          "; ".join(inconsistent[:5]))

    binary = os.path.join(ROOT, "build", "memveil")
    if os.path.isfile(binary):
        proc = subprocess.run([binary, "version"],
                              stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        engine = proc.stdout.strip()
        check("engine-version-matches-cargo",
              proc.returncode == 0
              and engine == "memveil-" + product_version, engine)
    else:
        print("ok engine-version-matches-cargo (no built binary; skipped)")

    journal = os.path.join(ROOT, "tests", "fixtures", "journal",
                           "success")
    if os.path.isfile(binary):
        for verb, args in (("report", ["report", journal]),
                           ("top", ["top", "--interval", "1s",
                                    journal])):
            try:
                proc = subprocess.run(
                    [binary] + args, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, text=True, timeout=180)
            except subprocess.TimeoutExpired:
                proc = None
            check("journal-02-readable-%s" % verb,
                  proc is not None and proc.returncode == 0,
                  "" if proc is None else proc.stderr.strip()[:200])
    else:
        print("ok journal-02-readable (no built binary; skipped)")

    with open(os.path.join(ROOT, "packaging", "rpm",
                           "memveil.spec")) as handle:
        spec = handle.read()
    mspec = re.search(r"^Version:\s*(\S+)", spec, re.M)
    check("spec-version-matches-cargo",
          bool(mspec) and mspec.group(1) == _package_version(product_version),
          mspec.group(1) if mspec else "no Version line")

    missing = [rel for rel in STATIC_INPUTS
               if not os.path.isfile(os.path.join(ROOT, rel))]
    check("package-static-inputs", not missing, "; ".join(missing))
    with open(os.path.join(ROOT, "profiles", "manifest.txt")) as handle:
        listed = [line.strip() for line in handle if line.strip()]
    check("profiles-manifest-nonempty", len(listed) >= 1)
    for name in listed:
        path = os.path.join(ROOT, "profiles", name)
        check("profile-%s" % name, os.path.isfile(path))
        with open(path) as handle:
            json.load(handle)

    print("provenance: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
