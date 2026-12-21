#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Confidential observation packaging declarations (no bundle built).

Require the admitted profiles and their inspection copies to survive the
tarball, DEB and RPM inventory declarations. Compare complete rosters rather
than pinning a historical object count. The compiled payload suites independently
test actual staging and embedded-object identities. The frozen replay fixture
shape is checked separately and says nothing about packaged live support.
"""
import json
import re
import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARBALL = ROOT / "scripts" / "package-tarball.py"
DEB = ROOT / "scripts" / "package-deb.py"
SPEC = ROOT / "packaging" / "rpm" / "memveil.spec"
OVERRIDES = ROOT / "packaging" / "deb" / "lintian-overrides"
PROFILE = ROOT / "profiles" / "journal-candidates" / \
    "linux-7.0.14-x86-journal-provisional.json"
SNP_PROFILE = ROOT / "profiles" / "journal-candidates" / \
    "linux-7.0.14-x86-journal-snp.json"
CONFIDENTIAL_OBJECTS = {
    "journal": "conversion_journal.bpf.o",
    "lifetimes": "lifetimes.bpf.o",
    "host-ghcb": "host_ghcb.bpf.o",
    "host-tdx": "host_tdx.bpf.o",
    "host-vmbus": "host_vmbus.bpf.o",
    "loss-check": "loss_check.bpf.o",
}


def fail(message):
    print("test_packaging: %s" % message, file=sys.stderr)
    sys.exit(1)


def load(path, name):
    try:
        spec = spec_from_file_location(name, path)
        module = module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    except Exception as exc:  # noqa: BLE001 -- fail closed with the cause
        fail("cannot import %s: %s" % (path, exc))


def main():
    tarball = load(TARBALL, "journal_tarball")
    channels = dict(tarball.CHANNELS)
    if len(channels) != len(tarball.CHANNELS):
        fail("duplicated tarball channel")
    for channel, filename in CONFIDENTIAL_OBJECTS.items():
        if channels.get(channel) != filename:
            fail(f"tarball lacks {channel}: {filename}")
    objects = set(channels.values())
    if len(objects) != len(channels):
        fail("duplicated tarball object filename")
    if tuple(channels) != tarball.MANIFEST_CHANNELS:
        fail("tarball channels and --embedded-manifest declaration differ")
    deb = load(DEB, "journal_deb")
    if len(deb.BPF_OBJECTS) != len(objects) or set(deb.BPF_OBJECTS) != objects:
        fail("DEB and tarball object rosters differ")
    spec = SPEC.read_text()
    rpm_roster = re.search(r"^for obj in ([^;]+); do$", spec, re.M)
    if rpm_roster is None:
        fail("RPM object roster not found")
    rpm_objects = rpm_roster[1].replace(chr(92), "").split()
    if len(rpm_objects) != len(objects) or set(rpm_objects) != objects:
        fail("RPM and tarball object rosters differ")
    overrides = OVERRIDES.read_text()
    bpf_overrides = re.findall(
        r"^memveil: binary-from-other-architecture "
        r"\[usr/lib/memveil/([^/\]]+\.bpf\.o)\]$", overrides, re.M)
    if len(bpf_overrides) != len(objects) or set(bpf_overrides) != objects:
        fail(f"DEB lintian BPF path overrides differ: "
             f"missing={sorted(objects - set(bpf_overrides))}, "
             f"extra={sorted(set(bpf_overrides) - objects)}")
    # Candidate profile: shipped by the recursive profiles stagers,
    # unadmitted with null runtime bindings.
    if not PROFILE.is_file():
        fail("candidate profile missing: %s" % PROFILE)
    try:
        profile = json.loads(PROFILE.read_text())
    except ValueError as exc:
        fail("candidate profile is not JSON: %s" % exc)
    if profile.get("status") != "unadmitted":
        fail("candidate profile must stay unadmitted")
    for key in ("config_sha256", "btf_sha256", "object_sha256"):
        if profile.get(key) is not None:
            fail("candidate profile must leave %s null" % key)
    # Production profile: admitted status with the admitted
    # class, exact bindings, and the declared runtime.
    if not SNP_PROFILE.is_file():
        fail("production profile missing: %s" % SNP_PROFILE)
    try:
        snp = json.loads(SNP_PROFILE.read_text())
    except ValueError as exc:
        fail("production profile is not JSON: %s" % exc)
    if snp.get("profile_id") != SNP_PROFILE.stem:
        fail("production profile id must match its filename")
    if snp.get("status") != "admitted":
        fail("production profile must be admitted")
    if snp.get("evidence_class") != "admitted":
        fail("production profile must carry the admitted class")
    if snp.get("runtime_technology") != "snp":
        fail("production profile must declare the snp runtime")
    for key in ("config_sha256", "btf_sha256", "object_sha256"):
        value = snp.get(key)
        if not isinstance(value, str) or len(value) != 64:
            fail("production profile must bind %s" % key)
    for profile_path in (PROFILE, SNP_PROFILE):
        rel = profile_path.relative_to(ROOT / "profiles").as_posix()
        if not tarball.include_profile(rel):
            fail(f"tarball excludes profile {rel}")
    if '("profiles", include_profile)' not in TARBALL.read_text():
        fail("tarball no longer stages the profile selection")
    if 'os.path.join(bundle, "profiles")' not in DEB.read_text():
        fail("DEB no longer stages profiles recursively")
    if 'cp -rp "$B"/profiles/*' not in spec:
        fail("rpm spec no longer stages profiles recursively")
    # Fixture shape, reconciled (not equated) with the payload count:
    # 13 scenarios, 12 reports, `duplicate` reportless.
    scenarios = sorted(p.name for p in (ROOT / "tests" / "fixtures" / "journal").iterdir()
                       if p.is_dir())
    if len(scenarios) != 13:
        fail("fixture scenarios number %d, want 13" % len(scenarios))
    reports = [name for name in scenarios
               if (ROOT / "tests" / "fixtures" / "journal" / name / "report.json").is_file()]
    if len(reports) != 12 or "duplicate" in reports:
        fail("fixture reports must be 12 with `duplicate` reportless")
    print(f"journal packaging: {len(objects)} object declarations match "
          "tarball, DEB, RPM and lintian paths; 13-scenario / 12-report "
          "fixture shape confirmed; provisional unadmitted, SNP bound")



if __name__ == "__main__":
    main()
