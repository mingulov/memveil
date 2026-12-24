// SPDX-License-Identifier: GPL-3.0-or-later
//! Payload-gate and SBOM ports over the three Rust packages.
//!
//! Collect/check and SPDX emit coverage over the three Rust
//! packages (ported from the retired harness suites),
//! adjusting only for the known deltas:
//! 15 payload entries (no bridge), Cargo crate pins instead of
//! the bridge/toolchain lock pins, and no committed byte-pin
//! manifest (the collected manifest's shape stands in until
//! requalification pins release bytes).
//!
//! A build-path cleanliness gate additionally proves the 15
//! runtime members name no build checkout or home path (both
//! remapped to fixed prefixes) and carry the remap marker
//! instead.

#[path = "package_helpers/mod.rs"]
mod package_helpers;

use package_helpers as h;
use std::collections::BTreeMap;
use std::fs;

fn packages() -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let set = h::ensure_tarball();
    let deb = h::ensure_deb();
    let rpm = h::ensure_rpm();
    (deb, rpm, set.tarball)
}

fn locks() -> (std::path::PathBuf, std::path::PathBuf) {
    let root = h::pristine_root();
    (
        root.join("Cargo.lock"),
        root.join("crates").join("ebpf").join("Cargo.lock"),
    )
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn flip_first(digest: &str) -> String {
    let mut out = digest.to_string();
    let first = out.chars().next().unwrap();
    out.replace_range(0..1, if first == '0' { "1" } else { "0" });
    out
}

#[test]
fn deb_and_rpm_carry_the_portable_program() {
    let want = h::sha256_file(&h::ensure_portable().0);
    let deb = h::deb_extract(&h::ensure_deb(), "one-program-deb");
    let rpm = h::rpm_extract(&h::ensure_rpm(), "one-program-rpm");
    for root in [&deb, &rpm] {
        assert_eq!(
            h::sha256_file(&root.join("usr/bin/memveil")),
            want,
            "{} carries another program",
            root.display()
        );
    }
}

#[test]
fn packages_have_no_libc_requirement() {
    let deb = h::ensure_deb();
    assert_eq!(h::deb_field(&deb, "Depends").trim(), "", "DEB Depends");
    let rpm = h::ensure_rpm();
    let out = h::rpm_query(&rpm, &h::scratch("no-libc-db"), &["-qp", "--requires"]);
    assert!(out.status.success());
    let requires = String::from_utf8_lossy(&out.stdout).into_owned();
    for line in requires.lines() {
        assert!(line.starts_with("rpmlib("), "RPM requires {line}");
    }
    for root in [
        h::deb_extract(&deb, "no-libc-deb"),
        h::rpm_extract(&rpm, "no-libc-rpm"),
        h::ensure_tarball().bundle,
    ] {
        let found = h::run_ok("find", &[root.to_str().unwrap(), "-name", "*.so*"], None);
        assert_eq!(found, "", "bundled shared library");
    }
}

#[test]
fn collect_covers_thirty_nine_payload_files() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let mut keys: Vec<String> = entries.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, h::payload::expected());
    assert_eq!(keys.len(), 39);
    for (logical, digest) in &entries {
        assert!(is_hex64(digest), "{logical}");
        assert_ne!(digest, &"0".repeat(64), "{logical}");
    }
}

#[test]
fn collect_is_deterministic() {
    let (deb, rpm, bundle) = packages();
    let first = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let second = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    assert_eq!(
        h::payload::render_manifest(&first),
        h::payload::render_manifest(&second)
    );
}

#[test]
fn check_self_passes() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    h::payload::check(&entries, &entries).expect("self check");
}

#[test]
fn check_flipped_hash_fails() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let mut flipped = entries.clone();
    let key = "deb/usr/bin/memveil".to_string();
    flipped.insert(key.clone(), flip_first(&entries[&key]));
    let err = h::payload::check(&flipped, &entries).expect_err("flipped must fail");
    assert!(err.contains("deb/usr/bin/memveil mismatch"), "{err}");
}

#[test]
fn check_zero_hash_fails() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let mut zeros = entries.clone();
    zeros.insert("rpm/usr/bin/memveil".to_string(), "0".repeat(64));
    let err = h::payload::check(&entries, &zeros).expect_err("placeholder must fail");
    assert!(err.contains("placeholder"), "{err}");
}

#[test]
fn check_missing_entry_fails() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let mut short = entries.clone();
    short.remove("bundle/bin/memveil");
    let err = h::payload::check(&short, &entries).expect_err("missing must fail");
    assert!(err.contains("bundle/bin/memveil"), "{err}");
}

#[test]
fn check_extra_entry_fails() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let mut extra = entries.clone();
    extra.insert("deb/usr/bin/evil".to_string(), "1".repeat(64));
    let err = h::payload::check(&extra, &entries).expect_err("extra must fail");
    assert!(err.contains("unexpected entry"), "{err}");
}

#[test]
fn check_malformed_line_fails() {
    let err =
        h::payload::parse_manifest("not-a-manifest-line\n", "packaged").expect_err("malformed");
    assert!(err.contains("malformed"), "{err}");
    let dup =
        "ab".repeat(32) + "  deb/usr/bin/memveil\n" + &"ab".repeat(32) + "  deb/usr/bin/memveil\n";
    let err = h::payload::parse_manifest(&dup, "packaged").expect_err("duplicate");
    assert!(err.contains("duplicates"), "{err}");
}

#[test]
fn check_missing_file_fails() {
    let (deb, rpm, bundle) = packages();
    let missing = h::scratch("missing-pkg").join("nope.deb");
    assert!(h::payload::collect(&missing, &rpm, &bundle).is_err());
    let _ = deb;
}

#[test]
fn collected_manifest_wellformed() {
    // Adjusted: no committed release byte-pin exists yet (release
    // requalification pins release bytes), so the collected
    // manifest's own shape is the wellformedness pin.
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let mut keys: Vec<String> = entries.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, h::payload::expected());
    for digest in entries.values() {
        assert!(is_hex64(digest));
    }
}

#[test]
fn tampered_deb_fails_against_untampered() {
    let (deb, rpm, bundle) = packages();
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    let tmp = h::scratch("tamper");
    let root = tmp.join("root");
    h::run_ok(
        "dpkg-deb",
        &["-R", deb.to_str().unwrap(), root.to_str().unwrap()],
        None,
    );
    let target = root.join("usr").join("bin").join("memveil");
    let mut bytes = fs::read(&target).unwrap();
    bytes[0] ^= 1;
    fs::write(&target, bytes).unwrap();
    let tampered = tmp.join("tampered.deb");
    h::run_ok(
        "dpkg-deb",
        &["-b", root.to_str().unwrap(), tampered.to_str().unwrap()],
        None,
    );
    let tainted = h::payload::collect(&tampered, &rpm, &bundle).expect("collect tampered");
    let err = h::payload::check(&tainted, &entries).expect_err("tamper must fail");
    assert!(err.contains("deb/usr/bin/memveil mismatch"), "{err}");
}

#[test]
fn bundle_missing_member_fails_collect() {
    let (deb, rpm, _) = packages();
    let tmp = h::scratch("hollow");
    let top = tmp.join("memveil-0.0.0");
    fs::create_dir(&top).unwrap();
    let hollow = tmp.join("hollow.tar.gz");
    let out = h::run(
        "tar",
        &["-czf", hollow.to_str().unwrap(), "memveil-0.0.0"],
        Some(&tmp),
    );
    assert!(out.status.success());
    let err = h::payload::collect(&deb, &rpm, &hollow).expect_err("hollow must fail");
    assert!(err.contains("lacks payload member"), "{err}");
}

/// Build-machine paths that must not appear in packaged runtime bytes.
///
/// The checkout the packages were built from, plus the building
/// HOME: every identifying absolute path a local build can bake in
/// (crate sources, the cargo registry, toolchain sources) sits
/// under one of them.
fn forbidden_path_needles() -> Vec<Vec<u8>> {
    let mut needles = vec![env!("CARGO_MANIFEST_DIR").as_bytes().to_vec()];
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        needles.push(home.into_bytes());
    }
    needles
}

/// First offset of `needle` in `bytes`, if any.
fn find_subslice(bytes: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > bytes.len() {
        return None;
    }
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Printable excerpt around a match, for failure reports.
fn excerpt(bytes: &[u8], at: usize, len: usize) -> String {
    let from = at.saturating_sub(48);
    let to = (at + len + 48).min(bytes.len());
    bytes[from..to]
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect()
}

#[test]
fn packaged_runtime_bytes_name_no_build_machine() {
    // Every runtime-format payload member — the engine binary with
    // its embedded BPF objects plus the three inspection objects,
    // in each of the three packages — must carry no build-checkout
    // or build-home path: debug info and panic locations are
    // remapped to fixed prefixes at build time. The /build-root
    // marker must be present instead, proving the remap applied
    // rather than debug info silently dropped. The remedy on
    // failure is a clean rebuild: a plain `cargo build --release`
    // binary or stale build-script outputs reused from before the
    // remap keep the old bytes.
    let (deb, rpm, bundle) = packages();
    let members = h::payload::member_bytes(&deb, &rpm, &bundle).expect("member bytes");
    assert_eq!(members.len(), 39);
    let needles = forbidden_path_needles();
    for (logical, bytes) in &members {
        for needle in &needles {
            if let Some(at) = find_subslice(bytes, needle) {
                panic!(
                    "{logical} embeds a build-machine path at offset {at}: ...{}... \
                     (rebuild from a clean target dir so every unit carries the path remap)",
                    excerpt(bytes, at, needle.len())
                );
            }
        }
        assert!(
            find_subslice(bytes, b"/build-root").is_some(),
            "{logical} lacks the /build-root remap marker: the objects were \
             built without the path remap (rebuild from a clean target dir)"
        );
    }
}

#[test]
fn spdx_envelope() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-envelope");
    let out = tmp.join("memveil.spdx.json");
    h::sbom::emit_spdx(&bundle, &deb, &rpm, &lock, &ebpf_lock, &out).expect("emit");
    assert_eq!(h::json_probe(&out, "d['spdxVersion']"), "SPDX-2.3");
    assert_eq!(h::json_probe(&out, "d['dataLicense']"), "CC0-1.0");
    assert_eq!(h::json_probe(&out, "d['SPDXID']"), "SPDXRef-DOCUMENT");
    assert!(h::json_probe(&out, "d['name']").starts_with("memveil-"));
    assert!(h::json_probe(&out, "d['documentNamespace']").starts_with("urn:memveil:"));
    assert!(h::json_probe(&out, "d['creationInfo']['created']").ends_with('Z'));
    assert_eq!(
        h::json_probe(
            &out,
            "[r for r in d['relationships'] if r['relationshipType'] == 'DESCRIBES'].__len__()"
        ),
        "1"
    );
    let root = h::json_probe(
        &out,
        "[p['SPDXID'] for p in d['packages'] if p['name'] == 'memveil']",
    );
    let related = h::json_probe(
        &out,
        "[r['relatedSpdxElement'] for r in d['relationships'] if r['relationshipType'] == 'DESCRIBES']",
    );
    assert_eq!(root, related);
}

#[test]
fn payload_hashes_match_collect() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-payload");
    let out = tmp.join("memveil.spdx.json");
    h::sbom::emit_spdx(&bundle, &deb, &rpm, &lock, &ebpf_lock, &out).expect("emit");
    let entries = h::payload::collect(&deb, &rpm, &bundle).expect("collect");
    assert_eq!(entries.len(), 39);
    for (logical, digest) in &entries {
        let probe =
            format!("[f['checksums'] for f in d['files'] if f['fileName'] == 'payload/{logical}']");
        let got = h::json_probe(&out, &probe);
        assert!(got.contains(digest), "{logical}: {got}");
    }
}

#[test]
fn cargo_crates_match_locks() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-locks");
    let out = tmp.join("memveil.spdx.json");
    h::sbom::emit_spdx(&bundle, &deb, &rpm, &lock, &ebpf_lock, &out).expect("emit");
    // Binding direction: every manifest crate (the normal-edge
    // closure the packager recorded) must match the lock entry
    // by version and checksum, and appear in the SPDX. The lock
    // additionally holds dev-only crates (anyhow, …) that the
    // closure — and therefore the SPDX — correctly omits.
    let mut locked: BTreeMap<(String, String), String> = BTreeMap::new();
    for (name, version, _source, sum) in h::cargo_lock_packages(&lock)
        .into_iter()
        .chain(h::cargo_lock_packages(&ebpf_lock))
    {
        if !sum.is_empty() {
            locked.insert((name, version), sum);
        }
    }
    let text = h::sbom::manifest_from_bundle(&bundle).expect("manifest");
    let facts = h::sbom::manifest_facts(&text).expect("facts");
    let mut crates = facts.crates;
    crates.extend(facts.ebpf_crates);
    assert!(!crates.is_empty());
    assert!(crates.iter().any(|c| c.name == "aya"), "aya missing");
    assert!(
        crates.iter().any(|c| c.name == "aya-ebpf"),
        "aya-ebpf missing"
    );
    for krate in &crates {
        let key = (krate.name.clone(), krate.version.clone());
        let sum = locked
            .get(&key)
            .unwrap_or_else(|| panic!("{} {} not locked", krate.name, krate.version));
        let probe = format!(
            "[[p['versionInfo'], p['checksums'][0]['checksumValue']] for p in d['packages'] if p['name'] == '{}']",
            krate.name
        );
        let got = h::json_probe(&out, &probe);
        assert!(
            got.contains(&format!("[\"{}\", \"{}\"]", krate.version, sum)),
            "{}: {got}",
            krate.name
        );
    }
    assert_eq!(h::pinned_cargo_version(), "1.100.0");
    assert_eq!(
        h::json_probe(
            &out,
            "[p['versionInfo'] for p in d['packages'] if p['name'] == 'cargo']"
        ),
        "[\"1.100.0\"]"
    );
    assert_eq!(
        h::json_probe(
            &out,
            "[p['versionInfo'] for p in d['packages'] if p['name'] == 'rustc']"
        ),
        format!("[\"{}\"]", h::pinned_rustc_version())
    );
}

#[test]
fn container_hashes_match_shipped_files() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-containers");
    let out = tmp.join("memveil.spdx.json");
    h::sbom::emit_spdx(&bundle, &deb, &rpm, &lock, &ebpf_lock, &out).expect("emit");
    for path in [&bundle, &deb, &rpm] {
        let name = path.file_name().unwrap().to_str().unwrap();
        let probe = format!(
            "[p['checksums'][0]['checksumValue'] for p in d['packages'] if p['name'] == '{name}']"
        );
        let got = h::json_probe(&out, &probe);
        assert!(got.contains(&h::sha256_file(path)), "{name}: {got}");
    }
}

#[test]
fn release_sbom_names_the_published_files() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let (program, archive) = h::ensure_portable();
    let out = h::scratch("release-sbom").join("memveil.spdx.json");
    let manifest = h::ensure_tarball().bundle.join("MANIFEST.json");
    let emit = |program: &std::path::Path| {
        h::sbom::emit_frozen(
            &manifest,
            &bundle,
            &deb,
            &rpm,
            &archive,
            program,
            &lock,
            &ebpf_lock,
            &out,
            Some("0"),
        )
    };
    let err = emit(&archive).expect_err("another program");
    assert!(err.contains("--program differs"), "{err}");
    emit(&program).expect("emit");
    for path in [&archive, &program, &deb, &rpm] {
        let name = path.file_name().unwrap().to_str().unwrap();
        let probe = format!(
            "[p['checksums'][0]['checksumValue'] for p in d['packages'] if p['name'] == '{name}']"
        );
        assert_eq!(
            h::json_probe(&out, &probe),
            format!("[\"{}\"]", h::sha256_file(path)),
            "{name}"
        );
    }
    let names = h::json_probe(&out, "[p['name'] for p in d['packages']]");
    assert!(!names.contains(bundle.file_name().unwrap().to_str().unwrap()));
    assert!(names.contains("\"musl\""), "{names}");
}

#[test]
fn deterministic_except_created() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-det");
    let first = tmp.join("first.spdx.json");
    let second = tmp.join("second.spdx.json");
    h::sbom::emit_spdx(&bundle, &deb, &rpm, &lock, &ebpf_lock, &first).expect("emit");
    h::sbom::emit_spdx(&bundle, &deb, &rpm, &lock, &ebpf_lock, &second).expect("emit");
    let normalize = |path: &std::path::Path| {
        h::json_probe(
            path,
            "dict(d, creationInfo=dict(d['creationInfo'], created='STAMP'))",
        )
    };
    assert_eq!(normalize(&first), normalize(&second));
}

#[test]
fn lock_disagreement_fails() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-disagree");
    let bad_lock = tmp.join("bad-lock.toml");
    let mut text = fs::read_to_string(&lock).unwrap();
    // Corrupt one checksum byte so the lock no longer matches the manifest pin.
    let pos = text.find("checksum = \"").expect("lock has checksums") + 12;
    let replacement = if text[pos..].starts_with('0') {
        "1"
    } else {
        "0"
    };
    text.replace_range(pos..pos + 1, replacement);
    fs::write(&bad_lock, text).unwrap();
    let out = tmp.join("disagree.spdx.json");
    let err = h::sbom::emit_spdx(&bundle, &deb, &rpm, &bad_lock, &ebpf_lock, &out)
        .expect_err("disagreement must fail");
    assert!(err.contains("disagreement"), "{err}");
    assert!(!out.exists());
}

#[test]
fn bundle_without_manifest_fails() {
    let (deb, rpm, _) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-hollow");
    let top = tmp.join("memveil-0.0.0");
    fs::create_dir(&top).unwrap();
    fs::write(top.join("stray.txt"), "x").unwrap();
    let hollow = tmp.join("hollow.tar.gz");
    let proc = h::run(
        "tar",
        &["-czf", hollow.to_str().unwrap(), "memveil-0.0.0"],
        Some(&tmp),
    );
    assert!(proc.status.success());
    let out = tmp.join("hollow.spdx.json");
    let err = h::sbom::emit_spdx(&hollow, &deb, &rpm, &lock, &ebpf_lock, &out)
        .expect_err("hollow must fail");
    assert!(err.contains("MANIFEST"), "{err}");
}

#[test]
fn missing_inputs_fail() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let tmp = h::scratch("spdx-missing");
    let out = tmp.join("nope.spdx.json");
    let nope = tmp.join("nope.tar.gz");
    assert!(h::sbom::emit_spdx(&nope, &deb, &rpm, &lock, &ebpf_lock, &out).is_err());
    assert!(h::sbom::emit_spdx(&bundle, &deb, &rpm, &nope, &ebpf_lock, &out).is_err());
}

#[test]
fn full_closure_covers_every_copied_file() {
    let (deb, rpm, bundle) = packages();
    let text = h::sbom::manifest_from_bundle(&bundle).expect("manifest");
    let facts = h::sbom::manifest_facts(&text).expect("facts");
    let entries = h::payload::collect_full(&deb, &rpm, &bundle, &text).expect("collect full");
    assert!(entries.len() > 12, "closure is not full: {}", entries.len());
    assert_eq!(entries.len(), 3 * facts.files.len());
    for (rel, want) in &facts.files {
        assert_eq!(entries.get(&format!("bundle/{rel}")), Some(want), "{rel}");
        assert_eq!(
            entries.get(&format!("deb/{}", installed(rel))),
            Some(want),
            "{rel}"
        );
        assert_eq!(
            entries.get(&format!("rpm/{}", installed(rel))),
            Some(want),
            "{rel}"
        );
    }
    for (logical, digest) in &entries {
        assert!(is_hex64(digest), "{logical}");
    }
    assert_eq!(
        entries.get("bundle/bin/memveil"),
        entries.get("deb/usr/bin/memveil")
    );
    assert_eq!(
        entries.get("bundle/LICENSE"),
        entries.get("deb/usr/share/doc/memveil/LICENSE")
    );
}

/// Installed FHS destination of one bundle member, as asserted
/// for the real packages (mirrors the packager mapping).
fn installed(rel: &str) -> String {
    if rel.starts_with("docs/") || rel.starts_with("profiles/") {
        return format!("usr/share/memveil/{rel}");
    }
    if rel.starts_with("examples/") {
        return format!("usr/share/memveil/docs/{rel}");
    }
    if rel == "LICENSE"
        || rel == "THIRD-PARTY-NOTICES.md"
        || rel.starts_with("LICENSES/")
        || rel.starts_with("licenses/")
    {
        return format!("usr/share/doc/memveil/{rel}");
    }
    if rel == "bin/memveil" || rel.starts_with("lib/memveil/") {
        return format!("usr/{rel}");
    }
    if let Some(rest) = rel.strip_prefix("bpf/") {
        return format!("usr/lib/memveil/{rest}");
    }
    panic!("unknown bundle path: {rel}");
}

#[test]
fn full_closure_rejects_hollow_bundle() {
    let (deb, rpm, _) = packages();
    let tmp = h::scratch("full-hollow");
    let top = tmp.join("memveil-0.0.0");
    fs::create_dir(&top).unwrap();
    let hollow = tmp.join("hollow.tar.gz");
    let out = h::run(
        "tar",
        &["-czf", hollow.to_str().unwrap(), "memveil-0.0.0"],
        Some(&tmp),
    );
    assert!(out.status.success());
    let text = h::sbom::manifest_from_bundle(&h::ensure_tarball().tarball).expect("manifest");
    let err = h::payload::collect_full(&deb, &rpm, &hollow, &text).expect_err("hollow must fail");
    assert!(err.contains("lacks payload member"), "{err}");
}

#[test]
fn frozen_sbom_binds_full_payload_once() {
    let (deb, rpm, bundle) = packages();
    let (lock, ebpf_lock) = locks();
    let (program, archive) = h::ensure_portable();
    let manifest = h::ensure_tarball().bundle.join("MANIFEST.json");
    let tmp = h::scratch("spdx-frozen");
    let out = tmp.join("memveil.spdx.json");
    h::sbom::emit_frozen(
        &manifest,
        &bundle,
        &deb,
        &rpm,
        &archive,
        &program,
        &lock,
        &ebpf_lock,
        &out,
        Some("1763596800"),
    )
    .expect("emit frozen");
    assert_eq!(h::json_probe(&out, "d['spdxVersion']"), "SPDX-2.3");
    let text = fs::read_to_string(&manifest).unwrap();
    let entries = h::payload::collect_full(&deb, &rpm, &bundle, &text).expect("collect full");
    for (logical, digest) in &entries {
        let probe =
            format!("[f['checksums'] for f in d['files'] if f['fileName'] == 'payload/{logical}']");
        let got = h::json_probe(&out, &probe);
        assert!(got.contains(digest), "{logical}: {got}");
    }
    let count: usize = h::json_probe(&out, "len(d['files'])").parse().unwrap();
    assert_eq!(count, entries.len());
    let err = h::sbom::emit_frozen(
        &manifest,
        &bundle,
        &deb,
        &rpm,
        &archive,
        &program,
        &lock,
        &ebpf_lock,
        &out,
        Some("1763596800"),
    )
    .expect_err("overwrite must fail");
    assert!(err.contains("refusing to overwrite"), "{err}");
}

#[test]
fn budget_harness_excluded_from_packages() {
    // The test-only binaries (the charge override with admission
    // bypass, and the sealer of edited sessions) must never ship:
    // no member of any format carries them.
    let kept_out = |name: &str| {
        !["budget-harness", "memveil-seal"]
            .iter()
            .any(|bin| name.contains(bin))
    };
    let (deb, rpm, bundle) = packages();
    for member in h::tar_members(&bundle) {
        assert!(kept_out(&member.name), "tarball ships {}", member.name);
    }
    let (files, _dirs) = h::deb_listing(&deb);
    for name in files.keys() {
        assert!(kept_out(name), "deb ships {name}");
    }
    let db = h::scratch("rpm-harness-excluded").join("rpmdb");
    for name in h::rpm_listing(&rpm, &db) {
        assert!(kept_out(&name), "rpm ships {name}");
    }
}
