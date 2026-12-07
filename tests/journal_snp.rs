// SPDX-License-Identifier: GPL-3.0-or-later
//! SNP journal production contract: multi-profile discovery,
//! exact-binding admission, and the runtime-technology leg.
//!
//! The default provisional candidate still discovers with no
//! explicit selection and still refuses (unadmitted, null
//! bindings). The SNP production profile discovers by its own
//! id or by explicit path, binds exact architecture, page
//! size, config, BTF, and object bytes, and additionally
//! requires SNP runtime evidence: the same image booted
//! without it refuses with the frozen runtime-technology
//! code. Binding status (admission) and evidence class
//! (grade) are separate axes pinned both ways: an admitted
//! class never admits an unadmitted status, and the
//! provisional class never blocks the provisional path.
//!
//! Offline legs run unconditionally on the build host; they
//! never load, attach, or need privileges. Tests needing
//! live config/BTF self-skip with a printed receipt when
//! the host exposes no measurable source.

use memveil::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, WriterSource};
use memveil::capture::run::{RecordOptions, run_collector_with};
use memveil::platform::hash::sha256_hex;
use memveil::platform::journal_profile::{
    JOURNAL_CANDIDATE_ID, JOURNAL_SNP_ID, discover_journal_binding, parse_journal_binding,
};
use memveil::platform::narrow::{MAX_NARROW_BTF_BYTES, read_live_bytes, read_live_config};

/// SNP production profile id (frozen by the green commit as
/// `JOURNAL_SNP_ID`; spelled literally here so this file
/// builds against the pre-green tree and fails for the
/// right reason: single provisional candidate only).
const SNP_ID: &str = "linux-7.0.14-x86-journal-snp";

/// Frozen runtime-technology refusal (frozen by the green
/// commit as `JOURNAL_RUNTIME_TECHNOLOGY_NOT_BOUND`).
const RUNTIME_CODE: &str = "journal_runtime_technology_not_bound";

/// Frozen binding refusal the default candidate keeps.
const BINDING_CODE: &str = "journal_profile_not_admitted";

struct MemWriter {
    lines: Vec<Vec<u8>>,
    finalized: bool,
    committed: u64,
    created: bool,
}

impl MemWriter {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            finalized: false,
            committed: 0,
            created: false,
        }
    }
}

impl WriterSource for MemWriter {
    fn create(&mut self, _path: &str, _budget: u64) -> CreateOut {
        self.created = true;
        CreateOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn append(&mut self, line: &[u8]) -> AppendOut {
        self.lines.push(line.to_vec());
        self.committed += line.len() as u64;
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn append_closing(&mut self, line: &[u8]) -> AppendOut {
        self.append(line)
    }

    fn group_begin(&mut self) -> GroupOut {
        GroupOut {
            ok: true,
            mark: self.committed,
            kind: String::new(),
        }
    }

    fn group_end(&mut self) -> AppendOut {
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn group_abort(&mut self, mark: u64) -> AppendOut {
        self.committed = mark;
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn checkpoint(&mut self, _session: &[u8]) -> AppendOut {
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn finalize(&mut self, _session: &[u8]) -> FinalOut {
        self.finalized = true;
        FinalOut {
            status: "finalized".to_string(),
            note: String::new(),
        }
    }

    fn abandon(&mut self) -> String {
        String::new()
    }

    fn discard(&mut self) {}

    fn committed_len(&self) -> u64 {
        self.committed
    }

    fn finalized_identity(&self) -> Vec<u64> {
        Vec::new()
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("memveil-jsnp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    root
}

fn write_profile(dir: &std::path::Path, name: &str, body: &str) {
    let lane = dir.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    std::fs::write(lane.join(name), body).expect("profile body");
}

fn candidate_body() -> String {
    std::fs::read_to_string("profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json")
        .expect("carried candidate reads")
}

/// Live host bindings rebound independently of the dispatch
/// under test: release, architecture, page size, config
/// hash, BTF hash. None (with a printed receipt) when the
/// host exposes no measurable config or BTF.
fn live_bindings() -> Option<(String, String, u64, String, String)> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()?
        .trim()
        .to_string();
    if release.is_empty() {
        return None;
    }
    let arch = std::env::consts::ARCH.to_string();
    // SAFETY: sysconf with a valid name; -1 means unknown.
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if pages <= 0 {
        return None;
    }
    let config = read_live_config("", &release, "libz.so.1");
    if config.src.is_empty() || config.value.state != "value" {
        eprintln!("snp mint: live config unmeasurable (src={})", config.src);
        return None;
    }
    let btf = read_live_bytes("", "/sys/kernel/btf/vmlinux", "btf", MAX_NARROW_BTF_BYTES);
    if btf.state != "value" {
        eprintln!("snp mint: live BTF unmeasurable");
        return None;
    }
    Some((
        release,
        arch,
        pages as u64,
        config.value.value.clone(),
        btf.value.clone(),
    ))
}

fn garbage_object(dir: &std::path::Path) -> (std::path::PathBuf, String) {
    let path = dir.join("garbage.bpf.o");
    let bytes = vec![0xAAu8; 100];
    std::fs::write(&path, &bytes).expect("garbage object");
    (path, sha256_hex(&bytes))
}

/// SNP production document: the carried shape with the SNP
/// id, admitted binding status, admitted evidence class,
/// exact live bindings, and the declared `snp` runtime
/// technology the admission leg binds.
fn snp_body(config: &str, btf: &str, object: &str, arch: &str, pages: u64) -> String {
    let bound = candidate_body()
        .replacen(JOURNAL_CANDIDATE_ID, SNP_ID, 1)
        .replacen("\"status\": \"unadmitted\"", "\"status\": \"admitted\"", 1)
        .replacen(
            "\"evidence_class\": \"source_reviewed_provisional\"",
            "\"evidence_class\": \"admitted\"",
            1,
        )
        .replacen(
            "\"architecture\": \"x86_64\"",
            &format!("\"architecture\": \"{arch}\""),
            1,
        )
        .replacen(
            "\"page_size\": \"4096\"",
            &format!("\"page_size\": \"{pages}\""),
            1,
        )
        .replacen(
            "\"config_sha256\": null",
            &format!("\"config_sha256\": \"{config}\""),
            1,
        )
        .replacen(
            "\"btf_sha256\": null",
            &format!("\"btf_sha256\": \"{btf}\""),
            1,
        )
        .replacen(
            "\"object_sha256\": null",
            &format!("\"object_sha256\": \"{object}\""),
            1,
        );
    let trimmed = bound.trim_end();
    assert!(trimmed.ends_with('}'), "candidate shape keeps one document");
    let inner = &trimmed[..trimmed.len() - 1];
    format!("{inner},\n  \"runtime_technology\": \"snp\"\n}}\n")
}

#[test]
fn shipped_snp_profile_parses_admitted_and_bound() {
    // The carried SNP production file parses under the frozen
    // id, carries admitted status with the admitted class, and
    // binds every leg (no null stays null-bound).
    assert_eq!(JOURNAL_SNP_ID, SNP_ID);
    let body = std::fs::read_to_string(format!("profiles/journal-candidates/{SNP_ID}.json"))
        .expect("carried SNP profile reads");
    let binding = parse_journal_binding(body.as_bytes()).expect("carried SNP profile parses");
    assert_eq!(binding.profile_id, SNP_ID);
    assert_eq!(binding.status, "admitted");
    assert_eq!(binding.evidence_class, "admitted");
    assert_eq!(binding.required_technology, "snp");
    assert!(!binding.config_sha256.is_empty());
    assert!(!binding.btf_sha256.is_empty());
    assert!(!binding.object_sha256.is_empty());
}

#[test]
fn cross_shaped_documents_match_neither_arm() {
    // A provisional id carrying the technology field, and an
    // SNP id without it, are both invalid: the field is
    // present in exactly one shape, never silently dropped.
    let root = scratch("cross");
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let (_obj_path, obj_sha) = garbage_object(&root);
    let lane = root.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    let provisional_plus = candidate_body()
        .replacen("\"status\": \"unadmitted\"", "\"status\": \"admitted\"", 1)
        .trim_end()
        .strip_suffix('}')
        .expect("candidate shape keeps one document")
        .to_string()
        + ",\n  \"runtime_technology\": \"snp\"\n}\n";
    let file = lane.join("cross-provisional.json");
    std::fs::write(&file, &provisional_plus).expect("cross body");
    assert!(
        discover_journal_binding(
            root.to_str().expect("utf-8"),
            file.to_str().expect("utf-8"),
            true
        )
        .is_err(),
        "provisional id with a technology field must fail closed"
    );
    let snp_minus = snp_body(&config, &btf, &obj_sha, &arch, pages).replacen(
        ",\n  \"runtime_technology\": \"snp\"\n}",
        "\n}",
        1,
    );
    let file = lane.join("cross-snp.json");
    std::fs::write(&file, &snp_minus).expect("cross body");
    assert!(
        discover_journal_binding(
            root.to_str().expect("utf-8"),
            file.to_str().expect("utf-8"),
            true
        )
        .is_err(),
        "SNP id without the technology field must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_profile_discovers_by_id() {
    let root = scratch("by-id");
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let (_obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let found = discover_journal_binding(root.to_str().expect("utf-8"), SNP_ID, true)
        .expect("SNP profile discovers by id");
    assert_eq!(found.profile_id, SNP_ID);
    assert_eq!(found.status, "admitted");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_profile_discovers_by_explicit_path() {
    let root = scratch("by-path");
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let (_obj_path, obj_sha) = garbage_object(&root);
    let lane = root.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    let file = lane.join(format!("{SNP_ID}.json"));
    std::fs::write(&file, snp_body(&config, &btf, &obj_sha, &arch, pages)).expect("snp body");
    let found = discover_journal_binding(
        root.to_str().expect("utf-8"),
        file.to_str().expect("utf-8"),
        true,
    )
    .expect("SNP profile discovers by explicit path");
    assert_eq!(found.profile_id, SNP_ID);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn provisional_default_preserved_beside_snp() {
    // No explicit selection still resolves the carried
    // provisional candidate, even with the SNP profile
    // present beside it.
    let root = scratch("default");
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let (_obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &candidate_body(),
    );
    let found = discover_journal_binding(root.to_str().expect("utf-8"), "", false)
        .expect("provisional default discovers");
    assert_eq!(found.profile_id, JOURNAL_CANDIDATE_ID);
    assert_eq!(found.status, "unadmitted");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn unknown_journal_id_fails_closed() {
    let root = scratch("unknown");
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &candidate_body(),
    );
    assert!(
        discover_journal_binding(root.to_str().expect("utf-8"), "no-such-journal-id", true)
            .is_err(),
        "unknown journal id must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_tampered_contract_refuses_invalid() {
    let root = scratch("tamper");
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let (_obj_path, obj_sha) = garbage_object(&root);
    let forged = snp_body(&config, &btf, &obj_sha, &arch, pages).replacen(
        "memveil-journal-profile/1",
        "forged/9",
        1,
    );
    let lane = root.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    let file = lane.join(format!("{SNP_ID}.json"));
    std::fs::write(&file, forged).expect("forged body");
    assert!(
        discover_journal_binding(
            root.to_str().expect("utf-8"),
            file.to_str().expect("utf-8"),
            true
        )
        .is_err(),
        "tampered SNP contract must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_candidate_class_never_valid() {
    // The word `candidate` never appears as an evidence
    // class: it labels only the separate capability and
    // catalogue record, never this axis.
    let root = scratch("class");
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let (_obj_path, obj_sha) = garbage_object(&root);
    let mislabeled = snp_body(&config, &btf, &obj_sha, &arch, pages).replacen(
        "\"evidence_class\": \"admitted\"",
        "\"evidence_class\": \"candidate\"",
        1,
    );
    let lane = root.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    let file = lane.join(format!("{SNP_ID}.json"));
    std::fs::write(&file, mislabeled).expect("mislabeled body");
    assert!(
        discover_journal_binding(
            root.to_str().expect("utf-8"),
            file.to_str().expect("utf-8"),
            true
        )
        .is_err(),
        "candidate evidence class must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_mismatched_object_refuses_binding() {
    // An explicit SNP selection whose object bytes do not
    // match the profile still binds exactly: the object
    // leg refuses before native or output creation.
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let root = scratch("obj");
    let (obj_path, obj_sha) = garbage_object(&root);
    let wrong = "f".repeat(64);
    assert_ne!(wrong, obj_sha, "mismatch fixture must actually mismatch");
    write_profile(
        &root,
        &format!("{SNP_ID}.json"),
        &snp_body(&config, &btf, &wrong, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with("", root.to_str().expect("utf-8"), opts, &mut writer);
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, BINDING_CODE);
    assert!(
        result.fix.contains("object"),
        "object-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    assert!(writer.lines.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_without_snp_evidence_refuses_runtime() {
    // The same image booted without SNP runtime evidence
    // refuses at the runtime-technology leg even when
    // every binding leg matches.
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let root = scratch("runtime");
    let (obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with("", root.to_str().expect("utf-8"), opts, &mut writer);
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, RUNTIME_CODE);
    assert!(
        result.fix.contains("runtime") || result.fix.contains("SNP"),
        "runtime-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    assert!(writer.lines.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_mixed_without_snp_evidence_refuses_runtime() {
    // Mixed ordinary/journal selections refuse at the same
    // runtime leg before any ordinary admission runs.
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let root = scratch("mixed");
    let (obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "attempt-trace,conversion-journal".to_string(),
        profile: SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with("", root.to_str().expect("utf-8"), opts, &mut writer);
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, RUNTIME_CODE);
    assert!(!out.exists());
    assert!(!writer.created);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_unadmitted_status_refuses_despite_admitted_class() {
    // Binding status and evidence class are separate axes:
    // the admitted class never admits an unadmitted
    // status. (The reverse pin lives in
    // `journal_matrix::dispatch_admitted_profile_with_rebound_evidence_reaches_native`,
    // where admitted status with the provisional class
    // still reaches native.)
    let Some((_release, arch, pages, config, btf)) = live_bindings() else {
        eprintln!("skip: live config/BTF unmeasurable on this host");
        return;
    };
    let root = scratch("status");
    let (obj_path, obj_sha) = garbage_object(&root);
    let unadmitted = snp_body(&config, &btf, &obj_sha, &arch, pages).replacen(
        "\"status\": \"admitted\"",
        "\"status\": \"unadmitted\"",
        1,
    );
    write_profile(&root, &format!("{SNP_ID}.json"), &unadmitted);
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with("", root.to_str().expect("utf-8"), opts, &mut writer);
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, BINDING_CODE);
    assert!(
        result.fix.contains("not admitted"),
        "status-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_subfloor_selection_refuses_floor() {
    // A pre-6.11 release refuses at the floor leg before
    // status, bindings, or runtime matter: the fixture
    // root carries a 6.0 release with its own config and
    // BTF bytes bound exactly, so only the floor can
    // refuse.
    let arch = std::env::consts::ARCH.to_string();
    // SAFETY: sysconf with a valid name; -1 means unknown.
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(pages > 0, "page size must be measurable");
    let root = scratch("subfloor");
    let guest = root.join("guest");
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::create_dir_all(guest.join("sys/kernel/btf")).expect("btf fixture");
    std::fs::create_dir_all(guest.join("boot")).expect("boot fixture");
    std::fs::write(
        guest.join("meta.txt"),
        "arch=x86_64\nrelease=6.0.14-test\neuid=0\n",
    )
    .expect("meta fixture");
    std::fs::write(guest.join("proc/sys/kernel/osrelease"), "6.0.14-test\n").expect("release");
    let config_bytes = b"CONFIG_X86_64=y\nCONFIG_BPF=y\n";
    std::fs::write(guest.join("boot/config-6.0.14-test"), config_bytes).expect("config");
    let btf_bytes = vec![0x42u8; 256];
    std::fs::write(guest.join("sys/kernel/btf/vmlinux"), &btf_bytes).expect("btf");
    let (_obj_path, obj_sha) = garbage_object(&root);
    let obj_path = root.join("garbage.bpf.o");
    write_profile(
        &root,
        &format!("{SNP_ID}.json"),
        &snp_body(
            &sha256_hex(config_bytes),
            &sha256_hex(&btf_bytes),
            &obj_sha,
            &arch,
            pages as u64,
        ),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, BINDING_CODE);
    assert!(
        result.fix.contains("6.11"),
        "floor-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    let _ = std::fs::remove_dir_all(&root);
}
