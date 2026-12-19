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
//! never load, attach, or need privileges. No test reads live
//! config or BTF: discovery tests use fixed documents, and
//! entry-point tests run against controlled fixture evidence
//! roots with fixed release, config, and BTF bytes, so every
//! test exercises its contract on any host with no self-skip.

use memveil::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, WriterSource};
use memveil::capture::run::{RecordOptions, run_collector_with};
use memveil::platform::hash::sha256_hex;
use memveil::platform::journal_profile::{
    JOURNAL_CANDIDATE_ID, JOURNAL_SNP_ID, discover_journal_binding, parse_journal_binding,
};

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

/// Fixed fixture config bytes: entry-point profiles bind
/// their digest exactly, so no test reads live config.
const FIXTURE_CONFIG: &[u8] = b"CONFIG_X86_64=y\nCONFIG_BPF=y\n";

/// Fixed fixture BTF bytes: entry-point profiles bind their
/// digest exactly, so no test reads live BTF.
const FIXTURE_BTF_LEN: usize = 256;

/// Fixed document hashes for discovery-only tests, which
/// need no evidence at all: discovery parses documents,
/// never the host.
fn fixed_hashes() -> (String, String, String) {
    ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32))
}

/// Controlled fixture evidence root: a guest directory with
/// a fixed release, fixed config bytes, and fixed BTF bytes.
/// Only machine architecture and page size come from the
/// live host (host properties dispatch never root-joins,
/// always measurable). The fixture carries no cpuinfo and no
/// guest nodes, so the guest verdict is unknown with no
/// conflict — controlled runtime evidence, never an
/// assumption about the executing host. Returns the guest
/// path with the bound config and BTF digests. Nothing here
/// self-skips.
fn fixture_guest(root: &std::path::Path, release: &str) -> (std::path::PathBuf, String, String) {
    let guest = root.join("guest");
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::create_dir_all(guest.join("sys/kernel/btf")).expect("btf fixture");
    std::fs::create_dir_all(guest.join("boot")).expect("boot fixture");
    let arch = std::env::consts::ARCH.to_string();
    std::fs::write(
        guest.join("meta.txt"),
        format!("arch={arch}\nrelease={release}\neuid=0\n"),
    )
    .expect("meta fixture");
    std::fs::write(
        guest.join("proc/sys/kernel/osrelease"),
        format!("{release}\n"),
    )
    .expect("release");
    std::fs::write(guest.join(format!("boot/config-{release}")), FIXTURE_CONFIG).expect("config");
    let btf_bytes = vec![0x42u8; FIXTURE_BTF_LEN];
    std::fs::write(guest.join("sys/kernel/btf/vmlinux"), &btf_bytes).expect("btf");
    let config = sha256_hex(FIXTURE_CONFIG);
    let btf = sha256_hex(&btf_bytes);
    (guest, config, btf)
}

/// Live host properties dispatch never root-joins: machine
/// architecture and page size, always measurable.
fn host_props() -> (String, u64) {
    let arch = std::env::consts::ARCH.to_string();
    // SAFETY: sysconf with a valid name; -1 means unknown.
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(pages > 0, "page size must be measurable");
    (arch, pages as u64)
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
    // Fixed documents: discovery parses, never the host.
    let root = scratch("cross");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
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
    // Fixed document: discovery needs no live evidence.
    let root = scratch("by-id");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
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
    // Fixed document: discovery needs no live evidence.
    // Explicit paths keep content-based identification: any
    // valid document resolves, whatever its id.
    let root = scratch("by-path");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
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
    // present beside it. Fixed document beside it.
    let root = scratch("default");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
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
fn default_discovery_rejects_swapped_document() {
    // The default resolves the provisional file by name but
    // checks the document's id: a misplaced SNP document at
    // the default path fails closed instead of changing the
    // default to the other profile. Fixed documents.
    let root = scratch("swapdef");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    assert!(
        discover_journal_binding(root.to_str().expect("utf-8"), "", false).is_err(),
        "swapped default document must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn by_id_discovery_rejects_swapped_document() {
    // Symbolic (by-id) selections check the document's id:
    // a misplaced provisional document at the SNP path (and
    // vice versa) fails closed instead of resolving a named
    // selection to the other profile. Fixed documents.
    let root = scratch("swapid");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
    write_profile(&root, &format!("{SNP_ID}.json"), &candidate_body());
    assert!(
        discover_journal_binding(root.to_str().expect("utf-8"), SNP_ID, true).is_err(),
        "provisional document at the SNP path must fail closed"
    );
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    assert!(
        discover_journal_binding(root.to_str().expect("utf-8"), JOURNAL_CANDIDATE_ID, true)
            .is_err(),
        "SNP document at the provisional path must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn explicit_path_keeps_content_based_identification() {
    // Explicit paths resolve whatever valid document they
    // name: the id check applies to default and symbolic
    // selections only. Fixed documents.
    let root = scratch("contentid");
    let lane = root.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    let file = lane.join("renamed-provisional.json");
    std::fs::write(&file, candidate_body()).expect("provisional body");
    let found = discover_journal_binding(
        root.to_str().expect("utf-8"),
        file.to_str().expect("utf-8"),
        true,
    )
    .expect("explicit path resolves its content");
    assert_eq!(found.profile_id, JOURNAL_CANDIDATE_ID);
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
    // Fixed document: discovery needs no live evidence.
    let root = scratch("tamper");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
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
    // catalogue record, never this axis. Fixed document.
    let root = scratch("class");
    let (arch, pages) = host_props();
    let (config, btf, obj_sha) = fixed_hashes();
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
    // Controlled fixture evidence: fixed release, config,
    // and BTF bytes with an unknown guest verdict, so only
    // the object leg can refuse. Typed exit, own code,
    // named fix, no output.
    let root = scratch("obj");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test");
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
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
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
    assert!(!writer.finalized);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_without_snp_evidence_refuses_runtime() {
    // The same image booted without SNP runtime evidence
    // refuses at the runtime-technology leg even when
    // every binding leg matches. Controlled fixture
    // evidence with an unknown guest verdict (no cpuinfo,
    // no nodes, no note): the refusal needs no assumption
    // about the executing host. Typed exit, own code,
    // named fix, no output.
    let root = scratch("runtime");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test");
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
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, RUNTIME_CODE);
    assert!(
        result.fix.contains("runtime"),
        "runtime-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    assert!(writer.lines.is_empty());
    assert!(!writer.finalized);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_mixed_without_snp_evidence_refuses_runtime() {
    // Mixed ordinary/journal selections refuse at the same
    // runtime leg before any ordinary admission runs.
    // Controlled fixture evidence with an unknown guest
    // verdict. Typed exit, own code, no output.
    let root = scratch("mixed");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test");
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
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, RUNTIME_CODE);
    assert!(
        result.fix.contains("runtime"),
        "runtime-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    assert!(writer.lines.is_empty());
    assert!(!writer.finalized);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn snp_unadmitted_status_refuses_despite_admitted_class() {
    // Binding status and evidence class are separate axes:
    // the admitted class never admits an unadmitted
    // status. The reverse pin (admitted status with the
    // provisional class still reaches readiness) lives at
    // the admission layer, independent of the provisional
    // id gate. Controlled fixture evidence. Typed exit,
    // own code, named fix, no output.
    let root = scratch("status");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test");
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
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, BINDING_CODE);
    assert!(
        result.fix.contains("not admitted"),
        "status-leg fix names the gate: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    assert!(writer.lines.is_empty());
    assert!(!writer.finalized);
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
