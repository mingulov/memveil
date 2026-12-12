// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes admission pins through the record entry point.
//!
//! Controlled fixture evidence roots (never the live host):
//! a passing SNP runtime with a failing live binding refuses
//! case (i) before startup, with zero loader calls and zero
//! output.

use memveil::capture::lifetimes::LIFETIMES_PROFILE_NOT_ADMITTED;
use memveil::capture::live::LiveWriter;
use memveil::capture::run::{RecordOptions, run_collector_with};
use memveil::platform::evidence::detect_environment;
use memveil::platform::reader::open_evidence_reader;

fn repo_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn copy_tree(src: &std::path::Path, dest: &std::path::Path) {
    for entry in std::fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("fixture entry");
        let target = dest.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            std::fs::create_dir_all(&target).expect("fixture subdir");
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("fixture file");
        }
    }
}

/// Fixture root with a passing SNP runtime and a failing
/// lifetimes binding: the proven scan layout (kernel gate
/// passes, fixture BTF carries no set_memory_* functions)
/// plus release, SNP cpu flags, and the SEV guest node.
fn snp_failing_binding_root(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    let guest = root.join("guest");
    std::fs::create_dir_all(&guest).expect("guest dir");
    copy_tree(&repo_root().join("tests/fixtures/scan/ok"), &guest);
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::write(guest.join("proc/sys/kernel/osrelease"), "7.0.0-test\n").expect("release");
    std::fs::write(
        guest.join("proc/cpuinfo"),
        "processor\t: 0\nflags\t\t: fpu vme hypervisor sev sev_snp\n",
    )
    .expect("cpuinfo");
    std::fs::create_dir_all(guest.join("dev")).expect("dev fixture");
    std::fs::write(guest.join("dev/sev-guest"), []).expect("sev node");
    guest
}

#[test]
fn passing_runtime_failing_binding_refuses_before_startup() {
    // Tier-2 F5: the guest verdict passes SNP while the live
    // BTF binding fails. Admission refuses case (i) before
    // startup: exit 3, the binding code, no output
    // directory, and zero loader calls. Loaders run only
    // inside startup after admission, so an exit-3 refusal
    // proves no loader entry; any loader attempt would fail
    // loudly unprivileged with a different exit.
    let guest = snp_failing_binding_root("f5");
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    let env = detect_environment(&reader);
    assert_eq!(env.guest.tech, "snp", "fixture runtime passes");
    assert!(env.guest.conflict.is_empty(), "fixture runtime clean");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/lifetimes/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes".to_string(),
        profile: doc,
        has_profile: true,
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        repo_root().join("profiles").to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.code, LIFETIMES_PROFILE_NOT_ADMITTED);
    assert!(
        result.diagnostic.contains("live check failed"),
        "binding leg refuses: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}
