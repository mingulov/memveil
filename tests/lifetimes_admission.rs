// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes admission pins through the record entry point.
//!
//! Controlled fixture evidence roots (never the live host):
//! a passing SNP runtime with a failing live binding refuses
//! case (i) before startup, with zero loader calls and zero
//! output.

use memveil::capture::lifetimes::{
    LIFETIMES_PROFILE_NOT_ADMITTED, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND,
};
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
/// Minimal synthetic BTF: both `set_memory_*` frozen
/// signatures plus `task_struct`, with or without the
/// `start_boottime` member. Enough for the live
/// signature leg to clear while the layout leg pivots on
/// the member knob.
fn fixture_btf(start_boottime: bool) -> Vec<u8> {
    fn u16(v: u16, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(v: u32, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    // String section: NUL-prefixed, health-checked.
    let strings: &[&str] = &[
        "int",
        "unsigned long",
        "unsigned long long",
        "addr",
        "numpages",
        "set_memory_encrypted",
        "set_memory_decrypted",
        "task_struct",
        "start_boottime",
    ];
    let mut str_offs = Vec::new();
    let mut strtab = vec![0u8];
    for word in strings {
        str_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(word.as_bytes());
        strtab.push(0);
    }
    // Type section: two wrapper FUNCs over one shared
    // prototype, plus the task struct with or without the
    // birth member.
    let mut types = Vec::new();
    // 1: INT int.
    u32(str_offs[0], &mut types);
    u32(0x0100_0000, &mut types);
    u32(4, &mut types);
    u32(0x0100_0020, &mut types);
    // 2: INT unsigned long.
    u32(str_offs[1], &mut types);
    u32(0x0100_0000, &mut types);
    u32(8, &mut types);
    u32(0x40, &mut types);
    // 3: INT unsigned long long.
    u32(str_offs[2], &mut types);
    u32(0x0100_0000, &mut types);
    u32(8, &mut types);
    u32(0x40, &mut types);
    // 4: PROTO int (unsigned long, int).
    u32(0, &mut types);
    u32(0x0d00_0002, &mut types);
    u32(1, &mut types);
    u32(str_offs[3], &mut types);
    u32(2, &mut types);
    u32(str_offs[4], &mut types);
    u32(1, &mut types);
    // 5: FUNC set_memory_encrypted.
    u32(str_offs[5], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(4, &mut types);
    // 6: FUNC set_memory_decrypted.
    u32(str_offs[6], &mut types);
    u32(0x0c00_0000, &mut types);
    u32(4, &mut types);
    // 7: STRUCT task_struct.
    u32(str_offs[7], &mut types);
    u32(
        if start_boottime {
            0x0400_0001
        } else {
            0x0400_0000
        },
        &mut types,
    );
    u32(512, &mut types);
    if start_boottime {
        u32(str_offs[8], &mut types);
        u32(3, &mut types);
        u32(3200, &mut types);
    }
    let mut out = Vec::new();
    u16(0xeb9f, &mut out);
    out.push(1);
    out.push(0);
    u32(24, &mut out);
    u32(0, &mut out);
    u32(types.len() as u32, &mut out);
    u32(types.len() as u32, &mut out);
    u32(strtab.len() as u32, &mut out);
    out.extend_from_slice(&types);
    out.extend_from_slice(&strtab);
    out
}

/// SNP guest root whose BTF carries good wrapper
/// signatures (the lifetimes live leg clears) plus a
/// bound swiotlb tracepoint site (the implied attempt leg
/// clears), so a mixed selection reaches the legacy leg
/// under test.
fn f7_routing_root(tag: &str) -> std::path::PathBuf {
    let root = snp_good_binding_root(tag, false);
    let site = root.join("sys/kernel/tracing/events/swiotlb/swiotlb_bounced");
    std::fs::create_dir_all(&site).expect("tracepoint site dir");
    let model = repo_root().join(
        "tests/fixtures/capabilities/kernel-38-73/sys/kernel/tracing/events/swiotlb/swiotlb_bounced",
    );
    std::fs::copy(model.join("id"), site.join("id")).expect("tracepoint id copies");
    std::fs::copy(model.join("format"), site.join("format")).expect("tracepoint format copies");
    root
}

/// SNP guest root whose BTF carries good wrapper
/// signatures (the live signature leg clears) with the
/// `start_boottime` member present or not.
fn snp_good_binding_root(tag: &str, start_boottime: bool) -> std::path::PathBuf {
    let root = snp_failing_binding_root(tag);
    std::fs::write(
        root.join("sys/kernel/btf/vmlinux"),
        fixture_btf(start_boottime),
    )
    .expect("fixture BTF writes");
    let tracing = root.join("sys/kernel/tracing");
    std::fs::create_dir_all(&tracing).expect("tracefs dir");
    std::fs::write(
        tracing.join("available_filter_functions"),
        "set_memory_encrypted\nset_memory_decrypted\n",
    )
    .expect("filter functions write");
    let sys = root.join("proc/sys/kernel");
    std::fs::create_dir_all(&sys).expect("sys dir");
    std::fs::write(sys.join("ftrace_enabled"), "1").expect("ftrace flag writes");
    root
}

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
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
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

/// Ordinary guest root whose BTF carries good wrapper
/// signatures with the `start_boottime` member: the live
/// signature leg and the layout preflight both clear, so
/// only the runtime leg stands between admission and
/// startup.
fn ordinary_good_binding_root(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let guest = dir.join("guest");
    std::fs::create_dir_all(&guest).expect("guest dir");
    copy_tree(&repo_root().join("tests/fixtures/scan/ok"), &guest);
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::write(guest.join("proc/sys/kernel/osrelease"), "7.0.0-test\n").expect("release");
    std::fs::write(
        guest.join("proc/cpuinfo"),
        "processor\t: 0\nflags\t\t: fpu vme hypervisor\n",
    )
    .expect("cpuinfo");
    std::fs::write(guest.join("sys/kernel/btf/vmlinux"), fixture_btf(true))
        .expect("fixture BTF writes");
    let tracing = guest.join("sys/kernel/tracing");
    std::fs::create_dir_all(&tracing).expect("tracefs dir");
    std::fs::write(
        tracing.join("available_filter_functions"),
        "set_memory_encrypted\nset_memory_decrypted\n",
    )
    .expect("filter functions write");
    std::fs::write(guest.join("proc/sys/kernel/ftrace_enabled"), "1").expect("ftrace flag writes");
    guest
}

/// Scratch profiles directory: the packaged set plus a
/// validated clone of the SNP lifetimes document (same
/// declarations, validated standing, unparseable note so
/// it fails binding).
fn validated_clone_profiles_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltadm-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let profiles = dir.join("profiles");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    copy_tree(&repo_root().join("profiles"), &profiles);
    let snp = std::fs::read_to_string(profiles.join("linux-7.0.14-x86-lifetimes-snp.json"))
        .expect("packaged SNP doc reads");
    let clone = snp
        .replacen(
            "\"profile_id\": \"linux-7.0.14-x86-lifetimes-snp\"",
            "\"profile_id\": \"linux-7.0.14-x86-lifetimes-validated\"",
            1,
        )
        .replacen(
            "\"status\": \"reference-unvalidated\"",
            "\"status\": \"validated\"",
            1,
        );
    assert!(
        clone.contains("linux-7.0.14-x86-lifetimes-validated"),
        "clone re-identified"
    );
    assert!(
        clone.contains("\"status\": \"validated\""),
        "clone validated"
    );
    std::fs::write(
        profiles.join("linux-7.0.14-x86-lifetimes-validated.json"),
        clone,
    )
    .expect("clone writes");
    let manifest = std::fs::read_to_string(profiles.join("manifest.txt")).expect("manifest reads");
    let sep = if manifest.ends_with('\n') { "" } else { "\n" };
    std::fs::write(
        profiles.join("manifest.txt"),
        format!("{manifest}{sep}linux-7.0.14-x86-lifetimes-validated.json\n"),
    )
    .expect("manifest appends");
    profiles
}

#[test]
fn missing_task_member_refuses_binding_before_loader() {
    // Tier-2 r2 F5-reopen: wrapper signatures clear and the
    // SNP runtime passes, but task_struct lacks
    // start_boottime. The passive layout preflight refuses
    // case (i) before runtime admission and startup: exit
    // 3, the binding code, no output, and zero loader
    // calls. Loaders run only inside startup after
    // admission, so an exit-3 refusal proves no loader
    // entry; any loader attempt would fail loudly
    // unprivileged with a different exit.
    let guest = snp_good_binding_root("f5r2", false);
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    let env = detect_environment(&reader);
    assert_eq!(env.guest.tech, "snp", "fixture runtime passes");
    assert!(env.guest.conflict.is_empty(), "fixture runtime clean");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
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
        result.diagnostic.contains("lifetimes offsets unavailable"),
        "layout leg refuses: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn default_lifetimes_skips_usable_candidate_after_validated_fails() {
    // Tier-2 r2 R2-F2: the default lifetimes decision pool
    // holds validated documents only. A validated document
    // that declares the leg but fails binding refuses case
    // (i) — selection never falls through to the usable
    // explicit-only candidate beside it. The explicit ID
    // and path legs on the same fixture still route to
    // that candidate (case (ii) on this ordinary guest),
    // proving explicit selection is preserved.
    let guest = ordinary_good_binding_root("r2f2g");
    let profiles = validated_clone_profiles_dir("r2f2p");
    let reader = open_evidence_reader(guest.to_str().expect("utf-8")).expect("reader opens");
    let env = detect_environment(&reader);
    assert_ne!(env.guest.tech, "snp", "fixture runtime ordinary");
    let out = guest.parent().expect("scratch parent").join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes".to_string(),
        ..Default::default()
    };
    let mut writer = LiveWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        profiles.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(
        result.code, LIFETIMES_PROFILE_NOT_ADMITTED,
        "{}",
        result.diagnostic
    );
    assert!(
        result.diagnostic.contains("binding failed"),
        "validated failure refuses: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    for (leg, profile) in [
        ("id", "linux-7.0.14-x86-lifetimes-snp".to_string()),
        (
            "path",
            profiles
                .join("linux-7.0.14-x86-lifetimes-snp.json")
                .to_str()
                .expect("utf-8")
                .to_string(),
        ),
    ] {
        let out = guest
            .parent()
            .expect("scratch parent")
            .join(format!("cap-{leg}"));
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "object-lifetimes".to_string(),
            profile,
            has_profile: true,
            ..Default::default()
        };
        let mut writer = LiveWriter::new();
        let result = run_collector_with(
            guest.to_str().expect("utf-8"),
            profiles.to_str().expect("utf-8"),
            opts,
            &mut writer,
        );
        assert_eq!(result.exit_code, 3, "{leg}: {}", result.diagnostic);
        assert_eq!(
            result.code, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND,
            "{leg}: {}",
            result.diagnostic
        );
        assert!(!out.exists(), "{leg}: zero output");
    }
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
    let _ = std::fs::remove_dir_all(profiles.parent().expect("scratch parent"));
}

#[test]
fn packaged_lifecycle_selection_routes_to_live_verdict() {
    // Tier-2 r2 F7-reopen: the packaged SNP document binds
    // mapping-lifecycle, so an explicit mixed selection
    // routes past static selection into live verification
    // (which fails here: the fixture BTF carries no swiotlb
    // hooks). Pre-declaration code refuses statically with
    // the generic code instead.
    let guest = f7_routing_root("f7lc");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes,mapping-lifecycle".to_string(),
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
    assert_eq!(result.code, "btf-hook-missing", "{}", result.diagnostic);
    assert!(
        result.diagnostic.contains("live check failed"),
        "live leg judges: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}

#[test]
fn packaged_copy_selection_routes_to_live_verdict() {
    // Tier-2 r2 F7-reopen: the packaged SNP document binds
    // copy-actual, so an explicit mixed selection routes
    // past static selection into live verification (which
    // fails here: the fixture BTF carries no swiotlb
    // hooks). Pre-declaration code refuses statically with
    // the generic code instead.
    let guest = f7_routing_root("f7cp");
    let out = guest.parent().expect("scratch parent").join("cap");
    let doc = repo_root()
        .join("profiles/linux-7.0.14-x86-lifetimes-snp.json")
        .to_str()
        .expect("utf-8")
        .to_string();
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "object-lifetimes,copy-actual".to_string(),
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
    assert_eq!(result.code, "btf-hook-missing", "{}", result.diagnostic);
    assert!(
        result.diagnostic.contains("live check failed"),
        "live leg judges: {}",
        result.diagnostic
    );
    assert!(!out.exists(), "zero output");
    let _ = std::fs::remove_dir_all(guest.parent().expect("scratch parent"));
}
