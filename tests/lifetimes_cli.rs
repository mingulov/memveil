// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes CLI pins through the built binary.
//!
//! Real-entry-path selection, mixed-envelope, binding, and replay
//! pins: standalone lifetimes refuses with its own code, the
//! journal+lifetimes mix routes to the journal leg first, the new
//! `--journal-profile` flag selects the journal leg distinctly, and
//! a 0.3.1 combined capture replays. All fail before the
//! object-lifetimes implementation lands.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run(bin: &Path, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("run binary")
}

fn tmp_output(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!("memveil-lt-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    tmp
}

#[test]
fn standalone_lifetimes_refuses_own_code() {
    let outdir = tmp_output("standalone");
    let outdir = outdir.to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &[
            "record",
            "--output",
            outdir.as_str(),
            "--duration",
            "1",
            "--profiles-dir",
            "profiles",
            "--capability",
            "object-lifetimes",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("code: lifetimes_profile_not_admitted"),
        "stderr: {stderr}"
    );
    assert!(
        !Path::new(&outdir).exists(),
        "refusal must create no output"
    );
}

#[test]
fn mixed_lifetimes_routes_to_journal_leg_first() {
    // Default profiles: the journal leg refuses with its preserved
    // case-(i) code (the mixed-envelope refusal is retired for this
    // selection only); atomic, no output created.
    let outdir = tmp_output("mixed");
    let outdir = outdir.to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &[
            "record",
            "--output",
            outdir.as_str(),
            "--duration",
            "1",
            "--profiles-dir",
            "profiles",
            "--capability",
            "conversion-journal,object-lifetimes",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The journal leg refuses diagnostic-only (frozen journal
    // shape: no `code:` line); the mixed-envelope refusal is
    // retired for this selection only.
    assert!(
        stderr.contains("memveil record: journal_profile_not_admitted"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("code: journal_profile_not_admitted"),
        "journal leg carries no code line: {stderr}"
    );
    assert!(
        !stderr.contains("mixed-envelope-unsupported"),
        "retired code for this selection: {stderr}"
    );
    assert!(
        !Path::new(&outdir).exists(),
        "refusal must create no output"
    );
}

#[test]
fn explicit_journal_profile_selects_distinctly() {
    // The journal leg binds distinctly: explicit SNP profile without
    // runtime SNP evidence refuses with the journal case-(ii) code.
    let outdir = tmp_output("jprof");
    let outdir = outdir.to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &[
            "record",
            "--output",
            outdir.as_str(),
            "--duration",
            "1",
            "--profiles-dir",
            "profiles",
            "--capability",
            "conversion-journal,object-lifetimes",
            "--journal-profile",
            "linux-7.0.14-x86-journal-snp",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("memveil record: journal_runtime_technology_not_bound"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("code: journal_runtime_technology_not_bound"),
        "journal leg carries no code line: {stderr}"
    );
    assert!(
        !Path::new(&outdir).exists(),
        "refusal must create no output"
    );
}

#[test]
fn combined_capture_replays() {
    let dir = repo_root().join("tests/fixtures/reader/lifetimes-combined-040-a");
    let dir = dir.to_string_lossy().into_owned();
    let out = run(&bin(), &["report", "--format", "text", dir.as_str()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn shipped_record_has_no_charge_override_path() {
    // The charge override compiles into the test-only harness
    // alone: the shipped record refuses the flag as unknown and
    // no shipped help names it.
    let outdir = tmp_output("override");
    let outdir = outdir.to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &[
            "record",
            "--override-charge",
            "ordinary=1",
            "--output",
            outdir.as_str(),
            "--duration",
            "1",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown option: --override-charge"),
        "stderr: {stderr}"
    );
    for args in [&["record", "--help"][..], &["--help"][..]] {
        let help = run(&bin(), args);
        assert_eq!(help.status.code(), Some(0), "args: {args:?}");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&help.stdout),
            String::from_utf8_lossy(&help.stderr)
        );
        assert!(
            !text.contains("--override-charge"),
            "shipped help names no override: {args:?}"
        );
    }
}
