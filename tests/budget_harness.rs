// SPDX-License-Identifier: GPL-3.0-or-later
//! Budget-harness pins through the test-only harness binary.
//!
//! The harness enters shared collector startup below admission with
//! substituted charges and stub loader bodies (no BPF loads, so the
//! rows run offline): over budget refuses with the guard-refusal
//! record and zero loader markers; fit timelines order the guard
//! line before one marker per selected loader. Fails to build until
//! the harness target lands.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn harness() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil_budget_harness"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> Output {
    Command::new(harness())
        .args(args)
        .current_dir(repo_root())
        .env("MEMVEIL_BUDGET_DIAG", "1")
        .output()
        .expect("run harness")
}

fn guard_total(stderr: &str, verdict: &str) -> u64 {
    let prefix = format!("budget verdict={verdict} total=");
    let at = stderr
        .find(&prefix)
        .unwrap_or_else(|| panic!("missing guard line: {stderr}"));
    let rest = &stderr[at + prefix.len()..];
    let end = rest.find(' ').expect("total field ends");
    rest[..end].parse().expect("total parses")
}

#[test]
fn over_budget_refuses_without_loader_markers() {
    let out = run(&[
        "--loaders",
        "ordinary,journal,lifetimes",
        "--override-charge",
        "ordinary=2147483648",
    ]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("loaders=ordinary,journal,lifetimes"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("ceiling=1073741824"), "stderr: {stderr}");
    assert!(
        guard_total(&stderr, "over-budget") > 1073741824,
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("loader-enter"),
        "refusal must emit zero loader markers: {stderr}"
    );
    assert!(
        stderr.contains("code: aggregate-over-budget"),
        "stderr: {stderr}"
    );
}

#[test]
fn fit_orders_guard_before_loader_markers() {
    let out = run(&["--loaders", "ordinary,journal,lifetimes"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        guard_total(&stderr, "fit") <= 1073741824,
        "stderr: {stderr}"
    );
    let guard = stderr.find("budget verdict=fit").expect("guard line");
    let mut cursor = guard;
    for id in ["ordinary", "journal", "lifetimes"] {
        let marker = format!("loader-enter id={id}");
        let at = stderr[cursor..]
            .find(&marker)
            .unwrap_or_else(|| panic!("missing {marker}: {stderr}"));
        cursor += at + marker.len();
    }
}
