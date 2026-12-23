// SPDX-License-Identifier: GPL-3.0-or-later
//! Budget-harness pins through the test-only harness binary.
//!
//! The harness enters shared collector startup below admission with
//! substituted charges and stub loader bodies (no BPF loads, so the
//! rows run offline): over budget refuses with the guard-refusal
//! record and zero loader markers; fit timelines order the guard
//! line before one marker per selected loader. Fails to build until
//! the harness target lands.

use std::path::PathBuf;
use std::process::{Command, Output};

fn harness() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil-budget-harness"))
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

fn guard_field(stderr: &str, verdict: &str, field: &str) -> u64 {
    let prefix = format!("budget verdict={verdict} ");
    let at = stderr
        .find(&prefix)
        .unwrap_or_else(|| panic!("missing guard line: {stderr}"));
    let rest = &stderr[at..];
    let line_end = rest.find('\n').unwrap_or(rest.len());
    for token in rest[..line_end].split(' ') {
        if let Some(value) = token.strip_prefix(&format!("{field}=")) {
            return value
                .parse()
                .unwrap_or_else(|_| panic!("{field} parses: {token}"));
        }
    }
    panic!("missing {field} in guard line: {stderr}");
}

fn guard_total(stderr: &str, verdict: &str) -> u64 {
    guard_field(stderr, verdict, "total")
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
    // Only the ordinary declared charge is substituted;
    // journal and lifetimes keep theirs, and per-CPU
    // charges scale by the live count the line prints.
    let cpus = guard_field(&stderr, "over-budget", "cpus");
    let expected = 2147483648 + 8815120 + 11321628 + 8 * cpus + 2336 * cpus;
    assert_eq!(guard_total(&stderr, "over-budget"), expected);
    assert!(expected > 1073741824);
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
fn diagnostic_mode_adds_only_its_lines() {
    // Pinned pair: the mode controls only the added
    // diagnostic. Same selection with the mode off behaves
    // identically (exit, stdout) with silent stderr; with
    // the mode on, stderr gains exactly the guard line and
    // one marker per selected loader.
    let args = ["--loaders", "ordinary,journal,lifetimes"];
    let off = Command::new(harness())
        .args(args)
        .current_dir(repo_root())
        .env_remove("MEMVEIL_BUDGET_DIAG")
        .output()
        .expect("run harness");
    let on = Command::new(harness())
        .args(args)
        .current_dir(repo_root())
        .env("MEMVEIL_BUDGET_DIAG", "1")
        .output()
        .expect("run harness");
    assert_eq!(off.status.code(), Some(0));
    assert_eq!(on.status.code(), Some(0));
    assert_eq!(off.stdout, on.stdout);
    assert!(String::from_utf8_lossy(&off.stderr).is_empty());
    let on_stderr = String::from_utf8_lossy(&on.stderr).into_owned();
    let lines: Vec<&str> = on_stderr.lines().collect();
    assert_eq!(lines.len(), 4, "guard plus three markers");
    assert!(lines[0].starts_with("budget verdict=fit"));
    // Any other value, including empty, is off.
    for value in ["0", "yes", ""] {
        let out = Command::new(harness())
            .args(args)
            .current_dir(repo_root())
            .env("MEMVEIL_BUDGET_DIAG", value)
            .output()
            .expect("run harness");
        assert_eq!(out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&out.stderr).is_empty(),
            "value {value:?} must stay silent"
        );
    }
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
    assert!(
        !stderr[..guard].contains("loader-enter"),
        "a marker preceding the guard fails: {stderr}"
    );
    let mut cursor = guard;
    for id in ["ordinary", "journal", "lifetimes"] {
        let marker = format!("loader-enter id={id}");
        let at = stderr[cursor..]
            .find(&marker)
            .unwrap_or_else(|| panic!("missing {marker}: {stderr}"));
        cursor += at + marker.len();
    }
}
