// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes CLI pins through the built binary.
//!
//! Selection and binding through the real entry path: lifetimes
//! refuses with its own code.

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
fn a_refused_record_leaves_nothing() {
    let output = tmp_output("confidential");
    let output = output.to_str().expect("output path is UTF-8");
    let mut args = vec!["record", "--output", output, "--duration", "1"];
    args.extend(["--capability", "object-lifetimes"]);
    let result = run(&bin(), &args);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("\nmemveil") && stderr.contains("fix: "),
        "{stderr}"
    );
    assert!(result.stdout.is_empty(), "stdout is not empty");
    assert!(!Path::new(output).exists(), "output was created");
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
