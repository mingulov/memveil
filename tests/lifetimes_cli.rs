// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes CLI pins through the built binary.
//!
//! Selection and binding through the real entry path: lifetimes
//! refuses with its own code, and `record` and `top` both take the
//! profile that `--profile` names.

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
    // Without the packaged SNP document no profile binds the leg.
    let outdir = tmp_output("standalone");
    let outdir = outdir.to_string_lossy().into_owned();
    let profiles = tmp_output("standalone-profiles");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    let mut manifest = String::new();
    for name in std::fs::read_to_string("profiles/manifest.txt")
        .expect("manifest")
        .lines()
        .filter(|name| *name != "linux-7.0.14-x86-lifetimes-snp.json")
    {
        std::fs::copy(Path::new("profiles").join(name), profiles.join(name)).expect("profile");
        manifest += name;
        manifest += "\n";
    }
    std::fs::write(profiles.join("manifest.txt"), manifest).expect("manifest");
    let profiles = profiles.to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &[
            "record",
            "--output",
            outdir.as_str(),
            "--duration",
            "1",
            "--profiles-dir",
            profiles.as_str(),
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
fn live_top_forwards_the_profile_selector() {
    // A guaranteed missing profile is an offline negative control:
    // both verbs must reach profile discovery, never attach or
    // create output. Using the default profile by accident yields
    // a different fix, even though its exit code is also 3.
    let output = tmp_output("top-confidential");
    let missing = output.join("missing.json");
    let output = output.to_str().expect("output path is UTF-8");
    let missing = missing.to_str().expect("profile path is UTF-8");
    for verb in ["record", "top"] {
        let option_eq = format!("--profile={missing}");
        let mut args = vec![
            verb,
            "--profiles-dir",
            "profiles",
            "--output",
            output,
            "--duration",
            "1",
            "--capability",
            "object-lifetimes",
        ];
        if verb == "top" {
            args.push(&option_eq);
        } else {
            args.extend(["--profile", missing]);
        }
        let result = run(&bin(), &args);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(3), "{verb}: {stderr}");
        assert!(
            stderr.contains(&format!("memveil {verb}: unknown --profile: missing.json")),
            "{stderr}"
        );
        assert!(
            stderr.contains("code: lifetimes_profile_not_admitted"),
            "{stderr}"
        );
        assert!(result.stdout.is_empty(), "{verb} produced stdout");
        assert!(!Path::new(output).exists(), "{verb} created output");
    }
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
