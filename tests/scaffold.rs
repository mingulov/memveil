// SPDX-License-Identifier: GPL-3.0-or-later
use std::process::Command;

#[test]
fn binary_version_prints_engine_version() {
    let bin = env!("CARGO_BIN_EXE_memveil");
    for flag in ["--version", "version"] {
        let output = Command::new(bin)
            .arg(flag)
            .output()
            .expect("run memveil binary");
        assert!(
            output.status.success(),
            "flag {flag} exited with {}",
            output.status
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "memveil-0.7.0-dev\n",
            "flag {flag} must print ENGINE_VERSION"
        );
    }
}

#[test]
fn version_ignores_trailing_args() {
    // Words after `version` are
    // accepted, not an invalid-usage error.
    let bin = env!("CARGO_BIN_EXE_memveil");
    for flag in ["--version", "version"] {
        let output = Command::new(bin)
            .arg(flag)
            .arg("extra")
            .arg("--bogus")
            .output()
            .expect("run memveil binary");
        assert_eq!(
            output.status.code(),
            Some(0),
            "flag {flag} with trailing args exited with {}",
            output.status
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "memveil-0.7.0-dev\n",
            "flag {flag} with trailing args must print ENGINE_VERSION"
        );
    }
}

#[test]
fn usage_paths_exit_invalid() {
    // No verb and an unknown verb both print the usage text to
    // stderr and exit 2 (EXIT_INVALID), leaving stdout empty.
    let bin = env!("CARGO_BIN_EXE_memveil");
    let bare = Command::new(bin).output().expect("run memveil binary");
    assert_eq!(
        bare.status.code(),
        Some(2),
        "bare argv exits {}",
        bare.status
    );
    assert!(bare.stdout.is_empty(), "bare argv must leave stdout empty");
    let usage = String::from_utf8_lossy(&bare.stderr);
    assert!(
        usage.starts_with("usage: memveil <"),
        "bare argv must print usage, got {usage:?}"
    );
    let bogus = Command::new(bin)
        .arg("bogus-verb")
        .output()
        .expect("run memveil binary");
    assert_eq!(
        bogus.status.code(),
        Some(2),
        "unknown verb exits {}",
        bogus.status
    );
    assert!(
        bogus.stdout.is_empty(),
        "unknown verb must leave stdout empty"
    );
    assert_eq!(
        String::from_utf8_lossy(&bogus.stderr),
        format!("memveil: unknown command: bogus-verb\n{usage}"),
        "unknown verb must be named before the same usage text"
    );
}

#[test]
fn support_text_is_one_sentence() {
    let help = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_memveil"))
            .args(args)
            .output()
            .expect("run memveil binary");
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).expect("utf-8 help")
    };
    let usage = help(&["--help"]);
    // The help folds the sentence, the pages do not.
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let line = flat(&usage);
    let line = &line[line.find("Tested on ").expect("the support line")..];
    let end = " on a real guest.";
    let line = &line[..line.find(end).expect("its end") + end.len()];
    let doc = |name: &str| {
        std::fs::read_to_string(format!("{}/{name}", env!("CARGO_MANIFEST_DIR")))
            .unwrap_or_else(|e| panic!("read {name}: {e}"))
    };
    let surfaces = [
        ("docs/support.md", doc("docs/support.md")),
        (
            "docs/exposure-coverage.md",
            doc("docs/exposure-coverage.md"),
        ),
        ("docs/quickstart.md", doc("docs/quickstart.md")),
        ("README.md", doc("README.md")),
        ("--help", usage.clone()),
        ("record --help", help(&["record", "--help"])),
        ("report --help", help(&["report", "--help"])),
    ];
    for (name, text) in surfaces {
        assert!(flat(&text).contains(line), "{name} lacks the support line");
        for stale in [
            "None of the capabilities ship yet",
            "No confidential cell is admitted yet",
            "Live collection is\nunqualified",
            "remains unqualified",
            "still unqualified",
        ] {
            let flat = text.replace('\n', " ");
            assert!(
                !text.contains(stale) && !flat.contains(&stale.replace('\n', " ")),
                "{name} still says {stale:?}"
            );
        }
    }
}
