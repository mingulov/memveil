// SPDX-License-Identifier: GPL-3.0-or-later
//! Original historical policies are templates with a literal profile pin.
//! Exercise the real CLI against a sealed and explicitly synthetic example.
use std::path::Path;
use std::process::Command;

#[test]
fn five_authored_examples_preserve_scope_and_missing_evidence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let capture = root.join("examples/observations-compare/reference");
    let temp = std::env::temp_dir().join(format!(
        "memveil-authored-policy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&temp).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(temp.clone());
    for (name, expected) in [
        ("cleanup-quarantine", "unavailable"),
        ("healthy-sharing", "unavailable"),
        ("incomplete-observation", "unavailable"),
        ("pre-attach-baseline", "inconclusive"),
        ("seeded-sharing", "unavailable"),
    ] {
        let authored = root
            .join("examples/exposure")
            .join(name)
            .join("policy.json");
        let run = |policy: &Path, strict: bool| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_memveil"));
            cmd.args(["report", "--format", "json", "--policy"])
                .arg(policy);
            if strict {
                cmd.arg("--strict");
            }
            cmd.arg(&capture).output().unwrap()
        };
        let refusal = run(&authored, false);
        assert_eq!(refusal.status.code(), Some(2), "{name}");
        assert!(String::from_utf8_lossy(&refusal.stderr).contains("profile mismatch"));
        let src = std::fs::read_to_string(&authored).unwrap();
        assert_eq!(src.matches("\"pinned-at-execution\"").count(), 1);
        let bound = temp.join(format!("{name}.json"));
        std::fs::write(&bound, src.replace("\"pinned-at-execution\"", "\"prof-1\"")).unwrap();
        for (strict, code) in [(false, 0), (true, 4)] {
            let result = run(&bound, strict);
            assert_eq!(
                result.status.code(),
                Some(code),
                "{name}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let out = String::from_utf8(result.stdout).unwrap();
            assert!(out.contains("\"synthetic\": true"));
            assert!(
                out.contains(&format!("\"result\": \"{expected}\"")),
                "{name}: {out}"
            );
            assert!(!out.contains("\"result\": \"conforms\""));
        }
    }
}

#[test]
fn help_distinguishes_explicit_snapshot_request_from_implicit_attempt_channel() {
    for verb in ["record", "top", "qualify"] {
        let r = Command::new(env!("CARGO_BIN_EXE_memveil"))
            .args([verb, "--help"])
            .output()
            .unwrap();
        assert!(r.status.success(), "{verb}");
        let msg = String::from_utf8(r.stdout).unwrap();
        assert!(
            msg.contains("Only mapping-lifecycle and copy-actual imply attempt-trace."),
            "{verb}"
        );
    }
}
