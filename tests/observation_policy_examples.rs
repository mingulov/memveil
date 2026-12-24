// SPDX-License-Identifier: GPL-3.0-or-later
//! The shipped policy and four made-up ones name a literal profile pin.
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
    for (name, sources, expected, observed) in [
        ("cleanup-quarantine", 1, "unavailable", false),
        ("healthy-sharing", 1, "unavailable", false),
        ("incomplete-observation", 2, "unavailable", true),
        ("pre-attach-baseline", 1, "inconclusive", true),
        ("seeded-sharing", 1, "unavailable", false),
    ] {
        // Only this one ships; the others are made-up inputs.
        let folder = if name == "incomplete-observation" {
            "examples/policies"
        } else {
            "tests/fixtures/made-up-policies"
        };
        let authored = root.join(folder).join(format!("{name}.json"));
        let run = |policy: &Path, strict: bool| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_memveil"));
            cmd.args(["report", "--format", "json", "--policy"])
                .arg(policy);
            if strict {
                cmd.arg("--strict");
            }
            cmd.arg(&capture).output().unwrap()
        };
        let src = std::fs::read_to_string(&authored).unwrap();
        assert_eq!(src.matches("\"pinned-at-execution\"").count(), sources);
        let bound = temp.join(format!("{name}.json"));
        std::fs::write(&bound, src.replace("\"pinned-at-execution\"", "\"prof-1\"")).unwrap();
        for (policy, pinned) in [(&authored, false), (&bound, true)] {
            for (strict, code) in [(false, 0), (true, 4)] {
                let result = run(policy, strict);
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
                // The placeholder matches no source. Only a
                // required source that the capture has can mismatch.
                assert_eq!(
                    out.contains("(profile mismatch)"),
                    !pinned && observed,
                    "{name}: {out}"
                );
            }
        }
    }
}

#[test]
fn help_distinguishes_explicit_snapshot_request_from_implicit_attempt_channel() {
    for verb in ["record", "top"] {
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

#[test]
fn positive_queue_finding_remains_proven_when_an_exception_is_incomplete() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let capture = root.join("examples/ordinary-dma-synthetic");
    let policy = root.join("examples/policies/dma-queue-demo.json");
    for (strict, code) in [(false, 0), (true, 5)] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_memveil"));
        cmd.args(["report", "--format", "json", "--policy"])
            .arg(&policy);
        if strict {
            cmd.arg("--strict");
        }
        let result = cmd.arg(&capture).output().unwrap();
        assert_eq!(
            result.status.code(),
            Some(code),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let out = String::from_utf8(result.stdout).unwrap();
        let proved = out
            .lines()
            .find(|line| line.contains("\"rule_id\": \"no-queue-use\""))
            .unwrap();
        let allowed = out
            .lines()
            .find(|line| line.contains("\"rule_id\": \"device-peer-permitted\""))
            .unwrap();
        assert!(proved.contains("\"result\": \"violates\"") && proved.contains("dmq-1-1-use"));
        assert!(
            allowed.contains("\"result\": \"inconclusive\"")
                && allowed.contains("device-peer-permitted:observed-device-peer")
        );
        assert!(allowed.contains("\"detail_gaps\": [\"dma-virtio-paths\"]"));
        assert!(
            out.contains("\"synthetic\": true") && out.contains("\"commitment\": \"verified\"")
        );
    }
}
