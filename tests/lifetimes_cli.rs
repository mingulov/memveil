// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes CLI pins through the built binary.
//!
//! Real-entry-path selection, mixed-envelope, binding, and replay
//! pins: standalone lifetimes refuses with its own code, the
//! journal+lifetimes mix routes to the journal leg first, the new
//! `--journal-profile` flag selects the journal leg distinctly, and
//! a combined capture replays. All fail before the
//! object-lifetimes implementation lands.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use memveil::model::encode::canonical_commitment;
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;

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
fn mixed_lifetimes_routes_to_journal_leg_first() {
    // The provisional journal profile: the journal leg refuses with its preserved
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
            "--journal-profile",
            "linux-7.0.14-x86-journal-provisional",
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
    // Bind both failure modes to files we control. Selecting a
    // shipped SNP profile on the real host makes the first failed
    // gate depend on its config/BTF/object, not only on technology.
    let scratch = tmp_output("jprof");
    std::fs::create_dir(&scratch).expect("profile fixture directory");
    let invalid = scratch.join("invalid.json");
    std::fs::write(&invalid, "{}").expect("invalid journal profile");
    let missing = scratch.join("missing.json");
    let output = scratch.join("capture");
    let args = [
        "record",
        "--output",
        output.to_str().expect("output path is UTF-8"),
        "--duration",
        "1",
        "--capability",
        "conversion-journal,object-lifetimes",
        "--profile",
        invalid.to_str().expect("profile path is UTF-8"),
    ];
    let mut explicit = args.to_vec();
    explicit.extend(["--journal-profile", missing.to_str().expect("UTF-8")]);
    for (argv, reason) in [
        (args.as_slice(), "candidate profile is invalid"),
        (
            explicit.as_slice(),
            "candidate profile unavailable for this host",
        ),
    ] {
        let out = run(&bin(), argv);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{stderr}");
        assert_eq!(
            stderr,
            format!(
                "memveil record: journal_profile_not_admitted\nmemveil record: fix: {reason}\n"
            )
        );
        assert!(out.stdout.is_empty());
        assert!(!output.exists(), "refusal must create no output");
    }
    std::fs::remove_dir_all(&scratch).expect("remove profile fixture");
}

#[test]
fn live_top_forwards_confidential_profile_selectors() {
    // A guaranteed missing profile is an offline negative control:
    // both verbs must reach profile discovery, never attach or
    // create output. Using the default profile by accident yields
    // a different fix, even though its exit code is also 3.
    let output = tmp_output("top-confidential");
    let missing = output.join("missing.json");
    let output = output.to_str().expect("output path is UTF-8");
    let missing = missing.to_str().expect("profile path is UTF-8");
    for (cap, flag, expected) in [
        (
            "conversion-journal",
            "--journal-profile",
            "journal_profile_not_admitted",
        ),
        (
            "host-interfaces",
            "--host-profile",
            "host_profile_not_admitted",
        ),
        (
            "conversion-journal,object-lifetimes",
            "--journal-profile",
            "journal_profile_not_admitted",
        ),
    ] {
        for verb in ["record", "top"] {
            let option_eq = format!("{flag}={missing}");
            let object_eq = format!("--host-object={missing}");
            let mut args = vec![
                verb,
                "--profiles-dir",
                "profiles",
                "--output",
                output,
                "--duration",
                "1",
                "--capability",
                cap,
            ];
            if verb == "top" {
                args.push(&option_eq);
                if cap == "host-interfaces" {
                    args.push(&object_eq);
                }
            } else {
                args.extend([flag, missing]);
                if cap == "host-interfaces" {
                    args.extend(["--host-object", missing]);
                }
            }
            let result = run(&bin(), &args);
            let stderr = String::from_utf8_lossy(&result.stderr);
            // Live top has no combined view: it refuses the mixed
            // journal selection before profile discovery.
            if verb == "top" && cap == "conversion-journal,object-lifetimes" {
                assert_eq!(result.status.code(), Some(2), "{stderr}");
                assert!(stderr.contains("only on its own"), "{stderr}");
                assert!(!Path::new(output).exists(), "{verb} {cap} created output");
                continue;
            }
            assert_eq!(result.status.code(), Some(3), "{verb} {cap}: {stderr}");
            assert!(
                stderr.contains(&format!("memveil {verb}: {expected}")),
                "{stderr}"
            );
            assert!(
                stderr.contains("candidate profile unavailable for this host"),
                "{stderr}"
            );
            assert!(result.stdout.is_empty(), "{verb} {cap} produced stdout");
            assert!(!Path::new(output).exists(), "{verb} {cap} created output");
        }
    }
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

/// Replace one unique anchored field value in fixture text.
fn replace_once(text: &mut String, old: &str, new: &str, what: &str) {
    assert_eq!(text.matches(old).count(), 1, "unique anchor for {what}");
    *text = text.replacen(old, new, 1);
}

/// String value of a `"key": "value"` field in fixture text.
fn field_value(text: &str, key: &str) -> String {
    let start = text.find(key).expect("known fixture field") + key.len();
    let rest = &text[start..];
    let open = rest.find('"').expect("value opens") + 1;
    let close = rest[open..].find('"').expect("value closes");
    rest[open..open + close].to_string()
}

#[test]
fn combined_terminal_gap_pins_none_arm_ordinary_leg() {
    // Honest discriminating input for the none-arm exit composition:
    // the retained B4 mixed fixture plus the
    // terminal-gap record from the retained f8 fixture, re-stamped
    // onto this session (session, contiguous seq, in-window ts)
    // with its stop/detail payload preserved byte for byte, then
    // resealed over the actual bytes with the session stop block
    // untouched. Strict reports exit 4 on the ordinary leg's
    // partial verdict while the journal leg stays complete, so
    // dropping the ordinary leg from the none-arm max flips the
    // exit to 0. PIN ONLY: run_combined_report is B4 logic and
    // stays unchanged.
    let root = repo_root();
    let base = root.join("tests/fixtures/reader/lifetimes-combined-040-a");
    let untouched = base.to_string_lossy().into_owned();
    let control = run(
        &bin(),
        &["report", "--format", "json", "--strict", untouched.as_str()],
    );
    assert_eq!(
        control.status.code(),
        Some(0),
        "untouched fixture stays exit 0: {}",
        String::from_utf8_lossy(&control.stderr)
    );
    let session_text = std::fs::read_to_string(base.join("session.json")).expect("base session");
    let base_events = std::fs::read(base.join("events.ndjson")).expect("base events");
    assert!(base_events.ends_with(b"\n"));
    assert_eq!(base_events.split(|byte| *byte == b'\n').count(), 5);
    let gap_text =
        std::fs::read_to_string(root.join("tests/fixtures/reader/f8-terminal-gap/events.ndjson"))
            .expect("gap fixture");
    let gap = gap_text
        .lines()
        .find(|line| line.contains("\"kind\": \"gap\""))
        .expect("retained gap record");
    for payload in [
        "\"channel\": \"terminal\"",
        "\"lost_count\": \"2\"",
        "\"window_start_ns\"",
        "\"window_end_ns\"",
    ] {
        assert!(gap.contains(payload), "gap keeps its {payload}");
    }
    let mut stamped = gap.to_string();
    let seq = format!("\"seq\": \"{}\"", field_value(gap, "\"seq\""));
    replace_once(&mut stamped, &seq, "\"seq\": \"4\"", "gap seq");
    replace_once(
        &mut stamped,
        "\"session_id\": \"attempts-3-session\"",
        "\"session_id\": \"lifetimes-combined-040-a\"",
        "gap session",
    );
    replace_once(
        &mut stamped,
        "\"ts_ns\": \"1400000000\"",
        "\"ts_ns\": \"2000000000\"",
        "gap timestamp",
    );
    replace_once(
        &mut stamped,
        "\"schema_version\": \"0.1.2\"",
        "\"schema_version\": \"0.2.0\"",
        "gap version",
    );
    for payload in ["\"channel\": \"terminal\"", "\"lost_count\": \"2\""] {
        assert!(stamped.contains(payload), "re-stamp preserves {payload}");
    }
    let mut events = base_events.clone();
    events.extend_from_slice(stamped.as_bytes());
    events.push(b'\n');
    assert_eq!(events.len(), base_events.len() + stamped.len() + 1);
    let mut session = session_text.clone();
    assert_eq!(field_value(&session, "\"line_count\""), "4");
    assert_eq!(field_value(&session, "\"last_seq\""), "3");
    assert_eq!(field_value(&session, "\"gap\""), "0");
    let old_bytes = field_value(&session, "\"events_bytes\"");
    let old_digest = field_value(&session, "\"events_sha256\"");
    replace_once(
        &mut session,
        &format!("\"events_bytes\": \"{old_bytes}\""),
        &format!("\"events_bytes\": \"{}\"", events.len()),
        "events_bytes",
    );
    replace_once(
        &mut session,
        "\"line_count\": \"4\"",
        "\"line_count\": \"5\"",
        "line_count",
    );
    replace_once(
        &mut session,
        "\"last_seq\": \"3\"",
        "\"last_seq\": \"4\"",
        "last_seq",
    );
    replace_once(
        &mut session,
        &format!("\"events_sha256\": \"{old_digest}\""),
        &format!("\"events_sha256\": \"{}\"", sha256_hex(&events)),
        "events_sha256",
    );
    replace_once(
        &mut session,
        "\"gap\": \"0\"",
        "\"gap\": \"1\"",
        "gap census",
    );
    let parsed = parse_session(session.as_bytes()).expect("resealed session parses");
    let digest = sha256_hex(canonical_commitment(&parsed).expect("canonical").as_bytes());
    replace_once(
        &mut session,
        &parsed.commitment.sealed_sha256,
        &digest,
        "sealed_sha256",
    );
    let dir = tmp_output("terminal-gap");
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("session.json"), &session).expect("write session");
    std::fs::write(dir.join("events.ndjson"), &events).expect("write events");
    let dir_arg = dir.to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &["report", "--format", "json", "--strict", dir_arg.as_str()],
    );
    assert_eq!(
        out.status.code(),
        Some(4),
        "terminal gap drives strict exit 4: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("{\"journal\":{"),
        "combined envelope: {stdout:.120}"
    );
    assert_eq!(
        stdout.matches("\"ordinary\":{").count(),
        1,
        "one ordinary leg"
    );
    assert_eq!(
        stdout.matches("\"name\": \"complete\"").count(),
        1,
        "journal leg complete: {stdout:.400}"
    );
    assert_eq!(
        stdout.matches("\"name\": \"partial_unknown_loss\"").count(),
        1,
        "ordinary leg partial: {stdout:.400}"
    );
    assert_eq!(
        stdout
            .matches("\"integrity\": {\"status\": \"verified\"")
            .count(),
        2,
        "both legs verified: {stdout:.400}"
    );
    assert!(
        stdout.contains("\"verified_events\": \"5\""),
        "the gap line rides inside the seal: {stdout:.400}"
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
