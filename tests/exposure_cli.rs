// SPDX-License-Identifier: GPL-3.0-or-later
//! Contract tests of `report` and `report --since`.

use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::exposure::{BaselineSample, CoverageSource, example_quality};
use memveil::model::integrity::integrity_kind_index;
use memveil::model::session::{Session, parse_session};
use memveil::model::validate::COMMITMENT_MISSING;
use memveil::platform::hash::sha256_hex;
use std::path::PathBuf;
use std::process::Command;

const LIVE_A_SESSION: &str = include_str!("fixtures/reader/exposure-030-live-a/session.json");
const LIVE_A_EVENTS: &str = include_str!("fixtures/reader/exposure-030-live-a/events.ndjson");

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Mint one capture directory from a recorded live session:
/// distinct session id, caller edits, settled terminal and
/// version-3 seal on request, and a recomputed event digest.
/// Every event line carries the base session id exactly once.
fn mint_capture_from(
    base_session: &str,
    base_events: &str,
    dir_prefix: &str,
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    let mut session = parse_session(base_session.as_bytes()).expect("base parses");
    let base_id = std::mem::replace(&mut session.session_id, format!("w-{tag}"));
    // A recording made here holds no ids of an older one.
    session.old_ids.clear();
    edit(&mut session);
    if settle {
        session.q_terminal.status = "complete_for_scope".to_string();
        session.q_terminal.has_loss_count = true;
        session.q_terminal.loss_count = 0;
    }
    let mut events = base_events.to_string();
    assert_eq!(
        events.matches(base_id.as_str()).count(),
        events.lines().count()
    );
    events = events.replace(base_id.as_str(), &session.session_id);
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    if seal_v3 {
        session.commitment.version = "3".to_string();
        let bytes = canonical_commitment(&session).expect("v3 bytes");
        session.commitment.sealed_sha256 = sha256_hex(bytes.as_bytes());
        session.has_commitment = true;
    } else {
        session.has_commitment = false;
    }
    let text = encode_session(&session).expect("session encodes");
    let dir =
        std::env::temp_dir().join(format!("memveil-{dir_prefix}-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("session.json"), text).expect("write session");
    std::fs::write(dir.join("events.ndjson"), events).expect("write events");
    dir
}

/// Mint one capture directory from the recorded live census session.
fn mint_census_capture(
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_capture_from(
        LIVE_A_SESSION,
        LIVE_A_EVENTS,
        "census",
        tag,
        settle,
        seal_v3,
        edit,
    )
}

// Synthetic interval fixtures only: source rows and samples model
// separate observed windows, not a live or confidential-guest claim.
fn add_two_census_intervals(session: &mut Session) {
    session.synthetic = true;
    session.capture_mode = "synthetic".to_string();
    let origin = session.window_start_ns;
    for (sample_id, offset, value) in [
        ("direct-map-baseline", 100u64, 10u64),
        ("direct-map-close", 300u64, 20u64),
    ] {
        let start = origin + offset;
        let end = start + 100;
        session.exposure.sources.push(CoverageSource {
            source_id: "direct-map-census".to_string(),
            capability: "census".to_string(),
            subject_id: "guest-direct-map".to_string(),
            platform_cell: "ordinary-linux".to_string(),
            address_namespace: "guest_physical".to_string(),
            phase: "observed".to_string(),
            status: "available".to_string(),
            reason: "none".to_string(),
            window_start_ns: start,
            window_end_ns: end,
            quality: example_quality(),
        });
        session.exposure.samples.push(BaselineSample {
            sample_id: sample_id.to_string(),
            source_id: "direct-map-census".to_string(),
            start_time: start,
            end_time: end,
            scope: "guest-view".to_string(),
            counts: vec![("direct-4k-slots".to_string(), value)],
            units: "count".to_string(),
            visited: value,
            returned: value,
            bounded: false,
            atomicity: "interval".to_string(),
            quality: example_quality(),
        });
    }
}

#[test]
fn assessment_command_states_the_shared_total() {
    let capture = mint_census_capture("shared-total", true, true, |session| {
        add_two_census_intervals(session);
        session.env_mode = "sev_snp".to_string();
        session.env_detection = "kernel_reported".to_string();
        for row in &mut session.exposure.sources {
            row.platform_cell = "sev-snp".to_string();
            if row.source_id == "direct-map-census" {
                for channel in &mut row.quality {
                    channel.status = "complete_for_scope".to_string();
                    channel.loss = None;
                }
            }
        }
        let quality = session
            .exposure
            .sources
            .last()
            .expect("row")
            .quality
            .clone();
        let close = session.exposure.samples.last_mut().expect("close");
        close.quality = quality;
        close.visited = 1_310_720;
        close.returned = 1_310_720;
        close.counts = [
            ("direct-1g-leaves", 0),
            ("direct-2m-leaves", 1929),
            ("direct-4k-slots", 21_603),
            ("direct-enc-marked-slots", 943_289),
            ("direct-unmapped-slots", 301_469),
        ]
        .map(|(name, n)| (name.to_string(), n))
        .to_vec();
    });
    let assess = |extra: &[&str]| {
        let out = Command::new(bin())
            .args(["report", "--assessment"])
            .args(extra)
            .arg(&capture)
            .output()
            .expect("run binary");
        let errors = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{errors}");
        String::from_utf8(out.stdout).expect("utf8")
    };
    let text = assess(&[]);
    assert!(
        text.contains("257.7 MiB of 3.85 GiB mapped RAM (6.5%) at the end of the recording"),
        "{text}"
    );
    assert!(text.contains(" direct-map-census=available "), "{text}");
    assert!(
        text.contains("the kernel image's decrypted section"),
        "{text}"
    );
    let json = assess(&["--format", "json"]);
    assert!(
        json.contains("\"shared-bytes\":\"270180352\",\"mapped-bytes\":\"4133892096\""),
        "{json}"
    );
}

fn run_since(words: &[&std::ffi::OsStr]) -> (Option<i32>, String, String) {
    let out = Command::new(bin())
        .arg("report")
        .args(words)
        .output()
        .expect("runs");
    let text = |raw: Vec<u8>| String::from_utf8(raw).expect("UTF-8");
    (out.status.code(), text(out.stdout), text(out.stderr))
}

#[test]
fn report_since_says_what_changed() {
    let old = mint_census_capture("since-a", false, true, |_| ());
    let release = |s: &mut Session| {
        let mut items = s.evidence.iter_mut();
        let item = items.find(|e| e.source == "kernel.release");
        item.expect("release").interpretation = "9.9.9-later".to_string();
    };
    let new = mint_census_capture("since-b", false, true, release);
    let since = std::ffi::OsStr::new("--since");
    let strict = std::ffi::OsStr::new("--strict");
    let (code, text, err) = run_since(&[since, old.as_os_str(), new.as_os_str()]);
    assert_eq!((code, err.as_str()), (Some(0), ""), "{text}");
    assert!(text.starts_with("earlier: w-since-a, "), "{text}");
    assert!(text.contains("\nlater: w-since-b, "), "{text}");
    assert!(text.contains("\nCHANGED SINCE LAST\n"), "{text}");
    assert!(text.contains(" -> 9.9.9-later\n"), "{text}");
    // Recorded before these facts were: unknown, never the same.
    assert!(text.contains("platform       unknown"), "{text}");
    assert!(text.contains("configuration  unknown"), "{text}");
    let (code, same, _) = run_since(&[new.as_os_str(), strict, since, old.as_os_str()]);
    assert_eq!((code, same), (Some(4), text));
}

/// The parts about sharing are left out on such a machine, never silently.
#[test]
fn report_since_says_why_sharing_is_not_compared() {
    use memveil::model::fingerprint::GuestFacts;
    let on = |tag: &str, hypervisor: &str| {
        mint_census_capture(tag, false, true, |s: &mut Session| {
            s.env_mode = "none".into();
            s.env_detection = "kernel_reported".into();
            s.exposure.guest_facts = Some(GuestFacts {
                cpu_family: "GenuineIntel-6".into(),
                hypervisor: hypervisor.into(),
                ..GuestFacts::default()
            });
        })
    };
    let since = std::ffi::OsStr::new("--since");
    let strict = std::ffi::OsStr::new("--strict");
    for (hypervisor, why) in [
        ("kvm", "no memory encryption"),
        ("none", "no hypervisor is reported"),
    ] {
        let old = on(&format!("since-old-{hypervisor}"), hypervisor);
        let new = on(&format!("since-new-{hypervisor}"), hypervisor);
        let (code, text, _) = run_since(&[strict, since, old.as_os_str(), new.as_os_str()]);
        assert_eq!(code, Some(4), "{text}");
        let line = format!("\n  sharing        unknown  not compared: {why}\n");
        assert!(text.contains(&line), "{text}");
        assert!(!text.contains("not supported") && !text.contains("shared total"));
    }
}

#[test]
fn report_since_says_how_the_guests_or_the_order_differ() {
    use memveil::model::fingerprint::GuestFacts;
    let size = |s: &mut Session, gib| {
        s.exposure.guest_facts = Some(GuestFacts {
            ram_class_gib: gib,
            ..GuestFacts::default()
        });
    };
    let small = mint_census_capture("ram-4", false, true, |s| size(s, 4));
    let large = mint_census_capture("ram-8", false, true, |s| size(s, 8));
    let since = std::ffi::OsStr::new("--since");
    let (code, text, err) = run_since(&[since, small.as_os_str(), large.as_os_str()]);
    assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("4 GiB and 8 GiB"), "{err}");
    let late = mint_census_capture("late", false, true, |s| s.window_start_ns += 1);
    let first = mint_census_capture("first", false, true, |_| ());
    let (code, text, err) = run_since(&[since, late.as_os_str(), first.as_os_str()]);
    assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("swap the two directories"), "{err}");
    let (code, _, err) = run_since(&[since, first.as_os_str(), late.as_os_str()]);
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn report_since_refuses_what_it_cannot_compare() {
    let old = mint_census_capture("refuse-a", false, true, |_| ());
    let bare = mint_census_capture("refuse-b", false, false, |_| ());
    let other = mint_census_capture("refuse-c", false, true, |s| s.env_mode = "tdx".into());
    let nowhere = old.join("nothing");
    let (old, bare) = (old.as_os_str(), bare.as_os_str());
    let word = std::ffi::OsStr::new;
    let since = word("--since");
    for (words, want) in [
        (vec![since, old], "missing capture directory"),
        (vec![since], "--since needs a capture directory"),
        (vec![since, old, old, old], "too many arguments"),
        (vec![since, old, since, old, old], "only once"),
        (
            vec![since, old, old, word("--assessment")],
            "only with --strict",
        ),
        (vec![since, nowhere.as_os_str(), old], "earlier capture"),
        (vec![since, old, nowhere.as_os_str()], "later capture"),
        (vec![since, bare, old], COMMITMENT_MISSING),
        (
            vec![since, old, other.as_os_str()],
            "different confidential modes",
        ),
    ] {
        let (code, text, err) = run_since(&words);
        assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
        assert!(err.contains(want), "{want}: {err}");
    }
}

// Report CLI fixtures over a minted copy of the recorded mapping
// session, which carries inventory fact lines under an available
// mapping row.

const MAPPING_A_SESSION: &str = include_str!("fixtures/reader/mapping-030-live-a/session.json");
const MAPPING_A_EVENTS: &str = include_str!("fixtures/reader/mapping-030-live-a/events.ndjson");

/// Admit boundary-stamped facts: the recorded inventory
/// scanner stamps every fact at its scan end, which is also
/// its coverage row end, but seal binding is half-open, so a
/// fact exactly on the edge binds nothing and the snapshot
/// never verifies. Extending each row end by one nanosecond
/// admits the facts the row covers. Fixture shaping only: the
/// live-recapture writer/seal-boundary ruling owns the
/// boundary itself. When that ruling lands (the writer stamps
/// facts inside the interval), these fixtures drop the +1ns
/// shaping.
fn admit_edge_facts(session: &mut Session) {
    for row in &mut session.exposure.sources {
        row.window_end_ns += 1;
    }
}

/// Mint one mapping capture directory from the recorded live
/// mapping session.
fn mint_mapping_capture(
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_capture_from(
        MAPPING_A_SESSION,
        MAPPING_A_EVENTS,
        "mapping",
        tag,
        settle,
        seal_v3,
        |session| {
            admit_edge_facts(session);
            edit(session);
        },
    )
}

/// Mint one recovered capture directory: a checkpoint-shaped
/// session (unfinalized, checkpoint end, first generation)
/// written as checkpoint.json with no session.json, sealed
/// over the prefix events.
fn mint_checkpoint_capture(tag: &str, edit: impl FnOnce(&mut Session)) -> PathBuf {
    let mut session = parse_session(MAPPING_A_SESSION.as_bytes()).expect("base parses");
    let base_id = std::mem::replace(&mut session.session_id, format!("w-{tag}"));
    admit_edge_facts(&mut session);
    session.finalized = false;
    session.has_end_reason = true;
    session.end_reason = "checkpoint".to_string();
    session.has_checkpoint_generation = true;
    session.checkpoint_generation = 1;
    session.old_ids.clear();
    edit(&mut session);
    let events = MAPPING_A_EVENTS.replace(base_id.as_str(), &session.session_id);
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    session.commitment.version = "3".to_string();
    let bytes = canonical_commitment(&session).expect("v3 bytes");
    session.commitment.sealed_sha256 = sha256_hex(bytes.as_bytes());
    session.has_commitment = true;
    let text = encode_session(&session).expect("session encodes");
    let dir = std::env::temp_dir().join(format!("memveil-checkpoint-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("checkpoint.json"), text).expect("write checkpoint");
    std::fs::write(dir.join("events.ndjson"), events).expect("write events");
    dir
}

fn run_report(args: &[String]) -> std::process::Output {
    Command::new(bin())
        .arg("report")
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("run binary")
}

#[test]
fn report_json_exposure_note_promises_no_version() {
    let dir = mint_mapping_capture("p-note", true, true, |_| {});
    let out = run_report(&[
        "--format".to_string(),
        "json".to_string(),
        dir.to_string_lossy().into_owned(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "Observations describe retained capture-wide evidence, not absence of activity; see session.json exposure and events.ndjson exposure_fact lines for the original records."
        ),
        "omission stays explicit: {stdout:.600}"
    );
}

/// Sealed prefix length committed by a minted checkpoint session.
fn checkpoint_prefix_len(dir: &std::path::Path) -> usize {
    let text = std::fs::read_to_string(dir.join("checkpoint.json")).expect("read checkpoint");
    let key = "\"events_bytes\"";
    let start = text.find(key).expect("prefix length committed") + key.len();
    let tail = text[start..].chars().skip_while(|ch| !ch.is_ascii_digit());
    let digits: String = tail.take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().expect("prefix length parses")
}

// A non-UTF-8 byte past the committed checkpoint prefix is excluded
// bytes: recovery reads the sealed prefix only.
#[test]
fn report_recovery_never_reads_a_bad_tail_byte() {
    let dir = mint_checkpoint_capture("p-tailbytes", |_| {});
    let events_path = dir.join("events.ndjson");
    let mut events = std::fs::read(&events_path).expect("read events");
    events.push(0xc3);
    std::fs::write(&events_path, &events).expect("write tail byte");
    assert_eq!(
        events.len(),
        checkpoint_prefix_len(&dir) + 1,
        "the bad byte rides past the prefix"
    );
    let plain = run_report(&[
        dir.to_string_lossy().into_owned(),
        "--allow-partial".to_string(),
        "--strict".to_string(),
    ]);
    assert_eq!(plain.status.code(), Some(4));
    assert!(!plain.stdout.is_empty());
}

// Two copies of u64::MAX bytes each: the report's u64 counter is withheld,
// never wrapped, and the assessment states the exact sum.
#[test]
fn copy_sums_above_two_to_the_64_are_withheld_or_exact() {
    let dir = repo_root().join("tests/fixtures/copy-recordings/baseline");
    let text = std::fs::read(dir.join("session.json")).expect("session");
    let mut session = parse_session(&text).expect("base parses");
    let first = std::fs::read_to_string(dir.join("events.ndjson"))
        .expect("events")
        .replace(r#""bytes":"4096""#, &format!(r#""bytes":"{}""#, u64::MAX));
    let second = first.replace(r#""seq":"0""#, r#""seq":"1""#);
    assert_ne!(first, second);
    let events = format!("{first}{second}");
    let copy = integrity_kind_index("copy").expect("known kind");
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    session.integrity.line_count = 2;
    session.integrity.last_seq = 1;
    session.integrity.kinds[copy] = 2;
    let bytes = canonical_commitment(&session).expect("commitment bytes");
    session.commitment.sealed_sha256 = sha256_hex(bytes.as_bytes());
    let out = std::env::temp_dir().join(format!("memveil-copy-sum-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).expect("tmpdir");
    let text = encode_session(&session).expect("session encodes");
    std::fs::write(out.join("session.json"), text).expect("write session");
    std::fs::write(out.join("events.ndjson"), events).expect("write events");
    let path = out.to_string_lossy().into_owned();
    let run = |extra: &[&str]| {
        let mut args: Vec<String> = extra.iter().map(|a| a.to_string()).collect();
        args.extend(["--format".into(), "json".into(), path.clone()]);
        let got = run_report(&args);
        assert_eq!(
            got.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&got.stderr)
        );
        String::from_utf8(got.stdout).expect("utf-8")
    };
    let report = run(&[]);
    let row = report
        .split('{')
        .find(|part| part.contains(r#""copy_original_to_bounce_bytes""#))
        .expect("the copy row");
    assert!(row.contains(r#""value": null"#), "{row}");
    assert!(report.contains("Total exceeds u64 range; withheld."));
    let exact = (u128::from(u64::MAX) * 2).to_string();
    assert!(run(&["--assessment"]).contains(&exact), "{exact}");
    std::fs::remove_dir_all(&out).expect("remove only the generated capture");
}

// The real recordings still have the id of a document and a grade. The seal
// covers the ids, and no view shows them. Goes when they are recorded again.
#[test]
fn old_ids_are_sealed_and_never_shown() {
    let dir = repo_root().join("examples/real-capture");
    let session = std::fs::read_to_string(dir.join("session.json")).expect("session");
    assert!(session.contains("\"profile_id\""));
    for format in ["text", "json", "markdown"] {
        let args = ["--format", format, dir.to_str().expect("utf-8")];
        let out = run_report(&args.map(String::from));
        assert_eq!(out.status.code(), Some(0), "{format}");
        let text = String::from_utf8(out.stdout).expect("utf-8");
        assert!(!text.contains("profile_id"), "{format}");
        assert!(!text.contains("grade\""), "{format}");
    }
    let other = session.replacen("\"profile_id\":\"", "\"profile_id\":\"x", 1);
    assert_ne!(other, session);
    let copy = std::env::temp_dir().join(format!("memveil-old-ids-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(&copy).expect("directory");
    std::fs::write(copy.join("session.json"), other).expect("session");
    std::fs::copy(dir.join("events.ndjson"), copy.join("events.ndjson")).expect("events");
    let out = run_report(&[copy.to_string_lossy().into_owned()]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("commitment mismatch"));
    let _ = std::fs::remove_dir_all(&copy);
}
