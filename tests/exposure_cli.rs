// SPDX-License-Identifier: GPL-3.0-or-later
//! Contract tests of `report` and `report --since`.

use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::exposure::{BaselineSample, CoverageSource, example_quality};
use memveil::model::integrity::integrity_kind_index;
use memveil::model::session::{EvidenceItem, RecordedSource, Session, parse_session};
use memveil::model::validate::COMMITMENT_MISSING;
use memveil::platform::hash::sha256_hex;
use std::path::PathBuf;
use std::process::Command;

const CENSUS_SESSION: &str = include_str!("fixtures/reader/census-pressure-synthetic/session.json");
const CENSUS_EVENTS: &str = include_str!("fixtures/reader/census-pressure-synthetic/events.ndjson");

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Mint one capture directory from a made-up session:
/// distinct session id, caller edits, settled terminal and
/// a seal on request, and a recomputed event digest.
/// Every event line carries the base session id exactly once.
fn mint_capture_from(
    base_session: &str,
    base_events: &str,
    dir_prefix: &str,
    tag: &str,
    settle: bool,
    seal: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    let mut session = parse_session(base_session.as_bytes()).expect("base parses");
    let base_id = std::mem::replace(&mut session.session_id, format!("w-{tag}"));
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
    if seal {
        let bytes = canonical_commitment(&session).expect("canonical bytes");
        session.commitment = sha256_hex(bytes.as_bytes());
    } else {
        session.commitment.clear();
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

/// Mint one capture directory from the made-up census session.
fn mint_census_capture(
    tag: &str,
    settle: bool,
    seal: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_capture_from(
        CENSUS_SESSION,
        CENSUS_EVENTS,
        "census",
        tag,
        settle,
        seal,
        |s| {
            // One start of one kernel that was read.
            s.has_boot_id = true;
            s.boot_id = "boot-a".into();
            s.env_mode = "none".into();
            s.env_detection = "kernel_reported".into();
            s.evidence.push(EvidenceItem {
                item_type: "provenance".into(),
                source: "kernel.release".into(),
                interpretation: "7.0.0-synthetic".into(),
            });
            edit(s);
        },
    )
}

// Synthetic interval fixtures only: source rows and samples model
// separate observed windows, not a live or confidential-guest claim.
fn add_two_census_intervals(session: &mut Session) {
    session.synthetic = true;
    let origin = session.window_start_ns;
    for (sample_id, offset, value) in [
        ("direct-map-baseline", 100u64, 10u64),
        ("direct-map-close", 300u64, 20u64),
    ] {
        let start = origin + offset;
        let end = start + 100;
        session.exposure.sources.push(CoverageSource {
            source_id: "census.direct-map".to_string(),
            platform_cell: "none".to_string(),
            status: "available".to_string(),
            reason: "none".to_string(),
            window_start_ns: start,
            window_end_ns: end,
            quality: example_quality(),
        });
        session.exposure.samples.push(BaselineSample {
            sample_id: sample_id.to_string(),
            source_id: "census.direct-map".to_string(),
            start_ns: start,
            end_ns: end,
            counts: vec![("direct-4k-slots".to_string(), value)],
            units: "count".to_string(),
            visited: value,
            returned: value,
            bounded: false,
            quality: example_quality(),
        });
    }
}

/// Name the sources; the attempts have a field of their own.
fn record_only(session: &mut Session, sources: &[&str]) {
    session.sources = sources
        .iter()
        .map(|name| RecordedSource {
            name: name.to_string(),
            requested: true,
            ran: true,
        })
        .collect();
    if !sources.contains(&"attempt-trace") {
        session.cap_attempt_trace.status = "unavailable".to_string();
        session.cap_attempt_trace.hooks.clear();
    }
}

/// A recording of an SEV-SNP guest with a total and these sources.
fn mint_snp_capture(tag: &str, sources: &[&str]) -> PathBuf {
    mint_census_capture(tag, true, true, |session| {
        add_two_census_intervals(session);
        session.env_mode = "sev-snp".to_string();
        record_only(session, sources);
        for row in &mut session.exposure.sources {
            row.platform_cell = "sev-snp".to_string();
            if row.source_id == "census.direct-map" {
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
    })
}

/// Standard output and the exit code of a run that says nothing else.
fn output(words: &[&str], dir: &std::path::Path) -> (String, Option<i32>) {
    let out = Command::new(bin()).args(words).arg(dir).output();
    let out = out.expect("runs");
    let errors = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(errors, "", "{words:?}");
    (
        String::from_utf8(out.stdout).expect("utf8"),
        out.status.code(),
    )
}

const TOTAL: &str = "SHARED AT THE END     257.7 MiB of 3.85 GiB mapped RAM (6.5%)\n";

#[test]
fn report_shows_the_screen_of_a_recording_of_shared() {
    let dir = mint_snp_capture("screen", &["census"]);
    let path = dir.display().to_string();
    let (screen, code) = output(&["shared", "--from"], &dir);
    assert_eq!(code, Some(0));
    assert!(screen.contains(TOTAL), "{screen}");
    let (report, code) = output(&["report"], &dir);
    let want = format!("{screen}\nMetrics: memveil report --metrics {path}\n");
    assert_eq!((report, code), (want, Some(0)));
    // The formats for programs and --metrics are about the metrics.
    let (metrics, _) = output(&["report", "--metrics"], &dir);
    assert!(metrics.starts_with("summary: "), "{metrics}");
    assert!(!metrics.contains("SHARED AT") && !metrics.contains("--from"));
    let (json, _) = output(&["report", "--format", "json"], &dir);
    assert!(json.starts_with("{\n  \"format\": \"memveil-report\""));
    assert_eq!(
        output(&["report", "--format", "json", "--metrics"], &dir).0,
        json
    );
    let (markdown, _) = output(&["report", "--format", "markdown"], &dir);
    assert!(markdown.starts_with("# ") && !markdown.contains("SHARED AT"));
    // The exit code is the one of the metrics.
    let (strict, code) = output(&["report", "--strict"], &dir);
    assert_eq!(output(&["report", "--strict", "--metrics"], &dir).1, code);
    assert!(strict.contains(TOTAL));
    let (json, _) = output(&["shared", "--format", "json", "--from"], &dir);
    let exact = r#""shared_bytes":"270180352","shared_pages":"65962","mapped_bytes":"4133892096""#;
    assert!(json.contains(exact), "{json}");
}

#[test]
fn a_changed_recording_gets_no_answer() {
    use std::io::Write as _;
    let dir = mint_snp_capture("changed", &["census"]);
    let events = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("events.ndjson"));
    events
        .expect("opens")
        .write_all(b"tamper\n")
        .expect("writes");
    for words in [
        &["report"][..],
        &["report", "--metrics"],
        &["shared", "--from"],
    ] {
        let out = Command::new(bin()).args(words).arg(&dir).output();
        let out = out.expect("runs");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        assert!(out.stdout.is_empty(), "{words:?}");
        assert!(!out.stderr.is_empty(), "{words:?}");
    }
}

#[test]
fn report_shows_the_metrics_of_any_other_recording() {
    let dir = mint_snp_capture("both", &["attempt-trace", "census"]);
    let path = dir.display().to_string();
    let (report, _) = output(&["report"], &dir);
    let (metrics, _) = output(&["report", "--metrics"], &dir);
    let hint = format!("\nWhat the host can read: memveil shared --from {path}\n");
    assert_eq!(report, metrics.clone() + &hint);
    assert!(metrics.starts_with("summary: "));
    // The line is right.
    assert!(output(&["shared", "--from"], &dir).0.contains(TOTAL));
    // Without a source of the screen there is no line.
    let attempts = repo_root().join("tests/fixtures/attempts");
    let (report, _) = output(&["report"], &attempts);
    assert_eq!(report, output(&["report", "--metrics"], &attempts).0);
}

#[test]
fn report_shows_the_metrics_of_a_recording_that_was_cut_off() {
    let dir = mint_checkpoint_capture("cut-off-screen", |session| {
        record_only(session, &["census"]);
    });
    let (report, code) = output(&["report", "--allow-partial"], &dir);
    assert_eq!(code, Some(4));
    let words = ["report", "--allow-partial", "--metrics"];
    assert_eq!((report.clone(), Some(4)), output(&words, &dir));
    assert!(report.contains("\nsummary: "), "{report}");
    // The screen refuses it, so no line names that command.
    assert!(!report.contains("SHARED AT") && !report.contains("--from"));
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
    let hint = format!(
        "\nSharing: memveil shared --from {} --since {}\n",
        new.display(),
        old.display()
    );
    assert!(text.ends_with(&hint), "{text}");
    // Recorded before these facts were: unknown, never the same.
    assert!(text.contains("platform       unknown"), "{text}");
    assert!(text.contains("configuration  unknown"), "{text}");
    let (code, same, _) = run_since(&[new.as_os_str(), strict, since, old.as_os_str()]);
    assert_eq!((code, same), (Some(4), text));
}

#[test]
fn report_since_shows_the_traffic_of_both() {
    let dir = std::ffi::OsStr::new("tests/fixtures/reader/f2-lifecycle-ok");
    let (code, text, _) = run_since(&[std::ffi::OsStr::new("--since"), dir, dir]);
    assert_eq!(code, Some(0));
    let (changed, traffic) = text.split_once("\nTRAFFIC\n").expect("the block");
    assert!(changed.contains("\nCHANGED SINCE LAST\n"));
    assert!(traffic.starts_with("  attempts                   2 (0.7/s) -> 2 (0.7/s)\n"));
    assert!(traffic.contains("  unmappings                 2 (0.7/s) -> 2 (0.7/s)\n"));
    assert!(!traffic.contains("Sharing:"), "{traffic}");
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
    assert_eq!((code, text.as_str()), (Some(4), ""), "{err}");
    assert!(err.contains("4 GiB and 8 GiB"), "{err}");
    let late = mint_census_capture("late", false, true, |s| s.window_start_ns += 1);
    let first = mint_census_capture("first", false, true, |_| ());
    let (code, text, err) = run_since(&[since, late.as_os_str(), first.as_os_str()]);
    assert_eq!((code, text.as_str()), (Some(4), ""), "{err}");
    assert!(err.contains("swap the two directories"), "{err}");
    let (code, _, err) = run_since(&[since, first.as_os_str(), late.as_os_str()]);
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn report_since_refuses_what_it_cannot_compare() {
    let old = mint_census_capture("refuse-a", false, true, |_| ());
    let bare = mint_census_capture("refuse-b", false, false, |_| ());
    let other = mint_census_capture("refuse-c", false, true, |s| {
        s.env_mode = "tdx".into();
        for row in &mut s.exposure.sources {
            row.platform_cell = "tdx".into();
        }
    });
    let nowhere = old.join("nothing");
    let (old, bare) = (old.as_os_str(), bare.as_os_str());
    let word = std::ffi::OsStr::new;
    let since = word("--since");
    for (words, want) in [
        (vec![since, old], "missing capture directory"),
        (vec![since], "--since needs a value"),
        (vec![since, old, old, old], "too many arguments"),
        (vec![since, old, since, old, old], "only once"),
        (
            vec![since, old, old, word("--metrics")],
            "only with --strict",
        ),
        (vec![since, nowhere.as_os_str(), old], "earlier capture"),
        (vec![since, old, nowhere.as_os_str()], "later capture"),
        (vec![since, bare, old], COMMITMENT_MISSING),
    ] {
        let (code, text, err) = run_since(&words);
        assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
        assert!(err.contains(want), "{want}: {err}");
    }
    // Two good recordings, which is no wrong word.
    let (code, text, err) = run_since(&[since, old, other.as_os_str()]);
    assert_eq!((code, text.as_str()), (Some(4), ""), "{err}");
    assert!(err.contains("different confidential types"), "{err}");
}

// Report CLI fixtures over a minted copy of the made-up mapping
// session, which carries inventory fact lines under an available
// mapping row.

const MAPPING_SESSION: &str = include_str!("fixtures/reader/mapping-030/session.json");
const MAPPING_EVENTS: &str = include_str!("fixtures/reader/mapping-030/events.ndjson");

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
    seal: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_capture_from(
        MAPPING_SESSION,
        MAPPING_EVENTS,
        "mapping",
        tag,
        settle,
        seal,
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
    let mut session = parse_session(MAPPING_SESSION.as_bytes()).expect("base parses");
    let base_id = std::mem::replace(&mut session.session_id, format!("w-{tag}"));
    admit_edge_facts(&mut session);
    session.end_reason = "in_progress".to_string();
    session.end_reason = "in_progress".to_string();
    session.has_checkpoint_generation = true;
    session.checkpoint_generation = 1;
    edit(&mut session);
    let events = MAPPING_EVENTS.replace(base_id.as_str(), &session.session_id);
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    let bytes = canonical_commitment(&session).expect("canonical bytes");
    session.commitment = sha256_hex(bytes.as_bytes());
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
// never wrapped.
#[test]
fn copy_sums_above_two_to_the_64_are_withheld() {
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
    session.commitment = sha256_hex(bytes.as_bytes());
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
    std::fs::remove_dir_all(&out).expect("remove only the generated capture");
}
