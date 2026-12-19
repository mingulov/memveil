// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline journal timing through the public report command.

use memveil::capture::lifetime_resolver::{LT_FACT_KIND, LT_FACT_SHARE};
use memveil::capture::lifetimes::{
    LifetimesCapture, LifetimesCloseHealth, build_lifetimes_coverage,
};
use memveil::capture::live::{LiveWriter, WriterSource};
use memveil::capture::writer::CommittedStream;
use memveil::model::encode::{canonical_commitment, encode_event_line, encode_session};
use memveil::model::event::Event;
use memveil::model::exposure::ExposureFact;
use memveil::model::session::{Capability, SessionExposure, parse_session};
use memveil::platform::hash::sha256_hex;
use std::process::{Command, Output};

fn report(dir: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .args(["report", "--format", "conversion-timing"])
        .args(extra)
        .arg(dir)
        .output()
        .expect("run report")
}

fn output(out: Output, exit: i32) -> String {
    assert_eq!(out.status.code(), Some(exit), "{:?}", out.stderr);
    String::from_utf8(out.stdout).expect("UTF-8 stdout")
}

#[test]
fn verified_matched_wrapper_timing_is_not_a_state_measurement() {
    let body = output(report("tests/fixtures/journal/success", &[]), 0);
    assert!(body.contains("\"kind\":\"conversion-timing\""));
    assert!(body.contains("\"experimental\":true"));
    assert!(body.contains("\"synthetic\":true"));
    assert!(body.contains("\"integrity\":\"verified\""));
    assert!(
        body.contains("\"direction\":\"decrypt\",\"native_outcome\":\"success\",\"samples\":\"1\"")
    );
    assert!(body.contains("\"min_ns\":\"90\",\"max_ns\":\"90\""));
    assert!(body.contains("\"p95_ns\":{\"lower\":\"90\",\"upper\":\"90\"}"));
    assert!(body.contains(r#""requested_pages_band":"1","samples":"1""#));
    assert!(!body.contains("operation_token"));
    assert!(!body.contains("shared_bytes"));

    // Journal-only legacy verdict/exit and the rendered rows are
    // unchanged; it does not select a typed exposure timing scope.
    let strict = output(report("tests/fixtures/journal/success", &["--strict"]), 4);
    assert_eq!(strict, body);
}

#[test]
fn invalid_native_page_count_remains_an_unknown_requested_size() {
    let body = output(report("tests/fixtures/journal/invalid-pages", &[]), 0);
    assert!(body.contains(r#""requested_pages_band":"unknown","samples":"1""#));
    assert!(!body.contains(r#""requested_pages_band":"0""#));
}

#[test]
fn checkpoint_keeps_timing_but_never_terminal_censoring() {
    let body = output(
        report(
            "tests/fixtures/journal/open-checkpoint",
            &["--allow-partial"],
        ),
        4,
    );
    assert!(body.contains("\"integrity\":\"checkpoint_prefix\""));
    assert!(body.contains("\"pair_accounting\":\"open-prefix-not-terminal\""));
    assert!(body.contains("\"verified_events\":\"1\""));
    assert!(body.contains("\"censored_operations\":null"));
    assert!(body.contains("\"samples\":\"1\""));
}

#[test]
fn mixed_capture_uses_only_journal_pairs_and_whole_capture_integrity() {
    let body = output(
        report("tests/fixtures/reader/lifetimes-combined-040-a", &[]),
        0,
    );
    assert!(body.contains("\"verified_events\":\"4\""));
    let (main_groups, size_groups) = body.split_once(r#","requested_size_bands":"#).unwrap();
    assert_eq!(main_groups.matches(r#""samples":"1""#).count(), 1);
    assert_eq!(
        size_groups.matches(r#""requested_pages_band":"1""#).count(),
        1
    );
    assert!(!body.contains("sharing-census"));
}

#[test]
fn non_journal_capture_cannot_be_a_measured_zero() {
    let out = report("tests/fixtures/attempts", &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires a conversion journal"));
}

#[test]
fn encrypt_pair_does_not_require_a_known_prior_region() {
    let body = output(report("tests/fixtures/journal/orphan-encrypt", &[]), 0);
    assert!(body.contains("\"matched_operations\":\"1\""));
    assert!(body.contains("\"unmatched_exits\":\"0\""));
    assert!(
        body.contains("\"direction\":\"encrypt\",\"native_outcome\":\"success\",\"samples\":\"1\"")
    );
    assert_eq!(body.matches("\"p95_ns\":null").count(), 3);
}

#[test]
fn scope_rejects_an_ordinary_only_option_without_ignoring_it() {
    let out = report(
        "tests/fixtures/journal/success",
        &["--long-lived-after", "1s"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be combined"));
}

#[test]
fn verified_retained_rows_need_direct_wrapper_evidence_for_lifetime_widths() {
    // Generate independent inert observations through the regular writer;
    // the shipped synthetic session supplies general envelope defaults only.
    let mut session = parse_session(include_bytes!("fixtures/reader/exposure-030/session.json"))
        .expect("synthetic session template parses");
    let id = "lifetime-width-provenance-control";
    let start = session.window_start_ns;
    session.session_id = id.to_string();
    session.devices.clear();
    session.cap_bounce_attempts = Capability {
        status: "unavailable".to_string(),
        reason: "Synthetic timing control has no attempt source.".to_string(),
        ..Capability::default()
    };
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![build_lifetimes_coverage(
            id,
            "sev-snp",
            start,
            start + 400,
            &LifetimesCapture::new(),
            &LifetimesCloseHealth::clean(),
        )],
        ..SessionExposure::default()
    };
    let dir = std::env::temp_dir().join(format!("memveil-width-provenance-{}", std::process::id()));
    let mut writer = LiveWriter::new();
    let created = writer.create(dir.to_str().unwrap(), 1 << 20);
    assert!(created.ok, "{}", created.message);
    let mut stream = CommittedStream::new();
    for (seq, (entry, end, ts, width, measurement, correlation)) in [
        (10, 22, 22, 12, "observed", "direct"),
        (30, 126, 126, 96, "derived", "direct"),
        (32, 135, 135, 103, "observed", "unpaired"),
        (50, 160, 161, 110, "observed", "direct"),
        (70, 180, 180, 109, "observed", "direct"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut fact = ExposureFact::example(&format!("callback-{seq}"), "object-lineage", 1);
        fact.kind = LT_FACT_KIND.to_string();
        fact.direction = LT_FACT_SHARE.to_string();
        fact.semantics = "lifecycle".to_string();
        fact.observed_start = start + entry;
        fact.observed_end = start + end;
        fact.observed_uncertainty = width;
        fact.object_token.value = Some(format!("lineage-{seq}"));
        let ev = Event {
            session_id: id.to_string(),
            seq: seq as u64,
            ts_ns: start + ts,
            kind: "exposure_fact".to_string(),
            exposure_version: true,
            has_fact: true,
            source_hook: "lifetimes:transitions".to_string(),
            source_backend: "fentry_fexit".to_string(),
            source_profile_id: id.to_string(),
            source_measurement: measurement.to_string(),
            source_correlation: correlation.to_string(),
            fact,
            ..Event::default()
        };
        let line = encode_event_line(&ev).expect("encode control line");
        let appended = writer.append_closing(&line);
        assert!(appended.ok, "{}", appended.message);
        stream
            .commit(&line, &ev.kind)
            .expect("account written line");
    }
    session.has_integrity = true;
    session.integrity = stream.snapshot();
    session.has_commitment = true;
    session.commitment.version = "3".to_string();
    let canonical = canonical_commitment(&session).expect("encode synthetic binding");
    session.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
    let finalized = writer.finalize(
        encode_session(&session)
            .expect("encode control session")
            .as_bytes(),
    );
    assert_eq!(finalized.status, "finalized", "{}", finalized.note);
    let body = output(report(dir.to_str().unwrap(), &[]), 0);
    assert!(body.contains(r#""synthetic":true"#), "{body}");
    assert!(
        body.contains(r#""commitment":"verified","verified_events":"5""#),
        "{body}"
    );
    assert!(body.contains(r#""coverage_status":"available","records":"5","unknown_entry":"0","outside_scope":"0","not_classifiable":"4""#), "{body}");
    assert!(body.contains(r#""direction":"share","native_outcome":"success","samples":"1","min_ns":"12","max_ns":"12""#), "{body}");
    assert_eq!(
        output(report(dir.to_str().unwrap(), &["--strict"]), 4),
        body
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn tdx_report_separates_two_callbacks_from_the_between_callback_gap() {
    let body = output(report("examples/tdx-interfaces", &["--strict"]), 0);
    assert!(body.contains("\"verified_events\":\"5\""));
    assert!(body.contains("\"commitment\":\"verified\""));
    assert!(body.contains("\"journal\":null"));
    assert!(body.contains("\"object_lifetimes\":null"));
    assert!(body.contains("\"tdx_conversions\":"));
    assert!(body.contains("\"complete_pairs\":\"2\""));
    assert!(body.contains("\"pair_accounting\":\"retained-observations-only\""));
    assert!(body.contains("\"withheld_records\":{\"unconfirmed_source\":\"0\""));
    assert!(body.contains("\"direction\":\"share\",\"native_outcome\":\"both-native-zero\""));
    assert!(
        body.contains("\"direction\":\"restore\",\"native_outcome\":\"finish-native-rejection\"")
    );
    assert!(body.contains("\"prepare\":{\"min_ns\":\"10\",\"max_ns\":\"10\""));
    assert!(body.contains("\"between\":{\"min_ns\":\"999990\",\"max_ns\":\"999990\""));
    assert!(body.contains("\"finish\":{\"min_ns\":\"10\",\"max_ns\":\"10\""));
    assert!(body.contains("\"envelope\":{\"min_ns\":\"1000010\",\"max_ns\":\"1000010\""));
    assert!(!body.contains("tdx-ve-metadata"));
    assert!(!body.contains("operation_id"));
}
