// SPDX-License-Identifier: GPL-3.0-or-later
//! Conversion-journal report suite: reducer equality against the frozen
//! 0.2.0 oracles plus text/Markdown/JSON/top presentation legs.
//!
//! Every aggregate here is derived from the typed model plus the frozen
//! fixtures: per-scenario request counts, native failures, censored
//! operations, and explicit unavailable state totals must match the
//! carried `expected.json` / `report.json` scalars; the four
//! renderings (text, Markdown, JSON, top replay) share one reduction;
//! large values stay exact; and the four forbidden outcomes (inferred
//! host access, missing-baseline zero, synthetic provenance loss,
//! unattributed exact physical union) are each pinned by a negative
//! leg. Generated JSON must validate against
//! `schemas/report-v0.2.0.schema.json` via the frozen contract tool.

use memveil::analysis::journal_conversions::{
    JOURNAL_EXCLUSIONS, JOURNAL_REPLAY_INTERVAL_BUDGET, JournalAnalyzer,
};
use memveil::model::common::MaybeU64;
use memveil::model::event::{Event, parse_event};
use memveil::model::journal_event::JournalEvent;
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;
use std::path::PathBuf;
use std::process::Command;

/// The 12 frozen scenarios carrying reports.
const SCENARIOS: [&str; 12] = [
    "success",
    "failure",
    "orphan-encrypt",
    "overlap",
    "pre-attach",
    "unresolved",
    "disabled",
    "persistent",
    "invalid-pages",
    "initial-checkpoint",
    "open-checkpoint",
    "censored",
];

/// Checkpoint scenarios need `--allow-partial` to open.
fn is_checkpoint(name: &str) -> bool {
    name == "initial-checkpoint" || name == "open-checkpoint"
}

fn fixture_text(name: &str, file: &str) -> String {
    std::fs::read_to_string(format!("tests/fixtures/journal/{name}/{file}"))
        .unwrap_or_else(|e| panic!("read fixture {name}/{file}: {e}"))
}

fn replay_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn run_report(name: &str, extra: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(replay_bin());
    cmd.arg("report")
        .args(extra)
        .arg(format!("tests/fixtures/journal/{name}"))
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    cmd.output().expect("run memveil report")
}

fn run_top(name: &str, extra: &[&str]) -> std::process::Output {
    let mut args: Vec<&str> = vec!["--interval", "1s"];
    args.extend(extra.iter().copied());
    let mut cmd = Command::new(replay_bin());
    cmd.arg("top")
        .args(&args)
        .arg(format!("tests/fixtures/journal/{name}"))
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    cmd.output().expect("run memveil top")
}

/// Top-level `"key":` value tail of a flat oracle document.
fn oracle_tail(doc: &str, key: &str) -> String {
    let pat = format!("\"{key}\":");
    let mut hits = doc.match_indices(&pat);
    let (pos, _) = hits.next().unwrap_or_else(|| panic!("{key} present"));
    assert!(hits.next().is_none(), "{key} occurs once");
    doc[pos + pat.len()..].trim_start().to_string()
}

fn oracle_bool(doc: &str, key: &str) -> bool {
    let tail = oracle_tail(doc, key);
    if tail.starts_with("true") {
        return true;
    }
    assert!(tail.starts_with("false"), "{key} is a bool");
    false
}

fn oracle_quoted(doc: &str, key: &str) -> String {
    let tail = oracle_tail(doc, key);
    assert!(tail.starts_with('"'), "{key} is quoted");
    let end = tail[1..].find('"').expect("closing quote");
    tail[1..1 + end].to_string()
}

fn oracle_int(doc: &str, key: &str) -> i64 {
    let tail = oracle_tail(doc, key);
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    assert!(!digits.is_empty(), "{key} is an integer");
    digits.parse().expect("integer digits")
}

/// Report verbs over one scenario with the flags it needs.
fn scenario_args(name: &str) -> Vec<&'static str> {
    if is_checkpoint(name) {
        vec!["--allow-partial"]
    } else {
        vec![]
    }
}

/// Deep-compare one generated journal JSON against its oracles.
///
/// The frozen `report.json` pins the journal measurements, verdict,
/// findings, quality echo, limitations, and integrity; the session
/// pins provenance. Only the engine identity differs: fixtures carry
/// `contract-fixture`, the binary stamps its own version.
fn assert_oracle_equal(name: &str, generated: &std::path::Path) {
    let session = if is_checkpoint(name) {
        "checkpoint.json"
    } else {
        "session.json"
    };
    let script = r#"
import json, sys
gen = json.load(open(sys.argv[1]))
ora = json.load(open(sys.argv[2]))
ses = json.load(open(sys.argv[3]))
assert gen["schema_version"] == "0.2.0", "schema version"
for key in ("session_id", "synthetic", "environment", "device_catalog"):
    assert gen[key] == ses[key] == ora[key], "provenance " + key
assert gen["engine_version"].startswith("memveil-"), "engine identity"
assert ora["engine_version"] == "contract-fixture", "oracle engine"
assert gen["quality"] == ora["quality"], "quality"
# Echoed, except that a loss counter voids the detail channel's claim.
lossy = any(v != "0" for k, v in ses["journal"]["counters"].items()
            if k not in ("entries", "exits", "matched_results"))
for key in ses["quality"]:
    if not (lossy and key == "detail"):
        assert gen["quality"][key] == ses["quality"][key], "quality echo " + key
if lossy:
    assert gen["quality"]["detail"]["loss_count"] is None, "no loss figure"
assert gen["verdict"] == ora["verdict"], "verdict"
delivered = int(ora["journal"]["requests"]) + int(ora["journal"]["unmatched_exits"])
assert gen["verdict"] == {"name": "partial_unknown_loss", "loss_ratio_bps": None, "delivered": str(delivered)}, "verdict value"
assert gen["metrics"] == [] == ora["metrics"], "no ordinary metrics"
assert gen["findings"] == ora["findings"], "findings"
for item in ora["limitations"]:
    assert item in gen["limitations"], "limitation: " + item
assert gen["integrity"] == ora["integrity"], "integrity"
assert gen["journal"] == ora["journal"], "journal measurements"
print("journal-oracle-ok")
"#;
    let out = Command::new("python3")
        .args([
            "-c",
            script,
            generated.to_str().expect("utf8 path"),
            &format!("tests/fixtures/journal/{name}/report.json"),
            &format!("tests/fixtures/journal/{name}/{session}"),
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run oracle comparison");
    assert!(
        out.status.success(),
        "{name} oracle comparison failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "journal-oracle-ok"
    );
}

/// Validate one generated journal JSON against the frozen 0.2.0 report
/// schema using the frozen contract tool's own validator.
fn assert_schema_valid(generated: &std::path::Path) {
    let script = r#"
import json, runpy, sys
contract = runpy.run_path("tools/validate-journal-contracts")
contract["validate_document"](json.load(open(sys.argv[1])), "report-v0.2.0")
print("schema-ok")
"#;
    let out = Command::new("python3")
        .args(["-c", script, generated.to_str().expect("utf8 path")])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run schema validation");
    assert!(
        out.status.success(),
        "schema validation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "schema-ok");
}

fn stage_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("journal-reports-{}-{tag}", std::process::id()))
}

fn write_staged(tag: &str, session: &str, events: &str) -> PathBuf {
    let dir = stage_path(tag);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("stage dir");
    std::fs::write(dir.join("session.json"), session).expect("stage session");
    std::fs::write(dir.join("events.ndjson"), events).expect("stage events");
    dir
}

/// Per-scenario reduction equals the frozen oracles.
///
/// Exit codes follow `expected.json` (`report_exit` 4 only for the
/// checkpoint recoveries); every JSON scalar equals the carried
/// `report.json`; and every generated JSON validates against the
/// frozen 0.2.0 report schema.
#[test]
fn journal_reports_match_frozen_oracles() {
    for name in SCENARIOS {
        let expected = fixture_text(name, "expected.json");
        assert!(oracle_bool(&expected, "valid"), "{name} oracle verdict");
        let want_exit = oracle_int(&expected, "report_exit");
        let mut args = scenario_args(name);
        args.push("--format");
        args.push("json");
        let out = run_report(name, &args);
        assert_eq!(out.status.code(), Some(want_exit as i32), "{name} exit");
        assert!(out.stdout.starts_with(b"{\n"), "{name} prints JSON");
        let dir = stage_path(&format!("oracle-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("stage dir");
        let generated = dir.join("report.json");
        std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
        assert_oracle_equal(name, &generated);
        assert_schema_valid(&generated);
        let requests = oracle_quoted(&expected, "requests");
        let failures = oracle_quoted(&expected, "failures");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&format!("\"requests\": \"{requests}\"")),
            "{name} requests scalar"
        );
        assert!(
            text.contains(&format!("\"failures\": \"{failures}\"")),
            "{name} failures scalar"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Text and Markdown renderings match the committed journal goldens.
#[test]
fn journal_text_and_markdown_match_goldens() {
    for name in SCENARIOS {
        let args = scenario_args(name);
        let text = run_report(name, &args);
        let want_exit = if is_checkpoint(name) { 4 } else { 0 };
        assert_eq!(text.status.code(), Some(want_exit), "{name} text exit");
        let golden = std::fs::read(format!("tests/golden/report-journal-{name}.txt"))
            .unwrap_or_else(|e| panic!("read golden {name}.txt: {e}"));
        assert_eq!(text.stdout, golden, "{name} text golden");
        let mut md_args = scenario_args(name);
        md_args.push("--format");
        md_args.push("markdown");
        let md = run_report(name, &md_args);
        assert_eq!(md.status.code(), Some(want_exit), "{name} markdown exit");
        let golden = std::fs::read(format!("tests/golden/report-journal-{name}.md"))
            .unwrap_or_else(|e| panic!("read golden {name}.md: {e}"));
        assert_eq!(md.stdout, golden, "{name} markdown golden");
    }
}

/// Top replay ends where report stands: same reduction, fourth rendering.
///
/// The final top block body equals report text stdout byte for byte on
/// every scenario, pinning replay-prefix equivalence for journal
/// captures the way the legacy suite pins it for ordinary captures.
#[test]
fn journal_top_replay_equals_report() {
    for name in SCENARIOS {
        let args = scenario_args(name);
        let report = run_report(name, &args);
        let want_exit = if is_checkpoint(name) { 4 } else { 0 };
        assert_eq!(report.status.code(), Some(want_exit), "{name} report exit");
        let mut top_args = scenario_args(name);
        top_args.push("--full");
        let top = run_top(name, &top_args);
        assert_eq!(top.status.code(), Some(want_exit), "{name} top exit");
        let text = String::from_utf8_lossy(&top.stdout);
        let blocks: Vec<&str> = text.split("--- refresh ").collect();
        assert!(blocks.len() >= 2, "{name} top prints a final block");
        let last = blocks[blocks.len() - 1];
        let body = last.split_once('\n').expect("header line").1;
        assert_eq!(
            body.as_bytes(),
            report.stdout.as_slice(),
            "{name} final block"
        );
        let compact = run_top(name, &scenario_args(name));
        assert_eq!(
            compact.status.code(),
            Some(want_exit),
            "{name} compact top exit"
        );
    }
}

/// Duplicate operation tokens refuse at replay: exit 2, no report.
#[test]
fn journal_duplicate_token_refuses() {
    let expected = fixture_text("duplicate", "expected.json");
    assert!(!oracle_bool(&expected, "valid"));
    assert_eq!(oracle_quoted(&expected, "requests"), "2");
    for (verb, extra) in [("report", &[][..]), ("top", &["--interval", "1s"][..])] {
        let out = Command::new(replay_bin())
            .arg(verb)
            .args(extra)
            .arg("tests/fixtures/journal/duplicate")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .unwrap_or_else(|e| panic!("run {verb} on duplicate: {e}"));
        assert_eq!(out.status.code(), Some(2), "{verb} exit");
        assert!(out.stdout.is_empty(), "{verb} prints no report");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("duplicate operation token"),
            "{verb} names the refusal: {stderr}"
        );
    }
}

/// Verdict and `--strict` exits: journal verdicts never complete.
#[test]
fn journal_verdict_and_strict_exits() {
    for name in SCENARIOS {
        let mut args = scenario_args(name);
        args.push("--strict");
        let out = run_report(name, &args);
        assert_eq!(out.status.code(), Some(4), "{name} strict exit");
        assert!(!out.stdout.is_empty(), "{name} strict still prints");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("verdict: partial_unknown_loss"),
            "{name} verdict line"
        );
    }
    let plain = run_report("success", &[]);
    assert_eq!(plain.status.code(), Some(0));
    let checkpoint = run_report("open-checkpoint", &["--allow-partial"]);
    assert_eq!(checkpoint.status.code(), Some(4));
}

/// The four constant exclusions ride on every journal report.
#[test]
fn journal_exclusions_on_every_rendering() {
    let request_only = "Synthetic request/results only; no persistent region identity, baseline or global closure.";
    for name in SCENARIOS {
        let args = scenario_args(name);
        let text = run_report(name, &args);
        let body = String::from_utf8_lossy(&text.stdout);
        assert!(body.contains(request_only), "{name} text request-only");
        for exclusion in JOURNAL_EXCLUSIONS {
            assert!(body.contains(exclusion), "{name} text: {exclusion}");
        }
        let mut md_args = scenario_args(name);
        md_args.push("--format");
        md_args.push("markdown");
        let md = String::from_utf8_lossy(&run_report(name, &md_args).stdout).into_owned();
        assert!(md.contains(request_only), "{name} markdown request-only");
        for exclusion in JOURNAL_EXCLUSIONS {
            assert!(md.contains(exclusion), "{name} markdown: {exclusion}");
        }
        let mut json_args = scenario_args(name);
        json_args.push("--format");
        json_args.push("json");
        let json = String::from_utf8_lossy(&run_report(name, &json_args).stdout).into_owned();
        assert!(json.contains(request_only), "{name} json request-only");
        for exclusion in JOURNAL_EXCLUSIONS {
            assert!(json.contains(exclusion), "{name} json: {exclusion}");
        }
        let top = String::from_utf8_lossy(&run_top(name, &scenario_args(name)).stdout).into_owned();
        assert!(top.contains(request_only), "{name} top request-only");
        for exclusion in JOURNAL_EXCLUSIONS {
            assert!(top.contains(exclusion), "{name} top: {exclusion}");
        }
    }
}

/// One staged journal event line, edited from the success template.
struct StagedLine {
    seq: u64,
    ts_ns: u64,
    token: Option<u64>,
    entry_ns: u64,
    pages: i32,
    native_result: i32,
    encrypt: bool,
    caller: &'static str,
}

impl StagedLine {
    fn admitted(seq: u64, token: u64) -> Self {
        Self {
            seq,
            ts_ns: 1000000100 + seq,
            token: Some(token),
            entry_ns: 1000000010 + seq,
            pages: 1,
            native_result: 0,
            encrypt: false,
            caller: "disabled",
        }
    }

    fn render(&self, session_id: &str) -> String {
        let (direction, state, hook) = if self.encrypt {
            ("encrypt", "private", "set_memory_encrypted")
        } else {
            ("decrypt", "shared", "set_memory_decrypted")
        };
        let (membership, token, entry, correlation) = match self.token {
            Some(t) => (
                "admitted",
                format!("\"{t}\""),
                format!("\"{}\"", self.entry_ns),
                "direct",
            ),
            None => (
                "unmatched_exit",
                "null".to_string(),
                "null".to_string(),
                "unpaired",
            ),
        };
        let (pages, bytes, size_reason) = if self.pages < 0 {
            (
                self.pages.to_string(),
                "null".to_string(),
                "\"invalid_native_pages\"".to_string(),
            )
        } else {
            (
                self.pages.to_string(),
                format!("\"{}\"", self.pages as u64 * 4096),
                "null".to_string(),
            )
        };
        let caller = match self.caller {
            "resolved" => {
                "{\"status\":\"resolved\",\"class\":\"swiotlb\",\"label\":\"swiotlb_alloc_tlb\"}"
                    .to_string()
            }
            other => format!("{{\"status\":\"{other}\",\"class\":null,\"label\":null}}"),
        };
        format!(
            "{{\"schema_version\":\"0.2.0\",\"session_id\":\"{session_id}\",\"seq\":\"{}\",\"ts_ns\":\"{}\",\"kind\":\"transition_result\",\"source\":{{\"hook\":\"{hook}\",\"backend\":\"synthetic\",\"profile_id\":\"linux-7.0.14-x86-journal-provisional\",\"measurement\":\"observed\",\"correlation\":\"{correlation}\"}},\"data\":{{\"direction\":\"{direction}\",\"requested_state\":\"{state}\",\"requested_native_pages\":{pages},\"requested_pages\":{},\"requested_bytes\":{bytes},\"size_reason\":{size_reason},\"page_size\":\"4096\",\"native_result\":{},\"operation_token\":{token},\"entry_ns\":{entry},\"epoch\":\"1\",\"membership\":\"{membership}\",\"region\":null,\"region_reason\":\"request_only_source\",\"effect\":\"request_only\",\"caller\":{caller}}}}}\n",
            self.seq,
            self.ts_ns,
            if self.pages < 0 {
                "null".to_string()
            } else {
                format!("\"{}\"", self.pages)
            },
            self.native_result,
        )
    }
}

/// Stage a capture from the success session template with rebuilt
/// integrity over `events`.
fn stage_journal(
    tag: &str,
    session_id: &str,
    events: &str,
    session_edits: &[(&str, &str)],
) -> PathBuf {
    let lines: Vec<&str> = events.split_inclusive('\n').collect();
    let bytes = events.len() as u64;
    let count = if events.is_empty() {
        0
    } else {
        lines.len() as u64
    };
    let mut session = std::fs::read_to_string("tests/fixtures/journal/success/session.json")
        .expect("read success session template");
    session = session.replacen(
        "\"session_id\": \"journal-success\"",
        &format!("\"session_id\": \"{session_id}\""),
        1,
    );
    assert!(session.contains(session_id));
    session = session.replacen(
        "\"events_bytes\": \"682\"",
        &format!("\"events_bytes\": \"{bytes}\""),
        1,
    );
    session = session.replacen(
        "\"line_count\": \"1\"",
        &format!("\"line_count\": \"{count}\""),
        1,
    );
    if count == 0 {
        session = session.replacen("\"first_seq\": \"0\"", "\"first_seq\": null", 1);
        session = session.replacen("\"last_seq\": \"0\"", "\"last_seq\": null", 1);
    } else {
        session = session.replacen(
            "\"last_seq\": \"0\"",
            &format!("\"last_seq\": \"{}\"", count - 1),
            1,
        );
    }
    let digest = sha256_hex(events.as_bytes());
    let old = session
        .split("\"events_sha256\": \"")
        .nth(1)
        .and_then(|tail| tail.split('"').next())
        .expect("template digest")
        .to_string();
    session = session.replacen(
        &format!("\"events_sha256\": \"{old}\""),
        &format!("\"events_sha256\": \"{digest}\""),
        1,
    );
    session = session.replacen(
        "\"transition_result\": \"1\"",
        &format!("\"transition_result\": \"{count}\""),
        1,
    );
    for (from, to) in session_edits {
        let next = session.replacen(from, to, 1);
        assert_ne!(next, session, "session edit applies: {from}");
        session = next;
    }
    // The staged session must parse before the CLI ever sees it.
    parse_session(session.as_bytes()).expect("staged session parses");
    for line in events.split('\n') {
        if line.is_empty() {
            continue;
        }
        parse_event(line.as_bytes()).expect("staged line parses");
    }
    write_staged(tag, &session, events)
}

fn run_report_dir(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(replay_bin());
    cmd.arg("report").args(extra).arg(dir);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"));
    cmd.output().expect("run memveil report")
}

fn run_top_dir(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut args: Vec<&str> = vec!["--interval", "1s"];
    args.extend(extra.iter().copied());
    let mut cmd = Command::new(replay_bin());
    cmd.arg("top").args(&args).arg(dir);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"));
    cmd.output().expect("run memveil top")
}

/// One synthetic journal event for in-process reducer legs.
fn synthetic_event(seq: u64, token: u64, bytes: Option<u64>) -> Event {
    Event {
        has_journal: true,
        journal_version: true,
        seq,
        journal: JournalEvent {
            operation_token: MaybeU64::of(token),
            requested_bytes: bytes.map_or(MaybeU64::absent(), MaybeU64::of),
            ..JournalEvent::default()
        },
        ..Event::default()
    }
}

/// Values above the exact double range stay exact everywhere.
#[test]
fn journal_values_above_double_range_stay_exact() {
    // 1025 maximal requests: 9015995343564800 requested bytes, past
    // 2^53 (9007199254740992), inside u64. Quoted decimals carry it
    // exactly; a float round-trip would not.
    let mut events = String::new();
    for i in 0..1025u64 {
        let mut line = StagedLine::admitted(i, i + 1);
        line.pages = 2147483647;
        events.push_str(&line.render("journal-staged-big"));
    }
    let dir = stage_journal("big", "journal-staged-big", &events, &[]);
    let out = run_report_dir(&dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"requested_bytes\": \"9015995343564800\""),
        "exact sum above 2^53"
    );
    assert!(text.contains("\"requests\": \"1025\""), "request count");
    // The sum sits above 2^53 and the JSON carries it as an exact
    // canonical decimal, never float formatting.
    let probe = Command::new("python3")
        .args([
            "-c",
            "import json,sys; d=json.load(open(sys.argv[1])); v=d['journal']['requested_bytes']; assert v == '9015995343564800', v; assert int(v) > 2**53, 'above exact double range'; assert repr(float(v)) != v, 'never float formatting'",
            generated.to_str().expect("utf8 path"),
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run float probe");
    assert!(
        probe.status.success(),
        "float probe: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let text_out = run_report_dir(&dir, &[]);
    assert_eq!(text_out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&text_out.stdout).contains("9015995343564800"),
        "text keeps the exact integer"
    );
    let md_out = run_report_dir(&dir, &["--format", "markdown"]);
    assert_eq!(md_out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&md_out.stdout).contains("9015995343564800"),
        "markdown keeps the exact integer"
    );
    let top_out = run_top_dir(&dir, &[]);
    assert_eq!(top_out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&top_out.stdout).contains("9015995343564800"),
        "top keeps the exact integer"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Requested-byte overflow goes unavailable with its reason.
#[test]
fn journal_requested_byte_overflow_is_unavailable() {
    let raw = std::fs::read("tests/fixtures/journal/success/session.json").expect("template");
    let session = parse_session(&raw).expect("parse template");
    let mut analyzer = JournalAnalyzer::new(session);
    for (seq, token, bytes) in [(0u64, 1u64, u64::MAX), (1, 2, 4096)] {
        analyzer
            .consume(&synthetic_event(seq, token, Some(bytes)))
            .expect("consume");
    }
    let reduced = analyzer.finish(2500000000, false).expect("finish");
    assert_eq!(reduced.summary.requested_bytes, None);
    assert_eq!(reduced.summary.requested_bytes_reason, "overflow");
    assert_eq!(reduced.summary.requests, 2);
}

/// Token history merges contiguous runs and refuses past its budget.
#[test]
fn journal_token_history_budget() {
    let raw = std::fs::read("tests/fixtures/journal/success/session.json").expect("template");
    let session = parse_session(&raw).expect("parse template");
    let mut contiguous = JournalAnalyzer::new(session.clone());
    for token in 1..=70000u64 {
        contiguous
            .consume(&synthetic_event(token - 1, token, None))
            .expect("contiguous tokens merge");
    }
    let reduced = contiguous.finish(2500000000, false).expect("finish");
    assert_eq!(reduced.summary.requests, 70000);
    // Sparse tokens hold one interval each: the 65537th refuses.
    let mut sparse = JournalAnalyzer::new(session);
    for i in 0..JOURNAL_REPLAY_INTERVAL_BUDGET {
        sparse
            .consume(&synthetic_event(i as u64, i as u64 * 2 + 1, None))
            .expect("within budget");
    }
    let err = sparse
        .consume(&synthetic_event(
            JOURNAL_REPLAY_INTERVAL_BUDGET as u64,
            u64::MAX - 1,
            None,
        ))
        .expect_err("past budget refuses");
    assert_eq!(err.message, "journal_token_resource_limit");
    // A repeat refuses as a duplicate, not a resource limit.
    let err = sparse
        .consume(&synthetic_event(
            JOURNAL_REPLAY_INTERVAL_BUDGET as u64 + 1,
            1,
            None,
        ))
        .expect_err("repeat refuses");
    assert_eq!(err.message, "duplicate operation token");
}

/// Cross-direction token repeats refuse: decrypt and encrypt are
/// separate requests, never a paired lifetime.
#[test]
fn journal_cross_direction_duplicate_refuses() {
    let mut events = String::new();
    events.push_str(&StagedLine::admitted(0, 5).render("journal-staged-xdir"));
    let mut second = StagedLine::admitted(1, 5);
    second.encrypt = true;
    events.push_str(&second.render("journal-staged-xdir"));
    let dir = stage_journal("xdir", "journal-staged-xdir", &events, &[]);
    let out = run_report_dir(&dir, &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("duplicate operation token"),
        "cross-direction refusal"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Unmatched exits count apart from requests and never fail.
#[test]
fn journal_unmatched_exits_stay_apart() {
    let mut events = String::new();
    events.push_str(&StagedLine::admitted(0, 1).render("journal-staged-unmatched"));
    let mut lost = StagedLine::admitted(1, 2);
    lost.token = None;
    lost.native_result = -5;
    events.push_str(&lost.render("journal-staged-unmatched"));
    let dir = stage_journal("unmatched", "journal-staged-unmatched", &events, &[]);
    let out = run_report_dir(&dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"requests\": \"1\""), "only admitted count");
    assert!(
        text.contains("\"failures\": \"0\""),
        "unmatched never fails"
    );
    assert!(
        text.contains("\"unmatched_exits\": \"1\""),
        "unmatched counted"
    );
    assert!(text.contains("\"findings\": []"), "no findings");
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let timing = run_report_dir(&dir, &["--format", "conversion-timing"]);
    assert_eq!(timing.status.code(), Some(0));
    let timing = String::from_utf8_lossy(&timing.stdout);
    assert!(timing.contains("\"matched_operations\":\"1\""));
    assert!(timing.contains("\"unmatched_exits\":\"1\""));
    assert!(timing.contains("\"unmatched_by_direction\":{\"decrypt\":\"1\",\"encrypt\":\"0\"}"));
    assert!(timing.contains("\"native_outcome\":\"failure\",\"samples\":\"0\""));
    let (pooled, sized) = timing.split_once(r#","requested_size_bands":"#).unwrap();
    assert_eq!(pooled.matches(r#""samples":"1""#).count(), 1);
    assert_eq!(sized.matches(r#""samples":"1""#).count(), 1);
    assert!(sized.contains(r#""native_outcome":"success","requested_pages_band":"1""#));
    assert!(!sized.contains(r#""native_outcome":"failure""#));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn journal_size_timing_reports_exact_small_retained_group_ranks() {
    const SESSION: &str = "journal-small-ranks";
    let mut events = String::new();
    for i in 0..24 {
        let mut row = StagedLine::admitted(i, i + 1);
        row.ts_ns = 1_000_100_000 + i * 1_000;
        row.entry_ns = row.ts_ns - (90_000 + i * 13);
        row.pages = 512;
        events.push_str(&row.render(SESSION));
    }
    let dir = stage_journal(
        "small-ranks",
        SESSION,
        &events,
        &[
            (r#""entries": "1""#, r#""entries": "24""#),
            (r#""exits": "1""#, r#""exits": "24""#),
            (r#""matched_results": "1""#, r#""matched_results": "24""#),
        ],
    );
    let out = run_report_dir(&dir, &["--format", "conversion-timing"]);
    assert_eq!(out.status.code(), Some(0), "{:?}", out.stderr);
    let json = String::from_utf8_lossy(&out.stdout);
    assert!(json.contains(r#""verified_events":"24""#));
    let band = json.split_once(r#""requested_size_bands":"#).unwrap().1;
    assert!(band.contains(r#""requested_pages_band":"17-512","samples":"24""#));
    assert!(band.contains(r#""p50_ns":{"lower":"90143","upper":"90143"}"#));
    assert!(band.contains(r#""p95_ns":{"lower":"90286","upper":"90286"}"#));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Unknown callers are never leak findings, whatever their status.
#[test]
fn journal_unknown_callers_never_findings() {
    for name in ["unresolved", "disabled"] {
        let out = run_report(name, &["--format", "json"]);
        assert_eq!(out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("\"findings\": []"),
            "{name} has no findings"
        );
    }
    for caller in ["ambiguous", "truncated", "resolved"] {
        let mut line = StagedLine::admitted(0, 1);
        line.caller = caller;
        let events = line.render("journal-staged-caller");
        let dir = stage_journal(
            &format!("caller-{caller}"),
            "journal-staged-caller",
            &events,
            &[],
        );
        let out = run_report_dir(&dir, &["--format", "json"]);
        assert_eq!(out.status.code(), Some(0), "{caller} reduces");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("\"findings\": []"),
            "{caller} caller is not a finding"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Finalized evidence with incomplete Detail draws the
/// incomplete-coverage finding; a checkpoint prefix explains itself.
#[test]
fn journal_incomplete_coverage_finding() {
    let line = StagedLine::admitted(0, 1);
    let events = line.render("journal-staged-partial");
    let dir = stage_journal(
        "partial",
        "journal-staged-partial",
        &events,
        &[
            (
                "\"status\": \"complete_for_scope\"",
                "\"status\": \"partial\"",
            ),
            ("\"loss_count\": \"0\"", "\"loss_count\": null"),
        ],
    );
    let out = run_report_dir(&dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"code\": \"CAPTURE_INCOMPLETE\""),
        "incomplete-coverage finding"
    );
    assert!(
        text.contains("\"evidence_refs\": [\"channel:detail\"]"),
        "evidence reference"
    );
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let _ = std::fs::remove_dir_all(&dir);
    // The checkpoint oracles stay finding-free: their partial Detail
    // is the prefix itself, not missing evidence.
    for name in ["initial-checkpoint", "open-checkpoint"] {
        let out = run_report(name, &["--allow-partial", "--format", "json"]);
        assert_eq!(out.status.code(), Some(4));
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("\"findings\": []"),
            "{name} prefix needs no finding"
        );
    }
}

/// Region observation stays synthetic: counts without identity.
#[test]
fn journal_regions_stay_synthetic() {
    let raw = std::fs::read("tests/fixtures/journal/overlap/session.json").expect("template");
    let session = parse_session(&raw).expect("parse template");
    let mut analyzer = JournalAnalyzer::new(session);
    let raw = fixture_text("overlap", "events.ndjson");
    for line in raw.split('\n') {
        if line.is_empty() {
            continue;
        }
        let ev = parse_event(line.as_bytes()).expect("parse overlap line");
        analyzer.consume(&ev).expect("consume");
    }
    let reduced = analyzer.finish(2500000000, false).expect("finish");
    assert_eq!(reduced.regions.observed_results, 2);
    let text = run_report("overlap", &[]);
    let body = String::from_utf8_lossy(&text.stdout);
    assert!(
        body.contains("established: 0 (request-only source; no region identity)"),
        "no identity established"
    );
    assert!(
        body.contains("observed results: 2 (request-only; no lifetime netting)"),
        "observation without netting"
    );
    assert!(!body.contains("outstanding"), "no outstanding ranges");
}

/// Session counters never net into the reduction: alternatives only.
#[test]
fn journal_counters_stay_alternative() {
    let out = run_report("censored", &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"censored\": \"1\""),
        "terminal censored kept"
    );
    for counter in [
        "entries",
        "matched_results",
        "ring_drops",
        "invalid_records",
    ] {
        assert!(
            !text.contains(counter),
            "counter {counter} never nets into the report"
        );
    }
}

/// No generic leak or expected-revert finding exists anywhere.
#[test]
fn journal_no_generic_leak_or_revert_finding() {
    for name in SCENARIOS {
        let args = scenario_args(name);
        let text = String::from_utf8_lossy(&run_report(name, &args).stdout).into_owned();
        assert!(
            !text.to_lowercase().contains("leak"),
            "{name} text names no leak"
        );
        assert!(
            !text.contains("expected-revert")
                && !text.contains("expected_revert")
                && !text.contains("EXPECTED_REVERT"),
            "{name} text names no expected revert"
        );
        let mut md_args = scenario_args(name);
        md_args.push("--format");
        md_args.push("markdown");
        let md = String::from_utf8_lossy(&run_report(name, &md_args).stdout).into_owned();
        assert!(
            !md.to_lowercase().contains("leak"),
            "{name} markdown names no leak"
        );
    }
    // Finding codes across every scenario stay within the two
    // journal codes.
    let script = r#"
import json, subprocess, sys
allowed = {"CONVERSION_FAILED", "CAPTURE_INCOMPLETE"}
for name in sys.argv[2:]:
    args = ["--allow-partial"] if "checkpoint" in name else []
    p = subprocess.run([sys.argv[1], "report", "--format", "json"] + args + ["tests/fixtures/journal/" + name], capture_output=True, text=True)
    assert p.returncode in (0, 4), (name, p.returncode, p.stderr)
    for finding in json.loads(p.stdout)["findings"]:
        assert finding["code"] in allowed, (name, finding["code"])
print("codes-ok")
"#;
    let mut cmd = Command::new("python3");
    cmd.arg("-c")
        .arg(script)
        .arg(replay_bin())
        .args(SCENARIOS)
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    let out = cmd.output().expect("run code sweep");
    assert!(
        out.status.success(),
        "code sweep: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Forbidden outcome: no inferred host access on any rendering.
#[test]
fn journal_no_inferred_host_access() {
    for name in SCENARIOS {
        let args = scenario_args(name);
        let text = String::from_utf8_lossy(&run_report(name, &args).stdout).into_owned();
        assert!(
            !text.to_lowercase().contains("host"),
            "{name} text infers no host access"
        );
        let mut md_args = scenario_args(name);
        md_args.push("--format");
        md_args.push("markdown");
        let md = String::from_utf8_lossy(&run_report(name, &md_args).stdout).into_owned();
        assert!(
            !md.to_lowercase().contains("host"),
            "{name} markdown infers no host access"
        );
        let mut json_args = scenario_args(name);
        json_args.push("--format");
        json_args.push("json");
        let json = String::from_utf8_lossy(&run_report(name, &json_args).stdout).into_owned();
        assert!(
            !json.to_lowercase().contains("host"),
            "{name} json infers no host access"
        );
        let top = String::from_utf8_lossy(&run_top(name, &scenario_args(name)).stdout).into_owned();
        assert!(
            !top.to_lowercase().contains("host"),
            "{name} top infers no host access"
        );
    }
}

/// Forbidden outcome: the unknown baseline is never reported as zero.
#[test]
fn journal_no_missing_baseline_zero() {
    for name in SCENARIOS {
        let mut args = scenario_args(name);
        args.push("--format");
        args.push("json");
        let json = String::from_utf8_lossy(&run_report(name, &args).stdout).into_owned();
        assert!(
            json.contains(
                "\"baseline\": {\n      \"status\": \"unavailable\",\n      \"loss_count\": null,"
            ),
            "{name} baseline stays unknown"
        );
        let text =
            String::from_utf8_lossy(&run_report(name, &scenario_args(name)).stdout).into_owned();
        assert!(
            text.contains("baseline: unavailable loss=unknown"),
            "{name} text baseline stays unknown"
        );
    }
}

/// Forbidden outcome: synthetic provenance survives every export.
#[test]
fn journal_no_synthetic_provenance_loss() {
    for name in SCENARIOS {
        let args = scenario_args(name);
        let text = String::from_utf8_lossy(&run_report(name, &args).stdout).into_owned();
        assert!(
            text.contains("(synthetic, engine memveil-"),
            "{name} text keeps synthetic provenance"
        );
        let mut md_args = scenario_args(name);
        md_args.push("--format");
        md_args.push("markdown");
        let md = String::from_utf8_lossy(&run_report(name, &md_args).stdout).into_owned();
        assert!(
            md.contains("- synthetic: yes"),
            "{name} markdown keeps synthetic provenance"
        );
        let mut json_args = scenario_args(name);
        json_args.push("--format");
        json_args.push("json");
        let json = String::from_utf8_lossy(&run_report(name, &json_args).stdout).into_owned();
        assert!(
            json.contains("\"synthetic\": true"),
            "{name} json keeps synthetic provenance"
        );
        let top = String::from_utf8_lossy(&run_top(name, &scenario_args(name)).stdout).into_owned();
        assert!(
            top.contains("(synthetic, engine memveil-"),
            "{name} top keeps synthetic provenance"
        );
    }
}

/// Forbidden outcome: no unattributed exact physical union.
#[test]
fn journal_no_unattributed_exact_physical_union() {
    for name in SCENARIOS {
        let mut args = scenario_args(name);
        args.push("--format");
        args.push("json");
        let json = String::from_utf8_lossy(&run_report(name, &args).stdout).into_owned();
        assert!(
            json.contains("\"shared_bytes\": null,")
                && json.contains("\"unreverted_ranges\": null,")
                && json.contains("\"state_reason\": \"request_only_source\""),
            "{name} state totals stay unavailable"
        );
        let body =
            String::from_utf8_lossy(&run_report(name, &scenario_args(name)).stdout).into_owned();
        assert!(
            !body.to_lowercase().contains("physical"),
            "{name} text claims no physical union"
        );
        assert!(
            body.contains("shared bytes: unavailable (request_only_source)"),
            "{name} text withholds shared bytes"
        );
    }
}

/// Mixed journal/ordinary evidence refuses: exit 2, no silent drop.
///
/// A 0.2.0 capture carrying one journal result plus the ordinary gap
/// line must not reduce to `complete_for_scope` with the gap quietly
/// discarded. Both verbs refuse, naming unsupported mixed evidence.
#[test]
fn journal_mixed_evidence_refuses() {
    let gap_template = std::fs::read_to_string("tests/fixtures/reader/detail-gap/events.ndjson")
        .expect("read gap template");
    let gap_src = gap_template.lines().nth(1).expect("gap line").to_string();
    let mut gap = gap_src.replacen("\"0.1.2\"", "\"0.2.0\"", 1);
    assert_ne!(gap, gap_src, "schema edit applies");
    let next = gap.replacen("attempts-3-session", "journal-staged-mixed", 1);
    assert_ne!(next, gap, "session edit applies");
    gap = next;
    assert!(gap.contains("\"seq\": \"1\""), "gap follows the result");
    let next = gap.replacen("\"1150000000\"", "\"1000000200\"", 1);
    assert_ne!(next, gap, "ts edit applies");
    gap = next;
    let next = gap.replacen(
        "synthetic-attempts-1",
        "linux-7.0.14-x86-journal-provisional",
        1,
    );
    assert_ne!(next, gap, "profile edit applies");
    gap = next;
    let mut events = String::new();
    events.push_str(&StagedLine::admitted(0, 1).render("journal-staged-mixed"));
    events.push_str(&gap);
    events.push('\n');
    let dir = stage_journal(
        "mixed",
        "journal-staged-mixed",
        &events,
        &[
            (
                "\"transition_result\": \"2\"",
                "\"transition_result\": \"1\"",
            ),
            ("\"gap\": \"0\"", "\"gap\": \"1\""),
        ],
    );
    for verb in ["report", "top"] {
        let out = if verb == "report" {
            run_report_dir(&dir, &[])
        } else {
            run_top_dir(&dir, &[])
        };
        assert_eq!(out.status.code(), Some(2), "{verb} exit");
        assert!(out.stdout.is_empty(), "{verb} prints no report");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unsupported mixed evidence"),
            "{verb} names the refusal: {stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A checkpoint claiming a complete channel is demoted, schema-valid.
///
/// The frozen checkpoint oracles already carry partial quality; this
/// stages a checkpoint with Detail flipped to `complete_for_scope`/0
/// and pins the demotion plus the forced verdict.
#[test]
fn journal_checkpoint_complete_channel_demoted() {
    let dir = stage_path("checkpoint-demote");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("stage dir");
    let checkpoint =
        std::fs::read_to_string("tests/fixtures/journal/open-checkpoint/checkpoint.json")
            .expect("read checkpoint template");
    let next = checkpoint.replacen(
        "\"status\": \"partial\"",
        "\"status\": \"complete_for_scope\"",
        1,
    );
    assert_ne!(next, checkpoint, "detail status edit applies");
    let checkpoint = next;
    let next = checkpoint.replacen("\"loss_count\": null", "\"loss_count\": \"0\"", 1);
    assert_ne!(next, checkpoint, "detail loss edit applies");
    let checkpoint = next;
    parse_session(checkpoint.as_bytes()).expect("staged checkpoint parses");
    std::fs::write(dir.join("checkpoint.json"), &checkpoint).expect("stage checkpoint");
    let events = std::fs::read("tests/fixtures/journal/open-checkpoint/events.ndjson")
        .expect("read checkpoint events");
    std::fs::write(dir.join("events.ndjson"), &events).expect("stage events");
    let out = run_report_dir(&dir, &["--allow-partial", "--format", "json"]);
    assert_eq!(out.status.code(), Some(4));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\"status\": \"checkpoint_prefix\""),
        "checkpoint integrity"
    );
    assert!(
        !text.contains("complete_for_scope"),
        "no complete channel survives a checkpoint prefix"
    );
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let script = r#"
import json, sys
d = json.load(open(sys.argv[1]))
detail = d["quality"]["detail"]
assert detail["status"] == "partial", detail
assert d["verdict"]["name"] == "partial_unknown_loss", d["verdict"]
assert detail["reason"].startswith("Checkpoint prefix only;"), detail["reason"]
print("demote-ok")
"#;
    let probe = Command::new("python3")
        .args(["-c", script, generated.to_str().expect("utf8 path")])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run demotion probe");
    assert!(
        probe.status.success(),
        "demotion probe: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&probe.stdout).trim(), "demote-ok");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Findings never exceed the schema bound; the incomplete-coverage
/// finding is retained and the cut is recorded.
///
/// 2048 native failures plus finalized-partial Detail would be 2049
/// rows uncapped. The report keeps 2047 failure refs plus
/// `CAPTURE_INCOMPLETE`, records the truncation in limitations, and
/// keeps `journal.failures` exact.
#[test]
fn journal_findings_capped_with_incomplete_retained() {
    let mut events = String::new();
    for i in 0..2048u64 {
        let mut line = StagedLine::admitted(i, i + 1);
        line.native_result = -5;
        events.push_str(&line.render("journal-staged-cap"));
    }
    let dir = stage_journal(
        "cap",
        "journal-staged-cap",
        &events,
        &[
            (
                "\"status\": \"complete_for_scope\"",
                "\"status\": \"partial\"",
            ),
            ("\"loss_count\": \"0\"", "\"loss_count\": null"),
        ],
    );
    let out = run_report_dir(&dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let script = r#"
import json, sys
d = json.load(open(sys.argv[1]))
findings = d["findings"]
assert len(findings) <= 2048, len(findings)
codes = [f["code"] for f in findings]
assert codes.count("CAPTURE_INCOMPLETE") == 1, "incomplete retained"
assert codes.count("CONVERSION_FAILED") == 2047, codes.count("CONVERSION_FAILED")
assert d["journal"]["failures"] == "2048", d["journal"]["failures"]
assert any("truncated" in lim for lim in d["limitations"]), d["limitations"]
print("cap-ok")
"#;
    let probe = Command::new("python3")
        .args(["-c", script, generated.to_str().expect("utf8 path")])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cap probe");
    assert!(
        probe.status.success(),
        "cap probe: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&probe.stdout).trim(), "cap-ok");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Past-cap failures truncate with the count exact and the cut recorded.
///
/// 2049 native failures under complete Detail keep 2048
/// `CONVERSION_FAILED` findings, record the truncation in
/// limitations, and keep `journal.failures` exact at 2049.
#[test]
fn journal_findings_truncate_past_cap() {
    let mut events = String::new();
    for i in 0..2049u64 {
        let mut line = StagedLine::admitted(i, i + 1);
        line.native_result = -5;
        events.push_str(&line.render("journal-staged-pastcap"));
    }
    let dir = stage_journal("pastcap", "journal-staged-pastcap", &events, &[]);
    let out = run_report_dir(&dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let script = r#"
import json, sys
d = json.load(open(sys.argv[1]))
findings = d["findings"]
assert len(findings) == 2048, len(findings)
codes = [f["code"] for f in findings]
assert set(codes) == {"CONVERSION_FAILED"}, set(codes)
assert d["journal"]["failures"] == "2049", d["journal"]["failures"]
assert any("truncated" in lim for lim in d["limitations"]), d["limitations"]
print("pastcap-ok")
"#;
    let probe = Command::new("python3")
        .args(["-c", script, generated.to_str().expect("utf8 path")])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run pastcap probe");
    assert!(
        probe.status.success(),
        "pastcap probe: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&probe.stdout).trim(), "pastcap-ok");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Top refreshes cross capture-time boundaries: the intermediate
/// compact block covers the prefix consumed so far.
///
/// Two admitted lines straddle the 1s boundary; the first refresh
/// shows 1 request in compact form and the final full block shows 2.
#[test]
fn journal_top_refresh_crosses_boundary() {
    let mut events = String::new();
    events.push_str(&StagedLine::admitted(0, 1).render("journal-staged-refresh"));
    let mut second = StagedLine::admitted(1, 2);
    second.ts_ns = 2100000000;
    events.push_str(&second.render("journal-staged-refresh"));
    let dir = stage_journal("refresh", "journal-staged-refresh", &events, &[]);
    let out = run_top_dir(&dir, &[]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    let blocks: Vec<&str> = text.split("--- refresh ").collect();
    assert_eq!(blocks.len(), 3, "one intermediate plus final: {text}");
    let first = blocks[1].split_once('\n').expect("header line").1;
    assert!(
        first.contains("conversions: 1 requests (1 successes, 0 failures)"),
        "intermediate compact covers the prefix: {first}"
    );
    assert!(
        !first.contains("memveil report "),
        "intermediate stays compact: {first}"
    );
    let last = blocks[2].split_once('\n').expect("header line").1;
    assert!(last.contains("  requests: 2\n"), "final covers both");
    let report = run_report_dir(&dir, &[]);
    assert_eq!(report.status.code(), Some(0));
    assert_eq!(last.as_bytes(), report.stdout.as_slice(), "final block");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Multiple boundaries render in order, each covering its prefix.
///
/// Three admitted lines across a 3s window with 1s refreshes yield
/// two compact intermediates (1 then 2 requests) plus the final 3.
#[test]
fn journal_top_refresh_multi_boundary() {
    let mut events = String::new();
    events.push_str(&StagedLine::admitted(0, 1).render("journal-staged-multi"));
    let mut second = StagedLine::admitted(1, 2);
    second.ts_ns = 2100000000;
    events.push_str(&second.render("journal-staged-multi"));
    let mut third = StagedLine::admitted(2, 3);
    third.ts_ns = 3100000000;
    events.push_str(&third.render("journal-staged-multi"));
    let dir = stage_journal(
        "multi",
        "journal-staged-multi",
        &events,
        &[
            ("\"end_ns\": \"2500000000\"", "\"end_ns\": \"4000000000\""),
            (
                "\"observation_end_ns\": \"2500000000\"",
                "\"observation_end_ns\": \"4000000000\"",
            ),
        ],
    );
    let out = run_top_dir(&dir, &[]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    let blocks: Vec<&str> = text.split("--- refresh ").collect();
    assert_eq!(blocks.len(), 4, "two intermediates plus final: {text}");
    let first = blocks[1].split_once('\n').expect("header line").1;
    let second_body = blocks[2].split_once('\n').expect("header line").1;
    let last = blocks[3].split_once('\n').expect("header line").1;
    assert!(
        first.contains("conversions: 1 requests"),
        "first intermediate: {first}"
    );
    assert!(
        second_body.contains("conversions: 2 requests"),
        "second intermediate: {second_body}"
    );
    assert!(last.contains("  requests: 3\n"), "final covers all three");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An empty finalized capture reports zero requests on every verb.
///
/// No events means no refreshes: top prints only the final block,
/// equal to report stdout, and the JSON stays schema-valid.
#[test]
fn journal_empty_capture_reports_zero() {
    let dir = stage_journal("empty", "journal-staged-empty", "", &[]);
    let out = run_report_dir(&dir, &["--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\"requests\": \"0\""), "zero requests");
    assert!(text.contains("\"findings\": []"), "no findings");
    let generated = dir.join("report.json");
    std::fs::write(&generated, &out.stdout).expect("stage generated JSON");
    assert_schema_valid(&generated);
    let report = run_report_dir(&dir, &[]);
    assert_eq!(report.status.code(), Some(0));
    let top = run_top_dir(&dir, &[]);
    assert_eq!(top.status.code(), Some(0));
    let top_text = String::from_utf8_lossy(&top.stdout);
    let blocks: Vec<&str> = top_text.split("--- refresh ").collect();
    assert_eq!(blocks.len(), 2, "final block only: {top_text}");
    let body = blocks[1].split_once('\n').expect("header line").1;
    assert_eq!(body.as_bytes(), report.stdout.as_slice(), "final block");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every rendering of one capture directory, after a clean exit.
fn every_rendering(dir: &std::path::Path) -> [(&'static str, String); 4] {
    let body = |verb: &'static str, out: std::process::Output| {
        assert_eq!(
            out.status.code(),
            Some(0),
            "{verb}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf-8 report")
    };
    [
        ("text", body("text", run_report_dir(dir, &[]))),
        (
            "markdown",
            body("markdown", run_report_dir(dir, &["--format", "markdown"])),
        ),
        (
            "json",
            body("json", run_report_dir(dir, &["--format", "json"])),
        ),
        ("top", body("top", run_top_dir(dir, &[]))),
    ]
}

#[test]
fn live_journal_report_never_says_synthetic() {
    let session_id = "journal-live-staged";
    let mut failed = StagedLine::admitted(1, 2);
    failed.native_result = -5;
    let mut events = StagedLine::admitted(0, 1).render(session_id);
    events.push_str(&failed.render(session_id));
    let live = stage_journal(
        "live-wording",
        session_id,
        &events,
        &[
            ("\"synthetic\": true", "\"synthetic\": false"),
            ("\"mode\": \"synthetic\"", "\"mode\": \"live\""),
            // The template's one authored capital-S sentence.
            (
                "Synthetic contract fixture only.",
                "Native wrapper requests/results.",
            ),
        ],
    );
    for (verb, body) in every_rendering(&live) {
        assert!(!body.contains("Synthetic"), "{verb}: {body}");
        assert!(
            body.contains("no persistent region identity, baseline or global closure."),
            "{verb} keeps the request-only limit"
        );
    }
    let synthetic = stage_journal("synthetic-wording", session_id, &events, &[]);
    for (verb, body) in every_rendering(&synthetic) {
        assert!(body.contains("Synthetic request/results only"), "{verb}");
    }
    let _ = std::fs::remove_dir_all(&live);
    let _ = std::fs::remove_dir_all(&synthetic);
}

#[test]
fn journal_verdict_counts_delivered_records() {
    let session_id = "journal-delivered-staged";
    let mut events = StagedLine::admitted(0, 1).render(session_id);
    events.push_str(&StagedLine::admitted(1, 2).render(session_id));
    // One known lost record beside two delivered ones.
    let dir = stage_journal(
        "delivered",
        session_id,
        &events,
        &[
            (
                "\"status\": \"complete_for_scope\"",
                "\"status\": \"partial\"",
            ),
            ("\"loss_count\": \"0\"", "\"loss_count\": \"1\""),
        ],
    );
    for (verb, body) in every_rendering(&dir) {
        if verb.contains("json") {
            assert!(body.contains("\"delivered\": \"2\""), "{verb}: {body}");
            assert!(
                body.contains("\"loss_ratio_bps\": \"3333\""),
                "{verb}: {body}"
            );
        } else {
            assert!(
                body.contains("(loss at least 33.33%, 2 delivered)"),
                "{verb}: {body}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A recording of the journal with attempts, lifecycle and one
/// pool-private copy, as the collector writes it (scripted sources,
/// marked synthetic).
const MIXED: &str = "tests/fixtures/reader/journal-mixed-synthetic";

#[test]
fn report_reads_journal_plus_every_ordinary_source() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(MIXED);
    let body = |extra: &[&str]| {
        let out = run_report_dir(&dir, extra);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{extra:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf-8 report")
    };
    let [text, markdown, json] = [
        body(&[]),
        body(&["--format", "markdown"]),
        body(&["--format", "json"]),
    ];
    for wanted in [
        "verdict: partial_unknown_loss (loss not known, 2 delivered)",
        "summary: conversion journal 2 requests (1 successes, 1 failures)",
        // The recorder could not count its loss.
        "summary: attempts at least 3, requested bytes at least 16 KiB (16384 bytes)",
        "summary copies: original-to-bounce at least 4 KiB (4096 bytes)",
        "2 map_result/unmap events persisted",
        "copy_private_pool_bytes = at least 4096 bytes",
    ] {
        assert!(text.contains(wanted), "text: {wanted}\n{text}");
    }
    for wanted in [
        "conversion journal 2 requests",
        "attempts at least 3",
        "original-to-bounce at least 4 KiB",
        r"2 map\_result/unmap events persisted",
        r"| copy\_private\_pool\_bytes | all | at least 4096 |",
    ] {
        assert!(markdown.contains(wanted), "markdown: {wanted}\n{markdown}");
    }
    let script = r#"
import json, sys
doc = json.loads(sys.argv[1])
assert sorted(doc) == ["journal", "ordinary"]
assert doc["journal"]["journal"]["requests"] == "2"
assert doc["journal"]["journal"]["failures"] == "1"
def total(name):
    rows = [m for m in doc["ordinary"]["metrics"]
            if m["name"] == name and not m["dimensions"]["device_id"]]
    return sorted({m["value"] for m in rows})
assert total("bounce_attempts") == ["3"], total("bounce_attempts")
assert total("copy_original_to_bounce_bytes") == ["4096"], total("copy_original_to_bounce_bytes")
assert total("copy_private_pool_bytes") == ["4096"], total("copy_private_pool_bytes")
assert total("mapped_bytes_total") == ["4096"], total("mapped_bytes_total")
"#;
    let out = Command::new("python3")
        .args(["-c", script, &json])
        .output()
        .expect("python3");
    assert!(
        out.status.success(),
        "{}\n{json}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn top_refuses_a_journal_recorded_with_other_sources() {
    // Live top has no combined view, so it refuses before it
    // records anything, never after.
    for selection in [
        "attempt-trace,conversion-journal",
        "conversion-journal,copy-actual",
        "object-lifetimes,conversion-journal",
    ] {
        let words: Vec<String> = ["--output", "out", "--capability", selection]
            .iter()
            .map(|w| w.to_string())
            .collect();
        let refused = memveil::cli::top::parse_top_args(&words)
            .err()
            .unwrap_or_else(|| panic!("live top admits {selection}"));
        assert!(refused.message.contains("report"), "{}", refused.message);
    }
    let alone: Vec<String> = ["--output", "out", "--capability", "conversion-journal"]
        .iter()
        .map(|w| w.to_string())
        .collect();
    assert!(memveil::cli::top::parse_top_args(&alone).is_ok());

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(MIXED);
    let out = run_top_dir(&dir, &[]);
    let diagnostic = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{diagnostic}");
    assert!(out.stdout.is_empty(), "no block before the refusal");
    assert!(diagnostic.contains("memveil report"), "{diagnostic}");
}

#[test]
fn mixed_journal_verdict_borrows_no_other_sources_loss() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(MIXED);
    let raw = std::fs::read(dir.join("session.json")).expect("mixed session");
    let mut session = parse_session(&raw).expect("mixed session parses");
    // Five records known lost on the attempt channel.
    session.q_detail.status = "partial".to_string();
    session.q_detail.has_loss_count = true;
    session.q_detail.loss_count = 5;
    let end = session.window_end_ns;
    let mut analyzer = JournalAnalyzer::new(session);
    let events = std::fs::read_to_string(dir.join("events.ndjson")).expect("mixed events");
    for line in events.lines() {
        let event = parse_event(line.as_bytes()).expect("mixed line parses");
        if event.has_journal && event.journal_version {
            analyzer.consume(&event).expect("journal line reduces");
        }
    }
    let reduced = analyzer.finish(end, false).expect("journal reduction");
    let verdict = &reduced.report.verdict;
    assert_eq!(verdict.name, "partial_unknown_loss");
    assert_eq!(verdict.loss_ratio_bps, 0, "another source's loss");
    assert_eq!(reduced.report.detail_delivered, 2);
}

/// The journal with attempts only, the attempt channel losing
/// nothing, as the collector writes it (marked synthetic).
const MIXED_ATTEMPTS: &str = "tests/fixtures/reader/journal-attempts-synthetic";

/// Stage [`MIXED_ATTEMPTS`] with session edits.
fn stage_mixed_attempts(tag: &str, edits: &[(&str, &str)]) -> PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(MIXED_ATTEMPTS);
    let mut session = std::fs::read_to_string(dir.join("session.json")).expect("mixed session");
    for (from, to) in edits {
        let next = session.replacen(from, to, 1);
        assert_ne!(next, session, "session edit applies: {from}");
        session = next;
    }
    parse_session(session.as_bytes()).expect("staged session parses");
    let events = std::fs::read_to_string(dir.join("events.ndjson")).expect("mixed events");
    write_staged(tag, &session, &events)
}

#[test]
fn mixed_journal_loss_comes_from_its_own_counters() {
    const DROPPED: (&str, &str) = ("\"ring_drops\":\"0\"", "\"ring_drops\":\"7\"");
    const OBSERVED: [(&str, &str); 2] = [
        ("\"missed_callbacks\":null", "\"missed_callbacks\":\"0\""),
        (
            "\"missed_callbacks\":\"not_observable\"",
            "\"missed_callbacks\":null",
        ),
    ];
    // (tag, edits, verdict, ratio, detail line, nonzero counters)
    type Case<'a> = (
        &'a str,
        &'a [(&'a str, &'a str)],
        &'a str,
        &'a str,
        &'a str,
        &'a str,
    );
    let cases: [Case; 3] = [
        (
            "unobserved",
            &[],
            "verdict: partial_unknown_loss (loss not known, 2 delivered)",
            "null",
            "detail: partial loss=unknown",
            "",
        ),
        (
            "dropped",
            &[DROPPED],
            "verdict: partial_unknown_loss (loss at least 77.77%, 2 delivered)",
            "7777",
            "detail: partial loss=unknown",
            "ring_drops=7",
        ),
        // Control: every counter present and zero is a known zero.
        (
            "observed",
            &OBSERVED,
            "verdict: partial_known_loss (loss 0.00%, 2 delivered)",
            "0",
            "detail: complete_for_scope loss=0",
            "",
        ),
    ];
    for (tag, edits, verdict, ratio, detail, counters) in cases {
        let dir = stage_mixed_attempts(tag, edits);
        let body = |extra: &[&str]| {
            let out = run_report_dir(&dir, extra);
            assert_eq!(out.status.code(), Some(0), "{tag} {extra:?}");
            String::from_utf8(out.stdout).expect("utf-8 report")
        };
        let text = body(&[]);
        let (journal, ordinary) = text
            .split_once("summary: attempts")
            .expect("journal block, then the ordinary one");
        assert!(journal.contains(verdict), "{tag}: {journal}");
        assert!(journal.contains(detail), "{tag}: {journal}");
        assert!(
            !journal.contains("counter snapshots"),
            "{tag}: another source's aggregate: {journal}"
        );
        assert!(
            ordinary.contains("detail: complete_for_scope loss=0"),
            "{tag}: {ordinary}"
        );
        let markdown = body(&["--format", "markdown"]);
        if counters.is_empty() {
            assert!(!journal.contains("loss counters"), "{tag}: {journal}");
            assert!(!markdown.contains("loss counters"), "{tag}: {markdown}");
        } else {
            let line = format!("loss counters: {counters}");
            assert!(journal.contains(&line), "{tag}: {journal}");
            let row = format!("| loss counters | {} |", counters.replace('_', "\\_"));
            assert!(markdown.contains(&row), "{tag}: {markdown}");
        }
        let script = r#"
import json, sys
doc = json.loads(sys.argv[1])
ratio, counters, known = sys.argv[2], sys.argv[3], sys.argv[4] == "observed"
journal = doc["journal"]
assert journal["verdict"]["loss_ratio_bps"] == (None if ratio == "null" else ratio), journal["verdict"]
detail = journal["quality"]["detail"]
assert detail["loss_count"] == ("0" if known else None), detail
want = [dict(zip(("counter", "count"), counters.split("=")))] if counters else None
assert journal["journal"].get("losses") == want, journal["journal"]
assert doc["ordinary"]["quality"]["detail"]["loss_count"] == "0"
"#;
        let out = Command::new("python3")
            .args([
                "-c",
                script,
                &body(&["--format", "json"]),
                ratio,
                counters,
                tag,
            ])
            .output()
            .expect("python3");
        assert!(
            out.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn journal_complete_needs_every_loss_counter() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/reader/lifetimes-combined-040-a");
    let raw = std::fs::read(dir.join("session.json")).expect("combined session");
    let session = parse_session(&raw).expect("combined session parses");
    let events = std::fs::read_to_string(dir.join("events.ndjson")).expect("combined events");
    let verdict = |session: memveil::model::session::Session| {
        let end = session.window_end_ns;
        let mut analyzer = JournalAnalyzer::new(session);
        for line in events.lines() {
            let event = parse_event(line.as_bytes()).expect("combined line parses");
            if event.has_journal && event.journal_version {
                analyzer.consume(&event).expect("journal line reduces");
            }
        }
        let reduced = analyzer.finish(end, false).expect("journal reduction");
        reduced.report.verdict.name
    };
    assert_eq!(verdict(session.clone()), "complete");
    // unmatched exits, censored, the exhaustions, ring drops,
    // invalid records and missed callbacks.
    for index in 3..11 {
        for value in [MaybeU64::of(1), MaybeU64::absent()] {
            let mut changed = session.clone();
            changed.journal.counters[index] = value.clone();
            assert_eq!(
                verdict(changed),
                "partial_unknown_loss",
                "counter {index} {value:?}"
            );
        }
    }
}

#[test]
fn journal_only_dropped_records_are_shown() {
    let session_id = "journal-dropped-staged";
    let mut events = StagedLine::admitted(0, 1).render(session_id);
    events.push_str(&StagedLine::admitted(1, 2).render(session_id));
    let dir = stage_journal(
        "dropped-only",
        session_id,
        &events,
        &[("\"ring_drops\": \"0\"", "\"ring_drops\": \"7\"")],
    );
    for (verb, body) in every_rendering(&dir) {
        if verb == "json" {
            let flat: String = body.split_whitespace().collect();
            assert!(
                flat.contains("\"losses\":[{\"counter\":\"ring_drops\",\"count\":\"7\"}]"),
                "{body}"
            );
            assert!(flat.contains("\"loss_ratio_bps\":\"7777\""), "{body}");
            let generated = dir.join("generated.json");
            std::fs::write(&generated, &body).expect("write report");
            assert_schema_valid(&generated);
        } else {
            assert!(
                body.contains("(loss at least 77.77%, 2 delivered)"),
                "{verb}: {body}"
            );
            let line = if verb == "markdown" {
                "| loss counters | ring\\_drops=7 |"
            } else {
                "loss counters: ring_drops=7"
            };
            assert!(body.contains(line), "{verb}: {body}");
            assert!(
                !body.contains("complete_for_scope loss=0"),
                "{verb}: {body}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn journal_top_refreshes_claim_no_loss_floor() {
    // Six records spread over the window: refreshes see 2, 4 and 5.
    let session_id = "journal-refresh-staged";
    let events: String = (0..6u64)
        .map(|i| {
            let mut line = StagedLine::admitted(i, i + 1);
            line.ts_ns = 1_000_000_100 + i * 150_000_000;
            line.entry_ns = line.ts_ns - 90;
            line.render(session_id)
        })
        .collect();
    // (tag, session edits, final percentage, counters in the final block)
    let dropped = [("\"ring_drops\": \"0\"", "\"ring_drops\": \"7\"")];
    let stated = [
        (
            "\"status\": \"complete_for_scope\"",
            "\"status\": \"partial\"",
        ),
        ("\"loss_count\": \"0\"", "\"loss_count\": \"7\""),
    ];
    for (tag, edits, last, counters) in [
        ("dropped", &dropped[..], "53.84", true),
        ("stated", &stated[..], "53.84", false),
    ] {
        let dir = stage_journal(tag, session_id, &events, edits);
        for extra in [&[][..], &["--full"][..]] {
            let out = Command::new(replay_bin())
                .args(["top", "--no-wait", "--interval", "250ms"])
                .args(extra)
                .arg(&dir)
                .output()
                .expect("run memveil top");
            assert_eq!(out.status.code(), Some(0), "{tag}");
            let text = String::from_utf8(out.stdout).expect("utf-8 top");
            let verdicts: Vec<&str> = text
                .lines()
                .filter(|l| l.starts_with("verdict: "))
                .collect();
            let whole = format!("at least {last}%");
            let unknown = "not known";
            let want: Vec<String> = [(unknown, 2), (unknown, 4), (unknown, 5), (&*whole, 6)]
                .iter()
                .map(|(loss, n)| {
                    format!("verdict: partial_unknown_loss (loss {loss}, {n} delivered)")
                })
                .collect();
            assert_eq!(verdicts, want, "{tag} {extra:?}: {text}");
            // Only the final block names the whole capture's counters.
            let (refreshes, finale) =
                text.split_at(text.rfind("--- refresh ").expect("refresh headers"));
            assert!(!refreshes.contains("loss counters"), "{tag}: {refreshes}");
            assert!(!refreshes.contains("loss 7"), "{tag}: {refreshes}");
            if !extra.is_empty() {
                // Calls cut off by the end are known only at the end.
                let cut_off = "  censored: unavailable (counted when the capture ends)\n";
                assert_eq!(refreshes.matches(cut_off).count(), 3, "{refreshes}");
                assert!(finale.contains("  censored: 0\n"), "{finale}");
            }
            assert_eq!(finale.contains("loss counters: ring_drops=7"), counters);
            if extra.is_empty() {
                // A refresh header and the six lines `top --help` names.
                for block in refreshes.split("--- refresh ").skip(1) {
                    assert_eq!(block.lines().count(), 7, "{tag}: {block}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A staged capture with no events, its admission times edited.
fn stage_admission(tag: &str, edits: &[(&str, &str)]) -> PathBuf {
    stage_journal(tag, &format!("journal-{tag}"), "", edits)
}

/// Text, Markdown and assessment renderings of one capture.
fn open_time_renderings(dir: &std::path::Path) -> [String; 3] {
    [&[][..], &["--format", "markdown"], &["--assessment"]].map(|extra| {
        let out = run_report_dir(dir, extra);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{extra:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf-8 report")
    })
}

/// The template records [1.0 s, 2.5 s) with the journal open [1.0 s, 2.0 s).
const ADMISSION_END: &str = "\"admission_end_ns\": \"2000000000\"";
/// Recording [1.0 s, 21.31 s), as long as the slow open seen live.
const LONG_WINDOW: [(&str, &str); 2] = [
    ("\"end_ns\": \"2500000000\"", "\"end_ns\": \"21310000000\""),
    (
        "\"observation_end_ns\": \"2500000000\"",
        "\"observation_end_ns\": \"21310000000\"",
    ),
];
const ADMISSION_START: &str = "\"admission_start_ns\": \"1000000000\"";
const LATE_START: (&str, &str) = (ADMISSION_START, "\"admission_start_ns\": \"10720000000\"");

#[test]
fn journal_summary_states_its_own_open_time() {
    // Within 100 ms of the recording: the journal's time, no remark.
    for (tag, end, wanted) in [
        ("near", "2450000000", "unmatched exits in 1.45 s"),
        ("edge", "2400000000", "unmatched exits in 1.40 s"),
    ] {
        let edit = format!("\"admission_end_ns\": \"{end}\"");
        let dir = stage_admission(tag, &[(ADMISSION_END, &edit)]);
        let [text, markdown, assessment] = open_time_renderings(&dir);
        for body in [&text, &markdown] {
            assert!(body.contains(wanted), "{tag}: {body}");
            assert!(!body.contains("journal opened"), "{tag}: {body}");
        }
        let open = wanted.trim_start_matches("unmatched exits in ");
        assert!(
            assessment.contains(&format!("; open for {open}.")),
            "{tag}: {assessment}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn late_journal_names_the_delay() {
    let dir = stage_admission(
        "late",
        &[
            LONG_WINDOW[0],
            LONG_WINDOW[1],
            LATE_START,
            (ADMISSION_END, "\"admission_end_ns\": \"21000000000\""),
        ],
    );
    let [text, markdown, assessment] = open_time_renderings(&dir);
    let wanted = "10.28 s (journal opened 9.72 s after the start of the 20.31 s recording)";
    for body in [&text, &markdown] {
        assert!(
            body.contains(&format!("unmatched exits in {wanted}")),
            "{body}"
        );
    }
    assert!(
        assessment.contains(&format!("; open for {wanted}.")),
        "{assessment}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A replay refresh ends before the capture does, so it states the open
/// time up to its own horizon.
#[test]
fn interim_refreshes_state_the_open_time_so_far() {
    let mut events = String::new();
    for (seq, ts_ns) in [(0, 11100000000), (1, 12100000000)] {
        let mut line = StagedLine::admitted(seq, seq + 1);
        line.entry_ns = ts_ns - 90;
        line.ts_ns = ts_ns;
        events.push_str(&line.render("journal-late-top"));
    }
    let dir = stage_journal(
        "late-top",
        "journal-late-top",
        &events,
        &[
            LONG_WINDOW[0],
            LONG_WINDOW[1],
            LATE_START,
            (ADMISSION_END, "\"admission_end_ns\": \"21000000000\""),
        ],
    );
    let out = run_top_dir(&dir, &["--full", "--no-wait"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    let block = |at: &str| {
        let header = format!("@ {at} ns");
        text.split("--- refresh ")
            .find(|block| block.lines().next().is_some_and(|l| l.contains(&header)))
            .unwrap_or_else(|| panic!("no refresh {header}: {text}"))
    };
    for (at, wanted) in [
        ("2000000000", "(journal open time unavailable: not_opened)"),
        (
            "11000000000",
            "in 0.28 s (journal opened 9.72 s after the start of the 10.00 s recording)",
        ),
        (
            "21310000000",
            "in 10.28 s (journal opened 9.72 s after the start of the 20.31 s recording)",
        ),
    ] {
        let wanted = format!("unmatched exits {wanted}");
        assert!(block(at).contains(&wanted), "{at}: {}", block(at));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_an_opening_past_100_ms_is_named() {
    // Each journal is more than 100 ms short of the 1.50 s recording.
    for (tag, start, end, wanted) in [
        // Closed early: nothing to say about the opening.
        (
            "early",
            "1000000000",
            "2399999999",
            "in 1.40 s (of the 1.50 s recording)",
        ),
        // Opened exactly 100 ms after the start.
        (
            "at-edge",
            "1100000000",
            "2000000000",
            "in 0.90 s (of the 1.50 s recording)",
        ),
        (
            "past-edge",
            "1100000001",
            "2000000000",
            "in 0.90 s (journal opened 0.10 s after the start of the 1.50 s recording)",
        ),
    ] {
        let start = format!("\"admission_start_ns\": \"{start}\"");
        let end = format!("\"admission_end_ns\": \"{end}\"");
        // The stager refuses an edit that changes nothing.
        let edits: Vec<(&str, &str)> = [
            (ADMISSION_START, start.as_str()),
            (ADMISSION_END, end.as_str()),
        ]
        .into_iter()
        .filter(|(from, to)| from != to)
        .collect();
        let dir = stage_admission(tag, &edits);
        let [text, ..] = open_time_renderings(&dir);
        assert!(
            text.contains(&format!("unmatched exits {wanted}\n")),
            "{tag}: {text}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn journal_without_open_time_says_so() {
    let unproved = [
        (ADMISSION_END, "\"admission_end_ns\": null"),
        (
            "\"admission_end_reason\": null",
            "\"admission_end_reason\": \"close_unproved\"",
        ),
    ];
    let dir = stage_admission("noend", &unproved);
    let [text, markdown, assessment] = open_time_renderings(&dir);
    assert!(
        text.contains("unmatched exits (journal open time unavailable: close_unproved)\n"),
        "{text}"
    );
    assert!(
        markdown.contains(r"(journal open time unavailable: close\_unproved)"),
        "{markdown}"
    );
    assert!(
        assessment.contains("; open time unavailable: close_unproved."),
        "{assessment}"
    );
    // The recording's length is never claimed for the journal.
    assert!(!text.contains("unmatched exits in "), "{text}");
    // A late open is still named when the close is unknown.
    let mut late = vec![LONG_WINDOW[0], LONG_WINDOW[1], LATE_START];
    late.extend(unproved);
    let late = stage_admission("noend-late", &late);
    let [text, ..] = open_time_renderings(&late);
    assert!(
        text.contains(
            "(journal open time unavailable: close_unproved; opened 9.72 s after the start)"
        ),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&late);
}
