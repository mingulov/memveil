// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI capability selection and the compare verb.
//!
//! This module resolves a requested capability list to a
//! selection with its attempt-hook dependency, maps a run
//! outcome to the frozen exit table, and runs the compare
//! verb: two captures plus per-side role, workload, and epoch
//! bindings compare metric by metric over paired samples,
//! with exit precedence over the per-metric verdict rows the
//! comparator lane emits. Capability ids, the composition
//! rules, and the exits follow the frozen exposure catalog
//! (`profiles/exposure/catalog.json`); unknown names and
//! empty items refuse; unwired planned and journal channels
//! parse but refuse as channel-less until their collection
//! adapter ships.
//! The frozen journal admission codes (`journal_profile_not_admitted`
//! and its siblings) answer at the admission points (record, qualify,
//! bind, doctor); this pure selection stage keeps its own frozen
//! channel-less code, pinned by the CLI fixtures.
//!
//! Selection rules: an absent list selects the default
//! attempt channel; the sole item `all` expands to the
//! three ordinary channels and never implies an opt-in
//! journal channel; splitting is strict, so a spaced item
//! is unknown; duplicates collapse with the first
//! occurrence winning; an ordinary channel without the
//! attempt channel refuses; legacy input refuses journal
//! selections; and a device filter refuses journal
//! selections because filtering cannot hide global
//! conversion evidence. Any ordinary channel, or legacy
//! input, keeps the attempt dependency.
//!
//! Exit precedence: invalid input (2) beats missing
//! collection (3), missing beats recovery and refused
//! requested metrics (4), those partial shapes beat a
//! strict proved violation (5), the violation beats
//! strict incomplete evidence (4), and an ordinary valid
//! report stays 0 with its policy field shown
//! independently. Recovery stays partial regardless of
//! policy flags.
//!
//! It takes no live input and performs no I/O; closed
//! vocabularies import from the model contract, which is
//! the single owner of capability ids and family
//! classifiers. This stage owns only the selection rules
//! and exits.

use crate::analysis::exposure_compare::{
    Comparison, ExtractedSide, compare_extracted, extract_side_from_open_files,
    extract_side_with_readouts, is_metric_selector,
};
use crate::cli::report::{sanitize_diagnostic, write_stderr};
use crate::model::exposure::{
    COMPATIBILITIES, DEFAULT_CAPABILITY, ORDINARY_CAPABILITIES, POLICY_MAX_ID_LEN,
    is_adapter_shipped, is_id, is_journal_capability, is_ordinary_capability,
    is_planned_capability, split_capability_items,
};
use crate::platform::policy_reader::parse_decimal_u64;
use crate::platform::stdout::write_stdout;
use std::os::unix::ffi::OsStrExt;

/// Clean exit: the stage accepted its input.
pub const EXIT_OK: i64 = 0;
/// Invalid input or usage.
pub const EXIT_INVALID: i64 = 2;
/// Refusal: required collection cannot start.
pub const EXIT_REFUSAL: i64 = 3;
/// Partial run: recovery, refused metrics, or incomplete strict evidence.
pub const EXIT_PARTIAL: i64 = 4;
/// Finalized strict proved policy violation.
pub const EXIT_POLICY_VIOLATION: i64 = 5;
/// Internal failure: rendering or output broke on accepted input.
pub const EXIT_INTERNAL: i64 = 1;

/// Longest accepted device filter, in characters.
pub const MAX_DEVICE_CHARS: usize = 256;

/// One capability-list request: the raw list text, an
/// optional literal device filter, and whether the input
/// capture predates integrity metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionRequest {
    /// Comma-separated list; `None` selects the default channel.
    pub capabilities: Option<String>,
    /// Literal device name filter.
    pub device: Option<String>,
    /// True for pre-integrity (legacy) input captures.
    pub legacy: bool,
}

/// Resolved selection: the stage exit with its reason, the
/// selected ids in first-appearance order, the attempt-hook
/// dependency, and the recorded device filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionOutcome {
    /// Stage exit: 0 selected, 2 invalid, 3 channel-less.
    pub exit: i64,
    /// Refusal reason slug; `None` on a clean selection.
    pub reason: Option<String>,
    /// Selected ids; empty when parsing refused.
    pub selected: Vec<String>,
    /// True when collection needs the attempt hook.
    pub requires_attempt_hook: bool,
    /// Recorded device filter; `None` when absent or refused.
    pub device: Option<String>,
}

/// Flags feeding the exit table: input validity, collection
/// availability, recovery state, compare-row refusal, and
/// the strict/policy/evidence combination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    /// False when any input failed validation.
    pub inputs_valid: bool,
    /// True when required collection is unavailable.
    pub collection_missing: bool,
    /// True for a recovered unfinalized capture.
    pub recovered: bool,
    /// True when requested compare metrics were refused.
    pub refused_metrics: bool,
    /// True under the strict flag.
    pub strict: bool,
    /// True for a proved policy violation on finalized input.
    pub policy_violation_proved: bool,
    /// False when required strict evidence is incomplete.
    pub evidence_complete: bool,
}

/// One requested metric with its comparator verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricVerdict {
    /// Requested metric id.
    pub metric_id: String,
    /// One of [`COMPATIBILITIES`].
    pub compatibility: String,
}

/// One compare request: both captures' validity, collection
/// and recovery state, the requested rows, and the
/// strict/policy/evidence combination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareRequest {
    /// False when the left capture failed validation.
    pub left_valid: bool,
    /// False when the right capture failed validation.
    pub right_valid: bool,
    /// True when required collection is unavailable.
    pub collection_missing: bool,
    /// True for a recovered unfinalized capture.
    pub recovered: bool,
    /// Requested metrics with their comparator verdicts.
    pub rows: Vec<MetricVerdict>,
    /// True under the strict flag.
    pub strict: bool,
    /// True for a proved policy violation on finalized input.
    pub policy_violation_proved: bool,
    /// False when required strict evidence is incomplete.
    pub evidence_complete: bool,
}

/// Compare exit with its refusal reason, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareOutcome {
    /// Run exit following the precedence order.
    pub exit: i64,
    /// Refusal reason slug; `None` unless input refused.
    pub reason: Option<String>,
}

fn parse_refusal(reason: &str) -> SelectionOutcome {
    SelectionOutcome {
        exit: EXIT_INVALID,
        reason: Some(reason.to_string()),
        selected: Vec::new(),
        requires_attempt_hook: false,
        device: None,
    }
}

/// Resolve a capability-list request to its stage outcome.
///
/// Check order is fixed: list shape and names first, the
/// attempt-base rule, legacy input, the device value, then
/// the device combination. A parsed journal or unwired
/// planned selection reports its ids and hook dependency
/// with the frozen channel-less refusal
/// (`no-record-channel`); a clean ordinary or shipped
/// exposure selection exits 0. Admission points translate
/// a conversion-journal selection to
/// `journal_profile_not_admitted`.
pub fn resolve_cli_selection(request: &SelectionRequest) -> SelectionOutcome {
    let ids: Vec<String> = match request.capabilities.as_deref() {
        None => vec![DEFAULT_CAPABILITY.to_string()],
        Some("") => return parse_refusal("empty-capability-list"),
        Some("all") => ORDINARY_CAPABILITIES
            .iter()
            .map(|name| name.to_string())
            .collect(),
        Some(list) => {
            // An empty item refuses before unknown names on
            // this verb, wherever it sits in the list.
            if list.split(',').any(str::is_empty) {
                return parse_refusal("bad-capability-list");
            }
            let items = match split_capability_items(list) {
                Ok(items) => items,
                Err(_) => return parse_refusal("unknown-capability"),
            };
            let mut ids = Vec::new();
            for item in items {
                if !ids.contains(&item) {
                    ids.push(item);
                }
            }
            ids
        }
    };
    let has_ordinary = ids.iter().any(|id| is_ordinary_capability(id));
    let has_journal = ids.iter().any(|id| is_journal_capability(id));
    let has_planned = ids
        .iter()
        .any(|id| is_planned_capability(id) && !is_adapter_shipped(id));
    if has_ordinary && !ids.iter().any(|id| id == DEFAULT_CAPABILITY) {
        return parse_refusal("attempt-trace-required");
    }
    if request.legacy && has_journal {
        return parse_refusal("legacy-input");
    }
    if let Some(device) = request.device.as_deref() {
        if device.is_empty() || device.chars().count() > MAX_DEVICE_CHARS {
            return parse_refusal("invalid-device");
        }
        if has_journal {
            return parse_refusal("device-hides-global-evidence");
        }
    }
    let hook = has_ordinary;
    // Unwired planned ids parse and refuse channel-less
    // like journal ids; shipped adapters select cleanly.
    if has_journal || has_planned {
        return SelectionOutcome {
            exit: EXIT_REFUSAL,
            reason: Some("no-record-channel".to_string()),
            selected: ids,
            requires_attempt_hook: hook,
            device: request.device.clone(),
        };
    }
    SelectionOutcome {
        exit: EXIT_OK,
        reason: None,
        selected: ids,
        requires_attempt_hook: hook,
        device: request.device.clone(),
    }
}

/// Map a run outcome to the process exit code.
///
/// Precedence: invalid input (2), missing collection (3),
/// recovered capture (4), refused requested metrics (4),
/// strict proved violation (5), strict incomplete evidence
/// (4), else 0. No other mapping exists.
pub fn exit_for_outcome(outcome: &RunOutcome) -> i64 {
    if !outcome.inputs_valid {
        return EXIT_INVALID;
    }
    if outcome.collection_missing {
        return EXIT_REFUSAL;
    }
    if outcome.recovered {
        return EXIT_PARTIAL;
    }
    if outcome.refused_metrics {
        return EXIT_PARTIAL;
    }
    if outcome.strict && outcome.policy_violation_proved {
        return EXIT_POLICY_VIOLATION;
    }
    if outcome.strict && !outcome.evidence_complete {
        return EXIT_PARTIAL;
    }
    EXIT_OK
}

/// Resolve a compare request to its exit.
///
/// Capture validity refuses before row shape; an empty
/// request, a repeated metric id, and an unknown verdict
/// label each refuse as invalid input. Any refused
/// requested metric makes the run partial; the surviving
/// flags then follow [`exit_for_outcome`].
pub fn resolve_compare(request: &CompareRequest) -> CompareOutcome {
    if !request.left_valid || !request.right_valid {
        return CompareOutcome {
            exit: EXIT_INVALID,
            reason: Some("invalid-capture".to_string()),
        };
    }
    if request.rows.is_empty() {
        return CompareOutcome {
            exit: EXIT_INVALID,
            reason: Some("no-requested-metrics".to_string()),
        };
    }
    let mut seen: Vec<&str> = Vec::new();
    for row in &request.rows {
        if seen.contains(&row.metric_id.as_str()) {
            return CompareOutcome {
                exit: EXIT_INVALID,
                reason: Some("duplicate-metric".to_string()),
            };
        }
        seen.push(row.metric_id.as_str());
        if !COMPATIBILITIES.contains(&row.compatibility.as_str()) {
            return CompareOutcome {
                exit: EXIT_INVALID,
                reason: Some("unknown-compatibility".to_string()),
            };
        }
    }
    let refused = request
        .rows
        .iter()
        .any(|row| row.compatibility != "compatible");
    let outcome = RunOutcome {
        inputs_valid: true,
        collection_missing: request.collection_missing,
        recovered: request.recovered,
        refused_metrics: refused,
        strict: request.strict,
        policy_violation_proved: request.policy_violation_proved,
        evidence_complete: request.evidence_complete,
    };
    CompareOutcome {
        exit: exit_for_outcome(&outcome),
        reason: None,
    }
}

/// Compare verb usage.
pub fn compare_usage() -> String {
    concat!(
        "usage: memveil compare LEFT RIGHT --left-role ROLE --right-role ROLE \\\n",
        "  --left-workload ID --right-workload ID --left-epoch N --right-epoch N \\\n",
        "  [--metric ID ...] [--format text|json] [--show-samples] [--explain]\n",
        "\n",
        "Compare two captures metric by metric over paired baseline samples.\n",
        "Use --metric NAME across samples or --metric SOURCE/SAMPLE/NAME for one printed row.\n",
        "Each side binds a logical role, a caller-asserted workload id, and an\n",
        "explicit epoch; no side defaults. Compatible metrics carry exact\n",
        "deltas; the rest refuse per metric with a typed reason and no delta.\n",
        "--explain adds interpretation and next checks, not a safety verdict;\n",
        "it includes the retained samples and labels caller-asserted context.\n",
        "--show-samples adds retained values and their scope on each side. It\n",
        "does not change deltas, refusals, or exits.\n",
        "Each side must be sealed: sealed means its local integrity digest\n",
        "verifies. Roles are logical names, never capture ids. Exits: 0 exact rows,\n",
        "2 invalid request or capture with no rows, 4 refused rows.\n",
    )
    .to_string()
}

/// Caller-provided context; none of these fields proves workload identity.
#[derive(Clone, Debug)]
pub(crate) struct DeclaredWork {
    pub reference_bytes: Option<u64>,
    pub candidate_bytes: Option<u64>,
    pub reference_input_class: Option<String>,
    pub candidate_input_class: Option<String>,
    pub varied_factor: Option<String>,
    pub context: crate::cli::profile::context::ContextCheck,
}

/// Local consistency binding to the actual verified reference capture.
pub(crate) struct ReferenceBinding<'a> {
    pub session_digest: &'a str,
    pub event_digest: &'a str,
    pub index_text: &'a str,
    pub completed_bytes: Option<u64>,
    pub input_class: Option<&'a str>,
    pub context: &'a crate::cli::profile::context::Labels,
}

/// Parsed compare request.
struct CompareArgs {
    left: String,
    right: String,
    left_role: String,
    right_role: String,
    left_workload: String,
    right_workload: String,
    left_epoch: u64,
    right_epoch: u64,
    metrics: Vec<String>,
    format_json: bool,
    show_samples: bool,
    explain: bool,
    declared_work: Option<DeclaredWork>,
    copy_activity: Option<crate::cli::profile_copy::CopyPair>,
}

/// True for a bounded ASCII label without controls: the workload shape.
fn is_workload_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= POLICY_MAX_ID_LEN
        && value.is_ascii()
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn parse_compare_args(args: &[String]) -> Result<CompareArgs, String> {
    let mut positionals: Vec<String> = Vec::new();
    let mut left_role: Option<String> = None;
    let mut right_role: Option<String> = None;
    let mut left_workload: Option<String> = None;
    let mut right_workload: Option<String> = None;
    let mut left_epoch: Option<String> = None;
    let mut right_epoch: Option<String> = None;
    let mut metrics: Vec<String> = Vec::new();
    let mut format: Option<String> = None;
    let mut show_samples = false;
    let mut explain = false;
    let mut index = 0;
    while index < args.len() {
        let word = &args[index];
        if word == "--explain" {
            explain = true;
            show_samples = true;
        } else if word == "--show-samples" {
            show_samples = true;
        } else if word == "--left-role"
            || word == "--right-role"
            || word == "--left-workload"
            || word == "--right-workload"
            || word == "--left-epoch"
            || word == "--right-epoch"
            || word == "--metric"
            || word == "--format"
        {
            index += 1;
            let Some(value) = args.get(index) else {
                return Err(format!("{word} needs a value"));
            };
            match word.as_str() {
                "--left-role" => left_role = Some(value.clone()),
                "--right-role" => right_role = Some(value.clone()),
                "--left-workload" => left_workload = Some(value.clone()),
                "--right-workload" => right_workload = Some(value.clone()),
                "--left-epoch" => left_epoch = Some(value.clone()),
                "--right-epoch" => right_epoch = Some(value.clone()),
                "--metric" => metrics.push(value.clone()),
                _ => format = Some(value.clone()),
            }
        } else if word.starts_with("--") {
            return Err(format!("unknown flag {word:?}"));
        } else {
            positionals.push(word.clone());
        }
        index += 1;
    }
    if positionals.len() != 2 {
        return Err("compare needs exactly two capture paths".to_string());
    }
    let mut missing: Vec<&str> = Vec::new();
    for (name, value) in [
        ("--left-role", &left_role),
        ("--right-role", &right_role),
        ("--left-workload", &left_workload),
        ("--right-workload", &right_workload),
        ("--left-epoch", &left_epoch),
        ("--right-epoch", &right_epoch),
    ] {
        if value.is_none() {
            missing.push(name);
        }
    }
    if !missing.is_empty() {
        return Err(format!("missing {}", missing.join(", ")));
    }
    let left_role = left_role.expect("checked");
    let right_role = right_role.expect("checked");
    if !is_id(&left_role) || !is_id(&right_role) {
        return Err("roles must be bounded printable identifiers".to_string());
    }
    let left_workload = left_workload.expect("checked");
    let right_workload = right_workload.expect("checked");
    if left_workload.trim().is_empty() || right_workload.trim().is_empty() {
        return Err("workloads must not be blank".to_string());
    }
    if !is_workload_label(&left_workload) || !is_workload_label(&right_workload) {
        return Err("workloads must be bounded ASCII labels without controls".to_string());
    }
    let parse_epoch = |text: &str, flag: &str| {
        parse_decimal_u64(text).map_err(|_| format!("{flag} must be a canonical decimal u64"))
    };
    let left_epoch = parse_epoch(left_epoch.expect("checked").as_str(), "--left-epoch")?;
    let right_epoch = parse_epoch(right_epoch.expect("checked").as_str(), "--right-epoch")?;
    for id in &metrics {
        if !is_metric_selector(id) {
            return Err("metric must be NAME or SOURCE/SAMPLE/NAME, with one opaque identifier per component".to_string());
        }
    }
    let format_json = match format.as_deref() {
        None | Some("text") => false,
        Some("json") => true,
        Some(other) => return Err(format!("format {other:?} must be text or json")),
    };
    Ok(CompareArgs {
        left: positionals[0].clone(),
        right: positionals[1].clone(),
        left_role,
        right_role,
        left_workload,
        right_workload,
        left_epoch,
        right_epoch,
        metrics,
        format_json,
        show_samples,
        explain,
        declared_work: None,
        copy_activity: None,
    })
}

fn compare_failed(detail: &str) -> i64 {
    let line = format!("memveil compare: {}\n", sanitize_diagnostic(detail));
    match write_stderr(&line) {
        Ok(()) => EXIT_INVALID,
        Err(_) => EXIT_INTERNAL,
    }
}

pub(crate) fn json_escape(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

fn write_sample_text(out: &mut String, side_name: &str, side: &ExtractedSide, id: &str) {
    use std::fmt::Write;
    let _ = write!(out, "  {side_name} retained sample: ");
    match side.retained_readout(id) {
        Ok((value, sample)) => {
            let loss = sample
                .baseline_loss
                .map_or_else(|| "unknown".to_string(), |v| v.to_string());
            let _ = writeln!(
                out,
                "{value} {} [{}; +{}..+{} ns; source {} ({}); baseline {} (loss {}); bounded {}; terminal {}; declared synthetic {}]",
                sample.unit,
                sample.scope,
                sample.start_offset_ns,
                sample.end_offset_ns,
                sample.source_status,
                sample.source_reason,
                sample.baseline_quality,
                loss,
                sample.bounded,
                if sample.terminal_settled {
                    "settled"
                } else {
                    "unsettled"
                },
                sample.synthetic
            );
        }
        Err(reason) => {
            let _ = writeln!(out, "unavailable ({reason})");
        }
    }
}

fn write_sample_json(out: &mut String, side: &ExtractedSide, id: &str, exact: bool) {
    use std::fmt::Write;
    match side.retained_readout(id) {
        Ok((value, sample)) => {
            let number = |value: u64| {
                if exact {
                    format!("\"{value}\"")
                } else {
                    value.to_string()
                }
            };
            let _ = write!(out, "{{\"value\": {}", number(value));
            for (name, value) in [
                ("unit", &sample.unit),
                ("scope", &sample.scope),
                ("source_status", &sample.source_status),
                ("source_reason", &sample.source_reason),
                ("baseline_quality", &sample.baseline_quality),
            ] {
                let _ = write!(out, ", \"{name}\": \"");
                json_escape(value, out);
                out.push('"');
            }
            let baseline_loss = sample
                .baseline_loss
                .map_or_else(|| "null".to_string(), number);
            let _ = write!(
                out,
                ", \"window_start_offset_ns\": {}, \"window_end_offset_ns\": {}, \"baseline_loss\": {}, \"bounded\": {}, \"terminal_settled\": {}, \"synthetic\": {}",
                number(sample.start_offset_ns),
                number(sample.end_offset_ns),
                baseline_loss,
                sample.bounded,
                sample.terminal_settled,
                if exact && !side.synthetic_committed {
                    "null"
                } else if sample.synthetic {
                    "true"
                } else {
                    "false"
                }
            );
            if exact {
                let provenance = if side.synthetic_committed {
                    "committed-declaration"
                } else {
                    "unbound-declaration"
                };
                let _ = write!(
                    out,
                    ", \"synthetic_declared\": {}, \"synthetic_provenance\": \"{provenance}\"",
                    sample.synthetic
                );
            }
            out.push('}');
        }
        Err(reason) => {
            out.push_str("{\"value\": null, \"reason\": \"");
            json_escape(reason, out);
            out.push_str("\"}");
        }
    }
}

// A comparison is descriptive, not a security or regression verdict.
// Existing row compatibility and exit semantics remain authoritative.
fn explanation(row: &Comparison) -> (&'static str, &'static str) {
    if row.compatibility == "compatible" {
        return match row.delta {
            Some(0) => (
                "no-observed-change",
                "Repeat the matched runs and include an idle control.",
            ),
            Some(_) => (
                "observed-change",
                "Repeat matched runs to assess variability before calling this a regression.",
            ),
            None => (
                "inconclusive",
                "Inspect sample availability and measurement scope; collect comparable values before retrying.",
            ),
        };
    }
    let next = match row.reason.as_str() {
        "context-provenance-mismatch" => "Compare two synthetic controls or two live captures.",
        reason if reason.starts_with("context-") => {
            "Check both experiment contexts. Declare all seven fields and vary only the named factor."
        }
        "metric-missing" | "source-unavailable" => {
            "Restore the missing source and metric on both captures, then rerun the comparison."
        }
        "profile-mismatch" | "source-meaning-change" => {
            "Check the changed profile or source meaning; preserve the old reference and establish a new baseline if incompatible."
        }
        "session-uncommitted" | "legacy-input" => {
            "Use finalized captures with verified integrity; a local digest proves consistency, not authenticity."
        }
        "terminal-unsettled" => {
            "Restore terminal coverage and record a finalized capture before comparing this metric."
        }
        "workload-mismatch" | "workload-unknown" => {
            "Verify the workload and completed units; caller labels alone do not prove identity."
        }
        "clock-mismatch" | "clock-unknown" | "window-mismatch" | "source-window-unbound" => {
            "Check clock and source windows and collect comparable observations before retrying."
        }
        "scope-mismatch" | "device-binding-mismatch" | "source-mismatch" => {
            "Match measurement scope and device binding; do not infer missing attribution."
        }
        "unit-mismatch" | "unit-unknown" => {
            "Use measurements with the same known units; do not infer a conversion."
        }
        "partial-census" | "sample-ambiguous" => {
            "Restore complete, unambiguous source coverage before retrying."
        }
        _ => {
            "Inspect the refusal reason and restore comparable measurement coverage before retrying."
        }
    };
    ("inconclusive", next)
}

const INTERPRETATION_LIMITS: &str = "A single pair describes retained observations, not reproducibility, safety, payload content, or process attribution.";

fn render_compare_text(
    args: &CompareArgs,
    left: &ExtractedSide,
    right: &ExtractedSide,
    rows: &[Comparison],
) -> String {
    let workload_note = if args.left_workload == args.right_workload {
        format!("workload {} (caller-asserted)", args.left_workload)
    } else {
        format!(
            "workloads {} != {} (caller-asserted)",
            args.left_workload, args.right_workload
        )
    };
    let mut out = format!(
        "{} epochs {}/{} left {} ({}) right {} ({})\n",
        workload_note,
        args.left_epoch,
        args.right_epoch,
        args.left_role,
        left.session_id,
        args.right_role,
        right.session_id,
    );
    if let Some(work) = &args.declared_work {
        out.push_str(&format!(
            "declared completed bytes: reference {}, candidate {}; input class: reference {}, candidate {}; varied factor {} (caller-asserted)\n",
            work.reference_bytes.map_or_else(|| "not declared".to_string(), |v| v.to_string()),
            work.candidate_bytes.map_or_else(|| "not declared".to_string(), |v| v.to_string()),
            work.reference_input_class.as_deref().unwrap_or("not declared"),
            work.candidate_input_class.as_deref().unwrap_or("not declared"),
            work.varied_factor.as_deref().unwrap_or("not declared"),
        ));
        out.push_str(&work.context.text());
    }
    if let (Some(copy), Some(work)) = (&args.copy_activity, &args.declared_work) {
        let context_matches =
            args.left_workload == args.right_workload && args.left_epoch == args.right_epoch;
        out.push_str(&copy.text(work, context_matches));
        out.push_str(&copy.regions_text(work, context_matches));
    }
    if args.explain {
        out.push_str(INTERPRETATION_LIMITS);
        out.push('\n');
    }
    for row in rows {
        let delta = row.delta.map(|value| value.to_string());
        out.push_str(&format!(
            "{} {} {} {} {} {} {}\n",
            row.metric_id,
            row.compatibility,
            row.reason,
            delta.as_deref().unwrap_or("-"),
            if row.unit.is_empty() { "-" } else { &row.unit },
            if row.scope.is_empty() {
                "-"
            } else {
                &row.scope
            },
            workload_note,
        ));
        if args.explain {
            let (interpretation, next) = explanation(row);
            out.push_str(&format!(
                "  interpretation: {interpretation}; next: {next}\n  normalized: unavailable (compatible completed-work denominator and scope not established)\n"
            ));
        }
        if args.show_samples {
            write_sample_text(&mut out, "left", left, &row.metric_id);
            write_sample_text(&mut out, "right", right, &row.metric_id);
        }
    }
    out
}

fn render_compare_json(
    args: &CompareArgs,
    left: &ExtractedSide,
    right: &ExtractedSide,
    rows: &[Comparison],
) -> String {
    let mut out = String::from("{\"workload\": \"");
    json_escape(&args.left_workload, &mut out);
    if args.left_workload != args.right_workload {
        out.push_str("\", \"right_workload\": \"");
        json_escape(&args.right_workload, &mut out);
    }
    if args.explain {
        out.push_str("\", \"explanation_format\": \"comparison-explanation-v1\", \"interpretation_limits\": \"");
        json_escape(INTERPRETATION_LIMITS, &mut out);
    }
    out.push_str("\", \"workload_provenance\": \"caller-asserted\", \"left_epoch\": ");
    let number = |value: u64| {
        if args.explain {
            format!("\"{value}\"")
        } else {
            value.to_string()
        }
    };
    out.push_str(&number(args.left_epoch));
    out.push_str(", \"right_epoch\": ");
    out.push_str(&number(args.right_epoch));
    out.push_str(", \"left\": {\"role\": \"");
    json_escape(&args.left_role, &mut out);
    out.push_str("\", \"session\": \"");
    json_escape(&left.session_id, &mut out);
    out.push_str("\"}, \"right\": {\"role\": \"");
    json_escape(&args.right_role, &mut out);
    out.push_str("\", \"session\": \"");
    json_escape(&right.session_id, &mut out);
    out.push_str("\"}");
    if let Some(work) = &args.declared_work {
        let optional_number =
            |v: Option<u64>| v.map_or_else(|| "null".to_string(), |v| format!("\"{v}\""));
        let optional_label = |v: Option<&str>| {
            v.map_or_else(
                || "null".to_string(),
                |v| {
                    let mut quoted = String::from("\"");
                    json_escape(v, &mut quoted);
                    quoted.push('"');
                    quoted
                },
            )
        };
        out.push_str(&format!(", \"declared_work\": {{\"reference_bytes\": {}, \"candidate_bytes\": {}, \"reference_input_class\": {}, \"candidate_input_class\": {}, \"varied_factor\": {}, \"provenance\": \"caller-asserted\"}}",
            optional_number(work.reference_bytes), optional_number(work.candidate_bytes),
            optional_label(work.reference_input_class.as_deref()),
            optional_label(work.candidate_input_class.as_deref()),
            optional_label(work.varied_factor.as_deref())));
        out.push_str(r#", "comparison_context": "#);
        out.push_str(&work.context.json());
    }
    if let (Some(copy), Some(work)) = (&args.copy_activity, &args.declared_work) {
        let context_matches =
            args.left_workload == args.right_workload && args.left_epoch == args.right_epoch;
        out.push_str(", \"copy_activity\": ");
        out.push_str(&copy.json(work, context_matches));
        out.push_str(", \"state_residence\": ");
        out.push_str(&copy.regions_json(work, context_matches));
    }
    out.push_str(", \"rows\": [");
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        // Rows qualify as source/sample/metric; the nowhere
        // row carries its bare id.
        let mut parts = row.metric_id.splitn(3, '/');
        let (source, sample, metric) = match (parts.next(), parts.next(), parts.next()) {
            (Some(source), Some(sample), Some(metric)) => (source, sample, metric),
            _ => ("", "", row.metric_id.as_str()),
        };
        out.push_str("{\"source\": \"");
        json_escape(source, &mut out);
        out.push_str("\", \"sample\": \"");
        json_escape(sample, &mut out);
        out.push_str("\", \"metric\": \"");
        json_escape(metric, &mut out);
        out.push_str("\", \"compatibility\": \"");
        json_escape(&row.compatibility, &mut out);
        out.push_str("\", \"reason\": \"");
        json_escape(&row.reason, &mut out);
        out.push_str("\", \"delta\": ");
        match row.delta {
            Some(value) if args.explain => out.push_str(&format!("\"{value}\"")),
            Some(value) => out.push_str(&value.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(", \"unit\": \"");
        json_escape(&row.unit, &mut out);
        out.push_str("\", \"scope\": \"");
        json_escape(&row.scope, &mut out);
        out.push('"');
        if args.explain {
            let (interpretation, next) = explanation(row);
            out.push_str(", \"interpretation\": \"");
            json_escape(interpretation, &mut out);
            out.push_str("\", \"next_step\": \"");
            json_escape(next, &mut out);
            out.push_str("\", \"normalized\": null, \"normalization_reason\": \"A compatible completed-work denominator and measurement scope have not been established.\"");
        }
        if args.show_samples {
            out.push_str(", \"left_sample\": ");
            write_sample_json(&mut out, left, &row.metric_id, args.explain);
            out.push_str(", \"right_sample\": ");
            write_sample_json(&mut out, right, &row.metric_id, args.explain);
        }
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

/// Run the compare verb; return the process exit code.
///
/// `args` excludes the program name and the compare word. Rows
/// go to stdout and nothing else does; every diagnostic goes
/// to stderr. Invalid requests and captures exit 2 with no
/// rows; refused rows exit 4; exact rows exit 0.
pub fn run_compare(args: &[String]) -> i64 {
    run_compare_bound(args, None, None, None, None)
}

/// Compare while requiring the actual extracted left-side bytes to match
/// the reference index. Digests bind consistency, not authenticity.
pub(crate) fn run_compare_bound(
    args: &[String],
    expected: Option<ReferenceBinding<'_>>,
    pinned: Option<(std::fs::File, std::fs::File)>,
    declared_work: Option<DeclaredWork>,
    copy_activity: Option<crate::cli::profile_copy::CopyPair>,
) -> i64 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        match write_stdout(&compare_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil compare: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    let mut parsed = match parse_compare_args(args) {
        Ok(parsed) => parsed,
        Err(detail) => return compare_failed(&detail),
    };
    parsed.declared_work = declared_work;
    parsed.copy_activity = copy_activity;
    let left_result = match pinned {
        Some((session, events)) => extract_side_from_open_files(
            session,
            events,
            &parsed.left_workload,
            parsed.left_epoch,
            parsed.show_samples,
        ),
        None => extract_side_with_readouts(
            std::path::Path::new(&parsed.left),
            &parsed.left_workload,
            parsed.left_epoch,
            parsed.show_samples,
        ),
    };
    let left = match left_result {
        Ok(side) => side,
        Err(detail) => return compare_failed(&format!("left capture: {detail}")),
    };
    if let Some(binding) = expected {
        if left.session_digest != binding.session_digest
            || left.event_digest != binding.event_digest
        {
            return compare_failed("reference capture differs from its index");
        }
        let rebuilt = crate::cli::profile::reference_json(
            &left,
            &parsed.left_workload,
            parsed.left_epoch,
            binding.completed_bytes,
            binding.input_class,
            binding.context,
        );
        if rebuilt.as_deref() != Ok(binding.index_text) {
            return compare_failed("reference observations differ from verified capture");
        }
    }
    let right = match extract_side_with_readouts(
        std::path::Path::new(&parsed.right),
        &parsed.right_workload,
        parsed.right_epoch,
        parsed.show_samples,
    ) {
        Ok(side) => side,
        Err(detail) => return compare_failed(&format!("right capture: {detail}")),
    };
    if let Some(copy) = &parsed.copy_activity
        && (left.session_digest != copy.reference.session_digest
            || left.event_digest != copy.reference.event_digest
            || right.session_digest != copy.candidate.session_digest
            || right.event_digest != copy.candidate.event_digest)
    {
        return compare_failed("capture changed while replaying profile observations");
    }
    // Roles are logical names, never capture ids: a role equal
    // to either capture id refuses the request.
    for role in [&parsed.left_role, &parsed.right_role] {
        if role == &left.session_id || role == &right.session_id {
            return compare_failed("roles must not equal capture ids");
        }
    }
    let requested = if parsed.metrics.is_empty() {
        None
    } else {
        Some(parsed.metrics.as_slice())
    };
    let mut rows = compare_extracted(&left, &right, requested);
    let refusal = if let Some(work) = &mut parsed.declared_work {
        work.context.evaluate(
            left.synthetic,
            right.synthetic,
            work.varied_factor.as_deref(),
        );
        work.context.refusal()
    } else {
        (left.synthetic != right.synthetic).then_some("context-provenance-mismatch")
    };
    if let Some(reason) = refusal {
        for row in rows
            .iter_mut()
            .filter(|row| row.compatibility == "compatible")
        {
            row.compatibility = "incompatible".into();
            row.reason = reason.into();
            row.delta = None;
            row.delta_reason = Some(reason.into());
        }
    }
    let mut verdicts: Vec<MetricVerdict> = rows
        .iter()
        .map(|row| MetricVerdict {
            metric_id: row.metric_id.clone(),
            compatibility: row.compatibility.clone(),
        })
        .collect();
    append_copy_phase_verdicts(
        &mut verdicts,
        parsed.copy_activity.as_ref(),
        parsed.declared_work.as_ref(),
        !parsed.metrics.is_empty(),
        parsed.left_workload == parsed.right_workload && parsed.left_epoch == parsed.right_epoch,
    );
    let outcome = resolve_compare(&CompareRequest {
        left_valid: true,
        right_valid: true,
        rows: verdicts,
        collection_missing: false,
        recovered: false,
        strict: false,
        policy_violation_proved: false,
        evidence_complete: true,
    });
    if outcome.exit == EXIT_INVALID {
        let detail = outcome.reason.as_deref().unwrap_or("compare failed");
        return compare_failed(detail);
    }
    let text = if parsed.format_json {
        render_compare_json(&parsed, &left, &right, &rows)
    } else {
        render_compare_text(&parsed, &left, &right, &rows)
    };
    match write_stdout(&text) {
        Ok(()) => outcome.exit,
        Err(_) => {
            let _ = write_stderr("memveil compare: cannot write stdout\n");
            EXIT_INTERNAL
        }
    }
}

/// Run the compare verb over raw words; return the exit code.
///
/// Any undecodable word refuses: flags and workload labels
/// never decode lossily, and capture paths open only as
/// decoded text.
pub fn run_compare_os(args: &[std::ffi::OsString]) -> i64 {
    if args
        .iter()
        .any(|a| a.as_bytes() == b"--help" || a.as_bytes() == b"-h")
    {
        match write_stdout(&compare_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil compare: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    let words: Option<Vec<String>> = args
        .iter()
        .map(|a| a.to_str().map(str::to_string))
        .collect();
    match words {
        Some(words) => run_compare(&words),
        None => compare_failed("arguments must decode as UTF-8"),
    }
}

// Explicit --metric selects exposure metrics only: copy rows remain
// descriptive. Optional absent sources do not fail an exposure comparison.
fn append_copy_phase_verdicts(
    verdicts: &mut Vec<MetricVerdict>,
    copy: Option<&crate::cli::profile_copy::CopyPair>,
    work: Option<&DeclaredWork>,
    explicit_metrics: bool,
    context_matches: bool,
) {
    if !explicit_metrics
        && let (Some(copy), Some(work)) = (copy, work)
        && (copy.has_observations() || verdicts.is_empty())
    {
        for (metric_id, reason) in copy.phase_verdicts(work, context_matches) {
            verdicts.push(MetricVerdict {
                metric_id: metric_id.into(),
                compatibility: if reason == "compatible" {
                    "compatible"
                } else {
                    "unavailable"
                }
                .into(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_success_cannot_hide_a_refused_copy_phase() {
        use crate::analysis::profile_copy::{
            CopyReadout, CopyRefusal, CopySource, CopyWindow, DirectionalCopies,
        };
        use crate::cli::profile_copy::{CopyPair, CopySide};
        let side = |incomplete| CopySide {
            readout: CopyReadout {
                source: Some(CopySource {
                    hook: "hook".into(),
                    backend: "test".into(),
                    profile: "test".into(),
                }),
                synthetic: Some(true),
                completion_uncertainty_ns: Some(0),
                readiness_to_completion: CopyWindow {
                    retained: Some(DirectionalCopies::default()),
                    bounds_ns: Some((1, 2)),
                    refusal: None,
                },
                post_completion: CopyWindow {
                    retained: Some(DirectionalCopies::default()),
                    bounds_ns: Some((3, 4)),
                    refusal: if incomplete {
                        Some(CopyRefusal::FollowUpIncomplete)
                    } else {
                        None
                    },
                },
                ..CopyReadout::default()
            },
            state: crate::analysis::region_compare::Side::default(),
            session_digest: String::new(),
            event_digest: String::new(),
        };
        let pair = CopyPair {
            reference: side(false),
            candidate: side(true),
        };
        let work = DeclaredWork {
            reference_bytes: None,
            candidate_bytes: None,
            reference_input_class: Some("fixture".into()),
            candidate_input_class: Some("fixture".into()),
            varied_factor: None,
            context: {
                let mut check = crate::cli::profile::context::ContextCheck::default();
                check.evaluate(true, true, None);
                check
            },
        };
        let sample = MetricVerdict {
            metric_id: "pool-used-bytes".into(),
            compatibility: "compatible".into(),
        };
        let mut rows = vec![sample.clone()];
        append_copy_phase_verdicts(&mut rows, Some(&pair), Some(&work), false, true);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].compatibility, "compatible");
        assert_eq!(rows[2].compatibility, "unavailable");
        let req = CompareRequest {
            left_valid: true,
            right_valid: true,
            rows,
            collection_missing: false,
            recovered: false,
            strict: false,
            policy_violation_proved: false,
            evidence_complete: true,
        };
        assert_eq!(resolve_compare(&req).exit, EXIT_PARTIAL);
        let mut selected = vec![sample];
        append_copy_phase_verdicts(&mut selected, Some(&pair), Some(&work), true, true);
        assert_eq!(selected.len(), 1);
        assert_eq!(
            resolve_compare(&CompareRequest {
                rows: selected,
                ..req
            })
            .exit,
            EXIT_OK
        );
    }

    #[test]
    fn device_bound_counts_characters() {
        let ok = "d".repeat(MAX_DEVICE_CHARS);
        let long = "d".repeat(MAX_DEVICE_CHARS + 1);
        let base = SelectionRequest {
            capabilities: Some(DEFAULT_CAPABILITY.to_string()),
            device: None,
            legacy: false,
        };
        let accepted = SelectionRequest {
            device: Some(ok),
            ..base.clone()
        };
        assert_eq!(resolve_cli_selection(&accepted).exit, EXIT_OK);
        let refused = SelectionRequest {
            device: Some(long),
            ..base
        };
        assert_eq!(resolve_cli_selection(&refused).exit, EXIT_INVALID);
    }
}
