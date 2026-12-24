// SPDX-License-Identifier: GPL-3.0-or-later
//! Plain-text report renderer.
//!
//! Every echoed value passes through [`escape_text`], so control bytes in
//! metadata (device names, drivers, reasons) can neither break the
//! line layout nor smuggle terminal sequences: newline, tab, and return
//! become literal backslash sequences, other C0 bytes and DEL become
//! U+FFFD, and printable text including multibyte characters passes
//! through untouched.

use super::context::{hypervisor_isolation, measured_duration, recorded_value};
use super::filter::resolve_device_filter;
use crate::analysis::journal_conversions::{JOURNAL_STATE_REASON, JournalOpen, JournalSummary};
use crate::analysis::journal_regions::JournalRegions;
use crate::capture::lifetime_resolver::{LT_FACT_KIND, LT_FACT_RESTORE, LT_FACT_SHARE};
use crate::model::exposure::{DETAIL, ExposureFact, Quality, WINDOW_CLOCK_DOMAIN};
use crate::model::metric::Metric;
use crate::model::report::{Report, Verdict};
use crate::model::session::Channel;
use crate::model::validate::format_u64;

pub fn escape_text(s: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            0x0A => out.extend_from_slice(b"\\n"),
            0x09 => out.extend_from_slice(b"\\t"),
            0x0D => out.extend_from_slice(b"\\r"),
            _ if b < 0x20 || b == 0x7F => {
                out.extend_from_slice("\u{fffd}".as_bytes());
            }
            _ => out.push(b),
        }
    }
    // Only ASCII bytes are replaced, and only by valid UTF-8, so a
    // valid UTF-8 input stays valid UTF-8.
    String::from_utf8(out).expect("escape_text output is UTF-8")
}

fn dims_text(has_device: bool, device: &str, has_pool: bool, pool: &str) -> String {
    if has_device && has_pool {
        return format!(
            "{{device={}, pool={}}}",
            escape_text(device),
            escape_text(pool)
        );
    }
    if has_device {
        return format!("{{device={}}}", escape_text(device));
    }
    if has_pool {
        return format!("{{pool={}}}", escape_text(pool));
    }
    String::new()
}

fn channel_block(label: &str, ch: &Channel) -> String {
    let mut out = String::from("  ");
    out.push_str(label);
    out.push_str(": ");
    out.push_str(&escape_text(&ch.status));
    out.push_str(" loss=");
    if ch.has_loss_count {
        out.push_str(&format_u64(ch.loss_count));
    } else {
        out.push_str("unknown");
    }
    out.push_str("\n    scope: ");
    out.push_str(&escape_text(&ch.scope));
    out.push_str("\n    reason: ");
    out.push_str(&escape_text(&ch.reason));
    out.push('\n');
    out
}

fn quality_loss_text(quality: &Quality) -> String {
    let detail = &quality[DETAIL];
    let mut out = escape_text(&detail.status);
    out.push('/');
    match detail.loss {
        Some(loss) => out.push_str(&format_u64(loss)),
        None => out.push_str("unknown"),
    }
    out
}

/// Bind only the literal, commitment-verified mapping sweep sample.
/// Source coverage may include the closing record's timestamp by widening
/// its exclusive end. The observed read span must not inherit that change.
fn mapping_read_offsets(rep: &Report) -> Option<(u64, u64)> {
    const SOURCE: &str = "mapping-inventory-scan";
    if rep.integrity_status != "verified" || rep.commitment_status != "verified" {
        return None;
    }
    let mut samples =
        rep.exposure.samples.iter().filter(|sample| {
            sample.source_id == SOURCE && sample.sample_id == "mapping-sweep-count"
        });
    let sample = samples.next()?;
    if samples.next().is_some()
        || sample.units != "count"
        || sample.scope != "guest-view"
        || sample.atomicity != "interval"
        || !sample.counts.iter().any(|(name, _)| {
            matches!(
                name.as_str(),
                "mmio-entries" | "dax-entries" | "pci-devices" | "dax-devices"
            )
        })
        || sample.start_time < rep.window_start_ns
        || sample.start_time > sample.end_time
        || sample.end_time > rep.window_end_ns
    {
        return None;
    }
    let mut sources = rep.exposure.sources.iter().filter(|source| {
        source.source_id == SOURCE
            && source.window_start_ns <= sample.start_time
            && sample.end_time <= source.window_end_ns
            && (sample.start_time < source.window_end_ns
                || source.window_start_ns == source.window_end_ns)
    });
    let source = sources.next()?;
    (sources.next().is_none() && matches!(source.status.as_str(), "available" | "partial"))
        .then_some((
            sample.start_time - rep.window_start_ns,
            sample.end_time - rep.window_start_ns,
        ))
}

/// Exposure coverage, objects, and baseline samples, or ""
/// when the session carries no exposure block (older
/// sessions render byte-identically to before).
fn exposure_text(rep: &Report) -> String {
    if !rep.has_exposure && rep.exposure_facts.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    if !rep.has_exposure {
        // Prefix stream honesty: facts ride the consumed
        // stream while the session block gates on the
        // full horizon.
        out.push_str(&exposure_facts_text(rep));
        return out;
    }
    out.push_str("exposure coverage (");
    out.push_str(&rep.exposure.sources.len().to_string());
    out.push_str("):\n");
    for source in &rep.exposure.sources {
        out.push_str("  ");
        out.push_str(&escape_text(&source.source_id));
        out.push('/');
        out.push_str(&escape_text(&source.capability));
        out.push_str(": ");
        out.push_str(&escape_text(&source.status));
        out.push_str(" [");
        out.push_str(&escape_text(&source.reason));
        out.push_str("] profile=");
        out.push_str(&escape_text(&source.profile_id));
        out.push_str(" cell=");
        out.push_str(&escape_text(&source.platform_cell));
        out.push_str(" window=[");
        out.push_str(&format_u64(source.window_start_ns));
        out.push(',');
        out.push_str(&format_u64(source.window_end_ns));
        out.push_str(") detail=");
        out.push_str(&quality_loss_text(&source.quality));
        out.push('\n');
    }
    out.push_str("exposure objects (");
    out.push_str(&rep.exposure.objects.len().to_string());
    out.push_str("):\n");
    for object in &rep.exposure.objects {
        out.push_str("  ");
        out.push_str(&escape_text(&object.object_token));
        out.push_str(" gen=");
        out.push_str(&format_u64(object.generation));
        out.push(' ');
        out.push_str(&escape_text(&object.object_class));
        out.push(' ');
        out.push_str(&escape_text(&object.lifecycle_status));
        out.push(' ');
        out.push_str(&escape_text(&object.state));
        out.push('\n');
    }
    out.push_str("exposure samples (");
    out.push_str(&rep.exposure.samples.len().to_string());
    out.push_str("):\n");
    for sample in &rep.exposure.samples {
        out.push_str("  ");
        out.push_str(&escape_text(&sample.sample_id));
        out.push_str(" [");
        out.push_str(&escape_text(&sample.source_id));
        out.push_str("] ");
        out.push_str(&escape_text(&sample.units));
        out.push(' ');
        out.push_str(&escape_text(&sample.atomicity));
        out.push_str(": ");
        if sample.counts.is_empty() {
            out.push_str("(none)");
        } else {
            for (i, (name, value)) in sample.counts.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&escape_text(name));
                out.push('=');
                if sample.is_untracked_peak(name, *value) {
                    out.push_str("untracked");
                    continue;
                }
                out.push_str(&format_u64(*value));
            }
        }
        out.push_str(" (visited ");
        out.push_str(&format_u64(sample.visited));
        out.push_str(", returned ");
        out.push_str(&format_u64(sample.returned));
        out.push_str(") detail=");
        out.push_str(&quality_loss_text(&sample.quality));
        out.push('\n');
    }
    if let Some((start, end)) = mapping_read_offsets(rep) {
        out.push_str(&format!(
            "  mapping inventory sweep: +{start} to +{end} ns from capture start ({} ns read span; snapshot only)\n",
            end - start,
        ));
    }
    if let Some(deltas) =
        crate::capture::direct_map::reconcile_report_samples(&rep.session_id, &rep.exposure)
    {
        out.push_str("exposure direct-map reconcile (");
        out.push_str(&deltas.len().to_string());
        out.push_str("):\n");
        for delta in &deltas {
            out.push_str("  ");
            out.push_str(&escape_text(&delta.class_id));
            out.push_str(": ");
            if delta.compatibility != "compatible" {
                out.push_str("refused (");
                out.push_str(&escape_text(&delta.reason));
                out.push(')');
            } else if let Some(exact) = delta.delta {
                out.push_str(&format!("delta {exact:+}"));
            } else {
                out.push_str("unknown (");
                out.push_str(&escape_text(
                    delta.delta_reason.as_deref().unwrap_or("value-unknown"),
                ));
                out.push(')');
            }
            out.push_str(" [");
            out.push_str(&escape_text(&delta.compatibility));
            out.push_str("]\n");
        }
    }
    out.push_str(&super::context_timeline::render(rep));
    out.push_str(&exposure_facts_text(rep));
    out
}

/// Evaluated policy outcomes, or "" when no policy ran
/// (reports without --policy render byte-identically to before).
fn policy_text(rep: &Report) -> String {
    if !rep.has_policy_results {
        return String::new();
    }
    fn list(items: &[String]) -> String {
        items
            .iter()
            .map(|item| escape_text(item))
            .collect::<Vec<_>>()
            .join(", ")
    }
    let mut out = String::new();
    out.push_str("policy (");
    out.push_str(&rep.policy_results.len().to_string());
    out.push_str(") overall=");
    out.push_str(&escape_text(&rep.policy_overall));
    out.push_str(":\n");
    for result in &rep.policy_results {
        out.push_str("  ");
        out.push_str(&escape_text(&result.rule_id));
        out.push_str(": ");
        out.push_str(&escape_text(&result.result));
        out.push_str(" scope=");
        out.push_str(&escape_text(&result.scope_id));
        out.push_str(" evidence=");
        out.push_str(&result.evidence_ids.len().to_string());
        out.push_str(" missing=[");
        out.push_str(&list(&result.missing_sources));
        out.push_str("] gaps=[");
        out.push_str(&list(&result.detail_gaps));
        out.push_str("] exceptions=[");
        out.push_str(&list(&result.exceptions_applied));
        out.push_str("] clock=");
        out.push_str(&escape_text(&result.clock_domain));
        out.push_str("\n    reason: ");
        out.push_str(&escape_text(&result.reason));
        out.push('\n');
    }
    out
}

fn lifetime_callback_marker(fact: &ExposureFact) -> Option<&'static str> {
    if fact.source_id != "object-lineage"
        || fact.kind != LT_FACT_KIND
        || fact.semantics != "lifecycle"
        || fact.clock_domain != WINDOW_CLOCK_DOMAIN
        || fact.native_result.is_none()
    {
        return None;
    }
    match fact.direction.as_str() {
        LT_FACT_SHARE => Some(" callback=share"),
        LT_FACT_RESTORE => Some(" callback=restore"),
        _ => None,
    }
}

/// These labels come from typed recorded payloads, not an independent
/// certification or a resulting memory state. TDX transport-direction
/// labels in older captures do not identify a requested conversion.
pub(super) fn exposure_operation_marker(fact: &ExposureFact) -> &'static str {
    if let Some(marker) = lifetime_callback_marker(fact) {
        return marker;
    }
    match (
        fact.source_id.as_str(),
        fact.kind.as_str(),
        fact.direction.as_str(),
    ) {
        ("tdx-conversions", "conversion-request" | "conversion-result", "share") => {
            " requested=share"
        }
        ("tdx-conversions", "conversion-request" | "conversion-result", "restore") => {
            " requested=restore"
        }
        _ => "",
    }
}

/// An unknown size is named with its reason; no row shows a known one.
pub(super) fn push_unknown_size(out: &mut String, fact: &ExposureFact) {
    if fact.length_bytes.is_none() {
        out.push_str(" size=unknown (");
        out.push_str(&escape_text(&fact.length_bytes_reason));
        out.push(')');
    }
}

pub(super) fn push_exposure_fact_window(out: &mut String, fact: &ExposureFact) {
    // The lifetime writer uses zero for an unmatched entry and encodes
    // uncertainty as end minus start. Keep its known return, not [0,end).
    if lifetime_callback_marker(fact).is_some()
        && fact.observed_start == 0
        && fact.observed_end != 0
        && fact.observed_uncertainty == fact.observed_end
    {
        out.push_str("entry unknown; return at ");
        out.push_str(&format_u64(fact.observed_end));
        out.push_str(" ns");
    } else {
        out.push('[');
        out.push_str(&format_u64(fact.observed_start));
        out.push(',');
        out.push_str(&format_u64(fact.observed_end));
        out.push(')');
    }
}

/// Exposure-fact rows, or "" when none were reduced.
fn exposure_facts_text(rep: &Report) -> String {
    if rep.exposure_facts.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    out.push_str("exposure facts (");
    out.push_str(&rep.exposure_facts.len().to_string());
    out.push_str("):\n");
    for fact in &rep.exposure_facts {
        out.push_str("  ");
        out.push_str(&escape_text(&fact.evidence_id));
        out.push_str(" [");
        out.push_str(&escape_text(&fact.source_id));
        out.push_str("] ");
        out.push_str(&escape_text(&fact.kind));
        out.push(' ');
        out.push_str(&escape_text(&fact.semantics));
        out.push_str(exposure_operation_marker(fact));
        out.push_str(" peer=");
        out.push_str(&escape_text(&fact.peer_class));
        out.push_str(" result=");
        match fact.native_result {
            Some(result) => out.push_str(&result.to_string()),
            None => out.push_str(&escape_text(&fact.native_result_reason)),
        }
        push_unknown_size(&mut out, fact);
        out.push(' ');
        push_exposure_fact_window(&mut out, fact);
        out.push('\n');
    }
    out
}

/// True when the row survives the display device filter.
fn shown(m: &Metric, device_filter: &str) -> bool {
    if device_filter.is_empty() {
        return true;
    }
    if !m.has_device_id {
        return true;
    }
    m.device_id == device_filter
}

/// Format basis points as an exact two-place percent.
fn bps_percent(bps: i64) -> String {
    // Basis points are non-negative by construction; Mojo's
    // UInt64() conversion traps on negatives, so fail loudly
    // here too instead of wrapping.
    let whole = u64::try_from(bps / 100).expect("bps non-negative");
    let frac = u64::try_from(bps % 100).expect("bps non-negative");
    let mut out = format_u64(whole);
    out.push('.');
    if frac < 10 {
        out.push('0');
    }
    out.push_str(&format_u64(frac));
    out.push('%');
    out
}

/// Attestation value with its honesty qualifier, no trailing newline.
///
/// The value is recorded capture data: memveil performs no
/// attestation itself, so every prose rendering says the value
/// was recorded, not verified. JSON keeps the bare value.
pub fn attestation_text(value: &str) -> String {
    format!("{} (recorded, not verified by memveil)", escape_text(value))
}

/// The loss in words: exact, at least so much, or not known.
fn loss_text(verdict: &Verdict) -> String {
    let small = verdict.loss_ratio_bps == 0 && verdict.known_lost > 0;
    let share = bps_percent(verdict.loss_ratio_bps);
    if !verdict.ratio_known() {
        "loss not known".to_string()
    } else if verdict.name == "partial_unknown_loss" {
        if small {
            format!("loss at least {} of the records", verdict.known_lost)
        } else {
            format!("loss at least {share}")
        }
    } else if small {
        "loss below 0.01%".to_string()
    } else {
        format!("loss {share}")
    }
}

/// One-line verdict header, no trailing newline.
///
/// A 0 is printed only when it is known that nothing was lost.
pub fn verdict_line(rep: &Report) -> String {
    if rep.verdict.name.is_empty() {
        return "verdict: unavailable (not computed)".to_string();
    }
    let mut out = String::from("verdict: ");
    out.push_str(&rep.verdict.name);
    out.push_str(" (");
    out.push_str(&loss_text(&rep.verdict));
    out.push_str(", ");
    out.push_str(&format_u64(rep.detail_delivered));
    out.push_str(" delivered)");
    out
}

/// Value of a global (dimension-free) metric, when measured.
///
/// Same row the compact headlines read; unknown stays unknown,
/// never zero.
fn global_metric_value(rep: &Report, name: &str) -> Option<u64> {
    for m in &rep.metrics {
        if m.name == name && !m.has_device_id && !m.has_pool_id && m.has_value {
            return Some(m.value);
        }
    }
    None
}

fn global_metric_text(rep: &Report, name: &str) -> String {
    match global_metric_value(rep, name) {
        Some(v) => format!("{}{}", low(rep, name, ""), format_u64(v)),
        None => "withheld".to_string(),
    }
}

/// `at least ` for a row that is known to be too low.
fn low(rep: &Report, name: &str, device_id: &str) -> &'static str {
    let is_low = |m: &Metric| m.at_least && m.name == name && m.device_id == device_id;
    if rep.metrics.iter().any(is_low) {
        "at least "
    } else {
        ""
    }
}

/// Value of one device's metric row, when measured.
fn device_metric_value(rep: &Report, name: &str, device_id: &str) -> Option<u64> {
    for m in &rep.metrics {
        if m.name == name
            && m.has_device_id
            && !m.has_pool_id
            && m.device_id == device_id
            && m.has_value
        {
            return Some(m.value);
        }
    }
    None
}

/// Human-readable byte count with the exact value in parentheses.
///
/// Exact multiples print without a fraction (`64 MiB (67108864
/// bytes)`); anything else rounds to one decimal place (`1.5 KiB
/// (1536 bytes)`). Counts below one kibibyte print bare (`900
/// bytes`). The parenthesized integer is the measured value, so
/// the rounded headline can never stand alone.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [(u64, &str); 7] = [
        (1, "bytes"),
        (1024, "KiB"),
        (1048576, "MiB"),
        (1073741824, "GiB"),
        (1099511627776, "TiB"),
        (1125899906842624, "PiB"),
        (1152921504606846976, "EiB"),
    ];
    let mut unit = UNITS[0];
    for cand in UNITS {
        if n >= cand.0 {
            unit = cand;
        } else {
            break;
        }
    }
    if unit.0 == 1 {
        return format!("{n} bytes");
    }
    let q = n / unit.0;
    let r = n % unit.0;
    if r == 0 {
        return format!("{} {} ({n} bytes)", format_u64(q), unit.1);
    }
    let mut tenths = ((r as u128 * 10 + (unit.0 as u128) / 2) / unit.0 as u128) as u64;
    let mut q = q;
    if tenths == 10 {
        q += 1;
        tenths = 0;
    }
    format!("{}.{tenths} {} ({n} bytes)", format_u64(q), unit.1)
}

/// Human-readable seconds, rounded to centiseconds (`10.03 s`).
pub fn human_seconds(ns: u64) -> String {
    let rem = ns % 1_000_000_000;
    let mut secs = ns / 1_000_000_000;
    let mut centis = (rem + 5_000_000) / 10_000_000;
    if centis == 100 {
        // secs tops out at 18446744073, so +1 cannot overflow.
        secs += 1;
        centis = 0;
    }
    format!("{}.{:02} s", format_u64(secs), centis)
}

fn fmt_count(v: Option<u64>) -> String {
    match v {
        Some(n) => format_u64(n),
        None => "unavailable".to_string(),
    }
}

fn fmt_bytes(v: Option<u64>) -> String {
    match v {
        Some(n) => human_bytes(n),
        None => "unavailable".to_string(),
    }
}

/// Combined pool occupancy over pools with both gauges.
///
/// A pool joins the sums only when it measured both halves;
/// a half from a pool missing the other half never joins
/// (unknown is not zero, and halves from different pools
/// never combine). Returns the used and capacity sums over
/// the fully gauged pools plus the fully gauged count and
/// the pools seen. Saturating: hostile totals clamp instead
/// of wrapping.
fn pool_occupancy(rep: &Report) -> (Option<u64>, Option<u64>, usize, usize) {
    use std::collections::BTreeMap;
    let mut gauges: BTreeMap<&str, (Option<u64>, Option<u64>)> = BTreeMap::new();
    for m in &rep.metrics {
        if !m.has_pool_id {
            continue;
        }
        let entry = gauges.entry(m.pool_id.as_str()).or_insert((None, None));
        if !m.has_value {
            continue;
        }
        if m.name == "pool_used_bytes" {
            entry.0 = Some(entry.0.unwrap_or(0).saturating_add(m.value));
        } else if m.name == "pool_capacity_bytes" {
            entry.1 = Some(entry.1.unwrap_or(0).saturating_add(m.value));
        }
    }
    let mut used: Option<u64> = None;
    let mut cap: Option<u64> = None;
    let mut full = 0;
    for (u, c) in gauges.values() {
        if let (Some(u), Some(c)) = (u, c) {
            full += 1;
            used = Some(used.unwrap_or(0).saturating_add(*u));
            cap = Some(cap.unwrap_or(0).saturating_add(*c));
        }
    }
    (used, cap, full, gauges.len())
}

/// Show offline residency only once the final bytes and metadata bear
/// a verified commitment. All counts concern the retained cohort.
fn dma_buf_residency_lines(rep: &Report) -> Vec<String> {
    if rep.integrity_context != "capture"
        || rep.integrity_status != "verified"
        || rep.commitment_status != "verified"
    {
        return Vec::new();
    }
    let Some(history) = crate::analysis::buffer_residency::summarize(rep) else {
        return Vec::new();
    };
    if let Some(clipped) = history.clipped {
        use crate::analysis::buffer_residency::TurnoverClip;
        let reason = match clipped {
            TurnoverClip::Candidates(n) => {
                format!("report budget withheld {n} possible endpoint observations")
            }
            TurnoverClip::Unclassified => {
                "withheld report detail could not be classified".to_string()
            }
        };
        return vec![format!(
            "DMA-BUF turnover: unavailable ({reason}; ordering and uniqueness unproven)"
        )];
    }
    let mut lines = vec![format!(
        "DMA-BUF turnover (retained lineages): {} paired, {} export only, {} final release only, {} unresolved; {} unqualified endpoint observations",
        history.paired,
        history.export_only,
        history.release_only,
        history.unresolved,
        history.unqualified,
    )];
    let (Some(median), Some(longest)) = (history.median_ns, history.longest_ns) else {
        lines.push(
            "DMA-BUF paired timing: unavailable without a qualified ordered pair".to_string(),
        );
        return lines;
    };
    let overlap = history.peak_overlap.map_or_else(
        || "positive overlap not established".to_string(),
        |peak| format!("peak overlap at least {peak} among paired spans"),
    );
    lines.push(format!(
        "DMA-BUF export-to-final-release observation bounds: median {}, longest {}; {overlap}",
        buffer_observation_interval(median),
        buffer_observation_interval(longest),
    ));
    lines
}

fn buffer_observation_interval((min, max): (u64, u64)) -> String {
    let millis = |ns: u64| {
        let whole = ns / 1_000_000;
        let fraction = ns % 1_000_000;
        if fraction == 0 {
            whole.to_string()
        } else {
            let digits = format!("{fraction:06}");
            format!("{whole}.{}", digits.trim_end_matches('0'))
        }
    };
    if min == max {
        format!("{} ms", millis(min))
    } else {
        format!("{} to {} ms", millis(min), millis(max))
    }
}

fn dma_buf_importer_gap_line(rep: &Report) -> Option<String> {
    if rep.integrity_context != "capture"
        || rep.integrity_status != "verified"
        || rep.commitment_status != "verified"
    {
        return None;
    }
    let gap = crate::analysis::buffer_residency::importer_gap(rep)?;
    let line = "DMA-BUF importer map-to-unmap observation gap";
    if gap.clipped {
        return Some(format!("{line}: unavailable (retained detail clipped)"));
    }
    if gap.anonymous_observation {
        return Some(format!(
            "{line}: unavailable (an edge observation has no usable identity)"
        ));
    }
    let Some(median) = gap.median_ns else {
        return Some(format!(
            "{line}: unavailable (no qualified ordered cycle; {} unresolved; {} unqualified edge rows)",
            gap.unresolved, gap.unqualified
        ));
    };
    Some(format!(
        "{line}: median {} ({} paired, {} unresolved; {} unqualified edge rows); callback timing, not DMA lifetime",
        buffer_observation_interval(median),
        gap.paired,
        gap.unresolved,
        gap.unqualified,
    ))
}

/// Only a verified final capture can establish a reference cohort.
fn dma_buf_reference_activity_line(rep: &Report) -> Option<String> {
    if rep.integrity_context != "capture"
        || rep.integrity_status != "verified"
        || rep.commitment_status != "verified"
    {
        return None;
    }
    let activity = crate::analysis::buffer_residency::reference_activity(rep)?;
    let Some(peak) = activity.max_per_generation else {
        return Some(format!(
            "DMA-BUF reference activity: unavailable without a qualified generation; {} retained typed rows not grouped",
            activity.unqualified,
        ));
    };
    let inventory = if activity.iterator_excluded {
        "recorded events-only profile; collector reported inventory not requested"
    } else {
        "inventory may contribute put observations"
    };
    Some(format!(
        "DMA-BUF reference activity: {} qualified retained rows across {} capture-local generations, max {peak} on one, {} with both saved get and put roles; {} retained typed rows not grouped ({inventory}; not pairs or holder counts)",
        activity.qualified,
        activity.generations,
        activity.generations_with_both_roles,
        activity.unqualified,
    ))
}

/// Render bounded diagnostic counts only alongside a verified final capture.
/// The generic environment annotation is not itself commitment-bound.
fn dma_buf_allocation_join_line(rep: &Report) -> Option<String> {
    use crate::capture::buffer_ledger::{
        ALLOCATION_JOIN_EVIDENCE, AllocationJoinCounts, AllocationJoinReason,
    };
    if rep.integrity_context != "capture"
        || rep.integrity_status != "verified"
        || rep.commitment_status != "verified"
    {
        return None;
    }
    let mut matching = rep
        .env
        .evidence
        .iter()
        .filter(|row| row.source == ALLOCATION_JOIN_EVIDENCE);
    let value = matching.next()?;
    if matching.next().is_some() || value.item_type != "provenance" {
        return None;
    }
    let counts = AllocationJoinCounts::parse(&value.interpretation)?;
    let confirmed = counts.count(AllocationJoinReason::Confirmed);
    let mut line = format!(
        "DMA-BUF allocation joins (collector annotation, not commitment-bound): {confirmed}/{} retained successful ioctl rows confirmed",
        counts.total()
    );
    let causes: Vec<_> = counts
        .withheld()
        .map(|(n, reason)| format!("{reason}: {n}"))
        .collect();
    if !causes.is_empty() {
        line.push_str("; withheld: ");
        line.push_str(&causes.join(", "));
    }
    Some(line)
}

/// Show a bounded view of how retained use windows distribute over queue
/// generations. Tokens are only join keys: display ordinals never reveal
/// the token or the vdev/queue wire slot. Missing windows do not prove idle.
fn virtio_queue_scope_lines(rep: &Report, source: &str, total: u64) -> Vec<String> {
    const ROW_LIMIT: usize = 4;
    struct Scope<'a> {
        token: &'a str,
        queue: usize,
        generation: u64,
        identity_usable: bool,
        partial: bool,
        windows: u64,
        calls: Option<u64>,
    }
    let proved = |quality: &crate::model::exposure::ChannelQuality| {
        quality.status == "complete_for_scope" && quality.loss == Some(0)
    };
    let mut coverage = rep
        .exposure
        .sources
        .iter()
        .filter(|row| row.source_id == source)
        .peekable();
    let source_partial = rep.exposure_facts_withheld > 0
        || coverage.peek().is_none()
        || coverage.any(|row| {
            row.status != "available" || [0, 2, 4].iter().any(|&i| !proved(&row.quality[i]))
        });
    let count = |n: u64, noun| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
    let mut scopes: Vec<Scope<'_>> = Vec::with_capacity(ROW_LIMIT);
    let mut queue_count = 0;
    for object in rep.exposure.objects.iter().filter(|row| {
        row.origin_source == source
            && row.object_class == "queue"
            && row.namespace == "session_token"
            && row.generation != 0
    }) {
        let token = object.object_token.as_str();
        if let Some(duplicate) = scopes
            .iter_mut()
            .find(|row| row.token == token && row.generation == object.generation)
        {
            // Even a duplicate past the display cap voids that join.
            duplicate.identity_usable = false;
            continue;
        }
        if scopes.len() == ROW_LIMIT {
            continue;
        }
        let queue = scopes
            .iter()
            .find(|row| row.token == token)
            .map(|row| row.queue)
            .unwrap_or_else(|| {
                queue_count += 1;
                queue_count
            });
        scopes.push(Scope {
            token,
            queue,
            generation: object.generation,
            identity_usable: !object.uncertainty.alias_unknown && !object.uncertainty.reuse_unknown,
            partial: source_partial
                || object.uncertainty.loss_unknown
                || object.uncertainty.events_missed,
            windows: 0,
            calls: Some(0),
        });
    }
    let mut unrepresented = 0;
    for fact in rep.exposure_facts.iter().filter(|fact| {
        fact.source_id == source
            && fact.kind == "queue-use-window"
            && fact.direction == "uses-unknown"
    }) {
        let scope = scopes.iter_mut().find(|row| {
            row.identity_usable
                && fact.semantics == "state"
                && fact.object_token.present
                && fact.object_token.value.as_deref() == Some(row.token)
                && fact.generation == row.generation
                && proved(&fact.quality[2])
        });
        if let Some(scope) = scope {
            scope.windows += 1;
            scope.calls = scope
                .calls
                .and_then(|total| total.checked_add(fact.length_bytes?));
            scope.partial |= !proved(&fact.quality[0]) || !proved(&fact.quality[4]);
        } else {
            unrepresented += 1;
        }
    }
    let mut lines: Vec<_> = scopes
        .iter()
        .map(|row| {
            let evidence = if !row.identity_usable {
                "queue identity uncertain; use not attributed".to_string()
            } else if row.windows == 0 {
                "no retained use window".to_string()
            } else {
                let calls = row.calls.map_or_else(
                    || "unknown observed use-hook calls (count overflow)".to_string(),
                    |n| count(n, "observed use-hook call"),
                );
                format!("{}, {calls}", count(row.windows, "retained use window"))
            };
            let partial = if row.partial {
                "; scope completeness unproven"
            } else {
                ""
            };
            format!(
                "virtio queue scope {} generation {} (capture-local): {evidence}{partial}",
                row.queue, row.generation,
            )
        })
        .collect();
    if total > scopes.len() as u64 {
        lines.push(format!(
            "virtio queue scope detail: {} not shown",
            count(
                total - scopes.len() as u64,
                "additional retained generation row"
            ),
        ));
    }
    if unrepresented > 0 {
        lines.push(format!(
            "virtio queue scope detail: {} not represented in scope detail (unshown or unusable queue identity)",
            count(unrepresented, "retained use window"),
        ));
    }
    lines
}

/// Explain retained ordinary observations without treating wire slots as
/// generic bytes or equating a quiet/partial capture with absent activity.
/// The same bounded view is used by text, Markdown and replay top.
fn ordinary_observation_lines(rep: &Report) -> Vec<String> {
    use crate::capture::buffer_ledger::{BF_REF_GET, BF_REF_PUT};
    const DMA: &str = "dma-virtio-paths";
    const BUFFERS: &str = "heap-dmabuf-objects";
    let saw_source = |id| rep.exposure.sources.iter().any(|row| row.source_id == id);
    let count = |n: u64, noun| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
    let mut lines = Vec::new();
    let dma = rep
        .exposure_facts
        .iter()
        .filter(|fact| fact.source_id == DMA);
    let full =
        !rep.exposure.sources.iter().any(|row| {
            row.source_id == DMA && row.profile_id == crate::capture::dma::DMA_PAGE_PROFILE
        });
    let queues = if full {
        rep.exposure
            .objects
            .iter()
            .filter(|row| row.origin_source == DMA && row.object_class == "queue")
            .count() as u64
    } else {
        0
    };
    if saw_source(DMA) || queues > 0 || dma.clone().next().is_some() {
        let label = if full {
            "DMA paths"
        } else {
            lines.push("DMA scope: page mapping and coherent allocation only; scatter-gather and virtio queue coverage unavailable (not selected)".to_string());
            "DMA page/coherent"
        };
        let mut operations = 0;
        let mut outcomes = [0; 3];
        let mut paths = [0; 3];
        let mut releases = 0;
        let mut use_windows = 0;
        let mut calls = Some(0u64);
        let mut unsized_operations = 0;
        for fact in dma {
            if fact.kind == "dma-operation" && fact.length_bytes.is_none() {
                unsized_operations += 1;
            }
            match (fact.kind.as_str(), fact.direction.as_str()) {
                ("dma-operation", direction)
                    if direction.starts_with("map-") || direction.starts_with("alloc-") =>
                {
                    operations += 1;
                    outcomes[match fact.native_result {
                        Some(0) => 0,
                        Some(_) => 1,
                        None => 2,
                    }] += 1;
                    paths[match direction.rsplit_once('-').map(|(_, path)| path) {
                        Some("bounced") => 0,
                        Some("direct") => 1,
                        _ => 2,
                    }] += 1;
                }
                ("dma-operation", direction)
                    if direction.starts_with("unmap-") || direction.starts_with("free-") =>
                {
                    releases += 1;
                }
                ("queue-use-window", "uses-unknown") if full => {
                    use_windows += 1;
                    calls = calls.and_then(|total| total.checked_add(fact.length_bytes?));
                }
                _ => {}
            }
        }
        // The report keeps a bounded number of observations.
        let label = if rep.exposure_facts_withheld > 0 {
            format!(
                "{label}, only the {} observations that this report keeps",
                rep.exposure_facts.len()
            )
        } else {
            label.to_string()
        };
        if operations == 0 && releases == 0 {
            lines.push(format!("{label}: no outer results retained"));
        } else if !full {
            lines.push(format!(
                "{label}: {} ({} successful, {} failed, {} unknown), {}; SWIOTLB association not observed",
                count(operations, "retained map/alloc result"),
                outcomes[0], outcomes[1], outcomes[2],
                count(releases, "unmap/free observation"),
            ));
        } else {
            lines.push(format!(
                "{label}: {} ({} successful, {} failed, {} unknown), {}; SWIOTLB association: {}, {} no matched bounce with coverage, {} unknown (not a physical DMA path)",
                count(operations, "retained map/alloc result"),
                outcomes[0], outcomes[1], outcomes[2],
                count(releases, "unmap/free observation"),
                count(paths[0], "linked bounce"), paths[1], paths[2],
            ));
        }
        // The numbers of a made example can contradict each other.
        if let Some(all) = rep.dma_results.filter(|all| *all >= operations) {
            lines.push(format!(
                "DMA calls: {} in the whole recording, counted in the kernel",
                count(all, "map/alloc result")
            ));
        }
        if let Some(sample) = &rep.dma_sample {
            lines.push(format!("DMA records: {sample}"));
        }
        if unsized_operations > 0 {
            lines.push(format!(
                "{label}: {} of unknown size (scatter list not read whole)",
                count(unsized_operations, "retained operation"),
            ));
        }
        if full {
            let queue_summary = if use_windows > 0 {
                let calls = calls.map_or_else(
                    || "unknown observed use-hook calls (count overflow)".to_string(),
                    |total| count(total, "observed use-hook call"),
                );
                format!(
                    "{}, {}, {calls} (not I/O operations)",
                    count(queues, "retained generation"),
                    count(use_windows, "use window")
                )
            } else if queues > 0 {
                format!(
                    "{}, no use windows retained",
                    count(queues, "retained generation")
                )
            } else {
                "no generations or use windows retained".to_string()
            };
            lines.push(format!("virtio queues: {queue_summary}"));
            lines.extend(virtio_queue_scope_lines(rep, DMA, queues));
        }
    }
    let buffer_facts = rep
        .exposure_facts
        .iter()
        .filter(|fact| fact.source_id == BUFFERS);
    let mut states = [0; 4];
    for row in rep
        .exposure
        .objects
        .iter()
        .filter(|row| row.origin_source == BUFFERS && row.object_class == "buffer")
    {
        states[match row.state.as_str() {
            "pre-existing" => 0,
            "live" => 1,
            "released" => 2,
            _ => 3,
        }] += 1;
    }
    let generations = states.iter().sum();
    if saw_source(BUFFERS) || generations > 0 || buffer_facts.clone().next().is_some() {
        if rep.exposure.sources.iter().any(|row| {
            row.source_id == BUFFERS
                && !crate::capture::buffers::BuffersScope::for_profile(&row.profile_id).scans()
        }) {
            lines.push("DMA-BUF scope: events only; baseline inventory and scan-dependent conclusions unavailable".to_string());
        }
        let mut events = [0; 5];
        let mut references = [0; 2];
        for fact in buffer_facts {
            if fact.kind == "buffer-transition"
                && fact.semantics == "result"
                && fact.native_result == Some(0)
            {
                let bucket = match fact.direction.as_str() {
                    BF_REF_GET => Some(0),
                    BF_REF_PUT => Some(1),
                    _ => None,
                };
                if let Some(bucket) = bucket {
                    references[bucket] += 1;
                    continue;
                }
            }
            events[match (fact.kind.as_str(), fact.direction.as_str()) {
                ("buffer-transition", "alloc-confirmed") => 0,
                ("buffer-transition", "unknown-unjoined-fd") => 1,
                ("buffer-transition", "use-observed") => 2,
                ("buffer-edge-transition", "edge-mapped") => 3,
                ("buffer-transition", "released") => 4,
                _ => continue,
            }] += 1;
        }
        if generations == 0 && events.iter().all(|n| *n == 0) {
            if references == [0; 2] {
                lines.push(
                    "DMA-BUF: no generations or matching lifecycle facts retained".to_string(),
                );
            }
        } else {
            lines.push(format!(
                "DMA-BUF: {} ({} pre-existing, {} live, {} released, {} unknown); retained facts: {}, {}, {}, {}, {}",
                count(generations, "retained generation"), states[0], states[1], states[2], states[3],
                count(events[0], "confirmed allocation"), count(events[1], "unresolved FD association"),
                count(events[2], "successful mmap"), count(events[3], "importer map"),
                count(events[4], "final release"),
            ));
        }
        let mut roles = Vec::new();
        if references[0] > 0 {
            roles.push(count(references[0], "retained get"));
        }
        if references[1] > 0 {
            roles.push(count(references[1], "retained put"));
        }
        if !roles.is_empty() {
            lines.push(format!(
                "DMA-BUF linked reference hooks: {} (not holder counts; inventory can contribute puts when enabled)",
                roles.join(", ")
            ));
        }
    }
    lines.extend(dma_buf_reference_activity_line(rep));
    lines.extend(dma_buf_allocation_join_line(rep));
    lines.extend(dma_buf_residency_lines(rep));
    lines.extend(dma_buf_importer_gap_line(rep));
    if !lines.is_empty() && rep.exposure_facts_withheld > 0 {
        lines.push("ordinary observations: additional exposure facts withheld; counts cover retained detail only".to_string());
    }
    lines
}

/// Why the recording is shorter than it was to be, if it is.
fn stopped_line(rep: &Report) -> Option<String> {
    (!rep.stopped_early.is_empty()).then(|| rep.stopped_early.clone())
}

/// Plain summary answering bouncing, how much, and which device,
/// with source-specific sections when ordinary exposure data exists.
///
/// The headlines reuse the compact data (global attempt rows),
/// humanized for prose renderers only; JSON keeps raw integers.
/// `esc` neutralizes device text for the calling format. The
/// copies line appears only when a copy channel measured
/// something; the scope line always states what the numbers do
/// and do not prove. Whole-capture truth except for one line:
/// the resolved display device id narrows `summary devices:`
/// to the recorded devices it names (empty narrows nothing),
/// while attempts, copies, pool, and scope stay global.
pub fn summary_lines<E: Fn(&str) -> String>(
    rep: &Report,
    esc: E,
    device_filter: &str,
) -> Vec<String> {
    let attempts = global_metric_text(rep, "bounce_attempts");
    let attempts_known = global_metric_value(rep, "bounce_attempts").is_some();
    let bytes = match global_metric_value(rep, "requested_bounce_bytes") {
        Some(n) => low(rep, "requested_bounce_bytes", "").to_string() + &human_bytes(n),
        None => "withheld".to_string(),
    };
    // A source nobody selected has no count to withhold.
    let unrecorded = !attempts_known
        && rep
            .caps
            .iter()
            .any(|c| c.name == "bounce_attempts" && c.status == "unavailable");
    let window = (rep.window_end_ns >= rep.window_start_ns)
        .then(|| human_seconds(rep.window_end_ns - rep.window_start_ns));
    let invalid = "invalid recorded window";
    let mut lines = Vec::new();
    lines.extend(stopped_line(rep));
    lines.push(match (unrecorded, window) {
        (true, Some(window)) => format!("summary: window {window}"),
        (true, None) => format!("summary: window unavailable: {invalid}"),
        (false, Some(window)) => {
            format!("summary: attempts {attempts}, requested bytes {bytes} in {window}")
        }
        (false, None) => format!(
            "summary: attempts {attempts}, requested bytes {bytes} (window unavailable: {invalid})"
        ),
    });
    if rep.devices.is_empty() {
        lines.push("summary devices: none recorded".to_string());
    } else {
        let mut parts = Vec::new();
        for d in &rep.devices {
            if !device_filter.is_empty() && d.device_id != device_filter {
                continue;
            }
            let a = fmt_count(device_metric_value(rep, "bounce_attempts", &d.device_id));
            let b = fmt_bytes(device_metric_value(
                rep,
                "requested_bounce_bytes",
                &d.device_id,
            ));
            parts.push(format!(
                "{} ({}): attempts {}{a}, requested bytes {}{b}",
                esc(&d.device_id),
                esc(&d.name),
                low(rep, "bounce_attempts", &d.device_id),
                low(rep, "requested_bounce_bytes", &d.device_id)
            ));
        }
        if parts.is_empty() {
            lines.push("summary devices: no recorded device matches the filter".to_string());
        } else {
            lines.push(format!("summary devices: {}", parts.join("; ")));
        }
    }
    let to_bounce = global_metric_value(rep, "copy_original_to_bounce_bytes");
    let to_original = global_metric_value(rep, "copy_bounce_to_original_bytes");
    let copies_known = to_bounce.is_some() || to_original.is_some();
    if copies_known {
        lines.push(format!(
            "summary copies: original-to-bounce {}{}, bounce-to-original {}{}",
            low(rep, "copy_original_to_bounce_bytes", ""),
            fmt_bytes(to_bounce),
            low(rep, "copy_bounce_to_original_bytes", ""),
            fmt_bytes(to_original)
        ));
    }
    let (used, cap, full, pools) = pool_occupancy(rep);
    let withheld = rep.pools_withheld_from_detail as usize;
    if withheld == 0 {
        if full == pools {
            // Covers no pools too: both halves unavailable.
            lines.push(format!(
                "summary pool: used {} of {} capacity",
                fmt_bytes(used),
                fmt_bytes(cap)
            ));
        } else if full == 0 {
            lines.push("summary pool: occupancy unknown (no pool has both gauges)".to_string());
        } else {
            lines.push(format!(
                "summary pool: used {} of {} capacity (partial: {full} of {pools} pools fully gauged)",
                fmt_bytes(used),
                fmt_bytes(cap)
            ));
        }
    } else {
        // The detail budget withheld pools, so the emitted
        // rows cover a subset: every branch names the covered
        // count against the true total. Withheld pools may be
        // fully gauged in reality, so the gauge claims stay
        // scoped to the covered set. Refused samples leave the
        // true total unknown, so those branches scope the
        // denominator to tracked pools and say how many
        // samples the table refused.
        let refused = rep.pool_samples_refused as usize;
        let total = pools.saturating_add(withheld);
        let coverage = if refused == 0 {
            format!("covers {pools} of {total} pools")
        } else {
            format!("covers {pools} of {total} tracked pools; {refused} pool samples refused")
        };
        if full == pools {
            lines.push(format!(
                "summary pool: used {} of {} capacity ({coverage})",
                fmt_bytes(used),
                fmt_bytes(cap)
            ));
        } else if full == 0 {
            lines.push(format!(
                "summary pool: occupancy unknown ({coverage}; no covered pool has both gauges)"
            ));
        } else {
            lines.push(format!(
                "summary pool: used {} of {} capacity (partial: {full} of {pools} pools fully gauged; {coverage})",
                fmt_bytes(used),
                fmt_bytes(cap)
            ));
        }
    }
    let ordinary = ordinary_observation_lines(rep);
    let scope = match (attempts_known, copies_known) {
        (true, false) => {
            "proves bounce attempts were counted; does not prove bytes were copied or DMA succeeded"
        }
        (true, true) => {
            "proves bounce attempts were counted and executed copies were observed; does not prove DMA success"
        }
        (false, true) => {
            "proves executed copies were observed (attempts uncounted); does not prove DMA success"
        }
        (false, false) if !ordinary.is_empty() => {
            "SWIOTLB attempts and executed copies uncounted; see source coverage for other observations"
        }
        (false, false) => {
            "proves nothing (attempts uncounted); does not prove bouncing occurred, bytes moved, or DMA ran"
        }
    };
    lines.push(format!("summary scope: {scope}"));
    lines.extend(ordinary);
    lines
}

/// Render the per-refresh summary: verdict plus headlines.
pub fn render_compact(rep: &Report) -> String {
    let mut out = String::new();
    if let Some(line) = stopped_line(rep) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&verdict_line(rep));
    out.push('\n');
    out.push_str(&integrity_line(rep));
    out.push('\n');
    out.push_str("attempts: ");
    out.push_str(&global_metric_text(rep, "bounce_attempts"));
    out.push_str("  requested bytes: ");
    out.push_str(&global_metric_text(rep, "requested_bounce_bytes"));
    out.push('\n');
    out.push_str("detail: ");
    out.push_str(&rep.q_detail.status);
    if rep.q_detail.has_loss_count {
        out.push_str(", loss ");
        out.push_str(&format_u64(rep.q_detail.loss_count));
    } else {
        out.push_str(", loss unknown");
    }
    out.push('\n');
    out.push_str("terminal: ");
    out.push_str(&rep.q_terminal.status);
    out.push('\n');
    if rep.findings.is_empty() {
        out.push_str("findings: none\n");
    } else {
        out.push_str("findings: ");
        out.push_str(&rep.findings.len().to_string());
        out.push_str(": ");
        for (i, finding) in rep.findings.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&finding.code);
            out.push('(');
            out.push_str(&finding.severity);
            out.push(')');
        }
        out.push('\n');
    }
    if rep.has_exposure || !rep.exposure_facts.is_empty() {
        out.push_str("exposure: ");
        let mut parts: Vec<String> = Vec::new();
        for source in &rep.exposure.sources {
            parts.push(format!(
                "{}/{} {}",
                escape_text(&source.source_id),
                escape_text(&source.capability),
                escape_text(&source.status)
            ));
        }
        for sample in &rep.exposure.samples {
            parts.push(format!(
                "{} {}/{}",
                escape_text(&sample.sample_id),
                format_u64(sample.returned),
                format_u64(sample.visited)
            ));
        }
        if !rep.exposure_facts.is_empty() {
            // Compact carries no limitations section, so a
            // capped fact list must disclose its withheld
            // tail inline: a bare count would understate.
            if rep.exposure_facts_withheld > 0 {
                parts.push(format!(
                    "{} facts (+{} withheld)",
                    rep.exposure_facts.len(),
                    rep.exposure_facts_withheld
                ));
            } else {
                parts.push(format!("{} facts", rep.exposure_facts.len()));
            }
        }
        if parts.is_empty() {
            out.push_str("block present, no entries");
        } else {
            out.push_str(&parts.join(", "));
        }
        out.push('\n');
    }
    for line in ordinary_observation_lines(rep) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Render the report as plain text, one trailing newline.
pub fn render_text(rep: &Report, device_filter: &str) -> String {
    let filt = resolve_device_filter(&rep.devices, device_filter);
    let mut out = String::new();
    for line in summary_lines(rep, escape_text, &filt) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&verdict_line(rep));
    out.push('\n');
    out.push_str(&integrity_line(rep));
    out.push('\n');
    out.push_str("memveil report ");
    out.push_str(&escape_text(&rep.session_id));
    if rep.synthetic {
        out.push_str(" (synthetic, engine ");
    } else {
        out.push_str(" (live, engine ");
    }
    out.push_str(&escape_text(&rep.engine_version));
    out.push_str(")\n");
    out.push_str("window: [");
    out.push_str(&format_u64(rep.window_start_ns));
    out.push(',');
    out.push_str(&format_u64(rep.window_end_ns));
    out.push_str(")\n");
    out.push_str("duration: ");
    out.push_str(&measured_duration(rep));
    out.push('\n');
    out.push_str("environment: mode=");
    out.push_str(&escape_text(&rep.env.mode));
    out.push_str(" detection=");
    out.push_str(&escape_text(&rep.env.detection));
    out.push_str(" attestation=");
    out.push_str(&attestation_text(&rep.env.attestation));
    if rep.env.has_asserted_mode {
        out.push_str(" asserted=");
        out.push_str(&escape_text(&rep.env.asserted_mode));
    }
    out.push_str(&escape_text(&hypervisor_isolation(&rep.env.evidence)));
    out.push_str(" evidence=");
    out.push_str(&rep.env.evidence.len().to_string());
    out.push('\n');
    for source in ["kernel.release", "profile.decision", "measurement_scope"] {
        out.push_str("recorded ");
        out.push_str(source);
        out.push_str(": ");
        out.push_str(&escape_text(&recorded_value(&rep.env.evidence, source)));
        out.push('\n');
    }
    out.push_str("devices (");
    out.push_str(&rep.devices.len().to_string());
    out.push_str("):\n");
    for d in &rep.devices {
        out.push_str("  ");
        out.push_str(&escape_text(&d.device_id));
        out.push(' ');
        out.push_str(&escape_text(&d.name));
        out.push_str(" driver=");
        if d.has_driver {
            out.push_str(&escape_text(&d.driver));
        } else {
            out.push_str("none");
        }
        out.push_str(" identity=");
        out.push_str(&escape_text(&d.identity_status));
        out.push('\n');
    }
    out.push_str("capabilities:\n");
    for c in &rep.caps {
        out.push_str("  ");
        out.push_str(&escape_text(&c.name));
        out.push_str(": ");
        out.push_str(&escape_text(&c.status));
        if c.has_grade {
            out.push_str(" [");
            out.push_str(&escape_text(&c.grade));
            out.push(']');
        }
        out.push_str(" - ");
        out.push_str(&escape_text(&c.reason));
        out.push('\n');
    }
    out.push_str("quality:\n");
    out.push_str(&channel_block("detail", &rep.q_detail));
    out.push_str(&channel_block("aggregate", &rep.q_aggregate));
    out.push_str(&channel_block("correlation", &rep.q_correlation));
    out.push_str(&channel_block("baseline", &rep.q_baseline));
    out.push_str(&channel_block("terminal", &rep.q_terminal));
    out.push_str(&exposure_text(rep));
    out.push_str(&policy_text(rep));
    let shown_count = rep.metrics.iter().filter(|m| shown(m, &filt)).count();
    out.push_str("metrics (");
    out.push_str(&shown_count.to_string());
    out.push_str("):\n");
    for m in &rep.metrics {
        if !shown(m, &filt) {
            continue;
        }
        out.push_str("  ");
        out.push_str(&escape_text(&m.name));
        out.push_str(&dims_text(
            m.has_device_id,
            &m.device_id,
            m.has_pool_id,
            &m.pool_id,
        ));
        out.push_str(" = ");
        if m.has_value {
            out.push_str(if m.at_least { "at least " } else { "" });
            out.push_str(&format_u64(m.value));
        } else {
            out.push_str("unavailable");
        }
        out.push(' ');
        out.push_str(&escape_text(&m.unit));
        out.push_str(" [");
        out.push_str(&escape_text(&m.measurement));
        out.push_str(", ");
        out.push_str(&escape_text(&m.coverage));
        out.push_str(", ");
        out.push_str(&escape_text(&m.confidence));
        if m.has_aggregation {
            out.push_str(", ");
            out.push_str(&escape_text(&m.aggregation));
        }
        out.push_str("]\n    scope: ");
        out.push_str(&escape_text(&m.scope));
        out.push_str("\n    notes: ");
        out.push_str(&escape_text(&m.notes));
        out.push('\n');
    }
    if rep.findings.is_empty() {
        out.push_str("findings: none\n");
    } else {
        out.push_str("findings (");
        out.push_str(&rep.findings.len().to_string());
        out.push_str("):\n");
        for finding in &rep.findings {
            out.push_str("  [");
            out.push_str(&escape_text(&finding.severity));
            out.push_str("] ");
            out.push_str(&escape_text(&finding.code));
            out.push_str(": ");
            out.push_str(&escape_text(&finding.explanation));
            out.push_str("\n    scope: ");
            out.push_str(&escape_text(&finding.scope));
            out.push_str("\n    limitations: ");
            out.push_str(&escape_text(&finding.limitations));
            out.push_str("\n    refs: ");
            for (ri, reference) in finding.evidence_refs.iter().enumerate() {
                if ri > 0 {
                    out.push_str(", ");
                }
                out.push_str(&escape_text(reference));
            }
            out.push('\n');
        }
    }
    out.push_str("limitations (");
    out.push_str(&rep.limitations.len().to_string());
    out.push_str("):\n");
    for limitation in &rep.limitations {
        out.push_str("  - ");
        out.push_str(&escape_text(limitation));
        out.push('\n');
    }
    out
}

/// A journal time or opening delay past this is remarked on.
const JOURNAL_SHORT_NS: u64 = 100_000_000;

/// How long the journal itself was open, or why that is unknown.
///
/// An open checkpoint counts up to the end of what it recorded.
pub(super) fn journal_open_time(
    window_start_ns: u64,
    window_end_ns: u64,
    open: &JournalOpen,
) -> Result<String, String> {
    let Some(start) = open.start_ns else {
        return Err(format!("unavailable: {}", open.reason));
    };
    let end = open
        .end_ns
        .or_else(|| (open.reason == "admission_open").then_some(window_end_ns));
    if start < window_start_ns || start > window_end_ns || end.is_some_and(|end| end < start) {
        return Err("unavailable: invalid recorded times".to_string());
    }
    let delay = start - window_start_ns;
    let Some(end) = end else {
        let mut why = format!("unavailable: {}", open.reason);
        if delay > JOURNAL_SHORT_NS {
            why += &format!("; opened {} after the start", human_seconds(delay));
        }
        return Err(why);
    };
    let recording = window_end_ns - window_start_ns;
    let length = end - start;
    let mut out = human_seconds(length);
    if recording.saturating_sub(length) > JOURNAL_SHORT_NS {
        let recording = human_seconds(recording);
        out += &if delay > JOURNAL_SHORT_NS {
            format!(
                " (journal opened {} after the start of the {recording} recording)",
                human_seconds(delay)
            )
        } else {
            format!(" (of the {recording} recording)")
        };
    }
    Ok(out)
}

/// Journal summary headlines: requests counted plus the scope proof.
///
/// The scope line always states what the numbers do and do not prove:
/// counted requests never prove state changed or bytes were shared.
pub fn journal_summary_lines(rep: &Report, summary: &JournalSummary) -> Vec<String> {
    let mut lines = Vec::from_iter(stopped_line(rep));
    if rep.window_end_ns < rep.window_start_ns {
        lines.push(format!(
            "summary: conversion journal {} requests ({} successes, {} failures), {} unmatched exits (window unavailable: invalid recorded window)",
            format_u64(summary.requests),
            format_u64(summary.successes),
            format_u64(summary.failures),
            format_u64(summary.unmatched_exits),
        ));
    } else {
        let open = match journal_open_time(rep.window_start_ns, rep.window_end_ns, &summary.open) {
            Ok(time) => format!("in {time}"),
            Err(why) => format!("(journal open time {why})"),
        };
        lines.push(format!(
            "summary: conversion journal {} requests ({} successes, {} failures), {} unmatched exits {}",
            format_u64(summary.requests),
            format_u64(summary.successes),
            format_u64(summary.failures),
            format_u64(summary.unmatched_exits),
            escape_text(&open)
        ));
    }
    lines.push(
        "summary scope: proves conversion requests were counted; does not prove conversions took effect, state changed, or bytes were shared"
            .to_string(),
    );
    lines
}

/// The nonzero journal loss counters as `name=count`, or empty.
pub(super) fn journal_losses_text(summary: &JournalSummary) -> String {
    let rows: Vec<String> = summary
        .losses
        .iter()
        .map(|(name, count)| format!("{name}={}", format_u64(*count)))
        .collect();
    rows.join(", ")
}

fn journal_censored_text(summary: &JournalSummary) -> String {
    match summary.censored {
        Some(n) => format_u64(n),
        None => format!("unavailable ({})", escape_text(&summary.censored_reason)),
    }
}

fn journal_bytes_text(summary: &JournalSummary) -> String {
    match summary.requested_bytes {
        Some(n) => human_bytes(n),
        None => format!(
            "unavailable ({})",
            escape_text(&summary.requested_bytes_reason)
        ),
    }
}

/// Render one conversion-journal report as plain text.
///
/// Same shell as [`render_text`] (headlines, provenance, quality echo,
/// findings, limitations) with the journal measurement block and the
/// synthetic region observation in place of ordinary metric rows. The
/// device filter names nothing journal-scoped, so it narrows no rows.
pub fn render_journal_text(
    rep: &Report,
    summary: &JournalSummary,
    regions: &JournalRegions,
    device_filter: &str,
) -> String {
    let _ = device_filter;
    let mut out = String::new();
    for line in journal_summary_lines(rep, summary) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&verdict_line(rep));
    out.push('\n');
    out.push_str(&integrity_line(rep));
    out.push('\n');
    out.push_str("memveil report ");
    out.push_str(&escape_text(&rep.session_id));
    if rep.synthetic {
        out.push_str(" (synthetic, engine ");
    } else {
        out.push_str(" (live, engine ");
    }
    out.push_str(&escape_text(&rep.engine_version));
    out.push_str(")\n");
    out.push_str("window: [");
    out.push_str(&format_u64(rep.window_start_ns));
    out.push(',');
    out.push_str(&format_u64(rep.window_end_ns));
    out.push_str(")\n");
    out.push_str("duration: ");
    out.push_str(&measured_duration(rep));
    out.push('\n');
    out.push_str("environment: mode=");
    out.push_str(&escape_text(&rep.env.mode));
    out.push_str(" detection=");
    out.push_str(&escape_text(&rep.env.detection));
    out.push_str(" attestation=");
    out.push_str(&attestation_text(&rep.env.attestation));
    if rep.env.has_asserted_mode {
        out.push_str(" asserted=");
        out.push_str(&escape_text(&rep.env.asserted_mode));
    }
    out.push_str(&escape_text(&hypervisor_isolation(&rep.env.evidence)));
    out.push_str(" evidence=");
    out.push_str(&rep.env.evidence.len().to_string());
    out.push('\n');
    for source in ["kernel.release", "profile.decision", "measurement_scope"] {
        out.push_str("recorded ");
        out.push_str(source);
        out.push_str(": ");
        out.push_str(&escape_text(&recorded_value(&rep.env.evidence, source)));
        out.push('\n');
    }
    out.push_str("devices (");
    out.push_str(&rep.devices.len().to_string());
    out.push_str("):\n");
    for d in &rep.devices {
        out.push_str("  ");
        out.push_str(&escape_text(&d.device_id));
        out.push(' ');
        out.push_str(&escape_text(&d.name));
        out.push_str(" driver=");
        if d.has_driver {
            out.push_str(&escape_text(&d.driver));
        } else {
            out.push_str("none");
        }
        out.push_str(" identity=");
        out.push_str(&escape_text(&d.identity_status));
        out.push('\n');
    }
    out.push_str("capabilities:\n");
    for c in &rep.caps {
        out.push_str("  ");
        out.push_str(&escape_text(&c.name));
        out.push_str(": ");
        out.push_str(&escape_text(&c.status));
        if c.has_grade {
            out.push_str(" [");
            out.push_str(&escape_text(&c.grade));
            out.push(']');
        }
        out.push_str(" - ");
        out.push_str(&escape_text(&c.reason));
        out.push('\n');
    }
    out.push_str("quality:\n");
    out.push_str(&channel_block("detail", &rep.q_detail));
    out.push_str(&channel_block("aggregate", &rep.q_aggregate));
    out.push_str(&channel_block("correlation", &rep.q_correlation));
    out.push_str(&channel_block("baseline", &rep.q_baseline));
    out.push_str(&channel_block("terminal", &rep.q_terminal));
    out.push_str("journal:\n");
    out.push_str("  requests: ");
    out.push_str(&format_u64(summary.requests));
    out.push_str("\n  successes: ");
    out.push_str(&format_u64(summary.successes));
    out.push_str("\n  failures: ");
    out.push_str(&format_u64(summary.failures));
    out.push_str("\n  unmatched exits: ");
    out.push_str(&format_u64(summary.unmatched_exits));
    out.push_str("\n  censored: ");
    out.push_str(&journal_censored_text(summary));
    if !summary.losses.is_empty() {
        out.push_str("\n  loss counters: ");
        out.push_str(&journal_losses_text(summary));
    }
    out.push_str("\n  requested bytes: ");
    out.push_str(&journal_bytes_text(summary));
    out.push_str("\n  shared bytes: unavailable (");
    out.push_str(JOURNAL_STATE_REASON);
    out.push_str(")\n  unreverted ranges: unavailable (");
    out.push_str(JOURNAL_STATE_REASON);
    out.push_str(")\n");
    out.push_str("regions:\n");
    out.push_str("  established: 0 (request-only source; no region identity)\n");
    out.push_str("  observed results: ");
    out.push_str(&format_u64(regions.observed_results));
    out.push_str(" (request-only; no lifetime netting)\n");
    if rep.findings.is_empty() {
        out.push_str("findings: none\n");
    } else {
        out.push_str("findings (");
        out.push_str(&rep.findings.len().to_string());
        out.push_str("):\n");
        for finding in &rep.findings {
            out.push_str("  [");
            out.push_str(&escape_text(&finding.severity));
            out.push_str("] ");
            out.push_str(&escape_text(&finding.code));
            out.push_str(": ");
            out.push_str(&escape_text(&finding.explanation));
            out.push_str("\n    scope: ");
            out.push_str(&escape_text(&finding.scope));
            out.push_str("\n    limitations: ");
            out.push_str(&escape_text(&finding.limitations));
            out.push_str("\n    refs: ");
            for (ri, reference) in finding.evidence_refs.iter().enumerate() {
                if ri > 0 {
                    out.push_str(", ");
                }
                out.push_str(&escape_text(reference));
            }
            out.push('\n');
        }
    }
    out.push_str("limitations (");
    out.push_str(&rep.limitations.len().to_string());
    out.push_str("):\n");
    for limitation in &rep.limitations {
        out.push_str("  - ");
        out.push_str(&escape_text(limitation));
        out.push('\n');
    }
    out
}

/// Render the per-refresh journal summary: verdict plus headlines.
pub fn render_journal_compact(rep: &Report, summary: &JournalSummary) -> String {
    let mut out = String::new();
    if let Some(line) = stopped_line(rep) {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&verdict_line(rep));
    out.push('\n');
    out.push_str(&integrity_line(rep));
    out.push('\n');
    out.push_str("conversions: ");
    out.push_str(&format_u64(summary.requests));
    out.push_str(" requests (");
    out.push_str(&format_u64(summary.successes));
    out.push_str(" successes, ");
    out.push_str(&format_u64(summary.failures));
    out.push_str(" failures), ");
    out.push_str(&format_u64(summary.unmatched_exits));
    out.push_str(" unmatched exits, requested bytes ");
    match summary.requested_bytes {
        Some(n) => out.push_str(&format_u64(n)),
        None => out.push_str("unavailable"),
    }
    out.push('\n');
    if !summary.losses.is_empty() {
        out.push_str("loss counters: ");
        out.push_str(&journal_losses_text(summary));
        out.push('\n');
    }
    out.push_str("detail: ");
    out.push_str(&rep.q_detail.status);
    if rep.q_detail.has_loss_count {
        out.push_str(", loss ");
        out.push_str(&format_u64(rep.q_detail.loss_count));
    } else {
        out.push_str(", loss unknown");
    }
    out.push('\n');
    out.push_str("terminal: ");
    out.push_str(&rep.q_terminal.status);
    out.push('\n');
    if rep.findings.is_empty() {
        out.push_str("findings: none\n");
    } else {
        out.push_str("findings: ");
        out.push_str(&rep.findings.len().to_string());
        out.push_str(": ");
        for (i, finding) in rep.findings.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&finding.code);
            out.push('(');
            out.push_str(&finding.severity);
            out.push(')');
        }
        out.push('\n');
    }
    out
}

pub fn integrity_line(rep: &Report) -> String {
    if rep.integrity_context != "capture" {
        return format!(
            "integrity: unverified {}; finalized file verification pending; completeness withheld",
            rep.integrity_context
        );
    }
    let mut out = String::from("integrity: ");
    out.push_str(&rep.integrity_status);
    out.push_str(" (verified bytes=");
    out.push_str(&format_u64(rep.verified_bytes));
    out.push_str(", events=");
    out.push_str(&format_u64(rep.verified_events));
    out.push(')');
    if rep.integrity_status == "checkpoint_prefix" {
        out.push_str("; unverified suffix bytes=");
        out.push_str(&format_u64(rep.unverified_bytes));
        out.push_str(
            "; verified prefix only; measurement window remains open; no authenticity claim",
        );
    } else if rep.integrity_status == "verified" {
        out.push_str("; literal capture bytes match SHA-256; no authenticity claim");
    } else {
        out.push_str("; arithmetic is unverified; completeness withheld");
    }
    if !rep.commitment_status.is_empty() {
        out.push_str("; commitment=");
        out.push_str(&rep.commitment_status);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{analyze_fixture, golden};
    use super::*;
    use crate::model::exposure::ExposureObject;
    use crate::model::metric::Metric;
    use crate::model::report::ReportCap;
    use crate::model::session::{DeviceEntry, SessionExposure};

    #[test]
    fn escape_text_neutralizes_controls() {
        let fffd = "\u{fffd}";
        let input = "a\n\t\r\u{1b}b\u{1}c\u{7f}d\u{e9}e";
        let want = format!("a\\n\\t\\r{fffd}b{fffd}c{fffd}d\u{e9}e");
        assert_eq!(escape_text(input), want);
    }

    #[test]
    fn escape_text_clean_passthrough() {
        assert_eq!(escape_text("plain-1.5 ok"), "plain-1.5 ok");
        assert_eq!(escape_text("café ☺"), "café ☺");
        assert_eq!(escape_text("<b>x</b>"), "<b>x</b>");
    }

    #[test]
    fn unknown_operation_sizes_are_counted_and_named() {
        use crate::model::exposure::ExposureFact;

        let mut fact = ExposureFact::example("e-1", "dma-virtio-paths", 1);
        fact.kind = "dma-operation".to_string();
        fact.direction = "map-to-device-unknown".to_string();
        fact.length_bytes = None;
        fact.length_bytes_reason = "scatter-list-too-long".to_string();
        let rep = Report {
            has_exposure: true,
            exposure_facts: vec![fact],
            ..Report::default()
        };
        let out = render_text(&rep, "");
        assert!(
            out.contains("size=unknown (scatter-list-too-long)"),
            "{out}"
        );
        assert!(
            out.contains("1 retained operation of unknown size (scatter list not read whole)"),
            "{out}"
        );
    }

    #[test]
    fn ordinary_summary_uses_typed_counts_not_wire_slots() {
        use crate::model::exposure::ExposureFact;

        fn fact(source: &str, kind: &str, direction: &str) -> ExposureFact {
            ExposureFact {
                kind: kind.to_string(),
                direction: direction.to_string(),
                length_bytes: Some(4096),
                offset: 42424242,
                ..ExposureFact::example("e-1", source, 1)
            }
        }
        let dma = "dma-virtio-paths";
        let buffer = "heap-dmabuf-objects";
        let rep = Report {
            has_exposure: true,
            exposure_facts_withheld: 1,
            exposure_facts: vec![
                fact(dma, "dma-operation", "map-to-device-bounced"),
                fact(dma, "dma-operation", "alloc-none-direct"),
                ExposureFact {
                    native_result: Some(-1),
                    ..fact(dma, "dma-operation", "map-from-device-unknown")
                },
                fact(dma, "dma-operation", "free-none-unknown"),
                ExposureFact {
                    length_bytes: Some(17),
                    ..fact(dma, "queue-use-window", "uses-unknown")
                },
                fact(dma, "queue-transition", "create"),
                fact(buffer, "buffer-transition", "alloc-confirmed"),
                fact(buffer, "buffer-transition", "unknown-unjoined-fd"),
                fact(buffer, "buffer-transition", "use-observed"),
                fact(buffer, "buffer-transition", "released"),
                fact(buffer, "buffer-edge-transition", "edge-mapped"),
                // A wrong source cannot add to the DMA-BUF result.
                fact(dma, "buffer-transition", "alloc-confirmed"),
            ],
            exposure: SessionExposure {
                objects: vec![
                    ExposureObject {
                        object_class: "queue".to_string(),
                        origin_source: dma.to_string(),
                        ..ExposureObject::example()
                    },
                    ExposureObject {
                        object_class: "queue".to_string(),
                        origin_source: dma.to_string(),
                        ..ExposureObject::example()
                    },
                    ExposureObject {
                        origin_source: buffer.to_string(),
                        state: "released".to_string(),
                        ..ExposureObject::example()
                    },
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        for out in [
            render_text(&rep, ""),
            super::super::markdown::render_markdown(&rep, ""),
            render_compact(&rep),
        ] {
            assert!(
                out.contains(
                    "DMA paths, only the 12 observations that this report keeps: 3 retained map/alloc results (2 successful, 1 failed, 0 unknown), 1 unmap/free observation"
                ),
                "{out}"
            );
            assert!(out.contains("1 linked bounce, 1 no matched bounce with coverage, 1 unknown"));
            assert!(out.contains(
                "virtio queues: 2 retained generations, 1 use window, 17 observed use-hook calls"
            ));
            assert!(out.contains(
                "DMA-BUF: 1 retained generation (0 pre-existing, 0 live, 1 released, 0 unknown)"
            ));
            assert!(out.contains("1 confirmed allocation, 1 unresolved FD association, 1 successful mmap, 1 importer map, 1 final release"));
            assert!(out.contains("additional exposure facts withheld"));
            assert!(
                !out.contains("42424242"),
                "wire offset must not be surfaced by a summary"
            );
        }
    }

    #[test]
    fn join_diagnostics_label_unique_bounded_annotations_on_a_verified_capture() {
        use crate::capture::buffer_ledger::ALLOCATION_JOIN_EVIDENCE;
        use crate::model::session::EvidenceItem;

        let mut rep = Report {
            integrity_context: "capture".into(),
            integrity_status: "verified".into(),
            commitment_status: "verified".into(),
            ..Default::default()
        };
        let row = EvidenceItem {
            item_type: "provenance".into(),
            source: ALLOCATION_JOIN_EVIDENCE.into(),
            interpretation: "v1;confirmed=1;no_fd=1;competing_fd=0;no_export=0;competing_export=0;competing_reverse=1;reverse_unproved=0;work_limit=1;transport_unproved=0".into(),
        };
        assert_eq!(dma_buf_allocation_join_line(&rep), None);
        rep.env.evidence.push(row.clone());
        assert_eq!(
            dma_buf_allocation_join_line(&rep).as_deref(),
            Some(
                "DMA-BUF allocation joins (collector annotation, not commitment-bound): 1/4 retained successful ioctl rows confirmed; withheld: no eligible FD install: 1, competing reverse links: 1, join work limit reached: 1"
            )
        );
        rep.commitment_status = "unverified".into();
        assert_eq!(dma_buf_allocation_join_line(&rep), None);
        rep.commitment_status = "verified".into();
        rep.env.evidence.push(row);
        assert_eq!(dma_buf_allocation_join_line(&rep), None);
        rep.env.evidence.pop();
        for bad in ["+1", "00001", "65536", "999999", "fd-12345"] {
            rep.env.evidence[0].interpretation = rep.env.evidence[0].interpretation.replacen(
                "no_fd=1;",
                &format!("no_fd={bad};"),
                1,
            );
            assert_eq!(dma_buf_allocation_join_line(&rep), None);
            rep.env.evidence[0].interpretation = rep.env.evidence[0].interpretation.replacen(
                &format!("no_fd={bad};"),
                "no_fd=1;",
                1,
            );
        }
    }

    #[test]
    fn join_diagnostics_does_not_assert_loss_when_transport_is_unproved() {
        use crate::capture::buffer_ledger::ALLOCATION_JOIN_EVIDENCE;
        use crate::model::session::EvidenceItem;

        let mut rep = Report {
            integrity_context: "capture".into(),
            integrity_status: "verified".into(),
            commitment_status: "verified".into(),
            ..Default::default()
        };
        rep.env.evidence.push(EvidenceItem {
            item_type: "provenance".into(),
            source: ALLOCATION_JOIN_EVIDENCE.into(),
            interpretation: "v1;confirmed=0;no_fd=0;competing_fd=0;no_export=0;competing_export=0;competing_reverse=0;reverse_unproved=0;work_limit=0;transport_unproved=1".into(),
        });
        assert_eq!(
            dma_buf_allocation_join_line(&rep).as_deref(),
            Some(
                "DMA-BUF allocation joins (collector annotation, not commitment-bound): 0/1 retained successful ioctl rows confirmed; withheld: transport integrity unproved: 1"
            )
        );
    }

    #[test]
    fn page_coherent_summary_explicitly_withholds_unselected_queue_and_sg_coverage() {
        use crate::model::exposure::CoverageSource;
        let source = crate::capture::dma::DMA_SOURCE_ID;
        let rep = Report {
            exposure: SessionExposure {
                sources: vec![CoverageSource {
                    source_id: source.into(),
                    profile_id: crate::capture::dma::DMA_PAGE_PROFILE.into(),
                    ..CoverageSource::example()
                }],
                ..Default::default()
            },
            exposure_facts: vec![ExposureFact {
                kind: "dma-operation".into(),
                direction: "map-to-device-unknown".into(),
                ..ExposureFact::example("page-map", source, 1)
            }],
            ..Default::default()
        };
        let out = ordinary_observation_lines(&rep).join("\n");
        assert!(
            out.contains("scatter-gather and virtio queue coverage unavailable (not selected)"),
            "{out}"
        );
        assert!(
            out.contains("DMA page/coherent: 1 retained map/alloc result (1 successful"),
            "{out}"
        );
        assert!(!out.contains("virtio queues:"), "{out}");
        assert!(!out.contains("matched bounce"), "{out}");
        assert!(out.contains("SWIOTLB association not observed"), "{out}");
    }

    #[test]
    fn buffer_reference_summary_counts_typed_hooks_only() {
        let source = "heap-dmabuf-objects";
        let fact = |direction: &str| ExposureFact {
            kind: "buffer-transition".into(),
            direction: direction.into(),
            semantics: "result".into(),
            ..ExposureFact::example("bfb-7-1234567-77", source, 1)
        };
        let report = Report {
            exposure_facts: vec![
                fact("ref-get-observed"),
                fact("ref-put-observed"),
                fact("ref-put-observed"),
                fact("unknown-unlinked-put"),
                ExposureFact {
                    source_id: "dma-virtio-paths".into(),
                    ..fact("ref-get-observed")
                },
                ExposureFact {
                    native_result: Some(-1),
                    ..fact("ref-put-observed")
                },
            ],
            ..Default::default()
        };
        let out = ordinary_observation_lines(&report).join("\n");
        assert!(out.contains("1 retained get, 2 retained puts"), "{out}");
        assert!(out.contains("not holder counts"), "{out}");
        assert!(out.contains("inventory can contribute puts"), "{out}");
        assert!(!out.contains("1234567"), "{out}");
    }

    #[test]
    fn ordinary_summary_never_calls_unavailable_or_overflow_zero() {
        use crate::model::exposure::{CoverageSource, ExposureFact};
        let source = "dma-virtio-paths";
        let unavailable = Report {
            has_exposure: true,
            exposure: SessionExposure {
                sources: vec![CoverageSource {
                    source_id: source.to_string(),
                    capability: "dma-paths".to_string(),
                    status: "unavailable".to_string(),
                    ..CoverageSource::example()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let out = render_text(&unavailable, "");
        assert!(
            out.contains("DMA paths: no outer results retained"),
            "{out}"
        );
        assert!(out.contains("virtio queues: no generations or use windows retained"));
        assert!(!out.contains("0 observed use-hook calls"));
        let use_fact = ExposureFact {
            kind: "queue-use-window".to_string(),
            direction: "uses-unknown".to_string(),
            length_bytes: Some(u64::MAX),
            ..ExposureFact::example("e-2", source, 1)
        };
        let overflow = Report {
            exposure_facts: vec![use_fact.clone(), use_fact],
            ..Report::default()
        };
        assert!(
            render_compact(&overflow).contains("unknown observed use-hook calls (count overflow)")
        );
    }

    #[test]
    fn buffers_events_only_marks_inventory_unavailable() {
        use crate::model::exposure::CoverageSource;
        let mut rep = Report {
            exposure: SessionExposure {
                sources: vec![CoverageSource {
                    source_id: "heap-dmabuf-objects".to_string(),
                    capability: "shared-buffers".to_string(),
                    profile_id: crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE.to_string(),
                    ..CoverageSource::example()
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let limitation = "DMA-BUF scope: events only; baseline inventory and scan-dependent conclusions unavailable";
        assert!(render_text(&rep, "").contains(limitation));
        assert!(super::super::markdown::render_markdown(&rep, "").contains(limitation));
        assert!(render_compact(&rep).contains(limitation));
        rep.exposure.sources[0].profile_id = "linux-7.0.14-x86-buffers-ordinary".to_string();
        assert!(!render_text(&rep, "").contains(limitation));
    }

    fn queue_scope_object(token: &str, generation: u64) -> ExposureObject {
        ExposureObject {
            object_token: token.to_string(),
            generation,
            object_class: "queue".to_string(),
            origin_source: "dma-virtio-paths".to_string(),
            ..ExposureObject::example()
        }
    }

    fn queue_scope_use(
        token: &str,
        generation: u64,
        calls: u64,
    ) -> crate::model::exposure::ExposureFact {
        use crate::model::exposure::ExposureFact;
        let mut fact = ExposureFact::example("fixture-use", "dma-virtio-paths", 1);
        fact.kind = "queue-use-window".to_string();
        fact.direction = "uses-unknown".to_string();
        fact.semantics = "state".to_string();
        fact.object_token.value = Some(token.to_string());
        fact.generation = generation;
        fact.length_bytes = Some(calls);
        fact.offset = 69729341;
        fact
    }

    #[test]
    fn virtio_scope_detail_distinguishes_two_queues_and_reuse() {
        let objects = vec![
            queue_scope_object("sensitive-a", 1),
            queue_scope_object("sensitive-b", 1),
            queue_scope_object("sensitive-a", 2),
        ];
        let mut uncertain = queue_scope_use("sensitive-a", 2, 29);
        uncertain.quality[2].status = "partial".to_string();
        uncertain.quality[2].loss = None;
        let mut unrelated = queue_scope_use("sensitive-b", 1, 108);
        unrelated.source_id = "heap-dmabuf-objects".to_string();
        let rep = Report {
            exposure: SessionExposure {
                objects,
                ..Default::default()
            },
            exposure_facts: vec![
                queue_scope_use("sensitive-a", 1, 3),
                queue_scope_use("sensitive-b", 1, 11),
                uncertain,
                unrelated,
            ],
            exposure_facts_withheld: 1,
            ..Default::default()
        };
        for result in [
            render_text(&rep, ""),
            super::super::markdown::render_markdown(&rep, ""),
            render_compact(&rep),
        ] {
            let scoped = result
                .lines()
                .filter(|line| line.contains("virtio queue scope"))
                .collect::<Vec<_>>()
                .join("\n");
            for want in [
                "scope 1 generation 1 (capture-local): 1 retained use window, 3 observed use-hook calls",
                "scope 2 generation 1 (capture-local): 1 retained use window, 11 observed use-hook calls",
                "scope 1 generation 2 (capture-local): no retained use window",
                "1 retained use window not represented in scope detail",
            ] {
                assert!(scoped.contains(want), "missing {want:?}: {scoped:?}");
            }
            assert!(result.contains("3 use windows, 43 observed use-hook calls"));
            assert!(result.contains("additional exposure facts withheld"));
            assert!(!scoped.contains("sensitive-"));
            assert!(!scoped.contains("69729341"));
            assert!(!scoped.contains("idle"));
        }
    }

    #[test]
    fn virtio_scope_detail_caps_rows_and_keeps_overflow_unknown() {
        let objects = (1..=5)
            .map(|n| queue_scope_object(&format!("synthetic-{n}"), 1))
            .collect();
        let rep = Report {
            exposure: SessionExposure {
                objects,
                ..Default::default()
            },
            exposure_facts: vec![
                queue_scope_use("synthetic-1", 1, u64::MAX),
                queue_scope_use("synthetic-1", 1, 1),
                queue_scope_use("synthetic-5", 1, 4),
            ],
            ..Default::default()
        };
        let observed = render_compact(&rep);
        assert!(observed.contains("scope 1 generation 1 (capture-local): 2 retained use windows, unknown observed use-hook calls (count overflow)"));
        assert!(!observed.contains("scope 5 generation 1"));
        assert!(observed.contains("1 additional retained generation row not shown"));
        assert!(observed.contains("1 retained use window not represented in scope detail"));
    }

    #[test]
    fn virtio_scope_detail_distinguishes_missing_complete_and_partial_source_coverage() {
        use crate::model::exposure::{CoverageSource, example_quality};

        let mut rep = Report {
            exposure: SessionExposure {
                objects: vec![queue_scope_object("test-queue", 1)],
                ..Default::default()
            },
            exposure_facts: vec![queue_scope_use("test-queue", 1, 3)],
            ..Default::default()
        };
        let row = |report: &Report| {
            let line = ordinary_observation_lines(report)
                .into_iter()
                .find(|line| line.starts_with("virtio queue scope 1 generation 1"))
                .expect("exact retained queue observation");
            assert!(
                line.contains("1 retained use window, 3 observed use-hook calls"),
                "{line}"
            );
            line
        };

        // A prefix or foreign report can retain a join without a source
        // coverage row: the observation is useful, not complete evidence.
        assert!(row(&rep).contains("scope completeness unproven"));
        rep.exposure.sources.push(CoverageSource {
            source_id: "dma-virtio-paths".to_string(),
            capability: "dma-paths".to_string(),
            status: "available".to_string(),
            reason: "none".to_string(),
            quality: example_quality(),
            ..CoverageSource::example()
        });
        assert!(!row(&rep).contains("scope completeness unproven"));
        rep.exposure.sources[0].quality[2].status = "partial".to_string();
        rep.exposure.sources[0].quality[2].loss = None;
        assert!(row(&rep).contains("scope completeness unproven"));
    }

    #[test]
    fn typed_tdx_request_is_shown_without_inventing_legacy_direction() {
        use crate::model::exposure::ExposureFact;
        let tdx = "tdx-conversions";
        let cases = [
            ("typed-share", tdx, "share"),
            ("typed-restore", tdx, "restore"),
            ("legacy-transport", tdx, "guest-to-host"),
            ("legacy-result", tdx, "host-to-guest"),
            ("unrelated-source", "ghcb-exceptions", "share"),
            ("unrelated-kind", tdx, "share"),
        ];
        let facts = cases.map(|(id, source, direction)| ExposureFact {
            direction: direction.to_string(),
            kind: match id {
                "typed-restore" | "legacy-result" => "conversion-result",
                "unrelated-kind" => "interface-use",
                _ => "conversion-request",
            }
            .to_string(),
            semantics: if id == "typed-restore" || id == "legacy-result" {
                "result"
            } else {
                "request"
            }
            .to_string(),
            length_bytes: Some(987_654_321),
            ..ExposureFact::example(id, source, 1)
        });
        let rep = Report {
            exposure_facts: facts.to_vec(),
            ..Default::default()
        };
        for out in [
            render_text(&rep, ""),
            super::super::markdown::render_markdown(&rep, ""),
        ] {
            for (id, _, direction) in cases {
                let line = out
                    .lines()
                    .find(|line| line.contains(id))
                    .expect("rendered fact");
                if id.starts_with("typed-") {
                    assert!(line.contains(&format!("requested={direction}")), "{line}");
                } else {
                    assert!(!line.contains("requested="), "{line}");
                }
                assert!(
                    !line.contains("987654321"),
                    "not reporting a resulting range: {line}"
                );
            }
        }
    }

    #[test]
    fn golden_text_attempts() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-attempts.txt")
        );
    }

    fn mapping_span_case() -> Report {
        use crate::model::exposure::{BaselineSample, CoverageSource};
        let mut rep = Report {
            synthetic: true,
            has_exposure: true,
            integrity_status: "verified".into(),
            commitment_status: "verified".into(),
            window_start_ns: 100,
            window_end_ns: 1_000,
            ..Default::default()
        };
        rep.exposure.sources.push(CoverageSource {
            source_id: "mapping-inventory-scan".into(),
            capability: "mapping-inventory".into(),
            subject_id: "guest-kernel-memory-management".into(),
            phase: "observed".into(),
            status: "partial".into(),
            reason: "no-safe-source".into(),
            window_start_ns: 950,
            // Encloses a fact at the end but not part of the read interval.
            window_end_ns: 986,
            ..CoverageSource::example()
        });
        rep.exposure.samples.push(BaselineSample {
            sample_id: "mapping-sweep-count".into(),
            source_id: "mapping-inventory-scan".into(),
            start_time: 950,
            end_time: 985,
            scope: "guest-view".into(),
            counts: vec![("dax-devices".into(), 0)],
            units: "count".into(),
            atomicity: "interval".into(),
            ..BaselineSample::example()
        });
        rep
    }

    #[test]
    fn mapping_read_span_is_the_literal_sample_not_the_widened_coverage_interval() {
        let rep = mapping_span_case();
        let view = render_text(&rep, "");
        assert!(view.contains("mapping inventory sweep: +850 to +885 ns from capture start (35 ns read span; snapshot only)"), "{view}");
        assert!(!view.contains("+886 ns"), "{view}");
    }

    #[test]
    fn mapping_read_span_omits_unbound_legacy_and_unavailable_samples() {
        for case in [
            "legacy",
            "prefix",
            "source-missing",
            "source-ambiguous",
            "sample-ambiguous",
            "outside-source",
            "outside-capture",
            "reverse",
            "empty-counts",
            "unavailable",
        ] {
            let mut rep = mapping_span_case();
            match case {
                "legacy" => rep.commitment_status = "absent".into(),
                "prefix" => rep.integrity_status = "checkpoint_prefix".into(),
                "source-missing" => rep.exposure.sources.clear(),
                "source-ambiguous" => rep.exposure.sources.push(rep.exposure.sources[0].clone()),
                "sample-ambiguous" => rep.exposure.samples.push(rep.exposure.samples[0].clone()),
                "outside-source" => rep.exposure.sources[0].window_end_ns = 980,
                "outside-capture" => rep.window_end_ns = 980,
                "reverse" => rep.exposure.samples[0].end_time = 930,
                "empty-counts" => rep.exposure.samples[0].counts.clear(),
                "unavailable" => rep.exposure.sources[0].status = "unavailable".into(),
                _ => unreachable!(),
            }
            let view = render_text(&rep, "");
            assert!(!view.contains("mapping inventory sweep:"), "{case}: {view}");
        }
    }

    #[test]
    fn golden_text_exposure() {
        let rep = analyze_fixture("tests/fixtures/reader/exposure-030");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-exposure.txt")
        );
    }

    #[test]
    fn golden_text_policy() {
        let mut rep = analyze_fixture("tests/fixtures/reader/exposure-030");
        super::super::attach_policy_results(&mut rep);
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-policy.txt")
        );
    }

    #[test]
    fn golden_text_directmap_reconcile() {
        let rep = analyze_fixture("tests/fixtures/reader/census-directmap-synthetic");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-directmap-reconcile.txt")
        );
    }

    #[test]
    fn render_text_exposure_object() {
        let rep = Report {
            has_exposure: true,
            exposure: SessionExposure {
                objects: vec![ExposureObject::example()],
                ..Default::default()
            },
            ..Default::default()
        };
        let out = render_text(&rep, "");
        assert!(out.contains("exposure objects (1):\n  tok-1 gen=1 buffer live shared\n"));
    }

    #[test]
    fn golden_text_mapping() {
        let rep = analyze_fixture("tests/fixtures/reader/mapping-030");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-mapping.txt")
        );
    }

    #[test]
    fn golden_text_escape() {
        let rep = analyze_fixture("tests/fixtures/reader/escape");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-escape.txt")
        );
    }

    #[test]
    fn golden_text_lifecycle_nested() {
        let rep = analyze_fixture("tests/fixtures/lifecycle/lifecycle-nested");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-lifecycle-nested.txt")
        );
    }

    #[test]
    fn golden_text_copy_before_failure() {
        let rep = analyze_fixture("tests/fixtures/lifecycle/copy-before-failure");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-copy-before-failure.txt")
        );
    }

    #[test]
    fn golden_text_pool_pressure() {
        let rep = analyze_fixture("tests/fixtures/pools/pressure");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-pool-pressure.txt")
        );
    }

    #[test]
    fn golden_text_region_union() {
        let rep = analyze_fixture("tests/fixtures/regions/region-union");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-region-union.txt")
        );
    }

    #[test]
    fn golden_text_gen_lineage() {
        let rep = analyze_fixture("tests/fixtures/regions/gen-lineage");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-gen-lineage.txt")
        );
    }

    #[test]
    fn golden_text_conversion_uncertain() {
        let rep = analyze_fixture("tests/fixtures/regions/conversion-uncertain");
        assert_eq!(
            render_text(&rep, ""),
            golden("tests/golden/report-conversion-uncertain.txt")
        );
    }

    fn capabilities_probe() -> Report {
        let mut rep = Report::default();
        rep.caps.push(ReportCap {
            name: "bounce_attempts".to_string(),
            status: "partial".to_string(),
            has_grade: true,
            grade: "candidate".to_string(),
            reason: "capture ok".to_string(),
        });
        rep.caps.push(ReportCap {
            name: "mapping_lifecycle".to_string(),
            status: "unavailable".to_string(),
            reason: "no source".to_string(),
            ..ReportCap::default()
        });
        rep
    }

    #[test]
    fn capabilities_matrix_text() {
        let text = render_text(&capabilities_probe(), "");
        assert!(text.contains(
            "capabilities:\n  bounce_attempts: partial [candidate] - capture ok\n  mapping_lifecycle: unavailable - no source\n"
        ));
    }

    #[test]
    fn verdict_line_shapes() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        assert_eq!(
            verdict_line(&rep),
            "verdict: partial_unknown_loss (loss not known, 3 delivered)"
        );
        let gap = analyze_fixture("tests/fixtures/reader/detail-gap");
        assert_eq!(
            verdict_line(&gap),
            "verdict: partial_unknown_loss (loss at least 50.00%, 2 delivered)"
        );
        let done = analyze_fixture("tests/fixtures/reader/complete-stop");
        assert_eq!(
            verdict_line(&done),
            "verdict: complete (loss 0.00%, 3 delivered)"
        );
        let unset = Report::default();
        assert_eq!(verdict_line(&unset), "verdict: unavailable (not computed)");
    }

    #[test]
    fn render_text_verdict_header() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        let doc = render_text(&rep, "");
        assert!(doc.starts_with(
            "summary: attempts 3, requested bytes 9 KiB (9216 bytes) in 3.00 s\nsummary devices: dev-1 (testdev0): attempts 3, requested bytes 9 KiB (9216 bytes)\nsummary pool: used unavailable of unavailable capacity\nsummary scope: proves bounce attempts were counted; does not prove bytes were copied or DMA succeeded\nverdict: partial_unknown_loss (loss not known, 3 delivered)\nintegrity: verified (verified bytes=1155, events=3); literal capture bytes match SHA-256; no authenticity claim; commitment=verified\nmemveil report "
        ));
    }

    #[test]
    fn render_compact_attempts() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        assert_eq!(
            render_compact(&rep),
            "verdict: partial_unknown_loss (loss not known, 3 delivered)\nintegrity: verified (verified bytes=1155, events=3); literal capture bytes match SHA-256; no authenticity claim; commitment=verified\nattempts: 3  requested bytes: 9216\ndetail: complete_for_scope, loss 0\nterminal: complete_for_scope\nfindings: none\n"
        );
    }

    #[test]
    fn exposure_only_reports_attempts_unknown() {
        // The attempt source never ran on an exposure-only
        // capture: no valued attempt rows, and the summary
        // claims no counting.
        let rep = analyze_fixture("tests/fixtures/reader/exposure-030-live-a");
        assert!(
            rep.metrics
                .iter()
                .filter(|m| m.name == "bounce_attempts" || m.name == "requested_bounce_bytes")
                .all(|m| !m.has_value),
            "unrun channels stay valueless"
        );
        let out = render_text(&rep, "");
        assert!(out.contains("summary scope: proves nothing (attempts uncounted)"));
        assert!(out.contains("bounce_attempts = unavailable"));
    }

    #[test]
    fn render_compact_exposure() {
        let rep = analyze_fixture("tests/fixtures/reader/exposure-030");
        assert_eq!(
            render_compact(&rep),
            "verdict: complete (loss 0.00%, 3 delivered)\nintegrity: verified (verified bytes=1155, events=3); literal capture bytes match SHA-256; no authenticity claim; commitment=verified\nattempts: 3  requested bytes: 9216\ndetail: complete_for_scope, loss 0\nterminal: complete_for_scope\nfindings: none\nexposure: sharing-census/census available, sample-1 1/7\n"
        );
    }

    #[test]
    fn render_compact_mapping() {
        let rep = analyze_fixture("tests/fixtures/reader/mapping-030");
        assert_eq!(
            render_compact(&rep),
            "verdict: complete (loss 0.00%, 1 delivered)\nintegrity: verified (verified bytes=2505, events=3); literal capture bytes match SHA-256; no authenticity claim; commitment=verified\nattempts: 1  requested bytes: 4096\ndetail: complete_for_scope, loss 0\nterminal: complete_for_scope\nfindings: none\nexposure: mapping-inventory-scan/mapping-inventory available, mapping-sweep-count 2/4, 2 facts\n"
        );
    }

    #[test]
    fn render_compact_direct_map() {
        // The compact exposure line carries direct-map rows
        // verbatim: sources stay distinct per row.
        use crate::capture::direct_map::{ClassCounts, TraversalOutcome};
        let outcome = TraversalOutcome {
            counts: ClassCounts {
                slots_4k: 10,
                leaves_2m: 2,
                leaves_1g: 0,
                unmapped: 5,
                enc_marked: 0,
            },
            visited_slots: 1039,
            range_slots: 1039,
            gaps: Vec::new(),
            wall_ms: 3,
            complete: true,
            start_ns: 100,
            end_ns: 3_000_100,
            places: Default::default(),
        };
        let coverage = crate::capture::direct_map::build_traversal_coverage(
            &outcome,
            "prof-1",
            "ordinary-linux",
            "direct-map-baseline",
        );
        let sample =
            crate::capture::direct_map::build_traversal_sample(&outcome, "direct-map-baseline");
        let rep = Report {
            has_exposure: true,
            exposure: SessionExposure {
                sources: vec![coverage],
                samples: vec![sample],
                ..Default::default()
            },
            ..Default::default()
        };
        let out = render_compact(&rep);
        assert!(
            out.contains(
                "exposure: direct-map-census/census available, direct-map-baseline 1039/1039\n"
            ),
            "{out}"
        );
    }

    #[test]
    fn render_text_direct_map_reconcile() {
        // The synthetic baseline/close pair reconciles through the
        // production report path: exact per-class deltas render
        // beside the samples. Fails while the renderer emits
        // samples only.
        let rep = analyze_fixture("tests/fixtures/reader/census-directmap-synthetic");
        let out = render_text(&rep, "");
        assert!(
            out.contains("exposure direct-map reconcile (5):\n"),
            "reconcile block renders: {out}"
        );
        assert!(
            out.contains("direct-enc-marked-slots: delta +0 [compatible]\n"),
            "enc delta renders exact: {out}"
        );
    }

    #[test]
    fn render_text_direct_map_reconcile_unknowns() {
        // Unknowns render through the production report path: a
        // denied pair shows unknown rows with the coverage
        // reason, never zeroes. Fails while the renderer emits
        // samples only.
        let rep = analyze_fixture("tests/fixtures/reader/census-denied-040-synthetic");
        let out = render_text(&rep, "");
        assert!(
            out.contains("exposure direct-map reconcile (5):\n"),
            "reconcile block renders: {out}"
        );
        assert!(
            out.contains("direct-4k-slots: unknown (access-denied) [compatible]\n"),
            "unknown rows name the coverage reason: {out}"
        );
    }

    #[test]
    fn render_compact_facts_disclose_withheld() {
        // Compact carries no limitations section: a
        // capped fact list discloses its withheld tail
        // inline instead of understating the total.
        use crate::model::exposure::ExposureFact;
        let fact = ExposureFact {
            evidence_id: "iomem-0001".to_string(),
            source_id: "mapping-inventory-scan".to_string(),
            kind: "mmio-entry".to_string(),
            semantics: "inventory".to_string(),
            peer_class: "device".to_string(),
            length_bytes: Some(0),
            ..Default::default()
        };
        let rep = crate::model::report::Report {
            exposure_facts: vec![fact.clone(), fact.clone(), fact],
            exposure_facts_withheld: 2,
            ..Default::default()
        };
        let out = render_compact(&rep);
        assert!(
            out.contains("3 facts (+2 withheld)"),
            "compact must disclose the tail: {out}"
        );
    }

    #[test]
    fn render_compact_detail_gap() {
        let rep = analyze_fixture("tests/fixtures/reader/detail-gap");
        assert_eq!(
            render_compact(&rep),
            "verdict: partial_unknown_loss (loss at least 50.00%, 2 delivered)\nintegrity: verified (verified bytes=1182, events=3); literal capture bytes match SHA-256; no authenticity claim; commitment=verified\nattempts: at least 2  requested bytes: at least 5120\ndetail: partial, loss 2\nterminal: complete_for_scope\nfindings: 1: CAPTURE_INCOMPLETE(warning)\n"
        );
    }

    fn identity_probe() -> Report {
        let mut rep = Report {
            session_id: "idprobe".to_string(),
            synthetic: true,
            engine_version: crate::ENGINE_VERSION.to_string(),
            window_start_ns: 100,
            window_end_ns: 200,
            ..Report::default()
        };
        rep.env.mode = "unknown".to_string();
        rep.env.detection = "unverified".to_string();
        rep.env.attestation = "not_performed".to_string();
        rep.devices.push(DeviceEntry {
            device_id: "d9".to_string(),
            name: "eth9".to_string(),
            identity_status: "unresolved".to_string(),
            ..DeviceEntry::default()
        });
        rep
    }

    #[test]
    fn render_missing_identity_text() {
        let text = render_text(&identity_probe(), "");
        assert!(text.contains("identity=unresolved"));
        assert!(text.contains("driver=none"));
    }

    #[test]
    fn device_name_filter_resolves_text() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        let by_name = render_text(&rep, "testdev0");
        let by_id = render_text(&rep, "dev-1");
        assert_eq!(by_name, by_id);
        assert!(by_name.contains("{device=dev-1}"));
        let unknown = render_text(&rep, "nope");
        assert!(!unknown.contains("{device="));
    }

    #[test]
    fn unfinalized_stream_presentation() {
        let mut rep = analyze_fixture("tests/fixtures/reader/complete-stop");
        crate::model::report::apply_integrity(&mut rep, false, 0, 0);
        rep.integrity_context = "live stream".to_string();
        let text = render_compact(&rep);
        assert!(text.contains("integrity: unverified live stream"));
        assert!(!text.contains("checkpoint_prefix"));
        assert!(!text.contains("complete_for_scope"));
        rep.integrity_context = "replay prefix".to_string();
        assert!(render_text(&rep, "").contains("integrity: unverified replay prefix"));
    }

    #[test]
    fn human_bytes_shapes() {
        assert_eq!(human_bytes(0), "0 bytes");
        assert_eq!(human_bytes(900), "900 bytes");
        assert_eq!(human_bytes(1023), "1023 bytes");
        assert_eq!(human_bytes(1024), "1 KiB (1024 bytes)");
        assert_eq!(human_bytes(1536), "1.5 KiB (1536 bytes)");
        assert_eq!(human_bytes(9216), "9 KiB (9216 bytes)");
        assert_eq!(human_bytes(67108864), "64 MiB (67108864 bytes)");
        assert_eq!(human_bytes(1048575), "1024.0 KiB (1048575 bytes)");
        assert_eq!(
            human_bytes(18446744073709551615),
            "16.0 EiB (18446744073709551615 bytes)"
        );
    }

    #[test]
    fn human_seconds_shapes() {
        assert_eq!(human_seconds(0), "0.00 s");
        assert_eq!(human_seconds(7), "0.00 s");
        assert_eq!(human_seconds(3_000_000_000), "3.00 s");
        assert_eq!(human_seconds(10_030_000_000), "10.03 s");
        assert_eq!(human_seconds(999_999_999_999), "1000.00 s");
        assert_eq!(human_seconds(u64::MAX), "18446744073.71 s");
    }

    fn valued_metric(name: &str, value: u64) -> Metric {
        Metric {
            name: name.to_string(),
            has_value: true,
            value,
            ..Metric::default()
        }
    }

    fn scoped_metric(name: &str, value: u64, device_id: &str) -> Metric {
        Metric {
            name: name.to_string(),
            has_value: true,
            value,
            has_device_id: true,
            device_id: device_id.to_string(),
            ..Metric::default()
        }
    }

    fn pooled_metric(name: &str, value: u64, pool_id: &str) -> Metric {
        Metric {
            name: name.to_string(),
            has_value: true,
            value,
            has_pool_id: true,
            pool_id: pool_id.to_string(),
            ..Metric::default()
        }
    }

    fn pooled_gap(name: &str, pool_id: &str) -> Metric {
        Metric {
            name: name.to_string(),
            has_value: false,
            has_pool_id: true,
            pool_id: pool_id.to_string(),
            ..Metric::default()
        }
    }

    #[test]
    fn summary_copies_line_needs_a_measured_copy() {
        let rep = analyze_fixture("tests/fixtures/lifecycle/copy-before-failure");
        let lines = summary_lines(&rep, escape_text, "");
        assert_eq!(lines.len(), 5);
        // A measured zero is a value, not an unknown.
        assert_eq!(
            lines[2],
            "summary copies: original-to-bounce 4 KiB (4096 bytes), bounce-to-original 0 bytes"
        );
        assert_eq!(
            lines[4],
            "summary scope: proves bounce attempts were counted and executed copies were observed; does not prove DMA success"
        );
        let plain = analyze_fixture("tests/fixtures/attempts");
        let lines = summary_lines(&plain, escape_text, "");
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(|l| !l.starts_with("summary copies:")));
    }

    #[test]
    fn summary_pool_sums_measured_pool_rows() {
        let rep = analyze_fixture("tests/fixtures/pools/pressure");
        let lines = summary_lines(&rep, escape_text, "");
        assert!(lines.contains(&"summary pool: used 900 bytes of 1000 bytes capacity".to_string()));
        let mut two = Report::default();
        two.metrics
            .push(pooled_metric("pool_used_bytes", 100, "pool-0"));
        two.metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        two.metrics
            .push(pooled_metric("pool_used_bytes", 50, "pool-1"));
        two.metrics
            .push(pooled_metric("pool_capacity_bytes", 500, "pool-1"));
        let lines = summary_lines(&two, escape_text, "");
        assert!(lines.contains(
            &"summary pool: used 150 bytes of 1.5 KiB (1500 bytes) capacity".to_string()
        ));
        // A measured zero is a value, not an unknown: the pool
        // counts as fully gauged.
        let mut zero = Report::default();
        zero.metrics
            .push(pooled_metric("pool_used_bytes", 0, "pool-0"));
        zero.metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        let lines = summary_lines(&zero, escape_text, "");
        assert!(lines.contains(&"summary pool: used 0 bytes of 1000 bytes capacity".to_string()));
    }

    #[test]
    fn summary_pool_never_combines_across_pools() {
        // Halves from different pools never meet: no pool has
        // both gauges, so no combined occupancy prints.
        let mut split = Report::default();
        split
            .metrics
            .push(pooled_metric("pool_used_bytes", 900, "pool-0"));
        split
            .metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-0"));
        split.metrics.push(pooled_gap("pool_used_bytes", "pool-1"));
        split
            .metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-1"));
        let lines = summary_lines(&split, escape_text, "");
        assert!(
            lines
                .contains(&"summary pool: occupancy unknown (no pool has both gauges)".to_string())
        );
        assert!(!lines.iter().any(|l| l.starts_with("summary pool: used ")));
        // One half alone is unknown too, never zero-filled.
        let mut half = Report::default();
        half.metrics
            .push(pooled_metric("pool_used_bytes", 100, "pool-0"));
        half.metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-0"));
        let lines = summary_lines(&half, escape_text, "");
        assert!(
            lines
                .contains(&"summary pool: occupancy unknown (no pool has both gauges)".to_string())
        );
    }

    #[test]
    fn summary_pool_partial_covers_only_full_pools() {
        // The combination covers the fully gauged subset only,
        // and says so with the pool count.
        let mut mixed = Report::default();
        mixed
            .metrics
            .push(pooled_metric("pool_used_bytes", 900, "pool-0"));
        mixed
            .metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        mixed
            .metrics
            .push(pooled_metric("pool_used_bytes", 500, "pool-1"));
        mixed
            .metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-1"));
        let lines = summary_lines(&mixed, escape_text, "");
        assert!(lines.contains(
            &"summary pool: used 900 bytes of 1000 bytes capacity (partial: 1 of 2 pools fully gauged)"
                .to_string()
        ));
    }

    #[test]
    fn summary_pool_qualifies_withheld_detail() {
        // The detail budget withholds pools, so every headline
        // branch names the covered count against the true
        // total; gauge claims stay scoped to the covered set.
        let mut covered = Report {
            pools_withheld_from_detail: 1,
            ..Report::default()
        };
        covered
            .metrics
            .push(pooled_metric("pool_used_bytes", 900, "pool-0"));
        covered
            .metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        let lines = summary_lines(&covered, escape_text, "");
        assert!(
            lines.contains(
                &"summary pool: used 900 bytes of 1000 bytes capacity (covers 1 of 2 pools)"
                    .to_string()
            )
        );
        let mut partial = Report {
            pools_withheld_from_detail: 2,
            ..Report::default()
        };
        partial
            .metrics
            .push(pooled_metric("pool_used_bytes", 900, "pool-0"));
        partial
            .metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        partial
            .metrics
            .push(pooled_metric("pool_used_bytes", 500, "pool-1"));
        partial
            .metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-1"));
        let lines = summary_lines(&partial, escape_text, "");
        assert!(lines.contains(
            &"summary pool: used 900 bytes of 1000 bytes capacity (partial: 1 of 2 pools fully gauged; covers 2 of 4 pools)"
                .to_string()
        ));
        let mut unknown = Report {
            pools_withheld_from_detail: 1,
            ..Report::default()
        };
        unknown
            .metrics
            .push(pooled_metric("pool_used_bytes", 100, "pool-0"));
        unknown
            .metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-0"));
        let lines = summary_lines(&unknown, escape_text, "");
        assert!(lines.contains(
            &"summary pool: occupancy unknown (covers 1 of 2 pools; no covered pool has both gauges)"
                .to_string()
        ));
    }

    #[test]
    fn summary_pool_scopes_to_tracked_when_refused() {
        // Refused samples leave the true total unknown, so
        // every headline branch scopes its denominator to
        // tracked pools and names the refused samples.
        let mut covered = Report {
            pools_withheld_from_detail: 1,
            pool_samples_refused: 2,
            ..Report::default()
        };
        covered
            .metrics
            .push(pooled_metric("pool_used_bytes", 900, "pool-0"));
        covered
            .metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        let lines = summary_lines(&covered, escape_text, "");
        assert!(
            lines.contains(
                &"summary pool: used 900 bytes of 1000 bytes capacity (covers 1 of 2 tracked pools; 2 pool samples refused)"
                    .to_string()
            )
        );
        let mut partial = Report {
            pools_withheld_from_detail: 2,
            pool_samples_refused: 1,
            ..Report::default()
        };
        partial
            .metrics
            .push(pooled_metric("pool_used_bytes", 900, "pool-0"));
        partial
            .metrics
            .push(pooled_metric("pool_capacity_bytes", 1000, "pool-0"));
        partial
            .metrics
            .push(pooled_metric("pool_used_bytes", 500, "pool-1"));
        partial
            .metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-1"));
        let lines = summary_lines(&partial, escape_text, "");
        assert!(lines.contains(
            &"summary pool: used 900 bytes of 1000 bytes capacity (partial: 1 of 2 pools fully gauged; covers 2 of 4 tracked pools; 1 pool samples refused)"
                .to_string()
        ));
        let mut unknown = Report {
            pools_withheld_from_detail: 1,
            pool_samples_refused: 3,
            ..Report::default()
        };
        unknown
            .metrics
            .push(pooled_metric("pool_used_bytes", 100, "pool-0"));
        unknown
            .metrics
            .push(pooled_gap("pool_capacity_bytes", "pool-0"));
        let lines = summary_lines(&unknown, escape_text, "");
        assert!(lines.contains(
            &"summary pool: occupancy unknown (covers 1 of 2 tracked pools; 3 pool samples refused; no covered pool has both gauges)"
                .to_string()
        ));
    }

    fn pool_report(pool_count: usize, tag: &str) -> Report {
        // A capture with `pool_count` distinct sampled pools,
        // built from the pressure fixture's sample line, run
        // through the analysis pipeline. analyze_fixture only
        // takes repo-relative paths, so this runs the same
        // pipeline over an absolute scratch dir.
        use crate::model::encode::{canonical_commitment, encode_session};
        use crate::model::integrity::integrity_kind_index;
        use crate::platform::hash::sha256_hex;
        let tmp = crate::platform::test_support::TestDir::create(tag).expect("mkdtemp");
        let dir = tmp.path();
        let root = crate::platform::test_support::repo_root();
        let raw = std::fs::read_to_string(root.join("tests/fixtures/pools/pressure/events.ndjson"))
            .expect("read events");
        let sample = raw.lines().nth(1).expect("sample line").to_string();
        assert!(sample.contains("\"pool_id\": \"pool-0\""));
        let mut events = String::new();
        for i in 0..pool_count {
            let line = sample
                .replacen("\"seq\": \"1\"", &format!("\"seq\": \"{i}\""), 1)
                .replacen(
                    "\"pool_id\": \"pool-0\"",
                    &format!("\"pool_id\": \"pool-{i:03}\""),
                    1,
                );
            events.push_str(&line);
            events.push('\n');
        }
        let session = std::fs::read(root.join("tests/fixtures/pools/pressure/session.json"))
            .expect("read session");
        let mut session = crate::model::session::parse_session(&session).expect("session parses");
        let seal = &mut session.integrity;
        seal.events_bytes = events.len() as u64;
        seal.line_count = pool_count as u64;
        seal.last_seq = pool_count as u64 - 1;
        seal.events_sha256 = sha256_hex(events.as_bytes());
        seal.kinds = Default::default();
        seal.kinds[integrity_kind_index("pool_sample").expect("known kind")] = pool_count as u64;
        session.commitment.sealed_sha256 = sha256_hex(
            canonical_commitment(&session)
                .expect("commitment")
                .as_bytes(),
        );
        let session = encode_session(&session).expect("session encodes");
        std::fs::write(dir.join("session.json"), session).expect("write session");
        std::fs::write(dir.join("events.ndjson"), events).expect("write events");
        {
            use crate::analysis::diagnostics::diagnose_report;
            use crate::analysis::engine::Analyzer;
            use crate::capture::reader::{default_limits, read_capture};
            let mut reader = read_capture(dir.to_str().expect("utf-8"), false, default_limits())
                .expect("read capture");
            let mut analyzer = Analyzer::new(reader.session.clone());
            while reader.has_more().expect("has_more") {
                let event = reader.next_event().expect("next event");
                analyzer.consume(&event).expect("consume");
            }
            let mut rep = analyzer
                .finish(reader.session.window_end_ns, reader.partial)
                .expect("finish");
            diagnose_report(&mut rep, false, 0);
            rep
        }
    }

    #[test]
    fn summary_pool_257_pools_end_to_end() {
        // The 257-pool shape: 257 sampled pools emit 256
        // per-pool rows plus the withheld count, and the
        // headline qualifies its total.
        let rep = pool_report(257, "memveil-257pools");
        let lines = summary_lines(&rep, escape_text, "");
        assert!(
            lines.iter().any(|l| l.starts_with("summary pool: used ")
                && l.ends_with("(covers 256 of 257 pools)")),
            "{lines:?}"
        );
        assert!(
            rep.limitations
                .iter()
                .any(|n| n.contains("1 pools withheld from per-pool rows"))
        );
    }

    #[test]
    fn summary_pool_1025_pools_end_to_end() {
        // The 1025-pool shape: the table tracks 1024 pools and
        // refuses one sample, so the true total is unknown and
        // the headline scopes to tracked pools instead of
        // claiming it.
        let rep = pool_report(1025, "memveil-1025pools");
        let lines = summary_lines(&rep, escape_text, "");
        assert!(
            lines.iter().any(|l| l.starts_with("summary pool: used ")
                && l.ends_with("(covers 256 of 1024 tracked pools; 1 pool samples refused)")),
            "{lines:?}"
        );
        assert!(
            rep.limitations
                .iter()
                .any(|n| n.contains("1 pool samples refused"))
        );
        assert!(
            rep.limitations
                .iter()
                .any(|n| n.contains("768 pools withheld from per-pool rows"))
        );
    }

    #[test]
    fn attempts_line_only_when_attempts_were_recorded() {
        let mut rep = analyze_fixture("tests/fixtures/reader/census-directmap-synthetic");
        let lines = summary_lines(&rep, escape_text, "");
        assert!(
            !lines.iter().any(|l| l.starts_with("summary: attempts")),
            "{lines:?}"
        );
        assert_eq!(
            lines[0],
            format!(
                "summary: window {}",
                human_seconds(rep.window_end_ns - rep.window_start_ns)
            )
        );
        rep.window_end_ns = 0;
        rep.window_start_ns = 1;
        assert_eq!(
            summary_lines(&rep, escape_text, "")[0],
            "summary: window unavailable: invalid recorded window"
        );
        // A selected source that counted nothing still says so.
        for cap in &mut rep.caps {
            if cap.name == "bounce_attempts" {
                cap.status = "partial".to_string();
            }
        }
        assert!(summary_lines(&rep, escape_text, "")[0].starts_with("summary: attempts withheld"));
    }

    #[test]
    fn summary_scope_matrix() {
        let mut both = Report::default();
        both.metrics.push(valued_metric("bounce_attempts", 2));
        both.metrics
            .push(valued_metric("copy_original_to_bounce_bytes", 64));
        let lines = summary_lines(&both, escape_text, "");
        assert_eq!(
            lines[lines.len() - 1],
            "summary scope: proves bounce attempts were counted and executed copies were observed; does not prove DMA success"
        );
        let mut copies_only = Report::default();
        copies_only
            .metrics
            .push(valued_metric("copy_original_to_bounce_bytes", 64));
        let lines = summary_lines(&copies_only, escape_text, "");
        assert_eq!(
            lines[0],
            "summary: attempts withheld, requested bytes withheld in 0.00 s"
        );
        assert_eq!(
            lines[lines.len() - 1],
            "summary scope: proves executed copies were observed (attempts uncounted); does not prove DMA success"
        );
        let lines = summary_lines(&Report::default(), escape_text, "");
        assert_eq!(
            lines[lines.len() - 1],
            "summary scope: proves nothing (attempts uncounted); does not prove bouncing occurred, bytes moved, or DMA ran"
        );
    }

    #[test]
    fn summary_devices_cover_every_catalog_entry() {
        let mut rep = Report {
            window_start_ns: 0,
            window_end_ns: 10_030_000_000,
            ..Report::default()
        };
        rep.metrics.push(valued_metric("bounce_attempts", 3));
        rep.metrics
            .push(valued_metric("requested_bounce_bytes", 67108864));
        for (id, name) in [("d1", "eth0"), ("d2", "eth1")] {
            rep.devices.push(DeviceEntry {
                device_id: id.to_string(),
                name: name.to_string(),
                ..DeviceEntry::default()
            });
        }
        rep.metrics.push(scoped_metric("bounce_attempts", 3, "d1"));
        rep.metrics
            .push(scoped_metric("requested_bounce_bytes", 67108864, "d1"));
        let lines = summary_lines(&rep, escape_text, "");
        assert_eq!(
            lines[0],
            "summary: attempts 3, requested bytes 64 MiB (67108864 bytes) in 10.03 s"
        );
        assert_eq!(
            lines[1],
            "summary devices: d1 (eth0): attempts 3, requested bytes 64 MiB (67108864 bytes); d2 (eth1): attempts unavailable, requested bytes unavailable"
        );
        let bare = summary_lines(&Report::default(), escape_text, "");
        assert_eq!(bare[1], "summary devices: none recorded");
    }

    #[test]
    fn summary_escapes_hostile_device_text() {
        let mut rep = Report::default();
        rep.devices.push(DeviceEntry {
            device_id: "d1".to_string(),
            name: "a\nb|c\x1bd".to_string(),
            ..DeviceEntry::default()
        });
        let lines = summary_lines(&rep, escape_text, "");
        assert_eq!(
            lines[1],
            "summary devices: d1 (a\\nb|c�d): attempts unavailable, requested bytes unavailable"
        );
        assert!(!lines[1].contains('\x1b'));
        assert!(!lines[1].contains('\n'));
    }

    #[test]
    fn summary_marks_an_inverted_window() {
        let rep = Report {
            window_start_ns: 200,
            window_end_ns: 100,
            ..Report::default()
        };
        let lines = summary_lines(&rep, escape_text, "");
        assert_eq!(
            lines[0],
            "summary: attempts withheld, requested bytes withheld (window unavailable: invalid recorded window)"
        );
    }

    #[test]
    fn attested_capture_marks_attestation_unverified() {
        let rep = analyze_fixture("tests/fixtures/reader/attested-external");
        let doc = render_text(&rep, "");
        assert!(doc.contains("attestation=external_verified (recorded, not verified by memveil)"));
        assert!(!doc.contains("attestation=external_verified evidence="));
        // Machine data keeps the bare recorded value.
        let json = super::super::json::render_json(&rep, "");
        assert!(json.contains("\"attestation\": \"external_verified\""));
        assert!(!json.contains("recorded, not verified"));
    }

    #[test]
    fn summary_devices_honors_the_display_filter() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        // No filter: the full per-device line, as before.
        let plain = render_text(&rep, "");
        assert!(plain.contains(
            "summary devices: dev-1 (testdev0): attempts 3, requested bytes 9 KiB (9216 bytes)"
        ));
        // Id or catalog name narrows to the recorded device.
        for filt in ["dev-1", "testdev0"] {
            let filtered = render_text(&rep, filt);
            assert!(filtered.contains(
                "summary devices: dev-1 (testdev0): attempts 3, requested bytes 9 KiB (9216 bytes)"
            ));
        }
        // An unmatched filter prints no per-device values.
        let filtered = render_text(&rep, "nope");
        assert!(filtered.contains("summary devices: no recorded device matches the filter"));
        assert!(!filtered.contains("dev-1 (testdev0)"));
        assert!(!filtered.contains("{device="));
        // The other headlines stay global under any filter.
        assert!(filtered.contains("summary: attempts 3, requested bytes 9 KiB (9216 bytes)"));
    }
}
