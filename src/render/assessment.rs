// SPDX-License-Identifier: GPL-3.0-or-later
//! First-run view of the existing checked report and authored-policy result.
use crate::analysis::first_run::{
    AssessmentRow, BY_HOST, BY_NETWORK, BlockDevice, CIPHER_NOT_READ, NULL_CIPHER,
    SHARED_WITH_HOST, ServedMount,
};
use crate::analysis::journal_conversions::JournalOpen;
use crate::analysis::shared_total::closing_row;
use crate::analysis::sharing::SharerGroup;
use crate::capture::direct_map::TRAVERSAL_SOURCE_ID;
use crate::model::exposure::{CoverageSource, DETAIL, PolicyResult, SOURCE_CAPABILITIES, TERMINAL};
use crate::model::report::Report;
use crate::model::session::Session;
use crate::model::sharing::{NAMED, UNKNOWN};
use crate::model::workload::{BOUNDARY_CLOCK, WorkloadBoundary};
use crate::render::text::journal_open_time;
use crate::render::{escape_json as q, escape_text};
use std::collections::BTreeMap;
use std::fmt::Write as _;

const LIMIT: &str = "Guest evidence only. No observation here can rule out a host read without a guest-visible effect.";
const TRUST: &str = "Trust model: an honest guest kernel that may have bugs. A hostile kernel can fake every result here.";

const UNVERIFIED: &str = "Guest type unverified: the recording user could not read the guest device node, or the kernel shows only the CPU flag sev. The observations below do not depend on it; if the recording ran without root, record with sudo to identify the platform.";

fn bounds(bounds: Option<(u64, u64)>) -> String {
    bounds.map_or_else(|| "null".into(), |(a, b)| format!("[\"{a}\",\"{b}\"]"))
}

fn devices_json(devices: &[BlockDevice]) -> String {
    let rows: Vec<String> = devices
        .iter()
        .map(|d| {
            format!(
                "{{\"role\":{},\"device\":{},\"fstype\":{},\"protection\":{},\"reason\":{}}}",
                q(&d.role),
                q(&d.device),
                q(&d.fstype),
                q(d.protection),
                d.reason.as_deref().map_or_else(|| "null".into(), q)
            )
        })
        .collect();
    format!(",\"devices\":[{}]", rows.join(","))
}

fn device_text(d: &BlockDevice) -> String {
    let why = d
        .reason
        .as_ref()
        .map_or_else(String::new, |why| format!(", {why}"));
    format!("{} on {} ({}{why})", d.role, d.device, d.fstype)
}

/// Most callers listed as text; JSON lists all.
const SHARERS_SHOWN: usize = 10;

fn sharers_json(groups: &[SharerGroup]) -> String {
    let null = || "null".to_string();
    let rows: Vec<String> = groups
        .iter()
        .map(|g| {
            let at_least = if g.at_least { "_at_least" } else { "" };
            format!(
                "{{\"function\":{},\"module\":{},\"module_loaded_at_end\":{},\"reason\":{},\"ranges{at_least}\":\"{}\",\"pages{at_least}\":\"{}\"}}",
                q(&g.sharer.function),
                g.sharer.module.as_deref().map_or_else(null, q),
                g.sharer.module_loaded_at_end.map_or_else(null, |b| b.to_string()),
                q(&g.sharer.reason),
                g.ranges,
                g.pages
            )
        })
        .collect();
    format!(",\"sharers\":[{}]", rows.join(","))
}

fn sharers_text(groups: &[SharerGroup]) -> String {
    let e = escape_text;
    let (shown, rest) = groups.split_at(groups.len().min(SHARERS_SHOWN));
    let mut out = String::new();
    let doubt = groups.iter().any(|g| g.at_least);
    let at_least = if doubt { "-at-least" } else { "" };
    for g in shown {
        let s = &g.sharer;
        write!(out, "\n  called from {}", e(&s.function)).unwrap();
        if let Some(module) = &s.module {
            write!(out, " [{}]", e(module)).unwrap();
        }
        if s.reason != NAMED {
            let what = if s.function == UNKNOWN {
                ""
            } else {
                "module unknown: "
            };
            write!(out, " ({what}{})", e(&s.reason)).unwrap();
        }
        write!(
            out,
            ": ranges{at_least}={} pages{at_least}={}",
            g.ranges, g.pages
        )
        .unwrap();
        if s.module_loaded_at_end == Some(false) {
            out.push_str("\n    the module in this call stack is no longer loaded");
        }
    }
    if !rest.is_empty() {
        let sum = |of: fn(&SharerGroup) -> u64| rest.iter().map(of).sum::<u64>();
        write!(
            out,
            "\n  and {} more callers: ranges{at_least}={} pages{at_least}={}",
            rest.len(),
            sum(|g| g.ranges),
            sum(|g| g.pages)
        )
        .unwrap();
    }
    out
}

pub(crate) fn size_text(bytes: u128) -> String {
    size_rounded(bytes, |n, unit| (n + unit / 2) / unit)
}

/// A size, with the division that rounds it.
pub(crate) fn size_rounded(bytes: u128, div: fn(u128, u128) -> u128) -> String {
    const MIB: u128 = 1 << 20;
    const GIB: u128 = 1 << 30;
    let kib = div(bytes, 1 << 10);
    if kib < 1024 {
        return format!("{kib} KiB");
    }
    let tenths = div(bytes * 10, MIB);
    // The unit follows the rounded value: never `1024.0 MiB`.
    if tenths < 10_240 {
        return format!("{}.{} MiB", tenths / 10, tenths % 10);
    }
    let cents = div(bytes * 100, GIB);
    format!("{}.{:02} GiB", cents / 100, cents % 100)
}

fn shared_text(row: &AssessmentRow) -> Option<String> {
    if row.question != SHARED_WITH_HOST {
        return None;
    }
    let get = |key| row.observations.iter().find(|(k, _)| *k == key);
    let total = total_text(get("shared-bytes")?.1, get("mapped-bytes")?.1)?;
    Some(format!("{total} at the end of the recording"))
}

/// `257.7 MiB of 3.85 GiB mapped RAM (6.5%)`; rounding never says none or all.
pub(crate) fn total_text(shared: u128, mapped: u128) -> Option<String> {
    let tenths = (shared * 1000 + mapped / 2).checked_div(mapped)?;
    let percent = match tenths {
        0 if shared > 0 => "<0.1".to_string(),
        1000 if shared < mapped => ">99.9".to_string(),
        _ => format!("{}.{}", tenths / 10, tenths % 10),
    };
    Some(format!(
        "{} of {} mapped RAM ({percent}%)",
        size_text(shared),
        size_text(mapped)
    ))
}

/// Why the total is not split, in words.
pub(crate) fn no_split_text(why: &str) -> &'static str {
    match why {
        "more-than-one-pool" => "the kernel uses more than one I/O bounce pool",
        "parts-exceed-total" => "the parts do not fit into the total",
        _ => "the I/O bounce pool could not be located",
    }
}

/// One line per place of the shared memory, or why it is not split.
fn part_lines(row: &AssessmentRow) -> Vec<String> {
    if row.question != SHARED_WITH_HOST || row.outcome != "observed" {
        return Vec::new();
    }
    let size = |key| {
        let found = row.observations.iter().find(|(k, _)| *k == key);
        found.map(|(_, bytes)| size_text(*bytes))
    };
    let image = match size("kernel-image-bytes") {
        Some(size) => format!("kernel image: {size}"),
        None => "kernel image: not counted, its size could not be read".to_string(),
    };
    if let Some(why) = row.no_split {
        return vec![format!("no split: {why}, {}", no_split_text(why)), image];
    }
    let known = |key| size(key).unwrap_or_else(|| "unknown".to_string());
    vec![
        format!("I/O bounce pool: {}", known("bounce-pool-bytes")),
        match size("dma-pool-bytes") {
            Some(size) => format!("DMA pools: {size}"),
            None => "DMA pools: not measured, part of other".to_string(),
        },
        image,
        format!("other: {}, owner not identified", known("other-bytes")),
    ]
}

fn items(ids: &[String]) -> String {
    ids.iter().map(|x| q(x)).collect::<Vec<_>>().join(",")
}

fn policy_next(rule: &PolicyResult, copy_policy: bool) -> &'static str {
    match rule.result.as_str() {
        "violates" => "Review the cited observation and rule scope before proceeding.",
        "conforms" => {
            "Review the other prerequisites before proceeding; this result applies only to the named scope."
        }
        "deviates_known" => "Review the exception and its scope before relying on it.",
        _ if copy_policy => {
            "Check the copy profile, provenance, directional exercise and complete detail and terminal coverage."
        }
        _ => {
            "Check the named sources with report --format source-quality; do not treat absent evidence as compliance."
        }
    }
}

fn policy_times(rep: &Report) -> BTreeMap<(&str, &str), (u64, u64)> {
    if !rep.has_policy_results {
        return BTreeMap::new();
    }
    rep.exposure_facts
        .iter()
        .map(|f| {
            (
                (f.evidence_id.as_str(), f.clock_domain.as_str()),
                (f.observed_start, f.observed_end),
            )
        })
        .collect()
}

fn rule_time(
    rule: &PolicyResult,
    times: &BTreeMap<(&str, &str), (u64, u64)>,
) -> Option<(u64, u64)> {
    // The min/max of all attributable witnesses, not the rule's whole time scope.
    let mut ids = rule.evidence_ids.iter();
    let get = |id: &String| {
        times
            .get(&(id.as_str(), rule.clock_domain.as_str()))
            .copied()
    };
    let (a, b) = get(ids.next()?)?;
    ids.try_fold((a, b), |(a, b), id| {
        let (from, to) = get(id)?;
        Some((a.min(from), b.max(to)))
    })
}

fn workload_json(boundary: Option<&WorkloadBoundary>) -> String {
    let Some(b) = boundary else {
        return "null".into();
    };
    let completion = b
        .receipt
        .map(|r| (r.completion_earliest_ns, r.completion_latest_ns));
    let status = if b.rejected {
        "receipt-rejected"
    } else if b.receipt.is_none() {
        "receipt-missing"
    } else if b.follow_up_complete() {
        "controller-reported-completion-path-unconfirmed"
    } else {
        "controller-reported-completion-follow-up-incomplete"
    };
    format!(
        concat!(
            "{{\"status\":{},\"clock_domain\":{},\"completion_ns\":{},",
            "\"active_window_ns\":{},\"requested_follow_up_ns\":\"{}\",\"path_confirmation\":\"not-established\"}}"
        ),
        q(status),
        q(BOUNDARY_CLOCK),
        bounds(completion),
        bounds(Some((b.readiness_ns, b.active_end_ns))),
        b.requested_follow_up_ns
    )
}

fn source_declared<'a>(session: &'a Session, id: &str) -> (&'a str, Option<&'a CoverageSource>) {
    let mut matched = session
        .exposure
        .sources
        .iter()
        .filter(|s| s.source_id == id);
    match (matched.next(), matched.next()) {
        (None, _) => ("not-recorded", None),
        (Some(source), None) => (&source.status, Some(source)),
        // Two rows are normal here, one per sweep: the closing one counts.
        _ if id == TRAVERSAL_SOURCE_ID => closing_row(&session.exposure)
            .map_or(("ambiguous-source", None), |(row, _)| {
                (&row.status, Some(row))
            }),
        _ => ("ambiguous-source", None),
    }
}

fn optional_sources_json(out: &mut String, session: &Session) {
    for (i, (id, capability)) in SOURCE_CAPABILITIES.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let (status, found) = source_declared(session, id);
        write!(
            out,
            "{{\"id\":{},\"capability\":{},\"declared_status\":{}",
            q(id),
            q(capability),
            q(status)
        )
        .unwrap();
        if let Some(s) = found {
            write!(
                out,
                concat!(
                    ",\"platform_cell\":{},\"phase\":{},\"profile\":{},\"reason\":{},\"declared_window_ns\":{},",
                    "\"detail\":{},\"terminal\":{}"
                ),
                q(&s.platform_cell),
                q(&s.phase),
                q(&s.profile_id),
                q(&s.reason),
                bounds(Some((s.window_start_ns, s.window_end_ns))),
                q(&s.quality[DETAIL].status),
                q(&s.quality[TERMINAL].status)
            )
            .unwrap();
        }
        out.push('}');
    }
}

fn journal_json(session: &Session) -> String {
    if !session.has_journal {
        return "null".into();
    }
    let j = &session.journal;
    let admission = (j.admission_start_ns.has && j.admission_end_ns.has)
        .then_some((j.admission_start_ns.value, j.admission_end_ns.value));
    format!(
        "{{\"profile\":{},\"closure\":{},\"declared_admission_ns\":{},\"observation_end_ns\":\"{}\"}}",
        q(&j.profile_id),
        q(&j.closure),
        bounds(admission),
        j.observation_end_ns
    )
}

pub(crate) fn render(
    rep: &Report,
    session: &Session,
    rows: &[AssessmentRow],
    json: bool,
    copy_policy: bool,
) -> String {
    let provenance = if rep.integrity_status != "verified" || !session.finalized {
        "unverified"
    } else if rep.commitment_status == "verified" && session.commitment.version == "4" {
        "committed-declaration"
    } else {
        "unbound-declaration"
    };
    let workload = (provenance == "committed-declaration")
        .then_some(session.workload_boundary.as_ref())
        .flatten();
    let times = policy_times(rep);
    let mut out = String::new();
    if json {
        let empty_null = |v: &str| {
            if v.is_empty() {
                "null".to_owned()
            } else {
                q(v)
            }
        };
        write!(out, concat!("{{\"schema_version\":\"1\",\"kind\":\"first-run-assessment\",",
            "\"capture\":{{\"integrity\":{},\"commitment\":{},\"coverage_verdict\":{},",
            "\"synthetic_declared\":{},\"provenance\":{},\"mode_declared\":{},\"detection_declared\":{},",
            "\"attestation_declared\":{},\"end_reason\":{},\"external_appraisal\":\"not-assessed\",\"attestation_used\":false,\"window_ns\":{}}},",
            "\"limitation\":{},\"trust_model\":{},\"workload_boundary\":{},\"journal\":{},\"source_declarations\":["),
            empty_null(&rep.integrity_status), empty_null(&rep.commitment_status), q(&rep.verdict.name),
            session.synthetic, q(provenance), q(&session.env_mode), q(&session.env_detection),
            q(&session.env_attestation), empty_null(&rep.end_reason), bounds(Some((rep.window_start_ns, rep.window_end_ns))), q(LIMIT), q(TRUST), workload_json(workload), journal_json(session)).unwrap();
        optional_sources_json(&mut out, session);
        out.push_str("],\"questions\":[");
        for (i, row) in rows.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            write!(out, concat!("{{\"question\":{},\"outcome\":{},\"reason\":{},\"scope\":{},",
                "\"evidence\":{},\"profile\":{},\"time_ns\":{},\"next_check\":{},\"observations\":{{"),
                q(row.question), q(row.outcome), q(row.reason), q(row.scope), q(row.evidence),
                row.profile.as_deref().map_or_else(|| "null".into(), q), bounds(row.time_ns), q(row.next_check)).unwrap();
            for (i, (key, value)) in row.observations.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write!(out, "{}:\"{value}\"", q(key)).unwrap();
            }
            out.push('}');
            if let Some(devices) = &row.devices {
                out.push_str(&devices_json(devices));
            }
            if let Some(why) = row.no_split {
                write!(out, ",\"no_split\":{}", q(why)).unwrap();
            }
            if let Some(sharers) = &row.sharers {
                out.push_str(&sharers_json(sharers));
            }
            out.push('}');
        }
        out.push_str("],\"policy\":");
        if rep.has_policy_results {
            write!(out, "{{\"overall\":{},\"rules\":[", q(&rep.policy_overall)).unwrap();
            for (i, rule) in rep.policy_results.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write!(out, concat!("{{\"rule_id\":{},\"scope_id\":{},\"result\":{},\"evidence_ids\":[{}],",
                    "\"clock_domain\":{},\"evidence_time_ns\":{},\"missing_sources\":[{}],\"detail_gaps\":[{}],",
                    "\"exceptions_applied\":[{}],\"reason\":{},\"next_check\":{}}}"),
                    q(&rule.rule_id), q(&rule.scope_id), q(&rule.result), items(&rule.evidence_ids),
                    q(&rule.clock_domain), bounds(rule_time(rule, &times)), items(&rule.missing_sources),
                    items(&rule.detail_gaps), items(&rule.exceptions_applied), q(&rule.reason),
                    q(policy_next(rule, copy_policy))).unwrap();
            }
            out.push_str("]}");
        } else {
            out.push_str("null");
        }
        out.push_str("}\n");
    } else {
        let e = escape_text;
        writeln!(out, "MemVeil first-run assessment\nGuest declaration: {} ({}, synthetic={}; external appraisal not assessed). Report coverage: {}; event integrity: {}.\n{LIMIT}\n{TRUST}",
            e(&session.env_mode), provenance, session.synthetic, e(&rep.verdict.name), e(&rep.integrity_status)).unwrap();
        if !rep.stopped_early.is_empty() {
            writeln!(out, "End of the recording: {}.", e(&rep.stopped_early)).unwrap();
        }
        if session.has_unverified_source() {
            writeln!(out, "{UNVERIFIED}").unwrap();
        }
        if let Some(b) = workload {
            match b.receipt {
                Some(receipt) => writeln!(out, "Local controller reports completion {}..{} ns; active follow-up {}; path unconfirmed.", receipt.completion_earliest_ns, receipt.completion_latest_ns, if b.follow_up_complete() { "reached" } else { "incomplete" }).unwrap(),
                None if b.rejected => out.push_str("Local controller completion receipt was rejected.\n"),
                None => out.push_str("No local controller completion receipt observed.\n"),
            }
        }
        if rep.has_policy_results {
            writeln!(out, "Authored policy: {}", e(&rep.policy_overall)).unwrap();
            let list = |v: &[String]| v.iter().map(|v| e(v)).collect::<Vec<_>>().join(", ");
            for rule in &rep.policy_results {
                writeln!(
                    out,
                    "  {}: {} [scope: {}; clock: {}]",
                    e(&rule.rule_id),
                    e(&rule.result),
                    e(&rule.scope_id),
                    e(&rule.clock_domain)
                )
                .unwrap();
                if let Some((a, b)) = rule_time(rule, &times) {
                    writeln!(
                        out,
                        "    Witness bounds: {a}..{b} ns (not continuous coverage)."
                    )
                    .unwrap();
                }
                writeln!(out, "    Evidence: [{}]; missing: [{}]; detail gaps: [{}]; exceptions: [{}]\n    {} Next: {}",
                    list(&rule.evidence_ids), list(&rule.missing_sources), list(&rule.detail_gaps),
                    list(&rule.exceptions_applied), e(&rule.reason), policy_next(rule, copy_policy)).unwrap();
            }
        } else {
            out.push_str("No authored policy supplied; observations only.\n");
        }
        out.push_str("Source declarations (not proof of exercise):");
        for (id, _) in SOURCE_CAPABILITIES {
            let (status, _) = source_declared(session, id);
            write!(out, " {id}={}", e(status)).unwrap();
        }
        out.push('\n');
        if session.has_journal {
            let open = JournalOpen::of(&session.journal);
            let open = match journal_open_time(rep.window_start_ns, rep.window_end_ns, &open) {
                Ok(time) => format!("open for {time}"),
                Err(why) => format!("open time {why}"),
            };
            writeln!(
                out,
                "Conversion journal declaration: profile {}; closure {}; {}.",
                e(&session.journal.profile_id),
                e(&session.journal.closure),
                e(&open)
            )
            .unwrap();
        }
        for row in rows {
            write!(
                out,
                "{}: {} [{}]",
                e(row.question),
                e(row.outcome),
                e(row.scope)
            )
            .unwrap();
            if let Some(total) = shared_text(row) {
                write!(out, " {total}").unwrap();
            } else {
                for (key, value) in &row.observations {
                    write!(out, " {}={}", e(key), value).unwrap();
                }
            }
            if let Some(profile) = row.profile.as_deref() {
                write!(out, " (profile: {})", e(profile)).unwrap();
            }
            if let Some((a, b)) = row.time_ns {
                write!(out, " ({a}..{b} ns, guest monotonic bounds; see scope)").unwrap();
            }
            for line in part_lines(row) {
                write!(out, "\n  {line}").unwrap();
            }
            for state in [
                "no-dm-crypt",
                NULL_CIPHER,
                "dm-crypt",
                CIPHER_NOT_READ,
                "unknown",
            ] {
                let names: Vec<String> = row
                    .devices
                    .iter()
                    .flatten()
                    .filter(|d| d.protection == state)
                    .map(|d| e(&device_text(d)))
                    .collect();
                if !names.is_empty() {
                    write!(out, "\n  {state}: {}", names.join("; ")).unwrap();
                }
            }
            for by in [BY_HOST, BY_NETWORK] {
                let of = |s: &&ServedMount| s.by == by;
                let served = row.served.iter().filter(of);
                let names: Vec<String> = served
                    .map(|s| e(&format!("{} ({})", s.role, s.fstype)))
                    .collect();
                if !names.is_empty() {
                    write!(out, "\n  {by}: {}", names.join("; ")).unwrap();
                }
            }
            out.push_str(&sharers_text(row.sharers.as_deref().unwrap_or_default()));
            writeln!(
                out,
                "\n  Evidence: {}; reason: {}. Next: {}",
                e(row.evidence),
                e(row.reason),
                e(row.next_check)
            )
            .unwrap();
        }
    }
    out
}
