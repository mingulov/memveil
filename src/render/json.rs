// SPDX-License-Identifier: GPL-3.0-or-later
//! JSON report renderer for ordinary and observation report lines.
//!
//! Every string passes through [`escape_json`], which emits the quoted JSON
//! literal with short escapes for quote, backslash, and common controls
//! and `\uXXXX` for the other harmful characters; the rest passes through raw.
//! Numbers stay canonical decimal strings; absent optionals stay absent
//! while explicit nulls echo as null, so the
//! report matches the session exactly; evidence_refs are omitted when
//! empty.

use super::filter::resolve_device_filter;
use super::text::is_harmful;
use crate::model::report::Report;
use crate::model::session::Channel;
use crate::model::sharing::known;
use crate::model::validate::FORMAT_VERSION;
use crate::model::validate::format_u64;

/// Render `s` as one quoted JSON string literal.
pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            // All of them are below U+10000: one group of four digits.
            c if is_harmful(c) => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn channel_json(label: &str, ch: &Channel, level: usize) -> String {
    let pad = "  ".repeat(level);
    let inner = format!("{pad}  ");
    let mut out = format!("{pad}{}: {{\n", escape_json(label));
    out.push_str(&format!(
        "{inner}\"status\": {},\n",
        escape_json(&ch.status)
    ));
    out.push_str(&format!("{inner}\"loss_count\": "));
    if ch.has_loss_count {
        out.push_str(&format!("\"{}\"", format_u64(ch.loss_count)));
    } else {
        out.push_str("null");
    }
    out.push_str(",\n");
    out.push_str(&format!("{inner}\"scope\": {},\n", escape_json(&ch.scope)));
    out.push_str(&format!("{inner}\"reason\": {}", escape_json(&ch.reason)));
    if !ch.evidence_refs.is_empty() {
        out.push_str(&format!(",\n{inner}\"evidence_refs\": ["));
        for (i, reference) in ch.evidence_refs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&escape_json(reference));
        }
        out.push(']');
    }
    out.push_str(&format!("\n{pad}}}"));
    out
}

/// Render quality.correlation.
fn correlation_json(rep: &Report, level: usize) -> String {
    let pad = "  ".repeat(level);
    let inner = format!("{pad}  ");
    let ch = &rep.q_correlation;
    let mut out = format!("{pad}{}: {{\n", escape_json("correlation"));
    out.push_str(&format!(
        "{inner}\"status\": {},\n",
        escape_json(&ch.status)
    ));
    out.push_str(&format!("{inner}\"loss_count\": "));
    if ch.has_loss_count {
        out.push_str(&format!("\"{}\"", format_u64(ch.loss_count)));
    } else {
        out.push_str("null");
    }
    out.push_str(",\n");
    out.push_str(&format!("{inner}\"scope\": {},\n", escape_json(&ch.scope)));
    out.push_str(&format!("{inner}\"reason\": {}", escape_json(&ch.reason)));
    if !ch.evidence_refs.is_empty() {
        out.push_str(&format!(",\n{inner}\"evidence_refs\": ["));
        for (i, reference) in ch.evidence_refs.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&escape_json(reference));
        }
        out.push(']');
    }
    out.push_str(&format!(",\n{inner}\"relations\": {{\n"));
    out.push_str(&channel_json(
        "mapping_release",
        &rep.q_corr_mapping,
        level + 2,
    ));
    out.push_str(",\n");
    out.push_str(&channel_json(
        "copy_attribution",
        &rep.q_corr_copy,
        level + 2,
    ));
    out.push_str(",\n");
    out.push_str(&channel_json(
        "sync_attribution",
        &rep.q_corr_sync,
        level + 2,
    ));
    out.push_str(&format!("\n{inner}}}"));
    out.push_str(&format!("\n{pad}}}"));
    out
}

/// The ratio, or null when nothing is known: a 0 would pass every limit.
fn loss_ratio(rep: &Report) -> String {
    if rep.verdict.ratio_known() {
        format!("\"{}\"", rep.verdict.loss_ratio_bps)
    } else {
        "null".to_string()
    }
}

fn text_or_null(text: &str) -> String {
    if text.is_empty() {
        "null".to_string()
    } else {
        escape_json(text)
    }
}

/// A name as a key: keys are `snake_case`.
pub(crate) fn json_key(name: &str) -> String {
    escape_json(&name.replace('-', "_"))
}

/// The head of the JSON of a recording, the same for all formats.
pub(crate) fn json_head(
    format: &str,
    recorded_at: &str,
    session_id: &str,
    window: (u64, u64),
) -> [(&'static str, String); 6] {
    [
        ("format", escape_json(format)),
        ("format_version", escape_json(FORMAT_VERSION)),
        ("program_version", escape_json(crate::PRODUCT_VERSION)),
        ("recorded_at", text_or_null(recorded_at)),
        ("session_id", escape_json(session_id)),
        (
            "duration_ns",
            format!("\"{}\"", window.1.saturating_sub(window.0)),
        ),
    ]
}

/// The table of callers, or null when nobody counted them.
fn callers_json(rep: &Report, device: &str) -> String {
    let Some(table) = &rep.bounce_callers else {
        return "null".to_string();
    };
    let text = |text: &Option<String>| text_or_null(text.as_deref().unwrap_or(""));
    let mut rows = Vec::new();
    for row in &table.rows {
        let id = row.device_id.as_deref();
        // What has no device can be of any.
        if !device.is_empty() && id.is_some_and(|id| id != device) {
            continue;
        }
        rows.push(format!(
            "\n      {{\"device_id\": {}, \"function\": {}, \"module\": {}, \"reason\": {}, \"attempts\": \"{}\", \"bytes\": \"{}\"}}",
            text(&row.device_id),
            text_or_null(known(&row.function).unwrap_or("")),
            text(&row.module),
            escape_json(&row.reason),
            row.attempts,
            row.bytes,
        ));
    }
    let missed = table.missed_calls.map(|n| format!("\"{n}\""));
    format!(
        "{{\n    \"missed_calls\": {},\n    \"rows\": [{}]\n  }}",
        missed.as_deref().unwrap_or("null"),
        rows.join(",")
    )
}

/// Render the JSON report.
pub fn render_json(rep: &Report, device_filter: &str) -> String {
    let filt = resolve_device_filter(&rep.devices, device_filter);
    let observations = rep.has_exposure || !rep.exposure_facts.is_empty();
    let mut out = String::from("{\n");
    let window = (rep.window_start_ns, rep.window_end_ns);
    let head = json_head("memveil-report", &rep.recorded_at, &rep.session_id, window);
    for (key, value) in head {
        out.push_str(&format!("  \"{key}\": {value},\n"));
    }
    out.push_str(&format!(
        "  \"integrity\": {{\"status\": {}, \"verified_bytes\": \"{}\", \"verified_events\": \"{}\"",
        escape_json(&rep.integrity_status),
        format_u64(rep.verified_bytes),
        format_u64(rep.verified_events)
    ));
    if rep.integrity_status == "checkpoint_prefix" {
        out.push_str(&format!(
            ", \"unverified_bytes\": \"{}\"",
            format_u64(rep.unverified_bytes)
        ));
    }
    out.push_str("},\n");
    if rep.synthetic {
        out.push_str("  \"synthetic\": true,\n");
    } else {
        out.push_str("  \"synthetic\": false,\n");
    }
    out.push_str(&format!(
        "  \"recorded_by\": {},\n",
        text_or_null(&rep.recorded_by)
    ));
    out.push_str(&format!(
        "  \"end_reason\": {},\n",
        text_or_null(&rep.end_reason)
    ));
    out.push_str("  \"environment\": {\n");
    out.push_str(&format!("    \"mode\": {},\n", escape_json(&rep.env.mode)));
    out.push_str(&format!(
        "    \"detection\": {},\n",
        escape_json(&rep.env.detection)
    ));
    if rep.env.evidence.is_empty() {
        out.push_str("    \"evidence\": []\n");
    } else {
        out.push_str("    \"evidence\": [\n");
        for (i, e) in rep.env.evidence.iter().enumerate() {
            out.push_str(&format!(
                "      {{\"type\": {}, \"source\": {}, \"interpretation\": {}}}",
                escape_json(&e.item_type),
                escape_json(&e.source),
                escape_json(&e.interpretation)
            ));
            if i + 1 < rep.env.evidence.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ]\n");
    }
    out.push_str("  },\n");
    out.push_str("  \"device_catalog\": {\n");
    if rep.devices.is_empty() {
        out.push_str("    \"devices\": []\n");
    } else {
        out.push_str("    \"devices\": [\n");
        for (i, d) in rep.devices.iter().enumerate() {
            out.push_str(&format!(
                "      {{\"device_id\": {}, \"name\": {}}}",
                escape_json(&d.device_id),
                escape_json(&d.name)
            ));
            if i + 1 < rep.devices.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ]\n");
    }
    out.push_str("  },\n");
    out.push_str("  \"capabilities\": [\n");
    for (i, c) in rep.caps.iter().enumerate() {
        out.push_str(&format!(
            "    {{\"name\": {}, \"status\": {}",
            escape_json(&c.name),
            escape_json(&c.status)
        ));
        out.push_str(&format!(", \"reason\": {}}}", escape_json(&c.reason)));
        if i + 1 < rep.caps.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");
    out.push_str("  \"quality\": {\n");
    out.push_str(&channel_json("detail", &rep.q_detail, 2));
    out.push_str(",\n");
    out.push_str(&channel_json("aggregate", &rep.q_aggregate, 2));
    out.push_str(",\n");
    out.push_str(&correlation_json(rep, 2));
    out.push_str(",\n");
    out.push_str(&channel_json("baseline", &rep.q_baseline, 2));
    out.push_str(",\n");
    out.push_str(&channel_json("terminal", &rep.q_terminal, 2));
    out.push('\n');
    out.push_str("  },\n");
    out.push_str("  \"verdict\": {\n");
    out.push_str(&format!(
        "    \"name\": {},\n",
        escape_json(&rep.verdict.name)
    ));
    out.push_str(&format!("    \"loss_ratio_bps\": {},\n", loss_ratio(rep)));
    out.push_str(&format!(
        "    \"delivered\": \"{}\"\n",
        format_u64(rep.detail_delivered)
    ));
    out.push_str("  },\n");
    let shown = rep
        .metrics
        .iter()
        .filter(|m| filt.is_empty() || !m.has_device_id || m.device_id == filt)
        .count();
    if shown == 0 {
        out.push_str("  \"metrics\": [],\n");
    } else {
        out.push_str("  \"metrics\": [\n");
        let mut emitted = 0;
        for m in &rep.metrics {
            if !filt.is_empty() && m.has_device_id && m.device_id != filt {
                continue;
            }
            out.push_str(&format!("    {{\"name\": {}", escape_json(&m.name)));
            out.push_str(", \"value\": ");
            if m.has_value {
                out.push_str(&format!("\"{}\"", format_u64(m.value)));
            } else {
                out.push_str("null");
            }
            out.push_str(&format!(
                ", \"at_least\": {}, \"unit\": {}, \"measurement\": {}, \"coverage\": {}, \"confidence\": {}",
                m.at_least,
                escape_json(&m.unit),
                escape_json(&m.measurement),
                escape_json(&m.coverage),
                escape_json(&m.confidence)
            ));
            out.push_str(", \"aggregation\": ");
            if m.has_aggregation {
                out.push_str(&escape_json(&m.aggregation));
            } else {
                out.push_str("null");
            }
            out.push_str(", \"sample_count\": ");
            if m.has_sample_count {
                out.push_str(&format!("\"{}\"", format_u64(m.sample_count)));
            } else {
                out.push_str("null");
            }
            out.push_str(", \"dimensions\": {\"device_id\": ");
            if m.has_device_id {
                out.push_str(&escape_json(&m.device_id));
            } else {
                out.push_str("null");
            }
            out.push_str(", \"pool_id\": ");
            if m.has_pool_id {
                out.push_str(&escape_json(&m.pool_id));
            } else {
                out.push_str("null");
            }
            out.push_str(&format!(
                "}}, \"scope\": {}, \"notes\": {}}}",
                escape_json(&m.scope),
                escape_json(&m.notes)
            ));
            emitted += 1;
            if emitted < shown {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
    }
    out.push_str(&format!(
        "  \"bounce_callers\": {},\n",
        callers_json(rep, &filt)
    ));
    if rep.findings.is_empty() {
        out.push_str("  \"findings\": [],\n");
    } else {
        out.push_str("  \"findings\": [\n");
        for (i, finding) in rep.findings.iter().enumerate() {
            out.push_str(&format!(
                "    {{\"code\": {}, \"severity\": {}, \"explanation\": {}, \"evidence_refs\": [",
                escape_json(&finding.code),
                escape_json(&finding.severity),
                escape_json(&finding.explanation)
            ));
            for (ri, reference) in finding.evidence_refs.iter().enumerate() {
                if ri > 0 {
                    out.push_str(", ");
                }
                out.push_str(&escape_json(reference));
            }
            out.push_str(&format!(
                "], \"scope\": {}, \"limitations\": {}}}",
                escape_json(&finding.scope),
                escape_json(&finding.limitations)
            ));
            if i + 1 < rep.findings.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
    }
    let mut limitations = rep.limitations.clone();
    if observations {
        out.push_str(&format!(
            "  \"observations\": {},\n",
            super::observations::render(rep)
        ));
        limitations.push(
            "Observations describe retained capture-wide evidence, not absence of activity; see session.json exposure and events.ndjson exposure_fact lines for the original records.".to_string(),
        );
    }
    if limitations.is_empty() {
        out.push_str("  \"limitations\": []\n");
    } else {
        out.push_str("  \"limitations\": [\n");
        for (i, limitation) in limitations.iter().enumerate() {
            out.push_str(&format!("    {}", escape_json(limitation)));
            if i + 1 < limitations.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::super::analyze_fixture;
    use super::*;
    use crate::model::callers::{BounceCaller, BounceCallers};
    use crate::model::metric::Metric;
    use crate::model::report::ReportCap;
    use crate::model::scan::Scanner;

    fn parse_back(doc: &str) -> String {
        let mut scan = Scanner::new(doc.as_bytes());
        let out = scan.parse_string("test").expect("parse string");
        scan.skip_ws();
        assert!(scan.at_end());
        out
    }

    #[test]
    fn the_callers_are_an_object_or_null() {
        let row = |device: Option<&str>, bytes| BounceCaller {
            device_id: device.map(str::to_string),
            function: "virtblk_add_req".to_string(),
            module: device.map(|_| "virtio_blk".to_string()),
            reason: "named".to_string(),
            attempts: 2,
            bytes,
        };
        let mut rep = Report::default();
        assert!(render_json(&rep, "").contains("\n  \"bounce_callers\": null,\n"));
        rep.bounce_callers = Some(BounceCallers {
            missed_calls: None,
            rows: vec![row(Some("dev-1"), 9), row(None, 8)],
        });
        let first = "{\"device_id\": \"dev-1\", \"function\": \"virtblk_add_req\", \"module\": \"virtio_blk\", \"reason\": \"named\", \"attempts\": \"2\", \"bytes\": \"9\"}";
        let second = "{\"device_id\": null, \"function\": \"virtblk_add_req\", \"module\": null, \"reason\": \"named\", \"attempts\": \"2\", \"bytes\": \"8\"}";
        let whole =
            |rows| format!("{{\n    \"missed_calls\": null,\n    \"rows\": [\n      {rows}]\n  }}");
        let both = format!("{first},\n      {second}");
        assert_eq!(callers_json(&rep, ""), whole(both));
        // The row without a device can be of any.
        assert_eq!(callers_json(&rep, "dev-1"), callers_json(&rep, ""));
        assert_eq!(callers_json(&rep, "dev-2"), whole(second.to_string()));
        assert_wellformed(&render_json(&rep, ""));
    }

    fn assert_wellformed(doc: &str) {
        let mut scan = Scanner::new(doc.as_bytes());
        scan.skip_value("test").expect("skip value");
        scan.skip_ws();
        assert!(scan.at_end());
    }

    #[test]
    fn escape_json_roundtrip() {
        let cases = [
            "plain".to_string(),
            "a\"b\\c/d\u{e9}\u{1f600}".to_string(),
            "x\u{1}\u{1b}\u{7f}\n\t end".to_string(),
        ];
        for case in cases {
            assert_eq!(parse_back(&escape_json(&case)), case);
        }
        assert_eq!(escape_json("a"), "\"a\"");
        assert_eq!(escape_json("say \"hi\""), "\"say \\\"hi\\\"\"");
    }

    #[test]
    fn escape_json_control_spellings() {
        assert_eq!(escape_json("\u{8}"), "\"\\b\"");
        assert_eq!(escape_json("\u{c}"), "\"\\f\"");
        assert_eq!(escape_json("\u{1}"), "\"\\u0001\"");
        assert_eq!(escape_json("\u{7f}"), "\"\\u007f\"");
        assert_eq!(escape_json("\u{9b}\u{202e}"), "\"\\u009b\\u202e\"");
        assert_eq!(escape_json("d\u{e9}e"), "\"d\u{e9}e\"");
    }

    #[test]
    fn json_wellformed_for_every_golden_input() {
        for dir in [
            "tests/fixtures/attempts",
            "tests/fixtures/reader/escape",
            "tests/fixtures/reader/privacy-canary",
            "tests/fixtures/lifecycle/lifecycle-nested",
            "tests/fixtures/lifecycle/copy-before-failure",
            "tests/fixtures/pools/pressure",
            "tests/fixtures/reader/exposure-030",
            "tests/fixtures/reader/mapping-030",
        ] {
            assert_wellformed(&render_json(&analyze_fixture(dir), ""));
        }
    }

    #[test]
    fn json_report_version() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        assert!(render_json(&rep, "").contains("\"format_version\": \"0.7\""));
    }

    #[test]
    fn json_verdict() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        let doc = render_json(&rep, "");
        assert!(doc.contains("\"verdict\": {"));
        assert!(doc.contains("\"name\": \"partial_unknown_loss\""));
        assert!(doc.contains("\"loss_ratio_bps\": null"));
        assert!(doc.contains("\"delivered\": \"3\""));
    }

    #[test]
    fn json_top_level_key_order_verbatim() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        let doc = render_json(&rep, "");
        let keys = [
            "\"format\"",
            "\"format_version\"",
            "\"program_version\"",
            "\"recorded_at\"",
            "\"session_id\"",
            "\"integrity\"",
            "\"synthetic\"",
            "\"environment\"",
            "\"device_catalog\"",
            "\"capabilities\"",
            "\"quality\"",
            "\"verdict\"",
            "\"metrics\"",
            "\"findings\"",
            "\"limitations\"",
        ];
        let mut prev = 0;
        for key in keys {
            let pos = doc.find(key).unwrap_or_else(|| panic!("missing {key}"));
            assert!(pos > prev, "{key} out of order");
            prev = pos;
        }
    }

    #[test]
    fn json_relations_present_when_split() {
        let rep = analyze_fixture("tests/fixtures/lifecycle/relations-copy-only");
        let doc = render_json(&rep, "");
        assert!(doc.contains("\"relations\""));
        assert!(doc.contains("\"copy_attribution\""));
        assert_wellformed(&doc);
    }

    #[test]
    fn json_escapes() {
        let rep = analyze_fixture("tests/fixtures/reader/escape");
        let out = render_json(&rep, "");
        let parts: Vec<&str> = out
            .split("\"a\\\"b\\\\c|d_e*f[g]h`i&<j>kdr\\nv\\u001be\"")
            .collect();
        assert_eq!(parts.len(), 2);
    }

    #[test]
    fn json_exact_u64() {
        let mut rep = Report {
            session_id: "u64probe".to_string(),
            synthetic: true,
            engine_version: crate::ENGINE_VERSION.to_string(),
            window_start_ns: 100,
            window_end_ns: 200,
            ..Report::default()
        };
        rep.env.mode = "unknown".to_string();
        rep.env.detection = "unverified".to_string();
        rep.metrics.push(Metric {
            name: "big".to_string(),
            has_value: true,
            value: u64::MAX,
            unit: "bytes".to_string(),
            ..Metric::default()
        });
        assert!(render_json(&rep, "").contains("\"value\": \"18446744073709551615\""));
    }

    #[test]
    fn ordinary_guest_json_reports_measured_zero_and_retained_facts() {
        let rep = analyze_fixture("tests/fixtures/reader/context-030-synthetic");
        let out = render_json(&rep, "");
        assert_wellformed(&out);
        assert!(out.contains("\"format_version\": \"0.7\""));
        assert!(out.contains("\"observations\":"));
        assert!(out.contains("\"dax_devices\": \"0\""));
        assert!(out.contains("\"mmio_entries\": \"2\""));
        assert!(out.contains("\"pci_devices\": \"7\""));
        assert!(out.contains("\"semantics\": \"state\", \"retained\": \"2\""));
        assert!(out.contains("\"semantics\": \"inventory\", \"retained\": \"2\""));
        assert!(out.contains("no-safe-source"));
        assert!(!out.contains("\"object_token\""));
    }

    #[test]
    fn capabilities_matrix_json() {
        let mut rep = Report::default();
        rep.caps.push(ReportCap {
            name: "attempt-trace".to_string(),
            status: "partial".to_string(),
            reason: "capture ok".to_string(),
        });
        rep.caps.push(ReportCap {
            name: "mapping-lifecycle".to_string(),
            status: "unavailable".to_string(),
            reason: "no source".to_string(),
        });
        let doc = render_json(&rep, "");
        assert!(doc.contains(
            "{\"name\": \"attempt-trace\", \"status\": \"partial\", \"reason\": \"capture ok\"}"
        ));
        assert!(doc.contains(
            "{\"name\": \"mapping-lifecycle\", \"status\": \"unavailable\", \"reason\": \"no source\"}"
        ));
    }

    #[test]
    fn device_name_filter_resolves_json() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        assert_eq!(render_json(&rep, "testdev0"), render_json(&rep, "dev-1"));
    }

    #[test]
    fn golden_inputs_render_deterministically() {
        let rep = analyze_fixture("tests/fixtures/attempts");
        assert_eq!(render_json(&rep, ""), render_json(&rep, ""));
    }

    #[test]
    fn json_summarizes_exposure_without_raw_records() {
        let rep = analyze_fixture("tests/fixtures/reader/exposure-030");
        let out = render_json(&rep, "");
        assert!(out.contains("\"format_version\": \"0.7\""));
        assert!(out.contains("\"observations\":"));
        assert!(!out.contains("\"object_token\""));
        assert!(
            out.contains("exposure")
                && out.contains("session.json")
                && out.contains("events.ndjson")
        );
    }

    #[test]
    fn unknown_counter_is_omitted_not_exposed_or_zero_filled() {
        let mut rep = analyze_fixture("tests/fixtures/reader/exposure-030");
        let s = &mut rep.exposure.samples[0];
        s.counts.clear();
        s.counts.push(("opaque-producer-internal".into(), 897));
        rep.exposure_facts_withheld = 9;
        let doc = render_json(&rep, "");
        assert!(!doc.contains("opaque-producer-internal"));
        assert!(doc.contains("\"counts\": {}, \"omitted_counters\": \"1\""));
        assert!(doc.contains("\"withheld_facts\": \"9\""));
    }

    #[test]
    fn json_exposure_note_respects_256_bound() {
        // A full limitation list plus the exposure note
        // still fits the 256-entry array bound: the analyzer
        // reserves the slot, the renderer fills it.
        let rep = Report {
            has_exposure: true,
            limitations: (0..255).map(|n| format!("note {n}")).collect(),
            ..Default::default()
        };
        let out = render_json(&rep, "");
        assert!(out.contains("session.json exposure"));
        let mut in_array = false;
        let mut entries = 0;
        for line in out.lines() {
            if line.contains("\"limitations\"") {
                in_array = true;
                continue;
            }
            if in_array {
                if line.starts_with("  ]") {
                    break;
                }
                if line.starts_with("    \"") {
                    entries += 1;
                }
            }
        }
        assert_eq!(entries, 256);
    }
}
