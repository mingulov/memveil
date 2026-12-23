// SPDX-License-Identifier: GPL-3.0-or-later
//! Report renderers: text, JSON, and Markdown views over [`Report`](crate::model::report::Report).
//!
//! Every renderer takes a finished report plus a display device
//! filter; analysis and capture never meet rendering here. The text
//! and Markdown layouts are pinned byte-for-byte by the golden files
//! under `tests/golden/`; JSON follows the report 0.1.4 key order
//! with canonical decimal strings for every number.

pub(crate) mod assessment;
pub(crate) mod changes;
pub mod context;
mod context_timeline;
pub mod filter;
pub(crate) mod journal_timing;
pub mod json;
pub mod markdown;
mod observations;
// The dispatch module keeps its Mojo source basename (`render.mojo`),
// which collides with this directory module by design.
#[allow(clippy::module_inception)]
pub mod render;
pub(crate) mod shared;
pub mod text;

pub use crate::model::report::REPORT_SCHEMA_VERSION;
pub use context::{measured_duration, recorded_value};
pub use filter::{device_filter_resolves, resolve_device_filter};
pub use json::{escape_json, render_json};
pub use markdown::{escape_markdown, render_markdown};
pub use render::{RenderError, render};
pub use text::{escape_text, integrity_line, render_compact, render_text, verdict_line};

#[cfg(test)]
pub(crate) fn analyze_fixture(rel: &str) -> crate::model::report::Report {
    use crate::analysis::diagnostics::diagnose_report;
    use crate::analysis::engine::Analyzer;
    use crate::capture::reader::{default_limits, read_capture};
    use crate::model::report::{apply_checkpoint, apply_commitment, apply_integrity};

    let dir = format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"));
    let mut reader = read_capture(&dir, false, default_limits()).expect("read capture");
    let mut analyzer = Analyzer::new(reader.session.clone());
    while reader.has_more().expect("has_more") {
        let event = reader.next_event().expect("next event");
        analyzer.consume(&event).expect("consume");
    }
    let end = reader.session.window_end_ns;
    let partial = reader.partial;
    let mut rep = analyzer.finish(end, partial).expect("finish");
    apply_integrity(
        &mut rep,
        reader.integrity_verified,
        reader.session.integrity.events_bytes,
        reader.session.integrity.line_count,
    );
    if reader.checkpoint_prefix {
        apply_checkpoint(
            &mut rep,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
            reader.unverified_bytes,
        );
    }
    apply_commitment(
        &mut rep,
        reader.session.has_commitment,
        reader.commitment_verified,
    );
    diagnose_report(&mut rep, false, 0);
    rep
}

#[cfg(test)]
pub(crate) fn golden(rel: &str) -> String {
    let path = format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("read golden file {rel}"))
}

/// Attach canned policy outcomes (one per headline result)
/// to a fixture report for the policy goldens.
#[cfg(test)]
pub(crate) fn attach_policy_results(rep: &mut crate::model::report::Report) {
    use crate::model::exposure::PolicyResult;
    rep.has_policy_results = true;
    rep.policy_overall = "violates".to_string();
    rep.policy_results = vec![
        PolicyResult {
            rule_id: "census-quiet".to_string(),
            scope_id: "offline-report-scope".to_string(),
            reason: "rule 'census-quiet': no unexpected records over complete detail".to_string(),
            ..PolicyResult::example()
        },
        PolicyResult {
            rule_id: "no-unexpected-scan".to_string(),
            scope_id: "offline-report-scope".to_string(),
            result: "violates".to_string(),
            evidence_ids: vec!["iomem-0001".to_string(), "iomem-0002".to_string()],
            reason: "rule 'no-unexpected-scan': 2 unexpected records exceed max 0 (evidence [iomem-0001, iomem-0002]); next: compare the listed evidence against the authored allowlist"
                .to_string(),
            ..PolicyResult::example()
        },
        PolicyResult {
            rule_id: "no-unexpected-dma".to_string(),
            scope_id: "offline-report-scope".to_string(),
            result: "inconclusive".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: vec!["dma-virtio-paths".to_string()],
            reason: "rule 'no-unexpected-dma': required sources unavailable: [dma-virtio-paths]; next: re-run with the required collection admitted"
                .to_string(),
            ..PolicyResult::example()
        },
    ];
}
