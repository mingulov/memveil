// SPDX-License-Identifier: GPL-3.0-or-later
//! Explain the time structure of retained singleton egress-control samples.

use crate::analysis::exposure_context::SOURCE_ID;
use crate::analysis::exposure_timeline::{Mode, Observation, Tick, summarize};
use crate::model::{exposure::WINDOW_CLOCK_DOMAIN, report::Report};
use std::fmt::Write;

const SINGLETONS: [&str; 3] = ["dump", "hibernation", "module"];

fn label(mode: Mode) -> &'static str {
    match mode {
        Mode::Strict => "strict",
        Mode::Permissive => "permissive",
    }
}

pub(super) fn render(rep: &Report) -> String {
    let mut sources = rep
        .exposure
        .sources
        .iter()
        .filter(|s| s.source_id == SOURCE_ID);
    let Some(source) = sources.next() else {
        return String::new();
    };
    if sources.next().is_some() || !matches!(source.status.as_str(), "available" | "partial") {
        return "egress control timeline: unavailable (no unique usable source window)\n"
            .to_string();
    }
    let start = rep.window_start_ns.max(source.window_start_ns);
    let end = rep.window_end_ns.min(source.window_end_ns);
    if start >= end {
        return "egress control timeline: unavailable (no usable source window)\n".to_string();
    }

    let mut controls: [Vec<Tick>; SINGLETONS.len()] = Default::default();
    let mut unplaced = [0usize; SINGLETONS.len()];
    for fact in rep
        .exposure_facts
        .iter()
        .filter(|f| f.source_id == SOURCE_ID)
    {
        let Some((control, mode)) = fact.kind.split_once('-') else {
            continue;
        };
        let Some(i) = SINGLETONS.iter().position(|name| *name == control) else {
            continue;
        };
        let Some(ordinal) = fact
            .operation_id
            .strip_prefix("egress-sample-")
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
        else {
            unplaced[i] += 1;
            continue;
        };
        let mode = match mode {
            "strict" => Some(Mode::Strict),
            "permissive" => Some(Mode::Permissive),
            _ => None,
        };
        let observed = mode
            .filter(|_| {
                fact.semantics == "state"
                    && fact.caller_class == "egress-scanner"
                    && fact.native_result == Some(0)
                    && fact.clock_domain == WINDOW_CLOCK_DOMAIN
                    && fact.observed_uncertainty == 0
                    && fact.observed_start == fact.observed_end
                    && (start..end).contains(&fact.observed_start)
                    && fact.quality[0].status == "complete_for_scope"
                    && fact.quality[0].loss == Some(0)
            })
            .map(|mode| Observation {
                mode,
                time_ns: fact.observed_start - rep.window_start_ns,
            });
        controls[i].push(Tick {
            epoch: fact.epoch,
            ordinal,
            observed,
        });
    }

    let mut out =
        "egress control timeline (sampled modes; no continuous state inferred):\n".to_string();
    if rep.exposure_facts_withheld > 0 {
        out.push_str("  Some facts were withheld; adjacency is not verified.\n");
    }
    for ((name, ticks), unplaced) in SINGLETONS.into_iter().zip(controls).zip(unplaced) {
        let row = summarize(&ticks, rep.exposure_facts_withheld == 0 && unplaced == 0);
        let _ = writeln!(
            out,
            "  {name}: strict reads={}, permissive reads={}, unusable ticks={}, unplaced facts={}; repeated pairs={}, observed changes={}, censored links={}",
            row.strict,
            row.permissive,
            row.unusable_ticks,
            unplaced,
            row.repeated,
            row.changes,
            row.censored_links,
        );
        for bracket in &row.brackets {
            let _ = writeln!(
                out,
                "    {} → {} between +{} and +{} ns from capture start",
                label(bracket.before.mode),
                label(bracket.after.mode),
                bracket.before.time_ns,
                bracket.after.time_ns,
            );
        }
        if row.changes > row.brackets.len() {
            let _ = writeln!(
                out,
                "    {} further change brackets omitted",
                row.changes - row.brackets.len()
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{CoverageSource, ExposureFact, example_quality};

    fn sample(tick: u64, time: u64, mode: &str) -> ExposureFact {
        ExposureFact {
            source_id: "egress-controls".into(),
            operation_id: format!("egress-sample-{tick}"),
            caller_class: "egress-scanner".into(),
            semantics: "state".into(),
            kind: format!("dump-{mode}"),
            native_result: Some(0),
            clock_domain: WINDOW_CLOCK_DOMAIN.into(),
            observed_start: time,
            observed_end: time,
            quality: example_quality(),
            ..Default::default()
        }
    }

    fn input() -> Report {
        let mut rep = Report {
            has_exposure: true,
            window_start_ns: 100,
            window_end_ns: 200,
            ..Default::default()
        };
        rep.exposure.sources.push(CoverageSource {
            source_id: "egress-controls".into(),
            status: "partial".into(),
            window_start_ns: 100,
            window_end_ns: 200,
            ..CoverageSource::example()
        });
        rep
    }

    #[test]
    fn preserved_ordinary_capture_reports_repeated_points_not_changes() {
        let rep = crate::render::analyze_fixture("tests/fixtures/reader/context-030-live-a");
        let out = render(&rep);
        assert!(
            out.contains("dump: strict reads=30, permissive reads=0, unusable ticks=1"),
            "{out}"
        );
        assert!(
            out.contains("hibernation: strict reads=0, permissive reads=30, unusable ticks=1"),
            "{out}"
        );
        assert!(
            out.contains("module: strict reads=0, permissive reads=30, unusable ticks=1"),
            "{out}"
        );
        assert_eq!(
            out.matches("repeated pairs=29, observed changes=0, censored links=0")
                .count(),
            3,
            "{out}"
        );
    }

    #[test]
    fn bounds_real_changes_and_censors_historical_close_endpoint() {
        let mut rep = input();
        rep.exposure_facts = vec![
            sample(0, 100, "strict"),
            sample(1, 150, "permissive"),
            sample(2, 200, "strict"),
        ];
        let out = render(&rep);
        assert!(
            out.contains("dump: strict reads=1, permissive reads=1, unusable ticks=1"),
            "{out}"
        );
        assert!(out.contains("observed changes=1"), "{out}");
        assert!(
            out.contains("strict → permissive between +0 and +50 ns"),
            "{out}"
        );
        assert!(!out.contains("permissive → strict"), "{out}");
    }

    #[test]
    fn withholds_links_when_roster_incomplete_and_never_renders_unknown_labels() {
        let mut rep = input();
        rep.exposure_facts = vec![
            sample(0, 100, "strict"),
            sample(1, 150, "permissive"),
            sample(2, 180, "untrusted-label"),
        ];
        rep.exposure_facts_withheld = 1;
        let out = render(&rep);
        assert!(out.contains("unusable ticks=1"), "{out}");
        assert!(
            out.contains("observed changes=0, censored links=1"),
            "{out}"
        );
        assert!(!out.contains("untrusted-label"), "{out}");
    }
}
