// SPDX-License-Identifier: GPL-3.0-or-later
//! Explain the time structure of retained egress-control samples.

use crate::analysis::exposure_context::{KNOWN_BACKING, KNOWN_ENCRYPTION, SOURCE_ID};
use crate::analysis::exposure_timeline::{Mode, Observation, Tick, summarize};
use crate::model::{
    exposure::{ExposureFact, WINDOW_CLOCK_DOMAIN},
    report::Report,
};
use std::{collections::BTreeMap, fmt::Write};

const SINGLETONS: [&str; 3] = ["dump", "hibernation", "module"];

fn label(mode: Mode) -> &'static str {
    match mode {
        Mode::Strict => "strict",
        Mode::Permissive => "permissive",
    }
}

fn tick_ordinal(fact: &ExposureFact) -> Option<u64> {
    fact.operation_id
        .strip_prefix("egress-sample-")
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
}

fn usable_point(fact: &ExposureFact, semantics: &str, start: u64, end: u64) -> bool {
    fact.semantics == semantics
        && fact.caller_class == "egress-scanner"
        && fact.native_result == Some(0)
        && fact.clock_domain == WINDOW_CLOCK_DOMAIN
        && fact.observed_uncertainty == 0
        && fact.observed_start == fact.observed_end
        && (start..end).contains(&fact.observed_start)
        && fact.quality[0].status == "complete_for_scope"
        && fact.quality[0].loss == Some(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SwapRead {
    Empty,
    Listed,
}

fn swap_point(fact: &ExposureFact, start: u64, end: u64) -> Option<(SwapRead, u64)> {
    if fact.direction != "none" || fact.peer_class != "none-observed" {
        return None;
    }
    let (read, semantics) = if fact.kind == "swap-inventory-empty" {
        (SwapRead::Empty, "inventory")
    } else {
        // Match only the producer's fixed slot grammar. The final slot
        // is not an identity and is never copied into this summary.
        let mut slots = fact.kind.strip_prefix("swap-")?.splitn(4, '-');
        if !KNOWN_BACKING.contains(&slots.next()?)
            || !KNOWN_ENCRYPTION.contains(&slots.next()?)
            || !matches!(slots.next()?, "resolved" | "unresolved")
            || slots.next()?.is_empty()
        {
            return None;
        }
        (SwapRead::Listed, "state")
    };
    usable_point(fact, semantics, start, end).then_some((read, fact.observed_start))
}

#[derive(Default)]
struct Points {
    count: usize,
    bounds: Option<(u64, u64)>,
}

impl Points {
    fn add(&mut self, time: u64) {
        self.count += 1;
        self.bounds = Some(self.bounds.map_or((time, time), |(first, last)| {
            (first.min(time), last.max(time))
        }));
    }

    fn describe(&self) -> String {
        self.bounds.map_or_else(
            || "unobserved".to_string(),
            |(first, last)| format!("{} (first +{first} ns, last +{last} ns)", self.count),
        )
    }
}

#[derive(Default)]
struct SwapTicks {
    placed: BTreeMap<(u64, u64), Option<(SwapRead, u64)>>,
    unplaced: usize,
}

impl SwapTicks {
    fn push(&mut self, fact: &ExposureFact, envelope_witness: bool, start: u64, end: u64) {
        let Some(tick) = tick_ordinal(fact) else {
            self.unplaced += 1;
            return;
        };
        let point = envelope_witness
            .then(|| swap_point(fact, start, end))
            .flatten();
        self.placed
            .entry((fact.epoch, tick))
            .and_modify(|current| {
                // A table read can emit several listed rows at its one
                // stamp. It cannot emit two empty markers, or a mixture.
                if current.is_none_or(|(kind, _)| kind != SwapRead::Listed) || *current != point {
                    *current = None;
                }
            })
            .or_insert(point);
    }

    fn write(self, out: &mut String, capture_start: u64, withheld: bool) {
        if withheld {
            out.push_str("  swap inventory: unavailable (some exposure facts were withheld)\n");
            return;
        }
        let mut empty = Points::default();
        let mut listed = Points::default();
        let mut unusable = 0;
        for point in self.placed.into_values() {
            match point {
                Some((SwapRead::Empty, time)) => empty.add(time - capture_start),
                Some((SwapRead::Listed, time)) => listed.add(time - capture_start),
                None => unusable += 1,
            }
        }
        let _ = writeln!(
            out,
            "  swap inventory (retained reads, times from capture start): empty reads={}; listed-entry reads={}; unusable ticks={unusable}; unplaced facts={}",
            empty.describe(),
            listed.describe(),
            self.unplaced,
        );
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
    let mut swap = SwapTicks::default();
    for (index, fact) in rep
        .exposure_facts
        .iter()
        .enumerate()
        .filter(|(_, f)| f.source_id == SOURCE_ID)
    {
        let Some((control, mode)) = fact.kind.split_once('-') else {
            continue;
        };
        if control == "swap" {
            let envelope_witness = rep
                .observed_swap_snapshot_witnesses
                .get(index)
                .copied()
                .unwrap_or(false);
            swap.push(fact, envelope_witness, start, end);
            continue;
        }
        let Some(i) = SINGLETONS.iter().position(|name| *name == control) else {
            continue;
        };
        let Some(ordinal) = tick_ordinal(fact) else {
            unplaced[i] += 1;
            continue;
        };
        let mode = match mode {
            "strict" => Some(Mode::Strict),
            "permissive" => Some(Mode::Permissive),
            _ => None,
        };
        let observed = mode
            .filter(|_| usable_point(fact, "state", start, end))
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
    swap.write(
        &mut out,
        rep.window_start_ns,
        rep.exposure_facts_withheld > 0,
    );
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
            length_bytes: Some(0),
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

    fn swap_sample(tick: u64, time: u64, kind: &str) -> ExposureFact {
        let mut fact = sample(tick, time, "strict");
        fact.kind = kind.into();
        fact.direction = "none".into();
        fact.peer_class = "none-observed".into();
        if kind == "swap-inventory-empty" {
            fact.semantics = "inventory".into();
        }
        fact
    }

    #[test]
    fn swap_timeline_requires_observed_direct_profile_matched_snapshot_envelopes() {
        use crate::analysis::attempts::AttemptAnalyzer;
        use crate::model::{
            encode::encode_event_line,
            event::{Event, parse_event},
            session::Session,
        };
        let mut rep = input();
        rep.exposure.sources[0].profile_id = "synthetic-swap-timeline".into();
        let mut analyzer = AttemptAnalyzer::new(Session {
            window_start_ns: rep.window_start_ns,
            window_end_ns: rep.window_end_ns,
            has_exposure: true,
            exposure: rep.exposure,
            ..Default::default()
        });
        let labels = [
            ("observed", "direct", "synthetic-swap-timeline", "snapshot"),
            ("derived", "direct", "synthetic-swap-timeline", "snapshot"),
            (
                "observed",
                "unpaired",
                "synthetic-swap-timeline",
                "snapshot",
            ),
            ("observed", "direct", "other-profile", "snapshot"),
            (
                "observed",
                "direct",
                "synthetic-swap-timeline",
                "other-backend",
            ),
        ];
        for (i, (measurement, correlation, profile, backend)) in labels.into_iter().enumerate() {
            let tick = i as u64;
            let time = 110 + tick * 10;
            let mut fact = swap_sample(tick, time, "swap-inventory-empty");
            fact.evidence_id = format!("synthetic-swap-empty-{tick}");
            let ev = Event {
                session_id: "synthetic-swap-timeline".into(),
                seq: tick,
                ts_ns: time,
                kind: "exposure_fact".into(),
                source_hook: "context:snapshot".into(),
                source_backend: backend.into(),
                source_profile_id: profile.into(),
                source_measurement: measurement.into(),
                source_correlation: correlation.into(),
                exposure_version: true,
                has_fact: true,
                fact,
                ..Default::default()
            };
            let line = encode_event_line(&ev).expect("encode only inert fixture events");
            let parsed = parse_event(&line).expect("every envelope is parser accepted");
            analyzer.consume(&parsed);
        }
        let report = analyzer.finish(200, false, false, false).expect("finish");
        assert_eq!(
            report.exposure_facts.len(),
            5,
            "ordinary report keeps all facts"
        );
        let out = render(&report);
        assert!(
            out.contains("empty reads=1 (first +10 ns, last +10 ns); listed-entry reads=unobserved; unusable ticks=4; unplaced facts=0"),
            "{out}"
        );
    }

    #[test]
    fn swap_timeline_locates_readable_empty_and_lists_distinct_ticks_not_rows() {
        let mut rep = input();
        rep.exposure_facts = vec![
            swap_sample(0, 100, "swap-inventory-empty"),
            swap_sample(1, 120, "swap-partition-unknown-resolved-test-a"),
            swap_sample(1, 120, "swap-file-unknown-unresolved-test-b"),
            // No retained swap fact at tick two; this neither extends the
            // listed state nor becomes a false empty sample.
            swap_sample(3, 180, "swap-inventory-empty"),
        ];
        rep.observed_swap_snapshot_witnesses = vec![true; rep.exposure_facts.len()];
        let out = render(&rep);
        assert!(
            out.contains("empty reads=2 (first +0 ns, last +80 ns); listed-entry reads=1 (first +20 ns, last +20 ns); unusable ticks=0; unplaced facts=0"),
            "{out}"
        );
        assert!(!out.contains("test-a") && !out.contains("test-b"), "{out}");
    }

    #[test]
    fn swap_timeline_censors_conflicts_denials_and_outside_source_points() {
        let mut rep = input();
        rep.exposure.sources[0].window_start_ns = 101;
        let mut denied = swap_sample(1, 120, "swap-unknown-unknown-unknown-unknown");
        denied.native_result = Some(-13);
        let mut unplaced = swap_sample(6, 185, "swap-inventory-empty");
        unplaced.operation_id = "invalid-tick".into();
        rep.exposure_facts = vec![
            swap_sample(0, 100, "swap-inventory-empty"),
            denied,
            swap_sample(2, 130, "swap-inventory-empty"),
            swap_sample(2, 130, "swap-partition-unknown-resolved-test-a"),
            swap_sample(3, 140, "swap-inventory-empty"),
            swap_sample(3, 140, "swap-inventory-empty"),
            swap_sample(4, 150, "swap-file-unknown-unresolved-test-b"),
            swap_sample(4, 151, "swap-file-unknown-unresolved-test-c"),
            swap_sample(5, 200, "swap-inventory-empty"),
            unplaced,
        ];
        rep.observed_swap_snapshot_witnesses = vec![true; rep.exposure_facts.len()];
        let out = render(&rep);
        assert!(
            out.contains("empty reads=unobserved; listed-entry reads=unobserved; unusable ticks=6; unplaced facts=1"),
            "{out}"
        );
    }

    #[test]
    fn swap_timeline_refuses_withheld_facts_and_legacy_absence_never_means_empty() {
        let mut rep = input();
        rep.exposure_facts = vec![sample(0, 110, "strict")];
        let out = render(&rep);
        assert!(
            out.contains("empty reads=unobserved; listed-entry reads=unobserved; unusable ticks=0; unplaced facts=0"),
            "{out}"
        );
        rep.exposure_facts
            .push(swap_sample(0, 110, "swap-inventory-empty"));
        rep.exposure_facts_withheld = 1;
        let out = render(&rep);
        assert!(
            out.contains("swap inventory: unavailable (some exposure facts were withheld)"),
            "{out}"
        );
        assert!(!out.contains("empty reads=1"), "{out}");
    }

    #[test]
    fn synthetic_ordinary_capture_reports_repeated_points_not_changes() {
        let rep =
            crate::render::analyze_fixture("tests/fixtures/reader/context-timeline-synthetic");
        let out = render(&rep);
        assert!(
            out.contains("dump: strict reads=3, permissive reads=0, unusable ticks=1"),
            "{out}"
        );
        assert!(
            out.contains("hibernation: strict reads=0, permissive reads=3, unusable ticks=1"),
            "{out}"
        );
        assert!(
            out.contains("module: strict reads=0, permissive reads=3, unusable ticks=1"),
            "{out}"
        );
        assert_eq!(
            out.matches("repeated pairs=2, observed changes=0, censored links=0")
                .count(),
            3,
            "{out}"
        );
        assert!(
            out.contains(
                "empty reads=unobserved; listed-entry reads=2 (first +100 ns, last +1300 ns)"
            ),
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
