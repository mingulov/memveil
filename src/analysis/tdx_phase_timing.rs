// SPDX-License-Identifier: GPL-3.0-or-later
//! Phase durations of existing guest-side TDX records. The interval
//! between callbacks is not CPU time, memory state, or host access.

use crate::analysis::journal_timing::Distribution;
use crate::model::event::Event;
use crate::model::exposure::{
    CAP_HOST_INTERFACES, CoverageSource, DETAIL, IDENTITY, TERMINAL, WINDOW_CLOCK_DOMAIN,
};
use std::collections::BTreeMap;

// The native host path keeps at most this many detail facts. Valid offline
// streams may be bigger; refuse the distribution instead of sampling an
// arbitrary prefix of operation identities, whose later counterparts may
// lie beyond the retention limit.
const OPERATION_BUDGET: usize = 65536;
const OUTCOMES: &[&str] = &[
    "both-native-zero",
    "prepare-native-rejection",
    "finish-native-rejection",
    "both-native-rejections",
    "native-outcome-unknown",
];

pub(crate) const WITHHELD_RECORD_LABELS: [&str; 5] = [
    "unconfirmed_source",
    "unconfirmed_clock",
    "unresolved_entry",
    "outside_window",
    "unsupported_record",
];

#[repr(usize)]
enum StageProblem {
    Source,
    Clock,
    Entry,
    Window,
    Shape,
}

#[derive(Default)]
pub(crate) struct PhaseGroup {
    pub(crate) prepare: Distribution,
    pub(crate) between: Distribution,
    pub(crate) finish: Distribution,
    pub(crate) envelope: Distribution,
}

#[derive(Default)]
pub(crate) struct TdxSummary {
    pub(crate) complete_pairs: u64,
    pub(crate) missing_prepare: u64,
    pub(crate) missing_finish: u64,
    pub(crate) ambiguous: u64,
    pub(crate) overlap_or_direction: u64,
    groups: [Option<Box<PhaseGroup>>; 10],
}

impl TdxSummary {
    pub(crate) fn groups(&self) -> impl Iterator<Item = (&'static str, &'static str, &PhaseGroup)> {
        self.groups.iter().enumerate().filter_map(|(i, group)| {
            let group = group.as_deref()?;
            let direction = if i < OUTCOMES.len() {
                "share"
            } else {
                "restore"
            };
            Some((direction, OUTCOMES[i % OUTCOMES.len()], group))
        })
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.missing_prepare != 0
            || self.missing_finish != 0
            || self.ambiguous != 0
            || self.overlap_or_direction != 0
    }
}

#[derive(Clone, Copy)]
struct Stage {
    restore: bool,
    from: u64,
    to: u64,
    native: Option<i64>,
}

#[derive(Default)]
struct Pair {
    prepare: Option<Stage>,
    finish: Option<Stage>,
    ambiguous: bool,
}

struct Window {
    profile: String,
    start: u64,
    end: u64,
}

#[derive(Default)]
pub(crate) struct TdxTiming {
    window: Option<Window>,
    pairs: BTreeMap<u64, BTreeMap<String, Pair>>,
    tracked: usize,
    pub(crate) status: &'static str,
    pub(crate) records: u64,
    pub(crate) invalid_records: u64,
    pub(crate) withheld_records: [u64; WITHHELD_RECORD_LABELS.len()],
}

impl TdxTiming {
    pub(crate) fn new(sources: &[CoverageSource]) -> Option<Self> {
        let mut rows = sources.iter().filter(|row| {
            row.source_id == "tdx-conversions"
                && row.capability == CAP_HOST_INTERFACES
                && row.phase == "observed"
        });
        let row = rows.next()?;
        let status = if rows.next().is_some() {
            "ambiguous"
        } else if row.window_start_ns >= row.window_end_ns {
            "unavailable"
        } else {
            match row.status.as_str() {
                "available"
                    if [DETAIL, IDENTITY, TERMINAL]
                        .into_iter()
                        .all(|i| row.quality[i].status == "complete_for_scope") =>
                {
                    "available"
                }
                "available" => "partial",
                "partial" => "partial",
                "not_applicable" => "not-applicable",
                _ => "unavailable",
            }
        };
        let window = matches!(status, "available" | "partial").then(|| Window {
            profile: row.profile_id.clone(),
            start: row.window_start_ns,
            end: row.window_end_ns,
        });
        Some(Self {
            window,
            status,
            ..Self::default()
        })
    }

    pub(crate) fn observe(&mut self, ev: &Event) {
        let fact = &ev.fact;
        if !ev.has_fact || fact.source_id != "tdx-conversions" {
            return;
        }
        self.records += 1;
        let Some(window) = &self.window else { return };
        let stage = parse_stage(ev, window);
        let stage = match stage {
            Ok(valid) => Some(valid),
            Err(problem) => {
                self.invalid_records += 1;
                self.withheld_records[problem as usize] += 1;
                None
            }
        };
        let operations = self.pairs.entry(fact.epoch).or_default();
        if !operations.contains_key(fact.operation_id.as_str()) {
            if self.tracked == OPERATION_BUDGET {
                // A later duplicate could invalidate an apparent pair. If
                // this view cannot check the whole admitted ID set, do not
                // emit percentile samples from a silently chosen prefix.
                self.pairs.clear();
                self.window = None;
                self.status = "operation-budget";
                return;
            }
            self.tracked += 1;
            operations.insert(fact.operation_id.clone(), Pair::default());
        }
        let Some(pair) = operations.get_mut(fact.operation_id.as_str()) else {
            return;
        };
        let Some((finish, stage)) = stage else {
            pair.ambiguous = true;
            return;
        };
        let slot = if finish {
            &mut pair.finish
        } else {
            &mut pair.prepare
        };
        if slot.replace(stage).is_some() {
            pair.ambiguous = true;
        }
    }

    pub(crate) fn summarize(&self) -> Option<TdxSummary> {
        self.window.as_ref()?;
        let mut out = TdxSummary::default();
        for pair in self.pairs.values().flat_map(|epoch| epoch.values()) {
            if pair.ambiguous {
                out.ambiguous += 1;
                continue;
            }
            let (prepare, finish) = match (pair.prepare, pair.finish) {
                (Some(prepare), Some(finish)) => (prepare, finish),
                (None, _) => {
                    out.missing_prepare += 1;
                    continue;
                }
                (_, None) => {
                    out.missing_finish += 1;
                    continue;
                }
            };
            if prepare.restore != finish.restore || prepare.to > finish.from {
                out.overlap_or_direction += 1;
                continue;
            }
            out.complete_pairs += 1;
            let index = usize::from(prepare.restore) * OUTCOMES.len()
                + match (prepare.native, finish.native) {
                    (Some(0), Some(0)) => 0,
                    (Some(_), Some(0)) => 1,
                    (Some(0), Some(_)) => 2,
                    (Some(_), Some(_)) => 3,
                    _ => 4,
                };
            let group = out.groups[index].get_or_insert_with(Box::default);
            group.prepare.observe(prepare.to - prepare.from);
            group.between.observe(finish.from - prepare.to);
            group.finish.observe(finish.to - finish.from);
            group.envelope.observe(finish.to - prepare.from);
        }
        Some(out)
    }
}

fn parse_stage(ev: &Event, window: &Window) -> Result<(bool, Stage), StageProblem> {
    let fact = &ev.fact;
    if ev.source_hook != "host:interfaces"
        || ev.source_backend != "fentry_fexit"
        || ev.source_profile_id != window.profile
        || ev.source_measurement != "observed"
        || ev.source_correlation != "direct"
    {
        return Err(StageProblem::Source);
    }
    if fact.observed_uncertainty != 0
        || fact.clock_domain != WINDOW_CLOCK_DOMAIN
        || fact.observed_end != ev.ts_ns
    {
        return Err(StageProblem::Clock);
    }
    // Archived normalization used the exit as start when the input
    // did not carry an entry. Equal endpoints cannot disambiguate a
    // missing entry from a same-clock-tick callback.
    if fact.observed_start == 0 || fact.observed_end == fact.observed_start {
        return Err(StageProblem::Entry);
    }
    if fact.observed_start < window.start
        || fact.observed_end >= window.end
        || fact.observed_end < fact.observed_start
    {
        return Err(StageProblem::Window);
    }
    if fact.epoch == 0 {
        return Err(StageProblem::Shape);
    }
    let finish = match (fact.kind.as_str(), fact.semantics.as_str()) {
        ("conversion-request", "request") => false,
        ("conversion-result", "result" | "native_rejection") => true,
        _ => return Err(StageProblem::Shape),
    };
    let restore = match fact.direction.as_str() {
        "share" => false,
        "restore" => true,
        _ => return Err(StageProblem::Shape),
    };
    Ok((
        finish,
        Stage {
            restore,
            from: fact.observed_start,
            to: fact.observed_end,
            native: fact.native_result,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::example_quality;

    fn coverage() -> CoverageSource {
        CoverageSource {
            source_id: "tdx-conversions".to_string(),
            capability: CAP_HOST_INTERFACES.to_string(),
            phase: "observed".to_string(),
            status: "available".to_string(),
            profile_id: "test-tdx".to_string(),
            window_start_ns: 100,
            window_end_ns: 2000,
            quality: example_quality(),
            ..CoverageSource::example()
        }
    }

    fn stage(finish: bool, result: i64, token: &str, epoch: u64, from: u64, to: u64) -> Event {
        let mut ev = Event {
            has_fact: true,
            source_profile_id: "test-tdx".to_string(),
            source_hook: "host:interfaces".to_string(),
            source_backend: "fentry_fexit".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            ts_ns: to,
            ..Event::default()
        };
        ev.fact.source_id = "tdx-conversions".to_string();
        ev.fact.operation_id = token.to_string();
        ev.fact.epoch = epoch;
        ev.fact.clock_domain = WINDOW_CLOCK_DOMAIN.to_string();
        ev.fact.direction = "restore".to_string();
        ev.fact.kind = (if finish {
            "conversion-result"
        } else {
            "conversion-request"
        })
        .into();
        ev.fact.semantics = (if !finish {
            "request"
        } else if result == 0 {
            "result"
        } else {
            "native_rejection"
        })
        .into();
        ev.fact.native_result = Some(result);
        ev.fact.observed_start = from;
        ev.fact.observed_end = to;
        ev
    }

    #[test]
    fn finished_pair_has_four_distinct_observed_intervals() {
        let mut t = TdxTiming::new(&[coverage()]).unwrap();
        t.observe(&stage(true, -5, "a", 1, 200, 220));
        t.observe(&stage(false, 0, "a", 1, 110, 125));
        let s = t.summarize().unwrap();
        assert_eq!(t.status, "available");
        assert_eq!(s.complete_pairs, 1);
        assert!(!s.incomplete());
        let (dir, outcome, g) = s.groups().next().unwrap();
        assert_eq!((dir, outcome), ("restore", "finish-native-rejection"));
        assert_eq!(g.prepare.extrema(), Some((15, 15)));
        assert_eq!(g.between.extrema(), Some((75, 75)));
        assert_eq!(g.finish.extrema(), Some((20, 20)));
        assert_eq!(g.envelope.extrema(), Some((110, 110)));
    }

    #[test]
    fn epoch_mismatch_duplicate_uncertain_clock_and_overlap_do_not_pair() {
        let mut t = TdxTiming::new(&[coverage()]).unwrap();
        t.observe(&stage(false, 0, "reset", 1, 110, 125));
        t.observe(&stage(true, 0, "reset", 2, 200, 220));
        t.observe(&stage(false, 0, "dup", 1, 110, 125));
        t.observe(&stage(true, 0, "dup", 1, 200, 220));
        t.observe(&stage(true, 0, "dup", 1, 201, 221));
        t.observe(&stage(false, 0, "clock", 1, 110, 125));
        let mut clock = stage(true, 0, "clock", 1, 200, 220);
        clock.fact.observed_uncertainty = 1;
        t.observe(&clock);
        t.observe(&stage(false, 0, "overlap", 1, 110, 125));
        t.observe(&stage(true, 0, "overlap", 1, 120, 140));
        let s = t.summarize().unwrap();
        assert_eq!(
            (s.complete_pairs, s.missing_prepare, s.missing_finish),
            (0, 1, 1)
        );
        assert_eq!(
            (s.ambiguous, s.overlap_or_direction, t.invalid_records),
            (2, 1, 1)
        );
        assert!(s.incomplete());
    }

    #[test]
    fn equal_endpoints_might_mean_missing_entry_and_are_not_timed() {
        let mut t = TdxTiming::new(&[coverage()]).unwrap();
        t.observe(&stage(false, 0, "missing-entry", 1, 125, 125));
        t.observe(&stage(true, 0, "missing-entry", 1, 200, 220));
        let s = t.summarize().unwrap();
        assert_eq!(s.complete_pairs, 0);
        assert_eq!(s.ambiguous, 1);
        assert_eq!(t.invalid_records, 1);
        assert_eq!(t.withheld_records, [0, 0, 1, 0, 0]);
    }

    #[test]
    fn a_quiet_complete_source_is_not_an_unavailable_source() {
        assert!(TdxTiming::new(&[]).is_none());
        let complete = coverage();
        let quiet = TdxTiming::new(std::slice::from_ref(&complete)).unwrap();
        assert_eq!(quiet.status, "available");
        assert_eq!(quiet.summarize().unwrap().complete_pairs, 0);
        let mut partial = complete.clone();
        partial.quality[DETAIL].status = "partial".to_string();
        let partial = TdxTiming::new(&[partial]).unwrap();
        assert_eq!(partial.status, "partial");
        assert!(partial.summarize().is_some());
        let mut incomplete_pairing = complete.clone();
        incomplete_pairing.quality[IDENTITY].status = "partial".to_string();
        assert_eq!(
            TdxTiming::new(&[incomplete_pairing]).unwrap().status,
            "partial"
        );
        let ambiguous = TdxTiming::new(&[complete, coverage()]).unwrap();
        assert_eq!(ambiguous.status, "ambiguous");
        assert!(ambiguous.summarize().is_none());
    }

    #[test]
    fn derived_or_heuristically_correlated_fact_does_not_prove_a_phase_pair() {
        let mut t = TdxTiming::new(&[coverage()]).unwrap();
        t.observe(&stage(false, 0, "derived", 1, 110, 125));
        let mut derived = stage(true, 0, "derived", 1, 200, 220);
        derived.source_measurement = "reconstructed".to_string();
        t.observe(&derived);
        t.observe(&stage(false, 0, "heuristic", 1, 110, 125));
        let mut inferred = stage(true, 0, "heuristic", 1, 200, 220);
        inferred.source_correlation = "heuristic".to_string();
        t.observe(&inferred);
        assert_eq!(t.summarize().unwrap().complete_pairs, 0);
        assert_eq!(t.summarize().unwrap().ambiguous, 2);
        assert_eq!(t.withheld_records, [2, 0, 0, 0, 0]);
    }

    #[test]
    fn spent_identity_budget_withholds_the_distribution() {
        let mut t = TdxTiming::new(&[coverage()]).unwrap();
        t.tracked = OPERATION_BUDGET;
        t.observe(&stage(false, 0, "new", 1, 110, 125));
        assert_eq!(t.status, "operation-budget");
        assert!(t.summarize().is_none());
        assert!(t.pairs.is_empty());
    }
}
