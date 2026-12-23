// SPDX-License-Identifier: GPL-3.0-or-later
//! Elapsed callback intervals from retained object-lineage observations,
//! not object dwell, pool occupancy, or encryption-state timing.

use crate::analysis::journal_timing::Distribution;
use crate::capture::lifetime_resolver::{LT_FACT_KIND, LT_FACT_RESTORE, LT_FACT_SHARE};
use crate::model::event::Event;
use crate::model::exposure::{
    CAP_OBJECT_LIFETIMES, ChannelQuality, CoverageSource, DETAIL, ExposureObject, IDENTITY,
    TERMINAL, WINDOW_CLOCK_DOMAIN,
};
use std::collections::BTreeMap;

pub(crate) const GROUP_LABELS: [(&str, &str); 4] = [
    ("share", "success"),
    ("share", "failure"),
    ("restore", "success"),
    ("restore", "failure"),
];

// Match the native retained observation budget. Beyond this bound a
// later competing row could invalidate an apparent pair; withhold the
// view instead of treating a selected prefix as the entire cohort.
const LINEAGE_BUDGET: usize = crate::capture::lifetimes::LIFETIMES_MAX_RETAINED;

fn complete_zero(channel: &ChannelQuality) -> bool {
    channel.status == "complete_for_scope" && channel.loss == Some(0)
}

/// The native writer records wrapper entry/return in the active clock,
/// envelopes the return at the same instant, and encodes uncertainty as
/// the wrapper span. Other supported fact shapes may be retained, but do
/// not measure a native wrapper width or qualify a lineage pair.
fn observed_wrapper_width(ev: &Event) -> Option<u64> {
    let fact = &ev.fact;
    if fact.observed_start == 0
        || fact.kind != LT_FACT_KIND
        || fact.semantics != "lifecycle"
        || fact.clock_domain != WINDOW_CLOCK_DOMAIN
        || ev.source_hook != "lifetimes:transitions"
        || ev.source_backend != "fentry_fexit"
        || ev.source_measurement != "observed"
        || ev.source_correlation != "direct"
        || fact.observed_end != ev.ts_ns
    {
        return None;
    }
    let width = fact.observed_end.checked_sub(fact.observed_start)?;
    (fact.observed_uncertainty == width).then_some(width)
}

struct Callback {
    evidence_id: String,
    entry: u64,
    exit: u64,
    length: u64,
    success: bool,
}

#[derive(Default)]
struct Lineage {
    epoch: u64,
    share: Option<Callback>,
    restore: Option<Callback>,
    ambiguous: bool,
    unqualified: bool,
}

struct GapTracker {
    profile: String,
    floor: u64,
    ceiling: u64,
    lines: BTreeMap<(u64, String), Lineage>,
    withheld: Option<&'static str>,
}

/// Positions of qualified single callbacks relative to the retained
/// source window. These are not durations or bounds on missing callbacks.
#[derive(Default)]
pub(crate) struct BoundaryDistances {
    pub(crate) samples: u64,
    pub(crate) extrema: Option<(u64, u64)>,
}

impl BoundaryDistances {
    fn observe(&mut self, ns: u64) {
        self.samples += 1;
        self.extrema = Some(match self.extrema {
            Some((min, max)) => (min.min(ns), max.max(ns)),
            None => (ns, ns),
        });
    }
}

#[derive(Default)]
pub(crate) struct GapSummary {
    pub(crate) gaps: Distribution,
    pub(crate) source_start_to_restore_entry: BoundaryDistances,
    pub(crate) share_return_to_source_end: BoundaryDistances,
    pub(crate) missing_share: u64,
    pub(crate) missing_restore: u64,
    pub(crate) ambiguous: u64,
    pub(crate) unqualified: u64,
    pub(crate) native_failure: u64,
}

impl GapTracker {
    fn new(row: &CoverageSource) -> Self {
        Self {
            profile: row.profile_id.clone(),
            floor: row.window_start_ns,
            ceiling: row.window_end_ns,
            lines: BTreeMap::new(),
            withheld: None,
        }
    }

    fn observe(&mut self, ev: &Event) {
        if self.withheld.is_some() {
            return;
        }
        let fact = &ev.fact;
        let token = fact.object_token.value.as_deref().filter(|s| !s.is_empty());
        let Some(token) =
            token.filter(|_| fact.object_token.present && fact.epoch != 0 && fact.generation != 0)
        else {
            // An unplaced observation might belong to any apparent pair.
            self.withhold("unplaced-lineage");
            return;
        };
        let row = self.callback(ev);
        let key = (fact.generation, token.to_string());
        if self.lines.len() == LINEAGE_BUDGET && !self.lines.contains_key(&key) {
            self.withhold("lineage-budget");
            return;
        }
        let line = self.lines.entry(key).or_insert_with(|| Lineage {
            epoch: fact.epoch,
            ..Lineage::default()
        });
        // The committed object row has no epoch field. A reused object
        // key spanning epochs cannot be resolved by that row.
        if line.epoch != fact.epoch {
            line.ambiguous = true;
            return;
        }
        let Some((restore, callback)) = row else {
            line.unqualified = true;
            return;
        };
        let slot = if restore {
            &mut line.restore
        } else {
            &mut line.share
        };
        if slot.replace(callback).is_some() {
            line.ambiguous = true;
        }
    }

    fn withhold(&mut self, reason: &'static str) {
        self.withheld = Some(reason);
        self.lines.clear();
    }

    fn callback(&self, ev: &Event) -> Option<(bool, Callback)> {
        let f = &ev.fact;
        if ev.source_profile_id != self.profile
            || f.observed_start < self.floor
            || f.observed_end >= self.ceiling
            || observed_wrapper_width(ev).is_none()
            || f.offset != 0
            || f.length_bytes.is_none_or(|n| n == 0)
            || ![DETAIL, IDENTITY]
                .into_iter()
                .all(|i| complete_zero(&f.quality[i]))
        {
            return None;
        }
        let restore = match f.direction.as_str() {
            LT_FACT_SHARE => false,
            LT_FACT_RESTORE => true,
            _ => return None,
        };
        Some((
            restore,
            Callback {
                evidence_id: f.evidence_id.clone(),
                entry: f.observed_start,
                exit: f.observed_end,
                length: f.length_bytes?,
                success: f.native_result? == 0,
            },
        ))
    }

    fn summarize(&self, objects: &[ExposureObject]) -> Result<GapSummary, &'static str> {
        if let Some(reason) = self.withheld {
            return Err(reason);
        }
        let mut object_rows = BTreeMap::new();
        for object in objects
            .iter()
            .filter(|o| o.origin_source == "object-lineage")
        {
            object_rows
                .entry((object.generation, object.object_token.as_str()))
                .and_modify(|stored| *stored = None)
                .or_insert(Some(object));
        }
        let mut out = GapSummary::default();
        for ((generation, token), row) in &self.lines {
            if row.ambiguous {
                out.ambiguous += 1;
            } else if row.unqualified {
                out.unqualified += 1;
            } else if [row.share.as_ref(), row.restore.as_ref()]
                .into_iter()
                .flatten()
                .any(|op| !op.success)
            {
                out.native_failure += 1;
            } else {
                let object = object_rows
                    .get(&(*generation, token.as_str()))
                    .and_then(|object| *object);
                match (row.share.as_ref(), row.restore.as_ref()) {
                    (None, Some(b)) => {
                        out.missing_share += 1;
                        if object.is_some_and(|object| {
                            object.lifecycle_status == "released" && qualified_callback(object, b)
                        }) {
                            out.source_start_to_restore_entry
                                .observe(b.entry - self.floor);
                        }
                    }
                    (Some(a), None) => {
                        out.missing_restore += 1;
                        if object.is_some_and(|object| {
                            matches!(object.lifecycle_status.as_str(), "created" | "live")
                                && qualified_callback(object, a)
                        }) {
                            out.share_return_to_source_end
                                .observe(self.ceiling - a.exit);
                        }
                    }
                    (None, None) => out.missing_share += 1,
                    (Some(a), Some(b))
                        if a.length == b.length
                            && a.exit <= b.entry
                            && object.is_some_and(|object| qualified_pair(object, a, b)) =>
                    {
                        out.gaps.observe(b.entry - a.exit);
                    }
                    _ => out.unqualified += 1,
                }
            }
        }
        Ok(out)
    }
}

/// A successful raw wrapper result can still belong to a quarantined
/// generation (for example if its bound generation advanced during
/// the callback). The committed object row must independently retain
/// both distinct facts under an unambiguous resolved identity. It is
/// used only to qualify association, never to report object state.
fn qualified_callback(object: &ExposureObject, callback: &Callback) -> bool {
    let unknown = &object.uncertainty;
    object.object_class == "mapping"
        && object.namespace == "session_token"
        && !(unknown.alias_unknown
            || unknown.reuse_unknown
            || unknown.loss_unknown
            || unknown.events_missed)
        && object.state_evidence.contains(&callback.evidence_id)
}

fn qualified_pair(object: &ExposureObject, a: &Callback, b: &Callback) -> bool {
    object.lifecycle_status == "released"
        && a.evidence_id != b.evidence_id
        && qualified_callback(object, a)
        && object.state_evidence.contains(&b.evidence_id)
}

/// These fields describe observed inputs, not transitions or object states.
#[derive(Default)]
pub(crate) struct LifetimeTiming {
    scope: Option<(u64, u64)>,
    paired_gaps: Option<GapTracker>,
    pub(crate) status: &'static str,
    pub(crate) outcomes: [Distribution; 4],
    pub(crate) records: u64,
    pub(crate) unknown_entry: u64,
    pub(crate) outside_scope: u64,
    pub(crate) not_classifiable: u64,
}

impl LifetimeTiming {
    /// A snapshot with no lifetimes source is not equivalent to a quiet source.
    /// More than one observed source window is ambiguous for this initial view.
    pub(crate) fn new(sources: &[CoverageSource]) -> Option<Self> {
        let mut rows = sources.iter().filter(|row| {
            row.source_id == "object-lineage"
                && row.capability == CAP_OBJECT_LIFETIMES
                && row.phase == "observed"
        });
        let row = rows.next()?;
        let status = if rows.next().is_some() {
            "ambiguous"
        } else if row.window_start_ns >= row.window_end_ns {
            "unavailable"
        } else {
            match row.status.as_str() {
                "available" if row.quality[DETAIL].status == "complete_for_scope" => "available",
                "available" => "partial",
                "partial" => "partial",
                _ => "unavailable",
            }
        };
        let scope = matches!(status, "available" | "partial")
            .then_some((row.window_start_ns, row.window_end_ns));
        // The per-callback report remains useful on a partial source.
        // A singleton lineage join needs retained identity and a settled
        // close too, so no paired table is constructed otherwise.
        // The native build_lifetimes_coverage deliberately publishes
        // no numeric detail-loss total, even at a settled clean close:
        // its available + complete detail label is tied to the observed
        // transport-loss boolean. A nonzero detail verdict overrides
        // that label; identity/terminal and per-fact detail require the
        // explicit zeros emitted by the native writer.
        let paired_gaps = (status == "available"
            && row.address_namespace == "session_token"
            && matches!(row.quality[DETAIL].loss, None | Some(0))
            && [IDENTITY, TERMINAL]
                .into_iter()
                .all(|i| complete_zero(&row.quality[i])))
        .then(|| GapTracker::new(row));
        Some(Self {
            scope,
            paired_gaps,
            status,
            ..Self::default()
        })
    }

    pub(crate) fn observe(&mut self, ev: &Event) {
        let fact = &ev.fact;
        if !ev.has_fact || fact.source_id != "object-lineage" {
            return;
        }
        self.records += 1;
        if let Some(gaps) = &mut self.paired_gaps {
            gaps.observe(ev);
        }
        // Missing entry is an explicit producer sentinel, not boot time.
        if fact.observed_start == 0 {
            self.unknown_entry += 1;
            return;
        }
        let Some((floor, ceiling)) = self.scope else {
            self.outside_scope += 1;
            return;
        };
        if fact.observed_start < floor
            || fact.observed_end >= ceiling
            || fact.observed_end < fact.observed_start
        {
            self.outside_scope += 1;
            return;
        }
        let direction = match fact.direction.as_str() {
            LT_FACT_SHARE => Some(0),
            LT_FACT_RESTORE => Some(1),
            _ => None,
        };
        let Some((direction, result)) = direction.zip(fact.native_result) else {
            self.not_classifiable += 1;
            return;
        };
        let Some(width) = observed_wrapper_width(ev) else {
            self.not_classifiable += 1;
            return;
        };
        let group = direction * 2 + usize::from(result != 0);
        self.outcomes[group].observe(width);
    }

    pub(crate) fn gap_summary(
        &self,
        objects: &[ExposureObject],
    ) -> Result<GapSummary, &'static str> {
        self.paired_gaps
            .as_ref()
            .ok_or("incomplete-source")?
            .summarize(objects)
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.status != "available"
            || self.unknown_entry > 0
            || self.outside_scope > 0
            || self.not_classifiable > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::example_quality;

    fn coverage() -> CoverageSource {
        CoverageSource {
            source_id: "object-lineage".to_string(),
            capability: CAP_OBJECT_LIFETIMES.to_string(),
            phase: "observed".to_string(),
            status: "available".to_string(),
            address_namespace: "session_token".to_string(),
            profile_id: "native-lt-test".to_string(),
            window_start_ns: 100,
            window_end_ns: 300,
            quality: example_quality(),
            ..CoverageSource::example()
        }
    }

    fn fact(direction: &str, from: u64, to: u64, result: i64) -> Event {
        let mut ev = Event {
            has_fact: true,
            source_hook: "lifetimes:transitions".to_string(),
            source_backend: "fentry_fexit".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            ts_ns: to,
            ..Event::default()
        };
        ev.fact.source_id = "object-lineage".to_string();
        ev.fact.kind = LT_FACT_KIND.to_string();
        ev.fact.semantics = "lifecycle".to_string();
        ev.fact.clock_domain = WINDOW_CLOCK_DOMAIN.to_string();
        ev.fact.direction = direction.to_string();
        ev.fact.observed_start = from;
        ev.fact.observed_end = to;
        ev.fact.observed_uncertainty = to.saturating_sub(from);
        ev.fact.native_result = Some(result);
        ev
    }

    fn callback(direction: &str, from: u64, to: u64, result: i64, token: &str) -> Event {
        let mut ev = fact(direction, from, to, result);
        ev.source_profile_id = "native-lt-test".to_string();
        ev.fact.evidence_id = format!("{direction}-{from}-{to}");
        ev.fact.epoch = 7;
        ev.fact.generation = 1;
        ev.fact.object_token.present = true;
        ev.fact.object_token.value = Some(token.to_string());
        ev.fact.length_bytes = Some(4096);
        ev.fact.quality = example_quality();
        ev
    }

    fn resolved_object(token: &str, a: &Event, b: &Event) -> ExposureObject {
        ExposureObject {
            object_token: token.to_string(),
            object_class: "mapping".to_string(),
            namespace: "session_token".to_string(),
            origin_source: "object-lineage".to_string(),
            lifecycle_status: "released".to_string(),
            state_evidence: vec![a.fact.evidence_id.clone(), b.fact.evidence_id.clone()],
            ..ExposureObject::example()
        }
    }

    #[test]
    fn exact_gap_is_between_boundaries_not_wrapper_width_or_envelope() {
        let a = callback("share", 100, 150, 0, "lt-7");
        let b = callback("restore", 160, 200, 0, "lt-7");
        let object = resolved_object("lt-7", &a, &b);
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        v.observe(&b);
        v.observe(&a);
        let g = v.gap_summary(std::slice::from_ref(&object)).unwrap();
        assert_eq!(g.gaps.samples, 1);
        assert_eq!(g.gaps.extrema(), Some((10, 10)));
        assert_eq!(v.outcomes[0].extrema(), Some((50, 50)));
        assert_eq!(v.outcomes[2].extrema(), Some((40, 40)));

        // Equal *observed* boundaries can measure an actual recorded
        // zero gap when both callback entries are separately known.
        let b = callback("restore", 150, 200, 0, "lt-7");
        let object = resolved_object("lt-7", &a, &b);
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        v.observe(&a);
        v.observe(&b);
        assert_eq!(
            v.gap_summary(&[object]).unwrap().gaps.extrema(),
            Some((0, 0))
        );
    }

    #[test]
    fn object_rows_without_an_epoch_cannot_certify_reused_identity_across_epochs() {
        let a = callback("share", 100, 120, 0, "lt-7");
        let b = callback("restore", 130, 140, 0, "lt-7");
        let mut c = callback("share", 150, 170, 0, "lt-7");
        let mut d = callback("restore", 190, 210, 0, "lt-7");
        c.fact.epoch += 1;
        d.fact.epoch += 1;
        let mut object = resolved_object("lt-7", &a, &b);
        object.state_evidence.push(c.fact.evidence_id.clone());
        object.state_evidence.push(d.fact.evidence_id.clone());
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        for row in [&a, &b, &c, &d] {
            v.observe(row);
        }
        let g = v.gap_summary(&[object]).unwrap();
        assert_eq!(g.gaps.samples, 0);
        assert_eq!(g.ambiguous, 1);
    }

    #[test]
    fn generation_epoch_profile_failure_and_duplicate_controls_remain_unpaired() {
        let a = callback("share", 100, 150, 0, "lt-7");
        for scenario in 0..10 {
            let mut b = callback("restore", 160, 200, 0, "lt-7");
            let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
            v.observe(&a);
            match scenario {
                0 => b.fact.epoch += 1,
                1 => b.fact.generation += 1,
                2 => b.source_profile_id = "other-source".to_string(),
                3 => b.fact.native_result = Some(-5),
                4 => v.observe(&a),
                5 => b.fact.observed_start = 0,
                6 => b.source_correlation = "heuristic".to_string(),
                7 => b.fact.length_bytes = b.fact.length_bytes.map(|n| n * 2),
                8 => b = callback("restore", 140, 180, 0, "lt-7"),
                9 => b.fact.evidence_id = a.fact.evidence_id.clone(),
                _ => unreachable!(),
            }
            let object = resolved_object("lt-7", &a, &b);
            v.observe(&b);
            let g = v.gap_summary(&[object]).unwrap();
            assert_eq!(g.gaps.extrema(), None, "scenario {scenario}");
            match scenario {
                1 => assert_eq!((g.missing_share, g.missing_restore), (1, 1)),
                3 => assert_eq!(g.native_failure, 1),
                0 | 4 => assert_eq!(g.ambiguous, 1),
                _ => assert_eq!(g.unqualified, 1, "scenario {scenario}"),
            }
        }
    }

    #[test]
    fn no_positive_pair_from_quarantine_missing_binding_or_incomplete_channel() {
        let a = callback("share", 100, 150, 0, "lt-7");
        let b = callback("restore", 160, 200, 0, "lt-7");
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        v.observe(&a);
        v.observe(&b);
        assert_eq!(v.gap_summary(&[]).unwrap().unqualified, 1);
        let mut object = resolved_object("lt-7", &a, &b);
        assert_eq!(
            v.gap_summary(&[object.clone(), object.clone()])
                .unwrap()
                .unqualified,
            1
        );
        object.lifecycle_status = "quarantined".to_string();
        assert_eq!(v.gap_summary(&[object]).unwrap().unqualified, 1);
        let mut object = resolved_object("lt-7", &a, &b);
        object.state_evidence.pop();
        assert_eq!(v.gap_summary(&[object]).unwrap().unqualified, 1);
        let mut incomplete = coverage();
        incomplete.quality[TERMINAL].status = "partial".to_string();
        let mut v = LifetimeTiming::new(&[incomplete]).unwrap();
        v.observe(&a);
        assert!(matches!(v.gap_summary(&[]), Err("incomplete-source")));
        assert_eq!(v.outcomes[0].extrema(), Some((50, 50)));
    }

    #[test]
    fn reversed_input_preserves_floor_ceiling_and_exact_gap_quantile_brackets() {
        let mut source = coverage();
        source.window_end_ns = 100_000;
        let mut v = LifetimeTiming::new(&[source]).unwrap();
        let mut objects = Vec::new();
        let mut expected = Vec::new();
        // Keep the synthetic oracle independent of event publication order
        // and of the reduction's histogram buckets.
        for i in (0..4096u64).rev() {
            let from = 100 + i;
            let gap = i * 41 % 837;
            let token = format!("lt-{i}");
            let a = callback("share", from, from + 11, 0, &token);
            let b = callback("restore", from + 11 + gap, from + 23 + gap, 0, &token);
            objects.push(resolved_object(&token, &a, &b));
            if i % 8 != 0 {
                v.observe(&b);
                expected.push(gap);
            }
            v.observe(&a);
        }
        let g = v.gap_summary(&objects).unwrap();
        assert_eq!(g.gaps.samples, 3584);
        assert_eq!(g.missing_restore, 512);
        expected.sort_unstable();
        assert_eq!(
            g.gaps.extrema(),
            Some((expected[0], expected[expected.len() - 1]))
        );
        for percentile in 1..=100 {
            let rank = (expected.len() * percentile as usize).div_ceil(100) - 1;
            let (lo, hi) = g.gaps.percentile(percentile).unwrap();
            assert!((lo..=hi).contains(&expected[rank]));
        }
    }

    #[test]
    fn complete_labels_do_not_override_explicit_or_unobservable_loss() {
        let a = callback("share", 100, 150, 0, "lt-7");
        let b = callback("restore", 160, 200, 0, "lt-7");
        let object = resolved_object("lt-7", &a, &b);
        for (channel, loss) in [
            (DETAIL, Some(1)),
            (IDENTITY, Some(1)),
            (TERMINAL, Some(1)),
            (IDENTITY, None),
            (TERMINAL, None),
        ] {
            let mut source = coverage();
            source.quality[channel].loss = loss;
            let mut v = LifetimeTiming::new(&[source]).unwrap();
            v.observe(&a);
            v.observe(&b);
            assert!(matches!(
                v.gap_summary(std::slice::from_ref(&object)),
                Err("incomplete-source")
            ));
            assert_eq!(v.outcomes[0].samples, 1, "per-callback widths unchanged");
        }
        let mut source = coverage();
        source.quality[DETAIL].loss = None; // Exact clean native coverage shape.
        let mut v = LifetimeTiming::new(&[source]).unwrap();
        v.observe(&a);
        v.observe(&b);
        assert_eq!(
            v.gap_summary(std::slice::from_ref(&object))
                .unwrap()
                .gaps
                .samples,
            1
        );
        for (channel, loss) in [
            (DETAIL, Some(1)),
            (IDENTITY, Some(1)),
            (DETAIL, None),
            (IDENTITY, None),
        ] {
            let mut b = callback("restore", 160, 200, 0, "lt-7");
            b.fact.quality[channel].loss = loss;
            let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
            v.observe(&a);
            v.observe(&b);
            let g = v.gap_summary(std::slice::from_ref(&object)).unwrap();
            assert_eq!(g.gaps.samples, 0);
            assert_eq!(g.unqualified, 1);
        }
    }

    #[test]
    fn retained_lineage_budget_does_not_publish_an_arbitrary_prefix() {
        let mut g = GapTracker::new(&coverage());
        for i in 0..LINEAGE_BUDGET {
            g.lines.insert((1, format!("lt-{i}")), Lineage::default());
        }
        g.observe(&callback("share", 100, 150, 0, "lt-next"));
        assert_eq!(g.withheld, Some("lineage-budget"));
        assert!(g.lines.is_empty());
        assert!(matches!(g.summarize(&[]), Err("lineage-budget")));
    }

    #[test]
    fn unplaced_observation_blocks_complete_cohort_instead_of_imputing_zero() {
        let a = callback("share", 100, 150, 0, "lt-7");
        let mut b = callback("restore", 160, 200, 0, "lt-7");
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        v.observe(&a);
        b.fact.object_token.present = false;
        b.fact.object_token.value = None;
        v.observe(&b);
        assert!(matches!(v.gap_summary(&[]), Err("unplaced-lineage")));
    }

    #[test]
    fn positive_retained_groups_and_absent_entry_are_distinct() {
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        v.observe(&fact("share", 100, 150, 0));
        v.observe(&fact("restore", 160, 200, -5));
        v.observe(&fact("restore", 0, 201, 0));
        assert_eq!(v.records, 3);
        assert_eq!(v.unknown_entry, 1);
        assert_eq!(v.outcomes[0].extrema(), Some((50, 50)));
        assert_eq!(v.outcomes[3].extrema(), Some((40, 40)));
        assert_eq!(v.outcomes[2].samples, 0);
        assert!(v.incomplete());
    }

    #[test]
    fn no_time_sample_outside_observed_window_or_foreign_clock() {
        let mut v = LifetimeTiming::new(&[coverage()]).unwrap();
        v.observe(&fact("share", 99, 150, 0));
        v.observe(&fact("share", 200, 300, 0));
        let mut foreign = fact("share", 201, 220, 0);
        foreign.fact.clock_domain = "other-clock".to_string();
        v.observe(&foreign);
        assert_eq!(v.outside_scope, 2);
        assert_eq!(v.not_classifiable, 1);
        assert_eq!(v.outcomes[0].samples, 0);
    }

    #[test]
    fn ambiguous_or_absent_source_is_not_measured_zero() {
        assert!(LifetimeTiming::new(&[]).is_none());
        let mut v = LifetimeTiming::new(&[coverage(), coverage()]).unwrap();
        v.observe(&fact("share", 100, 150, 0));
        assert_eq!(v.status, "ambiguous");
        assert_eq!(v.outside_scope, 1);
        assert_eq!(v.outcomes[0].samples, 0);
    }
}
