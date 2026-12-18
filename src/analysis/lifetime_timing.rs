// SPDX-License-Identifier: GPL-3.0-or-later
//! Elapsed callback intervals from retained object-lineage observations,
//! not object dwell, pool occupancy, or encryption-state timing.

use crate::analysis::journal_timing::Distribution;
use crate::capture::lifetime_resolver::{LT_FACT_KIND, LT_FACT_RESTORE, LT_FACT_SHARE};
use crate::model::event::Event;
use crate::model::exposure::{CAP_OBJECT_LIFETIMES, CoverageSource, WINDOW_CLOCK_DOMAIN};

pub(crate) const GROUP_LABELS: [(&str, &str); 4] = [
    ("share", "success"),
    ("share", "failure"),
    ("restore", "success"),
    ("restore", "failure"),
];

/// These fields describe observed inputs, not transitions or object states.
#[derive(Default)]
pub(crate) struct LifetimeTiming {
    scope: Option<(u64, u64)>,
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
                "available" => "available",
                "partial" => "partial",
                _ => "unavailable",
            }
        };
        let scope = matches!(status, "available" | "partial")
            .then_some((row.window_start_ns, row.window_end_ns));
        Some(Self {
            scope,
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
        if fact.clock_domain != WINDOW_CLOCK_DOMAIN
            || fact.kind != LT_FACT_KIND
            || fact.semantics != "lifecycle"
            || ev.source_hook != "lifetimes:transitions"
            || ev.source_backend != "fentry_fexit"
        {
            self.not_classifiable += 1;
            return;
        }
        // The producer records wrapper entry/return. Its uncertainty about
        // when a transition happened inside that interval is not dwell time.
        let group = direction * 2 + usize::from(result != 0);
        self.outcomes[group].observe(fact.observed_end - fact.observed_start);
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

    fn coverage() -> CoverageSource {
        CoverageSource {
            source_id: "object-lineage".to_string(),
            capability: CAP_OBJECT_LIFETIMES.to_string(),
            phase: "observed".to_string(),
            status: "available".to_string(),
            window_start_ns: 100,
            window_end_ns: 300,
            ..CoverageSource::example()
        }
    }

    fn fact(direction: &str, from: u64, to: u64, result: i64) -> Event {
        let mut ev = Event::default();
        ev.has_fact = true;
        ev.source_hook = "lifetimes:transitions".to_string();
        ev.source_backend = "fentry_fexit".to_string();
        ev.fact.source_id = "object-lineage".to_string();
        ev.fact.kind = LT_FACT_KIND.to_string();
        ev.fact.semantics = "lifecycle".to_string();
        ev.fact.clock_domain = WINDOW_CLOCK_DOMAIN.to_string();
        ev.fact.direction = direction.to_string();
        ev.fact.observed_start = from;
        ev.fact.observed_end = to;
        ev.fact.native_result = Some(result);
        ev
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
