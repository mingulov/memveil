// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline proof for the retained virtio hook split. This view does not
//! turn kernel hook entries into requests, successful adds or traffic.

use std::collections::BTreeSet;

use crate::capture::dma::{
    DMA_CAPABILITY, DMA_NAMESPACE, DMA_PHASE, DMA_SOURCE_ID, DMA_SUBJECT_ID,
};
use crate::capture::dma_ledger::{
    DM_CALLER_UNOBSERVED, DM_FACT_QUEUE_USE_WINDOW, DMA_MAX_LINES, VirtioHookMix,
};
use crate::model::event::Event;
use crate::model::exposure::{
    CoverageSource, DETAIL, TERMINAL, VIRTIO_HOOK_MIX_SCOPE, WINDOW_CLOCK_DOMAIN,
};
use crate::model::session::Session;

pub(super) const VIRTIO_HOOK_MIX_FORMAT: &str = "virtio-hook-mix";

pub(super) struct Replay {
    proof: Result<(CoverageSource, VirtioHookMix, bool), &'static str>,
    received: Option<u64>,
    retained_extrema: Option<(u64, u64)>,
    generations: BTreeSet<(String, u64)>,
    detail_partial: bool,
    evidence_ids: BTreeSet<String>,
}

fn proof(session: &Session) -> Result<(CoverageSource, VirtioHookMix, bool), &'static str> {
    let mut sources = session
        .exposure
        .sources
        .iter()
        .filter(|row| row.source_id == DMA_SOURCE_ID);
    let coverage = sources.next().ok_or("virtio source not recorded")?;
    if sources.next().is_some() {
        return Err("ambiguous virtio source");
    }
    if coverage.profile_id == crate::capture::dma::DMA_PAGE_PROFILE {
        return Err("virtio hooks not selected by the page/coherent profile");
    }
    if coverage.capability != DMA_CAPABILITY
        || coverage.subject_id != DMA_SUBJECT_ID
        || coverage.address_namespace != DMA_NAMESPACE
        || coverage.phase != DMA_PHASE
        || !matches!(coverage.status.as_str(), "available" | "partial")
    {
        return Err("virtio source not qualified for replay");
    }
    let mut items = session.exposure.samples.iter().filter(|sample| {
        sample.source_id == DMA_SOURCE_ID
            && (sample.scope == VIRTIO_HOOK_MIX_SCOPE || sample.sample_id == VIRTIO_HOOK_MIX_SCOPE)
    });
    let item = items.next().ok_or(if coverage.status == "partial" {
        "partial source has no retained hook split"
    } else {
        "capture did not retain a hook split"
    })?;
    if items.next().is_some() {
        return Err("ambiguous hook split sample");
    }
    let stored = VirtioHookMix::from_sample(item, coverage).ok_or("invalid hook split sample")?;
    let partial = [DETAIL, TERMINAL].iter().any(|&channel| {
        item.quality[channel].status != "complete_for_scope"
            || item.quality[channel].loss.is_some_and(|lost| lost != 0)
    });
    Ok((coverage.clone(), stored, partial))
}

impl Replay {
    pub(super) fn new(session: &Session) -> Self {
        Self {
            proof: proof(session),
            received: Some(0),
            retained_extrema: None,
            generations: BTreeSet::new(),
            detail_partial: false,
            evidence_ids: BTreeSet::new(),
        }
    }

    pub(super) fn observe(&mut self, ev: &Event) {
        let Ok((scope, stored, _)) = &self.proof else {
            return;
        };
        let Some(count) = self.received else { return };
        let fact = &ev.fact;
        if ev.kind != "exposure_fact"
            || !ev.has_fact
            || fact.source_id != DMA_SOURCE_ID
            || fact.kind != DM_FACT_QUEUE_USE_WINDOW
        {
            return;
        }
        // A second, differently qualified representation does not
        // replace a missing denominator or make a partial sum valid.
        self.received = None;
        if self.generations.len() >= DMA_MAX_LINES
            || ev.source_hook != "dma:paths"
            || ev.source_backend != "fentry_fexit"
            || ev.source_measurement != "observed"
            || ev.source_correlation != "direct"
            || ev.source_profile_id != scope.profile_id
            || fact.direction != "uses-unknown"
            || fact.semantics != "state"
            || fact.caller_class != DM_CALLER_UNOBSERVED
            || fact.peer_class != "device"
            || fact.clock_domain != WINDOW_CLOCK_DOMAIN
            || fact.offset != 0
            || fact.native_result.is_some()
            || fact.native_result_reason != "not-applicable"
            || fact.generation == 0
            || fact.observed_start < scope.window_start_ns
            || fact.observed_end >= scope.window_end_ns
            || fact.observed_end.checked_sub(fact.observed_start) != Some(fact.observed_uncertainty)
        {
            return;
        }
        let Some(calls) = fact.length_bytes.filter(|n| *n != 0) else {
            return;
        };
        let Some(token) = fact
            .object_token
            .value
            .as_ref()
            .filter(|s| fact.object_token.present && !s.is_empty())
        else {
            return;
        };
        if !self.generations.insert((token.clone(), fact.generation))
            || !self.evidence_ids.insert(fact.evidence_id.clone())
        {
            return;
        }
        self.detail_partial |= [DETAIL, TERMINAL].iter().any(|&channel| {
            fact.quality[channel].status != "complete_for_scope"
                || fact.quality[channel].loss != Some(0)
        });
        self.received = count
            .checked_add(calls)
            .filter(|n| stored.retained().is_some_and(|expected| *n <= expected));
        if self.received.is_some() {
            let (start, end) = (fact.observed_start, fact.observed_end);
            self.retained_extrema = Some(
                self.retained_extrema
                    .map_or((start, end), |(lo, hi)| (lo.min(start), hi.max(end))),
            );
        }
    }

    pub(super) fn render(self, finalized_verified: bool, synthetic: bool) -> (String, bool) {
        let unavailable = |reason| (format!("virtio hook mix: unavailable ({reason})\n"), true);
        if !finalized_verified {
            return unavailable("verified final capture commitment required");
        }
        let (scope, stored, sample_partial) = match self.proof {
            Ok(valid) => valid,
            Err(reason) => return unavailable(reason),
        };
        let Some(count) = self.received.filter(|n| Some(*n) == stored.retained()) else {
            return unavailable("saved queue windows do not reconcile with the split");
        };
        let source_detail_incomplete = scope.quality[DETAIL].status != "complete_for_scope"
            || scope.quality[DETAIL].loss.is_some_and(|lost| lost != 0);
        let source_terminal_unproved = scope.quality[TERMINAL].status != "complete_for_scope"
            || scope.quality[TERMINAL].loss != Some(0);
        let partial = self.detail_partial
            || sample_partial
            || scope.status != "available"
            || source_detail_incomplete
            || source_terminal_unproved
            || stored.uncatalogued != 0
            || stored.outside_window != 0
            || stored.producer_unlinked != Some(0);
        let mode = if synthetic { "marked synthetic; " } else { "" };
        if count == 0 {
            if partial {
                return unavailable("retained zero not qualified by the observation window");
            }
            return (
                format!(
                    "virtio hook mix: {mode}0 retained use-hook records; queue presence and I/O activity not inferred\n"
                ),
                false,
            );
        }
        let quality = if partial {
            "partial retained"
        } else {
            "retained"
        };
        // These are the committed DMA source channels, not a cause, a
        // loss count, or a completeness claim about I/O or the split.
        let source_quality = if partial {
            let detail = if source_detail_incomplete {
                "incomplete"
            } else {
                "marked complete for scope"
            };
            let settlement = if source_terminal_unproved {
                "unproved"
            } else {
                "proved"
            };
            format!("DMA source quality: detail {detail}; terminal settlement {settlement}.\n")
        } else {
            String::new()
        };
        // Each qualified queue row stores its saved extrema, not a
        // sequence of individual timestamps. Never interpolate between them.
        let source_open = scope.window_start_ns;
        let extrema = match self.retained_extrema {
            Some((first, last)) if source_open != 0 => format!(
                "Retained hook extrema: +{} to +{} ns from DMA source open (activity between them not inferred).\n",
                first - source_open,
                last - source_open,
            ),
            _ => "Retained hook extrema: unavailable (DMA source window origin unproved).\n"
                .to_string(),
        };
        let generations = self.generations.len();
        let count_unit = if count == 1 { "record" } else { "records" };
        let generation_unit = if generations == 1 {
            "generation"
        } else {
            "generations"
        };
        let [add, get, kick, notify] = stored.sites;
        let unlinked = stored
            .producer_unlinked
            .map_or_else(|| "unknown".to_string(), |n| n.to_string());
        (
            format!(
                "virtio hook mix: {quality} ({mode}{count} hook {count_unit} across {generations} queue {generation_unit})\n\
             add entries: {add}; non-null get_buf returns: {get}; kick entries: {kick}; notify entries: {notify}\n\
             queue records outside retained generations: {}; outside observation window: {}; producer-unlinked uses: {unlinked}\n\
             {source_quality}{extrema}Counts cover saved hook records, not I/O requests, successful adds, interrupts, or host traffic.\n",
                stored.uncatalogued, stored.outside_window,
            ),
            partial,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{ExposureFact, example_quality};

    fn session(n: u64) -> Session {
        let mut session = Session::default();
        session.exposure.sources.push(CoverageSource {
            source_id: DMA_SOURCE_ID.into(),
            capability: DMA_CAPABILITY.into(),
            profile_id: "virtio-fixture".into(),
            subject_id: DMA_SUBJECT_ID.into(),
            address_namespace: DMA_NAMESPACE.into(),
            phase: DMA_PHASE.into(),
            status: "available".into(),
            reason: "none".into(),
            window_start_ns: 20,
            window_end_ns: 80,
            quality: example_quality(),
            ..CoverageSource::example()
        });
        let split = VirtioHookMix {
            sites: [n, 0, 0, 0],
            uncatalogued: 0,
            outside_window: 0,
            producer_unlinked: Some(0),
        };
        let sample = split.sample(&session.exposure.sources[0], n).unwrap();
        session.exposure.samples.push(sample);
        session
    }

    fn event(token: u64, n: u64) -> Event {
        let mut fact = ExposureFact::example(&format!("fixture-{token}"), DMA_SOURCE_ID, 1);
        fact.kind = DM_FACT_QUEUE_USE_WINDOW.into();
        fact.direction = "uses-unknown".into();
        fact.semantics = "state".into();
        fact.caller_class = DM_CALLER_UNOBSERVED.into();
        fact.peer_class = "device".into();
        fact.length_bytes = Some(n);
        fact.observed_start = 25;
        fact.observed_end = 50;
        fact.observed_uncertainty = 25;
        fact.native_result = None;
        fact.native_result_reason = "not-applicable".into();
        fact.object_token.value = Some(format!("anonymous-{token}"));
        Event {
            has_fact: true,
            kind: "exposure_fact".into(),
            fact,
            source_hook: "dma:paths".into(),
            source_backend: "fentry_fexit".into(),
            source_profile_id: "virtio-fixture".into(),
            source_measurement: "observed".into(),
            source_correlation: "direct".into(),
            ..Event::default()
        }
    }

    #[test]
    fn virtio_hook_mix_rejects_missing_or_ambiguous_evidence_and_unverified_finalization() {
        let mut session = session(1);
        let sample = event(1, 1);
        let mut replay = Replay::new(&session);
        replay.observe(&sample);
        let (s, partial) = replay.render(true, true);
        assert!(!partial && s.contains("marked synthetic; 1 hook record"));
        assert!(!s.contains("anonymous-1"));

        let mut replay = Replay::new(&session);
        replay.observe(&sample);
        let (s, partial) = replay.render(false, true);
        assert!(
            partial
                && s.contains("verified final capture commitment required")
                && !s.contains("add entries:")
        );
        session
            .exposure
            .samples
            .push(session.exposure.samples[0].clone());
        assert!(
            Replay::new(&session)
                .render(true, true)
                .0
                .contains("ambiguous hook split sample")
        );
        session.exposure.samples.clear();
        assert!(
            Replay::new(&session)
                .render(true, true)
                .0
                .contains("did not retain a hook split")
        );
        session.exposure.sources[0].profile_id = crate::capture::dma::DMA_PAGE_PROFILE.into();
        assert!(
            Replay::new(&session)
                .render(true, true)
                .0
                .contains("not selected")
        );
        session.exposure.sources.clear();
        assert!(
            Replay::new(&session)
                .render(true, true)
                .0
                .contains("source not recorded")
        );
    }

    #[test]
    fn virtio_hook_mix_rejects_unqualified_denominators_including_cap() {
        let session = session(DMA_MAX_LINES as u64 + 1);
        for count in [DMA_MAX_LINES, DMA_MAX_LINES + 1] {
            let mut replay = Replay::new(&session);
            for i in 0..count {
                replay.observe(&event(i as u64 + 1, 1));
            }
            let (s, partial) = replay.render(true, true);
            assert!(partial && s.contains("do not reconcile") && !s.contains("add entries:"));
        }
        let session = self::session(2);
        for invalid in ["duplicate", "non-native", "outside-window", "overflow"] {
            let mut replay = Replay::new(&session);
            replay.observe(&event(1, 1));
            let mut second = event(2, 1);
            match invalid {
                "duplicate" => second = event(1, 1),
                "non-native" => second.source_measurement = "estimated".into(),
                "outside-window" => second.fact.observed_end = 80,
                "overflow" => second.fact.length_bytes = Some(u64::MAX),
                _ => unreachable!(),
            }
            replay.observe(&second);
            assert!(
                replay.render(true, true).0.contains("do not reconcile"),
                "{invalid}"
            );
        }
    }

    #[test]
    fn virtio_zero_retained_requires_a_settled_nonempty_scope() {
        let captured = session(0);
        let (shown, incomplete) = Replay::new(&captured).render(true, true);
        assert!(
            !incomplete && shown.contains("0 retained use-hook records"),
            "{shown}"
        );
        assert!(
            shown.contains("queue presence and I/O activity not inferred"),
            "{shown}"
        );
        assert!(!shown.contains("across 0 queue generations"), "{shown}");

        let mut partial_without_sample = captured.clone();
        partial_without_sample.exposure.sources[0].status = "partial".into();
        partial_without_sample.exposure.samples.clear();
        let (shown, incomplete) = Replay::new(&partial_without_sample).render(true, true);
        assert!(incomplete && shown.contains("partial source has no retained hook split"));

        let mut replay = Replay::new(&captured);
        replay.observe(&event(1, 1));
        assert!(replay.render(true, true).0.contains("do not reconcile"));
        assert!(
            Replay::new(&captured)
                .render(false, true)
                .0
                .contains("commitment required")
        );

        for case in [
            "missing",
            "source-partial",
            "source-window-missing",
            "aggregate-loss-unproved",
            "terminal-unproved",
            "sample-quality",
            "unlinked",
            "unlinked-unknown",
            "outside-window",
            "bounded",
        ] {
            let mut other = captured.clone();
            match case {
                "missing" => other.exposure.samples.clear(),
                "source-partial" => other.exposure.sources[0].status = "partial".into(),
                "source-window-missing" => {
                    other.exposure.sources[0].window_start_ns = 0;
                    other.exposure.samples[0].start_time = 0;
                }
                "aggregate-loss-unproved" => {
                    other.exposure.sources[0].quality[crate::model::exposure::AGGREGATE].loss = None
                }
                "terminal-unproved" => other.exposure.sources[0].quality[TERMINAL].loss = None,
                "sample-quality" => {
                    other.exposure.samples[0].quality[DETAIL].status = "partial".into()
                }
                "unlinked" => {
                    other.exposure.samples[0]
                        .counts
                        .iter_mut()
                        .find(|(k, _)| k == "virtio-producer-unlinked-use")
                        .unwrap()
                        .1 = 1
                }
                "unlinked-unknown" => other.exposure.samples[0]
                    .counts
                    .retain(|(k, _)| k != "virtio-producer-unlinked-use"),
                "outside-window" => {
                    other.exposure.samples[0].visited = 1;
                    other.exposure.samples[0]
                        .counts
                        .iter_mut()
                        .find(|(k, _)| k == "virtio-outside-window-record")
                        .unwrap()
                        .1 = 1;
                }
                "bounded" => {
                    other.exposure.samples[0].visited = 1;
                    other.exposure.samples[0].bounded = true;
                    other.exposure.samples[0]
                        .counts
                        .iter_mut()
                        .find(|(k, _)| k == "virtio-uncatalogued-record")
                        .unwrap()
                        .1 = 1;
                }
                _ => unreachable!(),
            }
            let (s, incomplete) = Replay::new(&other).render(true, true);
            assert!(
                incomplete
                    && s.contains("unavailable")
                    && !s.contains("0 retained use-hook records"),
                "{case}: {s}"
            );
        }
    }

    #[test]
    fn virtio_hook_mix_extrema_are_relative_to_the_matched_source_window() {
        let mut captured = session(3);
        let mut first = event(1, 1);
        first.fact.observed_end = first.fact.observed_start;
        first.fact.observed_uncertainty = 0;
        let mut last = event(2, 2);
        last.fact.observed_start = 60;
        last.fact.observed_end = 75;
        last.fact.observed_uncertainty = 15;
        let run = |session: &Session| {
            let mut replay = Replay::new(session);
            replay.observe(&last);
            replay.observe(&first);
            replay
        };
        let (body, incomplete) = run(&captured).render(true, true);
        assert!(
            !incomplete && body.contains("3 hook records across 2 queue generations"),
            "{body}"
        );
        assert!(body.contains("Retained hook extrema: +5 to +55 ns from DMA source open (activity between them not inferred)"), "{body}");
        assert!(
            !run(&captured)
                .render(false, true)
                .0
                .contains("Retained hook extrema")
        );
        let (body, incomplete) = Replay::new(&session(0)).render(true, true);
        assert!(
            !incomplete && !body.contains("Retained hook extrema"),
            "{body}"
        );
        captured.exposure.sources[0].window_start_ns = 0;
        captured.exposure.samples[0].start_time = 0;
        let (body, incomplete) = run(&captured).render(true, true);
        assert!(
            !incomplete && body.contains("Retained hook extrema: unavailable"),
            "{body}"
        );
        assert!(!body.contains("+25"), "{body}");
    }

    #[test]
    fn virtio_hook_mix_partial_distinguishes_detail_and_settlement() {
        let mut captured = session(2);
        let source = &mut captured.exposure.sources[0];
        source.status = "partial".into();
        source.quality[DETAIL].status = "partial".into();
        source.quality[DETAIL].loss = None;
        let retained = event(1, 2);
        for (case, expected) in [
            ("settled", "detail incomplete; terminal settlement proved"),
            (
                "terminal-unknown",
                "detail incomplete; terminal settlement unproved",
            ),
        ] {
            let terminal = &mut captured.exposure.sources[0].quality[TERMINAL];
            if case == "terminal-unknown" {
                terminal.status = "partial".into();
                terminal.loss = None;
            }
            let mut replay = Replay::new(&captured);
            replay.observe(&retained);
            let (body, incomplete) = replay.render(true, true);
            assert!(incomplete && body.contains("add entries: 2"), "{body}");
            assert!(body.contains(expected), "{case}: {body}");
        }
    }

    #[test]
    fn virtio_hook_mix_partial_preserves_literal_retained_counts_without_upgrading_coverage() {
        let mut session = session(2);
        session.exposure.sources[0].status = "partial".into();
        let split = VirtioHookMix {
            sites: [2, 0, 0, 0],
            uncatalogued: 1,
            outside_window: 1,
            producer_unlinked: None,
        };
        session.exposure.samples[0] = split.sample(&session.exposure.sources[0], 4).unwrap();
        let mut replay = Replay::new(&session);
        replay.observe(&event(1, 2));
        let (s, partial) = replay.render(true, true);
        assert!(
            partial && s.contains("partial retained") && s.contains("add entries: 2"),
            "{s}"
        );
        assert!(s.contains("outside retained generations: 1; outside observation window: 1; producer-unlinked uses: unknown"));
        session.exposure.samples[0].visited = 1;
        assert!(
            Replay::new(&session)
                .render(true, true)
                .0
                .contains("invalid hook split sample")
        );
        session.exposure.samples[0].visited = 4;
        session.exposure.samples[0]
            .counts
            .push(("unexpected-counter".into(), 0));
        assert!(
            Replay::new(&session)
                .render(true, true)
                .0
                .contains("invalid hook split sample")
        );
    }
}
