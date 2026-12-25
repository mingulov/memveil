// SPDX-License-Identifier: GPL-3.0-or-later
//! Capture-wide summaries of validated source metadata. Never include a raw
//! fact, object identity, address, offset, or arbitrary producer counter.
use super::json::{escape_json as q, json_key};
use crate::capture::writeback;
use crate::model::exposure::CAP_WRITEBACK_DELAY;
use crate::model::{
    exposure::{CHANNELS, Quality},
    report::Report,
};
use std::collections::BTreeMap;

fn rows<I: IntoIterator<Item = String>>(items: I) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(", "))
}

fn quality(ch: &Quality) -> String {
    let parts: Vec<_> = CHANNELS
        .iter()
        .zip(ch)
        .map(|(name, c)| {
            let loss = c.loss.map_or_else(|| "null".into(), |n| q(&n.to_string()));
            format!(
                "{}: {{\"status\": {}, \"loss_count\": {loss}}}",
                q(name),
                q(&c.status)
            )
        })
        .collect();
    format!("{{{}}}", parts.join(", "))
}

// Counter meaning is owned by a source, never inferred from a name alone.
// Some extensible counter maps include internal window boundaries or
// implementation-specific labels; they stay only in the original sample.
fn named_counter(source: &str, units: &str, key: &str) -> bool {
    if source == CAP_WRITEBACK_DELAY {
        return units == "count" && writeback::names(key);
    }
    matches!(
        (source, units, key),
        (
            "census.sharing",
            "bytes",
            "pool-capacity-bytes" | "pool-used-bytes" | "pool-hiwater-bytes" | "bounced-bytes"
        ) | (
            "census.sharing",
            "count",
            "bounce-attempts" | "maps-observed" | "unmaps-observed" | "copies-observed"
        ) | (
            "census.direct-map",
            "count",
            "direct-1g-leaves"
                | "direct-2m-leaves"
                | "direct-4k-slots"
                | "direct-enc-marked-slots"
                | "direct-shared-marked-slots"
                | "direct-unmapped-slots"
                | "shared-pool-slots"
                | "pool-slots"
                | "dma-pool-slots"
                | "image-shared-slots"
                | "kernel-shared-slots"
                | "listed-and-marked-slots"
                | "only-listed-slots"
                | "only-marked-slots"
                | "vmbus-ring-slots"
                | "vmbus-network-slots"
                | "vmbus-channels"
                | "vmbus-hidden-rings"
                | "vmbus-hidden-buffers"
                | "shared-free-slots"
                | "shared-process-slots"
                | "shared-cache-slots"
                | "shared-slab-slots"
                | "shared-table-slots"
                | "shared-reserved-slots"
                | "shared-unmarked-slots"
                | "shared-changed-slots"
                | "shared-unread-slots"
        ) | (
            "mapping-inventory",
            "count",
            "dax-devices"
                | "dax-entries"
                | "mmio-entries"
                | "pci-devices"
                | "dax-extents-measured"
                | "dax-extents-redacted"
                | "dax-extents-unqualified"
                | "mmio-extents-measured"
                | "mmio-extents-redacted"
                | "mmio-extents-unqualified"
        ) | (
            "exposure-context",
            "count",
            "dump-facts"
                | "swap-facts"
                | "swap-empty-ticks"
                | "swap-counter-reads"
                | "swap-counter-pairs"
                | "swap-counter-reset-pairs"
                | "swap-counter-censored-pairs"
                | "swap-pages-in"
                | "swap-pages-out"
                | "hibernation-facts"
                | "module-facts"
                | "usable-facts"
                | "gap-ticks"
                | "gap-intervals"
                | "denied-facts"
                | "missing-swap-ticks"
                | "missing-dump-ticks"
                | "missing-hibernation-ticks"
                | "missing-module-ticks"
        )
    )
}

pub(super) fn render(rep: &Report) -> String {
    let sources = rows(rep.exposure.sources.iter().map(|s| format!(
        "{{\"source_id\": {}, \"platform_cell\": {}, \"status\": {}, \"reason\": {}, \"start_ns\": \"{}\", \"end_ns\": \"{}\", \"quality\": {}}}",
        q(&s.source_id), q(&s.platform_cell), q(&s.status), q(&s.reason), s.window_start_ns, s.window_end_ns, quality(&s.quality)
    )));
    let samples = rows(rep.exposure.samples.iter().map(|s| {
        let selected: BTreeMap<_, _> = s.counts.iter().filter(|(k,_)| named_counter(&s.source_id,&s.units,k)).map(|(k,v)|(k.as_str(),*v)).collect();
        let omitted = s.counts.len() - selected.len();
        let counts = selected.into_iter().map(|(k,v)|format!("{}: \"{v}\"", json_key(k))).collect::<Vec<_>>().join(", ");
        let note = if s.source_id == CAP_WRITEBACK_DELAY { format!("\"note\": {}, ", q(writeback::SCOPE)) } else { String::new() };
        format!("{{\"source_id\": {}, {note}\"start_ns\": \"{}\", \"end_ns\": \"{}\", \"units\": {}, \"counts\": {{{counts}}}, \"omitted_counters\": \"{omitted}\", \"visited\": \"{}\", \"returned\": \"{}\", \"bounded\": {}, \"quality\": {}}}", q(&s.source_id),s.start_ns,s.end_ns,q(&s.units),s.visited,s.returned,s.bounded,quality(&s.quality))
    }));
    let mut groups = BTreeMap::new();
    for f in &rep.exposure_facts {
        *groups.entry((&f.source_id, &f.semantics)).or_insert(0usize) += 1;
    }
    let facts = rows(groups.into_iter().map(|((source, semantics), n)| {
        format!(
            "{{\"source_id\": {}, \"semantics\": {}, \"retained\": \"{n}\"}}",
            q(source),
            q(semantics)
        )
    }));
    let mut objects = BTreeMap::new();
    for o in &rep.exposure.objects {
        *objects
            .entry((&o.source_id, &o.object_class, &o.state))
            .or_insert(0usize) += 1;
    }
    let generations = rows(objects.into_iter().map(|((source, class, state), n)| {
        format!(
            "{{\"source_id\": {}, \"object_class\": {}, \"state\": {}, \"retained\": \"{n}\"}}",
            q(source),
            q(class),
            q(state)
        )
    }));
    format!(
        "{{\n    \"sources\": {sources},\n    \"samples\": {samples},\n    \"fact_counts\": {facts},\n    \"object_counts\": {generations},\n    \"withheld_facts\": \"{}\"\n  }}",
        rep.exposure_facts_withheld
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::BaselineSample;

    #[test]
    fn mapping_extent_count_buckets_are_visible_but_absence_stays_absent() {
        let mut rep = Report::default();
        rep.exposure.samples.push(BaselineSample {
            source_id: "mapping-inventory".into(),
            units: "count".into(),
            counts: vec![
                ("mmio-extents-measured".into(), 0),
                ("mmio-extents-redacted".into(), 24),
                ("mmio-extents-unqualified".into(), 1),
                ("dax-devices".into(), 1),
                ("mapping-address-label".into(), 99),
            ],
            ..BaselineSample::example()
        });
        let json = render(&rep);
        assert!(json.contains("\"mmio_extents_measured\": \"0\""));
        assert!(json.contains("\"mmio_extents_redacted\": \"24\""));
        assert!(json.contains("\"mmio_extents_unqualified\": \"1\""));
        assert!(!json.contains("dax-extents"));
        assert!(!json.contains("mapping-address-label"));
    }

    #[test]
    fn swap_activity_zero_is_rendered_but_unapproved_names_are_omitted() {
        let mut rep = Report::default();
        rep.exposure.samples.push(BaselineSample {
            source_id: "exposure-context".into(),
            units: "count".into(),
            counts: vec![
                ("swap-pages-in".into(), 0),
                ("swap-pages-out".into(), 12),
                ("arbitrary-instance-label".into(), 99),
            ],
            ..BaselineSample::example()
        });
        let json = render(&rep);
        assert!(json.contains("\"swap_pages_in\": \"0\""));
        assert!(json.contains("\"swap_pages_out\": \"12\""));
        assert!(!json.contains("arbitrary-instance-label"));
    }

    #[test]
    fn places_of_shared_memory_are_named_and_in_the_schema() {
        let schema = include_str!("../../schemas/report-v0.7.schema.json");
        let mut rep = Report::default();
        let names = [
            "shared-pool-slots",
            "pool-slots",
            "dma-pool-slots",
            "image-shared-slots",
            "direct-shared-marked-slots",
            "kernel-shared-slots",
            "listed-and-marked-slots",
            "only-listed-slots",
            "only-marked-slots",
            "vmbus-ring-slots",
            "vmbus-network-slots",
            "vmbus-channels",
            "vmbus-hidden-rings",
            "vmbus-hidden-buffers",
        ];
        let names = names
            .into_iter()
            .chain(crate::capture::page_kinds::KIND_CLASSES);
        rep.exposure.samples.push(BaselineSample {
            source_id: "census.direct-map".into(),
            units: "count".into(),
            counts: names.clone().map(|name| (name.to_string(), 7)).collect(),
            ..BaselineSample::example()
        });
        let json = render(&rep);
        assert!(json.contains("\"omitted_counters\": \"0\""), "{json}");
        for name in names {
            let key = name.replace('-', "_");
            assert!(json.contains(&format!("\"{key}\": \"7\"")), "{json}");
            assert!(schema.contains(&format!("\"{key}\": {{")), "{name}");
        }
    }
}
