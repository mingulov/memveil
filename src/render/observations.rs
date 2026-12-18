// SPDX-License-Identifier: GPL-3.0-or-later
//! Capture-wide summaries of validated source metadata. Never include a raw
//! fact, object identity, address, offset, or arbitrary producer counter.
use super::json::escape_json as q;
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
    matches!(
        (source, units, key),
        (
            "sharing-census",
            "bytes",
            "pool-capacity-bytes" | "pool-used-bytes" | "pool-hiwater-bytes" | "bounced-bytes"
        ) | (
            "sharing-census",
            "count",
            "bounce-attempts" | "maps-observed" | "unmaps-observed" | "copies-observed"
        ) | (
            "direct-map-census",
            "count",
            "direct-1g-leaves"
                | "direct-2m-leaves"
                | "direct-4k-slots"
                | "direct-enc-marked-slots"
                | "direct-unmapped-slots"
        ) | (
            "mapping-inventory-scan",
            "count",
            "dax-devices" | "dax-entries" | "mmio-entries" | "pci-devices"
        ) | (
            "egress-controls",
            "count",
            "dump-facts"
                | "swap-facts"
                | "swap-empty-ticks"
                | "hibernation-facts"
                | "module-facts"
                | "usable-facts"
                | "gap-ticks"
                | "gap-intervals"
                | "missing-swap-ticks"
                | "missing-dump-ticks"
                | "missing-hibernation-ticks"
                | "missing-module-ticks"
        )
    )
}

pub(super) fn render(rep: &Report) -> String {
    let sources = rows(rep.exposure.sources.iter().map(|s| format!(
        "{{\"source_id\": {}, \"capability\": {}, \"profile_id\": {}, \"subject_id\": {}, \"platform_cell\": {}, \"phase\": {}, \"address_namespace\": {}, \"status\": {}, \"reason\": {}, \"start_ns\": \"{}\", \"end_ns\": \"{}\", \"quality\": {}}}",
        q(&s.source_id), q(&s.capability), q(&s.profile_id), q(&s.subject_id), q(&s.platform_cell), q(&s.phase), q(&s.address_namespace), q(&s.status), q(&s.reason), s.window_start_ns, s.window_end_ns, quality(&s.quality)
    )));
    let samples = rows(rep.exposure.samples.iter().map(|s| {
        let selected: BTreeMap<_, _> = s.counts.iter().filter(|(k,_)| named_counter(&s.source_id,&s.units,k)).map(|(k,v)|(k.as_str(),*v)).collect();
        let omitted = s.counts.len() - selected.len();
        let counts = selected.into_iter().map(|(k,v)|format!("{}: \"{v}\"", q(k))).collect::<Vec<_>>().join(", ");
        format!("{{\"source_id\": {}, \"scope\": {}, \"start_ns\": \"{}\", \"end_ns\": \"{}\", \"units\": {}, \"counts\": {{{counts}}}, \"omitted_counters\": \"{omitted}\", \"visited\": \"{}\", \"returned\": \"{}\", \"bounded\": {}, \"atomicity\": {}, \"quality\": {}}}", q(&s.source_id),q(&s.scope),s.start_time,s.end_time,q(&s.units),s.visited,s.returned,s.bounded,q(&s.atomicity),quality(&s.quality))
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
            .entry((&o.origin_source, &o.object_class, &o.state))
            .or_insert(0usize) += 1;
    }
    let generations = rows(objects.into_iter().map(|((source, class, state), n)| {
        format!(
            "{{\"source_id\": {}, \"class\": {}, \"state\": {}, \"retained\": \"{n}\"}}",
            q(source),
            q(class),
            q(state)
        )
    }));
    format!(
        "{{\n    \"scope\": \"capture-wide\",\n    \"sources\": {sources},\n    \"samples\": {samples},\n    \"fact_counts\": {facts},\n    \"object_counts\": {generations},\n    \"withheld_facts\": \"{}\"\n  }}",
        rep.exposure_facts_withheld
    )
}
