// SPDX-License-Identifier: GPL-3.0-or-later
//! The block `TRAFFIC`: the numbers of two recordings side by side, never
//! whether a change is good.
use super::changes::NOT_COMPARED;
use super::escape_text;
use super::shared::{WIDTH, fold};
use crate::analysis::gaps::dma_maps_unseen;
use crate::analysis::mappings::{COPY_BACK_COUNT, COPY_OUT_COUNT, DMA_API_NOTE, RELEASE_COUNT};
use crate::capture::normalize::UNNAMED;
use crate::model::exposure::{CAP_ATTEMPT_TRACE, ExposureFact};
use crate::model::metric::Metric;
use crate::model::report::{Report, ReportCap};
use crate::model::session::Session;
use std::cmp::Reverse;
use std::collections::BTreeMap;

/// Where the numbers of a row begin.
const NUMBERS_AT: usize = 29;
/// Most devices in the block.
const DEVICES: usize = 10;

/// A number, or `None` when the recording does not know it.
type Number = Option<Known>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Known {
    value: u64,
    at_least: bool,
}

/// Rows of one kind of source. A recording without it has none.
type Kind = Option<Vec<Number>>;

/// Name of a kind and the labels of its rows.
const KINDS: [(&str, &[&str]); 4] = [
    ("attempts", &["attempts", "requested bytes"]),
    ("mappings", &["mappings", "unmappings"]),
    (
        "copies",
        &[
            "copies original-to-bounce",
            "bytes original-to-bounce",
            "copies bounce-to-original",
            "bytes bounce-to-original",
        ],
    ),
    ("DMA calls", &["DMA calls"]),
];
const MAPPINGS: usize = 1;

/// What the report of one recording says about traffic.
pub(crate) struct Side {
    window_ns: u64,
    filter: Option<String>,
    kinds: [Kind; KINDS.len()],
    /// The mappings are DMA API calls, not bounce allocations.
    dma_level: bool,
    /// Attempts and requested bytes by the name of the device.
    devices: BTreeMap<String, [Number; 2]>,
}

fn known(row: &Metric) -> Number {
    row.has_value.then_some(Known {
        value: row.value,
        at_least: row.at_least,
    })
}

/// Two devices of one name are one row.
fn add(a: Number, b: Number) -> Number {
    let (a, b) = (a?, b?);
    Some(Known {
        value: a.value.checked_add(b.value)?,
        at_least: a.at_least || b.at_least,
    })
}

impl Side {
    pub(crate) fn of(rep: &Report, session: &Session) -> Self {
        let row = |name: &str, device: &str| {
            let mut rows = rep.metrics.iter().chain(&rep.record_counts);
            rows.find(|m| m.name == name && m.device_id == device && !m.has_pool_id)
        };
        let all = |names: &[&str]| -> Vec<Number> {
            let of = |name: &&str| row(name, "").and_then(known);
            names.iter().map(of).collect()
        };
        let traced = |cap: &ReportCap| cap.name == CAP_ATTEMPT_TRACE && cap.status != "unavailable";
        let attempts = ["bounce_attempts", "requested_bounce_bytes"];
        let releases = row(RELEASE_COUNT, "");
        let copies = [
            COPY_OUT_COUNT,
            "copy_original_to_bounce_bytes",
            COPY_BACK_COUNT,
            "copy_bounce_to_original_bytes",
        ];
        // As the report: it leaves out a counter below its own records.
        let recorded = |fact: &&ExposureFact| {
            let called = ["map-", "alloc-"].map(|way| fact.direction.starts_with(way));
            fact.kind == "dma-operation" && called.contains(&true)
        };
        let recorded = rep.exposure_facts.iter().filter(recorded).count() as u64;
        let calls = |value| {
            let at_least = dma_maps_unseen(&session.evidence);
            vec![Some(Known { value, at_least })]
        };
        let mut devices: BTreeMap<String, [Number; 2]> = BTreeMap::new();
        for device in &rep.devices {
            let [a, b] = attempts.map(|name| row(name, &device.device_id).and_then(known));
            devices
                .entry(device.name.clone())
                .and_modify(|sum| *sum = [add(sum[0], a), add(sum[1], b)])
                .or_insert([a, b]);
        }
        Self {
            window_ns: session
                .window_end_ns
                .saturating_sub(session.window_start_ns),
            filter: session
                .has_filter_device
                .then(|| session.filter_device.clone()),
            kinds: [
                rep.caps.iter().any(traced).then(|| all(&attempts)),
                releases.map(|_| all(&["successful_allocations", RELEASE_COUNT])),
                row(COPY_OUT_COUNT, "").map(|_| all(&copies)),
                rep.dma_results.filter(|all| *all >= recorded).map(calls),
            ],
            dma_level: releases.is_some_and(|row| row.notes.contains(DMA_API_NOTE)),
            devices,
        }
    }

    /// The numbers of a device; one that nobody saw had none.
    fn device(&self, name: &str) -> [Number; 2] {
        let unseen = |i: usize| {
            let total = self.kinds[0].as_ref().and_then(|rows| rows[i]);
            total.map(|total| Known {
                value: 0,
                at_least: total.at_least,
            })
        };
        let seen = self.devices.get(name).copied();
        seen.unwrap_or_else(|| [unseen(0), unseen(1)])
    }

    fn text(&self, number: Number) -> String {
        let Some(Known { value, at_least }) = number else {
            return "not known".to_string();
        };
        let low = if at_least { "at least " } else { "" };
        let window = u128::from(self.window_ns);
        let tenths = u128::from(value) * 10_000_000_000 + window / 2;
        let rate = match tenths.checked_div(window) {
            Some(tenths) => format!("{}.{}/s", grouped(tenths / 10), tenths % 10),
            None => "no rate".to_string(),
        };
        format!("{low}{} ({rate})", grouped(value.into()))
    }
}

/// 1200 as `1,200`.
pub(crate) fn grouped(n: u128) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// The block, and whether a part of it could not be compared.
pub(crate) struct Traffic {
    pub text: String,
    pub unknown: bool,
}

impl Traffic {
    fn refuse(&mut self, why: &str) {
        self.line(&format!("{NOT_COMPARED}{why}"), 2);
        self.unknown = true;
    }

    fn line(&mut self, line: &str, at: usize) {
        self.text.push_str(&fold(line, at, WIDTH));
        self.text.push('\n');
    }

    fn row(&mut self, label: &str, sides: [&Side; 2], numbers: [Number; 2]) {
        let [a, b] = [0, 1].map(|i| sides[i].text(numbers[i]));
        let wide = NUMBERS_AT - 1;
        self.line(&format!("{label:<wide$} {a} -> {b}"), NUMBERS_AT);
        self.unknown |= numbers.contains(&None);
    }
}

/// How far a number moved: by its rate, or by itself without one.
fn change(sides: [&Side; 2], numbers: [Number; 2]) -> u128 {
    let [a, b] = numbers.map(|number| u128::from(number.map_or(0, |known| known.value)));
    match sides.map(|side| u128::from(side.window_ns)) {
        [0, _] | [_, 0] => a.abs_diff(b),
        [of_a, of_b] => (a * of_b).abs_diff(b * of_a),
    }
}

pub(crate) fn traffic(old: &Side, new: &Side) -> Traffic {
    let mut out = Traffic {
        text: "TRAFFIC\n".to_string(),
        unknown: false,
    };
    let sides = [old, new];
    if sides
        .iter()
        .all(|side| side.kinds.iter().all(Kind::is_none))
    {
        out.line("  neither recording counted traffic", 2);
        return out;
    }
    // Only the address of a PCI device is recorded.
    if sides.iter().any(|side| side.filter.as_deref() == Some("")) {
        out.refuse("a recording does not say which device it was limited to");
        return out;
    }
    if old.filter != new.filter {
        let [a, b] = sides.map(|side| side.filter.as_deref().map_or("none".into(), escape_text));
        out.refuse(&format!("the --device filters differ: {a} and {b}"));
        return out;
    }
    for (i, (kind, labels)) in KINDS.into_iter().enumerate() {
        let (a, b) = match (&old.kinds[i], &new.kinds[i]) {
            (None, None) => continue,
            (None, _) => {
                out.refuse(&format!("the earlier recording has no {kind}"));
                continue;
            }
            (_, None) => {
                out.refuse(&format!("the later recording has no {kind}"));
                continue;
            }
            (Some(a), Some(b)) => (a, b),
        };
        if i == MAPPINGS && old.dma_level != new.dma_level {
            out.refuse("one recording counts DMA API mappings, the other bounce allocations");
            continue;
        }
        for (label, numbers) in labels.iter().zip(a.iter().zip(b)) {
            out.row(&format!("  {label}"), sides, [*numbers.0, *numbers.1]);
        }
    }
    if sides.iter().all(|side| side.kinds[0].is_some()) {
        by_device(&mut out, sides);
    }
    out
}

fn by_device(out: &mut Traffic, sides: [&Side; 2]) {
    let mut names: Vec<&String> = sides.iter().flat_map(|side| side.devices.keys()).collect();
    names.sort();
    names.dedup();
    let numbers = |name: &str, i: usize| sides.map(|side| side.device(name)[i]);
    // Stable: devices that changed alike stay in the order of their names.
    names.sort_by_cached_key(|name| {
        Reverse([1, 0].map(|i| change(sides, numbers(name.as_str(), i))))
    });
    if !names.is_empty() {
        out.line(
            "  by device, the largest change of requested bytes per second first:",
            2,
        );
    }
    for name in names.iter().take(DEVICES) {
        let name_of = match name.as_str() {
            UNNAMED => "devices without a PCI address".to_string(),
            name => escape_text(name),
        };
        out.line(&format!("  {name_of}"), 2);
        for (i, label) in KINDS[0].1.iter().enumerate() {
            out.row(&format!("    {label}"), sides, numbers(name.as_str(), i));
        }
    }
    if names.len() > DEVICES {
        out.line(&format!("  and {} more devices", names.len() - DEVICES), 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(value: u64) -> Number {
        Some(Known {
            value,
            at_least: false,
        })
    }

    fn low(value: u64) -> Number {
        n(value).map(|known| Known {
            at_least: true,
            ..known
        })
    }

    /// Ten seconds with attempts only.
    fn side(attempts: u64, bytes: u64) -> Side {
        Side {
            window_ns: 10_000_000_000,
            filter: None,
            kinds: [Some(vec![n(attempts), n(bytes)]), None, None, None],
            dma_level: false,
            devices: BTreeMap::new(),
        }
    }

    #[test]
    fn devices_without_an_address_are_one_row_that_says_so() {
        let one = |n: u64| Side {
            devices: BTreeMap::from([(UNNAMED.to_string(), [super::tests::n(n), low(n)])]),
            ..side(n, n)
        };
        let text = traffic(&one(5), &one(7)).text;
        assert!(
            text.contains("\n  devices without a PCI address\n"),
            "{text}"
        );
        assert!(!text.contains(UNNAMED), "{text}");
    }

    #[test]
    fn a_filter_without_a_name_is_no_filter_to_compare() {
        let limited = |to: &str| Side {
            filter: Some(to.to_string()),
            ..side(5, 5)
        };
        for (a, b) in [("", ""), ("", "0000:00:03.0"), ("0000:00:03.0", "")] {
            let found = traffic(&limited(a), &limited(b));
            assert!(found.unknown);
            let why = "a recording does not say which device it was limited";
            assert!(found.text.contains(why), "{}", found.text);
        }
        assert!(!traffic(&limited("0000:00:03.0"), &limited("0000:00:03.0")).unknown);
    }

    #[test]
    fn totals_and_rates_stand_side_by_side() {
        let found = traffic(&side(1200, 4096), &side(900, 1_234_567));
        assert_eq!(
            found.text,
            "TRAFFIC\n  attempts                   1,200 (120.0/s) -> 900 (90.0/s)\n  requested bytes            4,096 (409.6/s) -> 1,234,567 (123,456.7/s)\n"
        );
        assert!(!found.unknown);
        assert!(!found.text.contains('%'));
    }

    #[test]
    fn the_numbers_are_those_of_the_report() {
        let mut rep = crate::render::analyze_fixture("tests/fixtures/reader/f2-lifecycle-ok");
        let session = Session {
            window_end_ns: 3_000_000_000,
            ..Session::default()
        };
        let found = Side::of(&rep, &session);
        assert_eq!(found.kinds[0], Some(vec![n(2), n(5120)]));
        assert_eq!(found.kinds[1], Some(vec![n(2), n(2)]));
        assert_eq!(found.kinds[2], Some(vec![n(2), n(5120), n(0), n(0)]));
        assert_eq!(found.kinds[3], None);
        assert_eq!(found.devices["testdev0"], [n(2), n(5120)]);
        assert_eq!(found.text(n(2)), "2 (0.7/s)");
        for row in rep.metrics.iter_mut().chain(&mut rep.record_counts) {
            row.at_least = true;
        }
        rep.dma_results = Some(7);
        let found = Side::of(&rep, &session);
        assert_eq!(found.kinds[1], Some(vec![low(2), low(2)]));
        assert_eq!(found.kinds[3], Some(vec![n(7)]));
        rep.caps.clear();
        assert_eq!(Side::of(&rep, &session).kinds[0], None);
    }

    #[test]
    fn a_sample_is_compared_by_its_totals() {
        // The second recording is the first one with 1 of 3 mappings.
        let of = |name: &str| {
            let rep = crate::render::analyze_fixture(&format!("tests/fixtures/lifecycle/{name}"));
            Side::of(&rep, &side_session())
        };
        let (whole, sampled) = (of("mapping-levels"), of("sampled"));
        assert_eq!(sampled.kinds, whole.kinds);
        let found = traffic(&whole, &sampled);
        assert!(!found.unknown, "{}", found.text);
        assert!(!found.text.contains("at least"), "{}", found.text);
    }

    fn side_session() -> Session {
        Session {
            window_end_ns: 3_000_000_000,
            ..Session::default()
        }
    }

    #[test]
    fn a_low_or_unknown_number_says_so() {
        let mut new = side(900, 0);
        new.kinds[0] = Some(vec![low(900), None]);
        let found = traffic(&side(1200, 1), &new);
        assert!(found.text.contains("-> at least 900 (90.0/s)\n"));
        assert!(found.text.contains("-> not known\n"));
        assert!(found.unknown);
        new.kinds[0] = Some(vec![low(900), n(1)]);
        assert!(!traffic(&side(1200, 1), &new).unknown);
    }

    #[test]
    fn a_source_of_one_recording_is_named_once() {
        let (mut old, new) = (side(1, 1), side(1, 1));
        old.kinds[2] = Some(vec![n(1), n(2), n(3), n(4)]);
        let gone = traffic(&old, &new);
        assert_eq!(gone.text.matches("not compared").count(), 1);
        assert!(
            gone.text
                .contains("  not compared: the later recording has no copies\n")
        );
        assert!(gone.unknown);
        let came = traffic(&new, &old);
        assert!(
            came.text
                .contains("  not compared: the earlier recording has no copies\n")
        );
        let both = traffic(&old, &old);
        assert!(
            !both.unknown && !both.text.contains("mappings"),
            "{}",
            both.text
        );
        assert!(
            both.text
                .contains("  copies bounce-to-original  3 (0.3/s) -> 3 (0.3/s)\n")
        );
        let mut none = side(0, 0);
        none.kinds[0] = None;
        let found = traffic(&none, &none);
        assert_eq!(found.text, "TRAFFIC\n  neither recording counted traffic\n");
        assert!(!found.unknown);
    }

    #[test]
    fn mappings_of_two_levels_are_not_compared() {
        let (mut old, mut new) = (side(1, 1), side(1, 1));
        old.kinds[MAPPINGS] = Some(vec![n(5), n(4)]);
        new.kinds[MAPPINGS] = Some(vec![n(5), n(4)]);
        assert!(!traffic(&old, &new).unknown);
        new.dma_level = true;
        let found = traffic(&old, &new);
        assert!(found.unknown && !found.text.contains("unmappings"));
    }

    #[test]
    fn different_filters_compare_nothing() {
        let (old, mut new) = (side(1, 1), side(1, 1));
        new.filter = Some("0000:00:03.0".into());
        let found = traffic(&old, &new);
        assert_eq!(
            found.text,
            "TRAFFIC\n  not compared: the --device filters differ: none and 0000:00:03.0\n"
        );
        assert!(found.unknown);
        assert!(!traffic(&new, &new).unknown);
    }

    #[test]
    fn devices_come_go_and_are_cut_after_ten() {
        let (mut old, mut new) = (side(9, 9), side(9, 9));
        old.devices.insert("went".into(), [n(2), n(4096)]);
        new.devices.insert("came".into(), [n(3), n(8192)]);
        let text = traffic(&old, &new).text;
        assert!(text.find("  came\n") < text.find("  went\n"), "{text}");
        assert!(text.contains("    attempts                 0 (0.0/s) -> 3 (0.3/s)\n"));
        assert!(text.contains("    attempts                 2 (0.2/s) -> 0 (0.0/s)\n"));
        // It can be among the lost ones.
        new.kinds[0] = Some(vec![low(9), low(9)]);
        assert!(traffic(&old, &new).text.contains("-> at least 0 (0.0/s)\n"));
        for i in 0..11 {
            old.devices.insert(format!("same{i:02}"), [n(1), n(1)]);
            new.devices.insert(format!("same{i:02}"), [n(1), n(1)]);
        }
        let text = traffic(&old, &new).text;
        assert!(
            text.contains("  same07\n") && !text.contains("  same08\n"),
            "{text}"
        );
        assert!(text.ends_with("  and 3 more devices\n"));
    }

    #[test]
    fn the_largest_change_is_one_of_rates() {
        let (mut old, mut new) = (side(9, 9), side(9, 9));
        new.window_ns *= 10;
        old.devices.insert("a-steady".into(), [n(10), n(1000)]);
        new.devices.insert("a-steady".into(), [n(100), n(10_000)]);
        old.devices.insert("b-changed".into(), [n(10), n(1000)]);
        new.devices.insert("b-changed".into(), [n(10), n(1000)]);
        let text = traffic(&old, &new).text;
        assert!(text.find("b-changed") < text.find("a-steady"), "{text}");
    }

    #[test]
    fn a_window_without_length_has_no_rate() {
        let mut old = side(3, 5);
        old.window_ns = 0;
        old.devices.insert("d\n".into(), [n(3), n(u64::MAX)]);
        let text = traffic(&old, &side(3, 5)).text;
        assert!(text.contains("  attempts                   3 (no rate) -> 3 (0.3/s)\n"));
        assert!(!text.contains("d\n"), "{text}");
    }
}
