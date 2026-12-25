// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline workload phase view. Outputs only after the native reader reaches
//! checked EOF; a half-read or corrupt sealed capture cannot print early peaks.
use crate::analysis::activity::{Activity, Bin, Family, MAX_BINS};
use crate::analysis::gaps::{Gaps, Lost, stopped_early};
use crate::analysis::mappings::MappingLevel;
use crate::analysis::pool_windows::{PoolWindows, WindowReport};
use crate::analysis::sampled::Copies;
use crate::capture::reader::{CaptureReader, default_limits, read_capture_os};
use crate::cli::options::{self, Misuse, Verb, Words, flag, misuse, text};
use crate::cli::report::{EXIT_INVALID, stdout_failed, unread};
use crate::model::common::recorded_line;
use crate::platform::stdout::write_stdout;
use crate::render::json::{escape_json, json_head};
use crate::render::text::escape_text;
use crate::say::{Refusal, refuse};
use std::ffi::OsString;
use std::fmt::Write as _;

mod context_sampling;
mod pool_view;

type PoolView = Result<WindowReport, &'static str>;

/// The options of the activity verb.
pub(crate) const VERB: Verb = Verb {
    name: "activity",
    usage: concat!(
        "usage: memveil activity [--bins N] [--pool-windows] [--allow-partial]\n",
        "       [--format text|json] DIR\n",
    ),
    about: "Show when a recording has the most bounces, copies and mappings. Experimental: \
        everything about this command can change in any release. Needs no root when the \
        files are yours.",
    examples: &[
        ("memveil activity ./rec", "the busiest parts"),
        ("memveil activity --bins 60 ./rec", "in 60 equal parts"),
    ],
    options: &[
        text("--bins", "N", "number of equal parts, 1 to 128, default 16"),
        flag("--pool-windows", "add the copies between two pool samples"),
        flag(
            "--allow-partial",
            "read what is left of a cut off recording",
        ),
        text("--format", "text|json", "text is the default"),
    ],
    sources: false,
    more: &[
        "A part without events does not prove that the hardware was idle. What was not \
         recorded is unavailable, not zero. With exposure-context in the recording it also \
         shows how the settings were sampled. --pool-windows does not say which pool a copy \
         used.",
    ],
    exits: &[
        (0, "the parts were printed"),
        (1, "an error: standard output cannot be written"),
        (2, "wrong options, or a recording that cannot be read"),
        (
            4,
            "nothing to show was recorded, or the recording was cut off and --allow-partial \
             read what is left",
        ),
    ],
    support: false,
    page: "recording.md",
    words: Words::Dir,
};

struct View<'a> {
    activity: &'a Activity,
    capture: &'a CaptureReader,
    attempt: bool,
    copy: bool,
    map: bool,
    /// Kinds with a value. Without one a 0 would prove nothing.
    has: Shown,
    loss: Lost,
    /// What is known to be too low, and why. Without a reason: the sample.
    low: Vec<(&'static str, Option<String>)>,
}
struct Shown {
    attempts: bool,
    outbound: bool,
    inbound: bool,
    copies: bool,
    maps: bool,
    failures: bool,
}
impl<'a> View<'a> {
    fn new(a: &'a Activity, c: &'a CaptureReader) -> Self {
        let ran = |status: &str, n: u64| n > 0 || status == "partial";
        let copy = ran(&c.session.cap_copy_actual.status, a.total.copies);
        let map = !a.only_other_maps()
            && ran(
                &c.session.cap_mapping_lifecycle.status,
                a.total.maps_ok + a.total.maps_failed,
            );
        let attempt = ran(&c.session.cap_attempt_trace.status, a.total.attempts);
        let dma = a.map_level() == Some(MappingLevel::DmaApi);
        let loss = a.detail.loss(&c.session, c.partial);
        let gaps = Gaps::of(&c.session, loss, a.dma_operations);
        // Only the kept mappings and copies are in the bins.
        let sampled = c.session.sample.is_some();
        let part = sampled && Copies::of(&c.session) == Copies::Kept;
        let low = [
            ("attempts", gaps.of_attempts().filter(|_| attempt)),
            ("copies", gaps.of_copies().filter(|_| copy)),
            ("maps", gaps.of_maps(dma).filter(|_| map)),
        ];
        let sum = &a.total;
        let copies = |n: u128| copy && (n > 0 || low[1].1.is_none() && !part);
        let has = Shown {
            attempts: attempt && (sum.attempts > 0 || low[0].1.is_none()),
            outbound: copies(sum.outbound),
            inbound: copies(sum.inbound),
            copies: copies(sum.copies.into()),
            maps: map && (sum.maps_ok > 0 || low[2].1.is_none() && !sampled),
            failures: map && (sum.maps_failed > 0 || gaps.of_failures(dma).is_none()),
        };
        Self {
            activity: a,
            capture: c,
            attempt,
            copy,
            map,
            has,
            loss,
            low: low
                .into_iter()
                .zip([false, part && copy, sampled && map && !dma])
                .filter(|((_, why), part)| why.is_some() || *part)
                .map(|(row, _)| row)
                .collect(),
        }
    }
    /// The detail status, as the report states it.
    fn detail(&self) -> &str {
        if self.capture.partial || self.activity.detail.count > 0 {
            "partial"
        } else {
            &self.capture.session.q_detail.status
        }
    }
    fn integrity(&self) -> &'static str {
        // The capture was drained, so its digest was checked.
        if self.capture.checkpoint_prefix {
            "checkpoint_prefix"
        } else {
            "verified"
        }
    }
    fn json_values(&self, b: &Bin) -> String {
        let number = |value: u128, ran: bool| {
            if ran {
                format!("\"{value}\"")
            } else {
                "null".into()
            }
        };
        format!(
            "\"attempts\":{},\"requested_bytes\":{},\"outbound_bytes\":{},\"inbound_bytes\":{},\"copy_events\":{},\"map_successes\":{},\"map_failures\":{},\"gap_markers\":\"{}\"",
            number(b.attempts.into(), self.has.attempts),
            number(b.requested, self.has.attempts),
            number(b.outbound, self.has.outbound),
            number(b.inbound, self.has.inbound),
            number(b.copies.into(), self.has.copies),
            number(b.maps_ok.into(), self.has.maps),
            number(b.maps_failed.into(), self.has.failures),
            b.gap_markers
        )
    }
    fn concentration_json(&self, family: Family) -> String {
        self.activity.concentration(family).map_or_else(||"null".to_string(),|b|
            format!("{{\"lower_ns\":\"{}\",\"upper_ns\":\"{}\",\"witness_from_ns\":\"{}\",\"witness_through_ns\":\"{}\",\"witness_weight\":\"{}\"}}",b.lower_ns,b.upper_ns,b.from_ns,b.through_ns,b.retained_weight))
    }
    fn json(
        &self,
        pool: Option<&PoolView>,
        sampling: Option<&context_sampling::Summary>,
    ) -> String {
        let a = self.activity;
        let s = &self.capture.session;
        let opt = |id: Option<usize>| id.map_or("null".into(), |x| format!("\"{}\"", x + 1));
        let loss = if self.loss.exact {
            format!("\"{}\"", self.loss.known)
        } else {
            "null".into()
        };
        let active = if self.attempt {
            let active = a.bins.iter().filter(|b| b.attempts > 0).count();
            format!("\"{active}\"")
        } else {
            "null".into()
        };
        let overlaps = a.detail_gap_overlap();
        let mut out = String::from("{");
        let window = (s.window_start_ns, s.window_end_ns);
        let head = json_head("memveil-activity", &s.recorded_at, &s.session_id, window);
        for (key, value) in head {
            write!(out, "\"{key}\":{value},").unwrap();
        }
        write!(
            out,
            "\"basis\":\"retained-events\",\"recorded_by\":{},\"synthetic\":{},\"integrity\":\"{}\",\"detail\":\"{}\",\"detail_loss\":{},\"terminal\":\"{}\",\"end_reason\":\"{}\",\"one_of\":{},\"at_least\":[{}],\"peak_attempt_bin\":{},\"peak_copy_bin\":{},\"active_attempt_bins\":{},\"unlocated_detail_gaps\":\"{}\",\"map_level\":{},\"shortest_90pct_retained_span\":{{\"attempts\":{},\"executed_copy_bytes\":{}}},\"totals\":{{{}}},\"bins\":[",
            escape_json(&s.recorded_by()),
            s.synthetic,
            self.integrity(),
            self.detail(),
            loss,
            s.q_terminal.status,
            s.end_reason,
            s.sample
                .map_or("null".to_string(), |sample| format!("\"{}\"", sample.one_of)),
            self.low
                .iter()
                .map(|(what, _)| format!("\"{what}\""))
                .collect::<Vec<_>>()
                .join(","),
            opt(a.peak(|b| u128::from(b.attempts))),
            opt(a.peak(|b| b.inbound + b.outbound)),
            active,
            a.unlocated_detail_gaps,
            match a.map_level() {
                Some(MappingLevel::Bounce) => "\"bounce\"",
                Some(MappingLevel::DmaApi) => "\"dma-api\"",
                None => "null",
            },
            self.concentration_json(Family::Attempts),
            self.concentration_json(Family::ExecutedCopy),
            self.json_values(&a.total)
        )
        .unwrap();
        for (i, b) in a.bins.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(
                out,
                "{{\"bin\":\"{}\",\"from_ns\":\"{}\",\"until_ns\":\"{}\",\"overlapping_detail_gaps\":\"{}\",{}}}",
                i + 1,
                a.edge(i),
                a.edge(i + 1),
                overlaps[i],
                self.json_values(b)
            )
            .unwrap();
        }
        out.push(']');
        if let Some(pool) = pool {
            pool_view::write_json(&mut out, pool, s.window_start_ns, self.copy);
        }
        if let Some(s) = sampling {
            s.json(&mut out);
        }
        out.push_str("}\n");
        out
    }
    fn text(
        &self,
        pool: Option<&PoolView>,
        sampling: Option<&context_sampling::Summary>,
    ) -> String {
        let a = self.activity;
        let s = &self.capture.session;
        let mut out = format!(
            "Recorded activity: {} equal time bins; {}{}; detail {}{}, terminal {}.\n",
            a.bins.len(),
            self.integrity(),
            if s.synthetic { ", synthetic" } else { "" },
            self.detail(),
            match self.loss.known {
                0 => String::new(),
                n => format!(" ({n} records known to be lost)"),
            },
            s.q_terminal.status
        );
        let line = recorded_line(&s.recorded_at, &s.recorded_by());
        writeln!(out, "{}", escape_text(&line)).unwrap();
        if let Some(end) = stopped_early(s) {
            writeln!(out, "End of the recording: {end}.").unwrap();
        }
        if let Some(sample) = &s.sample {
            let what = match Copies::of(s) {
                Copies::Kept => "mappings and copies",
                Copies::All | Copies::NotRecorded => "mappings",
            };
            writeln!(out, "{what}: 1 of {}", sample.one_of).unwrap();
        }
        for (what, why) in &self.low {
            if let Some(why) = why {
                writeln!(out, "The {what} are at least so many; {why}.").unwrap();
            }
        }
        if let Some(i) = a.peak(|b| u128::from(b.attempts)) {
            writeln!(
                out,
                "Peak retained attempts: bin {}/{}, {} of {} attempts, {} requested bytes.",
                i + 1,
                a.bins.len(),
                a.bins[i].attempts,
                a.total.attempts,
                a.bins[i].requested
            )
            .unwrap();
        }
        if let Some(i) = a.peak(|b| b.outbound + b.inbound) {
            writeln!(
                out,
                "Peak executed copy: bin {}/{}, {} of {} retained bytes ({} outbound, {} inbound).",
                i + 1,
                a.bins.len(),
                a.bins[i].outbound + a.bins[i].inbound,
                a.total.outbound + a.total.inbound,
                a.bins[i].outbound,
                a.bins[i].inbound
            )
            .unwrap();
        }
        for (family, label) in [
            (Family::Attempts, "attempts"),
            (Family::ExecutedCopy, "executed copy bytes"),
        ] {
            if let Some(span) = a.concentration(family) {
                writeln!(out,"Shortest span holding 90% of retained {label}: {}..{} ns; witness [{}..{}] ns from start contains {}.",span.lower_ns,span.upper_ns,span.from_ns,span.through_ns,span.retained_weight).unwrap();
            }
        }
        let overlaps = a.detail_gap_overlap();
        writeln!(
            out,
            "Unlocated detail-gap intervals: {}.",
            a.unlocated_detail_gaps
        )
        .unwrap();
        out.push_str("bin  [start,end) relative ns  attempts  requested B  out B  in B  maps ok/fail  gap marks  overlapping detail gaps\n");
        let value = |v: u128, ran: bool| if ran { v.to_string() } else { "-".into() };
        for (i, b) in a.bins.iter().enumerate() {
            writeln!(
                out,
                "{}  [{},{})  {}  {}  {}  {}  {}/{}  {}  {}",
                i + 1,
                a.edge(i),
                a.edge(i + 1),
                value(b.attempts.into(), self.has.attempts),
                value(b.requested, self.has.attempts),
                value(b.outbound, self.has.outbound),
                value(b.inbound, self.has.inbound),
                value(b.maps_ok.into(), self.has.maps),
                value(b.maps_failed.into(), self.has.failures),
                b.gap_markers,
                overlaps[i]
            )
            .unwrap();
        }
        let unmeasured = if a.only_other_maps() {
            "the source was not measured, or only DMA API mappings were recorded and no bounce allocations"
        } else {
            "the source was not measured"
        };
        let has = &self.has;
        let nothing_of = [
            (self.attempt && !has.attempts, "attempt"),
            (self.copy && !has.outbound, "outbound copy"),
            (self.copy && !has.inbound, "inbound copy"),
            (self.map && !has.maps, "successful map"),
            (self.map && !has.failures, "failed map"),
        ];
        let nothing_of: Vec<&str> = nothing_of
            .iter()
            .filter_map(|(yes, what)| yes.then_some(*what))
            .collect();
        let unmeasured = if !nothing_of.is_empty() {
            format!(
                "{unmeasured}; no {} is on record, but some calls or records can be missing",
                nothing_of.join(" and no ")
            )
        } else {
            unmeasured.to_string()
        };
        writeln!(out, "Counts are retained records, not hardware totals. A zero is no retained observation in this bin; - means {unmeasured}. Gap markers do not locate the events that were missed. Peak ties select the earliest bin.").unwrap();
        if a.map_level() == Some(MappingLevel::DmaApi) {
            out.push_str("Maps are DMA API mappings, not bounce allocations.\n");
        }
        if let Some(pool) = pool {
            pool_view::write_text(&mut out, pool, s.window_start_ns, self.copy);
        }
        if let Some(s) = sampling {
            s.text(&mut out);
        }
        out
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    dir: OsString,
    bins: usize,
    json: bool,
    partial: bool,
    pool_windows: bool,
}

fn parse(args: &[OsString]) -> Result<Options, Misuse> {
    let found = options::parse(&VERB, args)?;
    let bins = found.number("--bins", 1..=MAX_BINS as u64)?.unwrap_or(16) as usize;
    let json = found.text("--format")? == Some("json");
    if found.dir.is_empty() {
        return Err(misuse("missing capture directory"));
    }
    Ok(Options {
        dir: found.dir.to_owned(),
        bins,
        json,
        partial: found.has("--allow-partial"),
        pool_windows: found.has("--pool-windows"),
    })
}

fn run(options: &Options) -> Result<(i64, String), Refusal> {
    let mut pool_windows = options.pool_windows.then(PoolWindows::default);
    let mut c = read_capture_os(&options.dir, options.partial, default_limits()).map_err(unread)?;
    let mut a = Activity::new(
        c.session.window_start_ns,
        c.session.window_end_ns,
        options.bins,
    )
    .ok_or("activity needs a nonempty recorded window")?;
    a.level = MappingLevel::recorded(&c.session);
    let mut sampling = context_sampling::Sampling::new(&c.session.exposure.sources);
    while c.has_more().map_err(unread)? {
        let event = c.next_event().map_err(unread)?;
        a.observe(&event);
        if let Some(s) = &mut sampling {
            s.observe(&event);
        }
        if let Some(windows) = &mut pool_windows {
            windows.observe(&event);
        }
    }
    let sampling = sampling.map(|s| s.finish(&a));
    let v = View::new(&a, &c);
    let code = if c.partial
        || c.checkpoint_prefix
        || !(v.attempt || v.copy || v.map || sampling.as_ref().is_some_and(|s| s.has_points()))
    {
        4
    } else {
        0
    };
    let pool = pool_windows.map(|windows| windows.finish(c.session.window_end_ns));
    Ok((
        code,
        if options.json {
            v.json(pool.as_ref(), sampling.as_ref())
        } else {
            v.text(pool.as_ref(), sampling.as_ref())
        },
    ))
}

pub(crate) fn run_activity(args: &[OsString]) -> i64 {
    let options = match options::read(&VERB, args, parse) {
        Ok(options) => options,
        Err(code) => return code,
    };
    match run(&options) {
        Ok((code, text)) => {
            if write_stdout(&text).is_ok() {
                code
            } else {
                stdout_failed("activity")
            }
        }
        Err(why) => refuse("activity", why, EXIT_INVALID),
    }
}
