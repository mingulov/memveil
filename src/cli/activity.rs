// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline workload phase view. Outputs only after the native reader reaches
//! checked EOF; a half-read or corrupt sealed capture cannot print early peaks.
use crate::analysis::activity::{Activity, Bin, Family, MAX_BINS};
use crate::analysis::gaps::{Gaps, stopped_early};
use crate::analysis::mappings::MappingLevel;
use crate::analysis::pool_windows::{PoolWindows, WindowReport};
use crate::capture::reader::{CaptureReader, default_limits, read_capture_os};
use crate::cli::report::{EXIT_INTERNAL, EXIT_INVALID, write_stderr};
use crate::model::report::known_detail_loss;
use crate::platform::stdout::write_stdout;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;

mod context_sampling;
mod pool_view;

type PoolView = Result<WindowReport, &'static str>;

pub fn usage() -> String {
    "usage: memveil activity CAPTURE [--bins 1..128] [--format text|json] [--allow-partial] [--pool-windows]\n\nLocate concentration of retained bounce requests, executed directional copies and mapping results over the recorded window. Ordinary exposure-context captures also show retained control readings and their spacing. Default: 16 equal time bins, no live collection or privileges. Empty bins are not proof of idle hardware; unavailable sources stay unmeasured. --pool-windows adds retained copy records bracketed by actual SWIOTLB samples, without attributing them to the sampled pool.\n".into()
}

struct View<'a> {
    activity: &'a Activity,
    capture: &'a CaptureReader,
    attempt: bool,
    copy: bool,
    map: bool,
    /// False where a 0 for failed maps would prove nothing.
    failures: bool,
    /// What is known to be too low, and why.
    low: Vec<(&'static str, String)>,
}
impl<'a> View<'a> {
    fn new(a: &'a Activity, c: &'a CaptureReader) -> Self {
        let ran = |status: &str, n: u64| n > 0 || matches!(status, "verified" | "partial");
        let copy = ran(&c.session.cap_copy_bytes.status, a.total.copies);
        let map = !a.only_other_maps()
            && ran(
                &c.session.cap_mapping_lifecycle.status,
                a.total.maps_ok + a.total.maps_failed,
            );
        let attempt = ran(&c.session.cap_bounce_attempts.status, a.total.attempts);
        let dma = a.map_level() == Some(MappingLevel::DmaApi);
        let gaps = Gaps::of(
            &c.session,
            known_detail_loss(&c.session),
            a.dma_operations,
            true,
        );
        let low = [
            ("attempts", gaps.of_attempts().filter(|_| attempt)),
            ("copies", gaps.of_copies().filter(|_| copy)),
            ("maps", gaps.of_maps(dma).filter(|_| map)),
        ];
        Self {
            activity: a,
            capture: c,
            attempt,
            copy,
            map,
            failures: map && (a.total.maps_failed > 0 || gaps.of_failures(dma).is_none()),
            low: low
                .into_iter()
                .filter_map(|(what, why)| Some((what, why?)))
                .collect(),
        }
    }
    fn integrity(&self) -> &'static str {
        // The capture was drained, so its digest was checked.
        if self.capture.checkpoint_prefix {
            "verified-prefix"
        } else {
            "verified"
        }
    }
    fn json_values(&self, b: &Bin) -> String {
        let bytes = |value: u128, ran: bool| {
            if ran {
                format!("\"{value}\"")
            } else {
                "null".into()
            }
        };
        let count = |value: u64, ran: bool| {
            if ran {
                value.to_string()
            } else {
                "null".into()
            }
        };
        format!(
            "\"attempts\":{},\"requested_bytes\":{},\"outbound_bytes\":{},\"inbound_bytes\":{},\"copy_events\":{},\"map_successes\":{},\"map_failures\":{},\"gap_markers\":{}",
            count(b.attempts, self.attempt),
            bytes(b.requested, self.attempt),
            bytes(b.outbound, self.copy),
            bytes(b.inbound, self.copy),
            count(b.copies, self.copy),
            count(b.maps_ok, self.map),
            count(b.maps_failed, self.failures),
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
        let opt = |id: Option<usize>| id.map_or("null".into(), |x| (x + 1).to_string());
        let d = &s.q_detail;
        let loss = if d.has_loss_count {
            d.loss_count.to_string()
        } else {
            "null".into()
        };
        let active = if self.attempt {
            a.bins.iter().filter(|b| b.attempts > 0).count().to_string()
        } else {
            "null".into()
        };
        let overlaps = a.detail_gap_overlap();
        let mut out = format!(
            "{{\"format\":\"activity-v1\",\"basis\":\"retained-events\",\"synthetic\":{},\"integrity\":\"{}\",\"commitment_verified\":{},\"finalized\":{},\"detail\":\"{}\",\"detail_loss\":{},\"terminal\":\"{}\",\"end_reason\":{},\"at_least\":[{}],\"peak_attempt_bin\":{},\"peak_copy_bin\":{},\"active_attempt_bins\":{},\"unlocated_detail_gaps\":{},\"map_level\":{},\"shortest_90pct_retained_span\":{{\"attempts\":{},\"executed_copy_bytes\":{}}},\"totals\":{{{}}},\"bins\":[",
            s.synthetic,
            self.integrity(),
            self.capture.commitment_verified,
            s.finalized,
            d.status,
            loss,
            s.q_terminal.status,
            if s.has_end_reason {
                format!("\"{}\"", s.end_reason)
            } else {
                "null".into()
            },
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
        );
        for (i, b) in a.bins.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(
                out,
                "{{\"bin\":{},\"from_ns\":\"{}\",\"until_ns\":\"{}\",\"overlapping_detail_gaps\":{},{}}}",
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
            s.q_detail.status,
            match known_detail_loss(s) {
                0 => String::new(),
                n => format!(" ({n} records known to be lost)"),
            },
            s.q_terminal.status
        );
        if let Some(end) = stopped_early(s) {
            writeln!(out, "End of the recording: {end}.").unwrap();
        }
        for (what, why) in &self.low {
            writeln!(out, "The {what} are at least so many; {why}.").unwrap();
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
                value(b.attempts.into(), self.attempt),
                value(b.requested, self.attempt),
                value(b.outbound, self.copy),
                value(b.inbound, self.copy),
                value(b.maps_ok.into(), self.map),
                value(b.maps_failed.into(), self.failures),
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
        let unmeasured = if self.map && !self.failures {
            format!("{unmeasured}; no failed map is on record, but some calls are missing")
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

fn run(args: &[OsString]) -> Result<(i64, String), String> {
    let mut path: Option<&OsStr> = None;
    let mut bins = 16usize;
    let mut json = false;
    let mut partial = false;
    let mut pool_windows = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--bins") => {
                let v = it
                    .next()
                    .and_then(|v| v.to_str())
                    .ok_or("--bins requires a number")?;
                bins = v.parse().map_err(|_| "invalid bin count")?;
                if !(1..=MAX_BINS).contains(&bins) {
                    return Err("--bins must be in 1..128".into());
                }
            }
            Some("--format") => {
                json = match it.next().and_then(|v| v.to_str()) {
                    Some("text") => false,
                    Some("json") => true,
                    _ => return Err("--format must be text or json".into()),
                }
            }
            Some("--allow-partial") => partial = true,
            Some("--pool-windows") => pool_windows = Some(PoolWindows::default()),
            Some(s) if s.starts_with('-') => return Err("unknown activity option".into()),
            _ if path.is_none() => path = Some(arg),
            _ => return Err("expected one capture directory".into()),
        }
    }
    let mut c = read_capture_os(
        path.ok_or("expected a capture directory")?,
        partial,
        default_limits(),
    )
    .map_err(|e| e.message)?;
    let mut a = Activity::new(c.session.window_start_ns, c.session.window_end_ns, bins)
        .ok_or("activity needs a nonempty recorded window")?;
    a.level = MappingLevel::recorded(&c.session);
    let mut sampling = context_sampling::Sampling::new(&c.session.exposure.sources);
    while c.has_more().map_err(|e| e.message)? {
        let event = c.next_event().map_err(|e| e.message)?;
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
        if json {
            v.json(pool.as_ref(), sampling.as_ref())
        } else {
            v.text(pool.as_ref(), sampling.as_ref())
        },
    ))
}

pub fn run_os(args: &[OsString]) -> i64 {
    let result = if args.iter().any(|a| a == "--help" || a == "-h") {
        Ok((0, usage()))
    } else {
        run(args)
    };
    match result {
        Ok((code, text)) => {
            if write_stdout(&text).is_ok() {
                code
            } else {
                EXIT_INTERNAL
            }
        }
        Err(e) => {
            if write_stderr(&format!("memveil activity: {e}\n")).is_ok() {
                EXIT_INVALID
            } else {
                EXIT_INTERNAL
            }
        }
    }
}
