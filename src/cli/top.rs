// SPDX-License-Identifier: GPL-3.0-or-later
//! Top: periodic summaries over a capture directory or live.
//!
//! Top replays the capture's events through the shared composed analyzer
//! and prints one short headline block per refresh: at each interval
//! boundary of capture time plus a final full-window report. The final
//! block renders the same rows and findings as `report` with the same
//! policy, so replay-prefix equivalence holds by construction; pass
//! --full for the full report at every refresh instead of headlines.
//!
//! With --output, top observes the live system instead: the collector
//! retains the capture while a tee writer folds the same bytes into the
//! shared analyzer and prints event-time refreshes under a provisional
//! session (producer loss explicitly unknown until finalize). The final
//! block replays the retained capture, so the final live answer equals a
//! replay of that capture by construction.
//!
//! Refresh membership follows consumption order, not timestamp order: a
//! refresh at horizon H covers the events consumed so far, and a
//! disordered event with a timestamp below an already-printed horizon may
//! still appear in a later refresh. Printed refreshes are never revised, so
//! a horizon may exclude an event whose timestamp precedes it.
//!
//! The device option is a display filter over per-device rows (exact
//! device id or catalog name); analysis always covers the whole capture.
//! Every block names the active filter, and a filter matching no device
//! rows warns once on stderr. Summaries are line-oriented plain text with
//! escaped fields, safe for non-TTY pipes. Between refreshes top waits the
//! interval in wall time, polling for stops first and every 100 ms; a
//! pending SIGINT/SIGTERM finishes the remaining stream quietly, prints
//! the final summary, and exits with the final report's code.

use std::cell::RefCell;

use crate::ENGINE_VERSION;
use crate::analysis::diagnostics::diagnose_report;
use crate::analysis::engine::Analyzer;
use crate::analysis::journal_conversions::{JournalAnalyzer, apply_journal_checkpoint};
use crate::capture::reader::{
    CaptureReader, DEFAULT_MAX_EVENTS_BYTES, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_SESSION_BYTES,
    ReaderLimits, read_capture, read_capture_os, read_remedy,
};
use crate::capture::run::{
    RecordOptions, collection_selection, parse_requested_caps, repair_warning_for,
    run_collector_with,
};
use crate::capture::tee::{LiveAnalyzer, RefreshSink, TeeWriter};
use crate::cli::doctor::resolve_profiles_dir;
use crate::cli::durations::parse_duration_ns_with_millis;
use crate::cli::record::parse_record_args;
use crate::cli::report::{
    CliError, EXIT_ERROR, EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, EXIT_REFUSAL, MAX_RENDERED_BYTES,
    PROFILES_LOAD_PREFIX, analysis_error_text, check_rendered_size, exit_for_report,
    expand_flag_eq, expand_flag_eq_os, parse_limit, parse_limit_bytes, profiles_refused,
    refusal_stderr_lines, sanitize_diagnostic, write_capture_location, write_stderr,
    write_stderr_trusted,
};
use crate::model::event::Event;
use crate::model::exposure::CAP_MAPPING_LIFECYCLE;
use crate::model::report::{Report, apply_checkpoint, apply_commitment, apply_integrity};
use crate::model::session::Session;
use crate::model::validate::format_u64;
use crate::platform::clock::MonoClock;
use crate::platform::signal::{LiveSignalSource, SignalOut};
use crate::platform::stdout::write_stdout;
use crate::render::filter::device_filter_resolves;
use crate::render::render::render;
use crate::render::text::{render_compact, render_journal_compact, render_journal_text};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

mod compare_at;

/// Wall sleep between refreshes, default 1s.
pub const DEFAULT_INTERVAL_NS: u64 = 1_000_000_000;

/// Capture-relative half-open window for displayed replay refreshes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RefreshRange {
    start_ns: u64,
    end_ns: u64,
}

/// Parsed top arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopOptions {
    /// Wall sleep between refreshes in nanoseconds.
    pub interval_ns: u64,
    refresh_range: Option<RefreshRange>,
    compare_at_ns: Vec<u64>,
    no_wait: bool,
    /// True when --device was passed.
    pub has_device: bool,
    /// Display filter over per-device rows.
    pub device: String,
    /// Recover a verified checkpoint prefix.
    pub allow_partial: bool,
    /// Exit 4 unless the final verdict is complete.
    pub strict: bool,
    /// Print the full report per refresh instead of the headlines.
    pub full: bool,
    /// True when --long-lived-after was passed.
    pub has_long_lived_after: bool,
    /// Informational long-lived finding threshold in nanoseconds.
    pub long_lived_after_ns: u64,
    /// Replay capture directory.
    pub dir: String,
    /// Per-record byte cap.
    pub max_line_bytes: usize,
    /// Session-file byte cap.
    pub max_session_bytes: usize,
    /// Total work byte cap.
    pub max_events_bytes: usize,
    /// True when live --output was passed.
    pub has_output: bool,
    /// Live collection options.
    pub live: RecordOptions,
}

impl Default for TopOptions {
    fn default() -> Self {
        Self {
            interval_ns: DEFAULT_INTERVAL_NS,
            refresh_range: None,
            compare_at_ns: Vec::new(),
            no_wait: false,
            has_device: false,
            device: String::new(),
            allow_partial: false,
            strict: false,
            full: false,
            has_long_lived_after: false,
            long_lived_after_ns: 0,
            dir: String::new(),
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_session_bytes: DEFAULT_MAX_SESSION_BYTES,
            max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
            has_output: false,
            live: RecordOptions::default(),
        }
    }
}

impl TopOptions {
    fn validate_replay_controls(
        &self,
        replay_milliseconds: bool,
        interval_given: bool,
    ) -> Result<(), CliError> {
        if !self.compare_at_ns.is_empty() {
            if self.has_output {
                return Err(CliError {
                    message: "--compare-at requires offline replay DIR, not --output".into(),
                });
            }
            if interval_given
                || self.refresh_range.is_some()
                || self.has_device
                || self.has_long_lived_after
                || self.full
                || self.strict
            {
                return Err(CliError {
                    message: "--compare-at is a single capture-wide comparison; omit replay cadence, display and verdict options".into(),
                });
            }
        }
        if self.has_output && (replay_milliseconds || self.refresh_range.is_some() || self.no_wait)
        {
            return Err(CliError {
                message: "--no-wait, --refresh-range and millisecond durations require replay DIR"
                    .to_string(),
            });
        }
        Ok(())
    }

    fn add_compare_at(&mut self, ns: u64) -> Result<(), CliError> {
        match self.compare_at_ns.binary_search(&ns) {
            Ok(_) => Err(CliError {
                message: "duplicate --compare-at cut".into(),
            }),
            Err(_) if self.compare_at_ns.len() == compare_at::MAX_CUTS => Err(CliError {
                message: format!(
                    "--compare-at accepts at most {} distinct cuts",
                    compare_at::MAX_CUTS
                ),
            }),
            Err(index) => {
                self.compare_at_ns.insert(index, ns);
                Ok(())
            }
        }
    }

    fn replay_wait_ms(&self) -> i64 {
        if self.no_wait {
            0
        } else {
            (self.interval_ns / 1_000_000) as i64
        }
    }

    fn millisecond_refreshes(&self) -> bool {
        !self.interval_ns.is_multiple_of(1_000_000_000)
    }
}

/// Usage text for the top verb.
pub fn top_usage() -> String {
    concat!(
        "usage: memveil top [--interval DURATION] [--device NAME]\n",
        "       [--refresh-range START:END] [--no-wait]\n",
        "       [--strict] [--full] [--long-lived-after DURATION]\n",
        "       [--allow-partial] [--max-line-bytes N]\n",
        "       [--max-session-bytes N] [--max-events-bytes N] DIR\n",
        "   or: memveil top DIR --compare-at DURATION [--allow-partial]\n",
        "   or: memveil top --output DIR [--object PATH]\n",
        "       [--duration SEC] [--max-events-bytes N]\n",
        "       [--profile ID|PATH]\n",
        "       [--profiles-dir DIR] [--capability IDS]\n",
        "       [--lc-object PATH] [--cp-object PATH]\n",
        "       [--journal-object PATH] [--journal-callers]\n",
        "       [--journal-profile ID|PATH]\n",
        "       [--host-object PATH] [--host-profile ID|PATH]\n",
        "       [--interval DURATION] [--device NAME]\n",
        "       [--strict] [--full] [--long-lived-after DURATION]\n",
        "\n",
        "Only mapping-lifecycle and copy-actual imply attempt-trace.\n",
        "Journal-only uses no attempts. The journal rejects --device.\n",
        "Live top and replay show the journal only on its own; record it\n",
        "with other capabilities and read it with memveil report.\n",
        "Journal callers are off by default; provisional profiles refuse.\n",
        "--profile takes a shipped id, else a file. Name a file with a\n",
        "path: ./my-host.json.\n",
        "\n",
        "Replay the capture in DIR: the common case is memveil top DIR,\n",
        "printing one short headline block per interval of capture time\n",
        "plus a final full-window report. Each refresh prints the six-line\n",
        "verdict-plus-headlines block; only the final block\n",
        "prints the full report.\n",
        "With --output, observe the live system instead, retaining\n",
        "the capture in DIR while printing the same summaries.\n",
        "--duration counts from the ready line, printed once every\n",
        "selected source listens. The recorded window can start before\n",
        "that line, so it can be longer by the time the start takes.\n",
        "Replay refreshes show the file prefix seen so far, not every\n",
        "record before the displayed timestamp. Later rows can have earlier\n",
        "timestamps; they never revise an already printed refresh.\n",
        "Diagnostics go to stderr.\n",
        "\n",
        "  --interval DURATION\n",
        "                    refresh cadence and wall wait, default 1s;\n",
        "                    replay also accepts millisecond units (ms).\n",
        "  --refresh-range START:END\n",
        "                    replay only: display interim refreshes in\n",
        "                    the half-open capture-relative range;\n",
        "                    offsets accept s, m, h, ms, and start may\n",
        "                    be zero. Every event still contributes to\n",
        "                    prefix state and the full final report.\n",
        "  --no-wait         replay only: skip the wall wait between refreshes.\n",
        "  --compare-at DURATION\n",
        "                    offline only: compare file-prefix and timestamp\n",
        "                    totals strictly before each capture-relative cut.\n",
        "                    The cut may be zero; accepts s, m, h, or ms.\n",
        "                    Repeat for up to 16 distinct cuts (ascending order).\n",
        "                    No animation or device filtering.\n",
        "  --device NAME     show only this device's per-device rows\n",
        "                    (exact device id or catalog name);\n",
        "                    analysis still covers the whole capture.\n",
        "                    Blocks name the active filter; a filter\n",
        "                    matching no device warns once.\n",
        "                    Refresh headlines stay global; the\n",
        "                    final block honors the filter.\n",
        "  --long-lived-after DURATION\n",
        "                    enable the informational long-lived\n",
        "                    finding past this open age. Replay also\n",
        "                    shows mapping lifetime count bounds and\n",
        "                    accepts milliseconds (ms).\n",
        "  --strict          exit 4 unless the final verdict is\n",
        "                    complete (live mode also runs the\n",
        "                    collection strictly).\n",
        "  --full            print the full report per refresh\n",
        "                    instead of the short headlines block.\n",
        "\n",
        "artifact overrides (rarely needed):\n",
        "Live collection resolves absent --object,\n",
        "--lc-object, and --cp-object paths as memveil record\n",
        "does: embedded objects unless\n",
        "explicit paths name files.\n",
        "\n",
        "Example:\n",
        "  memveil top --interval 1s /tmp/cap1\n",
        "  memveil top --no-wait --interval 100ms --refresh-range 2s:3s /tmp/cap1\n",
        "  sudo memveil top --output /tmp/cap2 --duration 10\n",
        "\n",
        "DURATION is a decimal count with optional unit s, m, or h\n",
        "(bare digits mean seconds); zero and overflow are refused.\n",
        "\n",
        "Exit 0 for printed summaries (completeness rides in the\n",
        "verdict field), 4 under --strict unless the verdict is\n",
        "complete, 2 for invalid input or usage. Live mode\n",
        "adds 3 for unavailable collection and 1 for errors.\n",
        "\n",
        support_line!(),
        "\n",
        "MemVeil performs no attestation and cannot observe host reads.\n",
        "SWIOTLB attempts and executed copies are separate measurements.\n",
        "Unmapping does not imply erasure. Exit 0 can include partial\n",
        "evidence. Read `verdict:` or use `--strict`. Metadata includes boot and\n",
        "kernel fingerprints. See\n",
        "https://github.com/mingulov/memveil/blob/main/docs/support.md\n",
    )
    .to_string()
}

/// Incremental interval horizons strictly inside (start, end).
///
/// A long window at a small interval names far more horizons than
/// memory could hold as a list, so the cursor yields them one at a
/// time with constant state: peek with has_due, take with pop. The
/// sequence matches materializing every start+k*interval below end,
/// stopping before u64 overflow.
pub struct BoundaryCursor {
    next: u64,
    end: u64,
    interval: u64,
    done: bool,
    visible: Option<(u64, u64)>,
}

impl BoundaryCursor {
    /// Horizons strictly inside (start, end) at interval cadence.
    pub fn new(start_ns: u64, end_ns: u64, interval_ns: u64) -> Self {
        let mut cur = Self {
            next: 0,
            end: end_ns,
            interval: interval_ns,
            done: true,
            visible: None,
        };
        if interval_ns == 0 || end_ns <= start_ns {
            return cur;
        }
        let b = start_ns.wrapping_add(interval_ns);
        if b < start_ns {
            return cur;
        }
        if b >= end_ns {
            return cur;
        }
        cur.next = b;
        cur.done = false;
        cur
    }

    /// Keep the capture cadence; select which replay refreshes print.
    fn for_replay(start_ns: u64, end_ns: u64, opts: &TopOptions) -> Self {
        let mut cur = Self::new(start_ns, end_ns, opts.interval_ns);
        cur.visible = opts.refresh_range.map(|range| {
            (
                start_ns.saturating_add(range.start_ns),
                start_ns.saturating_add(range.end_ns),
            )
        });
        cur
    }

    /// First due horizon and whether it is visible. Coalesce successive
    /// hidden boundaries crossed by this same (not yet consumed) event:
    /// the first preserves idempotent analyzer latches on this prefix;
    /// further hidden boundaries with the same prefix need no work.
    fn take_replay(&mut self, ts: u64) -> Option<(u64, bool)> {
        if !self.has_due(ts) {
            return None;
        }
        let horizon = self.next;
        if let Some((from, until)) = self.visible {
            let hidden_through = if horizon < from {
                Some(ts.min(from - 1))
            } else if horizon >= until {
                Some(ts)
            } else {
                None
            };
            if let Some(through) = hidden_through {
                let last = through.min(self.end - 1);
                self.next += ((last - horizon) / self.interval) * self.interval;
                self.pop();
                return Some((horizon, false));
            }
        }
        Some((self.pop(), true))
    }

    /// True when the next horizon is due at ts.
    pub fn has_due(&self, ts: u64) -> bool {
        !self.done && ts >= self.next
    }

    /// Take the next horizon and advance; call only when due.
    pub fn pop(&mut self) -> u64 {
        let h = self.next;
        if h > u64::MAX - self.interval {
            self.done = true;
        } else {
            let b = h + self.interval;
            if b >= self.end {
                self.done = true;
            } else {
                self.next = b;
            }
        }
        h
    }
}

fn is_option(text: &str) -> bool {
    text.as_bytes().first() == Some(&0x2d)
}

/// True for record-flow flags, parsed by the shared parser.
fn is_live_flag(tok: &str) -> bool {
    matches!(
        tok,
        "--output"
            | "--object"
            | "--profile"
            | "--profiles-dir"
            | "--capability"
            | "--lc-object"
            | "--cp-object"
            | "--journal-object"
            | "--journal-profile"
            | "--host-object"
            | "--host-profile"
            | "--duration"
            | "--max-events-bytes"
    )
}

/// Value-taking top flags: the `--flag=value` set.
///
/// Own options plus the live-flow flags forwarded to the
/// record parser, so both spellings share every error path
/// (including the capability ID list).
const TOP_VALUE_FLAGS: &[&str] = &[
    "--interval",
    "--refresh-range",
    "--compare-at",
    "--device",
    "--long-lived-after",
    "--max-line-bytes",
    "--max-session-bytes",
    "--max-events-bytes",
    "--output",
    "--object",
    "--profile",
    "--profiles-dir",
    "--capability",
    "--lc-object",
    "--cp-object",
    "--journal-object",
    "--journal-profile",
    "--host-object",
    "--host-profile",
    "--duration",
];

/// Byte-wise [`TOP_VALUE_FLAGS`] for the raw parser.
const TOP_VALUE_FLAGS_OS: &[&[u8]] = &[
    b"--interval",
    b"--refresh-range",
    b"--compare-at",
    b"--device",
    b"--long-lived-after",
    b"--max-line-bytes",
    b"--max-session-bytes",
    b"--max-events-bytes",
    b"--output",
    b"--object",
    b"--profile",
    b"--profiles-dir",
    b"--capability",
    b"--lc-object",
    b"--cp-object",
    b"--journal-object",
    b"--journal-profile",
    b"--host-object",
    b"--host-profile",
    b"--duration",
];

fn parse_duration_opt(text: &str, what: &str) -> Result<u64, CliError> {
    match parse_duration_ns_with_millis(text) {
        Ok(ns) => Ok(ns),
        Err(e) => Err(CliError {
            message: format!("{what} {e}"),
        }),
    }
}

fn parse_replay_duration_opt(text: &str, what: &str, allow_zero: bool) -> Result<u64, CliError> {
    if allow_zero && matches!(text, "0" | "0s" | "0m" | "0h" | "0ms") {
        return Ok(0);
    }
    parse_duration_opt(text, what)
}

fn parse_refresh_range(text: &str) -> Result<RefreshRange, CliError> {
    let (from, until) = text.split_once(':').ok_or_else(|| CliError {
        message: "--refresh-range needs START:END".to_string(),
    })?;
    let start_ns = parse_replay_duration_opt(from, "--refresh-range start", true)?;
    let end_ns = parse_replay_duration_opt(until, "--refresh-range end", true)?;
    if start_ns >= end_ns {
        return Err(CliError {
            message: "--refresh-range end must be after start".to_string(),
        });
    }
    Ok(RefreshRange { start_ns, end_ns })
}

/// Parse top arguments without the leading verb.
pub fn parse_top_args(args: &[String]) -> Result<TopOptions, CliError> {
    let expanded = expand_flag_eq(args, TOP_VALUE_FLAGS);
    let args = &expanded;
    let mut opts = TopOptions::default();
    let mut live_args: Vec<String> = Vec::new();
    let mut stashed_max_events = String::new();
    let mut has_stash = false;
    let mut replay_milliseconds = false;
    let mut interval_given = false;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--interval" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--interval needs a value".to_string(),
                });
            }
            let text = &args[i + 1];
            opts.interval_ns = parse_replay_duration_opt(text, "--interval", false)?;
            replay_milliseconds |= text.ends_with("ms");
            interval_given = true;
            i += 2;
        } else if tok == "--refresh-range" {
            let text = args.get(i + 1).ok_or_else(|| CliError {
                message: "--refresh-range needs START:END".to_string(),
            })?;
            opts.refresh_range = Some(parse_refresh_range(text)?);
            i += 2;
        } else if tok == "--compare-at" {
            let text = args.get(i + 1).ok_or_else(|| CliError {
                message: "--compare-at needs a duration".into(),
            })?;
            opts.add_compare_at(parse_replay_duration_opt(text, "--compare-at", true)?)?;
            i += 2;
        } else if tok == "--no-wait" {
            opts.no_wait = true;
            i += 1;
        } else if tok == "--device" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(CliError {
                    message: "--device needs a value".to_string(),
                });
            }
            opts.has_device = true;
            opts.device = args[i + 1].clone();
            i += 2;
        } else if tok == "--long-lived-after" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--long-lived-after needs a value".to_string(),
                });
            }
            opts.has_long_lived_after = true;
            opts.long_lived_after_ns = parse_duration_opt(&args[i + 1], "--long-lived-after")?;
            replay_milliseconds |= args[i + 1].ends_with("ms");
            i += 2;
        } else if tok == "--max-line-bytes" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--max-line-bytes needs a value".to_string(),
                });
            }
            opts.max_line_bytes = parse_limit(&args[i + 1], "--max-line-bytes", 65536)?;
            i += 2;
        } else if tok == "--max-session-bytes" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--max-session-bytes needs a value".to_string(),
                });
            }
            opts.max_session_bytes = parse_limit(&args[i + 1], "--max-session-bytes", 16777216)?;
            i += 2;
        } else if tok == "--max-events-bytes" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--max-events-bytes needs a value".to_string(),
                });
            }
            stashed_max_events = args[i + 1].clone();
            has_stash = true;
            i += 2;
        } else if tok == "--allow-partial" {
            opts.allow_partial = true;
            i += 1;
        } else if tok == "--strict" {
            opts.strict = true;
            i += 1;
        } else if tok == "--full" {
            opts.full = true;
            i += 1;
        } else if tok == "--journal-callers" {
            live_args.push(tok.to_string());
            i += 1;
        } else if is_live_flag(tok) {
            if tok == "--output" {
                opts.has_output = true;
            }
            live_args.push(tok.to_string());
            if i + 1 < args.len() {
                live_args.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
        } else if is_option(tok) {
            return Err(CliError {
                message: format!("unknown option: {tok}"),
            });
        } else {
            if !opts.dir.is_empty() {
                return Err(CliError {
                    message: "too many arguments".to_string(),
                });
            }
            opts.dir = tok.to_string();
            i += 1;
        }
    }
    if opts.allow_partial && opts.has_output {
        return Err(CliError {
            message: "--allow-partial requires replay DIR".to_string(),
        });
    }
    if !opts.dir.is_empty() && opts.has_output {
        return Err(CliError {
            message: "cannot combine replay DIR with live --output".to_string(),
        });
    }
    if opts.dir.is_empty() && !opts.has_output {
        return Err(CliError {
            message: "missing capture directory".to_string(),
        });
    }
    if !opts.has_output && !live_args.is_empty() {
        return Err(CliError {
            message: "live options need --output DIR".to_string(),
        });
    }
    opts.validate_replay_controls(replay_milliseconds, interval_given)?;
    if opts.has_output {
        if has_stash {
            live_args.push("--max-events-bytes".to_string());
            live_args.push(stashed_max_events);
        }
        opts.live = parse_record_args(&live_args)?;
        opts.live.strict = opts.strict;
        // Top owns --device itself (render-side), so the live
        // selection re-validates with top's filter: a journal
        // selection rejects device filtering here too. The
        // live parser already accepted its own words, so only the
        // top-owned device combination can fail this check.
        let selection = collection_selection(
            &opts.live.capabilities,
            opts.live.journal_callers,
            opts.has_device,
            !opts.live.journal_object.is_empty(),
            opts.live.has_host_profile || !opts.live.host_object.is_empty(),
        )
        .map_err(|e| CliError {
            message: e.to_string(),
        })?;
        // Refuse before recording: the final block would fail after.
        if selection.journal && opts.live.capabilities != "conversion-journal" {
            return Err(CliError {
                message: "live top shows the conversion journal only on its own; \
                          with other capabilities use record, then report"
                    .to_string(),
            });
        }
    } else if has_stash {
        opts.max_events_bytes = parse_limit(&stashed_max_events, "--max-events-bytes", 4294967296)?;
    }
    Ok(opts)
}

/// Byte-wise [`parse_top_args`] result: decoded replay options plus raw words.
struct TopArgsOs {
    /// Decoded flags, filters, durations, and limits.
    opts: TopOptions,
    /// Replay directory positional in raw bytes.
    dir_os: OsString,
    /// Raw `--device` value; None when `--device` was absent.
    device_os: Option<OsString>,
}

/// Byte-wise [`parse_top_args`] outcome: a replay run, or live mode.
enum TopOsArgs {
    /// Replay the raw directory with the decoded options.
    Replay(Box<TopArgsOs>),
    /// Live collection: keeps text words, so the caller refuses usage.
    Live,
}

/// Raw top parse failure: a printable usage error, or silence.
///
/// `Silent` mirrors Mojo's escape-time raise: the diagnostic
/// would embed non-UTF-8 bytes, so the run exits 1 printing
/// nothing instead of lossy-decoding a misleading value.
#[derive(Debug)]
enum TopOsFail {
    /// Emit through `top_failed` (exit 2).
    Message(CliError),
    /// Exit 1 with no output.
    Silent,
}

/// True for record-flow flags, compared as bytes.
fn is_live_flag_os(tok: &[u8]) -> bool {
    matches!(
        tok,
        b"--output"
            | b"--object"
            | b"--profile"
            | b"--profiles-dir"
            | b"--capability"
            | b"--lc-object"
            | b"--cp-object"
            | b"--journal-object"
            | b"--journal-profile"
            | b"--host-object"
            | b"--host-profile"
            | b"--duration"
            | b"--max-events-bytes"
    )
}

/// Byte-wise [`parse_top_args`] over raw argv words.
///
/// Flags compare as bytes, values that never echo (`--max-*`)
/// parse as bytes, and values the diagnostics would echo
/// (`--interval`, `--long-lived-after`, unknown options)
/// silence the run when they cannot decode. The `--device`
/// value keeps its raw bytes: a non-UTF-8 filter parses and
/// fails at the first block, exactly like Mojo. Error checks
/// run in [`parse_top_args`] order, so precedence matches;
/// only a live run (which would collect through text words)
/// returns [`TopOsArgs::Live`] instead of replaying.
fn parse_top_args_os(args: &[OsString]) -> Result<TopOsArgs, TopOsFail> {
    let expanded = expand_flag_eq_os(args, TOP_VALUE_FLAGS_OS);
    let args = &expanded;
    let mut opts = TopOptions::default();
    let mut dir_os = OsString::new();
    let mut device_os: Option<OsString> = None;
    let mut has_live_args = false;
    let mut stashed_max_events = OsString::new();
    let mut has_stash = false;
    let mut replay_milliseconds = false;
    let mut interval_given = false;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_bytes();
        if tok == b"--interval" {
            if i + 1 >= args.len() {
                return Err(TopOsFail::Message(CliError {
                    message: "--interval needs a value".to_string(),
                }));
            }
            let Some(text) = args[i + 1].to_str() else {
                // The duration refusal echoes its input.
                return Err(TopOsFail::Silent);
            };
            opts.interval_ns =
                parse_replay_duration_opt(text, "--interval", false).map_err(TopOsFail::Message)?;
            replay_milliseconds |= text.ends_with("ms");
            interval_given = true;
            i += 2;
        } else if tok == b"--refresh-range" {
            let value = args.get(i + 1).ok_or_else(|| {
                TopOsFail::Message(CliError {
                    message: "--refresh-range needs START:END".to_string(),
                })
            })?;
            let text = value.to_str().ok_or(TopOsFail::Silent)?;
            opts.refresh_range = Some(parse_refresh_range(text).map_err(TopOsFail::Message)?);
            i += 2;
        } else if tok == b"--compare-at" {
            let raw = args.get(i + 1).ok_or_else(|| {
                TopOsFail::Message(CliError {
                    message: "--compare-at needs a duration".into(),
                })
            })?;
            let text = raw.to_str().ok_or(TopOsFail::Silent)?;
            opts.add_compare_at(
                parse_replay_duration_opt(text, "--compare-at", true)
                    .map_err(TopOsFail::Message)?,
            )
            .map_err(TopOsFail::Message)?;
            i += 2;
        } else if tok == b"--no-wait" {
            opts.no_wait = true;
            i += 1;
        } else if tok == b"--device" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(TopOsFail::Message(CliError {
                    message: "--device needs a value".to_string(),
                }));
            }
            opts.has_device = true;
            if let Some(text) = args[i + 1].to_str() {
                opts.device = text.to_string();
            }
            device_os = Some(args[i + 1].clone());
            i += 2;
        } else if tok == b"--long-lived-after" {
            if i + 1 >= args.len() {
                return Err(TopOsFail::Message(CliError {
                    message: "--long-lived-after needs a value".to_string(),
                }));
            }
            let Some(text) = args[i + 1].to_str() else {
                // The duration refusal echoes its input.
                return Err(TopOsFail::Silent);
            };
            match parse_duration_opt(text, "--long-lived-after") {
                Ok(ns) => opts.long_lived_after_ns = ns,
                Err(e) => return Err(TopOsFail::Message(e)),
            }
            replay_milliseconds |= text.ends_with("ms");
            opts.has_long_lived_after = true;
            i += 2;
        } else if tok == b"--max-line-bytes" {
            if i + 1 >= args.len() {
                return Err(TopOsFail::Message(CliError {
                    message: "--max-line-bytes needs a value".to_string(),
                }));
            }
            match parse_limit_bytes(args[i + 1].as_bytes(), "--max-line-bytes", 65536) {
                Ok(v) => opts.max_line_bytes = v,
                Err(e) => return Err(TopOsFail::Message(e)),
            }
            i += 2;
        } else if tok == b"--max-session-bytes" {
            if i + 1 >= args.len() {
                return Err(TopOsFail::Message(CliError {
                    message: "--max-session-bytes needs a value".to_string(),
                }));
            }
            match parse_limit_bytes(args[i + 1].as_bytes(), "--max-session-bytes", 16777216) {
                Ok(v) => opts.max_session_bytes = v,
                Err(e) => return Err(TopOsFail::Message(e)),
            }
            i += 2;
        } else if tok == b"--max-events-bytes" {
            if i + 1 >= args.len() {
                return Err(TopOsFail::Message(CliError {
                    message: "--max-events-bytes needs a value".to_string(),
                }));
            }
            stashed_max_events = args[i + 1].clone();
            has_stash = true;
            i += 2;
        } else if tok == b"--allow-partial" {
            opts.allow_partial = true;
            i += 1;
        } else if tok == b"--strict" {
            opts.strict = true;
            i += 1;
        } else if tok == b"--full" {
            opts.full = true;
            i += 1;
        } else if tok == b"--journal-callers" {
            has_live_args = true;
            i += 1;
        } else if is_live_flag_os(tok) {
            if tok == b"--output" {
                opts.has_output = true;
            }
            has_live_args = true;
            // Live values are consumed positionally, exactly
            // like the text parser; a live run never starts.
            if i + 1 < args.len() {
                i += 2;
            } else {
                i += 1;
            }
        } else if tok.first() == Some(&0x2d) {
            match args[i].to_str() {
                Some(text) => {
                    return Err(TopOsFail::Message(CliError {
                        message: format!("unknown option: {text}"),
                    }));
                }
                // The refusal echoes the token, which cannot decode.
                None => return Err(TopOsFail::Silent),
            }
        } else {
            // An empty positional leaves the directory empty, so
            // a later word still claims it — exactly like Mojo's
            // `opts.dir != ""` rule and the &str parser above.
            if !dir_os.is_empty() {
                return Err(TopOsFail::Message(CliError {
                    message: "too many arguments".to_string(),
                }));
            }
            dir_os = args[i].clone();
            i += 1;
        }
    }
    if opts.allow_partial && opts.has_output {
        return Err(TopOsFail::Message(CliError {
            message: "--allow-partial requires replay DIR".to_string(),
        }));
    }
    if !dir_os.is_empty() && opts.has_output {
        return Err(TopOsFail::Message(CliError {
            message: "cannot combine replay DIR with live --output".to_string(),
        }));
    }
    if dir_os.is_empty() && !opts.has_output {
        return Err(TopOsFail::Message(CliError {
            message: "missing capture directory".to_string(),
        }));
    }
    if !opts.has_output && has_live_args {
        return Err(TopOsFail::Message(CliError {
            message: "live options need --output DIR".to_string(),
        }));
    }
    opts.validate_replay_controls(replay_milliseconds, interval_given)
        .map_err(TopOsFail::Message)?;
    if opts.has_output {
        return Ok(TopOsArgs::Live);
    }
    if has_stash {
        match parse_limit_bytes(
            stashed_max_events.as_bytes(),
            "--max-events-bytes",
            4294967296,
        ) {
            Ok(v) => opts.max_events_bytes = v,
            Err(e) => return Err(TopOsFail::Message(e)),
        }
    }
    Ok(TopOsArgs::Replay(Box::new(TopArgsOs {
        opts,
        dir_os,
        device_os,
    })))
}

fn top_failed(prefix: &str, detail: &str) -> i64 {
    let line = format!("{prefix}{}\n", sanitize_diagnostic(detail));
    match write_stderr(&line) {
        Ok(()) => EXIT_INVALID,
        Err(_) => EXIT_INTERNAL,
    }
}

/// Read failure with a remedy line when one applies.
///
/// Open failures with a fixed cause print cause plus fix; every
/// other read failure keeps today's single scrubbed line.
fn top_read_failed(detail: &str) -> i64 {
    match read_remedy(detail) {
        Some(fix) => {
            // Fixed literals, no caller bytes: both lines keep
            // their prose (including the expected-files slash).
            let cause = format!("memveil top: cannot read capture: {detail}\n");
            let remedy = format!("memveil top: fix: {fix}\n");
            match write_stderr_trusted(&cause) {
                Ok(()) => match write_stderr_trusted(&remedy) {
                    Ok(()) => EXIT_INVALID,
                    Err(_) => EXIT_INTERNAL,
                },
                Err(_) => EXIT_INTERNAL,
            }
        }
        None => top_failed("memveil top: cannot read capture: ", detail),
    }
}

/// Reducer surface behind top's replay loops.
///
/// Finish-path failures render through the shared
/// [`analysis_error_text`](crate::cli::report::analysis_error_text):
/// finishing raises a typed analysis error whose default rendering
/// is `AnalysisError(message=...)`. Consume-path failures stay bare:
/// consume raises only the generic error whose string form is its
/// message.
///
/// Production runs over [`Analyzer`], mapping its typed errors to
/// their messages; each arm then renders its own prefix. Tests stub
/// this trait to fail `consume` on demand: no capture file can
/// trigger a consume failure, because the event parser rejects the
/// only file-spellable violation (a copy without an observed
/// measurement) at read time.
trait TopReducer {
    /// Fold one event; the message renders bare on the consume path.
    fn consume(&mut self, ev: &Event) -> Result<(), String>;
    /// Reduce the stream so far; failures stay internal.
    fn snapshot(&mut self, horizon_ns: u64, partial: bool) -> Result<Report, String>;
    /// Reduce the whole capture; failures render wrapped.
    fn finish(&mut self, end_ns: u64, partial: bool) -> Result<Report, String>;
}

impl TopReducer for Analyzer {
    fn consume(&mut self, ev: &Event) -> Result<(), String> {
        Analyzer::consume(self, ev).map_err(|e| e.message)
    }

    fn snapshot(&mut self, horizon_ns: u64, partial: bool) -> Result<Report, String> {
        Analyzer::snapshot(self, horizon_ns, partial).map_err(|e| e.message)
    }

    fn finish(&mut self, end_ns: u64, partial: bool) -> Result<Report, String> {
        Analyzer::finish(self, end_ns, partial).map_err(|e| e.message)
    }
}

/// Block-header annotation naming the active device filter.
///
/// Empty without a filter, so unfiltered output stays byte for byte
/// unchanged; otherwise ` [device: <escaped>]`. The filter shows as
/// given, not as resolved: a catalog name stays a name even though
/// rows carry ids. The value is diagnostic-escaped, so hostile bytes
/// can neither split the header line nor smuggle terminal sequences
/// into stdout.
pub fn filter_header_suffix(filt: &str) -> String {
    if filt.is_empty() {
        return String::new();
    }
    format!(" [device: {}]", sanitize_diagnostic(filt))
}

/// Warn-once latch for one top run's device selection.
///
/// Replay refreshes and live prefixes share one policy: the first
/// block whose report has no matching device rows warns on stderr,
/// and later blocks stay silent whether or not they match, while
/// matching rows always print. The warning never fails the run: a
/// dead filter hides device rows but leaves global rows, findings,
/// and the exit code alone.
pub struct FilterWatch {
    filt: String,
    warned: bool,
    unrenderable: bool,
}

impl FilterWatch {
    /// A latch over the run's device selection.
    pub fn new(opts: &TopOptions) -> Self {
        Self {
            filt: if opts.has_device {
                opts.device.clone()
            } else {
                String::new()
            },
            warned: false,
            unrenderable: false,
        }
    }

    /// Mark a device filter that cannot decode as UTF-8.
    ///
    /// A non-UTF-8 filter never resolves, so the warn echo would
    /// be unescapable; Mojo blanks the echo instead of failing
    /// the warn, then the block render raises and fails the run.
    pub fn mark_device_unrenderable(&mut self) {
        self.unrenderable = true;
    }

    /// True when the device filter cannot decode as UTF-8.
    pub fn device_unrenderable(&self) -> bool {
        self.unrenderable
    }

    /// Warning line once when filt matches no rows.
    ///
    /// Empty without a filter, once the filter resolves, or once the
    /// run already warned. The warning is a stderr diagnostic, so it
    /// never fails the run. An unrenderable filter warns once with
    /// a blanked echo, exactly like the Mojo latch.
    pub fn warn_for(&mut self, rep: &Report) -> String {
        if self.unrenderable {
            if self.warned {
                return String::new();
            }
            self.warned = true;
            return "memveil top: --device '' matches no known device\n".to_string();
        }
        if self.warned || self.filt.is_empty() {
            return String::new();
        }
        if device_filter_resolves(rep, &self.filt) {
            return String::new();
        }
        self.warned = true;
        format!(
            "memveil top: --device '{}' matches no known device\n",
            sanitize_diagnostic(&self.filt)
        )
    }
}

/// Capture-time elapsed label for a refresh header (`+1.0s`).
///
/// Seconds with one decimal of capture time past the window
/// start; a horizon below the start clamps to zero.
pub fn elapsed_label(horizon_ns: u64, start_ns: u64) -> String {
    let elapsed = horizon_ns.saturating_sub(start_ns);
    let secs = elapsed / 1_000_000_000;
    let tenths = (elapsed % 1_000_000_000) / 100_000_000;
    format!("+{}.{}s", format_u64(secs), tenths)
}

/// Print one refresh block.
///
/// Every byte goes through the checked stdout writer: a short write
/// or error reports on stderr and fails, so a blocked stdout fails
/// the run instead of printing success. The header names the
/// horizon, the capture-time elapsed past the window start, and
/// the active device filter, if any.
fn print_block(
    text: &str,
    seq: i64,
    horizon_ns: u64,
    start_ns: u64,
    filt: &str,
    milliseconds: bool,
) -> Result<(), ()> {
    let elapsed = if milliseconds {
        let elapsed_ns = horizon_ns.saturating_sub(start_ns);
        format!(
            "+{}.{:03}s",
            elapsed_ns / 1_000_000_000,
            (elapsed_ns % 1_000_000_000) / 1_000_000
        )
    } else {
        elapsed_label(horizon_ns, start_ns)
    };
    let mut head = format!(
        "--- refresh {seq} @ {} ns ({elapsed}) ---",
        format_u64(horizon_ns)
    );
    head += &filter_header_suffix(filt);
    head.push('\n');
    if write_stdout(&head).is_err() || write_stdout(text).is_err() {
        let _ = write_stderr("memveil top: cannot write stdout\n");
        return Err(());
    }
    let raw = text.as_bytes();
    if (raw.is_empty() || raw[raw.len() - 1] != 0x0a) && write_stdout("\n").is_err() {
        let _ = write_stderr("memveil top: cannot write stdout\n");
        return Err(());
    }
    Ok(())
}

/// Diagnose one refresh report under the run's policy.
fn diagnose_block(rep: &mut Report, has_long_lived_after: bool, long_lived_after_ns: u64) {
    diagnose_report(rep, has_long_lived_after, long_lived_after_ns);
}

/// Render one refresh body: compact headlines or full text.
///
/// Compact headlines are global-only; a device filter still names
/// itself in the header and warns once, and the final full block
/// honors it.
fn render_block(rep: &Report, compact: bool, filt: &str) -> Result<String, ()> {
    if compact {
        return Ok(render_compact(rep));
    }
    render(rep, "text", filt).map_err(|_| ())
}

/// Diagnose, render, and print one refresh block.
///
/// Shared by replay refreshes and the live sink: one policy for every
/// printed block. Returns the exit code: 0 printed, 2 oversized.
/// Render and stdout failures return Err.
#[allow(clippy::too_many_arguments)]
fn emit_report(
    rep: &mut Report,
    filt: &str,
    has_long_lived_after: bool,
    long_lived_after_ns: u64,
    seq: i64,
    horizon_ns: u64,
    start_ns: u64,
    compact: bool,
    milliseconds: bool,
) -> Result<i64, ()> {
    diagnose_block(rep, has_long_lived_after, long_lived_after_ns);
    let text = render_block(rep, compact, filt)?;
    if check_rendered_size(&text, MAX_RENDERED_BYTES).is_err() {
        return Ok(top_failed("memveil top: ", "report exceeds size limit"));
    }
    print_block(&text, seq, horizon_ns, start_ns, filt, milliseconds)?;
    Ok(0)
}

/// Render and print one refresh.
///
/// Warns through the run's shared latch before printing; replay and
/// live share the FilterWatch policy, so a dead filter warns once
/// per run.
fn snapshot_block<A: TopReducer>(
    analyzer: &mut A,
    opts: &TopOptions,
    horizon_ns: u64,
    seq: i64,
    watch: &mut FilterWatch,
    start_ns: u64,
) -> i64 {
    let mut rep = match analyzer.snapshot(horizon_ns, false) {
        Ok(rep) => rep,
        Err(_) => return EXIT_INTERNAL,
    };
    apply_integrity(&mut rep, false, 0, 0);
    rep.integrity_context = "replay prefix (file order)".to_string();
    let line = watch.warn_for(&rep);
    if !line.is_empty() {
        let _ = write_stderr(&line);
    }
    if watch.device_unrenderable() {
        // The Mojo block render raises on the undecodable
        // filter after the warn: fail with no stdout.
        return EXIT_INTERNAL;
    }
    match emit_report(
        &mut rep,
        &watch.filt,
        opts.has_long_lived_after,
        opts.long_lived_after_ns,
        seq,
        horizon_ns,
        start_ns,
        !opts.full,
        opts.millisecond_refreshes(),
    ) {
        Ok(rc) => rc,
        Err(_) => EXIT_INTERNAL,
    }
}

/// RefreshSink that prints numbered diagnosed text blocks.
///
/// Block numbering starts at one and rises per accepted refresh. A
/// refused emission still consumes its number, but refusals fail the
/// run, so the gap never prints. The device filter shares the replay
/// warn-once latch: a filter matching no known device warns on stderr
/// once, since every prefix would otherwise print global-only blocks
/// with no hint the filter is dead.
pub struct StdoutSink {
    watch: FilterWatch,
    has_long_lived_after: bool,
    long_lived_after_ns: u64,
    compact: bool,
    seq: i64,
}

impl StdoutSink {
    /// A sink over the run's options.
    pub fn new(opts: &TopOptions) -> Self {
        Self {
            watch: FilterWatch::new(opts),
            has_long_lived_after: opts.has_long_lived_after,
            long_lived_after_ns: opts.long_lived_after_ns,
            compact: !opts.full,
            seq: 0,
        }
    }
}

impl RefreshSink for StdoutSink {
    fn emit(&mut self, mut rep: Report, horizon_ns: u64) -> bool {
        apply_integrity(&mut rep, false, 0, 0);
        rep.integrity_context = "live stream".to_string();
        self.seq += 1;
        let line = self.watch.warn_for(&rep);
        if !line.is_empty() {
            let _ = write_stderr(&line);
        }
        let start_ns = rep.window_start_ns;
        match emit_report(
            &mut rep,
            &self.watch.filt,
            self.has_long_lived_after,
            self.long_lived_after_ns,
            self.seq,
            horizon_ns,
            start_ns,
            self.compact,
            false,
        ) {
            Ok(rc) => rc == 0,
            Err(_) => false,
        }
    }
}

/// The composed analyzer behind the tee's shared-trait surface.
///
/// The tee folds through `LiveAnalyzer`; the engine's snapshot takes
/// `&mut`, so the adapter holds it behind a RefCell. Borrows never
/// nest: each fold or snapshot completes before the next begins.
struct TopLiveAnalyzer {
    inner: RefCell<Analyzer>,
}

impl LiveAnalyzer for TopLiveAnalyzer {
    fn new(session: Session) -> Self {
        Self {
            inner: RefCell::new(Analyzer::new(session)),
        }
    }

    fn consume(&mut self, event: Event) -> Result<(), String> {
        self.inner
            .borrow_mut()
            .consume(&event)
            .map_err(|e| e.message)
    }

    fn snapshot(&self, horizon_ns: u64, finalized: bool) -> Result<Report, String> {
        self.inner
            .borrow_mut()
            .snapshot(horizon_ns, finalized)
            .map_err(|e| analysis_error_text(&e.message))
    }
}

/// Provisional live session: unclaimed values the tee stamps.
///
/// Real collection, nothing finalized, no capture filter (live records
/// every device; --device stays a display filter), no baseline (the
/// collector attests none either). Producer channels are
/// scope-complete with explicitly unknown loss: correlation and
/// baseline surface verbatim when their streams show no gaps, and the
/// merge rebuilds every other scope and reason, so the provisional
/// wording below is user-visible in every prefix and must stay honest.
/// Region and conversion caps stay unadmitted, matching the collector,
/// which attests no region source; revisit when conversion collection
/// lands.
fn live_template(requested: &str) -> Session {
    let mut s = Session {
        product_name: "memveil".to_string(),
        product_version: ENGINE_VERSION.to_string(),
        env_mode: "unknown".to_string(),
        env_detection: "unverified".to_string(),
        env_attestation: "not_performed".to_string(),
        capture_mode: "live".to_string(),
        window_end_ns: u64::MAX,
        live_prefix: true,
        ..Session::default()
    };
    // The attempt capability row follows the live
    // selection: exposure-only refreshes must not read
    // valued zeros off an empty row. Running channels
    // stay provisional partial; anything else is
    // unavailable, mirroring the collector.
    let selected = parse_requested_caps(requested);
    let attempt_selected = if selected.ok {
        selected.caps.iter().any(|cap| cap == "attempt-trace")
    } else {
        true
    };
    if attempt_selected {
        s.cap_bounce_attempts.status = "partial".to_string();
        s.cap_bounce_attempts.reason = "provisional: live prefix".to_string();
    } else {
        s.cap_bounce_attempts.status = "unavailable".to_string();
        s.cap_bounce_attempts.reason = "Attempt source not selected.".to_string();
    }
    // Which level the mapping rows count: bounce allocations
    // when their channel runs, else DMA API calls.
    if selected.caps.iter().any(|cap| cap == CAP_MAPPING_LIFECYCLE) {
        s.cap_mapping_lifecycle.status = "partial".to_string();
        s.cap_mapping_lifecycle.reason = "provisional: live prefix".to_string();
    }
    for q in [
        &mut s.q_detail,
        &mut s.q_aggregate,
        &mut s.q_correlation,
        &mut s.q_corr_mapping,
        &mut s.q_corr_copy,
        &mut s.q_corr_sync,
        &mut s.q_terminal,
    ] {
        q.status = "complete_for_scope".to_string();
        q.has_loss_count = false;
        q.scope = "live prefix".to_string();
        q.reason = "provisional: producer loss unknown until finalize".to_string();
    }
    s.q_baseline.status = "not_applicable".to_string();
    s.q_baseline.scope = "attempt metrics".to_string();
    s.q_baseline.reason = "Attempt metrics need no baseline.".to_string();
    s
}

/// Replay the retained capture as the final live block.
///
/// Prefix numbering continues: the final block is refresh shown + 1
/// over the finalized session, so the final live answer equals a
/// replay of the retained capture by construction. The replay covers
/// the collection budget: live mode routes --max-events-bytes to the
/// writer, so replaying with the smaller replay cap alone would
/// refuse a capture the run just admitted.
fn finish_live(dir: &str, opts: &TopOptions, shown: usize, capture_exit: i64) -> i64 {
    let mut events_cap = opts.max_events_bytes;
    if opts.live.max_events_bytes as usize > events_cap {
        events_cap = opts.live.max_events_bytes as usize;
    }
    let mut reader = match read_capture(
        dir,
        false,
        ReaderLimits {
            max_session_bytes: opts.max_session_bytes,
            max_line_bytes: opts.max_line_bytes,
            max_events_bytes: events_cap,
        },
    ) {
        Ok(reader) => reader,
        Err(e) => return top_read_failed(&e.message),
    };
    if reader.session.has_journal {
        let mut journal = JournalAnalyzer::new(reader.session.clone());
        let mut journal_watch = FilterWatch::new(opts);
        if shown > 0 {
            journal_watch.warned = true;
        }
        return journal_finish_after_signal(
            &mut reader,
            &mut journal,
            opts,
            shown as i64,
            &mut journal_watch,
            capture_exit,
            dir,
        );
    }
    let mut analyzer = Analyzer::new(reader.session.clone());
    let mut watch = FilterWatch::new(opts);
    if shown > 0 {
        // Printed prefixes already carried the warn-once latch
        // through the sink, so the final block never warns twice.
        // Only a prefix-less run can reach its final block with the
        // filter still unevaluated.
        watch.warned = true;
    }
    finish_after_signal(
        &mut reader,
        &mut analyzer,
        opts,
        shown as i64,
        &mut watch,
        capture_exit,
        dir,
    )
}

/// Observe the live system; return the process exit code.
///
/// Admission and collection reuse the record flow through a tee
/// writer that prints event-time refreshes; the final block replays
/// the retained capture, so the final live answer always equals a
/// replay of that capture. Refusals name their reason on stderr and
/// create nothing; printed prefixes stand when the run fails.
pub fn run_top_live(opts: &TopOptions) -> i64 {
    let profiles_dir = if opts.live.has_profiles_dir {
        opts.live.profiles_dir.clone()
    } else {
        match resolve_profiles_dir("top") {
            Ok(dir) => dir,
            Err(e) => {
                let _ = write_stderr(&format!(
                    "memveil top: cannot resolve profiles location: {}\n",
                    sanitize_diagnostic(&e.message)
                ));
                return EXIT_REFUSAL;
            }
        }
    };
    let template = live_template(&opts.live.capabilities);
    let sink = StdoutSink::new(opts);
    let mut writer =
        TeeWriter::<StdoutSink, TopLiveAnalyzer>::new(template, opts.interval_ns, sink);
    let result = run_collector_with("", &profiles_dir, opts.live.clone(), &mut writer);
    if result.exit_code == EXIT_REFUSAL
        && result.outcome.is_empty()
        && result.diagnostic.starts_with(PROFILES_LOAD_PREFIX)
    {
        return profiles_refused("top", &profiles_dir, &result.diagnostic);
    }
    if result.outcome == "finalized" {
        // A published capture lands root-owned under sudo; hand it to
        // the invoking user. Warn-only: the capture stands whatever
        // ownership repair does.
        let repair_line = repair_warning_for(&opts.live.output, &writer);
        if !repair_line.is_empty() {
            let _ = write_stderr(&repair_line);
        }
    }
    if result.exit_code == EXIT_ERROR || result.exit_code == EXIT_REFUSAL {
        let lines = refusal_stderr_lines("top", &result.diagnostic, &result.code, &result.fix);
        // lines[0] is the diagnostic; only it can embed caller
        // paths, so only it honors the scrub flag.
        for (i, line) in lines.iter().enumerate() {
            if result.trusted || i > 0 {
                let _ = write_stderr_trusted(line);
            } else {
                let _ = write_stderr(line);
            }
        }
        return result.exit_code;
    }
    finish_live(
        &opts.live.output,
        opts,
        writer.emission_count(),
        result.exit_code,
    )
}

/// Run the top verb; return the process exit code.
///
/// `args` excludes the program name and the top word. Summaries go to
/// stdout and nothing else does; every diagnostic goes to stderr.
/// Only a broken standard error escapes as a failure.
pub fn run_top(args: &[String]) -> i64 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        match write_stdout(&top_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil top: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    let opts = match parse_top_args(args) {
        Ok(opts) => opts,
        Err(e) => return top_failed("memveil top: ", &e.message),
    };
    if opts.has_output {
        return run_top_live(&opts);
    }
    let mut reader = match read_capture(
        &opts.dir,
        opts.allow_partial,
        ReaderLimits {
            max_session_bytes: opts.max_session_bytes,
            max_line_bytes: opts.max_line_bytes,
            max_events_bytes: opts.max_events_bytes,
        },
    ) {
        Ok(reader) => reader,
        Err(e) => return top_read_failed(&e.message),
    };
    run_replay(&mut reader, &opts, false)
}

/// Render one journal refresh body: compact headlines or full text.
fn render_journal_block(
    reduced: &crate::analysis::journal_conversions::JournalReport,
    compact: bool,
    filt: &str,
) -> String {
    if compact {
        return render_journal_compact(&reduced.report, &reduced.summary);
    }
    render_journal_text(&reduced.report, &reduced.summary, &reduced.regions, filt)
}

/// Render and print one journal refresh block.
///
/// Journal findings come from the reducer alone, so no legacy
/// diagnosis runs here. Returns the exit code: 0 printed, 2
/// oversized. Render and stdout failures return Err.
fn emit_journal_report(
    reduced: &mut crate::analysis::journal_conversions::JournalReport,
    filt: &str,
    seq: i64,
    horizon_ns: u64,
    start_ns: u64,
    compact: bool,
    milliseconds: bool,
) -> Result<i64, ()> {
    let text = render_journal_block(reduced, compact, filt);
    if check_rendered_size(&text, MAX_RENDERED_BYTES).is_err() {
        return Ok(top_failed("memveil top: ", "report exceeds size limit"));
    }
    print_block(&text, seq, horizon_ns, start_ns, filt, milliseconds)?;
    Ok(0)
}

/// Render and print one journal refresh.
///
/// Mirrors [`snapshot_block`]: the prefix is unverified, the filter
/// warns once, and an unrenderable filter fails with no stdout.
fn journal_snapshot_block(
    analyzer: &mut JournalAnalyzer,
    opts: &TopOptions,
    horizon_ns: u64,
    seq: i64,
    watch: &mut FilterWatch,
    start_ns: u64,
) -> i64 {
    let mut reduced = match analyzer.snapshot(horizon_ns, false) {
        Ok(reduced) => reduced,
        Err(_) => return EXIT_INTERNAL,
    };
    apply_integrity(&mut reduced.report, false, 0, 0);
    reduced.report.integrity_context = "replay prefix (file order)".to_string();
    let line = watch.warn_for(&reduced.report);
    if !line.is_empty() {
        let _ = write_stderr(&line);
    }
    if watch.device_unrenderable() {
        return EXIT_INTERNAL;
    }
    match emit_journal_report(
        &mut reduced,
        &watch.filt,
        seq,
        horizon_ns,
        start_ns,
        !opts.full,
        opts.millisecond_refreshes(),
    ) {
        Ok(rc) => rc,
        Err(_) => EXIT_INTERNAL,
    }
}

/// Drain the rest quietly, print the journal final summary and code.
///
/// Mirrors [`finish_after_signal`]: the final block is always the
/// full journal report, and the checkpoint prefix demotes any
/// complete channel.
fn journal_finish_after_signal(
    reader: &mut CaptureReader,
    analyzer: &mut JournalAnalyzer,
    opts: &TopOptions,
    seq: i64,
    watch: &mut FilterWatch,
    capture_exit: i64,
    retained_path: &str,
) -> i64 {
    loop {
        let more = match reader.has_more() {
            Ok(more) => more,
            Err(e) => return top_read_failed(&e.message),
        };
        if !more {
            break;
        }
        let ev = match reader.next_event() {
            Ok(ev) => ev,
            Err(e) => return top_read_failed(&e.message),
        };
        if let Err(e) = analyzer.consume(&ev) {
            return top_failed("memveil top: cannot reduce capture: ", &e.message);
        }
    }
    let mut reduced = match analyzer.finish(reader.session.window_end_ns, false) {
        Ok(reduced) => reduced,
        Err(e) => return top_failed("memveil top: ", &analysis_error_text(&e.message)),
    };
    if reader.checkpoint_prefix {
        apply_journal_checkpoint(
            &mut reduced.report,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
            reader.unverified_bytes,
        );
        apply_commitment(
            &mut reduced.report,
            reader.session.has_commitment,
            reader.commitment_verified,
        );
    } else {
        apply_integrity(
            &mut reduced.report,
            reader.integrity_verified,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
        );
        apply_commitment(
            &mut reduced.report,
            reader.session.has_commitment,
            reader.commitment_verified,
        );
    }
    let line = watch.warn_for(&reduced.report);
    if !line.is_empty() {
        let _ = write_stderr(&line);
    }
    if watch.device_unrenderable() {
        return EXIT_INTERNAL;
    }
    let text = render_journal_block(&reduced, false, &watch.filt);
    if check_rendered_size(&text, MAX_RENDERED_BYTES).is_err() {
        return top_failed("memveil top: ", "report exceeds size limit");
    }
    if print_block(
        &text,
        seq + 1,
        reader.session.window_end_ns,
        reader.session.window_start_ns,
        &watch.filt,
        opts.millisecond_refreshes(),
    )
    .is_err()
    {
        if capture_exit >= 0 {
            let _ = write_capture_location(retained_path);
            return capture_exit;
        }
        return EXIT_INTERNAL;
    }
    if reader.checkpoint_prefix {
        return 4;
    }
    exit_for_report(&reduced.report, opts.strict)
}

/// Replay one journal capture with refresh blocks.
///
/// Mirrors [`drain`]: every boundary the event crosses renders before
/// the event is consumed, a stop latches and finishes quietly, and
/// the final block is the full journal report.
fn run_journal_replay(
    reader: &mut CaptureReader,
    opts: &TopOptions,
    device_unrenderable: bool,
) -> i64 {
    let mut signal = LiveSignalSource::new();
    let armed = signal.setup();
    if !armed.ok {
        let _ = write_stderr(&format!(
            "memveil top: cannot arm signals: {}\n",
            sanitize_diagnostic(&armed.message)
        ));
        return EXIT_INTERNAL;
    }
    let mut analyzer = JournalAnalyzer::new(reader.session.clone());
    let mut clock = MonoClock::new();
    let mut cursor = BoundaryCursor::for_replay(
        reader.session.window_start_ns,
        reader.session.window_end_ns,
        opts,
    );
    let mut seq = 0;
    let mut watch = FilterWatch::new(opts);
    if device_unrenderable {
        watch.mark_device_unrenderable();
    }
    loop {
        let more = match reader.has_more() {
            Ok(more) => more,
            Err(e) => {
                signal.teardown();
                return top_read_failed(&e.message);
            }
        };
        if !more {
            break;
        }
        let ev = match reader.next_event() {
            Ok(ev) => ev,
            Err(e) => {
                signal.teardown();
                return top_read_failed(&e.message);
            }
        };
        let ts = ev.ts_ns;
        let mut stopped = false;
        let wait_ms = opts.replay_wait_ms();
        while !stopped {
            let Some((horizon, visible)) = cursor.take_replay(ts) else {
                break;
            };
            if !visible {
                // Journal reports are an immutable projection, unlike
                // the ordinary analyzer's cadence-dependent latches.
                continue;
            }
            seq += 1;
            let rc = journal_snapshot_block(
                &mut analyzer,
                opts,
                horizon,
                seq,
                &mut watch,
                reader.session.window_start_ns,
            );
            if rc != 0 {
                signal.teardown();
                return rc;
            }
            let wait = wait_interval(&mut clock, &mut signal, wait_ms);
            if wait.state == "error" {
                signal.teardown();
                return signal_failed(&wait.message);
            }
            stopped = wait.state != "none";
        }
        if let Err(e) = analyzer.consume(&ev) {
            signal.teardown();
            return top_failed("memveil top: cannot reduce capture: ", &e.message);
        }
        if stopped {
            let rc =
                journal_finish_after_signal(reader, &mut analyzer, opts, seq, &mut watch, -1, "");
            signal.teardown();
            return rc;
        }
        let got = signal.check();
        if got.state != "none" {
            if got.state == "error" {
                signal.teardown();
                return signal_failed(&got.message);
            }
            let rc =
                journal_finish_after_signal(reader, &mut analyzer, opts, seq, &mut watch, -1, "");
            signal.teardown();
            return rc;
        }
    }
    seq += 1;
    let mut reduced = match analyzer.finish(reader.session.window_end_ns, false) {
        Ok(reduced) => reduced,
        Err(e) => {
            signal.teardown();
            return top_failed("memveil top: ", &analysis_error_text(&e.message));
        }
    };
    if reader.checkpoint_prefix {
        apply_journal_checkpoint(
            &mut reduced.report,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
            reader.unverified_bytes,
        );
        apply_commitment(
            &mut reduced.report,
            reader.session.has_commitment,
            reader.commitment_verified,
        );
    } else {
        apply_integrity(
            &mut reduced.report,
            reader.integrity_verified,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
        );
        apply_commitment(
            &mut reduced.report,
            reader.session.has_commitment,
            reader.commitment_verified,
        );
    }
    let line = watch.warn_for(&reduced.report);
    if !line.is_empty() {
        let _ = write_stderr(&line);
    }
    if watch.device_unrenderable() {
        signal.teardown();
        return EXIT_INTERNAL;
    }
    let text = render_journal_block(&reduced, false, &watch.filt);
    if check_rendered_size(&text, MAX_RENDERED_BYTES).is_err() {
        signal.teardown();
        return top_failed("memveil top: ", "report exceeds size limit");
    }
    if print_block(
        &text,
        seq,
        reader.session.window_end_ns,
        reader.session.window_start_ns,
        &watch.filt,
        opts.millisecond_refreshes(),
    )
    .is_err()
    {
        signal.teardown();
        return EXIT_INTERNAL;
    }
    signal.teardown();
    if reader.checkpoint_prefix {
        return 4;
    }
    exit_for_report(&reduced.report, opts.strict)
}

/// Stream one opened capture to periodic summaries; return the exit code.
///
/// `device_unrenderable` carries a non-UTF-8 `--device` value past
/// the open: the first block warns with a blanked echo and fails,
/// exactly like the Mojo block render raise.
fn run_replay(reader: &mut CaptureReader, opts: &TopOptions, device_unrenderable: bool) -> i64 {
    if !opts.compare_at_ns.is_empty() {
        return compare_at::run(reader, &opts.compare_at_ns);
    }
    if reader.session.has_journal {
        if !reader.session.journal_only() {
            return top_failed(
                "memveil top: ",
                "a journal recorded with other sources has no replay here; use memveil report",
            );
        }
        return run_journal_replay(reader, opts, device_unrenderable);
    }
    let mut signal = LiveSignalSource::new();
    let armed = signal.setup();
    if !armed.ok {
        let _ = write_stderr(&format!(
            "memveil top: cannot arm signals: {}\n",
            sanitize_diagnostic(&armed.message)
        ));
        return EXIT_INTERNAL;
    }
    let mut analyzer = Analyzer::with_lifetime_threshold(
        reader.session.clone(),
        opts.has_long_lived_after
            .then_some(opts.long_lived_after_ns),
    );
    let mut clock = MonoClock::new();
    let mut cursor = BoundaryCursor::for_replay(
        reader.session.window_start_ns,
        reader.session.window_end_ns,
        opts,
    );
    let seq = 0;
    let mut watch = FilterWatch::new(opts);
    if device_unrenderable {
        watch.mark_device_unrenderable();
    }
    let code = drain(
        reader,
        &mut analyzer,
        opts,
        &mut signal,
        &mut clock,
        &mut cursor,
        seq,
        &mut watch,
    );
    signal.teardown();
    code
}

/// Run the top verb over raw argv words; return the exit code.
///
/// The dispatcher routes here only when a word cannot decode
/// (all-UTF-8 words run through [`run_top`], which owns the
/// live signal guard): replay opens the raw directory like
/// Mojo, while a live run keeps text words and stays a usage
/// error, exactly as before.
pub fn run_top_os(args: &[OsString]) -> i64 {
    if args
        .iter()
        .any(|a| a.as_bytes() == b"--help" || a.as_bytes() == b"-h")
    {
        match write_stdout(&top_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil top: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    match parse_top_args_os(args) {
        Ok(TopOsArgs::Live) => {
            // Fixed compile-time text: the trusted writer keeps its
            // slashes, so this equals `top --help` stdout byte for byte.
            let _ = write_stderr_trusted(&top_usage());
            EXIT_INVALID
        }
        Ok(TopOsArgs::Replay(parsed)) => {
            let mut reader = match read_capture_os(
                &parsed.dir_os,
                parsed.opts.allow_partial,
                ReaderLimits {
                    max_session_bytes: parsed.opts.max_session_bytes,
                    max_line_bytes: parsed.opts.max_line_bytes,
                    max_events_bytes: parsed.opts.max_events_bytes,
                },
            ) {
                Ok(reader) => reader,
                Err(e) => return top_read_failed(&e.message),
            };
            let device_unrenderable = parsed
                .device_os
                .as_ref()
                .is_some_and(|raw| raw.to_str().is_none());
            run_replay(&mut reader, &parsed.opts, device_unrenderable)
        }
        Err(TopOsFail::Message(e)) => top_failed("memveil top: ", &e.message),
        Err(TopOsFail::Silent) => EXIT_INTERNAL,
    }
}

const WAIT_SLICE_MS: i64 = 100;

/// One-at-a-time ≤100 ms slices for a refresh wait.
///
/// A huge interval names far more slices than memory could hold as a
/// list, so the cursor yields them one at a time with constant state:
/// check with has_more, take with take. The sequence matches splitting
/// the total into 100 ms slices with a short final slice.
pub struct WaitSlices {
    left: i64,
}

impl WaitSlices {
    /// Slices covering total_ms.
    pub fn new(total_ms: i64) -> Self {
        Self {
            left: total_ms.max(0),
        }
    }

    /// True while an untaken slice remains.
    pub fn has_more(&self) -> bool {
        self.left > 0
    }

    /// Take the next slice; call only when due.
    pub fn take(&mut self) -> i64 {
        let mut s = self.left;
        if s > WAIT_SLICE_MS {
            s = WAIT_SLICE_MS;
        }
        self.left -= s;
        s
    }
}

/// Poll-first interruptible wait; returns the last state.
///
/// The first poll runs before any sleep, then each slice sleeps and
/// re-polls, so a stop lands within about one slice no matter how long
/// the interval is.
fn wait_interval(clock: &mut MonoClock, signal: &mut LiveSignalSource, total_ms: i64) -> SignalOut {
    let mut got = signal.check();
    if got.state != "none" {
        return got;
    }
    let mut slices = WaitSlices::new(total_ms);
    while slices.has_more() {
        clock.sleep_ms(slices.take());
        got = signal.check();
        if got.state != "none" {
            return got;
        }
    }
    got
}

/// Report a signal-check failure; always exits internal.
fn signal_failed(message: &str) -> i64 {
    let _ = write_stderr(&format!(
        "memveil top: signal check failed: {}\n",
        sanitize_diagnostic(message)
    ));
    EXIT_INTERNAL
}

/// Stream events, refreshing at each boundary, then finish.
#[allow(clippy::too_many_arguments)]
fn drain<A: TopReducer>(
    reader: &mut CaptureReader,
    analyzer: &mut A,
    opts: &TopOptions,
    signal: &mut LiveSignalSource,
    clock: &mut MonoClock,
    cursor: &mut BoundaryCursor,
    mut seq: i64,
    watch: &mut FilterWatch,
) -> i64 {
    loop {
        let more = match reader.has_more() {
            Ok(more) => more,
            Err(e) => return top_read_failed(&e.message),
        };
        if !more {
            break;
        }
        let ev = match reader.next_event() {
            Ok(ev) => ev,
            Err(e) => return top_read_failed(&e.message),
        };
        let ts = ev.ts_ns;
        // Every boundary the event crosses renders BEFORE the event is
        // consumed: a refresh at horizon H covers [start, H), so the
        // crossing event belongs to the next refresh, never the one
        // it triggers. Boundaries only advance, so a nonmonotonic
        // event below an already rendered horizon renders nothing
        // further.
        //
        // A stop observed mid-refresh only latches a flag: the
        // signalfd record is consumed by the wait's polls, but the
        // crossing event still folds first so the final summary
        // covers every pulled event.
        let mut stopped = false;
        let wait_ms = opts.replay_wait_ms();
        while !stopped {
            let Some((horizon, visible)) = cursor.take_replay(ts) else {
                break;
            };
            if !visible {
                // Preserve the first hidden tick's quality latches. They
                // are independent of horizon for this unchanging consumed
                // prefix; no text is constructed or waited on here.
                if analyzer.snapshot(horizon, false).is_err() {
                    return EXIT_INTERNAL;
                }
                continue;
            }
            seq += 1;
            let rc = snapshot_block(
                analyzer,
                opts,
                horizon,
                seq,
                watch,
                reader.session.window_start_ns,
            );
            if rc != 0 {
                return rc;
            }
            let wait = wait_interval(clock, signal, wait_ms);
            if wait.state == "error" {
                return signal_failed(&wait.message);
            }
            stopped = wait.state != "none";
        }
        if let Err(message) = analyzer.consume(&ev) {
            return top_failed("memveil top: cannot reduce capture: ", &message);
        }
        if stopped {
            return finish_after_signal(reader, analyzer, opts, seq, watch, -1, "");
        }
        if let Some(outcome) = poll_signal(reader, analyzer, opts, signal, seq, watch) {
            return outcome;
        }
    }
    seq += 1;
    let mut rep = match analyzer.finish(reader.session.window_end_ns, false) {
        Ok(rep) => rep,
        Err(message) => return top_failed("memveil top: ", &analysis_error_text(&message)),
    };
    apply_integrity(
        &mut rep,
        reader.integrity_verified,
        reader.session.integrity.events_bytes,
        reader.session.integrity.line_count,
    );
    apply_commitment(
        &mut rep,
        reader.session.has_commitment,
        reader.commitment_verified,
    );
    if reader.checkpoint_prefix {
        apply_checkpoint(
            &mut rep,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
            reader.unverified_bytes,
        );
        apply_commitment(
            &mut rep,
            reader.session.has_commitment,
            reader.commitment_verified,
        );
    }
    let line = watch.warn_for(&rep);
    if !line.is_empty() {
        let _ = write_stderr(&line);
    }
    if watch.device_unrenderable() {
        // The Mojo block render raises on the undecodable
        // filter after the warn: fail with no stdout.
        return EXIT_INTERNAL;
    }
    diagnose_block(
        &mut rep,
        opts.has_long_lived_after,
        opts.long_lived_after_ns,
    );
    // The final block is always the full report, whatever the
    // refreshes printed.
    let text = match render_block(&rep, false, &watch.filt) {
        Ok(text) => text,
        Err(_) => {
            let _ = write_stderr("memveil top: internal error: cannot render report\n");
            return EXIT_INTERNAL;
        }
    };
    if check_rendered_size(&text, MAX_RENDERED_BYTES).is_err() {
        return top_failed("memveil top: ", "report exceeds size limit");
    }
    if print_block(
        &text,
        seq,
        reader.session.window_end_ns,
        reader.session.window_start_ns,
        &watch.filt,
        opts.millisecond_refreshes(),
    )
    .is_err()
    {
        return EXIT_INTERNAL;
    }
    if reader.checkpoint_prefix {
        return 4;
    }
    exit_for_report(&rep, opts.strict)
}

/// Handle a pending stop signal; None means keep going.
fn poll_signal<A: TopReducer>(
    reader: &mut CaptureReader,
    analyzer: &mut A,
    opts: &TopOptions,
    signal: &mut LiveSignalSource,
    seq: i64,
    watch: &mut FilterWatch,
) -> Option<i64> {
    let got = signal.check();
    if got.state == "none" {
        return None;
    }
    if got.state == "error" {
        return Some(signal_failed(&got.message));
    }
    Some(finish_after_signal(
        reader, analyzer, opts, seq, watch, -1, "",
    ))
}

/// Drain the rest quietly, print the final summary and code.
fn finish_after_signal<A: TopReducer>(
    reader: &mut CaptureReader,
    analyzer: &mut A,
    opts: &TopOptions,
    seq: i64,
    watch: &mut FilterWatch,
    capture_exit: i64,
    retained_path: &str,
) -> i64 {
    loop {
        let more = match reader.has_more() {
            Ok(more) => more,
            Err(e) => return top_read_failed(&e.message),
        };
        if !more {
            break;
        }
        let ev = match reader.next_event() {
            Ok(ev) => ev,
            Err(e) => return top_read_failed(&e.message),
        };
        if let Err(message) = analyzer.consume(&ev) {
            return top_failed("memveil top: cannot reduce capture: ", &message);
        }
    }
    let mut rep = match analyzer.finish(reader.session.window_end_ns, false) {
        Ok(rep) => rep,
        Err(message) => return top_failed("memveil top: ", &analysis_error_text(&message)),
    };
    apply_integrity(
        &mut rep,
        reader.integrity_verified,
        reader.session.integrity.events_bytes,
        reader.session.integrity.line_count,
    );
    apply_commitment(
        &mut rep,
        reader.session.has_commitment,
        reader.commitment_verified,
    );
    if reader.checkpoint_prefix {
        apply_checkpoint(
            &mut rep,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
            reader.unverified_bytes,
        );
        apply_commitment(
            &mut rep,
            reader.session.has_commitment,
            reader.commitment_verified,
        );
    }
    let line = watch.warn_for(&rep);
    if !line.is_empty() {
        let _ = write_stderr(&line);
    }
    if watch.device_unrenderable() {
        // The Mojo block render raises on the undecodable
        // filter after the warn: fail with no stdout.
        return EXIT_INTERNAL;
    }
    diagnose_block(
        &mut rep,
        opts.has_long_lived_after,
        opts.long_lived_after_ns,
    );
    // The final block is always the full report, whatever the
    // refreshes printed.
    let text = match render_block(&rep, false, &watch.filt) {
        Ok(text) => text,
        Err(_) => {
            let _ = write_stderr("memveil top: internal error: cannot render report\n");
            return EXIT_INTERNAL;
        }
    };
    if print_block(
        &text,
        seq + 1,
        reader.session.window_end_ns,
        reader.session.window_start_ns,
        &watch.filt,
        opts.millisecond_refreshes(),
    )
    .is_err()
    {
        if capture_exit >= 0 {
            let _ = write_capture_location(retained_path);
            return capture_exit;
        }
        return EXIT_INTERNAL;
    }
    if reader.checkpoint_prefix {
        return 4;
    }
    exit_for_report(&rep, opts.strict)
}

#[cfg(test)]
mod tests {
    use super::{
        BoundaryCursor, FilterWatch, StdoutSink, TopLiveAnalyzer, TopOptions, WaitSlices,
        diagnose_block, drain, elapsed_label, filter_header_suffix, finish_after_signal,
        finish_live, live_template, parse_top_args, parse_top_args_os, run_top, snapshot_block,
        top_usage, wait_interval,
    };
    use super::{EXIT_INTERNAL, TopOsArgs, TopOsFail};
    use crate::analysis::engine::Analyzer;
    use crate::capture::reader::{ReaderLimits, read_capture};
    use crate::capture::tee::{LiveAnalyzer, RefreshSink};
    use crate::model::event::Event;
    use crate::model::metric::{Finding, Metric};
    use crate::model::report::{Report, apply_integrity};
    use crate::model::session::{DeviceEntry, Session};
    use crate::model::validate::format_u64;
    use crate::platform::clock::MonoClock;
    use crate::platform::reader::read_host_file;
    use crate::platform::signal::LiveSignalSource;
    use crate::platform::test_support::{TestDir, repo_root};
    use crate::render::filter::device_filter_resolves;
    use crate::render::render::render;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn repo(path: &str) -> String {
        repo_root().join(path).to_str().expect("utf-8").to_string()
    }

    #[test]
    fn replay_range_jumps_to_capture_grid_without_walking_early_horizons() {
        let opts = parse_top_args(&args(&[
            "--interval=1ms",
            "--refresh-range=2h:7200002ms",
            "--no-wait",
            "capture",
        ]))
        .expect("replay controls parse");
        let start = 10;
        let mut cursor = BoundaryCursor::for_replay(start, 8_000_000_000_000, &opts);
        let first = start + 7_200_000_000_000;
        assert_eq!(
            cursor.take_replay(u64::MAX),
            Some((start + 1_000_000, false))
        );
        assert_eq!(cursor.take_replay(u64::MAX), Some((first, true)));
        assert_eq!(
            cursor.take_replay(u64::MAX),
            Some((first + 1_000_000, true))
        );
        assert_eq!(
            cursor.take_replay(u64::MAX),
            Some((first + 2_000_000, false))
        );
        assert_eq!(cursor.take_replay(u64::MAX), None);
        assert_eq!(opts.replay_wait_ms(), 0);
    }

    #[test]
    fn replay_range_near_timestamp_limit_never_wraps() {
        let opts = parse_top_args(&args(&[
            "--interval=10ms",
            "--refresh-range=10ms:100ms",
            "capture",
        ]))
        .expect("replay controls parse");
        let start = u64::MAX - 15_000_000;
        let mut cursor = BoundaryCursor::for_replay(start, u64::MAX, &opts);
        assert_eq!(
            cursor.take_replay(u64::MAX),
            Some((start + 10_000_000, true))
        );
        assert!(!cursor.has_due(u64::MAX));
        let cursor = BoundaryCursor::for_replay(u64::MAX - 1, u64::MAX, &opts);
        assert!(!cursor.has_due(u64::MAX));
    }

    #[test]
    fn navigation_controls_use_the_same_text_and_raw_parsers() {
        let words = args(&[
            "--interval=25ms",
            "--refresh-range=0ms:1s",
            "--no-wait",
            "capture",
        ]);
        let got = parse_top_args(&words).expect("text controls parse");
        let raw: Vec<_> = words.into_iter().map(std::ffi::OsString::from).collect();
        let TopOsArgs::Replay(parsed) = parse_top_args_os(&raw).expect("raw controls parse") else {
            panic!("expected a raw replay");
        };
        assert_eq!(parsed.opts.interval_ns, 25_000_000);
        assert_eq!(parsed.opts.refresh_range, got.refresh_range);
        assert!(parsed.opts.no_wait);
        for control in ["--no-wait", "--refresh-range=0:1", "--interval=25ms"] {
            let words = args(&["--output", "capture", control]);
            let got = parse_top_args(&words).expect_err("replay controls must not alter live mode");
            assert!(got.message.contains("require replay DIR"));
            let raw: Vec<_> = words.into_iter().map(std::ffi::OsString::from).collect();
            let Err(TopOsFail::Message(raw_error)) = parse_top_args_os(&raw) else {
                panic!("raw live parser did not refuse replay controls");
            };
            assert_eq!(raw_error.message, got.message);
        }
    }

    #[test]
    fn one_shot_parser_does_not_enter_live_mode_or_ignore_other_replay_controls() {
        let words = args(&["--compare-at=23000ms", "capture"]);
        let parsed = parse_top_args(&words).expect("one-shot replay");
        assert_eq!(parsed.compare_at_ns, [23_000_000_000]);
        let raw: Vec<_> = words.into_iter().map(std::ffi::OsString::from).collect();
        let TopOsArgs::Replay(parsed) = parse_top_args_os(&raw).expect("raw replay") else {
            panic!("expected replay");
        };
        assert_eq!(parsed.opts.compare_at_ns, [23_000_000_000]);

        for words in [
            args(&["--compare-at", "23s", "--output", "capture"]),
            args(&["--compare-at", "23s", "capture", "--strict"]),
            args(&["--compare-at", "23s", "capture", "--interval", "1s"]),
            args(&["--compare-at", "23s", "capture", "--device", "d123"]),
            args(&[
                "--compare-at",
                "23s",
                "capture",
                "--refresh-range",
                "0s:40s",
            ]),
        ] {
            let error = parse_top_args(&words).expect_err("no live or conflicting options");
            let raw: Vec<_> = words.into_iter().map(std::ffi::OsString::from).collect();
            let Err(TopOsFail::Message(raw_error)) = parse_top_args_os(&raw) else {
                panic!("raw parser accepted incompatible options");
            };
            assert_eq!(raw_error.message, error.message);
        }
    }

    #[test]
    fn top_defaults() {
        let opts = parse_top_args(&args(&["capdir"])).expect("dir parses");
        assert_eq!(opts.interval_ns, 1_000_000_000);
        assert!(!opts.has_device);
        assert!(!opts.has_long_lived_after);
        assert_eq!(opts.dir, "capdir");
        assert!(!opts.allow_partial);
        assert!(!opts.strict);
        assert!(!opts.full);
        assert!(!opts.has_output);
        assert_eq!(opts.max_line_bytes, 65536);
        assert_eq!(opts.max_session_bytes, 16777216);
        assert_eq!(opts.max_events_bytes, 1073741824);
    }

    #[test]
    fn top_flags() {
        let opts = parse_top_args(&args(&[
            "--interval",
            "2s",
            "--device",
            "d000001",
            "--long-lived-after",
            "1m",
            "capdir",
        ]))
        .expect("flags parse");
        assert_eq!(opts.interval_ns, 2_000_000_000);
        assert!(opts.has_device);
        assert_eq!(opts.device, "d000001");
        assert!(opts.has_long_lived_after);
        assert_eq!(opts.long_lived_after_ns, 60_000_000_000);
    }

    #[test]
    fn top_flag_eq_forms() {
        let opts = parse_top_args(&args(&["--interval=2s", "capdir"])).expect("eq parses");
        assert_eq!(opts.interval_ns, 2_000_000_000);
        assert_eq!(opts.dir, "capdir");
        let opts = parse_top_args(&args(&["--device=d000001", "capdir"])).expect("eq parses");
        assert!(opts.has_device);
        assert_eq!(opts.device, "d000001");
        let err = parse_top_args(&args(&["--interval=nope", "capdir"]))
            .expect_err("bad eq interval rejects");
        assert!(err.message.starts_with("--interval "), "{}", err.message);
        // A value-position word never splits, even when it
        // spells a known flag inline.
        let err = parse_top_args(&args(&["--device", "--interval=2s"]))
            .expect_err("flag-like device value rejects as dir");
        assert_eq!(err.message, "missing capture directory");
    }

    #[test]
    fn top_arg_errors() {
        let err = parse_top_args(&[]).expect_err("empty rejects");
        assert_eq!(err.message, "missing capture directory");
        let err = parse_top_args(&args(&["--interval", "nope", "capdir"]))
            .expect_err("bad interval rejects");
        assert!(err.message.starts_with("--interval "), "{}", err.message);
        let err = parse_top_args(&args(&["--nope", "capdir"])).expect_err("unknown rejects");
        assert_eq!(err.message, "unknown option: --nope");
        let err = parse_top_args(&args(&["a", "b"])).expect_err("two dirs reject");
        assert_eq!(err.message, "too many arguments");
        let err = parse_top_args(&args(&["--long-lived-after", "0s", "capdir"]))
            .expect_err("zero long-lived rejects");
        assert!(
            err.message.starts_with("--long-lived-after "),
            "{}",
            err.message
        );
    }

    #[test]
    fn top_live_object_optional() {
        let opts = parse_top_args(&args(&["--output", "out"])).expect("live parses");
        assert!(opts.has_output);
        assert_eq!(opts.live.output, "out");
        assert_eq!(opts.live.object, "");
    }

    #[test]
    fn top_live_matrix() {
        // Replay DIR plus live --output refuses.
        let err = parse_top_args(&args(&["capdir", "--output", "out"]))
            .expect_err("replay plus live rejects");
        assert_eq!(err.message, "cannot combine replay DIR with live --output");
        // --allow-partial is replay-only.
        let err = parse_top_args(&args(&["--output", "out", "--allow-partial"]))
            .expect_err("live partial rejects");
        assert_eq!(err.message, "--allow-partial requires replay DIR");
        // --full restores the full report per refresh.
        let opts = parse_top_args(&args(&["--full", "capdir"])).expect("full parses");
        assert!(opts.full);
        // Live flags without --output refuse.
        let err = parse_top_args(&args(&["--profiles-dir", "/alt", "capdir"]))
            .expect_err("replay profiles-dir rejects");
        assert_eq!(err.message, "live options need --output DIR");
        // Live --duration errors surface from the shared parser:
        // one duration grammar, so the error matches report/top.
        let err = parse_top_args(&args(&["--output", "out", "--duration", "nope"]))
            .expect_err("bad live duration rejects");
        assert_eq!(
            err.message,
            "--duration DurationError(message=bad duration: nope)"
        );
        // --strict flows into the live record options.
        let opts = parse_top_args(&args(&["--output", "out", "--strict"])).expect("parses");
        assert!(opts.strict);
        assert!(opts.live.strict);
    }

    #[test]
    fn top_live_flag_eq_forms() {
        let opts = parse_top_args(&args(&["--output=out"])).expect("eq output parses");
        assert!(opts.has_output);
        assert_eq!(opts.live.output, "out");
        // A bad live capability lists the valid IDs in both
        // spellings, through the shared record parser.
        for words in [
            vec!["--output", "out", "--capability", "bogus"],
            vec!["--output=out", "--capability=bogus"],
        ] {
            let err = parse_top_args(&args(&words)).expect_err("bad caps reject");
            assert_eq!(
                err.message,
                "unknown capability: bogus; valid capabilities: attempt-trace, \
                 mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, census, object-lifetimes, dma-paths, shared-buffers, host-interfaces, mapping-inventory, exposure-context, all"
            );
        }
    }

    #[test]
    fn top_live_profiles_dir() {
        let opts = parse_top_args(&args(&[
            "--output",
            "out",
            "--profiles-dir",
            "/alt/profiles",
        ]))
        .expect("parses");
        assert!(opts.has_output);
        assert!(opts.live.has_profiles_dir);
        assert_eq!(opts.live.profiles_dir, "/alt/profiles");
    }

    #[test]
    fn top_replay_refuses_profiles_dir() {
        let err = parse_top_args(&args(&["--profiles-dir", "/alt/profiles", "capdir"]))
            .expect_err("replay profiles-dir rejects");
        assert!(
            err.message.contains("live options need --output"),
            "{}",
            err.message
        );
    }

    #[test]
    fn top_usage_shape() {
        let text = top_usage();
        assert!(text.contains("[--object PATH]"));
        assert!(text.contains("embedded objects"));
        assert!(!text.contains("discover"));
        assert!(text.contains("[--profiles-dir DIR]"));
        assert!(text.contains("[--full]"));
        assert!(text.contains("six-line"));
        assert!(text.starts_with("usage: memveil top [--interval DURATION]"));
    }

    #[test]
    fn elapsed_label_shapes() {
        assert_eq!(elapsed_label(1_000_000_000, 0), "+1.0s");
        assert_eq!(elapsed_label(2_500_000_000, 1_000_000_000), "+1.5s");
        assert_eq!(elapsed_label(200, 100), "+0.0s");
        assert_eq!(elapsed_label(100, 200), "+0.0s");
        assert_eq!(elapsed_label(u64::MAX, 0), "+18446744073.7s");
    }

    fn os(words: &[&[u8]]) -> Vec<std::ffi::OsString> {
        use std::os::unix::ffi::OsStringExt;
        words
            .iter()
            .map(|w| std::ffi::OsString::from_vec(w.to_vec()))
            .collect()
    }

    #[test]
    fn top_os_parse_matches_str_parse() {
        // Differential pin: the byte parser records the &str
        // parser's own replay options on every ASCII shape, so a
        // non-UTF-8 directory replays exactly like its UTF-8 twin.
        for words in [
            vec!["capdir"],
            vec![
                "--interval",
                "2s",
                "--device",
                "dev-1",
                "--strict",
                "--allow-partial",
                "capdir",
            ],
            vec![
                "--long-lived-after",
                "1h",
                "--max-line-bytes",
                "64",
                "--max-session-bytes",
                "128",
                "--max-events-bytes",
                "256",
                "capdir",
            ],
            vec!["--full", "--device", "d", "capdir"],
            vec!["--interval=2s", "--device=d", "capdir"],
        ] {
            let text: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            let mut want = parse_top_args(&text).expect("str parses");
            // The byte parser keeps the directory raw; the decoded
            // options must otherwise match exactly.
            want.dir.clear();
            let raw: Vec<&[u8]> = words.iter().map(|w| w.as_bytes()).collect();
            match parse_top_args_os(&os(&raw)).expect("os parses") {
                TopOsArgs::Replay(got) => {
                    assert_eq!(got.opts, want);
                    assert_eq!(got.dir_os.to_str(), Some("capdir"));
                }
                TopOsArgs::Live => panic!("{words:?} must replay, not live"),
            }
        }
        // Error precedence matches too: the first bad word wins
        // in both spellings.
        for words in [
            vec!["--interval", "nope", "capdir"],
            vec!["--nope", "capdir"],
            vec!["--compact", "capdir"],
            vec!["a", "b"],
            vec!["--profiles-dir", "/alt", "capdir"],
            vec!["--max-events-bytes", "99999999999", "capdir"],
            vec!["--long-lived-after", "0s", "capdir"],
        ] {
            let text: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            let want = parse_top_args(&text).expect_err("str rejects").message;
            let raw: Vec<&[u8]> = words.iter().map(|w| w.as_bytes()).collect();
            match parse_top_args_os(&os(&raw)) {
                Err(TopOsFail::Message(e)) => assert_eq!(e.message, want),
                _ => panic!("os must reject {words:?} with a message"),
            }
        }
    }

    #[test]
    fn top_os_parse_non_utf8_shapes() {
        // Values the diagnostics would echo silence the run when
        // they cannot decode; values that never echo parse as
        // bytes; the directory and device keep their raw bytes.
        for words in [
            vec![b"--interval".as_slice(), b"\xff", b"cap"],
            vec![b"--long-lived-after", b"\xff", b"cap"],
            vec![b"--bogus\xff", b"cap"],
            vec![b"-\xff", b"cap"],
        ] {
            assert!(
                matches!(parse_top_args_os(&os(&words)), Err(TopOsFail::Silent)),
                "{words:?} must silence"
            );
        }
        match parse_top_args_os(&os(&[b"--max-events-bytes", b"\xff", b"cap"])) {
            Err(TopOsFail::Message(e)) => {
                assert_eq!(e.message, "--max-events-bytes needs a decimal value");
            }
            _ => panic!("non-UTF-8 limit must fail as bad decimal"),
        }
        // A non-UTF-8 device parses: it fails at the first block,
        // exactly like Mojo, not at parse time.
        match parse_top_args_os(&os(&[b"--device", b"\xff", b"d\xff"])) {
            Ok(TopOsArgs::Replay(got)) => {
                assert!(got.opts.has_device);
                assert_eq!(got.device_os.as_ref().expect("raw device").to_str(), None);
                assert_eq!(got.dir_os.to_str(), None);
            }
            _ => panic!("raw device and dir must parse to replay"),
        }
    }

    #[test]
    fn top_os_live_shapes_stay_usage() {
        // Live checks fire before any collection in both
        // spellings; a live run keeps text words and stays a
        // usage error.
        for words in [
            vec![b"--output".as_slice(), b"out", b"--allow-partial"],
            vec![b"cap", b"--output", b"out"],
            vec![b"d\xff", b"--output", b"out"],
        ] {
            let text: Vec<String> = words
                .iter()
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect();
            let str_message = match parse_top_args(&text) {
                Err(e) => e.message,
                Ok(_) => panic!("{words:?} must reject in the str parser"),
            };
            match parse_top_args_os(&os(&words)) {
                Err(TopOsFail::Message(e)) => assert_eq!(e.message, str_message),
                _ => panic!("{words:?} must reject with a message"),
            }
        }
        for words in [
            vec![b"--output".as_slice(), b"out"],
            vec![b"--output".as_slice(), b"o\xff"],
            vec![b"--output".as_slice(), b"out", b"--device", b"\xff"],
        ] {
            assert!(
                matches!(parse_top_args_os(&os(&words)), Ok(TopOsArgs::Live)),
                "{words:?} must stay live"
            );
        }
    }

    #[test]
    fn top_verb_usage_survives_trusted_writer_byte_exact() {
        // The raw live arm prints usage to stderr through the
        // trusted writer, which must preserve it byte for byte, so
        // that usage error equals `top --help` stdout.
        use crate::cli::report::neutralize_controls;
        let text = top_usage();
        assert_eq!(neutralize_controls(&text), text);
    }

    #[test]
    fn top_os_empty_positional_matches_str_parse() {
        // Mojo keys its positional rule on `dir != ""`, so an
        // empty word never claims the directory: option-only
        // lines read as missing, and a later word still takes it.
        for words in [
            vec![b"".as_slice(), b"--device".as_slice(), b"\xff".as_slice()],
            vec![b"".as_slice(), b"--duration".as_slice(), b"\xff".as_slice()],
            vec![b"".as_slice()],
        ] {
            match parse_top_args_os(&os(&words)) {
                Err(TopOsFail::Message(e)) => {
                    assert_eq!(e.message, "missing capture directory")
                }
                _ => panic!("{words:?} must read as missing"),
            }
        }
        // A non-empty directory still refuses a second word.
        match parse_top_args_os(&os(&[b"\xff".as_slice(), b"".as_slice()])) {
            Err(TopOsFail::Message(e)) => assert_eq!(e.message, "too many arguments"),
            _ => panic!("second positional must reject"),
        }
        // An empty word plus live --output stays live (no replay
        // DIR to combine), exactly like the &str parser; a later
        // word still claims the replay directory in both.
        assert!(
            matches!(
                parse_top_args_os(&os(&[
                    b"".as_slice(),
                    b"--output".as_slice(),
                    b"out".as_slice()
                ])),
                Ok(TopOsArgs::Live)
            ),
            "empty dir plus --output must stay live"
        );
        let live = parse_top_args(&args(&["", "--output", "out"])).expect("str stays live");
        assert!(live.has_output);
        let mut want = parse_top_args(&args(&["", "capdir"])).expect("str claims the later word");
        assert_eq!(want.dir, "capdir");
        want.dir.clear();
        match parse_top_args_os(&os(&[b"".as_slice(), b"capdir".as_slice()])) {
            Ok(TopOsArgs::Replay(got)) => {
                assert_eq!(got.opts, want);
                assert_eq!(got.dir_os.to_str(), Some("capdir"));
            }
            _ => panic!("later word must claim the replay dir"),
        }
    }

    #[test]
    fn top_unrenderable_device_warns_blank_then_fails() {
        // A non-UTF-8 filter warns once with a blanked echo and
        // fails the first block with no stdout, exactly like the
        // Mojo block render raise; event errors before the first
        // block still win (pinned live against Mojo).
        let opts = parse_top_args(&args(&["--device", "d", "capdir"])).expect("parses");
        let mut watch = FilterWatch::new(&opts);
        assert!(!watch.device_unrenderable());
        watch.mark_device_unrenderable();
        assert!(watch.device_unrenderable());
        let rep = Report::default();
        assert_eq!(
            watch.warn_for(&rep),
            "memveil top: --device '' matches no known device\n"
        );
        assert_eq!(watch.warn_for(&rep), "");
        // A resolving UTF-8 filter is untouched by the latch.
        let plain = parse_top_args(&args(&["capdir"])).expect("parses");
        let mut watch = FilterWatch::new(&plain);
        assert_eq!(watch.warn_for(&rep), "");
    }

    struct SnapshotStub;

    impl super::TopReducer for SnapshotStub {
        fn consume(&mut self, _ev: &Event) -> Result<(), String> {
            Ok(())
        }

        fn snapshot(&mut self, _horizon_ns: u64, _partial: bool) -> Result<Report, String> {
            Ok(Report::default())
        }

        fn finish(&mut self, _end_ns: u64, _partial: bool) -> Result<Report, String> {
            Ok(Report::default())
        }
    }

    #[test]
    fn top_unrenderable_snapshot_block_fails_internal() {
        // The refresh path fails 1 after the warn without
        // rendering or printing; the stderr line itself is
        // pinned live against Mojo.
        let opts = parse_top_args(&args(&["--device", "d", "capdir"])).expect("parses");
        let mut watch = FilterWatch::new(&opts);
        watch.mark_device_unrenderable();
        let mut stub = SnapshotStub;
        assert_eq!(
            snapshot_block(&mut stub, &opts, 1, 1, &mut watch, 0),
            EXIT_INTERNAL
        );
        assert!(watch.device_unrenderable());
    }

    #[test]
    fn boundaries() {
        let mut cur = BoundaryCursor::new(0, 2_300_000_000, 1_000_000_000);
        assert!(!cur.has_due(999_999_999));
        assert!(cur.has_due(1_000_000_000));
        assert_eq!(cur.pop(), 1_000_000_000);
        assert!(!cur.has_due(1_999_999_999));
        assert!(cur.has_due(2_000_000_000));
        assert_eq!(cur.pop(), 2_000_000_000);
        assert!(!cur.has_due(u64::MAX));
        let none = BoundaryCursor::new(500, 500, 1_000_000_000);
        assert!(!none.has_due(u64::MAX));
        let short = BoundaryCursor::new(0, 999, 1_000_000_000);
        assert!(!short.has_due(u64::MAX));
        let zero = BoundaryCursor::new(0, 2_300_000_000, 0);
        assert!(!zero.has_due(u64::MAX));
    }

    #[test]
    fn cursor_streams_long_window() {
        let mut cur = BoundaryCursor::new(0, u64::MAX, 1);
        assert!(!cur.has_due(0));
        assert!(cur.has_due(1));
        assert_eq!(cur.pop(), 1);
        assert_eq!(cur.pop(), 2);
        assert_eq!(cur.pop(), 3);
        assert!(cur.has_due(4));
    }

    #[test]
    fn wait_slices_bounded() {
        let mut parts = WaitSlices::new(250);
        assert!(parts.has_more());
        assert_eq!(parts.take(), 100);
        assert!(parts.has_more());
        assert_eq!(parts.take(), 100);
        assert!(parts.has_more());
        assert_eq!(parts.take(), 50);
        assert!(!parts.has_more());
        assert!(!WaitSlices::new(0).has_more());
        assert!(!WaitSlices::new(-5).has_more());
        let mut hour = WaitSlices::new(3_600_000);
        let mut count = 0;
        let mut total = 0;
        while hour.has_more() {
            let s = hour.take();
            assert!(s <= 100);
            count += 1;
            total += s;
        }
        assert_eq!(count, 36000);
        assert_eq!(total, 3600000);
    }

    #[test]
    fn wait_slices_stream_huge() {
        let mut big = WaitSlices::new(1_000_000_000_000);
        assert!(big.has_more());
        assert_eq!(big.take(), 100);
        assert_eq!(big.take(), 100);
        assert_eq!(big.take(), 100);
        assert!(big.has_more());
    }

    #[test]
    fn wait_interval_quiet_waits_full() {
        let mut clock = MonoClock::new();
        let mut src = LiveSignalSource::new();
        assert!(src.setup().ok);
        let got = wait_interval(&mut clock, &mut src, 0);
        assert_eq!(got.state, "none");
        src.teardown();
    }

    #[test]
    fn wait_interval_polls_before_sleep() {
        // A raise() in a multithreaded harness could land on a sibling
        // thread, so the pending-signal case runs isolated in a child.
        if std::env::var("MEMVEIL_TOP_WAIT_CHILD").is_ok() {
            let mut clock = MonoClock::new();
            let mut src = LiveSignalSource::new();
            assert!(src.setup().ok);
            // SAFETY: libc raise of SIGINT to this single-threaded child.
            unsafe {
                libc::raise(libc::SIGINT);
            }
            let got = wait_interval(&mut clock, &mut src, 3_600_000);
            src.teardown();
            std::process::exit(i32::from(got.state != "pending"));
        }
        let exe = std::env::current_exe().expect("test binary path resolves");
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("cli::top::tests::wait_interval_polls_before_sleep")
            .arg("--nocapture")
            .env("MEMVEIL_TOP_WAIT_CHILD", "1")
            .output()
            .expect("child re-exec runs");
        assert_eq!(out.status.code(), Some(0));
    }

    fn sink_attempt(op: &str, seq: u64, ts: u64) -> Event {
        Event {
            session_id: "sinkprobe".to_string(),
            seq,
            ts_ns: ts,
            kind: "bounce_attempt".to_string(),
            source_hook: "h".to_string(),
            source_backend: "test".to_string(),
            source_profile_id: "p1".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            bounce: crate::model::event::BounceAttempt {
                device_id: "d1".to_string(),
                requested_bytes: 4096,
                operation_id: op.to_string(),
                ..crate::model::event::BounceAttempt::default()
            },
            ..Event::default()
        }
    }

    fn sink_report(horizon: u64) -> Report {
        let mut s = live_template("");
        s.window_start_ns = 100;
        s.window_end_ns = u64::MAX;
        let mut a = Analyzer::new(s);
        a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
        a.consume(&sink_attempt("op2", 1, 200)).expect("consume");
        a.snapshot(horizon, false).expect("snapshot")
    }

    fn sink_report_dev(horizon: u64) -> Report {
        let mut s = live_template("");
        s.window_start_ns = 100;
        s.window_end_ns = u64::MAX;
        let mut a = Analyzer::new(s);
        a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
        let mut e1 = sink_attempt("op2", 1, 200);
        e1.bounce.device_id = "d2".to_string();
        a.consume(&e1).expect("consume");
        a.snapshot(horizon, false).expect("snapshot")
    }

    fn block_want(seq: i64, horizon: u64, filt: &str) -> String {
        let mut oracle = sink_report(horizon);
        apply_integrity(&mut oracle, false, 0, 0);
        oracle.integrity_context = "live stream".to_string();
        diagnose_block(&mut oracle, false, 0);
        let text = render(&oracle, "text", filt).expect("render");
        let mut head = format!(
            "--- refresh {seq} @ {} ns ({}) ---",
            format_u64(horizon),
            elapsed_label(horizon, oracle.window_start_ns)
        );
        if !filt.is_empty() {
            head.push_str(&format!(" [device: {filt}]"));
        }
        head.push('\n');
        let mut want = head + &text;
        let raw = text.as_bytes();
        if raw.is_empty() || raw[raw.len() - 1] != 0x0a {
            want.push('\n');
        }
        want
    }

    /// Run one stdout-capturing child of this test binary; the child
    /// redirects its own descriptors into the scratch dir and asserts.
    fn run_child(test: &str, scratch: &TestDir) {
        let exe = std::env::current_exe().expect("test binary path resolves");
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg(format!("cli::top::tests::{test}"))
            .arg("--nocapture")
            .env("MEMVEIL_TOP_CHILD", test)
            .env("MEMVEIL_TOP_SCRATCH", scratch.as_str())
            .output()
            .expect("child re-exec runs");
        assert_eq!(
            out.status.code(),
            Some(0),
            "child {test}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn child_scratch() -> Option<String> {
        std::env::var("MEMVEIL_TOP_SCRATCH").ok()
    }

    fn redirect_fd(fd: i32, path: &str) -> i32 {
        use std::os::unix::io::AsRawFd;
        // SAFETY: dup of a live test descriptor.
        let saved = unsafe { libc::dup(fd) };
        assert!(saved >= 0);
        let file = std::fs::File::create(path).expect("scratch file");
        // SAFETY: dup2 onto the stdio descriptor, then close ours.
        let moved = unsafe { libc::dup2(file.as_raw_fd(), fd) };
        assert!(moved >= 0);
        saved
    }

    fn restore_fd(fd: i32, saved: i32) {
        // SAFETY: restore the saved descriptor, then close it.
        unsafe {
            libc::dup2(saved, fd);
            libc::close(saved);
        }
    }

    fn read_scratch(path: &str) -> String {
        String::from_utf8(read_host_file(path, "out", 1048576).expect("read back")).expect("utf-8")
    }

    #[test]
    fn sink_emits_numbered_block() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions {
                full: true,
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report(200);
            let want = block_want(1, 200, "");
            let saved = redirect_fd(1, &out);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved);
            assert!(ok);
            assert_eq!(read_scratch(&out), want);
            return;
        }
        run_child("sink_emits_numbered_block", &scratch);
    }

    #[test]
    fn sink_device_filter_displays() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d1".to_string(),
                full: true,
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report(200);
            let want = block_want(1, 200, "d1");
            let saved = redirect_fd(1, &out);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved);
            assert!(ok);
            assert_eq!(read_scratch(&out), want);
            return;
        }
        run_child("sink_device_filter_displays", &scratch);
    }

    #[test]
    fn sink_seq_increments() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions {
                full: true,
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let first = sink_report(100);
            let second = sink_report(200);
            let want = block_want(1, 100, "") + &block_want(2, 200, "");
            let saved = redirect_fd(1, &out);
            let ok0 = sink.emit(first, 100);
            let ok1 = sink.emit(second, 200);
            restore_fd(1, saved);
            assert!(ok0);
            assert!(ok1);
            assert_eq!(read_scratch(&out), want);
            return;
        }
        run_child("sink_seq_increments", &scratch);
    }

    #[test]
    fn sink_emits_compact_by_default() {
        // Default options print headlines, not the full report;
        // --full restores the full block.
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions::default();
            let mut sink = StdoutSink::new(&opts);
            assert!(sink.compact);
            let saved = redirect_fd(1, &out);
            let ok = sink.emit(sink_report(200), 200);
            restore_fd(1, saved);
            assert!(ok);
            let text = read_scratch(&out);
            assert!(text.contains("attempts: "));
            assert!(!text.contains("memveil report "));
            assert!(!text.contains("metrics ("));
            let full_opts = TopOptions {
                full: true,
                ..TopOptions::default()
            };
            let full_sink = StdoutSink::new(&full_opts);
            assert!(!full_sink.compact);
            return;
        }
        run_child("sink_emits_compact_by_default", &scratch);
    }

    #[test]
    fn sink_filter_matches_replay_render() {
        // The live sink and the replay block printer share the
        // diagnose-plus-render path; only the stream label differs.
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let live_out = format!("{dir}/live.txt");
            let replay_out = format!("{dir}/replay.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d1".to_string(),
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report_dev(200);
            let saved = redirect_fd(1, &live_out);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved);
            assert!(ok);
            let mut s = live_template("");
            s.window_start_ns = 100;
            s.window_end_ns = u64::MAX;
            let mut a = Analyzer::new(s);
            a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
            let mut e1 = sink_attempt("op2", 1, 200);
            e1.bounce.device_id = "d2".to_string();
            a.consume(&e1).expect("consume");
            let mut watch = FilterWatch::new(&opts);
            let saved2 = redirect_fd(1, &replay_out);
            let rc = snapshot_block(&mut a, &opts, 200, 1, &mut watch, 100);
            restore_fd(1, saved2);
            assert_eq!(rc, 0);
            let live_text = read_scratch(&live_out);
            let replay_text = read_scratch(&replay_out);
            assert!(live_text.contains("integrity: unverified live stream"));
            assert!(replay_text.contains("integrity: unverified replay prefix"));
            assert!(!live_text.contains("checkpoint_prefix"));
            assert!(!live_text.contains(": complete_for_scope loss="));
            assert!(!live_text.contains(", complete_for_scope,"));
            assert_eq!(
                live_text.replace(
                    "unverified live stream",
                    "unverified replay prefix (file order)"
                ),
                replay_text
            );
            return;
        }
        run_child("sink_filter_matches_replay_render", &scratch);
    }

    #[test]
    fn live_view_shows_mappings_before_the_first_release() {
        let mut s = live_template("attempt-trace,mapping-lifecycle,copy-actual");
        s.window_start_ns = 100;
        let mut a = Analyzer::new(s);
        a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
        a.consume(&refresh_map("op1", "m1", 150, 1))
            .expect("consume");
        let rep = a.snapshot(200, false).expect("snapshot");
        assert_eq!(rep.q_correlation.status, "complete_for_scope");
        assert!(!rep.q_correlation.has_loss_count);
        assert_eq!(rep.q_correlation.scope, "live prefix");
        let live = refresh_find(&rep.metrics, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.value, 4096);

        // A copy without a mapping says nothing about the mappings.
        let mut copy = unobserved_copy();
        copy.seq = 2;
        copy.ts_ns = 210;
        copy.source_measurement = "observed".to_string();
        copy.source_correlation = "unpaired".to_string();
        copy.copy.direction = "original_to_bounce".to_string();
        a.consume(&copy).expect("consume");
        let rep = a.snapshot(300, false).expect("snapshot");
        assert_eq!(rep.q_correlation.status, "partial");
        assert_eq!(rep.q_corr_mapping.status, "complete_for_scope");
        assert_eq!(rep.q_corr_copy.status, "partial");
        assert_eq!(
            refresh_find(&rep.metrics, "live_observed_allocation_bytes").value,
            4096
        );
    }

    #[test]
    fn live_view_keeps_mappings_after_a_failed_map() {
        let mut s = live_template("attempt-trace,mapping-lifecycle,copy-actual");
        s.window_start_ns = 100;
        let mut a = Analyzer::new(s);
        a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
        a.consume(&refresh_map("op1", "m1", 150, 1))
            .expect("consume");
        // The recorder writes a full pool as a failure without a pair.
        let mut failed = refresh_map("op2", "", 160, 2);
        failed.source_correlation = "unpaired".to_string();
        failed.map_result.success = false;
        failed.map_result.has_mapping_id = false;
        failed.map_result.has_mapped_bytes = false;
        failed.map_result.mapped_bytes = 0;
        a.consume(&failed).expect("consume");
        // Every later refresh, not only the first.
        for (now, age) in [(200, 50), (300, 150)] {
            let rep = a.snapshot(now, false).expect("snapshot");
            for (name, want) in [
                ("live_observed_allocation_bytes", 4096),
                ("open_mappings", 1),
                ("peak_live_observed_allocation_bytes", 4096),
                ("oldest_open_mapping_age_ns", age),
                ("failed_allocations", 1),
            ] {
                let row = refresh_find(&rep.metrics, name);
                assert!(row.has_value, "{name}");
                assert_eq!(row.value, want, "{name}");
                assert_eq!(row.coverage, "partial", "{name}");
            }
        }
    }

    fn live_prefix_report() -> Report {
        let mut s = live_template("");
        s.window_start_ns = 100;
        s.window_end_ns = u64::MAX;
        let mut a = Analyzer::new(s);
        a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
        a.snapshot(200, false).expect("snapshot")
    }

    #[test]
    fn live_refresh_header_lines() {
        let text = render(&live_prefix_report(), "text", "").expect("render");
        for want in [
            "(live, engine ",
            "window: [100,200)",
            "duration: 0.000000100 s (100 ns)",
            "environment: mode=unknown detection=unverified attestation=not_performed (recorded, not verified by memveil) evidence=0",
            "recorded kernel.release: unavailable (no captured provenance)",
            "recorded profile.decision: unavailable (no captured provenance)",
            "recorded measurement_scope: unavailable (no captured provenance)",
        ] {
            assert!(text.contains(want), "missing {want}");
        }
        let md = render(&live_prefix_report(), "markdown", "").expect("render");
        for want in [
            "- synthetic: no",
            "- window: [100,200)",
            "- duration: 0.000000100 s (100 ns)",
            "- environment: mode=unknown detection=unverified attestation=not_performed (recorded, not verified by memveil) evidence=0",
            "- recorded kernel.release: unavailable (no captured provenance)",
            "- recorded profile.decision: unavailable (no captured provenance)",
            "- recorded measurement\\_scope: unavailable (no captured provenance)",
        ] {
            assert!(md.contains(want), "missing {want}");
        }
    }

    #[test]
    fn sink_full_stdout_refuses() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let opts = TopOptions::default();
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report(200);
            // SAFETY: dup of fd 1 in this single-purpose child.
            let saved = unsafe { libc::dup(1) };
            assert!(saved >= 0);
            let full = std::fs::File::create("/dev/full").expect("open /dev/full");
            use std::os::unix::io::AsRawFd;
            // SAFETY: dup2 /dev/full onto fd 1.
            let moved = unsafe { libc::dup2(full.as_raw_fd(), 1) };
            assert!(moved >= 0);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved);
            assert!(!ok);
            return;
        }
        run_child("sink_full_stdout_refuses", &scratch);
    }

    #[test]
    fn live_template_provisional() {
        let s = live_template("");
        assert_eq!(s.cap_bounce_attempts.status, "partial");
        assert_eq!(s.capture_mode, "live");
        assert!(!s.synthetic);
        assert!(!s.finalized);
        assert!(!s.has_filter_device);
        assert!(!s.baseline_complete);
        assert_eq!(s.baseline_region_count, 0);
        assert!(s.baseline_regions.is_empty());
        assert_eq!(s.window_start_ns, 0);
        assert_eq!(s.window_end_ns, u64::MAX);
        for q in [
            &s.q_detail,
            &s.q_aggregate,
            &s.q_correlation,
            &s.q_corr_mapping,
            &s.q_corr_copy,
            &s.q_corr_sync,
            &s.q_terminal,
        ] {
            assert_eq!(q.status, "complete_for_scope");
            assert!(!q.has_loss_count);
            assert_eq!(q.scope, "live prefix");
            assert_eq!(
                q.reason,
                "provisional: producer loss unknown until finalize"
            );
        }
        assert_eq!(s.q_baseline.status, "not_applicable");
        assert_eq!(s.q_baseline.scope, "attempt metrics");
        assert_eq!(s.q_baseline.reason, "Attempt metrics need no baseline.");
        assert_eq!(s.product_name, "memveil");
        assert!(!s.product_version.is_empty());
    }

    #[test]
    fn live_template_follows_selection() {
        // The attempt row follows the live selection:
        // exposure-only refreshes carry unavailable, never
        // valued zeros off an empty row.
        let census = live_template("census");
        assert_eq!(census.cap_bounce_attempts.status, "unavailable");
        let mixed = live_template("attempt-trace,census");
        assert_eq!(mixed.cap_bounce_attempts.status, "partial");
        assert_eq!(mixed.cap_mapping_lifecycle.status, "");
        let all = live_template("all");
        assert_eq!(all.cap_bounce_attempts.status, "partial");
        assert_eq!(all.cap_mapping_lifecycle.status, "partial");
    }

    #[test]
    fn finish_live_forwards_byte_budget() {
        // The final live replay covers the collection budget, not
        // just the replay cap.
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let cap = repo("tests/fixtures/attempts");
            let events =
                read_host_file(&format!("{cap}/events.ndjson"), "events", 1048576).expect("events");
            let size = events.len();
            assert!(size > 64);
            let opts = TopOptions {
                max_events_bytes: size / 2,
                live: crate::capture::run::RecordOptions {
                    max_events_bytes: (size * 2) as u64,
                    ..crate::capture::run::RecordOptions::default()
                },
                ..TopOptions::default()
            };
            let saved = redirect_fd(1, &out);
            let rc = finish_live(&cap, &opts, 0, 0);
            restore_fd(1, saved);
            assert_eq!(rc, 0);
            assert!(read_scratch(&out).starts_with("--- refresh 1 @ "));
            return;
        }
        run_child("finish_live_forwards_byte_budget", &scratch);
    }

    #[test]
    fn sink_warns_once_for_unknown_device() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: "nope".to_string(),
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep0 = sink_report_dev(300);
            let rep1 = sink_report_dev(400);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let r0 = sink.emit(rep0, 300);
            let r1 = sink.emit(rep1, 400);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert!(r0);
            assert!(r1);
            assert!(read_scratch(&out).starts_with("--- refresh 1 @ "));
            assert_eq!(
                read_scratch(&err),
                "memveil top: --device 'nope' matches no known device\n"
            );
            return;
        }
        run_child("sink_warns_once_for_unknown_device", &scratch);
    }

    #[test]
    fn sink_known_device_filter_is_quiet() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d2".to_string(),
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report_dev(300);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let ok = sink.emit(rep, 300);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert!(ok);
            assert_eq!(read_scratch(&err), "");
            return;
        }
        run_child("sink_known_device_filter_is_quiet", &scratch);
    }

    #[test]
    fn filter_resolves_catalog_id_and_name() {
        let mut rep = Report::default();
        rep.devices.push(DeviceEntry {
            device_id: "d9".to_string(),
            name: "disk9".to_string(),
            ..DeviceEntry::default()
        });
        assert!(device_filter_resolves(&rep, ""));
        assert!(device_filter_resolves(&rep, "d9"));
        assert!(device_filter_resolves(&rep, "disk9"));
        assert!(!device_filter_resolves(&rep, "nope"));
    }

    #[test]
    fn filter_resolves_observed_metric_id() {
        let rep = sink_report_dev(300);
        assert!(device_filter_resolves(&rep, "d1"));
        assert!(device_filter_resolves(&rep, "d2"));
        assert!(!device_filter_resolves(&rep, "nope"));
    }

    fn refresh_session() -> Session {
        let mut s = Session {
            session_id: "refresh".to_string(),
            synthetic: true,
            product_version: "0.0.0".to_string(),
            env_mode: "unknown".to_string(),
            env_detection: "unverified".to_string(),
            env_attestation: "not_performed".to_string(),
            capture_mode: "replay".to_string(),
            window_start_ns: 100,
            window_end_ns: 1000,
            finalized: true,
            ..Session::default()
        };
        for q in [
            &mut s.q_detail,
            &mut s.q_aggregate,
            &mut s.q_correlation,
            &mut s.q_corr_mapping,
            &mut s.q_corr_copy,
            &mut s.q_corr_sync,
            &mut s.q_terminal,
        ] {
            q.status = "complete_for_scope".to_string();
            q.has_loss_count = true;
            q.loss_count = 0;
            q.scope = "sc".to_string();
            q.reason = "rs".to_string();
        }
        s.q_baseline.status = "not_applicable".to_string();
        s.q_baseline.scope = "sc".to_string();
        s.q_baseline.reason = "rs".to_string();
        s
    }

    fn refresh_map(op: &str, mapping: &str, ts: u64, seq: u64) -> Event {
        Event {
            session_id: "refresh".to_string(),
            seq,
            ts_ns: ts,
            kind: "map_result".to_string(),
            source_hook: "h".to_string(),
            source_backend: "test".to_string(),
            source_profile_id: "p1".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            map_result: crate::model::event::MapResult {
                operation_id: op.to_string(),
                success: true,
                has_mapping_id: true,
                mapping_id: mapping.to_string(),
                has_mapped_bytes: true,
                mapped_bytes: 4096,
                ..crate::model::event::MapResult::default()
            },
            ..Event::default()
        }
    }

    fn refresh_pool(pool: &str, seq: u64, ts: u64) -> Event {
        Event {
            session_id: "refresh".to_string(),
            seq,
            ts_ns: ts,
            kind: "pool_sample".to_string(),
            source_hook: "h".to_string(),
            source_backend: "test".to_string(),
            source_profile_id: "p1".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            pool: crate::model::event::PoolSample {
                pool_id: pool.to_string(),
                has_used: true,
                used_bytes: 900,
                has_capacity: true,
                capacity_bytes: 1000,
                unit: "bytes".to_string(),
                ..crate::model::event::PoolSample::default()
            },
            ..Event::default()
        }
    }

    fn refresh_find(rows: &[Metric], name: &str) -> Metric {
        rows.iter()
            .find(|m| m.name == name && !m.has_device_id && !m.has_pool_id)
            .unwrap_or_else(|| panic!("metric not found: {name}"))
            .clone()
    }

    fn refresh_find_pool(rows: &[Metric], name: &str, pool: &str) -> Metric {
        rows.iter()
            .find(|m| m.name == name && m.has_pool_id && m.pool_id == pool)
            .unwrap_or_else(|| panic!("pool metric not found: {name}"))
            .clone()
    }

    #[test]
    fn refresh_snapshots_preserve_later_facts() {
        let mut probed = Analyzer::new(refresh_session());
        probed
            .consume(&sink_attempt("op1", 0, 100))
            .expect("consume");
        probed
            .consume(&refresh_map("op1", "m1", 150, 1))
            .expect("consume");
        probed
            .consume(&refresh_pool("p1", 2, 160))
            .expect("consume");
        probed
            .consume(&refresh_pool("p1", 3, 170))
            .expect("consume");
        probed.snapshot(300, false).expect("snapshot");
        probed.snapshot(500, true).expect("snapshot");
        probed
            .consume(&refresh_pool("p1", 4, 180))
            .expect("consume");
        probed.snapshot(700, false).expect("snapshot");
        let fin = probed.finish(1000, false).expect("finish");
        let mut fresh = Analyzer::new(refresh_session());
        fresh
            .consume(&sink_attempt("op1", 0, 100))
            .expect("consume");
        fresh
            .consume(&refresh_map("op1", "m1", 150, 1))
            .expect("consume");
        fresh.consume(&refresh_pool("p1", 2, 160)).expect("consume");
        fresh.consume(&refresh_pool("p1", 3, 170)).expect("consume");
        fresh.consume(&refresh_pool("p1", 4, 180)).expect("consume");
        let want = fresh.finish(1000, false).expect("finish");
        assert_eq!(fin.metrics.len(), want.metrics.len());
        for (got, exp) in fin.metrics.iter().zip(want.metrics.iter()) {
            assert_eq!(got.name, exp.name);
            assert_eq!(got.has_value, exp.has_value);
            if got.has_value {
                assert_eq!(got.value, exp.value);
            }
            assert_eq!(got.coverage, exp.coverage);
        }
        let live = refresh_find(&fin.metrics, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.value, 4096);
        let streak = refresh_find_pool(&fin.metrics, "pool_pressure_samples", "p1");
        assert_eq!(streak.value, 3);
    }

    #[test]
    fn filter_suffix_clean() {
        assert_eq!(filter_header_suffix(""), "");
        assert_eq!(filter_header_suffix("d1"), " [device: d1]");
    }

    fn hostile_filter() -> String {
        String::from_utf8(vec![
            0x61, 0x1b, 0x5b, 0x32, 0x4a, 0x0a, 0x62, 0x09, 0x63, 0x0d, 0x64, 0x07, 0x65, 0x7f,
            0x66,
        ])
        .expect("utf-8")
    }

    fn hostile_escaped() -> String {
        "a�[2J\\nb\\tc\\rd�e�f".to_string()
    }

    #[test]
    fn filter_suffix_escapes_controls() {
        assert_eq!(
            filter_header_suffix(&hostile_filter()),
            format!(" [device: {}]", hostile_escaped())
        );
    }

    #[test]
    fn sink_header_displays_filter() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d1".to_string(),
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report(200);
            let saved = redirect_fd(1, &out);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved);
            assert!(ok);
            let text = read_scratch(&out);
            let head = text.split('\n').next().expect("header");
            assert_eq!(head, "--- refresh 1 @ 200 ns (+0.0s) --- [device: d1]");
            return;
        }
        run_child("sink_header_displays_filter", &scratch);
    }

    #[test]
    fn sink_header_escapes_hostile_filter() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: hostile_filter(),
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep = sink_report(200);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert!(ok);
            let text = read_scratch(&out);
            let head = text.split('\n').next().expect("header");
            assert_eq!(
                head,
                format!(
                    "--- refresh 1 @ 200 ns (+0.0s) --- [device: {}]",
                    hostile_escaped()
                )
            );
            assert!(!text.as_bytes().contains(&0x1b));
            assert!(!text.as_bytes().contains(&0x7f));
            assert_eq!(
                read_scratch(&err),
                format!(
                    "memveil top: --device '{}' matches no known device\n",
                    hostile_escaped()
                )
            );
            return;
        }
        run_child("sink_header_escapes_hostile_filter", &scratch);
    }

    fn snapshot_analyzer() -> Analyzer {
        let mut s = live_template("");
        s.window_start_ns = 100;
        s.window_end_ns = u64::MAX;
        let mut a = Analyzer::new(s);
        a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
        a.consume(&sink_attempt("op2", 1, 200)).expect("consume");
        a
    }

    #[test]
    fn replay_header_displays_filter() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d1".to_string(),
                ..TopOptions::default()
            };
            let mut a = snapshot_analyzer();
            let mut watch = FilterWatch::new(&opts);
            let saved = redirect_fd(1, &out);
            let rc = snapshot_block(&mut a, &opts, 200, 1, &mut watch, 100);
            restore_fd(1, saved);
            assert_eq!(rc, 0);
            let text = read_scratch(&out);
            let head = text.split('\n').next().expect("header");
            assert_eq!(head, "--- refresh 1 @ 200 ns (+0.0s) --- [device: d1]");
            return;
        }
        run_child("replay_header_displays_filter", &scratch);
    }

    #[test]
    fn replay_warns_once_for_unknown_device() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: "nope".to_string(),
                full: true,
                ..TopOptions::default()
            };
            let mut a = snapshot_analyzer();
            let mut watch = FilterWatch::new(&opts);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let r0 = snapshot_block(&mut a, &opts, 150, 1, &mut watch, 100);
            let r1 = snapshot_block(&mut a, &opts, 200, 2, &mut watch, 100);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(r0, 0);
            assert_eq!(r1, 0);
            let text = read_scratch(&out);
            assert!(text.contains("--- refresh 1 @ 150 ns (+0.0s) --- [device: nope]"));
            assert!(text.contains("--- refresh 2 @ 200 ns (+0.0s) --- [device: nope]"));
            assert!(!text.contains("{device="));
            assert!(text.contains("bounce_attempts = 2"));
            assert_eq!(
                read_scratch(&err),
                "memveil top: --device 'nope' matches no known device\n"
            );
            return;
        }
        run_child("replay_warns_once_for_unknown_device", &scratch);
    }

    #[test]
    fn replay_known_device_filter_is_quiet() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d1".to_string(),
                full: true,
                ..TopOptions::default()
            };
            let mut a = snapshot_analyzer();
            let mut watch = FilterWatch::new(&opts);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let rc = snapshot_block(&mut a, &opts, 200, 1, &mut watch, 100);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(rc, 0);
            assert!(read_scratch(&out).contains("{device=d1}"));
            assert_eq!(read_scratch(&err), "");
            return;
        }
        run_child("replay_known_device_filter_is_quiet", &scratch);
    }

    #[test]
    fn replay_later_match_shows_rows() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d2".to_string(),
                full: true,
                ..TopOptions::default()
            };
            let mut s = live_template("");
            s.window_start_ns = 100;
            s.window_end_ns = u64::MAX;
            let mut a = Analyzer::new(s);
            a.consume(&sink_attempt("op1", 0, 100)).expect("consume");
            let mut watch = FilterWatch::new(&opts);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let r0 = snapshot_block(&mut a, &opts, 150, 1, &mut watch, 100);
            let mut e1 = sink_attempt("op2", 1, 200);
            e1.bounce.device_id = "d2".to_string();
            a.consume(&e1).expect("consume");
            let r1 = snapshot_block(&mut a, &opts, 250, 2, &mut watch, 100);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(r0, 0);
            assert_eq!(r1, 0);
            let text = read_scratch(&out);
            let parts: Vec<&str> = text.split("--- refresh ").collect();
            assert_eq!(parts.len(), 3);
            assert!(!parts[1].contains("{device="));
            assert!(parts[2].contains("{device=d2}"));
            assert_eq!(
                read_scratch(&err),
                "memveil top: --device 'd2' matches no known device\n"
            );
            return;
        }
        run_child("replay_later_match_shows_rows", &scratch);
    }

    #[test]
    fn sink_later_match_shows_rows() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d2".to_string(),
                full: true,
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let rep0 = sink_report(300);
            let rep1 = sink_report_dev(400);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let r0 = sink.emit(rep0, 300);
            let r1 = sink.emit(rep1, 400);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert!(r0);
            assert!(r1);
            let text = read_scratch(&out);
            let parts: Vec<&str> = text.split("--- refresh ").collect();
            assert_eq!(parts.len(), 3);
            assert!(!parts[1].contains("{device="));
            assert!(parts[2].contains("{device=d2}"));
            assert_eq!(
                read_scratch(&err),
                "memveil top: --device 'd2' matches no known device\n"
            );
            return;
        }
        run_child("sink_later_match_shows_rows", &scratch);
    }

    #[test]
    fn watch_exact_id_and_name_are_quiet() {
        let mut rep = Report::default();
        rep.devices.push(DeviceEntry {
            device_id: "d9".to_string(),
            name: "disk9".to_string(),
            ..DeviceEntry::default()
        });
        let mut opts = TopOptions {
            has_device: true,
            device: "d9".to_string(),
            ..TopOptions::default()
        };
        let mut w0 = FilterWatch::new(&opts);
        assert_eq!(w0.warn_for(&rep), "");
        opts.device = "disk9".to_string();
        let mut w1 = FilterWatch::new(&opts);
        assert_eq!(w1.warn_for(&rep), "");
        opts.device = "nope".to_string();
        let mut w2 = FilterWatch::new(&opts);
        assert_eq!(
            w2.warn_for(&rep),
            "memveil top: --device 'nope' matches no known device\n"
        );
        assert_eq!(w2.warn_for(&rep), "");
    }

    #[test]
    fn watch_control_byte_name_matches_exactly() {
        let mut rep = Report::default();
        rep.devices.push(DeviceEntry {
            device_id: "d9".to_string(),
            name: hostile_filter(),
            ..DeviceEntry::default()
        });
        let opts = TopOptions {
            has_device: true,
            device: hostile_filter(),
            ..TopOptions::default()
        };
        let mut watch = FilterWatch::new(&opts);
        assert_eq!(watch.warn_for(&rep), "");
    }

    #[test]
    fn sink_filtered_block_keeps_global_findings() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let opts = TopOptions {
                has_device: true,
                device: "d1".to_string(),
                ..TopOptions::default()
            };
            let mut sink = StdoutSink::new(&opts);
            let mut rep = sink_report_dev(200);
            rep.findings.push(Finding {
                code: "PROBE_FINDING".to_string(),
                severity: "informational".to_string(),
                explanation: "probe".to_string(),
                evidence_refs: Vec::new(),
                scope: "global".to_string(),
                limitations: "none".to_string(),
            });
            let saved = redirect_fd(1, &out);
            let ok = sink.emit(rep, 200);
            restore_fd(1, saved);
            assert!(ok);
            let text = read_scratch(&out);
            let head = text.split('\n').next().expect("header");
            assert_eq!(head, "--- refresh 1 @ 200 ns (+0.0s) --- [device: d1]");
            assert!(text.contains("PROBE_FINDING"));
            return;
        }
        run_child("sink_filtered_block_keeps_global_findings", &scratch);
    }

    #[test]
    fn finish_live_warns_without_prefixes() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let cap = repo("tests/fixtures/attempts");
            let opts = TopOptions {
                has_device: true,
                device: "nope".to_string(),
                ..TopOptions::default()
            };
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let rc = finish_live(&cap, &opts, 0, 0);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(rc, 0);
            let text = read_scratch(&out);
            assert!(text.contains("[device: nope]"));
            assert!(!text.contains("{device="));
            assert_eq!(
                read_scratch(&err),
                "memveil top: --device 'nope' matches no known device\n"
            );
            return;
        }
        run_child("finish_live_warns_without_prefixes", &scratch);
    }

    fn unobserved_copy() -> Event {
        Event {
            session_id: "attempts-3-session".to_string(),
            seq: 1,
            ts_ns: 1100000000,
            kind: "copy".to_string(),
            source_hook: "synthetic-test-adapter:copy".to_string(),
            source_backend: "synthetic".to_string(),
            source_profile_id: "synthetic-lifecycle-1".to_string(),
            source_measurement: "derived".to_string(),
            source_correlation: "direct".to_string(),
            ..Event::default()
        }
    }

    /// Reducer stub that fails every consume with a mappings-style message.
    ///
    /// Both replay loops take any reducer behind the module's narrow
    /// trait, so this drives the real consume arms without a capture
    /// file: no file can carry a consume violation past the event
    /// parser. Snapshot and finish panic when reached, so a loop that
    /// consults the reducer out of order fails loudly.
    struct FailingReducer {
        message: String,
    }

    impl super::TopReducer for FailingReducer {
        fn consume(&mut self, _ev: &Event) -> Result<(), String> {
            Err(self.message.clone())
        }

        fn snapshot(&mut self, _horizon_ns: u64, _partial: bool) -> Result<Report, String> {
            panic!("snapshot must not run before the failing consume");
        }

        fn finish(&mut self, _end_ns: u64, _partial: bool) -> Result<Report, String> {
            panic!("finish must not run after the failed consume");
        }
    }

    #[test]
    fn live_snapshot_failure_renders_wrapped() {
        // The tee bridge wraps typed snapshot failures as
        // AnalysisError(message=...), matching Mojo's String(e)
        // over the raised AnalysisError; consume stays bare
        // because it raises only the generic error.
        let mut session = live_template("");
        session.window_end_ns = 100;
        let analyzer = TopLiveAnalyzer::new(session);
        let err = analyzer.snapshot(200, false).unwrap_err();
        assert_eq!(err, "AnalysisError(message=horizon outside session window)");
    }

    #[test]
    fn consume_failure_renders_bare_message() {
        // The mappings reducer rejects executed copies without an
        // observed measurement with a bare generic error (Mojo
        // analysis/mappings.mojo consume raises Error, whose string
        // form is the message alone), so top's consume arms print
        // the message without the AnalysisError(...) wrapper the
        // finish arms use. No capture file can carry that violation
        // past the event parser, so the stub drives both real arms
        // (drain and finish_after_signal) with the exact trigger
        // message pinned below.
        let mut probe = Analyzer::new(live_template(""));
        let message = probe
            .consume(&unobserved_copy())
            .expect_err("unobserved copy fails")
            .message;
        assert_eq!(message, "executed copies require observed measurement");

        let scratch = TestDir::create("memveil-top-consume").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let cap = repo("tests/fixtures/attempts");
            let opts = TopOptions::default();
            let limits = ReaderLimits {
                max_session_bytes: opts.max_session_bytes,
                max_line_bytes: opts.max_line_bytes,
                max_events_bytes: opts.max_events_bytes,
            };
            let want = format!("memveil top: cannot reduce capture: {message}\n");

            // Drain arm: no refresh is due before the first event,
            // so the failing consume is the first reducer call.
            let out = format!("{dir}/drain-out.txt");
            let err_path = format!("{dir}/drain-err.txt");
            let mut reader = read_capture(&cap, false, limits).expect("fixture reads");
            let mut stub = FailingReducer {
                message: message.clone(),
            };
            let mut signal = LiveSignalSource::new();
            let mut clock = MonoClock::new();
            let mut cursor = BoundaryCursor::new(0, 0, 1);
            let mut watch = FilterWatch::new(&opts);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err_path);
            let rc = drain(
                &mut reader,
                &mut stub,
                &opts,
                &mut signal,
                &mut clock,
                &mut cursor,
                0,
                &mut watch,
            );
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(rc, crate::cli::report::EXIT_INVALID);
            let stderr = read_scratch(&err_path);
            assert_eq!(stderr, want);
            assert!(!stderr.contains("AnalysisError("), "{stderr}");
            assert_eq!(read_scratch(&out), "");

            // Finish-after-signal arm: same failure, same bytes.
            let out = format!("{dir}/finish-out.txt");
            let err_path = format!("{dir}/finish-err.txt");
            let mut reader = read_capture(&cap, false, limits).expect("fixture reads");
            let mut stub = FailingReducer {
                message: message.clone(),
            };
            let mut watch = FilterWatch::new(&opts);
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err_path);
            let rc = finish_after_signal(&mut reader, &mut stub, &opts, 0, &mut watch, -1, "");
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(rc, crate::cli::report::EXIT_INVALID);
            let stderr = read_scratch(&err_path);
            assert_eq!(stderr, want);
            assert!(!stderr.contains("AnalysisError("), "{stderr}");
            assert_eq!(read_scratch(&out), "");
            return;
        }
        run_child("consume_failure_renders_bare_message", &scratch);
    }

    #[test]
    fn unobserved_copy_rejected_at_read() {
        // The shared event parser rejects the violating line at read
        // time (the ported copy gate), so a capture file carrying
        // an unobserved copy fails the read with the exact bytes
        // below (verified pre-cutover against the Mojo comparison
        // binary). The consume arms themselves are pinned by
        // consume_failure_renders_bare_message.
        let scratch = TestDir::create("memveil-top-consume").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let cap = format!("{dir}/cap");
            std::fs::create_dir_all(&cap).expect("capture dir");
            let session = repo("tests/fixtures/attempts/session.json");
            std::fs::copy(&session, format!("{cap}/session.json")).expect("session copy");
            let line = "{\"schema_version\": \"0.1.2\", \"session_id\": \"attempts-3-session\", \"seq\": \"1\", \"ts_ns\": \"1100000000\", \"kind\": \"copy\", \"source\": {\"hook\": \"synthetic-test-adapter:copy\", \"backend\": \"synthetic\", \"profile_id\": \"synthetic-lifecycle-1\", \"measurement\": \"derived\", \"correlation\": \"direct\"}, \"data\": {\"operation_id\": \"op-10\", \"mapping_id\": \"m-1\", \"direction\": \"original_to_bounce\", \"bytes\": \"4096\"}}\n";
            std::fs::write(format!("{cap}/events.ndjson"), line).expect("events write");
            let out = format!("{dir}/out.txt");
            let err_path = format!("{dir}/err.txt");
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err_path);
            let rc = run_top(std::slice::from_ref(&cap));
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            // The shared event parser rejects the violating line at
            // read time (the ported copy gate), so the consume arm
            // is unreachable from any capture file: the read fails
            // with these exact bytes (verified pre-cutover against
            // the Mojo comparison binary).
            assert_eq!(rc, crate::cli::report::EXIT_INVALID);
            let want = "memveil top: cannot read capture: line 1: ValidationError(what=copy.source.measurement, message=executed copies require observed measurement)\n";
            assert_eq!(read_scratch(&err_path), want);
            assert_eq!(read_scratch(&out), "");
            // Cutover: the Mojo-control arm retired with the Mojo
            // binary (no comparison target exists); the Rust
            // assertions above carry this case.
            return;
        }
        run_child("unobserved_copy_rejected_at_read", &scratch);
    }

    #[test]
    fn finish_live_silent_after_prefixes() {
        let scratch = TestDir::create("memveil-top-sink").expect("scratch");
        if std::env::var("MEMVEIL_TOP_CHILD").is_ok() {
            let dir = child_scratch().expect("scratch env");
            let out = format!("{dir}/out.txt");
            let err = format!("{dir}/err.txt");
            let cap = repo("tests/fixtures/attempts");
            let opts = TopOptions {
                has_device: true,
                device: "nope".to_string(),
                ..TopOptions::default()
            };
            let saved_out = redirect_fd(1, &out);
            let saved_err = redirect_fd(2, &err);
            let rc = finish_live(&cap, &opts, 1, 0);
            restore_fd(1, saved_out);
            restore_fd(2, saved_err);
            assert_eq!(rc, 0);
            assert_eq!(read_scratch(&err), "");
            return;
        }
        run_child("finish_live_silent_after_prefixes", &scratch);
    }
}
