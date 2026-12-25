// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline report command: read one capture, reduce, render, exit.
//!
//! The report verb wires the reader, the composed analyzer, and the
//! renderers into one offline pipeline. It never collects: no kernel,
//! device, or native-bridge import is needed to use it.
//!
//! Exit codes are exact: 0 means a valid finalized report was rendered,
//! 4 means checkpoint recovery or incomplete evidence under --strict,
//! and 2 means invalid input or usage. A rendering
//! failure on an accepted report is an internal error and exits 1.
//! An oversized render exits 2 via report_failed, mirroring invalid input.

use crate::analysis::copy_replay::{CopyReadout, CopyReplay, Verification};
use crate::analysis::diagnostics::diagnose_report;
use crate::analysis::engine::Analyzer;
use crate::capture::reader::{
    CaptureReader, DEFAULT_MAX_EVENTS_BYTES, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_SESSION_BYTES,
    ReaderLimits, read_capture_os, read_remedy,
};
use crate::cli::durations::parse_duration_ns_with_millis;
use crate::cli::options::{self, Found, Misuse, Verb, Words, flag, misuse, path, text};
use crate::model::exposure::{CAP_GROUP_IO, ORDINARY_CAPABILITIES, PLANNED_CAPABILITIES};
use crate::model::report::{Report, apply_checkpoint, apply_commitment, apply_integrity};
use crate::platform::stdout::write_stdout;
use crate::render::render::render;
use crate::render::text::{escape_text, is_harmful};
use std::ffi::{OsStr, OsString};

/// Error exit, shared with the collector.
pub use crate::capture::collector::EXIT_ERROR;
/// Internal failure: rendering or output broke on accepted input.
pub use crate::capture::collector::EXIT_ERROR as EXIT_INTERNAL;
/// Invalid input or usage.
pub use crate::capture::collector::EXIT_INVALID;
/// Clean exit: a valid finalized report was rendered.
pub use crate::capture::collector::EXIT_OK;
/// Checkpoint recovery, or incomplete evidence under --strict.
pub use crate::capture::collector::EXIT_PARTIAL as EXIT_INCOMPLETE;
/// Refusal: collection, qualification, or minting cannot start.
pub use crate::capture::collector::EXIT_REFUSAL;
/// Largest report body ever printed (16 MiB).
pub const MAX_RENDERED_BYTES: usize = 16777216;

/// One command-line usage failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Failure detail.
    pub message: String,
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// One standard-error write failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StderrError {
    /// Failure detail, including the errno number.
    pub message: String,
}

impl std::fmt::Display for StderrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StderrError {}

/// Refuse to print a report larger than `limit` bytes.
pub fn check_rendered_size(text: &str, limit: usize) -> Result<(), CliError> {
    if text.len() > limit {
        return Err(CliError {
            message: "report exceeds size limit".to_string(),
        });
    }
    Ok(())
}

/// Parsed report arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportOptions {
    /// Output format: text, json or markdown.
    pub format: String,
    /// Recover a verified checkpoint prefix.
    pub allow_partial: bool,
    /// Exit 4 unless the report verdict is complete.
    pub strict: bool,
    /// Explain evidence and remaining questions for a single capture.
    pub assessment: bool,
    /// True when --long-lived-after was passed.
    pub has_long_lived_after: bool,
    /// Informational long-lived finding threshold in nanoseconds.
    pub long_lived_after_ns: u64,
    /// Capture directory to read.
    pub dir: OsString,
    /// An earlier capture directory to compare with.
    pub since: Option<OsString>,
    /// Per-record byte cap.
    pub max_line_bytes: usize,
    /// Session-file byte cap.
    pub max_session_bytes: usize,
    /// Total work byte cap.
    pub max_events_bytes: usize,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            format: "text".to_string(),
            allow_partial: false,
            strict: false,
            assessment: false,
            has_long_lived_after: false,
            long_lived_after_ns: 0,
            dir: OsString::new(),
            since: None,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_session_bytes: DEFAULT_MAX_SESSION_BYTES,
            max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
        }
    }
}

impl ReportOptions {
    fn limits(&self) -> ReaderLimits {
        ReaderLimits {
            max_session_bytes: self.max_session_bytes,
            max_line_bytes: self.max_line_bytes,
            max_events_bytes: self.max_events_bytes,
        }
    }
}

/// Name only successfully retained output paths, escaping their control bytes.
pub fn write_capture_location(path: &str) -> Result<(), StderrError> {
    let note = format!(
        "memveil: cannot write stdout; capture retained at {}\n",
        escape_text(path)
    );
    write_fd2(note.as_bytes())
}

/// A lost summary cannot undo a durable capture publication.
pub fn final_capture_summary(text: &str, path: &str, capture_exit: i64) -> i64 {
    if write_stdout(text).is_err() {
        let _ = write_capture_location(path);
    }
    capture_exit
}

/// The options of the report verb.
pub(crate) const VERB: Verb = Verb {
    name: "report",
    before: concat!(
        "usage: memveil report [--format text|json|markdown] [--allow-partial]\n",
        "       [--strict] [--assessment] [--long-lived-after DURATION]\n",
        "       [--max-line-bytes N] [--max-session-bytes N]\n",
        "       [--max-events-bytes N] DIR\n",
        "       memveil report --since OLD NEW [--strict]\n",
        "\n",
        "Explain one capture: the common case is memveil report DIR\n",
        "(no root needed). Read the capture in DIR, reduce its events\n",
        "to metrics, and print one report on stdout. Diagnostics go to\n",
        "stderr. Counts always cover the whole capture window.\n",
    ),
    options: &[
        text("--format", "text|json|markdown", "text is the default"),
        flag("--allow-partial", "recover a verified checkpoint prefix"),
        flag("--strict", "exit 4 unless the report verdict is complete"),
        flag(
            "--assessment",
            "observations, gaps and next checks in short",
        ),
        path("--since", "OLD", "say what changed from OLD to NEW"),
        text(
            "--long-lived-after",
            "DURATION",
            "name the mappings open for longer",
        ),
        text("--max-line-bytes", "N", "limit of a line, at most 65536"),
        text(
            "--max-session-bytes",
            "N",
            "limit of session.json, at most 16777216",
        ),
        text(
            "--max-events-bytes",
            "N",
            "limit of all work, at most 4294967296",
        ),
    ],
    after: concat!(
        "--assessment summarizes guest-visible observations, as text or json,\n",
        "with unchanged exits.\n",
        "\n",
        "--since compares two recordings of one guest: platform, kernel,\n",
        "configuration, shared total, sharers. Only --strict can be added: exit 4\n",
        "when a part, or something in it, could not be compared. Recordings of\n",
        "different guests are refused with exit 2.\n",
        "\n",
        "--long-lived-after enables the informational long-lived finding past\n",
        "this open age, plus count bounds for observed mapping births.\n",
        "Units: ms, s, m, h (bare digits: s).\n",
        "\n",
        "Example:\n",
        "  memveil report /tmp/cap1\n",
        "  memveil report --format json /tmp/cap1\n",
        "\n",
        "Exit 0 for a rendered report (completeness rides in the\n",
        "verdict field), 4 under --strict unless the verdict is\n",
        "complete, and 4 for checkpoint recovery. Invalid input or\n",
        "usage exits 2; corrupt final captures are never recovered.\n",
        "\n",
        support_line!(),
        "\n",
        "MemVeil performs no attestation and cannot observe host reads.\n",
        "SWIOTLB attempts and executed copies are separate measurements.\n",
        "Unmapping does not imply erasure. Exit 0 can include partial\n",
        "evidence. Read `verdict:` or use `--strict`. Metadata includes boot and\n",
        "kernel fingerprints. See\n",
        "https://github.com/mingulov/memveil/blob/main/docs/support.md\n",
    ),
    words: Words::Dir,
};

/// Escape one untrusted fragment for a single-line diagnostic.
///
/// Hostile capture or argument bytes can neither split log lines nor
/// smuggle terminal sequences into stderr.
pub fn sanitize_diagnostic(frag: &str) -> String {
    escape_text(frag)
}

/// The same for text of more than one line, such as usage: newlines stay.
pub fn neutralize_controls(text: &str) -> String {
    text.replace(|c| c != '\n' && is_harmful(c), "\u{fffd}")
}

fn is_scrub_sep(b: u8) -> bool {
    b == 0x20 || b == 0x09 || b == 0x0a || b == 0x0d
}

/// Whether a word is a path of the system, which names nothing of the user.
fn is_system_path(word: &[u8]) -> bool {
    let Ok(word) = std::str::from_utf8(word) else {
        return false;
    };
    let path = word.trim_start_matches(['(', '[', '"', '\'', '`']);
    let mut parts = path.split('/');
    if parts.next() != Some("") {
        return false;
    }
    let top = parts.next().unwrap_or_default();
    // A user can have files below these.
    let own = match top {
        "sys" => &[][..],
        "proc" => &["root", "cwd", "fd", "map_files", "task"],
        "dev" => &["shm", "fd", "mqueue"],
        "usr" => &["home", "local"],
        _ => return false,
    };
    let rest: Vec<_> = parts.collect();
    let named_by_users = match rest.as_slice() {
        ["fs", "bpf" | "cgroup", ..] => top == "sys" && rest.len() > 2,
        // A directory in /dev can be a volume group.
        _ => top == "dev" && rest.len() > 1,
    };
    // A second path can follow after a sign such as `,` or `=`.
    let joined = |pair: &[u8]| {
        pair[1] == b'/' && !pair[0].is_ascii_alphanumeric() && !b"._-@+".contains(&pair[0])
    };
    !rest.first().is_none_or(|part| part.is_empty())
        && !named_by_users
        && !path.as_bytes().windows(2).any(joined)
        && rest.iter().all(|part| *part != ".." && !own.contains(part))
}

/// The words of the system for a disk that fails: no path, for all its slash.
const DISK_FAILS: &[u8] = b"I/O error (os error 5)";

/// Whether the next word goes on with a path that has a space in it.
fn next_is_a_part(rest: &[u8]) -> bool {
    let next = rest.trim_ascii_start();
    let word = next.split(|&b| is_scrub_sep(b)).next().unwrap_or_default();
    !next.starts_with(DISK_FAILS) && !word.starts_with(b"/") && word.contains(&b'/')
}

/// Drop directory components from stderr diagnostics.
///
/// Paths below `/sys`, `/proc`, `/dev` and `/usr` stay whole. Every other
/// whitespace-delimited token keeps only the bytes after
/// its last slash, so loader messages, refused paths, and echoed
/// arguments cannot smuggle home directories or machine layout
/// into logs. Basenames survive as operational identifiers.
/// Adjacent slash tokens merge: a slash token followed past
/// whitespace by another slash token is dropped whole, so
/// middle components of spaced paths (including usernames)
/// never survive as bare words. The rule is deliberately
/// total: any slash token loses its head, so scrubbed lines
/// must not rely on slashes in prose.
pub fn scrub_paths(text: &str) -> String {
    let raw = text.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if is_scrub_sep(raw[i]) {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        let start = i;
        if raw[start..].starts_with(DISK_FAILS) {
            i += DISK_FAILS.len();
            out.extend_from_slice(DISK_FAILS);
            continue;
        }
        while i < raw.len() && !is_scrub_sep(raw[i]) {
            i += 1;
        }
        if is_system_path(&raw[start..i]) && !next_is_a_part(&raw[i..]) {
            out.extend_from_slice(&raw[start..i]);
            continue;
        }
        let mut has_slash = false;
        let mut cut = start;
        if let Some(rel) = raw[start..i].iter().rposition(|&b| b == 0x2f) {
            has_slash = true;
            cut = start + rel + 1;
        }
        if has_slash {
            // Peek past whitespace: a slash token there means
            // this token is a spaced path's head; drop it with
            // the gap so no middle component survives.
            let mut k = i;
            while k < raw.len() && is_scrub_sep(raw[k]) {
                k += 1;
            }
            let mut m = k;
            let mut next_slash = false;
            while !raw[k..].starts_with(DISK_FAILS) && m < raw.len() && !is_scrub_sep(raw[m]) {
                if raw[m] == 0x2f {
                    next_slash = true;
                    break;
                }
                m += 1;
            }
            if next_slash {
                i = k;
                continue;
            }
        }
        out.extend_from_slice(&raw[cut..i]);
    }
    // Cuts land only after ASCII slashes, so no codepoint splits.
    String::from_utf8(out).expect("slash-only cuts keep UTF-8 valid")
}

/// Refusal stderr lines: diagnostic, reason code, fix.
///
/// Every line carries its verb prefix and newline; the
/// code line appears only for a classified refusal, and the
/// fix line only when a remedy applies. Fragments are
/// escaped; the write boundary decides scrubbing.
pub fn refusal_stderr_lines(verb: &str, diagnostic: &str, code: &str, fix: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "memveil {verb}: {}\n",
        sanitize_diagnostic(diagnostic)
    ));
    if !code.is_empty() {
        out.push(format!(
            "memveil {verb}: code: {}\n",
            sanitize_diagnostic(code)
        ));
    }
    if !fix.is_empty() {
        out.push(format!(
            "memveil {verb}: fix: {}\n",
            sanitize_diagnostic(fix)
        ));
    }
    out
}

/// Raw write(2) on fd 2 with an EINTR retry loop.
fn write_fd2(raw: &[u8]) -> Result<(), StderrError> {
    let total = raw.len();
    let mut off = 0;
    while off < total {
        // SAFETY: fd 2 with a live caller buffer; len counts down
        // from total so the pointer range stays inside `raw`.
        let n =
            unsafe { libc::write(2, raw.as_ptr().cast::<libc::c_void>().add(off), total - off) };
        if n < 0 {
            // SAFETY: errno read on the calling thread right after write.
            let no = unsafe { *libc::__errno_location() };
            if no == libc::EINTR {
                continue;
            }
            return Err(StderrError {
                message: format!("stderr write failed: errno {no}"),
            });
        }
        if n == 0 {
            return Err(StderrError {
                message: "stderr write returned 0".to_string(),
            });
        }
        off += n as usize;
    }
    Ok(())
}

/// Write text to standard error.
///
/// The diagnostic follows the inherited descriptor, never
/// the /dev/stderr path, so environments that rebind that
/// path away from fd 2 cannot swallow it. Control bytes
/// are neutralized and directory components scrubbed at
/// this boundary so no present or future diagnostic can
/// emit raw terminal sequences or filesystem layout. Use
/// it for lines that may embed caller-supplied paths.
pub fn write_stderr(text: &str) -> Result<(), StderrError> {
    write_fd2(neutralize_controls(&scrub_paths(text)).as_bytes())
}

/// Write fixed text to standard error, keeping paths.
///
/// Same fd-2 write, but only control bytes are
/// neutralized: fixed reason, code, and remedy lines
/// keep their paths and commands intact. Callers must
/// never pass caller-supplied paths here.
pub fn write_stderr_trusted(text: &str) -> Result<(), StderrError> {
    write_fd2(neutralize_controls(text).as_bytes())
}

/// Accepted `--capability` ids and the `io` group. Built
/// from the model-owned family lists so the error vocabulary
/// cannot drift from the parser.
pub fn capability_ids() -> String {
    let mut ids: Vec<&str> = ORDINARY_CAPABILITIES.to_vec();
    ids.extend(PLANNED_CAPABILITIES.iter());
    ids.push(CAP_GROUP_IO);
    ids.join(", ")
}

/// Usage detail for a rejected `--capability` list: the parser reason
/// plus the accepted ids, so the error teaches the vocabulary.
pub fn invalid_capability_message(err: &str) -> String {
    format!("{err}; valid capabilities: {}", capability_ids())
}

fn report_format_supported(format: &str) -> bool {
    matches!(format, "text" | "json" | "markdown")
}

fn validate_report_view(opts: &ReportOptions) -> Result<(), CliError> {
    if opts.assessment
        && (!matches!(opts.format.as_str(), "text" | "json") || opts.has_long_lived_after)
    {
        return Err(CliError {
            message:
                "--assessment requires text or json and cannot be combined with --long-lived-after"
                    .into(),
        });
    }
    Ok(())
}

/// Read a size limit where it is given.
pub(crate) fn set_limit(
    found: &Found,
    name: &'static str,
    cap: u64,
    limit: &mut usize,
) -> Result<(), Misuse> {
    if let Some(value) = found.number(name, 1..=cap)? {
        *limit = value as usize;
    }
    Ok(())
}

/// Parse report arguments without the leading verb.
pub(crate) fn parse_report_args(args: &[OsString]) -> Result<ReportOptions, Misuse> {
    let found = options::parse(&VERB, args)?;
    let mut opts = ReportOptions {
        allow_partial: found.has("--allow-partial"),
        strict: found.has("--strict"),
        assessment: found.has("--assessment"),
        since: found.path("--since").map(OsStr::to_owned),
        dir: found.dir.to_owned(),
        ..ReportOptions::default()
    };
    if opts.since.is_some() && found.other_than(&["--since", "--strict"]).is_some() {
        return Err(misuse("--since can be combined only with --strict"));
    }
    if let Some(format) = found.text("--format")? {
        if !report_format_supported(format) {
            let message = format!("unknown format: {format}");
            return Err(CliError { message }.into());
        }
        opts.format = format.to_string();
    }
    if let Some(age) = found.text("--long-lived-after")? {
        opts.has_long_lived_after = true;
        opts.long_lived_after_ns = parse_duration_ns_with_millis(age).map_err(|e| CliError {
            message: format!("--long-lived-after: {e}"),
        })?;
    }
    set_limit(&found, "--max-line-bytes", 65536, &mut opts.max_line_bytes)?;
    set_limit(
        &found,
        "--max-session-bytes",
        16777216,
        &mut opts.max_session_bytes,
    )?;
    set_limit(
        &found,
        "--max-events-bytes",
        4294967296,
        &mut opts.max_events_bytes,
    )?;
    if opts.dir.is_empty() {
        return Err(misuse("missing capture directory"));
    }
    validate_report_view(&opts)?;
    Ok(opts)
}

/// Run the report verb; return the process exit code.
///
/// `args` excludes the program name and the report word. The rendered
/// report goes to stdout and nothing else does; every diagnostic
/// goes to stderr. A broken standard error maps to exit 1.
pub(crate) fn run_report(args: &[OsString]) -> i64 {
    match options::read(&VERB, args, parse_report_args) {
        Ok(opts) => match &opts.since {
            Some(old) => super::since::run(old, &opts.dir, opts.strict),
            None => run_report_parsed(&opts),
        },
        Err(code) => code,
    }
}

/// Map the report verdict to the process exit code.
///
/// A rendered report is valid no matter what it records, so the
/// normal exit is 0 and completeness rides in the verdict field.
/// Findings and withheld aggregates stay advisory: they never gate
/// the exit. Under --strict only a complete verdict keeps 0; any
/// other verdict (or an unset one) exits 4.
pub fn exit_for_report(rep: &Report, strict: bool) -> i64 {
    if !strict {
        return EXIT_OK;
    }
    if rep.verdict.name == "complete" {
        return EXIT_OK;
    }
    EXIT_INCOMPLETE
}

fn report_failed(prefix: &str, detail: &str) -> i64 {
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
fn report_read_failed(detail: &str) -> i64 {
    match read_remedy(detail) {
        Some(fix) => {
            // Fixed literals, no caller bytes: both lines keep
            // their prose (including the expected-files slash).
            let cause = format!("memveil report: cannot read capture: {detail}\n");
            let remedy = format!("memveil report: fix: {fix}\n");
            match write_stderr_trusted(&cause) {
                Ok(()) => match write_stderr_trusted(&remedy) {
                    Ok(()) => EXIT_INVALID,
                    Err(_) => EXIT_INTERNAL,
                },
                Err(_) => EXIT_INTERNAL,
            }
        }
        None => report_failed("memveil report: cannot read capture: ", detail),
    }
}

fn render_assessment(
    rep: &Report,
    reader: &CaptureReader,
    opts: &ReportOptions,
    copy: Option<CopyReadout>,
) -> String {
    let mut rows = crate::analysis::first_run::project(rep, &reader.session);
    rows.extend(crate::analysis::first_run::project_copy(
        rep,
        &reader.session,
        copy.as_ref(),
    ));
    crate::render::assessment::render(rep, &reader.session, &rows, opts.format == "json")
}

/// Run the report pipeline over parsed options; return the exit code.
fn run_report_parsed(opts: &ReportOptions) -> i64 {
    let opened = read_capture_os(&opts.dir, opts.allow_partial, opts.limits());
    let mut reader = match opened {
        Ok(reader) => reader,
        Err(e) => return report_read_failed(&e.message),
    };
    let mut analyzer = Analyzer::with_lifetime_threshold(
        reader.session.clone(),
        opts.has_long_lived_after
            .then_some(opts.long_lived_after_ns),
    );
    let mut copy_replay = opts.assessment.then(|| CopyReplay::new(&reader.session));
    loop {
        let more = match reader.has_more() {
            Ok(more) => more,
            Err(e) => {
                return report_read_failed(&e.message);
            }
        };
        if !more {
            break;
        }
        let ev = match reader.next_event() {
            Ok(ev) => ev,
            Err(e) => {
                return report_read_failed(&e.message);
            }
        };
        if let Some(copy) = &mut copy_replay {
            copy.observe(&ev);
        }
        if let Err(e) = analyzer.consume(&ev) {
            return report_failed("memveil report: cannot reduce capture: ", &e.message);
        }
    }
    let mut rep = match analyzer.finish(reader.session.window_end_ns, reader.partial) {
        Ok(rep) => rep,
        Err(e) => {
            return report_failed("memveil report: ", &e.message);
        }
    };
    apply_integrity(
        &mut rep,
        reader.integrity_verified,
        reader.session.integrity.events_bytes,
        reader.session.integrity.line_count,
    );
    if reader.checkpoint_prefix {
        apply_checkpoint(
            &mut rep,
            reader.session.integrity.events_bytes,
            reader.session.integrity.line_count,
            reader.unverified_bytes,
        );
    }
    apply_commitment(&mut rep, reader.commitment_verified);
    diagnose_report(
        &mut rep,
        opts.has_long_lived_after,
        opts.long_lived_after_ns,
    );
    let text = if opts.assessment {
        let copy = copy_replay.map(|replay| {
            replay.finish(
                &reader.session,
                Verification {
                    events: reader.integrity_verified,
                    metadata: reader.commitment_verified,
                    recovered: reader.checkpoint_prefix || reader.partial,
                },
            )
        });
        render_assessment(&rep, &reader, opts, copy)
    } else {
        match render(&rep, &opts.format, "") {
            Ok(text) => text,
            Err(_) => {
                let _ = write_stderr("memveil report: internal error: cannot render report\n");
                return EXIT_INTERNAL;
            }
        }
    };
    if let Err(e) = check_rendered_size(&text, MAX_RENDERED_BYTES) {
        return report_failed("memveil report: ", &e.message);
    }
    if write_stdout(&text).is_err() {
        let _ = write_stderr("memveil report: cannot write stdout\n");
        return EXIT_INTERNAL;
    }
    let raw = text.as_bytes();
    if (raw.is_empty() || raw[raw.len() - 1] != 0x0a) && write_stdout("\n").is_err() {
        let _ = write_stderr("memveil report: cannot write stdout\n");
        return EXIT_INTERNAL;
    }
    if reader.checkpoint_prefix {
        let dir = std::path::Path::new(dir_os.unwrap_or(OsStr::new(&opts.dir)));
        if dir.join(".finalization-reserve").exists() {
            let _ = write_stderr(
                "memveil report: the recording left the file .finalization-reserve (17 MiB); it can be deleted\n",
            );
        }
        return EXIT_INCOMPLETE;
    }
    exit_for_report(&rep, opts.strict)
}

#[cfg(test)]
mod tests {
    use super::{
        EXIT_INCOMPLETE, EXIT_INVALID, EXIT_OK, MAX_RENDERED_BYTES, ReportOptions, VERB,
        check_rendered_size, exit_for_report, neutralize_controls, parse_report_args,
        refusal_stderr_lines, report_failed, sanitize_diagnostic, scrub_paths,
    };
    use crate::model::report::Report;

    fn args(words: &[&str]) -> Vec<std::ffi::OsString> {
        words.iter().map(std::ffi::OsString::from).collect()
    }

    #[test]
    fn report_defaults() {
        let opts = parse_report_args(&args(&["capdir"])).expect("dir parses");
        assert_eq!(opts.format, "text");
        assert!(!opts.allow_partial);
        assert!(!opts.strict);
        assert!(!opts.has_long_lived_after);
        assert_eq!(opts.dir, "capdir");
        assert_eq!(opts.max_line_bytes, 65536);
        assert_eq!(opts.max_session_bytes, 16777216);
        assert_eq!(opts.max_events_bytes, 4294967296);
        let fresh = ReportOptions::default();
        assert_eq!(fresh.format, "text");
        assert_eq!(fresh.max_events_bytes, 4294967296);
    }

    #[test]
    fn report_all_flags() {
        let opts = parse_report_args(&args(&[
            "--format",
            "json",
            "--allow-partial",
            "--strict",
            "--long-lived-after",
            "90",
            "--max-line-bytes",
            "1024",
            "--max-session-bytes",
            "2048",
            "--max-events-bytes",
            "4096",
            "capdir",
        ]))
        .expect("full flags parse");
        assert_eq!(opts.format, "json");
        assert!(opts.allow_partial);
        assert!(opts.strict);
        assert!(opts.has_long_lived_after);
        assert_eq!(opts.long_lived_after_ns, 90_000_000_000);
        assert_eq!(opts.dir, "capdir");
        assert_eq!(opts.max_line_bytes, 1024);
        assert_eq!(opts.max_session_bytes, 2048);
        assert_eq!(opts.max_events_bytes, 4096);
    }

    #[test]
    fn report_long_lived_units() {
        let opts =
            parse_report_args(&args(&["--long-lived-after", "2m", "d"])).expect("minutes parse");
        assert!(opts.has_long_lived_after);
        assert_eq!(opts.long_lived_after_ns, 120_000_000_000);
    }

    #[test]
    fn report_flag_eq_forms() {
        // Every value flag accepts --flag=value, identical to the
        // spaced spelling; boolean flags never split.
        let opts = parse_report_args(&args(&[
            "--format=json",
            "--allow-partial",
            "--strict",
            "--long-lived-after=90s",
            "--max-line-bytes=1024",
            "--max-session-bytes=2048",
            "--max-events-bytes=4096",
            "capdir",
        ]))
        .expect("eq forms parse");
        assert_eq!(opts.format, "json");
        assert!(opts.allow_partial);
        assert!(opts.strict);
        assert_eq!(opts.long_lived_after_ns, 90_000_000_000);
        assert_eq!(opts.max_line_bytes, 1024);
        assert_eq!(opts.max_session_bytes, 2048);
        assert_eq!(opts.max_events_bytes, 4096);
        assert_eq!(opts.dir, "capdir");
        // Errors match the spaced spelling exactly.
        let err =
            parse_report_args(&args(&["--format=yaml", "d"])).expect_err("bad format rejects");
        assert_eq!(err.message, "unknown format: yaml");
        let err = parse_report_args(&args(&["--strict=x", "d"])).expect_err("bool eq rejects");
        assert_eq!(err.message, "--strict takes no value");
        let err = parse_report_args(&args(&["--bogus=x", "d"])).expect_err("unknown eq rejects");
        assert_eq!(err.message, "unknown option: --bogus");
    }

    #[test]
    fn invalid_capability_message_lists_ids() {
        let msg = super::invalid_capability_message("unknown capability: bogus");
        assert_eq!(
            msg,
            "unknown capability: bogus; valid capabilities: attempt-trace, mapping-lifecycle, \
             copy-actual, census, object-lifetimes, dma-paths, mapping-inventory, exposure-context, io"
        );
    }

    #[test]
    fn report_missing_dir() {
        let err = parse_report_args(&args(&[])).expect_err("empty rejects");
        assert_eq!(err.message, "missing capture directory");
    }

    #[test]
    fn report_too_many_positionals() {
        let err = parse_report_args(&args(&["a", "b"])).expect_err("two dirs reject");
        assert_eq!(err.message, "too many arguments");
    }

    #[test]
    fn report_unknown_option() {
        for tok in ["--bogus", "-x", "-"] {
            let err = parse_report_args(&args(&[tok, "d"])).expect_err("unknown rejects");
            assert_eq!(err.message, format!("unknown option: {tok}"));
        }
    }

    #[test]
    fn report_format_edges() {
        for fmt in ["text", "json", "markdown"] {
            let opts = parse_report_args(&args(&["--format", fmt, "d"])).expect("format parses");
            assert_eq!(opts.format, fmt);
        }
        let err = parse_report_args(&args(&["--format", "yaml", "d"])).expect_err("yaml rejects");
        assert_eq!(err.message, "unknown format: yaml");
        let err = parse_report_args(&args(&["--format"])).expect_err("missing value rejects");
        assert_eq!(err.message, "--format needs a value");
    }

    #[test]
    fn report_long_lived_bad_duration() {
        let err = parse_report_args(&args(&["--long-lived-after", "bogus", "d"]))
            .expect_err("bogus duration rejects");
        assert_eq!(err.message, "--long-lived-after: bad duration: bogus");
        let err =
            parse_report_args(&args(&["--long-lived-after"])).expect_err("missing value rejects");
        assert_eq!(err.message, "--long-lived-after needs a value");
    }

    #[test]
    fn report_limit_edges() {
        // At-cap values pass; one past the cap fails.
        let opts =
            parse_report_args(&args(&["--max-line-bytes", "65536", "d"])).expect("line cap parses");
        assert_eq!(opts.max_line_bytes, 65536);
        let err = parse_report_args(&args(&["--max-line-bytes", "65537", "d"]))
            .expect_err("over line cap rejects");
        assert_eq!(
            err.message,
            "--max-line-bytes takes a number from 1 to 65536, not 65537"
        );
        let opts = parse_report_args(&args(&["--max-session-bytes", "16777216", "d"]))
            .expect("session cap parses");
        assert_eq!(opts.max_session_bytes, 16777216);
        let err = parse_report_args(&args(&["--max-session-bytes", "16777217", "d"]))
            .expect_err("over session cap rejects");
        assert_eq!(
            err.message,
            "--max-session-bytes takes a number from 1 to 16777216, not 16777217"
        );
        let opts = parse_report_args(&args(&["--max-events-bytes", "4294967296", "d"]))
            .expect("events cap parses");
        assert_eq!(opts.max_events_bytes, 4294967296);
        let err = parse_report_args(&args(&["--max-events-bytes", "4294967297", "d"]))
            .expect_err("over events cap rejects");
        assert_eq!(
            err.message,
            "--max-events-bytes takes a number from 1 to 4294967296, not 4294967297"
        );
    }

    #[test]
    fn report_limit_bad_decimals() {
        for bad in ["0", "00", "064", "abc", "12x", "99999999999"] {
            let err = parse_report_args(&args(&["--max-line-bytes", bad, "d"]))
                .expect_err("bad decimal rejects");
            let want = format!("--max-line-bytes takes a number from 1 to 65536, not {bad}");
            assert_eq!(err.message, want);
        }
        let err =
            parse_report_args(&args(&["--max-line-bytes"])).expect_err("missing value rejects");
        assert_eq!(err.message, "--max-line-bytes needs a value");
    }

    #[test]
    fn strict_exit_matrix() {
        let mut complete = Report::default();
        complete.verdict.name = "complete".to_string();
        assert_eq!(exit_for_report(&complete, true), 0);
        assert_eq!(exit_for_report(&complete, false), 0);
        let mut partial = Report::default();
        partial.verdict.name = "partial_unknown_loss".to_string();
        assert_eq!(exit_for_report(&partial, true), EXIT_INCOMPLETE);
        assert_eq!(exit_for_report(&partial, false), EXIT_OK);
        let unset = Report::default();
        assert_eq!(unset.verdict.name, "");
        assert_eq!(exit_for_report(&unset, true), EXIT_INCOMPLETE);
        assert_eq!(exit_for_report(&unset, false), EXIT_OK);
        assert_eq!(EXIT_INVALID, 2);
    }

    #[test]
    fn rendered_size_limit() {
        check_rendered_size("tiny", 100).expect("tiny passes");
        check_rendered_size("exact", 5).expect("at-limit passes");
        let err = check_rendered_size("too big", 4).expect_err("over-limit rejects");
        assert_eq!(err.message, "report exceeds size limit");
        assert_eq!(MAX_RENDERED_BYTES, 16777216);
    }

    #[test]
    fn oversize_failure_exits_invalid() {
        // The oversized-render branch delegates to report_failed,
        // so a body past the cap exits 2 with a stderr
        // line. The descriptor write is process-global, so the
        // write runs in a re-executed child: the parent only
        // checks the child's exit status and captured stderr,
        // and parallel harness output in the parent never
        // observes the line.
        if std::env::var("MEMVEIL_OVERSIZE_EXIT_CHILD").is_ok() {
            let code = report_failed("memveil report: ", "report exceeds size limit");
            std::process::exit(code as i32);
        }
        let exe = std::env::current_exe().expect("test binary path resolves");
        let out = std::process::Command::new(exe)
            .arg("--exact")
            .arg("cli::report::tests::oversize_failure_exits_invalid")
            .arg("--nocapture")
            .env("MEMVEIL_OVERSIZE_EXIT_CHILD", "1")
            .output()
            .expect("child re-exec runs");
        assert_eq!(out.status.code(), Some(EXIT_INVALID as i32));
        assert_eq!(out.stderr, b"memveil report: report exceeds size limit\n");
    }

    #[test]
    fn scrub_paths_vectors() {
        assert_eq!(
            scrub_paths("/nonexistent-bridge-dir/nolib.so: cannot open shared object file"),
            "nolib.so: cannot open shared object file"
        );
        assert_eq!(scrub_paths("~/lib/x.so failed"), "x.so failed");
        assert_eq!(scrub_paths("/opt/my dir/x.so: bad"), "x.so: bad");
        assert_eq!(scrub_paths("/home/user name/x.so: bad"), "x.so: bad");
        assert_eq!(scrub_paths("a/b c/d"), "d");
        assert_eq!(scrub_paths("open /a/b then /c/d"), "open b then d");
        assert_eq!(
            scrub_paths("op=open domain=bridge code=2: ok"),
            "op=open domain=bridge code=2: ok"
        );
        assert_eq!(scrub_paths(""), "");
        assert_eq!(scrub_paths("/"), "");
        assert_eq!(scrub_paths("reads/writes"), "writes");
        let fails = "I/O error (os error 5)";
        assert_eq!(scrub_paths(fails), fails);
        assert_eq!(
            scrub_paths(&format!("open /home/alice/x: {fails}")),
            format!("open x: {fails}")
        );
        assert_eq!(
            scrub_paths(&format!("open /proc/iomem: {fails}")),
            format!("open /proc/iomem: {fails}")
        );
    }

    #[test]
    fn paths_of_the_system_stay_whole_and_no_others() {
        for whole in [
            "tracefs not mounted at /sys/kernel/tracing (no tracefs entry in /proc/mounts)",
            "cannot open /dev/sev-guest: denied",
            "cannot open /sys/fs/bpf or /sys/fs/cgroup",
            "see \"/usr/share/doc/memveil\", /proc/sys/kernel/kptr_restrict.",
        ] {
            assert_eq!(scrub_paths(whole), whole);
        }
        for (said, want) in [
            ("open /sys/../home/alice/x", "open x"),
            ("open /proc/1/root/home/alice/x", "open x"),
            ("open /proc/self/cwd/alice/x", "open x"),
            ("open /dev/shm/alice/x", "open x"),
            ("open /usr/home/alice/x", "open x"),
            ("open /usr/local/alice/x", "open x"),
            ("open /sysadmin/alice/x", "open x"),
            ("open /home/alice/sys/x", "open x"),
            ("open /usr/my dir/alice/x", "open x"),
            ("open /dev/x:/home/alice/x", "open x"),
            ("open --log=/sys/x", "open x"),
            ("open /sys/fs/bpf/alice/x", "open x"),
            ("open /sys/fs/cgroup/user.slice/alice.service/x", "open x"),
            ("open /dev/vg_alice/home", "open home"),
            ("open /sys/x,/home/alice/y", "open y"),
            ("open /sys/x;/home/alice/y", "open y"),
            ("open /sys/x=/home/alice/y", "open y"),
            ("open /home/alice /sys/x", "open /sys/x"),
        ] {
            assert_eq!(scrub_paths(said), want, "{said}");
        }
    }

    #[test]
    fn refusal_lines_vectors() {
        let full = refusal_stderr_lines(
            "record",
            "tracefs denied (privilege): /sys/kernel/tracing/events",
            "tracefs-denied",
            "run as root",
        );
        assert_eq!(full.len(), 3);
        assert_eq!(
            full[0],
            "memveil record: tracefs denied (privilege): /sys/kernel/tracing/events\n"
        );
        assert_eq!(full[1], "memveil record: code: tracefs-denied\n");
        assert_eq!(full[2], "memveil record: fix: run as root\n");
        let plain = refusal_stderr_lines("record", "cannot open evidence", "", "");
        assert_eq!(plain.len(), 1);
    }

    #[test]
    fn sanitize_and_neutralize_vectors() {
        let clean = sanitize_diagnostic("opt \u{1b}[2J\nnext\u{7f} é");
        assert!(!clean.as_bytes().contains(&0x1b));
        assert!(clean.contains("\\n"));
        assert!(clean.contains('é'));
        let kept = neutralize_controls("usage:\n  memveil \u{1b} report\n");
        assert!(kept.contains("usage:\n  memveil "));
        assert!(!kept.as_bytes().contains(&0x1b));
        assert!(kept.contains('\u{fffd}'));
        for b in kept.as_bytes() {
            assert!(*b == 0x0a || *b == 0x5c || *b >= 0x20);
        }
    }

    #[test]
    fn report_usage_shape() {
        let text = VERB.help();
        assert!(text.starts_with("usage: memveil report [--format text|json|markdown]"));
        assert!(text.contains("--long-lived-after DURATION"));
        assert!(text.contains("at most 4294967296"));
        assert!(text.contains("Exit 0 for a rendered report"));
        assert!(!text.contains("exits 5"));
        assert!(text.contains("Example:"));
        assert!(text.ends_with(
            "fingerprints. See\nhttps://github.com/mingulov/memveil/blob/main/docs/support.md\n"
        ));
    }

    #[test]
    fn assessment_rejects_competing_views() {
        let words = args(&["--assessment", "--format", "json", "--strict", "capture"]);
        let parsed = parse_report_args(&words).unwrap();
        assert!(parsed.assessment);
        assert_eq!(parsed.format, "json");
        assert!(parsed.strict);
        for extra in [
            vec!["--format", "markdown"],
            vec!["--long-lived-after", "1s"],
        ] {
            let mut request = vec!["--assessment", "capture"];
            request.extend(extra);
            assert!(parse_report_args(&args(&request)).is_err());
        }
        assert!(!parse_report_args(&args(&["capture"])).unwrap().assessment);
    }

    #[test]
    fn removed_views_are_refused() {
        for flag in ["--policy", "--source", "--require-channels"] {
            let err = parse_report_args(&args(&[flag, "x", "d"])).expect_err("option is gone");
            assert_eq!(err.message, format!("unknown option: {flag}"));
        }
        for fmt in ["conversion-timing", "virtio-hook-mix", "source-quality"] {
            let err =
                parse_report_args(&args(&["--format", fmt, "d"])).expect_err("format is gone");
            assert_eq!(err.message, format!("unknown format: {fmt}"));
        }
    }
}
