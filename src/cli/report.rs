// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline report command: read one capture, reduce, render, exit.
//!
//! The report verb wires the reader, the composed analyzer, and the
//! renderers into one offline pipeline. It never collects: no kernel,
//! device, or native-bridge import is needed to use it.
//!
//! Exit codes are exact: 0 means a valid finalized report was rendered,
//! 4 means checkpoint recovery or incomplete evidence under --strict,
//! 5 means a proved policy violation under --policy --strict,
//! and 2 means invalid input or usage. A rendering
//! failure on an accepted report is an internal error and exits 1.
//! An oversized render exits 2 via report_failed, mirroring invalid input.

use super::source_quality;
pub use super::source_quality::SourceQualityRequest;
use super::virtio_hook_mix::{Replay as VirtioHookMixReplay, VIRTIO_HOOK_MIX_FORMAT};
use crate::analysis::diagnostics::diagnose_report;
use crate::analysis::engine::Analyzer;
use crate::analysis::exposure_policy::{
    EvalInput, Evaluation, evaluate, evaluate_copy, strict_exit,
};
use crate::analysis::journal_conversions::{JournalAnalyzer, apply_journal_checkpoint};
use crate::analysis::lifetime_timing::LifetimeTiming;
use crate::analysis::profile_copy::{CopyReadout, CopyReplay, Verification};
use crate::analysis::tdx_phase_timing::TdxTiming;
use crate::capture::exposure_records::snapshot_json;
use crate::capture::reader::{
    CaptureReader, DEFAULT_MAX_EVENTS_BYTES, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_SESSION_BYTES,
    ReaderLimits, read_capture, read_capture_os, read_remedy,
};
use crate::cli::durations::parse_duration_ns_with_millis;
use crate::model::event::Event;
use crate::model::exposure::{
    CoverageSource, JOURNAL_CAPABILITIES, ORDINARY_CAPABILITIES, PLANNED_CAPABILITIES,
};
use crate::model::policy::{CopyPolicy, validate_policy};
use crate::model::report::{Report, apply_checkpoint, apply_commitment, apply_integrity};
use crate::platform::policy_reader::{ReportPolicy, read_report_policy};
use crate::platform::profiles::profiles_present;
use crate::platform::stdout::write_stdout;
use crate::render::journal_timing::{CONVERSION_TIMING_FORMAT, render as render_conversion_timing};
use crate::render::json::render_journal_json;
use crate::render::markdown::render_journal_markdown;
use crate::render::render::render;
use crate::render::text::{escape_text, render_journal_text};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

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
/// Proved policy violation under --policy --strict.
pub const EXIT_POLICY_VIOLATION: i64 = 5;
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
    /// Output format: text, json, markdown, or a scoped experimental view.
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
    pub dir: String,
    /// Authored policy file to evaluate; `None` skips evaluation.
    pub policy: Option<String>,
    /// Independent explicit source quality request.
    pub source_quality: Option<SourceQualityRequest>,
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
            dir: String::new(),
            policy: None,
            source_quality: None,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_session_bytes: DEFAULT_MAX_SESSION_BYTES,
            max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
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

/// Usage text for the report verb.
pub fn report_usage() -> String {
    concat!(
        "usage: memveil report [--format text|json|markdown|conversion-timing|virtio-hook-mix|source-quality] [--allow-partial]\n",
        "       [--strict] [--assessment] [--policy FILE] [--long-lived-after DURATION]\n",
        "       [--max-line-bytes N] [--max-session-bytes N]\n",
        "       [--max-events-bytes N]\n",
        "       [--source ID] [--source-profile PROFILE] [--require-channels CHANNELS] DIR\n",
        "       memveil report --since OLD NEW [--strict]\n",
        "\n",
        "Explain one capture: the common case is memveil report DIR\n",
        "(no root needed). Read the capture in DIR, reduce its events\n",
        "to metrics, and print one report on stdout. Diagnostics go to\n",
        "stderr. Counts always cover the whole capture window.\n",
        "\n",
        "  --format NAME     text (default), json, markdown, conversion-timing, virtio-hook-mix, or source-quality.\n",
        "                    conversion-timing is experimental JSON for retained\n",
        "                    journal, object-lifetimes or TDX callback intervals.\n",
        "                    virtio-hook-mix reports retained queue hook types.\n",
        "                    source-quality is experimental JSON for a verified source.\n",
        "  --source ID       exact registered source id for source-quality.\n",
        "  --source-profile PROFILE\n",
        "                    optional exact profile id for source-quality.\n",
        "  --require-channels CHANNELS\n",
        "                    required comma-separated quality channels for source-quality.\n",
        "                    Names: detail,aggregate,identity,baseline,terminal.\n",
        "  --allow-partial   recover a verified checkpoint prefix.\n",
        "  --strict          exit 4 unless the report verdict is\n",
        "                    complete. Object-lifetime and TDX timing also need\n",
        "                    a finalized capture with verified session commitment.\n",
        "  --assessment      summarize guest-visible observations, gaps and next checks\n",
        "                    (text/json; optional authored --policy, unchanged exits).\n",
        "  --since OLD NEW   say what changed between two recordings of one guest:\n",
        "                    platform, kernel, configuration, shared total, sharers.\n",
        "                    Only --strict can be added: exit 4 when a part, or\n",
        "                    something in it, could not be compared. Recordings of\n",
        "                    different guests are refused with exit 2.\n",
        "  --policy FILE     evaluate one authored policy file\n",
        "                    against the capture and show the\n",
        "                    per-rule results.\n",
        "  --long-lived-after DURATION\n",
        "                    enable the informational long-lived\n",
        "                    finding past this open age, plus count\n",
        "                    bounds for observed mapping births.\n",
        "                    Units: ms, s, m, h (bare digits: s).\n",
        "  --max-line-bytes N\n",
        "                    per-record cap, at most 65536.\n",
        "  --max-session-bytes N\n",
        "                    session file cap, at most 16777216.\n",
        "  --max-events-bytes N\n",
        "                    total work cap, at most 4294967296.\n",
        "\n",
        "Example:\n",
        "  memveil report /tmp/cap1\n",
        "  memveil report --format json /tmp/cap1\n",
        "\n",
        "Exit 0 for a rendered report (completeness rides in the\n",
        "verdict field), 4 under --strict unless the verdict is\n",
        "complete, and 4 for checkpoint recovery. With --policy,\n",
        "a proved strict violation exits 5, incomplete strict\n",
        "evidence exits 4, and a non-strict run shows the policy\n",
        "result with exit 0. Invalid input or\n",
        "usage exits 2; corrupt final captures are never recovered.\n",
        "source-quality independently exits 0 when requested channels\n",
        "qualify, or 4 when withheld. It does not use --strict, --policy,\n",
        "--allow-partial or --long-lived-after.\n",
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

/// Escape one untrusted fragment for a single-line diagnostic.
///
/// Newlines, tabs, and returns become literal backslash sequences
/// and other C0 bytes and DEL become U+FFFD, so hostile capture or
/// argument bytes can neither split log lines nor smuggle terminal
/// sequences into stderr. Printable text passes through untouched.
pub fn sanitize_diagnostic(frag: &str) -> String {
    escape_text(frag)
}

/// Strip control bytes from stderr text, keeping newlines.
///
/// Backstop for fixed multi-line diagnostics such as usage: C0
/// bytes other than newline and DEL become U+FFFD while newlines
/// survive, so the layout of trusted text is preserved.
pub fn neutralize_controls(text: &str) -> String {
    let raw = text.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    for &b in raw {
        if b == 0x0a {
            out.push(b);
        } else if b < 0x20 || b == 0x7f {
            out.extend_from_slice(&[0xef, 0xbf, 0xbd]);
        } else {
            out.push(b);
        }
    }
    // Only ASCII bytes are rewritten, so UTF-8 validity survives.
    String::from_utf8(out).expect("ascii-only rewrite keeps UTF-8 valid")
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

/// Whether the next word goes on with a path that has a space in it.
fn next_is_a_part(rest: &[u8]) -> bool {
    let next = rest
        .split(|&b| is_scrub_sep(b))
        .find(|word| !word.is_empty());
    next.is_some_and(|word| word[0] != b'/' && word.contains(&b'/'))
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
            while m < raw.len() && !is_scrub_sep(raw[m]) {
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
/// code line appears only for a classified refusal, so
/// legacy selection diagnostics keep one line, and the
/// fix line only when a remedy applies. Fragments are
/// escaped; the write boundary decides scrubbing.
pub fn refusal_stderr_lines(verb: &str, diagnostic: &str, code: &str, fix: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "memveil {verb}: {}\n",
        sanitize_diagnostic(diagnostic)
    ));
    if !code.is_empty() && code != "profile" {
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

/// True when `<dir>/manifest.txt` is absent, not merely unreadable.
///
/// Only [`std::io::ErrorKind::NotFound`] counts: a present but
/// malformed manifest, or a profiles path that is not a directory,
/// keeps its loader diagnostic instead of this shape.
pub fn profiles_manifest_missing(dir: &str) -> bool {
    let probe = format!("{dir}/manifest.txt");
    matches!(
        std::fs::symlink_metadata(&probe),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Fix line when this user may not read the profiles directory or its
/// manifest, else "".
pub fn unreadable_profiles_fix(verb: &str, dir: &str) -> String {
    use std::os::unix::fs::OpenOptionsExt;
    // Nonblocking: the place may hold a pipe.
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("{dir}/manifest.txt"));
    match opened {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => format!(
            "memveil {verb}: fix: run with sudo, or make the profiles directory readable for this user\n"
        ),
        _ => String::new(),
    }
}

/// Basename of a profiles dir for the lone-install diagnostic.
///
/// Directory components never reach stderr (explicit words and
/// auto-resolved install paths alike); the basename still names
/// which directory was searched, and the fixed `manifest.txt`
/// leaf is not caller data. Falls back to the whole input only
/// for empty or all-slash inputs, which carry no layout.
fn profiles_dir_basename(dir: &str) -> &str {
    dir.rsplit('/').find(|part| !part.is_empty()).unwrap_or(dir)
}

/// Missing-manifest stderr lines: diagnostic naming the searched manifest, fix.
///
/// Both lines carry the verb prefix and newline; the diagnostic
/// names the searched directory by basename plus the fixed
/// `manifest.txt` leaf. Fragments are escaped; write both lines
/// through the trusted writer: neither carries directory
/// components, so the basename and the fix command survive
/// intact without leaking filesystem layout.
pub fn no_profiles_lines(verb: &str, dir: &str) -> Vec<String> {
    let fix = if dir.ends_with("/bin/../profiles") {
        // Found from the program's own place, not named by the caller.
        "restore the complete profiles directory, pass --profiles-dir DIR, or move the program out of bin/"
    } else if profiles_present(dir) {
        "restore the complete profiles directory, or pass --profiles-dir DIR"
    } else {
        "pass a complete profiles directory, or leave out --profiles-dir to use the default profiles"
    };
    vec![
        format!(
            "memveil {verb}: no profiles found: {}/manifest.txt does not exist\n",
            sanitize_diagnostic(profiles_dir_basename(dir))
        ),
        format!("memveil {verb}: fix: {fix}\n"),
    ]
}

/// Prefix of a refused profiles load.
pub const PROFILES_LOAD_PREFIX: &str = "cannot load profiles: ";

/// Report a refused profiles load: with the fix when the manifest is
/// missing or this user may not read it, else `detail` alone.
pub fn profiles_refused(verb: &str, dir: &str, detail: &str) -> i64 {
    let wrote = if profiles_manifest_missing(dir) {
        no_profiles_lines(verb, dir)
            .iter()
            .try_for_each(|line| write_stderr_trusted(line))
    } else {
        write_stderr(&format!(
            "memveil {verb}: {}\n",
            sanitize_diagnostic(detail)
        ))
        .and_then(|()| write_stderr_trusted(&unreadable_profiles_fix(verb, dir)))
    };
    match wrote {
        Ok(()) => EXIT_REFUSAL,
        Err(_) => EXIT_INTERNAL,
    }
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

fn is_option(text: &str) -> bool {
    text.as_bytes().first() == Some(&0x2d)
}

/// Split one `--flag=value` word into its flag and inline value.
///
/// Returns `None` unless the word starts with `--` and carries `=`;
/// the split lands on the first `=`, so values may contain more.
/// Single-dash words never split.
pub fn split_flag_eq(tok: &str) -> Option<(&str, &str)> {
    if tok.len() > 2
        && tok.as_bytes().starts_with(b"--")
        && let Some(eq) = tok.find('=')
    {
        return Some((&tok[..eq], &tok[eq + 1..]));
    }
    None
}

/// Byte-wise [`split_flag_eq`] over a raw argv word.
pub fn split_flag_eq_bytes(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if raw.len() > 2
        && raw.starts_with(b"--")
        && let Some(eq) = raw.iter().position(|&b| b == 0x3d)
    {
        return Some((&raw[..eq], &raw[eq + 1..]));
    }
    None
}

/// Expand `--flag=value` words for known value flags into pairs.
///
/// Only flags in `value_flags` split, into the bare flag plus the
/// inline value (which may itself contain `=`); every other word
/// passes through untouched, so unknown-option errors keep echoing
/// the original token and boolean flags never gain an inline form.
/// A word in value position never splits: the parsers consume the
/// word after a bare value flag unconditionally, so the expansion
/// tracks the same consumption (a bare value flag arms the next
/// word; an inline word never does). Callers parse the expansion
/// exactly like spaced words, so both spellings share every error
/// path.
pub fn expand_flag_eq(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut value_next = false;
    for arg in args {
        if value_next {
            out.push(arg.clone());
            value_next = false;
            continue;
        }
        if value_flags.contains(&arg.as_str()) {
            out.push(arg.clone());
            value_next = true;
            continue;
        }
        let mut split = false;
        if let Some((flag, value)) = split_flag_eq(arg)
            && value_flags.contains(&flag)
        {
            out.push(flag.to_string());
            out.push(value.to_string());
            split = true;
        }
        if !split {
            out.push(arg.clone());
        }
    }
    out
}

/// Byte-wise [`expand_flag_eq`] over raw argv words.
///
/// Value-position words pass through untouched, exactly like the
/// text form: a bare value flag arms the next word.
pub fn expand_flag_eq_os(args: &[OsString], value_flags: &[&[u8]]) -> Vec<OsString> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let mut out = Vec::with_capacity(args.len());
    let mut value_next = false;
    for arg in args {
        if value_next {
            out.push(arg.clone());
            value_next = false;
            continue;
        }
        if value_flags.contains(&arg.as_bytes()) {
            out.push(arg.clone());
            value_next = true;
            continue;
        }
        let mut split = false;
        if let Some((flag, value)) = split_flag_eq_bytes(arg.as_bytes())
            && value_flags.contains(&flag)
        {
            out.push(OsString::from_vec(flag.to_vec()));
            out.push(OsString::from_vec(value.to_vec()));
            split = true;
        }
        if !split {
            out.push(arg.clone());
        }
    }
    out
}

/// Accepted `--capability` ids: the three record channels, the two
/// journal-only names and the seven planned names (all parseable,
/// refused later as channel-less), and the `all` alias. Built
/// from the model-owned family lists so the error vocabulary
/// cannot drift from the parser.
pub fn capability_ids() -> String {
    let mut ids: Vec<&str> = ORDINARY_CAPABILITIES.to_vec();
    ids.extend(JOURNAL_CAPABILITIES.iter());
    ids.extend(PLANNED_CAPABILITIES.iter());
    ids.push("all");
    ids.join(", ")
}

/// Usage detail for a rejected `--capability` list: the parser reason
/// plus the accepted ids, so the error teaches the vocabulary.
pub fn invalid_capability_message(err: &str) -> String {
    format!("{err}; valid capabilities: {}", capability_ids())
}

/// Strict decimal limit: 1..cap, no leading zeros.
pub(crate) fn parse_limit(text: &str, what: &str, cap: u64) -> Result<usize, CliError> {
    parse_limit_bytes(text.as_bytes(), what, cap)
}

/// Byte-wise [`parse_limit`]: non-UTF-8 values fail exactly like
/// ASCII garbage, because the decimal grammar never echoes its
/// input (Mojo parses argv bytes the same way).
pub(crate) fn parse_limit_bytes(raw: &[u8], what: &str, cap: u64) -> Result<usize, CliError> {
    if raw.is_empty() || raw.len() > 10 {
        return Err(CliError {
            message: format!("{what} needs a decimal value"),
        });
    }
    if raw[0] < 0x31 || raw[0] > 0x39 {
        return Err(CliError {
            message: format!("{what} needs a decimal value"),
        });
    }
    // Ten digits fit u64 with room; the cap check below decides.
    let mut v: u64 = 0;
    for &b in raw {
        if !b.is_ascii_digit() {
            return Err(CliError {
                message: format!("{what} needs a decimal value"),
            });
        }
        v = v * 10 + u64::from(b - 0x30);
    }
    if v > cap {
        return Err(CliError {
            message: format!("{what} above cap"),
        });
    }
    Ok(v as usize)
}

/// Value-taking report flags: the `--flag=value` set.
const REPORT_VALUE_FLAGS: &[&str] = &[
    "--format",
    "--long-lived-after",
    "--max-line-bytes",
    "--max-session-bytes",
    "--max-events-bytes",
    "--policy",
    "--source",
    "--source-profile",
    "--require-channels",
];

fn report_format_supported(format: &str) -> bool {
    matches!(
        format,
        "text"
            | "json"
            | "markdown"
            | CONVERSION_TIMING_FORMAT
            | VIRTIO_HOOK_MIX_FORMAT
            | source_quality::FORMAT
    )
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
    let message = if opts.format == source_quality::FORMAT {
        if opts.source_quality.is_none() {
            Some("source-quality requires --source and --require-channels")
        } else if opts.strict
            || opts.allow_partial
            || opts.policy.is_some()
            || opts.has_long_lived_after
        {
            Some(
                "source-quality cannot be combined with --strict, --allow-partial, --policy or --long-lived-after",
            )
        } else {
            None
        }
    } else if opts.source_quality.is_some() {
        Some("source quality options require --format source-quality")
    } else {
        None
    };
    message.map_or(Ok(()), |message| {
        Err(CliError {
            message: message.into(),
        })
    })
}

/// Parse report arguments without the leading verb.
pub fn parse_report_args(args: &[String]) -> Result<ReportOptions, CliError> {
    let expanded = expand_flag_eq(args, REPORT_VALUE_FLAGS);
    let args = &expanded;
    let mut opts = ReportOptions::default();
    let mut source_quality = source_quality::Arguments::default();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--format" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--format needs a value".to_string(),
                });
            }
            let v = args[i + 1].as_str();
            if !report_format_supported(v) {
                return Err(CliError {
                    message: format!("unknown format: {v}"),
                });
            }
            opts.format = v.to_string();
            i += 2;
        } else if tok == "--allow-partial" {
            opts.allow_partial = true;
            i += 1;
        } else if tok == "--assessment" {
            opts.assessment = true;
            i += 1;
        } else if tok == "--strict" {
            opts.strict = true;
            i += 1;
        } else if tok == "--long-lived-after" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--long-lived-after needs a value".to_string(),
                });
            }
            match parse_duration_ns_with_millis(&args[i + 1]) {
                Ok(ns) => opts.long_lived_after_ns = ns,
                Err(e) => {
                    return Err(CliError {
                        message: format!("--long-lived-after {e}"),
                    });
                }
            }
            opts.has_long_lived_after = true;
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
            opts.max_events_bytes = parse_limit(&args[i + 1], "--max-events-bytes", 4294967296)?;
            i += 2;
        } else if tok == "--policy" {
            if i + 1 >= args.len() {
                return Err(CliError {
                    message: "--policy needs a value".to_string(),
                });
            }
            opts.policy = Some(args[i + 1].clone());
            i += 2;
        } else if source_quality::FLAGS.contains(&tok) {
            let value = args.get(i + 1).ok_or_else(|| CliError {
                message: format!("{tok} needs a value"),
            })?;
            source_quality
                .set(tok, value)
                .map_err(|message| CliError { message })?;
            i += 2;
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
    if opts.dir.is_empty() {
        return Err(CliError {
            message: "missing capture directory".to_string(),
        });
    }
    opts.source_quality = source_quality
        .finish(&opts.format)
        .map_err(|message| CliError { message })?;
    validate_report_view(&opts)?;
    Ok(opts)
}

/// Raw parse failure: a printable usage error, or silence.
///
/// `Silent` mirrors Mojo's escape-time raise: the diagnostic
/// would embed non-UTF-8 bytes, so the run exits 1 printing
/// nothing instead of lossy-decoding a misleading path.
#[derive(Debug)]
enum OsParseFail {
    /// Emit through `report_failed` (exit 2).
    Message(CliError),
    /// Exit 1 with no output.
    Silent,
}

/// Byte-wise [`parse_report_args`] result: decoded options plus the raw directory.
#[derive(Debug)]
struct ReportArgsOs {
    /// Decoded flags, formats, durations, and limits.
    opts: ReportOptions,
    /// Capture directory positional in raw bytes.
    dir_os: OsString,
}

/// Byte-wise [`parse_report_args`] over raw argv words.
///
/// Flags compare as bytes, values that never echo (`--max-*`)
/// parse as bytes, and values the diagnostics would echo
/// (`--format`, `--long-lived-after`, unknown options) silence
/// the run when they cannot decode. Error precedence and
/// recorded values match [`parse_report_args`] exactly.
fn parse_report_args_os(args: &[OsString]) -> Result<ReportArgsOs, OsParseFail> {
    const FLAGS: &[&[u8]] = &[
        b"--format",
        b"--long-lived-after",
        b"--max-line-bytes",
        b"--max-session-bytes",
        b"--max-events-bytes",
        b"--policy",
        b"--source",
        b"--source-profile",
        b"--require-channels",
    ];
    let expanded = expand_flag_eq_os(args, FLAGS);
    let args = &expanded;
    let mut opts = ReportOptions::default();
    let mut source_quality = source_quality::Arguments::default();
    let mut dir_os = OsString::new();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_bytes();
        if tok == b"--format" {
            if i + 1 >= args.len() {
                return Err(OsParseFail::Message(CliError {
                    message: "--format needs a value".to_string(),
                }));
            }
            match args[i + 1].to_str() {
                Some(v) if report_format_supported(v) => {
                    opts.format = v.to_string();
                }
                Some(v) => {
                    return Err(OsParseFail::Message(CliError {
                        message: format!("unknown format: {v}"),
                    }));
                }
                // The refusal echoes the value, which cannot decode.
                None => return Err(OsParseFail::Silent),
            }
            i += 2;
        } else if tok == b"--allow-partial" {
            opts.allow_partial = true;
            i += 1;
        } else if tok == b"--assessment" {
            opts.assessment = true;
            i += 1;
        } else if tok == b"--strict" {
            opts.strict = true;
            i += 1;
        } else if tok == b"--long-lived-after" {
            if i + 1 >= args.len() {
                return Err(OsParseFail::Message(CliError {
                    message: "--long-lived-after needs a value".to_string(),
                }));
            }
            let Some(text) = args[i + 1].to_str() else {
                // The duration refusal echoes its input.
                return Err(OsParseFail::Silent);
            };
            match parse_duration_ns_with_millis(text) {
                Ok(ns) => opts.long_lived_after_ns = ns,
                Err(e) => {
                    return Err(OsParseFail::Message(CliError {
                        message: format!("--long-lived-after {e}"),
                    }));
                }
            }
            opts.has_long_lived_after = true;
            i += 2;
        } else if tok == b"--max-line-bytes" {
            if i + 1 >= args.len() {
                return Err(OsParseFail::Message(CliError {
                    message: "--max-line-bytes needs a value".to_string(),
                }));
            }
            match parse_limit_bytes(args[i + 1].as_bytes(), "--max-line-bytes", 65536) {
                Ok(v) => opts.max_line_bytes = v,
                Err(e) => return Err(OsParseFail::Message(e)),
            }
            i += 2;
        } else if tok == b"--max-session-bytes" {
            if i + 1 >= args.len() {
                return Err(OsParseFail::Message(CliError {
                    message: "--max-session-bytes needs a value".to_string(),
                }));
            }
            match parse_limit_bytes(args[i + 1].as_bytes(), "--max-session-bytes", 16777216) {
                Ok(v) => opts.max_session_bytes = v,
                Err(e) => return Err(OsParseFail::Message(e)),
            }
            i += 2;
        } else if tok == b"--max-events-bytes" {
            if i + 1 >= args.len() {
                return Err(OsParseFail::Message(CliError {
                    message: "--max-events-bytes needs a value".to_string(),
                }));
            }
            match parse_limit_bytes(args[i + 1].as_bytes(), "--max-events-bytes", 4294967296) {
                Ok(v) => opts.max_events_bytes = v,
                Err(e) => return Err(OsParseFail::Message(e)),
            }
            i += 2;
        } else if tok == b"--policy" {
            if i + 1 >= args.len() {
                return Err(OsParseFail::Message(CliError {
                    message: "--policy needs a value".to_string(),
                }));
            }
            let Some(path) = args[i + 1].to_str() else {
                // Policy read errors echo the path.
                return Err(OsParseFail::Silent);
            };
            opts.policy = Some(path.to_string());
            i += 2;
        } else if let Some(flag) = source_quality::FLAGS
            .iter()
            .copied()
            .find(|f| f.as_bytes() == tok)
        {
            let value = args.get(i + 1).ok_or_else(|| {
                OsParseFail::Message(CliError {
                    message: format!("{flag} needs a value"),
                })
            })?;
            let value = value.to_str().ok_or(OsParseFail::Silent)?;
            source_quality
                .set(flag, value)
                .map_err(|message| OsParseFail::Message(CliError { message }))?;
            i += 2;
        } else if tok.first() == Some(&0x2d) {
            match args[i].to_str() {
                Some(text) => {
                    return Err(OsParseFail::Message(CliError {
                        message: format!("unknown option: {text}"),
                    }));
                }
                // The refusal echoes the token, which cannot decode.
                None => return Err(OsParseFail::Silent),
            }
        } else {
            // An empty positional leaves the directory empty, so
            // a later word still claims it — exactly like Mojo's
            // `opts.dir != ""` rule and the &str parser above.
            if !dir_os.is_empty() {
                return Err(OsParseFail::Message(CliError {
                    message: "too many arguments".to_string(),
                }));
            }
            dir_os = args[i].clone();
            i += 1;
        }
    }
    if dir_os.is_empty() {
        return Err(OsParseFail::Message(CliError {
            message: "missing capture directory".to_string(),
        }));
    }
    opts.source_quality = source_quality
        .finish(&opts.format)
        .map_err(|message| OsParseFail::Message(CliError { message }))?;
    validate_report_view(&opts).map_err(OsParseFail::Message)?;
    Ok(ReportArgsOs { opts, dir_os })
}

/// Run the report verb over raw argv words; return the exit code.
///
/// Byte-identical to [`run_report`] on UTF-8 input (which it
/// delegates to); non-UTF-8 words follow Mojo's byte-wise
/// argv handling instead of failing as usage.
pub fn run_report_os(args: &[OsString]) -> i64 {
    if args
        .iter()
        .any(|a| a.as_bytes() == b"--help" || a.as_bytes() == b"-h")
    {
        match write_stdout(&report_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil report: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    if super::since::wanted(args) {
        return super::since::run(args);
    }
    let words: Option<Vec<String>> = args
        .iter()
        .map(|a| a.to_str().map(str::to_string))
        .collect();
    if let Some(words) = words {
        return run_report(&words);
    }
    match parse_report_args_os(args) {
        Ok(parsed) => {
            if parsed.dir_os.to_str().is_some() {
                // Unreachable: every non-UTF-8 word except the
                // capture directory fails or silences the parse
                // above, so a parsed UTF-8 directory means all
                // words decoded — which the fast path handled.
                // Fail closed without writing rather than risk a
                // lossy open.
                return EXIT_INTERNAL;
            }
            run_report_parsed(&parsed.opts, Some(&parsed.dir_os))
        }
        Err(OsParseFail::Message(e)) => report_failed("memveil report: ", &e.message),
        Err(OsParseFail::Silent) => EXIT_INTERNAL,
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

/// Map a policy report to the process exit code.
///
/// Recovery stays partial in both modes: a recovered capture
/// with a finding exits 4 whether or not --strict passed. A
/// non-strict run otherwise exits 0 with the policy result
/// shown, never routed through the strict table. Under
/// --strict a proved violation exits 5 and incomplete
/// required evidence exits 4; only a complete verdict beside
/// conforms or an explicitly permitted deviates_known keeps 0.
pub fn exit_for_policy_report(rep: &Report, strict: bool, overall: &str, recovered: bool) -> i64 {
    if recovered {
        return EXIT_INCOMPLETE;
    }
    if !strict {
        return EXIT_OK;
    }
    match strict_exit(overall) {
        5 => EXIT_POLICY_VIOLATION,
        4 => EXIT_INCOMPLETE,
        2 => EXIT_INVALID,
        _ => exit_for_report(rep, true),
    }
}

/// Render a finish-path failure the way the Mojo `String(e)` does.
///
/// The reducer raises a typed analysis error whose default
/// rendering is `AnalysisError(message=...)`; the detail rides
/// through unchanged.
pub(crate) fn analysis_error_text(message: &str) -> String {
    format!("AnalysisError(message={message})")
}

fn report_failed(prefix: &str, detail: &str) -> i64 {
    let line = format!("{prefix}{}\n", sanitize_diagnostic(detail));
    match write_stderr(&line) {
        Ok(()) => EXIT_INVALID,
        Err(_) => EXIT_INTERNAL,
    }
}

/// Policy refusal, with what to write when the form is not the
/// current one.
fn report_policy_failed(detail: &str) -> i64 {
    let failed = report_failed("memveil report: ", detail);
    // Fixed texts: the page keeps its directory.
    let fix = if detail.starts_with("invalid policy: bad-version: schema_version ") {
        "memveil report: fix: write that version, and give each source its profile in applies_to.source_profiles; see docs/exposure-policy.md\n"
    } else if detail.starts_with("invalid policy: single-profile: ") {
        "memveil report: fix: give each source its profile in applies_to.source_profiles; see docs/exposure-policy.md\n"
    } else {
        return failed;
    };
    if failed != EXIT_INVALID {
        return failed;
    }
    match write_stderr_trusted(fix) {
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

/// Run the report verb; return the process exit code.
///
/// `args` excludes the program name and the report word. The rendered
/// report goes to stdout and nothing else does; every diagnostic
/// goes to stderr. A broken standard error maps to exit 1.
pub fn run_report(args: &[String]) -> i64 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        match write_stdout(&report_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil report: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    let opts = match parse_report_args(args) {
        Ok(opts) => opts,
        Err(e) => return report_failed("memveil report: ", &e.message),
    };
    run_report_parsed(&opts, None)
}

struct ExposureTimings {
    lifetimes: Option<Box<LifetimeTiming>>,
    tdx: Option<Box<TdxTiming>>,
}

impl ExposureTimings {
    fn new(sources: &[CoverageSource]) -> Option<Self> {
        let lifetimes = LifetimeTiming::new(sources).map(Box::new);
        let tdx = TdxTiming::new(sources).map(Box::new);
        (lifetimes.is_some() || tdx.is_some()).then_some(Self { lifetimes, tdx })
    }

    fn observe(&mut self, ev: &Event) {
        if let Some(lifetimes) = &mut self.lifetimes {
            lifetimes.observe(ev);
        }
        if let Some(tdx) = &mut self.tdx {
            tdx.observe(ev);
        }
    }
}

/// A typed timing window uses declared exposure-source metadata as
/// well as event rows. Strict completion needs both verified layers;
/// an event-only seal is still useful for non-strict retained replay.
fn committed_timing_window(reader: &CaptureReader) -> bool {
    reader.session.finalized
        && !reader.checkpoint_prefix
        && !reader.partial
        && reader.integrity_verified
        && reader.commitment_verified
}

fn report_journal_analyzer(reader: &CaptureReader, opts: &ReportOptions) -> JournalAnalyzer {
    let analyzer = JournalAnalyzer::new(reader.session.clone());
    if opts.format == CONVERSION_TIMING_FORMAT {
        analyzer.with_recorded_timing()
    } else {
        analyzer
    }
}

enum PreparedPolicy {
    Exposure(Evaluation),
    Copy(CopyPolicy),
}

/// Finish the single replay at checked EOF before attaching a copy verdict.
/// The assessment and the authored rule see precisely the same readout.
fn finish_policy(
    reader: &CaptureReader,
    rep: &mut Report,
    policy: Option<PreparedPolicy>,
    copy: Option<CopyReplay>,
) -> Result<Option<CopyReadout>, String> {
    let copy = copy.map(|replay| {
        replay.finish(
            &reader.session,
            Verification {
                events: reader.integrity_verified,
                metadata: reader.commitment_verified,
                recovered: reader.checkpoint_prefix || reader.partial,
            },
        )
    });
    let outcome = match policy {
        Some(PreparedPolicy::Exposure(outcome)) => outcome,
        Some(PreparedPolicy::Copy(rule)) => {
            let input = copy.as_ref().ok_or("missing copy replay")?;
            evaluate_copy(&rule, input).map_err(|err| err.message)?
        }
        None => return Ok(copy),
    };
    rep.has_policy_results = true;
    rep.policy_results = outcome.results;
    rep.policy_overall = outcome.overall;
    Ok(copy)
}

fn render_assessment(
    rep: &Report,
    reader: &CaptureReader,
    opts: &ReportOptions,
    copy: Option<CopyReadout>,
    copy_policy: bool,
) -> String {
    let mut rows = crate::analysis::first_run::project(rep, &reader.session);
    rows.extend(crate::analysis::first_run::project_copy(
        rep,
        &reader.session,
        copy.as_ref(),
    ));
    crate::render::assessment::render(
        rep,
        &reader.session,
        &rows,
        opts.format == "json",
        copy_policy,
    )
}

/// Run the journal report pipeline; return the exit code.
///
/// Mirrors the ordinary pipeline with the journal reducer: duplicate
/// tokens and mixed evidence refuse on the consume path, findings
/// come from the reducer alone (no legacy diagnosis), the checkpoint
/// prefix demotes any complete channel, and the journal renderers
/// print the reduction. Exits match the ordinary convention exactly.
fn run_journal_report(reader: &mut CaptureReader, opts: &ReportOptions) -> i64 {
    let mut analyzer = report_journal_analyzer(reader, opts);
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
        if let Err(e) = analyzer.consume(&ev) {
            return report_failed("memveil report: cannot reduce capture: ", &e.message);
        }
    }
    let mut reduced = match analyzer.finish(reader.session.window_end_ns, reader.partial) {
        Ok(reduced) => reduced,
        Err(e) => {
            return report_failed("memveil report: ", &analysis_error_text(&e.message));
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
    let text = match opts.format.as_str() {
        _ if opts.assessment => render_assessment(&reduced.report, reader, opts, None, false),
        CONVERSION_TIMING_FORMAT => {
            let Some((text, _)) = render_conversion_timing(
                &reduced.report,
                Some((&reduced, &reader.session.journal.profile_id)),
                None,
                None,
                &[],
            ) else {
                let _ =
                    write_stderr("memveil report: internal error: conversion timing unavailable\n");
                return EXIT_INTERNAL;
            };
            text
        }
        "json" => render_journal_json(&reduced.report, &reduced.summary, ""),
        "markdown" => {
            render_journal_markdown(&reduced.report, &reduced.summary, &reduced.regions, "")
        }
        _ => render_journal_text(&reduced.report, &reduced.summary, &reduced.regions, ""),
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
        return EXIT_INCOMPLETE;
    }
    exit_for_report(&reduced.report, opts.strict)
}

/// Run the combined report pipeline: a journal plus attempts or
/// exposure sources in one capture.
///
/// Each event line routes to its own reducer (journal lines to
/// the journal analyzer, everything else to the ordinary one),
/// so results (transition outcomes) and state (object
/// lifetimes) reduce separately and stay distinct in every
/// render. Text and Markdown concatenate the journal render
/// ahead of the ordinary render; JSON embeds both documents
/// under `journal`/`ordinary` (reports are output only). The
/// ordinary JSON keeps its explicit exposure omission.
/// Strict exits 4 unless both reductions are complete.
fn run_combined_report(
    reader: &mut CaptureReader,
    opts: &ReportOptions,
    policy: Option<PreparedPolicy>,
    mut exposure_timing: Option<ExposureTimings>,
) -> i64 {
    let mut journal = report_journal_analyzer(reader, opts);
    let mut ordinary = Analyzer::with_lifetime_threshold(
        reader.session.clone(),
        opts.has_long_lived_after
            .then_some(opts.long_lived_after_ns),
    );
    let copy_policy = matches!(policy, Some(PreparedPolicy::Copy(_)));
    let mut copy_replay =
        (opts.assessment || copy_policy).then(|| CopyReplay::new(&reader.session));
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
        let routed = if ev.has_journal && ev.journal_version {
            journal.consume(&ev).map_err(|e| e.message.clone())
        } else {
            ordinary.consume(&ev).map_err(|e| e.message.clone())
        };
        if let Err(message) = routed {
            return report_failed("memveil report: cannot reduce capture: ", &message);
        }
        if let Some(timing) = &mut exposure_timing {
            timing.observe(&ev);
        }
    }
    let mut reduced = match journal.finish(reader.session.window_end_ns, reader.partial) {
        Ok(reduced) => reduced,
        Err(e) => {
            return report_failed("memveil report: ", &analysis_error_text(&e.message));
        }
    };
    let mut rep = match ordinary.finish(reader.session.window_end_ns, reader.partial) {
        Ok(rep) => rep,
        Err(e) => {
            return report_failed("memveil report: ", &analysis_error_text(&e.message));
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
    }
    diagnose_report(
        &mut rep,
        opts.has_long_lived_after,
        opts.long_lived_after_ns,
    );
    let assessment_copy = match finish_policy(reader, &mut rep, policy, copy_replay) {
        Ok(copy) => copy,
        Err(detail) => return report_failed("memveil report: cannot evaluate policy: ", &detail),
    };
    let mut conversion_incomplete = false;
    let text = match opts.format.as_str() {
        _ if opts.assessment => render_assessment(&rep, reader, opts, assessment_copy, copy_policy),
        CONVERSION_TIMING_FORMAT => {
            let Some((text, incomplete)) = render_conversion_timing(
                &reduced.report,
                Some((&reduced, &reader.session.journal.profile_id)),
                exposure_timing
                    .as_ref()
                    .and_then(|t| t.lifetimes.as_deref()),
                exposure_timing.as_ref().and_then(|t| t.tdx.as_deref()),
                &reader.session.exposure.objects,
            ) else {
                let _ =
                    write_stderr("memveil report: internal error: conversion timing unavailable\n");
                return EXIT_INTERNAL;
            };
            conversion_incomplete = incomplete;
            text
        }
        "json" => {
            let journal_doc = render_journal_json(&reduced.report, &reduced.summary, "")
                .trim_end()
                .to_string();
            let ordinary_doc = match render(&rep, &opts.format, "") {
                Ok(text) => text.trim_end().to_string(),
                Err(_) => {
                    let _ = write_stderr("memveil report: internal error: cannot render report\n");
                    return EXIT_INTERNAL;
                }
            };
            format!("{{\"journal\":{journal_doc},\"ordinary\":{ordinary_doc}}}")
        }
        "markdown" => {
            let journal_doc =
                render_journal_markdown(&reduced.report, &reduced.summary, &reduced.regions, "");
            let ordinary_doc = match render(&rep, &opts.format, "") {
                Ok(text) => text,
                Err(_) => {
                    let _ = write_stderr("memveil report: internal error: cannot render report\n");
                    return EXIT_INTERNAL;
                }
            };
            format!("{}\n{}", journal_doc.trim_end(), ordinary_doc)
        }
        _ => {
            let journal_doc =
                render_journal_text(&reduced.report, &reduced.summary, &reduced.regions, "");
            let ordinary_doc = match render(&rep, &opts.format, "") {
                Ok(text) => text,
                Err(_) => {
                    let _ = write_stderr("memveil report: internal error: cannot render report\n");
                    return EXIT_INTERNAL;
                }
            };
            format!("{}\n{}", journal_doc.trim_end(), ordinary_doc)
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
        return EXIT_INCOMPLETE;
    }
    if opts.format == CONVERSION_TIMING_FORMAT {
        if opts.strict
            && (conversion_incomplete
                || (exposure_timing.is_some() && !committed_timing_window(reader)))
        {
            return EXIT_INCOMPLETE;
        }
        return exit_for_report(&reduced.report, opts.strict);
    }
    if rep.has_policy_results {
        exit_for_policy_report(
            &rep,
            opts.strict,
            &rep.policy_overall,
            reader.checkpoint_prefix,
        )
        .max(exit_for_report(&reduced.report, opts.strict))
    } else {
        exit_for_report(&reduced.report, opts.strict).max(exit_for_report(&rep, opts.strict))
    }
}

/// Bound the policy's second read as well as the standard capture reader.
/// For an open checkpoint only the committed prefix belongs to the input:
/// even a single probe of the suffix would read outside that evidence.
fn read_policy_part(
    input: impl std::io::Read,
    name: &str,
    limit: usize,
    prefix: Option<u64>,
) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let limit = limit as u64;
    let too_large = || format!("cannot read capture: {name} too large");
    if prefix.is_some_and(|n| n > limit) {
        return Err(too_large());
    }
    // A final file needs one extra byte to distinguish "exactly the limit"
    // from "too large". A checkpoint never needs to examine a suffix.
    let bound = prefix.unwrap_or_else(|| limit.saturating_add(1));
    let mut bytes = Vec::new();
    input
        .take(bound)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read capture: {name}: {e}"))?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    if prefix.is_some_and(|n| bytes.len() as u64 != n) {
        return Err("cannot read capture: checkpoint prefix exceeds events file".to_string());
    }
    Ok(bytes)
}

/// Prepare the authored policy against the opened capture. Copy rules
/// defer evaluation to the ordinary replay beside the assessment.
///
/// The snapshot re-reads the shipping files (checkpoint.json
/// in recovery, else session.json) plus the verified event
/// prefix, so evaluation binds exactly the bytes the seal
/// commits; a recovered capture evaluates its prefix, never
/// the unverified tail. Any refusal carries its exit-2
/// detail.
fn prepare_policy(
    reader: &CaptureReader,
    dir: &std::path::Path,
    policy_path: &str,
    limits: ReaderLimits,
    same_session: bool,
) -> Result<PreparedPolicy, String> {
    let policy = read_report_policy(std::path::Path::new(policy_path)).map_err(|err| {
        if err.code == "io-error" {
            err.message.clone()
        } else {
            format!("invalid policy: {}: {}", err.code, err.message)
        }
    })?;
    let policy = match policy {
        ReportPolicy::Copy(rule) => {
            if reader.session.journal_only() {
                return Err("cannot evaluate copy policy on a journal-only capture".into());
            }
            return Ok(PreparedPolicy::Copy(rule));
        }
        ReportPolicy::Exposure(policy) => policy,
    };
    validate_policy(&policy)
        .map_err(|err| format!("invalid policy: {}: {}", err.code, err.message))?;
    let session_name = if reader.checkpoint_prefix {
        "checkpoint.json"
    } else {
        "session.json"
    };
    let open = |name: &str| {
        std::fs::File::open(dir.join(name))
            .map_err(|err| format!("cannot read capture: {name}: {err}"))
    };
    let session_bytes = read_policy_part(
        open(session_name)?,
        session_name,
        limits.max_session_bytes,
        None,
    )?;
    // The assessment combines facts from two established readers. Reject
    // a replaced capture instead of pairing a policy result with different
    // source/time metadata. Both readers independently check the event seal.
    if same_session
        && crate::model::session::parse_session(&session_bytes)
            .ok()
            .as_ref()
            != Some(&reader.session)
    {
        return Err("capture session changed during assessment".into());
    }
    let prefix = reader
        .checkpoint_prefix
        .then_some(reader.session.integrity.events_bytes);
    let events_bytes = read_policy_part(
        open("events.ndjson")?,
        "events.ndjson",
        limits.max_events_bytes,
        prefix,
    )?;
    let session_text =
        std::str::from_utf8(&session_bytes).map_err(|_| format!("{session_name} is not UTF-8"))?;
    let events_text =
        std::str::from_utf8(&events_bytes).map_err(|_| "events.ndjson is not UTF-8".to_string())?;
    let snapshot = snapshot_json(session_text, events_text);
    let input = EvalInput::from_snapshot(&snapshot, policy.subject_scope.clone())
        .map_err(|err| format!("cannot evaluate policy: {}", err.message))?;
    evaluate(&policy, &input)
        .map(PreparedPolicy::Exposure)
        .map_err(|err| format!("cannot evaluate policy: {}", err.message))
}

/// Run the report pipeline over parsed options; return the exit code.
///
/// `dir_os` carries the raw capture directory when the words did
/// not decode; otherwise the report opens `opts.dir`.
fn run_report_parsed(opts: &ReportOptions, dir_os: Option<&OsStr>) -> i64 {
    if let Err(err) = validate_report_view(opts) {
        return report_failed("memveil report: ", &err.message);
    }
    if opts.format == CONVERSION_TIMING_FORMAT
        && (opts.policy.is_some() || opts.has_long_lived_after)
    {
        return report_failed(
            "memveil report: ",
            "conversion-timing cannot be combined with --policy or --long-lived-after",
        );
    }
    if opts.format == VIRTIO_HOOK_MIX_FORMAT && (opts.policy.is_some() || opts.has_long_lived_after)
    {
        return report_failed(
            "memveil report: ",
            "virtio-hook-mix cannot be combined with --policy or --long-lived-after",
        );
    }
    let limits = ReaderLimits {
        max_session_bytes: opts.max_session_bytes,
        max_line_bytes: opts.max_line_bytes,
        max_events_bytes: opts.max_events_bytes,
    };
    let opened = match dir_os {
        Some(raw) => read_capture_os(raw, opts.allow_partial, limits),
        None => read_capture(&opts.dir, opts.allow_partial, limits),
    };
    let mut reader = match opened {
        Ok(reader) => reader,
        Err(e) => return report_read_failed(&e.message),
    };
    if let Some(request) = opts.source_quality.as_ref() {
        loop {
            match reader.has_more() {
                Ok(false) => break,
                Ok(true) => {}
                Err(err) => return report_read_failed(&err.message),
            }
            if let Err(err) = reader.next_event() {
                return report_read_failed(&err.message);
            }
        }
        let (text, met) = source_quality::render(
            request,
            &reader.session,
            reader.session.finalized
                && !reader.checkpoint_prefix
                && !reader.partial
                && reader.integrity_verified
                && reader.commitment_verified,
        );
        if write_stdout(&text).is_err() {
            let _ = write_stderr("memveil report: cannot write stdout\n");
            return EXIT_INTERNAL;
        }
        return if met { EXIT_OK } else { EXIT_INCOMPLETE };
    }
    if opts.format == VIRTIO_HOOK_MIX_FORMAT {
        let mut replay = VirtioHookMixReplay::new(&reader.session);
        loop {
            match reader.has_more() {
                Ok(false) => break,
                Ok(true) => {}
                Err(err) => return report_read_failed(&err.message),
            }
            match reader.next_event() {
                Ok(ev) => replay.observe(&ev),
                Err(err) => return report_read_failed(&err.message),
            }
        }
        let (text, incomplete) = replay.render(
            reader.session.finalized
                && !reader.checkpoint_prefix
                && !reader.partial
                && reader.integrity_verified
                && reader.commitment_verified,
            reader.session.synthetic,
        );
        if write_stdout(&text).is_err() {
            let _ = write_stderr("memveil report: cannot write stdout\n");
            return EXIT_INTERNAL;
        }
        return if reader.checkpoint_prefix || (opts.strict && incomplete) {
            EXIT_INCOMPLETE
        } else {
            EXIT_OK
        };
    }
    let mut exposure_timing = if opts.format == CONVERSION_TIMING_FORMAT {
        ExposureTimings::new(&reader.session.exposure.sources)
    } else {
        None
    };
    if opts.format == CONVERSION_TIMING_FORMAT
        && !reader.session.has_journal
        && exposure_timing.is_none()
    {
        return report_failed(
            "memveil report: ",
            "conversion-timing requires a conversion journal, object-lifetimes or TDX source",
        );
    }
    let dir_path: &std::path::Path = match dir_os {
        Some(raw) => std::path::Path::new(raw),
        None => std::path::Path::new(&opts.dir),
    };
    let policy = match opts.policy.as_deref() {
        None => None,
        Some(path) => match prepare_policy(&reader, dir_path, path, limits, opts.assessment) {
            Ok(outcome) => Some(outcome),
            Err(detail) => return report_policy_failed(&detail),
        },
    };
    if reader.session.has_journal && !reader.session.journal_only() {
        return run_combined_report(&mut reader, opts, policy, exposure_timing);
    }
    if reader.session.has_journal {
        // Journal-only captures carry no exposure lineage, so
        // evaluation above already refused --policy; the
        // outcome is None here by construction.
        debug_assert!(policy.is_none());
        return run_journal_report(&mut reader, opts);
    }
    let mut analyzer = Analyzer::with_lifetime_threshold(
        reader.session.clone(),
        opts.has_long_lived_after
            .then_some(opts.long_lived_after_ns),
    );
    let copy_policy = matches!(policy, Some(PreparedPolicy::Copy(_)));
    let mut copy_replay =
        (opts.assessment || copy_policy).then(|| CopyReplay::new(&reader.session));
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
        if let Some(timing) = &mut exposure_timing {
            timing.observe(&ev);
        }
    }
    let mut rep = match analyzer.finish(reader.session.window_end_ns, reader.partial) {
        Ok(rep) => rep,
        Err(e) => {
            return report_failed("memveil report: ", &analysis_error_text(&e.message));
        }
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
    diagnose_report(
        &mut rep,
        opts.has_long_lived_after,
        opts.long_lived_after_ns,
    );
    let assessment_copy = match finish_policy(&reader, &mut rep, policy, copy_replay) {
        Ok(copy) => copy,
        Err(detail) => return report_failed("memveil report: cannot evaluate policy: ", &detail),
    };
    let mut conversion_incomplete = false;
    let text = if opts.assessment {
        render_assessment(&rep, &reader, opts, assessment_copy, copy_policy)
    } else if let Some(timing) = exposure_timing.as_ref() {
        let Some((text, incomplete)) = render_conversion_timing(
            &rep,
            None,
            timing.lifetimes.as_deref(),
            timing.tdx.as_deref(),
            &reader.session.exposure.objects,
        ) else {
            let _ = write_stderr("memveil report: internal error: conversion timing unavailable\n");
            return EXIT_INTERNAL;
        };
        conversion_incomplete = incomplete;
        text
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
        return EXIT_INCOMPLETE;
    }
    if exposure_timing.is_some() {
        return if opts.strict && (conversion_incomplete || !committed_timing_window(&reader)) {
            EXIT_INCOMPLETE
        } else {
            EXIT_OK
        };
    }
    if rep.has_policy_results {
        exit_for_policy_report(
            &rep,
            opts.strict,
            &rep.policy_overall,
            reader.checkpoint_prefix,
        )
    } else {
        exit_for_report(&rep, opts.strict)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EXIT_INCOMPLETE, EXIT_INVALID, EXIT_OK, EXIT_POLICY_VIOLATION, MAX_RENDERED_BYTES,
        ReportOptions, check_rendered_size, exit_for_policy_report, exit_for_report,
        neutralize_controls, parse_report_args, refusal_stderr_lines, report_failed, report_usage,
        sanitize_diagnostic, scrub_paths,
    };
    use crate::model::report::Report;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn typed_timing_window_rejects_an_intact_event_seal_without_session_commitment() {
        use super::{CaptureReader, committed_timing_window, read_capture};
        use crate::capture::reader::default_limits;

        fn finish(file: &str, allow_partial: bool) -> CaptureReader {
            let mut reader = read_capture(file, allow_partial, default_limits()).unwrap();
            while reader.has_more().unwrap() {
                reader.next_event().unwrap();
            }
            reader
        }

        let verified = finish("examples/tdx-interfaces", false);
        assert!(committed_timing_window(&verified));
        let event_only = finish("tests/fixtures/journal/success", false);
        assert!(event_only.session.finalized && event_only.integrity_verified);
        assert!(!event_only.commitment_verified);
        assert!(!committed_timing_window(&event_only));
        let open = finish("tests/fixtures/journal/open-checkpoint", true);
        assert!(open.checkpoint_prefix);
        assert!(!committed_timing_window(&open));
    }

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn policy_prefix_never_reads_beyond_the_verified_cut() {
        use std::io::Cursor;
        let mut input = Cursor::new(b"ok\ntail");
        assert_eq!(
            super::read_policy_part(&mut input, "events.ndjson", 3, Some(3)).unwrap(),
            b"ok\n"
        );
        assert_eq!(input.position(), 3);
        let mut empty = Cursor::new(b"tail");
        assert!(
            super::read_policy_part(&mut empty, "events.ndjson", 0, Some(0))
                .unwrap()
                .is_empty()
        );
        assert_eq!(empty.position(), 0);
        let mut short = Cursor::new(b"ok");
        assert!(
            super::read_policy_part(&mut short, "events.ndjson", 5, Some(3))
                .unwrap_err()
                .contains("exceeds events file")
        );
        let mut oversized = Cursor::new(b"ordinary");
        assert!(
            super::read_policy_part(&mut oversized, "session.json", 3, None)
                .unwrap_err()
                .contains("too large")
        );
        assert_eq!(oversized.position(), 4);
        let mut over_limit = Cursor::new(b"ordinary");
        assert!(
            super::read_policy_part(&mut over_limit, "events.ndjson", 2, Some(3))
                .unwrap_err()
                .contains("too large")
        );
        assert_eq!(over_limit.position(), 0);
    }

    #[test]
    fn report_defaults() {
        let opts = parse_report_args(&args(&["capdir"])).expect("dir parses");
        assert_eq!(opts.format, "text");
        assert!(!opts.allow_partial);
        assert!(!opts.strict);
        assert!(!opts.has_long_lived_after);
        assert_eq!(opts.policy, None);
        assert_eq!(opts.dir, "capdir");
        assert_eq!(opts.max_line_bytes, 65536);
        assert_eq!(opts.max_session_bytes, 16777216);
        assert_eq!(opts.max_events_bytes, 1073741824);
        let fresh = ReportOptions::default();
        assert_eq!(fresh.format, "text");
        assert_eq!(fresh.max_events_bytes, 1073741824);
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
        assert_eq!(err.message, "unknown option: --strict=x");
        let err = parse_report_args(&args(&["--bogus=x", "d"])).expect_err("unknown eq rejects");
        assert_eq!(err.message, "unknown option: --bogus=x");
    }

    #[test]
    fn expand_flag_eq_vectors() {
        use super::{expand_flag_eq, expand_flag_eq_os, split_flag_eq};
        assert_eq!(split_flag_eq("--format=json"), Some(("--format", "json")));
        assert_eq!(split_flag_eq("--device=a=b"), Some(("--device", "a=b")));
        assert_eq!(split_flag_eq("--flag="), Some(("--flag", "")));
        assert_eq!(split_flag_eq("--format"), None);
        assert_eq!(split_flag_eq("-h=x"), None);
        assert_eq!(split_flag_eq("plain"), None);
        let out = expand_flag_eq(&args(&["--format=json", "--strict", "d"]), &["--format"]);
        assert_eq!(out, args(&["--format", "json", "--strict", "d"]));
        // Unknown and boolean flags pass through untouched.
        let out = expand_flag_eq(&args(&["--bogus=x", "--strict=x"]), &["--format"]);
        assert_eq!(out, args(&["--bogus=x", "--strict=x"]));
        // A word in value position never splits, even when it
        // spells another known flag inline.
        let out = expand_flag_eq(
            &args(&["--profiles-dir", "--object=x"]),
            &["--profiles-dir", "--object"],
        );
        assert_eq!(out, args(&["--profiles-dir", "--object=x"]));
        // A consumed flag-word does not arm the next word: only
        // genuine flag position does.
        let out = expand_flag_eq(
            &args(&["--profiles-dir", "--capability", "--object=x"]),
            &["--profiles-dir", "--capability", "--object"],
        );
        assert_eq!(
            out,
            args(&["--profiles-dir", "--capability", "--object", "x"])
        );
        // An inline word never arms the next word either.
        let out = expand_flag_eq(
            &args(&["--format=json", "--object=x"]),
            &["--format", "--object"],
        );
        assert_eq!(out, args(&["--format", "json", "--object", "x"]));
        // Byte-level expansion keeps raw value bytes.
        let raw = expand_flag_eq_os(
            &os(&[b"--format=json".as_slice(), b"d".as_slice()]),
            &[b"--format".as_slice()],
        );
        assert_eq!(
            raw,
            os(&[b"--format".as_slice(), b"json".as_slice(), b"d".as_slice()])
        );
        // The raw arm tracks value position the same way.
        let raw = expand_flag_eq_os(
            &os(&[b"--profiles-dir".as_slice(), b"--object=x".as_slice()]),
            &[b"--profiles-dir".as_slice(), b"--object".as_slice()],
        );
        assert_eq!(
            raw,
            os(&[b"--profiles-dir".as_slice(), b"--object=x".as_slice()])
        );
    }

    #[test]
    fn invalid_capability_message_lists_ids() {
        let msg = super::invalid_capability_message("unknown capability: bogus");
        assert_eq!(
            msg,
            "unknown capability: bogus; valid capabilities: attempt-trace, mapping-lifecycle, \
             copy-actual, conversion-observe, conversion-journal, census, object-lifetimes, dma-paths, shared-buffers, host-interfaces, mapping-inventory, exposure-context, all"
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

    fn os(words: &[&[u8]]) -> Vec<std::ffi::OsString> {
        use std::os::unix::ffi::OsStringExt;
        words
            .iter()
            .map(|w| std::ffi::OsString::from_vec(w.to_vec()))
            .collect()
    }

    fn os_fail_message(words: &[&[u8]]) -> String {
        match super::parse_report_args_os(&os(words)) {
            Err(super::OsParseFail::Message(e)) => e.message,
            Err(super::OsParseFail::Silent) => panic!("{words:?} must fail loudly, not silently"),
            Ok(dir) => panic!("{words:?} must fail, parsed {dir:?}"),
        }
    }

    fn os_is_silent(words: &[&[u8]]) -> bool {
        matches!(
            super::parse_report_args_os(&os(words)),
            Err(super::OsParseFail::Silent)
        )
    }

    #[test]
    fn report_os_echo_sites_silence_non_utf8() {
        // Mojo raises escaping these values and exits 1 with no
        // output; ASCII twins keep their exact messages.
        for words in [
            vec![b"--format".as_slice(), b"\xff".as_slice()],
            vec![b"--format".as_slice(), b"text\xff".as_slice()],
            vec![b"--long-lived-after".as_slice(), b"\xff".as_slice()],
            vec![b"--\xff".as_slice()],
            vec![b"-\xff".as_slice()],
        ] {
            assert!(os_is_silent(&words), "{words:?}");
        }
        assert_eq!(
            os_fail_message(&[b"--format".as_slice(), b"yaml".as_slice()]),
            "unknown format: yaml"
        );
        assert_eq!(
            os_fail_message(&[b"--long-lived-after".as_slice(), b"bogus".as_slice()]),
            "--long-lived-after DurationError(message=bad duration: bogus)"
        );
        assert_eq!(
            os_fail_message(&[b"--bogus".as_slice()]),
            "unknown option: --bogus"
        );
    }

    #[test]
    fn report_os_flag_eq_forms() {
        // Inline values follow the spaced echo/silence rules: a
        // decodable inline format parses beside a raw directory,
        // while an undecodable one silences the run.
        let dir =
            super::parse_report_args_os(&os(&[b"--format=json".as_slice(), b"\xff".as_slice()]))
                .expect("eq form parses");
        assert_eq!(dir.opts.format, "json");
        assert_eq!(
            dir.dir_os.as_bytes(),
            b"\xff".as_slice(),
            "raw directory survives"
        );
        assert!(os_is_silent(&[
            b"--format=\xff".as_slice(),
            b"d".as_slice()
        ]));
    }

    #[test]
    fn report_os_limits_parse_bytes() {
        // The decimal grammar never echoes, so non-UTF-8 fails
        // exactly like ASCII garbage (live Mojo parity).
        for flag in [
            b"--max-line-bytes".as_slice(),
            b"--max-session-bytes".as_slice(),
            b"--max-events-bytes".as_slice(),
        ] {
            let flag_text = String::from_utf8_lossy(flag).into_owned();
            assert_eq!(
                os_fail_message(&[flag, b"\xff".as_slice(), b"d".as_slice()]),
                format!("{flag_text} needs a decimal value")
            );
            assert_eq!(
                os_fail_message(&[flag, b"12\xff".as_slice(), b"d".as_slice()]),
                format!("{flag_text} needs a decimal value")
            );
        }
        // Valid values still validate (errors keep precedence).
        assert_eq!(
            os_fail_message(&[
                b"--max-line-bytes".as_slice(),
                b"65537".as_slice(),
                b"\xff".as_slice()
            ]),
            "--max-line-bytes above cap"
        );
    }

    #[test]
    fn report_os_positional_rules() {
        // Second positional and missing dir never echo.
        assert_eq!(
            os_fail_message(&[b"d".as_slice(), b"\xff".as_slice()]),
            "too many arguments"
        );
        assert_eq!(
            os_fail_message(&[b"\xff".as_slice(), b"d".as_slice()]),
            "too many arguments"
        );
        assert_eq!(
            os_fail_message(&[b"--strict".as_slice(), b"\xff".as_slice(), b"d".as_slice()]),
            "too many arguments"
        );
        assert_eq!(
            os_fail_message(&[b"--strict".as_slice()]),
            "missing capture directory"
        );
        // A lone non-UTF-8 positional parses to the raw directory.
        let dir = super::parse_report_args_os(&os(&[b"\xff".as_slice()])).expect("dir parses");
        assert_eq!(dir.dir_os.as_bytes(), b"\xff".as_slice());
        let dir = super::parse_report_args_os(&os(&[
            b"--format".as_slice(),
            b"json".as_slice(),
            b"--strict".as_slice(),
            b"a\xffb".as_slice(),
        ]))
        .expect("valid flags parse");
        assert_eq!(dir.dir_os.as_bytes(), b"a\xffb".as_slice());
        // Parsed option values ride along for the report run.
        assert_eq!(dir.opts.format, "json");
        assert!(dir.opts.strict);
    }

    #[test]
    fn report_os_empty_positional_overwrites() {
        // Mojo keys its positional rule on `dir != ""`, so an
        // empty word never claims the directory: a later word
        // still takes it, and a lone empty word reads as missing.
        for words in [
            vec![b"".as_slice(), b"\xff".as_slice()],
            vec![b"".as_slice(), b"".as_slice(), b"\xff".as_slice()],
            vec![b"".as_slice(), b"--strict".as_slice(), b"\xff".as_slice()],
        ] {
            let parsed =
                super::parse_report_args_os(&os(&words)).expect("later word claims the dir");
            assert_eq!(parsed.dir_os.as_bytes(), b"\xff".as_slice());
        }
        let parsed = super::parse_report_args_os(&os(&[
            b"".as_slice(),
            b"--strict".as_slice(),
            b"\xff".as_slice(),
        ]))
        .expect("flags ride along");
        assert!(parsed.opts.strict);
        // A non-empty directory still refuses a second word, and
        // an empty-only line still reads as missing — the &str
        // parser agrees on every ASCII twin.
        assert_eq!(
            os_fail_message(&[b"\xff".as_slice(), b"".as_slice()]),
            "too many arguments"
        );
        assert_eq!(
            os_fail_message(&[b"".as_slice()]),
            "missing capture directory"
        );
        let mut want =
            parse_report_args(&args(&["", "capdir"])).expect("str claims the later word");
        assert_eq!(want.dir, "capdir");
        want.dir.clear();
        let got = super::parse_report_args_os(&os(&[b"".as_slice(), b"capdir".as_slice()]))
            .expect("os claims the later word");
        assert_eq!(got.opts, want);
        assert_eq!(got.dir_os.to_str(), Some("capdir"));
        assert_eq!(
            parse_report_args(&args(&[""]))
                .expect_err("str reads empty as missing")
                .message,
            "missing capture directory"
        );
    }

    #[test]
    fn report_os_parse_matches_str_parse() {
        // Differential pin: the byte parser records the &str
        // parser's own options on every ASCII shape, so a
        // non-UTF-8 directory runs the same report its UTF-8
        // twin would.
        for words in [
            vec!["capdir"],
            vec!["--format", "json", "--strict", "--allow-partial", "capdir"],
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
        ] {
            let text: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            let mut want = parse_report_args(&text).expect("str parses");
            // The byte parser keeps the directory raw; the decoded
            // options must otherwise match exactly.
            want.dir.clear();
            let raw: Vec<&[u8]> = words.iter().map(|w| w.as_bytes()).collect();
            let got = super::parse_report_args_os(&os(&raw)).expect("os parses");
            assert_eq!(got.opts, want);
            assert_eq!(got.dir_os.to_str(), Some("capdir"));
        }
        // Error precedence matches too: the first bad word wins
        // in both spellings.
        for words in [
            vec!["--format"],
            vec!["--format", "yaml", "d"],
            vec!["--bogus", "d"],
            vec!["a", "b"],
            vec!["--max-line-bytes", "65537", "d"],
            vec!["--long-lived-after", "bogus", "d"],
        ] {
            let text: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            let want = parse_report_args(&text).expect_err("str rejects").message;
            let raw: Vec<&[u8]> = words.iter().map(|w| w.as_bytes()).collect();
            match super::parse_report_args_os(&os(&raw)) {
                Err(super::OsParseFail::Message(e)) => assert_eq!(e.message, want),
                _ => panic!("os must reject {words:?} with a message"),
            }
        }
    }

    #[test]
    fn report_os_parse_non_utf8_shapes() {
        // Values the diagnostics would echo silence the run when
        // they cannot decode; values that never echo parse as
        // bytes; the directory keeps its raw bytes.
        for words in [
            vec![b"--format".as_slice(), b"\xff", b"cap"],
            vec![b"--long-lived-after", b"\xff", b"cap"],
            vec![b"--bogus\xff", b"cap"],
            vec![b"-\xff", b"cap"],
        ] {
            assert!(
                matches!(
                    super::parse_report_args_os(&os(&words)),
                    Err(super::OsParseFail::Silent)
                ),
                "{words:?} must silence"
            );
        }
        match super::parse_report_args_os(&os(&[b"--max-line-bytes", b"\xff", b"cap"])) {
            Err(super::OsParseFail::Message(e)) => {
                assert_eq!(e.message, "--max-line-bytes needs a decimal value");
            }
            _ => panic!("non-UTF-8 limit must fail as bad decimal"),
        }
        let parsed =
            super::parse_report_args_os(&os(&[b"--format", b"json", b"--allow-partial", b"d\xff"]))
                .expect("raw dir parses");
        assert_eq!(parsed.opts.format, "json");
        assert!(parsed.opts.allow_partial);
        assert_eq!(parsed.dir_os, os(&[b"d\xff".as_slice()])[0]);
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
        assert_eq!(
            err.message,
            "--long-lived-after DurationError(message=bad duration: bogus)"
        );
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
        assert_eq!(err.message, "--max-line-bytes above cap");
        let opts = parse_report_args(&args(&["--max-session-bytes", "16777216", "d"]))
            .expect("session cap parses");
        assert_eq!(opts.max_session_bytes, 16777216);
        let err = parse_report_args(&args(&["--max-session-bytes", "16777217", "d"]))
            .expect_err("over session cap rejects");
        assert_eq!(err.message, "--max-session-bytes above cap");
        let opts = parse_report_args(&args(&["--max-events-bytes", "4294967296", "d"]))
            .expect("events cap parses");
        assert_eq!(opts.max_events_bytes, 4294967296);
        let err = parse_report_args(&args(&["--max-events-bytes", "4294967297", "d"]))
            .expect_err("over events cap rejects");
        assert_eq!(err.message, "--max-events-bytes above cap");
    }

    #[test]
    fn report_limit_bad_decimals() {
        for bad in ["0", "00", "064", "abc", "12x", "", "99999999999"] {
            let err = parse_report_args(&args(&["--max-line-bytes", bad, "d"]))
                .expect_err("bad decimal rejects");
            assert_eq!(err.message, "--max-line-bytes needs a decimal value");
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
    fn policy_exit_matrix() {
        // Recovery precedes everything, in both modes.
        let mut complete = Report::default();
        complete.verdict.name = "complete".to_string();
        for strict in [false, true] {
            for overall in [
                "conforms",
                "deviates_known",
                "violates",
                "inconclusive",
                "unavailable",
            ] {
                assert_eq!(
                    exit_for_policy_report(&complete, strict, overall, true),
                    EXIT_INCOMPLETE,
                    "recovered strict={strict} {overall}"
                );
            }
        }
        // Non-strict shows the result with exit 0, never
        // routed through the strict table.
        for overall in [
            "conforms",
            "deviates_known",
            "violates",
            "inconclusive",
            "unavailable",
        ] {
            assert_eq!(
                exit_for_policy_report(&complete, false, overall, false),
                EXIT_OK,
                "non-strict {overall}"
            );
        }
        // Strict violation proves out at 5 on a complete
        // verdict; incomplete evidence stays 4.
        assert_eq!(
            exit_for_policy_report(&complete, true, "violates", false),
            EXIT_POLICY_VIOLATION
        );
        assert_eq!(
            exit_for_policy_report(&complete, true, "inconclusive", false),
            EXIT_INCOMPLETE
        );
        assert_eq!(
            exit_for_policy_report(&complete, true, "unavailable", false),
            EXIT_INCOMPLETE
        );
        // Conforms and permitted deviation keep 0 only beside
        // a complete verdict; a partial verdict stays 4.
        let mut partial = Report::default();
        partial.verdict.name = "partial_unknown_loss".to_string();
        for overall in ["conforms", "deviates_known"] {
            assert_eq!(
                exit_for_policy_report(&complete, true, overall, false),
                EXIT_OK,
                "strict clean {overall}"
            );
            assert_eq!(
                exit_for_policy_report(&partial, true, overall, false),
                EXIT_INCOMPLETE,
                "strict partial {overall}"
            );
        }
        // A violation outranks a partial verdict; an unknown
        // outcome refuses rather than guessing.
        assert_eq!(
            exit_for_policy_report(&partial, true, "violates", false),
            EXIT_POLICY_VIOLATION
        );
        assert_eq!(
            exit_for_policy_report(&complete, true, "bogus", false),
            EXIT_INVALID
        );
        assert_eq!(EXIT_POLICY_VIOLATION, 5);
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
        // so a body past the cap exits 2 with the Mojo stderr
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
        let legacy = refusal_stderr_lines("top", "no profile satisfies", "profile", "");
        assert_eq!(
            legacy,
            vec!["memveil top: no profile satisfies\n".to_string()]
        );
        let plain = refusal_stderr_lines("record", "budget 1 below 131072", "", "");
        assert_eq!(plain.len(), 1);
    }

    #[test]
    fn no_profiles_lines_shape() {
        // Byte-exact for both verbs: the searched directory by
        // basename plus the fixed leaf, then the fix.
        for verb in ["doctor", "record"] {
            let lines = super::no_profiles_lines(verb, "/tmp/lone/../profiles");
            assert_eq!(
                lines,
                vec![
                    format!(
                        "memveil {verb}: no profiles found: profiles/manifest.txt does not exist\n"
                    ),
                    format!(
                        "memveil {verb}: fix: pass a complete profiles directory, or leave out \
                         --profiles-dir to use the default profiles\n"
                    ),
                ]
            );
            // A directory that is there, but not complete.
            assert_eq!(
                super::no_profiles_lines(verb, "docs")[1],
                format!(
                    "memveil {verb}: fix: restore the complete profiles directory, \
                     or pass --profiles-dir DIR\n"
                )
            );
        }
        // The place beside bin/ is not one the caller named.
        assert_eq!(
            super::no_profiles_lines("top", "/opt/x/bin/../profiles")[1],
            "memveil top: fix: restore the complete profiles directory, pass --profiles-dir DIR, \
             or move the program out of bin/\n"
        );
        // Directory components never survive, explicit or
        // auto-resolved; a bare name passes through.
        let lines = super::no_profiles_lines("doctor", "/a/very/long/path");
        assert!(
            lines[0].contains("no profiles found: path/manifest.txt does not exist"),
            "{}",
            lines[0]
        );
        let lines = super::no_profiles_lines("doctor", "profiles");
        assert!(
            lines[0].contains("no profiles found: profiles/manifest.txt does not exist"),
            "{}",
            lines[0]
        );
        // A hostile --profiles-dir value stays one escaped line.
        let lines = super::no_profiles_lines("doctor", "/tmp/x\n/tmp/y");
        assert_eq!(lines.len(), 2);
        assert!(
            lines[0].contains("no profiles found: y/manifest.txt does not exist"),
            "{}",
            lines[0]
        );
        assert_eq!(lines[0].matches('\n').count(), 1);
        // A control byte in the basename itself escapes too.
        let lines = super::no_profiles_lines("doctor", "/tmp/a\nb");
        assert!(
            lines[0].contains("no profiles found: a\\nb/manifest.txt does not exist"),
            "{}",
            lines[0]
        );
        assert_eq!(lines[0].matches('\n').count(), 1);
    }

    #[test]
    fn profiles_manifest_missing_vectors() {
        use crate::platform::test_support::TestDir;
        // A nonexistent tree and a tree without a manifest count.
        assert!(super::profiles_manifest_missing(
            "/tmp/memveil-no-such-tree-xyz"
        ));
        let tmp = TestDir::create("memveil-prof-miss").expect("mkdtemp");
        assert!(super::profiles_manifest_missing(tmp.as_str()));
        // A present manifest does not count, trailing slash or not.
        std::fs::write(tmp.path().join("manifest.txt"), "p.json\n").expect("manifest");
        assert!(!super::profiles_manifest_missing(tmp.as_str()));
        assert!(!super::profiles_manifest_missing(&format!(
            "{}/",
            tmp.as_str()
        )));
        // A profiles path that is not a directory keeps the loader
        // diagnostic: probing under it fails, but nothing is missing.
        let file = tmp.path().join("plain");
        std::fs::write(&file, "x").expect("plain file");
        assert!(!super::profiles_manifest_missing(
            file.to_str().expect("utf-8")
        ));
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
        let text = report_usage();
        assert!(text.starts_with(
            "usage: memveil report [--format text|json|markdown|conversion-timing|virtio-hook-mix|source-quality]"
        ));
        assert!(text.contains("--long-lived-after DURATION"));
        assert!(text.contains("--policy FILE"));
        assert!(text.contains("at most 4294967296"));
        assert!(text.contains("Exit 0 for a rendered report"));
        assert!(text.contains("a proved strict violation exits 5"));
        assert!(text.contains("Example:"));
        assert!(text.ends_with(
            "fingerprints. See\nhttps://github.com/mingulov/memveil/blob/main/docs/support.md\n"
        ));
    }

    #[test]
    fn assessment_accepts_policy_and_rejects_competing_views() {
        let words = args(&[
            "--assessment",
            "--format",
            "json",
            "--strict",
            "--policy",
            "rules.json",
            "capture",
        ]);
        let parsed = parse_report_args(&words).unwrap();
        assert!(parsed.assessment);
        assert_eq!(parsed.format, "json");
        assert!(parsed.strict);
        assert_eq!(parsed.policy.as_deref(), Some("rules.json"));
        let mut raw = words
            .iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>();
        use std::os::unix::ffi::OsStringExt;
        *raw.last_mut().unwrap() = std::ffi::OsString::from_vec(b"capture-\xff".to_vec());
        assert!(super::parse_report_args_os(&raw).unwrap().opts.assessment);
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
    fn policy_flag_parses() {
        let opts =
            parse_report_args(&args(&["--policy", "pol.json", "capdir"])).expect("policy parses");
        assert_eq!(opts.policy, Some("pol.json".to_string()));
        assert_eq!(opts.dir, "capdir");
        let opts =
            parse_report_args(&args(&["capdir", "--policy=pol.json"])).expect("equals parses");
        assert_eq!(opts.policy, Some("pol.json".to_string()));
        let err = parse_report_args(&args(&["--policy"])).expect_err("value needed");
        assert_eq!(err.message, "--policy needs a value");
        let err = parse_report_args(&args(&["--policy", "capdir"])).expect_err("dir still needed");
        assert_eq!(err.message, "missing capture directory");
    }
}
