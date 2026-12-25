// SPDX-License-Identifier: GPL-3.0-or-later
//! memveil record: admitted attempt capture, optional channels.
//!
//! `run_record` implements `record --duration DURATION --max-events-bytes
//! N --output DIR [--capability LIST] [--device NAME]
//! [--strict]` against
//! the live host. `run_record_with` is the same flow against an
//! explicit evidence root (plus an optional
//! literal `--device NAME` attempt selector), so
//! tests drive fixtures through the identical code path. Admission and
//! collection run through the shared collection service; this
//! module owns only record argument parsing, usage, dispatch, and
//! rendering.
//!
//! Exit codes: 0 = finalized (NORMAL including zero-event runs,
//! signal stops, and known-loss runs; completeness rides in the
//! session verdict); 4 = --strict run whose record verdict is not
//! complete; 3 = cannot start
//! (diagnostic, no residual directory); 2 = usage (fixable via
//! argv); 1 = error or unfinalizable. Only a broken standard
//! error escapes as a failure.

use crate::capture::collector::{Empty, Nothing};
use crate::capture::folders;
use crate::capture::live::LiveWriter;
use crate::capture::run::{
    ONE_OF_NEEDS_MAPPINGS, RecordOptions, check_device_selection, hand_over, parse_requested_caps,
    run_collector_with,
};
use crate::capture::writer::{MAX_EVENTS_BUDGET, MIN_EVENTS_BUDGET};
use crate::cli::durations::parse_duration_s;
use crate::cli::options::{
    self, HOOKS_HELP, HOOKS_MORE, Misuse, Verb, Words, flag, misuse, path, text,
};
use crate::cli::report::{CliError, EXIT_INVALID, invalid_capability_message, stdout_failed};
use crate::model::exposure::{CAP_COPY_ACTUAL, CAP_EXPOSURE_CONTEXT, CAP_MAPPING_LIFECYCLE};
use crate::model::folder::MAX_FOLDERS;
use crate::model::sample::ONE_OF;
use crate::platform::hook_names::HookNames;
use crate::platform::stdout::write_stdout;
use crate::say::{note, refuse as end_with};
use std::ffi::{OsStr, OsString};

/// The options of the record verb.
pub(crate) const VERB: Verb = Verb {
    name: "record",
    usage: concat!(
        "usage: memveil record --output DIR [--duration DURATION] [--capability LIST]\n",
        "       [--device NAME] [--strict] [--max-events-bytes N]\n",
        "       [--one-of N] [--observe-after-ms N] [--folder DIR]... [--hooks FILE]\n",
    ),
    about: "Record what this guest does with its bounce buffers and with the memory that it \
        shares. Needs root. memveil report shows the recording.",
    examples: &[
        ("sudo memveil record --output ./rec", "for 60 seconds"),
        (
            "sudo memveil record --output ./rec --duration 2h",
            "for two hours",
        ),
        (
            "sudo memveil record --output ./rec --capability io",
            "copies and buffers too",
        ),
    ],
    options: &[
        text(
            "--output",
            "DIR",
            "new directory for the recording (required)",
        ),
        text("--duration", "DURATION", "how long to record, default 60"),
        text(
            "--capability",
            "LIST",
            "the sources, separated by commas without blanks",
        ),
        text(
            "--device",
            "NAME",
            "only the bounces of the device with this name",
        ),
        flag(
            "--strict",
            "exit 4 unless each source asked for is complete",
        ),
        text(
            "--max-events-bytes",
            "N",
            "size limit of the events, default 1 GiB",
        ),
        text("--one-of", "N", "keep 1 of N mappings with their copies"),
        text(
            "--observe-after-ms",
            "N",
            "go on for N ms after a workload that stdin tells of",
        ),
        path(
            "--folder",
            "DIR",
            "say whether the disk below DIR is encrypted",
        )
        .many(),
        path("--hooks", "FILE", HOOKS_HELP),
    ],
    sources: true,
    more: &[
        "Without --capability: attempt-trace, and bounce-callers where it can run. Alone, \
         bounce-callers writes no record for each bounce: for recordings of hours or days. \
         mapping-lifecycle and copy-actual add attempt-trace. A source that cannot run here \
         refuses the recording, and the last line says what works; io goes on with the \
         others; memveil doctor says which. BTF: kernel type data.",
        "A DURATION is in seconds, or with s, m or h: 90, 2m. It counts from the line ready, \
         when every source listens. Ctrl-C ends the recording and keeps it.",
        "--device compares the whole name. Everything but the bounces and their callers is \
         still recorded for all devices. The totals stay exact with --one-of; it \
         is 2 to 1000 and needs mapping-lifecycle, as does --strict with copy-actual.",
        "--max-events-bytes is 131072 to 4294967296. To read a recording larger than the \
         default, give report the same limit.",
        "--observe-after-ms: when every source listens, stdout has the line ready \
         session=SESSION start_ns=N. After it, write one line to a pipe on stdin and close it: \
         complete SESSION EARLIEST_NS LATEST_NS. The workload ended between these times of \
         CLOCK_MONOTONIC here. --duration still ends the recording.",
        "--folder needs exposure-context. The recording has the answer at the start and at the \
         end: encrypted by dm-crypt, plain, or unknown and why; never the path.",
        HOOKS_MORE,
    ],
    exits: &[
        (
            0,
            "the recording is finished, also when it was stopped, has no events or lost some",
        ),
        (
            1,
            "an error while recording; a line says when what came before it is saved",
        ),
        (2, "wrong options, or no such folder or file"),
        (3, "cannot record here, or the output exists"),
        (
            4,
            "with --strict: a source that you asked for is not complete",
        ),
    ],
    support: true,
    page: "recording.md",
    words: Words::None,
};

fn refuse(message: &str) -> Misuse {
    let message = message.to_string();
    CliError { message }.into()
}

/// Parse record arguments without the leading verb.
pub(crate) fn parse_record_args(args: &[OsString]) -> Result<RecordOptions, Misuse> {
    let found = options::parse(&VERB, args)?;
    let mut opts = RecordOptions::default();
    if let Some(value) = found.text("--duration")? {
        opts.duration_s = parse_duration_s(value).map_err(|e| CliError {
            message: format!("--duration: {e}"),
        })?;
    }
    let sizes = MIN_EVENTS_BUDGET..=MAX_EVENTS_BUDGET;
    if let Some(value) = found.number("--max-events-bytes", sizes)? {
        opts.max_events_bytes = value;
    }
    let Some(output) = found.text("--output")? else {
        return Err(misuse("missing --output"));
    };
    opts.output = output.to_string();
    if let Some(value) = found.text("--capability")? {
        opts.capabilities = value.to_string();
    }
    // A malformed list is a usage error (exit 2), like doctor: exit 3 is for
    // wellformed lists that this machine cannot satisfy.
    let ask = parse_requested_caps(&opts.capabilities);
    if !ask.ok {
        return Err(refuse(&invalid_capability_message(&ask.err)));
    }
    opts.strict = found.has("--strict");
    let has = |name| ask.caps.iter().any(|cap| cap == name);
    if opts.strict && has(CAP_COPY_ACTUAL) && !has(CAP_MAPPING_LIFECYCLE) {
        return Err(refuse(
            "--strict cannot pass with copy-actual alone; add mapping-lifecycle",
        ));
    }
    opts.one_of = found.number("--one-of", ONE_OF)?;
    if opts.one_of.is_some() && !has(CAP_MAPPING_LIFECYCLE) {
        return Err(refuse(ONE_OF_NEEDS_MAPPINGS));
    }
    let most = crate::model::workload::MAX_FOLLOW_UP_NS / 1_000_000;
    if let Some(ms) = found.number("--observe-after-ms", 1..=most)? {
        if ms > opts.duration_s.saturating_mul(1000) {
            return Err(refuse("--observe-after-ms exceeds --duration"));
        }
        opts.observe_after_ms = Some(ms);
    }
    opts.hooks_file = found.path("--hooks").map(OsStr::to_owned);
    let folders = found.each(&["--folder"]);
    opts.folders = folders.iter().map(|(_, dir)| dir.into()).collect();
    if !opts.folders.is_empty() && !has(CAP_EXPOSURE_CONTEXT) {
        return Err(refuse("--folder needs --capability exposure-context"));
    }
    if opts.folders.len() > MAX_FOLDERS {
        return Err(refuse(&format!(
            "--folder can be given {MAX_FOLDERS} times at most"
        )));
    }
    if let Some(value) = found.text("--device")? {
        if value.chars().count() > 256 {
            return Err(refuse("--device must be 1..256 characters"));
        }
        opts.device = value.to_string();
        opts.has_device = true;
    }
    check_device_selection(&ask.caps, opts.has_device)?;
    Ok(opts)
}

/// One stdout summary line for a run that reached an end reason.
fn record_done_line(end_reason: &str, outcome: &str, exit_code: i64) -> String {
    format!("record: end={end_reason} outcome={outcome} exit={exit_code}")
}

/// Run the record flow against explicit roots; return exit code.
///
/// `root` is the evidence root ("" for the live host). Refusals print one
/// diagnostic and exit 3 before any BPF or output
/// resource exists.
pub fn run_record_with(root: &str, mut opts: RecordOptions) -> i64 {
    if let Some(file) = &opts.hooks_file {
        match HookNames::read(file) {
            Ok(names) => opts.hooks = names,
            Err(no) => return end_with("record", no, EXIT_INVALID),
        }
    }
    if let Err(no) = folders::check("--folder", &opts.folders) {
        return end_with("record", no, EXIT_INVALID);
    }
    let mut writer = LiveWriter::new();
    let output = opts.output.clone();
    let result = run_collector_with(root, opts, &mut writer);
    // Both outcomes have a whole recording.
    let saved = matches!(result.outcome.as_str(), "finalized" | "error");
    if saved {
        hand_over(&output, &writer);
    }
    if !result.diagnostic.is_empty() {
        end_with("record", result.why(), result.exit_code);
    }
    if saved {
        note("record", &saved_in(&output));
        for line in nothing_from(&result.empty) {
            note("record", &line);
        }
        let unmatched = result.unmatched.as_ref().map(unmatched);
        for line in unmatched.iter().chain(&result.not_complete) {
            note("record", line);
        }
    }
    if result.end_reason.is_empty() {
        return result.exit_code;
    }
    let done = record_done_line(&result.end_reason, &result.outcome, result.exit_code);
    if write_stdout(&format!("{done}\n")).is_err() {
        let lost = stdout_failed("record");
        return if saved { result.exit_code } else { lost };
    }
    result.exit_code
}

/// A line for each source that gave nothing.
fn nothing_from(empty: &[Empty]) -> impl Iterator<Item = String> {
    // SAFETY: no arguments, cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    empty.iter().map(move |Empty { source, why }| {
        let why = match why {
            Nothing::Seen => "ran and saw nothing",
            Nothing::OfTheDevice => "stored nothing of this device",
            Nothing::Stored => "ran and stored nothing",
            Nothing::Denied if root => "could read nothing: access denied",
            Nothing::Denied => "could read nothing: it needs root",
        };
        format!("{source} {why}")
    })
}

/// A filter that matched nothing, beside the devices that there were.
fn unmatched((filter, seen): &(String, String)) -> String {
    let seen = match seen.as_str() {
        "" => "no device was seen".to_string(),
        seen => format!("seen: {seen}"),
    };
    format!("--device {filter} matched no device; {seen}")
}

/// Where a recording is, and how to read it.
pub(crate) fn saved_in(output: &str) -> String {
    format!("{SAVED_IN}{output}; read it with: memveil report {output}")
}

/// How that line begins.
pub(crate) const SAVED_IN: &str = "saved in ";

/// Run the record verb; return the process exit code.
///
/// `args` excludes the program name and the record word.
pub(crate) fn run_record(args: &[OsString]) -> i64 {
    match options::read(&VERB, args, parse_record_args) {
        Ok(opts) => run_record_with("", opts),
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {

    use super::{VERB, parse_record_args, record_done_line, unmatched};
    use crate::model::exposure::CAP_GROUP_IO;
    use crate::platform::hooks::source_names;
    use std::ffi::OsStr;

    fn args(words: &[&str]) -> Vec<std::ffi::OsString> {
        words.iter().map(std::ffi::OsString::from).collect()
    }

    fn base(extra: &[&str]) -> Vec<std::ffi::OsString> {
        let mut words = vec!["--output", "out"];
        words.extend(extra.iter());
        args(&words)
    }

    #[test]
    fn record_args_defaults() {
        let opts = parse_record_args(&base(&[])).expect("base parses");
        assert_eq!(opts.output, "out");
        assert_eq!(opts.capabilities, "");
        assert_eq!(opts.duration_s, 60);
        assert_eq!(opts.max_events_bytes, 1073741824);
        assert_eq!(opts.device, "");
        assert!(!opts.has_device);
        assert!(!opts.strict);
    }

    #[test]
    fn record_args_channels() {
        let opts = parse_record_args(&base(&[
            "--capability",
            "attempt-trace,mapping-lifecycle,copy-actual",
        ]))
        .expect("channels parse");
        assert_eq!(
            opts.capabilities,
            "attempt-trace,mapping-lifecycle,copy-actual"
        );
        let err = parse_record_args(&base(&["--capability", ""])).expect_err("empty value rejects");
        assert_eq!(err.message, "--capability needs a value");
    }

    #[test]
    fn record_args_duration_and_strict() {
        let opts =
            parse_record_args(&base(&["--duration", "3600", "--strict"])).expect("options parse");
        assert_eq!(opts.duration_s, 3600);
        assert!(opts.strict);
        let err = parse_record_args(&base(&["--output", ""])).expect_err("empty rejects");
        assert_eq!(err.message, "--output needs a value");
    }

    #[test]
    fn a_strict_recording_that_cannot_pass_is_refused() {
        let caps = |caps: &str, more: &[&str]| {
            let words = [&["--capability", caps], more].concat();
            parse_record_args(&base(&words)).map_err(|no| no.message)
        };
        let why = "--strict cannot pass with copy-actual alone; add mapping-lifecycle";
        for alone in [
            "copy-actual",
            "attempt-trace,copy-actual",
            "census,copy-actual",
        ] {
            assert_eq!(caps(alone, &["--strict"]).expect_err("refused"), why);
            assert!(caps(alone, &[]).is_ok(), "{alone}");
        }
        for fine in ["io", "copy-actual,mapping-lifecycle", "census", "dma-paths"] {
            assert!(caps(fine, &["--strict"]).is_ok(), "{fine}");
        }
    }

    #[test]
    fn a_sample_needs_the_mappings_and_a_number() {
        let with = |caps: &str, n: &str| {
            let words = ["--capability", caps, "--one-of", n];
            let read = parse_record_args(&base(&words));
            read.map(|opts| opts.one_of).map_err(|no| no.message)
        };
        assert_eq!(parse_record_args(&base(&[])).unwrap().one_of, None);
        for (n, want) in [("2", 2), ("10", 10), ("1000", 1000)] {
            assert_eq!(with("io", n), Ok(Some(want)));
            assert_eq!(with("mapping-lifecycle", n), Ok(Some(want)));
        }
        for bad in ["0", "1", "1001", "x", "05"] {
            let why = format!("--one-of takes a number from 2 to 1000, not {bad}");
            assert_eq!(with("io", bad), Err(why));
        }
        let why = "--one-of needs mapping-lifecycle: the number of a mapping decides what is kept";
        for caps in ["attempt-trace", "copy-actual", "census"] {
            assert_eq!(with(caps, "10"), Err(why.to_string()), "{caps}");
        }
    }

    #[test]
    fn a_filter_without_a_match_names_the_devices() {
        let said = |seen: &str| unmatched(&("nvme0n1".to_string(), seen.to_string()));
        assert_eq!(
            said("0000:00:03.0, 0000:00:1f.2"),
            "--device nvme0n1 matched no device; seen: 0000:00:03.0, 0000:00:1f.2"
        );
        assert_eq!(
            said(""),
            "--device nvme0n1 matched no device; no device was seen"
        );
    }

    #[test]
    fn record_args_device() {
        let opts = parse_record_args(&base(&["--device", "0000:00:1f.2"])).expect("device parses");
        assert_eq!(opts.device, "0000:00:1f.2");
        assert!(opts.has_device);
        let plain = parse_record_args(&base(&[])).expect("base parses");
        assert_eq!(plain.device, "");
        assert!(!plain.has_device);
        let literal =
            parse_record_args(&base(&["--device", " dev*0? "])).expect("glob bytes stay literal");
        assert_eq!(literal.device, " dev*0? ");
    }

    #[test]
    fn record_args_device_length() {
        let err = parse_record_args(&base(&["--device", ""])).expect_err("empty rejects");
        assert_eq!(err.message, "--device needs a value");
        let long = "d".repeat(257);
        let err = parse_record_args(&base(&["--device", long.as_str()])).expect_err("257 rejects");
        assert_eq!(err.message, "--device must be 1..256 characters");
        let max = "d".repeat(256);
        let opts = parse_record_args(&base(&["--device", max.as_str()])).expect("256 parses");
        assert_eq!(opts.device, max);
        // The bound counts characters, not bytes.
        let wide = "é".repeat(256);
        assert_eq!(wide.chars().count(), 256);
        let opts =
            parse_record_args(&base(&["--device", wide.as_str()])).expect("256 wide chars parse");
        assert_eq!(opts.device, wide);
        let too_wide = "é".repeat(257);
        let err = parse_record_args(&base(&["--device", too_wide.as_str()]))
            .expect_err("257 wide chars reject");
        assert_eq!(err.message, "--device must be 1..256 characters");
    }

    #[test]
    fn record_args_duration_edges() {
        // One duration grammar: bare seconds plus s/m/h suffixes,
        // errors name the flag.
        for (text, want) in [("7", 7), ("7s", 7), ("2m", 120), ("1h", 3600)] {
            let opts = parse_record_args(&base(&["--duration", text])).expect("duration parses");
            assert_eq!(opts.duration_s, want, "{text}");
        }
        for bad in ["0", "00", "abc", "12x", "18446744073709551616"] {
            let err =
                parse_record_args(&base(&["--duration", bad])).expect_err("bad duration rejects");
            assert_eq!(
                err.message,
                format!("--duration: {bad} is no duration; write 10, 10s, 2m or 1h")
            );
        }
        let err = parse_record_args(&base(&["--duration", "18446744074s"]))
            .expect_err("overflow rejects");
        assert_eq!(err.message, "--duration: 18446744074s is too long");
        let err = parse_record_args(&args(&["--output", "o", "--duration"]))
            .expect_err("missing value rejects");
        assert_eq!(err.message, "--duration needs a value");
    }

    #[test]
    fn record_args_flag_eq_forms() {
        // Every value flag accepts --flag=value, identical to the
        // spaced spelling; boolean flags never split.
        let opts = parse_record_args(&args(&[
            "--output=/tmp/cap-eq",
            "--duration=10s",
            "--max-events-bytes=131072",
            "--capability=attempt-trace,mapping-lifecycle",
            "--device=eth0",
            "--strict",
        ]))
        .expect("eq forms parse");
        assert_eq!(opts.output, "/tmp/cap-eq");
        assert_eq!(opts.duration_s, 10);
        assert_eq!(opts.max_events_bytes, 131072);
        assert_eq!(opts.capabilities, "attempt-trace,mapping-lifecycle");
        assert_eq!(opts.device, "eth0");
        assert!(opts.has_device);
        assert!(opts.strict);
        // Values may contain `=`; empty inline values match the
        // spaced empty-value errors.
        let opts =
            parse_record_args(&args(&["--output=o", "--device=a=b"])).expect("embedded eq parses");
        assert_eq!(opts.device, "a=b");
        let err = parse_record_args(&args(&["--output="])).expect_err("empty eq rejects");
        assert_eq!(err.message, "--output needs a value");
        let err = parse_record_args(&base(&["--strict=x"])).expect_err("bool eq rejects");
        assert_eq!(err.message, "--strict takes no value");
        let err = parse_record_args(&base(&["--bogus=x"])).expect_err("unknown eq rejects");
        assert_eq!(err.message, "unknown option: --bogus");
    }

    #[test]
    fn record_args_capability_list_validated() {
        // Malformed lists fail at parse (exit 2) naming the valid
        // ids; wellformed lists pass through to admission.
        for bad in ["bogus", "attempt-trace,nope", "attempt-trace,,copy-actual"] {
            let err =
                parse_record_args(&base(&["--capability", bad])).expect_err("bad list rejects");
            assert!(
                err.message.contains("valid capabilities: "),
                "{}",
                err.message
            );
        }
        let err = parse_record_args(&base(&["--capability", "bogus"])).expect_err("bogus rejects");
        assert_eq!(
            err.message,
            "unknown capability: bogus; valid capabilities: attempt-trace, mapping-lifecycle, \
             copy-actual, bounce-callers, census, object-lifetimes, dma-paths, mapping-inventory, exposure-context, writeback-delay, io"
        );
        // Ordinary channels without the base resolve it implicitly.
        let opts = parse_record_args(&base(&["--capability", "copy-actual"]))
            .expect("missing base resolves");
        assert_eq!(opts.capabilities, "copy-actual");
        let err = parse_record_args(&base(&["--capability", "attempt-trace,attempt-trace"]))
            .expect_err("duplicate rejects");
        assert!(
            err.message
                .starts_with("duplicate capability: attempt-trace;"),
            "{}",
            err.message
        );
        // The absent flag (empty default) and wellformed lists parse.
        let opts = parse_record_args(&base(&[])).expect("default parses");
        assert_eq!(opts.capabilities, "");
        for good in ["io", "attempt-trace", "attempt-trace,copy-actual"] {
            let opts = parse_record_args(&base(&["--capability", good])).expect("good list parses");
            assert_eq!(opts.capabilities, good);
        }
        // Planned ids parse at the CLI (exit-3 channel refusal
        // lands later, at admission, never as unknown here).
        for good in ["census", "attempt-trace,census"] {
            let opts = parse_record_args(&base(&["--capability", good])).expect("planned parses");
            assert_eq!(opts.capabilities, good);
        }
        // A repeated flag refuses instead of silently
        // keeping the last list.
        let err = parse_record_args(&base(&[
            "--capability",
            "census",
            "--capability",
            "attempt-trace",
        ]))
        .expect_err("repeated flag rejects");
        assert_eq!(err.message, "--capability can be given only once");
    }

    #[test]
    fn record_args_observation_follow_up_is_opt_in_and_bounded() {
        assert_eq!(
            parse_record_args(&base(&[])).unwrap().observe_after_ms,
            None
        );
        let of = |rest: &[&str]| parse_record_args(&base(rest)).map_err(|no| no.message);
        let context = [
            "--folder",
            "/a",
            "--capability",
            "exposure-context",
            "--folder=/b",
        ];
        assert_eq!(of(&context).unwrap().folders, ["/a", "/b"]);
        assert_eq!(
            of(&["--folder", "/secret"]).unwrap_err(),
            "--folder needs --capability exposure-context"
        );
        let hooks = of(&["--hooks", "/a"]).unwrap();
        assert_eq!(hooks.hooks_file.as_deref(), Some(OsStr::new("/a")));
        let valid = base(&["--observe-after-ms=100", "--duration", "1"]);
        assert_eq!(
            parse_record_args(&valid).unwrap().observe_after_ms,
            Some(100)
        );
        for tokens in [
            &["--observe-after-ms", "0"][..],
            &["--observe-after-ms", "300001"],
            &["--observe-after-ms", "1001", "--duration", "1"],
            &["--observe-after-ms", "1", "--observe-after-ms", "2"],
        ] {
            assert!(parse_record_args(&base(tokens)).is_err(), "{tokens:?}");
        }
    }

    #[test]
    fn record_args_max_events_edges() {
        let opts =
            parse_record_args(&base(&["--max-events-bytes", "131072"])).expect("floor parses");
        assert_eq!(opts.max_events_bytes, 131072);
        let opts =
            parse_record_args(&base(&["--max-events-bytes", "4294967296"])).expect("cap parses");
        assert_eq!(opts.max_events_bytes, 4294967296);
        for bad in ["0", "1", "131071", "4294967297", "0131072", "+131072", "x"] {
            let err = parse_record_args(&base(&["--max-events-bytes", bad])).expect_err("refused");
            let want = "--max-events-bytes takes a number from 131072 to 4294967296, not ";
            assert_eq!(err.message, format!("{want}{bad}"));
        }
        let err = parse_record_args(&base(&["--observe-after-ms", "01"])).expect_err("refused");
        let want = "--observe-after-ms takes a number from 1 to 300000, not 01";
        assert_eq!(err.message, want);
    }

    #[test]
    fn record_args_usage_failures() {
        let err = parse_record_args(&args(&[])).expect_err("empty rejects");
        assert_eq!(err.message, "missing --output");
        let err = parse_record_args(&args(&["--output", "o", "--bogus"]))
            .expect_err("unknown option rejects");
        assert_eq!(err.message, "unknown option: --bogus");
        let err =
            parse_record_args(&args(&["--output", "o", "stray"])).expect_err("positional rejects");
        assert_eq!(err.message, "unexpected argument: stray");
    }

    #[test]
    fn summary_line_shape() {
        assert_eq!(
            record_done_line("complete", "finalized", 0),
            "record: end=complete outcome=finalized exit=0"
        );
        assert_eq!(
            record_done_line("signal", "error", 1),
            "record: end=signal outcome=error exit=1"
        );
    }

    #[test]
    fn record_usage_shape() {
        let text = VERB.help();
        assert!(text.starts_with("usage: memveil record --output DIR "));
        assert!(!text.contains("discover"));
        assert!(text.contains("--device NAME"));
        // The table has every source, in the order of a recording, then `io`.
        let table = text.split_once("  source ").expect("the table").1;
        let rows = table.split("\n\n").next().unwrap().lines().skip(1);
        let names: Vec<_> = rows
            .filter_map(|row| row.split_whitespace().next())
            .collect();
        let all: Vec<_> = source_names().chain([CAP_GROUP_IO]).collect();
        assert_eq!(names, all);
        for row in table.split("\n\n").next().unwrap().lines() {
            assert!(
                row.split("  ").filter(|cell| !cell.is_empty()).count() >= 2,
                "{row}"
            );
        }
    }
}
