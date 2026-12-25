// SPDX-License-Identifier: GPL-3.0-or-later
//! memveil shared: record, optionally run a command, and print one screen.
//!
//! It starts `memveil record` and the command, and reads everything on the
//! screen from the finished capture, except how the command ended.

use crate::analysis::changes::{PoolSize, changes};
use crate::analysis::engine::Analyzer;
use crate::analysis::first_run::sealed;
use crate::capture::child::{
    Child, End, Recorder, keep_ends_of_children, spawn_as_caller, with_access_of_caller,
};
use crate::capture::collector::{detection_for, env_mode_for};
use crate::capture::reader::{default_limits, read_capture};
use crate::capture::run::SHARED_CAPS;
use crate::cli::durations::parse_duration_s;
use crate::cli::report::{
    CliError, EXIT_ERROR, EXIT_INCOMPLETE, EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, EXIT_REFUSAL,
    refusal_stderr_lines, sanitize_diagnostic, scrub_paths, write_capture_location, write_stderr,
    write_stderr_trusted,
};
use crate::cli::since::{self, Loaded};
use crate::model::report::{Report, apply_checkpoint, apply_commitment, apply_integrity};
use crate::model::session::Session;
use crate::platform::clock::MonoClock;
use crate::platform::evidence::{
    detect_environment, platform_cell_for_capability, root_would_identify_snp, stated_isolation,
};
use crate::platform::reader::{EvidenceReader, open_evidence_reader};
use crate::platform::signal::LiveSignalSource;
use crate::platform::stdout::write_stdout;
use crate::render::changes::{block, facts, no_block, no_facts, refusal};
use crate::render::shared::{
    Fact, Screen, Status, cipher_needs_root, has_unknown, json, needs_root_outside, root_helps,
    screen, text, words,
};
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_SECONDS: u64 = 10;
/// Longest follow-up a recording accepts.
const MAX_AFTER_S: u64 = crate::model::workload::MAX_FOLLOW_UP_NS / 1_000_000_000;
/// A recording with a command ends with the command; this only bounds it.
const COMMAND_CAP_S: u64 = 365 * 86_400;
/// What a stopped command gets before a stronger signal, and before it is
/// left alone.
const GRACE: Duration = Duration::from_secs(5);
/// How often a running command is looked at: also the width of its end.
const TICK_MS: i32 = 10;
/// How often signals are looked at otherwise.
const IDLE_MS: i32 = 100;
/// Most of the recorder's own output that is kept.
const KEPT_OUTPUT: usize = 64 * 1024;

/// Seconds where waiting shows nothing: a machine without memory encryption
/// shares all of its memory all the time.
const ONE_LOOK_S: u64 = 1;

/// The selections to try: all, then without what needs a known guest or a
/// kernel hook, then what needs no privilege.
const SELECTIONS: [&str; 3] = [
    SHARED_CAPS,
    "census,mapping-inventory,exposure-context",
    ROOTLESS,
];
const ROOTLESS: &str = "mapping-inventory,exposure-context";

/// Usage text for the shared verb.
pub fn shared_usage() -> String {
    concat!(
        "usage: memveil shared [--output DIR] [--duration SECONDS] [--after SECONDS]\n",
        "       [--since DIR] [--format text|json] [--strict] [-- COMMAND [ARG...]]\n",
        "\n",
        "Show on one screen what memory of this guest the host can read, what was\n",
        "given back, and what is not known. The total needs root and an AMD SEV\n",
        "or Intel TDX guest that is not on Hyper-V.\n",
        "\n",
        "  sudo memveil shared                    record for 10 seconds\n",
        "  sudo memveil shared -- ./my-workload   record while a command runs\n",
        "\n",
        "--output DIR       new directory for the recording\n",
        "                   (default: ./memveil-shared-YYYYMMDD-HHMMSS, in UTC)\n",
        "--duration SECONDS how long to record without a command (default: 10, or\n",
        "                   1 without memory encryption: there all is shared)\n",
        "--after SECONDS    how long to record after the command ended, to see\n",
        "                   what comes back late (1 to 300, default: 10)\n",
        "--since DIR        also say what changed since the recording in DIR, which\n",
        "                   must be of this guest\n",
        "--format json      the same facts as one JSON line, with exact numbers\n",
        "--strict           exit 4 when a line that was asked for is unknown\n",
        "\n",
        "Under sudo the command runs as the user who called sudo, not as root.\n",
        "Its name, arguments and environment are never stored or shown, only how\n",
        "it ended. Ctrl-C ends the recording and still prints the screen.\n",
        "\n",
        "Exit 0 means the screen was printed, also when the command failed. It\n",
        "never means that all is fine. 1: error, 2: usage, 3: cannot record,\n",
        "4: unknown lines under --strict. With --since and a screen, 2: DIR cannot be\n",
        "compared, for example another guest or RAM size. See\n",
        "https://github.com/mingulov/memveil/blob/main/docs/shared.md\n",
        "MemVeil performs no attestation and cannot observe host reads.\n",
    )
    .to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Options {
    /// Empty: a new name in the current directory.
    output: String,
    /// An earlier recording; empty: none.
    since: String,
    /// `None`: the default for this machine.
    duration_s: Option<u64>,
    after_s: u64,
    json: bool,
    strict: bool,
    command: Vec<OsString>,
}

fn usage(message: impl Into<String>) -> CliError {
    CliError {
        message: message.into(),
    }
}

/// Parse the arguments without the leading verb. Words after `--` are never
/// part of a message.
fn parse(args: &[OsString]) -> Result<Options, CliError> {
    let mut out = Options {
        output: String::new(),
        since: String::new(),
        duration_s: None,
        after_s: DEFAULT_SECONDS,
        json: false,
        strict: false,
        command: Vec::new(),
    };
    let (own, command) = match args.iter().position(|arg| arg == "--") {
        Some(at) => (&args[..at], Some(&args[at + 1..])),
        None => (args, None),
    };
    let mut after = false;
    let mut words = own.iter();
    while let Some(word) = words.next() {
        let word = word
            .to_str()
            .ok_or_else(|| usage("an option is not UTF-8 text"))?;
        let (flag, joined) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => (flag, Some(value)),
            _ => (word, None),
        };
        let mut value = || match joined.or_else(|| words.next().and_then(|w| w.to_str())) {
            Some(value) if !value.is_empty() => Ok(value),
            _ => Err(usage(format!("{flag} needs a value"))),
        };
        match flag {
            "--output" => out.output = value()?.to_string(),
            "--since" => out.since = value()?.to_string(),
            "--duration" | "--after" => {
                let seconds = parse_duration_s(value()?)
                    .map_err(|_| usage(format!("{flag} needs a number of seconds from 1")))?;
                if flag == "--after" {
                    (out.after_s, after) = (seconds, true);
                } else {
                    out.duration_s = Some(seconds);
                }
            }
            "--format" => {
                out.json = match value()? {
                    "text" => false,
                    "json" => true,
                    _ => return Err(usage("--format is text or json")),
                }
            }
            "--strict" if joined.is_none() => out.strict = true,
            _ if flag.starts_with('-') => return Err(usage(format!("unknown option: {flag}"))),
            _ => return Err(usage("write -- before the command")),
        }
    }
    if out.after_s > MAX_AFTER_S {
        return Err(usage(format!("--after is at most {MAX_AFTER_S} seconds")));
    }
    match command {
        Some([]) => return Err(usage("no command after --")),
        Some(_) if out.duration_s.is_some() => {
            return Err(usage(
                "--duration cannot be used with a command: the recording ends --after seconds after it",
            ));
        }
        None if after => return Err(usage("--after needs a command after --")),
        Some(command) => out.command = command.to_vec(),
        None => {}
    }
    Ok(out)
}

/// `YYYYMMDD-HHMMSS` in UTC.
fn stamp(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Civil date from days, with years that start in March.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day = shifted % 146_097;
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let in_year = day - (365 * year + year / 4 - year / 100);
    let month = (5 * in_year + 2) / 153;
    let date = in_year - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    let year = year + era * 400 + next;
    format!(
        "{year:04}{month:02}{date:02}-{:02}{:02}{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// Why nothing is recorded, as `record` says it: reason, code and fix.
struct Refusal {
    why: &'static str,
    code: &'static str,
    fix: &'static str,
}

/// Refuse at once what the recorder would refuse too. It checks again when
/// it creates the directory, without following links.
fn check_output(output: &str) -> Result<(), Refusal> {
    let path = Path::new(output);
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(Refusal {
            why: "the output already exists",
            code: "output-exists",
            fix: "name a new directory with --output",
        });
    }
    let above = match path.parent() {
        Some(above) if above != Path::new("") => above,
        _ => Path::new("."),
    };
    if !above.is_dir() {
        return Err(Refusal {
            why: "cannot create the output: the directory above it does not exist",
            code: "output-parent-missing",
            fix: "create that directory, or name another one with --output",
        });
    }
    let name = CString::new(above.as_os_str().as_bytes()).map_err(|_| Refusal {
        why: "the output has a zero byte",
        code: "output-denied",
        fix: "name another directory with --output",
    })?;
    let needs = libc::W_OK | libc::X_OK;
    // SAFETY: a terminated path; asks with the rights that create it later.
    if unsafe { libc::faccessat(libc::AT_FDCWD, name.as_ptr(), needs, libc::AT_EACCESS) } != 0 {
        return Err(Refusal {
            why: "cannot create the output: cannot write to the directory above it",
            code: "output-denied",
            fix: "name a directory that you can write to with --output",
        });
    }
    Ok(())
}

/// One line for stderr. Advice is fixed text and stays whole; a reason can
/// hold a path of the user.
fn stderr_line(text: &str) -> String {
    let line = format!("memveil shared: {text}\n");
    if text.starts_with("fix: ") {
        line
    } else {
        scrub_paths(&line)
    }
}

fn say(text: &str) {
    let _ = write_stderr_trusted(&stderr_line(text));
}

/// Whether the kernel says that there is no memory encryption, and nothing
/// contradicts it. The recording finds it out by itself again.
fn without_encryption(reader: &EvidenceReader) -> bool {
    let env = detect_environment(reader);
    let cell = platform_cell_for_capability("mapping-inventory", &env.guest, &env.hyperv);
    cell == Some("ordinary-linux")
        && detection_for(&env.guest) == "kernel_reported"
        && env_mode_for(&env.guest) == "none"
        && stated_isolation(&env.guest).is_none()
}

fn is_root() -> bool {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// What the run left besides the capture.
struct Ran {
    session_id: String,
    /// How the command ended; `None` without a command.
    command: Option<Fact>,
}

enum Outcome {
    /// Nothing was recorded; the recorder's own words.
    Refused(String),
    /// Stopped before the recording began.
    Stopped,
    /// The command could not be started after all.
    NotStarted(String),
    Recorded(Ran),
}

/// One recording with its command, from start to both ends.
struct Run<'a> {
    recorder: Recorder,
    command: Option<&'a mut Child>,
    signals: &'a mut LiveSignalSource,
    clock: MonoClock,
    out: Vec<u8>,
    err: Vec<u8>,
    session_id: String,
    started: bool,
    not_started: Option<String>,
    /// When the command was last seen running, on the guest's clock.
    seen_running: u64,
    ended: Option<End>,
    stopped: Option<Instant>,
    terminated: bool,
    given_up: bool,
    duration_s: u64,
    after_s: u64,
}

impl Run<'_> {
    fn follow(mut self) -> Outcome {
        let mut waiting = false;
        loop {
            self.wait_a_tick();
            self.pass_signals();
            let recorded = self.recorder.try_wait();
            read_some(&mut self.recorder.stdout, &mut self.out);
            read_some(&mut self.recorder.stderr, &mut self.err);
            if self.session_id.is_empty() {
                self.on_ready();
            }
            self.watch_command();
            let running = self.started && self.ended.is_none() && !self.given_up;
            if let Some(end) = recorded {
                if running && !waiting && self.stopped.is_none() {
                    waiting = true;
                    say("the recording ended before the command; waiting for the command");
                }
                if !running {
                    return self.finish(end);
                }
            }
        }
    }

    fn wait_a_tick(&mut self) {
        let mut fds = [
            self.recorder.stdout.as_raw_fd(),
            self.recorder.stderr.as_raw_fd(),
        ]
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        let busy = self.started && self.ended.is_none();
        let tick = if busy { TICK_MS } else { IDLE_MS };
        // SAFETY: two live entries.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, tick) };
        // A closed pipe is always ready: keep the pace.
        if ready > 0 && fds.iter().any(|fd| fd.revents & libc::POLLHUP != 0) {
            std::thread::sleep(Duration::from_millis(TICK_MS as u64));
        }
    }

    /// The terminal reaches the command itself; other senders reach only
    /// this program. The recorder left the terminal's group, so it gets each
    /// signal exactly once: a second one would end its last sweep.
    fn pass_signals(&mut self) {
        while self.signals.check().state == "pending" {
            let (signal, from_kernel) = self.signals.last();
            self.recorder.signal(signal);
            if let Some(command) = self.command.as_ref().filter(|_| self.started)
                && !from_kernel
            {
                command.signal(signal);
            }
            self.stopped.get_or_insert_with(Instant::now);
        }
    }

    fn on_ready(&mut self) {
        let text = String::from_utf8_lossy(&self.out);
        // Only a whole line counts.
        let id = text
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
            .find_map(|line| line.strip_prefix("ready "))
            .and_then(|line| {
                line.split_whitespace()
                    .find_map(|w| w.strip_prefix("session="))
            });
        let Some(id) = id else { return };
        self.session_id = id.to_string();
        let Some(command) = self.command.as_mut() else {
            let time = match self.duration_s {
                1 => "1 second".to_string(),
                n => format!("{n} seconds"),
            };
            say(&format!("recording for {time}"));
            return;
        };
        if self.stopped.is_some() {
            return;
        }
        say("recording while the command runs");
        self.seen_running = self.clock.now();
        match command.start() {
            Ok(()) => self.started = true,
            Err(why) => {
                self.not_started = Some(why);
                self.recorder.signal(libc::SIGTERM);
            }
        }
    }

    fn watch_command(&mut self) {
        if !self.started || self.ended.is_some() || self.given_up {
            return;
        }
        let Some(command) = self.command.as_mut() else {
            return;
        };
        let before = self.clock.now();
        if let Some(end) = command.try_wait() {
            self.ended = Some(end);
            let after = self.clock.now();
            let line = format!(
                "complete {} {} {after}\n",
                self.session_id, self.seen_running
            );
            if let Some(mut pipe) = self.recorder.receipt.take() {
                let sent = pipe.write_all(line.as_bytes()).is_ok();
                if sent && self.stopped.is_none() {
                    say(&format!(
                        "the command ended; recording for {} more seconds",
                        self.after_s
                    ));
                }
            }
            return;
        }
        self.seen_running = before;
        let Some(stopped) = self.stopped else { return };
        if stopped.elapsed() > 2 * GRACE {
            self.given_up = true;
            say(&format!(
                "the command did not stop and still runs as process {}",
                command.pid()
            ));
        } else if stopped.elapsed() > GRACE && !self.terminated {
            self.terminated = true;
            command.signal(libc::SIGTERM);
        }
    }

    fn finish(mut self, end: End) -> Outcome {
        read_some(&mut self.recorder.stdout, &mut self.out);
        read_some(&mut self.recorder.stderr, &mut self.err);
        let words = String::from_utf8_lossy(&self.err).replace("memveil record: ", "");
        if let Some(why) = self.not_started {
            return Outcome::NotStarted(why);
        }
        if self.session_id.is_empty() {
            if self.stopped.is_some() || end == End::Exited(EXIT_OK as i32) {
                return Outcome::Stopped;
            }
            return Outcome::Refused(why_refused(words, end));
        }
        for line in words.lines() {
            say(line);
        }
        let command = self.command.is_some().then(|| match self.ended {
            Some(End::Exited(code)) => Fact::known("command", "ended").with("exit-status", code),
            Some(End::Signaled(signal)) => {
                Fact::known("command", "ended-by-a-signal").with("signal", signal_name(signal))
            }
            Some(End::Lost) => Fact::unknown(
                "command",
                "status-not-known",
                "it ended, but nobody can say how",
            ),
            None if self.started => {
                Fact::unknown("command", "still-running", "it did not stop and still runs")
            }
            None => Fact::not_measured("command", "stopped-before-it-started"),
        });
        Outcome::Recorded(Ran {
            session_id: self.session_id,
            command,
        })
    }
}

/// `2 (SIGINT)`, or the number alone.
fn signal_name(signal: i32) -> String {
    let name = match signal {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        _ => return signal.to_string(),
    };
    format!("{signal} ({name})")
}

/// Take what a nonblocking pipe holds; keeps a bounded start of it.
fn read_some(pipe: &mut File, into: &mut Vec<u8>) {
    let mut chunk = [0; 4096];
    while let Ok(n) = pipe.read(&mut chunk) {
        if n == 0 {
            return;
        }
        let room = KEPT_OUTPUT.saturating_sub(into.len());
        into.extend_from_slice(&chunk[..n.min(room)]);
    }
}

fn record(
    options: &Options,
    selection: &str,
    command: Option<&mut Child>,
    signals: &mut LiveSignalSource,
) -> Result<Outcome, String> {
    let with_command = command.is_some();
    let duration = if with_command {
        COMMAND_CAP_S
    } else {
        options.duration_s.unwrap_or(DEFAULT_SECONDS)
    };
    let duration = duration.to_string();
    let after = (options.after_s * 1000).to_string();
    let mut args = vec!["--capability", selection, "--duration", &duration];
    args.extend(["--output", &options.output]);
    if with_command {
        args.extend(["--observe-after-ms", &after]);
    }
    let mut recorder = Recorder::spawn(&args)?;
    if !with_command {
        recorder.receipt = None;
    }
    let run = Run {
        recorder,
        command,
        signals,
        clock: MonoClock::new(),
        out: Vec::new(),
        err: Vec::new(),
        session_id: String::new(),
        started: false,
        not_started: None,
        seen_running: 0,
        ended: None,
        stopped: None,
        terminated: false,
        given_up: false,
        duration_s: options.duration_s.unwrap_or(DEFAULT_SECONDS),
        after_s: options.after_s,
    };
    Ok(run.follow())
}

/// Read the finished capture. Another user can own the directory above it,
/// so it counts only when it is the recording of this run.
fn read_back(output: &str, session_id: &str) -> Result<(Report, Loaded), String> {
    let mut reader = read_capture(output, true, default_limits()).map_err(|e| e.message)?;
    if reader.session.session_id != session_id {
        return Err("another recording is at the output now".to_string());
    }
    let mut analyzer = Analyzer::with_lifetime_threshold(reader.session.clone(), None);
    let mut pool = PoolSize::default();
    while reader.has_more().map_err(|e| e.message)? {
        let event = reader.next_event().map_err(|e| e.message)?;
        pool.add(&event);
        analyzer.consume(&event).map_err(|e| e.message)?;
    }
    let mut rep = analyzer
        .finish(reader.session.window_end_ns, reader.partial)
        .map_err(|e| e.message)?;
    let (bytes, lines) = (
        reader.session.integrity.events_bytes,
        reader.session.integrity.line_count,
    );
    apply_integrity(&mut rep, reader.integrity_verified, bytes, lines);
    if reader.checkpoint_prefix {
        apply_checkpoint(&mut rep, bytes, lines, reader.unverified_bytes);
    }
    apply_commitment(&mut rep, reader.commitment_verified);
    Ok((rep, (reader.session.clone(), pool.bytes())))
}

/// The recorder's own words, or what its end says without them.
fn why_refused(words: String, end: End) -> String {
    if !words.trim().is_empty() {
        return words;
    }
    if end != End::Signaled(libc::SIGKILL) {
        return "the recorder ended without a word".to_string();
    }
    let Refusal { why, code, fix } = Refusal {
        why: "the recorder was killed, as the kernel does when memory runs out",
        code: "recorder-killed",
        fix: "raise the memory limit (memory.max of the cgroup) or free memory",
    };
    format!("{why}\ncode: {code}\nfix: {fix}\n")
}

fn refused(message: &str, code: i64) -> i64 {
    let line = format!("memveil shared: {}\n", sanitize_diagnostic(message));
    match write_stderr(&line) {
        Ok(()) => code,
        Err(_) => EXIT_INTERNAL,
    }
}

/// What to say when a narrower selection worked.
fn narrowed(refusals: &[String]) -> Vec<String> {
    let Some(words) = refusals.first() else {
        return Vec::new();
    };
    let why = words.lines().next().unwrap_or_default();
    let fix = words.lines().find(|line| line.starts_with("fix: "));
    [format!("not everything can be recorded here: {why}")]
        .into_iter()
        .chain(fix.map(str::to_string))
        .collect()
}

/// What to say when none did: the narrowest one names what stops everything.
fn all_refused(refusals: &[String]) -> Vec<String> {
    let (Some(widest), Some(narrowest)) = (refusals.first(), refusals.last()) else {
        return Vec::new();
    };
    let mut lines: Vec<String> = narrowest.lines().map(str::to_string).collect();
    let why = widest.lines().next().unwrap_or_default();
    if narrowest.lines().next().unwrap_or_default() != why {
        lines.push(format!(
            "without that, not everything could be recorded either: {why}"
        ));
    }
    lines
}

/// Run the shared verb; return the process exit code.
pub fn run_shared_os(args: &[OsString]) -> i64 {
    let own = args.split(|arg| arg == "--").next().unwrap_or_default();
    if own.iter().any(|arg| arg == "--help" || arg == "-h") {
        return match write_stdout(&shared_usage()) {
            Ok(()) => EXIT_OK,
            Err(_) => refused("cannot write stdout", EXIT_ERROR),
        };
    }
    let mut options = match parse(args) {
        Ok(options) => options,
        Err(e) => return refused(&e.message, EXIT_INVALID),
    };
    if options.output.is_empty() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |since| since.as_secs());
        options.output = format!("./memveil-shared-{}", stamp(now));
    }
    if let Err(Refusal { why, code, fix }) = check_output(&options.output) {
        for line in refusal_stderr_lines("shared", why, code, fix) {
            let _ = write_stderr_trusted(&line);
        }
        return EXIT_REFUSAL;
    }
    let earlier = match earlier(&options.since) {
        Ok(earlier) => earlier,
        Err(why) => {
            let why = format!("cannot read the earlier capture: {why}");
            return refused(&why, EXIT_INVALID);
        }
    };
    // Before any child: they inherit the mask, so no stop gets lost.
    let mut signals = LiveSignalSource::new();
    let armed = signals.setup();
    if !armed.ok {
        return refused(&armed.message, EXIT_ERROR);
    }
    keep_ends_of_children();
    let mut command = None;
    if !options.command.is_empty() {
        match spawn_as_caller(&options.command) {
            Ok(child) => command = Some(child),
            Err(why) => return refused(&why, EXIT_INVALID),
        }
    }
    let plain = open_evidence_reader("").is_ok_and(|reader| without_encryption(&reader));
    if options.duration_s.is_none() {
        options.duration_s = Some(if plain { ONE_LOOK_S } else { DEFAULT_SECONDS });
    }
    let selections = match (is_root(), plain) {
        (true, false) => &SELECTIONS[..],
        // The first one needs a guest with memory encryption.
        (true, true) => &SELECTIONS[1..],
        (false, _) => &SELECTIONS[2..],
    };
    let mut refusals: Vec<String> = Vec::new();
    for selection in selections {
        match record(&options, selection, command.as_mut(), &mut signals) {
            Err(why) => return refused(&why, EXIT_ERROR),
            Ok(Outcome::NotStarted(why)) => {
                say("the recording without the command was kept");
                return refused(&why, EXIT_ERROR);
            }
            Ok(Outcome::Stopped) => {
                return refused("stopped before the recording began", EXIT_REFUSAL);
            }
            Ok(Outcome::Refused(words)) => {
                refusals.push(words);
                // The recorder made the directory and could not use it: the
                // next one would only say that it exists.
                if std::fs::symlink_metadata(&options.output).is_ok() {
                    break;
                }
            }
            Ok(Outcome::Recorded(ran)) => {
                for line in narrowed(&refusals) {
                    say(&line);
                }
                return show(&options, ran, earlier.as_ref());
            }
        }
    }
    for line in all_refused(&refusals) {
        say(&line);
    }
    EXIT_REFUSAL
}

const LATE: &str = "given-back-late";
const NO_END: &str = "workload-end-not-recorded";

/// The end of the screen: where the recording is, and how to read it.
fn saved(directory: &str, finished: bool, under_sudo: bool) -> Fact {
    if finished {
        return Fact::known("saved-in", "finished").with("directory", directory);
    }
    // Only a finished recording is handed to the user who called sudo.
    let sudo = if under_sudo { "sudo " } else { "" };
    let read = format!("{sudo}memveil report --allow-partial --assessment");
    Fact::known("saved-in", "not-finished")
        .with("directory", directory)
        .with("read-with", read)
}

/// Who ran, as far as the recording does not tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum User {
    Root,
    /// Without root; root would identify an SEV-SNP guest.
    OnSnp,
    Other,
}

impl User {
    fn now() -> User {
        if is_root() {
            User::Root
        } else {
            open_evidence_reader("").map_or(User::Other, |reader| User::without_root(&reader))
        }
    }

    fn without_root(reader: &EvidenceReader) -> User {
        if root_would_identify_snp(reader) {
            User::OnSnp
        } else {
            User::Other
        }
    }
}

/// What only this run knows.
fn add_run(screen: &mut Screen, command: Option<Fact>, user: User, session: &Session) {
    let root = user == User::Root;
    if !root && root_helps(session) {
        let identified = !matches!(session.env_mode.as_str(), "none" | "unknown");
        let why = if identified || user == User::OnSnp {
            "the-shared-total-needs-root"
        } else {
            "root-can-show-more"
        };
        screen.lines.push(Fact::not_measured("root", why));
    }
    if root {
        needs_root_outside(screen);
    } else {
        cipher_needs_root(screen);
    }
    if let Some(command) = &command {
        for late in screen.lines.iter_mut().filter(|f| f.id == LATE) {
            if command.status == Status::NotMeasured {
                *late = Fact::not_measured(LATE, "the-command-was-not-started");
            } else if late.status == Status::NotMeasured {
                // It ran, and the recorder did not live to note its end.
                let why = words(NO_END, session);
                *late = Fact::unknown(LATE, NO_END, &why);
            }
        }
    }
    screen.lines.extend(command);
}

/// Whether the files of a capture are there but closed to who asks now.
fn is_denied(dir: &str) -> bool {
    ["session.json", "events.ndjson"].iter().any(|file| {
        let mut open = std::fs::OpenOptions::new();
        // Never waits for the other side of a pipe.
        open.read(true).custom_flags(libc::O_NONBLOCK);
        let opened = open.open(Path::new(dir).join(file));
        opened.is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

/// Read and check the recording to compare with, as the user who asks.
fn earlier(dir: &str) -> Result<Option<Loaded>, String> {
    if dir.is_empty() {
        return Ok(None);
    }
    with_access_of_caller(|caller| {
        let why = match since::load(dir.as_ref()) {
            Ok(loaded) => return Ok(Some(loaded)),
            Err(why) => why,
        };
        match caller {
            Some(who) if is_denied(dir) => Err(format!(
                "{who}, who called sudo, cannot open it; give that user access to it, or in a root shell use: env -u SUDO_UID -u SUDO_GID memveil shared, and then a command after -- runs as root too"
            )),
            _ => Err(why),
        }
    })?
}

/// Add what changed. Returns whether the two can be compared, or true when
/// this recording did not finish: that is its own fault, not of the pair.
fn add_since(screen: &mut Screen, old: &Loaded, new: &Loaded, finished: bool) -> bool {
    let ((old, old_pool), (new, new_pool)) = (old, new);
    let (why, words) = if finished {
        match changes(old, new, [*old_pool, *new_pool]) {
            Ok(found) => {
                screen.lines.extend(facts(&found, old, new));
                screen.since = Some(block(&found, old, new));
                return true;
            }
            Err(why) => (why, refusal(why, old, new)),
        }
    } else {
        let words = "this recording did not finish cleanly";
        ("recording-not-finished", words.to_string())
    };
    screen.lines.extend(no_facts(why, &words));
    screen.since = Some(no_block(&words));
    !finished
}

fn exit_code(screen: &Screen, comparable: bool, strict: bool) -> i64 {
    if !comparable {
        // As `report --since`.
        EXIT_INVALID
    } else if strict && has_unknown(screen) {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    }
}

/// Print the screen of a finished recording.
fn show(options: &Options, ran: Ran, earlier: Option<&Loaded>) -> i64 {
    let (rep, loaded) = match read_back(&options.output, &ran.session_id) {
        Ok(pair) => pair,
        Err(why) => {
            return refused(
                &format!("cannot read the finished recording: {why}"),
                EXIT_ERROR,
            );
        }
    };
    let session = &loaded.0;
    let mut screen = screen(&rep, session);
    // The command can have left the cursor in the middle of a line.
    let gap = if ran.command.is_some() { "\n" } else { "" };
    add_run(&mut screen, ran.command, User::now(), session);
    let finished = sealed(&rep, session);
    let comparable = earlier.is_none_or(|old| add_since(&mut screen, old, &loaded, finished));
    let under_sudo = is_root() && std::env::var_os("SUDO_UID").is_some();
    screen
        .lines
        .push(saved(&options.output, finished, under_sudo));
    let body = if options.json {
        json(&screen)
    } else {
        text(&screen)
    };
    if write_stdout(&format!("{gap}{body}")).is_err() {
        let _ = write_capture_location(&options.output);
        return EXIT_INTERNAL;
    }
    exit_code(&screen, comparable, options.strict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::changes::tests::guest;
    use crate::capture::run::stated_isolation_item;
    use crate::model::exposure::CoverageSource;
    use crate::model::fingerprint::GuestFacts;
    use crate::model::session::{EvidenceItem, GUEST_SOURCE_UNREAD, HYPERVISOR_ISOLATION};

    fn words(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn defaults_and_values() {
        let plain = parse(&[]).unwrap();
        assert_eq!((plain.duration_s, plain.after_s), (None, 10));
        assert!(plain.output.is_empty() && plain.command.is_empty());
        let list = ["--duration=3", "--output", "d", "--format=json", "--strict"];
        let all = parse(&words(&list)).unwrap();
        assert_eq!((all.duration_s, &all.output[..]), (Some(3), "d"));
        assert!(all.json && all.strict);
        // Everything after `--` belongs to the command.
        let with = parse(&words(&["--after", "300", "--", "x", "--strict", "--"])).unwrap();
        assert_eq!(with.command, words(&["x", "--strict", "--"]));
        assert!(!with.strict && with.after_s == 300);
    }

    #[test]
    fn messages_never_hold_a_word_of_the_command() {
        for list in [
            &["secret-word"][..],
            &["--duration", "5", "--", "secret-word"],
        ] {
            let message = parse(&words(list)).unwrap_err().message;
            assert!(!message.contains("secret"), "{message}");
        }
    }

    #[test]
    fn no_advice_loses_a_path() {
        use crate::platform::kernelgate::remedy_for;
        // Every code that the table of remedies names.
        let table = include_str!("../platform/kernelgate.rs");
        let codes = table.split("code == \"").skip(1);
        let remedies: Vec<String> = codes
            .map(|rest| remedy_for(rest.split('"').next().unwrap()))
            .filter(|remedy| !remedy.is_empty())
            .collect();
        assert!(remedies.iter().filter(|r| r.contains("/sys/")).count() >= 4);
        for remedy in remedies {
            let refusal = format!("tracefs not mounted at /sys/kernel/tracing\nfix: {remedy}\n");
            for lines in [
                narrowed(std::slice::from_ref(&refusal)),
                all_refused(std::slice::from_ref(&refusal)),
            ] {
                let said: String = lines.iter().map(|line| stderr_line(line)).collect();
                assert!(said.contains("at /sys/kernel/tracing\n"), "{said}");
                assert!(said.ends_with(&format!(": fix: {remedy}\n")), "{said}");
            }
        }
        assert_eq!(
            stderr_line("cannot open /home/alice/x"),
            "memveil shared: cannot open x\n"
        );
    }

    #[test]
    fn a_refusal_keeps_its_advice() {
        let first = "no hook\ncode: no-hook\nfix: turn it on\n";
        let both = [first.to_string(), "other\ncode: x\nfix: y\n".to_string()];
        assert_eq!(
            narrowed(&both),
            [
                "not everything can be recorded here: no hook",
                "fix: turn it on"
            ]
        );
        assert!(narrowed(&[]).is_empty());
        let same = [first.to_string(), first.to_string()];
        let one = ["no hook", "code: no-hook", "fix: turn it on"];
        assert_eq!(all_refused(&same), one);
        assert_eq!(all_refused(&same[..1]), one);
    }

    #[test]
    fn a_killed_recorder_names_the_memory() {
        let killed = why_refused(String::new(), End::Signaled(libc::SIGKILL));
        assert!(killed.contains("memory runs out\ncode: recorder-killed\nfix: raise "));
        let said = why_refused("no room\n".into(), End::Signaled(libc::SIGKILL));
        assert_eq!(said, "no room\n");
        let other = why_refused(String::new(), End::Exited(1));
        assert_eq!(other, "the recorder ended without a word");
        // It comes before what a wider selection was refused for.
        let refusals = ["needs a guest\ncode: g\n".to_string(), killed];
        assert!(all_refused(&refusals)[0].starts_with("the recorder was killed"));
    }

    #[test]
    fn what_stops_every_recording_is_said_first() {
        let refusals = [
            "needs a guest\ncode: g\nfix: run in a guest\n",
            "between\n",
            "no room\ncode: r\nfix: make room\n",
        ]
        .map(str::to_string);
        assert_eq!(
            all_refused(&refusals),
            [
                "no room",
                "code: r",
                "fix: make room",
                "without that, not everything could be recorded either: needs a guest"
            ]
        );
        assert!(all_refused(&[]).is_empty());
    }

    fn known(mode: &str, detection: &str) -> Session {
        Session {
            env_mode: mode.into(),
            env_detection: detection.into(),
            ..Session::default()
        }
    }

    #[test]
    fn an_unread_cipher_asks_for_root_only_without_it() {
        let said = |user| {
            let disk = Fact::unknown("disk", "cipher-not-read", "it could not be read");
            let mut screen = Screen {
                lines: vec![disk],
                ..Screen::default()
            };
            add_run(&mut screen, None, user, &known("none", "kernel_reported"));
            screen.lines[0].values[0].1.contains("needs root")
        };
        assert!(said(User::Other));
        assert!(!said(User::Root));
    }

    /// The root line of a run without root, from the evidence of that run.
    fn root_line(reader: &EvidenceReader) -> Option<String> {
        let env = detect_environment(reader);
        let mut session = known(&env_mode_for(&env.guest), &detection_for(&env.guest));
        session.exposure.guest_facts = Some(crate::capture::guest_facts::read(reader));
        session.evidence = stated_isolation_item(&env.guest).into_iter().collect();
        for cap in ["mapping-inventory", "exposure-context"] {
            let cell = platform_cell_for_capability(cap, &env.guest, &env.hyperv);
            session.exposure.sources.push(CoverageSource {
                platform_cell: cell.unwrap_or_default().into(),
                ..CoverageSource::example()
            });
        }
        let mut screen = Screen::default();
        add_run(&mut screen, None, User::without_root(reader), &session);
        let page = text(&screen);
        let line = page.lines().find(|l| l.ends_with(": sudo memveil shared"));
        line.map(str::to_string)
    }

    #[test]
    fn only_a_machine_that_is_surely_plain_gets_one_look() {
        let plain = |root: &str| {
            let root = format!("{}/tests/fixtures/{root}", env!("CARGO_MANIFEST_DIR"));
            without_encryption(&open_evidence_reader(&root).expect("fixture opens"))
        };
        for root in ["ordinary-7.0", "hyperv-ordinary-7.0"] {
            assert!(plain(&format!("capabilities/{root}")), "{root}");
        }
        for other in [
            "gate/cc-snp-denied-node",
            "gate/cc-snp-vmpl",
            "gate/cc-tsm",
            "capabilities/hyperv-denied-7.0",
        ] {
            assert!(!plain(other), "{other}");
        }
    }

    /// Only root can read the guest device, so without root the kernel names
    /// no type on any confidential guest.
    #[test]
    fn a_run_without_root_promises_the_total_only_on_snp() {
        let open = |root: &str| {
            let root = format!("{}/tests/fixtures/{root}", env!("CARGO_MANIFEST_DIR"));
            open_evidence_reader(&root).expect("fixture opens")
        };
        let total = Some("The shared total needs root: sudo memveil shared");
        let more = Some("Root can show more: sudo memveil shared");
        let snp = || open("gate/cc-snp-denied-node");
        assert_eq!(detect_environment(&snp()).guest.tech, "unknown");
        assert_eq!(root_line(&snp()).as_deref(), total);
        // As on AWS: the kernel shows the level, the CPU no SEV flag.
        let mut level = open("gate/cc-snp-vmpl");
        level.denied.push("/dev/sev-guest".into());
        assert_eq!(root_line(&level).as_deref(), total);
        // An identified guest needs no other evidence of this run.
        let mut screen = Screen::default();
        let snp_known = known("sev_snp", "kernel_reported");
        add_run(&mut screen, None, User::Other, &snp_known);
        assert!(text(&screen).contains("The shared total needs root: sudo memveil shared"));
        // A closed directory does not show whether the node is there.
        let mut closed = snp();
        closed.denied = vec!["/dev".into(), "/dev/sev-guest".into()];
        assert_eq!(root_line(&closed).as_deref(), more);
        for root in [
            "gate/cc-sev-nonode",
            "gate/cc-amd-noflags",
            "gate/cc-tdx-denied-node",
            // The flags say SEV without SNP, and so would root.
            "capabilities/denied-guest-node",
        ] {
            assert_eq!(root_line(&open(root)).as_deref(), more, "{root}");
        }
        // Hyper-V states isolation, whether the node can be read or not.
        let mut stated = open("capabilities/hyperv-isolated-snp");
        assert_eq!(root_line(&stated), None);
        stated.denied.push("/dev/sev-guest".into());
        assert_eq!(root_line(&stated), None);
    }

    #[test]
    fn root_is_named_only_where_it_can_help() {
        let named = |root, session: &Session| {
            let user = if root { User::Root } else { User::Other };
            let mut screen = Screen {
                lines: Vec::new(),
                ..Screen::default()
            };
            add_run(&mut screen, None, user, session);
            screen.lines.iter().any(|f| f.id == "root")
        };
        let snp = known("sev_snp", "kernel_reported");
        assert!(named(false, &snp));
        assert!(!named(true, &snp));
        let mut open = known("unknown", "unverified");
        assert!(named(false, &open));
        for mode in ["tdx", "sev", "sev_es"] {
            assert!(named(false, &known(mode, "kernel_reported")), "{mode}");
            assert!(!named(true, &known(mode, "kernel_reported")), "{mode}");
        }
        // Only root reads the page tables, and they show the marks. A killed
        // recorder leaves no facts, so the CPU can be one without SEV.
        let mut plain = known("none", "kernel_reported");
        assert!(!named(false, &plain));
        for (cpu, hypervisor, helps) in [
            ("AuthenticAMD-25", "kvm", true),
            // A VM can hide its hypervisor.
            ("AuthenticAMD-25", "none", true),
            ("GenuineIntel-6", "none", false),
            ("GenuineIntel-6", "kvm", false),
            // A vendor that is not one of the known ones.
            ("", "kvm", true),
        ] {
            plain.exposure.guest_facts = Some(GuestFacts {
                cpu_family: cpu.into(),
                hypervisor: hypervisor.into(),
                ..GuestFacts::default()
            });
            assert_eq!(named(false, &plain), helps, "{cpu} {hypervisor}");
            assert!(!named(true, &plain));
        }
        assert!(!named(false, &known("sev_snp", "conflicting")));
        // SEV-SNP on Hyper-V: only the cell tells.
        let mut hyperv = snp.clone();
        hyperv.exposure.sources.push(CoverageSource {
            platform_cell: "hyper-v".into(),
            ..CoverageSource::example()
        });
        assert!(!named(false, &hyperv));
        // Only Hyper-V states isolation like this, whatever else was read.
        let mut stated = |unread: &str| {
            open.evidence = vec![EvidenceItem {
                item_type: "provenance".into(),
                source: HYPERVISOR_ISOLATION.into(),
                interpretation: format!("SNP (stated by the hypervisor, not attested){unread}"),
            }];
            named(false, &open)
        };
        assert!(!stated(""));
        assert!(!stated(GUEST_SOURCE_UNREAD));
    }

    #[test]
    fn a_command_that_never_started_leaves_late_not_measured() {
        let late = || Fact::unknown("given-back-late", "workload-end-not-recorded", "why");
        let after = |command: Fact| {
            let mut screen = Screen {
                lines: vec![late()],
                ..Screen::default()
            };
            let session = known("sev_snp", "kernel_reported");
            add_run(&mut screen, Some(command), User::Root, &session);
            screen.lines.swap_remove(0).status
        };
        let never = Fact::not_measured("command", "stopped-before-it-started");
        assert_eq!(after(never), Status::NotMeasured);
        let hung = Fact::unknown("command", "still-running", "why");
        assert_eq!(after(hung), Status::Unknown);
    }

    #[test]
    fn a_command_whose_end_was_not_recorded_leaves_late_unknown() {
        let after = |command: Option<Fact>| {
            let mut screen = Screen {
                lines: vec![Fact::not_measured(LATE, "no-workload-was-given")],
                ..Screen::default()
            };
            add_run(
                &mut screen,
                command,
                User::Root,
                &known("sev_snp", "kernel_reported"),
            );
            screen
        };
        let ended = Fact::known("command", "ended").with("exit-status", 0);
        let screen = after(Some(ended));
        let late = "GIVEN BACK LATE       unknown: the end of the workload was not recorded\n";
        assert!(text(&screen).contains(late), "{}", text(&screen));
        assert_eq!(screen.lines[0].reason, NO_END);
        assert_eq!(exit_code(&screen, true, true), EXIT_INCOMPLETE);
        // Without a command nobody asked.
        assert_eq!(after(None).lines[0].status, Status::NotMeasured);
    }

    #[test]
    fn an_unfinished_recording_names_a_command_that_reads_it() {
        let last = |finished, under_sudo| {
            let lines = vec![saved("./a b", finished, under_sudo)];
            text(&Screen {
                lines,
                ..Screen::default()
            })
        };
        let whole = "Saved in './a b'\nDetails: memveil report --assessment './a b'\n";
        assert!(last(true, true).ends_with(whole));
        let part = "Details: memveil report --allow-partial --assessment './a b'\n";
        assert!(last(false, false).ends_with(part));
        let part = "Details: sudo memveil report --allow-partial --assessment './a b'\n";
        assert!(last(false, true).ends_with(part));
    }

    #[test]
    fn the_default_name_is_the_time_in_utc() {
        assert_eq!(stamp(0), "19700101-000000");
        assert_eq!(stamp(951_782_399), "20000228-235959");
        assert_eq!(stamp(951_782_400), "20000229-000000");
        assert_eq!(stamp(1_798_761_599), "20261231-235959");
        assert_eq!(stamp(4_107_542_400), "21000301-000000");
    }

    /// The screen after a comparison, and its exit code with `--strict`.
    fn since(old: &Session, new: &Session, finished: bool) -> (Screen, i64, i64) {
        let mut screen = Screen {
            lines: vec![Fact::known("guest", "x")],
            ..Screen::default()
        };
        let whole = |s: &Session| (s.clone(), None);
        let comparable = add_since(&mut screen, &whole(old), &whole(new), finished);
        let code = |strict| exit_code(&screen, comparable, strict);
        let codes = (code(false), code(true));
        (screen, codes.0, codes.1)
    }

    const PARTS: [&str; 5] = [
        "changed-platform",
        "changed-kernel",
        "changed-configuration",
        "changed-shared-total",
        "changed-sharers",
    ];

    #[test]
    fn the_same_guest_twice_is_the_same_everywhere() {
        let (screen, plain, strict) = since(&guest(), &guest(), true);
        assert_eq!((plain, strict), (EXIT_OK, EXIT_OK));
        let facts = &screen.lines[1..];
        let ids: Vec<_> = facts.iter().map(|f| f.id).collect();
        assert_eq!(ids, PARTS);
        for fact in facts {
            assert_eq!((fact.status, &fact.reason[..]), (Status::Known, "same"));
            assert!(fact.values.is_empty());
        }
        let page = text(&screen);
        assert!(page.contains(&screen.since.unwrap()));
    }

    #[test]
    fn changes_are_values_for_a_program() {
        let mut new = guest();
        // Five pages lost the mark, and one module came.
        let marked = |(key, n): &mut (String, u64)| {
            if key == "direct-enc-marked-slots" {
                *n -= 5;
            }
        };
        new.exposure.samples[0].counts.iter_mut().for_each(marked);
        let facts = new.exposure.guest_facts.as_mut().unwrap();
        facts.modules.insert(1, "nvme_tcp".into());
        let (screen, plain, strict) = since(&guest(), &new, true);
        assert_eq!((plain, strict), (EXIT_OK, EXIT_OK));
        let line = json(&screen);
        for want in [
            r#"{"id":"changed-configuration","status":"known","reason":"changed","values":{}},{"id":"change","status":"known","reason":"module-new","values":{"part":"configuration","name":"nvme_tcp"}}"#,
            r#"{"id":"changed-shared-total","status":"known","reason":"changed","values":{}},{"id":"change","status":"known","reason":"shared-total","values":{"part":"shared-total","from-bytes":"335872","to-bytes":"356352"}},{"id":"change","status":"known","reason":"shared-in-place","values":{"part":"shared-total","place":"other","from-bytes":"20480","to-bytes":"40960"}}"#,
        ] {
            assert!(line.contains(want), "{line}");
        }
        // A gap beside a change is unknown, so it counts for --strict.
        new.exposure.guest_facts.as_mut().unwrap().options.clear();
        let (screen, plain, strict) = since(&guest(), &new, true);
        assert_eq!((plain, strict), (EXIT_OK, EXIT_INCOMPLETE));
        let want = r#"{"id":"change","status":"unknown","reason":"kernel-options-not-read","values":{"why":"the kernel options are missing from one or both recordings","part":"configuration","not-compared":"kernel options"}}"#;
        assert!(json(&screen).contains(want), "{}", json(&screen));
    }

    #[test]
    fn an_earlier_recording_without_the_facts_is_unknown() {
        let mut old = guest();
        old.exposure.guest_facts = None;
        let (screen, plain, strict) = since(&old, &guest(), true);
        assert_eq!((plain, strict), (EXIT_OK, EXIT_INCOMPLETE));
        let want = r#"{"id":"changed-platform","status":"unknown","reason":"cpu-family-not-recorded","values":{"why":"the CPU family is missing from one or both recordings"}}"#;
        assert!(json(&screen).contains(want), "{}", json(&screen));
    }

    #[test]
    fn the_note_about_sharers_is_in_both_forms() {
        let note = "not seen does not mean that it ended";
        let (screen, ..) = since(&guest(), &guest(), true);
        assert!(!json(&screen).contains(note) && !text(&screen).contains(note));
        let mut new = guest();
        let sharing = new.exposure.sharing.as_mut().unwrap();
        sharing.ranges[1].sharer.as_mut().unwrap().function = "other".into();
        let (screen, ..) = since(&guest(), &new, true);
        let words: Vec<_> = text(&screen)
            .split_whitespace()
            .map(str::to_string)
            .collect();
        assert!(words.join(" ").contains(note));
        let line = json(&screen);
        let limits = &line[line.find("\"limits\":[").expect("limits")..];
        assert!(limits.contains(note), "{line}");
    }

    #[test]
    fn a_reason_is_words_in_the_text_and_a_code_in_the_json() {
        let mut new = guest();
        let sharing = new.exposure.sharing.as_mut().unwrap();
        (sharing.complete, sharing.reason) = (false, "records-lost".into());
        new.exposure.guest_facts.as_mut().unwrap().modules.clear();
        let (screen, ..) = since(&guest(), &new, true);
        let block = screen.since.clone().unwrap();
        assert!(block.contains("  sharers        unknown  some calls were lost\n"));
        assert!(!block.contains("records-lost"), "{block}");
        let want = r#"{"id":"changed-sharers","status":"unknown","reason":"records-lost","values":{"why":"some calls were lost"}}"#;
        assert!(json(&screen).contains(want), "{}", json(&screen));
        assert!(!block.contains("modules-not-read"), "{block}");
    }

    #[test]
    fn what_cannot_be_compared_keeps_the_screen() {
        let mut other = guest();
        other.exposure.guest_facts.as_mut().unwrap().ram_class_gib = 8;
        let (screen, plain, strict) = since(&guest(), &other, true);
        assert_eq!((plain, strict), (EXIT_INVALID, EXIT_INVALID));
        assert_eq!(screen.lines.len(), 2);
        let words = "the guests have different RAM sizes, 4 GiB and 8 GiB";
        let block = format!("\nCHANGED SINCE LAST\n  not compared: {words}\n\n");
        assert!(text(&screen).contains(&block), "{}", text(&screen));
        // A recording that did not finish keeps its own exit code.
        let (screen, plain, strict) = since(&guest(), &other, false);
        assert_eq!((plain, strict), (EXIT_OK, EXIT_INCOMPLETE));
        assert_eq!(screen.lines[1].reason, "recording-not-finished");
    }
}
