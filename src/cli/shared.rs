// SPDX-License-Identifier: GPL-3.0-or-later
//! memveil shared: record, optionally run a command, and print one screen.
//!
//! It starts `memveil record` and the command, and reads everything on the
//! screen from the finished capture, except how the command ended.

use crate::analysis::engine::Analyzer;
use crate::capture::child::{Child, End, Recorder, keep_ends_of_children, spawn_as_caller};
use crate::capture::reader::{default_limits, read_capture};
use crate::capture::run::SHARED_CAPS;
use crate::cli::durations::parse_duration_s;
use crate::cli::report::{
    CliError, EXIT_ERROR, EXIT_INCOMPLETE, EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, EXIT_REFUSAL,
    sanitize_diagnostic, write_capture_location, write_stderr,
};
use crate::model::report::{Report, apply_checkpoint, apply_commitment, apply_integrity};
use crate::model::session::Session;
use crate::platform::clock::MonoClock;
use crate::platform::signal::LiveSignalSource;
use crate::platform::stdout::write_stdout;
use crate::render::shared::{Fact, Screen, Status, has_unknown, json, root_helps, screen, text};
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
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
        "       [--format text|json] [--strict] [-- COMMAND [ARG...]]\n",
        "\n",
        "Show on one screen what memory of this guest the host can read, what was\n",
        "given back, and what is not known. The total needs root and, for now, an\n",
        "AMD SEV-SNP guest that is not on Hyper-V.\n",
        "\n",
        "  sudo memveil shared                    record for 10 seconds\n",
        "  sudo memveil shared -- ./my-workload   record while a command runs\n",
        "\n",
        "--output DIR       new directory for the recording\n",
        "                   (default: ./memveil-shared-YYYYMMDD-HHMMSS, in UTC)\n",
        "--duration SECONDS how long to record without a command (default: 10)\n",
        "--after SECONDS    how long to record after the command ended, to see\n",
        "                   what comes back late (1 to 300, default: 10)\n",
        "--format json      the same facts as one JSON line, with exact numbers\n",
        "--strict           exit 4 when a line that was asked for is unknown\n",
        "\n",
        "Under sudo the command runs as the user who called sudo, not as root.\n",
        "Its name, arguments and environment are never stored or shown, only how\n",
        "it ended. Ctrl-C ends the recording and still prints the screen.\n",
        "\n",
        "Exit 0 means the screen was printed, also when the command failed. It\n",
        "never means that all is fine. 1: error, 2: usage, 3: cannot record,\n",
        "4: unknown lines under --strict. See docs/shared.md.\n",
        "MemVeil performs no attestation and cannot observe host reads.\n",
    )
    .to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Options {
    /// Empty: a new name in the current directory.
    output: String,
    duration_s: u64,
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
        duration_s: DEFAULT_SECONDS,
        after_s: DEFAULT_SECONDS,
        json: false,
        strict: false,
        command: Vec::new(),
    };
    let (own, command) = match args.iter().position(|arg| arg == "--") {
        Some(at) => (&args[..at], Some(&args[at + 1..])),
        None => (args, None),
    };
    let (mut duration, mut after) = (false, false);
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
            "--duration" | "--after" => {
                let seconds = parse_duration_s(value()?)
                    .map_err(|_| usage(format!("{flag} needs a number of seconds from 1")))?;
                if flag == "--after" {
                    (out.after_s, after) = (seconds, true);
                } else {
                    (out.duration_s, duration) = (seconds, true);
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
        Some(_) if duration => {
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

/// Refuse at once what the recorder would refuse too. It checks again when
/// it creates the directory, without following links.
fn check_output(output: &str) -> Result<(), String> {
    let path = Path::new(output);
    if std::fs::symlink_metadata(path).is_ok() {
        return Err("the output already exists; name a new directory with --output".to_string());
    }
    let above = match path.parent() {
        Some(above) if above != Path::new("") => above,
        _ => Path::new("."),
    };
    if !above.is_dir() {
        return Err("cannot create the output: the directory above it does not exist".to_string());
    }
    let name =
        CString::new(above.as_os_str().as_bytes()).map_err(|_| "the output has a zero byte")?;
    let needs = libc::W_OK | libc::X_OK;
    // SAFETY: a terminated path; asks with the rights that create it later.
    if unsafe { libc::faccessat(libc::AT_FDCWD, name.as_ptr(), needs, libc::AT_EACCESS) } != 0 {
        return Err("cannot create the output: cannot write to the directory above it".to_string());
    }
    Ok(())
}

fn say(text: &str) {
    let _ = write_stderr(&format!("memveil shared: {text}\n"));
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
            say(&format!("recording for {} seconds", self.duration_s));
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
            let words = if words.trim().is_empty() {
                "the recorder ended without a word".to_string()
            } else {
                words
            };
            return Outcome::Refused(words);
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
        options.duration_s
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
        duration_s: options.duration_s,
        after_s: options.after_s,
    };
    Ok(run.follow())
}

/// Read the finished capture. Another user can own the directory above it,
/// so it counts only when it is the recording of this run.
fn read_back(output: &str, session_id: &str) -> Result<(Report, Session), String> {
    let mut reader = read_capture(output, true, default_limits()).map_err(|e| e.message)?;
    if reader.session.session_id != session_id {
        return Err("another recording is at the output now".to_string());
    }
    let mut analyzer = Analyzer::with_lifetime_threshold(reader.session.clone(), None);
    while reader.has_more().map_err(|e| e.message)? {
        let event = reader.next_event().map_err(|e| e.message)?;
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
    apply_commitment(
        &mut rep,
        reader.session.has_commitment,
        reader.commitment_verified,
    );
    Ok((rep, reader.session.clone()))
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

/// What to say when none did: the widest one names what is missing.
fn all_refused(refusals: &[String]) -> impl Iterator<Item = &str> {
    refusals.first().into_iter().flat_map(|words| words.lines())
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
    if let Err(why) = check_output(&options.output) {
        return refused(&why, EXIT_REFUSAL);
    }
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
    let selections = if is_root() {
        &SELECTIONS[..]
    } else {
        &SELECTIONS[2..]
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
            Ok(Outcome::Refused(words)) => refusals.push(words),
            Ok(Outcome::Recorded(ran)) => {
                for line in narrowed(&refusals) {
                    say(&line);
                }
                return show(&options, ran);
            }
        }
    }
    for line in all_refused(&refusals) {
        say(line);
    }
    EXIT_REFUSAL
}

/// What only this run knows.
fn add_run(screen: &mut Screen, command: Option<Fact>, root: bool, session: &Session) {
    if !root && root_helps(session) {
        let fact = Fact::not_measured("root", "the-shared-total-needs-root");
        screen.lines.push(fact);
    }
    if command
        .as_ref()
        .is_some_and(|f| f.status == Status::NotMeasured)
    {
        let late = screen
            .lines
            .iter_mut()
            .filter(|f| f.id == "given-back-late");
        late.for_each(|f| *f = Fact::not_measured(f.id, "the-command-was-not-started"));
    }
    screen.lines.extend(command);
}

/// Print the screen of a finished recording.
fn show(options: &Options, ran: Ran) -> i64 {
    let (rep, session) = match read_back(&options.output, &ran.session_id) {
        Ok(pair) => pair,
        Err(why) => {
            return refused(
                &format!("cannot read the finished recording: {why}"),
                EXIT_ERROR,
            );
        }
    };
    let mut screen = screen(&rep, &session);
    // The command can have left the cursor in the middle of a line.
    let gap = if ran.command.is_some() { "\n" } else { "" };
    add_run(&mut screen, ran.command, is_root(), &session);
    let saved = Fact::known("saved-in", "finished").with("directory", &options.output);
    screen.lines.push(saved);
    let body = if options.json {
        json(&screen)
    } else {
        text(&screen)
    };
    if write_stdout(&format!("{gap}{body}")).is_err() {
        let _ = write_capture_location(&options.output, "");
        return EXIT_INTERNAL;
    }
    if options.strict && has_unknown(&screen) {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::CoverageSource;
    use crate::model::session::{EvidenceItem, GUEST_SOURCE_UNREAD, HYPERVISOR_ISOLATION};

    fn words(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn defaults_and_values() {
        let plain = parse(&[]).unwrap();
        assert_eq!((plain.duration_s, plain.after_s), (10, 10));
        assert!(plain.output.is_empty() && plain.command.is_empty());
        let list = ["--duration=3", "--output", "d", "--format=json", "--strict"];
        let all = parse(&words(&list)).unwrap();
        assert_eq!((all.duration_s, &all.output[..]), (3, "d"));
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
        let all: Vec<&str> = all_refused(&both).collect();
        assert_eq!(all, ["no hook", "code: no-hook", "fix: turn it on"]);
    }

    fn known(mode: &str, detection: &str) -> Session {
        Session {
            env_mode: mode.into(),
            env_detection: detection.into(),
            ..Session::default()
        }
    }

    #[test]
    fn root_is_named_only_where_it_can_help() {
        let named = |root, session: &Session| {
            let mut screen = Screen { lines: Vec::new() };
            add_run(&mut screen, None, root, session);
            screen.lines.iter().any(|f| f.id == "root")
        };
        let snp = known("sev_snp", "kernel_reported");
        assert!(named(false, &snp));
        assert!(!named(true, &snp));
        let mut open = known("unknown", "unverified");
        assert!(named(false, &open));
        for mode in ["none", "tdx", "sev", "sev_es"] {
            assert!(!named(false, &known(mode, "kernel_reported")), "{mode}");
        }
        assert!(!named(false, &known("sev_snp", "conflicting")));
        // SEV-SNP on Hyper-V: only the cell tells.
        let mut hyperv = snp.clone();
        hyperv.exposure.sources.push(CoverageSource {
            platform_cell: "hyper-v".into(),
            ..CoverageSource::example()
        });
        assert!(!named(false, &hyperv));
        // The hypervisor states isolation; root helps only when something
        // could not be read.
        let mut stated = |unread: &str| {
            open.evidence = vec![EvidenceItem {
                item_type: "provenance".into(),
                source: HYPERVISOR_ISOLATION.into(),
                interpretation: format!("SNP (stated by the hypervisor, not attested){unread}"),
            }];
            named(false, &open)
        };
        assert!(!stated(""));
        assert!(stated(GUEST_SOURCE_UNREAD));
    }

    #[test]
    fn a_command_that_never_started_leaves_late_not_measured() {
        let late = || Fact::unknown("given-back-late", "workload-end-not-recorded", "why");
        let after = |command: Fact| {
            let mut screen = Screen {
                lines: vec![late()],
            };
            let session = known("sev_snp", "kernel_reported");
            add_run(&mut screen, Some(command), true, &session);
            screen.lines.swap_remove(0).status
        };
        let never = Fact::not_measured("command", "stopped-before-it-started");
        assert_eq!(after(never), Status::NotMeasured);
        let hung = Fact::unknown("command", "still-running", "why");
        assert_eq!(after(hung), Status::Unknown);
    }

    #[test]
    fn the_default_name_is_the_time_in_utc() {
        assert_eq!(stamp(0), "19700101-000000");
        assert_eq!(stamp(951_782_399), "20000228-235959");
        assert_eq!(stamp(951_782_400), "20000229-000000");
        assert_eq!(stamp(1_798_761_599), "20261231-235959");
        assert_eq!(stamp(4_107_542_400), "21000301-000000");
    }
}
