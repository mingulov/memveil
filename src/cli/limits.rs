// SPDX-License-Identifier: GPL-3.0-or-later
//! The limits of `memveil shared`: what holds, what is passed, and what nobody
//! can tell. They judge the recording, not the lines of the screen.

use super::options::{Found, Misuse, misuse, not_text};
use super::report::{CliError, EXIT_INCOMPLETE, EXIT_OK, EXIT_OVER};
use super::sizes::parse_size;
use crate::analysis::bounds::{self, BUILT_IN, Bounds, FUNCTION, Others};
use crate::analysis::changes::{differ, since_start};
use crate::analysis::complete::{Shortfall, lines};
use crate::analysis::shared_total::{Stray, shared_total, stray, total_of};
use crate::analysis::sharing;
use crate::model::folder::{self, FolderDisk, MAX_FOLDERS};
use crate::model::report::Report;
use crate::model::session::Session;
use crate::model::sharing::{Sharing, UNKNOWN, plain_function, plain_module};
use crate::render::shared::{
    BY_DRIVER, Check, PAGE_BYTES, Screen, Status, Verdict, has_unknown, signal_text, words,
};
use crate::render::words::{kind_code, kind_text, no_kinds_text, no_split_text, size_text};

const GROWN: &str = "--fail-if-grown";
const KEPT: &str = "--fail-if-kept";
const STRAY: &str = "--fail-if-stray";
const OVER: &str = "--fail-if-over";
pub(super) const PLAIN: &str = "--fail-if-plain";
const STRICT: &str = "--strict";
const COMMAND: &str = "command";

const POOL_GREW: &str = "a pool of the kernel grew and does not count";
const IMAGE_UNREAD: &str = "the size of the kernel image could not be read";

/// One limit of the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Limit {
    /// The value as it was typed.
    typed: String,
    bytes: u64,
    /// The driver that it is about, as the kernel writes it, or `fn=` and a
    /// function. For a folder its number, and none for all of the recording.
    name: Option<String>,
}

/// Before the number of a folder: its path is never shown.
const FOLDER: &str = "folder-";

/// The limits with their options, in the order of the command line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Limits(Vec<(&'static str, Limit)>);

impl Limits {
    pub(super) fn read(found: &Found<'_>) -> Result<Self, Misuse> {
        let mut out: Vec<(&'static str, Limit)> = Vec::new();
        let mut folders = 0;
        for (option, typed) in found.each(&[GROWN, KEPT, STRAY, OVER, PLAIN]) {
            if option == PLAIN {
                folders += 1;
                // Beside --from there is no folder: the recording has the answers.
                let name = (!typed.is_empty()).then(|| format!("{FOLDER}{folders}"));
                if name.is_none() && folders > 1 {
                    return Err(misuse(format!(
                        "{PLAIN} can be given only once with --from"
                    )));
                }
                out.push((option, Limit::folder(name)));
                continue;
            }
            let typed = typed.to_str().ok_or_else(|| not_text(option))?;
            let limit = Limit::read(option, typed)?;
            // Two sizes for one question: one of them says nothing.
            let same = |(other, had): &&(&str, Limit)| *other == option && had.name == limit.name;
            if let Some((_, had)) = out.iter().find(same) {
                return Err(misuse(format!(
                    "{option} {typed}: the same limit is there already, as {}",
                    had.typed
                )));
            }
            out.push((option, limit));
        }
        if folders > MAX_FOLDERS {
            let message = format!("{PLAIN} can be given {MAX_FOLDERS} times at most");
            return Err(CliError { message }.into());
        }
        Ok(Self(out))
    }
}

impl Limit {
    fn folder(name: Option<String>) -> Self {
        Self {
            typed: String::new(),
            bytes: 0,
            name,
        }
    }

    fn read(option: &str, typed: &str) -> Result<Self, Misuse> {
        let (size, name) = match typed.split_once(':') {
            Some((size, name)) => (size, Some(name)),
            None => (typed, None),
        };
        // These are about all of the guest.
        if name.is_some() && [STRAY, OVER].contains(&option) {
            return Err(misuse(format!("{option} takes SIZE, like 64M")));
        }
        let name = match name.map(|name| (name, name.strip_prefix(FUNCTION))) {
            None => None,
            Some((_, Some(function))) => Some(function_name(option, function)?),
            // The kernel names its modules with underscores.
            Some((module, None)) => Some(module.replace('-', "_")),
        };
        let module = name.as_deref().filter(|name| !name.starts_with(FUNCTION));
        if module.is_some_and(|name| !plain_module(name)) {
            return Err(misuse(format!(
                "{option} takes SIZE or SIZE:MODULE, like 0:hv_netvsc or 0:vmlinux"
            )));
        }
        let bytes = parse_size(size).map_err(|e| CliError {
            message: format!("{option}: {}", e.message),
        })?;
        Ok(Self {
            typed: typed.to_string(),
            bytes,
            name,
        })
    }

    fn check(&self, option: &'static str, answer: Answer) -> Check {
        Check {
            option,
            typed: self.typed.clone(),
            name: self.name.clone(),
            allowed: Some(self.bytes),
            found: answer.found,
            possible: answer.possible,
            verdict: answer.verdict,
            why: answer.why,
            text: answer.text,
        }
    }

    /// Certain numbers decide; between them nobody can tell.
    fn weigh(&self, bounds: &Bounds, of: What, notes: &[String]) -> Answer {
        let bytes = |pages: i128| pages * i128::from(PAGE_BYTES);
        let (sure, possible) = (bytes(bounds.sure), bytes(bounds.possible));
        let limit = i128::from(self.bytes);
        let whole = sure == possible && !bounds.open_ended();
        let why = (!notes.is_empty()).then(|| notes.join("; "));
        let (verdict, why, text) = if sure > limit {
            let text = of.words(sure, if whole { "" } else { "at least " });
            (Verdict::Over, why, text)
        } else if possible <= limit && !bounds.open_ended() {
            let mut text = match possible {
                0 => of.words(0, ""),
                1.. => of.words(possible, if whole { "" } else { "at most " }),
                _ => of.words(possible, if whole { "" } else { "at least " }),
            };
            if let Some(why) = &why {
                text += &format!(" ({why})");
            }
            (Verdict::Ok, why, text)
        } else {
            let mut doubts = vec![self.doubts(bounds)];
            doubts.extend_from_slice(notes);
            // A note alone can be the doubt.
            doubts.retain(|doubt| !doubt.is_empty());
            let doubts = doubts.join("; ");
            (Verdict::NotJudged, Some(doubts.clone()), doubts)
        };
        Answer {
            found: Some(sure),
            possible: (!bounds.open_ended()).then_some(possible),
            verdict,
            why,
            text,
        }
    }

    /// Why the certain number and the possible one differ.
    fn doubts(&self, bounds: &Bounds) -> String {
        let size = |pages: u64| size_text(u128::from(pages) * u128::from(PAGE_BYTES));
        let name = self.name.as_deref().unwrap_or_default();
        let (name, of_function) = match name.strip_prefix(FUNCTION) {
            Some(function) => (function, true),
            None => (name, false),
        };
        let others = |done: &str, of: &Others| {
            let by = match of.function.as_str() {
                UNKNOWN => "a caller that is not known".to_string(),
                function if of_function && function == name => {
                    "a function of the same name".to_string()
                }
                function if of_function => format!("another function ({function})"),
                function => format!("code without a module name ({function})"),
            };
            format!(
                "{} was {done} by {by}: it can belong to {name}",
                size(of.pages)
            )
        };
        let mut out = Vec::new();
        out.extend(
            bounds
                .shared_by_others
                .as_ref()
                .map(|of| others("shared", of)),
        );
        let back = bounds.returned_by_others.as_ref();
        out.extend(back.map(|of| others("given back", of)));
        if bounds.failed > 0 {
            out.push(format!("the return of {} failed", size(bounds.failed)));
        }
        if bounds.failed_old > 0 {
            let old = size(bounds.failed_old);
            out.push(format!(
                "the return of {old} that was shared before the recording failed"
            ));
        }
        if bounds.missed > 0 {
            let missed = size(bounds.missed);
            out.push(format!(
                "{missed} was shared or given back when a reading of the page tables can have missed it"
            ));
        }
        if bounds.no_image {
            out.push(format!("{IMAGE_UNREAD}, so it is not in the total"));
        }
        if bounds.unread > 0 {
            let unread = size(bounds.unread);
            out.push(format!("nobody looked at what {unread} more is used for"));
        }
        out.join("; ")
    }
}

/// The name as a recording has it: without the suffix of the compiler.
fn function_name(option: &str, typed: &str) -> Result<String, Misuse> {
    let name = typed.split('.').next().unwrap_or_default();
    if !plain_function(typed) || name == UNKNOWN {
        return Err(misuse(format!(
            "{option} takes the name of a kernel function after {FUNCTION}, like 0:fn=vring_alloc_queue"
        )));
    }
    Ok(format!("{FUNCTION}{name}"))
}

/// What is said about one limit.
struct Answer {
    /// What is certain and what is possible, in bytes.
    found: Option<i128>,
    possible: Option<i128>,
    verdict: Verdict,
    why: Option<String>,
    text: String,
}

fn not_judged(why: impl Into<String>) -> Answer {
    let text = why.into();
    Answer {
        found: None,
        possible: None,
        verdict: Verdict::NotJudged,
        why: Some(text.clone()),
        text,
    }
}

/// What a limit counts.
#[derive(Clone, Copy)]
enum What<'a> {
    Grown,
    Kept,
    /// With the kinds in words.
    Stray(&'a str),
    Total,
}

impl What<'_> {
    fn words(self, bytes: i128, how: &str) -> String {
        let size = exact(bytes.unsigned_abs());
        match (self, bytes) {
            (Self::Grown, 0) => "nothing more is shared".to_string(),
            (Self::Grown, 1..) => format!("{how}{size} more is shared"),
            (Self::Grown, _) => format!("{how}{size} less is shared"),
            (Self::Kept, 0) => {
                "nothing that was shared while recording is still shared".to_string()
            }
            (Self::Kept, _) => {
                format!("{how}{size} that was shared while recording is still shared")
            }
            (Self::Stray(_), 0) => {
                "nothing that is free or in use by programs is shared".to_string()
            }
            (Self::Stray(kinds), _) => {
                let kinds = if kinds.is_empty() {
                    String::new()
                } else {
                    format!(": {kinds}")
                };
                format!("{how}{size} is shared and free or in use by programs{kinds}")
            }
            (Self::Total, _) => format!("{how}{size} is shared"),
        }
    }
}

/// Two sizes can look equal when they are rounded.
fn exact(bytes: u128) -> String {
    format!("{} ({bytes} bytes)", size_text(bytes))
}

/// The recording of `--since`, and why the two cannot be compared.
#[derive(Clone, Copy)]
pub(super) struct Earlier<'a> {
    pub session: &'a Session,
    pub refusal: Option<&'a str>,
}

/// The finished recording and its calls, withheld as on the screen.
struct Recording<'a> {
    rep: &'a Report,
    session: &'a Session,
    calls: Result<&'a Sharing, &'static str>,
}

impl Recording<'_> {
    /// A limit on the calls: of one driver, or of everybody.
    fn of_calls(&self, limit: &Limit, what: What) -> Answer {
        let name = limit.name.as_deref();
        let bounds = self.calls.and_then(|calls| {
            let bounds = match (what, name) {
                (What::Grown, Some(name)) => {
                    bounds::grown(calls, name, sharing::readings(self.session))
                }
                _ => bounds::kept(calls, name),
            };
            Ok((calls, bounds?))
        });
        let (calls, bounds) = match bounds {
            Ok(found) => found,
            Err(why) => return not_judged(words(why, self.session)),
        };
        if let Some(name) = name.filter(|name| !bounds::was_active(calls, name)) {
            return not_judged(did_nothing(calls, name, bounds.pool_grew));
        }
        // A driver can only give back; a function that does was named by mistake.
        let function = name.and_then(|name| name.strip_prefix(FUNCTION));
        if let (What::Kept, Some(function)) = (what, function)
            && !name.is_some_and(|name| bounds::has_shared(calls, name))
        {
            return not_judged(format!(
                "{function} shared nothing while recording, it only gave memory back: name the \
                 function that shares"
            ));
        }
        let mut notes = Vec::new();
        if calls.crosscheck == "unknown" {
            notes.push("the page tables were not compared".to_string());
        } else if bounds.untested > 0 {
            let old = size_text(u128::from(bounds.untested) * u128::from(PAGE_BYTES));
            notes.push(format!(
                "{old} came back outside the two readings of the page tables, so nothing shows that it was shared"
            ));
        }
        if bounds.pool_grew && name.is_none_or(|name| name == BUILT_IN) {
            notes.push(POOL_GREW.to_string());
        }
        limit.weigh(&bounds, what, &notes)
    }

    /// The total at the end against an earlier one: that of `--since`, or that
    /// at the start of this recording.
    fn of_total(&self, limit: &Limit, earlier: Option<Earlier>) -> Answer {
        let more = match earlier {
            Some(Earlier {
                refusal: Some(_), ..
            }) => return not_judged("the two recordings cannot be compared"),
            Some(old) => self.more_than(old.session),
            None => self.more_than_at_start(),
        };
        match more {
            Ok((pages, image)) => {
                let first = match earlier {
                    Some(_) => None,
                    None => sharing::first_reading(self.session),
                };
                let (bounds, mut notes) = self.whole(pages, first);
                if !image {
                    notes.push("without the kernel image".to_string());
                }
                limit.weigh(&bounds, What::Grown, &notes)
            }
            Err(why) => {
                let settled = self
                    .calls
                    .is_ok_and(|calls| bounds::kept(calls, None).is_ok());
                let hint = if settled {
                    "; a limit for one driver works here: --fail-if-grown 0:MODULE"
                } else {
                    ""
                };
                not_judged(why + hint)
            }
        }
    }

    /// Shared memory that is free or in use by something that does not share.
    fn stray(&self, limit: &Limit) -> Answer {
        let total = match shared_total(self.rep, self.session) {
            Ok(total) => total,
            Err(why) => return not_judged(words(why, self.session)),
        };
        let Stray { kinds, unread } = match total.split.as_ref().map(stray) {
            Err(why) => return not_judged(no_split_text(why)),
            Ok(Err(why)) => return not_judged(no_kinds_text(why)),
            Ok(Ok(found)) => found,
        };
        let sure: u64 = kinds.iter().map(|(_, pages)| pages).sum();
        let text = kinds.iter().map(|(kind, pages)| {
            let size = size_text(u128::from(*pages) * u128::from(PAGE_BYTES));
            format!("{} {size}", kind_text(kind_code(kind))[0])
        });
        let text: Vec<String> = text.collect();
        let bounds = Bounds {
            sure: sure.into(),
            possible: i128::from(sure) + i128::from(unread),
            unread,
            ..Bounds::default()
        };
        let mut text = text;
        if unread > 0 && !text.is_empty() {
            let size = size_text(u128::from(unread) * u128::from(PAGE_BYTES));
            text.push(format!("not looked at {size}"));
        }
        limit.weigh(&bounds, What::Stray(&text.join(", ")), &[])
    }

    /// The disks below the folders of the recording, or below one of them.
    fn plain(&self, limit: &Limit) -> Vec<Check> {
        let found = folder::stored(&self.session.exposure.samples);
        let named = found.iter().zip(1..);
        let named = named.map(|(ends, number)| (format!("{FOLDER}{number}"), ends));
        let mut out: Vec<Check> = named
            .filter(|(name, _)| limit.name.as_ref().is_none_or(|one| one == name))
            .map(|(name, ends)| {
                let (verdict, text) = below(ends);
                folder_check(Some(name), verdict, text)
            })
            .collect();
        if out.is_empty() {
            let why = match limit.name {
                Some(_) => "the recording has no answer for this folder".to_string(),
                None => format!("{PLAIN} was not given when this was recorded"),
            };
            out.push(folder_check(limit.name.clone(), Verdict::NotJudged, why));
        }
        out
    }

    fn total(&self, limit: &Limit) -> Answer {
        match shared_total(self.rep, self.session) {
            Ok(total) => {
                let (mut bounds, notes) = self.whole(total.shared_pages.into(), None);
                bounds.no_image = !total.has_image();
                limit.weigh(&bounds, What::Total, &notes)
            }
            Err(why) => not_judged(words(why, self.session)),
        }
    }

    /// What the page tables say, with the calls that they can have missed.
    fn whole(&self, pages: i128, first: Option<(u64, u64)>) -> (Bounds, Vec<String>) {
        let last = sharing::last_reading(self.session);
        let (bounds, open) = match self.calls {
            Ok(calls) => (
                bounds::whole(pages, calls, first, last),
                sharing::settled(calls).err(),
            ),
            Err(why) => (Bounds::exact(pages), Some(why)),
        };
        let notes = open.map(|why| words(why, self.session));
        (bounds, notes.into_iter().collect())
    }

    /// The change in pages, and whether the kernel image is in it.
    fn more_than_at_start(&self) -> Result<(i128, bool), String> {
        let end = shared_total(self.rep, self.session);
        let since = end.and_then(|end| Ok((since_start(self.session, &end)?, end)));
        let (since, end) = since.map_err(|why| words(why, self.session))?;
        let image = !since.without_image && end.has_image();
        Ok((since.change_pages, image))
    }

    fn more_than(&self, old: &Session) -> Result<(i128, bool), String> {
        let end = shared_total(self.rep, self.session).map_err(|why| words(why, self.session))?;
        let start = total_of(old).map_err(|why| words(why, old))?;
        match differ(&start, &end) {
            Some(why) => Err(words(why, self.session)),
            None => {
                let more = i128::from(end.shared_pages) - i128::from(start.shared_pages);
                Ok((more, end.has_image()))
            }
        }
    }
}

fn folder_check(name: Option<String>, verdict: Verdict, text: String) -> Check {
    Check {
        option: PLAIN,
        typed: String::new(),
        name,
        allowed: None,
        found: None,
        possible: None,
        verdict,
        why: (verdict != Verdict::Ok).then(|| text.clone()),
        text,
    }
}

/// The answer for one folder: plain at one end is certain, whatever the other is.
fn below(ends: &[FolderDisk; 2]) -> (Verdict, String) {
    const ENDS: [&str; 2] = ["at the start", "at the end"];
    let when = |at: &[&str]| at.join(" and ");
    let of = |wanted: fn(&FolderDisk) -> bool| -> Vec<&str> {
        let both = ends.iter().zip(ENDS);
        both.filter(|(one, _)| wanted(one))
            .map(|(_, at)| at)
            .collect()
    };
    let plain = of(|one| *one == FolderDisk::Plain);
    if !plain.is_empty() {
        let text = format!(
            "the disk below it is not encrypted by dm-crypt {}",
            when(&plain)
        );
        return (Verdict::Over, text);
    }
    let unknown = of(|one| matches!(one, FolderDisk::Unknown(_)));
    let why = ends.iter().find_map(|one| match one {
        FolderDisk::Unknown(why) => Some(folder_words(why)),
        _ => None,
    });
    match why {
        None => (Verdict::Ok, "the disk below it is encrypted".to_string()),
        Some(why) => {
            let text = format!(
                "nobody can tell whether the disk below it is encrypted {}: {why}",
                when(&unknown)
            );
            (Verdict::NotJudged, text)
        }
    }
}

/// Why nobody can tell what is below a folder.
fn folder_words(why: &str) -> String {
    let words = match why {
        "served-by-the-host" => "the host serves it, as a shared folder",
        "served-by-the-network" => "it is on the network",
        "served-by-a-program" => "a program serves it (FUSE)",
        "in-memory" => "it is in memory, which can go to swap",
        "on-other-folders" => {
            "it lies on other folders (overlay): name the folder that holds its upper layer"
        }
        "on-no-disk" => "its file system is on no disk",
        "loop-file" | "unsupported-loop-backing" => {
            "its disk is a file: name the folder that holds this file"
        }
        "cipher-unread" => "the cipher could not be read, which needs root",
        "second-device" => "its file system has a log or data on a second device",
        "journal-unread" => "the list of journals in use could not be read",
        "disks-not-known" => "its file system can have more disks and does not name them",
        "folder-gone" => "it was not there any more",
        "folder-denied" | "folder-unread" => "it could not be opened",
        "mounts-unread" => "the list of mounts could not be read",
        "mount-not-listed" => "its mount is not in the list of mounts",
        "backing-unresolved" => "the disks of its file system are not known",
        "not-recorded" => "the recording did not get that far",
        other => return format!("the layers below it could not be followed ({other})"),
    };
    words.to_string()
}

/// A limit on nothing is most often a wrong name, so it is not green.
fn did_nothing(calls: &Sharing, name: &str, pool_grew: bool) -> String {
    if let Some(function) = name.strip_prefix(FUNCTION) {
        return format!(
            "{function} is not in this recording: it shared nothing, or the kernel renamed it or \
             built it into its caller. Only the function in the line called from is recorded"
        );
    }
    let built_in = name != BUILT_IN && bounds::was_active(calls, BUILT_IN);
    let hint = if built_in {
        ". Code that is built into the kernel did: its name here is vmlinux".to_string()
    } else if name == BUILT_IN && pool_grew {
        format!("; {POOL_GREW}")
    } else {
        String::new()
    };
    format!("{name} shared nothing and gave nothing back while recording{hint}")
}

/// Judge what the caller asked for, in the order of the command line.
pub(super) fn judge(
    limits: &Limits,
    strict: bool,
    screen: &Screen,
    (rep, session): (&Report, &Session),
    earlier: Option<Earlier>,
) -> Vec<Check> {
    let recording = Recording {
        rep,
        session,
        calls: sharing::section(rep, session),
    };
    let mut out = Vec::new();
    for (option, limit) in &limits.0 {
        if *option == PLAIN {
            out.extend(recording.plain(limit));
            continue;
        }
        let answer = match (*option, &limit.name) {
            (GROWN, None) => recording.of_total(limit, earlier),
            (GROWN, Some(_)) => recording.of_calls(limit, What::Grown),
            (KEPT, _) => recording.of_calls(limit, What::Kept),
            (STRAY, _) => recording.stray(limit),
            _ => recording.total(limit),
        };
        out.push(limit.check(option, answer));
    }
    let asked = strict || !out.is_empty();
    let reason = |option, name: Option<&str>, why: &str| Check {
        option,
        typed: String::new(),
        name: name.map(str::to_string),
        allowed: None,
        found: None,
        possible: None,
        verdict: Verdict::NotJudged,
        why: Some(why.to_string()),
        text: why.to_string(),
    };
    let refusal = earlier.and_then(|old| old.refusal);
    if let Some(why) = refusal {
        out.push(reason("--since", None, &format!("not compared: {why}")));
    }
    let ended = screen.lines.iter().find(|f| f.id == COMMAND);
    let failed = ended.and_then(|command| match command.get("exit-status") {
        Some("0") => None,
        Some(status) => Some(format!("the command ended with exit status {status}")),
        None if command.get("signal").is_some() => Some(format!(
            "the command ended by signal {}",
            signal_text(command)
        )),
        None => Some("nobody can say how the command ended".to_string()),
    });
    if strict && has_unknown(screen) {
        let unknown = screen.lines.iter().filter(|f| f.status == Status::Unknown);
        // What another entry says too.
        let told = |id| match id {
            BY_DRIVER => unknown.clone().any(|f| f.id == "still-shared"),
            COMMAND => true,
            "changed-since-last" => refusal.is_some(),
            _ => false,
        };
        for fact in unknown.clone().filter(|f| !told(f.id)) {
            let why = fact.get("why").unwrap_or(&fact.reason);
            let new = reason(STRICT, Some(&fact.id.replace('-', "_")), why);
            if !out.contains(&new) {
                out.push(new);
            }
        }
    }
    if let Some(why) = failed.filter(|_| asked) {
        out.push(reason(COMMAND, None, &why));
    }
    out
}

/// Every limit without an answer: nothing was recorded.
pub(super) fn unjudged(limits: &Limits, why: &str) -> Vec<Check> {
    let one = |(option, limit): &(&'static str, Limit)| match *option {
        PLAIN => folder_check(limit.name.clone(), Verdict::NotJudged, why.to_string()),
        option => limit.check(option, not_judged(why)),
    };
    limits.0.iter().map(one).collect()
}

/// What an entry is about, as it was typed.
pub(super) fn title(check: &Check) -> String {
    let name = check.name.as_deref().unwrap_or_default();
    let more = match check.option {
        PLAIN => name.replace(FOLDER, "folder "),
        STRICT => name.to_string(),
        _ => check.typed.clone(),
    };
    format!("{} {more}", check.option).trim_end().to_string()
}

/// One line for each answer. The reason for the exit code is the last one: a
/// log ends with it.
pub(super) fn report(checks: &[Check]) -> Vec<String> {
    let of = |verdict| {
        let mut all = Vec::new();
        for check in checks.iter().filter(|c| c.verdict == verdict) {
            let (title, text) = (title(check), &check.text);
            match check.option {
                STRICT => {}
                COMMAND => all.push(format!("not judged: {text}")),
                option if option != PLAIN && check.typed.is_empty() => {
                    all.push(format!("{title}: {text}"));
                }
                _ => all.push(format!("{title}: {}: {text}", verdict.words())),
            }
        }
        all
    };
    let unknown = checks.iter().filter(|c| c.option == STRICT);
    let unknown: Vec<Shortfall> = unknown
        .map(|check| Shortfall {
            source: check.name.clone().unwrap_or_default(),
            why: check.text.clone(),
        })
        .collect();
    let mut open = of(Verdict::NotJudged);
    // Before the end of the command, which comes last.
    let at = open.len() - usize::from(checks.iter().any(|c| c.option == COMMAND));
    open.splice(at..at, lines(&unknown));
    [of(Verdict::Ok), open, of(Verdict::Over)].concat()
}

/// A passed limit is certain, so it comes before what nobody can tell.
pub(super) fn exit_code(checks: &[Check]) -> i64 {
    let any = |verdict| checks.iter().any(|check| check.verdict == verdict);
    if any(Verdict::Over) {
        EXIT_OVER
    } else if any(Verdict::NotJudged) {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    }
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
