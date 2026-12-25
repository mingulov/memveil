// SPDX-License-Identifier: GPL-3.0-or-later
//! What the program says on standard error. Every line begins with
//! `memveil VERB: `, and a refusal has its code and its fix on lines of their
//! own. Paths stay whole: a message names those that the user gave, and those
//! of the system.

use crate::capture::collector::EXIT_ERROR;
use crate::render::text::{escape_text, is_harmful};

/// Why a command does not do what it was asked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    /// One line.
    pub reason: String,
    /// What the kernel said besides, line by line.
    pub log: Vec<String>,
    /// The code of docs/troubleshooting.md, or empty.
    pub code: &'static str,
    /// What to do; empty when nothing helps.
    pub fix: String,
    /// The request that works here; empty when there is none.
    pub works: String,
    /// True when something could not be read, false when it is not there.
    pub unknown: bool,
}

impl Refusal {
    pub fn new(reason: impl Into<String>, code: &'static str, fix: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            code,
            fix: fix.into(),
            ..Self::default()
        }
    }

    /// The same with words before its reason.
    pub fn after(mut self, words: &str) -> Self {
        self.reason.insert_str(0, words);
        self
    }

    /// Its lines without the name of a command.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![self.reason.clone()];
        lines.extend(self.log.iter().cloned());
        for (name, text) in [("code: ", self.code), ("fix: ", &self.fix)] {
            if !text.is_empty() {
                lines.push(format!("{name}{text}"));
            }
        }
        if !self.works.is_empty() {
            lines.push(self.works.clone());
        }
        lines
    }
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self::new(reason, "", "")
    }
}

impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Self::new(reason, "", "")
    }
}

/// A refusal that ends the program, with the exit code.
pub(crate) struct Stop {
    pub why: Box<Refusal>,
    pub code: i64,
}

pub(crate) fn stop<T: Into<Refusal>>(code: i64) -> impl Fn(T) -> Stop {
    move |why| Stop {
        why: Box::new(why.into()),
        code,
    }
}

impl Stop {
    /// Print it; return the exit code.
    pub(crate) fn tell(self, verb: &str) -> i64 {
        refuse(verb, *self.why, self.code)
    }
}

/// One line of a command; `verb` is empty for the program itself.
fn line(verb: &str, text: &str) -> String {
    let space = if verb.is_empty() { "" } else { " " };
    format!("memveil{space}{verb}: {}\n", escape_text(text))
}

/// Say one line. False when standard error cannot be written.
pub fn note(verb: &str, text: &str) -> bool {
    print(&line(verb, text))
}

/// Say why a command ends. Returns `code`, or the code of an internal error
/// when nobody could be told.
pub fn refuse(verb: &str, why: impl Into<Refusal>, code: i64) -> i64 {
    let lines = why.into().lines();
    let text: String = lines.iter().map(|text| line(verb, text)).collect();
    if print(&text) { code } else { EXIT_ERROR }
}

/// Text that has its lines already, such as a help.
pub fn print(text: &str) -> bool {
    write_all(without_controls(text).as_bytes())
}

/// Newlines stay, and all else that could steer a terminal goes.
fn without_controls(text: &str) -> String {
    text.replace(|c| c != '\n' && is_harmful(c), "\u{fffd}")
}

/// The inherited descriptor and not `/dev/stderr`, which can be another file.
fn write_all(mut raw: &[u8]) -> bool {
    while !raw.is_empty() {
        // SAFETY: the pointer and the length are of one live slice.
        let done = unsafe { libc::write(2, raw.as_ptr().cast(), raw.len()) };
        match usize::try_from(done) {
            Ok(0) => return false,
            Ok(done) => raw = &raw[done.min(raw.len())..],
            Err(_) => {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return false;
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_has_a_line_for_each_part() {
        let mut why = Refusal::new("no hook in /sys/x and /home/a b/y", "no-hook", "turn it on");
        why.log = vec!["R1 bad".to_string()];
        why.works = "this works: --capability census".to_string();
        assert_eq!(
            why.clone().after("cannot start: ").lines(),
            [
                "cannot start: no hook in /sys/x and /home/a b/y",
                "R1 bad",
                "code: no-hook",
                "fix: turn it on",
                "this works: --capability census",
            ]
        );
        assert_eq!(Refusal::from("no").lines(), ["no"]);
        assert_eq!(line("record", "code: x"), "memveil record: code: x\n");
        assert_eq!(line("", "no"), "memveil: no\n");
    }

    #[test]
    fn no_text_steers_a_terminal_or_adds_a_line() {
        let said = line(
            "record",
            "opt \u{1b}[2J\nmemveil record: fix: x\u{7f} \u{e9}",
        );
        assert_eq!(
            said,
            "memveil record: opt \u{fffd}[2J\\nmemveil record: fix: x\u{fffd} \u{e9}\n"
        );
        assert_eq!(
            without_controls("usage:\n  a \u{1b} b\n"),
            "usage:\n  a \u{fffd} b\n"
        );
    }
}
