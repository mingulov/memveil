// SPDX-License-Identifier: GPL-3.0-or-later
//! The one parser of the options of all verbs, and the table that it reads.

use super::report::{CliError, EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, stdout_failed};
use crate::model::validate::parse_u64;
use crate::platform::stdout::write_stdout;
use crate::say;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::ops::RangeInclusive;
use std::os::unix::ffi::OsStrExt;

/// What follows an option; the word is its name in the help.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Takes {
    Nothing,
    Text(&'static str),
    /// Any bytes.
    Path(&'static str),
}

/// One option of a verb.
#[derive(Debug)]
pub(crate) struct Opt {
    pub name: &'static str,
    pub takes: Takes,
    /// Can be given more than once.
    pub many: bool,
    /// One line.
    pub help: &'static str,
}

const fn option(name: &'static str, takes: Takes, help: &'static str) -> Opt {
    Opt {
        name,
        takes,
        many: false,
        help,
    }
}

pub(crate) const fn flag(name: &'static str, help: &'static str) -> Opt {
    option(name, Takes::Nothing, help)
}

pub(crate) const fn text(name: &'static str, word: &'static str, help: &'static str) -> Opt {
    option(name, Takes::Text(word), help)
}

pub(crate) const fn path(name: &'static str, word: &'static str, help: &'static str) -> Opt {
    option(name, Takes::Path(word), help)
}

/// The words of a verb that are no option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Words {
    None,
    /// At most one directory; the verb says when it is missing.
    Dir,
    /// A command after `--`, which no message shows.
    Command,
}

/// One verb: its options and its help.
#[derive(Debug)]
pub(crate) struct Verb {
    pub name: &'static str,
    /// The help before the options; its first paragraph is the synopsis.
    pub before: &'static str,
    pub options: &'static [Opt],
    /// The help after the options.
    pub after: &'static str,
    pub words: Words,
}

impl Verb {
    /// The help text.
    pub(crate) fn help(&self) -> String {
        let left = |opt: &Opt| match opt.takes {
            Takes::Nothing => opt.name.to_string(),
            Takes::Text(word) | Takes::Path(word) => format!("{} {word}", opt.name),
        };
        let width = self.options.iter().map(|opt| left(opt).len()).max();
        let width = width.unwrap_or(0);
        let mut out = format!("{}\n", self.before);
        for opt in self.options {
            writeln!(out, "  {:<width$}  {}", left(opt), opt.help).unwrap();
        }
        out + "\n" + self.after
    }
}

/// A command line that is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Misuse {
    pub message: String,
    /// Point to the help: the words do not fit the table.
    hint: bool,
}

impl From<CliError> for Misuse {
    fn from(error: CliError) -> Self {
        Self {
            message: error.message,
            hint: false,
        }
    }
}

/// A command line that the table does not allow.
pub(crate) fn misuse(message: impl Into<String>) -> Misuse {
    Misuse {
        message: message.into(),
        hint: true,
    }
}

/// The words of a command line, by the table of its verb.
#[derive(Debug)]
pub(crate) struct Found<'a> {
    /// Options in their order; a flag has an empty value.
    options: Vec<(&'static str, &'a OsStr)>,
    /// Empty: none.
    pub dir: &'a OsStr,
    /// The words after `--`, for a verb that takes a command.
    pub command: Option<&'a [OsString]>,
}

impl<'a> Found<'a> {
    pub(crate) fn has(&self, name: &str) -> bool {
        self.path(name).is_some()
    }

    pub(crate) fn path(&self, name: &str) -> Option<&'a OsStr> {
        let mut same = self.options.iter().filter(|(found, _)| *found == name);
        same.next().map(|(_, value)| *value)
    }

    /// Every value of an option in its order. UTF-8 text, or refused.
    pub(crate) fn texts(&self, name: &'static str) -> Result<Vec<&'a str>, Misuse> {
        let same = self.options.iter().filter(|(found, _)| *found == name);
        same.map(|(_, value)| value.to_str().ok_or_else(|| not_text(name)))
            .collect()
    }

    pub(crate) fn text(&self, name: &'static str) -> Result<Option<&'a str>, Misuse> {
        Ok(self.texts(name)?.first().copied())
    }

    /// A whole number of this range, without a sign or a leading zero.
    pub(crate) fn number(
        &self,
        name: &'static str,
        range: RangeInclusive<u64>,
    ) -> Result<Option<u64>, Misuse> {
        let Some(text) = self.text(name)? else {
            return Ok(None);
        };
        let value = parse_u64(text).ok().filter(|value| range.contains(value));
        value.map(Some).ok_or_else(|| {
            let (from, to) = (range.start(), range.end());
            let message = format!("{name} takes a number from {from} to {to}, not {text}");
            CliError { message }.into()
        })
    }

    /// The first option that is none of these.
    pub(crate) fn other_than(&self, names: &[&str]) -> Option<&'static str> {
        let mut found = self.options.iter().map(|(name, _)| *name);
        found.find(|name| !names.contains(name))
    }
}

fn not_text(name: &str) -> Misuse {
    misuse(format!("the value of {name} is not UTF-8 text"))
}

/// The words before the first `--`, and those after it.
fn split(args: &[OsString]) -> (&[OsString], Option<&[OsString]>) {
    match args.iter().position(|arg| arg == "--") {
        Some(at) => (&args[..at], Some(&args[at + 1..])),
        None => (args, None),
    }
}

/// Find the options and the other words, or say what does not fit.
pub(crate) fn parse<'a>(verb: &Verb, args: &'a [OsString]) -> Result<Found<'a>, Misuse> {
    let (own, rest) = split(args);
    let mut out = Found {
        options: Vec::new(),
        dir: OsStr::new(""),
        command: None,
    };
    let mut free = |word: &'a OsString| match verb.words {
        Words::None => Err(misuse(format!(
            "unexpected argument: {}",
            word.to_string_lossy()
        ))),
        Words::Command => Err(misuse("write -- before the command")),
        Words::Dir if !out.dir.is_empty() => Err(misuse("too many arguments")),
        Words::Dir => {
            out.dir = word;
            Ok(())
        }
    };
    let mut words = own.iter();
    while let Some(word) = words.next() {
        let raw = word.as_bytes();
        if raw.first() != Some(&b'-') {
            free(word)?;
            continue;
        }
        let (name, joined) = match raw.iter().position(|b| *b == b'=') {
            Some(at) => (&raw[..at], Some(OsStr::from_bytes(&raw[at + 1..]))),
            None => (raw, None),
        };
        let known = verb.options.iter().find(|o| o.name.as_bytes() == name);
        let Some(opt) = known else {
            // The value stays out: it can name something of the user.
            let name = String::from_utf8_lossy(name);
            return Err(misuse(format!("unknown option: {name}")));
        };
        let name = opt.name;
        let value = match (opt.takes, joined) {
            (Takes::Nothing, None) => OsStr::new(""),
            (Takes::Nothing, Some(_)) => {
                return Err(misuse(format!("{name} takes no value")));
            }
            (_, joined) => {
                let value = joined.or_else(|| words.next().map(OsString::as_os_str));
                let value = value.filter(|value| !value.is_empty());
                value.ok_or_else(|| misuse(format!("{name} needs a value")))?
            }
        };
        if !opt.many && out.options.iter().any(|(found, _)| *found == name) {
            return Err(misuse(format!("{name} can be given only once")));
        }
        if let Takes::Text(what) = opt.takes {
            let text = value.to_str().ok_or_else(|| not_text(name))?;
            // `a|b` in the table: one of these.
            if what.contains('|') && !what.split('|').any(|one| one == text) {
                let these = what.replace('|', ", ");
                return Err(misuse(format!("{name} takes one of {these}, not {text}")));
            }
        }
        out.options.push((name, value));
    }
    match (verb.words, rest) {
        (Words::Command, rest) => out.command = rest,
        (_, rest) => rest.unwrap_or_default().iter().try_for_each(free)?,
    }
    Ok(out)
}

/// Print a refused command line; return the exit code.
fn refused(verb: &str, misuse: &Misuse) -> i64 {
    let code = say::refuse(verb, misuse.message.as_str(), EXIT_INVALID);
    if misuse.hint && !say::print(&format!("try 'memveil {verb} --help'\n")) {
        return EXIT_INTERNAL;
    }
    code
}

/// Print the help when it is asked for, else read the words with `parse`.
/// The error is the exit code: all is said.
pub(crate) fn read<T>(
    verb: &Verb,
    args: &[OsString],
    parse: impl Fn(&[OsString]) -> Result<T, Misuse>,
) -> Result<T, i64> {
    let (own, _) = split(args);
    if own.iter().any(|arg| arg == "--help" || arg == "-h") {
        if write_stdout(&verb.help()).is_ok() {
            return Err(EXIT_OK);
        }
        return Err(stdout_failed(verb.name));
    }
    parse(args).map_err(|misuse| refused(verb.name, &misuse))
}

/// All verbs, in the order of the help.
pub(crate) const VERBS: [&Verb; 6] = [
    &super::shared::VERB,
    &super::doctor::VERB,
    &super::record::VERB,
    &super::report::VERB,
    &super::activity::VERB,
    &super::top::VERB,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    const PLAIN: Verb = Verb {
        name: "plain",
        before: "usage: memveil plain [--go] [--at N] [--in DIR] DIR\n",
        options: &[
            flag("--go", "go"),
            Opt {
                many: true,
                ..text("--at", "N", "where")
            },
            path("--in", "DIR", "from"),
        ],
        after: "The end.\n",
        words: Words::Dir,
    };

    fn os(words: &[&[u8]]) -> Vec<OsString> {
        let words = words.iter().map(|word| word.to_vec());
        words.map(OsString::from_vec).collect()
    }

    fn message(verb: &Verb, words: &[&[u8]]) -> String {
        let misuse = parse(verb, &os(words)).expect_err("refused");
        assert!(misuse.hint);
        misuse.message
    }

    #[test]
    fn both_spellings_repeats_and_any_bytes_of_a_path() {
        let args = os(&[b"--at=1=2", b"--in", b"\xff", b"--at", b"--go", b"d\xff"]);
        let found = parse(&PLAIN, &args).unwrap();
        assert_eq!(found.texts("--at").unwrap(), ["1=2", "--go"]);
        assert_eq!(found.path("--in").unwrap().as_bytes(), b"\xff");
        assert!(found.texts("--in").is_err());
        assert!(!found.has("--go"));
        assert_eq!(found.dir.as_bytes(), b"d\xff");
        assert_eq!(found.other_than(&["--at"]), Some("--in"));
    }

    #[test]
    fn a_choice_is_one_of_the_words_of_the_table() {
        const FORMAT: &[Opt] = &[text("--format", "text|json", "text is the default")];
        let verb = Verb {
            options: FORMAT,
            ..PLAIN
        };
        let found = os(&[b"--format", b"json"]);
        assert_eq!(
            parse(&verb, &found).unwrap().texts("--format").unwrap(),
            ["json"]
        );
        for bad in ["yaml", "JSON", "text|json", "a\nb"] {
            let said = message(&verb, &[b"--format", bad.as_bytes()]);
            assert_eq!(said, format!("--format takes one of text, json, not {bad}"));
        }
    }

    #[test]
    fn two_dashes_end_the_options() {
        let args = os(&[b"--go", b"--", b"--in"]);
        assert_eq!(parse(&PLAIN, &args).unwrap().dir, "--in");
        let command = Verb {
            words: Words::Command,
            ..PLAIN
        };
        let args = os(&[b"--go", b"--", b"\xff", b"--", b"", b"-h"]);
        let found = parse(&command, &args).unwrap();
        assert_eq!(found.command, Some(&args[2..]));
        assert_eq!(parse(&command, &args[..1]).unwrap().command, None);
        assert_eq!(message(&command, &[b"x"]), "write -- before the command");
    }

    #[test]
    fn an_empty_word_is_no_directory() {
        let args = os(&[b"", b"d"]);
        assert_eq!(parse(&PLAIN, &args).unwrap().dir, "d");
        assert_eq!(message(&PLAIN, &[b"d", b""]), "too many arguments");
    }

    #[test]
    fn the_table_and_the_synopsis_name_the_same_options() {
        for verb in VERBS {
            let synopsis = verb.before.split("\n\n").next().unwrap().replace('\n', " ");
            assert!(synopsis.starts_with(&format!("usage: memveil {}", verb.name)));
            for opt in verb.options {
                let shown = match opt.takes {
                    Takes::Nothing => format!("[{}]", opt.name),
                    Takes::Text(word) | Takes::Path(word) => format!("{} {word}", opt.name),
                };
                assert!(synopsis.contains(&shown), "{}: {shown}", verb.name);
            }
            let named = synopsis.split([' ', '[', ']']);
            for name in named.filter(|word| word.len() > 2 && word.starts_with("--")) {
                assert!(verb.options.iter().any(|o| o.name == name), "{name}");
            }
        }
    }

    #[test]
    fn the_help_has_one_line_for_each_option() {
        for verb in VERBS {
            let help = verb.help();
            for opt in verb.options {
                let lines = help.lines().filter(|line| {
                    line.starts_with(&format!("  {} ", opt.name)) && line.ends_with(opt.help)
                });
                assert_eq!(lines.count(), 1, "{} {}", verb.name, opt.name);
            }
            for line in help.lines().filter(|line| line.starts_with("  --")) {
                assert!(line.len() <= 80, "{line}");
            }
        }
    }
}
