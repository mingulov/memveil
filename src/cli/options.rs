// SPDX-License-Identifier: GPL-3.0-or-later
//! The one parser of the options of all verbs, and the table that it reads.

use super::report::{CliError, EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, stdout_failed};
use crate::model::exposure::{CAP_GROUP_IO, SOURCE_WORDS};
use crate::model::validate::parse_u64;
use crate::platform::stdout::write_stdout;
use crate::render::shared::fold;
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
    /// Another spelling, like `-o`; empty without one.
    pub short: &'static str,
    pub takes: Takes,
    /// One line.
    pub help: &'static str,
    /// It can be given several times.
    pub many: bool,
    /// Beside this option it takes no value.
    pub bare_with: Option<&'static str>,
}

impl Opt {
    /// The same option with a short spelling, which its help names.
    pub(crate) const fn short(mut self, short: &'static str) -> Self {
        self.short = short;
        self
    }

    /// The same option, but any number of them.
    pub(crate) const fn many(mut self) -> Self {
        self.many = true;
        self
    }

    /// The same option, but without its value beside `other`.
    pub(crate) const fn bare_with(mut self, other: &'static str) -> Self {
        self.bare_with = Some(other);
        self
    }
}

const fn option(name: &'static str, takes: Takes, help: &'static str) -> Opt {
    Opt {
        name,
        short: "",
        takes,
        help,
        many: false,
        bare_with: None,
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

/// `--hooks`, which three verbs have.
pub(crate) const HOOKS_HELP: &str = "names of kernel functions to try first";
pub(crate) const HOOKS_MORE: &str = "--hooks is for a kernel that renamed a function; FILE is \
    JSON: {\"dma_map_phys\": [\"NEW_NAME\"]}. A new version of MemVeil is better.";

/// The words of a verb that are no option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Words {
    None,
    /// At most one directory; the verb says when it is missing.
    Dir,
    /// A command after `--`, which no message shows.
    Command,
}

/// What an exit code means.
pub(crate) type Exit = (u8, &'static str);

/// What the codes mean, whatever the verb.
pub(crate) const EXITS: &[Exit] = &[
    (
        0,
        "done; this never means that all is fine or that nothing is missing",
    ),
    (1, "an error, also when standard output cannot be written"),
    (2, "wrong options, or a recording that cannot be read"),
    (3, "cannot record here"),
    (4, "incomplete, or not judged"),
    (5, "more than a limit allows"),
];

/// Where MemVeil was tested; the pages have the same sentence.
pub(crate) const SUPPORT: &str = "Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS \
    isolation. AMD SEV, SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose \
    kernel lists the memory it shares, but nobody has tested them on a real guest.";

const NO_ATTESTATION: &str = "MemVeil performs no attestation and cannot observe host reads.";
const PAGES: &str = "https://github.com/mingulov/memveil/blob/main/docs/";
/// Every line of the help, for a serial console.
const WIDTH: usize = 78;

/// One verb: its options and its help.
#[derive(Debug)]
pub(crate) struct Verb {
    pub name: &'static str,
    /// The synopsis, with its line breaks.
    pub usage: &'static str,
    /// What it is for.
    pub about: &'static str,
    /// Commands, and what each does.
    pub examples: &'static [(&'static str, &'static str)],
    pub options: &'static [Opt],
    /// The help has the table of the sources.
    pub sources: bool,
    /// Paragraphs about what needs more words.
    pub more: &'static [&'static str],
    pub exits: &'static [Exit],
    /// The help has [`SUPPORT`].
    pub support: bool,
    /// Its page below `docs/`.
    pub page: &'static str,
    pub words: Words,
}

impl Verb {
    /// The help text.
    pub(crate) fn help(&self) -> String {
        let left = |opt: &Opt| match opt.takes {
            Takes::Nothing => opt.name.to_string(),
            Takes::Text(word) | Takes::Path(word) => format!("{} {word}", opt.name),
        };
        let options: Vec<String> = self.options.iter().map(left).collect();
        let options = options.iter().map(String::as_str);
        let options: Vec<_> = options
            .zip(self.options.iter().map(|opt| opt.help))
            .collect();
        let mut out = format!("{}\n", self.usage);
        out += &paragraph(self.about);
        out += &columns(self.examples);
        out += &columns(&options);
        if self.sources {
            out += &sources();
        }
        for text in self.more {
            out += &paragraph(text);
        }
        out += "Exit codes:\n";
        out += &exits(self.exits);
        out + &ending(self.support, self.page)
    }
}

fn paragraph(text: &str) -> String {
    fold(text, 0, WIDTH) + "\n\n"
}

/// Two columns and an empty line.
pub(crate) fn columns(rows: &[(&str, &str)]) -> String {
    let width = rows.iter().map(|(left, _)| left.len()).max().unwrap_or(0);
    let mut out = String::new();
    for (left, right) in rows {
        writeln!(out, "  {left:<width$}  {right}").unwrap();
    }
    out + "\n"
}

/// The codes with their meaning and an empty line.
pub(crate) fn exits(rows: &[Exit]) -> String {
    let row = |(code, text): &Exit| fold(&format!("  {code}  {text}"), 5, WIDTH) + "\n";
    rows.iter().map(row).collect::<String>() + "\n"
}

/// The last lines of a help text.
pub(crate) fn ending(support: bool, page: &str) -> String {
    let support = match support {
        true => fold(SUPPORT, 0, WIDTH) + "\n",
        false => String::new(),
    };
    format!("{support}{NO_ATTESTATION}\n{PAGES}{page}\n")
}

/// The table of the sources and an empty line.
fn sources() -> String {
    let mut out = format!("  {:<19}{:<34}needs\n", "source", "records");
    for source in SOURCE_WORDS {
        let experimental = if source.experimental {
            " (experimental)"
        } else {
            ""
        };
        let records = format!("{}{experimental}", source.records);
        writeln!(out, "  {:<19}{records:<34}{}", source.name, source.needs).unwrap();
    }
    out + &format!("  {CAP_GROUP_IO:<19}the first four, each where it can run\n\n")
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

    /// Each of these options with its value, in the order of the command line.
    pub(crate) fn each(&self, names: &[&str]) -> Vec<(&'static str, &'a OsStr)> {
        let wanted = self.options.iter().filter(|(name, _)| names.contains(name));
        wanted.copied().collect()
    }

    /// The value of an option as UTF-8 text, or refused.
    pub(crate) fn text(&self, name: &'static str) -> Result<Option<&'a str>, Misuse> {
        let value = self.path(name);
        value
            .map(|value| value.to_str().ok_or_else(|| not_text(name)))
            .transpose()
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

pub(crate) fn not_text(name: &str) -> Misuse {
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
    let given = |name: &str| {
        let is = |arg: &OsString| {
            let rest = arg.as_bytes().strip_prefix(name.as_bytes());
            rest.is_some_and(|rest| matches!(rest.first(), None | Some(b'=')))
        };
        own.iter().any(is)
    };
    let mut words = own.iter().peekable();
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
        let is = |o: &&Opt| [o.name, o.short].iter().any(|own| own.as_bytes() == name);
        let known = verb.options.iter().find(is);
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
            (_, joined) if opt.bare_with.is_some_and(given) => {
                let other = opt.bare_with.unwrap_or_default();
                let word = |next: &&OsString| next.as_bytes().first() != Some(&b'-');
                if joined.is_some() || words.peek().is_some_and(word) {
                    return Err(misuse(format!("{name} takes no value beside {other}")));
                }
                OsStr::new("")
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
    &super::pack::VERB,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    const PLAIN: Verb = Verb {
        name: "plain",
        usage: "usage: memveil plain [--go] [--at N] [--in DIR] DIR\n",
        about: "Plain.",
        examples: &[],
        options: &[
            flag("--go", "go"),
            text("--at", "N", "where"),
            path("--in", "DIR", "from"),
        ],
        sources: false,
        more: &[],
        exits: &[],
        support: false,
        page: "plain.md",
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
    fn both_spellings_and_any_bytes_of_a_path() {
        let args = os(&[b"--at=1=2", b"--in", b"\xff", b"d\xff"]);
        let found = parse(&PLAIN, &args).unwrap();
        assert_eq!(found.text("--at").unwrap(), Some("1=2"));
        assert_eq!(found.path("--in").unwrap().as_bytes(), b"\xff");
        // The word after a name is its value, also one like an option.
        let args = os(&[b"--at", b"--go", b"d"]);
        let next = parse(&PLAIN, &args).unwrap();
        assert_eq!(
            (next.text("--at").unwrap(), next.has("--go")),
            (Some("--go"), false)
        );
        assert!(found.text("--in").is_err());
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
            parse(&verb, &found).unwrap().text("--format").unwrap(),
            Some("json")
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
    fn a_short_spelling_is_the_same_option() {
        const TO: &[Opt] = &[path("--to", "FILE", "there; also -t FILE").short("-t")];
        let verb = Verb {
            options: TO,
            ..PLAIN
        };
        for args in [os(&[b"-t", b"x", b"d"]), os(&[b"-t=x", b"d"])] {
            assert_eq!(parse(&verb, &args).unwrap().path("--to").unwrap(), "x");
        }
        let twice = message(&verb, &[b"-t", b"x", b"--to", b"y"]);
        assert_eq!(twice, "--to can be given only once");
        for verb in VERBS {
            for opt in verb.options.iter().filter(|opt| !opt.short.is_empty()) {
                assert!(opt.help.contains(opt.short), "{} {}", verb.name, opt.name);
            }
        }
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
            let synopsis = verb.usage.replace('\n', " ");
            assert!(synopsis.starts_with(&format!("usage: memveil {}", verb.name)));
            for opt in verb.options {
                let shown = match opt.takes {
                    Takes::Nothing => format!("[{}]", opt.name),
                    Takes::Text(word) | Takes::Path(word) => format!("{} {word}", opt.name),
                };
                let more = synopsis.contains(&format!("[{shown}]..."));
                assert_eq!(more, opt.many, "{}: {shown}", verb.name);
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
        }
    }

    #[test]
    fn the_help_fits_a_console() {
        for verb in VERBS {
            let help = verb.help();
            let most = if verb.name == "record" { 75 } else { 60 };
            let lines = help.lines().count();
            assert!(lines <= most, "{} has {lines} lines", verb.name);
            assert!(help.is_ascii(), "{}", verb.name);
            for line in help.lines() {
                assert!(line.len() <= WIDTH, "{}: {line}", verb.name);
                assert_eq!(line, line.trim_end(), "{}", verb.name);
            }
            assert!(!help.contains("\n\n\n"), "{}", verb.name);
            // One link, and its page is there.
            assert_eq!(help.matches("https://").count(), 1, "{}", verb.name);
            assert!(help.ends_with(&format!("{PAGES}{}\n", verb.page)));
            let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs");
            assert!(docs.join(verb.page).is_file(), "{}", verb.page);
            assert!(!verb.examples.is_empty() && !verb.exits.is_empty());
        }
    }

    #[test]
    fn the_examples_are_right() {
        for verb in VERBS {
            for (line, _) in verb.examples {
                let words = line.trim_start_matches("sudo ").strip_prefix("memveil ");
                let words = words.and_then(|rest| rest.strip_prefix(verb.name));
                let words = words.unwrap_or_else(|| panic!("{line}"));
                let words: Vec<_> = words.split_whitespace().map(OsString::from).collect();
                assert!(parse(verb, &words).is_ok(), "{line}");
            }
        }
    }

    #[test]
    fn every_code_of_a_verb_is_a_code_of_all() {
        let all: Vec<u8> = EXITS.iter().map(|(code, _)| *code).collect();
        assert_eq!(all, [0, 1, 2, 3, 4, 5]);
        for verb in VERBS {
            let own: Vec<u8> = verb.exits.iter().map(|(code, _)| *code).collect();
            assert!(
                own.is_sorted() && own.starts_with(&[0, 1, 2]),
                "{}",
                verb.name
            );
            assert!(own.iter().all(|code| all.contains(code)), "{}", verb.name);
        }
    }
}
