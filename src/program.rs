// SPDX-License-Identifier: GPL-3.0-or-later
//! MemVeil command line: capture, offline inspection, passive doctor.

use crate::ENGINE_VERSION;
use crate::capture::collector::EXIT_REFUSAL;
use crate::cli::activity::run_activity;
use crate::cli::doctor::run_doctor;
use crate::cli::options::{EXITS, VERBS, columns, ending, exits};
use crate::cli::pack::run_pack;
use crate::cli::record::run_record;
use crate::cli::report::{EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, run_report};
use crate::cli::shared::run_shared;
use crate::platform::runtime::embedded_manifest;
use crate::platform::signal::{block_stop_signals, ignore_write_signals};
use crate::platform::stdout::write_stdout;
use crate::say::{note, print};
use std::ffi::OsString;
use std::process::ExitCode;

/// Usage text for the memveil program.
fn top_usage() -> String {
    let mut out = String::from(concat!(
        "usage: memveil <shared|record|report|activity|doctor|pack|help|version> [args]\n",
        "\n",
        "Show what memory of this Linux guest the host can read, and what moves\n",
        "through it.\n",
        "\n",
    ));
    out += &columns(&[
        ("memveil doctor", "does it work here?"),
        ("sudo memveil shared", "what the host can read"),
        (
            "sudo memveil shared -- COMMAND",
            "the same while a command runs",
        ),
        ("sudo memveil record --output DIR", "record the bounces"),
        ("memveil report DIR", "show a recording again"),
    ]);
    out += "Commands:\n";
    out += &columns(&[
        (
            "shared",
            "show what memory the host can read, on one screen",
        ),
        (
            "record",
            "record bounces, copies, shares and more; needs root",
        ),
        ("report", "show a recording, or what changed between two"),
        (
            "activity",
            "find the busiest times of a recording (experimental)",
        ),
        ("doctor", "say what works on this machine and what helps"),
        (
            "pack",
            "put a recording in one file, to send it to somebody",
        ),
        (
            "help",
            "this text, or that of a command: memveil help record",
        ),
        ("version", "the version; also -V and --version"),
    ]);
    out += "memveil COMMAND --help, or -h, says more about one.\n\nExit codes of all commands:\n";
    out += &exits(EXITS);
    out + &ending(true, "support.md")
}

/// Report a top-level stdout failure; exit 1.
fn stdout_failed() -> ! {
    note("", "cannot write stdout");
    std::process::exit(EXIT_INTERNAL as i32)
}

/// Top-level dispatch decision over raw argv words (minus argv[0]).
enum Dispatch {
    /// Print usage to stderr; exit 2.
    InvalidUsage,
    /// Name the word that is no command, then the same; exit 2.
    UnknownCommand { name: String },
    /// Print usage to stdout; exit 0.
    Help,
    /// Print one verb's usage to stdout; exit 0.
    VerbHelp { verb: &'static str },
    /// Print the engine version to stdout; exit 0.
    Version,
    /// Print the embedded BPF manifest to stdout; exit 0.
    ///
    /// Hidden packager surface (kept out of usage text):
    /// one `channel digest` line per channel, naming the
    /// build-baked SHA-256 of the object built into the
    /// program.
    EmbeddedManifest,
    /// Run one verb with the words after it.
    Run { verb: &'static str },
}

/// Classify raw argv words without panicking on non-UTF-8 bytes.
///
/// Linux passes arbitrary bytes, and `std::env::args()` panics on
/// undecodable words. An undecodable verb is an unknown command.
/// `version` ignores the words after it, `help` those after the name of a
/// command. Each verb reads its own words.
fn dispatch(raw: &[OsString]) -> Dispatch {
    let verb_os = match raw.first() {
        None => return Dispatch::InvalidUsage,
        Some(word) => word,
    };
    let unknown = |word: &OsString| Dispatch::UnknownCommand {
        name: word.to_string_lossy().into_owned(),
    };
    let Some(verb) = verb_os.to_str() else {
        return unknown(verb_os);
    };
    let known = |word: &str| VERBS.iter().map(|v| v.name).find(|name| *name == word);
    if matches!(verb, "help" | "--help" | "-h") {
        let Some(of) = raw.get(1) else {
            return Dispatch::Help;
        };
        return match of.to_str().map(|word| (word, known(word))) {
            Some((_, Some(verb))) => Dispatch::VerbHelp { verb },
            Some(("help" | "--help" | "-h" | "version", None)) => Dispatch::Help,
            _ => unknown(of),
        };
    }
    if matches!(verb, "version" | "--version" | "-V") {
        return Dispatch::Version;
    }
    // Hidden packager probe: trailing words are ignored like
    // `version`, before any further decoding.
    if verb == "--embedded-manifest" {
        return Dispatch::EmbeddedManifest;
    }
    known(verb).map_or_else(|| unknown(verb_os), |verb| Dispatch::Run { verb })
}

/// The whole program: one verb per run.
pub fn main() -> ExitCode {
    if !ignore_write_signals() {
        note("", "cannot ignore SIGPIPE and SIGXFSZ");
        return ExitCode::from(EXIT_INTERNAL as u8);
    }
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    match dispatch(&raw) {
        Dispatch::InvalidUsage => {
            print(&top_usage());
            ExitCode::from(EXIT_INVALID as u8)
        }
        Dispatch::UnknownCommand { name } => {
            note("", &format!("unknown command: {name}"));
            print(&top_usage());
            ExitCode::from(EXIT_INVALID as u8)
        }
        Dispatch::Help => match write_stdout(&top_usage()) {
            Ok(()) => ExitCode::from(EXIT_OK as u8),
            Err(_) => stdout_failed(),
        },
        Dispatch::VerbHelp { verb } => {
            let table = VERBS.iter().find(|table| table.name == verb);
            let text = table.map(|table| table.help()).unwrap_or_default();
            match write_stdout(&text) {
                Ok(()) => ExitCode::from(EXIT_OK as u8),
                Err(_) => stdout_failed(),
            }
        }
        Dispatch::Version => match write_stdout(&format!("{ENGINE_VERSION}\n")) {
            Ok(()) => ExitCode::from(EXIT_OK as u8),
            Err(_) => stdout_failed(),
        },
        Dispatch::EmbeddedManifest => {
            let mut text = String::new();
            for (channel, digest) in embedded_manifest() {
                text.push_str(channel);
                text.push(' ');
                text.push_str(digest);
                text.push('\n');
            }
            match write_stdout(&text) {
                Ok(()) => ExitCode::from(EXIT_OK as u8),
                Err(_) => stdout_failed(),
            }
        }
        Dispatch::Run { verb } => ExitCode::from(run_verb(verb, &raw[1..]) as u8),
    }
}

fn run_verb(verb: &str, args: &[OsString]) -> i64 {
    // Recording takes the stop signals from a queue.
    if verb == "record" && !block_stop_signals() {
        note(verb, "cannot block signals");
        return EXIT_REFUSAL;
    }
    match verb {
        "record" => run_record(args),
        "report" => run_report(args),
        "activity" => run_activity(args),
        "pack" => run_pack(args),
        "shared" => run_shared(args),
        _ => run_doctor(args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    fn os(words: &[&[u8]]) -> Vec<OsString> {
        words
            .iter()
            .map(|w| OsString::from_vec(w.to_vec()))
            .collect()
    }

    fn is_invalid(raw: &[OsString]) -> bool {
        matches!(dispatch(raw), Dispatch::InvalidUsage)
    }

    fn is_unknown(raw: &[OsString]) -> bool {
        matches!(dispatch(raw), Dispatch::UnknownCommand { .. })
    }

    fn is_help(raw: &[OsString]) -> bool {
        matches!(dispatch(raw), Dispatch::Help)
    }

    fn is_version(raw: &[OsString]) -> bool {
        matches!(dispatch(raw), Dispatch::Version)
    }

    fn is_manifest(raw: &[OsString]) -> bool {
        matches!(dispatch(raw), Dispatch::EmbeddedManifest)
    }

    #[test]
    fn empty_and_unknown_verbs_are_invalid_usage() {
        assert!(is_invalid(&[]));
        assert!(is_unknown(&os(&[b"bogus-verb"])));
        assert!(is_unknown(&os(&[b"bogus-verb", b"\xff"])));
    }

    #[test]
    fn undecodable_verb_falls_through_to_usage() {
        // Verbs compare as bytes: a verb that matches nothing
        // prints usage and exits 2 instead of panicking.
        assert!(is_unknown(&os(&[b"\xff"])));
        assert!(is_unknown(&os(&[b"rep\xffrt"])));
        assert!(is_unknown(&os(&[b"\xff", b"report"])));
    }

    #[test]
    fn help_verb_routes_to_verb_help() {
        // Words past the verb are ignored, a word that is no verb is named.
        for verb in ["record", "report", "activity", "doctor", "pack"] {
            for flag in [b"help".as_slice(), b"--help", b"-h"] {
                match dispatch(&os(&[flag, verb.as_bytes()])) {
                    Dispatch::VerbHelp { verb: v } => assert_eq!(v, verb),
                    _ => panic!("help {verb} must dispatch to VerbHelp"),
                }
                match dispatch(&os(&[flag, verb.as_bytes(), b"extra"])) {
                    Dispatch::VerbHelp { verb: v } => assert_eq!(v, verb),
                    _ => panic!("help {verb} extra must dispatch to VerbHelp"),
                }
            }
        }
        for flag in [b"help".as_slice(), b"--help", b"-h"] {
            assert!(is_help(&os(&[flag])));
            assert!(is_help(&os(&[flag, b"version"])));
            assert!(is_unknown(&os(&[flag, b"bogus"])));
            assert!(is_unknown(&os(&[flag, b"\xff"])));
        }
    }

    #[test]
    fn version_ignores_trailing_words_before_decoding() {
        // Words after `version`
        // are accepted, never decoded, so even non-UTF-8 bytes
        // print the engine version instead of panicking.
        for verb in [b"version".as_slice(), b"--version", b"-V"] {
            assert!(is_version(&os(&[verb])));
            assert!(is_version(&os(&[verb, b"extra", b"--bogus"])));
            assert!(is_version(&os(&[verb, b"\xff"])));
        }
    }

    #[test]
    fn embedded_manifest_flag_is_hidden_but_stable() {
        // The packager probe dispatches before decoding and
        // ignores trailing words like `version`, yet stays
        // out of the usage text and disturbs no other verb.
        assert!(is_manifest(&os(&[b"--embedded-manifest"])));
        assert!(is_manifest(&os(&[b"--embedded-manifest", b"extra"])));
        assert!(is_manifest(&os(&[b"--embedded-manifest", b"\xff"])));
        assert!(!top_usage().contains("embedded-manifest"));
        assert!(is_unknown(&os(&[b"--embedded-manifes"])));
        assert!(is_unknown(&os(&[b"--embedded-manifestx"])));
    }

    #[test]
    fn the_main_help_fits_a_console_and_names_every_verb() {
        let help = top_usage();
        assert!(help.is_ascii() && help.lines().count() <= 60);
        for line in help.lines() {
            assert!(line.len() <= 78 && line == line.trim_end(), "{line}");
        }
        for verb in VERBS {
            assert!(help.contains(&format!("\n  {} ", verb.name)));
        }
    }

    #[test]
    fn every_verb_is_run_and_has_help() {
        for table in VERBS {
            let verb = table.name.as_bytes();
            for rest in [&[][..], &[b"\xff".as_slice(), b"--flag"]] {
                let raw = os(&[&[verb], rest].concat());
                assert!(matches!(dispatch(&raw), Dispatch::Run { verb } if verb == table.name));
            }
            let help = dispatch(&os(&[b"help", verb]));
            assert!(matches!(help, Dispatch::VerbHelp { verb } if verb == table.name));
        }
    }
}
