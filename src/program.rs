// SPDX-License-Identifier: GPL-3.0-or-later
//! MemVeil command line: capture, offline inspection, passive doctor.

use crate::ENGINE_VERSION;
use crate::capture::collector::EXIT_REFUSAL;
use crate::cli::activity::run_activity;
use crate::cli::doctor::run_doctor;
use crate::cli::options::VERBS;
use crate::cli::record::run_record;
use crate::cli::report::{
    EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, run_report, write_stderr, write_stderr_trusted,
};
use crate::cli::shared::run_shared;
use crate::cli::top::run_top;
use crate::platform::runtime::embedded_manifest;
use crate::platform::signal::{block_stop_signals, ignore_write_signals};
use crate::platform::stdout::write_stdout;
use std::ffi::OsString;
use std::process::ExitCode;

/// Usage text for the memveil program.
fn top_usage() -> String {
    concat!(
        "usage: memveil <shared|record|report|activity|top|doctor|help|version> [args]\n",
        "\n",
        "Investigate memory sharing and I/O in x86-64 Linux guests. Verbs:\n",
        "  shared        show what memory the host can read, on one screen\n",
        "  doctor        check which observations are available (passive by default)\n",
        "  record        capture selected guest activity (root for eBPF tracing)\n",
        "  report        inspect a capture offline\n",
        "  activity      find bounce and copy bursts, including between pool samples\n",
        "  top           watch live, or replay a capture over time\n",
        "Start: sudo memveil shared, or with a command: sudo memveil shared -- COMMAND\n",
        "More: memveil doctor \u{2192} sudo memveil record --output /tmp/cap1 --duration 10 \u{2192} memveil report /tmp/cap1\n",
        "Run 'memveil <verb> --help' for verb options.\n",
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

/// Report a top-level stdout failure; exit 1.
fn stdout_failed() -> ! {
    let _ = write_stderr("memveil: cannot write stdout\n");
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
/// `version` ignores trailing words. `help` routes a second word naming
/// a verb to that verb's usage and otherwise prints the top-level text,
/// ignoring the rest. Each verb reads its own words.
fn dispatch(raw: &[OsString]) -> Dispatch {
    let verb_os = match raw.first() {
        None => return Dispatch::InvalidUsage,
        Some(word) => word,
    };
    let unknown = || Dispatch::UnknownCommand {
        name: verb_os.to_string_lossy().into_owned(),
    };
    let Some(verb) = verb_os.to_str() else {
        return unknown();
    };
    let known = |word: &str| VERBS.iter().map(|v| v.name).find(|name| *name == word);
    if verb == "help" || verb == "--help" || verb == "-h" {
        // `help <verb>` routes to the verb's own usage; anything else
        // (bare help, unknown words, undecodable bytes) keeps the
        // top-level text.
        let second = raw.get(1).and_then(|word| word.to_str());
        if let Some(verb) = second.and_then(known) {
            return Dispatch::VerbHelp { verb };
        }
        return Dispatch::Help;
    }
    // `version` ignores trailing arguments and always prints the
    // engine version: extra words after `memveil --version` are
    // accepted, not an error.
    if verb == "version" || verb == "--version" {
        return Dispatch::Version;
    }
    // Hidden packager probe: trailing words are ignored like
    // `version`, before any further decoding.
    if verb == "--embedded-manifest" {
        return Dispatch::EmbeddedManifest;
    }
    known(verb).map_or_else(unknown, |verb| Dispatch::Run { verb })
}

/// The whole program: one verb per run.
pub fn main() -> ExitCode {
    if !ignore_write_signals() {
        let _ = write_stderr("memveil: cannot ignore SIGPIPE and SIGXFSZ\n");
        return ExitCode::from(EXIT_INTERNAL as u8);
    }
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    match dispatch(&raw) {
        Dispatch::InvalidUsage => {
            // Fixed compile-time text: the trusted writer keeps its
            // slashes, so no-args/bogus stderr equals --help stdout.
            let _ = write_stderr_trusted(&top_usage());
            ExitCode::from(EXIT_INVALID as u8)
        }
        Dispatch::UnknownCommand { name } => {
            let name = crate::render::escape_text(&name);
            // The name can be a path of the user: not the trusted writer.
            let _ = write_stderr(&format!("memveil: unknown command: {name}\n"));
            let _ = write_stderr_trusted(&top_usage());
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
    // The two that can record take the stop signals from a queue.
    if matches!(verb, "record" | "top") && !block_stop_signals() {
        let _ = write_stderr(&format!("memveil {verb}: cannot block signals\n"));
        return EXIT_REFUSAL;
    }
    match verb {
        "record" => run_record(args),
        "report" => run_report(args),
        "activity" => run_activity(args),
        "top" => run_top(args),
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

    #[test]
    fn top_usage_survives_trusted_writer_byte_exact() {
        // The InvalidUsage arm routes usage through the trusted
        // writer, which must preserve it byte for byte, so no-args
        // and bogus-verb stderr equal --help stdout. The scrubbing
        // writer would mutilate it (slashes in prose), which is why
        // the routing matters.
        use crate::cli::report::{neutralize_controls, scrub_paths};
        let text = top_usage();
        assert_eq!(neutralize_controls(&text), text);
        assert_ne!(scrub_paths(&text), text);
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
    fn help_ignores_trailing_words_before_decoding() {
        for verb in [b"help".as_slice(), b"--help", b"-h"] {
            assert!(is_help(&os(&[verb])));
            assert!(is_help(&os(&[verb, b"extra"])));
            assert!(is_help(&os(&[verb, b"\xff"])));
        }
    }

    #[test]
    fn help_verb_routes_to_verb_help() {
        // `help <verb>` prints that verb's usage; unknown and
        // undecodable second words keep the top-level text, and
        // extra words past the verb are ignored.
        for verb in ["record", "report", "activity", "top", "doctor"] {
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
            assert!(is_help(&os(&[flag, b"bogus"])));
            assert!(is_help(&os(&[flag, b"version"])));
            assert!(is_help(&os(&[flag, b"\xff"])));
        }
    }

    #[test]
    fn version_ignores_trailing_words_before_decoding() {
        // Words after `version`
        // are accepted, never decoded, so even non-UTF-8 bytes
        // print the engine version instead of panicking.
        for verb in [b"version".as_slice(), b"--version"] {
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
