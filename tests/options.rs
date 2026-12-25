// SPDX-License-Identifier: GPL-3.0-or-later
//! Wrong command lines of every verb: one message, status 2, never silence.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Output};

type Words = &'static [&'static [u8]];

fn run(verb: &str, words: &[&[u8]]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_memveil"));
    command.arg(verb);
    command.args(words.iter().map(|word| OsStr::from_bytes(word)));
    command.output().expect("runs")
}

/// Refused for its words, with the pointer to the help.
fn misused(verb: &str, words: &[&[u8]], message: &str) {
    let out = run(verb, words);
    let err = String::from_utf8(out.stderr).expect("UTF-8");
    let want = format!("memveil {verb}: {message}\ntry 'memveil {verb} --help'\n");
    assert_eq!(err, want, "{verb} {words:?}");
    assert_eq!(out.status.code(), Some(2), "{verb} {words:?}");
    assert!(out.stdout.is_empty(), "{verb} {words:?}");
}

/// For each verb an option with a text value, a flag, and words that are
/// right so far.
const VERBS: [(&str, &str, &str, Words); 6] = [
    ("record", "--device", "--strict", &[b"--output", b"o"]),
    ("report", "--long-lived-after", "--strict", &[b"d"]),
    ("top", "--interval", "--full", &[b"d"]),
    ("activity", "--bins", "--pool-windows", &[b"d"]),
    ("shared", "--duration", "--strict", &[]),
    ("doctor", "--capability", "--load-check", &[]),
];

#[test]
fn every_verb_refuses_the_same_mistakes_in_the_same_words() {
    for (verb, value, flag, right) in VERBS {
        let (value_b, flag_b) = (value.as_bytes(), flag.as_bytes());
        let check = |wrong: &[&[u8]], message: String| {
            misused(verb, &[right, wrong].concat(), &message);
        };
        check(&[b"--bogus"], "unknown option: --bogus".into());
        check(&[b"--bogus=/home/me"], "unknown option: --bogus".into());
        check(&[b"-x"], "unknown option: -x".into());
        check(&[b"-o=/home/x/s"], "unknown option: -o".into());
        check(&[b"-"], "unknown option: -".into());
        check(&[b"--\xff"], "unknown option: --\u{fffd}".into());
        check(&[b"--\x1b"], "unknown option: --\u{fffd}".into());
        check(&[value_b], format!("{value} needs a value"));
        check(&[value_b, b""], format!("{value} needs a value"));
        check(&[value_b, b"--"], format!("{value} needs a value"));
        let joined = [value_b, b"="].concat();
        check(&[&joined], format!("{value} needs a value"));
        let not_text = format!("the value of {value} is not UTF-8 text");
        check(&[value_b, b"\xff"], not_text.clone());
        let joined = [value_b, b"=\xff"].concat();
        check(&[&joined], not_text);
        let joined = [flag_b, b"=x"].concat();
        check(&[&joined], format!("{flag} takes no value"));
        let twice = |name: &str| format!("{name} can be given only once");
        check(&[flag_b, flag_b], twice(flag));
        check(&[value_b, b"1", value_b, b"1"], twice(value));
    }
}

#[test]
fn every_verb_says_which_words_do_not_belong() {
    let cases: &[(&str, Words, &str)] = &[
        ("record", &[], "missing --output"),
        ("record", &[b"x"], "unexpected argument: x"),
        ("record", &[b"\xff"], "unexpected argument: \u{fffd}"),
        (
            "record",
            &[b"--output", b"o", b"--", b"x"],
            "unexpected argument: x",
        ),
        ("doctor", &[b"\xff"], "unexpected argument: \u{fffd}"),
        ("doctor", &[b"--json"], "--json is now --format json"),
        (
            "doctor",
            &[b"--format", b"yaml"],
            "--format takes one of text, json, not yaml",
        ),
        ("report", &[], "missing capture directory"),
        ("report", &[b""], "missing capture directory"),
        ("report", &[b"a", b"b"], "too many arguments"),
        (
            "report",
            &[b"--since", b"a", b"b", b"--assessment"],
            "--since can be combined only with --strict",
        ),
        ("report", &[b"--since", b"a"], "missing capture directory"),
        ("activity", &[], "missing capture directory"),
        ("activity", &[b"a", b"b"], "too many arguments"),
        ("top", &[], "missing capture directory"),
        ("top", &[b"a", b"\xff"], "too many arguments"),
        (
            "top",
            &[b"a", b"--duration", b"1"],
            "live options need --output DIR",
        ),
        (
            "top",
            &[b"a", b"--output", b"o"],
            "cannot combine replay DIR with live --output",
        ),
        ("shared", &[b"secret"], "write -- before the command"),
        ("shared", &[b"--"], "no command after --"),
        (
            "shared",
            &[b"--after", b"1"],
            "--after needs a command after --",
        ),
    ];
    for (verb, words, message) in cases {
        misused(verb, words, message);
    }
}

#[test]
fn a_refused_value_is_told_with_its_option_and_without_a_type_name() {
    let sizes = "takes a number from 131072 to 4294967296, not";
    let cases: &[(&str, Words, String)] = &[
        (
            "record",
            &[b"--output", b"o", b"--max-events-bytes=1"],
            format!("--max-events-bytes {sizes} 1"),
        ),
        (
            "top",
            &[b"--output", b"o", b"--max-events-bytes=01"],
            format!("--max-events-bytes {sizes} 01"),
        ),
        (
            "record",
            &[b"--output", b"o", b"--duration", b"0"],
            "--duration: 0 is no duration; write 10, 10s, 2m or 1h".into(),
        ),
        (
            "record",
            &[b"--output=o", b"--device=x", b"--capability=census"],
            "--device selects alongside ordinary channels only".into(),
        ),
        (
            "top",
            &[b"d", b"--interval", b"x"],
            "--interval: x is no duration; write 500ms, 10, 10s, 2m or 1h".into(),
        ),
        (
            "activity",
            &[b"d", b"--bins=+5"],
            "--bins takes a number from 1 to 128, not +5".into(),
        ),
        (
            "activity",
            &[b"d", b"--bins=129"],
            "--bins takes a number from 1 to 128, not 129".into(),
        ),
    ];
    for (verb, words, message) in cases {
        let out = run(verb, words);
        let err = String::from_utf8(out.stderr).expect("UTF-8");
        assert_eq!(err, format!("memveil {verb}: {message}\n"), "{words:?}");
        assert_eq!(out.status.code(), Some(2), "{words:?}");
        assert!(out.stdout.is_empty(), "{words:?}");
    }
}

#[test]
fn a_path_can_have_any_bytes() {
    // Read as a path: the message is about the file, not about the words.
    let cases: &[(&str, Words)] = &[
        ("report", &[b"no-\xff"]),
        ("report", &[b"--", b"--no-\xff"]),
        ("report", &[b"--since=no-\xff", b"d"]),
        ("activity", &[b"no-\xff"]),
        ("top", &[b"no-\xff"]),
        ("shared", &[b"--since", b"no-\xff"]),
    ];
    for (verb, words) in cases {
        let out = run(verb, words);
        let err = String::from_utf8(out.stderr).expect("UTF-8");
        assert_eq!(out.status.code(), Some(2), "{verb} {words:?}: {err}");
        assert!(err.starts_with(&format!("memveil {verb}: ")), "{err}");
        assert!(!err.contains("--help"), "{verb} {words:?}: {err}");
    }
}

#[test]
fn help_wins_over_every_mistake() {
    for (verb, value, _, _) in VERBS {
        let plain = run(verb, &[b"--help"]);
        assert_eq!(plain.status.code(), Some(0));
        let start = format!("usage: memveil {verb}");
        assert!(plain.stdout.starts_with(start.as_bytes()));
        for words in [
            &[b"-h".as_slice()][..],
            &[b"\xff", b"--bogus", b"--help"],
            &[value.as_bytes(), b"-h"],
            &[b"-h", b"--", b"x"],
        ] {
            let out = run(verb, words);
            assert_eq!(out.status.code(), Some(0), "{verb} {words:?}");
            assert_eq!(out.stdout, plain.stdout, "{verb} {words:?}");
            assert!(out.stderr.is_empty(), "{verb} {words:?}");
        }
        // After `--` it is a word like any other.
        let out = run(verb, &[b"--bogus", b"--", b"--help"]);
        assert_eq!(out.status.code(), Some(2), "{verb}");
    }
}
