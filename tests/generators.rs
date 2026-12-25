// SPDX-License-Identifier: GPL-3.0-or-later
//! Doc-generator gates.
//!
//! `scripts/gen-man.py` has every line of the `--help` texts under
//! the headings of man; `scripts/gen-completions.py` reads verbs,
//! options, values and sources from the same texts.
//!
//! The `FROZEN_*` pins below are independent literals: the guards
//! bind them to the live binary first, then to what the generator
//! found, so a CLI change fails naming the exact token until these
//! pins move. The version string is
//! always read from the binary's own output, never hardcoded.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FROZEN_VERBS: [&str; 8] = [
    "shared", "record", "report", "activity", "doctor", "pack", "help", "version",
];
const FROZEN_TOP_FLAGS: [&str; 4] = ["--help", "--version", "-V", "-h"];
/// The option of an example in the top --help.
const FROZEN_TOP_EXAMPLE_FLAGS: [&str; 1] = ["--output"];
/// The words for --capability, in the order of the help; `io` stands alone.
const FROZEN_SOURCES: [&str; 10] = [
    "attempt-trace",
    "mapping-lifecycle",
    "copy-actual",
    "bounce-callers",
    "census",
    "object-lifetimes",
    "dma-paths",
    "mapping-inventory",
    "exposure-context",
    "writeback-delay",
];
/// Options that take a directory.
const FROZEN_DIRECTORIES: [(&str, &str); 7] = [
    ("shared", "--output"),
    ("shared", "--from"),
    ("shared", "--since"),
    ("shared", "--fail-if-plain"),
    ("record", "--output"),
    ("record", "--folder"),
    ("report", "--since"),
];
const FROZEN_FLAGS: [(&str, &[&str]); 6] = [
    (
        "shared",
        &[
            "--after",
            "--duration",
            "--fail-if-grown",
            "--fail-if-kept",
            "--fail-if-over",
            "--fail-if-plain",
            "--fail-if-stray",
            "--format",
            "--from",
            "--help",
            "--hooks",
            "--junit",
            "--output",
            "--since",
            "--strict",
            "-h",
        ],
    ),
    (
        "record",
        &[
            "--capability",
            "--device",
            "--duration",
            "--folder",
            "--help",
            "--hooks",
            "--max-events-bytes",
            "--observe-after-ms",
            "--one-of",
            "--output",
            "--strict",
            "-h",
        ],
    ),
    (
        "report",
        &[
            "--allow-partial",
            "--format",
            "--help",
            "--max-events-bytes",
            "--metrics",
            "--since",
            "--strict",
            "-h",
        ],
    ),
    (
        "activity",
        &[
            "--allow-partial",
            "--bins",
            "--format",
            "--help",
            "--pool-windows",
            "-h",
        ],
    ),
    (
        "doctor",
        &[
            "--capability",
            "--format",
            "--help",
            "--hooks",
            "--load-check",
            "-h",
        ],
    ),
    ("pack", &["--help", "--output", "-h"]),
];
const FROZEN_FORMAT_VALUES: [(&str, &[&str]); 4] = [
    ("doctor", &["text", "json"]),
    ("shared", &["text", "json"]),
    ("report", &["text", "json", "markdown"]),
    ("activity", &["text", "json"]),
];
const FROZEN_NOVALUE_FLAGS: [&str; 7] = [
    "--help",
    "--allow-partial",
    "--load-check",
    "--metrics",
    "--strict",
    "-h",
    "--pool-windows",
];
const MAN_VERBS: [&str; 6] = ["shared", "record", "report", "activity", "doctor", "pack"];

fn frozen_flags(verb: &str) -> &'static [&'static str] {
    FROZEN_FLAGS
        .iter()
        .find(|(name, _)| *name == verb)
        .map(|(_, flags)| *flags)
        .expect("tabled verb")
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn scripts_dir() -> PathBuf {
    manifest_dir().join("scripts")
}

fn run(bin: &Path, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("cannot run {}: {err}", bin.display()))
}

fn run_help(bin: &Path, verb: &str) -> String {
    let mut args = Vec::new();
    if !verb.is_empty() {
        args.push(verb);
    }
    args.push("--help");
    let out = run(bin, &args);
    assert_eq!(out.status.code(), Some(0), "{verb:?} --help exits");
    assert!(out.stderr.is_empty(), "{verb:?} --help is quiet");
    let text = String::from_utf8(out.stdout).expect("--help is UTF-8");
    assert!(!text.trim().is_empty(), "{verb:?} --help prints");
    text
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

/// The version string as the binary itself reports it.
fn live_version(bin: &Path) -> String {
    let out = run(bin, &["version"]);
    assert_eq!(out.status.code(), Some(0), "version exits");
    let text = String::from_utf8(out.stdout).expect("version is UTF-8");
    assert!(!text.trim().is_empty(), "version prints");
    text.trim().to_string()
}

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-generators-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn is_long_start(byte: u8) -> bool {
    byte.is_ascii_lowercase()
}

fn is_long_rest(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte == b'-'
}

/// Long flags in text, mirroring `--[a-z][a-z-]*`.
fn long_flags(text: &str) -> BTreeSet<String> {
    let bytes = text.as_bytes();
    let mut found = BTreeSet::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && is_long_start(bytes[i + 2]) {
            let mut end = i + 3;
            while end < bytes.len() && is_long_rest(bytes[end]) {
                end += 1;
            }
            found.insert(text[i..end].to_string());
            i = end;
        } else {
            i += 1;
        }
    }
    found
}

/// Value-taking vs bare flags from the usage synopsis: a flag
/// followed by a metavariable takes a value, a flag followed by
/// another flag, a bracket, or nothing stands bare.
fn synopsis_arity(text: &str, verb: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let para = text.split("\n\n").next().unwrap_or("").replace('\n', " ");
    assert!(para.contains("usage:"), "no synopsis for {verb}");
    let bytes = para.as_bytes();
    let mut takes_value = BTreeSet::new();
    let mut bare = BTreeSet::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && is_long_start(bytes[i + 2]) {
            let mut end = i + 3;
            while end < bytes.len() && is_long_rest(bytes[end]) {
                end += 1;
            }
            let boundary =
                end == bytes.len() || bytes[end].is_ascii_whitespace() || bytes[end] == b']';
            let flag = para[i..end].to_string();
            if boundary {
                let rest: Vec<&str> = para[end..].split_whitespace().collect();
                if rest
                    .first()
                    .is_some_and(|word| !word.starts_with(['-', '[', ']']))
                {
                    takes_value.insert(flag);
                } else {
                    bare.insert(flag);
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    (takes_value, bare)
}

/// The closed `--format` enum from a verb’s synopsis bracket.
fn format_values_from_synopsis(text: &str) -> BTreeSet<String> {
    let para = text.split("\n\n").next().unwrap_or("").replace('\n', " ");
    let open = "[--format ";
    let start = para
        .find(open)
        .unwrap_or_else(|| panic!("no [--format ...] bracket in synopsis: {para:?}"))
        + open.len();
    let rest = &para[start..];
    let end = rest
        .find(']')
        .unwrap_or_else(|| panic!("unterminated [--format bracket: {para:?}"));
    rest[..end].split('|').map(str::to_string).collect()
}

fn check_format_values(verb: &str, live: &BTreeSet<String>) {
    let frozen: BTreeSet<&str> = FROZEN_FORMAT_VALUES
        .iter()
        .find(|(name, _)| *name == verb)
        .unwrap_or_else(|| panic!("no frozen --format values for {verb}"))
        .1
        .iter()
        .copied()
        .collect();
    let seen: BTreeSet<&str> = live.iter().map(String::as_str).collect();
    assert!(
        seen == frozen,
        "memveil {verb}: --format offers {seen:?} vs frozen {frozen:?}"
    );
}

fn usage_verbs(top_help: &str) -> BTreeSet<String> {
    let open = "usage: memveil <";
    let start = top_help.find(open).expect("usage line") + open.len();
    let end = top_help[start..].find('>').expect("usage close") + start;
    top_help[start..end]
        .split('|')
        .map(str::to_string)
        .collect()
}

/// The escaping contract `gen-man.py` implements.
fn roff(line: &str) -> String {
    let out = line.replace('\\', "\\(rs");
    if out.starts_with('.') || out.starts_with('\'') {
        format!("\\&{out}")
    } else {
        out
    }
}

fn on_path(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

#[test]
fn both_spellings_print_the_package_version() {
    let bin = bin();
    let dash = run(&bin, &["--version"]);
    assert_eq!(dash.status.code(), Some(0), "--version exits");
    let verb = run(&bin, &["version"]);
    assert_eq!(verb.status.code(), Some(0), "version exits");
    assert!(!dash.stdout.is_empty(), "--version prints");
    assert_eq!(dash.stdout, verb.stdout, "--version and version agree");
    assert_eq!(
        String::from_utf8(dash.stdout).expect("--version is UTF-8"),
        format!("memveil-{}\n", env!("CARGO_PKG_VERSION")),
        "version carries the package version"
    );
}

#[test]
fn frozen_verbs_match_top_help() {
    let bin = bin();
    let top_help = run_help(&bin, "");
    let live = usage_verbs(&top_help);
    let frozen: BTreeSet<String> = FROZEN_VERBS.iter().map(ToString::to_string).collect();
    assert_eq!(
        live, frozen,
        "new/renamed verb: live {live:?} vs frozen {frozen:?}"
    );
    // Reverse direction: every long flag top --help names must
    // be frozen, so a newly added top flag fails. The short ones
    // are bound by the live guard below.
    let live_flags = long_flags(&top_help);
    let mut want: BTreeSet<String> = FROZEN_TOP_FLAGS.iter().map(ToString::to_string).collect();
    want.remove("-V");
    want.remove("-h");
    want.extend(FROZEN_TOP_EXAMPLE_FLAGS.iter().map(ToString::to_string));
    assert_eq!(
        live_flags, want,
        "top --help names {live_flags:?} vs frozen {want:?}"
    );
    for flag in FROZEN_TOP_FLAGS {
        let out = run(&bin, &[flag]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "top-level {flag} stopped working"
        );
    }
}

#[test]
fn frozen_flags_match_verb_help() {
    // -h is bound by the live guard, not by --help text: it
    // appears in neither the help body nor the synopsis.
    // Verb bodies likewise never spell `--help` literally
    // (unlike top --help, whose per-verb pointers do): --help
    // itself stays bound by run_help's live exit-0 run, -h by
    // short_help_flag_works_live, while the equality below pins
    // the spelled-out remainder; the explicit non-membership
    // fails loudly if a verb body ever names it.
    let bin = bin();
    for (verb, _) in FROZEN_FLAGS {
        let live = long_flags(&run_help(&bin, verb));
        assert!(
            !live.contains("--help"),
            "memveil {verb}: body names --help literally: {live:?}"
        );
        let mut want: BTreeSet<String> =
            frozen_flags(verb).iter().map(ToString::to_string).collect();
        want.remove("--help");
        want.remove("-h");
        assert_eq!(
            live, want,
            "memveil {verb}: --help names {live:?} vs frozen {want:?}"
        );
    }
}

#[test]
fn short_help_flag_works_live() {
    let bin = bin();
    let top = run(&bin, &["-h"]);
    assert_eq!(top.status.code(), Some(0), "top -h exits");
    for (verb, _) in FROZEN_FLAGS {
        let out = run(&bin, &[verb, "-h"]);
        assert_eq!(out.status.code(), Some(0), "{verb} -h exits");
    }
}

#[test]
fn frozen_value_arity_matches_synopsis() {
    let bin = bin();
    let novalue: BTreeSet<&str> = FROZEN_NOVALUE_FLAGS.into_iter().collect();
    for (verb, _) in FROZEN_FLAGS {
        let (takes_value, bare) = synopsis_arity(&run_help(&bin, verb), verb);
        for flag in frozen_flags(verb) {
            if *flag == "--help" || *flag == "-h" {
                continue;
            }
            if novalue.contains(flag) {
                assert!(
                    bare.contains(*flag),
                    "memveil {verb}: frozen-novalue {flag} shows a value"
                );
            } else {
                assert!(
                    takes_value.contains(*flag),
                    "memveil {verb}: {flag} lost its synopsis value"
                );
            }
        }
    }
}

#[test]
fn frozen_format_values_match_synopsis() {
    let bin = bin();
    for (verb, flags) in FROZEN_FLAGS {
        let has_format = FROZEN_FORMAT_VALUES.iter().any(|(name, _)| *name == verb);
        assert_eq!(
            flags.contains(&"--format"),
            has_format,
            "{verb} --format roster"
        );
        if has_format {
            let live = format_values_from_synopsis(&run_help(&bin, verb));
            check_format_values(verb, &live);
        }
    }
}

#[test]
fn format_guard_catches_extra_value() {
    // Negative control for the closed --format enum: an
    // in-memory synopsis offering xml must fail the guard,
    // naming the verb, the flag, and the extra value.
    let live = format_values_from_synopsis(concat!(
        "usage: memveil report [--format ",
        "text|json|markdown|xml] DIR"
    ));
    assert_eq!(
        live,
        BTreeSet::from([
            "text".to_string(),
            "json".to_string(),
            "markdown".to_string(),
            "xml".to_string(),
        ])
    );
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        check_format_values("report", &live);
    }));
    assert!(caught.is_err(), "extra --format value must fail");
    let message = caught
        .unwrap_err()
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    for token in ["report", "--format", "xml"] {
        assert!(message.contains(token), "guard names {token}: {message}");
    }
}

/// What the generator read from the help, through python3 without
/// importing by module name (the script keeps its CLI filename).
fn generator_surface(script: &Path) -> Vec<(String, Vec<String>)> {
    const PROBE: &str = r#"
import importlib.util
import sys
from importlib.machinery import SourceFileLoader
sys.dont_write_bytecode = True
loader = SourceFileLoader("mvgencomp", sys.argv[1])
spec = importlib.util.spec_from_loader("mvgencomp", loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
found = module.Surface(sys.argv[2])
print("VERBS=" + ",".join(found.names))
print("TOP=" + ",".join(found.top_flags))
print("SOURCES=" + ",".join(found.sources))
for name, verb in found.verbs.items():
    print("FLAGS:" + name + "=" + ",".join(sorted(verb.options)))
    if "--format" in verb.options:
        print("FORMAT:" + name + "=" + ",".join(verb.values("--format")))
    for option, (word, _) in verb.options.items():
        if not word:
            print("NOVALUE=" + option)
        if word in module.DIRECTORIES:
            print("DIRECTORY=" + name + " " + option)
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(PROBE)
        .arg(script)
        .arg(bin())
        .output()
        .expect("python3 runs the probe");
    let noise = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "probe exits: {noise}");
    let text = String::from_utf8(out.stdout).expect("probe prints UTF-8");
    text.lines()
        .map(|line| {
            let (key, values) = line.split_once('=').expect("KEY=values line");
            let items = values.split(',').map(str::to_string).collect();
            (key.to_string(), items)
        })
        .collect()
}

#[test]
fn generator_surface_matches_pins() {
    let script = scripts_dir().join("gen-completions.py");
    let dumped = generator_surface(&script);
    let get = |key: &str| {
        let mut found = dumped.iter().filter(|(name, _)| name == key);
        let (_, values) = found.next().unwrap_or_else(|| panic!("probe lacks {key}"));
        assert!(found.next().is_none(), "{key} twice");
        values.clone()
    };
    let all = |key: &str| -> BTreeSet<&str> {
        let rows = dumped.iter().filter(|(name, _)| name == key);
        rows.map(|(_, values)| values[0].as_str()).collect()
    };
    assert_eq!(get("VERBS"), FROZEN_VERBS, "verbs");
    assert_eq!(get("TOP"), FROZEN_TOP_FLAGS, "top flags");
    assert_eq!(get("SOURCES"), FROZEN_SOURCES, "sources");
    for (verb, flags) in FROZEN_FLAGS {
        assert_eq!(get(&format!("FLAGS:{verb}")), flags, "flags of {verb}");
    }
    let formats = dumped.iter().filter(|(key, _)| key.starts_with("FORMAT:"));
    assert_eq!(formats.count(), FROZEN_FORMAT_VALUES.len(), "--format");
    for (verb, formats) in FROZEN_FORMAT_VALUES {
        let found = get(&format!("FORMAT:{verb}"));
        assert_eq!(found, formats, "{verb} --format values");
    }
    assert_eq!(all("NOVALUE"), BTreeSet::from(FROZEN_NOVALUE_FLAGS));
    let directories = FROZEN_DIRECTORIES.map(|(verb, option)| format!("{verb} {option}"));
    let directories: BTreeSet<&str> = directories.iter().map(String::as_str).collect();
    assert_eq!(all("DIRECTORY"), directories);
}

fn gen_man(script: &Path, bin: &Path, out: &Path) {
    assert!(script.is_file(), "missing {}", script.display());
    let status = Command::new(script)
        .arg("--binary")
        .arg(bin)
        .arg("--out")
        .arg(out)
        .status()
        .unwrap_or_else(|err| panic!("cannot run {}: {err}", script.display()));
    assert!(status.success(), "gen-man exits");
}

#[test]
fn gen_man_embeds_current_help() {
    let bin = bin();
    let script = scripts_dir().join("gen-man.py");
    let dir = tmp_dir("man");
    let out = dir.join("man");
    gen_man(&script, &bin, &out);
    let mut names: Vec<String> = std::fs::read_dir(&out)
        .expect("gen-man writes the out dir")
        .map(|entry| entry.expect("dir entry").file_name())
        .map(|name| name.to_str().expect("UTF-8 name").to_string())
        .collect();
    names.sort();
    let mut want = vec!["memveil.1".to_string()];
    want.extend(MAN_VERBS.iter().map(|verb| format!("memveil-{verb}.1")));
    want.sort();
    assert_eq!(names, want, "gen-man wrote {names:?}");
    let version = live_version(&bin);
    let mut pages = vec![("".to_string(), "memveil.1".to_string())];
    pages.extend(
        MAN_VERBS
            .iter()
            .map(|verb| (verb.to_string(), format!("memveil-{verb}.1"))),
    );
    for (verb, name) in pages {
        let text = std::fs::read_to_string(out.join(&name)).expect("page reads back");
        let title = if verb.is_empty() {
            "MEMVEIL".to_string()
        } else {
            format!("MEMVEIL-{}", verb.to_uppercase())
        };
        // The version lives on the .TH line only: a stray
        // version token anywhere else must not satisfy this pin.
        let head = text.lines().next().unwrap_or("");
        assert_eq!(
            head,
            format!(".TH {title} 1 \"\" \"{version}\" \"User Commands\""),
            "{name} .TH line"
        );
        assert!(
            text.contains("Generated by scripts/gen-man.py"),
            "{name} provenance"
        );
        for line in run_help(&bin, &verb).lines() {
            // The heading of man stands for this one.
            if line.starts_with("Exit codes") {
                continue;
            }
            assert!(
                text.contains(&roff(line)),
                "{name} drifts from --help at {line:?}"
            );
        }
        let titles: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix(".SH "))
            .collect();
        for title in [
            "NAME",
            "SYNOPSIS",
            "DESCRIPTION",
            "EXAMPLES",
            "EXIT STATUS",
            "FILES",
            "SEE ALSO",
        ] {
            let found = titles.iter().filter(|found| **found == title);
            assert_eq!(found.count(), 1, "{name}: {title}");
        }
        let own = verb.is_empty() || titles.contains(&"OPTIONS");
        assert!(own, "{name} has no options");
        assert_eq!(titles.contains(&"SOURCES"), verb == "record", "{name}");
        let also = text.split_once(".SH SEE ALSO\n").expect("the last part").1;
        for other in MAN_VERBS {
            let line = format!(".BR memveil-{other} (1)");
            assert_eq!(also.contains(&line), other != verb, "{name}: {other}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Verb, code and meaning of each row of the exit codes in a man page.
fn exits_of_man(page: &str) -> Vec<(String, String, String)> {
    let part = page
        .split_once(".SH EXIT STATUS\n.nf\n")
        .expect("the part")
        .1;
    let part = part.split_once("\n.fi").expect("its end").0;
    let mut rows: Vec<(String, String, String)> = Vec::new();
    let mut verb = "";
    for line in part.lines().filter(|line| !line.is_empty()) {
        if let Some(more) = line.strip_prefix("     ") {
            let last = rows.last_mut().expect("a row before");
            last.2 = format!("{} {more}", last.2);
        } else if let Some(row) = line.strip_prefix("  ") {
            let (code, text) = row.split_once("  ").expect("two columns");
            rows.push((verb.into(), code.into(), text.into()));
        } else {
            verb = line.strip_suffix(':').expect("a title");
        }
    }
    rows
}

#[test]
fn one_table_of_exit_codes() {
    let dir = tmp_dir("exits");
    gen_man(&scripts_dir().join("gen-man.py"), &bin(), &dir.join("man"));
    let page = std::fs::read_to_string(manifest_dir().join("docs/support.md")).expect("the page");
    let part = page.split_once("\n## Exit codes\n").expect("the part").1;
    let part = part.split("\n## ").next().expect("its end");
    let rows = part.lines().filter(|line| line.starts_with("| ")).skip(1);
    let on_page: Vec<_> = rows
        .map(|line| {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            assert_eq!(cells.len(), 3, "{line}");
            let verb = cells[0].replace('`', "");
            (verb, cells[1].to_string(), cells[2].to_string())
        })
        .collect();
    // Six codes for all, then those of each verb.
    for verb in MAN_VERBS {
        let name = format!("memveil {verb}");
        assert!(on_page.iter().any(|row| row.0 == name), "{name}");
    }
    // Each verb with --since says what its code means when the two do not fit.
    let since = |verb: &str, code: &str, says: &str| {
        let row = on_page.iter().find(|row| row.0 == verb && row.1 == code);
        row.expect("the row").2.contains(says)
    };
    assert!(since("memveil shared", "4", "--since cannot be compared"));
    assert!(since("memveil report", "4", "cannot be compared"));
    let mut pages = 0;
    for entry in std::fs::read_dir(dir.join("man")).expect("the pages") {
        let path = entry.expect("a page").path();
        let text = std::fs::read_to_string(&path).expect("reads");
        assert_eq!(exits_of_man(&text), on_page, "{}", path.display());
        pages += 1;
    }
    assert_eq!(pages, 1 + MAN_VERBS.len());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gen_man_deterministic() {
    let bin = bin();
    let script = scripts_dir().join("gen-man.py");
    let dir = tmp_dir("det");
    let first = dir.join("a");
    let second = dir.join("b");
    gen_man(&script, &bin, &first);
    gen_man(&script, &bin, &second);
    let names: Vec<String> = std::fs::read_dir(&first)
        .expect("first run writes")
        .map(|entry| entry.expect("dir entry").file_name())
        .map(|name| name.to_str().expect("UTF-8 name").to_string())
        .collect();
    assert!(!names.is_empty(), "gen-man wrote nothing");
    for name in &names {
        assert_eq!(
            std::fs::read(first.join(name)).expect("first page"),
            std::fs::read(second.join(name)).expect("second page"),
            "gen-man output for {name} is not deterministic"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn gen_completions(script: &Path, out: &Path) {
    assert!(script.is_file(), "missing {}", script.display());
    let status = Command::new(script)
        .arg("--binary")
        .arg(bin())
        .arg("--out")
        .arg(out)
        .status()
        .unwrap_or_else(|err| panic!("cannot run {}: {err}", script.display()));
    assert!(status.success(), "gen-completions exits");
}

#[test]
fn gen_completions_covers_frozen() {
    let script = scripts_dir().join("gen-completions.py");
    let dir = tmp_dir("comp");
    let out = dir.join("comp");
    gen_completions(&script, &out);
    let mut names: Vec<String> = std::fs::read_dir(&out)
        .expect("gen-completions writes the out dir")
        .map(|entry| entry.expect("dir entry").file_name())
        .map(|name| name.to_str().expect("UTF-8 name").to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["_memveil".to_string(), "memveil".to_string()],
        "gen-completions wrote {names:?}"
    );
    let bash = std::fs::read_to_string(out.join("memveil")).expect("bash reads back");
    assert!(
        bash.contains("generated by scripts/gen-completions.py"),
        "bash provenance"
    );
    assert!(bash.contains("complete -F _memveil"), "bash registers");
    let zsh = std::fs::read_to_string(out.join("_memveil")).expect("zsh reads back");
    assert!(zsh.starts_with("#compdef memveil"), "zsh header");
    for verb in FROZEN_VERBS {
        assert!(bash.contains(verb), "bash lacks verb {verb}");
        assert!(zsh.contains(verb), "zsh lacks verb {verb}");
    }
    for flag in FROZEN_TOP_FLAGS {
        assert!(bash.contains(flag), "bash lacks {flag}");
        assert!(zsh.contains(flag), "zsh lacks {flag}");
    }
    for (verb, _) in FROZEN_FLAGS {
        for flag in frozen_flags(verb) {
            assert!(bash.contains(flag), "bash lacks memveil {verb} {flag}");
            assert!(zsh.contains(flag), "zsh lacks memveil {verb} {flag}");
        }
    }
    assert!(on_path("bash"), "needs bash");
    let status = Command::new("bash")
        .arg("-n")
        .arg(out.join("memveil"))
        .status()
        .expect("bash -n runs");
    assert!(status.success(), "bash parses the completion");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gen_completions_zsh_format_action() {
    // The zsh _arguments spec for --format must carry the enum
    // as its action (`:name:(values)`): with a single colon zsh
    // parses the values as the message and offers nothing.
    // Exact-form pin; runs without zsh.
    let script = scripts_dir().join("gen-completions.py");
    let dir = tmp_dir("zsh");
    let out = dir.join("comp");
    gen_completions(&script, &out);
    let zsh = std::fs::read_to_string(out.join("_memveil")).expect("zsh reads back");
    for (verb, formats) in FROZEN_FORMAT_VALUES {
        let branch = zsh
            .split_once(&format!("        {verb})\n"))
            .and_then(|(_, tail)| tail.split_once("            ;;"))
            .unwrap_or_else(|| panic!("zsh has no {verb} completion branch"))
            .0;
        let action = format!("]:value:({})'", formats.join(" "));
        let branch = branch.lines().find(|line| line.contains("'--format=["));
        let branch = branch.unwrap_or_else(|| panic!("{verb} has no --format"));
        assert!(
            branch.contains(&action),
            "{verb} zsh --format action: {branch}"
        );
    }
    // A list with commas; a directory where one is wanted.
    let sources = FROZEN_SOURCES.map(|source| format!("\"(io){source}\""));
    let list = format!(
        ":source: _values -s , source {} \"({})io\"'",
        sources.join(" "),
        FROZEN_SOURCES.join(" ")
    );
    assert_eq!(zsh.matches(&list).count(), 2, "record and doctor");
    // Limits for several modules: offered again.
    let again: Vec<_> = zsh
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("'*--"))
        .filter_map(|line| line.split('=').next())
        .collect();
    assert_eq!(
        again,
        ["folder", "fail-if-grown", "fail-if-kept", "fail-if-plain"]
    );
    let directories = zsh.matches("]:directory:_files -/'").count();
    assert_eq!(directories, FROZEN_DIRECTORIES.len());
    let files = zsh.matches("'--hooks=[names of kernel functions to try first]:file:_files'");
    assert_eq!(files.count(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gen_completions_bash_functional() {
    // Drive the generated _memveil function directly: stub out
    // `complete`, set COMP_WORDS/COMP_CWORD, read back COMPREPLY.
    // Proves the completion table, not just file tokens.
    assert!(on_path("bash"), "needs bash");
    let script = scripts_dir().join("gen-completions.py");
    let dir = tmp_dir("bash");
    let out = dir.join("comp");
    gen_completions(&script, &out);
    let driver = dir.join("drive.sh");
    std::fs::write(
        &driver,
        "complete() { :; }\n\
         source \"$1\"\n\
         shift\n\
         cword=\"$1\"\n\
         shift\n\
         COMP_WORDS=(\"$@\")\n\
         COMP_CWORD=\"$cword\"\n\
         COMPREPLY=()\n\
         _memveil\n\
         printf '%s\\n' \"${COMPREPLY[@]}\"\n",
    )
    .expect("driver writes");
    let comp = out.join("memveil");
    let complete = |words: &[&str], cword: u32| {
        let mut cmd = Command::new("bash");
        cmd.arg(&driver).arg(&comp).arg(cword.to_string());
        for word in words {
            cmd.arg(word);
        }
        let done = cmd.output().expect("bash drives the completion");
        assert_eq!(done.status.code(), Some(0), "drive exits");
        let noise = String::from_utf8_lossy(&done.stderr);
        assert!(
            noise.is_empty(),
            "sourcing the completion is quiet: {noise}"
        );
        let text = String::from_utf8(done.stdout).expect("replies are UTF-8");
        let mut replies: Vec<String> = text
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        replies.sort();
        replies
    };
    let sorted = |items: &[&str]| {
        let mut owned: Vec<String> = items.iter().map(ToString::to_string).collect();
        owned.sort();
        owned
    };
    assert_eq!(complete(&["memveil", ""], 1), sorted(&FROZEN_VERBS));
    assert_eq!(complete(&["memveil", "-"], 1), sorted(&FROZEN_TOP_FLAGS));
    for (verb, flags) in FROZEN_FLAGS {
        assert_eq!(
            complete(&["memveil", verb, "-"], 2),
            sorted(flags),
            "{verb} bash flags"
        );
    }
    assert_eq!(
        complete(&["memveil", "report", "--for"], 2),
        vec!["--format".to_string()]
    );
    assert!(
        complete(
            &["memveil", "shared", "--fail-if-kept", "0:a", "--fail-if-k"],
            4
        )
        .iter()
        .eq(["--fail-if-kept"])
    );
    // Pin the report --allow-partial token through the live
    // completion table, not just file tokens.
    assert_eq!(
        complete(&["memveil", "report", "--allow"], 2),
        vec!["--allow-partial".to_string()]
    );
    for (verb, formats) in FROZEN_FORMAT_VALUES {
        assert_eq!(
            complete(&["memveil", verb, "--format", ""], 3),
            sorted(formats),
            "{verb} bash --format values"
        );
    }
    assert!(complete(&["memveil", "record", "--format", ""], 3).is_empty());
    assert!(complete(&["memveil", "bogus", "--"], 2).is_empty());
    assert_eq!(complete(&["memveil", "help", "rec"], 2), ["record"]);
    // Bash makes three words of --format=json.
    assert_eq!(
        complete(&["memveil", "shared", "--format", "="], 3),
        ["json", "text"]
    );
    assert_eq!(
        complete(&["memveil", "shared", "--format", "=", "j"], 4),
        ["json"]
    );
    for verb in ["record", "doctor"] {
        let list = |word: &str| complete(&["memveil", verb, "--capability", word], 3);
        let mut all = FROZEN_SOURCES.to_vec();
        all.push("io");
        assert_eq!(list(""), sorted(&all), "{verb}");
        assert_eq!(list("cen"), ["census"]);
        // After a comma: those that are not there yet, and not io.
        assert_eq!(
            list("census,m"),
            ["census,mapping-inventory", "census,mapping-lifecycle"]
        );
        assert_eq!(list("census,").len(), FROZEN_SOURCES.len() - 1);
        assert!(list("census,cen").is_empty());
        assert!(list("dma-paths,i").is_empty());
        assert!(list("io,").is_empty());
    }
    std::fs::create_dir_all(dir.join("place/a dir")).expect("a directory");
    std::fs::write(dir.join("place/file"), "").expect("a file");
    let place = format!("{}/", dir.join("place").display());
    for (verb, option) in FROZEN_DIRECTORIES {
        let found = complete(&["memveil", verb, option, &place], 3);
        assert_eq!(found, [format!("{place}a dir")], "{verb} {option}");
    }
    for verb in ["shared", "record", "doctor"] {
        let mut found = complete(&["memveil", verb, "--hooks", &place], 3);
        found.sort();
        let want = ["a dir", "file"].map(|name| format!("{place}{name}"));
        assert_eq!(found, want, "{verb}");
    }
    for verb in ["report", "activity"] {
        let found = complete(&["memveil", verb, &place], 2);
        assert_eq!(found, [format!("{place}a dir")], "{verb}");
    }
    // After -- there is a command, not an option of memveil.
    let command = complete(&["memveil", "shared", "--", "bas"], 3);
    assert!(command.iter().any(|name| name == "bash"), "{command:?}");
    assert!(complete(&["memveil", "shared", "--", "x", "--"], 4).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gen_completions_zsh_syntax() {
    assert!(on_path("zsh"), "needs zsh");
    let script = scripts_dir().join("gen-completions.py");
    let dir = tmp_dir("zshsyn");
    let out = dir.join("comp");
    gen_completions(&script, &out);
    let status = Command::new("zsh")
        .arg("-n")
        .arg(out.join("_memveil"))
        .status()
        .expect("zsh -n runs");
    assert!(status.success(), "zsh parses the completion");
    let _ = std::fs::remove_dir_all(&dir);
}
