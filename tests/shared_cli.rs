// SPDX-License-Identifier: GPL-3.0-or-later
//! `memveil shared` as a program. Without root it records the two sources
//! that need no privilege, so most tests run anywhere with kernel BTF.

use memveil::model::{
    encode::{canonical_commitment, encode_session},
    session::{Session, parse_session},
    validate::COMMITMENT_MISSING,
};
use memveil::platform::hash::sha256_hex;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-shared-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn memveil() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_memveil"));
    command.stdin(Stdio::null());
    command
}

fn shared(output: &Path, args: &[&str]) -> Command {
    let mut command = memveil();
    command
        .args(["shared", "--output"])
        .arg(output)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(output: &Path, args: &[&str]) -> Output {
    shared(output, args).output().expect("runs")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Whether the screen gives the one answer for a machine without memory
/// encryption. Otherwise it has the lines about sharing.
fn one_answer(text: &str) -> bool {
    let one = text.contains("\nSHARED WITH THE HOST  ");
    assert_ne!(one, text.contains("\nSHARED AT THE END "), "{text}");
    assert_ne!(one, text.contains("\nGIVEN BACK LATE "), "{text}");
    assert_ne!(
        one,
        text.contains("\nSHARED DURING THE RECORDING\n"),
        "{text}"
    );
    one
}

fn is_root() -> bool {
    // SAFETY: no arguments, cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn usage_errors_refuse_before_recording() {
    let at = dir("usage");
    let cap = at.join("cap");
    let cases: [&[&str]; 11] = [
        &["--duration", "5", "--", "true"],
        &["--duration", "0"],
        &["--duration", "x"],
        &["--after", "0", "--", "true"],
        &["--after", "301", "--", "true"],
        &["--after", "5"],
        &["--"],
        &["--format", "xml"],
        &["--bogus"],
        &["true"],
        &["--output", ""],
    ];
    for args in cases {
        let got = run(&cap, args);
        assert_eq!(got.status.code(), Some(2), "{args:?}: {}", err(&got));
        assert!(err(&got).starts_with("memveil shared: "), "{}", err(&got));
        assert!(!cap.exists(), "{args:?}");
    }
}

#[test]
fn missing_command_is_a_usage_error() {
    let at = dir("missing");
    let cap = at.join("cap");
    let plain = at.join("not-executable");
    std::fs::write(&plain, "x").unwrap();
    let not_there = at.join("secret-name");
    let cases = [
        (not_there.to_str().unwrap(), "was not found"),
        ("memveil-no-such-command", "was not found"),
        ("", "was not found"),
        (plain.to_str().unwrap(), "cannot be executed"),
        (at.to_str().unwrap(), "cannot be executed"),
    ];
    for (command, why) in cases {
        let got = run(&cap, &["--", command, "planted-argument"]);
        assert_eq!(got.status.code(), Some(2), "{command}: {}", err(&got));
        assert!(err(&got).contains(why), "{command}: {}", err(&got));
        for private in ["planted-argument", "secret-name", "no-such-command"] {
            assert!(!err(&got).contains(private), "{}", err(&got));
        }
        assert!(got.stdout.is_empty());
        assert!(!cap.exists(), "recorded for {command}");
    }
}

/// Only the start itself shows that nothing can run this file.
#[test]
fn a_command_that_cannot_start_ends_the_recording_at_once() {
    use std::os::unix::fs::PermissionsExt;
    let at = dir("no-interpreter");
    let script = at.join("script");
    std::fs::write(&script, "#!/memveil/no/such/interpreter\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let start = Instant::now();
    let got = run(&at.join("cap"), &["--", script.to_str().unwrap()]);
    assert_eq!(got.status.code(), Some(1), "{}", err(&got));
    let kept = "the recording without the command was kept";
    assert!(err(&got).contains(kept), "{}", err(&got));
    // Nobody waits for the end of what never ran.
    assert!(
        start.elapsed() < Duration::from_secs(12),
        "{:?}",
        start.elapsed()
    );
}

/// The output could not be made either: nothing records when the check is gone.
#[test]
fn a_folder_that_is_not_there_refuses_before_recording() {
    let at = dir("folder");
    std::fs::write(at.join("secret-file"), "").unwrap();
    let output = at.join("none/cap");
    for (name, what) in [
        ("secret-gone", "does not exist"),
        ("secret-file", "is not a directory"),
    ] {
        for (verb, option, more) in [
            ("shared", "--fail-if-plain", &[][..]),
            ("record", "--folder", &["--capability", "exposure-context"]),
        ] {
            let mut command = memveil();
            command.arg(verb).arg("--output").arg(&output).args(more);
            let got = command.arg(option).arg(at.join(name)).output().unwrap();
            assert_eq!(got.status.code(), Some(2), "{verb}: {}", err(&got));
            let text = err(&got);
            let want = format!("{option}: folder 1 of the command line {what}\n");
            assert!(text.contains(&want), "{text}");
            assert!(text.contains("code: folder-missing\n"), "{text}");
            assert!(!text.contains("secret"), "{text}");
        }
    }
    std::fs::remove_dir_all(&at).unwrap();
}

/// A limit that nobody can judge, a recording that is refused, and a file that
/// is there already.
#[test]
fn a_file_for_test_frameworks_has_every_limit() {
    let at = dir("junit");
    let file = at.join("limits.xml");
    let words = ["--junit", file.to_str().unwrap(), "--fail-if-over", "0"];
    let none = run(&at.join("none/cap"), &words);
    assert_eq!(none.status.code(), Some(3), "{}", err(&none));
    let text = std::fs::read_to_string(&file).expect("written");
    assert!(
        text.contains(" tests=\"2\" failures=\"0\" errors=\"2\" "),
        "{text}"
    );
    assert!(
        text.contains("the directory above it does not exist"),
        "{text}"
    );
    let there = run(&at.join("cap"), &words);
    assert_eq!(there.status.code(), Some(3), "{}", err(&there));
    assert!(err(&there).contains("code: output-exists\n"));
    assert!(!at.join("cap").exists());
    std::fs::remove_file(&file).unwrap();
    let mut command = shared(&at.join("cap"), &words);
    let got = command
        .args(["--after", "1", "--", "false"])
        .output()
        .unwrap();
    assert!(matches!(got.status.code(), Some(4 | 5)), "{}", err(&got));
    let text = std::fs::read_to_string(&file).expect("written");
    // The recording, the limit, and the command that failed.
    assert!(text.contains(" tests=\"3\" "), "{text}");
    assert!(text.contains("name=\"--fail-if-over 0\""), "{text}");
    let last = err(&got).lines().last().unwrap_or_default().to_string();
    let reason = last.rsplit(": ").next().unwrap().to_string();
    assert!(text.contains(&reason), "{last}\n{text}");
    std::fs::remove_dir_all(&at).unwrap();
}

/// As above: a wrong file of names is found before anything records.
#[test]
fn a_wrong_file_of_hook_names_refuses_before_recording() {
    let at = dir("hooks");
    std::fs::write(at.join("secret"), r#"{"kfree": ["a"]}"#).unwrap();
    let output = at.join("none/cap");
    for (name, code) in [
        ("secret-gone", "hooks-file-unreadable"),
        ("secret", "hooks-file-wrong"),
    ] {
        for verb in ["shared", "record", "doctor"] {
            let mut command = memveil();
            command.arg(verb).arg("--hooks").arg(at.join(name));
            if verb != "doctor" {
                command.arg("--output").arg(&output);
            }
            let got = command.output().unwrap();
            assert_eq!(got.status.code(), Some(2), "{verb}: {}", err(&got));
            let text = err(&got);
            assert!(text.contains(&format!("code: {code}\n")), "{text}");
            assert!(
                text.contains(": --hooks: ") && !text.contains("secret"),
                "{text}"
            );
        }
    }
    std::fs::remove_dir_all(&at).unwrap();
}

#[test]
fn bad_since_or_output_refuses_before_recording() {
    let at = dir("output");
    let marker = at.join("ran");
    std::fs::create_dir(at.join("exists")).unwrap();
    std::fs::write(at.join("file"), "x").unwrap();
    symlink(at.join("nowhere"), at.join("dangling")).unwrap();
    for (name, why) in [
        ("exists", "output-exists"),
        ("file", "output-exists"),
        ("dangling", "output-exists"),
        ("none/cap", "output-parent-missing"),
        ("file/cap", "output-parent-missing"),
    ] {
        let got = run(&at.join(name), &["--", "touch", marker.to_str().unwrap()]);
        assert_eq!(got.status.code(), Some(3), "{name}: {}", err(&got));
        let text = err(&got);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{name}: {text}");
        assert_eq!(lines[1], format!("memveil shared: code: {why}"), "{name}");
        assert!(lines[2].starts_with("memveil shared: fix: "), "{text}");
    }
    // Root can write anywhere.
    if !is_root() {
        let closed = at.join("closed");
        std::fs::create_dir(&closed).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o555)).unwrap();
        let got = run(
            &closed.join("cap"),
            &["--", "touch", marker.to_str().unwrap()],
        );
        assert_eq!(got.status.code(), Some(3), "{}", err(&got));
        let why = "memveil shared: cannot create the output: cannot write to the directory above it\nmemveil shared: code: output-denied\nmemveil shared: fix: name a directory that you can write to with --output\n";
        assert_eq!(err(&got), why);
    }
    // An earlier capture that cannot be compared with, whatever the reason.
    let cap = at.join("cap");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/reader/census-pressure-synthetic");
    let damaged = at.join("damaged");
    std::fs::create_dir(&damaged).unwrap();
    std::fs::copy(fixture.join("session.json"), damaged.join("session.json")).unwrap();
    let events = std::fs::read_to_string(fixture.join("events.ndjson")).unwrap();
    std::fs::write(damaged.join("events.ndjson"), events.replacen('1', "2", 1)).unwrap();
    for (name, why) in [
        ("missing", "does not exist"),
        ("file", "is not a directory"),
        ("exists", ""),
        ("damaged", ""),
    ] {
        let old = at.join(name);
        let args = ["--since", old.to_str().unwrap(), "--", "touch"];
        let got = run(&cap, &[&args[..], &[marker.to_str().unwrap()]].concat());
        assert_eq!(got.status.code(), Some(2), "{name}: {}", err(&got));
        let start = "memveil shared: cannot read the earlier capture: ";
        assert!(err(&got).starts_with(start), "{name}: {}", err(&got));
        assert!(err(&got).contains(why), "{name}: {}", err(&got));
        assert!(got.stdout.is_empty() && !cap.exists(), "{name}: recorded");
    }
    // Without the seal over its metadata: lost.
    let bare = at.join("bare");
    edited(&fixture, &bare, |s| s.commitment.clear());
    let got = run(&cap, &["--since", bare.to_str().unwrap()]);
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    assert!(err(&got).contains(COMMITMENT_MISSING), "{}", err(&got));
    let got = run(&cap, &["--since"]);
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    assert!(!cap.exists());
    assert!(!marker.exists(), "the command ran");
    assert!(!at.join("nowhere").exists());
}

/// A copy of the real example as an earlier MemVeil recorded it.
fn older(to: &Path) {
    let from =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reader/exposure-030-live-a");
    std::fs::create_dir(to).unwrap();
    for name in ["session.json", "events.ndjson"] {
        std::fs::copy(from.join(name), to.join(name)).unwrap();
    }
}

const OLDER: &str = concat!(
    "session.json: made by memveil-0.2.0, this is memveil-",
    env!("CARGO_PKG_VERSION"),
    ": read it with that version\n"
);

#[test]
fn since_refuses_an_older_format_before_recording() {
    let at = dir("older");
    let (old, cap, marker) = (at.join("old"), at.join("cap"), at.join("ran"));
    older(&old);
    let since = old.to_str().unwrap();
    let got = run(
        &cap,
        &["--since", since, "--", "touch", marker.to_str().unwrap()],
    );
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    let want = format!("memveil shared: cannot read the earlier capture: {OLDER}");
    assert_eq!(err(&got), want);
    assert!(got.stdout.is_empty() && !cap.exists(), "recorded");
    assert!(!marker.exists(), "the command ran");
}

#[test]
fn every_reader_says_which_program_reads_an_older_recording() {
    let at = dir("older-readers");
    let old = at.join("old");
    older(&old);
    let old = old.to_str().unwrap();
    let new = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/reader/sealed-complete"
    );
    for (args, why) in [
        (&["report", old][..], "report: cannot read capture"),
        (
            &["report", "--allow-partial", old],
            "report: cannot read capture",
        ),
        (
            &["report", "--since", old, new],
            "report: cannot read the earlier capture",
        ),
        (
            &["report", "--since", new, old],
            "report: cannot read the later capture",
        ),
    ] {
        let got = memveil().args(args).output().expect("runs");
        assert_eq!(got.status.code(), Some(2), "{args:?}: {}", err(&got));
        assert_eq!(err(&got), format!("memveil {why}: {OLDER}"), "{args:?}");
        assert!(got.stdout.is_empty(), "{args:?}");
    }
}

/// A copy of a finished capture with other metadata and a valid seal.
fn edited(from: &Path, to: &Path, edit: impl FnOnce(&mut Session)) {
    std::fs::create_dir(to).unwrap();
    std::fs::copy(from.join("events.ndjson"), to.join("events.ndjson")).unwrap();
    let text = std::fs::read(from.join("session.json")).unwrap();
    let mut session = parse_session(&text).expect("parses");
    edit(&mut session);
    if !session.commitment.is_empty() {
        let sealed = canonical_commitment(&session).expect("can be sealed");
        session.commitment = sha256_hex(sealed.as_bytes());
    }
    let text = encode_session(&session).expect("encodes");
    std::fs::write(to.join("session.json"), text).unwrap();
}

/// The block of the screen, up to the empty line behind it.
fn block(text: &str) -> &str {
    let from = text.find("CHANGED SINCE LAST\n").expect(text);
    let rest = &text[from..];
    &rest[..rest.find("\n\n").map_or(rest.len(), |at| at + 1)]
}

fn report_since(old: &Path, new: &Path) -> Output {
    let mut command = memveil();
    command.args(["report", "--since"]).arg(old).arg(new);
    command.output().expect("runs")
}

#[test]
fn since_shows_the_block_of_the_report() {
    let at = dir("since");
    let first = at.join("planted-earlier");
    let got = run(&first, &["--duration", "1"]);
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    assert!(!out(&got).contains("CHANGED SINCE LAST"));
    let bare = at.join("planted-bare");
    edited(&first, &bare, |s| s.exposure.guest_facts = None);
    for (tag, old) in [("facts", &first), ("no-facts", &bare)] {
        let new = at.join(tag);
        let since = old.to_str().unwrap();
        let args = ["--since", since, "--after", "1", "--", "sh", "-c", "exit 3"];
        let got = run(&new, &args);
        let text = out(&got);
        assert_eq!(got.status.code(), Some(0), "{}", err(&got));
        assert!(text.contains("ended with exit status 3"), "{text}");
        let report = report_since(old, &new);
        assert_eq!(report.status.code(), Some(0), "{}", err(&report));
        assert_eq!(block(&text), block(&out(&report)));
        let place = |what: &str| text.find(what).expect(what);
        assert!(place("DEVICE MEMORY") < place("CHANGED SINCE LAST"));
        assert!(place("CHANGED SINCE LAST") < place("It is not attestation"));
        assert!(text.contains("  kernel         same\n"), "{text}");
        let platform = if tag == "facts" {
            "same\n"
        } else {
            // Broken at 78 columns.
            "unknown  the CPU family is missing from one or both\n                          recordings\n"
        };
        assert!(
            text.contains(&format!("  platform       {platform}")),
            "{text}"
        );
        // Nothing of the earlier capture is stored in this one.
        let old_id = std::fs::read(old.join("session.json")).unwrap();
        let old_id = parse_session(&old_id).unwrap().session_id;
        for file in ["session.json", "events.ndjson"] {
            let stored = std::fs::read_to_string(new.join(file)).unwrap();
            assert!(
                !stored.contains("planted") && !stored.contains(&old_id),
                "{file}"
            );
        }
    }
}

#[test]
fn since_another_guest_still_prints_the_screen() {
    let at = dir("other-guest");
    let (first, other) = (at.join("first"), at.join("other"));
    let got = run(&first, &["--duration", "1"]);
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    edited(&first, &other, |s| {
        s.exposure.guest_facts.as_mut().unwrap().cpu_family = "HygonGenuine-24".into();
    });
    // Through a link, as the reports take it too.
    let link = at.join("link");
    symlink(&other, &link).unwrap();
    let since = link.to_str().unwrap();
    let new = at.join("new");
    let got = run(&new, &["--duration", "1", "--since", since]);
    let report = report_since(&other, &new);
    // The report has nothing else to show; here the screen holds.
    assert_eq!(report.status.code(), Some(2), "{}", err(&report));
    assert_eq!(got.status.code(), Some(4), "{}", err(&got));
    let last = "memveil shared: --since: not compared: the guests have different CPU families\n";
    assert!(err(&got).ends_with(last), "{}", err(&got));
    let text = out(&got);
    one_answer(&text);
    for part in ["DEVICE MEMORY", "Saved in "] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let why = "the guests have different CPU families";
    let want = format!("CHANGED SINCE LAST\n  not compared: {why}\n");
    assert_eq!(block(&text), want);
    assert!(err(&report).contains(why), "{}", err(&report));
    let args = ["--duration", "1", "--since", since, "--format", "json"];
    let got = run(&at.join("json"), &args);
    assert_eq!(got.status.code(), Some(4), "{}", err(&got));
    let want = "\"changed_since_last\":{\"status\":\"unknown\",\"reason\":\"other-cpu-family\",";
    assert!(out(&got).contains(want), "{}", out(&got));
}

#[test]
fn prints_the_screen_and_names_what_needs_root() {
    let cap = dir("plain").join("cap");
    let got = run(&cap, &["--duration", "1"]);
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    let text = out(&got);
    for line in ["Memory ", "DISKS", "It is not attestation", "Saved in "] {
        assert!(text.contains(line), "{line}: {text}");
    }
    let ordinary = one_answer(&text);
    let late = "GIVEN BACK LATE       not measured: no workload was given";
    assert_eq!(text.contains(late), !ordinary, "{text}");
    assert!(!text.contains("COMMAND"), "{text}");
    // Root shows nothing more on an ordinary guest.
    let promises = ["The shared total needs root", "Root can show more"];
    assert_eq!(
        promises
            .iter()
            .any(|p| text.contains(&format!("{p}: sudo memveil shared"))),
        !is_root() && !ordinary,
        "{text}"
    );
    // The recorder's own lines stay out.
    assert!(!text.contains("ready session="), "{text}");
    assert!(cap.join("session.json").is_file());
    // The total is unknown on this machine.
    let strict = run(
        &cap.with_file_name("strict"),
        &["--duration", "1", "--strict"],
    );
    assert_eq!(strict.status.code(), Some(4), "{}", err(&strict));
}

/// The program starts itself again as the recorder. That must work without
/// anything beside it, by a relative path, through a link and from `PATH`.
#[test]
fn the_lone_file_records_from_any_place() {
    let at = dir("lone");
    let (home, work) = (at.join("home"), at.join("work"));
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(&work).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_memveil"), home.join("memveil")).unwrap();
    symlink("../home/memveil", work.join("link")).unwrap();
    for (tag, program) in [
        ("relative", "../home/memveil"),
        ("by-link", "./link"),
        ("path", "memveil"),
    ] {
        // Through a shell, so that the program sees the name as it is typed.
        let got = Command::new("sh")
            .args([
                "-c",
                "\"$0\" shared --duration 1 --output \"$1\"",
                program,
                tag,
            ])
            .current_dir(&work)
            .env("PATH", format!("{}:/usr/bin:/bin", home.display()))
            .stdin(Stdio::null())
            .output()
            .expect("runs");
        assert_eq!(got.status.code(), Some(0), "{tag}: {}", err(&got));
        assert!(out(&got).contains("DEVICE MEMORY"), "{tag}: {}", out(&got));
        assert!(work.join(tag).join("session.json").is_file(), "{tag}");
    }
}

#[test]
fn command_line_is_not_stored() {
    let cap = dir("private").join("cap");
    let got = shared(
        &cap,
        &[
            "--after",
            "1",
            "--",
            "sh",
            "-c",
            "exit 3",
            "planted-argument",
        ],
    )
    .env("PLANTED_NAME", "planted-value")
    .output()
    .expect("runs");
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    assert!(
        out(&got).contains("COMMAND               ended with exit status 3"),
        "{}",
        out(&got)
    );
    let session = std::fs::read_to_string(cap.join("session.json")).unwrap();
    // Its end was accepted as the end of the workload, with its status.
    assert!(session.contains("\"exit_status\":\"3\""), "{session}");
    assert!(session.contains("\"completion_latest_ns\""), "{session}");
    assert!(session.contains("\"rejected\":false"), "{session}");
    let events = std::fs::read_to_string(cap.join("events.ndjson")).unwrap();
    for text in [session, events, out(&got), err(&got)] {
        for private in ["planted", "PLANTED", "exit 3"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    }
}

/// The JSON without what only the run itself knows: whether root would help, and
/// where the recording is.
fn told_twice(line: &str) -> String {
    let mut line = line.to_string();
    let asks_root = "dm-crypt, needs root to read its cipher";
    line = line.replace(asks_root, "dm-crypt, its cipher could not be read");
    for only in ["\"root\":{", "\"saved_in\":{"] {
        let Some(at) = line.find(only) else { continue };
        let end = at + line[at..].find("}}").expect("its end") + 2;
        let end = end + usize::from(line[end..].starts_with(','));
        line.replace_range(at..end, "");
    }
    line.replace(",\"disk\":", "\"disk\":")
}

#[test]
fn a_recording_shows_the_same_facts_again() {
    let at = dir("again");
    let cap = at.join("cap");
    let list = [
        "--format", "json", "--after", "1", "--", "sh", "-c", "exit 7",
    ];
    let live = run(&cap, &list);
    assert_eq!(live.status.code(), Some(0), "{}", err(&live));
    let before = std::fs::read(cap.join("session.json")).unwrap();
    let from = |more: &[&str]| {
        let mut command = memveil();
        command.args(["shared", "--from"]).arg(&cap).args(more);
        command.current_dir(&at).output().expect("runs")
    };
    let again = from(&["--format", "json"]);
    assert_eq!(again.status.code(), Some(0), "{}", err(&again));
    let last = |got: &Output| told_twice(out(got).lines().last().expect("a line"));
    assert_eq!(last(&again), last(&live));
    let want = "\"command\":{\"status\":\"known\",\"reason\":\"ended\",\"values\":{\"exit_status\":\"7\",\"recorded_after_ns\":\"";
    assert!(out(&again).contains(want), "{}", out(&again));
    let page = out(&from(&[]));
    assert!(page.starts_with("recorded  20"), "{page}");
    assert!(
        page.contains(", for 1.") && page.contains("exit status 7"),
        "{page}"
    );
    assert!(!page.contains("Saved in"), "{page}");
    // A limit is not judged after a command that failed.
    let judged = from(&["--fail-if-kept", "0"]);
    assert_eq!(judged.status.code(), Some(4), "{}", err(&judged));
    assert!(err(&judged).contains("not judged: the command ended with exit status 7"));
    // Neither does `--strict` pass then.
    let strict = from(&["--strict"]);
    assert_eq!(strict.status.code(), Some(4), "{}", err(&strict));
    let last = "memveil shared: not judged: the command ended with exit status 7\n";
    assert!(err(&strict).ends_with(last), "{}", err(&strict));
    // It wrote nothing.
    assert_eq!(std::fs::read(cap.join("session.json")).unwrap(), before);
    assert_eq!(std::fs::read_dir(&at).unwrap().count(), 1);
    // A recording that was cut off is not shown as a whole one.
    std::fs::remove_file(cap.join("session.json")).unwrap();
    let cut = from(&[]);
    assert_eq!(cut.status.code(), Some(2), "{}", err(&cut));
    assert!(out(&cut).is_empty() && err(&cut).contains("cannot read the recording: "));
}

/// A real recording of a Hyper-V guest with VBS: `ethtool -G eth0 rx 4096`, then
/// back to the old size. The driver shared new buffers and gave the old ones back.
#[test]
fn a_driver_that_was_changed_and_changed_back() {
    let recording = "tests/fixtures/shared/driver-there-and-back";
    let from = |more: &[&str]| {
        let mut command = memveil();
        command.args(["shared", "--from", recording]).args(more);
        command.output().expect("runs")
    };
    let page = from(&[]);
    assert_eq!(page.status.code(), Some(0), "{}", err(&page));
    let page = out(&page);
    for want in [
        "  since the start     no change\n",
        "  by driver           hv_netvsc: 27.0 MiB shared, 27.0 MiB given back, no\n",
        "  still shared        18.0 MiB in 13 ranges, each open for at least 5.93 s\n",
        "  given back          9.0 MiB, held for at most 2.06 s; 18.0 MiB more that was\n",
        "GIVEN BACK LATE       none in the 5.00 s after the workload ended\n",
    ] {
        assert!(page.contains(want), "{want}{page}");
    }
    let json = out(&from(&["--format", "json"]));
    let [shared, old] = [6910, 4607].map(|pages: u64| pages * 4096);
    let start = json
        .split_once("\"shared_at_start\":")
        .expect("the start")
        .1;
    assert!(
        start
            .split_once('}')
            .expect("its end")
            .0
            .contains("\"change_pages\":\"0\"")
    );
    let driver = json.split_once("\"by_driver\":[").expect("drivers").1;
    let driver = driver.split_once(']').expect("their end").0;
    for want in [
        format!("\"shared_bytes\":\"{shared}\""),
        format!("\"given_back_bytes\":\"{shared}\""),
        format!("\"given_back_old_bytes\":\"{old}\""),
        "\"change_pages\":\"0\"".to_string(),
        "\"exact\":true".to_string(),
    ] {
        assert!(driver.contains(&want), "{want}\n{driver}");
    }
    let more = "over: 18.0 MiB (18870272 bytes) that was shared while recording is still shared";
    let idle = "shared nothing and gave nothing back while recording";
    for (option, value, code, words) in [
        ("grown", "0:hv_netvsc", 0, "ok: nothing more is shared"),
        ("grown", "0", 0, "ok: nothing more is shared"),
        ("kept", "0:hv_netvsc", 5, more),
        ("grown", "0:nvme", 4, &format!("not judged: nvme {idle}")),
        (
            "grown",
            "0:vmlinux",
            4,
            &format!("not judged: vmlinux {idle}"),
        ),
    ] {
        let option = format!("--fail-if-{option}");
        let got = from(&[&option, value]);
        let line = format!("memveil shared: {option} {value}: {words}\n");
        assert_eq!((got.status.code(), err(&got)), (Some(code), line));
    }
}

#[test]
fn json_is_the_last_line_of_the_output() {
    let cap = dir("json").join("cap");
    let got = run(
        &cap,
        &[
            "--format",
            "json",
            "--after",
            "1",
            "--",
            "printf",
            "no newline",
        ],
    );
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    let text = out(&got);
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("no newline"));
    let last = lines.next_back().unwrap();
    assert!(
        last.starts_with("{\"format\":\"memveil-shared\",\"format_version\":\"0.7\","),
        "{text}"
    );
    let want = "\"command\":{\"status\":\"known\",\"reason\":\"ended\",\"values\":{\"exit_status\":\"0\",\"recorded_after_ns\":\"";
    assert!(last.contains(want), "{text}");
}

#[test]
fn the_command_starts_with_clean_signals_and_files() {
    let at = dir("clean");
    let script = "grep -E '^Sig(Blk|Ign)' /proc/self/status; ls /proc/self/fd; pwd";
    let got = shared(&at.join("cap"), &["--after", "1", "--", "sh", "-c", script])
        .current_dir(&at)
        .output()
        .expect("runs");
    let text = out(&got);
    assert!(text.contains("SigBlk:\t0000000000000000"), "{text}");
    // This program ignores broken pipes. `nohup` around it stays in force.
    let ignored = text.lines().find_map(|l| l.strip_prefix("SigIgn:\t"));
    let ignored = u64::from_str_radix(ignored.expect("a mask"), 16).unwrap();
    assert_eq!(ignored & 1 << (libc::SIGPIPE - 1), 0, "{text}");
    // `ls` opens the directory as 3.
    assert!(text.contains("\n0\n1\n2\n3\n"), "{text}");
    assert!(text.contains(at.canonicalize().unwrap().to_str().unwrap()));
}

/// Only against a hang: the tests wait for a state.
const LIMIT: Duration = Duration::from_secs(120);

fn wait_for_text(path: &Path) {
    let start = Instant::now();
    while std::fs::read(path).unwrap_or_default().is_empty() {
        assert!(start.elapsed() < LIMIT, "never started");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The output of a program that must end by itself.
fn ended(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > LIMIT {
            signal(-(child.id() as i32), libc::SIGKILL);
            panic!("it hangs");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

/// Start in an own process group, as a shell does, and wait until the command
/// has run `first`.
fn started(at: &Path, first: &str, script: &str) -> Child {
    let marker = at.join("started");
    let script = format!("{first} echo $$ > {}; {script}", marker.display());
    let mut command = shared(&at.join("cap"), &["--", "sh", "-c", &script]);
    command.process_group(0);
    // A test run in the background may inherit an ignored SIGINT.
    // SAFETY: signal is async-signal-safe and touches no memory of this process.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
    let child = command.spawn().expect("spawns");
    wait_for_text(&marker);
    child
}

fn signal(pid: i32, signal: i32) {
    // SAFETY: plain system call on processes of this test.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

fn command_pid(at: &Path) -> i32 {
    let text = std::fs::read_to_string(at.join("started")).unwrap();
    text.trim().parse().unwrap()
}

#[test]
fn interrupt_finishes_and_prints() {
    // To the whole group, as from a terminal, and to this program alone.
    for (tag, whole, sent) in [
        ("group", true, libc::SIGINT),
        ("alone", false, libc::SIGTERM),
    ] {
        let at = dir(tag);
        let child = started(&at, "", "exec sleep 600");
        let pid = child.id() as i32;
        signal(if whole { -pid } else { pid }, sent);
        let got = ended(child);
        assert_eq!(got.status.code(), Some(0), "{tag}: {}", err(&got));
        let text = out(&got);
        one_answer(&text);
        let name = if sent == libc::SIGINT {
            "2 (SIGINT)"
        } else {
            "15 (SIGTERM)"
        };
        assert!(
            text.contains(&format!("COMMAND               ended by signal {name}")),
            "{text}"
        );
        let session = std::fs::read_to_string(at.join("cap/session.json")).unwrap();
        assert!(session.contains("\"end_reason\":\"signal\""), "{session}");
        // The recording has the end of the command too.
        let again = memveil()
            .args(["shared", "--from"])
            .arg(at.join("cap"))
            .output()
            .expect("runs");
        let again = out(&again);
        let line = |text: &str| {
            let of = ["COMMAND  ", "GIVEN BACK LATE  "];
            let lines = text
                .lines()
                .filter(|l| of.iter().any(|id| l.starts_with(id)));
            lines.map(str::to_string).collect::<Vec<_>>()
        };
        assert_eq!(line(&again), line(&text), "{again}");
    }
}

/// The recorder that `parent` started.
fn recorder_of(parent: u32) -> i32 {
    let children = format!("/proc/{parent}/task/{parent}/children");
    let children = std::fs::read_to_string(children).expect("children");
    let mut pids = children.split_whitespace().map(|pid| pid.parse().unwrap());
    let records = |pid: &i32| {
        let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        line.split(|b| *b == 0).nth(1) == Some(b"record")
    };
    pids.find(records).expect("a recorder")
}

#[test]
fn a_killed_recorder_leaves_no_false_answer() {
    let at = dir("killed");
    let go = at.join("go");
    let script = format!("until [ -e {} ]; do sleep 0.1; done", go.display());
    let child = started(&at, "", &script);
    signal(recorder_of(child.id()), libc::SIGKILL);
    std::fs::write(&go, "").unwrap();
    let got = child.wait_with_output().unwrap();
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    let text = out(&got);
    assert!(text.contains("ended with exit status 0"), "{text}");
    let late = "GIVEN BACK LATE       unknown: the end of the workload was not recorded\n";
    assert_eq!(text.contains(late), !one_answer(&text), "{text}");
    // The last line names a command that works.
    let last = text.lines().last().unwrap();
    let command = last.split_once("Details: ").expect("advice").1;
    let mut words = command.split(' ').filter(|word| *word != "sudo");
    assert_eq!(words.next(), Some("memveil"));
    let read = memveil().args(words).output().expect("runs");
    // 4: the report was printed, from a recording that did not finish.
    assert_eq!(read.status.code(), Some(4), "{command}: {}", err(&read));
    assert!(out(&read).contains("\nsummary: "), "{}", out(&read));
}

#[test]
fn a_command_that_ignores_signals_does_not_hang_the_tool() {
    let at = dir("stubborn");
    let child = started(
        &at,
        "trap '' INT TERM;",
        "exec > /dev/null 2>&1; while :; do sleep 1; done",
    );
    signal(-(child.id() as i32), libc::SIGINT);
    let got = ended(child);
    let stubborn = command_pid(&at);
    signal(stubborn, libc::SIGKILL);
    one_answer(&out(&got));
    assert!(
        out(&got).contains("COMMAND               unknown: it did not stop and still runs"),
        "{}",
        out(&got)
    );
    assert!(
        err(&got).contains(&format!("still runs as process {stubborn}")),
        "{}",
        err(&got)
    );
}

/// The caller of this program can have told the kernel to drop its children.
#[test]
fn ignored_child_signals_do_not_hang_the_tool() {
    let at = dir("sigchld");
    let mut command = shared(
        &at.join("cap"),
        &["--after", "1", "--", "sh", "-c", "exit 3"],
    );
    // SAFETY: one plain system call between fork and exec.
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGCHLD, libc::SIG_IGN);
            Ok(())
        });
    }
    let got = ended(command.process_group(0).spawn().expect("spawns"));
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    assert!(
        out(&got).contains("COMMAND               ended with exit status 3"),
        "{}",
        out(&got)
    );
}

/// Make every capability inheritable and ambient, as some service managers
/// can. Runs between fork and exec.
fn raise_capabilities() -> std::io::Result<()> {
    let header = [0x2008_0522_u32, 0];
    let mut sets = [[0_u32; 3]; 2];
    // SAFETY: the version 3 header and its two sets of three words.
    unsafe {
        if libc::syscall(libc::SYS_capget, header.as_ptr(), sets.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for set in &mut sets {
            set[2] = set[1];
        }
        if libc::syscall(libc::SYS_capset, header.as_ptr(), sets.as_ptr()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for cap in 0..64 {
            libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, cap, 0, 0);
        }
    }
    Ok(())
}

/// The command runs as the user who called sudo, and cannot get back.
#[test]
#[ignore = "needs root: tools/vm-root-tests runs it"]
fn runs_as_the_sudo_caller() {
    assert!(is_root(), "run as root");
    let at = dir("caller");
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o777)).unwrap();
    let script = "id -u; id -g; id -G; grep -E '^(Uid|Gid|Cap(Inh|Prm|Eff|Amb))' /proc/self/status; \
                  echo home=$HOME user=$USER sudo=${SUDO_UID-unset}; touch mine; exit 4";
    let junit = at.join("limits.xml");
    let mut command = shared(&at.join("cap"), &["--junit", junit.to_str().unwrap()]);
    command.args(["--after", "1", "--", "sh", "-c", script]);
    // SAFETY: plain system calls between fork and exec.
    unsafe { command.pre_exec(raise_capabilities) };
    let got = command
        .current_dir(&at)
        .env("SUDO_UID", "54321")
        .env("SUDO_GID", "54322")
        .env("SUDO_USER", "nobody-by-that-name")
        .env("HOME", "/root")
        .env("USER", "root")
        .output()
        .expect("runs");
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    let text = out(&got);
    assert!(text.contains("\n54321\n54322\n54322\n") || text.starts_with("54321\n54322\n54322\n"));
    assert!(
        text.contains("Uid:\t54321\t54321\t54321\t54321"),
        "saved ids too: {text}"
    );
    assert!(text.contains("Gid:\t54322\t54322\t54322\t54322"), "{text}");
    for set in ["Inh", "Prm", "Eff", "Amb"] {
        assert!(
            text.contains(&format!("Cap{set}:\t0000000000000000")),
            "{text}"
        );
    }
    assert!(
        !text.contains("home=/root") && !text.contains("user=root"),
        "{text}"
    );
    assert!(text.contains("sudo=unset"), "{text}");
    assert!(text.contains("ended with exit status 4"), "{text}");
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(at.join("mine")).unwrap().uid(), 54321);
    // The capture is his too.
    assert_eq!(std::fs::metadata(at.join("cap")).unwrap().uid(), 54321);
    assert_eq!(std::fs::metadata(&junit).unwrap().uid(), 54321);
    // And so is a pack of it.
    let packed = at.join("cap.tar.gz");
    let got = memveil()
        .arg("pack")
        .arg(at.join("cap"))
        .arg("-o")
        .arg(&packed)
        .env("SUDO_UID", "54321")
        .env("SUDO_GID", "54322")
        .output()
        .expect("runs");
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    assert_eq!(std::fs::metadata(&packed).unwrap().uid(), 54321);

    // Nonsense in the sudo variables never runs the command as root.
    for (uid, gid) in [("-1", "0"), ("4294967295", "1"), ("1000", ""), ("01", "1")] {
        let marker = at.join("ran");
        let cap = at.join("refused");
        let got = shared(&cap, &["--", "touch", marker.to_str().unwrap()])
            .env("SUDO_UID", uid)
            .env("SUDO_GID", gid)
            .output()
            .expect("runs");
        assert_eq!(got.status.code(), Some(2), "{uid}:{gid}: {}", err(&got));
        assert!(!marker.exists() && !cap.exists());
    }

    // A file only root can execute is not a command of this user.
    let private = at.join("root-only");
    std::fs::copy("/bin/true", &private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let got = shared(&at.join("private"), &["--", private.to_str().unwrap()])
        .env("SUDO_UID", "54321")
        .env("SUDO_GID", "54322")
        .output()
        .expect("runs");
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    assert!(err(&got).contains("cannot be executed"), "{}", err(&got));
}

/// Root must not open for the caller what he cannot open himself.
#[test]
#[ignore = "needs root: tools/vm-root-tests runs it"]
fn since_is_read_as_the_sudo_caller() {
    assert!(is_root(), "run as root");
    let at = dir("since-caller");
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o777)).unwrap();
    let old = at.join("old");
    let got = run(&old, &["--duration", "1"]);
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    let link = at.join("link");
    symlink(&old, &link).unwrap();
    let since = |to: &str, uid: &str, gid: &str| {
        shared(
            &at.join(to),
            &["--duration", "1", "--since", link.to_str().unwrap()],
        )
        .env("SUDO_UID", uid)
        .env("SUDO_GID", gid)
        .output()
        .expect("runs")
    };
    // Written by root alone, for root alone.
    let got = since("refused", "54321", "54322");
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    for part in [
        "cannot read the earlier capture: ",
        "user 54321, who called sudo, cannot open it",
        "env -u SUDO_UID -u SUDO_GID",
        "a command after -- runs as root too",
    ] {
        assert!(err(&got).contains(part), "{part}: {}", err(&got));
    }
    // Nor does root pack it for him.
    let packed = at.join("old.tar.gz");
    let got = memveil()
        .arg("pack")
        .arg(&old)
        .arg("-o")
        .arg(&packed)
        .env("SUDO_UID", "54321")
        .env("SUDO_GID", "54322")
        .output()
        .expect("runs");
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    assert!(err(&got).contains("cannot open it"), "{}", err(&got));
    assert!(!packed.exists());
    // The same when a directory above it is closed.
    let home = at.join("home");
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(home.join("cap")).unwrap();
    for file in ["session.json", "events.ndjson"] {
        std::fs::copy(old.join(file), home.join("cap").join(file)).unwrap();
    }
    let in_home = |to: &str| {
        let mut command = shared(&at.join(to), &["--duration", "1", "--since"]);
        command.arg(home.join("cap"));
        command
    };
    let mut kept = in_home("kept");
    let got = kept
        .env("SUDO_UID", "54321")
        .env("SUDO_GID", "54322")
        .output();
    let got = got.expect("runs");
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    assert!(err(&got).contains("cannot open it"), "{}", err(&got));
    // What the message advises.
    let got = in_home("unset").output().expect("runs");
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    // Access is not blamed for a path that does not exist.
    let gone = shared(
        &at.join("x"),
        &["--since", at.join("gone").to_str().unwrap()],
    )
    .env("SUDO_UID", "54321")
    .env("SUDO_GID", "54322")
    .output()
    .expect("runs");
    assert!(err(&gone).contains("does not exist"), "{}", err(&gone));
    let got = since("nobody", "x", "54322");
    assert_eq!(got.status.code(), Some(2), "{}", err(&got));
    assert!(!at.join("refused").exists() && !at.join("nobody").exists());
    // His own, as sudo leaves it. The recorder is root again afterwards.
    for path in [
        old.clone(),
        old.join("session.json"),
        old.join("events.ndjson"),
    ] {
        std::os::unix::fs::chown(path, Some(54321), Some(54322)).unwrap();
    }
    let got = since("new", "54321", "54322");
    assert_eq!(got.status.code(), Some(0), "{}", err(&got));
    assert!(
        out(&got).contains("  kernel         same\n"),
        "{}",
        out(&got)
    );
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(at.join("new")).unwrap().uid(), 54321);
}
