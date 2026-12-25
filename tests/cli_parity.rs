// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI parity tests: dispatch, exits, and output shapes.
//!
//! Exit codes and output of the built program; the exact text of reports
//! is in the golden tests.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture(name: &str) -> PathBuf {
    repo_root().join("tests/fixtures/reader").join(name)
}

fn run(bin: &Path, args: &[&str]) -> Output {
    Command::new(bin)
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("run binary")
}

fn run_report(bin: &Path, extra: &[&str], dir: &Path) -> Output {
    let dir = dir.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec!["report"];
    args.extend(extra.iter().copied());
    args.push(dir.as_str());
    run(bin, &args)
}

/// A capture whose render is maximal: 4096 catalog devices (the model
/// cap) with max-length ids, names, and drivers over the sealed
/// events. Both binaries share the same device and metric caps, so
/// no valid capture renders past the 16 MiB tripwire; these cases
/// pin agreement at the size extreme instead.
fn maximal_capture_dir(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!("memveil-cli-max-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("temp capture dir");
    let src = fixture("sealed-complete");
    std::fs::copy(src.join("events.ndjson"), tmp.join("events.ndjson")).expect("copy capture file");
    let session = std::fs::read_to_string(src.join("session.json")).expect("read session");
    let key = "\"devices\": [";
    let open = session.find(key).expect("devices array") + key.len();
    let close = session[open..].find(']').expect("devices end") + open;
    // The sealed entry keeps its events resolvable; the padding
    // fills the catalog to its cap at the field length limits.
    let mut entries = vec![session[open..close].trim().to_string()];
    for i in 0..4095 {
        entries.push(format!(
            "{{\n        \"device_id\": \"d{i:04}{}\",\n        \"name\": \"n{i:05}{}\"\n      }}",
            "x".repeat(123),
            "y".repeat(250),
        ));
    }
    let mut out = session[..open].to_string();
    out.push('\n');
    out.push_str(&entries.join(",\n"));
    out.push('\n');
    out.push_str(&session[close..]);
    // The seal covers the catalog.
    let mut session = memveil::model::session::parse_session(out.as_bytes()).expect("parses");
    let sealed = memveil::model::encode::canonical_commitment(&session).expect("canonical");
    session.commitment = memveil::platform::hash::sha256_hex(sealed.as_bytes());
    let out = memveil::model::encode::encode_session(&session).expect("encodes");
    std::fs::write(tmp.join("session.json"), out).expect("write session");
    tmp
}

/// A checkpoint-recovery capture: verified prefix, no final session.
///
/// Derived from sealed-complete by retiring the final session into a
/// checkpoint generation, so both binaries recover the same verified
/// prefix under --allow-partial and demand the flag without it.
fn checkpoint_capture_dir(tag: &str) -> PathBuf {
    let tmp = std::env::temp_dir().join(format!("memveil-cli-ckpt-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("temp capture dir");
    let src = fixture("open-checkpoint");
    for name in ["checkpoint.json", "events.ndjson"] {
        std::fs::copy(src.join(name), tmp.join(name)).expect("copy checkpoint");
    }
    tmp
}

#[test]
fn no_verb_prints_usage_to_stderr() {
    let out = run(&bin(), &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with(
        "usage: memveil <shared|record|report|activity|top|doctor|help|version> [args]\n"
    ));
}

#[test]
fn an_unknown_command_is_named_before_the_usage() {
    let out = run(&bin(), &["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("memveil: unknown command: frobnicate\nusage: memveil "));
    // A name cannot write to the terminal or add a line.
    let out = run(&bin(), &["a\u{1b}[2J\nusage\u{9b}x"]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    let first = "memveil: unknown command: a\u{fffd}[2J\\nusage\u{fffd}x\nusage: memveil ";
    assert!(err.starts_with(first), "{err}");
}

#[test]
fn help_verbs_print_usage_to_stdout() {
    for verb in ["help", "--help", "-h"] {
        let out = run(&bin(), &[verb]);
        assert_eq!(out.status.code(), Some(0), "verb {verb}");
        assert!(out.stderr.is_empty(), "verb {verb}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.starts_with("usage: memveil <shared|record|report"),
            "verb {verb}"
        );
        assert!(text.contains("Run 'memveil <verb> --help' for verb options."));
    }
}

#[test]
fn verb_help_flags_exit_zero() {
    for verb in ["shared", "record", "report", "top", "doctor"] {
        for flag in ["--help", "-h"] {
            let out = run(&bin(), &[verb, flag]);
            assert_eq!(out.status.code(), Some(0), "{verb} {flag}");
            assert!(out.stderr.is_empty(), "{verb} {flag}");
            assert!(
                String::from_utf8_lossy(&out.stdout)
                    .starts_with(format!("usage: memveil {verb}").as_str()),
                "{verb} {flag}"
            );
        }
    }
}

#[test]
fn an_option_for_another_probe_file_is_unknown() {
    // The program loads only the probes it was built with.
    for verb in ["record", "doctor", "top"] {
        for option in ["--object", "--lc-object", "--cp-object"] {
            for args in [vec![verb, option, "x.o"], vec![verb, "--strict", option]] {
                if verb == "doctor" && args[1] == "--strict" {
                    continue;
                }
                let out = run(&bin(), &args);
                let text = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.status.code(), Some(2), "{args:?}: {text}");
                assert!(
                    text.contains(&format!("unknown option: {option}")),
                    "{args:?}: {text}"
                );
            }
        }
    }
}

#[test]
fn the_removed_commands_are_usage_errors() {
    // Without words, with --help, with the options they took, and as a help topic.
    let usage = run(&bin(), &["--help"]).stdout;
    for verb in ["qualify", "bind-profile", "compare", "profile"] {
        for rest in [
            vec![],
            vec!["--help"],
            vec!["--output", "/nonexistent/out", "--strict"],
        ] {
            let args: Vec<&str> = [vec![verb], rest].concat();
            let out = run(&bin(), &args);
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(out.stdout.is_empty(), "{args:?}");
            let named = format!("memveil: unknown command: {verb}\n");
            assert_eq!(out.stderr, [named.as_bytes(), &usage].concat(), "{args:?}");
        }
        let out = run(&bin(), &["help", verb]);
        assert_eq!(out.status.code(), Some(2), "help {verb}");
        let named = format!("memveil: unknown command: {verb}\n");
        assert_eq!(out.stderr, [named.as_bytes(), &usage].concat());
        assert!(!String::from_utf8_lossy(&usage).contains(verb), "{verb}");
    }
}

#[test]
fn report_missing_dir_exits_two() {
    let out = run(&bin(), &["report"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"memveil report: missing capture directory\ntry 'memveil report --help'\n"
    );
}

#[test]
fn report_bad_format_exits_two() {
    let dir = fixture("sealed-complete");
    let out = run_report(&bin(), &["--format", "yaml"], &dir);
    assert_eq!(out.status.code(), Some(2));
    let said = "memveil report: --format takes one of text, json, markdown, not yaml\ntry 'memveil report --help'\n";
    assert_eq!(out.stderr, said.as_bytes());
}

#[test]
fn report_bad_duration_exits_two() {
    let dir = fixture("sealed-complete");
    let out = run_report(&bin(), &["--long-lived-after", "bogus"], &dir);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        out.stderr,
        b"memveil report: --long-lived-after: bogus is no duration; write 500ms, 10, 10s, 2m or 1h\n"
    );
}

#[test]
fn report_missing_capture_exits_two() {
    let out = run(&bin(), &["report", "tests/fixtures/reader/no-such-dir"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).starts_with("memveil report: cannot read capture: ")
    );
}

#[test]
fn report_sealed_exits() {
    let cases = [
        ("sealed-complete", &[][..], 0),
        ("sealed-empty", &[][..], 0),
        ("sealed-partial", &[][..], 0),
        ("sealed-complete", &["--strict"][..], 0),
        ("sealed-empty", &["--strict"][..], 4),
        ("sealed-partial", &["--strict"][..], 4),
    ];
    for (name, extra, code) in cases {
        let out = run_report(&bin(), extra, &fixture(name));
        assert_eq!(out.status.code(), Some(code), "{name} {extra:?}");
        assert!(out.stderr.is_empty(), "{name} {extra:?}");
        assert!(out.stdout.ends_with(b"\n"), "{name} ends with newline");
    }
}

#[test]
fn report_strict_keeps_full_stdout() {
    let dir = fixture("sealed-partial");
    let plain = run_report(&bin(), &[], &dir);
    let strict = run_report(&bin(), &["--strict"], &dir);
    assert_eq!(plain.status.code(), Some(0));
    assert_eq!(strict.status.code(), Some(4));
    assert_eq!(strict.stdout, plain.stdout);
}

#[test]
fn report_checkpoint_recovery_exits() {
    let dir = checkpoint_capture_dir("shape");
    // Without the flag the verified-prefix demand names it.
    let demand = run_report(&bin(), &[], &dir);
    assert_eq!(demand.status.code(), Some(2));
    assert!(demand.stdout.is_empty());
    assert_eq!(
        demand.stderr,
        b"memveil report: cannot read capture: no final session; verified checkpoint prefix 954 bytes; use --allow-partial to recover\n"
    );
    // With the flag the recovery renders and exits 4.
    let out = run_report(&bin(), &["--allow-partial"], &dir);
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stderr.is_empty());
    assert!(out.stdout.ends_with(b"\n"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("checkpoint_prefix (verified bytes=954"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_checkpoint_recovery_json_counts_the_prefix_only() {
    // The fixture holds 3 events in 954 bytes and 198 bytes after them.
    let dir = checkpoint_capture_dir("json");
    for extra in [
        &["--allow-partial"][..],
        &["--allow-partial", "--strict"][..],
    ] {
        let mut flags = vec!["--format", "json"];
        flags.extend(extra);
        let out = run_report(&bin(), &flags, &dir);
        assert_eq!(out.status.code(), Some(4));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(concat!(
            r#""integrity": {"status": "checkpoint_prefix", "verified_bytes": "954", "#,
            r#""verified_events": "3", "unverified_bytes": "198"}"#,
        )));
        assert!(text.contains(r#""name": "partial_unknown_loss""#));
        assert!(text.contains(r#"{"name": "bounce_attempts", "value": "3","#));
        assert!(text.contains(r#"{"name": "requested_bounce_bytes", "value": "9216","#));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_long_lived_flag_sensitive() {
    let dir = lifecycle("open-at-end");
    let plain = run_report(&bin(), &[], &dir);
    assert_eq!(plain.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("LONG_LIVED_ALLOCATION"));
    let found = run_report(&bin(), &["--long-lived-after", "1s"], &dir);
    assert_eq!(found.status.code(), Some(0));
    assert!(found.stderr.is_empty());
    let text = String::from_utf8_lossy(&found.stdout);
    assert!(text.contains("LONG_LIVED_ALLOCATION"));
    assert!(text.contains("not a leak"));
}

#[test]
fn report_maximal_capture_renders_fully() {
    let dir = maximal_capture_dir("full");
    let out = run_report(&bin(), &[], &dir);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    assert!(
        out.stdout.len() > 2_000_000,
        "maximal render stays large, got {} bytes",
        out.stdout.len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn record_unknown_option_exits_two() {
    let out = run(&bin(), &["record", "--output", "o", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        out.stderr,
        b"memveil record: unknown option: --bogus\ntry 'memveil record --help'\n"
    );
}

#[test]
fn the_removed_bridge_option_is_a_usage_error() {
    let dir = std::env::temp_dir().join(format!("memveil-no-bridge-{}", std::process::id()));
    let dir = dir.to_str().unwrap();
    for (verb, extra) in [
        ("record", vec!["--output", dir]),
        ("top", vec!["--output", dir]),
        ("doctor", vec![]),
    ] {
        for form in [vec!["--bridge", "x.so"], vec!["--bridge=x.so"]] {
            let mut args = vec![verb];
            args.extend(&extra);
            args.extend(&form);
            let out = run(&bin(), &args);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
            assert!(out.stdout.is_empty(), "{args:?}");
            let want =
                format!("memveil {verb}: unknown option: --bridge\ntry 'memveil {verb} --help'\n");
            assert_eq!(err, want, "{args:?}");
            assert!(!Path::new(dir).exists(), "{args:?}");
        }
    }
}

#[test]
fn record_budget_refusal_is_exact() {
    let tmp = std::env::temp_dir().join(format!("memveil-cli-test-{}", std::process::id()));
    for value in ["131071", "4294967297"] {
        let want = format!(
            "memveil record: --max-events-bytes takes a number from 131072 to 4294967296, not {value}\n"
        );
        let outdir = tmp.join(format!("budget-{value}"));
        let out = run(
            &bin(),
            &[
                "record",
                "--output",
                outdir.to_str().expect("tmp path is UTF-8"),
                "--max-events-bytes",
                value,
            ],
        );
        assert_eq!(out.status.code(), Some(2), "budget {value}");
        assert!(out.stdout.is_empty(), "budget {value}");
        assert_eq!(out.stderr, want.as_bytes(), "budget {value}");
        assert!(!outdir.exists(), "budget {value} leaves no residue");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn help_flag_wins_anywhere() {
    for args in [
        vec!["record", "--output", "o", "--help"],
        vec!["record", "-h", "--output", "o"],
        vec!["report", "tests/fixtures/reader/sealed-complete", "--help"],
    ] {
        let out = run(&bin(), &args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(!out.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn help_bytes_pinned_rust() {
    // Every --help plus
    // --version byte-pinned. Help prose describes the shipped
    // product (embedded objects, explicit-only
    // minting); any wording change re-pins here deliberately.
    const TOP_HELP: &str = r#"usage: memveil <shared|record|report|activity|top|doctor|help|version> [args]

Investigate memory sharing and I/O in x86-64 Linux guests. Verbs:
  shared        show what memory the host can read, on one screen
  doctor        check which observations are available (passive by default)
  record        capture selected guest activity (root for eBPF tracing)
  report        inspect a capture offline
  activity      find bounce and copy bursts, including between pool samples
  top           watch live, or replay a capture over time
Start: sudo memveil shared, or with a command: sudo memveil shared -- COMMAND
More: memveil doctor → sudo memveil record --output /tmp/cap1 --duration 10 → memveil report /tmp/cap1
Run 'memveil <verb> --help' for verb options.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const HELP_VERB: &str = r#"usage: memveil <shared|record|report|activity|top|doctor|help|version> [args]

Investigate memory sharing and I/O in x86-64 Linux guests. Verbs:
  shared        show what memory the host can read, on one screen
  doctor        check which observations are available (passive by default)
  record        capture selected guest activity (root for eBPF tracing)
  report        inspect a capture offline
  activity      find bounce and copy bursts, including between pool samples
  top           watch live, or replay a capture over time
Start: sudo memveil shared, or with a command: sudo memveil shared -- COMMAND
More: memveil doctor → sudo memveil record --output /tmp/cap1 --duration 10 → memveil report /tmp/cap1
Run 'memveil <verb> --help' for verb options.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const SHARED_HELP: &str = r#"usage: memveil shared [--output DIR] [--duration SECONDS] [--after SECONDS]
       [--since DIR] [--fail-if-grown SIZE] [--fail-if-kept SIZE[:MODULE]]
       [--format text|json] [--strict] [-- COMMAND [ARG...]]
       memveil shared --from DIR [--since DIR] ...

Show on one screen what memory of this guest the host can read, what was
given back, and what is not known. The total needs root and an AMD SEV
or Intel TDX guest, or one that Hyper-V isolates.

  sudo memveil shared                    record for 10 seconds
  sudo memveil shared -- ./my-workload   record while a command runs

  --output DIR                  new directory for the recording
  --duration SECONDS            how long to record without a command
  --after SECONDS               how long to record after the command ended
  --from DIR                    show this recording again, record nothing
  --since DIR                   also say what changed since this recording
  --fail-if-grown SIZE          exit 5 when the total grew by more than that
  --fail-if-kept SIZE[:MODULE]  exit 5 when more was shared and not given back
  --format text|json            json: the same facts as one JSON line
  --strict                      exit 4 when something asked for is unknown

The default of --output is ./memveil-shared-YYYYMMDD-HHMMSS, in UTC. The
default of --duration is 10, or 1 without memory encryption, where nothing
changes. --after shows what comes back late: 1 to 300, default 10. The
recording of --since must be of the same guest. The JSON has exact numbers.
SIZE is in bytes, or with K, M or G: 64M. --fail-if-kept counts what was
shared while recording, with MODULE only what that kernel module shared.

Under sudo the command runs as the user who called sudo, not as root.
Its name, arguments and environment are never stored or shown, only how
it ended. Ctrl-C ends the recording and still prints the screen.

Exit 0 means the screen was printed, also when the command failed. It
never means that all is fine. 1: error, 2: usage, 3: cannot record,
4: unknown lines under --strict, or a limit that could not be judged,
5: more than a limit allows. With --since and a screen, 2: DIR cannot be
compared, for example another guest or RAM size. See
https://github.com/mingulov/memveil/blob/main/docs/shared.md
MemVeil performs no attestation and cannot observe host reads.
"#;
    const RECORD_HELP: &str = r#"usage: memveil record --output DIR
       [--duration SEC] [--max-events-bytes N] [--observe-after-ms N]
       [--capability IDS] [--device NAME] [--strict]

Record selected activity of this guest into DIR (needs root): the
common case is sudo memveil record --output DIR --duration 10.
The running kernel decides: each hook is checked in its own
type data before anything attaches. Diagnostics go to stderr.

  --output DIR          new directory for the recording (required)
  --duration SEC        how long to record, default 60
  --max-events-bytes N  size limit of the events, default 1 GiB
  --observe-after-ms N  take one completion receipt on stdin
  --capability IDS      the sources, separated by commas
  --device NAME         only the bounce attempts of this device
  --strict              exit 4 unless the record verdict is complete

SEC counts from the ready line, printed once every selected
source listens. The recorded window can start before that
line, so it can be longer than SEC by the time the start takes.

--max-events-bytes defaults to 1073741824, the replay default,
and must lie in 131072..4294967296; a larger capture replays
with the same --max-events-bytes.

--observe-after-ms N opts into one completion receipt via stdin pipe.
After readiness, send: complete SESSION EARLIEST_NS LATEST_NS
then close the pipe. Use guest CLOCK_MONOTONIC nanoseconds.
The normal duration and size limits still apply. The marker is
controller-declared, and follow-up does not prove source coverage.
After a stop signal it waits for the receipt until the pipe is closed,
a second signal comes or 15 seconds passed.

--capability selects the sources as a comma-separated list
without spaces. Without it: attempt-trace, and bounce-callers
where it can run, which counts the bounces by the kernel code
that asked for them. Alone, bounce-callers writes no record for
each bounce: for recordings of hours or days.
Only mapping-lifecycle and copy-actual imply attempt-trace.
Snapshot channels do not add attempt tracing.
A source whose hooks do not fit this kernel refuses the run,
and the last line says what works; memveil doctor shows all.
io records each of attempt-trace, mapping-lifecycle,
copy-actual and bounce-callers that can run, and names the
others. census, mapping-inventory and exposure-context attach
no hook.

--device NAME keeps only the bounce attempts, and the rows
of bounce-callers, whose observed device name is exactly NAME
(a literal exact match: no glob, prefix, or case folding).
Lifecycle/copy records and global counters, pool
samples, and conversions are always retained, and
the selector is recorded in the session capture
filters with its dropped-attempt count.

Example:
  sudo memveil record --output /tmp/cap1 --duration 10
  sudo memveil record --output /tmp/cap2 --duration 30 --capability attempt-trace,mapping-lifecycle

Exit 0 for a finalized capture (including zero-event
and signal stops; completeness rides in the session
verdict), 4 under --strict unless the verdict is
complete, 3 when the run cannot start, 2 on
usage errors, 1 on error or unfinalizable output.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const REPORT_HELP: &str = r#"usage: memveil report [--format text|json|markdown] [--allow-partial]
       [--strict] [--assessment] [--long-lived-after DURATION]
       [--max-line-bytes N] [--max-session-bytes N]
       [--max-events-bytes N] DIR
       memveil report --since OLD NEW [--strict]

Explain one capture: the common case is memveil report DIR
(no root needed). Read the capture in DIR, reduce its events
to metrics, and print one report on stdout. Diagnostics go to
stderr. Counts always cover the whole capture window.

  --format text|json|markdown  text is the default
  --allow-partial              recover a verified checkpoint prefix
  --strict                     exit 4 unless the report verdict is complete
  --assessment                 observations, gaps and next checks in short
  --since OLD                  say what changed from OLD to NEW
  --long-lived-after DURATION  name the mappings open for longer
  --max-line-bytes N           limit of a line, at most 65536
  --max-session-bytes N        limit of session.json, at most 16777216
  --max-events-bytes N         limit of all work, at most 4294967296

--assessment summarizes guest-visible observations, as text or json,
with unchanged exits.

--since compares two recordings of one guest: platform, kernel,
configuration, shared total, sharers. Only --strict can be added: exit 4
when a part, or something in it, could not be compared. Recordings of
different guests are refused with exit 2.

--long-lived-after enables the informational long-lived finding past
this open age, plus count bounds for observed mapping births.
Units: ms, s, m, h (bare digits: s).

Example:
  memveil report /tmp/cap1
  memveil report --format json /tmp/cap1

Exit 0 for a rendered report (completeness rides in the
verdict field), 4 under --strict unless the verdict is
complete, and 4 for checkpoint recovery. Invalid input or
usage exits 2; corrupt final captures are never recovered.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const TOP_VERB_HELP: &str = r#"usage: memveil top [--interval DURATION] [--device NAME]
       [--refresh-range START:END] [--no-wait]
       [--strict] [--full] [--long-lived-after DURATION]
       [--allow-partial] [--max-line-bytes N]
       [--max-session-bytes N] [--max-events-bytes N] DIR
   or: memveil top DIR --compare-at DURATION [--allow-partial]
   or: memveil top --output DIR
       [--duration SEC] [--max-events-bytes N]
       [--capability IDS] [--interval DURATION]
       [--device NAME] [--strict] [--full]
       [--long-lived-after DURATION]

Replay the capture in DIR: the common case is memveil top DIR,
printing one short headline block per interval of capture time
plus a final full-window report. Each refresh prints the six-line
verdict-plus-headlines block; only the final block
prints the full report.
With --output, observe the live system instead, retaining
the capture in DIR while printing the same summaries.
Diagnostics go to stderr.

  --interval DURATION          time between refreshes, default 1s
  --device NAME                show only the rows of this device
  --refresh-range START:END    replay: only the refreshes in this range
  --no-wait                    replay: do not wait; skip unchanged refreshes
  --compare-at DURATION        replay: compare file order and time here
  --strict                     exit 4 unless the final verdict is complete
  --full                       print the full report at each refresh
  --long-lived-after DURATION  name the mappings open for longer
  --allow-partial              recover a verified checkpoint prefix
  --max-line-bytes N           limit of a line, at most 65536
  --max-session-bytes N        limit of session.json, at most 16777216
  --max-events-bytes N         limit of all work; live: of the events
  --output DIR                 live: new directory for the recording
  --duration SEC               live: how long to record, default 60
  --capability IDS             live: the sources, separated by commas

DURATION is a decimal count with optional unit s, m, or h
(bare digits mean seconds); zero and overflow are refused.
A replay also accepts milliseconds (ms).

Only mapping-lifecycle and copy-actual imply attempt-trace.
--duration counts from the ready line, printed once every
selected source listens. The recorded window can start before
that line, so it can be longer by the time the start takes.

Replay refreshes show the file prefix seen so far, not every
record before the displayed timestamp. Later rows can have earlier
timestamps; they never revise an already printed refresh.

--refresh-range displays interim refreshes in the half-open
capture-relative range; start may be zero. An interval below 100ms
needs it. Every event still
contributes to prefix state and the full final report.

--compare-at compares file-prefix and timestamp totals strictly
before each capture-relative cut. The cut may be zero. Repeat for up
to 16 distinct cuts (ascending order). No animation or device filtering.

--device takes the exact device id or catalog name; analysis still
covers the whole capture. Blocks name the active filter; a filter
matching no device warns once. Refresh headlines stay global; the
final block honors the filter.

--long-lived-after enables the informational long-lived finding past
this open age. Replay also shows mapping lifetime count bounds.
--strict in live mode also runs the collection strictly.

Example:
  memveil top --interval 1s /tmp/cap1
  memveil top --no-wait --interval 100ms --refresh-range 2s:3s /tmp/cap1
  sudo memveil top --output /tmp/cap2 --duration 10

Exit 0 for printed summaries (completeness rides in the
verdict field), 4 under --strict unless the verdict is
complete, 2 for invalid input or usage. Live mode
adds 3 for unavailable collection and 1 for errors.

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const DOCTOR_HELP: &str = r#"usage: memveil doctor [--format text|json] [--capability LIST]
       [--load-check]

Ask whether this machine can be measured: the common case is
memveil doctor (passive, no root needed), which judges every
requested capability through record admission and prints one
environment and capability report on stdout.
Diagnostics go to stderr. Exit 0 when the requested
capabilities are available, 3 when requested collection
is unavailable or unknown, 2 on usage or internal errors.
Passive by default: no BPF load.
A ready census does not prove its optional direct-map traversal.

  --format text|json  text is the default
  --capability LIST   ids separated by commas, default io
  --load-check        load the objects without attaching them

--load-check tries the attempt, lifecycle and copy objects.
DMA and object-lifetimes objects stay load-unchecked.

Example:
  memveil doctor
  memveil doctor --load-check
"#;
    const VERSION_OUT: &str = concat!("memveil-", env!("CARGO_PKG_VERSION"), "\n");
    let cases: &[(&[&str], &str, i32)] = &[
        (&["--help"], TOP_HELP, 0),
        (&["help"], HELP_VERB, 0),
        (&["shared", "--help"], SHARED_HELP, 0),
        (&["record", "--help"], RECORD_HELP, 0),
        (&["report", "--help"], REPORT_HELP, 0),
        (&["top", "--help"], TOP_VERB_HELP, 0),
        (&["doctor", "--help"], DOCTOR_HELP, 0),
        (&["--version"], VERSION_OUT, 0),
    ];
    for (args, want, code) in cases {
        let out = run(&bin(), args);
        assert_eq!(out.status.code(), Some(*code), "{args:?} exit");
        assert!(out.stderr.is_empty(), "{args:?} stderr");
        assert_eq!(out.stdout, want.as_bytes(), "{args:?} stdout bytes");
    }
}

fn run_top(bin: &Path, extra: &[&str], dir: &Path) -> Output {
    let dir = dir.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec!["top", "--interval", "1s"];
    args.extend(extra.iter().copied());
    args.push(dir.as_str());
    run(bin, &args)
}

fn lifecycle(name: &str) -> PathBuf {
    repo_root().join("tests/fixtures/lifecycle").join(name)
}

fn final_block(stdout: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(stdout);
    let blocks: Vec<&str> = text.split("--- refresh ").collect();
    assert!(blocks.len() >= 2, "top prints at least a final block");
    let last = blocks[blocks.len() - 1];
    let body = last.split_once('\n').expect("header line").1;
    body.as_bytes().to_vec()
}

#[test]
fn top_replay_prefix_equivalence() {
    // The final top block renders the same rows as report with the
    // same policy, so the final block body equals report stdout.
    for dir in [lifecycle("lifecycle-nested"), lifecycle("open-at-end")] {
        let top = run_top(&bin(), &[], &dir);
        assert_eq!(top.status.code(), Some(0));
        assert!(top.stderr.is_empty());
        let rep = run_report(&bin(), &[], &dir);
        assert_eq!(rep.status.code(), Some(0));
        assert_eq!(final_block(&top.stdout), rep.stdout);
    }
}

#[test]
fn top_replay_blocks_and_integrity() {
    // Window [1e9, 2.5e9) with 1s interval: boundary 2e9 + final.
    let dir = lifecycle("lifecycle-nested");
    let out = run_top(&bin(), &[], &dir);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    let blocks: Vec<&str> = text
        .split("--- refresh ")
        .filter(|b| !b.trim().is_empty())
        .collect();
    assert_eq!(blocks.len(), 2);
    assert!(blocks[1].contains("successful_allocations = 1"));
    assert!(blocks[0].contains("integrity: unverified replay prefix"));
    assert!(blocks[1].contains("integrity: verified"));
    // Interim refreshes are headlines; the full per-refresh rows
    // moved behind --full.
    assert!(blocks[0].contains("attempts: "));
    assert!(!blocks[0].contains("memveil report "));
    let full = run_top(&bin(), &["--full"], &dir);
    assert_eq!(full.status.code(), Some(0));
    let full_text = String::from_utf8_lossy(&full.stdout);
    let full_blocks: Vec<&str> = full_text
        .split("--- refresh ")
        .filter(|b| !b.trim().is_empty())
        .collect();
    assert_eq!(full_blocks.len(), 2);
    // The 2.0s refresh excludes the unmap at 2.3s: the mapping is
    // still open at the first boundary.
    assert!(full_blocks[0].contains("open_mappings = 1"));
    assert!(full_blocks[0].contains("live_observed_allocation_bytes = 4096"));
    assert!(!full_blocks[0].contains("completed_lifetime_count = 1"));
}

#[test]
fn top_device_filter_warns_once() {
    let dir = lifecycle("lifecycle-nested");
    let out = run_top(&bin(), &["--device", "nope"], &dir);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("{device="));
    assert!(stdout.contains("bounce_attempts = 1"));
    assert!(stdout.contains("[device: nope]"));
    assert_eq!(stderr.matches("matches no known device").count(), 1);
    assert!(stderr.contains("memveil top: --device 'nope' matches no known device\n"));
    // Resolving ids and catalog names stay quiet.
    for filt in ["dev-1", "testdev0"] {
        let hit = run_top(&bin(), &["--device", filt], &dir);
        assert_eq!(hit.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&hit.stdout).contains("{device=dev-1}"));
        assert!(!String::from_utf8_lossy(&hit.stderr).contains("matches no known device"));
    }
}

#[test]
fn top_hostile_filter_stays_escaped() {
    let hostile = "a\x1b[2J\nb\tc\rd\x07e\x7ff";
    let esc = "a�[2J\\nb\\tc\\rd�e�f";
    let dir = lifecycle("lifecycle-nested").to_string_lossy().into_owned();
    let out = run(
        &bin(),
        &["top", "--interval", "1s", "--device", hostile, &dir],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches("matches no known device")
            .count(),
        1
    );
    assert!(!out.stdout.contains(&0x1b));
    assert!(!out.stderr.contains(&0x1b));
    assert!(!out.stdout.contains(&0x7f));
    assert!(!out.stderr.contains(&0x7f));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!(
        "--- refresh 1 @ 2000000000 ns (+1.0s) --- [device: {esc}]"
    )));
    assert!(stdout.contains(&format!(
        "--- refresh 2 @ 2500000000 ns (+1.5s) --- [device: {esc}]"
    )));
}

#[test]
fn top_compact_is_a_usage_error() {
    let out = run_top(&bin(), &["--compact"], &lifecycle("lifecycle-nested"));
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown option: --compact"), "{err}");
}

#[test]
fn top_default_blocks() {
    // Headlines per refresh, the full report as the final block.
    let dir = lifecycle("lifecycle-nested");
    let out = run_top(&bin(), &[], &dir);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    let blocks: Vec<&str> = text
        .split("--- refresh ")
        .filter(|b| !b.trim().is_empty())
        .collect();
    assert_eq!(blocks.len(), 2);
    assert!(blocks[0].contains("verdict: "));
    assert!(blocks[0].contains("attempts: "));
    assert!(blocks[0].contains("detail: "));
    assert!(blocks[0].contains("terminal: "));
    assert!(blocks[0].contains("findings: "));
    assert!(!blocks[0].contains("memveil report "));
    assert!(!blocks[0].contains("metrics ("));
    assert!(blocks[1].contains("memveil report "));
    assert!(blocks[1].contains("metrics ("));
}

#[test]
fn top_strict_keeps_full_stdout() {
    let dir = fixture("sealed-partial");
    let plain = run_top(&bin(), &[], &dir);
    let strict = run_top(&bin(), &["--strict"], &dir);
    assert_eq!(plain.status.code(), Some(0));
    assert_eq!(strict.status.code(), Some(4));
    assert_eq!(strict.stdout, plain.stdout);
}

#[test]
fn top_long_lived_policy() {
    let open = lifecycle("open-at-end");
    let plain = run_top(&bin(), &[], &open);
    assert_eq!(plain.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("LONG_LIVED_ALLOCATION"));
    let found = run_top(&bin(), &["--long-lived-after", "1s"], &open);
    assert_eq!(found.status.code(), Some(0));
    let text = String::from_utf8_lossy(&found.stdout);
    assert!(text.contains("LONG_LIVED_ALLOCATION"));
    assert!(text.contains("not a leak"));
    let nested = lifecycle("lifecycle-nested");
    let unknown = run_top(&bin(), &["--long-lived-after", "1s"], &nested);
    assert_eq!(unknown.status.code(), Some(0));
    let text = String::from_utf8_lossy(&unknown.stdout);
    assert!(text.contains("LONG_LIVED_NOT_EVALUATED"));
    assert!(text.contains("No open mappings at the horizon"));
}

#[test]
fn top_sigint_finishes_final() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let dir = lifecycle("lifecycle-nested").to_string_lossy().into_owned();
    let mut child = Command::new(bin())
        .args(["top", "--interval", "1s", &dir])
        .current_dir(repo_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn top");
    let pid = child.id() as i32;
    // It sleeps a full interval before the final refresh.
    let start = Instant::now();
    let wchan = format!("/proc/{pid}/wchan");
    while !std::fs::read_to_string(&wchan).is_ok_and(|at| at.contains("nanosleep")) {
        let ended = child.try_wait().expect("poll");
        assert!(ended.is_none(), "top ended before the signal");
        assert!(start.elapsed() < Duration::from_secs(120), "no sleep");
        std::thread::sleep(Duration::from_millis(5));
    }
    // SAFETY: SIGINT to the spawned child only.
    let rc = unsafe { libc::kill(pid, libc::SIGINT) };
    assert_eq!(rc, 0);
    let out = child.wait_with_output().expect("reap");
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("successful_allocations = 1"));
}

#[test]
fn top_live_mode_refusals() {
    let tmp = std::env::temp_dir().join(format!("memveil-top-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let live_out = tmp.join("cap");
    let live_str = live_out.to_str().expect("tmp path is UTF-8");
    let nested = lifecycle("lifecycle-nested").to_string_lossy().into_owned();
    // Replay DIR plus live --output refuses.
    let out = run(&bin(), &["top", &nested, "--output", live_str]);
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("replay") && err.contains("live"), "{err}");
    // Live durations parse through the shared record parser: one
    // duration grammar everywhere, so the error matches report/top.
    let out = run(&bin(), &["top", "--output", live_str, "--duration", "nope"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--duration: nope is no duration; write 10, 10s, 2m or 1h")
    );
    // Replay refuses live-only flags.
    let out = run(&bin(), &["top", &nested, "--capability", "census"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("live options need --output"));
    // Collection budgets refuse before any write.
    let out = run(
        &bin(),
        &["top", "--output", live_str, "--max-events-bytes", "5"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        out.stderr,
        b"memveil top: --max-events-bytes takes a number from 131072 to 4294967296, not 5\n"
    );
    assert!(out.stdout.is_empty());
    assert!(!live_out.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn doctor_text_shape() {
    // Live admission depends on host state, so the exit rides in
    // {0, 3} while the report shape and stream split stay exact.
    let out = run(&bin(), &["doctor"]);
    assert!(out.status.code() == Some(0) || out.status.code() == Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("memveil doctor (passive, live evidence)\n"));
    assert!(stdout.contains("verdict: "));
    assert!(stdout.contains("summary: "));
    assert!(stdout.ends_with('\n'));
}

#[test]
fn doctor_json_shape_and_schema() {
    let out = run(&bin(), &["doctor", "--format", "json"]);
    assert!(out.status.code() == Some(0) || out.status.code() == Some(3));
    assert!(out.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"format\": \"memveil-doctor\""));
    assert!(stdout.contains("\"mode\": \"passive\""));
    // Oracle check: the emitted JSON validates against the schema.
    let tmp = std::env::temp_dir().join(format!("memveil-doctor-{}.json", std::process::id()));
    std::fs::write(&tmp, &out.stdout).expect("write doctor json");
    let schema = repo_root().join("schemas/doctor-v0.7.schema.json");
    let check = std::process::Command::new("python3")
        .arg("-c")
        .arg("import json,jsonschema,sys; jsonschema.validate(json.load(open(sys.argv[1])), json.load(open(sys.argv[2])))")
        .arg(&tmp)
        .arg(schema)
        .output()
        .expect("run jsonschema");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn the_options_for_documents_are_unknown() {
    for verb in ["record", "top", "doctor"] {
        for option in ["--profile", "--profiles-dir"] {
            for args in [vec![verb, option, "x"], vec![verb, &format!("{option}=x")]] {
                let out = run(&bin(), &args);
                assert_eq!(out.status.code(), Some(2), "{args:?}");
                assert!(out.stdout.is_empty(), "{args:?}");
                let err = String::from_utf8_lossy(&out.stderr);
                let want = format!("memveil {verb}: unknown option: {option}");
                assert!(err.starts_with(&want), "{args:?} {err}");
            }
        }
    }
}

#[test]
fn doctor_usage_errors() {
    for args in [
        vec!["doctor", "--bogus"],
        vec!["doctor", "--capability"],
        vec!["doctor", "--capability", "attempt-trace,nope"],
    ] {
        let out = run(&bin(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("memveil doctor: "),
            "{args:?}"
        );
    }
    let out = run(&bin(), &["doctor", "--capability", "attempt-trace,nope"]);
    assert_eq!(
        out.stderr,
        b"memveil doctor: unknown capability: nope; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, bounce-callers, census, object-lifetimes, dma-paths, mapping-inventory, exposure-context, io\n"
    );
}
