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
        "usage: memveil <shared|record|report|activity|doctor|pack|help|version> [args]\n"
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
        assert!(text.contains("memveil COMMAND --help, or -h, says more about one."));
    }
}

#[test]
fn verb_help_flags_exit_zero() {
    for verb in ["shared", "record", "report", "doctor"] {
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
    for verb in ["record", "doctor"] {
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
    for verb in ["qualify", "bind-profile", "compare", "profile", "top"] {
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
        let told = String::from_utf8_lossy(&out.stderr);
        let why = "memveil report: not complete: attempt-trace: ";
        assert_eq!(told.is_empty(), code == 0, "{name} {extra:?}");
        assert!(told.lines().all(|line| line.starts_with(why)), "{told}");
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
    for (verb, extra) in [("record", vec!["--output", dir]), ("doctor", vec![])] {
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
    // Every --help plus --version byte-pinned; any wording
    // change re-pins here deliberately.
    const TOP_HELP: &str = r#"usage: memveil <shared|record|report|activity|doctor|pack|help|version> [args]

Show what memory of this Linux guest the host can read, and what moves
through it.

  memveil doctor                    does it work here?
  sudo memveil shared               what the host can read
  sudo memveil shared -- COMMAND    the same while a command runs
  sudo memveil record --output DIR  record the bounces
  memveil report DIR                show a recording again

Commands:
  shared    show what memory the host can read, on one screen
  record    record bounces, copies, shares and more; needs root
  report    show a recording, or what changed between two
  activity  find the busiest times of a recording (experimental)
  doctor    say what works on this machine and what helps
  pack      put a recording in one file, to send it to somebody
  help      this text, or that of a command: memveil help record
  version   the version; also -V and --version

memveil COMMAND --help, or -h, says more about one.

Exit codes of all commands:
  0  done; this never means that all is fine or that nothing is missing
  1  an error, also when standard output cannot be written
  2  wrong options, or a recording that cannot be read
  3  cannot record here
  4  incomplete, or not judged
  5  more than a limit allows

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV,
SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel
lists the memory it shares, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const SHARED_HELP: &str = r#"usage: memveil shared [--output DIR] [--duration DURATION] [--after DURATION]
       [--since DIR] [--fail-if-grown SIZE[:MODULE]]...
       [--fail-if-kept SIZE[:MODULE]]... [--fail-if-stray SIZE]
       [--fail-if-over SIZE] [--fail-if-plain FOLDER]... [--junit FILE]
       [--format text|json] [--strict] [--hooks FILE] [-- COMMAND [ARG...]]
       memveil shared --from DIR [--since DIR] ...

Show on one screen what memory of this guest the host can read, what was given
back, and what is not known. The total needs root and an AMD SEV or Intel TDX
guest, or one that Hyper-V isolates.

  sudo memveil shared                   record for 10 seconds
  sudo memveil shared -- ./my-workload  record while a command runs

  --output DIR                   new directory for the recording
  --duration DURATION            how long to record without a command
  --after DURATION               how long to record at most after the command
  --from DIR                     show this recording again, record nothing
  --since DIR                    also say what changed since this recording
  --fail-if-grown SIZE[:MODULE]  exit 5 when more is shared than before
  --fail-if-kept SIZE[:MODULE]   exit 5 when more new memory is still shared
  --fail-if-stray SIZE           exit 5 when more stray memory is shared
  --fail-if-over SIZE            exit 5 when more than that is shared
  --fail-if-plain FOLDER         exit 5 when its disk is not encrypted
  --format text|json             json: the same facts as one JSON line
  --strict                       exit 4 when something asked for is unknown
  --junit FILE                   new file with a test case for each limit
  --hooks FILE                   names of kernel functions to try first

The default of --output is ./memveil-shared-YYYYMMDD-HHMMSS, in UTC. A
DURATION is in seconds, or with s, m or h: 90, 2m. The default of --duration
is 10, or 1 without memory encryption, where nothing changes. --after ends
when all is back that was shared, at most after 1 to 300 seconds, default 10.

SIZE is in bytes, or with K, M or G: 64M. --fail-if-grown compares with the
recording of --since, else with the start of this one. --fail-if-kept counts
what was shared meanwhile. Stderr says what each limit found. MODULE is a
kernel module, vmlinux all code built into the kernel, fn=NAME one kernel
function. Stray memory is free, or in use by programs, files, kernel objects
or page tables.

FOLDER is checked at the start and at the end. The recording keeps the
answers, never the path. With --from, --fail-if-plain has no FOLDER.

Under sudo the command runs as the user who called sudo, not as root. Its
words and environment are never kept. Ctrl-C stops and prints the screen.

Exit codes:
  0  the screen was printed, also when the command failed; this never means
     that all is fine
  1  an error while recording or printing
  2  wrong options, no such command, folder or file, or --from or --since
     names a recording that cannot be read; nothing was recorded
  3  cannot record here, the output exists, or it was stopped before it began
  4  a limit or --since cannot be judged, or the recording for --junit is cut
     off; with --strict also when a line is unknown or the command failed
  5  more than a limit allows

MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/shared.md
"#;
    const RECORD_HELP: &str = r#"usage: memveil record --output DIR [--duration DURATION] [--capability LIST]
       [--device NAME] [--strict] [--max-events-bytes N]
       [--one-of N] [--observe-after-ms N] [--folder DIR]... [--hooks FILE]

Record what this guest does with its bounce buffers and with the memory that
it shares. Needs root. memveil report shows the recording.

  sudo memveil record --output ./rec                  for 60 seconds
  sudo memveil record --output ./rec --duration 2h    for two hours
  sudo memveil record --output ./rec --capability io  copies and buffers too

  --output DIR          new directory for the recording (required)
  --duration DURATION   how long to record, default 60
  --capability LIST     the sources, separated by commas without blanks
  --device NAME         only the bounces of the device with this name
  --strict              exit 4 unless each source asked for is complete
  --max-events-bytes N  size limit of the events, default 1 GiB
  --one-of N            keep 1 of N mappings with their copies
  --observe-after-ms N  go on for N ms after a workload that stdin tells of
  --folder DIR          say whether the disk below DIR is encrypted
  --hooks FILE          names of kernel functions to try first

  source             records                           needs
  attempt-trace      each request for a bounce buffer  swiotlb tracepoint
  mapping-lifecycle  each buffer taken and freed       hooks, BTF
  copy-actual        each copy to or from a buffer     hooks, BTF
  bounce-callers     which kernel code asks for them   swiotlb tracepoint, BTF
  census             the amount shared, start and end  any kernel, in part
  object-lifetimes   each range shared or given back   confidential guest, BTF
  dma-paths          DMA maps, queues (experimental)   hooks, BTF
  mapping-inventory  device memory: MMIO and DAX       any kernel
  exposure-context   swap, dumps, modules, disks       any kernel
  writeback-delay    disk write delay (experimental)   writeback tracepoint
  io                 the first four, each where it can run

Without --capability: attempt-trace, and bounce-callers where it can run.
Alone, bounce-callers writes no record for each bounce: for recordings of
hours or days. mapping-lifecycle and copy-actual add attempt-trace. A source
that cannot run here refuses the recording, and the last line says what works;
io goes on with the others; memveil doctor says which. BTF: kernel type data.

A DURATION is in seconds, or with s, m or h: 90, 2m. It counts from the line
ready, when every source listens. Ctrl-C ends the recording and keeps it.

--device compares the whole name. Everything but the bounces and their callers
is still recorded for all devices. The totals stay exact with --one-of; it is
2 to 1000 and needs mapping-lifecycle, as does --strict with copy-actual.

--max-events-bytes is 131072 to 4294967296. To read a recording larger than
the default, give report the same limit.

--observe-after-ms: when every source listens, stdout has the line ready
session=SESSION start_ns=N. After it, write one line to a pipe on stdin and
close it: complete SESSION EARLIEST_NS LATEST_NS. The workload ended between
these times of CLOCK_MONOTONIC here. --duration still ends the recording.

--folder needs exposure-context. The recording has the answer at the start and
at the end: encrypted by dm-crypt, plain, or unknown and why; never the path.

--hooks is for a kernel that renamed a function; FILE is JSON:
{"dma_map_phys": ["NEW_NAME"]}. A new version of MemVeil is better.

Exit codes:
  0  the recording is finished, also when it was stopped, has no events or
     lost some
  1  an error while recording; a line says when what came before it is saved
  2  wrong options, or no such folder or file
  3  cannot record here, or the output exists
  4  with --strict: a source that you asked for is not complete

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV,
SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel
lists the memory it shares, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/recording.md
"#;
    const REPORT_HELP: &str = r#"usage: memveil report [--format text|json|markdown] [--metrics] [--strict]
       [--allow-partial] [--max-events-bytes N] DIR
       memveil report --since OLD NEW [--strict]

Show a recording, or say what changed between two. Needs no root when the
files are yours.

  memveil report ./rec                what was recorded
  memveil report --format json ./rec  for a program
  memveil report --since ./old ./new  what changed

  --format text|json|markdown  text is the default
  --metrics                    the metrics, also of a recording of shared
  --strict                     exit 4 unless the recording is complete
  --since OLD                  say what changed from OLD to NEW
  --allow-partial              read what is left of a cut off recording
  --max-events-bytes N         limit of all work, at most 4294967296

For a recording of memveil shared it prints that screen, for any other the
metrics. --metrics, json and markdown always give the metrics. Their line
verdict says whether the recording is complete, and why not.

--since compares two recordings of one guest: platform, kernel, configuration,
shared total, sharers, and the traffic of both. Only --strict can be added.

--allow-partial reads up to the last checkpoint. A finished recording that was
changed or cut is always refused.

Exit codes:
  0  the report was printed, also when the verdict is partial
  1  an error: standard output cannot be written
  2  wrong options, or a recording that cannot be read; with --since also when
     the two cannot be compared, for example of different guests; nothing was
     printed
  4  the recording was cut off and --allow-partial read what is left; with
     --strict also when it is not complete, or something could not be compared

Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV,
SEV-ES and Intel TDX are counted too, and Azure confidential VMs whose kernel
lists the memory it shares, but nobody has tested them on a real guest.
MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/recording.md
"#;
    const DOCTOR_HELP: &str = r#"usage: memveil doctor [--capability LIST] [--load-check]
       [--hooks FILE] [--format text|json]

Say whether memveil shared works on this machine, what memveil record can
take, and what cannot be recorded, with the reason and what helps. Without
--load-check it loads nothing into the kernel. Root sees more.

  sudo memveil doctor                               does it work here?
  sudo memveil doctor --capability io --load-check  try these sources

  --capability LIST   judge only these sources, separated by commas
  --load-check        load the programs without starting them
  --hooks FILE        names of kernel functions to try first
  --format text|json  text is the default

memveil help record lists the sources. --load-check tries the programs of
attempt-trace, mapping-lifecycle and copy-actual. It does not try those of
bounce-callers, object-lifetimes, dma-paths and writeback-delay.

--hooks is for a kernel that renamed a function; FILE is JSON:
{"dma_map_phys": ["NEW_NAME"]}. A new version of MemVeil is better.

Exit codes:
  0  memveil shared works here, also in part; with --capability: memveil
     record runs with this list
  1  an error: standard output cannot be written
  2  wrong options
  3  memveil shared cannot work here; with --capability: memveil record
     refuses this list, or nobody can tell

MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/troubleshooting.md
"#;
    const ACTIVITY_HELP: &str = r#"usage: memveil activity [--bins N] [--pool-windows] [--allow-partial]
       [--format text|json] DIR

Show when a recording has the most bounces, copies and mappings. Experimental:
everything about this command can change in any release. Needs no root when
the files are yours.

  memveil activity ./rec            the busiest parts
  memveil activity --bins 60 ./rec  in 60 equal parts

  --bins N            number of equal parts, 1 to 128, default 16
  --pool-windows      add the copies between two pool samples
  --allow-partial     read what is left of a cut off recording
  --format text|json  text is the default

A part without events does not prove that the hardware was idle. What was not
recorded is unavailable, not zero. With exposure-context in the recording it
also shows how the settings were sampled. --pool-windows does not say which
pool a copy used.

Exit codes:
  0  the parts were printed
  1  an error: standard output cannot be written
  2  wrong options, or a recording that cannot be read
  4  nothing to show was recorded, or the recording was cut off and
     --allow-partial read what is left

MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/recording.md
"#;
    const PACK_HELP: &str = r#"usage: memveil pack --output FILE DIR

Put a recording in one new file, to send it to somebody or to keep it. The
file also has what memveil doctor says about this machine, and a list of what
is inside. The list is printed before the file is written. Nothing is sent.

  memveil pack ./rec --output rec.tar.gz  the recording in ./rec

  --output FILE  the new file, a .tar.gz; also -o FILE

There are no memory contents, memory addresses or keys inside. It is not
anonymous: it names the kernel, its modules and the devices. Read it before
you send it.

Pack on the machine that recorded, with sudo: root sees more for doctor. A
recording that was cut off or changed is packed too, and the list says so. To
read one, unpack it: tar -xzf FILE, then memveil report
memveil-pack/recording.

A recording under sudo that was cut off still belongs to root. For that one:
sudo env -u SUDO_UID -u SUDO_GID memveil pack DIR -o FILE

Exit codes:
  0  the file is there, also when the recording is not whole
  1  an error while writing; no part of the file is left
  2  wrong options, no recording there, or one that cannot be opened
  3  the file exists already, or cannot be made there

MemVeil performs no attestation and cannot observe host reads.
https://github.com/mingulov/memveil/blob/main/docs/recording.md
"#;
    const VERSION_OUT: &str = concat!("memveil-", env!("CARGO_PKG_VERSION"), "\n");
    let cases: &[(&[&str], &str, i32)] = &[
        (&["--help"], TOP_HELP, 0),
        (&["help"], TOP_HELP, 0),
        (&["shared", "--help"], SHARED_HELP, 0),
        (&["record", "--help"], RECORD_HELP, 0),
        (&["report", "--help"], REPORT_HELP, 0),
        (&["doctor", "--help"], DOCTOR_HELP, 0),
        (&["activity", "--help"], ACTIVITY_HELP, 0),
        (&["pack", "--help"], PACK_HELP, 0),
        (&["help", "activity"], ACTIVITY_HELP, 0),
        (&["-V"], VERSION_OUT, 0),
        (&["--version"], VERSION_OUT, 0),
    ];
    for (args, want, code) in cases {
        let out = run(&bin(), args);
        assert_eq!(out.status.code(), Some(*code), "{args:?} exit");
        assert!(out.stderr.is_empty(), "{args:?} stderr");
        assert_eq!(out.stdout, want.as_bytes(), "{args:?} stdout bytes");
    }
}

#[test]
fn doctor_text_shape() {
    // Live admission depends on host state, so the exit rides in
    // {0, 3} while the report shape and stream split stay exact.
    let out = run(&bin(), &["doctor"]);
    assert!(out.status.code() == Some(0) || out.status.code() == Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let version = concat!("memveil ", env!("CARGO_PKG_VERSION"), ", 20");
    assert!(stdout.starts_with(version), "{stdout}");
    for line in ["\nshared   ", "\nrecord   ", "\nDetails\n"] {
        assert!(stdout.contains(line), "{line:?} {stdout}");
    }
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
    for verb in ["record", "doctor"] {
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
        b"memveil doctor: unknown capability: nope; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, bounce-callers, census, object-lifetimes, dma-paths, mapping-inventory, exposure-context, writeback-delay, io\n"
    );
}
