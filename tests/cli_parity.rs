// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI parity tests: dispatch, exits, and output shapes.
//!
//! Ungated tests pin exit codes and output shapes through the built
//! binary. The Mojo byte-equality differentials below retired at
//! the cutover (no Mojo binary exists anymore) and skip
//! permanently with cause; byte-identical behavior stays pinned
//! by the fixture and golden tests.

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

/// The Mojo-built comparison binary: permanently retired at the
/// cutover (no Mojo binary exists anymore). Kept returning None
/// so the differentials below skip with cause instead of
/// disappearing silently.
fn mojo_bin() -> Option<PathBuf> {
    None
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
            "{{\n        \"device_id\": \"d{i:04}{}\",\n        \"name\": \"n{i:05}{}\",\n        \"driver\": \"g{i:04}{}\",\n        \"identity_status\": \"resolved\"\n      }}",
            "x".repeat(123),
            "y".repeat(250),
            "z".repeat(123),
        ));
    }
    let mut out = session[..open].to_string();
    out.push('\n');
    out.push_str(&entries.join(",\n"));
    out.push('\n');
    out.push_str(&session[close..]);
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
        "usage: memveil <shared|record|report|compare|profile|activity|top|doctor|qualify|bind-profile|help|version> [args]\n"
    ));
}

#[test]
fn unknown_verb_prints_usage_to_stderr() {
    let out = run(&bin(), &["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.starts_with("usage: memveil "));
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
    for verb in [
        "shared",
        "record",
        "report",
        "top",
        "doctor",
        "qualify",
        "bind-profile",
    ] {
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
fn the_removed_profile_modes_are_usage_errors() {
    // A capture both modes read before, so only the mode is at fault.
    let capture = repo_root().join("examples/lifecycle-copy");
    let capture = capture.to_str().unwrap();
    for args in [
        vec!["profile"],
        vec!["profile", "bogus"],
        vec!["profile", "residence", capture],
        vec![
            "profile",
            "cleanup",
            capture,
            "--expect",
            "temporary-private",
            "--deadline",
            "10ms",
        ],
    ] {
        let out = run(&bin(), &args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            err.starts_with("memveil profile: expected save or compare\n"),
            "{args:?}: {err}"
        );
        assert!(
            err.contains("usage: memveil profile save "),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn report_missing_dir_exits_two() {
    let out = run(&bin(), &["report"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"memveil report: missing capture directory\n");
}

#[test]
fn report_bad_format_exits_two() {
    let dir = fixture("sealed-complete");
    let out = run_report(&bin(), &["--format", "yaml"], &dir);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stderr, b"memveil report: unknown format: yaml\n");
}

#[test]
fn report_bad_duration_exits_two() {
    let dir = fixture("sealed-complete");
    let out = run_report(&bin(), &["--long-lived-after", "bogus"], &dir);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        out.stderr,
        b"memveil report: --long-lived-after DurationError(message=bad duration: bogus)\n"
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
        b"memveil report: cannot read capture: no final session; verified checkpoint prefix 1155 bytes; use --allow-partial to recover\n"
    );
    // With the flag the recovery renders and exits 4.
    let out = run_report(&bin(), &["--allow-partial"], &dir);
    assert_eq!(out.status.code(), Some(4));
    assert!(out.stderr.is_empty());
    assert!(out.stdout.ends_with(b"\n"));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("checkpoint_prefix (verified bytes=1155")
    );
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
    assert_eq!(out.stderr, b"memveil record: unknown option: --bogus\n");
}

#[test]
fn record_refusal_leaves_no_residue() {
    let tmp = std::env::temp_dir().join(format!("memveil-cli-test-{}", std::process::id()));
    let outdir = tmp.join("newdir");
    let _ = std::fs::remove_dir_all(&tmp);
    let out = run(
        &bin(),
        &[
            "record",
            "--output",
            outdir.to_str().expect("tmp path is UTF-8"),
            "--profiles-dir",
            "/nonexistent-profiles-dir-xyz",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(!outdir.exists(), "refusal must not create the output dir");
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("memveil record: "));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn record_budget_refusal_is_exact() {
    let tmp = std::env::temp_dir().join(format!("memveil-cli-test-{}", std::process::id()));
    for (value, want) in [
        (
            "131071",
            &b"memveil record: budget 131071 below 131072\n"[..],
        ),
        (
            "4294967297",
            &b"memveil record: budget 4294967297 above 4294967296\n"[..],
        ),
    ] {
        let outdir = tmp.join(format!("budget-{value}"));
        let out = run(
            &bin(),
            &[
                "record",
                "--output",
                outdir.to_str().expect("tmp path is UTF-8"),
                "--profiles-dir",
                "/nonexistent-profiles-dir-xyz",
                "--max-events-bytes",
                value,
            ],
        );
        assert_eq!(out.status.code(), Some(3), "budget {value}");
        assert!(out.stdout.is_empty(), "budget {value}");
        assert_eq!(out.stderr, want, "budget {value}");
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
    // Pinned Rust reality (no Mojo oracle): every --help plus
    // --version byte-pinned. Help prose describes the shipped
    // product (embedded objects, linked loader, explicit-only
    // minting); any wording change re-pins here deliberately.
    const TOP_HELP: &str = r#"usage: memveil <shared|record|report|compare|profile|activity|top|doctor|qualify|bind-profile|help|version> [args]

Investigate memory sharing and I/O in x86-64 Linux guests. Verbs:
  shared        show what memory the host can read, on one screen
  doctor        check which observations are available (passive by default)
  record        capture selected guest activity (root for eBPF tracing)
  report        inspect a capture or evaluate a policy offline
  compare       compare compatible measurements across two captures
  profile       save and compare a local workload reference
  activity      find bounce and copy bursts, including between pool samples
  top           watch live, or replay a capture over time
advanced:
  qualify       run a local smoke test and save a receipt for extra channels
  bind-profile  create a host-bound profile for qualify
Start: sudo memveil shared, or with a command: sudo memveil shared -- COMMAND
More: memveil doctor → sudo memveil record --output /tmp/cap1 --duration 10 → memveil report /tmp/cap1
Run 'memveil <verb> --help' for verb options.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const HELP_VERB: &str = r#"usage: memveil <shared|record|report|compare|profile|activity|top|doctor|qualify|bind-profile|help|version> [args]

Investigate memory sharing and I/O in x86-64 Linux guests. Verbs:
  shared        show what memory the host can read, on one screen
  doctor        check which observations are available (passive by default)
  record        capture selected guest activity (root for eBPF tracing)
  report        inspect a capture or evaluate a policy offline
  compare       compare compatible measurements across two captures
  profile       save and compare a local workload reference
  activity      find bounce and copy bursts, including between pool samples
  top           watch live, or replay a capture over time
advanced:
  qualify       run a local smoke test and save a receipt for extra channels
  bind-profile  create a host-bound profile for qualify
Start: sudo memveil shared, or with a command: sudo memveil shared -- COMMAND
More: memveil doctor → sudo memveil record --output /tmp/cap1 --duration 10 → memveil report /tmp/cap1
Run 'memveil <verb> --help' for verb options.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const SHARED_HELP: &str = r#"usage: memveil shared [--output DIR] [--duration SECONDS] [--after SECONDS]
       [--since DIR] [--format text|json] [--strict] [-- COMMAND [ARG...]]

Show on one screen what memory of this guest the host can read, what was
given back, and what is not known. The total needs root and, for now, an
AMD SEV-SNP guest that is not on Hyper-V.

  sudo memveil shared                    record for 10 seconds
  sudo memveil shared -- ./my-workload   record while a command runs

--output DIR       new directory for the recording
                   (default: ./memveil-shared-YYYYMMDD-HHMMSS, in UTC)
--duration SECONDS how long to record without a command (default: 10)
--after SECONDS    how long to record after the command ended, to see
                   what comes back late (1 to 300, default: 10)
--since DIR        also say what changed since the recording in DIR, which
                   must be of this guest
--format json      the same facts as one JSON line, with exact numbers
--strict           exit 4 when a line that was asked for is unknown

Under sudo the command runs as the user who called sudo, not as root.
Its name, arguments and environment are never stored or shown, only how
it ended. Ctrl-C ends the recording and still prints the screen.

Exit 0 means the screen was printed, also when the command failed. It
never means that all is fine. 1: error, 2: usage, 3: cannot record,
4: unknown lines under --strict. With --since and a screen, 2: DIR cannot be
compared, for example another guest or RAM size. See docs/shared.md.
MemVeil performs no attestation and cannot observe host reads.
"#;
    const COMPARE_HELP: &str = r#"usage: memveil compare LEFT RIGHT --left-role ROLE --right-role ROLE \
  --left-workload ID --right-workload ID --left-epoch N --right-epoch N \
  [--metric ID ...] [--format text|json] [--show-samples] [--explain]

Compare two captures metric by metric over paired baseline samples.
Use --metric NAME across samples or --metric SOURCE/SAMPLE/NAME for one printed row.
Each side binds a logical role, a caller-asserted workload id, and an
explicit epoch; no side defaults. Compatible metrics carry exact
deltas; the rest refuse per metric with a typed reason and no delta.
--explain adds interpretation and next checks, not a safety verdict;
it includes the retained samples and labels caller-asserted context.
--show-samples adds retained values and their scope on each side. It
does not change deltas, refusals, or exits.
Each side must be sealed: sealed means its local integrity digest
verifies. Roles are logical names, never capture ids. Exits: 0 exact rows,
2 invalid request or capture with no rows, 4 refused rows.
"#;
    const PROFILE_HELP: &str = r#"usage: memveil profile save CAPTURE --output REFERENCE --workload ID --epoch N
       [--completed-bytes BYTES] [--input-class ID] [--context KEY=ID ...]
   or: memveil profile compare REFERENCE CANDIDATE --workload ID --epoch N
       [--completed-bytes BYTES] [--input-class ID] [--context KEY=ID ...] [--vary ID]
       [--metric ID ...] [--format text|json]

Save a standalone copy of a sealed capture with a versioned reference.
Workload is an opaque name, never a path; it, epoch and completed bytes are caller assertions.
For live comparisons declare kernel, device, driver, runtime, settings, concurrency and background.
Use --vary KEY for one changed context field. Missing or unknown fields withhold deltas.
The reference includes the capture; no overwrite. Compare re-verifies it.
A local integrity digest establishes consistency, not authenticity.
Results are descriptive; a single pair is not a regression or safety verdict.
"#;
    const RECORD_HELP: &str = r#"usage: memveil record --output DIR [--object PATH]
       [--duration SEC] [--max-events-bytes N] [--observe-after-ms N]
       [--bridge PATH] [--profile ID|PATH]
       [--profiles-dir DIR] [--capability IDS]
       [--lc-object PATH] [--cp-object PATH]
       [--journal-object PATH] [--journal-callers]
       [--journal-profile ID|PATH] [--exercise-sev-guest]
       [--host-object PATH] [--host-profile ID|PATH]
       [--device NAME] [--strict]

conversion-journal selects only global wrapper requests/results.
--exercise-sev-guest (SEV-SNP, with conversion-journal) reloads the
sev-guest module before the window to check the hooks see its
conversions; a miss refuses. It skips a module that is in use.
Mixed lists also select attempts. Journal callers are off by default.
Without a journal profile the running kernel itself is checked.
Mixed journal-plus-lifetimes requests bind the journal leg with
--journal-profile (defaulting to --profile); each leg binds
exactly, and either refusal aborts before attach or output.

Capture swiotlb bounce attempts into DIR (needs root): the
common case is sudo memveil record --output DIR --duration 10.
SEC defaults to 60; N defaults to 1073741824 (1 GiB, the replay
default) and must lie in 131072..4294967296; a larger
capture replays with the same --max-events-bytes.
SEC counts from the ready line, printed once every selected
source listens. The recorded window can start before that
line, so it can be longer than SEC by the time the start takes.
--observe-after-ms N opts into one completion receipt via stdin pipe.
After readiness, send: complete SESSION EARLIEST_NS LATEST_NS
then close the pipe. Use guest CLOCK_MONOTONIC nanoseconds.
The normal duration and size limits still apply. The marker is
controller-declared, and follow-up does not prove source coverage.
Without --profile, the first validated profile passing
full identity binding wins, then the first reference
profile whose receipt verifies, else the first covering
reference profile verifies its interfaces live; an
explicit --profile that fails binding (or the live
check) refuses. Diagnostics go to stderr.
--profile takes a shipped id, else a file. Name a file with a
path: ./my-host.json.

--capability selects extra channels as a comma-separated
list without spaces (default: attempt-trace).
Only mapping-lifecycle and copy-actual imply attempt-trace.
Snapshot and journal channels do not add attempt tracing.
mapping-lifecycle uses --lc-object
and copy-actual uses --cp-object when given, else the
embedded object for that channel; the winning profile
must declare each requested capability supported (or
candidate) and either bind the matching object bytes
or pass the live check, else the run refuses naming
the capability. census, mapping-inventory and
exposure-context attach no hook and need no declaration.
Extra channels never run partial:
without full narrow binding or a passing live check
the run refuses.

--device NAME keeps only the bounce attempts whose
observed device name is exactly NAME (a literal
exact match: no glob, prefix, or case folding).
Lifecycle/copy records and global counters, pool
samples, and conversions are always retained, and
the selector is recorded in the session capture
filters with its dropped-attempt count.
The conversion journal is global and rejects --device.

--strict exits 4 unless the record verdict is complete.

artifact overrides (rarely needed):
Without --bridge, the statically linked loader runs
and bridge-bound receipt checks stay unverified: a
local-auto receipt that needs a bridge hash refuses
as bridge-unchecked. Without --object, --lc-object,
or --cp-object, each channel loads its embedded
object bytes; explicit paths win verbatim.

Example:
  sudo memveil record --output /tmp/cap1 --duration 10
  sudo memveil record --output /tmp/cap2 --duration 30 --capability attempt-trace,mapping-lifecycle

Exit 0 for a finalized capture (including zero-event
and signal stops; completeness rides in the session
verdict), 4 under --strict unless the verdict is
complete, 3 when the run cannot start, 2 on
usage errors, 1 on error or unfinalizable output.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const REPORT_HELP: &str = r#"usage: memveil report [--format text|json|markdown|conversion-timing|virtio-hook-mix|source-quality] [--allow-partial]
       [--strict] [--assessment] [--policy FILE] [--long-lived-after DURATION]
       [--max-line-bytes N] [--max-session-bytes N]
       [--max-events-bytes N]
       [--source ID] [--source-profile PROFILE] [--require-channels CHANNELS] DIR
       memveil report --since OLD NEW [--strict]

Explain one capture: the common case is memveil report DIR
(no root needed). Read the capture in DIR, reduce its events
to metrics, and print one report on stdout. Diagnostics go to
stderr. Counts always cover the whole capture window.

  --format NAME     text (default), json, markdown, conversion-timing, virtio-hook-mix, or source-quality.
                    conversion-timing is experimental JSON for retained
                    journal, object-lifetimes or TDX callback intervals.
                    virtio-hook-mix reports retained queue hook types.
                    source-quality is experimental JSON for a verified source.
  --source ID       exact registered source id for source-quality.
  --source-profile PROFILE
                    optional exact profile id for source-quality.
  --require-channels CHANNELS
                    required comma-separated quality channels for source-quality.
                    Names: detail,aggregate,identity,baseline,terminal.
  --allow-partial   recover a verified checkpoint prefix.
  --strict          exit 4 unless the report verdict is
                    complete. Object-lifetime and TDX timing also need
                    a finalized capture with verified session commitment.
  --assessment      summarize guest-visible observations, gaps and next checks
                    (text/json; optional authored --policy, unchanged exits).
  --since OLD NEW   say what changed between two recordings of one guest:
                    platform, kernel, configuration, shared total, sharers.
                    Only --strict can be added: exit 4 when a part, or
                    something in it, could not be compared. Recordings of
                    different guests are refused with exit 2.
  --policy FILE     evaluate one authored policy file
                    against the capture and show the
                    per-rule results.
  --long-lived-after DURATION
                    enable the informational long-lived
                    finding past this open age, plus count
                    bounds for observed mapping births.
                    Units: ms, s, m, h (bare digits: s).
  --max-line-bytes N
                    per-record cap, at most 65536.
  --max-session-bytes N
                    session file cap, at most 16777216.
  --max-events-bytes N
                    total work cap, at most 4294967296.

Example:
  memveil report /tmp/cap1
  memveil report --format json /tmp/cap1

Exit 0 for a rendered report (completeness rides in the
verdict field), 4 under --strict unless the verdict is
complete, and 4 for checkpoint recovery. With --policy,
a proved strict violation exits 5, incomplete strict
evidence exits 4, and a non-strict run shows the policy
result with exit 0. Invalid input or
usage exits 2; corrupt final captures are never recovered.
source-quality independently exits 0 when requested channels
qualify, or 4 when withheld. It does not use --strict, --policy,
--allow-partial or --long-lived-after.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const TOP_VERB_HELP: &str = r#"usage: memveil top [--interval DURATION] [--device NAME]
       [--refresh-range START:END] [--no-wait]
       [--strict] [--compact] [--full] [--long-lived-after DURATION]
       [--allow-partial] [--max-line-bytes N]
       [--max-session-bytes N] [--max-events-bytes N] DIR
   or: memveil top DIR --compare-at DURATION [--allow-partial]
   or: memveil top --output DIR [--object PATH]
       [--duration SEC] [--max-events-bytes N]
       [--bridge PATH] [--profile ID|PATH]
       [--profiles-dir DIR] [--capability IDS]
       [--lc-object PATH] [--cp-object PATH]
       [--journal-object PATH] [--journal-callers]
       [--journal-profile ID|PATH]
       [--host-object PATH] [--host-profile ID|PATH]
       [--interval DURATION] [--device NAME]
       [--strict] [--compact] [--full] [--long-lived-after DURATION]

Only mapping-lifecycle and copy-actual imply attempt-trace.
Journal-only uses no attempts. The journal rejects --device.
Live top and replay show the journal only on its own; record it
with other capabilities and read it with memveil report.
Journal callers are off by default; provisional profiles refuse.
--profile takes a shipped id, else a file. Name a file with a
path: ./my-host.json.

Replay the capture in DIR: the common case is memveil top DIR,
printing one short headline block per interval of capture time
plus a final full-window report. Each refresh prints the six-line
verdict-plus-headlines block; only the final block
prints the full report.
With --output, observe the live system instead, retaining
the capture in DIR while printing the same summaries.
--duration counts from the ready line, printed once every
selected source listens. The recorded window can start before
that line, so it can be longer by the time the start takes.
Replay refreshes show the file prefix seen so far, not every
record before the displayed timestamp. Later rows can have earlier
timestamps; they never revise an already printed refresh.
Diagnostics go to stderr.

  --interval DURATION
                    refresh cadence and wall wait, default 1s;
                    replay also accepts millisecond units (ms).
  --refresh-range START:END
                    replay only: display interim refreshes in
                    the half-open capture-relative range;
                    offsets accept s, m, h, ms, and start may
                    be zero. Every event still contributes to
                    prefix state and the full final report.
  --no-wait         replay only: skip the wall wait between refreshes.
  --compare-at DURATION
                    offline only: compare file-prefix and timestamp
                    totals strictly before each capture-relative cut.
                    The cut may be zero; accepts s, m, h, or ms.
                    Repeat for up to 16 distinct cuts (ascending order).
                    No animation or device filtering.
  --device NAME     show only this device's per-device rows
                    (exact device id or catalog name);
                    analysis still covers the whole capture.
                    Blocks name the active filter; a filter
                    matching no device warns once.
  --long-lived-after DURATION
                    enable the informational long-lived
                    finding past this open age. Replay also
                    shows mapping lifetime count bounds and
                    accepts milliseconds (ms).
  --strict          exit 4 unless the final verdict is
                    complete (live mode also runs the
                    collection strictly).
  --compact         accepted for compatibility; refreshes
                    already print the short headlines block.
                    Combines with --device: headlines stay
                    global, the final block honors the filter.
  --full            print the full report per refresh
                    instead of the short headlines block.

artifact overrides (rarely needed):
Live collection resolves absent --bridge, --object,
--lc-object, and --cp-object paths as memveil record
does: embedded objects and the linked loader unless
explicit paths name files.

Example:
  memveil top --interval 1s /tmp/cap1
  memveil top --no-wait --interval 100ms --refresh-range 2s:3s /tmp/cap1
  sudo memveil top --output /tmp/cap2 --duration 10

DURATION is a decimal count with optional unit s, m, or h
(bare digits mean seconds); zero and overflow are refused.

Exit 0 for printed summaries (completeness rides in the
verdict field), 4 under --strict unless the verdict is
complete, 2 for invalid input or usage. Live mode
adds 3 for unavailable collection and 1 for errors.

Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet.
MemVeil performs no attestation and cannot observe host reads.
SWIOTLB attempts and executed copies are separate measurements.
Unmapping does not imply erasure. Exit 0 can include partial
evidence. Read `verdict:` or use `--strict`. Metadata includes boot and
kernel fingerprints. See
https://github.com/mingulov/memveil/blob/main/docs/support.md
"#;
    const DOCTOR_HELP: &str = r#"usage: memveil doctor [--json] [--profiles-dir DIR]
       [--capability LIST] [--object PATH]
       [--lc-object PATH] [--cp-object PATH]
       [--bridge PATH] [--profile ID|PATH]
       [--journal-object PATH] [--journal-callers]
       [--host-object PATH] [--host-profile ID|PATH]
       [--load-check]

Ask whether this machine can be measured: the common case is
memveil doctor (passive, no root needed), which judges every
requested capability through record admission and prints one
environment and capability report on stdout.
Diagnostics go to stderr. Exit 0 when the requested
capabilities are available, 3 when requested collection
is unavailable or unknown, 2 on usage or internal errors.
Profiles come from the package this program is in, else from
inside the program, never from the caller's working directory.
Passive by default: no BPF load, no bridge access;
--load-check checks attempt, lifecycle and copy objects without attaching.
DMA, buffers, object-lifetimes, journal and host objects stay load-unchecked.
A ready census does not prove its optional direct-map traversal.
conversion-journal selects only global wrapper requests/results.
--profile selects the journal document and, like record,
the ordinary explicit profile in the rows and
the whole-set verdict.
--journal-object and --journal-callers judge the journal
row only, with record's selection/admission semantics.
--host-profile (defaulting to --profile) and --host-object
judge the host row only, with record's selection and
admission semantics. Host selections stay load-unchecked.

  --json            print the doctor-v0.1.1 JSON report.
  --profiles-dir DIR
                    profiles directory (default: the
                    installed one, else built-in).
  --capability LIST
                    comma-separated capability ids, or all
                    (default all).
  --load-check      try the attempt, lifecycle and copy
                    loads without attaching. Other requested
                    probe objects remain load-unchecked.

artifact overrides (rarely needed):
  --object PATH     attempt channel object (default:
                    embedded).
  --lc-object PATH  lifecycle channel object (default:
                    embedded).
  --cp-object PATH  copy channel object (default:
                    embedded).
  --bridge PATH     bridge file hashed into load-check
                    receipt binding (default: linked loader).
  --profile ID|PATH shipped profile id, else a file (name
                    a file with a path: ./my-host.json).
  --journal-object PATH
                    journal channel object (default:
                    embedded).
  --journal-callers judge the journal row with bounded
                    caller processing (default: off).

Example:
  memveil doctor
  memveil doctor --load-check
"#;
    const QUALIFY_HELP: &str = r#"usage: memveil qualify --output DIR [--object PATH]
       [--bridge PATH] [--profile ID|PATH]
       [--profiles-dir DIR] [--capability IDS]
       [--lc-object PATH] [--cp-object PATH]
       [--journal-object PATH] [--journal-callers]

conversion-journal selects only global wrapper requests/results.
Mixed lists also select attempts. Journal callers are off by default.
Without a journal profile the running kernel itself is checked.
Qualify mints local receipts for ordinary channels only:
journal requests refuse with exit 3 (judge journal admission
with record or doctor instead). Receipts stay machine-local;
they never claim broader qualification.

Prove this host can be measured (needs root): the common
case is sudo memveil qualify --output DIR --object PATH
--bridge PATH, which runs a short smoke capture into DIR
and, when it proves the requested channels, publishes a
machine-local local-auto receipt under
<profiles-dir>/receipts (/var/lib/memveil/receipts
for an installed package or the program alone).
--object and --bridge are required explicit files (the
release archive has the objects): without --object the run
refuses before the smoke, and the receipt binds both
hashes. The smoke loads explicit files only, never
embedded bytes. The smoke attaches, polls, and
detaches once; an idle ring is honest success and
still qualifies.
Receipts never claim
validated. Diagnostics go to stderr.
--profile takes a shipped id, else a file. Name a file with a
path: ./my-host.json.

--capability selects channels as a comma-separated
list without spaces (default: attempt-trace).
Only mapping-lifecycle and copy-actual imply attempt-trace.
Snapshot and journal channels do not add attempt tracing.
mapping-lifecycle needs
--lc-object and copy-actual needs --cp-object when
those channels are wanted, else the run refuses
before the smoke.

Example:
  sudo memveil qualify --output /tmp/q1 --object attempt.bpf.o --bridge ./memveil
  sudo memveil qualify --output /tmp/q1 --profile ./my-host.json --object attempt.bpf.o --bridge ./memveil
"#;
    const BIND_HELP: &str = r#"usage: memveil bind-profile --output PATH [--profile ID|PATH]
       [--profiles-dir DIR] [--object PATH] [--lc-object PATH]
       [--cp-object PATH] [--capability LIST] [--profile-id ID]

Create a host-bound profile for qualify (needs root): the
common case is sudo memveil bind-profile --output PATH
--object PATH, which mints a bound reference-unvalidated
profile document for this host: hook definitions come from the
covering reference, identity bindings and tracepoint format
text are measured live. Register the minted file first in
the profiles manifest, then run qualify against it.
Format text and the kernel image need root reads; run
under sudo when they deny the current user.
Attempt-trace is the mandatory base channel; extra
channels bind together (both objects required) with
the canonical ring sizes, verified live at qualify.
Minted documents carry no BTF layouts: signature and
smoke checks still apply, layout pins do not.
--object is required: without it the run refuses.
Extra channels need --lc-object and --cp-object
together.
--profile takes a shipped id, else a file. Name a file with a
path: ./my-host.json.

Example:
  sudo memveil bind-profile --output my-host.json --object attempt.bpf.o
  sudo memveil bind-profile --output my-host.json --object attempt.bpf.o --profile-id my-host
"#;
    const VERSION_OUT: &str = r#"memveil-0.6.1-dev
"#;
    let cases: &[(&[&str], &str, i32)] = &[
        (&["--help"], TOP_HELP, 0),
        (&["help"], HELP_VERB, 0),
        (&["shared", "--help"], SHARED_HELP, 0),
        (&["compare", "--help"], COMPARE_HELP, 0),
        (&["profile", "--help"], PROFILE_HELP, 0),
        (&["record", "--help"], RECORD_HELP, 0),
        (&["report", "--help"], REPORT_HELP, 0),
        (&["top", "--help"], TOP_VERB_HELP, 0),
        (&["doctor", "--help"], DOCTOR_HELP, 0),
        (&["qualify", "--help"], QUALIFY_HELP, 0),
        (&["bind-profile", "--help"], BIND_HELP, 0),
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
fn report_bytes_equal_mojo_over_sealed() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    for name in ["sealed-complete", "sealed-empty", "sealed-partial"] {
        for extra in [
            vec![],
            vec!["--strict"],
            vec!["--format", "json"],
            vec!["--format", "markdown"],
            vec!["--format", "json", "--strict"],
        ] {
            let dir = fixture(name);
            let ours = run_report(&bin(), &extra, &dir);
            let want = run_report(&mojo, &extra, &dir);
            assert_eq!(
                ours.status.code(),
                want.status.code(),
                "{name} {extra:?} exit"
            );
            assert_eq!(ours.stdout, want.stdout, "{name} {extra:?} stdout bytes");
            assert_eq!(ours.stderr, want.stderr, "{name} {extra:?} stderr bytes");
        }
    }
}

#[test]
fn report_maximal_bytes_equal_mojo() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    let dir = maximal_capture_dir("mojo");
    let ours = run_report(&bin(), &[], &dir);
    let want = run_report(&mojo, &[], &dir);
    assert_eq!(ours.status.code(), want.status.code(), "maximal exit");
    assert_eq!(ours.stdout, want.stdout, "maximal stdout bytes");
    assert_eq!(ours.stderr, want.stderr, "maximal stderr bytes");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn report_long_lived_bytes_equal_mojo() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    let open = lifecycle("open-at-end");
    let nested = lifecycle("lifecycle-nested");
    let cases: Vec<(&Path, Vec<&str>)> = vec![
        (&open, vec!["--long-lived-after", "1s"]),
        (&nested, vec!["--long-lived-after", "1s"]),
    ];
    for (dir, extra) in cases {
        let ours = run_report(&bin(), &extra, dir);
        let want = run_report(&mojo, &extra, dir);
        assert_eq!(
            ours.status.code(),
            want.status.code(),
            "{dir:?} {extra:?} exit"
        );
        assert_eq!(ours.stdout, want.stdout, "{dir:?} {extra:?} stdout bytes");
        assert_eq!(ours.stderr, want.stderr, "{dir:?} {extra:?} stderr bytes");
    }
}

#[test]
fn checkpoint_bytes_equal_mojo() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    let dir = checkpoint_capture_dir("mojo");
    for extra in [vec![], vec!["--allow-partial"]] {
        let ours = run_report(&bin(), &extra, &dir);
        let want = run_report(&mojo, &extra, &dir);
        assert_eq!(
            ours.status.code(),
            want.status.code(),
            "report {extra:?} exit"
        );
        assert_eq!(ours.stdout, want.stdout, "report {extra:?} stdout bytes");
        assert_eq!(ours.stderr, want.stderr, "report {extra:?} stderr bytes");
    }
    let ours = run_top(&bin(), &["--allow-partial"], &dir);
    let want = run_top(&mojo, &["--allow-partial"], &dir);
    assert_eq!(ours.status.code(), want.status.code(), "top exit");
    assert_eq!(ours.stdout, want.stdout, "top stdout bytes");
    assert_eq!(ours.stderr, want.stderr, "top stderr bytes");
    let _ = std::fs::remove_dir_all(&dir);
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
fn top_compact_blocks() {
    // --compact is the default now: headlines per refresh, the
    // full report as the final block.
    let dir = lifecycle("lifecycle-nested");
    let out = run_top(&bin(), &["--compact"], &dir);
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
    let plain = run_top(&bin(), &[], &dir);
    assert_eq!(plain.stdout, out.stdout);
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
    use std::time::Duration;
    let dir = lifecycle("lifecycle-nested").to_string_lossy().into_owned();
    let mut child = Command::new(bin())
        .args(["top", "--interval", "1s", &dir])
        .current_dir(repo_root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn top");
    // One boundary refresh sleeps a full interval before the final,
    // so the process is guaranteed to be sleeping at 0.5s.
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        child.try_wait().expect("poll").is_none(),
        "top exited before the signal"
    );
    let pid = child.id() as i32;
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
            .contains("--duration DurationError(message=bad duration: nope)")
    );
    // Replay refuses live-only flags.
    let out = run(&bin(), &["top", &nested, "--profiles-dir", "/alt/profiles"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("live options need --output"));
    // Collection budgets refuse before any write.
    let out = run(
        &bin(),
        &["top", "--output", live_str, "--max-events-bytes", "5"],
    );
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stderr, b"memveil top: budget 5 below 131072\n");
    assert!(!live_out.exists());
    // Unavailable collection refuses cleanly with no escape bytes.
    let out = run(
        &bin(),
        &[
            "top",
            "--output",
            live_str,
            "--object",
            "tests/fixtures/elf/ok.o",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("memveil top:"));
    assert!(!out.stdout.contains(&0x1b));
    assert!(!out.stderr.contains(&0x1b));
    assert!(!live_out.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn top_bytes_equal_mojo_over_fixtures() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    let nested = lifecycle("lifecycle-nested");
    let open = lifecycle("open-at-end");
    let escape = fixture("escape");
    let sel = fixture("selection-retained");
    let cases: Vec<(&Path, Vec<&str>)> = vec![
        (&nested, vec![]),
        (&nested, vec!["--device", "dev-1"]),
        (&nested, vec!["--device", "testdev0"]),
        (&nested, vec!["--device", "nope"]),
        (&nested, vec!["--compact"]),
        (&nested, vec!["--strict"]),
        (&nested, vec!["--long-lived-after", "1s"]),
        (&open, vec![]),
        (&open, vec!["--long-lived-after", "1s"]),
        (&escape, vec![]),
        (&sel, vec![]),
        (&sel, vec!["--device", "nope"]),
    ];
    for (dir, extra) in cases {
        let ours = run_top(&bin(), &extra, dir);
        let want = run_top(&mojo, &extra, dir);
        assert_eq!(
            ours.status.code(),
            want.status.code(),
            "{dir:?} {extra:?} exit"
        );
        assert_eq!(ours.stdout, want.stdout, "{dir:?} {extra:?} stdout bytes");
        assert_eq!(ours.stderr, want.stderr, "{dir:?} {extra:?} stderr bytes");
    }
}

#[test]
fn doctor_text_shape() {
    // Live admission depends on host state, so the exit rides in
    // {0, 3} while the report shape and stream split stay exact.
    let out = run(&bin(), &["doctor", "--profiles-dir", "profiles"]);
    assert!(out.status.code() == Some(0) || out.status.code() == Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("memveil doctor (passive, live evidence)\n"));
    assert!(stdout.contains("verdict: "));
    assert!(stdout.contains("summary: "));
    assert!(stdout.ends_with('\n'));
}

#[test]
fn doctor_json_shape_and_schema() {
    let out = run(&bin(), &["doctor", "--json", "--profiles-dir", "profiles"]);
    assert!(out.status.code() == Some(0) || out.status.code() == Some(3));
    assert!(out.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"schema_version\": \"0.1.1\""));
    assert!(stdout.contains("\"mode\": \"passive\""));
    // Oracle check: the emitted JSON validates against the schema.
    let tmp = std::env::temp_dir().join(format!("memveil-doctor-{}.json", std::process::id()));
    std::fs::write(&tmp, &out.stdout).expect("write doctor json");
    let schema = repo_root().join("schemas/doctor-v0.1.1.schema.json");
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
    // Host mixes ride the same schema: a mixed-envelope
    // refusal must validate too, with the shared code.
    let out = run(
        &bin(),
        &[
            "doctor",
            "--json",
            "--profiles-dir",
            "profiles",
            "--capability",
            "attempt-trace,host-interfaces",
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("mixed-envelope-unsupported"));
    let tmp = std::env::temp_dir().join(format!("memveil-doctor-{}.json", std::process::id()));
    std::fs::write(&tmp, &out.stdout).expect("write doctor json");
    let schema = repo_root().join("schemas/doctor-v0.1.1.schema.json");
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
fn doctor_json_selection_refusals_validate() {
    // Both early selection refusals emit schema-valid JSON: the
    // journal row reports the shared unsupported code (the
    // schema has no channel-less or mixed-envelope code) and
    // retains the specific refusal in its diagnostic text.
    for (caps, code) in [
        (
            "conversion-journal,exposure-context",
            "mixed-envelope-unsupported",
        ),
        (
            "conversion-journal,host-interfaces",
            "mixed-envelope-unsupported",
        ),
    ] {
        let out = run(
            &bin(),
            &[
                "doctor",
                "--json",
                "--profiles-dir",
                "profiles",
                "--capability",
                caps,
            ],
        );
        assert_eq!(out.status.code(), Some(3), "{caps}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(code), "{caps}");
        let tmp =
            std::env::temp_dir().join(format!("memveil-doctor-sel-{}.json", std::process::id()));
        std::fs::write(&tmp, &out.stdout).expect("write doctor json");
        let schema = repo_root().join("schemas/doctor-v0.1.1.schema.json");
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
            "{caps}: {}",
            String::from_utf8_lossy(&check.stderr)
        );
    }
}

#[test]
fn doctor_usage_errors() {
    for args in [
        vec!["doctor", "--bogus"],
        vec!["doctor", "--profiles-dir"],
        vec!["doctor", "--capability"],
        vec![
            "doctor",
            "--capability",
            "attempt-trace,nope",
            "--profiles-dir",
            "profiles",
        ],
    ] {
        let out = run(&bin(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("memveil doctor: "),
            "{args:?}"
        );
    }
    let out = run(
        &bin(),
        &[
            "doctor",
            "--capability",
            "attempt-trace,nope",
            "--profiles-dir",
            "profiles",
        ],
    );
    assert_eq!(
        out.stderr,
        b"memveil doctor: unknown capability: nope; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, census, object-lifetimes, dma-paths, shared-buffers, host-interfaces, mapping-inventory, exposure-context, all\n"
    );
}

#[test]
fn qualify_bind_usage_errors() {
    for args in [
        vec!["qualify"],
        vec!["qualify", "--bogus", "--output", "o"],
        vec!["qualify", "--output"],
        vec!["bind-profile"],
        vec!["bind-profile", "--output", "x", "--bogus"],
        vec!["bind-profile", "--output", "x", "stray"],
        vec!["bind-profile", "--output", "x", "--profile-id"],
    ] {
        let out = run(&bin(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    let out = run(&bin(), &["qualify"]);
    assert_eq!(out.stderr, b"memveil qualify: missing --output\n");
    let out = run(&bin(), &["bind-profile", "--output", "x", "stray"]);
    assert_eq!(
        out.stderr,
        b"memveil bind-profile: unexpected argument: stray\n"
    );
}

#[test]
fn qualify_no_object_refusal() {
    let tmp = std::env::temp_dir().join(format!("memveil-qual-{}", std::process::id()));
    let outdir = tmp.join("cap");
    let out = run(
        &bin(),
        &[
            "qualify",
            "--output",
            outdir.to_str().expect("tmp path is UTF-8"),
        ],
    );
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(
        out.stderr,
        b"memveil qualify: no object: pass --object PATH\n\
          memveil qualify: fix: the object files are in bpf/ of the release archive\n"
    );
    assert!(!outdir.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn bind_refusals() {
    let tmp = std::env::temp_dir().join(format!("memveil-bind-{}", std::process::id()));
    let out = tmp.join("x.json");
    let path = out.to_str().expect("tmp path is UTF-8");
    // Unknown base profile refuses.
    let refused = run(
        &bin(),
        &[
            "bind-profile",
            "--output",
            path,
            "--profile",
            "no-such-id",
            "--profiles-dir",
            "profiles",
        ],
    );
    assert_eq!(refused.status.code(), Some(3));
    assert_eq!(
        refused.stderr,
        b"memveil bind-profile: unknown --profile: no-such-id\n"
    );
    // A bad profile id is a usage error.
    let misused = run(
        &bin(),
        &["bind-profile", "--output", path, "--profile-id", "bad id"],
    );
    assert_eq!(misused.status.code(), Some(2));
    assert_eq!(
        misused.stderr,
        b"memveil bind-profile: bad --profile-id: bad id\n"
    );
    // A malformed capability list is a usage error listing the
    // valid ids; a wellformed id without a record channel
    // refuses admission.
    let bad = run(
        &bin(),
        &[
            "bind-profile",
            "--output",
            path,
            "--capability",
            "bogus-cap",
        ],
    );
    assert_eq!(bad.status.code(), Some(2));
    assert_eq!(
        bad.stderr,
        b"memveil bind-profile: unknown capability: bogus-cap; valid capabilities: attempt-trace, mapping-lifecycle, copy-actual, conversion-observe, conversion-journal, census, object-lifetimes, dma-paths, shared-buffers, host-interfaces, mapping-inventory, exposure-context, all\n"
    );
    // The inline spelling shares the spaced error path.
    let output_eq = format!("--output={path}");
    let inline = run(
        &bin(),
        &["bind-profile", &output_eq, "--capability=bogus-cap"],
    );
    assert_eq!(inline.status.code(), Some(2));
    assert_eq!(inline.stderr, bad.stderr);
    let bad = run(
        &bin(),
        &[
            "bind-profile",
            "--output",
            path,
            "--capability",
            "conversion-observe",
        ],
    );
    assert_eq!(bad.status.code(), Some(3));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn task2_errors_equal_mojo() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    let nested = lifecycle("lifecycle-nested").to_string_lossy().into_owned();
    let open = lifecycle("open-at-end").to_string_lossy().into_owned();
    for args in [
        vec!["top"],
        vec!["top", "--interval", "nope", nested.as_str()],
        vec!["top", "--nope", nested.as_str()],
        vec!["top", "--long-lived-after", "0s", nested.as_str()],
        vec!["top", "--compact", "--device", "d", nested.as_str()],
        vec!["top", "--max-events-bytes", "64", nested.as_str()],
        vec!["top", "--max-line-bytes", "99999999", nested.as_str()],
        vec!["top", nested.as_str(), "--output", "o"],
        vec!["top", "--output", "o", "--allow-partial"],
        vec!["top", "--output", "o", "--duration", "nope"],
        vec!["top", nested.as_str(), "--profiles-dir", "/alt"],
        vec!["top", "--output", "o", "--max-events-bytes", "5"],
        vec!["top", "--interval", "1s", "--allow-partial", open.as_str()],
        vec!["doctor", "--bogus"],
        vec!["doctor", "--profiles-dir"],
        vec!["doctor", "--capability"],
        vec![
            "doctor",
            "--capability",
            "attempt-trace,nope",
            "--profiles-dir",
            "profiles",
        ],
        vec!["qualify"],
        vec!["qualify", "--bogus", "--output", "o"],
        vec!["qualify", "--output"],
        vec!["qualify", "--output", "o", "--capability", "bogus"],
        vec!["qualify", "--output", "o"],
        vec!["bind-profile"],
        vec!["bind-profile", "--output", "x", "--bogus"],
        vec!["bind-profile", "--output", "x", "stray"],
        vec!["bind-profile", "--output", "x", "--profile-id"],
        vec!["bind-profile", "--output", "x", "--profile-id", "bad id"],
        vec![
            "bind-profile",
            "--output",
            "x",
            "--profile",
            "no-such-id",
            "--profiles-dir",
            "profiles",
        ],
        vec!["bind-profile", "--output", "x", "--capability", "bogus-cap"],
        vec![
            "bind-profile",
            "--output",
            "x",
            "--capability",
            "conversion-observe",
        ],
    ] {
        let ours = run(&bin(), &args);
        let want = run(&mojo, &args);
        assert_eq!(ours.status.code(), want.status.code(), "{args:?} exit");
        assert_eq!(ours.stdout, want.stdout, "{args:?} stdout bytes");
        assert_eq!(ours.stderr, want.stderr, "{args:?} stderr bytes");
    }
    // The bind success path mints its output file, so it runs
    // against a temp dir: the shared path keeps both binaries
    // byte-comparable while the repo root stays clean.
    let bind_tmp = std::env::temp_dir().join(format!("memveil-cli-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&bind_tmp);
    std::fs::create_dir_all(&bind_tmp).expect("bind temp dir");
    let bind_out = bind_tmp.join("x").to_string_lossy().into_owned();
    let args = [
        "bind-profile",
        "--output",
        bind_out.as_str(),
        "--object",
        "tests/fixtures/elf/ok.o",
        "--profiles-dir",
        "profiles",
    ];
    let ours = run(&bin(), &args);
    let want = run(&mojo, &args);
    assert_eq!(ours.status.code(), want.status.code(), "{args:?} exit");
    assert_eq!(ours.stdout, want.stdout, "{args:?} stdout bytes");
    assert_eq!(ours.stderr, want.stderr, "{args:?} stderr bytes");
    assert!(
        !repo_root().join("x").exists(),
        "parity suite must not mint ./x"
    );
    let _ = std::fs::remove_dir_all(&bind_tmp);
}

#[test]
fn report_errors_equal_mojo() {
    let Some(mojo) = mojo_bin() else {
        eprintln!("skip: Mojo control retired at cutover");
        return;
    };
    let dir = fixture("sealed-complete").to_string_lossy().into_owned();
    for args in [
        vec!["report"],
        vec!["report", "--format", "yaml", dir.as_str()],
        vec!["report", "--long-lived-after", "bogus", dir.as_str()],
        vec!["report", "--max-line-bytes", "65537", dir.as_str()],
        vec!["report", "tests/fixtures/reader/no-such-dir"],
        vec!["record", "--output", "o", "--bogus"],
        vec!["record"],
        vec!["frobnicate"],
    ] {
        let ours = run(&bin(), &args);
        let want = run(&mojo, &args);
        assert_eq!(ours.status.code(), want.status.code(), "{args:?} exit");
        assert_eq!(ours.stdout, want.stdout, "{args:?} stdout bytes");
        assert_eq!(ours.stderr, want.stderr, "{args:?} stderr bytes");
    }
}
