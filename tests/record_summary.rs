// SPDX-License-Identifier: GPL-3.0-or-later
//! `record` says where the recording is, also when standard output is lost.

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn record(output: &Path, stdout: Stdio) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_memveil"));
    command.args([
        "record",
        "--capability",
        "exposure-context",
        "--duration",
        "1",
    ]);
    let child = command.arg("--output").arg(output).stdout(stdout);
    let child = child.stderr(Stdio::piped()).spawn().expect("record starts");
    child.wait_with_output().expect("record ends")
}

#[test]
fn a_recording_ends_with_its_place_and_the_command_that_reads_it() {
    let dir = std::env::temp_dir().join(format!("memveil-summary-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("directory");
    let output = dir.join("whole");
    let at = output.to_str().unwrap();
    let saved = format!("memveil record: saved in {at}; read it with: memveil report {at}\n");

    let done = record(&output, Stdio::piped());
    let said = String::from_utf8_lossy(&done.stderr);
    assert_eq!(done.status.code(), Some(0), "{said}");
    assert_eq!(said, saved);
    let out = String::from_utf8_lossy(&done.stdout);
    assert!(out.starts_with("ready session="), "{out}");
    let end = "\nrecord: end=duration outcome=finalized exit=0\n";
    assert!(out.ends_with(end), "{out}");

    let output = dir.join("lost");
    let at = output.to_str().unwrap();
    let full = std::fs::OpenOptions::new().write(true).open("/dev/full");
    let done = record(&output, full.expect("a full device").into());
    let said = String::from_utf8_lossy(&done.stderr);
    assert_eq!(done.status.code(), Some(0), "{said}");
    let lines: Vec<&str> = said.lines().collect();
    assert_eq!(
        lines,
        [
            "memveil record: cannot write stdout; the recording goes on".to_string(),
            format!("memveil record: saved in {at}; read it with: memveil report {at}"),
            "memveil record: cannot write stdout".to_string(),
        ]
    );
    std::fs::remove_dir_all(&dir).expect("removed");
}
