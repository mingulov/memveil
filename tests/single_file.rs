// SPDX-License-Identifier: GPL-3.0-or-later
//! The program alone, with no profiles directory beside it.
//!
//! Every case copies the built binary into a new directory tree and
//! runs it there. No case loads BPF unless the suite runs as root.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FILES_ONLY: &str = "mapping-inventory,exposure-context";

struct Tree(PathBuf);

impl Tree {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("memveil-single-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("temp tree");
        Self(root)
    }

    /// Copy the program to `rel` and return its path.
    fn program(&self, rel: &str) -> PathBuf {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::copy(env!("CARGO_BIN_EXE_memveil"), &path).expect("copy program");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run in the program's own directory; retry only a busy text file.
fn run(program: &Path, args: &[&str]) -> Output {
    let mut tries = 0;
    loop {
        let out = Command::new(program)
            .args(args)
            .current_dir(program.parent().expect("parent"))
            .output();
        match out {
            Ok(out) => return out,
            Err(err) if err.raw_os_error() == Some(26) && tries < 600 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(err) => panic!("run program: {err}"),
        }
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn single_file_runs_doctor_and_record_admission() {
    let tree = Tree::new("lone");
    let program = tree.program("empty/memveil");
    for args in [
        vec!["doctor"],
        vec!["doctor", "--capability", "census"],
        vec!["doctor", "--capability", FILES_ONLY],
    ] {
        let out = run(&program, &args);
        let text = stdout(&out);
        assert!(
            matches!(out.status.code(), Some(0 | 3)),
            "{args:?} {}",
            stderr(&out)
        );
        assert_eq!(stderr(&out), "", "{args:?}");
        assert!(text.contains("\nverdict: "), "{args:?} {text}");
        assert!(!text.contains("profile"), "{args:?} {text}");
        assert!(!text.contains("examples/"), "{args:?} {text}");
    }
    // Every recording verb gets past the profiles, whatever this host then allows.
    for args in [
        vec!["record", "--capability", "census", "--duration", "1"],
        vec!["top", "--capability", "census", "--duration", "1"],
    ] {
        let mut args = args.clone();
        args.extend(["--output", "census"]);
        let err = stderr(&run(&program, &args));
        assert!(!err.contains("profiles"), "{args:?} {err}");
        let _ = std::fs::remove_dir_all(program.with_file_name("census"));
    }
}

#[test]
fn help_names_no_file_that_a_lone_program_lacks() {
    let program = Path::new(env!("CARGO_BIN_EXE_memveil"));
    for verb in ["help", "doctor", "record", "report", "top", "activity"] {
        let text = stdout(&run(program, &[verb, "--help"]));
        assert!(!text.is_empty(), "{verb}");
        for path in ["See docs/", "examples/", "schemas/", "bin/"] {
            assert!(!text.contains(path), "{verb} names {path}");
        }
    }
}

#[test]
fn a_capture_of_a_lone_program_says_what_was_checked() {
    let tree = Tree::new("capture");
    let lone = tree.program("empty/memveil");
    let args = ["record", "--capability", FILES_ONLY, "--duration", "1"];
    let out = run(&lone, &[&args[..], &["--output", "cap"]].concat());
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let session = lone.with_file_name("cap/session.json");
    let session = std::fs::read_to_string(session).expect("session");
    let (_, rest) = session
        .split_once("\"profile.decision\"")
        .expect("profile.decision");
    let (_, rest) = rest.split_once(':').expect("value");
    let text = rest.split('"').nth(1).expect("text");
    assert_eq!(text, "nothing attaches, no hook checked");
}
