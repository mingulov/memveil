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

    /// Copy the shipped profiles to `rel`.
    fn profiles(&self, rel: &str) {
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles"),
            &self.0.join(rel),
        );
    }

    /// A profiles directory whose only profile is called `planted`.
    fn planted(&self, rel: &str) {
        let dir = self.0.join(rel);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let shipped =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles/linux-x86_64-7.0-reference.json");
        let text = std::fs::read_to_string(shipped)
            .expect("shipped profile")
            .replace("linux-x86_64-7.0-reference", "planted");
        std::fs::write(dir.join("planted.json"), text).expect("write profile");
        std::fs::write(dir.join("manifest.txt"), "planted.json\n").expect("write manifest");
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("mkdir");
    for entry in std::fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy");
        }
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

/// The value after `prefix` on the first line that starts with it.
fn line<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no line {prefix:?} in {text}"))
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
        assert_eq!(line(&text, "profile-source: "), "built-in", "{args:?}");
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
    let out = run(&program, &["bind-profile", "--output", "bound.json"]);
    assert!(!stderr(&out).contains("profiles"), "{}", stderr(&out));
    let err = stderr(&run(&program, &["qualify", "--output", "q"]));
    assert!(err.contains("no object: pass --object PATH\n"), "{err}");
    assert!(err.contains("release archive"), "{err}");
}

#[test]
fn help_names_no_file_that_a_lone_program_lacks() {
    let program = Path::new(env!("CARGO_BIN_EXE_memveil"));
    for verb in [
        "help",
        "doctor",
        "record",
        "report",
        "top",
        "compare",
        "activity",
        "profile",
        "qualify",
        "bind-profile",
    ] {
        let text = stdout(&run(program, &[verb, "--help"]));
        assert!(!text.is_empty(), "{verb}");
        for path in ["See docs/", "examples/", "schemas/", "bin/"] {
            assert!(!text.contains(path), "{verb} names {path}");
        }
    }
}

#[test]
fn doctor_names_the_document_given_by_profile() {
    let tree = Tree::new("named");
    let program = tree.program("empty/memveil");
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let snp = "linux-7.0.14-x86-lifetimes-snp";
    let host = "host-candidates/linux-7.0.14-x86-host-hyperv-snp-host";
    let snp_text = std::fs::read_to_string(shipped.join(format!("{snp}.json"))).expect("snp");
    let host_text = std::fs::read_to_string(shipped.join(format!("{host}.json"))).expect("host");
    let mine = snp_text.replace(&format!("\"{snp}\""), "\"my-host\"");
    assert_ne!(mine, snp_text);
    // A file named like a shipped id does not stand in for it.
    for (name, text) in [
        ("my-host.json", &mine),
        (snp, &mine),
        ("ghcb.json", &host_text),
    ] {
        std::fs::write(program.with_file_name(name), text).expect("write");
    }
    std::fs::write(program.with_file_name("bad.json"), "{").expect("write");
    let digest = |text: &str| memveil::platform::hash::sha256_hex(text.as_bytes());
    let by_path = format!("./{snp}");
    for (value, capability, id, source, sha) in [
        (
            "my-host.json",
            "object-lifetimes",
            "my-host",
            "file",
            digest(&mine),
        ),
        (
            by_path.as_str(),
            "object-lifetimes",
            "my-host",
            "file",
            digest(&mine),
        ),
        (snp, "object-lifetimes", snp, "built-in", digest(&snp_text)),
        (
            "ghcb.json",
            "host-interfaces",
            &host[16..],
            "file",
            digest(&host_text),
        ),
        (
            &host[16..],
            "host-interfaces",
            &host[16..],
            "built-in",
            digest(&host_text),
        ),
    ] {
        let out = run(
            &program,
            &["doctor", "--capability", capability, "--profile", value],
        );
        let text = stdout(&out);
        assert!(
            line(&text, "profile: ").starts_with(&format!("{id} (")),
            "{value} {text}"
        );
        assert_eq!(line(&text, "profile-source: "), source, "{value}");
        assert_eq!(line(&text, "profile-sha256: "), sha, "{value}");
    }
    for value in ["bad.json", "no-such-profile"] {
        let out = run(&program, &["doctor", "--profile", value]);
        assert_eq!(out.status.code(), Some(3), "{value}");
        assert!(
            !stdout(&out).contains("profile-source: "),
            "{value} {}",
            stdout(&out)
        );
    }
}

#[test]
fn a_directory_others_can_write_is_not_the_packaged_one() {
    let tree = Tree::new("writable");
    let program = tree.program("shared/bin/memveil");
    tree.planted("shared/profiles");
    let dir = tree.0.join("shared/profiles");
    for (mode, source) in [
        (0o755, "directory"),
        (0o775, "directory"),
        (0o777, "built-in"),
    ] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let text = stdout(&run(&program, &["doctor"]));
        assert_eq!(line(&text, "profile-source: "), source, "{mode:o}");
        // Both verbs say why the directory was passed over.
        let why = "packaged profiles directory not used: others can write to it";
        let ignored = source == "built-in";
        let note = format!("note: {why}");
        assert_eq!(text.lines().any(|line| line == note), ignored, "{text}");
        let out = tree.0.join(format!("cap-{mode:o}"));
        let out = out.to_str().expect("utf-8");
        let args = [
            "record",
            "--capability",
            "conversion-journal",
            "--profile",
            "none",
            "--output",
            out,
        ];
        let text = stderr(&run(&program, &args));
        let note = format!("memveil record: {why}");
        let said = text.lines().filter(|line| *line == note).count();
        assert_eq!(said, usize::from(ignored), "{text}");
        // An output that exists ends these before any profile is judged.
        let here = tree.0.to_str().expect("utf-8");
        for args in [
            ["qualify", "--object", "no-such.o", "--output", here].as_slice(),
            &["bind-profile", "--output", here],
            &["top", "--output", here],
        ] {
            let text = stderr(&run(&program, args));
            let note = format!("memveil {}: {why}", args[0]);
            assert_eq!(text.lines().any(|line| line == note), ignored, "{text}");
        }
    }
}

#[test]
fn an_unreadable_profiles_directory_says_what_to_do() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("SKIPPED: root reads every directory");
        return;
    }
    let tree = Tree::new("unreadable");
    let program = tree.program("shared/bin/memveil");
    tree.planted("shared/profiles");
    let dir = tree.0.join("shared/profiles");
    let out = tree.0.join("cap");
    let out = out.to_str().expect("utf-8");
    // The directory, then only the list in it.
    for (at, mode) in [(dir.clone(), 0o000), (dir.join("manifest.txt"), 0o200)] {
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).expect("chmod");
        for args in [
            ["doctor"].as_slice(),
            &[
                "record",
                "--capability",
                "mapping-inventory",
                "--output",
                out,
            ],
            &["qualify", "--object", "no-such.o", "--output", out],
        ] {
            let ran = run(&program, args);
            let text = stderr(&ran);
            assert!(text.contains("cannot load profiles"), "{text}");
            let fix = format!(
                "memveil {}: fix: run with sudo, or make the profiles directory readable for this user",
                args[0]
            );
            assert!(text.lines().any(|line| line == fix), "{text}");
        }
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
}

#[test]
fn a_shipped_id_of_another_kind_is_not_a_file() {
    let tree = Tree::new("kinds");
    let program = tree.program("empty/memveil");
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let journal = "linux-7.0.14-x86-journal-snp";
    let host = "linux-7.0.14-x86-host-snp";
    for (capability, value, planted) in [
        (
            "conversion-journal",
            host,
            format!("journal-candidates/{journal}.json"),
        ),
        (
            "host-interfaces",
            journal,
            format!("host-candidates/{host}.json"),
        ),
    ] {
        std::fs::copy(shipped.join(planted), program.with_file_name(value)).expect("plant");
        let doctor = |value: &str| {
            stdout(&run(
                &program,
                &["doctor", "--capability", capability, "--profile", value],
            ))
        };
        let unavailable = "candidate profile unavailable for this host";
        let text = doctor(value);
        assert!(text.contains(unavailable), "{text}");
        // With a path the same file is read.
        let text = doctor(&format!("./{value}"));
        assert!(!text.contains(unavailable), "{text}");
    }
}

#[test]
fn explicit_missing_directory_still_refuses() {
    let tree = Tree::new("explicit");
    let program = tree.program("empty/memveil");
    for args in [
        vec!["doctor", "--profiles-dir", "missing"],
        vec!["record", "--profiles-dir", "missing", "--output", "out"],
        vec!["top", "--profiles-dir", "missing", "--output", "out"],
        vec![
            "bind-profile",
            "--profiles-dir",
            "missing",
            "--output",
            "out",
        ],
        vec![
            "bind-profile",
            "--profiles-dir",
            "missing",
            "--output",
            "out",
            "--profile",
            "x",
        ],
        vec![
            "qualify",
            "--profiles-dir",
            "missing",
            "--output",
            "out",
            "--object",
            "memveil",
        ],
    ] {
        let out = run(&program, &args);
        assert_eq!(out.status.code(), Some(3), "{args:?} {}", stderr(&out));
        assert_eq!(stdout(&out), "", "{args:?}");
        assert!(
            stderr(&out).contains("profiles"),
            "{args:?} {}",
            stderr(&out)
        );
        assert!(!program.with_file_name("out").exists(), "{args:?}");
        let err = stderr(&out);
        assert!(err.contains("missing/manifest.txt does not exist"), "{err}");
        assert!(err.contains("leave out --profiles-dir"), "{err}");
    }
}

#[test]
fn broken_packaged_directory_never_falls_back() {
    let tree = Tree::new("broken");
    let program = tree.program("package/bin/memveil");
    let profiles = tree.0.join("package/profiles");
    // Emptied, then with a manifest that names a missing file.
    std::fs::create_dir_all(&profiles).expect("mkdir");
    let out = run(&program, &["doctor"]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("profiles/manifest.txt does not exist"));
    assert!(stderr(&out).contains("move the program out of bin/"));
    std::fs::write(profiles.join("manifest.txt"), "gone.json\n").expect("manifest");
    let out = run(&program, &["doctor"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run(&program, &["record", "--output", "out"]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("cannot load profiles"));
    // A dangling link is a broken directory too.
    std::fs::remove_dir_all(&profiles).expect("remove");
    std::os::unix::fs::symlink("nowhere", &profiles).expect("link");
    let out = run(&program, &["doctor"]);
    assert_eq!(out.status.code(), Some(3), "{}", stdout(&out));
}

#[test]
fn profiles_near_a_lone_program_are_not_read() {
    let tree = Tree::new("planted");
    let program = tree.program("shared/empty/memveil");
    // Beside the program's directory, and in the current directory.
    tree.planted("shared/profiles");
    tree.planted("shared/empty/profiles");
    let text = stdout(&run(&program, &["doctor"]));
    assert_eq!(line(&text, "profile-source: "), "built-in");
    assert!(!text.contains("planted"), "{text}");
    // The packaged layout reads its own directory.
    let packaged = tree.program("shared/bin/memveil");
    let text = stdout(&run(&packaged, &["doctor"]));
    assert_eq!(line(&text, "profile-source: "), "directory");
    assert!(text.contains("planted"), "{text}");
}

#[test]
fn lone_program_accepts_every_packaged_profile() {
    let tree = Tree::new("ids");
    let lone = tree.program("empty/memveil");
    let packaged = tree.program("package/bin/memveil");
    tree.profiles("package/profiles");
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles");
    let mut checked = 0;
    for (sub, capability) in [
        ("", "attempt-trace"),
        ("explicit", ""),
        ("journal-candidates", "conversion-journal"),
        ("host-candidates", "host-interfaces"),
    ] {
        for entry in std::fs::read_dir(shipped.join(sub)).expect("shipped") {
            let name = entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name");
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            let capability = match capability {
                "" if id.contains("dma") => "dma-paths",
                "" => "shared-buffers",
                other => other,
            };
            let args = ["doctor", "--profile", id, "--capability", capability];
            let [one, two] = [&lone, &packaged].map(|program| run(program, &args));
            let [a, b] = [&one, &two].map(|out| {
                stdout(out)
                    .lines()
                    .filter(|l| !l.starts_with("profile-source: ") && !l.starts_with("next: "))
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            assert_eq!(a, b, "{id}");
            assert_eq!(one.status.code(), two.status.code(), "{id}");
            for refused in ["unknown --profile", "unavailable for this host"] {
                assert!(!a.contains(refused), "{id} {a}");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 26, "one check per selectable profile");
}

#[test]
fn capture_names_the_source_and_stays_the_same_profile() {
    let tree = Tree::new("capture");
    let lone = tree.program("empty/memveil");
    let packaged = tree.program("package/bin/memveil");
    tree.profiles("package/profiles");
    let mut items = Vec::new();
    for program in [&lone, &packaged] {
        let out = run(
            program,
            &[
                "record",
                "--capability",
                FILES_ONLY,
                "--duration",
                "1",
                "--output",
                "cap",
            ],
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let session =
            std::fs::read_to_string(program.with_file_name("cap/session.json")).expect("session");
        let (_, rest) = session
            .split_once("\"profile.decision\"")
            .expect("profile.decision");
        let (_, rest) = rest.split_once(':').expect("value");
        let text = rest.split('"').nth(1).expect("text");
        let (_, source) = text.rsplit_once("; profile ").expect("source");
        items.push(source.to_string());
    }
    let digest = items[0].strip_prefix("built-in sha256:").expect(&items[0]);
    assert_eq!(digest.len(), 64);
    assert_eq!(items[1], format!("directory sha256:{digest}"));
    let doctor = stdout(&run(&packaged, &["doctor", "--capability", FILES_ONLY]));
    assert_eq!(line(&doctor, "profile-sha256: "), digest);
    let [left, right] = [&lone, &packaged].map(|p| {
        p.with_file_name("cap")
            .into_os_string()
            .into_string()
            .unwrap()
    });
    let sides = [
        ("--left-role", "a"),
        ("--right-role", "a"),
        ("--left-workload", "w"),
        ("--right-workload", "w"),
        ("--left-epoch", "1"),
        ("--right-epoch", "1"),
    ];
    let mut args = vec!["compare", &left, &right];
    args.extend(sides.iter().flat_map(|(flag, value)| [*flag, *value]));
    let out = run(&lone, &args);
    let text = stdout(&out);
    assert!(text.contains("egress-controls/"), "{text} {}", stderr(&out));
    assert!(!text.contains("profile-mismatch"), "{text}");
}
