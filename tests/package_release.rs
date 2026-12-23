// SPDX-License-Identifier: GPL-3.0-or-later
//! Release rules: which files are published, when a tag is a
//! pre-release, which program a tag names, and the two scripts
//! that check a finished set of files.

#[path = "package_helpers/mod.rs"]
mod package_helpers;

use package_helpers as h;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The six published files of version 0.6.0 as CI names them.
const ASSETS: [&str; 6] = [
    "SHA256SUMS",
    "memveil-0.6.0-1.x86_64.rpm",
    "memveil-0.6.0-linux-x86_64-musl",
    "memveil-0.6.0-linux-x86_64-musl.tar.gz",
    "memveil.spdx.json",
    "memveil_0.6.0-1_amd64.deb",
];

fn rules(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new("python3")
        .arg(h::scripts_dir().join("release-rules.py"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn release-rules.py");
    // A refusal before reading stdin closes the pipe early.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().expect("release-rules.py")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).trim().to_string()
}

fn workflow() -> String {
    fs::read_to_string(h::rust_dir().join(".github/workflows/release.yml")).unwrap()
}

/// One top-level job of the release workflow, as text.
fn job(name: &str) -> String {
    let text = workflow();
    let head = format!("\n  {name}:\n");
    let start = text.find(&head).unwrap_or_else(|| panic!("no job {name}")) + head.len();
    text[start..]
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("   "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Files with content, plus a matching SHA256SUMS.
fn dist(name: &str, files: &[&str]) -> PathBuf {
    let dir = h::scratch(name);
    let mut sums = String::new();
    for file in files.iter().filter(|file| **file != "SHA256SUMS") {
        fs::write(dir.join(file), format!("{file}\n")).unwrap();
        sums += &format!("{}  {file}\n", h::sha256_file(&dir.join(file)));
    }
    if files.contains(&"SHA256SUMS") {
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    }
    dir
}

/// A stand-in command first on PATH.
fn stub(name: &str, script: &str) -> PathBuf {
    let dir = h::scratch("stub-bin");
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

fn with_stub(bin: &Path, script: &Path, args: &[&str]) -> Output {
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    Command::new("bash")
        .arg(script)
        .args(args)
        .env("PATH", path)
        .output()
        .expect("run script")
}

#[test]
fn release_workflow_lists_six_assets() {
    let dir = dist("six", &ASSETS);
    let ok = rules(&["check-assets", "0.6.0", dir.to_str().unwrap()], "");
    assert!(ok.status.success(), "{}", stderr(&ok));
    for name in ["build", "publish"] {
        assert!(
            job(name).contains("release-rules.py check-assets \"$VERSION\" dist/artifacts"),
            "{name} does not check the asset list"
        );
    }
    // The internal bundle is an input of the packages, never an asset.
    assert!(!workflow().contains("cp \"dist/memveil-$VERSION.tar.gz\""));
}

#[test]
fn asset_list_refuses_anything_else() {
    for missing in ASSETS {
        let files: Vec<&str> = ASSETS.into_iter().filter(|f| *f != missing).collect();
        let dir = dist("five", &files);
        let out = rules(&["check-assets", "0.6.0", dir.to_str().unwrap()], "");
        assert!(!out.status.success(), "accepted without {missing}");
    }
    let mut files = ASSETS.to_vec();
    files.push("memveil-0.6.0.tar.gz");
    let dir = dist("seven", &files);
    let out = rules(&["check-assets", "0.6.0", dir.to_str().unwrap()], "");
    assert!(!out.status.success());
    assert!(stderr(&out).contains("memveil-0.6.0.tar.gz"), "{out:?}");
}

#[test]
fn checksums_name_the_other_five_files() {
    for (label, edit) in [
        ("directory", "s"),
        ("missing", "m"),
        ("changed", "c"),
        ("itself", "i"),
    ] {
        let dir = dist("sums", &ASSETS);
        let path = dir.join("SHA256SUMS");
        let sums = fs::read_to_string(&path).unwrap();
        let bad = match edit {
            "s" => sums.replace("  memveil.spdx.json", "  dist/artifacts/memveil.spdx.json"),
            "m" => sums
                .lines()
                .skip(1)
                .map(|line| format!("{line}\n"))
                .collect(),
            "c" => {
                fs::write(dir.join("memveil.spdx.json"), "other\n").unwrap();
                sums
            }
            _ => sums + &format!("{HASH}  SHA256SUMS\n"),
        };
        fs::write(&path, bad).unwrap();
        let out = rules(&["check-assets", "0.6.0", dir.to_str().unwrap()], "");
        assert!(!out.status.success(), "{label} accepted");
        assert!(stderr(&out).contains("SHA256SUMS"), "{label}: {out:?}");
    }
}

#[test]
fn only_pre_tags_are_prereleases() {
    for (tag, want) in [
        ("v0.6.0", "false"),
        ("v1.0.0", "false"),
        ("v0.6.0-pre", "true"),
        ("v0.6.0-rc.1", "true"),
    ] {
        let out = rules(&["prerelease", tag], "");
        assert!(out.status.success(), "{tag}: {}", stderr(&out));
        assert_eq!(stdout(&out), want, "{tag}");
    }
    for tag in ["0.6.0", "v0.6", "v0.6.0 -pre", "v0.6.0-", "v0.6.0\nv1", ""] {
        assert!(!rules(&["prerelease", tag], "").status.success(), "{tag:?}");
    }
    let publish = job("publish");
    assert!(publish.contains("release-rules.py prerelease \"$GITHUB_REF_NAME\""));
    assert!(!publish.contains("v0.*"));
}

#[test]
fn tag_message_names_exactly_one_program() {
    let good = format!("MemVeil 0.6.0\n\nprogram-sha256: {HASH}\n");
    let out = rules(&["program-hash"], &good);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), HASH);

    let line = format!("program-sha256: {HASH}\n");
    for (label, message) in [
        ("missing", "MemVeil 0.6.0\n".to_string()),
        ("empty", String::new()),
        ("doubled", format!("{line}{line}")),
        ("doubled, one bad", format!("{line}program-sha256: abc\n")),
        ("short", format!("program-sha256: {}\n", &HASH[1..])),
        ("long", format!("program-sha256: {HASH}0\n")),
        ("not hex", format!("program-sha256: {}g\n", &HASH[1..])),
        ("upper case", line.replace("abcdef", "ABCDEF")),
        ("trailing text", format!("program-sha256: {HASH} x\n")),
        ("indented", format!("  {line}")),
        ("inside a sentence", format!("see {line}")),
    ] {
        let out = rules(&["program-hash"], &message);
        assert!(!out.status.success(), "{label} accepted");
        assert_eq!(stdout(&out), "", "{label}");
    }
}

#[test]
fn tag_program_must_be_the_built_program() {
    let program = h::scratch("tag-program").join("memveil");
    fs::write(&program, "program\n").unwrap();
    let built = h::sha256_file(&program);
    let path = program.to_str().unwrap();
    let good = format!("Release\n\nprogram-sha256: {built}\n");
    let out = rules(&["program-hash", path], &good);
    assert!(out.status.success(), "{}", stderr(&out));
    let other = format!("Release\n\nprogram-sha256: {HASH}\n");
    let out = rules(&["program-hash", path], &other);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("differs"), "{out:?}");
    assert!(job("publish").contains("release-rules.py program-hash"));
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git");
    assert!(out.status.success(), "{args:?}: {}", stderr(&out));
    stdout(&out)
}

/// The rule step of the build job, run for a pushed tag as CI does.
fn rule_step(repo: &Path, tag: &str) -> Output {
    let build = job("build");
    let step = build.split("id: rule\n        run: |\n").nth(1).unwrap();
    let script: String = step
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("          "))
        .map(|line| format!("{line}\n"))
        .collect();
    let out = h::scratch("rule-out");
    Command::new("bash")
        .args(["-c", &script])
        .current_dir(repo)
        .env("GITHUB_SHA", git(repo, &["rev-parse", "HEAD"]))
        .env("GITHUB_EVENT_NAME", "push")
        .env("GITHUB_REF_TYPE", "tag")
        .env("GITHUB_REF_NAME", tag)
        .env("GITHUB_REF", format!("refs/tags/{tag}"))
        .env("GITHUB_REPOSITORY", "owner/repo")
        .env("GITHUB_ENV", out.join("env"))
        .env("GITHUB_OUTPUT", out.join("output"))
        .output()
        .expect("rule step")
}

#[test]
fn a_tag_must_be_on_main() {
    let root = h::scratch("tag-on-main");
    let origin = root.join("origin");
    for dir in ["origin/scripts", "origin/docs"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(origin.join("Cargo.toml"), "version = \"0.6.0\"\n").unwrap();
    fs::write(origin.join("docs/release-notes.md"), "## 0.6.0\n\nNew.\n").unwrap();
    let script = "scripts/release-rules.py";
    fs::copy(h::rust_dir().join(script), origin.join(script)).unwrap();
    git(&origin, &["init", "-q", "-b", "main"]);
    git(&origin, &["add", "."]);
    git(&origin, &["commit", "-q", "-m", "one"]);
    let message = format!("MemVeil 0.6.0\n\nprogram-sha256: {HASH}");
    // An older commit of main is on main too.
    let tagged = |name: &str, tag_first: bool| {
        if tag_first {
            git(&origin, &["tag", "-f", "-a", "v0.6.0", "-m", &message]);
        }
        git(&origin, &["commit", "-q", "--allow-empty", "-m", name]);
        if !tag_first {
            git(&origin, &["tag", "-f", "-a", "v0.6.0", "-m", &message]);
        }
        git(&origin, &["checkout", "-q", "main"]);
        // Like the checkout: the commit alone, no branch of the origin.
        let clone = root.join(name);
        fs::create_dir(&clone).unwrap();
        git(&clone, &["init", "-q"]);
        git(
            &clone,
            &["remote", "add", "origin", origin.to_str().unwrap()],
        );
        git(
            &clone,
            &["fetch", "-q", "--no-tags", "origin", "refs/tags/v0.6.0"],
        );
        git(&clone, &["checkout", "-q", "FETCH_HEAD"]);
        rule_step(&clone, "v0.6.0")
    };
    let out = tagged("older", true);
    assert!(out.status.success(), "{} {}", stdout(&out), stderr(&out));
    let out = tagged("tip", false);
    assert!(out.status.success(), "{} {}", stdout(&out), stderr(&out));
    git(&origin, &["checkout", "-q", "-b", "side"]);
    let out = tagged("side", false);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("not on main"), "{out:?}");
}

#[test]
fn release_page_shows_one_version_with_working_links() {
    let file = h::scratch("notes").join("release-notes.md");
    let path = file.to_str().unwrap();
    let text = "# Notes\n\n## 0.6.0 (new)\n\nSee [a](shared.md), [b\nc](support.md#x-y),\n\
        [d](../README.md), [e](https://example.com/x.md) and [f](#g).\n\n### More\n\nm\n\n\
        ## 0.6.0-rc.1\n\ncandidate\n\n## 0.5.0\n\nold\n";
    fs::write(&file, text).unwrap();
    let notes = |tag: &str| rules(&["notes", tag, "owner/repo", path], "");
    let base = "https://github.com/owner/repo/blob/v0.6.0";
    let out = notes("v0.6.0");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "See [a]({base}/docs/shared.md), [b\nc]({base}/docs/support.md#x-y),\n\
             [d]({base}/README.md), [e](https://example.com/x.md) and \
             [f]({base}/docs/release-notes.md#g).\n\n### More\n\nm"
        )
    );
    assert_eq!(stdout(&notes("v0.6.0-rc.1")), "candidate");
    assert!(stdout(&notes("v0.6.0-pre")).contains("/blob/v0.6.0-pre/docs/shared.md"));
    for tag in ["v0.6.1", "v0.6.00", "0.6.0"] {
        assert!(!notes(tag).status.success(), "{tag}");
    }
    // The real file: every link of the newest version leads to a file here.
    let real = h::rust_dir().join("docs/release-notes.md");
    let all = fs::read_to_string(&real).unwrap();
    let version = all.split("\n## ").nth(1).unwrap();
    let tag = format!("v{}", version.split_whitespace().next().unwrap());
    let out = rules(&["notes", &tag, "owner/repo", real.to_str().unwrap()], "");
    assert!(out.status.success(), "{}", stderr(&out));
    let page = stdout(&out);
    assert!(!page.contains("\n## "));
    let base = format!("https://github.com/owner/repo/blob/{tag}/");
    for link in page.split("](").skip(1) {
        let link = link.split(')').next().unwrap();
        assert!(link.starts_with("https://"), "{link}");
        if let Some(path) = link.strip_prefix(&base) {
            let path = path.split('#').next().unwrap();
            assert!(h::rust_dir().join(path).is_file(), "{link}");
        }
    }
    let publish = job("publish");
    assert!(publish.contains("release-rules.py notes \"$tag\""));
    assert!(!publish.contains("cat docs/release-notes.md"));
}

#[test]
fn only_a_pushed_tag_can_publish() {
    assert!(workflow().contains("\n  workflow_dispatch:\n"));
    let publish = job("publish");
    assert!(publish.contains("if: github.event_name == 'push' && github.ref_type == 'tag'"));
    assert!(publish.contains("needs: [build, install, attestation]"));
    // Each permission exists only in the job that uses it.
    for (name, writes) in [
        ("build", vec!["attestations: write", "id-token: write"]),
        ("install", vec![]),
        ("attestation", vec![]),
        ("publish", vec!["contents: write"]),
    ] {
        let text = job(name);
        let found: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.ends_with(": write"))
            .collect();
        assert_eq!(found, writes, "{name}");
    }
    // Nothing from outside reaches a shell line as an expression.
    for line in workflow().lines().filter(|line| line.contains("${{")) {
        let key = line.trim().split(':').next().unwrap();
        assert!(
            !key.contains(' ') && !line.contains("run:"),
            "expression outside a plain key: {line}"
        );
    }
}

#[test]
fn tag_program_is_checked_before_it_is_attested() {
    let check =
        "release-rules.py program-hash \"dist/artifacts/memveil-$VERSION-linux-x86_64-musl\"";
    let build = job("build");
    let compared = build.find(check).expect("build compares the program");
    assert!(compared < build.find("actions/attest-build-provenance@").unwrap());
    assert!(job("publish").contains("release-rules.py program-hash \"$program\""));
}

#[test]
fn users_are_told_to_check_the_tag() {
    // A candidate from a branch is attested too; only the tag
    // tells a release apart.
    assert!(job("publish").contains("--source-ref $GITHUB_REF"));
    for name in [
        "docs/install.md",
        "docs/portable-quickstart.md",
        "README.md",
    ] {
        let text = fs::read_to_string(h::rust_dir().join(name)).unwrap();
        let text = text.replace("\\\n", " ");
        for line in text.lines().filter(|line| {
            line.contains("gh attestation verify ") && line.contains("--repo mingulov/memveil")
        }) {
            assert!(line.contains("--source-ref refs/tags/v"), "{name}: {line}");
        }
    }
}

#[test]
fn candidate_check_verifies_every_file() {
    let script = h::scripts_dir().join("verify-candidate.sh");
    let dir = dist("candidate", &ASSETS);
    let log = h::scratch("gh-log").join("calls");
    let bin = stub("gh", &format!("echo \"$@\" >> '{}'", log.display()));
    let out = with_stub(&bin, &script, &[dir.to_str().unwrap(), "owner/repo"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let calls = fs::read_to_string(&log).unwrap();
    assert_eq!(calls.lines().count(), 6, "{calls}");
    for asset in ASSETS {
        assert!(
            calls.contains(&format!("/{asset} --repo owner/repo")),
            "{calls}"
        );
    }

    let bin = stub("gh", "case \"$3\" in *.spdx.json) exit 1;; esac");
    let out = with_stub(&bin, &script, &[dir.to_str().unwrap(), "owner/repo"]);
    assert!(!out.status.success());
    assert!(stdout(&out).contains("FAIL memveil.spdx.json"), "{out:?}");

    let empty = h::scratch("no-candidate");
    let bin = stub("gh", "exit 0");
    let out = with_stub(&bin, &script, &[empty.to_str().unwrap(), "owner/repo"]);
    assert!(!out.status.success(), "an empty directory passed");
}

#[test]
fn install_matrix_fails_without_an_image_or_a_file() {
    let script = h::rust_dir().join("tests/package/install_matrix.sh");
    let dir = dist("matrix", &ASSETS);
    let path = dir.to_str().unwrap();

    let bin = stub("podman", "exit 0");
    let out = with_stub(&bin, &script, &[path]);
    assert!(out.status.success(), "{}", stdout(&out));
    let text = stdout(&out);
    // Three files on each of the six images.
    assert_eq!(text.lines().count(), 18, "{text}");
    assert!(text.lines().all(|line| line.starts_with("PASS ")), "{text}");
    for (image, package) in [
        ("debian:13", "memveil_0.6.0-1_amd64.deb"),
        ("ubuntu:22.04", "memveil_0.6.0-1_amd64.deb"),
        ("ubuntu:26.04", "memveil_0.6.0-1_amd64.deb"),
        ("fedora:45", "memveil-0.6.0-1.x86_64.rpm"),
        ("almalinux:9", "memveil-0.6.0-1.x86_64.rpm"),
        ("almalinux:10", "memveil-0.6.0-1.x86_64.rpm"),
    ] {
        assert!(text.contains(&format!("PASS {image} {package}")), "{text}");
    }

    let bin = stub("podman", "case \"$*\" in 'pull '*fedora*) exit 1;; esac");
    let out = with_stub(&bin, &script, &[path]);
    assert_eq!(out.status.code(), Some(1));
    let text = stdout(&out);
    assert_eq!(text.matches("FAIL fedora:45 ").count(), 3, "{text}");
    assert_eq!(text.matches("PASS ").count(), 15, "{text}");

    let bin = stub(
        "podman",
        "case \"$1\" in run) echo broken >&2; exit 3;; esac",
    );
    let out = with_stub(&bin, &script, &[path]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out).matches("FAIL ").count(), 18);
    assert!(stdout(&out).contains("broken"));

    fs::remove_file(dir.join("memveil_0.6.0-1_amd64.deb")).unwrap();
    let bin = stub("podman", "exit 0");
    let out = with_stub(&bin, &script, &[path]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out).matches("FAIL ").count(), 3, "{}", stdout(&out));
}

#[test]
fn install_matrix_upgrades_from_a_previous_release() {
    let script = h::rust_dir().join("tests/package/install_matrix.sh");
    let new = dist("matrix-new", &ASSETS);
    let old = dist("matrix-old", &["memveil_0.5.0-1_amd64.deb"]);
    let bin = stub("podman", "exit 0");
    let out = with_stub(
        &bin,
        &script,
        &[new.to_str().unwrap(), old.to_str().unwrap()],
    );
    let text = stdout(&out);
    for image in ["debian:13", "ubuntu:22.04", "ubuntu:26.04"] {
        let line = format!("PASS {image} memveil_0.5.0-1_amd64.deb -> memveil_0.6.0-1_amd64.deb");
        assert!(text.contains(&line), "{text}");
    }
    // A missing previous package fails; images its glibc need
    // rules out are not tried.
    assert_eq!(out.status.code(), Some(1));
    for image in ["fedora:45", "almalinux:10"] {
        assert!(text.contains(&format!("FAIL {image} upgrade-rpm want one file, found 0")));
    }
    assert!(!text.contains("almalinux:9 upgrade"), "{text}");
}

#[test]
fn install_matrix_fails_when_the_program_fails() {
    // The stub runs the container's own script on this host, with
    // the container paths moved to scratch directories.
    let script = h::rust_dir().join("tests/package/install_matrix.sh");
    let name = "memveil-0.6.0-linux-x86_64-musl";
    let verdict = "echo 'verdict: unavailable'; echo 'profile-sha256: ab'";
    let found = format!("{verdict}; echo \"profile-source: $source\"; exit 3");
    let lone_without = format!("test $source = directory || exit 3; {found}");
    let lone_writes = format!("test $source = directory || touch left; {found}");
    let never_built_in = format!("{verdict}; echo 'profile-source: directory'; exit 3");
    // What the program does, then the result for the bare file and the archive.
    for (report, doctor, program_want, archive_want) in [
        ("exit 0", found.as_str(), "PASS", "PASS"),
        ("exit 1", &found, "FAIL", "FAIL"),
        ("exit 0", "exit 3", "FAIL", "FAIL"),
        ("exit 0", &lone_without, "FAIL", "PASS"),
        ("exit 0", &lone_writes, "FAIL", "PASS"),
        ("exit 0", &never_built_in, "FAIL", "PASS"),
    ] {
        let dir = h::scratch("matrix-run");
        let tree = h::scratch("matrix-tree");
        let program = format!(
            "#!/bin/sh\necho 'memveil-0.6.0'\necho '  bounce_attempts = 30'\n\
             case $0 in */empty/*) source=built-in;; *) source=directory;; esac\n\
             case $1 in report) {report};; doctor) {doctor};; esac\n"
        );
        fs::create_dir_all(tree.join("top/bin")).unwrap();
        fs::write(tree.join("top/bin/memveil"), &program).unwrap();
        fs::set_permissions(
            tree.join("top/bin/memveil"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(dir.join(name), &program).unwrap();
        let archive = dir.join(format!("{name}.tar.gz"));
        h::run_ok(
            "tar",
            &[
                "-czf",
                archive.to_str().unwrap(),
                "-C",
                tree.to_str().unwrap(),
                "top",
            ],
            None,
        );
        let bin = stub(
            "podman",
            &format!(
                "test \"$1\" = run || exit 0\n\
                 tmp=$(mktemp -d {}/run.XXXXXX)\n\
                 script=$(printf '%s' \"${{12}}\" | sed \"s#/tmp#$tmp#g; s#/dist/#{}/#g\")\n\
                 exec sh -c \"$script\" sh \"${{14}}\" \"${{15}}\" \"${{16}}\"",
                tree.display(),
                dir.display()
            ),
        );
        let out = with_stub(&bin, &script, &[dir.to_str().unwrap()]);
        let text = stdout(&out);
        for line in [
            format!("{program_want} debian:13 {name}"),
            format!("{archive_want} debian:13 {name}.tar.gz"),
        ] {
            // A name ends the line, or a reason follows it.
            let hit = text
                .lines()
                .any(|got| got == line || got.starts_with(&format!("{line} ")));
            assert!(hit, "{doctor}: want {line} in {text}");
        }
    }
}
