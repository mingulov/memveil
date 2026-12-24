// SPDX-License-Identifier: GPL-3.0-or-later
//! What the .deb must do once it is installed on this machine.
//! The .rpm goes through the same in a Fedora container:
//! `scripts/rpm-journey.sh`.

use super::run;
use super::run_installed;
use super::run_installed_ok;
use std::path::Path;

/// The installed program.
pub const INSTALLED_BIN: &str = "/usr/bin/memveil";

/// Fail without the package manager or without passwordless sudo.
pub fn need_install_tools(tool: &str) {
    let ready = super::tool_present(tool)
        && super::tool_present("sudo")
        && run("sudo", &["-n", "true"], None).status.success();
    assert!(
        ready,
        "the install journey needs {tool} and passwordless sudo"
    );
}

/// Fail a test whose tool is missing: a skip is no pass.
pub fn need_tool(tool: &str, present: bool, need: &str) {
    assert!(present, "{tool} is missing: {need}");
}

/// Zero-flag doctor (exit 0 or 3, nonempty stdout) plus the
/// exact installed version.
pub fn assert_doctor_and_version(version: &str) {
    let doctor = run_installed(INSTALLED_BIN, &["doctor"], None);
    assert!(doctor.status.code() == Some(0) || doctor.status.code() == Some(3));
    assert!(!String::from_utf8_lossy(&doctor.stdout).trim().is_empty());
    let got = run_installed_ok(INSTALLED_BIN, &["version"], None);
    assert_eq!(got.trim(), format!("memveil-{version}"));
}

/// Zero-environment record probe: discovery must never fail
/// (none of the resolution diagnostics), and the exit/capture
/// accounting is exact: a refusal (3) prints a diagnostic and
/// leaves no capture dir, a run (0/4) leaves one.
pub fn record_probe(tmp: &Path) {
    let cap = tmp.join("cap");
    // `env_clear` below already scrubs the loader override, so
    // this leg needs no `run_installed` wrapper.
    let record = std::process::Command::new(INSTALLED_BIN)
        .args([
            "record",
            "--output",
            cap.to_str().unwrap(),
            "--duration",
            "1",
        ])
        .current_dir(tmp)
        .env_clear()
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("record");
    let stderr = String::from_utf8_lossy(&record.stderr);
    for missing in [
        "no object",
        "missing --object",
        "cannot load profiles",
        "cannot resolve profiles",
    ] {
        assert!(!stderr.contains(missing), "{stderr}");
    }
    assert!(
        record.status.code() == Some(0)
            || record.status.code() == Some(3)
            || record.status.code() == Some(4),
        "{stderr}"
    );
    if record.status.code() == Some(3) {
        assert!(!stderr.trim().is_empty());
        assert!(!cap.exists(), "refused record left a capture dir");
    } else {
        assert!(
            cap.exists(),
            "exit {} left no capture dir",
            record.status.code().unwrap_or(-1)
        );
    }
}

/// Post-uninstall: none of the shared install roots may survive.
pub fn assert_no_residue() {
    for path in [
        "/usr/lib/memveil",
        "/usr/share/memveil",
        "/usr/share/doc/memveil",
    ] {
        assert!(!Path::new(path).exists(), "residue: {path}");
    }
}
