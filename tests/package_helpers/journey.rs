// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared privileged install-journey legs for the FHS suites.
//!
//! The .deb and .rpm install journeys drive the same installed
//! tree (`/usr/bin/memveil`, `/usr/lib/memveil`,
//! `/usr/share/memveil`), and cargo runs test binaries in
//! parallel: every privileged journey holds `install_lock()`
//! across the whole install/run/uninstall cycle so the two
//! formats can never install over each other. The per-format
//! tests own only their package-manager verbs (install,
//! verify, uninstall, and the package-absent preflight
//! probe); everything between install and teardown lives
//! here, so the two formats cannot drift.
//!
//! The journey contract, both formats: fresh-state prelude
//! (package absent, else refuse), install, manager verify,
//! static program, version, zero-flag doctor, zero-env
//! record probe, uninstall, and residue check. Teardown always runs.

use super::DirLock;
use super::run;
use super::run_installed;
use super::run_installed_ok;
use std::path::Path;

/// Installed binary both formats share.
pub const INSTALLED_BIN: &str = "/usr/bin/memveil";

/// Why the two tests that install here are ignored.
pub const IGNORE_REASON: &str = "installs on this machine: CI runs it by name";

/// The two tests with that reason, and their suites.
pub const JOURNEYS: [(&str, &str); 2] = [
    ("package_deb", "install_doctor_uninstall_smoke"),
    ("package_rpm", "rpm_install_doctor_uninstall_smoke"),
];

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

/// Cross-process install lock: held across install/run/uninstall.
pub fn install_lock() -> DirLock {
    DirLock::acquire("install-journey")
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
