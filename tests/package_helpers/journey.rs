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

/// True when passwordless sudo works (privileged journeys need it).
pub fn have_passwordless_sudo() -> bool {
    have_passwordless_sudo_with("sudo")
}

/// Probe one sudo binary name.
///
/// A missing binary reads as unusable, never panics in the
/// spawn: the install smoke tests call this before the gate,
/// so an absent sudo must reach the gate as `false`, which
/// decides, not abort the suite.
pub fn have_passwordless_sudo_with(sudo: &str) -> bool {
    if !super::tool_present(sudo) {
        return false;
    }
    run(sudo, &["-n", "true"], None).status.success()
}

/// The one variable of the install journeys: `1` lets them change this machine.
pub const JOURNEY_ENV: &str = "MV_INSTALL_JOURNEY";

/// What `MV_INSTALL_JOURNEY` says.
pub fn journey_setting() -> Option<String> {
    std::env::var(JOURNEY_ENV).ok()
}

/// Skip reason of a journey that would install on this machine unasked.
pub const NOT_ASKED_REASON: &str =
    "the install journey changes this machine; set MV_INSTALL_JOURNEY=1 to run it";

/// Skip reason of the container journey.
pub const OPT_OUT_REASON: &str = "MV_INSTALL_JOURNEY=0 opts out of the container journey";

/// Install-journey entry verdict.
#[derive(Debug, PartialEq, Eq)]
pub enum JourneyGate {
    /// Run the privileged journey.
    Proceed,
    /// Skip with its print line.
    Skip(String),
}

/// Decide the install-journey entry (pure: test the matrix directly).
///
/// `tool` names the package manager ("dpkg"/"rpm") for
/// diagnostics. Only `MV_INSTALL_JOURNEY=1` lets it run; then missing
/// tooling or missing passwordless sudo is an error, never a skip.
pub fn journey_gate(
    tool: &str,
    tool_present: bool,
    sudo_ok: bool,
    setting: Option<&str>,
) -> Result<JourneyGate, String> {
    if setting != Some("1") {
        return Ok(JourneyGate::Skip(NOT_ASKED_REASON.to_string()));
    }
    if !tool_present || !sudo_ok {
        let reason = format!("install smoke needs {tool} plus passwordless sudo");
        return Err(reason);
    }
    Ok(JourneyGate::Proceed)
}

/// Decide a tool-presence gate entry (pure: test the matrix directly).
///
/// `tool` names the missing binary (or bundle, e.g.
/// "rpm2cpio/cpio") and `need` says what the gated check
/// needs it for. Absence skips with a reason.
pub fn tool_gate(tool: &str, present: bool, need: &str) -> JourneyGate {
    if present {
        return JourneyGate::Proceed;
    }
    let reason = format!("{tool} absent on this host: {need}");
    JourneyGate::Skip(reason)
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
        "no bridge",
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
