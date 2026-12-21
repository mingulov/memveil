// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in check that the journal hooks see conversions on this kernel.
//!
//! Before recording, a short trial attaches its own journal probes and
//! reloads the `sev-guest` module, whose driver shares its message pages
//! when it binds and restores them when it unbinds. The trial passes when
//! it sees at least one successful share and one successful restore, and
//! the module ends as it was found. Its records never enter the capture.

use crate::capture::collector::ClockSource;
use crate::capture::journal_capture::{JournalKernel, encode_journal_control};
use crate::model::journal::{JOURNAL_WIRE_BYTES, decode_journal};

/// Module the exercise reloads.
pub const SEV_GUEST_MODULE: &str = "sev_guest";

/// Polls after the reload before the trial gives up on more records.
const DRAIN_POLLS: u32 = 20;

/// Wait per poll, in milliseconds.
const POLL_MS: i64 = 50;

/// What the system says about the module before the exercise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModuleState {
    /// Built into the kernel: it cannot be reloaded.
    Builtin,
    /// Loaded, with this many users.
    Loaded(u64),
    /// Not loaded now.
    NotLoaded,
    /// State could not be read.
    Unknown(String),
}

/// Module control the exercise needs; the real one runs `modprobe`.
pub trait ModuleControl {
    /// Current state of `name`.
    fn state(&mut self, name: &str) -> ModuleState;
    /// Load `name`.
    fn load(&mut self, name: &str) -> Result<(), String>;
    /// Unload `name`.
    fn unload(&mut self, name: &str) -> Result<(), String>;
}

/// Exercise result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exercise {
    /// Hooks saw the conversions: successful shares and restores seen.
    Passed { shares: u64, restores: u64 },
    /// Ran, and the hooks did not see what the reload causes.
    Failed(String),
    /// Could not run here; nothing was changed.
    NotRun(String),
}

impl Exercise {
    /// Provenance text for `journal.exercise`.
    pub fn provenance(&self) -> String {
        match self {
            Exercise::Passed { shares, restores } => format!(
                "passed: sev-guest reloaded before the window; {shares} share and {restores} restore seen"
            ),
            Exercise::Failed(why) => format!("failed: {why}"),
            Exercise::NotRun(why) => format!("not run: {why}"),
        }
    }
}

/// Successful and failed transitions seen by the trial.
#[derive(Debug, Default)]
struct Seen {
    shares: u64,
    restores: u64,
    failures: u64,
    invalid: u64,
}

impl Seen {
    fn consume(&mut self, data: &[u8]) {
        let (records, rest) = data.as_chunks::<JOURNAL_WIRE_BYTES>();
        if !rest.is_empty() {
            self.invalid += 1;
        }
        for raw in records {
            match decode_journal(raw) {
                Ok(r) if r.native_result != 0 => self.failures += 1,
                Ok(r) if r.matched && r.pages > 0 && r.direction == 1 => self.shares += 1,
                Ok(r) if r.matched && r.pages > 0 && r.direction == 2 => self.restores += 1,
                Ok(_) => {}
                Err(_) => self.invalid += 1,
            }
        }
    }
}

/// Reload the module once and return it to its first state.
fn reload<M: ModuleControl>(modules: &mut M, was_loaded: bool) -> Result<(), String> {
    if was_loaded {
        modules
            .unload(SEV_GUEST_MODULE)
            .map_err(|e| format!("unload: {e}"))?;
        modules
            .load(SEV_GUEST_MODULE)
            .map_err(|e| format!("load after unload: {e}; sev-guest is now unloaded"))
    } else {
        modules
            .load(SEV_GUEST_MODULE)
            .map_err(|e| format!("load: {e}"))?;
        modules
            .unload(SEV_GUEST_MODULE)
            .map_err(|e| format!("unload after load: {e}; sev-guest is now loaded"))
    }
}

/// Run the exercise with a set-up, unprepared journal kernel.
pub fn exercise_sev_guest<J: JournalKernel, M: ModuleControl, C: ClockSource>(
    journal: &mut J,
    modules: &mut M,
    clock: &mut C,
) -> Exercise {
    let was_loaded = match modules.state(SEV_GUEST_MODULE) {
        ModuleState::Builtin => {
            return Exercise::NotRun("sev-guest is built into the kernel".to_string());
        }
        ModuleState::Loaded(0) => true,
        ModuleState::Loaded(users) => {
            return Exercise::NotRun(format!("sev-guest is in use ({users} users)"));
        }
        ModuleState::NotLoaded => false,
        ModuleState::Unknown(why) => {
            return Exercise::NotRun(format!("sev-guest state unknown: {why}"));
        }
    };
    let epoch = clock.now().max(1);
    let prepared = journal.prepare(&encode_journal_control(epoch, 0, 0, false, false, false));
    if !prepared.ok {
        let _ = journal.close();
        return Exercise::Failed(format!("trial probes did not load: {}", prepared.message));
    }
    if !journal.attach().ok
        || !journal
            .control(&encode_journal_control(
                epoch,
                clock.now(),
                0,
                true,
                true,
                false,
            ))
            .ok
    {
        let _ = journal.close();
        return Exercise::Failed("trial probes did not attach".to_string());
    }
    let reloaded = reload(modules, was_loaded);
    let mut seen = Seen::default();
    let mut quiet = 0;
    for _ in 0..DRAIN_POLLS {
        let polled = journal.poll(POLL_MS);
        if !polled.ok {
            seen.invalid += 1;
            break;
        }
        if polled.data.is_empty() {
            quiet += 1;
            if quiet >= 2 && seen.shares > 0 && seen.restores > 0 {
                break;
            }
            continue;
        }
        quiet = 0;
        seen.consume(&polled.data);
    }
    let _ = journal.detach();
    let _ = journal.close();
    if let Err(why) = reloaded {
        return Exercise::Failed(format!("sev-guest reload failed ({why})"));
    }
    if seen.invalid > 0 {
        return Exercise::Failed(format!("{} unreadable trial records", seen.invalid));
    }
    if seen.failures > 0 {
        return Exercise::Failed(format!(
            "{} conversions failed during the reload",
            seen.failures
        ));
    }
    if seen.shares == 0 || seen.restores == 0 {
        return Exercise::Failed(format!(
            "the reload converts pages but the hooks saw {} share and {} restore",
            seen.shares, seen.restores
        ));
    }
    Exercise::Passed {
        shares: seen.shares,
        restores: seen.restores,
    }
}

/// Module control through sysfs and `modprobe`.
pub struct SysModules {
    root: String,
}

impl SysModules {
    /// Module control under `root` (normally empty).
    pub fn new(root: &str) -> Self {
        Self {
            root: root.to_string(),
        }
    }

    fn modprobe(&self) -> Option<String> {
        [
            "/usr/sbin/modprobe",
            "/sbin/modprobe",
            "/usr/bin/modprobe",
            "/bin/modprobe",
        ]
        .iter()
        .map(|p| format!("{}{p}", self.root))
        .find(|p| std::path::Path::new(p).is_file())
    }

    fn run(&self, args: &[&str]) -> Result<(), String> {
        let Some(exe) = self.modprobe() else {
            return Err("modprobe not found".to_string());
        };
        let (code, stderr) = spawn_wait(&exe, args)?;
        if code == 0 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&stderr);
        let first: String = text
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .chars()
            .take(120)
            .collect();
        Err(format!("modprobe exit {code}: {first}"))
    }
}

/// Run `exe args` with an empty environment; returns exit code and stderr.
///
/// Plain fork and execve: `std::process::Command` links glibc 2.39 symbols
/// the packages must not need. Record runs one thread, so fork is safe.
fn spawn_wait(exe: &str, args: &[&str]) -> Result<(i32, Vec<u8>), String> {
    use std::ffi::CString;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let cstr = |s: &str| CString::new(s).map_err(|_| "argument has a NUL byte".to_string());
    let path = cstr(exe)?;
    let mut owned = vec![path.clone()];
    for a in args {
        owned.push(cstr(a)?);
    }
    let mut argv: Vec<*const libc::c_char> = owned.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    let null = cstr("/dev/null")?;
    let mut fds = [0i32; 2];
    // SAFETY: two-int buffer for the pipe ends.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err("cannot create a pipe".to_string());
    }
    // SAFETY: single-threaded caller; the child only calls async-signal-safe functions.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: child side of fork: open, dup2, execve and _exit only.
        unsafe {
            let dn = libc::open(null.as_ptr(), libc::O_RDWR);
            if dn < 0 || libc::dup2(dn, 0) < 0 || libc::dup2(dn, 1) < 0 || libc::dup2(fds[1], 2) < 0
            {
                libc::_exit(127);
            }
            libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    // SAFETY: the parent's copy of the write end is no longer needed.
    unsafe { libc::close(fds[1]) };
    if pid < 0 {
        // SAFETY: read end owned here.
        unsafe { libc::close(fds[0]) };
        return Err("cannot fork for modprobe".to_string());
    }
    // SAFETY: the read end is owned by this File from here on.
    let mut reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let mut err = Vec::new();
    let _ = reader.by_ref().take(4096).read_to_end(&mut err);
    drop(reader);
    let mut status = 0i32;
    loop {
        // SAFETY: waiting on our own child.
        let got = unsafe { libc::waitpid(pid, &mut status, 0) };
        if got == pid {
            break;
        }
        if got < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err("cannot wait for modprobe".to_string());
        }
    }
    if libc::WIFEXITED(status) {
        Ok((libc::WEXITSTATUS(status), err))
    } else {
        Ok((128 + libc::WTERMSIG(status), err))
    }
}

impl ModuleControl for SysModules {
    fn state(&mut self, name: &str) -> ModuleState {
        let dir = format!("{}/sys/module/{name}", self.root);
        if !std::path::Path::new(&dir).is_dir() {
            return ModuleState::NotLoaded;
        }
        match std::fs::read_to_string(format!("{dir}/initstate")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ModuleState::Builtin,
            Err(e) => ModuleState::Unknown(e.kind().to_string()),
            Ok(s) if s.trim() != "live" => ModuleState::Unknown(format!("initstate {}", s.trim())),
            Ok(_) => match std::fs::read_to_string(format!("{dir}/refcnt")) {
                Ok(n) => match n.trim().parse::<u64>() {
                    Ok(users) => ModuleState::Loaded(users),
                    Err(_) => ModuleState::Unknown("refcnt".to_string()),
                },
                Err(e) => ModuleState::Unknown(e.kind().to_string()),
            },
        }
    }

    fn load(&mut self, name: &str) -> Result<(), String> {
        self.run(&[name])
    }

    fn unload(&mut self, name: &str) -> Result<(), String> {
        self.run(&["-r", name])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::journal_capture::{JournalCounters, JournalPoll};
    use crate::platform::outcome::OpOut;

    fn ok() -> OpOut {
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    /// One MVJR record built the way the probe writes it.
    fn record(direction: u16, pages: i32, result: i32, seq: u64) -> Vec<u8> {
        let mut r = vec![0u8; JOURNAL_WIRE_BYTES];
        r[0..4].copy_from_slice(&crate::model::journal::JOURNAL_WIRE_MAGIC.to_le_bytes());
        r[4..6].copy_from_slice(&crate::model::journal::JOURNAL_WIRE_VERSION.to_le_bytes());
        r[6..8].copy_from_slice(&crate::model::journal::JOURNAL_WIRE_KIND_RESULT.to_le_bytes());
        r[8..10].copy_from_slice(&1u16.to_le_bytes());
        r[10..12].copy_from_slice(&direction.to_le_bytes());
        r[16..24].copy_from_slice(&seq.to_le_bytes());
        r[24..32].copy_from_slice(&(1000 + seq).to_le_bytes());
        r[32..40].copy_from_slice(&7u64.to_le_bytes());
        r[40..48].copy_from_slice(&(100 + seq).to_le_bytes());
        r[48..56].copy_from_slice(&(900 + seq).to_le_bytes());
        r[56..60].copy_from_slice(&pages.to_le_bytes());
        r[60..64].copy_from_slice(&result.to_le_bytes());
        decode_journal(&r).expect("test record decodes");
        r
    }

    #[derive(Default)]
    struct FakeJournal {
        batches: Vec<Vec<u8>>,
        calls: Vec<&'static str>,
        fail_prepare: bool,
    }

    impl JournalKernel for FakeJournal {
        fn prepare(&mut self, _: &[u8]) -> OpOut {
            self.calls.push("prepare");
            if self.fail_prepare {
                return OpOut {
                    ok: false,
                    message: "no".to_string(),
                };
            }
            ok()
        }
        fn attach(&mut self) -> OpOut {
            self.calls.push("attach");
            ok()
        }
        fn control(&mut self, _: &[u8]) -> OpOut {
            self.calls.push("control");
            ok()
        }
        fn poll(&mut self, _: i64) -> JournalPoll {
            let data = if self.batches.is_empty() {
                Vec::new()
            } else {
                self.batches.remove(0)
            };
            JournalPoll { ok: true, data }
        }
        fn counters(&mut self) -> JournalCounters {
            JournalCounters::default()
        }
        fn detach(&mut self) -> OpOut {
            self.calls.push("detach");
            ok()
        }
        fn close(&mut self) -> OpOut {
            self.calls.push("close");
            ok()
        }
    }

    struct FakeModules {
        state: ModuleState,
        ops: Vec<String>,
        fail_load: bool,
    }

    impl FakeModules {
        fn new(state: ModuleState) -> Self {
            Self {
                state,
                ops: Vec::new(),
                fail_load: false,
            }
        }
    }

    impl ModuleControl for FakeModules {
        fn state(&mut self, _: &str) -> ModuleState {
            self.state.clone()
        }
        fn load(&mut self, name: &str) -> Result<(), String> {
            self.ops.push(format!("load {name}"));
            if self.fail_load {
                return Err("boom".to_string());
            }
            Ok(())
        }
        fn unload(&mut self, name: &str) -> Result<(), String> {
            self.ops.push(format!("unload {name}"));
            Ok(())
        }
    }

    struct Clock(u64);

    impl ClockSource for Clock {
        fn now(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
        fn sleep_ms(&mut self, _: i64) {}
    }

    fn reload_records() -> Vec<u8> {
        let mut b = record(2, 1, 0, 1);
        b.extend(record(2, 1, 0, 2));
        b.extend(record(1, 1, 0, 3));
        b.extend(record(1, 1, 0, 4));
        b
    }

    #[test]
    fn loaded_module_is_reloaded_and_hooks_pass() {
        let mut j = FakeJournal {
            batches: vec![reload_records()],
            ..Default::default()
        };
        let mut m = FakeModules::new(ModuleState::Loaded(0));
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert_eq!(
            got,
            Exercise::Passed {
                shares: 2,
                restores: 2
            }
        );
        assert_eq!(m.ops, ["unload sev_guest", "load sev_guest"]);
        assert_eq!(j.calls, ["prepare", "attach", "control", "detach", "close"]);
        assert_eq!(
            got.provenance(),
            "passed: sev-guest reloaded before the window; 2 share and 2 restore seen"
        );
    }

    #[test]
    fn unloaded_module_is_loaded_then_unloaded_again() {
        let mut j = FakeJournal {
            batches: vec![reload_records()],
            ..Default::default()
        };
        let mut m = FakeModules::new(ModuleState::NotLoaded);
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert_eq!(
            got,
            Exercise::Passed {
                shares: 2,
                restores: 2
            }
        );
        assert_eq!(m.ops, ["load sev_guest", "unload sev_guest"]);
    }

    #[test]
    fn builtin_or_busy_module_is_left_alone() {
        for (state, why) in [
            (
                ModuleState::Builtin,
                "not run: sev-guest is built into the kernel",
            ),
            (
                ModuleState::Loaded(1),
                "not run: sev-guest is in use (1 users)",
            ),
            (
                ModuleState::Unknown("PermissionDenied".to_string()),
                "not run: sev-guest state unknown: PermissionDenied",
            ),
        ] {
            let mut j = FakeJournal::default();
            let mut m = FakeModules::new(state);
            let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
            assert_eq!(got.provenance(), why);
            assert!(m.ops.is_empty() && j.calls.is_empty());
        }
    }

    #[test]
    fn hooks_that_see_nothing_fail() {
        let mut j = FakeJournal::default();
        let mut m = FakeModules::new(ModuleState::Loaded(0));
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert_eq!(
            got,
            Exercise::Failed(
                "the reload converts pages but the hooks saw 0 share and 0 restore".to_string()
            )
        );
        assert_eq!(j.calls.last(), Some(&"close"));
    }

    #[test]
    fn only_one_direction_seen_fails() {
        let mut j = FakeJournal {
            batches: vec![record(1, 1, 0, 1)],
            ..Default::default()
        };
        let mut m = FakeModules::new(ModuleState::Loaded(0));
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert!(
            matches!(got, Exercise::Failed(ref w) if w.contains("1 share and 0 restore")),
            "{got:?}"
        );
    }

    #[test]
    fn a_failed_conversion_fails_the_exercise() {
        let mut b = reload_records();
        b.extend(record(1, 1, -12, 9));
        let mut j = FakeJournal {
            batches: vec![b],
            ..Default::default()
        };
        let mut m = FakeModules::new(ModuleState::Loaded(0));
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert_eq!(
            got,
            Exercise::Failed("1 conversions failed during the reload".to_string())
        );
    }

    #[test]
    fn a_failed_reload_names_the_module_state() {
        let mut j = FakeJournal {
            batches: vec![reload_records()],
            ..Default::default()
        };
        let mut m = FakeModules::new(ModuleState::Loaded(0));
        m.fail_load = true;
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert_eq!(
            got,
            Exercise::Failed(
                "sev-guest reload failed (load after unload: boom; sev-guest is now unloaded)"
                    .to_string()
            )
        );
        assert_eq!(j.calls.last(), Some(&"close"));
    }

    #[test]
    fn trial_probes_that_do_not_load_fail_without_touching_the_module() {
        let mut j = FakeJournal {
            fail_prepare: true,
            ..Default::default()
        };
        let mut m = FakeModules::new(ModuleState::Loaded(0));
        let got = exercise_sev_guest(&mut j, &mut m, &mut Clock(5));
        assert_eq!(
            got,
            Exercise::Failed("trial probes did not load: no".to_string())
        );
        assert!(m.ops.is_empty());
    }

    #[test]
    fn spawn_wait_returns_code_and_stderr() {
        assert_eq!(spawn_wait("/bin/true", &[]).unwrap().0, 0);
        let (code, err) = spawn_wait("/bin/sh", &["-c", "echo nope >&2; exit 3"]).unwrap();
        assert_eq!((code, err), (3, b"nope\n".to_vec()));
        assert_eq!(spawn_wait("/nonexistent/x", &[]).unwrap().0, 127);
    }

    #[test]
    fn sysfs_state_reads_builtin_loaded_and_absent() {
        let dir = std::env::temp_dir().join(format!("mv-modstate-{}", std::process::id()));
        let root = dir.to_str().unwrap().to_string();
        let m = dir.join("sys/module");
        std::fs::create_dir_all(m.join("builtin_one")).unwrap();
        std::fs::create_dir_all(m.join("live_one")).unwrap();
        std::fs::write(m.join("live_one/initstate"), "live\n").unwrap();
        std::fs::write(m.join("live_one/refcnt"), "3\n").unwrap();
        let mut s = SysModules::new(&root);
        assert_eq!(s.state("builtin_one"), ModuleState::Builtin);
        assert_eq!(s.state("live_one"), ModuleState::Loaded(3));
        assert_eq!(s.state("absent_one"), ModuleState::NotLoaded);
        assert_eq!(s.load("x"), Err("modprobe not found".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
