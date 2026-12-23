// SPDX-License-Identifier: GPL-3.0-or-later
//! Starts the user's command as the user who called `sudo`, and the recorder
//! beside it. Plain fork and exec: the caller must run one thread.
use crate::platform::artifact_files::parse_sudo_id;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

/// Marks that the signal mask is inherited; only for the recorder.
const SIGBLK_SENTINEL: &str = "MEMVEIL_SIGBLK";
/// The child has the caller's identity and found the command.
const READY: u8 = b'r';
const GO: u8 = b'g';

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Exited(i32),
    Signaled(i32),
    /// It is gone, and nobody can say how.
    Lost,
}

/// Why the child could not become the command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Fault {
    Files = 1,
    Groups,
    Ids,
    RootAgain,
    Capabilities,
    NotFound,
    NotExecutable,
    Exec,
}

impl Fault {
    fn text(code: u8) -> &'static str {
        const ALL: [(Fault, &str); 8] = [
            (
                Fault::Files,
                "cannot close the open files before the command",
            ),
            (Fault::Groups, "cannot take the groups of the user"),
            (Fault::Ids, "cannot become the user who called sudo"),
            (Fault::RootAgain, "the command could become root again"),
            (
                Fault::Capabilities,
                "cannot give up the capabilities of root",
            ),
            (
                Fault::NotFound,
                "the command after -- was not found; sudo can change PATH, so give its full path",
            ),
            (
                Fault::NotExecutable,
                "the command after -- cannot be executed by this user",
            ),
            (Fault::Exec, "the command after -- could not be started"),
        ];
        let found = ALL.iter().find(|(fault, _)| *fault as u8 == code);
        found.map_or("the command stopped before it started", |(_, text)| text)
    }
}

/// The user who called `sudo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Caller {
    uid: u32,
    gid: u32,
    groups: Vec<libc::gid_t>,
    /// Name, home and shell, when the user is in the password file.
    login: Option<[OsString; 3]>,
}

/// A command that waits to be started.
#[derive(Debug)]
pub(crate) struct Child {
    pid: libc::pid_t,
    gate: Option<File>,
    report: File,
    end: Option<End>,
}

impl Child {
    pub(crate) fn pid(&self) -> i32 {
        self.pid
    }

    /// Let the command run; returns once it does.
    pub(crate) fn start(&mut self) -> Result<(), String> {
        let sent = self
            .gate
            .take()
            .is_some_and(|mut gate| gate.write_all(&[GO]).is_ok());
        let mut fault = Vec::new();
        // Ends when exec closes the other side.
        let read = self.report.read_to_end(&mut fault);
        match fault.first() {
            Some(code) => Err(Fault::text(*code).to_string()),
            None if !sent || read.is_err() => Err(Fault::text(0).to_string()),
            None => Ok(()),
        }
    }

    /// How the command ended, if it did; never waits.
    pub(crate) fn try_wait(&mut self) -> Option<End> {
        if self.end.is_none() {
            self.end = wait(self.pid, libc::WNOHANG);
        }
        self.end
    }

    /// Send a signal, unless the process is gone.
    pub(crate) fn signal(&self, signal: i32) {
        if self.end.is_none() {
            // SAFETY: not waited for yet, so the number is still this child.
            unsafe { libc::kill(self.pid, signal) };
        }
    }
}

impl Drop for Child {
    /// A command that was never started goes away with its gate.
    fn drop(&mut self) {
        if self.gate.take().is_some() && self.end.is_none() {
            self.end = wait(self.pid, 0);
        }
    }
}

fn wait(pid: libc::pid_t, flags: i32) -> Option<End> {
    let mut status = 0;
    loop {
        // SAFETY: our own child and a live status word.
        let got = unsafe { libc::waitpid(pid, &mut status, flags) };
        if got == pid {
            return Some(if libc::WIFSIGNALED(status) {
                End::Signaled(libc::WTERMSIG(status))
            } else {
                End::Exited(libc::WEXITSTATUS(status))
            });
        }
        if got == 0 {
            return None;
        }
        // Any other error means that there is no such child any more.
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Some(End::Lost);
        }
    }
}

/// The ids of the user behind `sudo`, or `None` to stay the current user.
/// Anything unclear refuses: the command must not run as root by accident.
fn sudo_ids(euid: u32, uid: Option<&str>, gid: Option<&str>) -> Result<Option<(u32, u32)>, String> {
    if euid != 0 || (uid.is_none() && gid.is_none()) {
        return Ok(None);
    }
    let id = |text: Option<&str>| {
        let text = text?;
        let id = u32::try_from(parse_sudo_id(text)).ok()?;
        // The highest number means "unchanged" to the kernel.
        (id != u32::MAX && id.to_string() == text).then_some(id)
    };
    match (id(uid), id(gid)) {
        (Some(0), Some(_)) => Ok(None),
        (Some(uid), Some(gid)) => Ok(Some((uid, gid))),
        _ => Err("SUDO_UID and SUDO_GID do not name a user".to_string()),
    }
}

/// The password entry of a user: name, home and shell.
fn login_of(uid: u32) -> Option<[OsString; 3]> {
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: all-zero is a valid passwd; every pointer below is live, and
    // the strings are copied before the buffer goes.
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        let failed = libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        );
        if failed != 0 || found.is_null() {
            return None;
        }
        let copy = |text: *const libc::c_char| {
            OsString::from_vec(if text.is_null() {
                Vec::new()
            } else {
                CStr::from_ptr(text).to_bytes().to_vec()
            })
        };
        Some([
            copy(entry.pw_name),
            copy(entry.pw_dir),
            copy(entry.pw_shell),
        ])
    }
}

/// All groups of a user, the first one always.
fn groups_of(name: Option<&OsStr>, gid: u32) -> Vec<libc::gid_t> {
    let Some(name) = name.and_then(|name| CString::new(name.as_bytes()).ok()) else {
        return vec![gid];
    };
    let mut groups = vec![0; 65_536];
    let mut count = groups.len() as libc::c_int;
    // SAFETY: a terminated name and room for `count` groups.
    let got = unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut count) };
    if got < 0 {
        return vec![gid];
    }
    groups.truncate(count.max(0) as usize);
    groups
}

fn caller() -> Result<Option<Caller>, String> {
    // SAFETY: no arguments, cannot fail.
    let euid = unsafe { libc::geteuid() };
    let text = |name| std::env::var_os(name).map(|v| v.to_string_lossy().into_owned());
    let (uid, gid) = (text("SUDO_UID"), text("SUDO_GID"));
    let Some((uid, gid)) = sudo_ids(euid, uid.as_deref(), gid.as_deref())? else {
        return Ok(None);
    };
    let login = login_of(uid);
    let name = login.as_ref().map(|login| login[0].as_os_str());
    Ok(Some(Caller {
        uid,
        gid,
        groups: groups_of(name, gid),
        login,
    }))
}

/// Groups of this process, without the first one.
fn own_groups() -> Option<Vec<libc::gid_t>> {
    // SAFETY: a count of zero only asks for the number.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    let mut groups = vec![0; usize::try_from(count).ok()?];
    // SAFETY: room for `count` groups.
    let got = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    (got == count).then_some(groups)
}

/// Take the file access of a user. Root loses its right to open everything
/// with it, and gets it back with its own number.
fn take_file_access(uid: u32, gid: u32, groups: &[libc::gid_t]) -> bool {
    // SAFETY: live groups and plain numbers. The highest number changes
    // nothing: these two calls only return what is in force.
    unsafe {
        libc::setgroups(groups.len(), groups.as_ptr()) == 0 && {
            libc::setfsgid(gid);
            libc::setfsuid(uid);
            libc::setfsgid(u32::MAX) as u32 == gid && libc::setfsuid(u32::MAX) as u32 == uid
        }
    }
}

/// Do `work` with the file access of the user who called `sudo`: root must
/// not read for him what he cannot. `work` gets that user's name or number.
/// For one thread, as all of this file.
pub(crate) fn with_access_of_caller<T>(
    work: impl FnOnce(Option<String>) -> T,
) -> Result<T, String> {
    let Some(caller) = caller()? else {
        return Ok(work(None));
    };
    let who = match &caller.login {
        Some([name, ..]) => name.to_string_lossy().into_owned(),
        None => format!("user {}", caller.uid),
    };
    let groups = own_groups().ok_or("cannot read the groups of this process")?;
    // SAFETY: no arguments, cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let done = take_file_access(caller.uid, caller.gid, &caller.groups).then(|| work(Some(who)));
    if !take_file_access(uid, gid, &groups) {
        return Err("cannot take back the file access of root".to_string());
    }
    done.ok_or_else(|| "cannot take the file access of the user who called sudo".to_string())
}

/// The environment of the command: what sudo left, but naming the user it
/// runs as, and without the variables that say it runs under sudo.
fn environment(
    vars: impl Iterator<Item = (OsString, OsString)>,
    caller: Option<&Caller>,
) -> Vec<(OsString, OsString)> {
    const OF_ROOT: [&str; 6] = ["HOME", "USER", "LOGNAME", "SHELL", "MAIL", "USERNAME"];
    let drop = |name: &OsStr| {
        name == SIGBLK_SENTINEL
            || caller.is_some()
                && (OF_ROOT.iter().any(|n| name == *n) || name.as_bytes().starts_with(b"SUDO_"))
    };
    let mut out: Vec<_> = vars.filter(|(name, _)| !drop(name)).collect();
    if let Some([name, home, shell]) = caller.and_then(|caller| caller.login.clone()) {
        let mut set = |key: &str, value: OsString| {
            if !value.is_empty() {
                out.push((key.into(), value));
            }
        };
        set("USER", name.clone());
        set("LOGNAME", name);
        set("HOME", home);
        set("SHELL", shell);
    }
    out
}

/// Where the command can be, in order.
fn candidates(command: &OsStr, path: Option<&OsStr>) -> Vec<CString> {
    let raw = command.as_bytes();
    let own = |bytes: Vec<u8>| CString::new(bytes).ok();
    if raw.is_empty() {
        return Vec::new();
    }
    if raw.contains(&b'/') {
        return own(raw.to_vec()).into_iter().collect();
    }
    let path = path.unwrap_or(OsStr::new("/usr/local/bin:/usr/bin:/bin"));
    path.as_bytes()
        .split(|b| *b == b':')
        .filter_map(|dir| {
            let dir = if dir.is_empty() { &b"."[..] } else { dir };
            own([dir, b"/", raw].concat())
        })
        .collect()
}

/// Words for exec, with the list of pointers that ends in null.
struct Words {
    _owned: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}

impl Words {
    fn new(words: impl IntoIterator<Item = Vec<u8>>) -> Result<Self, String> {
        let owned: Result<Vec<_>, _> = words.into_iter().map(CString::new).collect();
        let owned = owned.map_err(|_| "a word has a zero byte".to_string())?;
        let mut pointers: Vec<_> = owned.iter().map(|word| word.as_ptr()).collect();
        pointers.push(std::ptr::null());
        Ok(Self {
            _owned: owned,
            pointers,
        })
    }

    fn environment(vars: Vec<(OsString, OsString)>) -> Result<Self, String> {
        Self::new(vars.into_iter().map(|(name, value)| {
            let mut word = name.into_vec();
            word.push(b'=');
            word.extend(value.into_vec());
            word
        }))
    }
}

fn pipe() -> Result<(File, File), String> {
    let mut fds = [0; 2];
    // SAFETY: room for both ends.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err("cannot create a pipe".to_string());
    }
    // SAFETY: fresh descriptors, owned from here on.
    Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
}

/// Start a child that becomes `argv` as the user who called `sudo`, found
/// and checked with the rights of that user. It waits until
/// [`Child::start`]; dropping it before that ends it.
pub(crate) fn spawn_as_caller(argv: &[OsString]) -> Result<Child, String> {
    let caller = caller().map_err(|why| format!("{why}; the command was not started"))?;
    let command = argv.first().map_or(OsStr::new(""), OsString::as_os_str);
    let path = std::env::var_os("PATH");
    let places = candidates(command, path.as_deref());
    let vars = Words::environment(environment(std::env::vars_os(), caller.as_ref()))?;
    let words = Words::new(argv.iter().map(|word| word.as_bytes().to_vec()))?;
    let (gate_read, gate_write) = pipe()?;
    let (report_read, report_write) = pipe()?;
    // SAFETY: one thread; the child leaves through exec or _exit only.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // Else the child itself would keep its gate open.
        drop(gate_write);
        let fault = become_command(
            caller.as_ref(),
            &places,
            &words,
            &vars,
            gate_read,
            &report_write,
        );
        let _ = (&report_write).write_all(&[fault as u8]);
        // SAFETY: ends the child without the parent's exit handlers.
        unsafe { libc::_exit(127) };
    }
    if pid < 0 {
        return Err("cannot start another process".to_string());
    }
    drop((gate_read, report_write));
    let mut child = Child {
        pid,
        gate: Some(gate_write),
        report: report_read,
        end: None,
    };
    let mut first = [0];
    match child.report.read_exact(&mut first) {
        Ok(()) if first[0] == READY => Ok(child),
        Ok(()) => Err(Fault::text(first[0]).to_string()),
        Err(_) => Err(Fault::text(0).to_string()),
    }
}

/// The child's side; returns only what went wrong.
fn become_command(
    caller: Option<&Caller>,
    places: &[CString],
    words: &Words,
    vars: &Words,
    mut gate: File,
    mut report: &File,
) -> Fault {
    if !close_on_exec() {
        return Fault::Files;
    }
    if let Some(caller) = caller
        && let Err(fault) = give_up_root(caller)
    {
        return fault;
    }
    let path = match find(places) {
        Ok(path) => path,
        Err(fault) => return fault,
    };
    let mut go = [0];
    let _ = report.write_all(&[READY]);
    if gate.read_exact(&mut go).is_err() || go[0] != GO {
        // SAFETY: nobody wants the command any more.
        unsafe { libc::_exit(0) };
    }
    default_signals();
    // SAFETY: terminated strings and null-terminated lists that outlive the
    // calls, which return only on failure.
    unsafe {
        libc::execve(
            path.as_ptr(),
            words.pointers.as_ptr(),
            vars.pointers.as_ptr(),
        );
        if *libc::__errno_location() == libc::ENOEXEC {
            // A script without `#!`, which every shell runs like this.
            let shell = c"/bin/sh".as_ptr();
            let mut script = vec![shell, path.as_ptr()];
            script.extend(words.pointers.iter().skip(1));
            libc::execve(shell, script.as_ptr(), vars.pointers.as_ptr());
        }
    }
    Fault::Exec
}

/// Mark every descriptor after stderr to close on exec.
fn close_on_exec() -> bool {
    // SAFETY: plain numbers; the kernel has this call since 5.11.
    let done = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    done == 0
}

/// Keep the ends of children for `wait`: whoever started this program can
/// have told the kernel to drop them. Call it before the first child.
pub(crate) fn keep_ends_of_children() {
    // SAFETY: a valid disposition.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
}

/// Drop every capability, also those that pass through exec.
fn drop_capabilities() -> bool {
    // Version 3 of the call: a header and two empty sets of three words.
    let header = [0x2008_0522_u32, 0];
    let none = [[0_u32; 3]; 2];
    // SAFETY: both live and of the size that the version names.
    unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        ) == 0
            && libc::syscall(libc::SYS_capset, header.as_ptr(), none.as_ptr()) == 0
    }
}

/// Groups first and the user last: after that nothing can be changed.
fn give_up_root(caller: &Caller) -> Result<(), Fault> {
    let (uid, gid) = (caller.uid, caller.gid);
    // SAFETY: a live list of groups; the rest are plain numbers.
    unsafe {
        if libc::setgroups(caller.groups.len() as _, caller.groups.as_ptr()) != 0 {
            return Err(Fault::Groups);
        }
        if libc::setresgid(gid, gid, gid) != 0 || libc::setresuid(uid, uid, uid) != 0 {
            return Err(Fault::Ids);
        }
        let (mut r, mut e, mut s) = (0, 0, 0);
        if libc::getresuid(&mut r, &mut e, &mut s) != 0 || [r, e, s] != [uid; 3] {
            return Err(Fault::Ids);
        }
        if libc::getresgid(&mut r, &mut e, &mut s) != 0 || [r, e, s] != [gid; 3] {
            return Err(Fault::Ids);
        }
        if !drop_capabilities() {
            return Err(Fault::Capabilities);
        }
        if libc::setresuid(0, 0, 0) == 0 || libc::setuid(0) == 0 || libc::seteuid(0) == 0 {
            return Err(Fault::RootAgain);
        }
    }
    Ok(())
}

/// The first place where this user can execute the command.
fn find(places: &[CString]) -> Result<&CString, Fault> {
    let mut fault = Fault::NotFound;
    for path in places {
        // SAFETY: terminated path, live zeroed stat buffer.
        let (kind, allowed) = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            if libc::stat(path.as_ptr(), &mut stat) != 0 {
                if *libc::__errno_location() == libc::EACCES {
                    fault = Fault::NotExecutable;
                }
                continue;
            }
            let allowed = libc::access(path.as_ptr(), libc::X_OK) == 0;
            (stat.st_mode & libc::S_IFMT, allowed)
        };
        if kind == libc::S_IFREG && allowed {
            return Ok(path);
        }
        fault = Fault::NotExecutable;
    }
    Err(fault)
}

/// Undo what this program changed: the broken-pipe signal and the mask.
fn default_signals() {
    // SAFETY: valid disposition and an initialized empty set.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
    }
}

/// The recorder: this program again, with pipes instead of the terminal.
#[derive(Debug)]
pub(crate) struct Recorder {
    pid: libc::pid_t,
    /// Takes the completion receipt of the workload.
    pub receipt: Option<File>,
    pub stdout: File,
    pub stderr: File,
    end: Option<End>,
}

impl Recorder {
    /// Start `memveil record` with these arguments. The stop signals must be
    /// blocked already. It leaves the terminal's group, so a stop reaches it
    /// once, through [`Recorder::signal`].
    pub(crate) fn spawn(args: &[&str]) -> Result<Self, String> {
        let exe = c"/proc/self/exe";
        let words = ["memveil", "record"].iter().chain(args);
        let words = Words::new(words.map(|word| word.as_bytes().to_vec()))?;
        let vars = std::env::vars_os().filter(|(name, _)| name != SIGBLK_SENTINEL);
        let blocked = (OsString::from(SIGBLK_SENTINEL), OsString::from("1"));
        let vars = Words::environment(vars.chain([blocked]).collect())?;
        let (stdin, receipt) = pipe()?;
        let (stdout, out) = pipe()?;
        let (stderr, err) = pipe()?;
        // SAFETY: no arguments, cannot fail.
        let parent = unsafe { libc::getpid() };
        // SAFETY: one thread; the child makes plain system calls only.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // SAFETY: live descriptors and lists; leaves by exec or _exit.
            unsafe {
                libc::setpgid(0, 0);
                // It must not go on unseen when this program is killed.
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                // Out of the way of 0 to 2 first.
                let ends = [&stdin, &out, &err]
                    .map(|file| libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3));
                let moved = (0..3).all(|to| {
                    let from = ends[to as usize];
                    from >= 0 && libc::dup2(from, to) == to
                });
                if moved && libc::getppid() == parent {
                    libc::execve(
                        exe.as_ptr(),
                        words.pointers.as_ptr(),
                        vars.pointers.as_ptr(),
                    );
                }
                libc::_exit(127);
            }
        }
        if pid < 0 {
            return Err("cannot start another process".to_string());
        }
        for end in [&stdout, &stderr] {
            // SAFETY: our own ends; reads must not wait.
            unsafe { libc::fcntl(end.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        }
        Ok(Self {
            pid,
            receipt: Some(receipt),
            stdout,
            stderr,
            end: None,
        })
    }

    pub(crate) fn try_wait(&mut self) -> Option<End> {
        if self.end.is_none() {
            self.end = wait(self.pid, libc::WNOHANG);
        }
        self.end
    }

    pub(crate) fn signal(&self, signal: i32) {
        if self.end.is_none() {
            // SAFETY: not waited for yet, so the number is still this child.
            unsafe { libc::kill(self.pid, signal) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_ids_are_parsed_strictly() {
        let ids = |uid, gid| sudo_ids(0, uid, gid);
        assert_eq!(ids(Some("1000"), Some("100")), Ok(Some((1000, 100))));
        // No sudo, not root, or root itself behind sudo: nothing to change.
        assert_eq!(ids(None, None), Ok(None));
        assert_eq!(sudo_ids(1000, Some("0"), Some("x")), Ok(None));
        assert_eq!(ids(Some("0"), Some("0")), Ok(None));
        // Half a pair, no number, another spelling, or "unchanged".
        for bad in [
            "",
            "-1",
            "+5",
            " 5",
            "5 ",
            "05",
            "0x5",
            "5a",
            "4294967295",
            "4294967296",
            "99999999999",
        ] {
            assert!(ids(Some(bad), Some("5")).is_err(), "uid {bad:?}");
            assert!(ids(Some("5"), Some(bad)).is_err(), "gid {bad:?}");
        }
        assert!(ids(Some("5"), None).is_err());
        assert!(ids(None, Some("5")).is_err());
    }

    #[test]
    fn a_refused_capability_call_is_named_as_that() {
        assert_eq!(
            Fault::text(Fault::Capabilities as u8),
            "cannot give up the capabilities of root"
        );
    }

    #[test]
    fn a_child_nobody_can_wait_for_has_ended() {
        // Not our child: the answer that a lost child gives.
        assert_eq!(wait(1, libc::WNOHANG), Some(End::Lost));
    }

    fn vars(list: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        list.iter().map(|(k, v)| (k.into(), v.into())).collect()
    }

    #[test]
    fn the_environment_names_the_caller_and_not_root() {
        let root = vars(&[
            ("HOME", "/root"),
            ("USER", "root"),
            ("LOGNAME", "root"),
            ("SHELL", "/bin/rootsh"),
            ("MAIL", "/var/mail/root"),
            ("SUDO_COMMAND", "memveil shared -- x"),
            ("SUDO_UID", "1000"),
            ("MEMVEIL_SIGBLK", "1"),
            ("PATH", "/usr/bin"),
            ("TERM", "xterm"),
        ]);
        let mut caller = Caller {
            uid: 1000,
            gid: 100,
            groups: vec![100],
            login: Some(["ann".into(), "/home/ann".into(), "/bin/sh".into()]),
        };
        assert_eq!(
            environment(root.clone().into_iter(), Some(&caller)),
            vars(&[
                ("PATH", "/usr/bin"),
                ("TERM", "xterm"),
                ("USER", "ann"),
                ("LOGNAME", "ann"),
                ("HOME", "/home/ann"),
                ("SHELL", "/bin/sh"),
            ])
        );
        // Unknown to the password file: no name is better than root's.
        caller.login = None;
        assert_eq!(
            environment(root.clone().into_iter(), Some(&caller)),
            vars(&[("PATH", "/usr/bin"), ("TERM", "xterm")])
        );
        // Without sudo only this program's own mark goes.
        assert_eq!(environment(root.into_iter(), None).len(), 9);
    }

    #[test]
    fn a_name_is_looked_up_in_path_and_a_path_is_not() {
        let list = |command: &str, path: &str| -> Vec<String> {
            candidates(OsStr::new(command), Some(OsStr::new(path)))
                .into_iter()
                .map(|c| c.into_string().unwrap())
                .collect()
        };
        assert_eq!(list("x", "/a::/b"), ["/a/x", "./x", "/b/x"]);
        assert_eq!(list("./x", "/a"), ["./x"]);
        assert!(list("", "/a").is_empty());
    }
}
