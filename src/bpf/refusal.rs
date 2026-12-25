// SPDX-License-Identifier: GPL-3.0-or-later
//! Why the kernel did not take a probe: its error, the end of the verifier
//! log, and whether the program had loaded.

use super::attach::{AttachKind, AttachSpec};
use crate::render::escape_text;
use aya::BtfError;
use aya::programs::ProgramError;
use std::error::Error;

/// Verifier log lines that are shown.
const LOG_LINES: usize = 4;
/// Bytes of one shown line.
const LINE_BYTES: usize = 256;

/// One refusal, in words and as data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelNo {
    /// One line without the source.
    pub message: String,
    /// The error of the system call; `None` when none was made.
    pub errno: Option<i32>,
    /// The end of the verifier log, without addresses.
    pub log: Vec<String>,
    /// What was tried.
    pub step: Step,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Step {
    #[default]
    Load,
    Attach,
    /// Use the tables of a program that runs.
    Use,
}

impl From<String> for KernelNo {
    fn from(message: String) -> Self {
        Self {
            step: Step::Use,
            ..Self::plain(message)
        }
    }
}

impl KernelNo {
    /// A program, or the object with its maps and types, did not load.
    /// `what` names it.
    pub(crate) fn load(what: &str, error: &(dyn Error + 'static)) -> Self {
        Self::new("load", what, error)
    }

    /// A loaded program did not get its hook.
    pub(crate) fn attach(spec: &AttachSpec, error: &(dyn Error + 'static)) -> Self {
        Self {
            step: Step::Attach,
            ..Self::new("attach to", &site(spec), error)
        }
    }

    /// What stops a probe without a system call.
    pub(crate) fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            ..Self::default()
        }
    }

    fn new(step: &str, what: &str, error: &(dyn Error + 'static)) -> Self {
        let errno = errno_of(error);
        let message = match errno {
            Some(_) => format!("the kernel refused to {step} {what}: {}", words(error)),
            None => format!("cannot {step} {what}: {}", words(error)),
        };
        Self {
            message,
            errno,
            log: verifier_log(error).map_or_else(Vec::new, |log| log_end(&log)),
            step: Step::Load,
        }
    }

    /// The code of docs/troubleshooting.md, or `""`.
    pub fn code(&self) -> &'static str {
        match self.errno {
            _ if self.step == Step::Attach => "attach-failed",
            _ if self.step == Step::Use => "",
            Some(libc::EPERM) => "load-eperm",
            Some(libc::ENOMEM) => "load-enomem",
            Some(libc::EACCES | libc::EINVAL) if !self.log.is_empty() => "verifier-rejected",
            _ => "load-failed",
        }
    }

    /// The name of the error, or `""`.
    pub fn errno_name(&self) -> String {
        self.errno.map(errno_name).unwrap_or_default()
    }

    /// The message and the lines of the verifier.
    #[cfg(test)]
    fn text(&self) -> String {
        let mut out = self.message.clone();
        for line in &self.log {
            out.push('\n');
            out.push_str(line);
        }
        out
    }
}

/// The hook of one program, as the kernel names it.
pub(crate) fn site(spec: &AttachSpec) -> String {
    match spec.kind {
        AttachKind::Tracepoint => format!("{}:{}", spec.target_a, spec.target_b),
        AttachKind::FEntry | AttachKind::FExit => spec.target_a.clone(),
    }
}

/// The program of one hook.
pub(crate) fn program_for(spec: &AttachSpec) -> String {
    format!("the program for {}", site(spec))
}

fn errno_name(errno: i32) -> String {
    let name = match errno {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::E2BIG => "E2BIG",
        libc::ENOMEM => "ENOMEM",
        libc::EACCES => "EACCES",
        libc::EBUSY => "EBUSY",
        libc::EINVAL => "EINVAL",
        libc::ENOSPC => "ENOSPC",
        libc::ENOSYS => "ENOSYS",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        ENOTSUPP => "ENOTSUPP",
        _ => return format!("errno {errno}"),
    };
    name.to_string()
}

/// Has no text outside the kernel.
const ENOTSUPP: i32 = 524;

/// The first system error of the chain.
fn system_error<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a std::io::Error> {
    let mut at = Some(error);
    while let Some(here) = at {
        if let Some(io) = here.downcast_ref::<std::io::Error>()
            && io.raw_os_error().is_some()
        {
            return Some(io);
        }
        at = here.source();
    }
    None
}

pub(crate) fn errno_of(error: &(dyn Error + 'static)) -> Option<i32> {
    system_error(error).and_then(std::io::Error::raw_os_error)
}

/// The kernel's own words, or what each part of the chain says. Never a
/// verifier log.
pub(crate) fn words(error: &(dyn Error + 'static)) -> String {
    if let Some(io) = system_error(error) {
        return match io.raw_os_error() {
            Some(ENOTSUPP) => "it cannot trace this function (os error 524)".to_string(),
            _ => io.to_string(),
        };
    }
    let mut parts = Vec::new();
    let mut at = Some(error);
    while let Some(here) = at {
        let text = here.to_string();
        if !text.is_empty() {
            parts.push(text);
        }
        at = here.source();
    }
    clean(&parts.join(": "))
}

/// The verifier log of a program or of the type data. Only these two errors
/// have one, and only in their text.
fn verifier_log(error: &(dyn Error + 'static)) -> Option<String> {
    let mut at = Some(error);
    while let Some(here) = at {
        let program = here.downcast_ref::<ProgramError>();
        let types = here.downcast_ref::<BtfError>();
        if matches!(program, Some(ProgramError::LoadError { .. }))
            || matches!(types, Some(BtfError::LoadError { .. }))
        {
            let text = here.to_string();
            return text
                .split_once(". Verifier output: ")
                .map(|(_, log)| log.to_string());
        }
        at = here.source();
    }
    None
}

/// The last lines that say something.
fn log_end(log: &str) -> Vec<String> {
    let lines: Vec<&str> = log.lines().filter(|line| !line.is_empty()).collect();
    let from = lines.len().saturating_sub(LOG_LINES);
    lines[from..].iter().map(|line| clean(line)).collect()
}

/// One short line without control characters and kernel addresses.
fn clean(text: &str) -> String {
    let mut line = without_addresses(&escape_text(text));
    let mut end = LINE_BYTES.min(line.len());
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line.truncate(end);
    line
}

/// `0xADDR` in place of `0x` with 8 to 16 digits, and of 16 bare digits that
/// begin with `ffff`. Offsets, counts and hashes stay.
fn without_addresses(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut before = None;
    while let Some(c) = rest.chars().next() {
        let digits = |text: &str| text.bytes().take_while(u8::is_ascii_hexdigit).count();
        let marked = rest.starts_with("0x") || rest.starts_with("0X");
        let long = match marked {
            true => Some(digits(&rest[2..]))
                .filter(|n| (8..=16).contains(n))
                .map(|n| n + 2),
            false => {
                let bare = !before.is_some_and(|c: char| c.is_ascii_hexdigit());
                let kernel = rest
                    .get(..4)
                    .is_some_and(|head| head.eq_ignore_ascii_case("ffff"));
                (bare && kernel && digits(rest) == 16).then_some(16)
            }
        };
        let taken = match long {
            Some(taken) => {
                out.push_str("0xADDR");
                taken
            }
            None => {
                out.push(c);
                c.len_utf8()
            }
        };
        before = rest[..taken].chars().next_back();
        rest = &rest[taken..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(errno: i32, log: &str) -> ProgramError {
        ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(errno),
            verifier_log: aya_obj::VerifierLog::new(log.to_string()),
        }
    }

    fn hook() -> AttachSpec {
        AttachSpec::new("mv_bounce", AttachKind::FEntry, "swiotlb_bounce", "")
    }

    #[test]
    fn a_refusal_names_the_function_and_the_error() {
        let no = KernelNo::load(&program_for(&hook()), &rejected(13, "0: exit\nR1 bad\n"));
        assert_eq!(
            no.text(),
            "the kernel refused to load the program for swiotlb_bounce: \
             Permission denied (os error 13)\n0: exit\nR1 bad"
        );
        assert_eq!(
            (no.code(), no.errno_name().as_str()),
            ("verifier-rejected", "EACCES")
        );
        let error = std::io::Error::from_raw_os_error(22);
        let no = KernelNo::attach(&hook(), &error);
        assert_eq!(
            no.text(),
            "the kernel refused to attach to swiotlb_bounce: Invalid argument (os error 22)"
        );
        assert_eq!(no.code(), "attach-failed");
        let trace = AttachSpec::new("p", AttachKind::Tracepoint, "swiotlb", "swiotlb_bounced");
        let error = std::io::Error::from_raw_os_error(524);
        assert_eq!(
            KernelNo::attach(&trace, &error).text(),
            "the kernel refused to attach to swiotlb:swiotlb_bounced: \
             it cannot trace this function (os error 524)"
        );
    }

    #[test]
    fn each_error_has_a_code_and_a_name() {
        for (errno, code, name) in [
            (1, "load-eperm", "EPERM"),
            (12, "load-enomem", "ENOMEM"),
            (13, "load-failed", "EACCES"),
            (22, "load-failed", "EINVAL"),
            (7, "load-failed", "E2BIG"),
            (95, "load-failed", "EOPNOTSUPP"),
            (99, "load-failed", "errno 99"),
        ] {
            let no = KernelNo::load("the maps", &std::io::Error::from_raw_os_error(errno));
            assert_eq!((no.code(), no.errno_name().as_str()), (code, name));
        }
        // Only a verifier that said something refused it.
        for errno in [13, 22] {
            let no = KernelNo::load("the program", &rejected(errno, "R1 invalid"));
            assert_eq!(no.code(), "verifier-rejected");
        }
        let no = KernelNo::load("the object", &aya::EbpfError::NoBTF);
        assert_eq!(
            no.text(),
            "cannot load the object: no BTF parsed for object"
        );
        assert_eq!((no.code(), no.errno_name().as_str()), ("load-failed", ""));
        // The kernel did not refuse a probe that ran.
        assert_eq!(KernelNo::from("gate: no".to_string()).code(), "");
    }

    #[test]
    fn the_verifier_log_is_short_and_has_no_address() {
        let log = "1\n\n2\n3: R2_w=0xffff888012345678\n4: imm=0xFFFFFFFF81234567 off=0x1234\n\
                   5: bare ffff888012345678 and hash deadbeef01\n\
                   6: short 0x1234567, long 0x123456789abcdef01\x07\n";
        let no = KernelNo::load("x", &rejected(22, log));
        assert_eq!(
            no.log,
            [
                "3: R2_w=0xADDR",
                "4: imm=0xADDR off=0x1234",
                "5: bare 0xADDR and hash deadbeef01",
                "6: short 0x1234567, long 0x123456789abcdef01\u{fffd}",
            ]
        );
        let wide = format!("x=0xffff888012345678 {}", "\u{e9}".repeat(300));
        let no = KernelNo::load("x", &rejected(22, &wide));
        assert!(no.log[0].starts_with("x=0xADDR ") && no.log[0].len() <= LINE_BYTES);
    }

    #[test]
    fn only_a_refused_load_has_a_log() {
        let name = "x. Verifier output: 0: R9\nexit".to_string();
        let error = aya::EbpfError::ParseError(aya_obj::ParseError::SymbolNotFound { name });
        let no = KernelNo::load("the object", &error);
        assert!(no.log.is_empty() && !no.text().contains('\n'), "{no:?}");
    }
}
