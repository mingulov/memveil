// SPDX-License-Identifier: GPL-3.0-or-later
//! Live signal source: signalfd(2) with inherent methods.
//!
//! Setup blocks SIGHUP/SIGINT/SIGTERM in the calling thread and
//! opens a nonblocking signalfd; `check` reports none,
//! pending, or error. Masks are restored when signalfd
//! creation fails and at teardown. Read diagnostics carry
//! the errno number only (sanitized form).
//!
//! Trait seam: this module ships inherent methods only, with
//! signatures the collector's `SignalSource` trait adopts
//! (`setup(&mut self) -> OpOut`, `check(&mut self) -> SignalOut`).
//! The trait definition and its `impl` for [`LiveSignalSource`]
//! land with the collector task; nothing here changes then.

use super::outcome::OpOut;

/// One signal check: none, pending, or error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalOut {
    /// `none`, `pending`, or `error`.
    pub state: String,
    /// Failure detail; empty unless `error`.
    pub message: String,
}

/// Read disposition: no signal waiting.
pub const READ_NONE: i32 = 0;
/// Read disposition: a stop signal is pending.
pub const READ_PENDING: i32 = 1;
/// Read disposition: retry the read (EINTR).
pub const READ_RETRY: i32 = 2;
/// Read disposition: the source failed.
pub const READ_ERROR: i32 = 3;

/// `si_code` of a signal from the kernel; `kill` gives zero or less.
const SI_KERNEL: i32 = 0x80;
const SIGSET_BYTES: usize = 128;
const SIGINFO_BYTES: usize = 128;

const _: () = assert!(size_of::<libc::sigset_t>() == SIGSET_BYTES);

fn sig_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Pure read disposition: EAGAIN rests, EINTR retries.
pub fn classify_signal_read(n: i64, errno_no: i32) -> i32 {
    if n > 0 {
        return READ_PENDING;
    }
    if n == 0 {
        return READ_ERROR;
    }
    if errno_no == libc::EAGAIN {
        return READ_NONE;
    }
    if errno_no == libc::EINTR {
        return READ_RETRY;
    }
    READ_ERROR
}

/// 128-byte sigset with SIGHUP (bit 0), SIGINT (bit 1), SIGTERM (bit 14).
pub fn blocked_mask() -> [u8; SIGSET_BYTES] {
    let mut mask = [0u8; SIGSET_BYTES];
    mask[0] = 0x03;
    mask[1] = 0x40;
    mask
}

/// The signals that a failed write sends beside its error: a closed pipe and
/// the size limit of a file.
pub const WRITE_SIGNALS: [libc::c_int; 2] = [libc::SIGPIPE, libc::SIGXFSZ];

/// Ignored dispositions survive exec and apply to every runtime thread.
pub fn ignore_write_signals() -> bool {
    WRITE_SIGNALS.into_iter().all(|signal| {
        // SAFETY: SIG_IGN is a valid disposition; SIG_ERR means failure.
        unsafe { libc::signal(signal, libc::SIG_IGN) != libc::SIG_ERR }
    })
}

/// Block the stop signals in the calling thread, before any other thread
/// starts: each later thread inherits the mask, so a stop signal can only
/// reach the signalfd.
pub fn block_stop_signals() -> bool {
    let mask = blocked_mask();
    // SAFETY: live 128-byte mask buffer; the old mask is not wanted.
    unsafe {
        libc::sigprocmask(
            libc::SIG_BLOCK,
            mask.as_ptr().cast::<libc::sigset_t>(),
            std::ptr::null_mut(),
        ) == 0
    }
}

/// signalfd SIGHUP/SIGINT/SIGTERM source for one thread.
///
/// Single-threaded use only: sigprocmask covers the
/// calling thread, and record spawns no threads.
/// `test_fail_setup_at` ("mask"/"signalfd") is a
/// test-only fault point for the two setup failures;
/// production leaves it "".
pub struct LiveSignalSource {
    fd: i32,
    old_mask: [u8; SIGSET_BYTES],
    armed: bool,
    /// Test-only setup fault point; production leaves it "".
    pub test_fail_setup_at: String,
    info: [u8; SIGINFO_BYTES],
}

impl LiveSignalSource {
    /// An unarmed source; call [`LiveSignalSource::setup`] next.
    pub fn new() -> Self {
        Self {
            fd: -1,
            old_mask: [0u8; SIGSET_BYTES],
            armed: false,
            test_fail_setup_at: String::new(),
            // One siginfo buffer reused by every check.
            info: [0u8; SIGINFO_BYTES],
        }
    }

    /// Block stop signals and open the signalfd.
    pub fn setup(&mut self) -> OpOut {
        if self.test_fail_setup_at == "mask" {
            return OpOut {
                ok: false,
                message: "test mask failure".to_string(),
            };
        }
        let mask = blocked_mask();
        let mut old = [0u8; SIGSET_BYTES];
        let mut scratch = [0u8; SIGSET_BYTES];
        // SAFETY: live 128-byte mask buffers.
        let blocked = unsafe {
            libc::sigprocmask(
                libc::SIG_BLOCK,
                mask.as_ptr().cast::<libc::sigset_t>(),
                old.as_mut_ptr().cast::<libc::sigset_t>(),
            )
        };
        if blocked != 0 {
            return OpOut {
                ok: false,
                message: format!("mask install failed: errno {}", sig_errno()),
            };
        }
        if self.test_fail_setup_at == "signalfd" {
            // SAFETY: as above; restoring the pre-setup mask.
            unsafe {
                libc::sigprocmask(
                    libc::SIG_SETMASK,
                    old.as_ptr().cast::<libc::sigset_t>(),
                    scratch.as_mut_ptr().cast::<libc::sigset_t>(),
                );
            }
            return OpOut {
                ok: false,
                message: "test signalfd failure".to_string(),
            };
        }
        // SAFETY: live mask; flags are CLOEXEC|NONBLOCK.
        let fd = unsafe {
            libc::signalfd(
                -1,
                mask.as_ptr().cast::<libc::sigset_t>(),
                libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
            )
        };
        if fd < 0 {
            let no = sig_errno();
            // SAFETY: as above; restoring the pre-setup mask.
            unsafe {
                libc::sigprocmask(
                    libc::SIG_SETMASK,
                    old.as_ptr().cast::<libc::sigset_t>(),
                    scratch.as_mut_ptr().cast::<libc::sigset_t>(),
                );
            }
            return OpOut {
                ok: false,
                message: format!("signalfd failed: errno {no}"),
            };
        }
        self.fd = fd;
        self.old_mask = old;
        self.armed = true;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    /// Report none, pending, or error.
    pub fn check(&mut self) -> SignalOut {
        loop {
            // SAFETY: armed fd with the live siginfo buffer.
            let n = unsafe {
                libc::read(
                    self.fd,
                    self.info.as_mut_ptr().cast::<libc::c_void>(),
                    SIGINFO_BYTES,
                )
            };
            let mut no = 0;
            if n < 0 {
                no = sig_errno();
            }
            let code = classify_signal_read(n as i64, no);
            if code == READ_PENDING {
                return SignalOut {
                    state: "pending".to_string(),
                    message: String::new(),
                };
            }
            if code == READ_NONE {
                return SignalOut {
                    state: "none".to_string(),
                    message: String::new(),
                };
            }
            if code == READ_ERROR {
                if n == 0 {
                    return SignalOut {
                        state: "error".to_string(),
                        message: "signal read: short".to_string(),
                    };
                }
                return SignalOut {
                    state: "error".to_string(),
                    message: format!("signal read: errno {no}"),
                };
            }
        }
    }

    /// Number of the signal that [`LiveSignalSource::check`] read last, and
    /// whether the kernel sent it, as a terminal does to its whole group.
    pub fn last(&self) -> (i32, bool) {
        let field = |at: usize| {
            let bytes = [0, 1, 2, 3].map(|i| self.info[at + i]);
            i32::from_ne_bytes(bytes)
        };
        // ssi_signo, then ssi_errno, then ssi_code.
        (field(0), field(8) == SI_KERNEL)
    }

    /// Restore the mask and close the fd (idempotent).
    pub fn teardown(&mut self) {
        if !self.armed {
            return;
        }
        // SAFETY: armed fd, closed once here.
        unsafe {
            libc::close(self.fd);
        }
        let mut scratch = [0u8; SIGSET_BYTES];
        // SAFETY: live 128-byte mask buffers.
        unsafe {
            libc::sigprocmask(
                libc::SIG_SETMASK,
                self.old_mask.as_ptr().cast::<libc::sigset_t>(),
                scratch.as_mut_ptr().cast::<libc::sigset_t>(),
            );
        }
        self.fd = -1;
        self.armed = false;
    }
}

impl Default for LiveSignalSource {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LiveSignalSource {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        LiveSignalSource, READ_ERROR, READ_NONE, READ_PENDING, READ_RETRY, block_stop_signals,
        blocked_mask, classify_signal_read,
    };

    #[test]
    fn classify() {
        assert_eq!(classify_signal_read(128, 0), READ_PENDING);
        assert_eq!(classify_signal_read(1, 0), READ_PENDING);
        assert_eq!(classify_signal_read(-1, 11), READ_NONE);
        assert_eq!(classify_signal_read(-1, 4), READ_RETRY);
        assert_eq!(classify_signal_read(-1, 5), READ_ERROR);
        assert_eq!(classify_signal_read(-1, 9), READ_ERROR);
        assert_eq!(classify_signal_read(0, 0), READ_ERROR);
    }

    #[test]
    fn mask_bits() {
        let mask = blocked_mask();
        assert_eq!(mask.len(), 128);
        assert_eq!(mask[0], 0x03);
        assert_eq!(mask[1], 0x40);
        for b in mask.iter().skip(2) {
            assert_eq!(*b, 0);
        }
    }

    #[test]
    fn hangup_is_in_orderly_mask() {
        let mask = blocked_mask();
        assert_eq!(mask[0] & 1, 1);
    }

    #[test]
    fn setup_check_teardown_roundtrip() {
        let mut src = LiveSignalSource::new();
        let setup = src.setup();
        assert!(setup.ok, "setup failed: {}", setup.message);
        let first = src.check();
        assert_eq!(first.state, "none");
        assert_eq!(first.message, "");
        let second = src.check();
        assert_eq!(second.state, "none");
        src.teardown();
        // Teardown is idempotent.
        src.teardown();
    }

    #[test]
    fn setup_fault_points() {
        let mut mask_fail = LiveSignalSource::new();
        mask_fail.test_fail_setup_at = "mask".to_string();
        let out = mask_fail.setup();
        assert!(!out.ok);
        assert_eq!(out.message, "test mask failure");

        let mut fd_fail = LiveSignalSource::new();
        fd_fail.test_fail_setup_at = "signalfd".to_string();
        let out = fd_fail.setup();
        assert!(!out.ok);
        assert_eq!(out.message, "test signalfd failure");
    }

    #[test]
    fn pending_signal_reports() {
        let mut src = LiveSignalSource::new();
        let setup = src.setup();
        assert!(setup.ok, "setup failed: {}", setup.message);
        // SAFETY: directed at this thread only, whose stop signals
        // are blocked, so the signal stays pending for signalfd.
        unsafe {
            let rc = libc::pthread_kill(libc::pthread_self(), libc::SIGHUP);
            assert_eq!(rc, 0);
        }
        let got = src.check();
        assert_eq!(got.state, "pending");
        assert_eq!(got.message, "");
        src.teardown();
    }

    #[test]
    fn blocked_stop_signals_are_inherited_by_a_thread() {
        // An own thread: the mask is per thread, and the test runner reuses its threads.
        let mask = std::thread::spawn(|| {
            assert!(block_stop_signals());
            std::thread::spawn(|| std::fs::read_to_string("/proc/thread-self/status"))
                .join()
                .expect("joins")
        });
        let status = mask.join().expect("joins").expect("reads");
        let line = status.lines().find_map(|l| l.strip_prefix("SigBlk:\t"));
        let blocked = u64::from_str_radix(line.expect("a mask"), 16).expect("hex");
        assert_eq!(blocked & 0x4003, 0x4003);
    }
}
