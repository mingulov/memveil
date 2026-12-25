// SPDX-License-Identifier: GPL-3.0-or-later
//! Monotonic clock and time-namespace guard for record.
//!
//! [`MonoClock`] reads CLOCK_MONOTONIC and sleeps via nanosleep
//! with inherent methods. Signals stay blocked during record, so
//! the sleep never EINTRs. The timens check refuses a shifted
//! clock, and a clock that cannot be judged.
//!
//! The methods here are inherent; the collector implements its
//! `ClockSource` trait for [`MonoClock`] with them.

use super::reader::{E_ABSENT, EvidenceError, open_evidence_reader, read_evidence};

/// CLOCK_MONOTONIC nanoseconds plus settle sleeps.
pub struct MonoClock {
    _private: (),
}

/// The time of day, in seconds since 1970 (UTC); 0 before that.
pub fn utc_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl MonoClock {
    /// A monotonic clock.
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// CLOCK_MONOTONIC nanoseconds, 0 on failure.
    pub fn now(&mut self) -> u64 {
        // SAFETY: zeroed timespec outlives the call.
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc != 0 {
            return 0;
        }
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }

    /// Sleep `ms` milliseconds (clamped at zero).
    pub fn sleep_ms(&mut self, ms: i64) {
        let clamped = ms.max(0) as u64;
        let req = libc::timespec {
            tv_sec: (clamped / 1000) as _,
            tv_nsec: ((clamped % 1000) * 1_000_000) as libc::c_long,
        };
        // SAFETY: zeroed timespec outlives the call.
        let mut rem: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: live request and remainder; signals stay
        // blocked during record, so the sleep never EINTRs,
        // and the return is ignored either way.
        unsafe {
            libc::nanosleep(&req, &mut rem);
        }
    }
}

impl Default for MonoClock {
    fn default() -> Self {
        Self::new()
    }
}

/// One timens reading (`offset` valid only when `ok`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimensOut {
    /// True when the offset could be judged.
    pub ok: bool,
    /// True when an offset was present.
    pub offset: bool,
    /// Why not `ok`, or that there are no time namespaces; else empty.
    pub message: String,
}

/// Why event times would be wrong or unproven, and what to do; none when the
/// clock is good.
pub fn timens_problem(timens: &TimensOut) -> Option<(String, &'static str)> {
    if !timens.ok {
        Some((
            format!("time namespace unverifiable: {}", timens.message),
            "run memveil where all of /proc/self can be read, outside a sandbox or container that hides parts of /proc",
        ))
    } else if timens.offset {
        Some((
            "time namespace offset present: the clock of this process is shifted, so event times would be wrong"
                .to_string(),
            "run memveil outside the time namespace",
        ))
    } else {
        None
    }
}

/// Judge this process's clock offsets.
///
/// A kernel without time namespaces has neither `/proc/self/ns/time` nor
/// `/proc/self/timens_offsets`, so no clock is shifted. One of the two alone,
/// or one that cannot be read, proves nothing and refuses.
pub fn check_timens() -> TimensOut {
    let offsets =
        open_evidence_reader("").and_then(|r| read_evidence(&r, "/proc/self/timens_offsets", 4096));
    judge_timens(offsets, timens_link())
}

/// Whether this process is listed with a time namespace.
fn timens_link() -> std::io::Result<bool> {
    match std::fs::symlink_metadata("/proc/self/ns/time") {
        Ok(_) => Ok(true),
        // Every kernel has `mnt`: it shows that the directory itself is there.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::symlink_metadata("/proc/self/ns/mnt").map(|_| false)
        }
        Err(e) => Err(e),
    }
}

/// A table from Linux holds exactly the two clocks; anything else is not
/// understood.
fn parse_offsets(raw: &[u8]) -> Option<bool> {
    let mut seen = [false; 2];
    let mut offset = false;
    for line in std::str::from_utf8(raw).ok()?.lines() {
        let mut f = line.split_ascii_whitespace();
        let k = match f.next()? {
            "monotonic" => 0,
            "boottime" => 1,
            _ => return None,
        };
        let sec = f.next()?.parse::<i64>().ok()?;
        let ns = f.next()?.parse::<u32>().ok()?;
        if seen[k] || f.next().is_some() || ns >= 1_000_000_000 {
            return None;
        }
        seen[k] = true;
        offset |= sec != 0 || ns != 0;
    }
    (seen == [true, true]).then_some(offset)
}

/// The decision over the offsets table and the namespace link.
fn judge_timens(offsets: Result<Vec<u8>, EvidenceError>, link: std::io::Result<bool>) -> TimensOut {
    let judged = |offset, message: &str| TimensOut {
        ok: true,
        offset,
        message: message.to_string(),
    };
    let refused = |why: &str| TimensOut {
        ok: false,
        offset: false,
        message: why.to_string(),
    };
    let Ok(link) = link else {
        return refused("/proc/self/ns cannot be read");
    };
    match offsets {
        Ok(_) if !link => {
            refused("there is /proc/self/timens_offsets but there is no /proc/self/ns/time")
        }
        Ok(raw) => match parse_offsets(&raw) {
            Some(offset) => judged(offset, ""),
            None => refused("/proc/self/timens_offsets is not understood"),
        },
        Err(e) if e.code != E_ABSENT => refused("/proc/self/timens_offsets cannot be read"),
        Err(_) if link => {
            refused("there is /proc/self/ns/time but there is no /proc/self/timens_offsets")
        }
        Err(_) => judged(false, "clock: this kernel has no time namespaces"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::{MonoClock, check_timens, judge_timens};
    use crate::platform::reader::{E_ABSENT, E_DENIED, E_IO, E_TOO_BIG, EvidenceError};

    const ZERO: &[u8] = b"monotonic           0         0\nboottime            0         0\n";

    fn read(raw: &[u8]) -> Result<Vec<u8>, EvidenceError> {
        Ok(raw.to_vec())
    }

    fn failed(code: u32) -> Result<Vec<u8>, EvidenceError> {
        Err(EvidenceError {
            code,
            message: "read unavailable".into(),
        })
    }

    #[test]
    fn a_kernel_without_time_namespaces_has_no_offset() {
        let out = judge_timens(failed(E_ABSENT), Ok(false));
        assert!(out.ok && !out.offset, "{}", out.message);
        assert_eq!(out.message, "clock: this kernel has no time namespaces");
        let denied = || Err(Error::from(ErrorKind::PermissionDenied));
        let refused = [
            (
                judge_timens(failed(E_ABSENT), Ok(true)),
                "there is no /proc/self/timens_offsets",
            ),
            (
                judge_timens(read(ZERO), Ok(false)),
                "there is no /proc/self/ns/time",
            ),
            (
                judge_timens(failed(E_ABSENT), denied()),
                "/proc/self/ns cannot be read",
            ),
            (
                judge_timens(read(ZERO), denied()),
                "/proc/self/ns cannot be read",
            ),
            (
                judge_timens(failed(E_DENIED), Ok(false)),
                "timens_offsets cannot be read",
            ),
            (
                judge_timens(failed(E_IO), Ok(true)),
                "timens_offsets cannot be read",
            ),
            (
                judge_timens(failed(E_TOO_BIG), Ok(true)),
                "timens_offsets cannot be read",
            ),
        ];
        for (out, words) in refused {
            assert!(!out.ok && !out.offset, "{words}");
            assert!(out.message.contains(words), "{} / {words}", out.message);
        }
    }

    #[test]
    fn offsets_are_read_from_a_whole_table_only() {
        let offset = |raw: &[u8]| {
            let out = judge_timens(read(raw), Ok(true));
            out.ok.then_some(out.offset)
        };
        assert_eq!(offset(ZERO), Some(false));
        assert_eq!(offset(b"monotonic 0 0\nboottime 3600 0\n"), Some(true));
        assert_eq!(offset(b"monotonic -5 0\nboottime 0 0\n"), Some(true));
        assert_eq!(offset(b"monotonic -0 0\nboottime 0 0\n"), Some(false));
        for invalid in [
            b"".as_slice(),
            b"strange 0 0",
            b"monotonic 0 0",
            b"monotonic boottime\n",
            b"monotonic 0 0\nmonotonic 0 0\n",
            b"monotonic q 0\nboottime 0 0\n",
            b"monotonic 1.5 0\nboottime 0 0\n",
            b"monotonic 1 0 0\nboottime 0 0\n",
            b"monotonic 0 1000000000\nboottime 0 0\n",
        ] {
            assert_eq!(offset(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn clock_live() {
        let mut clock = MonoClock::new();
        let t0 = clock.now();
        assert!(t0 > 0);
        clock.sleep_ms(5);
        let t1 = clock.now();
        assert!(t1 >= t0);
    }

    #[test]
    fn live_offsets_can_be_judged() {
        let out = check_timens();
        assert!(out.ok, "timens unreadable: {}", out.message);
    }
}
