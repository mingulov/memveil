// SPDX-License-Identifier: GPL-3.0-or-later
//! One bounded, optional controller-to-recorder completion receipt.
//! No caller text is persisted; only an accepted interval and native clock stamps are.
use super::collector::ClockSource;
use crate::model::workload::{CommandEnd, WorkloadBoundary, WorkloadReceipt};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};

const RECEIPT_LIMIT: usize = 192;
/// How long a stopped recording waits for the end of its workload, which got the
/// same signal. Its controller gives up before that.
pub(super) const STOPPED_WAIT_NS: u64 = 15_000_000_000;

/// The shortest wait after a workload: a driver can begin late to free.
const LEAST_WAIT_NS: u64 = 200_000_000;
/// Last word of a receipt whose follow-up can end early.
const UNTIL_BACK: &str = "until-back";

pub(crate) struct WorkloadTracker {
    /// The follow-up ends when what was shared is back.
    until_back: bool,
    boundary: WorkloadBoundary,
    pipe: Option<File>,
    bytes: [u8; RECEIPT_LIMIT + 1],
    used: usize,
}

impl WorkloadTracker {
    pub(crate) fn from_stdin(requested_follow_up_ns: u64) -> io::Result<Self> {
        Self::open("/proc/self/fd/0", requested_follow_up_ns)
    }

    pub(super) fn open(path: &str, requested_follow_up_ns: u64) -> io::Result<Self> {
        // Only a pipe is supported; never consume a terminal, file, or
        // device. Opening the proc fd link gives our side its own
        // nonblocking description without changing the caller's flags.
        let refusal = || io::Error::new(io::ErrorKind::InvalidInput, "expected a receipt pipe");
        if !std::fs::metadata(path)?.file_type().is_fifo() {
            return Err(refusal());
        }
        let pipe = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        if !pipe.metadata()?.file_type().is_fifo() {
            return Err(refusal());
        }
        Ok(Self {
            until_back: false,
            boundary: WorkloadBoundary {
                readiness_ns: 0,
                active_end_ns: 0,
                requested_follow_up_ns,
                rejected: false,
                receipt: None,
            },
            pipe: Some(pipe),
            bytes: [0; RECEIPT_LIMIT + 1],
            used: 0,
        })
    }

    pub(crate) fn mark_ready(&mut self, now: u64) {
        self.boundary.readiness_ns = now;
        self.boundary.active_end_ns = now;
    }

    fn reject(&mut self) {
        self.pipe = None;
        self.boundary.rejected = true;
        self.boundary.receipt = None;
    }

    /// Take one bounded nonblocking read. Admit only after EOF so two
    /// receipts or trailing bytes cannot turn into one accepted claim.
    pub(crate) fn tick<C: ClockSource>(
        &mut self,
        session_id: &str,
        now: u64,
        hard_deadline: u64,
        clock: &mut C,
    ) {
        if now < self.boundary.active_end_ns || now == 0 {
            self.reject();
            return;
        }
        self.boundary.active_end_ns = now.min(hard_deadline).max(self.boundary.readiness_ns);
        if now >= hard_deadline {
            return;
        }
        let Some(pipe) = &mut self.pipe else { return };
        match pipe.read(&mut self.bytes[self.used..]) {
            Ok(0) => {
                self.pipe = None;
                if self.used == 0 {
                    return;
                }
                let received = clock.now();
                if received < now || received >= hard_deadline {
                    self.reject();
                    return;
                }
                self.boundary.active_end_ns = received;
                let (line, until_back) = without_until_back(&self.bytes[..self.used]);
                if let Some(receipt) =
                    parse_receipt(&line, session_id, self.boundary.readiness_ns, received)
                {
                    self.boundary.receipt = Some(receipt);
                    self.until_back = until_back;
                } else {
                    self.reject();
                }
            }
            Ok(n) => {
                self.used += n;
                if self.used > RECEIPT_LIMIT {
                    self.reject();
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => self.reject(),
        }
    }

    /// Whether the end of the workload can still come.
    pub(crate) fn waits(&self) -> bool {
        self.pipe.is_some()
    }

    /// Whether the recording may end now if all is back.
    pub(crate) fn may_end(&self, now: u64) -> bool {
        let ended = self.boundary.receipt.map(|r| r.completion_latest_ns);
        self.until_back && ended.is_some_and(|end| now.saturating_sub(end) >= LEAST_WAIT_NS)
    }

    pub(crate) fn deadline(&self, hard_deadline: u64) -> u64 {
        self.boundary
            .receipt
            .and_then(|r| {
                r.completion_latest_ns
                    .checked_add(self.boundary.requested_follow_up_ns)
            })
            .map_or(hard_deadline, |requested| requested.min(hard_deadline))
    }

    pub(crate) fn boundary(&self) -> WorkloadBoundary {
        let mut out = self.boundary;
        out.rejected |= self.pipe.is_some() && self.used != 0;
        out
    }
}

/// The receipt without the word that asks for an early end.
fn without_until_back(input: &[u8]) -> (Vec<u8>, bool) {
    let word = format!(" {UNTIL_BACK}\n");
    match input.strip_suffix(word.as_bytes()) {
        Some(rest) => ([rest, b"\n"].concat(), true),
        None => (input.to_vec(), false),
    }
}

fn parse_receipt(
    input: &[u8],
    session_id: &str,
    ready: u64,
    received: u64,
) -> Option<WorkloadReceipt> {
    let line = std::str::from_utf8(input.strip_suffix(b"\n")?).ok()?;
    let mut parts = line.split(' ');
    if parts.next()? != "complete" || parts.next()? != session_id {
        return None;
    }
    let earliest = decimal(parts.next()?)?;
    let latest = decimal(parts.next()?)?;
    let ended = match (parts.next(), parts.next()) {
        (None, _) => None,
        (Some("exit"), Some(n)) => Some(CommandEnd::Status(byte(n)?)),
        (Some("signal"), Some(n)) => Some(CommandEnd::Signal(byte(n).filter(|n| *n > 0)?)),
        _ => return None,
    };
    if parts.next().is_some() || !(ready <= earliest && earliest <= latest && latest <= received) {
        return None;
    }
    Some(WorkloadReceipt {
        completion_earliest_ns: earliest,
        completion_latest_ns: latest,
        received_ns: received,
        ended,
    })
}

fn byte(input: &str) -> Option<u8> {
    let n: u8 = input.parse().ok()?;
    (n.to_string() == input).then_some(n)
}

fn decimal(input: &str) -> Option<u64> {
    let first = *input.as_bytes().first()?;
    if !(b'1'..=b'9').contains(&first)
        || input.len() > 20
        || !input.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    input.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;

    struct Clock(u64);
    impl ClockSource for Clock {
        fn utc_seconds(&mut self) -> u64 {
            1_798_171_800
        }

        fn now(&mut self) -> u64 {
            self.0
        }
        fn sleep_ms(&mut self, _ms: i64) {}
    }

    #[test]
    fn exact_id_readiness_and_receive_bounds() {
        let id = "cap-7-8";
        let ended = |packet: &[u8]| parse_receipt(packet, id, 11, 33).map(|r| r.ended);
        assert_eq!(ended(b"complete cap-7-8 20 32\n"), Some(None));
        let status = Some(CommandEnd::Status(0));
        assert_eq!(ended(b"complete cap-7-8 20 32 exit 0\n"), Some(status));
        let signal = Some(CommandEnd::Signal(9));
        assert_eq!(ended(b"complete cap-7-8 20 32 signal 9\n"), Some(signal));
        for packet in [
            &b"complete cap-7-9 20 32\n"[..],
            b"complete cap-7-8 10 32\n",
            b"complete cap-7-8 20 34\n",
            b"complete cap-7-8 32 20\n",
            b"complete cap-7-8 20 32",
            b"complete cap-7-8 020 32\n",
            b"complete cap-7-8 20 32 \n",
            b"complete cap-7-8 20 32 exit\n",
            b"complete cap-7-8 20 32 exit 256\n",
            b"complete cap-7-8 20 32 exit 07\n",
            b"complete cap-7-8 20 32 signal 0\n",
            b"complete cap-7-8 20 32 exit 7 8\n",
            b"complete cap-7-8 20 18446744073709551616\n",
            b"complete cap-7-8 20 32\ncomplete cap-7-8 20 32\n",
        ] {
            assert!(parse_receipt(packet, id, 11, 33).is_none());
        }
    }

    #[test]
    fn a_receipt_can_ask_for_an_early_end() {
        let read = |line: &[u8]| {
            let (reader, mut writer) = std::io::pipe().unwrap();
            let path = format!("/proc/self/fd/{}", reader.as_raw_fd());
            let mut tracker = WorkloadTracker::open(&path, 1_000_000_000).unwrap();
            tracker.mark_ready(11);
            writer.write_all(line).unwrap();
            drop(writer);
            for now in [33, 34] {
                tracker.tick("cap-7-8", now, 1 << 40, &mut Clock(now));
            }
            let ended = tracker.boundary().receipt.is_some();
            (
                ended,
                [32, 200_000_031, 200_000_032].map(|now| tracker.may_end(now)),
            )
        };
        let early = read(b"complete cap-7-8 20 32 exit 0 until-back\n");
        assert_eq!(early, (true, [false, false, true]));
        assert_eq!(read(b"complete cap-7-8 20 32 until-back\n"), early);
        assert_eq!(read(b"complete cap-7-8 20 32 exit 0\n"), (true, [false; 3]));
        let twice = b"complete cap-7-8 20 32 exit 0 until-back until-back\n";
        assert_eq!(read(twice), (false, [false; 3]));
    }

    #[test]
    fn one_shot_pipe_does_not_count_close_as_follow_up() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let mut tracker =
            WorkloadTracker::open(&format!("/proc/self/fd/{}", reader.as_raw_fd()), 10).unwrap();
        tracker.mark_ready(11);
        tracker.tick("cap-7-8", 12, 39, &mut Clock(12)); // No bytes: never blocks.
        writer.write_all(b"complete cap-7-8 20 32\n").unwrap();
        tracker.tick("cap-7-8", 32, 39, &mut Clock(32));
        assert!(tracker.boundary().receipt.is_none()); // Not yet EOF.
        assert!(tracker.waits());
        drop(writer);
        tracker.tick("cap-7-8", 33, 39, &mut Clock(34));
        assert_eq!(tracker.boundary().receipt.unwrap().received_ns, 34);
        assert_eq!(tracker.deadline(39), 39); // 32+10 exceeds the recording cap.
        tracker.tick("cap-7-8", 100, 39, &mut Clock(100)); // Oversleep / terminal work isn't coverage.
        let boundary = tracker.boundary();
        assert_eq!(boundary.active_end_ns, 39);
        assert!(!boundary.follow_up_complete());
        assert_eq!(tracker.deadline(100), 42);
    }
}
