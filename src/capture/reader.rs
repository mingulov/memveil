// SPDX-License-Identifier: GPL-3.0-or-later
//! Streaming bounded capture reader: session.json plus events.ndjson.
//!
//! A capture directory holds session.json and events.ndjson. The reader
//! enforces byte limits while parsing: the session document is read whole
//! (16 MiB bound), while events stream in 64 KiB chunks, so resident memory
//! stays O(chunk + longest line) no matter how large the file is. Line
//! splitting and both byte bounds match the schema validator's line iterator
//! exactly: a line's content plus its newline terminator must fit
//! max_line_bytes, and total consumed bytes (including terminators) must fit
//! max_events_bytes.
//!
//! Lines parse lazily in order; every event must match the session ID, carry
//! a strictly increasing sequence number, and land inside the half-open
//! session window.
//!
//! Every capture is sealed, so a cut or corrupt line is always an error. A
//! capture that never finalized is read through its checkpoint, with
//! allow_partial.
//!
//! A bare carriage return before a newline is tolerated because it is JSON
//! whitespace; anything else strict fails.
//!
//! The seal binds literal bytes, counts, kinds and
//! contiguous sequences before integrity_verified becomes true at checked
//! EOF.

use crate::model::encode::canonical_commitment;
use crate::model::event::{Event, parse_event};
use crate::model::integrity::{
    INTEGRITY_KIND_COUNT, Integrity, integrity_kind, integrity_kind_index,
};
use crate::model::session::{Session, parse_session};
use crate::model::validate::{ValidationError, checked_add};
use crate::platform::capturefiles::{RecoveryFiles, file_stat};
use crate::platform::hash::{Sha256, sha256_hex};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// I/O failure reading the capture.
pub const READ_IO: u32 = 1;
/// A byte bound refused the capture.
pub const READ_TOO_BIG: u32 = 2;
/// Session or event bytes failed to parse.
pub const READ_PARSE: u32 = 3;
/// Parsed bytes contradict the capture contract.
pub const READ_INVALID: u32 = 4;

/// Default session-document bound (16 MiB).
pub const DEFAULT_MAX_SESSION_BYTES: usize = 16777216;
/// Default event-line bound (64 KiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 65536;
/// Default event-stream bound (1 GiB).
pub const DEFAULT_MAX_EVENTS_BYTES: usize = 1073741824;

/// One capture-read failure. Callers match on code, never text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    /// Machine-stable failure code (`READ_*`).
    pub code: u32,
    /// 1-based event line, or 0 for session/stream-level failures.
    pub line_no: usize,
    /// Human detail; matched only by [`read_remedy`] over the
    /// fixed open-failure causes below.
    pub message: String,
}

/// Remedy line for a capture-open failure cause, when one applies.
///
/// Matches the fixed open-failure causes exactly (plus the
/// member-ownership, member-symlink, and member-unreadable
/// spellings by suffix): those strings carry no caller bytes,
/// so the CLI prints both lines unscrubbed. Mid-stream and
/// parse failures may echo capture bytes and stay single-line.
pub fn read_remedy(cause: &str) -> Option<&'static str> {
    match cause {
        "capture directory does not exist" => {
            Some("check the path spelling and retry with an existing capture directory")
        }
        "capture path is not a directory" => {
            Some("pass a capture directory (a directory holding session.json and events.ndjson)")
        }
        "capture directory not owned by reader" => Some(
            "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
        ),
        "not a memveil capture: expected session.json/events.ndjson" => {
            Some("pass a capture directory (session.json and events.ndjson)")
        }
        "capture directory is inaccessible or a symlink" => {
            Some("check read access to every path component and that none is a symlink")
        }
        "cannot establish final session absence" => {
            Some("check read access to the capture path and retry")
        }
        "cannot establish absence of final session" => {
            Some("check read access to the capture path and retry")
        }
        _ => {
            if cause.ends_with(": not owned by reader") {
                Some(
                    "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
                )
            } else if cause.ends_with(": member is a symlink") {
                Some("replace the symlinked capture member with a regular file")
            } else if cause.ends_with(": unreadable (permission denied)") {
                Some("check read access to the capture member and retry")
            } else {
                None
            }
        }
    }
}

/// Byte limits for one read_capture call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderLimits {
    /// Session-document bound in bytes.
    pub max_session_bytes: usize,
    /// Event-line bound in bytes (content plus terminator).
    pub max_line_bytes: usize,
    /// Event-stream bound in bytes (including terminators).
    pub max_events_bytes: usize,
}

/// The default reader limits.
pub fn default_limits() -> ReaderLimits {
    ReaderLimits {
        max_session_bytes: DEFAULT_MAX_SESSION_BYTES,
        max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
    }
}

/// Stream chunk size (64 KiB).
const CHUNK_BYTES: usize = 65536;

/// Tracked-identity cap shared with the writer's identity budget.
///
/// The writer stops while the next record still fits, so its finalized
/// captures always pass this admission; only hand-built captures can trip
/// it.
const MAX_TRACKED_IDS: usize = 4194304;

/// One open capture: validated session plus lazy event stream.
pub struct CaptureReader {
    /// The validated session document.
    pub session: Session,
    /// True when the stream is incomplete by design (a checkpoint prefix).
    pub partial: bool,
    /// True when the stream is a checkpoint prefix, not a final capture.
    pub checkpoint_prefix: bool,
    /// Suffix bytes past the verified prefix.
    pub unverified_bytes: u64,
    /// True once an integrity-bearing stream binds at checked EOF.
    pub integrity_verified: bool,
    /// True once a present metadata commitment verifies.
    pub commitment_verified: bool,
    recovery: RecoveryFiles,
    integrity: Integrity,
    hash: Sha256,
    fd: i32,
    chunk: Vec<u8>,
    pos: usize,
    end: usize,
    pending: Vec<u8>,
    total: usize,
    lineno: usize,
    staged: bool,
    staged_final: bool,
    exhausted: bool,
    stream_eof: bool,
    limits: ReaderLimits,
    has_prev: bool,
    prev_seq: u64,
    devices: HashSet<String>,
    ops: HashSet<String>,
    maps: HashSet<String>,
    dead: HashSet<String>,
    excused: HashSet<String>,
    ref_copy_ids: Vec<String>,
    ref_copy_lines: Vec<usize>,
    seen_copy_refs: HashSet<String>,
    ref_sync_ids: Vec<String>,
    ref_sync_lines: Vec<usize>,
    seen_sync_refs: HashSet<String>,
    req_total: u64,
    req_dev: HashMap<String, u64>,
}

impl CaptureReader {
    /// An empty reader shell (streams start via read_capture).
    pub fn new() -> Self {
        Self {
            session: Session::default(),
            partial: false,
            checkpoint_prefix: false,
            unverified_bytes: 0,
            integrity_verified: false,
            commitment_verified: false,
            recovery: RecoveryFiles::new(),
            integrity: Integrity::default(),
            hash: Sha256::new(),
            fd: -1,
            chunk: vec![0; CHUNK_BYTES],
            pos: 0,
            end: 0,
            pending: Vec::new(),
            total: 0,
            lineno: 0,
            staged: false,
            staged_final: false,
            exhausted: false,
            stream_eof: false,
            limits: default_limits(),
            has_prev: false,
            prev_seq: 0,
            devices: HashSet::new(),
            ops: HashSet::new(),
            maps: HashSet::new(),
            dead: HashSet::new(),
            excused: HashSet::new(),
            ref_copy_ids: Vec::new(),
            ref_copy_lines: Vec::new(),
            seen_copy_refs: HashSet::new(),
            ref_sync_ids: Vec::new(),
            ref_sync_lines: Vec::new(),
            seen_sync_refs: HashSet::new(),
            req_total: 0,
            req_dev: HashMap::new(),
        }
    }

    /// True when another event awaits.
    ///
    /// A final record without its trailing newline is always an error.
    pub fn has_more(&mut self) -> Result<bool, ReadError> {
        self.ensure_staged()?;
        if !self.staged {
            return Ok(false);
        }
        if self.staged_final {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: self.lineno,
                message: "capture integrity: missing trailing newline".to_string(),
            });
        }
        Ok(true)
    }

    /// Parse, check, and return the next event in order.
    pub fn next_event(&mut self) -> Result<Event, ReadError> {
        self.ensure_staged()?;
        if !self.staged {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "no more events".to_string(),
            });
        }
        let lineno = self.lineno;
        let was_final = self.staged_final;
        self.staged = false;
        let ev = match parse_event(&self.pending) {
            Ok(ev) => ev,
            Err(e) => {
                return Err(ReadError {
                    code: READ_PARSE,
                    line_no: lineno,
                    message: format!("line {lineno}: {}", e.told()),
                });
            }
        };
        self.check(&ev, lineno)?;
        if was_final {
            return Err(ReadError {
                code: READ_PARSE,
                line_no: lineno,
                message: format!("line {lineno}: final record lacks trailing newline"),
            });
        }
        if ev.seq != self.integrity.line_count {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: "capture integrity: sequence mismatch".to_string(),
            });
        }
        if let Some(kind) = integrity_kind_index(&ev.kind) {
            self.integrity.kinds[kind] += 1;
        }
        self.integrity.line_count += 1;
        self.prev_seq = ev.seq;
        self.has_prev = true;
        self.pending.clear();
        Ok(ev)
    }

    /// True when a journal line binds its window and profile.
    ///
    /// Pure: the read path and the single-byte admitter share it.
    fn journal_line_admits(session: &Session, ev: &Event) -> bool {
        let checked = (|| -> Result<(), ValidationError> {
            let window = session
                .journal
                .window(session.window_start_ns, session.finalized)?;
            let result = ev.journal.to_result(ev.ts_ns, 0)?;
            window.validate_result(&result)?;
            if ev.source_profile_id != session.journal.profile_id {
                return Err(ValidationError::new("journal", "profile mismatch"));
            }
            Ok(())
        })();
        checked.is_ok()
    }

    /// Counted identities drawing from the identity budget.
    fn tracked_identity_count(&self) -> usize {
        self.ops.len()
            + self.maps.len()
            + self.excused.len()
            + self.ref_copy_ids.len()
            + self.ref_sync_ids.len()
    }

    /// Stage the next line unless the stream already ended.
    fn ensure_staged(&mut self) -> Result<(), ReadError> {
        if self.staged || self.exhausted {
            return Ok(());
        }
        if self.fill_line()? {
            self.staged = true;
            return Ok(());
        }
        self.exhausted = true;
        self.close_now();
        self.finish_checks()
    }

    /// Accumulate one line into pending.
    ///
    /// Returns true with lineno advanced when a line (terminated or a
    /// final unterminated tail) is staged; false at clean EOF when no
    /// bytes remain. Byte bounds match the schema validator's line
    /// iterator exactly.
    fn fill_line(&mut self) -> Result<bool, ReadError> {
        self.pending.clear();
        self.staged_final = false;
        loop {
            if self.pos >= self.end {
                if self.stream_eof {
                    if self.pending.is_empty() {
                        return Ok(false);
                    }
                    self.lineno += 1;
                    self.staged_final = true;
                    return Ok(true);
                }
                self.refill()?;
                continue;
            }

            // Inspect at most the first byte past either bound. The
            // terminator consumes budget too. If both bounds fail on
            // the same byte, the total cap still takes precedence.
            let stream_room = self.limits.max_events_bytes.saturating_sub(self.total);
            let line_room = self
                .limits
                .max_line_bytes
                .saturating_sub(self.pending.len());
            let available = &self.chunk[self.pos..self.end];
            let scan = &available[..available
                .len()
                .min(stream_room.min(line_room).saturating_add(1))];
            let start = scan.as_ptr();
            // SAFETY: scan is a live readable slice of exactly scan.len()
            // bytes; memchr does not modify it and returns null or a
            // pointer within that slice.
            let lf = unsafe { libc::memchr(start.cast(), i32::from(b'\n'), scan.len()) };
            let terminated = !lf.is_null();
            let content = if terminated {
                lf.addr() - start.addr()
            } else {
                scan.len()
            };
            let consumed = content + usize::from(terminated);
            self.pos += consumed;
            self.total += consumed;
            // Do not save an over-budget stream byte. In the line-cap
            // error case the old reader retained the offending content
            // byte; keep that same framing state.
            self.pending
                .extend_from_slice(&scan[..content.min(stream_room)]);
            if consumed > stream_room {
                return Err(ReadError {
                    code: READ_TOO_BIG,
                    line_no: 0,
                    message: "events.ndjson too large".to_string(),
                });
            }
            if consumed > line_room {
                return Err(ReadError {
                    code: READ_TOO_BIG,
                    line_no: self.lineno + 1,
                    message: "line too large".to_string(),
                });
            }
            if terminated {
                self.lineno += 1;
                return Ok(true);
            }
        }
    }

    /// Read the next chunk; set stream_eof at clean EOF.
    fn refill(&mut self) -> Result<(), ReadError> {
        let mut want = CHUNK_BYTES;
        if self.checkpoint_prefix {
            let left = self
                .session
                .integrity
                .events_bytes
                .saturating_sub(self.total as u64);
            want = want.min(left as usize);
            if want == 0 {
                self.stream_eof = true;
                self.pos = 0;
                self.end = 0;
                return Ok(());
            }
        }
        let got: i64;
        if self.checkpoint_prefix {
            // SAFETY: live recovery fd with the in-range chunk; pread at
            // the absolute offset never moves the cursor.
            got = unsafe {
                libc::pread(
                    self.recovery.events_fd(),
                    self.chunk.as_mut_ptr().cast::<libc::c_void>(),
                    want,
                    self.total as libc::off_t,
                )
            } as i64;
            if got < 0 {
                return Err(ReadError {
                    code: READ_IO,
                    line_no: 0,
                    message: "cannot read checkpoint events prefix".to_string(),
                });
            }
        } else {
            // SAFETY: live pinned fd with the in-range chunk.
            let n = unsafe {
                libc::read(
                    self.fd,
                    self.chunk.as_mut_ptr().cast::<libc::c_void>(),
                    want,
                )
            };
            if n < 0 {
                // EINTR retries, like the writer loops; anything else is I/O.
                let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if no == libc::EINTR {
                    return self.refill();
                }
                return Err(ReadError {
                    code: READ_IO,
                    line_no: 0,
                    message: "cannot read events.ndjson".to_string(),
                });
            }
            got = n as i64;
        }
        if got == 0 {
            self.stream_eof = true;
            self.pos = 0;
            self.end = 0;
            return Ok(());
        }
        self.pos = 0;
        self.end = got as usize;
        self.hash.update(&self.chunk[..got as usize]);
        Ok(())
    }

    /// Close the stream exactly once; safe to repeat.
    fn close_now(&mut self) {
        if self.fd >= 0 {
            // SAFETY: owned-or-negative fd; best effort.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }

    fn check(&mut self, ev: &Event, lineno: usize) -> Result<(), ReadError> {
        if ev.session_id != self.session.session_id {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: session id"),
            });
        }
        if self.has_prev && ev.seq <= self.prev_seq {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: seq order"),
            });
        }
        // Snapshots are admissible from the vouched baseline cut (read
        // before the ring existed); every other record must lie inside
        // the readiness-anchored window.
        let mut floor = self.session.window_start_ns;
        if ev.kind == "counter_snapshot" && self.session.has_baseline_start_ns {
            floor = self.session.baseline_start_ns;
        }
        if ev.ts_ns < floor {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: ts before"),
            });
        }
        if ev.ts_ns >= self.session.window_end_ns {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: ts after"),
            });
        }
        // A session has one version for its ordinary lines: the
        // journal version, else the exposure version, else the
        // ordinary one. Fact lines have the exposure version.
        let exposed = self.session.has_exposure;
        let journal = self.session.has_journal && !(exposed && ev.has_fact);
        if ev.journal_version != journal || (exposed && !journal && !ev.exposure_version) {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: event/session schema mode mismatch"),
            });
        }
        // Exposure-version lines need the exposure envelope.
        if ev.exposure_version && !self.session.has_exposure {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: exposure line without exposure session"),
            });
        }
        if ev.has_journal && !Self::journal_line_admits(&self.session, ev) {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: journal profile/window mismatch"),
            });
        }
        self.check_identities(ev, lineno)?;
        if self.tracked_identity_count() > MAX_TRACKED_IDS {
            return Err(ReadError {
                code: READ_TOO_BIG,
                line_no: lineno,
                message: "too many tracked identities".to_string(),
            });
        }
        Ok(())
    }

    /// Enforce cross-record identity rules for one event.
    ///
    /// Device membership, per-(kind, operation) uniqueness, mapping
    /// creation/release pairing, and deferred copy/sync references agree
    /// with the schema validator: unmap needs a prior live creation unless
    /// the mapping-release class (or the aggregate without relations) is
    /// partial or unavailable, in which case the id is remembered; a repeat
    /// release refuses as released twice and a later creation as duplicate.
    /// Copy/sync references resolve when the stream ends so forward
    /// references stay valid.
    fn check_identities(&mut self, ev: &Event, lineno: usize) -> Result<(), ReadError> {
        let tag = format!("line {lineno}: ");
        if ev.kind == "bounce_attempt" {
            if !self.devices.contains(&ev.bounce.device_id) {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: format!("{tag}unknown device"),
                });
            }
            self.note_op(&ev.kind, &ev.bounce.operation_id, &tag, lineno)?;
            match checked_add(self.req_total, ev.bounce.requested_bytes) {
                Ok(sum) => self.req_total = sum,
                Err(_) => {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}requested bytes overflow"),
                    });
                }
            }
            // The per-device arm mirrors the validator's second sum. The
            // total is checked first and always dominates it, so this arm
            // is unreachable; it stands as a parity guard.
            let prior = self.req_dev.get(&ev.bounce.device_id).copied().unwrap_or(0);
            match checked_add(prior, ev.bounce.requested_bytes) {
                Ok(sum) => {
                    self.req_dev.insert(ev.bounce.device_id.clone(), sum);
                }
                Err(_) => {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}per-device bytes overflow"),
                    });
                }
            }
        } else if ev.kind == "map_result" {
            self.note_op(&ev.kind, &ev.map_result.operation_id, &tag, lineno)?;
            if ev.map_result.success && ev.map_result.has_mapping_id {
                let mid = &ev.map_result.mapping_id;
                if self.maps.contains(mid) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}duplicate mapping"),
                    });
                }
                // An excused release admits no later creation of its id.
                if self.excused.contains(mid) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}duplicate mapping"),
                    });
                }
                self.maps.insert(mid.clone());
            }
        } else if ev.kind == "unmap" {
            if ev.unmap.has_mapping_id {
                let target = &ev.unmap.mapping_id;
                if self.dead.contains(target) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}mapping released twice"),
                    });
                }
                if self.excused.contains(target) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}mapping released twice"),
                    });
                }
                if !self.maps.contains(target) {
                    // Session precedes events; excuse only declared loss.
                    if self.class_expected(&self.session.q_corr_mapping.status) {
                        self.excused.insert(target.clone());
                        return Ok(());
                    }
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}unknown mapping"),
                    });
                }
                self.dead.insert(target.clone());
            }
        } else if ev.kind == "copy" {
            // Copies repeat freely under one operation (nested, per-sync,
            // and completion copies share it); only attempts and map
            // results claim an operation once. Repeats record once: the
            // deferred list keeps the first line per id, and distinct ids
            // draw from the same identity budget as operations and
            // mappings.
            if ev.copy.has_mapping_id {
                self.note_copy_ref(&ev.copy.mapping_id, lineno);
            }
        } else if ev.kind == "sync_request" {
            // Syncs repeat freely under one operation for the same reason
            // as copies.
            if ev.sync.has_mapping_id {
                self.note_sync_ref(&ev.sync.mapping_id, lineno);
            }
        } else if ev.kind == "counter_snapshot"
            && ev.snapshot.has_scope_device
            && !self.devices.contains(&ev.snapshot.scope_device_id)
        {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("{tag}unknown device"),
            });
        }
        Ok(())
    }

    /// Record one (kind, operation) pair; reject repeats.
    ///
    /// The key embeds the operation byte length between separators, so
    /// splitting at the first two separators recovers the kind and
    /// operation uniquely no matter what the id contains.
    fn note_op(&mut self, kind: &str, op: &str, tag: &str, lineno: usize) -> Result<(), ReadError> {
        let key = format!("{kind}#{}#{op}", op.len());
        if self.ops.contains(&key) {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("{tag}duplicate operation"),
            });
        }
        self.ops.insert(key);
        Ok(())
    }

    /// Defer one copy mapping reference, first line kept.
    ///
    /// Repeats of an already-recorded id add nothing: forward references
    /// still resolve at end of stream, and an unknown id still reports
    /// its first line. Distinct ids join the identity budget enforced
    /// after each event. Copy and sync references defer separately so
    /// each kind resolves against its own relation class.
    fn note_copy_ref(&mut self, mid: &str, lineno: usize) {
        if self.seen_copy_refs.contains(mid) {
            return;
        }
        self.seen_copy_refs.insert(mid.to_string());
        self.ref_copy_ids.push(mid.to_string());
        self.ref_copy_lines.push(lineno);
    }

    /// Defer one sync mapping reference, first line kept.
    fn note_sync_ref(&mut self, mid: &str, lineno: usize) {
        if self.seen_sync_refs.contains(mid) {
            return;
        }
        self.seen_sync_refs.insert(mid.to_string());
        self.ref_sync_ids.push(mid.to_string());
        self.ref_sync_lines.push(lineno);
    }

    /// True when one class excuses a dangling reference.
    fn class_expected(&self, cls_status: &str) -> bool {
        if !self.session.has_corr_relations {
            let corr = &self.session.q_correlation.status;
            return corr == "partial" || corr == "unavailable";
        }
        cls_status == "partial" || cls_status == "unavailable"
    }

    /// Resolve deferred copy/sync mapping references at end.
    ///
    /// References the session's correlation evidence declares unpairable
    /// (partial or unavailable) are expected: v2 syncs keep record-local
    /// ids that never match gen-N keys and copies keep operation id only.
    /// The analyzer counts them as unpaired lifecycle events. Without
    /// relations the aggregate excuses either kind; with relations each
    /// kind needs its own class, so copy uncertainty never excuses a
    /// dangling sync reference. A dangling reference while the session
    /// claims complete correlation contradicts the capture and refuses.
    fn finish_checks(&mut self) -> Result<(), ReadError> {
        let expected = self.session.integrity.clone();
        if self.total as u64 != expected.events_bytes {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "capture integrity: events_bytes mismatch".to_string(),
            });
        }
        if self.integrity.line_count != expected.line_count {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "capture integrity: line_count mismatch".to_string(),
            });
        }
        for i in 0..INTEGRITY_KIND_COUNT {
            if self.integrity.kinds[i] != expected.kinds[i] {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: format!(
                        "capture integrity: kind count mismatch: {}",
                        integrity_kind(i)
                    ),
                });
            }
        }
        if self.hash.copy_finish() != expected.events_sha256 {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "capture integrity: events_sha256 mismatch".to_string(),
            });
        }
        if self.session.has_commitment {
            // The writer and the verifier share the canonical
            // bytes: any committed-metadata change with fixed
            // event bytes fails here, for ordinary and mixed
            // captures alike. Only journal-only sessions have none.
            let canonical = match canonical_commitment(&self.session) {
                Ok(canonical) => canonical,
                Err(e) => {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: 0,
                        message: format!("capture commitment: {e}"),
                    });
                }
            };
            if sha256_hex(canonical.as_bytes()) != self.session.commitment.sealed_sha256 {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "capture integrity: commitment mismatch".to_string(),
                });
            }
            self.commitment_verified = true;
        }
        let copy_ok = self.class_expected(&self.session.q_corr_copy.status.clone());
        for i in 0..self.ref_copy_ids.len() {
            if !self.maps.contains(&self.ref_copy_ids[i]) {
                if copy_ok {
                    continue;
                }
                let lineno = self.ref_copy_lines[i];
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: format!("line {lineno}: unknown mapping"),
                });
            }
        }
        let sync_ok = self.class_expected(&self.session.q_corr_sync.status.clone());
        for i in 0..self.ref_sync_ids.len() {
            if !self.maps.contains(&self.ref_sync_ids[i]) {
                if sync_ok {
                    continue;
                }
                let lineno = self.ref_sync_lines[i];
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: format!("line {lineno}: unknown mapping"),
                });
            }
        }
        if self.checkpoint_prefix
            && let Err(e) = self.recovery.verify()
        {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: e.to_string(),
            });
        }
        self.integrity_verified = true;
        Ok(())
    }

    /// White-box: known mapping count.
    #[cfg(test)]
    fn maps_len(&self) -> usize {
        self.maps.len()
    }

    /// White-box: deferred copy reference count.
    #[cfg(test)]
    fn ref_copy_len(&self) -> usize {
        self.ref_copy_ids.len()
    }

    /// White-box: one deferred copy reference plus its first line.
    #[cfg(test)]
    fn ref_copy_at(&self, index: usize) -> (String, usize) {
        (self.ref_copy_ids[index].clone(), self.ref_copy_lines[index])
    }

    /// White-box: deferred sync reference count.
    #[cfg(test)]
    fn ref_sync_len(&self) -> usize {
        self.ref_sync_ids.len()
    }

    /// White-box: one deferred sync reference plus its first line.
    #[cfg(test)]
    fn ref_sync_at(&self, index: usize) -> (String, usize) {
        (self.ref_sync_ids[index].clone(), self.ref_sync_lines[index])
    }
}

impl Drop for CaptureReader {
    fn drop(&mut self) {
        self.close_now();
    }
}

impl std::fmt::Debug for CaptureReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureReader")
            .field("session_id", &self.session.session_id)
            .field("partial", &self.partial)
            .field("checkpoint_prefix", &self.checkpoint_prefix)
            .field("unverified_bytes", &self.unverified_bytes)
            .field("integrity_verified", &self.integrity_verified)
            .field("commitment_verified", &self.commitment_verified)
            .finish_non_exhaustive()
    }
}

impl Default for CaptureReader {
    fn default() -> Self {
        Self::new()
    }
}

/// NUL-terminate raw path bytes, refusing interior NULs.
fn to_cstr_bytes(raw: &[u8]) -> Result<Vec<u8>, ReadError> {
    if raw.contains(&0) {
        return Err(ReadError {
            code: READ_IO,
            line_no: 0,
            message: "NUL byte in path".to_string(),
        });
    }
    let mut out = Vec::with_capacity(raw.len() + 1);
    out.extend_from_slice(raw);
    out.push(0);
    Ok(out)
}

/// Join a capture directory and member name at the byte level.
fn join_member(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    out.push(b'/');
    out.extend_from_slice(name);
    out
}

/// Pin a nonblocking descriptor before admitting a regular input stream.
fn open_regular_stream_bytes(raw: &[u8], what: &str) -> Result<i32, ReadError> {
    let cpath = to_cstr_bytes(raw)?;
    // SAFETY: NUL-terminated path on AT_FDCWD.
    let fd = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            cpath.as_ptr().cast::<libc::c_char>(),
            libc::O_NONBLOCK | libc::O_CLOEXEC,
            0 as libc::c_uint,
        )
    };
    if fd < 0 {
        // Read errno before anything can clobber it: a denied
        // member exists but refuses reads, so it must never
        // collapse into the missing-member cause downstream.
        let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if no == libc::EACCES {
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: format!("{what}: unreadable (permission denied)"),
            });
        }
        return Err(ReadError {
            code: READ_IO,
            line_no: 0,
            message: format!("{what}: cannot open"),
        });
    }
    match file_stat(fd) {
        Ok(ids) if ids[3] & 0o170000 == 0o100000 => Ok(fd),
        _ => {
            // SAFETY: owned test fd.
            unsafe {
                libc::close(fd);
            }
            Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: format!("{what}: input is not a regular file"),
            })
        }
    }
}

/// Open a finalized regular capture member for an offline consumer that
/// needs the literal bytes rather than the typed event iterator. Reuse
/// the reader's descriptor checks rather than reopening the path.
pub(crate) fn open_regular_input(
    path: &std::path::Path,
    what: &str,
) -> Result<std::fs::File, ReadError> {
    use std::os::fd::FromRawFd;
    let fd = open_regular_stream_bytes(path.as_os_str().as_bytes(), what)?;
    // SAFETY: the successful call transfers its single owned descriptor.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Read a small file without ever over-allocating past limit.
///
/// Chunks stream through a fixed 64 KiB buffer; the running total is
/// checked before each chunk lands, so a huge file is rejected after one
/// chunk over the bound instead of being read fully.
pub(crate) fn read_bounded_bytes(
    raw: &[u8],
    what: &str,
    limit: usize,
) -> Result<Vec<u8>, ReadError> {
    let fd = open_regular_stream_bytes(raw, what)?;
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut out = Vec::new();
    loop {
        // SAFETY: live pinned fd with the in-range chunk.
        let got = unsafe { libc::read(fd, chunk.as_mut_ptr().cast::<libc::c_void>(), CHUNK_BYTES) };
        if got < 0 {
            let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if no == libc::EINTR {
                continue;
            }
            // SAFETY: as above.
            unsafe {
                libc::close(fd);
            }
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: format!("{what}: cannot read"),
            });
        }
        if got == 0 {
            // SAFETY: as above.
            unsafe {
                libc::close(fd);
            }
            return Ok(out);
        }
        let n = got as usize;
        if out.len() + n > limit {
            // SAFETY: as above.
            unsafe {
                libc::close(fd);
            }
            return Err(ReadError {
                code: READ_TOO_BIG,
                line_no: 0,
                message: format!("{what} too large"),
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Open the capture in dir: validate session, stream events.
pub fn read_capture(
    dir: &str,
    allow_partial: bool,
    limits: ReaderLimits,
) -> Result<CaptureReader, ReadError> {
    read_capture_os(OsStr::new(dir), allow_partial, limits)
}

/// Open the capture in dir over raw bytes: validate session, stream events.
///
/// The byte-level open: probe, recovery, and finalized order match
/// [`read_capture`] exactly, and non-UTF-8 directories open like any
/// other bytes.
pub fn read_capture_os(
    dir: &OsStr,
    allow_partial: bool,
    limits: ReaderLimits,
) -> Result<CaptureReader, ReadError> {
    read_capture_os_inner(dir, allow_partial, limits, None)
}

/// Open an unrecovered capture and return the SHA-256 of exactly the
/// bounded session bytes parsed by the returned reader. This does not
/// verify event integrity or metadata by itself: callers must consume
/// the stream through successful checked EOF and inspect those outcomes.
/// The default reader does not compute this additional digest.
pub fn read_capture_with_digest_os(
    dir: &OsStr,
    limits: ReaderLimits,
) -> Result<(CaptureReader, String), ReadError> {
    let mut digest = String::new();
    let reader = read_capture_os_inner(dir, false, limits, Some(&mut digest))?;
    Ok((reader, digest))
}

fn read_capture_os_inner(
    dir: &OsStr,
    allow_partial: bool,
    limits: ReaderLimits,
    session_digest: Option<&mut String>,
) -> Result<CaptureReader, ReadError> {
    let raw = dir.as_bytes();
    let final_path = to_cstr_bytes(&join_member(raw, b"session.json"))?;
    // SAFETY: NUL-terminated path on AT_FDCWD.
    let probe = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            final_path.as_ptr().cast::<libc::c_char>(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0 as libc::c_uint,
        )
    };
    let mut recover = false;
    if probe >= 0 {
        // SAFETY: owned probe fd.
        unsafe {
            libc::close(probe);
        }
    } else {
        let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if no == libc::ENOTDIR {
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: "capture path is not a directory".to_string(),
            });
        }
        if no != libc::ENOENT {
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: "cannot establish final session absence".to_string(),
            });
        }
        recover = true;
    }
    let mut files = RecoveryFiles::new();
    let session_bytes: Vec<u8>;
    if recover {
        if let Err(e) = files.open_os(dir) {
            let message = e.to_string();
            // A directory without capture members is not a
            // capture at all, whatever else it holds.
            let message = match message.as_str() {
                "checkpoint.json: cannot open regular capture file"
                | "events.ndjson: cannot open regular capture file" => {
                    "not a memveil capture: expected session.json/events.ndjson".to_string()
                }
                _ => message,
            };
            // A denied member is an I/O failure on both paths,
            // like its finalized twin: same text, same code.
            let code = if message.ends_with(": unreadable (permission denied)") {
                READ_IO
            } else {
                READ_INVALID
            };
            return Err(ReadError {
                code,
                line_no: 0,
                message,
            });
        }
        match files.read_checkpoint(limits.max_session_bytes) {
            Ok(bytes) => session_bytes = bytes,
            Err(e) => {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: e.to_string(),
                });
            }
        }
    } else {
        session_bytes = read_bounded_bytes(
            &join_member(raw, b"session.json"),
            "session.json",
            limits.max_session_bytes,
        )?;
    }
    let session = match parse_session(&session_bytes) {
        Ok(session) => session,
        Err(e) => {
            let name = if recover {
                "checkpoint.json"
            } else {
                "session.json"
            };
            return Err(ReadError {
                code: READ_PARSE,
                line_no: 0,
                message: format!("{name}: {}", e.told()),
            });
        }
    };
    if recover {
        if session.finalized
            || !session.has_checkpoint_generation
            || session.end_reason != "checkpoint"
        {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "invalid checkpoint session".to_string(),
            });
        }
        if session.integrity.events_bytes > files.events_len() {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "checkpoint prefix exceeds events file".to_string(),
            });
        }
    } else if !session.finalized {
        return Err(ReadError {
            code: READ_INVALID,
            line_no: 0,
            message: "unfinalized session requires checkpoint recovery".to_string(),
        });
    }
    let mut out = CaptureReader::new();
    out.session = session;
    if let Some(digest) = session_digest
        && !recover
    {
        *digest = sha256_hex(&session_bytes);
    }
    if recover {
        out.checkpoint_prefix = true;
        out.partial = true;
        out.unverified_bytes = files.events_len() - out.session.integrity.events_bytes;
        out.recovery = files;
    }
    out.limits = limits;
    for device in &out.session.devices {
        out.devices.insert(device.device_id.clone());
    }
    if !recover {
        // A finalized session without its event file is the
        // finalized twin of the checkpoint path's missing member:
        // map the missing open to the same actionable cause (with
        // its remedy) instead of the bare open failure. A denied
        // member keeps its own cause: it exists, so the
        // missing-capture wording would lie.
        match open_regular_stream_bytes(&join_member(raw, b"events.ndjson"), "events.ndjson") {
            Ok(fd) => out.fd = fd,
            Err(e) if e.message.as_str() == "events.ndjson: cannot open" => {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "not a memveil capture: expected session.json/events.ndjson"
                        .to_string(),
                });
            }
            Err(e) => return Err(e),
        }
    }
    if recover && !allow_partial {
        while out.has_more()? {
            out.next_event()?;
        }
        return Err(ReadError {
            code: READ_INVALID,
            line_no: 0,
            message: format!(
                "no final session; verified checkpoint prefix {} bytes; use --allow-partial to recover",
                out.session.integrity.events_bytes
            ),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        CaptureReader, READ_INVALID, READ_IO, READ_PARSE, READ_TOO_BIG, ReaderLimits,
        default_limits, read_capture, read_remedy,
    };
    use crate::model::encode::{canonical_commitment, encode_session, session_schema_version};
    use crate::model::event::{Event, parse_event};
    use crate::model::session::parse_session;
    use crate::platform::hash::sha256_hex;
    use crate::platform::test_support::{TestDir, repo_root};

    fn fixture(name: &str) -> String {
        repo_root()
            .join("tests/fixtures/reader")
            .join(name)
            .to_str()
            .expect("utf8")
            .to_string()
    }

    fn attempts() -> String {
        repo_root()
            .join("tests/fixtures/attempts")
            .to_str()
            .expect("utf8")
            .to_string()
    }

    fn fixture_bytes(name: &str) -> Vec<u8> {
        std::fs::read(repo_root().join("tests/fixtures").join(name)).expect("fixture read")
    }

    fn fixture_text(name: &str) -> String {
        String::from_utf8(fixture_bytes(name)).expect("fixture utf8")
    }

    fn first_line(name: &str) -> String {
        fixture_text(name)
            .split('\n')
            .next()
            .unwrap_or("")
            .to_string()
    }

    fn replace_first(hay: &[u8], needle: &[u8], rep: &[u8]) -> Vec<u8> {
        let mut out = hay.to_vec();
        if let Some(at) = hay.windows(needle.len()).position(|w| w == needle) {
            out.splice(at..at + needle.len(), rep.iter().copied());
        }
        out
    }

    fn drain(r: &mut CaptureReader) -> Result<Vec<Event>, super::ReadError> {
        let mut out = Vec::new();
        while r.has_more()? {
            out.push(r.next_event()?);
        }
        Ok(out)
    }

    fn expect_error(dir: &str, allow: bool, limits: ReaderLimits, code: u32, line: usize) {
        let mut got_code = 0;
        let mut got_line = usize::MAX;
        match read_capture(dir, allow, limits) {
            Ok(mut r) => match drain(&mut r) {
                Ok(_) => {}
                Err(e) => {
                    got_code = e.code;
                    got_line = e.line_no;
                }
            },
            Err(e) => {
                got_code = e.code;
                got_line = e.line_no;
            }
        }
        assert_eq!(
            (got_code, got_line),
            (code, line),
            "dir={dir} allow={allow}"
        );
    }

    fn expect_message(
        dir: &str,
        allow: bool,
        limits: ReaderLimits,
        code: u32,
        line: usize,
        message: &str,
    ) {
        let mut got = (0, usize::MAX, String::new());
        match read_capture(dir, allow, limits) {
            Ok(mut r) => match drain(&mut r) {
                Ok(_) => {}
                Err(e) => got = (e.code, e.line_no, e.message),
            },
            Err(e) => got = (e.code, e.line_no, e.message),
        }
        assert_eq!(got, (code, line, message.to_string()), "dir={dir}");
    }

    #[test]
    fn read_attempts_capture() {
        let mut r = read_capture(&attempts(), false, default_limits()).expect("open");
        assert_eq!(r.session.session_id, "attempts-3-session");
        assert!(!r.partial);
        let events = drain(&mut r).expect("drain");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].seq, 0);
        assert_eq!(events[1].seq, 1);
        assert_eq!(events[2].seq, 2);
        assert_eq!(events[0].bounce.requested_bytes, 4096);
        assert_eq!(events[2].bounce.requested_bytes, 1024);
        assert!(!r.has_more().expect("eof"));
    }

    #[test]
    fn reader_cross_record() {
        let limits = default_limits();
        expect_error(&fixture("fact-no-envelope"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("foreign"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("badseq"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("ts-end"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("ts-start"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("badkind"), false, limits, READ_PARSE, 1);
    }

    #[test]
    fn reader_baseline_floor() {
        let old =
            parse_session(&fixture_bytes("reader/counters-single/session.json")).expect("parse");
        assert!(!old.has_baseline_start_ns);
        let mut r =
            read_capture(&fixture("snap-baseline-ok"), false, default_limits()).expect("open");
        assert!(r.session.has_baseline_start_ns);
        assert_eq!(r.session.baseline_start_ns, 50);
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
        let limits = default_limits();
        expect_error(
            &fixture("snap-baseline-low"),
            false,
            limits,
            READ_INVALID,
            1,
        );
        expect_error(&fixture("obs-baseline-gap"), false, limits, READ_INVALID, 1);
        expect_error(
            &fixture("baseline-after-window"),
            false,
            limits,
            READ_PARSE,
            0,
        );
    }

    #[test]
    fn reader_limits_exact() {
        let dir = attempts();
        let session_size = fixture_bytes("attempts/session.json").len();
        let events_size = fixture_bytes("attempts/events.ndjson").len();
        let first_record = fixture_text("attempts/events.ndjson")
            .split('\n')
            .next()
            .unwrap()
            .len()
            + 1;
        let mut ok = read_capture(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size,
                max_line_bytes: first_record,
                max_events_bytes: events_size,
            },
        )
        .expect("exact bounds admit");
        assert_eq!(drain(&mut ok).expect("drain").len(), 3);
        expect_error(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size - 1,
                max_line_bytes: first_record,
                max_events_bytes: events_size,
            },
            READ_TOO_BIG,
            0,
        );
        expect_error(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size,
                max_line_bytes: first_record - 1,
                max_events_bytes: events_size,
            },
            READ_TOO_BIG,
            1,
        );
        expect_error(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size,
                max_line_bytes: first_record,
                max_events_bytes: events_size - 1,
            },
            READ_TOO_BIG,
            0,
        );
    }

    #[test]
    fn reader_size_fixtures() {
        let limits = default_limits();
        expect_error(&fixture("size-ok"), false, limits, READ_PARSE, 1);
        expect_error(&fixture("size-over"), false, limits, READ_TOO_BIG, 1);
    }

    #[test]
    fn reader_scanner_errors_carry_byte_offsets() {
        // Pinned against the Mojo reader: structural failures render
        // the scanner byte offset, not just the line number.
        let dir = fixture("interior-corrupt");
        let mut r = read_capture(&dir, false, default_limits()).expect("open");
        let err = drain(&mut r).unwrap_err();
        assert_eq!(
            err.message,
            "line 2: ScanError(offset=1, message=expected byte 34)"
        );
        let dir = fixture("adv-bad-utf8");
        let mut r = read_capture(&dir, false, default_limits()).expect("open");
        let err = drain(&mut r).unwrap_err();
        assert_eq!(
            err.message,
            "line 1: ScanError(offset=309, message=invalid utf-8 in string)"
        );
    }

    #[test]
    fn reader_f2_identities() {
        let limits = default_limits();
        expect_error(
            &fixture("f2-unknown-device"),
            false,
            limits,
            READ_INVALID,
            1,
        );
        expect_error(
            &fixture("f2-unknown-snapshot-device"),
            false,
            limits,
            READ_INVALID,
            2,
        );
        expect_error(&fixture("f2-duplicate-op"), false, limits, READ_INVALID, 2);
        expect_error(
            &fixture("f2-duplicate-mapping"),
            false,
            limits,
            READ_INVALID,
            7,
        );
        expect_error(&fixture("f2-early-unmap"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("f2-unknown-copy"), false, limits, READ_INVALID, 3);
        expect_error(&fixture("f2-unknown-sync"), false, limits, READ_INVALID, 9);
        expect_error(&fixture("f2-unknown-sync"), true, limits, READ_INVALID, 9);
        expect_error(&fixture("f2-double-unmap"), false, limits, READ_INVALID, 4);
        expect_error(
            &fixture("f2-contradictory-provenance"),
            false,
            limits,
            READ_PARSE,
            0,
        );
    }

    #[test]
    fn reader_f3_overflow() {
        let limits = default_limits();
        expect_error(&fixture("f3-sum-overflow"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("f3-span-sync"), false, limits, READ_PARSE, 2);
        expect_error(&fixture("f3-span-transition"), false, limits, READ_PARSE, 2);
        expect_error(&fixture("f3-baseline"), false, limits, READ_PARSE, 0);
        expect_error(&fixture("overflow"), false, limits, READ_INVALID, 2);
    }

    #[test]
    fn reader_f2_lifecycle_ok() {
        let mut r =
            read_capture(&fixture("f2-lifecycle-ok"), false, default_limits()).expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        let mut f =
            read_capture(&fixture("f2-forward-ref-ok"), false, default_limits()).expect("open");
        assert_eq!(drain(&mut f).expect("drain").len(), 4);
        assert!(!f.partial);
        let mut g = read_capture(&fixture("f2-repeat-copy-sync-ok"), false, default_limits())
            .expect("open");
        assert_eq!(drain(&mut g).expect("drain").len(), 8);
        assert!(!g.partial);
    }

    #[test]
    fn multiple_unassigned_map_results() {
        let mut r =
            read_capture(&fixture("f2-unassigned-maps-ok"), false, default_limits()).expect("open");
        let evs = drain(&mut r).expect("drain");
        assert_eq!(evs.len(), 2);
        assert!(!evs[0].map_result.has_mapping_id);
        assert!(!evs[1].map_result.has_mapping_id);
        assert_eq!(r.maps_len(), 0);
        assert!(!r.partial);
        let mut m = read_capture(
            &fixture("f2-known-unassigned-mix-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut m).expect("drain").len(), 3);
        assert_eq!(m.maps_len(), 2);
        assert!(!m.partial);
        expect_error(
            &fixture("f2-duplicate-mapping"),
            false,
            default_limits(),
            READ_INVALID,
            7,
        );
    }

    #[test]
    fn reader_expected_dangling_ok() {
        let mut r =
            read_capture(&fixture("f2-dangling-expected"), false, default_limits()).expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
    }

    #[test]
    fn reader_denied_dangling_refused() {
        expect_error(
            &fixture("f2-dangling-denied"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_split_copy_dangling() {
        let mut r = read_capture(
            &fixture("f2-dangling-split-copy-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        expect_error(
            &fixture("f2-dangling-split-copy-deny"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_split_sync_dangling() {
        let mut r = read_capture(
            &fixture("f2-dangling-split-sync-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        expect_error(
            &fixture("f2-dangling-split-sync-deny"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_unavailable_dangling_ok() {
        let mut r = CaptureReader::new();
        r.session.integrity.events_sha256 = sha256_hex(b"");
        r.session.q_correlation.status = "unavailable".to_string();
        r.note_copy_ref("lc-9", 8);
        r.note_sync_ref("lc-10", 9);
        r.finish_checks().expect("excused");
    }

    #[test]
    fn reader_unmap_aggregate() {
        let mut r = read_capture(
            &fixture("f2-dangling-unmap-expected"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        let mut u = read_capture(
            &fixture("f2-dangling-unmap-unavailable"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut u).expect("drain").len(), 8);
        assert!(!u.partial);
        expect_error(
            &fixture("f2-dangling-unmap-denied"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_split_mapping_unmap() {
        let mut r = read_capture(
            &fixture("f2-dangling-split-mapping-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        expect_error(
            &fixture("f2-dangling-split-mapping-deny"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
        let mut u = read_capture(
            &fixture("f2-dangling-split-mapping-unavailable"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut u).expect("drain").len(), 8);
        assert!(!u.partial);
    }

    #[test]
    fn reader_double_unmap_partial_still_refused() {
        expect_error(
            &fixture("f2-double-unmap-partial"),
            false,
            default_limits(),
            READ_INVALID,
            4,
        );
    }

    #[test]
    fn reader_excused_unmap_repeat_refused() {
        expect_message(
            &fixture("f2-excused-unmap-repeat"),
            false,
            default_limits(),
            READ_INVALID,
            4,
            "line 4: mapping released twice",
        );
    }

    #[test]
    fn reader_excused_unmap_remap_refused() {
        expect_message(
            &fixture("f2-excused-unmap-remap"),
            false,
            default_limits(),
            READ_INVALID,
            4,
            "line 4: duplicate mapping",
        );
    }

    #[test]
    fn reader_early_unmap_partial_ok() {
        let mut r = read_capture(&fixture("f2-early-unmap-partial"), false, default_limits())
            .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 1);
        assert!(!r.partial);
    }

    #[test]
    fn reader_ref_dedup() {
        let mut r = CaptureReader::new();
        r.session.integrity.events_sha256 = sha256_hex(b"");
        r.note_copy_ref("m1", 5);
        r.note_copy_ref("m1", 7);
        r.note_sync_ref("m1", 9);
        r.note_copy_ref("m2", 11);
        assert_eq!(r.ref_copy_len(), 2);
        assert_eq!(r.ref_copy_at(0), ("m1".to_string(), 5));
        assert_eq!(r.ref_copy_at(1), ("m2".to_string(), 11));
        assert_eq!(r.ref_sync_len(), 1);
        assert_eq!(r.ref_sync_at(0), ("m1".to_string(), 9));
        let err = r.finish_checks().unwrap_err();
        assert_eq!((err.code, err.line_no), (READ_INVALID, 5));
    }

    #[test]
    fn reader_reuses_line_buffer_between_records() {
        let mut reader =
            read_capture(&fixture("multi-chunk"), false, default_limits()).expect("open");
        assert!(reader.has_more().expect("stage"));
        let capacity = reader.pending.capacity();
        let pointer = reader.pending.as_ptr();
        assert!(capacity > 0);
        let first = reader.next_event().expect("first event");
        assert!(reader.pending.is_empty());
        assert_eq!(reader.pending.capacity(), capacity);
        assert_eq!(reader.pending.as_ptr(), pointer);
        assert_eq!(reader.next_event().expect("next event").seq, first.seq + 1);
    }

    #[test]
    fn reader_line_staging_agrees_with_a_byte_oracle() {
        // Test the framing step, not the event parser: no JSON is needed.
        // Match earliest offending byte, including total-limit priority
        // when both limits fail on that same byte.
        let cases: &[&[u8]] = &[
            b"",
            b"\n",
            b"a\r\nb\nc",
            b"aaaaaaa\n",
            b"aaa",
            b"\n\nabc\nzz\n",
            b"\xff\x00\n\r",
        ];
        for &data in cases {
            for max_line in 0..=data.len() + 1 {
                for max_total in 0..=data.len() + 1 {
                    let mut reader = CaptureReader::new();
                    reader.chunk[..data.len()].copy_from_slice(data);
                    reader.end = data.len();
                    reader.stream_eof = true;
                    reader.limits.max_line_bytes = max_line;
                    reader.limits.max_events_bytes = max_total;
                    let mut seen = 0;
                    let mut line = 0;
                    // Continue once past each refused byte. The framing
                    // cursor position and prefix should agree even there.
                    while seen <= data.len() {
                        let mut pending = Vec::new();
                        let mut tail = false;
                        let expected = loop {
                            let Some(&byte) = data.get(seen) else {
                                tail = !pending.is_empty();
                                line += usize::from(tail);
                                break Ok(tail);
                            };
                            seen += 1;
                            if seen > max_total {
                                break Err((0, "events.ndjson too large"));
                            }
                            if byte == b'\n' {
                                if pending.len() + 1 > max_line {
                                    break Err((line + 1, "line too large"));
                                }
                                line += 1;
                                break Ok(true);
                            }
                            pending.push(byte);
                            if pending.len() > max_line {
                                break Err((line + 1, "line too large"));
                            }
                        };
                        let got = reader.fill_line();
                        let result = got.as_ref().copied().map_err(|error| {
                            assert_eq!(error.code, READ_TOO_BIG);
                            (error.line_no, error.message.as_str())
                        });
                        assert_eq!(result, expected, "{data:?} / {max_line} / {max_total}");
                        assert_eq!(reader.pending, pending);
                        assert_eq!((reader.pos, reader.total), (seen, seen));
                        assert_eq!((reader.lineno, reader.staged_final), (line, tail));
                        if tail || result == Ok(false) {
                            break;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn reader_multi_chunk() {
        let mut r = read_capture(&fixture("multi-chunk"), false, default_limits()).expect("open");
        let events = drain(&mut r).expect("drain");
        assert_eq!(events.len(), 400);
        assert_eq!(events[0].seq, 0);
        assert_eq!(events[399].seq, 399);
        assert_eq!(events[399].ts_ns, 1400000000);
        assert!(!r.partial);
        assert!(!r.has_more().expect("eof"));
    }

    #[test]
    fn reader_missing() {
        // Contract: missing members refuse as READ_INVALID on
        // both paths: the recovery path maps its open failures,
        // and a finalized capture with a missing events file
        // maps to the same actionable cause (same text, same
        // code, since callers match on code, never text).
        let limits = default_limits();
        expect_error(&fixture("no-such-dir"), false, limits, READ_INVALID, 0);
        expect_error(&fixture("missing-events"), false, limits, READ_INVALID, 0);
        expect_error(&fixture("missing-session"), false, limits, READ_INVALID, 0);
    }

    #[test]
    fn reader_nul_in_path() {
        // A NUL byte in the capture dir refuses as READ_IO in
        // both modes: the path never reaches the kernel.
        let limits = default_limits();
        let nul_dir = format!("{}/x\0y", fixture("missing-session"));
        expect_error(&nul_dir, false, limits, READ_IO, 0);
        expect_error(&nul_dir, true, limits, READ_IO, 0);
    }

    #[test]
    fn reader_empty_and_crlf() {
        let limits = default_limits();
        let mut empty = read_capture(&fixture("empty-events"), false, limits).expect("open");
        assert_eq!(drain(&mut empty).expect("drain").len(), 0);
        assert!(!empty.partial);
        let mut crlf = read_capture(&fixture("crlf"), false, limits).expect("open");
        assert_eq!(drain(&mut crlf).expect("drain").len(), 3);
    }

    #[test]
    fn f12_hostile_member_not_echoed() {
        let line = first_line("reader/unsanitized-error/events.ndjson");
        assert!(line.contains("dummy_pin_0000"));
        let err = parse_event(line.as_bytes()).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("dummy_pin_0000"));
        assert!(msg.contains("unknown event field"));
        assert!(!msg.as_bytes().contains(&0x1B));
        let mut reader =
            read_capture(&fixture("unsanitized-error"), false, default_limits()).expect("open");
        let err = drain(&mut reader).unwrap_err();
        let rmsg = format!("{err:?}");
        assert!(!rmsg.contains("dummy_pin_0000"));
        assert!(!rmsg.as_bytes().contains(&0x1B));
    }

    #[test]
    fn adversarial_exact_line_boundary() {
        let limits = default_limits();
        expect_error(&fixture("size-ok"), false, limits, READ_PARSE, 1);
        expect_error(&fixture("size-over"), false, limits, READ_TOO_BIG, 1);
    }

    #[test]
    fn adversarial_hostile_bytes() {
        expect_error(
            &fixture("adv-bad-utf8"),
            false,
            default_limits(),
            READ_PARSE,
            1,
        );
        expect_error(&fixture("adv-nul"), false, default_limits(), READ_PARSE, 1);
        expect_error(
            &fixture("adv-unknown-field"),
            false,
            default_limits(),
            READ_PARSE,
            1,
        );
        expect_error(
            &fixture("adv-bad-seq-int"),
            false,
            default_limits(),
            READ_PARSE,
            1,
        );
    }

    #[test]
    fn adversarial_sequences() {
        expect_error(&fixture("badseq"), false, default_limits(), READ_INVALID, 2);
        expect_error(
            &fixture("adv-reversed-seq"),
            false,
            default_limits(),
            READ_INVALID,
            1,
        );
        expect_error(
            &fixture("foreign"),
            false,
            default_limits(),
            READ_INVALID,
            1,
        );
        expect_error(
            &fixture("f2-duplicate-op"),
            false,
            default_limits(),
            READ_INVALID,
            2,
        );
    }

    #[test]
    fn adversarial_depth_boundaries() {
        let limits = default_limits();
        expect_error(&fixture("adv-depth-64"), false, limits, READ_PARSE, 1);
        expect_error(&fixture("adv-depth-65"), false, limits, READ_PARSE, 1);
    }

    #[test]
    fn adversarial_u64_sum_overflow() {
        let limits = default_limits();
        expect_error(&fixture("overflow"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("f3-sum-overflow"), false, limits, READ_INVALID, 2);
    }

    #[test]
    fn adversarial_unknown_major_and_kind() {
        expect_error(
            &fixture("compat-major"),
            false,
            default_limits(),
            READ_PARSE,
            0,
        );
        expect_error(&fixture("badkind"), false, default_limits(), READ_PARSE, 1);
    }

    #[test]
    fn sealed_capture_reads() {
        let mut r =
            read_capture(&fixture("sealed-complete"), false, default_limits()).expect("open");
        assert!(!r.integrity_verified);
        let events = drain(&mut r).expect("drain");
        assert!(r.integrity_verified);
        assert_eq!(events.len() as u64, r.session.integrity.line_count);
    }

    fn sealed_case(session: &[u8], events: &[u8]) -> TestDir {
        let tmp = TestDir::create("memveil-sealed").expect("mkdtemp");
        std::fs::write(tmp.path().join("session.json"), session).expect("session");
        std::fs::write(tmp.path().join("events.ndjson"), events).expect("events");
        tmp
    }

    fn split_lines(raw: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut start = 0;
        for (i, &b) in raw.iter().enumerate() {
            if b == b'\n' {
                out.push(raw[start..=i].to_vec());
                start = i + 1;
            }
        }
        if start < raw.len() {
            out.push(raw[start..].to_vec());
        }
        out
    }

    #[test]
    fn sealed_event_mutations_refuse_in_both_modes() {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let lines = split_lines(&raw);
        assert!(lines.len() >= 3);
        let cases: Vec<(&str, Vec<u8>, u32, usize)> = vec![
            (
                "delete-first",
                [lines[1].clone(), lines[2].clone()].concat(),
                READ_INVALID,
                1,
            ),
            (
                "delete-middle",
                [lines[0].clone(), lines[2].clone()].concat(),
                READ_INVALID,
                2,
            ),
            (
                "delete-last",
                [lines[0].clone(), lines[1].clone()].concat(),
                READ_INVALID,
                0,
            ),
            (
                "same-length",
                replace_first(&raw, b"4096", b"4097"),
                READ_INVALID,
                0,
            ),
            (
                "append",
                [raw.clone(), lines[2].clone()].concat(),
                READ_INVALID,
                4,
            ),
            (
                "swap",
                [lines[1].clone(), lines[0].clone(), lines[2].clone()].concat(),
                READ_INVALID,
                1,
            ),
            (
                "duplicate",
                [lines[0].clone(), raw.clone()].concat(),
                READ_INVALID,
                2,
            ),
            (
                "missing-newline",
                raw[..raw.len() - 1].to_vec(),
                READ_INVALID,
                3,
            ),
            (
                "truncated-tail",
                raw[..raw.len() - 10].to_vec(),
                READ_INVALID,
                3,
            ),
            (
                "whitespace",
                replace_first(&raw, b"{", b"{ "),
                READ_INVALID,
                0,
            ),
            (
                "carriage-return",
                replace_first(&raw, b"\n", b"\r\n"),
                READ_INVALID,
                0,
            ),
        ];
        assert_eq!(cases[3].1.len(), raw.len(), "same-length keeps size");
        for (name, changed, _, _) in &cases {
            assert_ne!(*changed, raw, "{name}");
        }
        for (_, changed, code, line) in cases {
            for allow in [false, true] {
                let tmp = sealed_case(&original, &changed);
                expect_error(tmp.as_str(), allow, default_limits(), code, line);
            }
        }
    }

    #[test]
    fn sealed_session_mutations_name_integrity_mismatch() {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let lines = split_lines(&raw);
        let base = parse_session(&original).expect("sealed parses");
        let mut edits: Vec<(&str, crate::model::session::Session)> = Vec::new();
        let mut e = base.clone();
        e.integrity.events_bytes = raw.len() as u64 + 1;
        edits.push(("events_bytes", e));
        let mut e = base.clone();
        e.integrity.line_count = lines.len() as u64 + 1;
        e.integrity.last_seq = lines.len() as u64;
        e.integrity.kinds[8] = 1;
        edits.push(("line_count", e));
        let mut e = base.clone();
        e.integrity.kinds[0] -= 1;
        e.integrity.kinds[8] = 1;
        edits.push(("kinds", e));
        let mut e = base.clone();
        e.integrity.events_sha256 = "0".repeat(64);
        edits.push(("events_sha256", e));
        for (name, session) in edits {
            let encoded = encode_session(&session).expect("encode edit");
            for allow in [false, true] {
                let tmp = sealed_case(encoded.as_bytes(), &raw);
                let mut got_code = 0;
                let mut got_msg = String::new();
                match read_capture(tmp.as_str(), allow, default_limits()) {
                    Ok(mut r) => match drain(&mut r) {
                        Ok(_) => {}
                        Err(e) => {
                            got_code = e.code;
                            got_msg = e.message;
                        }
                    },
                    Err(e) => {
                        got_code = e.code;
                        got_msg = e.message;
                    }
                }
                assert_eq!(got_code, READ_INVALID, "mutation={name} allow={allow}");
                assert!(got_msg.contains("integrity"), "mutation={name}: {got_msg}");
                assert!(got_msg.contains("mismatch"), "mutation={name}: {got_msg}");
            }
        }
    }

    #[test]
    fn a_capture_without_a_commitment_is_refused() {
        let refusal = "the metadata commitment is missing: \
                       the file was changed, or MemVeil did not write it";
        let in_session = format!("session.json: {refusal}");
        let in_checkpoint = format!("checkpoint.json: {refusal}");
        for (version, dir) in [
            ("0.1.7", "tests/fixtures/reader/sealed-complete"),
            ("0.3.2", "examples/ordinary-dma-synthetic"),
            ("0.3.3", "tests/fixtures/reader/lifetimes-combined-040-a"),
            ("0.3.4", "examples/copy-profile-050/baseline"),
        ] {
            let source = repo_root().join(dir);
            let read = |name: &str| std::fs::read(source.join(name)).expect("fixture read");
            let raw = read("events.ndjson");
            let sealed = String::from_utf8(read("session.json")).expect("utf8");
            assert_eq!(
                parse_session(sealed.as_bytes()).map(|s| session_schema_version(&s)),
                Ok(version)
            );
            let tmp = sealed_case(sealed.as_bytes(), &raw);
            let mut whole = read_capture(tmp.as_str(), false, default_limits()).expect("opens");
            drain(&mut whole).expect("control reads");
            assert!(whole.commitment_verified, "{version}");

            // Take out the block and one comma beside it.
            let key = sealed.find("\"commitment\"").expect("commitment");
            let end = key + sealed[key..].find('}').expect("closes") + 1;
            let (head, tail) = (sealed[..key].trim_end(), sealed[end..].trim_start());
            let bare = match (head.strip_suffix(','), tail.strip_prefix(',')) {
                (Some(head), _) => format!("{head}{tail}"),
                (None, Some(tail)) => format!("{head}{tail}"),
                (None, None) => panic!("no comma"),
            };
            for allow in [false, true] {
                let tmp = sealed_case(bare.as_bytes(), &raw);
                let limits = default_limits();
                expect_message(tmp.as_str(), allow, limits, READ_PARSE, 0, &in_session);
            }
            // A checkpoint of the same kind is refused with the same words.
            if version != "0.3.4" {
                let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
                let open = bare.as_bytes();
                std::fs::write(tmp.path().join("checkpoint.json"), open).expect("checkpoint");
                std::fs::write(tmp.path().join("events.ndjson"), &raw).expect("events");
                for allow in [false, true] {
                    let limits = default_limits();
                    expect_message(tmp.as_str(), allow, limits, READ_PARSE, 0, &in_checkpoint);
                }
            }
        }
        // A journal-only recording never has one and still reads.
        let journal = repo_root().join("tests/fixtures/journal/success");
        let journal = journal.to_str().expect("utf8");
        let mut reader = read_capture(journal, false, default_limits()).expect("opens");
        drain(&mut reader).expect("journal reads");
        assert!(reader.integrity_verified && !reader.commitment_verified);
        assert!(!reader.session.has_commitment);
    }

    #[test]
    fn unfinalized_session_requires_checkpoint_recovery() {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let mut session = parse_session(&original).expect("sealed parses");
        session.finalized = false;
        session.end_reason = "checkpoint".to_string();
        session.has_checkpoint_generation = true;
        session.checkpoint_generation = 7;
        let encoded = encode_session(&session).expect("encode");
        let tmp = sealed_case(encoded.as_bytes(), &raw);
        expect_message(
            tmp.as_str(),
            false,
            default_limits(),
            READ_INVALID,
            0,
            "unfinalized session requires checkpoint recovery",
        );
    }

    /// Encode an edited session under a commitment over the edit.
    fn sealed_again(session: &mut crate::model::session::Session) -> String {
        let bytes = canonical_commitment(session).expect("canonical");
        session.commitment.sealed_sha256 = sha256_hex(bytes.as_bytes());
        encode_session(session).expect("encode")
    }

    fn checkpoint_case(suffix: &[u8]) -> (TestDir, Vec<u8>) {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let mut session = parse_session(&original).expect("sealed parses");
        session.finalized = false;
        session.end_reason = "checkpoint".to_string();
        session.has_checkpoint_generation = true;
        session.checkpoint_generation = 1;
        let encoded = sealed_again(&mut session);
        let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
        std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
        std::fs::write(
            tmp.path().join("events.ndjson"),
            [raw.clone(), suffix.to_vec()].concat(),
        )
        .expect("events");
        (tmp, raw)
    }

    #[test]
    fn recovery_verified_prefix_ignores_suffix() {
        let raw0 = fixture_bytes("reader/sealed-complete/events.ndjson");
        let suffixes: Vec<Vec<u8>> = vec![Vec::new(), b"not JSON\x00\xff".to_vec(), raw0.clone()];
        for suffix in suffixes {
            let (tmp, raw) = checkpoint_case(&suffix);
            // Without --allow-partial the prefix demand names the flag.
            let mut got_code = 0;
            let mut got_msg = String::new();
            match read_capture(tmp.as_str(), false, default_limits()) {
                Ok(mut r) => match drain(&mut r) {
                    Ok(_) => {}
                    Err(e) => {
                        got_code = e.code;
                        got_msg = e.message;
                    }
                },
                Err(e) => {
                    got_code = e.code;
                    got_msg = e.message;
                }
            }
            assert_eq!(got_code, READ_INVALID);
            assert!(got_msg.contains("--allow-partial"), "{got_msg}");
            let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("recover");
            assert!(r.checkpoint_prefix);
            assert!(r.partial);
            assert_eq!(r.unverified_bytes, suffix.len() as u64);
            let events = drain(&mut r).expect("drain prefix");
            assert_eq!(events.len() as u64, r.session.integrity.line_count);
            assert_eq!(r.session.integrity.events_bytes, raw.len() as u64);
            assert!(r.integrity_verified);
        }
    }

    #[test]
    fn recovery_final_precedence_and_active_writer() {
        let (tmp, _) = checkpoint_case(b"");
        // An exclusively locked directory refuses as an active writer.
        let cpath = std::ffi::CString::new(tmp.as_str()).expect("cstr");
        // SAFETY: live scratch path; the fd closes below.
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        assert!(fd >= 0);
        // SAFETY: live dir fd.
        assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) }, 0);
        let err = read_capture(tmp.as_str(), true, default_limits()).unwrap_err();
        // SAFETY: owned test fd.
        unsafe { libc::close(fd) };
        assert_eq!(err.code, READ_INVALID);
        assert!(err.message.contains("active writer"), "{}", err.message);
        // A broken final session fails closed even with --allow-partial.
        std::fs::write(tmp.path().join("session.json"), b"{broken").expect("break final");
        expect_error(tmp.as_str(), true, default_limits(), READ_PARSE, 0);
        // A valid final session takes precedence over the checkpoint.
        let sealed = fixture_bytes("reader/sealed-complete/session.json");
        std::fs::write(tmp.path().join("session.json"), &sealed).expect("restore final");
        let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("final wins");
        assert!(!r.checkpoint_prefix);
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
    }

    #[test]
    fn recovery_symlinks_and_special_files_refuse() {
        for name in ["checkpoint.json", "events.ndjson"] {
            for kind in ["symlink", "fifo", "directory"] {
                let (tmp, _) = checkpoint_case(b"");
                let target = tmp.path().join(name);
                std::fs::rename(&target, tmp.path().join("owned-backup")).expect("stash");
                match kind {
                    "symlink" => std::os::unix::fs::symlink("owned-backup", &target).expect("link"),
                    "fifo" => {
                        let c = std::ffi::CString::new(target.to_str().unwrap()).expect("cstr");
                        // SAFETY: scratch path.
                        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                    }
                    _ => std::fs::create_dir(&target).expect("mkdir"),
                }
                expect_error(tmp.as_str(), true, default_limits(), READ_INVALID, 0);
            }
        }
    }

    #[test]
    fn recovery_stale_tmp_ignored_but_fifo_final_refuses() {
        let (tmp, _) = checkpoint_case(b"");
        std::fs::write(
            tmp.path().join("checkpoint.json.tmp"),
            b"foreign stale checkpoint",
        )
        .expect("stale");
        let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("stale ignored");
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
        assert_eq!(
            std::fs::read(tmp.path().join("checkpoint.json.tmp")).expect("read stale"),
            b"foreign stale checkpoint"
        );
        let c = std::ffi::CString::new(tmp.path().join("session.json").to_str().unwrap())
            .expect("cstr");
        // SAFETY: scratch path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        expect_error(tmp.as_str(), true, default_limits(), READ_INVALID, 0);
    }

    #[test]
    fn recovery_symlinked_dir_refuses() {
        let (tmp, _) = checkpoint_case(b"");
        let alias = tmp
            .path()
            .parent()
            .unwrap()
            .join(format!("memveil-alias-{}", std::process::id()));
        std::os::unix::fs::symlink(tmp.path(), &alias).expect("alias");
        let err = read_capture(alias.to_str().unwrap(), true, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_INVALID);
        std::fs::remove_file(&alias).expect("unlink alias");
    }

    #[test]
    fn recovery_corrupt_prefix_never_salvages() {
        // Sealed after the mutation: only that may cause the refusal.
        let kinds = [
            "none",
            "digest",
            "literal",
            "identity",
            "kinds",
            "torn-prefix",
            "unknown-version",
        ];
        for mutation in kinds {
            let original = fixture_bytes("reader/sealed-complete/session.json");
            let mut raw = fixture_bytes("reader/sealed-complete/events.ndjson");
            let mut session = parse_session(&original).expect("sealed parses");
            session.finalized = false;
            session.end_reason = "checkpoint".to_string();
            session.has_checkpoint_generation = true;
            session.checkpoint_generation = 1;
            if mutation == "digest" {
                session.integrity.events_sha256 = "f".repeat(64);
            } else if mutation == "identity" {
                session.session_id = "different-session".to_string();
            } else if mutation == "kinds" {
                session.integrity.kinds[0] = 2;
                session.integrity.kinds[3] = 1;
            } else if mutation == "torn-prefix" {
                session.integrity.events_bytes = raw.len() as u64 - 1;
                session.integrity.events_sha256 = sha256_hex(&raw[..raw.len() - 1]);
            }
            let mut encoded = sealed_again(&mut session);
            if mutation == "unknown-version" {
                encoded = encoded.replacen("\"0.1.7\"", "\"0.1.8\"", 1);
                assert!(encoded.contains("\"0.1.8\""));
            }
            if mutation == "literal" {
                raw = replace_first(&raw, b"4096", b"4097");
            }
            let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
            std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
            std::fs::write(
                tmp.path().join("events.ndjson"),
                [raw, b"ignored suffix".to_vec()].concat(),
            )
            .expect("events");
            for allow in [false, true] {
                let mut got_code = 0;
                match read_capture(tmp.as_str(), allow, default_limits()) {
                    Ok(mut r) => {
                        if let Err(e) = drain(&mut r) {
                            got_code = e.code;
                        }
                    }
                    Err(e) => got_code = e.code,
                }
                if mutation == "none" && allow {
                    assert_eq!(got_code, 0, "the unchanged prefix recovers");
                    continue;
                }
                assert!(
                    got_code == READ_INVALID || got_code == READ_PARSE,
                    "mutation={mutation} allow={allow}: code={got_code}"
                );
            }
        }
    }

    #[test]
    fn recovery_invalid_prefix_and_generation() {
        for spelling in ["1", "0", "01"] {
            let original = fixture_bytes("reader/sealed-complete/session.json");
            let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
            let mut session = parse_session(&original).expect("sealed parses");
            session.finalized = false;
            session.end_reason = "checkpoint".to_string();
            session.has_checkpoint_generation = true;
            session.checkpoint_generation = 1;
            // Neither spelling is a valid generation; rewrite at text level.
            // Canonical encode spells `"key":"value"` with no space.
            let encoded = sealed_again(&mut session).replacen(
                "\"checkpoint_generation\":\"1\"",
                &format!("\"checkpoint_generation\":\"{spelling}\""),
                1,
            );
            assert!(encoded.contains(&format!("\"checkpoint_generation\":\"{spelling}\"")));
            let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
            std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
            std::fs::write(tmp.path().join("events.ndjson"), &raw).expect("events");
            let mut got_code = 0;
            match read_capture(tmp.as_str(), true, default_limits()) {
                Ok(mut r) => {
                    if let Err(e) = drain(&mut r) {
                        got_code = e.code;
                    }
                }
                Err(e) => got_code = e.code,
            }
            if spelling == "1" {
                assert_eq!(got_code, 0, "the control recovers");
                continue;
            }
            assert!(
                got_code == READ_INVALID || got_code == READ_PARSE,
                "spelling={spelling}: code={got_code}"
            );
        }
        // Events shorter than the declared prefix refuse.
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let mut session = parse_session(&original).expect("sealed parses");
        session.finalized = false;
        session.end_reason = "checkpoint".to_string();
        session.has_checkpoint_generation = true;
        session.checkpoint_generation = 1;
        let encoded = sealed_again(&mut session);
        let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
        std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
        std::fs::write(tmp.path().join("events.ndjson"), &raw[..raw.len() - 1]).expect("events");
        let mut got_code = 0;
        match read_capture(tmp.as_str(), true, default_limits()) {
            Ok(mut r) => {
                if let Err(e) = drain(&mut r) {
                    got_code = e.code;
                }
            }
            Err(e) => got_code = e.code,
        }
        assert!(
            got_code == READ_INVALID || got_code == READ_PARSE,
            "short events: code={got_code}"
        );
    }

    /// Bytes `read` and `pread` have returned to this thread.
    fn thread_rchar() -> u64 {
        std::fs::read_to_string("/proc/thread-self/io")
            .expect("thread io accounting")
            .lines()
            .find_map(|line| line.strip_prefix("rchar: "))
            .and_then(|value| value.parse().ok())
            .expect("rchar line")
    }

    #[test]
    fn recovery_never_reads_the_unverified_suffix() {
        let (tmp, raw) = checkpoint_case(b"");
        let suffix: u64 = 8 << 20;
        std::fs::OpenOptions::new()
            .write(true)
            .open(tmp.path().join("events.ndjson"))
            .and_then(|f| f.set_len(raw.len() as u64 + suffix))
            .expect("sparse suffix");
        let before = thread_rchar();
        let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("recover");
        drain(&mut r).expect("drain prefix");
        let read = thread_rchar() - before;
        assert_eq!(r.unverified_bytes, suffix);
        let ckpt = std::fs::metadata(tmp.path().join("checkpoint.json")).expect("ckpt");
        // The checkpoint, the prefix, and at most 4 KiB of /proc.
        let want = ckpt.len() + raw.len() as u64;
        assert!(
            (want..=want + 4096).contains(&read),
            "read {read} bytes, expected {want}"
        );
    }

    #[test]
    fn recovery_allows_another_reader() {
        let (tmp, _) = checkpoint_case(b"");
        let dir = std::fs::File::open(tmp.path()).expect("dir");
        // SAFETY: live directory descriptor, closed on drop.
        let rc = unsafe {
            libc::flock(
                std::os::fd::AsRawFd::as_raw_fd(&dir),
                libc::LOCK_SH | libc::LOCK_NB,
            )
        };
        assert_eq!(rc, 0);
        let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("shared");
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
    }

    #[test]
    fn recovery_refuses_entries_replaced_while_reading() {
        for name in ["directory", "checkpoint.json", "events.ndjson"] {
            let (tmp, _) = checkpoint_case(b"");
            let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("recover");
            let target = if name == "directory" {
                tmp.path().to_path_buf()
            } else {
                tmp.path().join(name)
            };
            let mut displaced = target.clone().into_os_string();
            displaced.push(".displaced");
            std::fs::rename(&target, &displaced).expect("displace");
            if name == "directory" {
                std::fs::create_dir(&target).expect("new dir");
            } else {
                std::fs::write(&target, b"foreign evidence").expect("foreign");
            }
            let err = drain(&mut r).expect_err("replacement refuses");
            assert_eq!(err.code, READ_INVALID, "{name}: {}", err.message);
            assert!(
                err.message.contains("during recovery"),
                "{name}: {}",
                err.message
            );
            if name == "directory" {
                std::fs::remove_dir_all(&displaced).expect("remove displaced");
            }
        }
    }

    #[test]
    fn finalized_special_files_refuse_before_reading() {
        for fixture_name in ["sealed-complete", "sealed-empty", "complete-stop"] {
            for name in ["session.json", "events.ndjson"] {
                for kind in ["fifo", "directory", "device-link"] {
                    let tmp = TestDir::create("memveil-special").expect("mkdtemp");
                    for entry in ["session.json", "events.ndjson"] {
                        let data = fixture_bytes(&format!("reader/{fixture_name}/{entry}"));
                        std::fs::write(tmp.path().join(entry), data).expect("copy");
                    }
                    let target = tmp.path().join(name);
                    std::fs::remove_file(&target).expect("unlink");
                    match kind {
                        "fifo" => {
                            let c = std::ffi::CString::new(target.to_str().unwrap()).expect("cstr");
                            // SAFETY: scratch path.
                            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                        }
                        "directory" => std::fs::create_dir(&target).expect("mkdir"),
                        _ => std::os::unix::fs::symlink("/dev/null", &target).expect("dev link"),
                    }
                    for allow in [false, true] {
                        let mut got_code = 0;
                        match read_capture(tmp.as_str(), allow, default_limits()) {
                            Ok(mut r) => {
                                if let Err(e) = drain(&mut r) {
                                    got_code = e.code;
                                }
                            }
                            Err(e) => got_code = e.code,
                        }
                        assert!(
                            got_code == READ_INVALID || got_code == READ_PARSE,
                            "fixture={fixture_name} name={name} kind={kind} allow={allow}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn finalized_symlinks_and_hardlinks_compatible() {
        for kind in ["symlink", "hardlink"] {
            for fixture_name in ["sealed-complete", "complete-stop"] {
                let tmp = TestDir::create("memveil-link").expect("mkdtemp");
                for name in ["session.json", "events.ndjson"] {
                    if kind == "symlink" {
                        std::os::unix::fs::symlink(
                            repo_root()
                                .join("tests/fixtures/reader")
                                .join(fixture_name)
                                .join(name),
                            tmp.path().join(name),
                        )
                        .expect("symlink");
                    } else {
                        let data = fixture_bytes(&format!("reader/{fixture_name}/{name}"));
                        let real = tmp.path().join(format!("{name}.real"));
                        std::fs::write(&real, data).expect("write real");
                        std::fs::hard_link(&real, tmp.path().join(name)).expect("hardlink");
                    }
                }
                let mut r = read_capture(tmp.as_str(), false, default_limits())
                    .expect("linked capture opens");
                drain(&mut r).expect("linked capture drains");
            }
        }
    }

    #[test]
    fn read_capture_os_matches_str_reader() {
        // Differential pin: the byte entry point returns the &str
        // reader's own verdict on every ASCII shape, so existing
        // callers and corpus verdicts do not move.
        use super::read_capture_os;
        use std::ffi::OsStr;
        let tmp = TestDir::create("memveil-os-diff").expect("mkdtemp");
        let empty = tmp.path().join("empty");
        std::fs::create_dir(&empty).expect("mkdir empty");
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").expect("write file");
        let shapes = [
            "/nonexistent-memveil-os-diff-xyz".to_string(),
            "/tmp".to_string(),
            "/etc/hostname".to_string(),
            empty.to_str().expect("utf-8").to_string(),
            file.to_str().expect("utf-8").to_string(),
            fixture("sealed-complete"),
            fixture("sealed-empty"),
            fixture("corrupt-tail"),
        ];
        for path in shapes {
            for allow in [false, true] {
                let via_str = read_capture(&path, allow, default_limits())
                    .map(|r| (r.session.session_id.clone(), r.partial))
                    .map_err(|e| (e.code, e.line_no, e.message));
                let via_os = read_capture_os(OsStr::new(&path), allow, default_limits())
                    .map(|r| (r.session.session_id.clone(), r.partial))
                    .map_err(|e| (e.code, e.line_no, e.message));
                assert_eq!(via_str, via_os, "spellings must agree for {path}");
            }
        }
        // A drained capture agrees event for event.
        let mut a =
            read_capture(&fixture("sealed-complete"), false, default_limits()).expect("str opens");
        let mut b = read_capture_os(
            OsStr::new(&fixture("sealed-complete")),
            false,
            default_limits(),
        )
        .expect("os opens");
        let ea = drain(&mut a).expect("str drains");
        let eb = drain(&mut b).expect("os drains");
        assert_eq!(ea.len(), eb.len());
        assert_eq!(ea.len(), 3);
        for (x, y) in ea.iter().zip(eb.iter()) {
            assert_eq!(x.seq, y.seq);
            assert_eq!(x.ts_ns, y.ts_ns);
        }
        assert_eq!(a.integrity_verified, b.integrity_verified);
        assert!(a.integrity_verified);
    }

    #[test]
    fn capture_session_digest_uses_the_bytes_already_parsed() {
        let tmp = TestDir::create("memveil-session-digest").expect("temporary capture");
        let session_path = tmp.path().join("session.json");
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let events = fixture_bytes("reader/sealed-complete/events.ndjson");
        std::fs::write(&session_path, &original).unwrap();
        std::fs::write(tmp.path().join("events.ndjson"), events).unwrap();
        let (mut reader, bound) =
            super::read_capture_with_digest_os(tmp.path().as_os_str(), default_limits())
                .expect("exact capture read");
        assert_eq!(bound, sha256_hex(&original));

        // Another ordinary producer publishes a textually different but
        // semantically equivalent session after this reader opened it.
        // Our returned digest and the reader must still track the same
        // previously parsed buffer, not the current directory entry.
        let mut replacement = original.clone();
        replacement.extend_from_slice(b"\n  ");
        let renamed = tmp.path().join("replacement-session");
        std::fs::write(&renamed, &replacement).unwrap();
        std::fs::rename(renamed, session_path).unwrap();
        assert_eq!(drain(&mut reader).expect("reader checked EOF").len(), 3);
        assert!(reader.integrity_verified);
        let (_, new_digest) =
            super::read_capture_with_digest_os(tmp.path().as_os_str(), default_limits())
                .expect("ordinary replacement parses");
        assert_eq!(new_digest, sha256_hex(&replacement));
        assert_ne!(bound, new_digest);
    }

    #[test]
    fn read_capture_os_opens_non_utf8() {
        // Finalized and checkpoint captures at non-UTF-8 paths
        // open and drain like their ASCII twins.
        use super::read_capture_os;
        use std::os::unix::ffi::OsStringExt;
        let tmp = TestDir::create("memveil-os-ff").expect("mkdtemp");
        let ff = tmp
            .path()
            .join(std::ffi::OsString::from_vec(b"cap\xff".to_vec()));
        std::fs::create_dir(&ff).expect("mkdir ff dir");
        // Finalized twin: the sealed session and events verbatim.
        std::fs::write(
            ff.join("session.json"),
            fixture_bytes("reader/sealed-complete/session.json"),
        )
        .expect("write session");
        std::fs::write(
            ff.join("events.ndjson"),
            fixture_bytes("reader/sealed-complete/events.ndjson"),
        )
        .expect("write events");
        let mut r = read_capture_os(ff.as_os_str(), false, default_limits()).expect("ff opens");
        assert!(!r.checkpoint_prefix);
        assert_eq!(drain(&mut r).expect("ff drains").len(), 3);
        assert!(r.integrity_verified);
        // Checkpoint twin: sealed session retired to a checkpoint.
        let ck = tmp
            .path()
            .join(std::ffi::OsString::from_vec(b"ckpt\xff".to_vec()));
        std::fs::create_dir(&ck).expect("mkdir ck dir");
        let (source, _) = checkpoint_case(b"");
        for name in ["checkpoint.json", "events.ndjson"] {
            std::fs::copy(source.path().join(name), ck.join(name)).expect("copy checkpoint");
        }
        let err = read_capture_os(ck.as_os_str(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_INVALID);
        assert!(err.message.contains("--allow-partial"), "{}", err.message);
        let mut r = read_capture_os(ck.as_os_str(), true, default_limits()).expect("ck recovers");
        assert!(r.checkpoint_prefix);
        assert!(r.partial);
        assert_eq!(drain(&mut r).expect("ck drains").len(), 3);
        assert!(r.integrity_verified);
        // Refusals keep their ASCII messages on raw paths.
        let missing = tmp
            .path()
            .join(std::ffi::OsString::from_vec(b"no\xff".to_vec()));
        let err = read_capture_os(missing.as_os_str(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "capture directory does not exist");
        assert!(read_remedy(&err.message).is_some());
    }

    #[test]
    fn read_remedy_pairs_and_gaps() {
        // Every fixed open cause carries a remedy; member
        // ownership shares the directory remedy; anything else
        // (caller bytes, parse detail) stays single-line.
        for (cause, fix) in [
            (
                "capture directory does not exist",
                "check the path spelling and retry with an existing capture directory",
            ),
            (
                "capture path is not a directory",
                "pass a capture directory (a directory holding session.json and events.ndjson)",
            ),
            (
                "capture directory not owned by reader",
                "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
            ),
            (
                "checkpoint.json: not owned by reader",
                "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
            ),
            (
                "events.ndjson: not owned by reader",
                "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
            ),
            (
                "checkpoint.json: member is a symlink",
                "replace the symlinked capture member with a regular file",
            ),
            (
                "events.ndjson: member is a symlink",
                "replace the symlinked capture member with a regular file",
            ),
            (
                "session.json: unreadable (permission denied)",
                "check read access to the capture member and retry",
            ),
            (
                "events.ndjson: unreadable (permission denied)",
                "check read access to the capture member and retry",
            ),
            (
                "checkpoint.json: unreadable (permission denied)",
                "check read access to the capture member and retry",
            ),
            (
                "not a memveil capture: expected session.json/events.ndjson",
                "pass a capture directory (session.json and events.ndjson)",
            ),
            (
                "capture directory is inaccessible or a symlink",
                "check read access to every path component and that none is a symlink",
            ),
            (
                "cannot establish final session absence",
                "check read access to the capture path and retry",
            ),
            (
                "cannot establish absence of final session",
                "check read access to the capture path and retry",
            ),
        ] {
            assert_eq!(read_remedy(cause), Some(fix), "{cause}");
        }
        for bare in [
            "session.json: ValidationError(what=x, message=y)",
            "line 1: ValidationError(what=x, message=y)",
            "no final session; verified checkpoint prefix 1155 bytes; use --allow-partial to recover",
            "events.ndjson: input is not a regular file",
            "events.ndjson: cannot open",
            "capture directory does not exist, friend",
        ] {
            assert_eq!(read_remedy(bare), None, "{bare}");
        }
    }

    #[test]
    fn open_failures_round_trip_with_remedies() {
        let tmp = TestDir::create("memveil-read-remedy").expect("mkdtemp");
        let missing = tmp.path().join("no-such-dir");
        let err = read_capture(missing.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "capture directory does not exist");
        assert!(read_remedy(&err.message).is_some());
        let file = tmp.path().join("plain-file");
        std::fs::write(&file, b"x").expect("write file");
        let err = read_capture(file.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "capture path is not a directory");
        assert!(read_remedy(&err.message).is_some());
        let empty = tmp.path().join("empty-dir");
        std::fs::create_dir(&empty).expect("mkdir empty");
        let err = read_capture(empty.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(
            err.message,
            "not a memveil capture: expected session.json/events.ndjson"
        );
        assert!(read_remedy(&err.message).is_some());
        // A finalized session without its event file is the
        // finalized twin of the missing member: same cause,
        // same remedy.
        let lone = tmp.path().join("lone-session");
        std::fs::create_dir(&lone).expect("mkdir lone");
        std::fs::write(
            lone.join("session.json"),
            fixture_bytes("attempts/session.json"),
        )
        .expect("write session");
        let err = read_capture(lone.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(
            err.message,
            "not a memveil capture: expected session.json/events.ndjson"
        );
        assert!(read_remedy(&err.message).is_some());
        // A symlinked checkpoint member names the link, not a
        // missing capture, and carries its own remedy.
        let linked = tmp.path().join("linked-ckpt");
        std::fs::create_dir(&linked).expect("mkdir linked");
        std::fs::write(linked.join("real-checkpoint.json"), b"{}").expect("write real");
        std::os::unix::fs::symlink(
            linked.join("real-checkpoint.json"),
            linked.join("checkpoint.json"),
        )
        .expect("symlink checkpoint");
        std::fs::write(linked.join("events.ndjson"), b"").expect("write events");
        let err = read_capture(linked.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "checkpoint.json: member is a symlink");
        assert!(read_remedy(&err.message).is_some());
    }

    #[test]
    fn reader_unreadable_members_name_denial() {
        // A denied member exists, so it names the denial (with
        // its remedy), never the missing-capture cause: same
        // text and same code on the finalized and recovery
        // paths. Root reads through file modes, so the case
        // only runs unprivileged.
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIP reader_unreadable_members_name_denial: requires non-root");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let tmp = TestDir::create("memveil-unreadable").expect("mkdtemp");
        let denied = std::fs::Permissions::from_mode(0o000);
        // Finalized twin: denied events beside a valid session.
        let fin = tmp.path().join("finalized");
        std::fs::create_dir(&fin).expect("mkdir fin");
        std::fs::write(
            fin.join("session.json"),
            fixture_bytes("attempts/session.json"),
        )
        .expect("write session");
        std::fs::write(
            fin.join("events.ndjson"),
            fixture_bytes("attempts/events.ndjson"),
        )
        .expect("write events");
        std::fs::set_permissions(fin.join("events.ndjson"), denied.clone()).expect("chmod events");
        let err = read_capture(fin.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_IO);
        assert_eq!(err.message, "events.ndjson: unreadable (permission denied)");
        assert!(read_remedy(&err.message).is_some());
        // A denied session names the session member.
        let fin_session = tmp.path().join("finalized-session");
        std::fs::create_dir(&fin_session).expect("mkdir fin session");
        std::fs::write(
            fin_session.join("session.json"),
            fixture_bytes("attempts/session.json"),
        )
        .expect("write session");
        std::fs::write(
            fin_session.join("events.ndjson"),
            fixture_bytes("attempts/events.ndjson"),
        )
        .expect("write events");
        std::fs::set_permissions(fin_session.join("session.json"), denied.clone())
            .expect("chmod session");
        let err = read_capture(fin_session.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_IO);
        assert_eq!(err.message, "session.json: unreadable (permission denied)");
        assert!(read_remedy(&err.message).is_some());
        // Recovery twin: denied checkpoint, no final session.
        let rec = tmp.path().join("recovery");
        std::fs::create_dir(&rec).expect("mkdir rec");
        std::fs::write(rec.join("checkpoint.json"), b"{}").expect("write checkpoint");
        std::fs::write(rec.join("events.ndjson"), b"").expect("write events");
        std::fs::set_permissions(rec.join("checkpoint.json"), denied).expect("chmod checkpoint");
        let err = read_capture(rec.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_IO);
        assert_eq!(
            err.message,
            "checkpoint.json: unreadable (permission denied)"
        );
        assert!(read_remedy(&err.message).is_some());
    }
}
