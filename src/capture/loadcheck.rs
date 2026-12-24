// SPDX-License-Identifier: GPL-3.0-or-later
//! Load diagnostics: errno names, verifier tails, load replay.
//!
//! `errno_name`/`errno_cause` name the small errno set a BPF
//! load can return; `verifier_tail` keeps the last lines of a
//! program log; `diagnose_load` replays one object load with
//! log-on-failure to recover those lines. Nothing here attaches.
//!
//! Loads run through the statically linked Aya loader: there is
//! no bridge path to open. `load_check` judges each object the
//! way record loads it ([`Session`](crate::bpf::Session) open,
//! load, then programs through the verifier; successes held
//! open in input order so the kernel charges the same peak as
//! record), then replays failures for the verifier tail. The
//! replay also supplies the errno the session verdict
//! swallows; its explicit status — not the errno's
//! emptiness — decides whether the detail says the replay
//! loaded, since a structural replay failure also leaves
//! the errno empty.

use crate::bpf::Session;
use crate::bpf::session::{
    SessionError, channel_for_programs, check_replay_maps, core_precondition, declared_map_specs,
    diagnose_program_loads,
};
use crate::platform::reader::bytes_to_text;
use aya::programs::ProgramError;
use aya::{BtfError, EbpfLoader, VerifierLogLevel};

/// Retired bridge ABI load op: kept for diagnostic parsing.
const OP_LOAD: u32 = 2;
/// Retired bridge ABI attach op: kept for diagnostic parsing.
const OP_ATTACH: u32 = 3;
/// Verifier log capture cap in bytes (kept with the tail rule).
const DIAG_LOG_CAP: usize = 65536;
/// Verifier tail line count.
const TAIL_LINES: usize = 4;
/// Verifier tail line cap in bytes.
const TAIL_LINE_CAP: usize = 256;
/// Load detail clip in bytes.
const DETAIL_CAP: usize = 512;

/// Short name for one load errno, else `errno <n>`.
pub fn errno_name(code: i32) -> String {
    match code {
        -1 => "EPERM".to_string(),
        -2 => "ENOENT".to_string(),
        -7 => "E2BIG".to_string(),
        -12 => "ENOMEM".to_string(),
        -13 => "EACCES".to_string(),
        -16 => "EBUSY".to_string(),
        -22 => "EINVAL".to_string(),
        -28 => "ENOSPC".to_string(),
        -38 => "ENOSYS".to_string(),
        -95 => "EOPNOTSUPP".to_string(),
        -524 => "ENOTSUPP".to_string(),
        _ => format!("errno {code}"),
    }
}

/// One-line cause for a load errno, else `""`.
pub fn errno_cause(code: i32) -> String {
    match code {
        -1 => "needs CAP_BPF and CAP_PERFMON".to_string(),
        -12 => "memcg or memlock limit".to_string(),
        -13 | -22 => "verifier rejected, see log".to_string(),
        -7 => "program too large".to_string(),
        _ => String::new(),
    }
}

/// One machine code for a load errno name.
pub fn load_code_for(errno: &str) -> String {
    match errno {
        "EPERM" => "load-eperm".to_string(),
        "ENOMEM" => "load-enomem".to_string(),
        "EINVAL" | "EACCES" => "verifier-rejected".to_string(),
        _ => "load-failed".to_string(),
    }
}

/// First offset of word at or after start, else none.
fn find_from(raw: &[u8], word: &[u8], start: usize) -> Option<usize> {
    if word.is_empty() {
        return None;
    }
    let mut i = start;
    while i + word.len() <= raw.len() {
        if raw[i..i + word.len()] == *word {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// True when the op key at `hit` opens a segment header.
///
/// The kernel layer writes segments bare (`op=...` at the
/// string start) or channel-tagged (`chN op=...`), and the tag
/// itself sits at a structural boundary only: the string start,
/// a `; ` multi-segment join, or a `: ` collector verb prefix.
/// An op key anywhere else (`noop=3 ...`, a glued `fooch2 `
/// prefix, loader detail, replay tails) is free text no name
/// or tail line can promote into a header.
fn is_header_start(raw: &[u8], hit: usize) -> bool {
    if hit == 0 {
        return true;
    }
    if raw[hit - 1] != 0x20 {
        return false;
    }
    let mut i = hit - 1;
    let mut digits = 0;
    while i > 0 && raw[i - 1].is_ascii_digit() {
        digits += 1;
        i -= 1;
    }
    if digits == 0 || i < 2 {
        return false;
    }
    if !(raw[i - 2] == 0x63 && raw[i - 1] == 0x68) {
        return false;
    }
    let tag = i - 2;
    if tag == 0 {
        return true;
    }
    tag >= 2 && (raw[tag - 2] == 0x3B || raw[tag - 2] == 0x3A) && raw[tag - 1] == 0x20
}

/// One parsed load/attach refusal: the machine code, the blamed
/// channel, the operation, and the failure phase. Record parses
/// once per refusal and routes, replays, and stamps from this
/// structure, so the three can never diverge the way free-text
/// predicates did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadRefusal {
    /// Machine code from the header errno slot.
    pub code: String,
    /// Blamed channel from the classifying header's own tag: 1
    /// or 2 route there, anything else replays attempt.
    pub channel: i64,
    /// Operation of the classifying header (`OP_LOAD`/`OP_ATTACH`).
    pub op: u32,
    /// True when the blamed segment failed linking an already
    /// loaded program rather than loading it.
    pub link_phase: bool,
}

/// Blamed channel for an accepted header at `hit`: the tag
/// number when the tag reads `ch1 `/`ch2 `, else 0. Untagged
/// headers and out-of-range tags replay the attempt object, as
/// before. Single-digit only, so no accumulation can overflow.
fn header_channel(raw: &[u8], hit: usize) -> i64 {
    if hit < 4 {
        // `chN ` needs four bytes ahead of the op key.
        return 0;
    }
    let mut i = hit - 1;
    while i > 0 && raw[i - 1].is_ascii_digit() {
        i -= 1;
    }
    if i != hit - 2 {
        return 0;
    }
    match raw[i] {
        0x31 => 1,
        0x32 => 2,
        _ => 0,
    }
}

/// True when a classified segment failed in the link phase.
///
/// The link producer writes `{tag}: attach to {site} failed:
/// ...` while program loads write `{tag}: load ... failed:
/// ...`, so the site marker tells them apart. Only the blamed
/// segment votes: text past its `; ` join or newline (rollback
/// notes, appended replay tails) never does.
pub(crate) fn segment_is_link_phase(segment: &str) -> bool {
    let cut = [segment.find(';'), segment.find('\n')]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(segment.len());
    let head = &segment[..cut];
    let Some(at) = head.find(": attach to ") else {
        return false;
    };
    head[at..].contains(" failed")
}

/// Parse the first load/attach segment header carrying a valid
/// errno slot, else none.
///
/// Reads the header as the kernel layer writes it (`op=2`/`op=3`,
/// then `domain=2`, then the errno slot `code=-<n>` ended by a
/// space or a colon): the loader verifies programs while
/// attaching, so an attach-path load errno classifies exactly
/// like a load-phase one, and record agrees with the load-check
/// doctor. Only the header slot classifies — a `code=-` past the
/// header colon is detail text, never a field. Other operations,
/// other domains, positive codes, and out-of-range magnitudes
/// stay unclassified.
pub fn parse_load_refusal(diagnostic: &str) -> Option<LoadRefusal> {
    let raw = diagnostic.as_bytes();
    let load_key = format!("op={OP_LOAD} ");
    let attach_key = format!("op={OP_ATTACH} ");
    let op_len = load_key.len();
    debug_assert_eq!(op_len, attach_key.len());
    let domain_key = "domain=2";
    let code_key = " code=-";
    let key_len = code_key.len();
    let mut pos = 0;
    loop {
        let load_hit = find_from(raw, load_key.as_bytes(), pos);
        let attach_hit = find_from(raw, attach_key.as_bytes(), pos);
        let hit = match (load_hit, attach_hit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let hit = hit?;
        if !is_header_start(raw, hit) {
            pos = hit + 1;
            continue;
        }
        let after_op = hit + op_len;
        if !raw[after_op..].starts_with(domain_key.as_bytes()) {
            pos = hit + 1;
            continue;
        }
        let after_domain = after_op + domain_key.len();
        if raw[after_domain..].starts_with(code_key.as_bytes()) {
            let mut n = 0i64;
            let mut digits = 0;
            let mut j = after_domain + key_len;
            while j < raw.len() && raw[j].is_ascii_digit() {
                // Bound before arithmetic: the slot holds at most
                // six digits, so accumulation cannot overflow.
                if digits < 6 {
                    n = n * 10 + i64::from(raw[j] - b'0');
                }
                digits += 1;
                j += 1;
            }
            if digits > 0
                && digits <= 6
                && (1..=4095).contains(&n)
                && j < raw.len()
                && (raw[j] == 0x20 || raw[j] == 0x3A)
            {
                let code = load_code_for(&errno_name(-(n as i32)));
                let op = if load_hit == Some(hit) {
                    OP_LOAD
                } else {
                    OP_ATTACH
                };
                let link_phase = diagnostic
                    .get(j..)
                    .map(segment_is_link_phase)
                    .unwrap_or(false);
                return Some(LoadRefusal {
                    code,
                    channel: header_channel(raw, hit),
                    op,
                    link_phase,
                });
            }
        }
        pos = hit + 1;
    }
}

/// Machine code for a load/attach refusal diagnostic, else `""`.
///
/// The code half of [`parse_load_refusal`]: record stamps from
/// the same parse it routes and replays from.
pub fn load_refusal_code(diagnostic: &str) -> String {
    parse_load_refusal(diagnostic)
        .map(|refusal| refusal.code)
        .unwrap_or_default()
}

/// Escape one line: backslash n/t/r, U+FFFD for C0/DEL.
fn escape_line(s: &str) -> String {
    let mut out: Vec<u8> = Vec::new();
    for b in s.as_bytes() {
        match b {
            0x0A => out.extend_from_slice(b"\\n"),
            0x09 => out.extend_from_slice(b"\\t"),
            0x0D => out.extend_from_slice(b"\\r"),
            b if *b < 0x20 || *b == 0x7F => out.extend_from_slice(&[0xEF, 0xBF, 0xBD]),
            _ => out.push(*b),
        }
    }
    String::from_utf8(out.clone()).unwrap_or_else(|_| bytes_to_text(&out))
}

/// Clip one line to cap bytes at a UTF-8 edge.
fn clip_line(s: &str, cap: usize) -> String {
    let b = s.as_bytes();
    if b.len() <= cap {
        return s.to_string();
    }
    let mut n = cap;
    while n > 0 && b[n] >= 0x80 && b[n] < 0xC0 {
        n -= 1;
    }
    let cut = b[..n].to_vec();
    String::from_utf8(cut.clone()).unwrap_or_else(|_| bytes_to_text(&cut))
}

fn is_hex_digit(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn is_f_nibble(b: u8) -> bool {
    b == 0x46 || b == 0x66
}

/// Replace kernel-address patterns with `0xADDR`.
///
/// Redacts `0x`/`0X` runs of 8-16 hex digits and bare
/// 16-hex-digit runs starting with `ffff` (bounded on both
/// sides); shorter values, longer runs, and other hex stay,
/// so offsets, counts, and hashes survive.
fn redact_pointers(s: &str) -> String {
    let raw = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let marker = b"0xADDR";
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if b == 0x30 && i + 1 < raw.len() && (raw[i + 1] == 0x78 || raw[i + 1] == 0x58) {
            let mut j = i + 2;
            while j < raw.len() && is_hex_digit(raw[j]) {
                j += 1;
            }
            if (8..=16).contains(&(j - (i + 2))) {
                out.extend_from_slice(marker);
                i = j;
                continue;
            }
            out.push(b);
            i += 1;
            continue;
        }
        if is_f_nibble(b) && (i == 0 || !is_hex_digit(raw[i - 1])) {
            let mut k = i;
            while k < raw.len() && k < i + 4 && is_f_nibble(raw[k]) {
                k += 1;
            }
            if k == i + 4 {
                let mut m = k;
                while m < raw.len() && m < i + 16 && is_hex_digit(raw[m]) {
                    m += 1;
                }
                if m == i + 16 && (m == raw.len() || !is_hex_digit(raw[m])) {
                    out.extend_from_slice(marker);
                    i = m;
                    continue;
                }
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out.clone()).unwrap_or_else(|_| bytes_to_text(&out))
}

/// Escape, redact addresses, then cap one line at 256 bytes.
fn clean_verifier_line(raw: &[u8]) -> String {
    clip_line(
        &redact_pointers(&escape_line(&bytes_to_text(raw))),
        TAIL_LINE_CAP,
    )
}

/// Clean one structural cause line: escape, redact
/// addresses, then cap at one tail line. A relocation or
/// parse failure's loader Display carries no verifier log,
/// but the text still derives from object bytes, so it gets
/// the same treatment as a tail line — never the full
/// Display.
pub(crate) fn clean_cause_line(text: &str) -> String {
    clip_line(&redact_pointers(&escape_line(text)), TAIL_LINE_CAP)
}

/// Last 4 non-empty verifier lines, redacted, capped.
///
/// A truncated log gains the fixed first line naming the
/// 64 KiB cut; each kept line holds at most 256 bytes.
pub fn verifier_tail(log: &[u8], truncated: bool) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for b in log {
        if *b == 0x0A {
            if !cur.is_empty() {
                lines.push(clean_verifier_line(&cur));
                cur.clear();
            }
        } else {
            cur.push(*b);
        }
    }
    if !cur.is_empty() {
        lines.push(clean_verifier_line(&cur));
    }
    let mut out: Vec<String> = Vec::new();
    if truncated {
        out.push(format!("verifier log truncated at {DIAG_LOG_CAP} bytes"));
    }
    let mut start = 0;
    if lines.len() > TAIL_LINES {
        start = lines.len() - TAIL_LINES;
    }
    for line in lines.iter().skip(start) {
        out.push(line.clone());
    }
    out
}

/// Explicit diagnostic-replay outcome.
///
/// Aya structural failures (relocation, object parse)
/// carry neither errno nor verifier text, so an empty
/// replay errno cannot mean the replay loaded: only this
/// status says so. (The Mojo bridge attaches a numeric
/// code to every failure, which is why its empty-errno
/// inference holds there and cannot hold here.)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReplayStatus {
    /// The replay object and its programs loaded.
    Loaded,
    /// The replay failed or refused before loading. The
    /// fail-closed default: an unknown replay never reads
    /// as loaded.
    #[default]
    Failed,
}

/// One load replay: errno name plus verifier tail lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadDiag {
    /// Errno name; empty when the replay failure carries none.
    pub errno: String,
    /// Verifier tail lines on failure.
    pub lines: Vec<String>,
    /// Explicit outcome: empty errno no longer means loaded.
    pub status: ReplayStatus,
}

/// One object load attempt: state, errno name, detail.
///
/// Passive runs leave `load` empty; the load-check verb
/// fills one entry per requested capability without
/// attaching. `lines` carries the verifier tail on
/// failure; it renders into capability evidence, never
/// into the load entry itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadResult {
    /// Object kind label.
    pub object: String,
    /// `loaded`, `failed`, or `skipped`.
    pub state: String,
    /// Errno name; empty unless failed.
    pub errno: String,
    /// Clipped failure detail.
    pub detail: String,
    /// Verifier tail lines on failure.
    pub lines: Vec<String>,
}

impl Default for LoadResult {
    fn default() -> Self {
        Self {
            object: String::new(),
            state: "skipped".to_string(),
            errno: String::new(),
            detail: String::new(),
            lines: Vec::new(),
        }
    }
}

/// One object to load: channel kind, ELF bytes, programs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadTarget {
    /// Channel kind: `attempt`, `lifecycle`, or `copy`.
    pub kind: String,
    /// Object bytes.
    pub elf: Vec<u8>,
    /// Program names for load diagnostics.
    pub programs: Vec<String>,
}

/// Ring name for a load kind; unknown kinds pass through and
/// fail open with an unknown-ring refusal.
fn ring_for_kind(kind: &str) -> &str {
    match kind {
        "attempt" => "mv_attempts",
        "lifecycle" => "mv_lifecycle",
        "copy" => "mv_copies",
        _ => kind,
    }
}

/// First syscall errno walking the error source chain, if any.
pub(crate) fn errno_from_chain(mut err: &(dyn std::error::Error + 'static)) -> Option<i32> {
    loop {
        if let Some(raw) = err
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
        {
            return Some(raw);
        }
        err = err.source()?;
    }
}

/// Verifier log carried in a pinned-loader Display message, if any.
///
/// The loader renders load failures as `... syscall returned
/// {io_error}. Verifier output: {log}`; the marker is stable
/// under the pinned loader version, and OS error text can
/// never contain it. Object-controlled names CAN contain it,
/// so only [`verifier_log_from_error`] calls this, behind the
/// error-kind gate.
fn verifier_log_from_display(message: &str) -> Option<&str> {
    message
        .split_once(". Verifier output: ")
        .map(|(_, log)| log)
}

/// First error-chain level carrying a genuine kernel verifier
/// log, if any: only [`ProgramError::LoadError`] (program
/// loads) and [`BtfError::LoadError`] (object BTF loads) render
/// one, each with its syscall errno as the source. Every other
/// loader failure — parse, relocation, map, section — is
/// structural: its Display embeds object-controlled names, so
/// any verifier marker in it is smuggled text, never a log. The
/// discriminator is the loader error taxonomy (type plus
/// variant at each chain level), never the message text: the
/// text is the attack surface.
fn verifier_log_carrier<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(program) = err.downcast_ref::<ProgramError>()
            && matches!(program, ProgramError::LoadError { .. })
        {
            return Some(err);
        }
        if let Some(btf) = err.downcast_ref::<BtfError>()
            && matches!(btf, BtfError::LoadError { .. })
        {
            return Some(err);
        }
        current = err.source();
    }
    None
}

/// Verifier log carried by a genuine load error, if any.
///
/// The marker split alone cannot tell a kernel log from a
/// hostile object name echoing the loader's own wording, so the
/// split reads the proven carrier's own Display — never a
/// wrapper's: structural errors always yield `None` here,
/// however log-shaped their Display reads.
pub(crate) fn verifier_log_from_error(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    let carrier = verifier_log_carrier(error)?;
    verifier_log_from_display(&carrier.to_string()).map(str::to_string)
}

/// Reload one object for its verifier log; never attaches.
///
/// Loads the object with verbose log capture, then loads the
/// named programs without attaching; on failure names the
/// errno and tails the failing program's log. Every path
/// releases the object; nothing attaches. Unknown program
/// names skip. The loader grows its log buffer internally, so
/// the tail never carries a truncation marker. The outcome is
/// explicit: a structural replay failure (relocation, parse,
/// gate refusal) leaves the errno empty with status failed,
/// never loaded. The replay shares the session's CO-RE
/// precondition: one sysfs BTF read, a fail-closed refusal
/// for relocation-carrying objects when it fails, and that
/// same parsed BTF handed to the loader. It also shares the
/// session's declared-map gate for its channel, so a renegade
/// object the verdict sent here on a BTF outage cannot
/// allocate on replay.
pub fn diagnose_load(elf: &[u8], programs: &[String]) -> LoadDiag {
    let mut out = LoadDiag::default();
    let pre = core_precondition(elf);
    if pre.relocations && pre.btf.is_none() {
        // The BTF read's own errno names the failure; a
        // corrupt (non-errno) blob reads as invalid input.
        out.errno = pre
            .read_errno
            .map(|raw| errno_name(0 - raw))
            .unwrap_or_else(|| "EINVAL".to_string());
        return out;
    }
    // Geometry gate: the verdict's CO-RE check returns before
    // the declared gate, so a BTF outage at verdict time sends
    // renegade objects here; the replay enforces the same channel
    // rule before allocating (a channel-blind replay keeps the
    // ring abuse cap). Status stays failed with an empty errno,
    // like other structural replay refusals (garbage input
    // behaves the same way).
    if let Some(declared) = declared_map_specs(elf)
        && check_replay_maps(channel_for_programs(programs), &declared).is_err()
    {
        return out;
    }
    let mut loader = EbpfLoader::new();
    loader.verifier_log_level(VerifierLogLevel::VERBOSE);
    loader.btf(pre.btf.as_ref());
    let mut bpf = match loader.load(elf) {
        Ok(bpf) => bpf,
        Err(e) => {
            if let Some(raw) = errno_from_chain(&e) {
                out.errno = errno_name(0 - raw);
            }
            if let Some(log) = verifier_log_from_error(&e) {
                let tail = verifier_tail(log.as_bytes(), false);
                if !tail.is_empty() {
                    out.lines = tail;
                }
            }
            return out;
        }
    };
    // A maps-only replay can never see a verifier rejection: load
    // the named programs too, still without attaching. The
    // status starts failed, so only a replay that loads
    // everything reports loaded.
    if let Err(failure) =
        diagnose_program_loads(&mut bpf, programs, pre.btf.as_ref(), pre.read_errno)
    {
        // A corrupt (non-errno) BTF blob reads as invalid input.
        out.errno = failure
            .errno
            .map(|raw| errno_name(0 - raw))
            .unwrap_or_else(|| "EINVAL".to_string());
        if let Some(log) = failure.log.as_ref() {
            let tail = verifier_tail(log.as_bytes(), false);
            if !tail.is_empty() {
                out.lines = tail;
            }
        }
    } else {
        out.status = ReplayStatus::Loaded;
    }
    out
}

/// Load every object without attaching; report each.
///
/// Probes every verdict the way record loads it (maps, then
/// programs through the verifier), keeping earlier loads open
/// in input (record) order so the kernel charges the same peak
/// as record, then releases all. A failed verdict replays once
/// for the tail in `lines`; the replay errno substitutes for
/// the verdict errno the session swallows, and a replay whose
/// status is loaded appends the fixed suffix to the verdict
/// detail.
/// Static geometry refusals skip the replay: no kernel failure
/// to diagnose. Map sizes are the objects' declared sizes.
/// Nothing attaches.
pub fn load_check(objects: &[LoadTarget]) -> Vec<LoadResult> {
    let mut out: Vec<LoadResult> = Vec::new();
    let mut sessions: Vec<Option<Session>> = Vec::new();
    for target in objects {
        let mut res = LoadResult {
            object: target.kind.clone(),
            ..Default::default()
        };
        match Session::open(&target.elf, ring_for_kind(&target.kind)) {
            Ok(sess) => {
                sessions.push(Some(sess));
                res.state = String::new();
            }
            Err(e) => {
                sessions.push(None);
                res.state = "failed".to_string();
                res.detail = clip_line(
                    &format!("cannot open {} object: {e}", target.kind),
                    DETAIL_CAP,
                );
            }
        }
        out.push(res);
    }
    for (i, target) in objects.iter().enumerate() {
        let Some(sess) = sessions[i].as_mut() else {
            continue;
        };
        let verdict = match sess.load() {
            Ok(()) => sess.load_programs(),
            Err(error) => Err(error),
        };
        match verdict {
            Ok(()) => {
                out[i].state = "loaded".to_string();
            }
            Err(e) => {
                out[i].state = "failed".to_string();
                out[i].detail = clip_line(&e.to_string(), DETAIL_CAP);
                if matches!(e, SessionError::Geometry(_)) {
                    // Static gate refusal: no kernel failure to
                    // diagnose, and replaying would re-attempt the
                    // refused allocation.
                    continue;
                }
                let diag = diagnose_load(&target.elf, &target.programs);
                out[i].errno = diag.errno.clone();
                out[i].lines = diag.lines.clone();
                if diag.status == ReplayStatus::Loaded {
                    out[i].detail = clip_line(
                        &format!("{}; diagnostic replay loaded", out[i].detail),
                        DETAIL_CAP,
                    );
                }
            }
        }
    }
    for sess in sessions.iter_mut().flatten() {
        let _ = sess.close();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        LoadTarget, ReplayStatus, diagnose_load, errno_name, load_check, load_code_for,
        load_refusal_code, parse_load_refusal, segment_is_link_phase, verifier_tail,
    };
    use crate::platform::test_support::repo_root;

    #[test]
    fn errno_names() {
        assert_eq!(errno_name(-1), "EPERM");
        assert_eq!(errno_name(-2), "ENOENT");
        assert_eq!(errno_name(-7), "E2BIG");
        assert_eq!(errno_name(-12), "ENOMEM");
        assert_eq!(errno_name(-13), "EACCES");
        assert_eq!(errno_name(-16), "EBUSY");
        assert_eq!(errno_name(-22), "EINVAL");
        assert_eq!(errno_name(-28), "ENOSPC");
        assert_eq!(errno_name(-38), "ENOSYS");
        assert_eq!(errno_name(-95), "EOPNOTSUPP");
        assert_eq!(errno_name(-524), "ENOTSUPP");
        assert_eq!(errno_name(-99), "errno -99");
    }

    #[test]
    fn load_code_for_table() {
        assert_eq!(load_code_for("EPERM"), "load-eperm");
        assert_eq!(load_code_for("ENOMEM"), "load-enomem");
        assert_eq!(load_code_for("EINVAL"), "verifier-rejected");
        assert_eq!(load_code_for("EACCES"), "verifier-rejected");
        assert_eq!(load_code_for("EOPNOTSUPP"), "load-failed");
        assert_eq!(load_code_for(""), "load-failed");
    }

    fn load_msg(code: i32) -> String {
        format!("op=2 domain=2 code={code}: object load failed")
    }

    #[test]
    fn refusal_code_table() {
        assert_eq!(load_refusal_code(&load_msg(-1)), "load-eperm");
        assert_eq!(load_refusal_code(&load_msg(-12)), "load-enomem");
        assert_eq!(load_refusal_code(&load_msg(-22)), "verifier-rejected");
        assert_eq!(load_refusal_code(&load_msg(-13)), "verifier-rejected");
        assert_eq!(load_refusal_code(&load_msg(-95)), "load-failed");
        // Operations outside load/attach stay unclassified.
        assert_eq!(load_refusal_code("op=4 domain=2 code=-1: x"), "");
        // Positive codes stay unclassified.
        assert_eq!(load_refusal_code(&load_msg(3)), "");
        // Undiagnosed text stays unclassified.
        assert_eq!(load_refusal_code("lmb_load: object load failed"), "");
        // The first load/attach segment wins inside a join.
        let both = format!("ch0 op=4 domain=2 code=-1: x; ch1 {}", load_msg(-1));
        assert_eq!(load_refusal_code(&both), "load-eperm");
        // A colon ends the code segment too.
        assert_eq!(
            load_refusal_code("ch0 op=2 domain=2 code=-22: object load failed"),
            "verifier-rejected"
        );
        // Out-of-range magnitudes stay unclassified.
        assert_eq!(load_refusal_code(&load_msg(-5000)), "");
        assert_eq!(load_refusal_code("op=2 domain=2 code=-0 x"), "");
    }

    /// Attach-path nested program-load refusal: the loader
    /// verifies programs while attaching, so a verifier
    /// rejection surfaces as an op=3 attach failure.
    fn attach_nested_msg() -> String {
        "attach: ch2 op=3 domain=2 code=-13 EACCES: verifier rejected, see log: copy channel program `mv_bounce`: load for swiotlb_bounce failed: Permission denied (os error 13)".to_string()
    }

    /// Ordinary attach-path link failure with the same errno.
    fn attach_link_msg() -> String {
        "attach: ch2 op=3 domain=2 code=-13 EACCES: verifier rejected, see log: copy channel program `mv_bounce`: attach to swiotlb_bounce failed: Permission denied (os error 13)".to_string()
    }

    /// Load-phase refusal with the same errno.
    fn load_phase_msg() -> String {
        "load: ch0 op=2 domain=2 code=-13 EACCES: verifier rejected, see log: attempt channel: load failed: Permission denied (os error 13)".to_string()
    }

    #[test]
    fn attach_nested_load_rejection_classifies() {
        // The attach-path nested load refusal carries the
        // load errno's code, agreeing with the load-check
        // doctor's verdict on the same errno.
        assert_eq!(load_refusal_code(&attach_nested_msg()), "verifier-rejected");
        assert_eq!(load_code_for("EACCES"), "verifier-rejected");
    }

    #[test]
    fn attach_link_failure_same_errno_classifies() {
        // Classification keys on the errno, not on nested-load
        // wording: an ordinary link failure with the same
        // errno carries the same code.
        assert_eq!(load_refusal_code(&attach_link_msg()), "verifier-rejected");
    }

    #[test]
    fn load_phase_refusal_classifies() {
        // The load-phase precedent the attach path mirrors.
        assert_eq!(load_refusal_code(&load_phase_msg()), "verifier-rejected");
    }

    #[test]
    fn attach_errno_table_mirrors_load() {
        // The attach path shares the load errno table exactly,
        // so record and the load-check doctor agree per errno.
        assert_eq!(load_refusal_code("op=3 domain=2 code=-1: x"), "load-eperm");
        assert_eq!(load_code_for("EPERM"), "load-eperm");
        assert_eq!(
            load_refusal_code("op=3 domain=2 code=-12: x"),
            "load-enomem"
        );
        assert_eq!(load_code_for("ENOMEM"), "load-enomem");
        assert_eq!(
            load_refusal_code("op=3 domain=2 code=-95: x"),
            "load-failed"
        );
        assert_eq!(load_code_for("EOPNOTSUPP"), "load-failed");
        // The first load/attach segment wins inside a join.
        assert_eq!(
            load_refusal_code("ch2 op=3 domain=2 code=-13: x; ch0 op=2 domain=2 code=-1: y"),
            "verifier-rejected"
        );
    }

    #[test]
    fn other_op_refusals_stay_unclassified() {
        // Every retired op outside load/attach keeps its
        // codeless shape, whatever errno rides along.
        for op in [1, 4, 5, 6, 7, 9, 10] {
            let msg = format!("op={op} domain=2 code=-13: x");
            assert_eq!(load_refusal_code(&msg), "", "op={op} classifies");
        }
        // Positive and out-of-range attach codes stay out too.
        assert_eq!(load_refusal_code("op=3 domain=2 code=3: x"), "");
        assert_eq!(load_refusal_code("op=3 domain=2 code=-5000: x"), "");
        assert_eq!(load_refusal_code("op=3 domain=2 code=-0 x"), "");
    }

    #[test]
    fn forged_op_in_free_text_stays_codeless() {
        // "noop=3 ..." contains "op=3 " but starts no segment
        // header: only a bare or channel-tagged op key counts.
        assert_eq!(
            load_refusal_code("op=4 domain=2: noop=3 domain=2 code=-13: poll detail"),
            ""
        );
    }

    #[test]
    fn forged_op_does_not_override_genuine_header() {
        // The forged detail hit must not outrank a genuine later
        // header: the genuine op-2 errno decides.
        assert_eq!(
            load_refusal_code(
                "op=4 domain=2: noop=3 domain=2 code=-13: poll detail; ch0 op=2 domain=2 code=-1: load failed"
            ),
            "load-eperm"
        );
    }

    #[test]
    fn detail_code_without_header_slot_stays_codeless() {
        // A code past the header colon is detail text, never a
        // field: no header slot, no classification.
        assert_eq!(load_refusal_code("op=3 domain=2: detail code=-13: x"), "");
        assert_eq!(
            load_refusal_code("op=2 domain=2: code=13: detail code=-13: x"),
            ""
        );
    }

    #[test]
    fn header_slot_decides_alone() {
        // The header slot is the only vote: a valid header code
        // classifies whatever detail follows, and an invalid
        // header code leaves the segment codeless — detail codes
        // neither override nor rescue.
        assert_eq!(
            load_refusal_code("op=2 domain=2 code=-13: x code=-1: y"),
            "verifier-rejected"
        );
        assert_eq!(
            load_refusal_code("op=2 domain=2 code=-99999: x code=-13: y"),
            ""
        );
    }

    #[test]
    fn overlong_digit_run_rejected_without_overflow() {
        // Digit accumulation bounds before arithmetic: i64::MIN's
        // magnitude and longer runs reject on length instead of
        // overflowing in debug builds.
        assert_eq!(
            load_refusal_code("op=2 domain=2 code=-9223372036854775808: x"),
            ""
        );
        assert_eq!(
            load_refusal_code("op=3 domain=2 code=-99999999999999999999: x"),
            ""
        );
        assert_eq!(load_refusal_code("op=2 domain=2 code=-1234567: x"), "");
    }

    #[test]
    fn untagged_header_shaped_text_stays_codeless() {
        // A header shape that follows neither the string start
        // nor a channel tag is detail text: replay tails join
        // with newlines and loader detail with spaces, neither
        // of which opens a segment.
        assert_eq!(
            load_refusal_code("op=4 domain=2: x\nop=2 domain=2 code=-1: y"),
            ""
        );
        assert_eq!(
            load_refusal_code("op=4 domain=2: x op=2 domain=2 code=-1: y"),
            ""
        );
    }

    #[test]
    fn non_loader_domain_stays_codeless() {
        // The producer only writes domain=2: neighboring domains
        // and domain prefixes with trailing digits carry no slot.
        assert_eq!(load_refusal_code("op=2 domain=1 code=-1: x"), "");
        assert_eq!(load_refusal_code("op=2 domain=20 code=-1: x"), "");
    }

    #[test]
    fn first_header_wins_in_either_join_order() {
        // Earliest valid header wins whichever op leads: the
        // mirror of the committed op-3-first join pin.
        assert_eq!(
            load_refusal_code("ch0 op=2 domain=2 code=-13: y; ch2 op=3 domain=2 code=-1: x"),
            "verifier-rejected"
        );
    }

    #[test]
    fn channel_tag_without_structural_boundary_stays_codeless() {
        // A channel tag opens a header only at a structural
        // boundary (string start, a "; " join, or a ": " verb
        // prefix): free text gluing "chN " ahead of a header
        // shape — a hostile map name, a replay tail — must not
        // forge a classified segment.
        assert_eq!(
            load_refusal_code("op=4 domain=2: x fooch2 op=3 domain=2 code=-13: y"),
            ""
        );
        assert_eq!(
            load_refusal_code("op=4 domain=2: x\nch0 op=2 domain=2 code=-1: y"),
            ""
        );
        assert_eq!(
            load_refusal_code("op=4 domain=2: x\tch1 op=2 domain=2 code=-13: y"),
            ""
        );
    }

    #[test]
    fn structural_channel_boundaries_still_open_headers() {
        // Every genuine producer shape keeps classifying: a bare
        // tag at the start, the collector verb prefix, a "; "
        // multi-segment join, and the untagged op key at the
        // string start.
        assert_eq!(
            load_refusal_code("ch2 op=3 domain=2 code=-13: x"),
            "verifier-rejected"
        );
        assert_eq!(
            load_refusal_code("attach: ch2 op=3 domain=2 code=-13: x"),
            "verifier-rejected"
        );
        assert_eq!(
            load_refusal_code("ch0 op=2 domain=2: x; ch2 op=3 domain=2 code=-13: y"),
            "verifier-rejected"
        );
        assert_eq!(
            load_refusal_code("op=2 domain=2 code=-13: x"),
            "verifier-rejected"
        );
        // A rollback note still never opens one: its channel
        // carries a colon, never the tag's trailing space.
        assert_eq!(
            load_refusal_code("ch0 op=2 domain=2: x; rollback ch2: op=3 domain=2 code=-13: y"),
            ""
        );
    }

    #[test]
    fn parse_carries_code_channel_op_and_phase() {
        // The classifying header's tag blames the channel, its op
        // key names the operation, and its site wording names the
        // phase: nested loads are load-phase, ordinary links are
        // link-phase, load-phase refusals are op 2.
        let nested = parse_load_refusal(&attach_nested_msg()).expect("nested parses");
        assert_eq!(nested.code, "verifier-rejected");
        assert_eq!(nested.channel, 2);
        assert_eq!(nested.op, 3);
        assert!(!nested.link_phase);
        let link = parse_load_refusal(&attach_link_msg()).expect("link parses");
        assert_eq!(link.code, "verifier-rejected");
        assert_eq!(link.channel, 2);
        assert_eq!(link.op, 3);
        assert!(link.link_phase);
        let load = parse_load_refusal(&load_phase_msg()).expect("load parses");
        assert_eq!(load.code, "verifier-rejected");
        assert_eq!(load.channel, 0);
        assert_eq!(load.op, 2);
        assert!(!load.link_phase);
        // Codeless diagnostics parse to nothing at all.
        assert_eq!(
            parse_load_refusal(
                "load: ch0 op=2 domain=2: attempt channel: unexpected map extra: ch2 note code=-13"
            ),
            None
        );
        assert_eq!(parse_load_refusal("tracefs hidden"), None);
    }

    #[test]
    fn parse_channel_follows_the_classifying_header() {
        // The blamed channel is the classifying header's own tag:
        // a codeless first header votes nothing, an untagged
        // header replays attempt, and out-of-range tags stay 0.
        let join = parse_load_refusal("ch0 op=2 domain=2: x; ch2 op=3 domain=2 code=-13: y")
            .expect("join parses");
        assert_eq!(join.channel, 2);
        let untagged = parse_load_refusal("op=2 domain=2 code=-13: x").expect("untagged parses");
        assert_eq!(untagged.channel, 0);
        let ch0 = parse_load_refusal("load: ch0 op=2 domain=2 code=-1: x").expect("ch0 parses");
        assert_eq!(ch0.channel, 0);
        let wide = parse_load_refusal("ch12 op=2 domain=2 code=-13: x").expect("wide tag parses");
        assert_eq!(wide.channel, 0);
        // Two errno'd segments: the first classifying header —
        // the one whose errno selects the code — blames.
        let both = parse_load_refusal(
            "attach: ch2 op=3 domain=2 code=-13: x; ch1 op=2 domain=2 code=-13: y",
        )
        .expect("double parses");
        assert_eq!(both.code, "verifier-rejected");
        assert_eq!(both.channel, 2);
    }

    #[test]
    fn link_phase_reads_only_the_blamed_segment() {
        // The site marker decides: link wording votes link, load
        // wording votes load.
        assert!(segment_is_link_phase(
            " EACCES: verifier rejected, see log: copy channel program `mv_bounce`: attach to swiotlb_bounce failed: Permission denied (os error 13)"
        ));
        assert!(!segment_is_link_phase(
            " EACCES: verifier rejected, see log: copy channel program `mv_bounce`: load for swiotlb_bounce failed: Permission denied (os error 13)"
        ));
        // Past a join or a newline nothing votes: rollback notes
        // and replay tails cannot flip the phase.
        assert!(!segment_is_link_phase(
            " EACCES: x: load failed: y; rollback: z: attach to w failed: v"
        ));
        assert!(!segment_is_link_phase(
            " EACCES: x: load failed: y\nch2: attach to w failed: v"
        ));
        // The marker needs its site and its failure: fragments
        // stay load-phase.
        assert!(!segment_is_link_phase(" EACCES: x: attach to w: v"));
        assert!(!segment_is_link_phase(" EACCES: x: attach to"));
    }

    fn log_bytes(lines: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for line in lines {
            out.extend_from_slice(line.as_bytes());
            out.push(0x0A);
        }
        out
    }

    #[test]
    fn tail_truncated() {
        let lines = vec![
            "line1", "line2", "line3", "line4", "line5", "", "line6", "line7", "line8", "line9",
            "line10",
        ];
        let tail = verifier_tail(&log_bytes(&lines), true);
        assert_eq!(tail.len(), 5);
        assert_eq!(tail[0], "verifier log truncated at 65536 bytes");
        assert_eq!(tail[1], "line7");
        assert_eq!(tail[2], "line8");
        assert_eq!(tail[3], "line9");
        assert_eq!(tail[4], "line10");
        let mut wide = vec![0x41u8; 300];
        wide.push(0x0A);
        let cut = verifier_tail(&wide, false);
        assert_eq!(cut.len(), 1);
        assert_eq!(cut[0].len(), 256);
        let dirty = b"l8\x07x\n".to_vec();
        let clean = verifier_tail(&dirty, false);
        assert_eq!(clean.len(), 1);
        assert_eq!(clean[0].as_bytes(), b"l8\xef\xbf\xbdx");
    }

    #[test]
    fn tail_redacts_pointers() {
        let lines = vec![
            "1: R2_w=0xffff888012345678",
            "2: imm=0xFFFFFFFF81234567 off=0x1234",
            "3: bare ffff888012345678 and hash deadbeef01",
            "4: short 0x1234567 kept, long 0x123456789abcdef01 kept",
        ];
        let tail = verifier_tail(&log_bytes(&lines), false);
        assert_eq!(tail.len(), 4);
        assert_eq!(tail[0], "1: R2_w=0xADDR");
        assert_eq!(tail[1], "2: imm=0xADDR off=0x1234");
        assert_eq!(tail[2], "3: bare 0xADDR and hash deadbeef01");
        assert_eq!(
            tail[3],
            "4: short 0x1234567 kept, long 0x123456789abcdef01 kept"
        );
        for line in &tail {
            assert!(!line.contains("ffff8880"));
            assert!(!line.contains("FFFFFFFF"));
        }
        let mut wide = b"x=0xffff888012345678 pad:".to_vec();
        wide.extend_from_slice(&vec![0x41u8; 300]);
        wide.push(0x0A);
        let cut = verifier_tail(&wide, false);
        assert_eq!(cut.len(), 1);
        assert_eq!(cut[0].len(), 256);
        assert!(!cut[0].contains("ffff8880"));
        assert!(cut[0].contains("0xADDR"));
    }

    fn attempt_target() -> LoadTarget {
        let elf = crate::platform::runtime::embedded_object("attempt")
            .expect("embedded attempt")
            .to_vec();
        LoadTarget {
            kind: "attempt".to_string(),
            elf,
            programs: vec!["mv_swiotlb_attempt".to_string()],
        }
    }

    #[test]
    fn check_eperm_unprivileged() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIP check_eperm_unprivileged: running as root");
            return;
        }
        let results = load_check(&[attempt_target()]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert_eq!(results[0].errno, "EPERM");
    }

    #[test]
    fn check_garbage_elf_fails_open() {
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf: vec![0x7F, b'E', b'L', b'F', 9, 9, 9, 9],
            programs: vec!["mv_swiotlb_attempt".to_string()],
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert!(results[0].detail.contains("cannot open"));
        assert!(results[0].lines.is_empty());
    }

    #[test]
    fn verifier_log_extraction_gates_on_error_kind() {
        // The replay's extractor shares the split's gate: a real
        // `LoadError` passes its kernel log through, while a
        // structural error echoing the marker yields nothing —
        // else the replay would list forged lines as doctor
        // evidence.
        use super::verifier_log_from_error;
        let genuine = aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(22),
            verifier_log: aya_obj::VerifierLog::new("0: R1=ctx\n1: exit\n".to_string()),
        };
        assert_eq!(
            verifier_log_from_error(&genuine).as_deref(),
            Some("0: R1=ctx\n1: exit\n")
        );
        let smuggled = aya::EbpfError::ParseError(aya_obj::ParseError::SymbolNotFound {
            name: "test. Verifier output: 0: invalid register R9\n1: exit".to_string(),
        });
        assert_eq!(verifier_log_from_error(&smuggled), None);
    }

    #[test]
    fn diagnose_garbage_elf_has_no_errno() {
        let diag = diagnose_load(&[0u8; 16], &["mv_swiotlb_attempt".to_string()]);
        assert_eq!(diag.errno, "");
        assert_eq!(diag.status, ReplayStatus::Failed);
    }

    /// File range of the named section, via the ELF section table.
    fn section_range(elf: &[u8], want: &str) -> (usize, usize) {
        let shoff = u64::from_le_bytes(elf[0x28..0x30].try_into().expect("shoff")) as usize;
        let shentsize = u16::from_le_bytes(elf[0x3a..0x3c].try_into().expect("shentsize")) as usize;
        let shnum = u16::from_le_bytes(elf[0x3c..0x3e].try_into().expect("shnum")) as usize;
        let shstrndx = u16::from_le_bytes(elf[0x3e..0x40].try_into().expect("shstrndx")) as usize;
        let shstr = shoff + shstrndx * shentsize;
        let str_off =
            u64::from_le_bytes(elf[shstr + 24..shstr + 32].try_into().expect("str")) as usize;
        let str_len =
            u64::from_le_bytes(elf[shstr + 32..shstr + 40].try_into().expect("len")) as usize;
        let strtab = &elf[str_off..str_off + str_len];
        for index in 0..shnum {
            let header = shoff + index * shentsize;
            let name_off =
                u32::from_le_bytes(elf[header..header + 4].try_into().expect("name")) as usize;
            let tail = &strtab[name_off..];
            let end = tail.iter().position(|byte| *byte == 0).unwrap_or(0);
            if &tail[..end] == want.as_bytes() {
                let off = u64::from_le_bytes(elf[header + 24..header + 32].try_into().expect("off"))
                    as usize;
                let len = u64::from_le_bytes(elf[header + 32..header + 40].try_into().expect("len"))
                    as usize;
                return (off, len);
            }
        }
        panic!("no {want} section");
    }

    /// Size of one BTF type record at `at`: 12 header bytes plus the
    /// kind's trailing array.
    fn btf_type_len(elf: &[u8], at: usize) -> usize {
        let info = u32::from_le_bytes(elf[at + 4..at + 8].try_into().expect("info"));
        let kind = (info >> 24) & 31;
        let vlen = (info & 0xFFFF) as usize;
        12 + match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 6 | 15 | 16 => vlen * 12,
            5 => vlen * 8,
            13 => vlen * 8,
            19 => vlen * 16,
            _ => 0,
        }
    }

    /// `ok.o` with every 8 MiB BTF array length widened to 2 GiB:
    /// sections and programs untouched, the ring declaration
    /// oversized. Returns the patched bytes plus the patched count.
    fn oversize_ring_elf() -> (Vec<u8>, usize) {
        let path = repo_root().join("tests/fixtures/elf/ok.o");
        let mut elf = std::fs::read(&path).expect("read ok.o fixture");
        let (off, _) = section_range(&elf, ".BTF");
        let magic = u16::from_le_bytes(elf[off..off + 2].try_into().expect("magic"));
        assert_eq!(magic, 0xEB9F, "BTF magic");
        let hdr = u32::from_le_bytes(elf[off + 4..off + 8].try_into().expect("hdr")) as usize;
        let type_off =
            u32::from_le_bytes(elf[off + 8..off + 12].try_into().expect("toff")) as usize;
        let type_len =
            u32::from_le_bytes(elf[off + 12..off + 16].try_into().expect("tlen")) as usize;
        let mut patched = 0;
        let mut at = off + hdr + type_off;
        let end = at + type_len;
        while at + 12 <= end {
            let info = u32::from_le_bytes(elf[at + 4..at + 8].try_into().expect("info"));
            if (info >> 24) & 31 == 3 {
                let len_at = at + 20;
                let len = u32::from_le_bytes(elf[len_at..len_at + 4].try_into().expect("nelems"));
                if len == 8_388_608 {
                    elf[len_at..len_at + 4].copy_from_slice(&2_147_483_648u32.to_le_bytes());
                    patched += 1;
                }
            }
            at += btf_type_len(&elf, at);
        }
        (elf, patched)
    }

    #[test]
    fn check_oversize_ring_refused_before_load() {
        // A real object whose only sin is a 2 GiB ring declaration:
        // the verdict refuses naming the ring, with no errno and
        // no replay — the refusal is static, before any syscall
        // (unprivileged runs see Geometry, not EPERM).
        let (elf, patched) = oversize_ring_elf();
        assert!(patched >= 1, "must widen at least the ring array");
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf,
            programs: vec!["mv_swiotlb_attempt".to_string()],
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert!(
            results[0].detail.contains("mv_attempts"),
            "refusal must name the ring, got: {}",
            results[0].detail
        );
        assert_eq!(results[0].errno, "");
        assert!(results[0].lines.is_empty());
        assert!(
            !results[0].detail.contains("diagnostic replay loaded"),
            "geometry refusals skip the replay, got: {}",
            results[0].detail
        );
    }

    /// `ok.o` with the 6-entry `mv_counts` BTF array length widened
    /// to 2 GiB entries: sections and programs untouched, one
    /// non-ring declaration oversized. Returns the patched bytes
    /// plus the patched count.
    fn oversize_counts_elf() -> (Vec<u8>, usize) {
        let path = repo_root().join("tests/fixtures/elf/ok.o");
        let mut elf = std::fs::read(&path).expect("read ok.o fixture");
        let (off, _) = section_range(&elf, ".BTF");
        let magic = u16::from_le_bytes(elf[off..off + 2].try_into().expect("magic"));
        assert_eq!(magic, 0xEB9F, "BTF magic");
        let hdr = u32::from_le_bytes(elf[off + 4..off + 8].try_into().expect("hdr")) as usize;
        let type_off =
            u32::from_le_bytes(elf[off + 8..off + 12].try_into().expect("toff")) as usize;
        let type_len =
            u32::from_le_bytes(elf[off + 12..off + 16].try_into().expect("tlen")) as usize;
        let mut patched = 0;
        let mut at = off + hdr + type_off;
        let end = at + type_len;
        while at + 12 <= end {
            let info = u32::from_le_bytes(elf[at + 4..at + 8].try_into().expect("info"));
            if (info >> 24) & 31 == 3 {
                let len_at = at + 20;
                let len = u32::from_le_bytes(elf[len_at..len_at + 4].try_into().expect("nelems"));
                if len == 6 {
                    elf[len_at..len_at + 4].copy_from_slice(&2_147_483_648u32.to_le_bytes());
                    patched += 1;
                }
            }
            at += btf_type_len(&elf, at);
        }
        (elf, patched)
    }

    #[test]
    fn replay_refuses_oversize_nonring_map() {
        // A real object whose only sin is a 2 GiB `mv_counts`
        // declaration: the ring-only cap admits it, but the replay
        // shares the session's channel gate and refuses before
        // allocating — empty errno, no lines. The refusal is
        // userspace, so it holds on every privilege; pre-fix the
        // replay proceeded to the loader (EPERM unprivileged).
        use crate::bpf::session::declared_map_specs;
        let (elf, patched) = oversize_counts_elf();
        assert_eq!(patched, 1, "must widen exactly the counts array");
        let declared = declared_map_specs(&elf).expect("patched object must parse");
        let counts = declared
            .iter()
            .find(|row| row.name == "mv_counts")
            .expect("patched object declares mv_counts");
        assert_eq!(counts.max_entries, 2_147_483_648);
        let diag = diagnose_load(&elf, &["mv_swiotlb_attempt".to_string()]);
        assert_eq!(diag.errno, "");
        assert!(diag.lines.is_empty());
        assert_eq!(diag.status, ReplayStatus::Failed);
    }

    #[test]
    fn check_drifted_table_refused_before_load() {
        // badmap.o opens (right sections) but declares mv_counts
        // with 7 entries: static refusal naming the table, no
        // replay, on every privilege.
        let path = repo_root().join("tests/fixtures/elf/badmap.o");
        let elf = std::fs::read(&path).expect("read badmap.o fixture");
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf,
            programs: vec!["mv_swiotlb_attempt".to_string()],
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert!(
            results[0].detail.contains("mv_counts"),
            "refusal must name the table, got: {}",
            results[0].detail
        );
        assert_eq!(results[0].errno, "");
        assert!(results[0].lines.is_empty());
    }

    /// File range of the first section whose name starts with the
    /// prefix.
    fn section_range_prefix(elf: &[u8], prefix: &str) -> (usize, usize) {
        let shoff = u64::from_le_bytes(elf[0x28..0x30].try_into().expect("shoff")) as usize;
        let shentsize = u16::from_le_bytes(elf[0x3a..0x3c].try_into().expect("shentsize")) as usize;
        let shnum = u16::from_le_bytes(elf[0x3c..0x3e].try_into().expect("shnum")) as usize;
        let shstrndx = u16::from_le_bytes(elf[0x3e..0x40].try_into().expect("shstrndx")) as usize;
        let shstr = shoff + shstrndx * shentsize;
        let str_off =
            u64::from_le_bytes(elf[shstr + 24..shstr + 32].try_into().expect("str")) as usize;
        let str_len =
            u64::from_le_bytes(elf[shstr + 32..shstr + 40].try_into().expect("len")) as usize;
        let strtab = &elf[str_off..str_off + str_len];
        for index in 0..shnum {
            let header = shoff + index * shentsize;
            let name_off =
                u32::from_le_bytes(elf[header..header + 4].try_into().expect("name")) as usize;
            let tail = &strtab[name_off..];
            let end = tail.iter().position(|byte| *byte == 0).unwrap_or(0);
            if tail[..end].starts_with(prefix.as_bytes()) {
                let off = u64::from_le_bytes(elf[header + 24..header + 32].try_into().expect("off"))
                    as usize;
                let len = u64::from_le_bytes(elf[header + 32..header + 40].try_into().expect("len"))
                    as usize;
                return (off, len);
            }
        }
        panic!("no {prefix} section");
    }

    /// Embedded attempt object with its first instruction replaced
    /// by `ja +32767` (a jump out of range): sections, maps, and
    /// programs untouched, so every geometry gate passes and only
    /// the verifier refuses.
    fn verifier_rejected_attempt_elf() -> Vec<u8> {
        let path = env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH");
        let mut elf = std::fs::read(path).expect("read attempt ELF");
        let (off, len) = section_range_prefix(&elf, "tracepoint/");
        assert!(len >= 8, "program section must hold one instruction");
        elf[off..off + 8].copy_from_slice(&[0x05, 0x00, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x00]);
        elf
    }

    #[test]
    fn check_verifier_rejected_control() {
        // The load-check runs the verifier: a geometry-clean object
        // whose program jumps out of range fails with the verifier
        // errno plus a bounded tail — never `loaded`, never a bare
        // geometry refusal. Needs root: only privilege reaches the
        // verifier.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP check_verifier_rejected_control: needs root");
            return;
        }
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf: verifier_rejected_attempt_elf(),
            programs: vec!["mv_swiotlb_attempt".to_string()],
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert_eq!(results[0].errno, "EINVAL");
        assert!(
            !results[0].lines.is_empty() && results[0].lines.len() <= 4,
            "replay must tail the rejection, got: {:?}",
            results[0].lines
        );
        assert!(
            results[0].detail.contains("mv_swiotlb_attempt")
                && results[0].detail.contains("load failed")
                && results[0].detail.contains("(os error 22)"),
            "detail must name the program load failure, got: {}",
            results[0].detail
        );
        assert!(
            !results[0].detail.contains("Verifier output"),
            "detail must never carry the full log, got: {}",
            results[0].detail
        );
    }

    #[test]
    fn check_smaller_ring_reaches_past_precheck() {
        // The shipped object with a 4 MiB ring: smaller than the
        // frozen 8 MiB, so the pre-check admits it. Unprivileged runs
        // then fail at the map syscall (EPERM via the replay); root
        // loads it outright.
        let mut target = attempt_target();
        let (off, len) = section_range(&target.elf, "maps");
        let ring = 8_388_608u32.to_le_bytes();
        let at = target.elf[off..off + len]
            .windows(4)
            .position(|word| word == ring)
            .expect("ring size");
        target.elf[off + at..off + at + 4].copy_from_slice(&4_194_304u32.to_le_bytes());
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(results[0].state, "loaded");
        } else {
            assert_eq!(results[0].state, "failed");
            assert_eq!(results[0].errno, "EPERM");
        }
    }

    /// Minimal attempt-channel ELF that passes the open-time
    /// section check but fails the loader's parse: the
    /// tracepoint section's data range lies beyond EOF, which
    /// the open check never reads but Aya's eager section walk
    /// rejects. Fails like a relocation error: no errno, no
    /// verifier text.
    fn unparseable_attempt_elf() -> Vec<u8> {
        let mut elf = vec![0u8; 280];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        elf[18..20].copy_from_slice(&247u16.to_le_bytes()); // BPF
        elf[0x28..0x30].copy_from_slice(&64u64.to_le_bytes()); // shoff
        elf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        elf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes()); // shnum
        elf[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes()); // shstrndx
        // Section 1: the name table at offset 256.
        elf[128..132].copy_from_slice(&1u32.to_le_bytes()); // sh_name
        elf[132..136].copy_from_slice(&3u32.to_le_bytes()); // STRTAB
        elf[152..160].copy_from_slice(&256u64.to_le_bytes()); // sh_offset
        elf[160..168].copy_from_slice(&24u64.to_le_bytes()); // sh_size
        // Section 2: the tracepoint program, data beyond EOF.
        elf[192..196].copy_from_slice(&11u32.to_le_bytes()); // sh_name
        elf[196..200].copy_from_slice(&1u32.to_le_bytes()); // PROGBITS
        elf[216..224].copy_from_slice(&0x1_0000u64.to_le_bytes()); // sh_offset
        elf[224..232].copy_from_slice(&64u64.to_le_bytes()); // sh_size
        // Name table: "" / ".shstrtab" / "tracepoint/x".
        elf[256..280].copy_from_slice(b"\0.shstrtab\0tracepoint/x\0");
        elf
    }

    #[test]
    fn check_unparseable_object_claims_no_replay_loaded() {
        // The verdict fails in the loader's parse (no errno, no
        // verifier text — the relocation shape); the replay fails
        // the same way. The detail must keep the structural cause
        // and must not claim the replay loaded. Pre-fix the detail
        // read `load refused; diagnostic replay loaded`.
        // Userspace-only: the parse fails before any syscall, so
        // this holds on every privilege.
        let elf = unparseable_attempt_elf();
        let diag = diagnose_load(&elf, &["mv_swiotlb_attempt".to_string()]);
        assert_eq!(diag.errno, "");
        assert!(diag.lines.is_empty());
        assert_eq!(diag.status, ReplayStatus::Failed);
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf,
            programs: vec!["mv_swiotlb_attempt".to_string()],
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert_eq!(results[0].errno, "");
        assert!(results[0].lines.is_empty());
        assert!(
            !results[0].detail.contains("diagnostic replay loaded"),
            "a failed replay must not claim loaded, got: {}",
            results[0].detail
        );
        assert!(
            results[0].detail.contains("error parsing"),
            "the verdict must keep the structural cause, got: {}",
            results[0].detail
        );
    }

    #[test]
    fn diagnose_loaded_object_reports_loaded() {
        // The honest suffix path: a replay that loads everything
        // reports loaded with an empty errno. Needs root: only
        // privilege reaches past map creation.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP diagnose_loaded_object_reports_loaded: needs root");
            return;
        }
        let target = attempt_target();
        let diag = diagnose_load(&target.elf, &target.programs);
        assert_eq!(diag.status, ReplayStatus::Loaded);
        assert_eq!(diag.errno, "");
        assert!(diag.lines.is_empty());
    }
}
