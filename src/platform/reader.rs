// SPDX-License-Identifier: GPL-3.0-or-later
//! Passive evidence reader: live host or recorded fixture.
//!
//! The doctor never loads BPF, never writes the system, and never
//! executes helpers. All platform evidence comes through this reader, which
//! either probes the live host (libc: uname, geteuid,
//! access, fread) or replays a recorded fixture tree.
//!
//! A fixture directory maps host paths to relative ones:
//!
//! ```text
//! <fixture>/meta.txt                    key=value inventory header
//!                                       (arch/release/euid required)
//! <fixture>/cpuid.txt                   CPUID leaves, when stated
//! <fixture>/sev_status.txt              the kernel's `sev_status`, when read
//! <fixture>/sys/kernel/tracing/...     evidence trees as found
//! <fixture>/sys/kernel/mm/...          SEV nodes, when present
//! <fixture>/sys/devices/virtual/...    TDX node, when present
//! <fixture>/proc/...                   proc evidence, when held
//! ```
//!
//! Live mode (`root == ""`) never consults `meta.txt` and never reports
//! asserted guest tech. Fixture mode requires `meta.txt`; a fixture
//! without it is rejected rather than half-read.
//!
//! Reads are capped; unreadable evidence is distinguished as absent (path
//! missing) versus denied (permission refused), never silently skipped.
//! Fixture reads open root-relative without following symlinks and
//! refuse dotdot escapes; the open itself classifies, with no
//! access-then-open race.

use std::io::{BufRead, BufReader, Read};
/// Evidence path exists and reads.
pub const EVIDENCE_OK: i32 = 0;
/// Evidence path is missing.
pub const EVIDENCE_ABSENT: i32 = 1;
/// Evidence path is refused.
pub const EVIDENCE_DENIED: i32 = 2;

/// Fixture without `meta.txt`.
pub const E_META_MISSING: u32 = 1;
/// Malformed fixture header.
pub const E_META_BAD: u32 = 2;
/// Evidence path is missing.
pub const E_ABSENT: u32 = 3;
/// Evidence path is refused.
pub const E_DENIED: u32 = 4;
/// Evidence exceeds the read cap.
pub const E_TOO_BIG: u32 = 5;
/// Evidence cannot be opened or read.
pub const E_IO: u32 = 6;
/// `uname` failed or is empty.
pub const E_UNAME: u32 = 7;

const CHUNK_BYTES: usize = 65_536;
const UTS_FIELD_LEN: usize = 65;
const FS_TMPFS: libc::c_ulong = 0x0102_1994;
const FS_EXT: libc::c_ulong = 0xEF53;
const FS_OVERLAY: libc::c_ulong = 0x794C_7630;
const FS_XFS: libc::c_ulong = 0x5846_5342;
const FS_BTRFS: libc::c_ulong = 0x9123_683E;
const FS_NFS: libc::c_ulong = 0x6969;
const FS_9P: libc::c_ulong = 0x0102_1997;
const FS_FUSE: libc::c_ulong = 0x6575_5546;
const MAX_EUID: i64 = 2_147_483_647;

/// One evidence failure. Callers match on `code`, never text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceError {
    /// Machine-stable failure code (`E_*`).
    pub code: u32,
    /// Human detail; never matched on.
    pub message: String,
}

impl EvidenceError {
    fn new(code: u32, message: String) -> Self {
        Self { code, message }
    }
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EvidenceError(code={}, message={})",
            self.code, self.message
        )
    }
}

impl std::error::Error for EvidenceError {}

/// One evidence source: live host or one fixture directory.
///
/// `root` is `""` for the live host, else the fixture directory
/// path. `arch`/`release`/`euid` come from uname/geteuid live,
/// or from `meta.txt` in a fixture. `denied` holds
/// fixture-declared unreadable paths (always empty live).
/// `asserted_guest_tech` is non-empty only when a fixture author
/// recorded an out-of-band guest-tech note using the doctor
/// vocabulary (`sev-snp`, `sev`, `tdx`); live runs never
/// assert. `asserted_hyperv_topology` is the Hyper-V analogue:
/// non-empty only when a fixture author recorded the closed
/// topology value; live runs never assert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceReader {
    /// `""` live, else the fixture directory path.
    pub root: String,
    /// Machine architecture.
    pub arch: String,
    /// Kernel release.
    pub release: String,
    /// Effective uid.
    pub euid: i64,
    /// Fixture-declared unreadable paths.
    pub denied: Vec<String>,
    /// Fixture-only guest-tech assertion, else `""`.
    pub asserted_guest_tech: String,
    /// Fixture-only Hyper-V topology assertion, else `""`.
    pub asserted_hyperv_topology: String,
    /// Fixture-only CPUID leaves as `(leaf, [eax, ebx, ecx, edx])`.
    pub cpuid: Vec<(u32, [u32; 4])>,
    /// Fixture-only value of the kernel's `sev_status`.
    pub sev_status: Option<u64>,
}

/// Copy text into a fresh NUL-terminated byte buffer.
///
/// Small duplicate of the capture reader's helper: the platform
/// layer must not reach into capture internals.
fn to_cstr_local(text: &str) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    out.push(0);
    out
}

/// Read the calling thread's libc errno value.
fn errno_now() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// True when the bytes are strict RFC 3629 UTF-8.
///
/// Rejects overlongs, surrogates, code points past U+10FFFF,
/// and truncated sequences. Paths that fail this check are
/// never lossy-decoded into a lookup: decoding substitutes
/// U+FFFD, which could resolve a different tree than the
/// kernel named.
pub fn is_valid_utf8(data: &[u8]) -> bool {
    let mut i = 0;
    let n = data.len();
    while i < n {
        let b0 = data[i];
        if b0 < 0x80 {
            i += 1;
            continue;
        }
        let need: usize;
        let mut lo = 0x80;
        let mut hi = 0xBF;
        if (0xC2..=0xDF).contains(&b0) {
            need = 1;
        } else if (0xE0..=0xEF).contains(&b0) {
            need = 2;
            if b0 == 0xE0 {
                lo = 0xA0;
            }
            if b0 == 0xED {
                hi = 0x9F;
            }
        } else if (0xF0..=0xF4).contains(&b0) {
            need = 3;
            if b0 == 0xF0 {
                lo = 0x90;
            }
            if b0 == 0xF4 {
                hi = 0x8F;
            }
        } else {
            return false;
        }
        if i + need >= n {
            return false;
        }
        for k in 1..=need {
            let bc = data[i + k];
            if k == 1 {
                if bc < lo || bc > hi {
                    return false;
                }
            } else if !(0x80..=0xBF).contains(&bc) {
                return false;
            }
        }
        i += need + 1;
    }
    true
}

/// Decode one NUL-terminated utsname field.
fn uname_field(buf: &[libc::c_char; UTS_FIELD_LEN], what: &str) -> Result<String, EvidenceError> {
    let mut raw = Vec::new();
    for &c in buf.iter() {
        if c == 0 {
            break;
        }
        raw.push(c as u8);
    }
    if raw.is_empty() {
        return Err(EvidenceError::new(E_UNAME, format!("uname {what} empty")));
    }
    Ok(bytes_to_text(&raw))
}

/// Return the live machine field from uname(2), e.g. x86_64.
fn uname_machine() -> Result<String, EvidenceError> {
    // SAFETY: zeroed utsname outlives the call.
    let mut buf: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let r = unsafe { libc::uname(&mut buf) };
    if r != 0 {
        return Err(EvidenceError::new(E_UNAME, "uname failed".to_string()));
    }
    uname_field(&buf.machine, "machine")
}

/// Return the live release field from uname(2).
fn uname_release() -> Result<String, EvidenceError> {
    // SAFETY: zeroed utsname outlives the call.
    let mut buf: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let r = unsafe { libc::uname(&mut buf) };
    if r != 0 {
        return Err(EvidenceError::new(E_UNAME, "uname failed".to_string()));
    }
    uname_field(&buf.release, "release")
}

/// Return the live effective uid.
pub fn geteuid_live() -> i64 {
    // SAFETY: pure id query.
    unsafe { libc::geteuid() as i64 }
}

/// Parse a meta.txt euid: decimal digits, 0..2**31-1.
fn parse_euid(text: &str) -> Result<i64, EvidenceError> {
    if text.is_empty() {
        return Err(EvidenceError::new(
            E_META_BAD,
            "meta euid empty".to_string(),
        ));
    }
    let mut acc: i64 = 0;
    for &b in text.as_bytes() {
        if !b.is_ascii_digit() {
            return Err(EvidenceError::new(
                E_META_BAD,
                "meta euid not decimal".to_string(),
            ));
        }
        let digit = i64::from(b - b'0');
        if acc > (MAX_EUID - digit) / 10 {
            return Err(EvidenceError::new(
                E_META_BAD,
                "meta euid too large".to_string(),
            ));
        }
        acc = acc * 10 + digit;
    }
    Ok(acc)
}

/// True when the path's first byte is /. Empty is not absolute.
fn is_absolute(path: &str) -> bool {
    path.as_bytes().first() == Some(&0x2F)
}

/// Parse a meta.txt denied list: comma-separated absolute paths.
fn parse_denied(text: &str) -> Result<Vec<String>, EvidenceError> {
    let mut out = Vec::new();
    if text.is_empty() {
        return Ok(out);
    }
    for cur in text.split(',') {
        if cur.is_empty() || !is_absolute(cur) {
            return Err(EvidenceError::new(
                E_META_BAD,
                "meta denied entry not absolute".to_string(),
            ));
        }
        if cur.len() > 256 {
            return Err(EvidenceError::new(
                E_META_BAD,
                "meta denied entry too long".to_string(),
            ));
        }
        out.push(cur.to_string());
    }
    Ok(out)
}

/// Parse meta.txt into a fixture reader skeleton (root unset).
///
/// Grammar: one `key=value` per line, LF-terminated, no comments,
/// no blank padding, no duplicate or unknown keys, no `=` inside
/// values, no NUL byte in any value (libc truncates paths at NUL,
/// so a NUL would smuggle a different path past validation).
/// Known keys: `arch`, `release`, `euid`, `denied`,
/// `asserted_guest_tech`, `asserted_hyperv_topology`.
/// `arch`, `release`, and `euid` are
/// required; the others default to empty. Length bounds keep every
/// derived report field inside the doctor schema: `arch` 1..32
/// bytes, `release` 1..128 bytes, each `denied` entry 1..256
/// bytes.
fn parse_meta(text: &str) -> Result<EvidenceReader, EvidenceError> {
    let bad = |message: &str| EvidenceError::new(E_META_BAD, message.to_string());
    let mut arch = String::new();
    let mut release = String::new();
    let mut euid_text = String::new();
    let mut denied_text = String::new();
    let mut asserted = String::new();
    let mut asserted_topology = String::new();
    let mut seen_arch = false;
    let mut seen_release = false;
    let mut seen_euid = false;
    let mut seen_denied = false;
    let mut seen_asserted = false;
    let mut seen_asserted_topology = false;
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let last = i == lines.len() - 1;
        if last && line.is_empty() {
            break;
        }
        if line.is_empty() {
            return Err(bad("meta blank line"));
        }
        let kv: Vec<&str> = line.split('=').collect();
        if kv.len() != 2 {
            return Err(bad("meta line without one ="));
        }
        let (key, val) = (kv[0], kv[1]);
        if val.as_bytes().contains(&0) {
            return Err(bad("meta NUL byte"));
        }
        match key {
            "arch" => {
                if seen_arch {
                    return Err(bad("meta duplicate arch"));
                }
                seen_arch = true;
                arch = val.to_string();
            }
            "release" => {
                if seen_release {
                    return Err(bad("meta duplicate release"));
                }
                seen_release = true;
                release = val.to_string();
            }
            "euid" => {
                if seen_euid {
                    return Err(bad("meta duplicate euid"));
                }
                seen_euid = true;
                euid_text = val.to_string();
            }
            "denied" => {
                if seen_denied {
                    return Err(bad("meta duplicate denied"));
                }
                seen_denied = true;
                denied_text = val.to_string();
            }
            "asserted_guest_tech" => {
                if seen_asserted {
                    return Err(bad("meta duplicate asserted_guest_tech"));
                }
                seen_asserted = true;
                asserted = val.to_string();
            }
            "asserted_hyperv_topology" => {
                if seen_asserted_topology {
                    return Err(bad("meta duplicate asserted_hyperv_topology"));
                }
                seen_asserted_topology = true;
                asserted_topology = val.to_string();
            }
            _ => return Err(bad("meta unknown key")),
        }
    }
    if !seen_arch || !seen_release || !seen_euid {
        return Err(bad("meta missing arch, release, or euid"));
    }
    if arch.is_empty() {
        return Err(bad("meta arch empty"));
    }
    if arch.len() > 32 {
        return Err(bad("meta arch too long"));
    }
    if release.is_empty() {
        return Err(bad("meta release empty"));
    }
    if release.len() > 128 {
        return Err(bad("meta release too long"));
    }
    if !asserted.is_empty() && asserted != "sev-snp" && asserted != "sev" && asserted != "tdx" {
        return Err(bad("meta unknown guest tech"));
    }
    if !asserted_topology.is_empty()
        && !matches!(
            asserted_topology.as_str(),
            "hyperv-snp-paravisor"
                | "hyperv-snp-host"
                | "hyperv-snp-unknown"
                | "hyperv-tdx-paravisor"
                | "hyperv-tdx-host"
                | "hyperv-tdx-unknown"
                | "hyperv-vbs-paravisor"
                | "hyperv-vbs-host"
                | "hyperv-vbs-unknown"
                | "hyperv-none"
        )
    {
        return Err(bad("meta unknown hyperv topology"));
    }
    let euid = parse_euid(&euid_text)?;
    let denied = parse_denied(&denied_text)?;
    Ok(EvidenceReader {
        root: String::new(),
        arch,
        release,
        euid,
        denied,
        asserted_guest_tech: asserted,
        asserted_hyperv_topology: asserted_topology,
        cpuid: Vec::new(),
        sev_status: None,
    })
}

/// Read a small evidence file without over-allocating past `cap`.
///
/// Same chunked pattern as the capture reader: a fixed 64 KiB
/// buffer streams through, and the running total is checked before
/// each chunk lands, so an oversized file is rejected after one
/// chunk over the bound instead of being read fully.
fn read_bounded_local(path: &str, what: &str, cap: usize) -> Result<Vec<u8>, EvidenceError> {
    let cpath = to_cstr_local(path);
    // SAFETY: NUL-terminated path and mode; NULL means unopenable.
    let fp = unsafe { libc::fopen(cpath.as_ptr().cast::<libc::c_char>(), c"rb".as_ptr()) };
    if fp.is_null() {
        let why = std::io::Error::last_os_error();
        let why = format!("{what}: cannot open: {why}");
        return Err(EvidenceError::new(E_IO, why));
    }
    drain_fp(fp, what, cap)
}

/// Close when open; best effort, no error.
fn close_quiet_local(fd: libc::c_int) {
    if fd >= 0 {
        // SAFETY: best-effort close of an owned-or-negative fd.
        unsafe {
            libc::close(fd);
        }
    }
}

/// Drain one open stream with the shared chunk/cap rules.
///
/// E_IO on read failure, E_TOO_BIG past the cap; the stream
/// closes on every path.
fn drain_fp(fp: *mut libc::FILE, what: &str, cap: usize) -> Result<Vec<u8>, EvidenceError> {
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut out = Vec::new();
    loop {
        // SAFETY: live stream and chunk; fread reports a short count.
        let got = unsafe {
            libc::fread(
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                1,
                CHUNK_BYTES,
                fp,
            )
        };
        if got == 0 {
            // SAFETY: as above; the stream closes on every path.
            let ferr = unsafe { libc::ferror(fp) };
            unsafe {
                libc::fclose(fp);
            }
            if ferr != 0 {
                return Err(EvidenceError::new(E_IO, format!("{what}: cannot read")));
            }
            return Ok(out);
        }
        let n = got as usize;
        if out.len() + n > cap {
            // SAFETY: as above.
            unsafe {
                libc::fclose(fp);
            }
            return Err(EvidenceError::new(E_TOO_BIG, format!("{what} too large")));
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Split a fixture path into contained components.
///
/// Empty parts and `.` collapse; `..` pops one part and
/// refuses past the root: a hostile fixture cannot spell an
/// escape.
fn lexical_parts(path: &str) -> Result<Vec<String>, EvidenceError> {
    let mut out = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if out.is_empty() {
                return Err(EvidenceError::new(
                    E_DENIED,
                    format!("{path}: escapes fixture root"),
                ));
            }
            out.pop();
            continue;
        }
        out.push(part.to_string());
    }
    Ok(out)
}

/// Classify a failed open: only ENOENT is absent.
fn open_errno_error(path: &str) -> EvidenceError {
    if errno_now() == libc::ENOENT {
        EvidenceError::new(E_ABSENT, format!("{path}: absent"))
    } else {
        EvidenceError::new(E_DENIED, format!("{path}: denied"))
    }
}

/// Open one fixture path with no symlink following.
///
/// Walks root-relative with O_NOFOLLOW on every component,
/// so neither the final name nor an intermediate directory
/// can be a symlink escape. The root itself is
/// operator-supplied and opened plainly.
fn contained_fd(root: &str, path: &str) -> Result<libc::c_int, EvidenceError> {
    let parts = lexical_parts(path)?;
    let croot = to_cstr_local(root);
    // SAFETY: NUL-terminated root; failures classify from errno.
    if parts.is_empty() {
        let fd0 = unsafe {
            libc::open(
                croot.as_ptr().cast::<libc::c_char>(),
                libc::O_RDONLY | libc::O_CLOEXEC,
                0 as libc::c_uint,
            )
        };
        if fd0 < 0 {
            return Err(open_errno_error(path));
        }
        return Ok(fd0);
    }
    // SAFETY: as above.
    let mut dfd = unsafe {
        libc::open(
            croot.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0 as libc::c_uint,
        )
    };
    if dfd < 0 {
        return Err(open_errno_error(path));
    }
    let step_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    for part in &parts[..parts.len() - 1] {
        let cp = to_cstr_local(part);
        // SAFETY: NUL-terminated component on a live dir fd.
        let nfd = unsafe {
            libc::openat(
                dfd,
                cp.as_ptr().cast::<libc::c_char>(),
                step_flags,
                0 as libc::c_uint,
            )
        };
        close_quiet_local(dfd);
        if nfd < 0 {
            return Err(open_errno_error(path));
        }
        dfd = nfd;
    }
    let last = to_cstr_local(&parts[parts.len() - 1]);
    // SAFETY: as above.
    let fd = unsafe {
        libc::openat(
            dfd,
            last.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0 as libc::c_uint,
        )
    };
    close_quiet_local(dfd);
    if fd < 0 {
        return Err(open_errno_error(path));
    }
    Ok(fd)
}

/// Read one fixture file, contained, without following links.
///
/// Fails with E_ABSENT when the contained path is missing, E_DENIED
/// when it is unreadable, a symlink, or an escape, E_TOO_BIG
/// past the cap, E_IO on read failure.
fn read_bounded_contained(
    root: &str,
    path: &str,
    what: &str,
    cap: usize,
) -> Result<Vec<u8>, EvidenceError> {
    drain_fp(open_contained(root, path, what)?, what, cap)
}

/// Open one contained fixture file as a stream.
fn open_contained(root: &str, path: &str, what: &str) -> Result<*mut libc::FILE, EvidenceError> {
    let fd = contained_fd(root, path)?;
    // SAFETY: fdopen takes the fd on success; on NULL the fd closes here.
    let fp = unsafe { libc::fdopen(fd, c"rb".as_ptr()) };
    if fp.is_null() {
        let why = std::io::Error::last_os_error();
        close_quiet_local(fd);
        let why = format!("{what}: cannot open: {why}");
        return Err(EvidenceError::new(E_IO, why));
    }
    Ok(fp)
}

/// Read one live path, opening first, symlinks followed.
///
/// Live system paths legitimately contain links; the open
/// errno classifies absent versus denied with no access()
/// probe, so no race sits between check and use.
fn read_bounded_mapped(path: &str, what: &str, cap: usize) -> Result<Vec<u8>, EvidenceError> {
    drain_fp(open_mapped(path, what)?, what, cap)
}

/// Open one live path as a stream; errno classifies failure.
fn open_mapped(path: &str, what: &str) -> Result<*mut libc::FILE, EvidenceError> {
    let cpath = to_cstr_local(path);
    // SAFETY: NUL-terminated path and mode; errno classifies failure.
    let fp = unsafe { libc::fopen(cpath.as_ptr().cast::<libc::c_char>(), c"rb".as_ptr()) };
    if fp.is_null() {
        return Err(open_errno_error(what));
    }
    Ok(fp)
}

/// One streamed line consumer: fixed-chunk file reuse.
///
/// `feed` takes one nonempty LF-delimited line (the newline
/// itself is not included) and returns `""` on success. A
/// nonempty return is failure detail: the stream closes the
/// file and stops at once, so the first bad line is the one
/// reported. The sink records whatever it needs: the stream
/// holds only its 64 KiB chunk plus the current line.
pub trait LineSink {
    /// Consume one line; a nonempty return stops the stream.
    fn feed(&mut self, line: Vec<u8>) -> String;
}

/// Stream the first `upto` bytes of one host file to a line sink.
///
/// Lines are nonempty spans split on LF; a trailing span without a newline is
/// still delivered, and empty spans are skipped. Stops after the first feed
/// failure; the sink owns the detail. Unlike `read_evidence` this never maps a
/// fixture root: the path is taken literally.
pub fn stream_host_lines<S: LineSink>(
    path: &str,
    what: &str,
    upto: u64,
    sink: &mut S,
) -> Result<(), EvidenceError> {
    let file = std::fs::File::open(path)
        .map_err(|e| EvidenceError::new(E_IO, format!("{what}: cannot open: {e}")))?;
    let mut lines = BufReader::with_capacity(CHUNK_BYTES, file.take(upto));
    loop {
        let mut line = Vec::new();
        let got = lines
            .read_until(b'\n', &mut line)
            .map_err(|e| EvidenceError::new(E_IO, format!("{what}: cannot read: {e}")))?;
        if got == 0 {
            return Ok(());
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if !line.is_empty() && !sink.feed(line).is_empty() {
            return Ok(());
        }
    }
}

/// Stream one evidence file to a line sink: the opens of
/// `read_evidence`, the lines and limits of `stream_host_lines`.
pub fn stream_evidence_lines<S: LineSink>(
    reader: &EvidenceReader,
    path: &str,
    cap: usize,
    sink: &mut S,
) -> Result<(), EvidenceError> {
    if is_denied(reader, path) {
        return Err(EvidenceError::new(E_DENIED, format!("{path}: denied")));
    }
    let fp = if reader.root.is_empty() {
        open_mapped(path, path)?
    } else {
        open_contained(&reader.root, path, path)?
    };
    feed_fp_lines(fp, path, cap, sink)
}

/// Stream cap for `/proc/iomem`, which grows with devices and memory ranges.
pub const IOMEM_STREAM_CAP: usize = 16 << 20;
/// Cap on the first CPU's block of `/proc/cpuinfo`.
const CPUINFO_BLOCK_CAP: usize = 1 << 20;

/// The lines of the first CPU's block.
#[derive(Default)]
struct FirstCpu {
    text: Vec<u8>,
    seen: bool,
}

impl LineSink for FirstCpu {
    fn feed(&mut self, line: Vec<u8>) -> String {
        if line.starts_with(b"processor") {
            if self.seen {
                return "the next CPU".to_string();
            }
            self.seen = true;
        }
        self.text.extend(line);
        self.text.push(b'\n');
        String::new()
    }
}

/// The first CPU's block of `/proc/cpuinfo`, without blank lines. The whole
/// file grows with the CPU count, and every CPU states what is read from it.
/// A block that does not end within its cap is refused, never cut.
pub fn read_first_cpu(reader: &EvidenceReader) -> Result<Vec<u8>, EvidenceError> {
    let mut first = FirstCpu::default();
    stream_evidence_lines(reader, "/proc/cpuinfo", CPUINFO_BLOCK_CAP, &mut first)?;
    Ok(first.text)
}

/// Feed one open stream to a line sink; the stream closes on every path.
fn feed_fp_lines<S: LineSink>(
    fp: *mut libc::FILE,
    what: &str,
    cap: usize,
    sink: &mut S,
) -> Result<(), EvidenceError> {
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut acc = Vec::new();
    let mut total = 0usize;
    loop {
        // SAFETY: live stream and chunk; the stream closes on every path.
        let got = unsafe {
            libc::fread(
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                1,
                CHUNK_BYTES,
                fp,
            )
        };
        if got == 0 {
            // SAFETY: as above.
            let ferr = unsafe { libc::ferror(fp) };
            unsafe {
                libc::fclose(fp);
            }
            if ferr != 0 {
                return Err(EvidenceError::new(E_IO, format!("{what}: cannot read")));
            }
            if !acc.is_empty() {
                let tail = std::mem::take(&mut acc);
                let _ = sink.feed(tail);
            }
            return Ok(());
        }
        let n = got as usize;
        if total + n > cap {
            // SAFETY: as above.
            unsafe {
                libc::fclose(fp);
            }
            return Err(EvidenceError::new(E_TOO_BIG, format!("{what} too large")));
        }
        total += n;
        for &b in &chunk[..n] {
            if b != 0x0A {
                acc.push(b);
                continue;
            }
            if acc.is_empty() {
                continue;
            }
            let span = std::mem::take(&mut acc);
            if !sink.feed(span).is_empty() {
                // SAFETY: as above.
                unsafe {
                    libc::fclose(fp);
                }
                return Ok(());
            }
        }
    }
}

/// Open the live host (`root == ""`) or one fixture directory.
///
/// Fixture mode requires `<root>/meta.txt` and rejects the
/// fixture when it is missing or malformed, or when an optional
/// `<root>/cpuid.txt` is malformed.
pub fn open_evidence_reader(root: &str) -> Result<EvidenceReader, EvidenceError> {
    if root.is_empty() {
        return Ok(EvidenceReader {
            root: String::new(),
            arch: uname_machine()?,
            release: uname_release()?,
            euid: geteuid_live(),
            denied: Vec::new(),
            asserted_guest_tech: String::new(),
            asserted_hyperv_topology: String::new(),
            cpuid: Vec::new(),
            sev_status: None,
        });
    }
    let raw = match read_bounded_contained(root, "/meta.txt", "meta.txt", CHUNK_BYTES) {
        Ok(raw) => raw,
        Err(e) => {
            if e.code == E_DENIED {
                return Err(EvidenceError::new(E_META_BAD, e.to_string()));
            }
            return Err(EvidenceError::new(E_META_MISSING, e.to_string()));
        }
    };
    if !is_valid_utf8(&raw) {
        return Err(EvidenceError::new(E_META_BAD, "meta not UTF-8".to_string()));
    }
    let text = bytes_to_text(&raw);
    let mut reader = parse_meta(&text)?;
    reader.root = root.to_string();
    match read_bounded_contained(root, "/cpuid.txt", "cpuid.txt", CHUNK_BYTES) {
        Ok(raw) => reader.cpuid = parse_cpuid(&bytes_to_text(&raw))?,
        Err(e) if e.code == E_ABSENT => {}
        Err(e) => return Err(EvidenceError::new(E_META_BAD, e.to_string())),
    }
    match read_bounded_contained(root, "/sev_status.txt", "sev_status.txt", CHUNK_BYTES) {
        Ok(raw) => reader.sev_status = Some(parse_sev_status(&bytes_to_text(&raw))?),
        Err(e) if e.code == E_ABSENT => {}
        Err(e) => return Err(EvidenceError::new(E_META_BAD, e.to_string())),
    }
    Ok(reader)
}

/// Parse a fixture's `sev_status.txt`: one hexadecimal number.
fn parse_sev_status(text: &str) -> Result<u64, EvidenceError> {
    text.strip_suffix('\n')
        .and_then(|value| u64::from_str_radix(value, 16).ok())
        .ok_or_else(|| EvidenceError::new(E_META_BAD, "sev_status.txt malformed".to_string()))
}

/// The guest kernel's `sev_status`: which AMD memory encryption it uses.
/// `None` without root. A fixture answers from `sev_status.txt` only.
pub fn sev_status(reader: &EvidenceReader) -> Option<u64> {
    // Set at boot, and finding it reads the whole list of symbols.
    static LIVE: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    if reader.root.is_empty() {
        return *LIVE.get_or_init(|| super::kcore::live_variable("sev_status"));
    }
    reader.sev_status
}

/// Parse a fixture's `cpuid.txt`.
///
/// One `leaf=eax,ebx,ecx,edx` per LF-terminated line, every value 8
/// lowercase hex digits, no duplicate leaf, no other text.
fn parse_cpuid(text: &str) -> Result<Vec<(u32, [u32; 4])>, EvidenceError> {
    let bad = || EvidenceError::new(E_META_BAD, "cpuid.txt malformed".to_string());
    let hex = |word: &str| {
        let digits = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if word.len() != 8 || !word.bytes().all(digits) {
            return Err(bad());
        }
        u32::from_str_radix(word, 16).map_err(|_| bad())
    };
    let mut out: Vec<(u32, [u32; 4])> = Vec::new();
    for line in text.strip_suffix('\n').ok_or_else(bad)?.split('\n') {
        let (leaf, registers) = line.split_once('=').ok_or_else(bad)?;
        let leaf = hex(leaf)?;
        if out.iter().any(|(seen, _)| *seen == leaf) {
            return Err(bad());
        }
        let words = registers
            .split(',')
            .map(hex)
            .collect::<Result<Vec<u32>, _>>()?;
        out.push((leaf, words.try_into().map_err(|_| bad())?));
    }
    Ok(out)
}

/// Run the CPUID instruction on the current CPU.
#[cfg(target_arch = "x86_64")]
fn live_cpuid(leaf: u32) -> Option<[u32; 4]> {
    let r = core::arch::x86_64::__cpuid(leaf);
    Some([r.eax, r.ebx, r.ecx, r.edx])
}

/// No CPUID on this architecture.
#[cfg(not(target_arch = "x86_64"))]
fn live_cpuid(_leaf: u32) -> Option<[u32; 4]> {
    None
}

/// One CPUID leaf as `[eax, ebx, ecx, edx]`, or `None` where there is none.
///
/// Past the maximum leaf the answer is whatever the hypervisor or the
/// CPU returns, so the caller decides what it may read. A fixture answers from `cpuid.txt`
/// only, never from the CPU the test runs on.
pub fn cpuid(reader: &EvidenceReader, leaf: u32) -> Option<[u32; 4]> {
    if reader.root.is_empty() {
        return live_cpuid(leaf);
    }
    if reader.arch != "x86_64" {
        return None;
    }
    let (_, registers) = reader.cpuid.iter().find(|(held, _)| *held == leaf)?;
    Some(*registers)
}

/// Map a host-absolute evidence path into the reader's root.
pub fn evidence_path(reader: &EvidenceReader, path: &str) -> String {
    if reader.root.is_empty() {
        return path.to_string();
    }
    format!("{}{}", reader.root, path)
}

/// True when a fixture declares `path` unreadable. Always false live.
pub fn is_denied(reader: &EvidenceReader, path: &str) -> bool {
    reader.denied.iter().any(|d| d == path)
}

/// Ask with the rights that an open would have, not those of the real user.
fn effective_access(cpath: &[u8], mode: i32) -> bool {
    // SAFETY: `to_cstr_local` ends the path with NUL.
    let r = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            cpath.as_ptr().cast::<libc::c_char>(),
            mode,
            libc::AT_EACCESS,
        )
    };
    r == 0
}

/// Classify one evidence path: OK, ABSENT, or DENIED.
///
/// Fixture-declared denied paths report DENIED even when the
/// fixture holds their content, so a fixture can model a live
/// refusal. Otherwise faccessat() decides, with errno telling
/// absence from refusal: only ENOENT is ABSENT. Any other
/// failure (EACCES on the path or a parent, ELOOP, exotic
/// errors) is DENIED, since absence is unproven. Present and
/// readable is OK.
pub fn file_state(reader: &EvidenceReader, path: &str) -> i32 {
    if is_denied(reader, path) {
        return EVIDENCE_DENIED;
    }
    let mapped = evidence_path(reader, path);
    let cpath = to_cstr_local(&mapped);
    if effective_access(&cpath, libc::F_OK) {
        if effective_access(&cpath, libc::R_OK) {
            return EVIDENCE_OK;
        }
        return EVIDENCE_DENIED;
    }
    if errno_now() == libc::ENOENT {
        EVIDENCE_ABSENT
    } else {
        EVIDENCE_DENIED
    }
}

/// Mirror faccessat(path, F_OK, AT_EACCESS): existence with teeth.
///
/// True when the mapped path exists. A fixture strict
/// ancestor listed in denied= hides the path (a live
/// EACCES on a parent reads the same); a denied path
/// itself still exists, since denied is never absent.
/// Effective ids match the loader, so a capability-held
/// caller sees the same tracefs root it opens.
pub fn exists_f_ok(reader: &EvidenceReader, path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let end = parts.len().saturating_sub(1).max(1);
    let mut acc = String::new();
    for part in parts.iter().take(end).skip(1) {
        acc.push('/');
        acc.push_str(part);
        if is_denied(reader, &acc) {
            return false;
        }
    }
    let mapped = evidence_path(reader, path);
    let cpath = to_cstr_local(&mapped);
    effective_access(&cpath, libc::F_OK)
}

/// Read one evidence file, capped at `cap` bytes.
///
/// Opens first and classifies from the open: no access()
/// probe sits between check and use. Fixture reads stay
/// inside the root and refuse symlinks; live reads follow
/// links as before. Fails with E_ABSENT when the path is
/// missing, E_DENIED when it is unreadable, a link, or an
/// escape, E_TOO_BIG past the cap, E_IO on read failure.
/// Bytes are returned raw; text decoding is the caller's
/// choice.
pub fn read_evidence(
    reader: &EvidenceReader,
    path: &str,
    cap: usize,
) -> Result<Vec<u8>, EvidenceError> {
    if is_denied(reader, path) {
        return Err(EvidenceError::new(E_DENIED, format!("{path}: denied")));
    }
    if reader.root.is_empty() {
        return read_bounded_mapped(path, path, cap);
    }
    read_bounded_contained(&reader.root, path, path, cap)
}

/// Exact sysfs/procfs files the confidential preflight may read.
///
/// Every entry is a world-readable kernel status interface; the
/// preflight opens each read-only through the shared evidence
/// reader and never writes. Block topology below `/sys/block`
/// is allowlisted separately by shape in
/// [`preflight_path_allowed`]. Kernel config arrives through
/// the shared narrow helper over its own fixed paths, and the
/// lockdown mode through the kernel gate; those readers own
/// their paths, this list owns the preflight's direct reads.
pub const PREFLIGHT_EXACT_PATHS: &[&str] = &[
    "/proc/swaps",
    "/proc/cmdline",
    "/proc/sys/kernel/modules_disabled",
    "/proc/sys/kernel/kexec_load_disabled",
    "/sys/power/state",
    "/sys/power/disk",
    "/sys/kernel/kexec_crash_loaded",
    "/sys/kernel/kexec_crash_size",
    "/sys/module/zswap/parameters/enabled",
    "/sys/module/module/parameters/sig_enforce",
];

/// Longest sysfs device-name segment the preflight resolves.
pub const PREFLIGHT_SEGMENT_MAX: usize = 64;

/// True when `name` is a safe single sysfs path segment.
///
/// ASCII letters, digits, `_`, `-`, `.`, 1..=64 bytes; `.`
/// and `..` refused outright. Resolution callers refuse
/// anything else, so a hostile segment leaves its branch
/// unresolved instead of wandering the tree.
pub fn preflight_device_segment(name: &str) -> bool {
    if name == "." || name == ".." {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > PREFLIGHT_SEGMENT_MAX {
        return false;
    }
    for &b in bytes {
        let ok = b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
        if !ok {
            return false;
        }
    }
    true
}

/// True when `path` is an allowlisted confidential-preflight read.
///
/// Exact files come from [`PREFLIGHT_EXACT_PATHS`]; below
/// `/sys/block` only node probes (`/<dev>`,
/// `/<parent>/<part>`), device numbers (`/<dev>/dev`),
/// slave listings (`.../slaves`), mapper identity
/// (`.../dm/uuid`, `.../dm/name`), and zram writeback
/// state (`/<dev>/backing_dev`) qualify, every segment
/// validated by [`preflight_device_segment`]. Anything else —
/// `/dev` nodes, debugfs, `/proc/kcore`, deeper sysfs — is
/// refused, so a denied fact can never be bypassed through
/// another tree.
pub fn preflight_path_allowed(path: &str) -> bool {
    if PREFLIGHT_EXACT_PATHS.contains(&path) {
        return true;
    }
    let rest = match path.strip_prefix("/sys/block") {
        Some(rest) => rest,
        None => return false,
    };
    if rest.is_empty() {
        return true;
    }
    let tail = match rest.strip_prefix('/') {
        Some(tail) => tail,
        None => return false,
    };
    if tail.is_empty() {
        return false;
    }
    let parts: Vec<&str> = tail.split('/').collect();
    match parts.len() {
        1 => preflight_device_segment(parts[0]),
        2 => {
            if !preflight_device_segment(parts[0]) {
                return false;
            }
            if parts[1] == "slaves" || parts[1] == "backing_dev" {
                return true;
            }
            if parts[1] == "dm" {
                return false;
            }
            preflight_device_segment(parts[1])
        }
        3 => {
            if !preflight_device_segment(parts[0]) {
                return false;
            }
            if parts[1] == "dm" {
                return parts[2] == "uuid" || parts[2] == "name";
            }
            if !preflight_device_segment(parts[1]) {
                return false;
            }
            parts[2] == "slaves"
        }
        4 => {
            preflight_device_segment(parts[0])
                && preflight_device_segment(parts[1])
                && parts[2] == "dm"
                && (parts[3] == "uuid" || parts[3] == "name")
        }
        _ => false,
    }
}

/// Read one allowlisted preflight file, capped at `cap` bytes.
///
/// Paths outside [`preflight_path_allowed`] fail with
/// E_DENIED without touching the filesystem; the swap walk
/// treats that like any other refusal and stays unresolved.
pub fn read_preflight(
    reader: &EvidenceReader,
    path: &str,
    cap: usize,
) -> Result<Vec<u8>, EvidenceError> {
    if !preflight_path_allowed(path) {
        return Err(EvidenceError::new(
            E_DENIED,
            format!("{path}: not an allowlisted preflight path"),
        ));
    }
    read_evidence(reader, path, cap)
}

/// Classify one allowlisted preflight path: OK, ABSENT, or DENIED.
///
/// Paths outside [`preflight_path_allowed`] report DENIED:
/// refused by policy, never absent.
pub fn preflight_state(reader: &EvidenceReader, path: &str) -> i32 {
    if !preflight_path_allowed(path) {
        return EVIDENCE_DENIED;
    }
    file_state(reader, path)
}

/// True when `path` is an allowlisted preflight directory listing.
///
/// Only `/sys/block` (partition-parent scan), `.../slaves`
/// (topology walk), the network devices, and the mapping-inventory
/// bus device dirs list; every other allowlisted path reads as a file.
fn evidence_listable(path: &str) -> bool {
    if path == "/sys/block" {
        return true;
    }
    if matches!(
        path,
        "/sys/bus/pci/devices"
            | "/sys/bus/dax/devices"
            | "/sys/bus/virtio/devices"
            | "/sys/bus/vmbus/devices"
            | "/sys/class/net"
    ) {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/sys/fs/btrfs") {
        // Member devices of mounted btrfs filesystems.
        return match rest.strip_prefix('/').and_then(|t| t.split_once('/')) {
            Some((fsid, leaf)) => preflight_device_segment(fsid) && leaf == "devices",
            None => rest.is_empty(),
        };
    }
    if !preflight_path_allowed(path) {
        return false;
    }
    path.ends_with("/slaves")
}

/// Classify a directory-open failure: only missing is absent.
fn dir_open_error(path: &str, err: std::io::Error) -> EvidenceError {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound => EvidenceError::new(E_ABSENT, format!("{path}: absent")),
        ErrorKind::PermissionDenied => EvidenceError::new(E_DENIED, format!("{path}: denied")),
        _ => EvidenceError::new(E_IO, format!("{path}: cannot list")),
    }
}

/// Drain one directory to sorted names, bounded at `cap` entries.
///
/// Fails with E_TOO_BIG past the cap and E_IO on a read
/// failure or a non-UTF-8 name: an undecodable entry fails
/// the listing closed rather than being skipped, since a
/// skipped slave could hide an encryption layer below it.
/// Callers re-validate every name through
/// [`preflight_device_segment`] before resolving it.
fn drain_dir_names(
    read: std::fs::ReadDir,
    what: &str,
    cap: usize,
) -> Result<Vec<String>, EvidenceError> {
    let mut out = Vec::new();
    for entry in read {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                return Err(EvidenceError::new(E_IO, format!("{what}: cannot list")));
            }
        };
        let bytes = entry.file_name().as_encoded_bytes().to_vec();
        if !is_valid_utf8(&bytes) {
            return Err(EvidenceError::new(
                E_IO,
                format!("{what}: entry name not UTF-8"),
            ));
        }
        if out.len() + 1 > cap {
            return Err(EvidenceError::new(E_TOO_BIG, format!("{what} too large")));
        }
        out.push(bytes_to_text(&bytes));
    }
    out.sort();
    Ok(out)
}

/// List one live directory: links followed, like live reads.
fn list_dir_live(path: &str, cap: usize) -> Result<Vec<String>, EvidenceError> {
    match std::fs::read_dir(path) {
        Ok(read) => drain_dir_names(read, path, cap),
        Err(err) => Err(dir_open_error(path, err)),
    }
}

/// List one fixture directory without following links.
///
/// The contained open walks root-relative with O_NOFOLLOW on
/// every component; the listing then reopens the held fd
/// through `/proc/self/fd`, which duplicates the description
/// instead of re-resolving any path, so a fixture symlink
/// cannot redirect the read.
fn list_dir_contained(root: &str, path: &str, cap: usize) -> Result<Vec<String>, EvidenceError> {
    let fd = contained_fd(root, path)?;
    let via = format!("/proc/self/fd/{fd}");
    let out = match std::fs::read_dir(&via) {
        Ok(read) => drain_dir_names(read, path, cap),
        Err(err) => Err(dir_open_error(path, err)),
    };
    close_quiet_local(fd);
    out
}

/// List one allowlisted preflight directory, bounded and sorted.
///
/// Names come back sorted byte-wise for deterministic walks.
/// Fails with E_DENIED outside the listing allowlist or on a
/// fixture-denied path, E_ABSENT when the directory is
/// missing, E_TOO_BIG past `cap` entries, E_IO on read
/// failure or a non-UTF-8 name.
pub fn list_preflight_dir(
    reader: &EvidenceReader,
    path: &str,
    cap: usize,
) -> Result<Vec<String>, EvidenceError> {
    if !evidence_listable(path) {
        return Err(EvidenceError::new(
            E_DENIED,
            format!("{path}: not an allowlisted preflight listing"),
        ));
    }
    if is_denied(reader, path) {
        return Err(EvidenceError::new(E_DENIED, format!("{path}: denied")));
    }
    if reader.root.is_empty() {
        return list_dir_live(path, cap);
    }
    list_dir_contained(&reader.root, path, cap)
}

/// Read one small host file capped at `cap` bytes.
///
/// Unlike `read_evidence` this never maps a fixture root:
/// the path is taken literally. Fails with E_IO on open/read
/// failure and E_TOO_BIG past the cap.
pub fn read_host_file(path: &str, what: &str, cap: usize) -> Result<Vec<u8>, EvidenceError> {
    read_bounded_local(path, what, cap)
}

/// Filesystem type holding `path`, or an unavailable marker.
///
/// statfs(2) f_type mapped for common filesystems; unknown
/// magics render as hex, failures as unavailable markers.
/// Never fails.
pub fn fs_type_name(path: &str) -> String {
    let cstr = to_cstr_local(path);
    // SAFETY: zeroed statfs outlives the call.
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: NUL-terminated path with the live buffer.
    let r = unsafe { libc::statfs(cstr.as_ptr().cast::<libc::c_char>(), &mut buf) };
    if r != 0 {
        return "unavailable: statfs failed".to_string();
    }
    // The kernel magic is a native word; libc exposes it signed on GNU
    // and unsigned on x86-64 musl. Compare the bits, not the signed value.
    #[allow(
        clippy::unnecessary_cast,
        reason = "statfs.f_type signedness varies by libc"
    )]
    let magic = buf.f_type as libc::c_ulong;
    if magic == FS_TMPFS {
        return "tmpfs".to_string();
    }
    if magic == FS_EXT {
        return "ext2/ext3/ext4".to_string();
    }
    if magic == FS_OVERLAY {
        return "overlay".to_string();
    }
    if magic == FS_XFS {
        return "xfs".to_string();
    }
    if magic == FS_BTRFS {
        return "btrfs".to_string();
    }
    if magic == FS_NFS {
        return "nfs".to_string();
    }
    if magic == FS_9P {
        return "9p".to_string();
    }
    if magic == FS_FUSE {
        return "fuse".to_string();
    }
    format!("unknown:0x{magic:x}")
}

/// Decode evidence bytes as UTF-8, replacing invalid sequences.
///
/// Evidence text (cpuinfo, release files, meta) is kernel or
/// distro ASCII in practice; lossy decoding keeps the doctor total
/// over hostile fixtures. Byte-exact comparisons (tracepoint
/// format signatures) never pass through here.
pub fn bytes_to_text(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::test_support::{TestDir, capabilities_fixture, gate_fixture};

    fn fx(name: &str) -> String {
        capabilities_fixture(name)
    }

    fn expect_code(result: Result<Vec<u8>, EvidenceError>, want: u32) {
        match result {
            Ok(_) => panic!("read succeeded, want code {want}"),
            Err(e) => assert_eq!(e.code, want),
        }
    }

    #[test]
    fn meta_ok() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        assert_eq!(r.arch, "x86_64");
        assert_eq!(r.release, "7.0.0-34-generic");
        assert_eq!(r.euid, 1001);
        assert_eq!(r.denied.len(), 0);
        assert_eq!(r.asserted_guest_tech, "");
    }

    #[test]
    fn meta_missing() {
        let err = open_evidence_reader(&fx("no-such-tree")).unwrap_err();
        assert_eq!(err.code, E_META_MISSING);
    }

    #[test]
    fn meta_bad_fixtures() {
        for name in [
            "meta-bad-dup",
            "meta-bad-unknown-key",
            "meta-bad-euid-alpha",
            "meta-bad-euid-huge",
            "meta-bad-denied-relative",
            "meta-bad-tech",
            "meta-bad-arch-long",
            "meta-bad-release-long",
            "meta-bad-denied-long",
            "meta-bad-nul",
            "meta-bad-utf8",
        ] {
            let err = open_evidence_reader(&fx(name)).unwrap_err();
            assert_eq!(err.code, E_META_BAD, "fixture {name}");
        }
    }

    #[test]
    fn asserted_tech_ok() {
        let r = open_evidence_reader(&fx("user-asserted-snp")).expect("fixture opens");
        assert_eq!(r.asserted_guest_tech, "sev-snp");
    }

    #[test]
    fn asserted_hyperv_topology_closed_values_accept() {
        // The ten closed topology values open with the value
        // carried; any other value refuses. Two values ride
        // full evidence roots, eight ride meta-only roots.
        for (root, value) in [
            ("hyperv-snp-7.0", "hyperv-snp-paravisor"),
            ("hyperv-assert-snp-host", "hyperv-snp-host"),
            ("hyperv-assert-snp-unknown", "hyperv-snp-unknown"),
            ("hyperv-assert-tdx-paravisor", "hyperv-tdx-paravisor"),
            ("hyperv-tdx-7.0", "hyperv-tdx-host"),
            ("hyperv-assert-tdx-unknown", "hyperv-tdx-unknown"),
            ("hyperv-assert-vbs-paravisor", "hyperv-vbs-paravisor"),
            ("hyperv-assert-vbs-host", "hyperv-vbs-host"),
            ("hyperv-assert-vbs-unknown", "hyperv-vbs-unknown"),
            ("hyperv-assert-none", "hyperv-none"),
        ] {
            let r = open_evidence_reader(&fx(root)).expect("topology fixture opens");
            assert_eq!(r.asserted_hyperv_topology, value, "root {root}");
        }
    }

    #[test]
    fn asserted_hyperv_topology_bad_values_refuse() {
        // Unknown values, duplicates, and NUL bytes refuse with
        // the topology grammar's own messages, mirroring the
        // guest-tech arm.
        let err = open_evidence_reader(&fx("meta-bad-hyperv")).unwrap_err();
        assert_eq!(err.code, E_META_BAD);
        assert!(
            err.to_string().contains("hyperv"),
            "unknown topology names hyperv: {err}"
        );
        let err = open_evidence_reader(&fx("meta-bad-hyperv-dup")).unwrap_err();
        assert_eq!(err.code, E_META_BAD);
        assert!(
            err.to_string()
                .contains("meta duplicate asserted_hyperv_topology"),
            "duplicate topology refusal: {err}"
        );
    }

    #[test]
    fn asserted_hyperv_topology_live_empty() {
        // Live readers never assert: the live arm carries "".
        let r = open_evidence_reader("").expect("live reader opens");
        assert_eq!(r.asserted_hyperv_topology, "");
    }

    #[test]
    fn fixture_cpuid_comes_from_its_file_only() {
        let r = open_evidence_reader(&fx("hyperv-isolated-snp")).expect("fixture opens");
        assert_eq!(
            cpuid(&r, 0x4000_0000),
            Some([0x4000_000C, 0x7263_694D, 0x666F_736F, 0x7648_2074])
        );
        assert_eq!(cpuid(&r, 0x4000_000C), Some([1, 2, 0, 0]));
        // A leaf the file does not hold is absent, never read from this CPU.
        assert_eq!(cpuid(&r, 0), None);
        let plain = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        assert_eq!(cpuid(&plain, 0), None);
        // CPUID exists on x86_64 only.
        let mut arm = r.clone();
        arm.arch = "aarch64".to_string();
        assert_eq!(cpuid(&arm, 0x4000_0000), None);
    }

    #[test]
    fn a_fixture_says_its_own_sev_status() {
        assert_eq!(parse_sev_status("1f\n"), Ok(31));
        for bad in ["", "7", "\n", "0x7\n", "7\n7\n", "10000000000000000\n"] {
            assert_eq!(
                parse_sev_status(bad).unwrap_err().code,
                E_META_BAD,
                "{bad:?}"
            );
        }
        let reader = open_evidence_reader(&fx("ordinary-7.0")).expect("opens");
        assert_eq!(sev_status(&reader), None);
    }

    #[test]
    fn malformed_fixture_cpuid_refuses() {
        let err = open_evidence_reader(&fx("meta-bad-cpuid")).unwrap_err();
        assert_eq!(err.code, E_META_BAD);
        let good = "40000000=00000001,00000002,00000003,00000004\n";
        assert_eq!(parse_cpuid(good), Ok(vec![(0x4000_0000, [1, 2, 3, 4])]));
        for bad in [
            "",
            "\n",
            "40000000=1,2,3,4\n",
            "40000000=00000001,00000002,00000003,00000004,00000005\n",
            "0x400000=00000001,00000002,00000003,00000004\n",
            "4000000A=00000001,00000002,00000003,00000004\n",
            &format!("{good}{good}"),
            &format!("{good}\n{good}"),
        ] {
            assert_eq!(parse_cpuid(bad).unwrap_err().code, E_META_BAD, "{bad:?}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn live_cpuid_reads_the_instruction() {
        let r = open_evidence_reader("").expect("live reader opens");
        // Leaf 0 names the highest basic leaf; every x86_64 CPU has leaf 1.
        assert!(cpuid(&r, 0).expect("live leaf")[0] >= 1);
    }

    #[test]
    fn denied_list_ok() {
        let r = open_evidence_reader(&fx("denied-tracepoint")).expect("fixture opens");
        assert_eq!(r.denied.len(), 1);
        assert_eq!(
            r.denied[0],
            "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format"
        );
    }

    #[test]
    fn file_state_split() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        assert_eq!(file_state(&r, "/proc/cpuinfo"), EVIDENCE_OK);
        assert_eq!(file_state(&r, "/proc/no-such-memveil"), EVIDENCE_ABSENT);
        let d = open_evidence_reader(&fx("denied-tracepoint")).expect("fixture opens");
        assert_eq!(
            file_state(
                &d,
                "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format"
            ),
            EVIDENCE_DENIED
        );
    }

    #[test]
    fn eacces_parent_is_denied() {
        assert_ne!(geteuid_live(), 0, "run this as a normal user");
        let base = TestDir::create("memveil-m1-perm").expect("mkdtemp");
        let sub = base.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir sub");
        std::fs::write(sub.join("f"), b"x").expect("write f");
        set_mode(&sub, 0);
        let r = open_evidence_reader("").expect("live reader opens");
        let f = sub.join("f").to_str().unwrap().to_string();
        assert_eq!(file_state(&r, &f), EVIDENCE_DENIED);
        assert_eq!(
            file_state(&r, &format!("{}/no-such-memveil", base.as_str())),
            EVIDENCE_ABSENT
        );
        set_mode(&sub, 0o755);
    }

    #[cfg(test)]
    fn set_mode(path: &std::path::Path, mode: u32) {
        use std::ffi::CString;
        let c = CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: NUL-terminated live path.
        let rc = unsafe { libc::chmod(c.as_ptr(), mode as libc::mode_t) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn read_absent() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        expect_code(read_evidence(&r, "/proc/no-such-memveil", 1024), E_ABSENT);
    }

    #[test]
    fn read_denied() {
        let r = open_evidence_reader(&fx("denied-tracepoint")).expect("fixture opens");
        expect_code(
            read_evidence(
                &r,
                "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format",
                65536,
            ),
            E_DENIED,
        );
    }

    #[test]
    fn read_too_big() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        expect_code(read_evidence(&r, "/proc/cpuinfo", 10), E_TOO_BIG);
    }

    #[test]
    fn bytes_to_text_lossy() {
        assert_eq!(bytes_to_text(b"ab"), "ab");
        let rep = bytes_to_text(&[0xFF]);
        assert_eq!(rep.len(), 3);
    }

    #[test]
    fn utf8_valid() {
        assert!(is_valid_utf8(b"abc"));
        assert!(is_valid_utf8(b""));
        assert!(is_valid_utf8(&[0x63, 0xC3, 0xA9]));
        assert!(is_valid_utf8(&[0xE6, 0x97, 0xA5]));
        assert!(is_valid_utf8(&[0xF0, 0x9F, 0x98, 0x80]));
    }

    #[test]
    fn utf8_invalid() {
        assert!(!is_valid_utf8(&[0xFF]));
        assert!(!is_valid_utf8(&[0x80]));
        assert!(!is_valid_utf8(&[0xC0, 0xAF]));
        assert!(!is_valid_utf8(&[0xE0, 0x80, 0x80]));
        assert!(!is_valid_utf8(&[0xED, 0xA0, 0x80]));
        assert!(!is_valid_utf8(&[0xF0, 0x80, 0x80, 0x80]));
        assert!(!is_valid_utf8(&[0xF4, 0x90, 0x80, 0x80]));
        assert!(!is_valid_utf8(&[0xF5, 0x80, 0x80, 0x80]));
        assert!(!is_valid_utf8(&[0xE2, 0x82]));
        assert!(!is_valid_utf8(&[0xE2, 0x28, 0xA1]));
    }

    /// One hostile fixture plus an outside secret file.
    fn evil_root() -> TestDir {
        let tmp = TestDir::create("memveil-contain").expect("mkdtemp");
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).expect("mkdir root");
        std::fs::write(
            root.join("meta.txt"),
            "arch=x86_64\nrelease=7.0.0-test\neuid=0\n",
        )
        .expect("write meta");
        std::fs::create_dir(root.join("sys")).expect("mkdir sys");
        std::fs::write(root.join("sys").join("x"), "inside").expect("write x");
        std::fs::write(tmp.path().join("secret"), "OUTSIDE").expect("write secret");
        std::os::unix::fs::symlink(tmp.path().join("secret"), root.join("link"))
            .expect("symlink file");
        std::os::unix::fs::symlink(tmp.path(), root.join("sub")).expect("symlink dir");
        tmp
    }

    fn evil_reader_path(tmp: &TestDir) -> String {
        tmp.path().join("root").to_str().unwrap().to_string()
    }

    #[test]
    fn fixture_symlink_file_refuses() {
        let tmp = evil_root();
        let reader = open_evidence_reader(&evil_reader_path(&tmp)).expect("fixture opens");
        let ok = read_evidence(&reader, "/sys/x", 65536).expect("inside reads");
        assert_eq!(bytes_to_text(&ok), "inside");
        expect_code(read_evidence(&reader, "/link", 65536), E_DENIED);
    }

    #[test]
    fn fixture_symlink_dir_refuses() {
        let tmp = evil_root();
        let reader = open_evidence_reader(&evil_reader_path(&tmp)).expect("fixture opens");
        expect_code(read_evidence(&reader, "/sub/secret", 65536), E_DENIED);
    }

    #[test]
    fn fixture_dotdot_refuses() {
        let tmp = evil_root();
        let reader = open_evidence_reader(&evil_reader_path(&tmp)).expect("fixture opens");
        expect_code(read_evidence(&reader, "/../secret", 65536), E_DENIED);
    }

    #[test]
    fn fixture_absent_stays_absent() {
        let tmp = evil_root();
        let reader = open_evidence_reader(&evil_reader_path(&tmp)).expect("fixture opens");
        expect_code(read_evidence(&reader, "/sys/nope", 65536), E_ABSENT);
    }

    #[test]
    fn fixture_symlink_meta_refuses() {
        let tmp = TestDir::create("memveil-contain").expect("mkdtemp");
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).expect("mkdir root");
        std::fs::write(
            tmp.path().join("real-meta"),
            "arch=x86_64\nrelease=7.0.0-test\neuid=0\n",
        )
        .expect("write meta");
        std::os::unix::fs::symlink(tmp.path().join("real-meta"), root.join("meta.txt"))
            .expect("symlink meta");
        let err = open_evidence_reader(root.to_str().unwrap()).unwrap_err();
        assert_eq!(err.code, E_META_BAD);
    }

    #[test]
    fn fs_type_live() {
        // /tmp exists on every test host: the answer is a
        // known name or an explicit unknown-magic marker.
        let got = fs_type_name("/tmp");
        assert_ne!(got, "");
        assert_ne!(got, "unavailable: statfs failed");
        let known = matches!(
            got.as_str(),
            "tmpfs" | "ext2/ext3/ext4" | "overlay" | "xfs" | "btrfs" | "nfs" | "9p" | "fuse"
        );
        assert!(known || got.starts_with("unknown:0x"), "got {got}");
    }

    #[test]
    fn fs_type_missing() {
        assert_eq!(
            fs_type_name("/nonexistent-dir-xyz-123"),
            "unavailable: statfs failed"
        );
    }

    #[test]
    fn live_reader_reports_host() {
        let r = open_evidence_reader("").expect("live reader opens");
        assert!(!r.arch.is_empty());
        assert!(!r.release.is_empty());
        assert_eq!(r.euid, geteuid_live());
        assert!(r.denied.is_empty());
        assert_eq!(r.asserted_guest_tech, "");
    }

    #[test]
    fn uid_helpers_match_libc() {
        // SAFETY: pure id queries.
        unsafe {
            assert_eq!(geteuid_live(), libc::geteuid() as i64);
        }
    }

    #[test]
    fn evidence_path_maps_root() {
        let live = open_evidence_reader("").expect("live reader opens");
        assert_eq!(evidence_path(&live, "/proc/cpuinfo"), "/proc/cpuinfo");
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        assert_eq!(
            evidence_path(&r, "/proc/cpuinfo"),
            format!("{}/proc/cpuinfo", fx("ordinary-7.0"))
        );
    }

    #[test]
    fn denied_lookup() {
        let live = open_evidence_reader("").expect("live reader opens");
        assert!(!is_denied(&live, "/proc/cpuinfo"));
        let r = open_evidence_reader(&fx("denied-tracepoint")).expect("fixture opens");
        assert!(is_denied(
            &r,
            "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format"
        ));
        assert!(!is_denied(&r, "/proc/cpuinfo"));
    }

    #[test]
    fn exists_f_ok_split() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        assert!(exists_f_ok(&r, "/proc/cpuinfo"));
        assert!(!exists_f_ok(&r, "/proc/no-such-memveil"));
        // A strict denied ancestor hides the path; a denied path
        // itself still exists, since denied is never absent.
        let mut hidden = r.clone();
        hidden.denied.push("/proc".to_string());
        assert!(!exists_f_ok(&hidden, "/proc/cpuinfo"));
        let mut itself = r.clone();
        itself.denied.push("/proc/cpuinfo".to_string());
        assert!(exists_f_ok(&itself, "/proc/cpuinfo"));
    }

    #[test]
    fn read_host_file_split() {
        let missing: Result<Vec<u8>, EvidenceError> =
            read_host_file("/nonexistent-memveil-host-file-xyz", "probe", 1024);
        assert_eq!(missing.unwrap_err().code, E_IO);
        let tmp = TestDir::create("memveil-hostread").expect("mkdtemp");
        let f = tmp.path().join("f");
        std::fs::write(&f, b"0123456789").expect("write f");
        let path = f.to_str().unwrap().to_string();
        let data = read_host_file(&path, "probe", 1024).expect("host read works");
        assert_eq!(data, b"0123456789");
        let big = read_host_file(&path, "probe", 4).unwrap_err();
        assert_eq!(big.code, E_TOO_BIG);
    }

    struct CollectSink {
        lines: Vec<Vec<u8>>,
    }

    impl LineSink for CollectSink {
        fn feed(&mut self, line: Vec<u8>) -> String {
            self.lines.push(line);
            String::new()
        }
    }

    struct FailOnSink {
        needle: Vec<u8>,
        seen: Vec<Vec<u8>>,
    }

    impl LineSink for FailOnSink {
        fn feed(&mut self, line: Vec<u8>) -> String {
            self.seen.push(line.clone());
            if line == self.needle {
                return "bad line".to_string();
            }
            String::new()
        }
    }

    #[test]
    fn stream_splits_skips_and_delivers_tail() {
        let tmp = TestDir::create("memveil-stream").expect("mkdtemp");
        let f = tmp.path().join("f");
        std::fs::write(&f, b"one\n\ntwo\ntail-no-newline").expect("write f");
        let path = f.to_str().unwrap().to_string();
        let mut sink = CollectSink { lines: Vec::new() };
        stream_host_lines(&path, "probe", 65536, &mut sink).expect("streams");
        assert_eq!(
            sink.lines,
            vec![
                b"one".to_vec(),
                b"two".to_vec(),
                b"tail-no-newline".to_vec()
            ]
        );
    }

    #[test]
    fn stream_stops_after_first_failure() {
        let tmp = TestDir::create("memveil-stream").expect("mkdtemp");
        let f = tmp.path().join("f");
        std::fs::write(&f, b"one\nbad\ntwo\n").expect("write f");
        let path = f.to_str().unwrap().to_string();
        let mut sink = FailOnSink {
            needle: b"bad".to_vec(),
            seen: Vec::new(),
        };
        stream_host_lines(&path, "probe", 65536, &mut sink).expect("stops clean");
        assert_eq!(sink.seen, vec![b"one".to_vec(), b"bad".to_vec()]);
    }

    #[test]
    fn stream_tail_failure_ignored() {
        // An unterminated trailing span is still delivered, but its
        // feed result is ignored: the stream already reached EOF.
        let tmp = TestDir::create("memveil-stream").expect("mkdtemp");
        let f = tmp.path().join("f");
        std::fs::write(&f, b"one\nbad").expect("write f");
        let path = f.to_str().unwrap().to_string();
        let mut sink = FailOnSink {
            needle: b"bad".to_vec(),
            seen: Vec::new(),
        };
        stream_host_lines(&path, "probe", 65536, &mut sink).expect("tail ok");
        assert_eq!(sink.seen, vec![b"one".to_vec(), b"bad".to_vec()]);
    }

    #[test]
    fn stream_ends_where_it_is_told_and_names_open_errors() {
        let mut sink = CollectSink { lines: Vec::new() };
        let err = stream_host_lines("/nonexistent-memveil-stream-xyz", "probe", 65536, &mut sink)
            .unwrap_err();
        assert_eq!(err.code, E_IO);
        let tmp = TestDir::create("memveil-stream").expect("mkdtemp");
        let f = tmp.path().join("f");
        std::fs::write(&f, b"01\n3456789\n").expect("write f");
        stream_host_lines(f.to_str().unwrap(), "probe", 4, &mut sink).expect("a part");
        assert_eq!(sink.lines, [b"01".to_vec(), b"3".to_vec()]);
    }

    #[test]
    fn error_names_the_type_code_and_message() {
        let err = EvidenceError {
            code: E_ABSENT,
            message: "/x: absent".to_string(),
        };
        assert_eq!(err.to_string(), "EvidenceError(code=3, message=/x: absent)");
    }

    #[test]
    fn gate_fixture_probe_smoke() {
        // The prechecks/tracefs suites share these trees; prove the
        // helper resolves one here so path rot fails fast.
        let r = open_evidence_reader(&gate_fixture("base")).expect("gate base opens");
        assert!(!r.release.is_empty());
    }

    #[test]
    fn preflight_allowlist_exact() {
        for path in PREFLIGHT_EXACT_PATHS {
            assert!(preflight_path_allowed(path), "{path}");
        }
        assert_eq!(PREFLIGHT_EXACT_PATHS.len(), 10);
    }

    #[test]
    fn preflight_allowlist_families() {
        for path in [
            "/sys/block",
            "/sys/block/dm-0",
            "/sys/block/sda",
            "/sys/block/nvme0n1",
            "/sys/block/zram0",
            "/sys/block/dm-0/slaves",
            "/sys/block/dm-0/dm/uuid",
            "/sys/block/dm-0/dm/name",
            "/sys/block/zram0/backing_dev",
            "/sys/block/sda/sda2",
            "/sys/block/sda/sda2/slaves",
            "/sys/block/nvme0n1/nvme0n1p1/dm/uuid",
            "/sys/block/dm-0/dm/name",
        ] {
            assert!(preflight_path_allowed(path), "{path}");
        }
    }

    #[test]
    fn preflight_allowlist_refusals() {
        // Bypass-shaped paths: device nodes, debugfs, kcore,
        // deeper sysfs, escapes, bad segments. (Self-memory
        // paths refuse the same way by falling outside the
        // allowlist; the privacy audit forbids spelling them
        // outside comments, so they pin no vector here.)
        let long = format!("/sys/block/{}", "d".repeat(65));
        for path in [
            "/dev/null",
            "/dev/dm-0",
            "/dev/mapper/crypt",
            "/proc/kcore",
            "/sys/kernel/debug/swiotlb",
            "/sys/block/dm-0/dm",
            "/sys/block/dm-0/dm/uuid/extra",
            "/sys/block/dm-0/slaves/sda2",
            "/sys/block/dm-0/backing_dev/x",
            "/sys/block/sda/sda2/backing_dev",
            "/sys/block/a/b/c/d/e",
            "/sys/block/../power/state",
            "/sys/block/.",
            "/sys/block/..",
            "/sys/block/",
            "/sys/block",
            "/proc/swaps/x",
            "/sys/power",
            "",
            "relative/path",
            long.as_str(),
            "/sys/block/has space/dm/uuid",
            "/sys/block/has/slash/x/dm/uuid",
        ] {
            if path == "/sys/block" {
                assert!(preflight_path_allowed(path), "{path}");
            } else {
                assert!(!preflight_path_allowed(path), "{path}");
            }
        }
        assert!(!preflight_device_segment(""));
        assert!(!preflight_device_segment("."));
        assert!(!preflight_device_segment(".."));
        assert!(!preflight_device_segment("has space"));
        assert!(!preflight_device_segment("has/slash"));
        assert!(!preflight_device_segment(&"d".repeat(65)));
        assert!(preflight_device_segment(&"d".repeat(64)));
        assert!(preflight_device_segment("dm-0"));
        assert!(preflight_device_segment("nvme0n1p1"));
    }

    #[test]
    fn preflight_refuses_before_touch() {
        // /dev/null reads on every host: refusal must precede it.
        let live = open_evidence_reader("").expect("live opens");
        let err = read_preflight(&live, "/dev/null", 8).unwrap_err();
        assert_eq!(err.code, E_DENIED);
        assert_eq!(preflight_state(&live, "/dev/null"), EVIDENCE_DENIED);
        assert_eq!(preflight_state(&live, "/proc/kcore"), EVIDENCE_DENIED);
        let err = list_preflight_dir(&live, "/proc", 8).unwrap_err();
        assert_eq!(err.code, E_DENIED);
        let err = list_preflight_dir(&live, "/proc/swaps", 8).unwrap_err();
        assert_eq!(err.code, E_DENIED);
    }

    /// Scratch fixture tree with only a meta header.
    fn preflight_tree() -> TestDir {
        let tmp = TestDir::create("memveil-preflight").expect("mkdtemp");
        std::fs::write(
            tmp.path().join("meta.txt"),
            b"arch=x86_64\nrelease=7.0.0-test\neuid=1001\n",
        )
        .expect("meta");
        tmp
    }

    #[test]
    fn preflight_list_fixture_sorted_and_capped() {
        let tmp = preflight_tree();
        let slaves = tmp.path().join("sys/block/dm-0/slaves");
        std::fs::create_dir_all(&slaves).expect("slaves");
        for name in ["sda3", "sda1", "sda2"] {
            std::fs::write(slaves.join(name), b"").expect("slave");
        }
        let r = open_evidence_reader(tmp.as_str()).expect("opens");
        let names = list_preflight_dir(&r, "/sys/block/dm-0/slaves", 64).expect("lists");
        assert_eq!(names, vec!["sda1", "sda2", "sda3"]);
        let err = list_preflight_dir(&r, "/sys/block/dm-0/slaves", 2).unwrap_err();
        assert_eq!(err.code, E_TOO_BIG);
        let block = list_preflight_dir(&r, "/sys/block", 64).expect("block lists");
        assert_eq!(block, vec!["dm-0"]);
        let err = list_preflight_dir(&r, "/sys/block/sda/slaves", 64).unwrap_err();
        assert_eq!(err.code, E_ABSENT);
    }

    #[test]
    fn preflight_list_contained_and_typed() {
        let tmp = preflight_tree();
        std::fs::create_dir_all(tmp.path().join("sys/block")).expect("block");
        std::fs::write(tmp.path().join("sys/block/plain"), b"x").expect("file");
        std::os::unix::fs::symlink("plain", tmp.path().join("sys/block/link")).expect("symlink");
        let r = open_evidence_reader(tmp.as_str()).expect("opens");
        // A symlink final component is denied, never followed.
        let err = list_preflight_dir(&r, "/sys/block/link/slaves", 64).unwrap_err();
        assert_eq!(err.code, E_DENIED);
        // A regular file mid-path fails the contained walk closed.
        let err = list_preflight_dir(&r, "/sys/block/plain/slaves", 64).unwrap_err();
        assert_eq!(err.code, E_DENIED);
        // Slave entry symlinks list by name; resolution never
        // follows them (the swap walk re-validates names).
        let slaves = tmp.path().join("sys/block/dm-1/slaves");
        std::fs::create_dir_all(&slaves).expect("slaves");
        std::os::unix::fs::symlink("/etc/hostname", slaves.join("sda9")).expect("slave link");
        let names = list_preflight_dir(&r, "/sys/block/dm-1/slaves", 64).expect("lists");
        assert_eq!(names, vec!["sda9"]);
    }

    #[test]
    fn preflight_list_rejects_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let tmp = preflight_tree();
        let slaves = tmp.path().join("sys/block/dm-0/slaves");
        std::fs::create_dir_all(&slaves).expect("slaves");
        let hostile = std::ffi::OsString::from_vec(vec![0x66, 0xFF, 0x66]);
        std::fs::write(slaves.join(hostile), b"").expect("hostile");
        let r = open_evidence_reader(tmp.as_str()).expect("opens");
        let err = list_preflight_dir(&r, "/sys/block/dm-0/slaves", 64).unwrap_err();
        assert_eq!(err.code, E_IO);
    }
}
