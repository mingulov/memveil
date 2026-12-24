// SPDX-License-Identifier: GPL-3.0-or-later
//! Narrow identity bindings: grammar, live reads, checks.
//!
//! A profile carries narrow bindings in
//! `identity.source.note` as ordered space-separated `k=v`
//! pairs (section 5 grammar). This module strict-parses the
//! note, reads the live identity sources under a root
//! (`/` live, fixture dir in tests), and compares live
//! values against bindings. Outcomes: bound, mismatch with
//! the key, or uncheckable with the key. A note that does
//! not parse is an unbound reference, never an error.
//!
//! Object admission ([`verify_object`], [`verify_object_program`])
//! takes bytes, from an object file or from inside the program.

use super::btf::MAX_KERNEL_BTF_BYTES;
use super::gzip::gunzip_member;
use super::hash::{bytes_to_hex, sha256_hex};
use super::reader::{
    EVIDENCE_DENIED, EVIDENCE_OK, EvidenceReader, bytes_to_text, file_state, open_evidence_reader,
    read_evidence, read_host_file,
};
use super::tracefs::{probe_tracefs, tracefs_translate};

/// Kernel-config read cap: 8 MiB.
pub const MAX_NARROW_CONFIG_BYTES: usize = 8_388_608;
/// Narrow BTF read cap: the shared kernel BTF cap.
pub const MAX_NARROW_BTF_BYTES: usize = MAX_KERNEL_BTF_BYTES;
/// Trace-format read cap: 1 MiB.
pub const MAX_NARROW_FORMAT_BYTES: usize = 1_048_576;
/// Boot-image read cap: 256 MiB.
pub const MAX_NARROW_IMAGE_BYTES: usize = 268_435_456;
/// Kernel-notes read cap: 1 MiB.
pub const MAX_NARROW_NOTES_BYTES: usize = 1_048_576;
/// Largest admissible ring size: u32::MAX.
pub const MAX_NARROW_RING_BYTES: i64 = 4_294_967_295;

/// Parsed section 5 grammar bindings (rings are canonical decimal).
///
/// Extended lifecycle/copy bindings stay empty for 8-field
/// attempt-only notes; a capture requesting those channels
/// refuses unless the note binds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrowBindings {
    /// Config bytes hash (bare hex).
    pub config: String,
    /// `gz` or `file`.
    pub config_src: String,
    /// Kernel BTF hash (bare hex).
    pub btf: String,
    /// Trace-format hash (bare hex).
    pub format: String,
    /// Attempt object hash (bare hex).
    pub object: String,
    /// Boot-image hash (bare hex).
    pub image: String,
    /// Boot-image build id (40 hex).
    pub image_bid: String,
    /// Attempt ring size (canonical decimal).
    pub ring: String,
    /// Lifecycle object hash (bare hex).
    pub lc_object: String,
    /// Lifecycle ring size (canonical decimal).
    pub lc_ring: String,
    /// Copy object hash (bare hex).
    pub cp_object: String,
    /// Copy ring size (canonical decimal).
    pub cp_ring: String,
}

impl NarrowBindings {
    /// Empty bindings.
    pub fn new() -> Self {
        Self {
            config: String::new(),
            config_src: String::new(),
            btf: String::new(),
            format: String::new(),
            object: String::new(),
            image: String::new(),
            image_bid: String::new(),
            ring: String::new(),
            lc_object: String::new(),
            lc_ring: String::new(),
            cp_object: String::new(),
            cp_ring: String::new(),
        }
    }
}

impl Default for NarrowBindings {
    fn default() -> Self {
        Self::new()
    }
}

/// One note parse (bindings valid only when ok).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrowParse {
    /// True when the note parsed.
    pub ok: bool,
    /// The parsed bindings.
    pub bindings: NarrowBindings,
    /// Refusal detail; empty on success.
    pub message: String,
}

impl NarrowParse {
    fn new() -> Self {
        Self {
            ok: false,
            bindings: NarrowBindings::new(),
            message: String::new(),
        }
    }
}

/// One live identity read: value hex, or uncheckable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveValue {
    /// `value` or `uncheckable`.
    pub state: String,
    /// The hex value; empty unless `value`.
    pub value: String,
    /// Uncheckable detail; empty when valued.
    pub detail: String,
}

impl LiveValue {
    fn new() -> Self {
        Self {
            state: String::new(),
            value: String::new(),
            detail: String::new(),
        }
    }
}

/// Live kernel-config read plus the source that served it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLive {
    /// The hashed value.
    pub value: LiveValue,
    /// `gz`, `file`, or "" when no source read.
    pub src: String,
}

impl ConfigLive {
    fn new() -> Self {
        Self {
            value: LiveValue::new(),
            src: String::new(),
        }
    }
}

/// Live values for every grammar key (rings set by record).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrowLive {
    /// Live config hash.
    pub config: LiveValue,
    /// Live config source.
    pub config_src: String,
    /// Live BTF hash.
    pub btf: LiveValue,
    /// Live format hash.
    pub format: LiveValue,
    /// Live image hash.
    pub image: LiveValue,
    /// Live image build id.
    pub image_bid: LiveValue,
}

impl NarrowLive {
    /// Empty live values.
    pub fn new() -> Self {
        Self {
            config: LiveValue::new(),
            config_src: String::new(),
            btf: LiveValue::new(),
            format: LiveValue::new(),
            image: LiveValue::new(),
            image_bid: LiveValue::new(),
        }
    }
}

impl Default for NarrowLive {
    fn default() -> Self {
        Self::new()
    }
}

/// One binding check: bound, mismatch, or uncheckable + key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrowVerdict {
    /// `bound`, `mismatch`, or `uncheckable`.
    pub state: String,
    /// The deciding key; empty when bound.
    pub key: String,
}

impl NarrowVerdict {
    fn new() -> Self {
        Self {
            state: String::new(),
            key: String::new(),
        }
    }
}

/// One kernel config text read: text, denied, none, unreadable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigText {
    /// `text`, `denied`, `none`, or `unreadable`.
    pub state: String,
    /// `gz` or `file`.
    pub src: String,
    /// The decoded text; empty unless `text`.
    pub text: String,
}

impl ConfigText {
    fn new() -> Self {
        Self {
            state: "none".to_string(),
            src: String::new(),
            text: String::new(),
        }
    }
}

fn is_hex_byte(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

/// Split on single spaces; empty pieces stay (strictness).
fn split_spaces(note: &str) -> Vec<String> {
    note.as_bytes()
        .split(|b| *b == 0x20)
        .map(|piece| std::str::from_utf8(piece).unwrap_or("").to_string())
        .collect()
}

/// Value after `key=`, or "" when the key does not match.
fn field_value(field: &str, key: &str) -> String {
    let want = format!("{key}=");
    let fb = field.as_bytes();
    let wb = want.as_bytes();
    if fb.len() <= wb.len() {
        return String::new();
    }
    for i in 0..wb.len() {
        if fb[i] != wb[i] {
            return String::new();
        }
    }
    std::str::from_utf8(&fb[wb.len()..])
        .unwrap_or("")
        .to_string()
}

/// True for exactly "sha256:" plus 64 lowercase hex digits.
pub fn is_sha256_value(text: &str) -> bool {
    let pre = "sha256:";
    let tb = text.as_bytes();
    let pb = pre.as_bytes();
    if tb.len() != pb.len() + 64 {
        return false;
    }
    for i in 0..pb.len() {
        if tb[i] != pb[i] {
            return false;
        }
    }
    for b in &tb[pb.len()..tb.len()] {
        if !is_hex_byte(*b) {
            return false;
        }
    }
    true
}

fn sha256_hex_value(text: &str) -> String {
    text.get(7..).unwrap_or("").to_string()
}

fn is_bid_value(text: &str) -> bool {
    let tb = text.as_bytes();
    if tb.len() != 40 {
        return false;
    }
    for b in tb {
        if !is_hex_byte(*b) {
            return false;
        }
    }
    true
}

/// Canonical decimal ring size, or "" when invalid.
fn parse_ring_value(text: &str) -> String {
    let tb = text.as_bytes();
    if tb.is_empty() || tb.len() > 10 {
        return String::new();
    }
    if tb[0] < 0x31 || tb[0] > 0x39 {
        return String::new();
    }
    let mut v: i64 = 0;
    for b in tb {
        if *b < 0x30 || *b > 0x39 {
            return String::new();
        }
        let d = i64::from(*b) - 0x30;
        if v > (MAX_NARROW_RING_BYTES - d) / 10 {
            return String::new();
        }
        v = v * 10 + d;
    }
    text.to_string()
}

/// Strict-parse the section 5 grammar note.
///
/// Fixed order, exact keys, single spaces, lowercase
/// hex, exact lengths: 8 fields for attempt-only notes,
/// 12 with the appended lc_object/lc_ring_bytes/cp_object/
/// cp_ring_bytes bindings. Anything else is an unbound
/// reference (ok False, key named, never an error).
pub fn parse_narrow_note(note: &str) -> NarrowParse {
    let mut out = NarrowParse::new();
    let fields = split_spaces(note);
    if fields.len() != 8 && fields.len() != 12 {
        out.message = "narrow note: want 8 or 12 fields".to_string();
        return out;
    }
    let config = field_value(&fields[0], "config");
    let config_src = field_value(&fields[1], "config_src");
    let btf = field_value(&fields[2], "btf");
    let format = field_value(&fields[3], "format");
    let object = field_value(&fields[4], "object");
    let image = field_value(&fields[5], "image");
    let image_bid = field_value(&fields[6], "image_bid");
    let ring = field_value(&fields[7], "ring_bytes");
    if config.is_empty() || !is_sha256_value(&config) {
        out.message = "narrow note: bad config".to_string();
        return out;
    }
    if config_src != "gz" && config_src != "file" {
        out.message = "narrow note: bad config_src".to_string();
        return out;
    }
    if btf.is_empty() || !is_sha256_value(&btf) {
        out.message = "narrow note: bad btf".to_string();
        return out;
    }
    if format.is_empty() || !is_sha256_value(&format) {
        out.message = "narrow note: bad format".to_string();
        return out;
    }
    if object.is_empty() || !is_sha256_value(&object) {
        out.message = "narrow note: bad object".to_string();
        return out;
    }
    if image.is_empty() || !is_sha256_value(&image) {
        out.message = "narrow note: bad image".to_string();
        return out;
    }
    if image_bid.is_empty() || !is_bid_value(&image_bid) {
        out.message = "narrow note: bad image_bid".to_string();
        return out;
    }
    let ring_ok = parse_ring_value(&ring);
    if ring_ok.is_empty() {
        out.message = "narrow note: bad ring_bytes".to_string();
        return out;
    }
    out.ok = true;
    out.bindings.config = sha256_hex_value(&config);
    out.bindings.config_src = config_src;
    out.bindings.btf = sha256_hex_value(&btf);
    out.bindings.format = sha256_hex_value(&format);
    out.bindings.object = sha256_hex_value(&object);
    out.bindings.image = sha256_hex_value(&image);
    out.bindings.image_bid = image_bid;
    out.bindings.ring = ring_ok;
    if fields.len() == 12 {
        let lc_object = field_value(&fields[8], "lc_object");
        let lc_ring = field_value(&fields[9], "lc_ring_bytes");
        let cp_object = field_value(&fields[10], "cp_object");
        let cp_ring = field_value(&fields[11], "cp_ring_bytes");
        if lc_object.is_empty() || !is_sha256_value(&lc_object) {
            out.ok = false;
            out.message = "narrow note: bad lc_object".to_string();
            return out;
        }
        let lc_ring_ok = parse_ring_value(&lc_ring);
        if lc_ring_ok.is_empty() {
            out.ok = false;
            out.message = "narrow note: bad lc_ring_bytes".to_string();
            return out;
        }
        if cp_object.is_empty() || !is_sha256_value(&cp_object) {
            out.ok = false;
            out.message = "narrow note: bad cp_object".to_string();
            return out;
        }
        let cp_ring_ok = parse_ring_value(&cp_ring);
        if cp_ring_ok.is_empty() {
            out.ok = false;
            out.message = "narrow note: bad cp_ring_bytes".to_string();
            return out;
        }
        out.bindings.lc_object = sha256_hex_value(&lc_object);
        out.bindings.lc_ring = lc_ring_ok;
        out.bindings.cp_object = sha256_hex_value(&cp_object);
        out.bindings.cp_ring = cp_ring_ok;
    }
    out.message = String::new();
    out
}

fn join(root: &str, path: &str) -> String {
    if root == "/" || root.is_empty() {
        return path.to_string();
    }
    format!("{root}{path}")
}

fn uncheckable(detail: String) -> LiveValue {
    let mut v = LiveValue::new();
    v.state = "uncheckable".to_string();
    v.value = String::new();
    v.detail = detail;
    v
}

fn valued(hex: String) -> LiveValue {
    let mut v = LiveValue::new();
    v.state = "value".to_string();
    v.value = hex;
    v.detail = String::new();
    v
}

/// First available config source, hashed (bytes, gunzipped).
///
/// /boot/config-<release> stands in only when /proc/config.gz
/// cannot be read. A damaged one refuses: it is the running
/// kernel's own statement, and a file on disk is weaker.
pub fn read_live_config(root: &str, release: &str) -> ConfigLive {
    let mut out = ConfigLive::new();
    let gz_path = join(root, "/proc/config.gz");
    if let Ok(gz) = read_host_file(&gz_path, "config", MAX_NARROW_CONFIG_BYTES) {
        out.src = "gz".to_string();
        if gz.len() >= 2 && gz[0] == 0x1F && gz[1] == 0x8B {
            let inflated = gunzip_member(&gz);
            if !inflated.ok {
                out.value = uncheckable(inflated.message);
                return out;
            }
            out.value = valued(sha256_hex(&inflated.data));
            return out;
        }
        out.value = valued(sha256_hex(&gz));
        return out;
    }
    let file_path = join(root, &format!("/boot/config-{release}"));
    if let Ok(raw) = read_host_file(&file_path, "config", MAX_NARROW_CONFIG_BYTES) {
        out.src = "file".to_string();
        out.value = valued(sha256_hex(&raw));
        return out;
    }
    out.src = String::new();
    out.value = uncheckable("no config source".to_string());
    out
}

/// First available config source, decoded to text.
///
/// Mirrors read_live_config source order (/proc/config.gz
/// then /boot/config-<release>) but stays denied-aware:
/// denied evidence is never read through, and a denied
/// source with no readable fallback reports denied.
pub fn read_live_config_text(reader: &EvidenceReader, release: &str) -> ConfigText {
    let mut out = ConfigText::new();
    let gz_path = "/proc/config.gz".to_string();
    let boot_path = format!("/boot/config-{release}");
    let gz_st = file_state(reader, &gz_path);
    let boot_st = file_state(reader, &boot_path);
    if gz_st == EVIDENCE_OK
        && let Ok(gz) = read_evidence(reader, &gz_path, MAX_NARROW_CONFIG_BYTES)
    {
        out.src = "gz".to_string();
        let is_gz = gz.len() >= 2 && gz[0] == 0x1F && gz[1] == 0x8B;
        if is_gz {
            let inflated = gunzip_member(&gz);
            if !inflated.ok {
                out.state = "unreadable".to_string();
                return out;
            }
            out.text = bytes_to_text(&inflated.data);
            out.state = "text".to_string();
            return out;
        }
        out.text = bytes_to_text(&gz);
        out.state = "text".to_string();
        return out;
    }
    if boot_st == EVIDENCE_OK {
        match read_evidence(reader, &boot_path, MAX_NARROW_CONFIG_BYTES) {
            Ok(raw) => {
                out.src = "file".to_string();
                out.text = bytes_to_text(&raw);
                out.state = "text".to_string();
                return out;
            }
            Err(_) => {
                out.src = "file".to_string();
                out.state = "unreadable".to_string();
                return out;
            }
        }
    }
    if gz_st == EVIDENCE_DENIED || boot_st == EVIDENCE_DENIED {
        out.state = "denied".to_string();
        if gz_st == EVIDENCE_DENIED {
            out.src = "gz".to_string();
        } else {
            out.src = "file".to_string();
        }
        return out;
    }
    out.state = "none".to_string();
    out
}

/// Hash one raw identity file (btf, format, image).
pub fn read_live_bytes(root: &str, path: &str, what: &str, cap: usize) -> LiveValue {
    match read_host_file(&join(root, path), what, cap) {
        Ok(raw) => valued(sha256_hex(&raw)),
        Err(_) => uncheckable(format!("{what} unreadable")),
    }
}

fn notes_u32(data: &[u8], at: i64) -> i64 {
    let at = at as usize;
    i64::from(data[at])
        | (i64::from(data[at + 1]) << 8)
        | (i64::from(data[at + 2]) << 16)
        | (i64::from(data[at + 3]) << 24)
}

/// First NT_GNU_BUILD_ID (type 3, name GNU) as 40 hex.
///
/// Malformed notes, a GNU note with a non-20-byte
/// descriptor, or no GNU note all report uncheckable.
pub fn parse_notes_bid(data: &[u8]) -> LiveValue {
    let total = data.len() as i64;
    let mut pos: i64 = 0;
    while pos + 12 <= total {
        let namesz = notes_u32(data, pos);
        let descsz = notes_u32(data, pos + 4);
        let ntype = notes_u32(data, pos + 8);
        pos += 12;
        if namesz < 0 || descsz < 0 {
            return uncheckable("notes unparseable".to_string());
        }
        let name_end = pos + ((namesz + 3) / 4) * 4;
        if name_end > total {
            return uncheckable("notes unparseable".to_string());
        }
        let is_gnu = ntype == 3
            && namesz == 4
            && data[pos as usize] == 0x47
            && data[(pos + 1) as usize] == 0x4E
            && data[(pos + 2) as usize] == 0x55
            && data[(pos + 3) as usize] == 0;
        pos = name_end;
        let desc_end = pos + ((descsz + 3) / 4) * 4;
        if desc_end > total {
            return uncheckable("notes unparseable".to_string());
        }
        if is_gnu {
            if descsz != 20 {
                return uncheckable("build-id malformed".to_string());
            }
            let mut desc: Vec<u8> = Vec::new();
            for i in 0..20 {
                desc.push(data[(pos + i) as usize]);
            }
            return valued(bytes_to_hex(&desc));
        }
        pos = desc_end;
    }
    uncheckable("no build-id note".to_string())
}

/// Running kernel GNU build-id from /sys/kernel/notes.
pub fn read_live_bid(root: &str) -> LiveValue {
    match read_host_file(
        &join(root, "/sys/kernel/notes"),
        "notes",
        MAX_NARROW_NOTES_BYTES,
    ) {
        Ok(raw) => parse_notes_bid(&raw),
        Err(_) => uncheckable("notes unreadable".to_string()),
    }
}

/// Compare live values against bindings (grammar order).
///
/// First failure wins: config_src, config, btf, format,
/// object, image, image_bid, ring_bytes.
pub fn check_narrow(bind: &NarrowBindings, live: &NarrowLive) -> NarrowVerdict {
    let mut out = NarrowVerdict::new();
    if live.config_src.is_empty() {
        out.state = "uncheckable".to_string();
        out.key = "config".to_string();
        return out;
    }
    if live.config_src != bind.config_src {
        out.state = "mismatch".to_string();
        out.key = "config_src".to_string();
        return out;
    }
    if live.config.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "config".to_string();
        return out;
    }
    if live.config.value != bind.config {
        out.state = "mismatch".to_string();
        out.key = "config".to_string();
        return out;
    }
    if live.btf.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "btf".to_string();
        return out;
    }
    if live.btf.value != bind.btf {
        out.state = "mismatch".to_string();
        out.key = "btf".to_string();
        return out;
    }
    if live.format.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "format".to_string();
        return out;
    }
    if live.format.value != bind.format {
        out.state = "mismatch".to_string();
        out.key = "format".to_string();
        return out;
    }
    if live.image.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "image".to_string();
        return out;
    }
    if live.image.value != bind.image {
        out.state = "mismatch".to_string();
        out.key = "image".to_string();
        return out;
    }
    if live.image_bid.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "image_bid".to_string();
        return out;
    }
    if live.image_bid.value != bind.image_bid {
        out.state = "mismatch".to_string();
        out.key = "image_bid".to_string();
        return out;
    }
    out.state = "bound".to_string();
    out.key = String::new();
    out
}

/// One pinned trace-format field (name, type, offset, size).
struct FieldPin {
    name: String,
    ftype: String,
    offset: i64,
    size: i64,
}

/// Fields the BPF program reads, plus the common_type anchor.
///
/// Derived from the pinned tracepoint header plus natural
/// alignment: dev_name __data_loc u32 @8, padding to @16,
/// dma_mask u64 @16, dev_addr u64 @24, size u64 @32,
/// force bool @40.
fn layout_pins() -> Vec<FieldPin> {
    vec![
        FieldPin {
            name: "common_type".to_string(),
            ftype: "unsigned short".to_string(),
            offset: 0,
            size: 2,
        },
        FieldPin {
            name: "dev_name".to_string(),
            ftype: "__data_loc char[]".to_string(),
            offset: 8,
            size: 4,
        },
        FieldPin {
            name: "size".to_string(),
            ftype: "size_t".to_string(),
            offset: 32,
            size: 8,
        },
        FieldPin {
            name: "force".to_string(),
            ftype: "bool".to_string(),
            offset: 40,
            size: 1,
        },
    ]
}

/// Split bytes on newlines; a trailing empty piece is dropped.
fn split_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut out: Vec<&[u8]> = data.split(|b| *b == 0x0A).collect();
    if out.last().is_some_and(|last| last.is_empty()) {
        out.pop();
    }
    out
}

fn starts_with(line: &[u8], pre: &str) -> bool {
    let pb = pre.as_bytes();
    if line.len() < pb.len() {
        return false;
    }
    for i in 0..pb.len() {
        if line[i] != pb[i] {
            return false;
        }
    }
    true
}

/// Decimal value, or -1 when empty, long, or non-decimal.
fn parse_decimal(digits: &[u8]) -> i64 {
    if digits.is_empty() || digits.len() > 10 {
        return -1;
    }
    let mut v: i64 = 0;
    for b in digits {
        if *b < 0x30 || *b > 0x39 {
            return -1;
        }
        let d = i64::from(*b) - 0x30;
        if v > (2_147_483_647 - d) / 10 {
            return -1;
        }
        v = v * 10 + d;
    }
    v
}

fn split_tabs(line: &[u8]) -> Vec<&[u8]> {
    line.split(|b| *b == 0x09).collect()
}

struct FormatField {
    ok: bool,
    name: String,
    ftype: String,
    offset: i64,
    size: i64,
}

impl FormatField {
    fn new() -> Self {
        Self {
            ok: false,
            name: String::new(),
            ftype: String::new(),
            offset: -1,
            size: -1,
        }
    }
}

/// True when the text holds an embedded NUL byte.
fn has_nul(text: &str) -> bool {
    text.as_bytes().contains(&0)
}

/// Strict-parse one `field:TYPE NAME;\toffset:O;\tsize:S;` line.
fn parse_format_field(line: &[u8]) -> FormatField {
    let mut out = FormatField::new();
    let parts = split_tabs(line);
    if parts.len() < 3 {
        return out;
    }
    let head = parts[0];
    if !starts_with(head, "field:") || head.last() != Some(&0x3B) {
        return out;
    }
    let inner = &head[6..head.len() - 1];
    let mut cut: i64 = -1;
    for (i, b) in inner.iter().enumerate() {
        if *b == 0x20 {
            cut = i as i64;
        }
    }
    if cut <= 0 || cut + 1 >= inner.len() as i64 {
        return out;
    }
    let off = parts[1];
    if !starts_with(off, "offset:") || off.last() != Some(&0x3B) || off.len() <= 8 {
        return out;
    }
    let siz = parts[2];
    if !starts_with(siz, "size:") || siz.last() != Some(&0x3B) || siz.len() <= 6 {
        return out;
    }
    let cut = cut as usize;
    let offset = parse_decimal(&off[7..off.len() - 1]);
    let size = parse_decimal(&siz[5..siz.len() - 1]);
    if offset < 0 || size < 0 {
        return out;
    }
    let Ok(ftype) = std::str::from_utf8(&inner[0..cut]) else {
        return out;
    };
    let Ok(name) = std::str::from_utf8(&inner[cut + 1..inner.len()]) else {
        return out;
    };
    if ftype.is_empty() || name.is_empty() {
        out.ok = false;
        return out;
    }
    out.ftype = ftype.to_string();
    out.name = name.to_string();
    out.offset = offset;
    out.size = size;
    out.ok = true;
    out
}

/// One discovered tracefs format field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceField {
    /// Field name.
    pub name: String,
    /// Field type spelling.
    pub ftype: String,
    /// Byte offset.
    pub offset: i64,
    /// Byte size.
    pub size: i64,
}

impl TraceField {
    fn new(name: String, ftype: String, offset: i64, size: i64) -> Self {
        Self {
            name,
            ftype,
            offset,
            size,
        }
    }
}

/// Discovered layout of one tracefs event format (fields valid iff ok).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceFormat {
    /// True when the layout parsed.
    pub ok: bool,
    /// Refusal detail; empty on success.
    pub message: String,
    /// The discovered fields.
    pub fields: Vec<TraceField>,
}

impl TraceFormat {
    /// An empty invalid layout.
    pub fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            fields: Vec::new(),
        }
    }
}

impl Default for TraceFormat {
    fn default() -> Self {
        Self::new()
    }
}

/// Strict-parse a tracefs event format into its field layout.
///
/// Non-field lines are skipped and leading blanks are
/// tolerated (tracefs indents field lines). Any unparseable
/// field line, NUL byte in a field name or type, or
/// duplicate field name refuses: offsets derived from a
/// misread layout would read wrong bytes. Bytes in skipped
/// lines and ignored trailing columns are never inspected.
pub fn parse_trace_format(data: &[u8]) -> TraceFormat {
    let mut out = TraceFormat::new();
    for line in split_lines(data) {
        let mut s = 0;
        while s < line.len() && (line[s] == 9 || line[s] == 0x20) {
            s += 1;
        }
        if s >= line.len() {
            continue;
        }
        let body = &line[s..line.len()];
        if !starts_with(body, "field:") {
            continue;
        }
        let f = parse_format_field(body);
        if !f.ok {
            out.message = "format line unparseable".to_string();
            return out;
        }
        if has_nul(&f.name) || has_nul(&f.ftype) {
            out.message = "format line unparseable".to_string();
            return out;
        }
        for i in 0..out.fields.len() {
            if out.fields[i].name == f.name {
                out.message = format!("duplicate field {}", f.name);
                return out;
            }
        }
        out.fields.push(TraceField::new(
            f.name.clone(),
            f.ftype.clone(),
            f.offset,
            f.size,
        ));
    }
    out.ok = true;
    out.message = String::new();
    out
}

/// Offsets-table magic ("MFO5" little-endian).
///
/// Re-export of the canonical `memveil-ebpf-common` wire
/// constant as the `i64` outcome vocabulary this module
/// uses; values stay linked at compile time.
pub const MV_OFF_TABLE_MAGIC: i64 = memveil_ebpf_common::MV_OFF_TABLE_MAGIC as i64;
/// Offsets-table version (canonical re-export, see above).
pub const MV_OFF_TABLE_VERSION: i64 = memveil_ebpf_common::MV_OFF_TABLE_VERSION as i64;
/// Fixed-region cap for tabled extents (canonical re-export, see above).
pub const MV_FIXED_MAX: i64 = memveil_ebpf_common::MV_FIXED_MAX as i64;
/// Encoded offsets-table length in bytes (canonical re-export, see above).
pub const MV_OFFSETS_TABLE_LEN: i64 = memveil_ebpf_common::MV_OFFSETS_TABLE_LEN as i64;

/// One live-layout probe: table offsets, or a named refusal.
///
/// `ok` True carries the probed `__data_loc` slot,
/// size, and force offsets plus the dynamic-data floor
/// (`fixed_end`) for the load-time offset table;
/// `moved` tells a drifted-but-readable layout from
/// the pinned one. `ok` False carries the refusing
/// drift class in `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffsetProbe {
    /// True when the layout probed.
    pub ok: bool,
    /// Refusal detail; empty on success.
    pub message: String,
    /// True when pins moved from the pinned layout.
    pub moved: bool,
    /// Probed dev_name offset.
    pub loc_off: i64,
    /// Probed size offset.
    pub size_off: i64,
    /// Probed force offset.
    pub force_off: i64,
    /// Dynamic-data floor.
    pub fixed_end: i64,
}

impl OffsetProbe {
    fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            moved: false,
            loc_off: -1,
            size_off: -1,
            force_off: -1,
            fixed_end: -1,
        }
    }
}

fn refuse_probe(message: String) -> OffsetProbe {
    let mut out = OffsetProbe::new();
    out.ok = false;
    out.message = message;
    out
}

fn extents_overlap(a_off: i64, a_w: i64, b_off: i64, b_w: i64) -> bool {
    // Saturating ends match the bpf probe form; probe-reachable
    // values (parse caps offsets and sizes at i32::MAX) never
    // saturate, so this only removes the absurd-input panic edge.
    a_off < b_off.saturating_add(b_w) && b_off < a_off.saturating_add(a_w)
}

/// Index of the live field named want, or -1.
fn find_live_field(fields: &[TraceField], want: &str) -> i64 {
    for (i, field) in fields.iter().enumerate() {
        if field.name == want {
            return i as i64;
        }
    }
    -1
}

/// Bounds/overlap verdict for one offset table, else "".
///
/// Every tabled extent must sit inside the fixed-region
/// cap, no two pinned extents (including the
/// common_type anchor) may overlap, and the dynamic
/// floor must stay within the cap with margin under the
/// context read cap while covering every tabled
/// extent. The collector re-runs this on its
/// configured values before install; the BPF program
/// re-checks the same properties at runtime.
pub fn validate_table_extents(
    loc_off: i64,
    size_off: i64,
    force_off: i64,
    fixed_end: i64,
) -> String {
    if loc_off < 0 || size_off < 0 || force_off < 0 || fixed_end < 0 {
        return "negative table extent".to_string();
    }
    if loc_off.saturating_add(4) > MV_FIXED_MAX {
        return format!("field dev_name extent @{loc_off}:4 exceeds fixed cap {MV_FIXED_MAX}");
    }
    if size_off.saturating_add(8) > MV_FIXED_MAX {
        return format!("field size extent @{size_off}:8 exceeds fixed cap {MV_FIXED_MAX}");
    }
    if force_off.saturating_add(1) > MV_FIXED_MAX {
        return format!("field force extent @{force_off}:1 exceeds fixed cap {MV_FIXED_MAX}");
    }
    if extents_overlap(0, 2, loc_off, 4) {
        return "overlapping extents common_type and dev_name".to_string();
    }
    if extents_overlap(0, 2, size_off, 8) {
        return "overlapping extents common_type and size".to_string();
    }
    if extents_overlap(0, 2, force_off, 1) {
        return "overlapping extents common_type and force".to_string();
    }
    if extents_overlap(loc_off, 4, size_off, 8) {
        return "overlapping extents dev_name and size".to_string();
    }
    if extents_overlap(loc_off, 4, force_off, 1) {
        return "overlapping extents dev_name and force".to_string();
    }
    if extents_overlap(size_off, 8, force_off, 1) {
        return "overlapping extents size and force".to_string();
    }
    if fixed_end > MV_FIXED_MAX {
        return format!("fixed region end {fixed_end} exceeds cap {MV_FIXED_MAX}");
    }
    if fixed_end < loc_off.saturating_add(4) {
        return format!("fixed region end {fixed_end} below dev_name extent @{loc_off}:4");
    }
    if fixed_end < size_off.saturating_add(8) {
        return format!("fixed region end {fixed_end} below size extent @{size_off}:8");
    }
    if fixed_end < force_off.saturating_add(1) {
        return format!("fixed region end {fixed_end} below force extent @{force_off}:1");
    }
    String::new()
}

/// Probe the live format into load-time table offsets.
///
/// Pure classifier over already-read bytes: callers pass
/// the same buffer the format binding hashes, so probed
/// offsets inherit that binding (same-buffer derivation,
/// no re-read). The common_type anchor must match the
/// pins exactly; dev_name, size, and force keep their
/// pinned type spellings and widths but may sit at
/// probed offsets; extra live fields are tolerated and
/// the dynamic floor is the max end over every parsed
/// field, __data_loc descriptors included. Any retype,
/// resize, missing or
/// duplicate field, unparseable line, anchor drift,
/// overlap, or cap breach refuses naming its class.
pub fn probe_trace_offsets(data: &[u8]) -> OffsetProbe {
    let fmt = parse_trace_format(data);
    if !fmt.ok {
        return refuse_probe(fmt.message.clone());
    }
    let anchor = find_live_field(&fmt.fields, "common_type");
    if anchor < 0 {
        return refuse_probe("missing field common_type".to_string());
    }
    let got_anchor = &fmt.fields[anchor as usize];
    if got_anchor.ftype != "unsigned short" {
        return refuse_probe(format!(
            "field common_type: want type unsigned short, live {}",
            got_anchor.ftype
        ));
    }
    if got_anchor.offset != 0 || got_anchor.size != 2 {
        return refuse_probe(format!(
            "field common_type: want @0:2, live @{}:{}",
            got_anchor.offset, got_anchor.size
        ));
    }
    let pins = layout_pins();
    let mut offs = [-1; 4];
    for i in 1..4 {
        let at = find_live_field(&fmt.fields, &pins[i].name);
        if at < 0 {
            return refuse_probe(format!("missing field {}", pins[i].name));
        }
        let got = &fmt.fields[at as usize];
        if got.ftype != pins[i].ftype {
            return refuse_probe(format!(
                "field {}: want type {}, live {}",
                pins[i].name, pins[i].ftype, got.ftype
            ));
        }
        if got.size != pins[i].size {
            return refuse_probe(format!(
                "field {}: want size {}, live size {}",
                pins[i].name, pins[i].size, got.size
            ));
        }
        offs[i] = got.offset;
    }
    let moved = offs[1] != pins[1].offset || offs[2] != pins[2].offset || offs[3] != pins[3].offset;
    let mut fixed_end = 0;
    for field in &fmt.fields {
        // Every declared field occupies its fixed slot,
        // including __data_loc descriptors: each is a
        // fixed u32 holding an offset/length pair, not
        // dynamic data itself.
        let end = field.offset.saturating_add(field.size);
        if end > fixed_end {
            fixed_end = end;
        }
    }
    let bad = validate_table_extents(offs[1], offs[2], offs[3], fixed_end);
    if !bad.is_empty() {
        return refuse_probe(bad.clone());
    }
    let mut out = OffsetProbe::new();
    out.ok = true;
    out.message = String::new();
    out.moved = moved;
    out.loc_off = offs[1];
    out.size_off = offs[2];
    out.force_off = offs[3];
    out.fixed_end = fixed_end;
    out
}

fn append_le32(buf: &mut Vec<u8>, v: i64) {
    for i in 0..4 {
        buf.push(((v >> (8 * i)) & 0xFF) as u8);
    }
}

/// Encode one offset table: 24 bytes, little-endian.
///
/// Layout mirrors ``struct mv_offsets`` (magic, version,
/// reserved, loc/size/force offsets, fixed end). A
/// negative input encodes to empty, which install
/// refuses; callers pass probe-admitted or
/// validator-checked values.
pub fn encode_offsets_table(
    loc_off: i64,
    size_off: i64,
    force_off: i64,
    fixed_end: i64,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    if loc_off < 0 || size_off < 0 || force_off < 0 || fixed_end < 0 {
        return out;
    }
    append_le32(&mut out, MV_OFF_TABLE_MAGIC);
    out.push((MV_OFF_TABLE_VERSION & 0xFF) as u8);
    out.push(((MV_OFF_TABLE_VERSION >> 8) & 0xFF) as u8);
    out.push(0);
    out.push(0);
    append_le32(&mut out, loc_off);
    append_le32(&mut out, size_off);
    append_le32(&mut out, force_off);
    append_le32(&mut out, fixed_end);
    out
}

/// Translate one profile format path onto the live tracefs root.
///
/// An unopenable root keeps the profile path: the read
/// itself still fails closed downstream.
pub fn tracefs_format_path(root: &str, format_path: &str) -> String {
    match open_evidence_reader(root) {
        Ok(reader) => tracefs_translate(&probe_tracefs(&reader), format_path),
        Err(_) => format_path.to_string(),
    }
}

/// Check identity bindings against live reads (no object/ring).
///
/// Compares config_src, config, btf, format, image, and
/// image_bid from the note against the evidence tree under
/// root, in grammar order with first failure winning.
pub fn check_identity_bindings(
    root: &str,
    release: &str,
    note: &str,
    format_path: &str,
) -> NarrowVerdict {
    let mut out = NarrowVerdict::new();
    let parsed = parse_narrow_note(note);
    if !parsed.ok {
        out.state = "uncheckable".to_string();
        out.key = "note".to_string();
        return out;
    }
    let bind = parsed.bindings;
    let cfg = read_live_config(root, release);
    if cfg.src.is_empty() {
        out.state = "uncheckable".to_string();
        out.key = "config".to_string();
        return out;
    }
    if cfg.src != bind.config_src {
        out.state = "mismatch".to_string();
        out.key = "config_src".to_string();
        return out;
    }
    if cfg.value.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "config".to_string();
        return out;
    }
    if cfg.value.value != bind.config {
        out.state = "mismatch".to_string();
        out.key = "config".to_string();
        return out;
    }
    let btf = read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", MAX_NARROW_BTF_BYTES);
    if btf.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "btf".to_string();
        return out;
    }
    if btf.value != bind.btf {
        out.state = "mismatch".to_string();
        out.key = "btf".to_string();
        return out;
    }
    let form = read_live_bytes(
        root,
        &tracefs_format_path(root, format_path),
        "format",
        MAX_NARROW_FORMAT_BYTES,
    );
    if form.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "format".to_string();
        return out;
    }
    if form.value != bind.format {
        out.state = "mismatch".to_string();
        out.key = "format".to_string();
        return out;
    }
    let image = read_live_bytes(
        root,
        &format!("/boot/vmlinuz-{release}"),
        "image",
        MAX_NARROW_IMAGE_BYTES,
    );
    if image.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "image".to_string();
        return out;
    }
    if image.value != bind.image {
        out.state = "mismatch".to_string();
        out.key = "image".to_string();
        return out;
    }
    let bid = read_live_bid(root);
    if bid.state != "value" {
        out.state = "uncheckable".to_string();
        out.key = "image_bid".to_string();
        return out;
    }
    if bid.value != bind.image_bid {
        out.state = "mismatch".to_string();
        out.key = "image_bid".to_string();
        return out;
    }
    out.state = "bound".to_string();
    out.key = String::new();
    out
}

#[cfg(test)]
mod tests {
    use super::{
        MV_FIXED_MAX, MV_OFF_TABLE_MAGIC, MV_OFF_TABLE_VERSION, MV_OFFSETS_TABLE_LEN, NarrowLive,
        check_identity_bindings, check_narrow, encode_offsets_table, parse_narrow_note,
        parse_notes_bid, parse_trace_format, probe_trace_offsets, read_live_bid, read_live_bytes,
        read_live_config, read_live_config_text, validate_table_extents,
    };
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::{gate_fixture, repo_root};

    const REL: &str = "7.0.0-test";
    const CONFIG: &str = "a5af36b05630b51bb596bc68f955ab97bb8802e857cd2fc1de05c0628e398fbb";
    const BTF: &str = "785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9";
    const FORMAT: &str = "039a1a6bc665b91c4f846f735f9b2f9ec89d106d7d63a5e9d0b35e20213e80fb";
    const OBJECT: &str = "7549adfdf9837cefd566373a0efeee8550abdb4cd678b6fa15fe11f3f4785a37";
    const IMAGE: &str = "11a663ae36f0cdbecf94b8b7319503bbd0fffc2c3ba02c01cf81600d423dd251";
    const BID: &str = "0102030405060708090a0b0c0d0e0f1011121314";
    const LC_OBJECT: &str = "9c8e7d6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e";
    const CP_OBJECT: &str = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
    const FMT_PATH: &str = "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format";

    fn fields(src: &str, ring: &str) -> Vec<String> {
        vec![
            format!("config=sha256:{CONFIG}"),
            format!("config_src={src}"),
            format!("btf=sha256:{BTF}"),
            format!("format=sha256:{FORMAT}"),
            format!("object=sha256:{OBJECT}"),
            format!("image=sha256:{IMAGE}"),
            format!("image_bid={BID}"),
            format!("ring_bytes={ring}"),
        ]
    }

    fn join(fields: &[String]) -> String {
        fields.join(" ")
    }

    fn fields12() -> Vec<String> {
        let mut out = fields("gz", "8388608");
        out.push(format!("lc_object=sha256:{LC_OBJECT}"));
        out.push("lc_ring_bytes=8388608".to_string());
        out.push(format!("cp_object=sha256:{CP_OBJECT}"));
        out.push("cp_ring_bytes=8388608".to_string());
        out
    }

    fn narrow_root(name: &str) -> String {
        repo_root()
            .join("tests/fixtures/narrow")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    fn layout_fixture(name: &str) -> Vec<u8> {
        let path = repo_root().join("tests/fixtures/layout").join(name);
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    fn read_live(root: &str) -> NarrowLive {
        let mut live = NarrowLive::new();
        let cfg = read_live_config(root, REL);
        live.config = cfg.value;
        live.config_src = cfg.src;
        live.btf = read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", 67_108_864);
        live.format = read_live_bytes(root, FMT_PATH, "format", 1_048_576);
        live.image = read_live_bytes(root, &format!("/boot/vmlinuz-{REL}"), "image", 268_435_456);
        live.image_bid = read_live_bid(root);
        live
    }

    #[test]
    fn grammar_valid() {
        let p = parse_narrow_note(&join(&fields("gz", "8388608")));
        assert!(p.ok);
        assert_eq!(p.bindings.config, CONFIG);
        assert_eq!(p.bindings.config_src, "gz");
        assert_eq!(p.bindings.btf, BTF);
        assert_eq!(p.bindings.format, FORMAT);
        assert_eq!(p.bindings.object, OBJECT);
        assert_eq!(p.bindings.image, IMAGE);
        assert_eq!(p.bindings.image_bid, BID);
        assert_eq!(p.bindings.ring, "8388608");
    }

    #[test]
    fn grammar_lengths() {
        // Worst case stays under the 512 note limit; the
        // design's 477 is the gz spelling, 479 with file.
        let gz_note = join(&fields("gz", "4294967295"));
        let file_note = join(&fields("file", "4294967295"));
        assert_eq!(gz_note.len(), 477);
        assert_eq!(file_note.len(), 479);
        assert!(parse_narrow_note(&gz_note).ok);
        assert!(parse_narrow_note(&file_note).ok);
    }

    #[test]
    fn grammar_field_count() {
        let seven = fields("gz", "8388608");
        let p = parse_narrow_note(&join(&seven[..7]));
        assert!(!p.ok);
        assert_eq!(p.message, "narrow note: want 8 or 12 fields");
        let nine = join(&fields("gz", "8388608")) + " extra=1";
        let q = parse_narrow_note(&nine);
        assert!(!q.ok);
        assert_eq!(q.message, "narrow note: want 8 or 12 fields");
    }

    #[test]
    fn grammar_spacing() {
        let f = fields("gz", "8388608");
        let mut double = String::new();
        for (i, field) in f.iter().enumerate() {
            if i > 0 {
                if i == 2 {
                    double += "  ";
                } else {
                    double += " ";
                }
            }
            double += field;
        }
        let p = parse_narrow_note(&double);
        assert!(!p.ok);
        assert_eq!(p.message, "narrow note: want 8 or 12 fields");
        let base = join(&f);
        assert!(!parse_narrow_note(&format!(" {base}")).ok);
        assert!(!parse_narrow_note(&format!("{base} ")).ok);
        let mut tabbed = format!("{}\t{}", f[0], f[1]);
        for field in &f[2..] {
            tabbed += &format!(" {field}");
        }
        assert!(!parse_narrow_note(&tabbed).ok);
    }

    #[test]
    fn grammar_keys() {
        let mut f = fields("gz", "8388608");
        f.swap(2, 3);
        let p = parse_narrow_note(&join(&f));
        assert!(!p.ok);
        assert_eq!(p.message, "narrow note: bad btf");
        let mut f2 = fields("gz", "8388608");
        f2[1] = "config_src=gz".to_string();
        f2[0] = format!("conf=sha256:{CONFIG}");
        let q = parse_narrow_note(&join(&f2));
        assert!(!q.ok);
        assert_eq!(q.message, "narrow note: bad config");
    }

    #[test]
    fn grammar_values() {
        let mut f = fields("gz", "8388608");
        f[0] = "config=sha256:A5AF36b05630b51bb596bc68f955ab97bb8802e857cd2fc1de05c0628e398fbb"
            .to_string();
        let p = parse_narrow_note(&join(&f));
        assert!(!p.ok);
        assert_eq!(p.message, "narrow note: bad config");
        let mut f2 = fields("gz", "8388608");
        f2[0] = "config=sha256:a5af".to_string();
        assert_eq!(
            parse_narrow_note(&join(&f2)).message,
            "narrow note: bad config"
        );
        let mut f3 = fields("gz", "8388608");
        f3[0] = format!("config={CONFIG}");
        assert!(!parse_narrow_note(&join(&f3)).ok);
        let mut f4 = fields("gz", "8388608");
        f4[1] = "config_src=raw".to_string();
        assert_eq!(
            parse_narrow_note(&join(&f4)).message,
            "narrow note: bad config_src"
        );
        let mut f5 = fields("gz", "8388608");
        f5[6] = "image_bid=0102".to_string();
        assert_eq!(
            parse_narrow_note(&join(&f5)).message,
            "narrow note: bad image_bid"
        );
    }

    #[test]
    fn grammar_ring() {
        let zero = join(&fields("gz", "0"));
        assert_eq!(
            parse_narrow_note(&zero).message,
            "narrow note: bad ring_bytes"
        );
        let lead_zero = join(&fields("gz", "01024"));
        assert!(!parse_narrow_note(&lead_zero).ok);
        let huge = join(&fields("gz", "4294967296"));
        assert!(!parse_narrow_note(&huge).ok);
        let alpha = join(&fields("gz", "8m"));
        assert!(!parse_narrow_note(&alpha).ok);
        let mut f = fields("gz", "8388608");
        f[7] = "ring_bytes=".to_string();
        assert!(!parse_narrow_note(&join(&f)).ok);
    }

    #[test]
    fn live_ok_root() {
        let live = read_live(&narrow_root("ok"));
        assert_eq!(live.config_src, "gz");
        assert_eq!(live.config.state, "value");
        assert_eq!(live.config.value, CONFIG);
        assert_eq!(live.btf.value, BTF);
        assert_eq!(live.format.value, FORMAT);
        assert_eq!(live.image.value, IMAGE);
        assert_eq!(live.image_bid.value, BID);
    }

    #[test]
    fn live_nogz_root() {
        let root = narrow_root("nogz");
        let cfg = read_live_config(&root, REL);
        assert_eq!(cfg.src, "file");
        assert_eq!(cfg.value.state, "value");
        assert_eq!(cfg.value.value, CONFIG);
    }

    #[test]
    fn damaged_gz_does_not_fall_back_to_boot() {
        let root = std::env::temp_dir().join(format!("memveil-config-{}", std::process::id()));
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::create_dir_all(root.join("boot")).unwrap();
        std::fs::write(root.join(format!("boot/config-{REL}")), "CONFIG_X=y\n").unwrap();
        std::fs::write(root.join("proc/config.gz"), [0x1F, 0x8B, 8, 0]).unwrap();
        std::fs::write(
            root.join("meta.txt"),
            format!("arch=x86_64\nrelease={REL}\neuid=0\n"),
        )
        .unwrap();
        let path = root.to_str().unwrap();
        let cfg = read_live_config(path, REL);
        assert_eq!(
            (cfg.src.as_str(), cfg.value.state.as_str()),
            ("gz", "uncheckable")
        );
        let reader = open_evidence_reader(path).unwrap();
        let text = read_live_config_text(&reader, REL);
        assert_eq!(
            (text.src.as_str(), text.state.as_str()),
            ("gz", "unreadable")
        );
        // Not readable as a file at all: the boot file stands in.
        std::fs::remove_file(root.join("proc/config.gz")).unwrap();
        std::fs::create_dir(root.join("proc/config.gz")).unwrap();
        assert_eq!(read_live_config(path, REL).src, "file");
        assert_eq!(read_live_config_text(&reader, REL).src, "file");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn live_none_root() {
        let root = narrow_root("none");
        let cfg = read_live_config(&root, REL);
        assert_eq!(cfg.src, "");
        assert_eq!(cfg.value.state, "uncheckable");
        let btf = read_live_bytes(&root, "/sys/kernel/btf/vmlinux", "btf", 67_108_864);
        assert_eq!(btf.state, "uncheckable");
        assert_eq!(read_live_bid(&root).state, "uncheckable");
    }

    #[test]
    fn check_bound() {
        let parsed = parse_narrow_note(&join(&fields("gz", "8388608")));
        assert!(parsed.ok);
        let v = check_narrow(&parsed.bindings, &read_live(&narrow_root("ok")));
        assert_eq!(v.state, "bound");
        assert_eq!(v.key, "");
    }

    #[test]
    fn check_mismatch_keys() {
        let parsed = parse_narrow_note(&join(&fields("gz", "8388608")));
        // config_src mismatch beats config mismatch.
        let file_parsed = parse_narrow_note(&join(&fields("file", "8388608")));
        let v = check_narrow(&file_parsed.bindings, &read_live(&narrow_root("ok")));
        assert_eq!(v.state, "mismatch");
        assert_eq!(v.key, "config_src");
        // Skewed disk image refuses while the bid still matches.
        let skew = read_live(&narrow_root("skew"));
        assert_ne!(skew.image.value, IMAGE);
        assert_eq!(skew.image_bid.value, BID);
        let s = check_narrow(&parsed.bindings, &skew);
        assert_eq!(s.state, "mismatch");
        assert_eq!(s.key, "image");
    }

    #[test]
    fn check_uncheckable_precedence() {
        let parsed = parse_narrow_note(&join(&fields("gz", "8388608")));
        let mut live = read_live(&narrow_root("ok"));
        live.btf.state = "uncheckable".to_string();
        live.format.value =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        let v = check_narrow(&parsed.bindings, &live);
        assert_eq!(v.state, "uncheckable");
        assert_eq!(v.key, "btf");
    }

    fn append_u32(blob: &mut Vec<u8>, v: u32) {
        blob.extend_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn notes_vectors() {
        let mut blob = Vec::new();
        append_u32(&mut blob, 4);
        append_u32(&mut blob, 20);
        append_u32(&mut blob, 3);
        blob.extend_from_slice(b"GNU\0");
        for i in 1..21u8 {
            blob.push(i);
        }
        let v = parse_notes_bid(&blob);
        assert_eq!(v.state, "value");
        assert_eq!(v.value, BID);
        let cut = &blob[..blob.len() - 5];
        assert_eq!(parse_notes_bid(cut).state, "uncheckable");
        let e = parse_notes_bid(&[]);
        assert_eq!(e.state, "uncheckable");
        assert_eq!(e.detail, "no build-id note");
    }

    #[test]
    fn notes_decoy_and_malformed() {
        // A type-3 Xen note must not satisfy the GNU check.
        let mut blob = Vec::new();
        append_u32(&mut blob, 4);
        append_u32(&mut blob, 8);
        append_u32(&mut blob, 3);
        blob.extend_from_slice(b"Xen\0");
        blob.extend_from_slice(&[1u8; 8]);
        let v = parse_notes_bid(&blob);
        assert_eq!(v.state, "uncheckable");
        assert_eq!(v.detail, "no build-id note");
        // A GNU note with a short descriptor is malformed.
        let mut bad = Vec::new();
        append_u32(&mut bad, 4);
        append_u32(&mut bad, 8);
        append_u32(&mut bad, 3);
        bad.extend_from_slice(b"GNU\0");
        bad.extend_from_slice(&[2u8; 8]);
        let w = parse_notes_bid(&bad);
        assert_eq!(w.state, "uncheckable");
        assert_eq!(w.detail, "build-id malformed");
    }

    fn pin_line(ftype: &str, name: &str, off: i64, size: i64) -> String {
        format!("field:{ftype} {name};\toffset:{off};\tsize:{size};\tsigned:0;\n")
    }

    #[test]
    fn grammar_extended_valid() {
        let p = parse_narrow_note(&join(&fields12()));
        assert!(p.ok);
        assert_eq!(p.bindings.lc_object, LC_OBJECT);
        assert_eq!(p.bindings.lc_ring, "8388608");
        assert_eq!(p.bindings.cp_object, CP_OBJECT);
        assert_eq!(p.bindings.cp_ring, "8388608");
        assert_eq!(p.bindings.object, OBJECT);
    }

    #[test]
    fn grammar_extended_absent() {
        let p = parse_narrow_note(&join(&fields("gz", "8388608")));
        assert!(p.ok);
        assert_eq!(p.bindings.lc_object, "");
        assert_eq!(p.bindings.lc_ring, "");
        assert_eq!(p.bindings.cp_object, "");
        assert_eq!(p.bindings.cp_ring, "");
    }

    #[test]
    fn grammar_extended_field_count() {
        let ten = fields12();
        let p = parse_narrow_note(&join(&ten[..10]));
        assert!(!p.ok);
        assert_eq!(p.message, "narrow note: want 8 or 12 fields");
    }

    #[test]
    fn grammar_extended_values() {
        let mut f = fields12();
        f[8] = format!("lc_object=sha256:zz{}", &LC_OBJECT[2..]);
        let p = parse_narrow_note(&join(&f));
        assert!(!p.ok);
        assert_eq!(p.message, "narrow note: bad lc_object");
        let mut f = fields12();
        f[9] = "lc_ring_bytes=abc".to_string();
        let q = parse_narrow_note(&join(&f));
        assert!(!q.ok);
        assert_eq!(q.message, "narrow note: bad lc_ring_bytes");
        let mut f = fields12();
        f[10] = format!("cp_object=sha256:{}", &CP_OBJECT[..62]);
        let r = parse_narrow_note(&join(&f));
        assert!(!r.ok);
        assert_eq!(r.message, "narrow note: bad cp_object");
        let mut f = fields12();
        f[11] = "cp_ring_bytes=0".to_string();
        let s = parse_narrow_note(&join(&f));
        assert!(!s.ok);
        assert_eq!(s.message, "narrow note: bad cp_ring_bytes");
    }

    fn good_format() -> String {
        let mut out = "name: swiotlb_bounced\nID: 382\nformat:\n".to_string();
        out += "\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n";
        out += "\tfield:unsigned char common_flags;\toffset:2;\tsize:1;\tsigned:0;\n";
        out += "\tfield:unsigned char common_preempt_count;\toffset:3;\tsize:1;\tsigned:0;\n";
        out += "\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n";
        out += "\n";
        out += "\tfield:__data_loc char[] dev_name;\toffset:8;\tsize:4;\tsigned:0;\n";
        out += "\tfield:u64 dma_mask;\toffset:16;\tsize:8;\tsigned:0;\n";
        out += "\tfield:dma_addr_t dev_addr;\toffset:24;\tsize:8;\tsigned:0;\n";
        out += "\tfield:size_t size;\toffset:32;\tsize:8;\tsigned:0;\n";
        out += "\tfield:bool force;\toffset:40;\tsize:1;\tsigned:0;\n";
        out += "\nprint fmt: \"dev_name: %s\"\n";
        out
    }

    #[test]
    fn parse_good_format() {
        let text = good_format();
        let layout = parse_trace_format(text.as_bytes());
        assert!(layout.ok);
        assert_eq!(layout.fields.len(), 9);
        assert_eq!(layout.fields[0].name, "common_type");
        assert_eq!(layout.fields[4].name, "dev_name");
        assert_eq!(layout.fields[4].ftype, "__data_loc char[]");
        assert_eq!(layout.fields[4].offset, 8);
        assert_eq!(layout.fields[4].size, 4);
        assert_eq!(layout.fields[8].name, "force");
    }

    #[test]
    fn parse_unparseable_line() {
        let text = good_format() + "\tfield:bogus\n";
        let layout = parse_trace_format(text.as_bytes());
        assert!(!layout.ok);
        assert_eq!(layout.message, "format line unparseable");
    }

    #[test]
    fn parse_duplicate_field() {
        let text = good_format() + "\tfield:bool force;\toffset:40;\tsize:1;\tsigned:0;\n";
        let layout = parse_trace_format(text.as_bytes());
        assert!(!layout.ok);
        assert_eq!(layout.message, "duplicate field force");
    }

    #[test]
    fn parse_empty_input() {
        let layout = parse_trace_format(b"");
        assert!(layout.ok);
        assert_eq!(layout.fields.len(), 0);
    }

    #[test]
    fn parse_huge_offset_refused() {
        let text = "field:size_t size;\toffset:12345678901;\tsize:8;\tsigned:0;\n";
        let layout = parse_trace_format(text.as_bytes());
        assert!(!layout.ok);
        assert_eq!(layout.message, "format line unparseable");
    }

    #[test]
    fn parse_unterminated_final_line() {
        let text = "field:int common_pid;\toffset:4;\tsize:4;\tsigned:0;";
        let layout = parse_trace_format(text.as_bytes());
        assert!(layout.ok);
        assert_eq!(layout.fields.len(), 1);
        assert_eq!(layout.fields[0].name, "common_pid");
    }

    #[test]
    fn parse_data_loc_variant() {
        let text = "field:__data_loc unsigned char[] name;\toffset:8;\tsize:4;\tsigned:0;\n";
        let layout = parse_trace_format(text.as_bytes());
        assert!(layout.ok);
        assert_eq!(layout.fields[0].ftype, "__data_loc unsigned char[]");
    }

    #[test]
    fn parse_nul_name_refused() {
        let line = "field:int ab;\toffset:0;\tsize:4;\tsigned:0;\n";
        let mut raw = line.as_bytes().to_vec();
        raw[11] = 0;
        let layout = parse_trace_format(&raw);
        assert!(!layout.ok);
        assert_eq!(layout.message, "format line unparseable");
    }

    fn offset_pin_format(moved: usize) -> String {
        // The four pinned fields, intact except pin `moved`
        // (0 common_type, 1 dev_name, 2 size, 3 force), which
        // shifts to a collision-free offset.
        let mut offs = [0i64, 8, 32, 40];
        if moved == 0 {
            offs[0] = 8;
        } else if moved == 1 {
            offs[1] = 16;
        } else if moved == 2 {
            offs[2] = 48;
        } else {
            offs[3] = 56;
        }
        pin_line("unsigned short", "common_type", offs[0], 2)
            + &pin_line("__data_loc char[]", "dev_name", offs[1], 4)
            + &pin_line("size_t", "size", offs[2], 8)
            + &pin_line("bool", "force", offs[3], 1)
    }

    fn full_pins(dev_off: i64, size_off: i64, force_off: i64) -> String {
        // Pinned header plus the three tabled pins at chosen
        // offsets; fixed_end covers force.
        pin_line("unsigned short", "common_type", 0, 2)
            + &pin_line("unsigned char", "common_flags", 2, 1)
            + &pin_line("int", "common_pid", 4, 4)
            + &pin_line("__data_loc char[]", "dev_name", dev_off, 4)
            + &pin_line("u64", "dma_mask", 16, 8)
            + &pin_line("size_t", "size", size_off, 8)
            + &pin_line("bool", "force", force_off, 1)
    }

    #[test]
    fn probe_pinned_layout_returns_pins() {
        let raw = layout_fixture("ok.format");
        let p = probe_trace_offsets(&raw);
        assert!(p.ok);
        assert_eq!(p.message, "");
        assert!(!p.moved);
        assert_eq!(p.loc_off, 8);
        assert_eq!(p.size_off, 32);
        assert_eq!(p.force_off, 40);
        assert_eq!(p.fixed_end, 41);
    }

    #[test]
    fn probe_each_pin_moved_admits_offset() {
        // Offset-only moves of the three tabled pins admit
        // with the probed offset; the common_type anchor
        // never moves.
        for i in 1..4 {
            let body = offset_pin_format(i);
            let p = probe_trace_offsets(body.as_bytes());
            assert!(p.ok);
            assert!(p.moved);
            let (want_loc, want_size, want_force) = if i == 1 {
                (16, 32, 40)
            } else if i == 2 {
                (8, 48, 40)
            } else {
                (8, 32, 56)
            };
            assert_eq!(p.loc_off, want_loc);
            assert_eq!(p.size_off, want_size);
            assert_eq!(p.force_off, want_force);
        }
    }

    #[test]
    fn probe_retype_refuses() {
        // Same-width respellings refuse: type is the semantic
        // contract, not the width.
        let body = pin_line("unsigned short", "common_type", 0, 2)
            + &pin_line("__data_loc char[]", "dev_name", 8, 4)
            + &pin_line("unsigned long", "size", 32, 8)
            + &pin_line("bool", "force", 40, 1);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(!p.ok);
        assert_eq!(
            p.message,
            "field size: want type size_t, live unsigned long"
        );
        let fbody = pin_line("unsigned short", "common_type", 0, 2)
            + &pin_line("__data_loc char[]", "dev_name", 8, 4)
            + &pin_line("size_t", "size", 32, 8)
            + &pin_line("u8", "force", 40, 1);
        let q = probe_trace_offsets(fbody.as_bytes());
        assert!(!q.ok);
        assert_eq!(q.message, "field force: want type bool, live u8");
    }

    #[test]
    fn probe_resize_refuses() {
        let body = pin_line("unsigned short", "common_type", 0, 2)
            + &pin_line("__data_loc char[]", "dev_name", 8, 4)
            + &pin_line("size_t", "size", 32, 4)
            + &pin_line("bool", "force", 40, 1);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(!p.ok);
        assert_eq!(p.message, "field size: want size 8, live size 4");
    }

    #[test]
    fn probe_missing_refuses() {
        let raw = layout_fixture("missing.format");
        let p = probe_trace_offsets(&raw);
        assert!(!p.ok);
        assert_eq!(p.message, "missing field force");
    }

    #[test]
    fn probe_common_type_move_refuses() {
        let body = offset_pin_format(0);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(!p.ok);
        assert_eq!(p.message, "field common_type: want @0:2, live @8:2");
    }

    #[test]
    fn probe_overlap_refuses() {
        // size moved onto the force byte: one field's bytes
        // would read as another's.
        let body = full_pins(8, 40, 40);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(!p.ok);
        assert_eq!(p.message, "overlapping extents size and force");
    }

    #[test]
    fn probe_over_cap_refuses() {
        let body = full_pins(8, 32, 200);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(!p.ok);
        assert_eq!(p.message, "field force extent @200:1 exceeds fixed cap 128");
    }

    #[test]
    fn probe_extra_fields_admit() {
        // The drifted-layout fixture (extra field plus moved
        // pins) admits with probed offsets.
        let raw = layout_fixture("moved.format");
        let p = probe_trace_offsets(&raw);
        assert!(p.ok);
        assert!(p.moved);
        assert_eq!(p.loc_off, 8);
        assert_eq!(p.size_off, 40);
        assert_eq!(p.force_off, 48);
        assert_eq!(p.fixed_end, 49);
    }

    #[test]
    fn probe_fixed_end_covers_unpinned() {
        // An unpinned fixed field past every pin still sets
        // the dynamic floor.
        let body = full_pins(8, 32, 40) + &pin_line("u64", "extra_tail", 64, 8);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(p.ok);
        assert!(!p.moved);
        assert_eq!(p.fixed_end, 72);
    }

    #[test]
    fn probe_late_data_loc_sets_floor() {
        // A __data_loc descriptor past every other field
        // still sets the dynamic floor: the descriptor is
        // a fixed u32 slot, not dynamic data.
        let body = full_pins(120, 32, 40);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(p.ok);
        assert!(p.moved);
        assert_eq!(p.loc_off, 120);
        assert_eq!(p.fixed_end, 124);
    }

    #[test]
    fn probe_extra_descriptor_counts_toward_cap() {
        // An unpinned __data_loc descriptor is still a
        // fixed slot: past the cap it refuses.
        let body = full_pins(8, 32, 40) + &pin_line("__data_loc char[]", "extra_blob", 200, 4);
        let p = probe_trace_offsets(body.as_bytes());
        assert!(!p.ok);
        assert_eq!(p.message, "fixed region end 204 exceeds cap 128");
    }

    #[test]
    fn validate_table_floor_covers_extents() {
        // A floor below any tabled extent refuses:
        // dynamic data would otherwise start inside a
        // fixed slot.
        assert_eq!(
            validate_table_extents(8, 32, 40, 0),
            "fixed region end 0 below dev_name extent @8:4"
        );
        assert_eq!(
            validate_table_extents(8, 32, 40, 12),
            "fixed region end 12 below size extent @32:8"
        );
        assert_eq!(
            validate_table_extents(8, 32, 40, 40),
            "fixed region end 40 below force extent @40:1"
        );
        assert_eq!(validate_table_extents(120, 32, 40, 124), "");
    }

    #[test]
    fn probe_garbage_refuses() {
        let raw = layout_fixture("garbage.format");
        let p = probe_trace_offsets(&raw);
        assert!(!p.ok);
        assert_eq!(p.message, "missing field common_type");
        let q = probe_trace_offsets(b"field:bogus\n");
        assert!(!q.ok);
        assert_eq!(q.message, "format line unparseable");
        let line = "field:size_t size;\toffset:32;\tsize:8;\tsigned:0;\n";
        let dup = line.to_string() + line;
        let w = probe_trace_offsets(dup.as_bytes());
        assert!(!w.ok);
        assert_eq!(w.message, "duplicate field size");
    }

    #[test]
    fn validate_table_extents_cases() {
        assert_eq!(validate_table_extents(8, 32, 40, 41), "");
        assert_eq!(
            validate_table_extents(0, 32, 40, 41),
            "overlapping extents common_type and dev_name"
        );
        assert_eq!(
            validate_table_extents(8, 32, 40, 129),
            "fixed region end 129 exceeds cap 128"
        );
        assert_eq!(
            validate_table_extents(8, 125, 40, 41),
            "field size extent @125:8 exceeds fixed cap 128"
        );
    }

    #[test]
    fn encode_offsets_table_layout() {
        assert_eq!(MV_FIXED_MAX, 128);
        assert_eq!(MV_OFFSETS_TABLE_LEN, 24);
        assert_eq!(MV_OFF_TABLE_VERSION, 1);
        let table = encode_offsets_table(8, 32, 40, 41);
        assert_eq!(table.len(), 24);
        // magic "MFO5" little-endian, version 1, reserved 0.
        assert_eq!(table[0], 0x4D);
        assert_eq!(table[1], 0x4D);
        assert_eq!(table[2], 0x46);
        assert_eq!(table[3], 0x35);
        assert_eq!(table[4], 1);
        assert_eq!(table[5], 0);
        assert_eq!(table[6], 0);
        assert_eq!(table[7], 0);
        assert_eq!(table[8], 8);
        assert_eq!(table[12], 32);
        assert_eq!(table[16], 40);
        assert_eq!(table[20], 41);
        for (i, byte) in table.iter().enumerate() {
            if [0, 1, 2, 3, 4, 8, 12, 16, 20].contains(&i) {
                continue;
            }
            assert_eq!(*byte, 0);
        }
        assert_eq!(MV_OFF_TABLE_MAGIC, 0x3546_4D4D);
    }

    #[test]
    fn encode_offsets_negative_refuses() {
        let table = encode_offsets_table(-1, 32, 40, 41);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn config_text_gate_base() {
        let reader = open_evidence_reader(&gate_fixture("base")).expect("fixture opens");
        let release = reader.release.clone();
        let cfg = read_live_config_text(&reader, &release);
        assert_eq!(cfg.state, "text");
        assert_eq!(cfg.src, "gz");
        assert!(cfg.text.contains("CONFIG_"));
    }

    #[test]
    fn config_text_denied_stays_denied() {
        let reader = open_evidence_reader(&gate_fixture("denied-all")).expect("fixture opens");
        let release = reader.release.clone();
        let cfg = read_live_config_text(&reader, &release);
        assert_eq!(cfg.state, "denied");
    }

    #[test]
    fn narrow_cap_single() {
        assert_eq!(
            super::MAX_NARROW_BTF_BYTES,
            crate::platform::btf::MAX_KERNEL_BTF_BYTES
        );
    }

    #[test]
    fn identity_bindings_hold() {
        let note = join(&fields("gz", "8388608"));
        let v = check_identity_bindings(&narrow_root("ok"), REL, &note, FMT_PATH);
        assert_eq!(v.state, "bound");
        assert_eq!(v.key, "");
    }

    #[test]
    fn identity_bindings_mismatch() {
        let note = join(&fields("gz", "8388608"));
        let v = check_identity_bindings(&narrow_root("skew"), REL, &note, FMT_PATH);
        assert_eq!(v.state, "mismatch");
        assert_eq!(v.key, "image");
    }

    #[test]
    fn identity_bindings_uncheckable() {
        let note = join(&fields("gz", "8388608"));
        let v = check_identity_bindings(&narrow_root("missing-root"), REL, &note, FMT_PATH);
        assert_eq!(v.state, "uncheckable");
        assert_eq!(v.key, "config");
    }

    #[test]
    fn identity_bindings_bad_note() {
        let v = check_identity_bindings(&narrow_root("ok"), REL, "not a note", FMT_PATH);
        assert_eq!(v.state, "uncheckable");
        assert_eq!(v.key, "note");
    }
}
