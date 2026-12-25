// SPDX-License-Identifier: GPL-3.0-or-later
//! Where the fields of the bounce tracepoint are on the running kernel.
//!
//! The format file of the tracepoint is parsed, checked, and turned into the
//! table of offsets that the probe reads.

/// Trace-format read cap: 1 MiB.
pub const MAX_FORMAT_BYTES: usize = 1_048_576;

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

/// Name as in the format file, type and size of what the writeback probe reads.
const WRITEBACK_FIELDS: [(&str, &str, i64); memveil_ebpf_common::MV_WB_OFFSETS] = [
    (
        "name[32]",
        "char",
        memveil_ebpf_common::MV_WB_NAME_BYTES as i64,
    ),
    ("dirtied_when", "unsigned long", 8),
    ("wrote", "unsigned long", 8),
];

/// Where these fields are in the record of `writeback_single_inode`, or what
/// is not as the probe reads it.
pub fn probe_writeback_offsets(
    data: &[u8],
) -> Result<[u64; memveil_ebpf_common::MV_WB_OFFSETS], String> {
    let format = parse_trace_format(data);
    if !format.ok {
        return Err(format.message);
    }
    let mut out = [0; memveil_ebpf_common::MV_WB_OFFSETS];
    let mut last: Vec<(i64, i64)> = Vec::new();
    for (slot, (name, ftype, size)) in out.iter_mut().zip(WRITEBACK_FIELDS) {
        let field = format.fields.iter().find(|field| field.name == name);
        let field = field.ok_or_else(|| format!("missing field {name}"))?;
        if field.ftype != ftype || field.size != size {
            return Err(format!(
                "field {name}: want {ftype} of {size} bytes, live {} of {}",
                field.ftype, field.size
            ));
        }
        // The first 8 bytes are not of the event. The probe loads the numbers
        // itself, and lets the kernel copy the name from any place.
        let aligned = ftype == "char" || field.offset % 8 == 0;
        if field.offset < 8 || !aligned || field.offset + size > MV_FIXED_MAX {
            return Err(format!("field {name}: unusable place {}", field.offset));
        }
        let overlaps = |(at, len): &(i64, i64)| extents_overlap(*at, *len, field.offset, size);
        if last.iter().any(overlaps) {
            return Err(format!("field {name} overlaps another one"));
        }
        last.push((field.offset, size));
        *slot = field.offset.unsigned_abs();
    }
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::test_support::repo_root;

    fn layout_fixture(name: &str) -> Vec<u8> {
        let path = repo_root().join("tests/fixtures/layout").join(name);
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    fn pin_line(ftype: &str, name: &str, off: i64, size: i64) -> String {
        format!("field:{ftype} {name};\toffset:{off};\tsize:{size};\tsigned:0;\n")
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
}
