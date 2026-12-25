// SPDX-License-Identifier: GPL-3.0-or-later
//! Reader of kernel BTF: whether it is whole, the signatures of functions
//! and the members of structs. Anything structurally off refuses.
//!
//! BTF layout follows `linux/btf.h` (magic 0xeB9F, kind ids 0..19). Records of
//! newer kinds go through [`known_btf`] first.

use std::collections::HashMap;

const BTF_MAGIC: i64 = 0xEB9F;
const BTF_VERSION: i64 = 1;
/// Where the kernel shows its own type data.
pub const KERNEL_BTF: &str = "/sys/kernel/btf/vmlinux";
/// The last kind that the readers here and the loader know.
const LAST_KNOWN_KIND: i64 = 19;
/// What follows the 12 bytes of a record of each kind: bytes once, and bytes
/// for each of its elements. The last three came with Linux 7.4.
const RECORD_SIZES: [(i64, i64); 23] = [
    (0, 0),  // void
    (4, 0),  // int
    (0, 0),  // pointer
    (12, 0), // array
    (0, 12), // struct
    (0, 12), // union
    (0, 8),  // enum
    (0, 0),  // forward
    (0, 0),  // typedef
    (0, 0),  // volatile
    (0, 0),  // const
    (0, 0),  // restrict
    (0, 0),  // function
    (0, 8),  // prototype
    (4, 0),  // variable
    (0, 12), // section
    (0, 0),  // float
    (4, 0),  // declaration tag
    (0, 0),  // type tag
    (0, 12), // enum of 64 bits
    (4, 4),  // location of a parameter
    (0, 4),  // locations of a call
    (0, 12), // section of locations
];
/// `const void`, which nothing refers to: it stands for a record of a kind
/// that nobody here knows.
const HARMLESS: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0];
/// Kernel BTF read cap: 64 MiB. Canonical home: the evidence
/// adapter and narrow import this value instead of copying it.
pub const MAX_KERNEL_BTF_BYTES: usize = 67_108_864;
// Total spell-depth budget: each pointer, modifier,
// or array level consumes one step of spell_btf_type,
// and each modifier hop consumes one step of
// int_size. Hook prototypes nest a few levels deep;
// 32 is generous and cycle-safe (cycles refuse via
// this budget). Pinned by the chain31/chain32 tests.
const MAX_SPELL_DEPTH: i64 = 32;
// Total member-search budget: find_member expands each
// reached record once per resolve call and memoizes the
// relative hit, so legit searches visit a handful of
// records; past this many expansions the graph is
// adversarial and the search refuses. Pinned by the
// dag32/fan8 tests (33 and 13 visits pass) and the wide
// test (4097 visits refuse).
const MAX_FIND_VISITS: i64 = 4096;

fn u16le(data: &[u8], at: i64) -> i64 {
    let at = at as usize;
    i64::from(data[at]) | (i64::from(data[at + 1]) << 8)
}

fn u32le(data: &[u8], at: i64) -> i64 {
    let at = at as usize;
    i64::from(data[at])
        | (i64::from(data[at + 1]) << 8)
        | (i64::from(data[at + 2]) << 16)
        | (i64::from(data[at + 3]) << 24)
}

/// NUL-terminated string at base+off, bounded by limit.
fn table_text(data: &[u8], base: i64, limit: i64, off: i64) -> Option<String> {
    if off < 0 || base + off >= limit {
        return None;
    }
    let mut end = base + off;
    while end < limit && data[end as usize] != 0 {
        end += 1;
    }
    if end >= limit {
        return None;
    }
    let raw = &data[(base + off) as usize..end as usize];
    std::str::from_utf8(raw).ok().map(str::to_string)
}

/// One walked BTF blob: type records plus string bounds.
struct BtfWalk {
    ok: bool,
    message: String,
    offsets: Vec<i64>,
    kinds: Vec<i64>,
    kflags: Vec<i64>,
    vlens: Vec<i64>,
    sizes: Vec<i64>,
    str_base: i64,
    str_end: i64,
}

impl BtfWalk {
    fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            offsets: Vec::new(),
            kinds: Vec::new(),
            kflags: Vec::new(),
            vlens: Vec::new(),
            sizes: Vec::new(),
            str_base: 0,
            str_end: 0,
        }
    }

    /// Name of one walked record (index into the walk lists).
    fn type_name(&self, data: &[u8], rec: usize) -> Option<String> {
        let name_off = u32le(data, self.offsets[rec]);
        table_text(data, self.str_base, self.str_end, name_off)
    }

    fn rec_valid(&self, tid: i64) -> bool {
        tid >= 1 && tid <= self.offsets.len() as i64
    }
}

fn refuse_walk(message: &str) -> BtfWalk {
    let mut out = BtfWalk::new();
    out.ok = false;
    out.message = message.to_string();
    out
}

/// Where the types and the strings of one BTF blob are.
struct Sections {
    types: std::ops::Range<i64>,
    strings: std::ops::Range<i64>,
}

fn btf_sections(data: &[u8], base: i64, size: i64) -> Result<Sections, &'static str> {
    if size < 24 {
        return Err("BTF too small");
    }
    if u16le(data, base) != BTF_MAGIC || i64::from(data[(base + 2) as usize]) != BTF_VERSION {
        return Err("bad BTF header");
    }
    let hdr_len = u32le(data, base + 4);
    let type_off = u32le(data, base + 8);
    let type_len = u32le(data, base + 12);
    let str_off = u32le(data, base + 16);
    let str_len = u32le(data, base + 20);
    if hdr_len < 24 || hdr_len > size {
        return Err("bad BTF header");
    }
    if type_off < 0 || type_len < 0 || type_off > size - hdr_len {
        return Err("BTF sections out of range");
    }
    if type_len > size - hdr_len - type_off {
        return Err("BTF sections out of range");
    }
    if str_off < 0 || str_len < 0 || str_off > size - hdr_len {
        return Err("BTF sections out of range");
    }
    if str_len > size - hdr_len - str_off {
        return Err("BTF sections out of range");
    }
    let types = base + hdr_len + type_off;
    let strings = base + hdr_len + str_off;
    Ok(Sections {
        types: types..types + type_len,
        strings: strings..strings + str_len,
    })
}

/// The same type data without records of kinds newer than this program. Each
/// becomes a harmless one, so the numbers of all other types stay. A kernel
/// from 7.4 on says itself how long its kinds are. Where nobody says it, and
/// where the data is broken, nothing changes and the readers refuse it.
pub fn known_btf(data: Vec<u8>) -> Vec<u8> {
    replace_unknown(&data).unwrap_or(data)
}

fn replace_unknown(data: &[u8]) -> Option<Vec<u8>> {
    let Sections { types, strings } = btf_sections(data, 0, data.len() as i64).ok()?;
    let layout = kind_layout(data);
    let mut out = Vec::new();
    let (mut p, mut copied) = (types.start, types.start);
    while p < types.end {
        if p + 12 > types.end {
            return None;
        }
        let (kind, vlen) = kind_and_vlen(u32le(data, p + 4));
        let own = RECORD_SIZES.get(kind as usize).copied();
        let known = kind <= LAST_KNOWN_KIND;
        let said = || layout.get(kind as usize).copied().or(own);
        let (once, each) = if known { own } else { said() }?;
        let end = p + 12 + once + each * vlen;
        if end > types.end {
            return None;
        }
        // The loader reads 16 bits of the number of elements.
        if !known || vlen > 0xffff {
            out.extend_from_slice(&data[copied as usize..p as usize]);
            out.extend_from_slice(&HARMLESS);
            copied = end;
        }
        p = end;
    }
    if copied == types.start {
        return None;
    }
    out.extend_from_slice(&data[copied as usize..types.end as usize]);
    btf_blob(&out, &data[strings.start as usize..strings.end as usize]).ok()
}

/// What the kernel says about the length of each kind, by its number. Empty
/// before Linux 7.4.
fn kind_layout(data: &[u8]) -> Vec<(i64, i64)> {
    let header = u32le(data, 4);
    if header < 32 {
        return Vec::new();
    }
    let start = (header + u32le(data, 24)) as usize;
    let bytes = data.get(start..start + u32le(data, 28) as usize);
    let (entries, _) = bytes.unwrap_or_default().as_chunks::<4>();
    let entries = entries.iter();
    entries
        .map(|entry| (i64::from(entry[0]), i64::from(entry[1])))
        .collect()
}

/// Kernels before 7.4 use fewer bits of both and leave the others at zero.
fn kind_and_vlen(info: i64) -> (i64, i64) {
    ((info >> 24) & 0x7f, info & 0xff_ffff)
}

fn btf_blob(types: &[u8], strings: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(24 + types.len() + strings.len());
    out.extend_from_slice(&(BTF_MAGIC as u16).to_le_bytes());
    out.extend_from_slice(&[BTF_VERSION as u8, 0]);
    for word in [24, 0, types.len(), types.len(), strings.len()] {
        let word = u32::try_from(word).map_err(|_| "BTF sections out of range")?;
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(types);
    out.extend_from_slice(strings);
    Ok(out)
}

/// The split BTF of a module on top of the kernel's own, as one blob. A split
/// BTF counts its types and its strings on from the end of the other one, so
/// every number in both stays right.
pub fn join_split_btf(kernel: &[u8], split: &[u8]) -> Result<Vec<u8>, String> {
    let split = known_btf(split.to_vec());
    let parts = [kernel, &split];
    let at = |data: &[u8]| btf_sections(data, 0, data.len() as i64);
    let sections = [at(kernel)?, at(&split)?];
    let copy = |range: fn(&Sections) -> &std::ops::Range<i64>| -> Vec<u8> {
        let both = parts.iter().zip(&sections);
        both.flat_map(|(data, one)| &data[range(one).start as usize..range(one).end as usize])
            .copied()
            .collect()
    };
    let out = btf_blob(&copy(|one| &one.types), &copy(|one| &one.strings))?;
    let health = check_btf_health(&out);
    if health.ok {
        Ok(out)
    } else {
        Err(health.message)
    }
}

/// Begins the message about a kind that nobody says the length of.
const UNKNOWN_KIND: &str = "the kernel's type data has records of an unknown kind: ";

/// Walk one BTF blob into indexed type records (1-based ids).
fn walk_btf(data: &[u8], base: i64, size: i64) -> BtfWalk {
    let Sections { types, strings } = match btf_sections(data, base, size) {
        Ok(sections) => sections,
        Err(message) => return refuse_walk(message),
    };
    let tend = types.end;
    let mut out = BtfWalk::new();
    out.str_base = strings.start;
    out.str_end = strings.end;
    let mut p = types.start;
    while p < tend {
        if p + 12 > tend {
            return refuse_walk("BTF types corrupt");
        }
        let info = u32le(data, p + 4);
        let (kind, vlen) = kind_and_vlen(info);
        let kflag = (info >> 31) & 1;
        // kind_flag (bit 31) changes interpretation, not
        // record layout: STRUCT/UNION members stay 12
        // bytes (bitfield offsets pack into the offset
        // word) and ENUM/ENUM64 entries stay 8/12 bytes.
        // The walk below consumes only name/type/size
        // fields the flag never relocates, so flagged
        // records stay aligned and accepted; the flag is
        // recorded per type for future consumers.
        if kind > LAST_KNOWN_KIND {
            return refuse_walk(&format!("{UNKNOWN_KIND}{kind}"));
        }
        let (once, each) = RECORD_SIZES[kind as usize];
        let extra = once + each * vlen;
        if p + 12 + extra > tend {
            return refuse_walk("BTF types corrupt");
        }
        out.offsets.push(p);
        out.kinds.push(kind);
        out.kflags.push(kflag);
        out.vlens.push(vlen);
        out.sizes.push(u32le(data, p + 8));
        p += 12 + extra;
    }
    if p != tend {
        return refuse_walk("BTF types corrupt");
    }
    out.ok = true;
    out.message = String::new();
    out
}

/// Map one BTF reader message to a health code, else "".
///
/// Structural failures classify as truncated or
/// malformed; anything else (missing names, prototype
/// detail) is not structural and stays unclassified.
pub fn classify_btf_message(message: &str) -> String {
    if message == "BTF too small" {
        return "btf-truncated".to_string();
    }
    if message == "BTF sections out of range" {
        return "btf-truncated".to_string();
    }
    if message == "bad BTF header" {
        return "btf-malformed".to_string();
    }
    if message == "BTF types corrupt" {
        return "btf-malformed".to_string();
    }
    if message == "BTF strings corrupt" {
        return "btf-malformed".to_string();
    }
    if message == "type id out of range" {
        return "btf-malformed".to_string();
    }
    if message.starts_with(UNKNOWN_KIND) {
        return "btf-newer".to_string();
    }
    String::new()
}

/// One BTF blob health verdict: ok, or a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfHealth {
    /// True when the blob walks cleanly.
    pub ok: bool,
    /// Stable code; empty on success.
    pub code: String,
    /// Detail; empty on success.
    pub message: String,
}

impl BtfHealth {
    fn new() -> Self {
        Self {
            ok: false,
            code: String::new(),
            message: String::new(),
        }
    }
}

/// Classify one raw BTF blob: healthy, split, or broken.
///
/// A blob that walks but whose string section starts
/// past a NUL needs its base BTF; anything failing the
/// walk classifies as truncated or malformed, never ok.
pub fn check_btf_health(data: &[u8]) -> BtfHealth {
    let mut out = BtfHealth::new();
    let walk = walk_btf(data, 0, data.len() as i64);
    if !walk.ok {
        out.code = classify_btf_message(&walk.message);
        out.message = walk.message.clone();
        return out;
    }
    if walk.str_end > walk.str_base && data[walk.str_base as usize] != 0 {
        out.code = "btf-split".to_string();
        out.message = "split BTF needs base (string section does not start with NUL)".to_string();
        return out;
    }
    out.ok = true;
    out
}

/// One BTF function prototype read (canonical iff ok).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfFuncProto {
    /// True when the prototype spelled.
    pub ok: bool,
    /// Refusal detail; empty on success.
    pub message: String,
    /// Canonical spelling; empty unless `ok`.
    pub canonical: String,
}

impl BtfFuncProto {
    fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            canonical: String::new(),
        }
    }
}

/// One canonical type spelling plus its pointer depth.
struct TypeSpell {
    ok: bool,
    message: String,
    text: String,
    stars: i64,
}

impl TypeSpell {
    fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            text: String::new(),
            stars: 0,
        }
    }
}

/// One C spelling for equivalent BTF integer names.
///
/// Kernel BTF spells some integers ("long unsigned int")
/// differently from C sources ("unsigned long"). Pairs
/// below name the same LP64 x86-64 type; anything unlisted
/// passes through verbatim so unknown spellings mismatch
/// loudly at comparison instead of equating silently.
fn normalize_int_name(name: &str) -> String {
    if name == "long unsigned int" {
        return "unsigned long".to_string();
    }
    if name == "long long unsigned int" {
        return "unsigned long long".to_string();
    }
    if name == "short unsigned int" {
        return "unsigned short".to_string();
    }
    if name == "short int" {
        return "short".to_string();
    }
    if name == "long int" {
        return "long".to_string();
    }
    if name == "long long int" {
        return "long long".to_string();
    }
    name.to_string()
}

/// Expected BTF size of one normalized integer name.
///
/// LP64 x86-64 only, the product's single supported
/// shape. -1 for unknown spellings: those pass through
/// unchecked (as today) and mismatch loudly at
/// comparison instead of equating silently.
fn lp64_int_size(name: &str) -> i64 {
    if name == "char" {
        return 1;
    }
    if name == "signed char" {
        return 1;
    }
    if name == "unsigned char" {
        return 1;
    }
    if name == "bool" {
        return 1;
    }
    if name == "short" {
        return 2;
    }
    if name == "unsigned short" {
        return 2;
    }
    if name == "int" {
        return 4;
    }
    if name == "unsigned int" {
        return 4;
    }
    if name == "long" {
        return 8;
    }
    if name == "unsigned long" {
        return 8;
    }
    if name == "long long" {
        return 8;
    }
    if name == "unsigned long long" {
        return 8;
    }
    if name == "size_t" {
        return 8;
    }
    -1
}

/// Canonical structural spelling of one BTF type id.
///
/// Modifiers and tags resolve silently, pointers add one
/// star each, and the first named type stops the walk with
/// its own name (typedef names are kept, never expanded).
/// Arrays spell as element plus [n]. Anything anonymous,
/// cyclic, nested-functional, or otherwise unnameable
/// refuses: discovery must not guess at kernel types.
fn spell_btf_type(walk: &BtfWalk, data: &[u8], tid: i64, budget: i64) -> TypeSpell {
    let mut out = TypeSpell::new();
    let mut stars = 0;
    let mut cur = tid;
    let mut left = budget;
    loop {
        if left <= 0 {
            out.message = "type graph too deep".to_string();
            return out;
        }
        left -= 1;
        if cur == 0 {
            // Void spells alone or terminates pointer
            // chains (const void *, the kfree shape).
            out.ok = true;
            out.text = "void".to_string();
            out.stars = stars;
            for _ in 0..stars {
                out.text += " *";
            }
            return out;
        }
        if !walk.rec_valid(cur) {
            out.message = "type id out of range".to_string();
            return out;
        }
        let kind = walk.kinds[(cur - 1) as usize];
        if kind == 2 {
            stars += 1;
            cur = walk.sizes[(cur - 1) as usize];
            continue;
        }
        if kind == 9 || kind == 10 || kind == 11 || kind == 18 {
            cur = walk.sizes[(cur - 1) as usize];
            continue;
        }
        if kind == 3 {
            let base = walk.offsets[(cur - 1) as usize];
            let elem = u32le(data, base + 12);
            let count = u32le(data, base + 20);
            let sub = spell_btf_type(walk, data, elem, left);
            if !sub.ok {
                return sub;
            }
            out.ok = true;
            out.text = format!("{}[{count}]", sub.text);
            out.stars = stars;
            for _ in 0..stars {
                out.text += " *";
            }
            return out;
        }
        let Some(name) = walk.type_name(data, (cur - 1) as usize) else {
            out.message = "BTF strings corrupt".to_string();
            return out;
        };
        let base: String;
        if kind == 1 || kind == 16 {
            base = normalize_int_name(&name);
            let want = lp64_int_size(&base);
            if want >= 0 && walk.sizes[(cur - 1) as usize] != want {
                let have = walk.sizes[(cur - 1) as usize];
                out.message = format!("BTF int size {have} mismatch for {base}, want {want}");
                return out;
            }
        } else if kind == 4 {
            base = format!("struct {name}");
        } else if kind == 5 {
            base = format!("union {name}");
        } else if kind == 6 || kind == 19 {
            base = format!("enum {name}");
        } else if kind == 8 {
            base = name.clone();
        } else if kind == 13 {
            // Function pointers spell `fn(...)`: the pointee
            // signature never compares (only the
            // pointer-ness), and FUNC_PROTO is anonymous by
            // construction, so the name check below is
            // skipped for this kind.
            out.ok = true;
            out.text = "fn(...)".to_string();
            out.stars = stars;
            for _ in 0..stars {
                out.text += " *";
            }
            return out;
        } else {
            out.message = format!("unsupported type kind {kind}");
            return out;
        }
        if name.is_empty() {
            out.message = "anonymous type in prototype".to_string();
            return out;
        }
        out.ok = true;
        out.text = base;
        out.stars = stars;
        for _ in 0..stars {
            out.text += " *";
        }
        return out;
    }
}

/// Find FUNC name in a raw BTF blob; spell its prototype.
///
/// The blob is a header-at-zero BTF image such as
/// /sys/kernel/btf/vmlinux. The canonical form is
/// "<ret> (<t0> <n0>, ...)" with typedef names kept and
/// one " *" per pointer level; empty parameter lists
/// spell "(void)". A missing, duplicated, or unspellable
/// function refuses with the exact cause.
pub fn read_btf_func_proto(data: &[u8], name: &str) -> BtfFuncProto {
    let mut out = BtfFuncProto::new();
    let walk = walk_btf(data, 0, data.len() as i64);
    if !walk.ok {
        out.message = walk.message.clone();
        return out;
    }
    let mut found: i64 = -1;
    for i in 0..walk.offsets.len() {
        if walk.kinds[i] != 12 {
            continue;
        }
        let Some(text) = walk.type_name(data, i) else {
            out.message = "BTF strings corrupt".to_string();
            return out;
        };
        if text == name {
            if found >= 0 {
                out.message = format!("duplicate function {name}");
                return out;
            }
            found = i as i64;
        }
    }
    if found < 0 {
        out.message = format!("function {name} not found");
        return out;
    }
    let proto = walk.sizes[found as usize];
    if !walk.rec_valid(proto) || walk.kinds[(proto - 1) as usize] != 13 {
        out.message = "function has no prototype".to_string();
        return out;
    }
    let ret = spell_btf_type(
        &walk,
        data,
        walk.sizes[(proto - 1) as usize],
        MAX_SPELL_DEPTH,
    );
    if !ret.ok {
        out.message = ret.message.clone();
        return out;
    }
    let mut canon = ret.text + " (";
    let pbase = walk.offsets[(proto - 1) as usize];
    let pcount = walk.vlens[(proto - 1) as usize];
    if pcount == 0 {
        canon += "void";
    }
    for m in 0..pcount {
        let pname_off = u32le(data, pbase + 12 + m * 8);
        let ptype = u32le(data, pbase + 12 + m * 8 + 4);
        let Some(pname) = table_text(data, walk.str_base, walk.str_end, pname_off) else {
            out.message = "BTF strings corrupt".to_string();
            return out;
        };
        if pname.is_empty() {
            out.message = "unnamed parameter in prototype".to_string();
            return out;
        }
        let ps = spell_btf_type(&walk, data, ptype, MAX_SPELL_DEPTH);
        if !ps.ok {
            out.message = ps.message.clone();
            return out;
        }
        if m > 0 {
            canon += ", ";
        }
        canon += &ps.text;
        // Function-pointer params keep the spike-transcript
        // spelling (`fn(...) * name`, with the space): the
        // frozen text carries the same bytes, so canonical
        // byte-equality holds for them too.
        if ps.stars == 0 || ps.text.starts_with("fn(") {
            canon += " ";
        }
        canon += &pname;
    }
    canon += ")";
    out.ok = true;
    out.message = String::new();
    out.canonical = canon;
    out
}

/// One BTF function signature read: types without names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfFuncSig {
    /// True when every prototype spelled identically.
    pub ok: bool,
    /// Refusal detail; empty on success.
    pub message: String,
    /// Spelled return type.
    pub ret: String,
    /// Spelled parameter types.
    pub params: Vec<String>,
    /// Resolved INT bit width per parameter, else 0.
    pub widths: Vec<i64>,
}

impl BtfFuncSig {
    fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            ret: String::new(),
            params: Vec::new(),
            widths: Vec::new(),
        }
    }
}

/// Resolved INT bit width when tid is a bare typedef, else 0.
///
/// Modifiers peel to the first named stop: a typedef
/// with no pointer level resolves below itself (through
/// nested typedefs and modifiers) to INT; pointers,
/// direct types, and broken chains carry no width.
fn typedef_width(walk: &BtfWalk, _data: &[u8], tid: i64) -> i64 {
    let mut cur = tid;
    for _ in 0..MAX_SPELL_DEPTH {
        if !walk.rec_valid(cur) {
            return 0;
        }
        let kind = walk.kinds[(cur - 1) as usize];
        if kind == 2 {
            return 0;
        }
        if kind == 9 || kind == 10 || kind == 11 || kind == 18 {
            cur = walk.sizes[(cur - 1) as usize];
            continue;
        }
        if kind != 8 {
            return 0;
        }
        cur = walk.sizes[(cur - 1) as usize];
        for _ in 0..MAX_SPELL_DEPTH {
            if !walk.rec_valid(cur) {
                return 0;
            }
            let sub = walk.kinds[(cur - 1) as usize];
            if sub == 1 {
                return walk.sizes[(cur - 1) as usize] * 8;
            }
            if sub != 8 && sub != 9 && sub != 10 && sub != 11 && sub != 18 {
                return 0;
            }
            cur = walk.sizes[(cur - 1) as usize];
        }
        return 0;
    }
    0
}

/// Spell one FUNC_PROTO record as types without names.
///
/// Parameter names are validated but never kept: only
/// typedef-level type spellings compare, so unnamed
/// parameters spell fine.
fn spell_proto_sig(walk: &BtfWalk, data: &[u8], proto: i64) -> BtfFuncSig {
    let mut out = BtfFuncSig::new();
    let ret = spell_btf_type(
        walk,
        data,
        walk.sizes[(proto - 1) as usize],
        MAX_SPELL_DEPTH,
    );
    if !ret.ok {
        out.message = ret.message.clone();
        return out;
    }
    out.ret = ret.text.clone();
    let pbase = walk.offsets[(proto - 1) as usize];
    let pcount = walk.vlens[(proto - 1) as usize];
    for m in 0..pcount {
        let pname_off = u32le(data, pbase + 12 + m * 8);
        let ptype = u32le(data, pbase + 12 + m * 8 + 4);
        if table_text(data, walk.str_base, walk.str_end, pname_off).is_none() {
            out.message = "BTF strings corrupt".to_string();
            return out;
        }
        let ps = spell_btf_type(walk, data, ptype, MAX_SPELL_DEPTH);
        if !ps.ok {
            out.message = ps.message.clone();
            return out;
        }
        out.params.push(ps.text.clone());
        out.widths.push(typedef_width(walk, data, ptype));
    }
    out.ok = true;
    out
}

/// True when two spelled signatures agree on types and widths.
fn func_sig_same(a: &BtfFuncSig, b: &BtfFuncSig) -> bool {
    if a.ret != b.ret {
        return false;
    }
    if a.params.len() != b.params.len() {
        return false;
    }
    for i in 0..a.params.len() {
        if a.params[i] != b.params[i] {
            return false;
        }
        if a.widths[i] != b.widths[i] {
            return false;
        }
    }
    true
}

/// Find FUNC name in a raw BTF blob; spell types sans names.
///
/// The blob is a header-at-zero BTF image such as
/// /sys/kernel/btf/vmlinux. Parameters spell at typedef
/// level without names, each carrying its resolved INT
/// bit width when it is a bare typedef, else zero.
/// Duplicate FUNC entries are accepted only when every
/// prototype spells (and widths) identically.
pub fn read_btf_func_sig(data: &[u8], name: &str) -> BtfFuncSig {
    BtfFunctions::new(data.to_vec()).signature(name)
}

/// Type data with a list of its functions: a kernel has 170,000 types, and
/// one source asks for dozens of functions.
pub struct BtfFunctions {
    pub data: Vec<u8>,
    walk: BtfWalk,
    /// The records of each name, or none when a name cannot be read.
    by_name: Option<HashMap<String, Vec<i64>>>,
}

impl BtfFunctions {
    pub fn new(data: Vec<u8>) -> Self {
        let walk = walk_btf(&data, 0, data.len() as i64);
        let mut by_name: HashMap<String, Vec<i64>> = HashMap::new();
        let mut readable = true;
        for i in (0..walk.offsets.len()).filter(|i| walk.kinds[*i] == 12) {
            match walk.type_name(&data, i) {
                Some(name) => by_name.entry(name).or_default().push(i as i64),
                None => readable = false,
            }
        }
        Self {
            data,
            walk,
            by_name: readable.then_some(by_name),
        }
    }

    /// Whether this data declares any of `names`, or none when it cannot say.
    pub fn has_any(&self, names: &[&str]) -> Option<bool> {
        let there = self.by_name.as_ref().filter(|_| self.walk.ok)?;
        Some(names.iter().any(|name| there.contains_key(*name)))
    }

    /// The types of one function; no answer where two of its name differ.
    pub fn signature(&self, name: &str) -> BtfFuncSig {
        let mut out = BtfFuncSig::new();
        if !self.walk.ok {
            out.message = self.walk.message.clone();
            return out;
        }
        let Some(by_name) = &self.by_name else {
            out.message = "BTF strings corrupt".to_string();
            return out;
        };
        let Some(found) = by_name.get(name) else {
            out.message = format!("function {name} not found");
            return out;
        };
        func_sig(&self.walk, &self.data, name, found)
    }
}

fn func_sig(walk: &BtfWalk, data: &[u8], name: &str, found: &[i64]) -> BtfFuncSig {
    let mut out = BtfFuncSig::new();
    let first_proto = walk.sizes[found[0] as usize];
    if !walk.rec_valid(first_proto) || walk.kinds[(first_proto - 1) as usize] != 13 {
        out.message = "function has no prototype".to_string();
        return out;
    }
    let first = spell_proto_sig(walk, data, first_proto);
    if !first.ok {
        out.message = first.message.clone();
        return out;
    }
    for f in 1..found.len() {
        let proto = walk.sizes[found[f] as usize];
        if !walk.rec_valid(proto) || walk.kinds[(proto - 1) as usize] != 13 {
            out.message = "function has no prototype".to_string();
            return out;
        }
        let sp = spell_proto_sig(walk, data, proto);
        if !sp.ok {
            out.message = sp.message.clone();
            return out;
        }
        if !func_sig_same(&first, &sp) {
            let n = found.len();
            out.message = format!("ambiguous FUNC {name} ({n} prototypes differ)");
            return out;
        }
    }
    first
}

/// One decoded member offset word.
struct MemberPos {
    bit_offset: i64,
    bitfield_size: i64,
}

/// Split one member offset word by its struct kind_flag.
///
/// Flagged structs pack the bitfield size into the top
/// byte and the bit offset into the low 24 bits; plain
/// structs hold the bit offset alone.
fn member_pos(word: i64, kflag: i64) -> MemberPos {
    if kflag != 0 {
        MemberPos {
            bit_offset: word & 0xFF_FFFF,
            bitfield_size: (word >> 24) & 0xFF,
        }
    } else {
        MemberPos {
            bit_offset: word,
            bitfield_size: 0,
        }
    }
}

/// One resolved member type: kind word plus bit width.
struct TypeBits {
    ok: bool,
    message: String,
    kind: String,
    bits: i64,
    is_int: bool,
    int_bits: i64,
    int_size: i64,
}

impl TypeBits {
    fn new() -> Self {
        Self {
            ok: false,
            message: String::new(),
            kind: String::new(),
            bits: 0,
            is_int: false,
            int_bits: 0,
            int_size: 0,
        }
    }
}

/// Resolve one member type id to a kind word and bit width.
///
/// Typedefs, modifiers, and tags resolve silently within
/// the hop budget; anything else spells by its own kind.
fn type_bits(walk: &BtfWalk, data: &[u8], tid: i64, budget: i64) -> TypeBits {
    let mut out = TypeBits::new();
    let mut cur = tid;
    let mut left = budget;
    loop {
        if left <= 0 {
            out.message = "type chain too long".to_string();
            return out;
        }
        left -= 1;
        if !walk.rec_valid(cur) {
            out.message = "type id out of range".to_string();
            return out;
        }
        let kind = walk.kinds[(cur - 1) as usize];
        if kind == 8 || kind == 9 || kind == 10 || kind == 11 || kind == 18 {
            cur = walk.sizes[(cur - 1) as usize];
            continue;
        }
        if kind == 2 {
            out.ok = true;
            out.kind = "ptr".to_string();
            out.bits = 64;
            return out;
        }
        if kind == 1 || kind == 16 {
            out.ok = true;
            out.is_int = kind == 1;
            out.int_size = walk.sizes[(cur - 1) as usize];
            out.bits = walk.sizes[(cur - 1) as usize] * 8;
            if kind == 1 {
                out.kind = "int".to_string();
                let enc = u32le(data, walk.offsets[(cur - 1) as usize] + 12);
                out.int_bits = enc & 0xFF;
            } else {
                out.kind = "float".to_string();
                out.int_bits = out.bits;
            }
            return out;
        }
        if kind == 3 {
            let base = walk.offsets[(cur - 1) as usize];
            let elem = u32le(data, base + 12);
            let count = u32le(data, base + 20);
            let sub = type_bits(walk, data, elem, left);
            if !sub.ok {
                return sub;
            }
            out.ok = true;
            out.kind = "array".to_string();
            // Wrapping: `count` is u32-range (widened to i64)
            // but `sub.bits` comes from the recursive element
            // resolution, so the product can exceed i64 on
            // degenerate inputs; wrapping keeps the width
            // deterministic instead of panicking. Valid BTF
            // (sane count times width) never differs.
            out.bits = count.wrapping_mul(sub.bits);
            return out;
        }
        if kind == 4 || kind == 5 || kind == 6 || kind == 19 {
            out.ok = true;
            if kind == 4 {
                out.kind = "struct".to_string();
            } else if kind == 5 {
                out.kind = "union".to_string();
            } else {
                out.kind = "enum".to_string();
            }
            out.bits = walk.sizes[(cur - 1) as usize] * 8;
            return out;
        }
        if kind == 7 {
            out.message = "member type is a forward declaration".to_string();
            return out;
        }
        out.message = format!("unsupported member type kind {kind}");
        return out;
    }
}

/// One member search outcome inside a single struct.
#[derive(Clone)]
struct MemberHit {
    found: bool,
    failed: bool,
    message: String,
    bit_offset: i64,
    member_tid: i64,
    bitfield_size: i64,
}

impl MemberHit {
    fn new() -> Self {
        Self {
            found: false,
            failed: false,
            message: String::new(),
            bit_offset: 0,
            member_tid: 0,
            bitfield_size: 0,
        }
    }
}

/// One memoized member search: relative hit per record.
///
/// `rel[rec]` holds the hit relative to that record's
/// own start, so callers add their accumulated offset;
/// only found and not-found outcomes are stored, never
/// path-dependent failures. `visits` counts record
/// expansions against MAX_FIND_VISITS.
struct FindMemo {
    done: Vec<bool>,
    rel: Vec<MemberHit>,
    visits: i64,
}

impl FindMemo {
    fn new(n: usize) -> Self {
        Self {
            done: vec![false; n],
            rel: (0..n).map(|_| MemberHit::new()).collect(),
            visits: 0,
        }
    }
}

/// Depth-first member search through anonymous members.
///
/// Anonymous STRUCT/UNION members recurse with
/// accumulated offsets; any other empty-named member is
/// skipped, never descended into. Each reached record
/// expands once: the relative hit is memoized per type
/// id, so shared subtypes cost one expansion, and the
/// visit budget refuses adversarial graphs.
fn find_member(
    walk: &BtfWalk,
    data: &[u8],
    rec: usize,
    field: &str,
    acc: i64,
    depth: i64,
    memo: &mut FindMemo,
) -> MemberHit {
    let mut out = MemberHit::new();
    if depth > MAX_SPELL_DEPTH {
        out.failed = true;
        out.message = "type graph too deep".to_string();
        return out;
    }
    if memo.done[rec] {
        let mut hit = memo.rel[rec].clone();
        hit.bit_offset += acc;
        return hit;
    }
    memo.visits += 1;
    if memo.visits > MAX_FIND_VISITS {
        out.failed = true;
        out.message = "type graph too large".to_string();
        return out;
    }
    let base = walk.offsets[rec];
    let kflag = walk.kflags[rec];
    for m in 0..walk.vlens[rec] {
        let name_off = u32le(data, base + 12 + m * 12);
        let tid = u32le(data, base + 12 + m * 12 + 4);
        let word = u32le(data, base + 12 + m * 12 + 8);
        let pos = member_pos(word, kflag);
        if name_off == 0 {
            if walk.rec_valid(tid) {
                let mkind = walk.kinds[(tid - 1) as usize];
                if mkind == 4 || mkind == 5 {
                    let sub = find_member(
                        walk,
                        data,
                        (tid - 1) as usize,
                        field,
                        acc + pos.bit_offset,
                        depth + 1,
                        memo,
                    );
                    if sub.failed {
                        return sub;
                    }
                    if sub.found {
                        let mut held = MemberHit::new();
                        held.found = true;
                        held.bit_offset = sub.bit_offset - acc;
                        held.member_tid = sub.member_tid;
                        held.bitfield_size = sub.bitfield_size;
                        memo.done[rec] = true;
                        memo.rel[rec] = held;
                        return sub;
                    }
                }
            }
            continue;
        }
        let Some(text) = table_text(data, walk.str_base, walk.str_end, name_off) else {
            out.failed = true;
            out.message = "BTF strings corrupt".to_string();
            return out;
        };
        if text == field {
            out.found = true;
            out.bit_offset = acc + pos.bit_offset;
            out.member_tid = tid;
            out.bitfield_size = pos.bitfield_size;
            let mut direct = MemberHit::new();
            direct.found = true;
            direct.bit_offset = pos.bit_offset;
            direct.member_tid = tid;
            direct.bitfield_size = pos.bitfield_size;
            memo.done[rec] = true;
            memo.rel[rec] = direct;
            return out;
        }
    }
    memo.done[rec] = true;
    memo.rel[rec] = MemberHit::new();
    out
}

/// One BTF member, type, or enumerator resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtfResolved {
    /// True when the search completed (see found/ambiguous).
    pub ok: bool,
    /// True when a same-named record exists.
    pub struct_found: bool,
    /// True when the member/type/enumerator resolved.
    pub found: bool,
    /// True when candidates disagreed.
    pub ambiguous: bool,
    /// True when the resolved member is a bitfield.
    pub bitfield: bool,
    /// Bit offset (members) or 0.
    pub bit_offset: i64,
    /// Bit width of the resolved type.
    pub bit_size: i64,
    /// Kind word (`int`, `ptr`, `struct`, ...).
    pub kind: String,
    /// Refusal/ambiguity detail; empty on clean resolve.
    pub message: String,
}

impl BtfResolved {
    fn new() -> Self {
        Self {
            ok: false,
            struct_found: false,
            found: false,
            ambiguous: false,
            bitfield: false,
            bit_offset: 0,
            bit_size: 0,
            kind: String::new(),
            message: String::new(),
        }
    }
}

fn refuse_resolved(message: String) -> BtfResolved {
    let mut out = BtfResolved::new();
    out.message = message;
    out
}

/// Resolve STRUCT/UNION struct_name's member field in raw BTF.
///
/// Every same-named struct or union is a candidate; the
/// search descends into anonymous members and candidates
/// lacking the member are ignored. Candidates holding it
/// must agree on offset, size, kind, and bitfield state.
pub fn resolve_btf_member(data: &[u8], struct_name: &str, field: &str) -> BtfResolved {
    let walk = walk_btf(data, 0, data.len() as i64);
    if !walk.ok {
        return refuse_resolved(walk.message.clone());
    }
    let mut cands: Vec<usize> = Vec::new();
    for i in 0..walk.offsets.len() {
        if walk.kinds[i] != 4 && walk.kinds[i] != 5 {
            continue;
        }
        let Some(text) = walk.type_name(data, i) else {
            return refuse_resolved("BTF strings corrupt".to_string());
        };
        if text == struct_name {
            cands.push(i);
        }
    }
    let mut out = BtfResolved::new();
    if cands.is_empty() {
        out.ok = true;
        return out;
    }
    out.struct_found = true;
    let mut offs: Vec<i64> = Vec::new();
    let mut sizes: Vec<i64> = Vec::new();
    let mut kinds: Vec<String> = Vec::new();
    let mut bfs: Vec<bool> = Vec::new();
    let mut memo = FindMemo::new(walk.offsets.len());
    for &cand in &cands {
        let hit = find_member(&walk, data, cand, field, 0, 0, &mut memo);
        if hit.failed {
            return refuse_resolved(hit.message.clone());
        }
        if !hit.found {
            continue;
        }
        let tb = type_bits(&walk, data, hit.member_tid, MAX_SPELL_DEPTH);
        if !tb.ok {
            return refuse_resolved(tb.message.clone());
        }
        let mut is_bf = hit.bitfield_size != 0;
        let mut bsize = tb.bits;
        if is_bf {
            bsize = hit.bitfield_size;
        } else if tb.is_int && (tb.int_bits != tb.int_size * 8 || hit.bit_offset % 8 != 0) {
            is_bf = true;
            bsize = tb.int_bits;
        }
        offs.push(hit.bit_offset);
        sizes.push(bsize);
        kinds.push(tb.kind.clone());
        bfs.push(is_bf);
    }
    if offs.is_empty() {
        out.ok = true;
        return out;
    }
    for h in 1..offs.len() {
        if offs[h] != offs[0] || sizes[h] != sizes[0] || kinds[h] != kinds[0] || bfs[h] != bfs[0] {
            out.ambiguous = true;
            let ndefs = offs.len();
            out.message = format!("struct {struct_name}: {ndefs} definitions disagree on {field}");
            return out;
        }
    }
    out.ok = true;
    out.found = true;
    out.bitfield = bfs[0];
    out.bit_offset = offs[0];
    out.bit_size = sizes[0];
    out.kind = kinds[0].clone();
    out.message = String::new();
    out
}

/// Resolve one named STRUCT, UNION, ENUM, or TYPEDEF.
///
/// Same-named candidates must agree on kind and size;
/// typedefs resolve through to their terminal kind.
pub fn resolve_btf_type(data: &[u8], name: &str, kind: &str) -> BtfResolved {
    let want_struct = kind == "struct";
    let want_union = kind == "union";
    let want_enum = kind == "enum";
    let want_typedef = kind == "typedef";
    if !want_struct && !want_union && !want_enum && !want_typedef {
        return refuse_resolved(format!("unknown type kind {kind}"));
    }
    let walk = walk_btf(data, 0, data.len() as i64);
    if !walk.ok {
        return refuse_resolved(walk.message.clone());
    }
    let mut cands: Vec<usize> = Vec::new();
    for i in 0..walk.offsets.len() {
        let k = walk.kinds[i];
        let mut kind_hit = false;
        if want_struct && k == 4 {
            kind_hit = true;
        }
        if want_union && k == 5 {
            kind_hit = true;
        }
        if want_enum && (k == 6 || k == 19) {
            kind_hit = true;
        }
        if want_typedef && k == 8 {
            kind_hit = true;
        }
        if !kind_hit {
            continue;
        }
        let Some(text) = walk.type_name(data, i) else {
            return refuse_resolved("BTF strings corrupt".to_string());
        };
        if text == name {
            cands.push(i);
        }
    }
    let mut out = BtfResolved::new();
    if cands.is_empty() {
        out.ok = true;
        return out;
    }
    out.struct_found = true;
    let mut sizes: Vec<i64> = Vec::new();
    let mut kinds: Vec<String> = Vec::new();
    for &rec in &cands {
        let k = walk.kinds[rec];
        if k == 4 {
            sizes.push(walk.sizes[rec] * 8);
            kinds.push("struct".to_string());
        } else if k == 5 {
            sizes.push(walk.sizes[rec] * 8);
            kinds.push("union".to_string());
        } else if k == 6 || k == 19 {
            sizes.push(walk.sizes[rec] * 8);
            kinds.push("enum".to_string());
        } else {
            let tb = type_bits(&walk, data, walk.sizes[rec], MAX_SPELL_DEPTH);
            if !tb.ok {
                return refuse_resolved(tb.message.clone());
            }
            sizes.push(tb.bits);
            kinds.push(tb.kind.clone());
        }
    }
    for h in 1..sizes.len() {
        if sizes[h] != sizes[0] || kinds[h] != kinds[0] {
            out.ambiguous = true;
            let ndefs = sizes.len();
            out.message = format!("type {name}: {ndefs} definitions disagree");
            return out;
        }
    }
    out.ok = true;
    out.found = true;
    out.bit_offset = 0;
    out.bit_size = sizes[0];
    out.kind = kinds[0].clone();
    out.message = String::new();
    out
}

/// Resolve one enumerator inside a named ENUM or ENUM64.
///
/// Candidates lacking the enumerator are ignored; the
/// rest must agree on the enum width.
pub fn resolve_btf_enumerator(data: &[u8], enum_name: &str, name: &str) -> BtfResolved {
    let walk = walk_btf(data, 0, data.len() as i64);
    if !walk.ok {
        return refuse_resolved(walk.message.clone());
    }
    let mut cands: Vec<usize> = Vec::new();
    for i in 0..walk.offsets.len() {
        if walk.kinds[i] != 6 && walk.kinds[i] != 19 {
            continue;
        }
        let Some(text) = walk.type_name(data, i) else {
            return refuse_resolved("BTF strings corrupt".to_string());
        };
        if text == enum_name {
            cands.push(i);
        }
    }
    let mut out = BtfResolved::new();
    if cands.is_empty() {
        out.ok = true;
        return out;
    }
    out.struct_found = true;
    let mut widths: Vec<i64> = Vec::new();
    for &rec in &cands {
        let base = walk.offsets[rec];
        let mut step = 8;
        if walk.kinds[rec] == 19 {
            step = 12;
        }
        let mut has = false;
        for e in 0..walk.vlens[rec] {
            let name_off = u32le(data, base + 12 + e * step);
            let Some(text) = table_text(data, walk.str_base, walk.str_end, name_off) else {
                return refuse_resolved("BTF strings corrupt".to_string());
            };
            if text == name {
                has = true;
                break;
            }
        }
        if has {
            widths.push(walk.sizes[rec] * 8);
        }
    }
    if widths.is_empty() {
        out.ok = true;
        return out;
    }
    for h in 1..widths.len() {
        if widths[h] != widths[0] {
            out.ambiguous = true;
            let ndefs = widths.len();
            out.message = format!("enum {enum_name}: {ndefs} definitions disagree on {name}");
            return out;
        }
    }
    out.ok = true;
    out.found = true;
    out.bit_offset = 0;
    out.bit_size = widths[0];
    out.kind = "enum".to_string();
    out.message = String::new();
    out
}

/// One member-offset requirement: the BTF struct, member,
/// and expected bit size for one probe offset.
pub struct MemberNeed {
    /// BTF struct name.
    pub aggregate: &'static str,
    /// Member name.
    pub member: &'static str,
    /// Expected member bit size.
    pub bits: i64,
}

/// Why the probe offsets did not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffsetRefusal {
    /// True when the BTF itself was not usable.
    pub unknown: bool,
    /// What is missing, by name.
    pub reason: String,
}

impl OffsetRefusal {
    /// A refusal of `source` that names `what` is missing.
    pub(crate) fn new(source: &str, unknown: bool, what: String) -> Self {
        Self {
            unknown,
            reason: format!("{source} offsets unavailable: {what}"),
        }
    }
}

/// Resolve one member offset for `source` from BTF data, or name what
/// is missing. The member must exist with the expected bit size at a
/// byte offset that the probe accepts.
pub fn resolve_member(
    data: &[u8],
    source: &str,
    need: &MemberNeed,
    usable: impl Fn(u64) -> bool,
) -> Result<u64, OffsetRefusal> {
    let refuse = |unknown, what: String| OffsetRefusal::new(source, unknown, what);
    let name = format!("{}.{}", need.aggregate, need.member);
    let resolved = resolve_btf_member(data, need.aggregate, need.member);
    if resolved.ambiguous {
        return Err(refuse(false, format!("{name} ambiguous")));
    }
    if !resolved.ok {
        return Err(refuse(true, resolved.message));
    }
    if resolved.bitfield {
        return Err(refuse(false, format!("{name} is a bitfield")));
    }
    if !resolved.found {
        return Err(refuse(false, format!("{name} not found")));
    }
    if resolved.bit_size != need.bits {
        return Err(refuse(false, format!("{name} size {}", resolved.bit_size)));
    }
    let offset = u64::try_from(resolved.bit_offset / 8).unwrap_or(u64::MAX);
    if resolved.bit_offset % 8 != 0 || !usable(offset) {
        return Err(refuse(false, format!("{name} offset unusable")));
    }
    Ok(offset)
}

#[cfg(test)]
mod tests {
    use super::{
        check_btf_health, classify_btf_message, join_split_btf, known_btf, read_btf_func_proto,
        read_btf_func_sig, resolve_btf_enumerator, resolve_btf_member, resolve_btf_type, u32le,
    };
    use crate::platform::test_support::repo_root;

    fn fixture(rel: &str) -> Vec<u8> {
        let path = repo_root().join(rel);
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    fn btf(name: &str) -> Vec<u8> {
        fixture(&format!("tests/fixtures/btf/{name}"))
    }

    #[test]
    fn func_proto_ok() {
        let raw = btf("funcproto.bin");
        let v = read_btf_func_proto(&raw, "test_fn");
        assert!(v.ok);
        assert_eq!(v.message, "");
        assert_eq!(v.canonical, "int (struct device *dev, size_t size)");
    }

    #[test]
    fn func_proto_missing() {
        let raw = btf("funcproto.bin");
        let v = read_btf_func_proto(&raw, "nope");
        assert!(!v.ok);
        assert_eq!(v.message, "function nope not found");
    }

    #[test]
    fn func_proto_duplicate() {
        let raw = btf("dupfunc.bin");
        let v = read_btf_func_proto(&raw, "test_fn");
        assert!(!v.ok);
        assert_eq!(v.message, "duplicate function test_fn");
    }

    #[test]
    fn func_proto_cycle() {
        let raw = btf("cycle.bin");
        let v = read_btf_func_proto(&raw, "cyc");
        assert!(!v.ok);
        assert_eq!(v.message, "type graph too deep");
    }

    #[test]
    fn func_proto_anon() {
        let raw = btf("anon.bin");
        let v = read_btf_func_proto(&raw, "anon");
        assert!(!v.ok);
        assert_eq!(v.message, "anonymous type in prototype");
    }

    #[test]
    fn func_proto_void() {
        let raw = btf("funcproto.bin");
        let v = read_btf_func_proto(&raw, "vret");
        assert!(v.ok);
        assert_eq!(v.canonical, "void (void)");
    }

    #[test]
    fn func_proto_int_alias() {
        let raw = btf("funcproto.bin");
        let v = read_btf_func_proto(&raw, "lint");
        assert!(v.ok);
        assert_eq!(v.canonical, "unsigned long (void)");
    }

    #[test]
    fn func_proto_voidptr() {
        let raw = btf("voidptr.bin");
        let v = read_btf_func_proto(&raw, "vptr");
        assert!(v.ok);
        assert_eq!(v.canonical, "void (void *p)");
    }

    #[test]
    fn func_proto_unnamed_param() {
        let raw = btf("unnamed.bin");
        let v = read_btf_func_proto(&raw, "unm");
        assert!(!v.ok);
        assert_eq!(v.message, "unnamed parameter in prototype");
    }

    #[test]
    fn func_proto_array() {
        let raw = btf("array.bin");
        let v = read_btf_func_proto(&raw, "arr");
        assert!(v.ok);
        assert_eq!(v.canonical, "void (int[4] a)");
    }

    #[test]
    fn func_proto_badref() {
        let raw = btf("badref.bin");
        let v = read_btf_func_proto(&raw, "bad");
        assert!(!v.ok);
        assert_eq!(v.message, "type id out of range");
    }

    #[test]
    fn func_proto_fnptr() {
        // Contract change (B5 frozen §1): function pointers
        // spell `fn(...)` instead of refusing, so hooks
        // with callback parameters compare. The pointee
        // signature never compares; the transcript keeps
        // the space before the parameter name.
        let raw = btf("fnptr.bin");
        let v = read_btf_func_proto(&raw, "cb");
        assert!(v.ok);
        assert_eq!(v.message, "");
        assert_eq!(v.canonical, "void (fn(...) * cb)");
        let sig = read_btf_func_sig(&raw, "cb");
        assert!(sig.ok);
        assert_eq!(sig.ret, "void");
        assert_eq!(sig.params, vec!["fn(...) *".to_string()]);
    }

    #[test]
    fn func_proto_chain31() {
        let raw = btf("chain31.bin");
        let v = read_btf_func_proto(&raw, "deep31");
        assert!(v.ok);
        let mut want = "void (int".to_string();
        for _ in 0..31 {
            want += " *";
        }
        want += "p)";
        assert_eq!(v.canonical, want);
    }

    #[test]
    fn func_proto_chain32() {
        let raw = btf("chain32.bin");
        let v = read_btf_func_proto(&raw, "deep32");
        assert!(!v.ok);
        assert_eq!(v.message, "type graph too deep");
    }

    #[test]
    fn func_proto_truncated() {
        let raw = btf("funcproto.bin");
        let cut = &raw[..raw.len() - 10];
        let v = read_btf_func_proto(cut, "test_fn");
        assert!(!v.ok);
        assert_eq!(v.message, "BTF sections out of range");
    }

    #[test]
    fn btf_kind_flag_struct_ok() {
        // kind_flag on STRUCT changes interpretation, not
        // member layout: the walker keeps 12-byte member
        // alignment and spells the return normally.
        let raw = btf("kflag.bin");
        let v = read_btf_func_proto(&raw, "kfs");
        assert!(v.ok);
        assert_eq!(v.message, "");
        assert_eq!(v.canonical, "struct device (void)");
    }

    #[test]
    fn btf_kind_flag_enum64_ok() {
        // kind_flag on ENUM64 likewise leaves the 12-byte
        // enumerator entries aligned; the parameter spells.
        let raw = btf("kflag.bin");
        let v = read_btf_func_proto(&raw, "kfe");
        assert!(v.ok);
        assert_eq!(v.message, "");
        assert_eq!(v.canonical, "void (enum color c)");
    }

    #[test]
    fn func_proto_int_size_mismatch() {
        // A 4-byte "long" is not an LP64 long: both the
        // return and the parameter position refuse with
        // the exact size diagnostic.
        let raw = btf("intsize-bad.bin");
        let r = read_btf_func_proto(&raw, "badret");
        assert!(!r.ok);
        assert_eq!(r.message, "BTF int size 4 mismatch for long, want 8");
        let p = read_btf_func_proto(&raw, "badpar");
        assert!(!p.ok);
        assert_eq!(p.message, "BTF int size 4 mismatch for long, want 8");
    }

    #[test]
    fn func_proto_int_size_lp64_ok() {
        // Every LP64 integer spelling (plus kernel/BTF
        // aliases and a size_t typedef) spells exactly as
        // before once its BTF size matches the table.
        let raw = btf("intsizes.bin");
        let v = read_btf_func_proto(&raw, "isz");
        assert!(v.ok);
        assert_eq!(v.message, "");
        let mut want = "void (char pa, signed char pb,".to_string();
        want += " unsigned char pc, short pd,";
        want += " unsigned short pe, int pf, unsigned int pg,";
        want += " long ph, unsigned long pi, long long pj,";
        want += " unsigned long long pk, bool pl, short pm,";
        want += " long pn, long long po, unsigned short pp,";
        want += " unsigned long pq, unsigned long long pr,";
        want += " size_t psz)";
        assert_eq!(v.canonical, want);
    }

    #[test]
    fn member_anon_offsets() {
        let raw = btf("members.bin");
        let c = resolve_btf_member(&raw, "mvt_anon", "c");
        assert!(c.ok);
        assert!(c.found);
        assert_eq!(c.bit_offset, 128);
        assert_eq!(c.bit_size, 64);
        assert_eq!(c.kind, "int");
        let m = resolve_btf_member(&raw, "mvt_anon", "mapping");
        assert!(m.ok);
        assert_eq!(m.bit_offset, 192);
        assert_eq!(m.bit_size, 64);
        assert_eq!(m.kind, "ptr");
        let d = resolve_btf_member(&raw, "mvt_anon", "d");
        assert!(d.ok);
        assert!(d.found);
        assert_eq!(d.bit_offset, 64);
    }

    #[test]
    fn member_real_shapes() {
        let raw = btf("members.bin");
        let f = resolve_btf_member(&raw, "mvt_dev", "offline_disabled");
        assert!(f.ok);
        assert!(f.found);
        assert!(f.bitfield);
        assert_eq!(f.bit_offset, 6112);
        assert_eq!(f.bit_size, 1);
        let o = resolve_btf_member(&raw, "mvt_dev_old", "offline_disabled");
        assert!(o.ok);
        assert!(o.found);
        assert!(o.bitfield);
        let p = resolve_btf_member(&raw, "mvt_tag", "p");
        assert!(p.ok);
        assert_eq!(p.kind, "ptr");
        assert_eq!(p.bit_size, 64);
        let q = resolve_btf_member(&raw, "mvt_tag", "q");
        assert!(q.ok);
        assert_eq!(q.kind, "int");
        assert_eq!(q.bit_size, 64);
        let n = resolve_btf_member(&raw, "mvt_tag", "name");
        assert!(n.ok);
        assert_eq!(n.kind, "array");
        assert_eq!(n.bit_size, 128);
        let e = resolve_btf_enumerator(&raw, "mvt_e64", "MVT_BIG");
        assert!(e.ok);
        assert!(e.found);
        assert_eq!(e.kind, "enum");
        assert_eq!(e.bit_size, 64);
    }

    #[test]
    fn member_duplicates() {
        let raw = btf("members.bin");
        let c = resolve_btf_member(&raw, "mvt_console", "flags");
        assert!(c.ok);
        assert!(c.found);
        assert_eq!(c.bit_offset, 64);
        let d = resolve_btf_member(&raw, "mvt_dup", "flags");
        assert!(!d.ok);
        assert!(d.ambiguous);
        assert_eq!(d.message, "struct mvt_dup: 2 definitions disagree on flags");
        let e = resolve_btf_member(&raw, "mvt_partial", "extra");
        assert!(e.ok);
        assert!(e.found);
        assert_eq!(e.bit_offset, 96);
    }

    #[test]
    fn member_absent() {
        let raw = btf("members.bin");
        let m = resolve_btf_member(&raw, "mvt_anon", "nope");
        assert!(m.ok);
        assert!(m.struct_found);
        assert!(!m.found);
        let s = resolve_btf_member(&raw, "mvt_none", "a");
        assert!(s.ok);
        assert!(!s.struct_found);
    }

    #[test]
    fn member_dag_fast() {
        // Shared anonymous subtypes fan the search out 2**32
        // and 8**12 paths; memoization answers in milliseconds.
        for name in ["dag32.bin", "fan8.bin"] {
            let raw = btf(name);
            let h = check_btf_health(&raw);
            assert!(h.ok);
            let start = std::time::Instant::now();
            let r = resolve_btf_member(&raw, "t0", "zz");
            let ms = start.elapsed().as_millis();
            assert!(r.ok);
            assert!(r.struct_found);
            assert!(!r.found);
            assert!(ms < 10_000, "{name} took {ms}ms");
        }
    }

    #[test]
    fn member_wide_refuses() {
        // 4097 expansions exceed the visit budget: the search
        // refuses instead of walking an adversarial graph.
        let raw = btf("wide.bin");
        let h = check_btf_health(&raw);
        assert!(h.ok);
        let r = resolve_btf_member(&raw, "wide0", "zz");
        assert!(!r.ok);
        assert_eq!(r.message, "type graph too large");
    }

    #[test]
    fn btf_health_classes() {
        let raw = btf("swiotlb-live.bin");
        let h = check_btf_health(&raw);
        assert!(h.ok);
        let split = btf("split.bin");
        let s = check_btf_health(&split);
        assert!(!s.ok);
        assert_eq!(s.code, "btf-split");
        assert_eq!(
            s.message,
            "split BTF needs base (string section does not start with NUL)"
        );
        let cut = &raw[0..600];
        let t = check_btf_health(cut);
        assert!(!t.ok);
        assert_eq!(t.code, "btf-truncated");
        let stand = fixture("tests/fixtures/capabilities/ordinary-7.0/sys/kernel/btf/vmlinux");
        let m = check_btf_health(&stand);
        assert!(!m.ok);
        assert_eq!(m.code, "btf-malformed");
        assert_eq!(m.message, "bad BTF header");
    }

    #[test]
    fn classify_reader_messages() {
        // A dangling type id is corrupt BTF, never a known refusal.
        assert_eq!(
            classify_btf_message("type id out of range"),
            "btf-malformed"
        );
        assert_eq!(classify_btf_message("BTF too small"), "btf-truncated");
        assert_eq!(classify_btf_message("function nope not found"), "");
    }

    #[test]
    fn func_sig_dups() {
        let raw = btf("sig-dup.bin");
        let f = read_btf_func_sig(&raw, "test_fn");
        assert!(f.ok);
        assert_eq!(f.ret, "int");
        assert_eq!(f.params.len(), 2);
        assert_eq!(f.params[0], "struct device *");
        assert_eq!(f.params[1], "size_t");
        let g = read_btf_func_sig(&raw, "test_gn");
        assert!(!g.ok);
        assert_eq!(g.message, "ambiguous FUNC test_gn (2 prototypes differ)");
    }

    #[test]
    fn resolve_type_struct_and_enum() {
        // Positive expectations verified against an independent
        // Python parse of the same fixtures (see the task report).
        let live = btf("swiotlb-live.bin");
        let s = resolve_btf_type(&live, "io_tlb_pool", "struct");
        assert!(s.ok);
        assert!(s.struct_found);
        assert!(s.found);
        assert_eq!(s.kind, "struct");
        assert_eq!(s.bit_offset, 0);
        assert_eq!(s.bit_size, 832);
        let members = btf("members.bin");
        let e = resolve_btf_type(&members, "mvt_e64", "enum");
        assert!(e.ok);
        assert!(e.found);
        assert_eq!(e.kind, "enum");
        assert_eq!(e.bit_size, 64);
    }

    #[test]
    fn resolve_type_typedef_terminal() {
        // size_t -> unsigned long (8 bytes) in the live blob.
        let live = btf("swiotlb-live.bin");
        let t = resolve_btf_type(&live, "size_t", "typedef");
        assert!(t.ok);
        assert!(t.found);
        assert_eq!(t.kind, "int");
        assert_eq!(t.bit_size, 64);
    }

    #[test]
    fn resolve_type_refusals() {
        let members = btf("members.bin");
        let u = resolve_btf_type(&members, "mvt_anon", "bogus");
        assert!(!u.ok);
        assert_eq!(u.message, "unknown type kind bogus");
        let m = resolve_btf_member(&members, "mvt_none", "a");
        assert!(m.ok);
        assert!(!m.struct_found);
        let s = resolve_btf_type(&members, "mvt_none", "struct");
        assert!(s.ok);
        assert!(!s.struct_found);
        assert!(!s.found);
    }

    #[test]
    fn resolve_type_ambiguous() {
        // Two same-named structs with different sizes refuse.
        // Header (24) + 2 STRUCT records (12 each, no members)
        // + strings ("\0t\0"). Both records name offset 1.
        let mut blob = vec![0u8; 24];
        blob[0] = 0x9F;
        blob[1] = 0xEB;
        blob[2] = 1;
        blob[4] = 24;
        // type_off = 0, type_len = 24.
        blob[12] = 24;
        // str_off = 24, str_len = 3.
        blob[16] = 24;
        blob[20] = 3;
        // Record 1: name 1, kind STRUCT (4 << 24), size 4.
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&((4u32) << 24).to_le_bytes());
        blob.extend_from_slice(&4u32.to_le_bytes());
        // Record 2: name 1, kind STRUCT, size 8.
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&((4u32) << 24).to_le_bytes());
        blob.extend_from_slice(&8u32.to_le_bytes());
        blob.extend_from_slice(b"\0t\0");
        let r = resolve_btf_type(&blob, "t", "struct");
        assert!(!r.ok);
        assert!(r.ambiguous);
        assert_eq!(r.message, "type t: 2 definitions disagree");
    }

    /// BTF of two structs `t` with a 32-bit member `m` at these bit offsets.
    fn two_structs(offsets: [u32; 2]) -> Vec<u8> {
        let mut types: Vec<u32> = vec![5, 1 << 24, 4, 32];
        for at in offsets {
            // STRUCT t with one member: name, type 1, bit offset.
            types.extend([1, 4 << 24 | 1, 8, 3, 1, at]);
        }
        blob(&types, b"\0t\0m\0int\0")
    }

    #[test]
    fn a_member_with_two_places_is_refused() {
        use super::{MemberNeed, OffsetRefusal, resolve_member};
        let need = MemberNeed {
            aggregate: "t",
            member: "m",
            bits: 32,
        };
        let get = |offsets| resolve_member(&two_structs(offsets), "probe", &need, |_| true);
        assert_eq!(get([32, 32]), Ok(4));
        assert_eq!(
            get([0, 32]),
            Err(OffsetRefusal {
                unknown: false,
                reason: "probe offsets unavailable: t.m ambiguous".to_string(),
            })
        );
        let raw = resolve_btf_member(&two_structs([0, 32]), "t", "m");
        assert!(raw.ambiguous && !raw.ok);
        assert_eq!(raw.message, "struct t: 2 definitions disagree on m");
    }

    fn blob(types: &[u32], strings: &[u8]) -> Vec<u8> {
        let types: Vec<u8> = types.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut blob = vec![0x9F, 0xEB, 1, 0];
        for word in [24, 0, types.len(), types.len(), strings.len()] {
            blob.extend_from_slice(&(word as u32).to_le_bytes());
        }
        blob.extend(types);
        blob.extend_from_slice(strings);
        blob
    }

    #[test]
    fn the_split_type_data_of_a_module_is_read_on_top_of_the_kernel() {
        // Kernel: 1 = int, 2 = struct t { int m at bit 32; }. Strings: 9 bytes.
        let kernel = blob(
            &[5, 1 << 24, 4, 32, 1, 4 << 24 | 1, 8, 3, 1, 32],
            b"\0t\0m\0int\0",
        );
        // Module: 3 = struct t *, 4 = int (t), 5 = function f, 6 = struct own
        // { int m at bit 64; }. Its names start after those of the kernel.
        let (f, own) = (9, 11);
        let split = blob(
            &[
                [0, 2 << 24, 2].as_slice(),
                &[0, 13 << 24 | 1, 1, 3, 3],
                &[f, 12 << 24, 4],
                &[own, 4 << 24 | 1, 12, 3, 1, 64],
            ]
            .concat(),
            b"f\0own\0",
        );
        assert_eq!(check_btf_health(&split).code, "btf-split");
        let joined = join_split_btf(&kernel, &split).expect("one blob");
        let sig = read_btf_func_sig(&joined, "f");
        assert_eq!(
            (sig.ret.as_str(), sig.params),
            ("int", vec!["struct t *".to_string()])
        );
        assert_eq!(resolve_btf_member(&joined, "t", "m").bit_offset, 32);
        assert_eq!(resolve_btf_member(&joined, "own", "m").bit_offset, 64);
        // The kernel alone does not know the function, and its data is as before.
        assert_eq!(
            read_btf_func_sig(&kernel, "f").message,
            "function f not found"
        );
        // The loader counts the types in the same way.
        let types = aya::Btf::parse(&joined, aya::Endianness::default()).expect("parses");
        let id = types.id_by_type_name_kind("f", aya_obj::btf::BtfKind::Func);
        assert_eq!(id.expect("known"), 5);
    }

    /// The kernel's own word on the length of its kinds, put after the header.
    fn with_layout(data: &[u8], layout: &[(u8, u8)]) -> Vec<u8> {
        let size = layout.len() as u32 * 4;
        let mut out = data[..4].to_vec();
        for word in [32, size] {
            out.extend(u32::to_le_bytes(word));
        }
        out.extend(&data[12..16]);
        out.extend((u32le(data, 16) as u32 + size).to_le_bytes());
        out.extend(&data[20..24]);
        for word in [0, size] {
            out.extend(word.to_le_bytes());
        }
        for (once, each) in layout {
            out.extend([*once, *each, 0, 0]);
        }
        out.extend(&data[24..]);
        out
    }

    #[test]
    fn records_of_newer_kinds_keep_the_numbers_of_all_others() {
        let int = [1, 1 << 24, 4, 32];
        let f = |proto| [5, 12 << 24, proto];
        let before = [int.as_slice(), &[0, 13 << 24, 1], &f(2)].concat();
        let newer: [&[u32]; 3] = [
            // A location with two values, the locations of three parameters
            // and a section with two locations.
            &[0, 20 << 24 | 2, 8, 9, 7, 7],
            &[0, 21 << 24 | 3, 0, 1, 2, 3],
            &[5, 22 << 24 | 2, 0, 1, 2, 3, 4, 5, 6],
        ];
        let strings = b"\0int\0f\0g\0";
        let after = [[7, 12 << 24, 2].as_slice(), &int].concat();
        let types = [before.as_slice(), &newer.concat(), &after].concat();
        let raw = blob(&types, strings);
        assert_eq!(check_btf_health(&raw).code, "btf-newer");
        assert!(aya::Btf::parse(&raw, aya::Endianness::default()).is_err());
        let known = known_btf(raw);
        assert!(check_btf_health(&known).ok);
        let types = aya::Btf::parse(&known, aya::Endianness::default()).expect("parses");
        for (name, id) in [("f", 3), ("g", 7)] {
            assert!(read_btf_func_sig(&known, name).ok);
            let found = types.id_by_type_name_kind(name, aya_obj::btf::BtfKind::Func);
            assert_eq!(found.expect(name), id);
        }
        assert!(crate::bpf::btf::Btf::parse(&known).is_ok());
        // Nothing to do: the same bytes.
        assert_eq!(known_btf(known.clone()), known);
    }

    #[test]
    fn the_kernel_says_how_long_a_kind_is_that_nobody_knows() {
        let strings = b"\0f\0";
        // Kind 40: 8 bytes, and 4 more for each of two elements.
        let types = [
            &[0, 40 << 24 | 2, 0, 1, 2, 3, 4][..],
            &[1, 12 << 24, 3],
            &[0, 13 << 24, 0],
        ];
        let raw = blob(&types.concat(), strings);
        let health = check_btf_health(&known_btf(raw.clone()));
        assert_eq!(health.code, "btf-newer");
        assert!(health.message.ends_with(": 40"), "{}", health.message);
        let mut layout = [(0, 0); 41];
        layout[40] = (8, 4);
        let known = known_btf(with_layout(&raw, &layout));
        assert!(check_btf_health(&known).ok);
        assert!(read_btf_func_sig(&known, "f").ok);
        // Longer than the data, and a list that ends before this kind.
        layout[40] = (8, 200);
        for layout in [&layout[..], &layout[..40]] {
            let raw = with_layout(&raw, layout);
            assert_eq!(known_btf(raw.clone()), raw);
            assert_eq!(check_btf_health(&raw).code, "btf-newer");
        }
    }

    #[test]
    fn more_elements_than_the_loader_can_count_are_no_misreading() {
        let many = vec![0; (1 << 16) * 3];
        let types = [
            &[0, 15 << 24 | 1 << 16, 0][..],
            &many,
            &[1, 12 << 24, 3],
            &[0, 13 << 24, 0],
        ];
        let raw = blob(&types.concat(), b"\0f\0");
        let known = known_btf(raw);
        let types = aya::Btf::parse(&known, aya::Endianness::default()).expect("parses");
        let id = types.id_by_type_name_kind("f", aya_obj::btf::BtfKind::Func);
        assert_eq!(id.expect("known"), 2);
        assert!(read_btf_func_sig(&known, "f").ok);
    }

    #[test]
    fn a_broken_split_type_data_is_refused() {
        let kernel = blob(&[1, 1 << 24, 4, 32], b"\0int\0");
        let split = blob(&[5, 12 << 24, 1], b"f\0");
        assert!(join_split_btf(&kernel, &split).is_ok());
        for (kernel, split, want) in [
            (&kernel[..], &split[..10], "BTF too small"),
            (
                &kernel,
                &split[..split.len() - 1],
                "BTF sections out of range",
            ),
            (&split, &split, "split BTF needs base"),
            (
                &kernel,
                &blob(&[5, 31 << 24, 1], b"f\0"),
                "the kernel's type data has records of an unknown kind: 31",
            ),
        ] {
            let got = join_split_btf(kernel, split).expect_err(want);
            assert!(got.starts_with(want), "{got}");
        }
    }
}
