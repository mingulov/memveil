// SPDX-License-Identifier: GPL-3.0-or-later
//! What the running kernel's type data says about functions and layouts.
//!
//! The table of hooks gives signatures and layouts as text; here they are
//! compared with the kernel's own BTF.

use crate::platform::artifact_files::join_root;
use crate::platform::btf::{
    BtfFuncSig, BtfResolved, KERNEL_BTF, MAX_KERNEL_BTF_BYTES, check_btf_health,
    classify_btf_message, join_split_btf, known_btf, resolve_btf_enumerator, resolve_btf_member,
    resolve_btf_type,
};
use crate::platform::hooks::{Item, Layout};
use crate::platform::reader::{
    E_ABSENT, E_TOO_BIG, EVIDENCE_ABSENT, EVIDENCE_DENIED, EVIDENCE_OK, EvidenceReader,
    bytes_to_text, file_state, preflight_device_segment, read_evidence, read_host_file,
};

/// Symbol-table read cap: 64 MiB.
pub const MAX_KALLSYMS_BYTES: usize = 67_108_864;

/// Strip the function name from a frozen signature.
///
/// Frozen form is "<ret> <name>(<params>)"; the normalized
/// form "<ret> (<params>)" compares directly with the BTF
/// canonical spelling. Anything else (no paren, name not
/// immediately before it, empty return type, trailing
/// bytes) yields no value: the frozen text is malformed.
fn normalize_frozen_signature(frozen: &str, function: &str) -> Option<String> {
    let fb = frozen.as_bytes();
    let nb = function.as_bytes();
    if fb.is_empty() || nb.is_empty() {
        return None;
    }
    let mut open: Option<usize> = None;
    for (i, &b) in fb.iter().enumerate() {
        if b == 0x28 {
            open = Some(i);
            break;
        }
    }
    let open = open?;
    if fb[fb.len() - 1] != 0x29 {
        return None;
    }
    let need = nb.len() + 1;
    if open < need + 1 {
        return None;
    }
    // Pointer returns spell `*fn(` (no space, the pinned
    // pointer convention); plain returns spell ` fn(`.
    if fb[open - need] != 0x20 && fb[open - need] != 0x2A {
        return None;
    }
    if fb[open - nb.len()..open] != nb[..] {
        return None;
    }
    let cut = if fb[open - need] == 0x2A {
        open - need + 1
    } else {
        open - need
    };
    let ret = core::str::from_utf8(&fb[0..cut]).ok()?;
    let tail = core::str::from_utf8(&fb[open + 1..]).ok()?;
    Some(format!("{ret} ({tail}"))
}

/// One frozen signature split into return and type spellings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrozenSig {
    /// True when the signature normalized.
    pub has: bool,
    /// Return type spelling.
    pub ret: String,
    /// Parameter type spellings.
    pub params: Vec<String>,
}

/// True for C type keywords that name no parameter.
fn is_type_keyword(word: &str) -> bool {
    matches!(
        word,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "_Bool"
            | "const"
            | "volatile"
    )
}

/// True for well-formed C identifiers.
fn is_identifier(word: &str) -> bool {
    let b = word.as_bytes();
    if b.is_empty() {
        return false;
    }
    let head = b[0] == 0x5F || (0x41..=0x5A).contains(&b[0]) || (0x61..=0x7A).contains(&b[0]);
    if !head {
        return false;
    }
    for &c in &b[1..] {
        let tail = c == 0x5F
            || (0x30..=0x39).contains(&c)
            || (0x41..=0x5A).contains(&c)
            || (0x61..=0x7A).contains(&c);
        if !tail {
            return false;
        }
    }
    true
}

/// Drop the parameter name, keeping the type spelling.
///
/// Pointer spellings cut after the last star. Plain
/// spellings drop a well-formed trailing name only when
/// the leading words form a complete type: a single
/// word, a keyword run, or tag plus name. Unnamed
/// multi-word types keep every word, and malformed
/// trailing words stay whole and mismatch loudly.
/// Function-pointer spellings (`fn(...) * name`, with the
/// transcript space) cut after the star: the name never
/// compares, only the pointer-ness.
fn strip_param_name(p: &str) -> String {
    let b = p.as_bytes();
    let mut star: Option<usize> = None;
    for (i, &c) in b.iter().enumerate() {
        if c == 0x2A {
            star = Some(i);
        }
    }
    if let Some(star) = star {
        let mut clean = star + 1 < b.len();
        for &c in &b[star + 1..] {
            if c == 0x20 {
                clean = false;
                break;
            }
        }
        if clean && let Ok(s) = core::str::from_utf8(&b[0..star + 1]) {
            return s.to_string();
        }
        let mut pre_end = star;
        while pre_end > 0 && b[pre_end - 1] == 0x20 {
            pre_end -= 1;
        }
        if pre_end > 0
            && b[pre_end - 1] == 0x29
            && let Ok(pre) = core::str::from_utf8(&b[0..pre_end])
        {
            return format!("{pre} *");
        }
        return p.to_string();
    }
    let words: Vec<&str> = p.split(' ').collect();
    if words.len() < 2 {
        return p.to_string();
    }
    let last = words[words.len() - 1];
    if is_type_keyword(last) {
        return p.to_string();
    }
    if !is_identifier(last) {
        return p.to_string();
    }
    let first = words[0];
    if first == "struct" || first == "union" || first == "enum" {
        if words.len() != 3 {
            return p.to_string();
        }
    } else if words.len() > 2 {
        for w in &words[..words.len() - 1] {
            if !is_type_keyword(w) {
                return p.to_string();
            }
        }
    }
    let mut sp: Option<usize> = None;
    for (i, &c) in b.iter().enumerate() {
        if c == 0x20 {
            sp = Some(i);
        }
    }
    if let Some(sp) = sp
        && let Ok(s) = core::str::from_utf8(&b[0..sp])
    {
        return s.to_string();
    }
    p.to_string()
}

/// Split a frozen signature into return and type spellings.
///
/// Built on the frozen normalizer; parameter names
/// are stripped, leaving typedef-level type spellings
/// that compare directly with the live BTF reading.
pub fn frozen_sig_types(sig: &str, function: &str) -> FrozenSig {
    let mut out = FrozenSig::default();
    let Some(norm) = normalize_frozen_signature(sig, function) else {
        return out;
    };
    let parts: Vec<&str> = norm.split(" (").collect();
    if parts.len() != 2 {
        return out;
    }
    let inner = parts[1];
    if !inner.ends_with(')') {
        return out;
    }
    let ib = inner.as_bytes();
    let Ok(body) = core::str::from_utf8(&ib[0..ib.len() - 1]) else {
        return out;
    };
    out.ret = parts[0].to_string();
    if body == "void" {
        out.has = true;
        return out;
    }
    for item in body.split(", ") {
        out.params.push(strip_param_name(item));
    }
    out.has = true;
    out
}

/// True when live BTF spelling equals the frozen signature text.
pub fn frozen_sig_matches(sig: &BtfFuncSig, frozen: &str, function: &str) -> bool {
    let fs = frozen_sig_types(frozen, function);
    if !fs.has {
        return false;
    }
    sig_types_equal(sig, &fs)
}

/// True when a live signature equals one frozen spelling.
pub(crate) fn sig_types_equal(sig: &BtfFuncSig, fs: &FrozenSig) -> bool {
    if sig.ret != fs.ret {
        return false;
    }
    if sig.params.len() != fs.params.len() {
        return false;
    }
    for (i, p) in sig.params.iter().enumerate() {
        if *p != fs.params[i] {
            return false;
        }
    }
    true
}

/// First address-typedef width refusal, else "".
///
/// Every phys_addr_t, size_t, and dma_addr_t parameter
/// must resolve to 64 bits on the supported shape.
pub(crate) fn sig_width_refusal(hook: &str, sig: &BtfFuncSig) -> String {
    for (i, p) in sig.params.iter().enumerate() {
        if (p == "phys_addr_t" || p == "size_t" || p == "dma_addr_t") && sig.widths[i] != 64 {
            let w = sig.widths[i];
            return format!(
                "{hook}: this kernel's function takes other arguments ({p} has {w} bits, \
                 not 64), {CANNOT_RUN}"
            );
        }
    }
    String::new()
}

/// The end of every refusal of a function's shape.
pub(crate) const CANNOT_RUN: &str = "so this source cannot run here";

/// One live-interface verdict: ok, refused, or unknown.
///
/// `unknown` true means the evidence was unreadable, so
/// the interfaces are neither verified nor refused; every
/// other refusal carries `unknown` false. `reason` is
/// "" exactly when `ok`. `code` names the machine
/// reason class, "" when ok or unclassified. `evidence`
/// carries one line per checked layout item.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveVerdict {
    /// True when every interface verified.
    pub ok: bool,
    /// Refusal detail; empty on success.
    pub reason: String,
    /// True when evidence was unreadable.
    pub unknown: bool,
    /// Machine reason class; empty when ok or unclassified.
    pub code: String,
    /// One line per checked layout item.
    pub evidence: Vec<String>,
}

/// One refusal verdict: not ok, known, with the reason.
pub(crate) fn live_refuse(reason: String) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: false,
        code: String::new(),
        evidence: Vec::new(),
    }
}

/// One unknown verdict: unreadable evidence, with the reason.
pub(crate) fn live_unknown(reason: String) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: true,
        code: String::new(),
        evidence: Vec::new(),
    }
}

/// One coded refusal verdict: not ok, known, with the code.
pub(crate) fn live_refuse_code(reason: String, code: &str) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: false,
        code: code.to_string(),
        evidence: Vec::new(),
    }
}

/// One coded unknown verdict: unreadable evidence, with the code.
pub(crate) fn live_unknown_code(reason: String, code: &str) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: true,
        code: code.to_string(),
        evidence: Vec::new(),
    }
}

/// Read host BTF with absent/denied tri-state.
///
/// Ok verdict carries the bytes in `btf`; anything else
/// carries the failure verdict. Absence refuses (a BTF-less
/// kernel cannot serve tracing), denial reports unknown,
/// and bytes failing the health check report unknown
/// with the health code.
pub(crate) fn read_live_btf(reader: &EvidenceReader, btf: &mut Vec<u8>) -> LiveVerdict {
    let st = file_state(reader, "/sys/kernel/btf/vmlinux");
    if st == EVIDENCE_ABSENT {
        return live_refuse_code(
            "no BTF visible: the kernel was built without it, or this /sys is not the one of the host".to_string(),
            "btf-absent-unknown",
        );
    }
    if st == EVIDENCE_DENIED {
        return live_unknown_code("BTF denied (privilege)".to_string(), "btf-denied");
    }
    match read_host_file(
        &join_root(&reader.root, KERNEL_BTF),
        "btf",
        MAX_KERNEL_BTF_BYTES,
    ) {
        Ok(bytes) => *btf = known_btf(bytes),
        Err(e) => {
            if e.code == E_TOO_BIG {
                return live_unknown_code(
                    format!("BTF too large (over {} bytes)", MAX_KERNEL_BTF_BYTES),
                    "btf-too-large",
                );
            }
            return live_unknown_code(format!("BTF unreadable: {e}"), "btf-unreadable");
        }
    }
    let health = check_btf_health(btf);
    if !health.ok {
        return live_unknown_code(health.message.clone(), &health.code);
    }
    LiveVerdict {
        ok: true,
        ..LiveVerdict::default()
    }
}

/// The type data of a loaded module, joined with the kernel's own `btf`.
pub(crate) fn read_module_btf(
    reader: &EvidenceReader,
    btf: &[u8],
    module: &str,
) -> Result<Vec<u8>, LiveVerdict> {
    let path = module_btf_path(module).ok_or_else(|| {
        live_unknown("a loaded module has a name that is no file name".to_string())
    })?;
    let split = read_evidence(reader, &path, MAX_KERNEL_BTF_BYTES).map_err(|e| match e.code {
        E_ABSENT => live_refuse(format!("the module {module} has no type data ({path})")),
        _ => live_unknown(format!(
            "the type data of the module {module} is unreadable: {e}"
        )),
    })?;
    join_split_btf(btf, &split)
        .map_err(|why| live_unknown(format!("the type data of the module {module}: {why}")))
}

/// Where the kernel shows the type data of a loaded module.
pub(crate) fn module_btf_path(module: &str) -> Option<String> {
    preflight_device_segment(module).then(|| format!("/sys/kernel/btf/{module}"))
}

/// True when sym is a dotted compiler clone of function.
///
/// Only .isra, .constprop, and .cold clones count; any
/// other dotted name is a different symbol.
fn kallsyms_clone(sym: &str, function: &str) -> bool {
    let prefix = format!("{function}.");
    if !sym.starts_with(&prefix) {
        return false;
    }
    let rest = &sym[prefix.len()..];
    if rest == "isra" || rest.starts_with("isra.") {
        return true;
    }
    if rest == "constprop" || rest.starts_with("constprop.") {
        return true;
    }
    if rest == "cold" || rest.starts_with("cold.") {
        return true;
    }
    false
}

/// The kallsyms name: cut a tab-suffixed module owner.
///
/// Core symbols stand alone; module symbols append a
/// tab and [owner] that never compares with the hook.
fn kallsyms_symbol(field: &str) -> String {
    match field.find('\t') {
        Some(i) => field[..i].to_string(),
        None => field.to_string(),
    }
}

/// Split a BTF-missing FUNC by /proc/kallsyms evidence.
///
/// A symbol a readable listing exports but BTF lacks is
/// not in BTF (naming the match); a symbol a readable
/// listing lacks is absent from this kernel. Absent,
/// denied, or unreadable kallsyms cannot arbitrate, so
/// it keeps the BTF verdict with a missing code. For a
/// virtio function the listing also shows whether virtio
/// is there at all, built in or as a loaded module.
pub(crate) fn live_kallsyms_split(
    reader: &EvidenceReader,
    hook: &str,
    function: &str,
) -> LiveVerdict {
    let is_virtio = |name: &str| name.starts_with("virtqueue_") || name.starts_with("vring_");
    let base = format!("{hook}: function {function} not found");
    if file_state(reader, "/proc/kallsyms") != EVIDENCE_OK {
        return live_refuse_code(base, "btf-hook-missing");
    }
    let text = match read_evidence(reader, "/proc/kallsyms", MAX_KALLSYMS_BYTES) {
        Ok(raw) => bytes_to_text(&raw),
        Err(_) => return live_refuse_code(base, "btf-hook-missing"),
    };
    let present = |symbol: &str, field: &str| {
        // A module's symbols end with its name in brackets.
        let reason = match field.split_once("\t[") {
            Some((_, module)) if is_virtio(function) => format!(
                "{hook}: function {function} of the module {} cannot be traced here",
                module.trim_end_matches(']')
            ),
            _ => format!("{hook}: function {function} present but not in BTF ({symbol})"),
        };
        live_refuse_code(reason, "btf-hook-not-in-btf")
    };
    let mut clone: Option<(String, &str)> = None;
    let mut virtio_there = false;
    for line in text.split('\n') {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 3 {
            continue;
        }
        let sym = kallsyms_symbol(fields[2]);
        virtio_there |= is_virtio(&sym);
        if sym == function {
            return present(&sym, fields[2]);
        }
        if clone.is_none() && kallsyms_clone(&sym, function) {
            clone = Some((sym, fields[2]));
        }
    }
    if let Some((sym, field)) = clone {
        return present(&sym, field);
    }
    let reason = if is_virtio(function) && !virtio_there {
        format!(
            "{hook}: virtio is not in the kernel image, and its module virtio_ring was not \
             loaded at the start (no {function})"
        )
    } else {
        format!("{hook}: function {function} absent from this kernel")
    };
    live_refuse_code(reason, "btf-hook-absent")
}

/// One item's display name: S.F, or S for a type target.
fn layout_display(item: &Layout) -> String {
    match item.item {
        Item::Type => item.owner.to_string(),
        Item::Field(name) | Item::Enumerator(name) => format!("{}.{name}", item.owner),
    }
}

/// One reader-failure verdict: unknown, coded when structural.
fn core_reader_unknown(disp: String, message: &str) -> LiveVerdict {
    let scode = classify_btf_message(message);
    let why = format!("{disp}: {message}");
    if !scode.is_empty() {
        return live_unknown_code(why, &scode);
    }
    live_unknown(why)
}

/// Map one layout resolution to its verdict.
///
/// Refusals and unknowns return directly; an ok verdict
/// means the item passed (its evidence line is already
/// appended) and the caller continues. Offsets print as
/// evidence only, never compare. A skipped size (a
/// struct or union type item, relocated by CO-RE)
/// prints the live size as evidence, never compares.
#[allow(clippy::too_many_arguments)]
fn core_apply_resolved(
    disp: String,
    r: &BtfResolved,
    want_kind: &str,
    want_size: i64,
    optional: bool,
    evidence: &mut Vec<String>,
    show_offset: bool,
    skip_size: bool,
) -> LiveVerdict {
    if r.ambiguous {
        return live_refuse_code(r.message.clone(), "layout-ambiguous");
    }
    if !r.ok {
        return core_reader_unknown(disp, &r.message);
    }
    if !r.found {
        if optional {
            evidence.push(format!("{disp}: absent (optional)"));
            return LiveVerdict {
                ok: true,
                ..LiveVerdict::default()
            };
        }
        return live_refuse_code(
            format!("layout: {disp} absent from kernel BTF"),
            "layout-missing",
        );
    }
    if r.bitfield {
        return live_refuse_code(
            format!("layout: {disp} is a bitfield (unsupported)"),
            "layout-bitfield",
        );
    }
    if r.kind != want_kind {
        return live_refuse_code(
            format!(
                "layout: {disp} kind {} differs from object kind {want_kind}",
                r.kind
            ),
            "layout-kind",
        );
    }
    if r.bit_size != want_size && !skip_size {
        return live_refuse_code(
            format!(
                "layout: {disp} size {} bits differs from object size {want_size} bits",
                r.bit_size
            ),
            "layout-size",
        );
    }
    if show_offset {
        evidence.push(format!(
            "{disp}: offset {} bits, size {} bits",
            r.bit_offset, r.bit_size
        ));
    } else {
        evidence.push(format!("{disp}: size {} bits", r.bit_size));
    }
    LiveVerdict {
        ok: true,
        ..LiveVerdict::default()
    }
}

/// Check the layouts of one source against raw BTF.
///
/// Every item resolves through the
/// raw BTF reader: missing, bitfield, kind, size, and
/// ambiguity outcomes refuse with their layout code, a
/// broken blob is unknown with its health code, and an
/// absent optional item appends a note. A struct or
/// union type item skips the size compare (CO-RE
/// relocates it); its live size prints as evidence.
/// Success appends one evidence line per item; offsets
/// never compare.
pub fn verify_core_layouts(
    btf: &[u8],
    layouts: &[Layout],
    evidence: &mut Vec<String>,
) -> LiveVerdict {
    for item in layouts {
        let disp = layout_display(item);
        if item.item == Item::Type {
            let mut agreed_kind = String::new();
            let mut agreed_size: i64 = 0;
            let mut nfound = 0;
            let mut disagree = false;
            for wi in 0..4 {
                let want = match wi {
                    1 => "union",
                    2 => "enum",
                    3 => "typedef",
                    _ => "struct",
                };
                let r = resolve_btf_type(btf, item.owner, want);
                if r.ambiguous {
                    return live_refuse_code(r.message.clone(), "layout-ambiguous");
                }
                if !r.ok {
                    return core_reader_unknown(disp, &r.message);
                }
                if r.found {
                    nfound += 1;
                    if nfound == 1 {
                        agreed_kind = r.kind.clone();
                        agreed_size = r.bit_size;
                    } else if r.kind != agreed_kind || r.bit_size != agreed_size {
                        disagree = true;
                    }
                }
            }
            if disagree {
                return live_refuse_code(
                    format!("type {}: {nfound} definitions disagree", item.owner),
                    "layout-ambiguous",
                );
            }
            // The agreed resolution: found iff any kind hit.
            // kind/size hold the agreed values (zeros/"" when
            // nothing resolved, which the missing path reports).
            let agreed = BtfResolved {
                ok: true,
                struct_found: nfound >= 1,
                found: nfound >= 1,
                ambiguous: false,
                bitfield: false,
                bit_offset: 0,
                bit_size: agreed_size,
                kind: agreed_kind,
                message: String::new(),
            };
            let skip = item.kind == "struct" || item.kind == "union";
            let v = core_apply_resolved(
                disp,
                &agreed,
                item.kind,
                item.bits,
                item.optional,
                evidence,
                false,
                skip,
            );
            if !v.ok {
                return v;
            }
        } else {
            let (r, show_offset) = match item.item {
                Item::Enumerator(name) => (resolve_btf_enumerator(btf, item.owner, name), false),
                Item::Field(name) => (resolve_btf_member(btf, item.owner, name), true),
                Item::Type => unreachable!("handled above"),
            };
            let v = core_apply_resolved(
                disp,
                &r,
                item.kind,
                item.bits,
                item.optional,
                evidence,
                show_offset,
                false,
            );
            if !v.ok {
                return v;
            }
        }
    }
    LiveVerdict {
        ok: true,
        ..LiveVerdict::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::hooks::DMA;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::{capabilities_fixture, repo_root};

    /// Kernel type data of the test tree, and made-up types.
    fn kernel_btf() -> Vec<u8> {
        std::fs::read(format!(
            "{}/sys/kernel/btf/vmlinux",
            capabilities_fixture("kernel-38")
        ))
        .expect("btf reads")
    }

    fn members_btf() -> Vec<u8> {
        std::fs::read(repo_root().join("tests/fixtures/btf/members.bin")).expect("btf reads")
    }

    const fn row(owner: &'static str, item: Item, kind: &'static str, bits: i64) -> Layout {
        Layout {
            owner,
            item,
            kind,
            bits,
            optional: false,
        }
    }

    /// The code and text of a refusal, or the lines of a pass.
    fn check(btf: &[u8], item: Layout) -> Result<Vec<String>, (String, String)> {
        let mut lines = Vec::new();
        let v = verify_core_layouts(btf, &[item], &mut lines);
        if v.ok {
            assert_eq!(v.reason, "");
            return Ok(lines);
        }
        assert!(!v.unknown);
        Err((v.code, v.reason))
    }

    #[test]
    fn layouts_of_a_kernel_pass_or_refuse_with_both_sides() {
        use Item::Field;
        let raw = kernel_btf();
        let mut lines = Vec::new();
        let rows = [
            row("io_tlb_pool", Field("start"), "int", 64),
            row("io_tlb_pool", Field("slots"), "ptr", 64),
            row("device_dma_parameters", Field("min_align_mask"), "int", 32),
        ];
        assert!(verify_core_layouts(&raw, &rows, &mut lines).ok);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "io_tlb_pool.start: offset 0 bits, size 64 bits");
        let missing = Layout {
            optional: true,
            ..row("io_tlb_pool", Field("cc_shared"), "int", 8)
        };
        assert_eq!(
            check(&raw, missing),
            Ok(vec!["io_tlb_pool.cc_shared: absent (optional)".to_string()])
        );
        for (item, code, reason) in [
            (
                row("io_tlb_pool", Field("cc_shared"), "int", 8),
                "layout-missing",
                "layout: io_tlb_pool.cc_shared absent from kernel BTF",
            ),
            (
                row("io_tlb_pool", Field("start"), "int", 32),
                "layout-size",
                "layout: io_tlb_pool.start size 64 bits differs from object size 32 bits",
            ),
            (
                row("io_tlb_pool", Field("start"), "ptr", 64),
                "layout-kind",
                "layout: io_tlb_pool.start kind int differs from object kind ptr",
            ),
        ] {
            assert_eq!(check(&raw, item), Err((code.into(), reason.into())));
        }
    }

    #[test]
    fn types_and_enumerators_resolve() {
        use Item::{Enumerator, Type};
        let raw = members_btf();
        // The size of a struct or union never compares: CO-RE relocates it.
        for (item, line) in [
            (
                row("mvt_dev", Type, "struct", 6144),
                "mvt_dev: size 6144 bits",
            ),
            (
                row("mvt_dev", Type, "struct", 128),
                "mvt_dev: size 6144 bits",
            ),
            (
                row("mvt_dev", Type, "struct", 8192),
                "mvt_dev: size 6144 bits",
            ),
            (
                row("mvt_choice", Type, "union", 32),
                "mvt_choice: size 64 bits",
            ),
            (
                row("mvt_phys_t", Type, "int", 64),
                "mvt_phys_t: size 64 bits",
            ),
            (
                row("mvt_e64", Enumerator("MVT_BIG"), "enum", 64),
                "mvt_e64.MVT_BIG: size 64 bits",
            ),
        ] {
            assert_eq!(check(&raw, item), Ok(vec![line.to_string()]));
        }
        for (item, code, reason) in [
            (
                row("mvt_none", Type, "struct", 8),
                "layout-missing",
                "layout: mvt_none absent from kernel BTF",
            ),
            (
                row("mvt_dev", Type, "union", 6144),
                "layout-kind",
                "layout: mvt_dev kind struct differs from object kind union",
            ),
            (
                row("mvt_phys_t", Type, "int", 32),
                "layout-size",
                "layout: mvt_phys_t size 64 bits differs from object size 32 bits",
            ),
            (
                row("mvt_tag", Item::Field("q"), "int", 32),
                "layout-size",
                "layout: mvt_tag.q size 64 bits differs from object size 32 bits",
            ),
        ] {
            assert_eq!(check(&raw, item), Err((code.into(), reason.into())));
        }
    }

    #[test]
    fn a_bitfield_and_two_definitions_refuse() {
        let raw = members_btf();
        for (item, code, reason) in [
            (
                row("mvt_dev", Item::Field("offline_disabled"), "int", 1),
                "layout-bitfield",
                "layout: mvt_dev.offline_disabled is a bitfield (unsupported)",
            ),
            (
                row("mvt_dup", Item::Field("flags"), "int", 32),
                "layout-ambiguous",
                "struct mvt_dup: 2 definitions disagree on flags",
            ),
        ] {
            assert_eq!(check(&raw, item), Err((code.into(), reason.into())));
        }
    }

    #[test]
    fn broken_type_data_is_unknown() {
        let mut lines = Vec::new();
        let rows = [row("s", Item::Field("f"), "int", 8)];
        let v = verify_core_layouts(&[0u8, 1u8], &rows, &mut lines);
        assert!(!v.ok);
        assert!(v.unknown);
        assert_eq!(v.code, "btf-truncated");
    }

    #[test]
    fn frozen_sig_unnamed_params() {
        // Unnamed multi-word types keep every word; only a
        // well-formed trailing name strips, and malformed
        // trailing words stay whole and mismatch loudly.
        let u = frozen_sig_types("void f(unsigned long, size_t)", "f");
        assert!(u.has);
        assert_eq!(u.params.len(), 2);
        assert_eq!(u.params[0], "unsigned long");
        assert_eq!(u.params[1], "size_t");
        let n = frozen_sig_types("void f(unsigned long x, size_t y)", "f");
        assert!(n.has);
        assert_eq!(n.params[0], "unsigned long");
        assert_eq!(n.params[1], "size_t");
        let e = frozen_sig_types("void f(enum dma_data_direction)", "f");
        assert!(e.has);
        assert_eq!(e.params[0], "enum dma_data_direction");
        let m = frozen_sig_types("void f(unsigned long attrs!)", "f");
        assert!(m.has);
        assert_eq!(m.params[0], "unsigned long attrs!");
    }

    #[test]
    fn signatures_of_the_table_split_into_types() {
        // The create row splits into the exact canonical
        // types: pointer return, bool legs, two elided
        // callback pointers, and the trailing name.
        let of = |name: &str| {
            let target = DMA
                .all_hooks()
                .flat_map(|hook| hook.targets)
                .find(|target| target.name == name)
                .expect("in the table");
            frozen_sig_types(target.signatures[0], name)
        };
        let sig = of("vring_create_virtqueue");
        assert!(sig.has);
        assert_eq!(sig.ret, "struct virtqueue *");
        assert_eq!(
            sig.params,
            vec![
                "unsigned int".to_string(),
                "unsigned int".to_string(),
                "unsigned int".to_string(),
                "struct virtio_device *".to_string(),
                "bool".to_string(),
                "bool".to_string(),
                "bool".to_string(),
                "fn(...) *".to_string(),
                "fn(...) *".to_string(),
                "char *".to_string(),
            ]
        );
        // The double pointer spells spaced stars, exactly
        // as the canonical renderer spells two levels.
        let sig = of("virtqueue_add_sgs");
        assert!(sig.has);
        assert_eq!(sig.params[1], "struct scatterlist * *");
        // The alloc handle keeps the BTF `dma_addr_t`
        // typedef verbatim: the canonical renderer
        // preserves typedef spellings (Step-4 live
        // falsified the resolving assumption on 7.2.13).
        let sig = of("dma_alloc_attrs");
        assert!(sig.has);
        assert_eq!(sig.ret, "void *");
        assert_eq!(sig.params[2], "dma_addr_t *");
        // Directions spell the enum; attrs spells the
        // normalized unsigned long.
        let sig = of("dma_map_page_attrs");
        assert!(sig.has);
        assert_eq!(sig.ret, "dma_addr_t");
        assert_eq!(sig.params[4], "enum dma_data_direction");
        assert_eq!(sig.params[5], "unsigned long");
    }

    #[test]
    fn strip_param_name_fnptr() {
        // Function-pointer names cut after the star; plain
        // pointers keep their cut; malformed spellings
        // stay whole and mismatch loudly.
        assert_eq!(strip_param_name("fn(...) * notify"), "fn(...) *");
        assert_eq!(strip_param_name("fn(...) *notify"), "fn(...) *");
        assert_eq!(strip_param_name("struct device *dev"), "struct device *");
        assert_eq!(
            strip_param_name("struct device * dev"),
            "struct device * dev"
        );
    }

    #[test]
    fn a_missing_virtio_function_says_where_virtio_is() {
        let tmp =
            crate::platform::test_support::TestDir::create("memveil-virtio").expect("scratch");
        std::fs::write(
            tmp.path().join("meta.txt"),
            "arch=x86_64\nrelease=7.0.0\neuid=0\n",
        )
        .expect("meta");
        std::fs::create_dir_all(tmp.path().join("proc")).expect("proc");
        let split = |symbols: Option<&str>, function: &str| {
            let path = tmp.path().join("proc/kallsyms");
            match symbols {
                Some(text) => std::fs::write(path, text).expect("kallsyms"),
                None => std::fs::remove_file(path).expect("removed"),
            }
            let reader = open_evidence_reader(tmp.as_str()).expect("tree opens");
            live_kallsyms_split(&reader, "fentry:x", function)
        };
        let module = "0 t virtqueue_add_sgs\t[virtio_ring]\n";
        for (symbols, function, code, reason) in [
            (
                module,
                "virtqueue_add_sgs",
                "btf-hook-not-in-btf",
                "function virtqueue_add_sgs of the module virtio_ring cannot be traced here",
            ),
            (
                "0 T other\n",
                "virtqueue_add_sgs",
                "btf-hook-absent",
                "virtio is not in the kernel image, and its module virtio_ring was not loaded \
                 at the start (no virtqueue_add_sgs)",
            ),
            // The module is loaded and only this function is missing.
            (
                module,
                "virtqueue_kick",
                "btf-hook-absent",
                "function virtqueue_kick absent from this kernel",
            ),
        ] {
            let got = split(Some(symbols), function);
            assert_eq!(got.code, code);
            assert_eq!(got.reason, format!("fentry:x: {reason}"));
        }
        // In the image and only missing from BTF: virtio is not a module.
        let got = split(Some("0 T vring_del_virtqueue\n"), "vring_del_virtqueue");
        assert_eq!(
            got.reason,
            "fentry:x: function vring_del_virtqueue present but not in BTF (vring_del_virtqueue)"
        );
        // Virtio is built in and only this function is missing.
        let got = split(Some("0 T virtqueue_add_sgs\n"), "vring_create_virtqueue");
        assert_eq!(
            got.reason,
            "fentry:x: function vring_create_virtqueue absent from this kernel"
        );
        // Without the symbol table nothing shows where virtio is.
        let got = split(None, "vring_create_virtqueue");
        assert_eq!(
            (got.code.as_str(), got.reason.as_str()),
            (
                "btf-hook-missing",
                "fentry:x: function vring_create_virtqueue not found"
            )
        );
    }
}
