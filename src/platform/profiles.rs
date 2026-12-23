// SPDX-License-Identifier: GPL-3.0-or-later
//! Semantic profiles: exact-identity collection manifests.
//!
//! `parse_profile_bytes` validates one profile JSON document against
//! the profile-v0.1.3 rules. Parsing is
//! strict: unknown keys, duplicates, overlong text, bad enums, and
//! capability hook names that resolve to nothing are all rejected.
//!
//! `load_profiles` reads `<dir>/manifest.txt` (one filename per
//! line, strict grammar, no path separators) and parses each profile
//! in order. Only manifest-listed profiles are admitted.
//!
//! `select_profile` matches kernel identity against profiles in
//! manifest order: `arch` must equal; the release is never a gate.
//! `matched` is true only for validated profiles; a covering
//! reference-unvalidated profile yields `matched` false with a reason
//! that says so.

use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_CENSUS, CAP_CONVERSION_OBSERVE, CAP_COPY_ACTUAL, CAP_DMA_PATHS,
    CAP_EXPOSURE_CONTEXT, CAP_MAPPING_INVENTORY, CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES,
    CAP_SHARED_BUFFERS,
};
use crate::model::scan::{
    Scanner, array_is_empty, array_next, expect_colon, object_is_empty, object_next,
    parse_nullable_string,
};
use crate::model::validate::{ValidationError, check_bounded_text};
use crate::platform::artifact_files::join_root;
use crate::platform::btf::{
    BtfFuncSig, BtfResolved, check_btf_health, classify_btf_message, read_btf_func_proto,
    read_btf_func_sig, resolve_btf_enumerator, resolve_btf_member, resolve_btf_type,
};
use crate::platform::built_in_profiles;
use crate::platform::evidence::KernelInfo;
use crate::platform::hash::sha256_hex;
use crate::platform::kernelgate::{
    MAX_FILTER_FUNCS_BYTES, filter_line_counts, read_ftrace_enabled, read_ftrace_text,
};
use crate::platform::narrow::{MAX_NARROW_BTF_BYTES, MAX_NARROW_FORMAT_BYTES, probe_trace_offsets};
use crate::platform::reader::{
    E_TOO_BIG, EVIDENCE_ABSENT, EVIDENCE_DENIED, EVIDENCE_OK, EvidenceError, EvidenceReader,
    bytes_to_text, file_state, open_evidence_reader, read_evidence, read_host_file,
};
use crate::platform::tracefs::{probe_tracefs, tracefs_translate};

/// The one accepted profile schema version.
pub const PROFILE_SCHEMA_VERSION: &str = "0.1.3";
/// Most hooks one profile may declare.
pub const MAX_PROFILE_HOOKS: usize = 32;
/// Most capabilities one profile may declare.
pub const MAX_PROFILE_CAPS: usize = 16;
/// Most notes one profile may carry.
pub const MAX_PROFILE_NOTES: usize = 32;
/// Most hooks one capability may name.
pub const MAX_CAP_HOOKS: usize = 32;
/// Most alternate signatures one hook may carry.
pub const MAX_HOOK_ALT: usize = 4;
/// Most layouts one profile may record.
pub const MAX_PROFILE_LAYOUTS: usize = 64;
/// Cap for /proc/kallsyms reads during hook arbitration.
pub const MAX_KALLSYMS_BYTES: usize = 67_108_864;

/// Explicit ordinary profile that requests events without the snapshot iterator.
/// It is not part of the automatic profile manifest.
pub(crate) const BUFFERS_EVENTS_ONLY_PROFILE: &str = "linux-7.0.14-x86-buffers-events-only";

const MANIFEST_CAP: usize = 65536;
const PROFILE_CAP: usize = 1_048_576;
/// Profile origin: inside the program.
pub const ORIGIN_BUILT_IN: &str = "built-in";
/// Profile origin: listed by the manifest of a profiles directory.
pub const ORIGIN_DIRECTORY: &str = "directory";
/// Profile origin: a file named by `--profile`.
pub const ORIGIN_FILE: &str = "file";

/// Read a profile document or manifest: one of the built-in set, else a file.
pub fn read_profile_file(path: &str, what: &str, cap: usize) -> Result<Vec<u8>, EvidenceError> {
    match built_in_profiles::read(path) {
        Some(data) => Ok(data.to_vec()),
        None => read_host_file(path, what, cap),
    }
}

/// Why a document of another format is refused, and what to do.
fn other_format(found: &str) -> String {
    // The value comes from the file: only a short version number is repeated.
    let plain =
        (1..=16).contains(&found.len()) && found.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let found = if plain { found } else { "unknown" };
    format!(
        "profile format {found} is not read, only {PROFILE_SCHEMA_VERSION}; \
         write the profile again from a shipped one"
    )
}

/// Parse one document read from `path` and note where it came from.
///
/// `origin` names a file outside the built-in set.
pub fn parse_profile_from(
    path: &str,
    data: &[u8],
    origin: &str,
) -> Result<Profile, ValidationError> {
    let mut doc = parse_profile_bytes(data)?;
    doc.origin = origin_of(path, origin).to_string();
    Ok(doc)
}

fn origin_of<'a>(path: &str, origin: &'a str) -> &'a str {
    if path.starts_with(built_in_profiles::DIR) {
        ORIGIN_BUILT_IN
    } else {
        origin
    }
}

/// `ORIGIN sha256:HEX` for one document read from `path`.
pub fn document_source(path: &str, data: &[u8], origin: &str) -> String {
    format!("{} sha256:{}", origin_of(path, origin), sha256_hex(data))
}

/// The `--profile` value to resolve: a bare id under `explicit/` becomes
/// its path, anything else stays as given.
///
/// A manifest entry with that id wins. The shipped manifest leaves
/// `explicit/` out, so automatic selection never takes those profiles.
pub fn explicit_profile(dir: &str, profiles: &[Profile], value: &str) -> String {
    let path = format!("{dir}/explicit/{value}.json");
    let named = check_profile_id(value).is_ok()
        && !profiles.iter().any(|doc| doc.profile_id == value)
        && read_profile_file(&path, "profile", PROFILE_CAP)
            .ok()
            .and_then(|data| parse_profile_bytes(&data).ok())
            .is_some_and(|doc| doc.profile_id == value);
    if named { path } else { value.to_string() }
}

/// The document `--profile` names, after [`explicit_profile`]; `None`
/// when there is none.
///
/// A shipped id never means a file of that name in the current
/// directory: a file is named with a path, such as `./name`.
pub fn named_profile(
    profiles: &[Profile],
    value: &str,
) -> Result<Option<Profile>, ValidationError> {
    if let Some(doc) = profiles.iter().find(|doc| doc.profile_id == value) {
        return Ok(Some(doc.clone()));
    }
    if built_in_profiles::is_id(value) {
        return Ok(None);
    }
    match read_profile_file(value, "profile", PROFILE_CAP) {
        Ok(data) => parse_profile_from(value, &data, ORIGIN_FILE).map(Some),
        Err(_) => Ok(None),
    }
}

/// One hook named by a profile: tracepoint paths or tracing binding.
///
/// Tracepoint hooks carry id/format paths plus optional layout
/// text; tracing hooks carry the frozen function identity
/// (function, attach, signature) plus optional alternate
/// signatures instead. Each kind forbids the other's fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileHook {
    /// Hook name, unique within the profile.
    pub name: String,
    /// `tracepoint` or `tracing`.
    pub kind: String,
    /// Tracepoint id path (tracepoint only).
    pub id_path: String,
    /// Tracepoint format path (tracepoint only).
    pub format_path: String,
    /// True when a non-null format_text was recorded.
    pub format_has: bool,
    /// Recorded format text (tracepoint only).
    pub format_text: String,
    /// Frozen function name (tracing only).
    pub function: String,
    /// `fentry` or `fexit` (tracing only).
    pub attach: String,
    /// Frozen signature spelling (tracing only).
    pub signature: String,
    /// Alternate frozen spellings (tracing only).
    pub signature_alt: Vec<String>,
    /// True when a note was recorded.
    pub has_note: bool,
    /// Hook note.
    pub note: String,
}

/// True when a tracepoint hook's paths name its own site.
///
/// The profile supplies the name, id path, and format path
/// independently; admission and live verification both
/// refuse a hook whose paths disagree with its name, so one
/// tracepoint's layout can never qualify another site's
/// attach. Paths use the canonical `/sys/kernel/tracing`
/// root (live roots translate after admission). Tracing
/// hooks carry no paths and always agree.
pub fn hook_site_paths_agree(hook: &ProfileHook) -> bool {
    if hook.kind != "tracepoint" {
        return true;
    }
    let mut parts = hook.name.split(':');
    let (sys, evt) = match (parts.next(), parts.next(), parts.next()) {
        (Some(sys), Some(evt), None) => (sys, evt),
        _ => return false,
    };
    if sys.is_empty() || evt.is_empty() {
        return false;
    }
    if sys.contains('/') || evt.contains('/') {
        return false;
    }
    let want_id = format!("/sys/kernel/tracing/events/{sys}/{evt}/id");
    let want_fmt = format!("/sys/kernel/tracing/events/{sys}/{evt}/format");
    hook.id_path == want_id && hook.format_path == want_fmt
}

/// One capability declaration: support level plus hook refs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileCapability {
    /// Capability id.
    pub id: String,
    /// `candidate`, `supported`, or `unsupported`.
    pub status: String,
    /// Names of hooks serving this capability.
    pub hooks: Vec<String>,
    /// Support-level reason.
    pub reason: String,
}

/// The source identity a profile claims (origin plus revision).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileSource {
    /// Claimed origin.
    pub origin: String,
    /// Claimed revision (a release on bound docs).
    pub revision: String,
    /// True when a note was recorded.
    pub has_note: bool,
    /// Source note (the narrow note on bound docs).
    pub note: String,
}

/// Kernel identity a profile covers: arch plus kernel floor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileIdentity {
    /// Covered architecture.
    pub arch: String,
    /// The oldest mainline release the profile was written against.
    /// Descriptive only: the live checks decide, never the release.
    pub min_kernel: String,
    /// Floor major component.
    pub min_major: i64,
    /// Floor minor component.
    pub min_minor: i64,
    /// Floor patch component.
    pub min_patch: i64,
    /// Claimed source identity.
    pub source: ProfileSource,
    /// True when a note was recorded.
    pub has_note: bool,
    /// Identity note.
    pub note: String,
}

/// One recorded BTF layout item of one capability.
///
/// The live check compares kind and size, never offsets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileLayout {
    /// Owning struct name.
    pub struct_name: String,
    /// Field name (empty for a `type` target).
    pub field_name: String,
    /// Recorded bit width.
    pub bit_size: i64,
    /// Owning capability.
    pub capability: String,
    /// `field`, `type`, or `enumerator`.
    pub target: String,
    /// Expected kind word.
    pub type_kind: String,
    /// True when absence passes.
    pub optional: bool,
}

/// One validated profile manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    /// Profile id.
    pub profile_id: String,
    /// `validated` or `reference-unvalidated`.
    pub status: String,
    /// Declared lifetimes runtime technology (`snp`, `tdx`,
    /// or "" when the document carries no declaration).
    pub runtime_technology: String,
    /// Declared lifetimes peer topology (`""`,
    /// `hyperv-paravisor`, `hyperv-host`, or "" when the
    /// document carries no declaration).
    pub runtime_topology: String,
    /// [`PROFILE_SCHEMA_VERSION`].
    pub schema_version: String,
    /// Covered kernel identity.
    pub identity: ProfileIdentity,
    /// Declared hooks.
    pub hooks: Vec<ProfileHook>,
    /// Declared capabilities.
    pub caps: Vec<ProfileCapability>,
    /// Free-text notes.
    pub notes: Vec<String>,
    /// Recorded layouts.
    pub layouts: Vec<ProfileLayout>,
    /// SHA-256 of the document bytes.
    pub sha256: String,
    /// Where the document came from: `built-in`, `directory` or `file`.
    pub origin: String,
}

/// The outcome of matching kernel identity against profiles.
///
/// `matched` is true only for a validated profile.
/// `has_profile` is true whenever any profile (even a
/// reference one) covers the identity; then `profile` is
/// that manifest in full. `reason` always explains the
/// outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDecision {
    /// True on a validated match.
    pub matched: bool,
    /// True when a profile covers the identity.
    pub has_profile: bool,
    /// The covering manifest (empty when none covers).
    pub profile: Profile,
    /// Human reason for the outcome.
    pub reason: String,
}

/// Check a profile_id against ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$.
fn check_profile_id(v: &str) -> Result<(), ValidationError> {
    check_bounded_text(v, 1, 128, "profile_id")
        .map_err(|e| ValidationError::new("profile_id", e.to_string()))?;
    let mut first = true;
    for &b in v.as_bytes() {
        let ok = (0x41..=0x5A).contains(&b)
            || (0x61..=0x7A).contains(&b)
            || (0x30..=0x39).contains(&b)
            || b == 0x5F
            || (!first && (b == 0x2E || b == 0x2D));
        if !ok {
            return Err(ValidationError::new("profile_id", "bad charset"));
        }
        first = false;
    }
    Ok(())
}

/// Parse `major.minor[.patch]` into (text, major, minor, patch).
///
/// The whole string must match: leading digits, one dot, digits,
/// an optional second dot plus digits, then the end. Anything
/// else (empty parts, extra dots, trailing text) is rejected.
fn parse_min_kernel(v: &str) -> Result<(String, i64, i64, i64), ValidationError> {
    let mut parts: Vec<i64> = Vec::new();
    let mut acc: i64 = 0;
    let mut have_digit = false;
    for &b in v.as_bytes() {
        if (0x30..=0x39).contains(&b) {
            let digit = i64::from(b) - 0x30;
            if acc > (2_147_483_647 - digit) / 10 {
                return Err(ValidationError::new("min_kernel", "component too large"));
            }
            acc = acc * 10 + digit;
            have_digit = true;
        } else if b == 0x2E {
            if !have_digit || parts.len() >= 2 {
                return Err(ValidationError::new("min_kernel", "bad shape"));
            }
            parts.push(acc);
            acc = 0;
            have_digit = false;
        } else {
            return Err(ValidationError::new("min_kernel", "bad charset"));
        }
    }
    if !have_digit {
        return Err(ValidationError::new("min_kernel", "bad shape"));
    }
    parts.push(acc);
    if parts.len() < 2 || parts.len() > 3 {
        return Err(ValidationError::new("min_kernel", "bad shape"));
    }
    let patch = if parts.len() > 2 { parts[2] } else { 0 };
    Ok((v.to_string(), parts[0], parts[1], patch))
}

/// Check an absolute hook path: rooted, canonical segments.
///
/// Must start with `/`; every `/`-separated segment must be
/// non-empty and neither `.` nor `..`, so profile paths
/// cannot escape the evidence root they resolve against. NUL
/// bytes are rejected outright: libc truncates paths at NUL, so
/// a NUL would smuggle a different path past validation.
fn check_hook_path(v: &str, what: &str) -> Result<(), ValidationError> {
    if v.as_bytes().contains(&0) {
        return Err(ValidationError::new(what, "nul byte"));
    }
    let parts: Vec<&str> = v.split('/').collect();
    if parts.len() < 2 {
        return Err(ValidationError::new(what, "not absolute"));
    }
    if !parts[0].is_empty() {
        return Err(ValidationError::new(what, "not absolute"));
    }
    for seg in parts.iter().skip(1) {
        if seg.is_empty() {
            return Err(ValidationError::new(what, "empty segment"));
        }
        if *seg == "." || *seg == ".." {
            return Err(ValidationError::new(what, "dot segment"));
        }
    }
    Ok(())
}

/// Check a tracing function name: C identifier, 1..128 chars.
fn check_function(v: &str) -> Result<(), ValidationError> {
    check_bounded_text(v, 1, 128, "hook.function")
        .map_err(|e| ValidationError::new("hook.function", e.to_string()))?;
    let mut first = true;
    for &b in v.as_bytes() {
        let ok = (0x41..=0x5A).contains(&b)
            || (0x61..=0x7A).contains(&b)
            || b == 0x5F
            || (!first && (0x30..=0x39).contains(&b));
        if !ok {
            return Err(ValidationError::new("hook.function", "bad charset"));
        }
        first = false;
    }
    Ok(())
}

fn bounded(v: &str, min_len: usize, max_len: usize, what: &str) -> Result<(), ValidationError> {
    check_bounded_text(v, min_len, max_len, what)
        .map_err(|e| ValidationError::new(what, e.to_string()))
}

/// Parse the identity.source object: origin, revision, note?.
fn parse_source(scan: &mut Scanner<'_>) -> Result<ProfileSource, ValidationError> {
    scan.begin_object("source")?;
    let mut out = ProfileSource::default();
    let mut has_origin = false;
    let mut has_revision = false;
    let mut has_note = false;
    if !object_is_empty(scan, "source")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("source")?;
            expect_colon(scan, "source")?;
            if key == "origin" {
                if has_origin {
                    return Err(ValidationError::new("source.origin", "duplicate"));
                }
                let v = scan.parse_string("source.origin")?;
                bounded(&v, 1, 64, "source.origin")?;
                out.origin = v;
                has_origin = true;
            } else if key == "revision" {
                if has_revision {
                    return Err(ValidationError::new("source.revision", "duplicate"));
                }
                let v = scan.parse_string("source.revision")?;
                bounded(&v, 1, 128, "source.revision")?;
                out.revision = v;
                has_revision = true;
            } else if key == "note" {
                if has_note {
                    return Err(ValidationError::new("source.note", "duplicate"));
                }
                let v = scan.parse_string("source.note")?;
                // Twelve-field narrow notes need ~700
                // chars; 8-field notes stay valid.
                bounded(&v, 0, 1024, "source.note")?;
                out.note = v;
                out.has_note = true;
                has_note = true;
            } else {
                return Err(ValidationError::new("source", "unknown source field"));
            }
            if !object_next(scan, "source")? {
                break;
            }
        }
    }
    scan.end_object("source")?;
    if !has_origin || !has_revision {
        return Err(ValidationError::new("source", "missing field"));
    }
    Ok(out)
}

/// Parse the identity object: arch, min_kernel, source, note?.
/// Parse the optional `runtime_binding` declaration: an object
/// with exactly the `technology` (`snp`, `tdx`) and
/// `topology` (`""`, `hyperv-paravisor`, `hyperv-host`)
/// string members. Any other value, a missing member, an
/// extra member, or a duplicate refuses like the status
/// bad-enum.
fn parse_runtime_binding(scan: &mut Scanner<'_>) -> Result<(String, String), ValidationError> {
    scan.begin_object("runtime_binding")?;
    let mut technology = String::new();
    let mut topology = String::new();
    let mut has_technology = false;
    let mut has_topology = false;
    if !object_is_empty(scan, "runtime_binding")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("runtime_binding")?;
            expect_colon(scan, "runtime_binding")?;
            if key == "technology" {
                if has_technology {
                    return Err(ValidationError::new(
                        "runtime_binding.technology",
                        "duplicate",
                    ));
                }
                let v = scan.parse_string("runtime_binding.technology")?;
                if v != "snp" && v != "tdx" {
                    return Err(ValidationError::new(
                        "runtime_binding.technology",
                        "bad enum",
                    ));
                }
                technology = v;
                has_technology = true;
            } else if key == "topology" {
                if has_topology {
                    return Err(ValidationError::new(
                        "runtime_binding.topology",
                        "duplicate",
                    ));
                }
                let v = scan.parse_string("runtime_binding.topology")?;
                if !v.is_empty() && v != "hyperv-paravisor" && v != "hyperv-host" {
                    return Err(ValidationError::new("runtime_binding.topology", "bad enum"));
                }
                topology = v;
                has_topology = true;
            } else {
                return Err(ValidationError::new(
                    "runtime_binding",
                    "unknown runtime_binding field",
                ));
            }
            if !object_next(scan, "runtime_binding")? {
                break;
            }
        }
    }
    scan.end_object("runtime_binding")?;
    if !has_technology || !has_topology {
        return Err(ValidationError::new("runtime_binding", "missing field"));
    }
    Ok((technology, topology))
}

fn parse_identity(scan: &mut Scanner<'_>) -> Result<ProfileIdentity, ValidationError> {
    scan.begin_object("identity")?;
    let mut out = ProfileIdentity::default();
    let mut has_arch = false;
    let mut has_min = false;
    let mut has_source = false;
    let mut has_note = false;
    if !object_is_empty(scan, "identity")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("identity")?;
            expect_colon(scan, "identity")?;
            if key == "arch" {
                if has_arch {
                    return Err(ValidationError::new("identity.arch", "duplicate"));
                }
                let v = scan.parse_string("identity.arch")?;
                bounded(&v, 1, 32, "identity.arch")?;
                out.arch = v;
                has_arch = true;
            } else if key == "min_kernel" {
                if has_min {
                    return Err(ValidationError::new("identity.min_kernel", "duplicate"));
                }
                let v = scan.parse_string("identity.min_kernel")?;
                let (text, major, minor, patch) = parse_min_kernel(&v)?;
                out.min_kernel = text;
                out.min_major = major;
                out.min_minor = minor;
                out.min_patch = patch;
                has_min = true;
            } else if key == "source" {
                if has_source {
                    return Err(ValidationError::new("identity.source", "duplicate"));
                }
                out.source = parse_source(scan)?;
                has_source = true;
            } else if key == "note" {
                if has_note {
                    return Err(ValidationError::new("identity.note", "duplicate"));
                }
                let v = scan.parse_string("identity.note")?;
                bounded(&v, 0, 512, "identity.note")?;
                out.note = v;
                out.has_note = true;
                has_note = true;
            } else {
                return Err(ValidationError::new("identity", "unknown identity field"));
            }
            if !object_next(scan, "identity")? {
                break;
            }
        }
    }
    scan.end_object("identity")?;
    if !has_arch || !has_min || !has_source {
        return Err(ValidationError::new("identity", "missing field"));
    }
    Ok(out)
}

/// Parse one hooks[] item: name, kind, kind-shaped fields, note?.
///
/// Tracepoint hooks need id/format paths with optional
/// layout text; tracing hooks need the frozen function
/// identity (function, attach, signature) plus optional
/// alternate signatures. Each kind forbids the other's
/// fields.
fn parse_hook(scan: &mut Scanner<'_>) -> Result<ProfileHook, ValidationError> {
    scan.begin_object("hook")?;
    let mut out = ProfileHook::default();
    let mut has_name = false;
    let mut has_kind = false;
    let mut has_id = false;
    let mut has_format = false;
    let mut has_text = false;
    let mut has_function = false;
    let mut has_attach = false;
    let mut has_signature = false;
    let mut has_alt = false;
    let mut has_note = false;
    if !object_is_empty(scan, "hook")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("hook")?;
            expect_colon(scan, "hook")?;
            if key == "name" {
                if has_name {
                    return Err(ValidationError::new("hook.name", "duplicate"));
                }
                let v = scan.parse_string("hook.name")?;
                bounded(&v, 1, 128, "hook.name")?;
                out.name = v;
                has_name = true;
            } else if key == "kind" {
                if has_kind {
                    return Err(ValidationError::new("hook.kind", "duplicate"));
                }
                let v = scan.parse_string("hook.kind")?;
                if v != "tracepoint" && v != "tracing" {
                    return Err(ValidationError::new("hook.kind", "bad const"));
                }
                out.kind = v;
                has_kind = true;
            } else if key == "id_path" {
                if has_id {
                    return Err(ValidationError::new("hook.id_path", "duplicate"));
                }
                let v = scan.parse_string("hook.id_path")?;
                bounded(&v, 1, 256, "hook.id_path")?;
                check_hook_path(&v, "hook.id_path")?;
                out.id_path = v;
                has_id = true;
            } else if key == "format_path" {
                if has_format {
                    return Err(ValidationError::new("hook.format_path", "duplicate"));
                }
                let v = scan.parse_string("hook.format_path")?;
                bounded(&v, 1, 256, "hook.format_path")?;
                check_hook_path(&v, "hook.format_path")?;
                out.format_path = v;
                has_format = true;
            } else if key == "format_text" {
                if has_text {
                    return Err(ValidationError::new("hook.format_text", "duplicate"));
                }
                let m = parse_nullable_string(scan, "hook.format_text")?;
                if let Some(v) = m {
                    bounded(&v, 0, 65536, "hook.format_text")?;
                    out.format_text = v;
                    out.format_has = true;
                }
                has_text = true;
            } else if key == "function" {
                if has_function {
                    return Err(ValidationError::new("hook.function", "duplicate"));
                }
                let v = scan.parse_string("hook.function")?;
                check_function(&v)?;
                out.function = v;
                has_function = true;
            } else if key == "attach" {
                if has_attach {
                    return Err(ValidationError::new("hook.attach", "duplicate"));
                }
                let v = scan.parse_string("hook.attach")?;
                if v != "fentry" && v != "fexit" {
                    return Err(ValidationError::new("hook.attach", "bad const"));
                }
                out.attach = v;
                has_attach = true;
            } else if key == "signature" {
                if has_signature {
                    return Err(ValidationError::new("hook.signature", "duplicate"));
                }
                let v = scan.parse_string("hook.signature")?;
                bounded(&v, 1, 1024, "hook.signature")?;
                out.signature = v;
                has_signature = true;
            } else if key == "signature_alt" {
                if has_alt {
                    return Err(ValidationError::new("hook.signature_alt", "duplicate"));
                }
                scan.begin_array("hook.signature_alt")?;
                if !array_is_empty(scan, "hook.signature_alt")? {
                    loop {
                        scan.skip_ws();
                        let v = scan.parse_string("hook.signature_alt[]")?;
                        bounded(&v, 1, 512, "hook.signature_alt[]")?;
                        out.signature_alt.push(v);
                        if out.signature_alt.len() > MAX_HOOK_ALT {
                            return Err(ValidationError::new(
                                "hook.signature_alt",
                                "too many items",
                            ));
                        }
                        if !array_next(scan, "hook.signature_alt")? {
                            break;
                        }
                    }
                }
                scan.end_array("hook.signature_alt")?;
                has_alt = true;
            } else if key == "note" {
                if has_note {
                    return Err(ValidationError::new("hook.note", "duplicate"));
                }
                let v = scan.parse_string("hook.note")?;
                bounded(&v, 0, 512, "hook.note")?;
                out.note = v;
                out.has_note = true;
                has_note = true;
            } else {
                return Err(ValidationError::new("hook", "unknown hook field"));
            }
            if !object_next(scan, "hook")? {
                break;
            }
        }
    }
    scan.end_object("hook")?;
    if !has_name || !has_kind {
        return Err(ValidationError::new("hook", "missing field"));
    }
    if out.kind == "tracing" {
        if has_id || has_format || has_text {
            return Err(ValidationError::new("hook", "tracepoint field on tracing"));
        }
        if !has_function || !has_attach || !has_signature {
            return Err(ValidationError::new("hook", "missing field"));
        }
    } else {
        if has_function || has_attach || has_signature || has_alt {
            return Err(ValidationError::new("hook", "tracing field on tracepoint"));
        }
        if !has_id || !has_format {
            return Err(ValidationError::new("hook", "missing field"));
        }
    }
    Ok(out)
}

/// Parse one layouts[] item: capability, target, kind, size.
///
/// Every key is required except `field`, which a `type`
/// target omits. There is no `bit_offset`: offsets are
/// evidence only, never compared.
fn parse_layout(scan: &mut Scanner<'_>) -> Result<ProfileLayout, ValidationError> {
    scan.begin_object("layout")?;
    let mut out = ProfileLayout::default();
    let mut has_cap = false;
    let mut has_target = false;
    let mut has_struct = false;
    let mut has_field = false;
    let mut has_kind = false;
    let mut has_size = false;
    let mut has_optional = false;
    if !object_is_empty(scan, "layout")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("layout")?;
            expect_colon(scan, "layout")?;
            if key == "capability" {
                if has_cap {
                    return Err(ValidationError::new("layout.capability", "duplicate"));
                }
                let v = scan.parse_string("layout.capability")?;
                if v != "attempt-trace" && v != "mapping-lifecycle" && v != "copy-actual" {
                    return Err(ValidationError::new("layout.capability", "bad enum"));
                }
                out.capability = v;
                has_cap = true;
            } else if key == "target" {
                if has_target {
                    return Err(ValidationError::new("layout.target", "duplicate"));
                }
                let v = scan.parse_string("layout.target")?;
                if v != "field" && v != "type" && v != "enumerator" {
                    return Err(ValidationError::new("layout.target", "bad enum"));
                }
                out.target = v;
                has_target = true;
            } else if key == "struct" {
                if has_struct {
                    return Err(ValidationError::new("layout.struct", "duplicate"));
                }
                let v = scan.parse_string("layout.struct")?;
                bounded(&v, 1, 128, "layout.struct")?;
                out.struct_name = v;
                has_struct = true;
            } else if key == "field" {
                if has_field {
                    return Err(ValidationError::new("layout.field", "duplicate"));
                }
                let v = scan.parse_string("layout.field")?;
                bounded(&v, 1, 128, "layout.field")?;
                out.field_name = v;
                has_field = true;
            } else if key == "type_kind" {
                if has_kind {
                    return Err(ValidationError::new("layout.type_kind", "duplicate"));
                }
                let v = scan.parse_string("layout.type_kind")?;
                if v != "int"
                    && v != "ptr"
                    && v != "array"
                    && v != "struct"
                    && v != "union"
                    && v != "enum"
                    && v != "float"
                {
                    return Err(ValidationError::new("layout.type_kind", "bad enum"));
                }
                out.type_kind = v;
                has_kind = true;
            } else if key == "bit_size" {
                if has_size {
                    return Err(ValidationError::new("layout.bit_size", "duplicate"));
                }
                scan.skip_ws();
                let v = scan.parse_int("layout.bit_size")?;
                if v < 1 {
                    return Err(ValidationError::new("layout.bit_size", "out of range"));
                }
                out.bit_size = v;
                has_size = true;
            } else if key == "optional" {
                if has_optional {
                    return Err(ValidationError::new("layout.optional", "duplicate"));
                }
                scan.skip_ws();
                out.optional = scan.parse_bool("layout.optional")?;
                has_optional = true;
            } else {
                return Err(ValidationError::new("layout", "unknown layout field"));
            }
            if !object_next(scan, "layout")? {
                break;
            }
        }
    }
    scan.end_object("layout")?;
    if out.target == "type" {
        if has_field {
            return Err(ValidationError::new("layout", "field on type target"));
        }
    } else if !has_field {
        return Err(ValidationError::new("layout", "missing field"));
    }
    if !has_cap || !has_target || !has_struct || !has_kind || !has_size || !has_optional {
        return Err(ValidationError::new("layout", "missing field"));
    }
    Ok(out)
}

/// Parse one capabilities[] item: id, status, hooks, reason.
fn parse_capability(scan: &mut Scanner<'_>) -> Result<ProfileCapability, ValidationError> {
    scan.begin_object("capability")?;
    let mut out = ProfileCapability::default();
    let mut has_id = false;
    let mut has_status = false;
    let mut has_hooks = false;
    let mut has_reason = false;
    if !object_is_empty(scan, "capability")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("capability")?;
            expect_colon(scan, "capability")?;
            if key == "id" {
                if has_id {
                    return Err(ValidationError::new("capability.id", "duplicate"));
                }
                let v = scan.parse_string("capability.id")?;
                if v != CAP_ATTEMPT_TRACE
                    && v != CAP_MAPPING_LIFECYCLE
                    && v != CAP_COPY_ACTUAL
                    && v != CAP_CONVERSION_OBSERVE
                    && v != CAP_CENSUS
                    && v != CAP_MAPPING_INVENTORY
                    && v != CAP_EXPOSURE_CONTEXT
                    && v != CAP_OBJECT_LIFETIMES
                    && v != CAP_DMA_PATHS
                    && v != CAP_SHARED_BUFFERS
                {
                    return Err(ValidationError::new("capability.id", "bad enum"));
                }
                out.id = v;
                has_id = true;
            } else if key == "status" {
                if has_status {
                    return Err(ValidationError::new("capability.status", "duplicate"));
                }
                let v = scan.parse_string("capability.status")?;
                if v != "candidate" && v != "supported" && v != "unsupported" {
                    return Err(ValidationError::new("capability.status", "bad enum"));
                }
                out.status = v;
                has_status = true;
            } else if key == "hooks" {
                if has_hooks {
                    return Err(ValidationError::new("capability.hooks", "duplicate"));
                }
                scan.begin_array("capability.hooks")?;
                if !array_is_empty(scan, "capability.hooks")? {
                    loop {
                        scan.skip_ws();
                        let v = scan.parse_string("capability.hooks[]")?;
                        bounded(&v, 1, 128, "capability.hooks[]")?;
                        out.hooks.push(v);
                        if out.hooks.len() > MAX_CAP_HOOKS {
                            return Err(ValidationError::new("capability.hooks", "too many items"));
                        }
                        if !array_next(scan, "capability.hooks")? {
                            break;
                        }
                    }
                }
                scan.end_array("capability.hooks")?;
                has_hooks = true;
            } else if key == "reason" {
                if has_reason {
                    return Err(ValidationError::new("capability.reason", "duplicate"));
                }
                let v = scan.parse_string("capability.reason")?;
                bounded(&v, 0, 512, "capability.reason")?;
                out.reason = v;
                has_reason = true;
            } else {
                return Err(ValidationError::new(
                    "capability",
                    "unknown capability field",
                ));
            }
            if !object_next(scan, "capability")? {
                break;
            }
        }
    }
    scan.end_object("capability")?;
    if !has_id || !has_status || !has_hooks || !has_reason {
        return Err(ValidationError::new("capability", "missing field"));
    }
    Ok(out)
}

/// Parse and validate one profile JSON document.
pub fn parse_profile_bytes(data: &[u8]) -> Result<Profile, ValidationError> {
    let mut scan = Scanner::new(data);
    scan.skip_ws();
    scan.begin_object("profile")?;
    let mut out = Profile::default();
    let mut has_version = false;
    let mut has_id = false;
    let mut has_status = false;
    let mut has_binding = false;
    let mut has_identity = false;
    let mut has_hooks = false;
    let mut has_caps = false;
    let mut has_notes = false;
    let mut has_layouts = false;
    if !object_is_empty(&mut scan, "profile")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("profile")?;
            expect_colon(&mut scan, "profile")?;
            if key == "schema_version" {
                if has_version {
                    return Err(ValidationError::new("schema_version", "duplicate"));
                }
                let v = scan.parse_string("schema_version")?;
                if v != PROFILE_SCHEMA_VERSION {
                    return Err(ValidationError::new("schema_version", other_format(&v)));
                }
                out.schema_version = v;
                has_version = true;
            } else if key == "profile_id" {
                if has_id {
                    return Err(ValidationError::new("profile_id", "duplicate"));
                }
                let v = scan.parse_string("profile_id")?;
                check_profile_id(&v)?;
                out.profile_id = v;
                has_id = true;
            } else if key == "status" {
                if has_status {
                    return Err(ValidationError::new("status", "duplicate"));
                }
                let v = scan.parse_string("status")?;
                if v != "validated" && v != "reference-unvalidated" {
                    return Err(ValidationError::new("status", "bad enum"));
                }
                out.status = v;
                has_status = true;
            } else if key == "runtime_binding" {
                if has_binding {
                    return Err(ValidationError::new("runtime_binding", "duplicate"));
                }
                let (technology, topology) = parse_runtime_binding(&mut scan)?;
                out.runtime_technology = technology;
                out.runtime_topology = topology;
                has_binding = true;
            } else if key == "identity" {
                if has_identity {
                    return Err(ValidationError::new("identity", "duplicate"));
                }
                out.identity = parse_identity(&mut scan)?;
                has_identity = true;
            } else if key == "hooks" {
                if has_hooks {
                    return Err(ValidationError::new("hooks", "duplicate"));
                }
                scan.begin_array("hooks")?;
                if !array_is_empty(&mut scan, "hooks")? {
                    loop {
                        let h = parse_hook(&mut scan)?;
                        for prior in &out.hooks {
                            if prior.name == h.name {
                                return Err(ValidationError::new("hooks", "duplicate hook name"));
                            }
                        }
                        out.hooks.push(h);
                        if out.hooks.len() > MAX_PROFILE_HOOKS {
                            return Err(ValidationError::new("hooks", "too many items"));
                        }
                        if !array_next(&mut scan, "hooks")? {
                            break;
                        }
                    }
                }
                scan.end_array("hooks")?;
                has_hooks = true;
            } else if key == "capabilities" {
                if has_caps {
                    return Err(ValidationError::new("capabilities", "duplicate"));
                }
                scan.begin_array("capabilities")?;
                if !array_is_empty(&mut scan, "capabilities")? {
                    loop {
                        let c = parse_capability(&mut scan)?;
                        for prior in &out.caps {
                            if prior.id == c.id {
                                return Err(ValidationError::new(
                                    "capabilities",
                                    "duplicate capability id",
                                ));
                            }
                        }
                        out.caps.push(c);
                        if out.caps.len() > MAX_PROFILE_CAPS {
                            return Err(ValidationError::new("capabilities", "too many items"));
                        }
                        if !array_next(&mut scan, "capabilities")? {
                            break;
                        }
                    }
                }
                scan.end_array("capabilities")?;
                has_caps = true;
            } else if key == "notes" {
                if has_notes {
                    return Err(ValidationError::new("notes", "duplicate"));
                }
                scan.begin_array("notes")?;
                if !array_is_empty(&mut scan, "notes")? {
                    loop {
                        scan.skip_ws();
                        let v = scan.parse_string("notes[]")?;
                        bounded(&v, 0, 512, "notes[]")?;
                        out.notes.push(v);
                        if out.notes.len() > MAX_PROFILE_NOTES {
                            return Err(ValidationError::new("notes", "too many items"));
                        }
                        if !array_next(&mut scan, "notes")? {
                            break;
                        }
                    }
                }
                scan.end_array("notes")?;
                has_notes = true;
            } else if key == "layouts" {
                if has_layouts {
                    return Err(ValidationError::new("layouts", "duplicate"));
                }
                scan.begin_array("layouts")?;
                if !array_is_empty(&mut scan, "layouts")? {
                    loop {
                        let l = parse_layout(&mut scan)?;
                        for prior in &out.layouts {
                            if prior.capability == l.capability
                                && prior.target == l.target
                                && prior.struct_name == l.struct_name
                                && prior.field_name == l.field_name
                            {
                                return Err(ValidationError::new("layouts", "duplicate"));
                            }
                        }
                        out.layouts.push(l);
                        if out.layouts.len() > MAX_PROFILE_LAYOUTS {
                            return Err(ValidationError::new("layouts", "too many items"));
                        }
                        if !array_next(&mut scan, "layouts")? {
                            break;
                        }
                    }
                }
                scan.end_array("layouts")?;
                has_layouts = true;
            } else {
                return Err(ValidationError::new("profile", "unknown profile field"));
            }
            if !object_next(&mut scan, "profile")? {
                break;
            }
        }
    }
    scan.end_object("profile")?;
    if !has_version || !has_id || !has_status || !has_identity || !has_hooks || !has_caps {
        return Err(ValidationError::new("profile", "missing field"));
    }
    for cap in &out.caps {
        for need in &cap.hooks {
            let mut known = false;
            for hook in &out.hooks {
                if &hook.name == need {
                    known = true;
                    break;
                }
            }
            if !known {
                return Err(ValidationError::new(
                    "capability.hooks",
                    "unknown hook reference",
                ));
            }
        }
    }
    scan.skip_ws();
    if !scan.at_end() {
        return Err(ValidationError::new("profile", "trailing data"));
    }
    out.sha256 = sha256_hex(data);
    Ok(out)
}

/// Check one manifest filename: plain name, no path escape.
///
/// Accepts `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}` with no leading
/// dot, so `/`, `..`, and hidden files are all rejected and
/// the name always resolves directly under the profiles dir.
fn check_manifest_name(name: &str) -> Result<(), ValidationError> {
    check_bounded_text(name, 1, 128, "manifest")
        .map_err(|e| ValidationError::new("manifest", e.to_string()))?;
    let mut first = true;
    for &b in name.as_bytes() {
        let ok = (0x41..=0x5A).contains(&b)
            || (0x61..=0x7A).contains(&b)
            || (0x30..=0x39).contains(&b)
            || b == 0x5F
            || (!first && (b == 0x2E || b == 0x2D));
        if !ok {
            return Err(ValidationError::new("manifest", "bad filename"));
        }
        first = false;
    }
    Ok(())
}

/// Load every manifest-admitted profile under dir, in order.
///
/// `<dir>/manifest.txt` holds one filename per line: no blank
/// lines or padding (a single trailing newline is allowed), no
/// duplicates. An empty manifest admits nothing, which the
/// doctor reports as unknown coverage downstream.
pub fn load_profiles(dir: &str) -> Result<Vec<Profile>, ValidationError> {
    let raw = read_profile_file(&format!("{dir}/manifest.txt"), "manifest.txt", MANIFEST_CAP)
        .map_err(|e| ValidationError::new("manifest", e.message))?;
    let text = bytes_to_text(&raw);
    let mut names: Vec<String> = Vec::new();
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if i == lines.len() - 1 && line.is_empty() {
            break;
        }
        if line.is_empty() {
            return Err(ValidationError::new("manifest", "blank line"));
        }
        check_manifest_name(line)?;
        for prior in &names {
            if prior == line {
                return Err(ValidationError::new("manifest", "duplicate entry"));
            }
        }
        names.push(line.to_string());
    }
    let mut out: Vec<Profile> = Vec::with_capacity(names.len());
    for name in &names {
        let path = format!("{dir}/{name}");
        let data = read_profile_file(&path, name, PROFILE_CAP)
            .map_err(|e| ValidationError::new(format!("profile {name}"), e.message))?;
        match parse_profile_from(&path, &data, ORIGIN_DIRECTORY) {
            Ok(prof) => out.push(prof),
            Err(e) => {
                return Err(ValidationError::new(
                    format!("profile {name}"),
                    e.to_string(),
                ));
            }
        }
    }
    Ok(out)
}

/// True unless `dir` is known to be absent.
///
/// Presence probe for executable-relative discovery. Anything in that
/// place decides: a broken or unreadable directory, a file or a dangling
/// link is chosen and then refuses, so the built-in set never hides it.
pub fn profiles_present(dir: &str) -> bool {
    !matches!(std::fs::symlink_metadata(dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// Match kernel identity against profiles in manifest order.
///
/// The first profile for this `arch` wins, whatever the release.
/// `matched` is true only for validated profiles. Never fails.
pub fn select_profile(kernel: &KernelInfo, profiles: &[Profile]) -> ProfileDecision {
    if profiles.is_empty() {
        return ProfileDecision {
            matched: false,
            has_profile: false,
            profile: Profile::default(),
            reason: "no profiles admitted".to_string(),
        };
    }
    for p in profiles {
        // The release is never a gate: `min_kernel` describes the
        // profile, and the live checks decide.
        let covered = p.identity.arch == kernel.arch;
        if covered {
            if p.status == "validated" {
                return ProfileDecision {
                    matched: true,
                    has_profile: true,
                    profile: p.clone(),
                    reason: format!("profile {} matched (validated)", p.profile_id),
                };
            }
            return ProfileDecision {
                matched: false,
                has_profile: true,
                profile: p.clone(),
                reason: format!(
                    "profile {} covers this identity but is reference-unvalidated",
                    p.profile_id
                ),
            };
        }
    }
    ProfileDecision {
        matched: false,
        has_profile: false,
        profile: Profile::default(),
        reason: format!(
            "no profile covers arch {} release {}",
            kernel.arch, kernel.release
        ),
    }
}

/// One frozen tracing hook: name plus exact signature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceWant {
    /// Hook name.
    pub name: String,
    /// Frozen function name.
    pub function: String,
    /// Frozen attach point.
    pub attach: String,
    /// Frozen signature spelling.
    pub signature: String,
}

impl TraceWant {
    fn of(name: &str, function: &str, attach: &str, signature: &str) -> Self {
        Self {
            name: name.to_string(),
            function: function.to_string(),
            attach: attach.to_string(),
            signature: signature.to_string(),
        }
    }
}

/// Frozen lifecycle tracing hooks; mirrors the hook freeze.
pub fn lc_trace() -> Vec<TraceWant> {
    vec![
        TraceWant::of(
            "fexit:swiotlb_tbl_map_single",
            "swiotlb_tbl_map_single",
            "fexit",
            "phys_addr_t swiotlb_tbl_map_single(struct device *dev, \
             phys_addr_t orig_addr, size_t mapping_size, \
             unsigned int alloc_align_mask, \
             enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:swiotlb_map",
            "swiotlb_map",
            "fentry",
            "dma_addr_t swiotlb_map(struct device *dev, \
             phys_addr_t paddr, size_t size, \
             enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fexit:swiotlb_map",
            "swiotlb_map",
            "fexit",
            "dma_addr_t swiotlb_map(struct device *dev, \
             phys_addr_t paddr, size_t size, \
             enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:__swiotlb_tbl_unmap_single",
            "__swiotlb_tbl_unmap_single",
            "fentry",
            "void __swiotlb_tbl_unmap_single(struct device *dev, \
             phys_addr_t tlb_addr, size_t mapping_size, \
             enum dma_data_direction dir, unsigned long attrs, \
             struct io_tlb_pool *pool)",
        ),
        TraceWant::of(
            "fentry:swiotlb_release_slots",
            "swiotlb_release_slots",
            "fentry",
            "void swiotlb_release_slots(struct device *dev, \
             phys_addr_t tlb_addr, struct io_tlb_pool *pool)",
        ),
    ]
}

/// Frozen copy tracing hooks; mirrors the hook freeze.
pub fn cp_trace() -> Vec<TraceWant> {
    vec![
        TraceWant::of(
            "fentry:__swiotlb_sync_single_for_device",
            "__swiotlb_sync_single_for_device",
            "fentry",
            "void __swiotlb_sync_single_for_device(struct device *dev, \
             phys_addr_t tlb_addr, size_t size, \
             enum dma_data_direction dir, struct io_tlb_pool *pool)",
        ),
        TraceWant::of(
            "fentry:__swiotlb_sync_single_for_cpu",
            "__swiotlb_sync_single_for_cpu",
            "fentry",
            "void __swiotlb_sync_single_for_cpu(struct device *dev, \
             phys_addr_t tlb_addr, size_t size, \
             enum dma_data_direction dir, struct io_tlb_pool *pool)",
        ),
        TraceWant::of(
            "fentry:swiotlb_bounce",
            "swiotlb_bounce",
            "fentry",
            "void swiotlb_bounce(struct device *dev, \
             phys_addr_t tlb_addr, size_t size, \
             enum dma_data_direction dir, struct io_tlb_pool *mem)",
        ),
    ]
}

/// Frozen object-lifetimes tracing hooks; mirrors the hook freeze.
pub fn lt_trace() -> Vec<TraceWant> {
    vec![
        TraceWant::of(
            "fentry:set_memory_decrypted",
            "set_memory_decrypted",
            "fentry",
            "int set_memory_decrypted(unsigned long addr, int numpages)",
        ),
        TraceWant::of(
            "fexit:set_memory_decrypted",
            "set_memory_decrypted",
            "fexit",
            "int set_memory_decrypted(unsigned long addr, int numpages)",
        ),
        TraceWant::of(
            "fentry:set_memory_encrypted",
            "set_memory_encrypted",
            "fentry",
            "int set_memory_encrypted(unsigned long addr, int numpages)",
        ),
        TraceWant::of(
            "fexit:set_memory_encrypted",
            "set_memory_encrypted",
            "fexit",
            "int set_memory_encrypted(unsigned long addr, int numpages)",
        ),
    ]
}

/// Frozen dma-paths tracing hooks; mirrors the hook freeze.
///
/// Sixteen rows over twelve kernel functions: create
/// fentry/fexit, the single del/add/kick/notify entries,
/// the fexit-only queue completion, and the map/unmap/
/// alloc/free family (entries, exits, and the
/// single-timestamp releases). Signatures are the
/// BTF-verified canonical spellings, byte-equal to the
/// checker's canonical rendering: `unsigned long` for BTF
/// `long unsigned int`, the `dma_addr_t` typedef kept
/// verbatim wherever BTF names it (the renderer preserves
/// typedef spellings; only word order normalizes),
/// `fn(...) *` with the transcript space for callback
/// parameters (pointee signatures never compare), and
/// spaced stars for the double pointer
/// (`struct scatterlist * *sgs`).
pub fn dm_trace() -> Vec<TraceWant> {
    vec![
        TraceWant::of(
            "fentry:vring_create_virtqueue",
            "vring_create_virtqueue",
            "fentry",
            "struct virtqueue *vring_create_virtqueue(unsigned int index, unsigned int num, unsigned int vring_align, struct virtio_device *vdev, bool weak_barriers, bool may_reduce_num, bool context, fn(...) * notify, fn(...) * callback, char *name)",
        ),
        TraceWant::of(
            "fexit:vring_create_virtqueue",
            "vring_create_virtqueue",
            "fexit",
            "struct virtqueue *vring_create_virtqueue(unsigned int index, unsigned int num, unsigned int vring_align, struct virtio_device *vdev, bool weak_barriers, bool may_reduce_num, bool context, fn(...) * notify, fn(...) * callback, char *name)",
        ),
        TraceWant::of(
            "fentry:vring_del_virtqueue",
            "vring_del_virtqueue",
            "fentry",
            "void vring_del_virtqueue(struct virtqueue *_vq)",
        ),
        TraceWant::of(
            "fentry:virtqueue_add_sgs",
            "virtqueue_add_sgs",
            "fentry",
            "int virtqueue_add_sgs(struct virtqueue *_vq, struct scatterlist * *sgs, unsigned int out_sgs, unsigned int in_sgs, void *data, gfp_t gfp)",
        ),
        TraceWant::of(
            "fexit:virtqueue_get_buf",
            "virtqueue_get_buf",
            "fexit",
            "void *virtqueue_get_buf(struct virtqueue *_vq, unsigned int *len)",
        ),
        TraceWant::of(
            "fentry:virtqueue_kick",
            "virtqueue_kick",
            "fentry",
            "bool virtqueue_kick(struct virtqueue *vq)",
        ),
        TraceWant::of(
            "fentry:virtqueue_notify",
            "virtqueue_notify",
            "fentry",
            "bool virtqueue_notify(struct virtqueue *_vq)",
        ),
        TraceWant::of(
            "fentry:dma_map_page_attrs",
            "dma_map_page_attrs",
            "fentry",
            "dma_addr_t dma_map_page_attrs(struct device *dev, struct page *page, size_t offset, size_t size, enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fexit:dma_map_page_attrs",
            "dma_map_page_attrs",
            "fexit",
            "dma_addr_t dma_map_page_attrs(struct device *dev, struct page *page, size_t offset, size_t size, enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:dma_unmap_page_attrs",
            "dma_unmap_page_attrs",
            "fentry",
            "void dma_unmap_page_attrs(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:dma_map_sg_attrs",
            "dma_map_sg_attrs",
            "fentry",
            "unsigned int dma_map_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fexit:dma_map_sg_attrs",
            "dma_map_sg_attrs",
            "fexit",
            "unsigned int dma_map_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:dma_unmap_sg_attrs",
            "dma_unmap_sg_attrs",
            "fentry",
            "void dma_unmap_sg_attrs(struct device *dev, struct scatterlist *sg, int nents, enum dma_data_direction dir, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:dma_alloc_attrs",
            "dma_alloc_attrs",
            "fentry",
            "void *dma_alloc_attrs(struct device *dev, size_t size, dma_addr_t *dma_handle, gfp_t flag, unsigned long attrs)",
        ),
        TraceWant::of(
            "fexit:dma_alloc_attrs",
            "dma_alloc_attrs",
            "fexit",
            "void *dma_alloc_attrs(struct device *dev, size_t size, dma_addr_t *dma_handle, gfp_t flag, unsigned long attrs)",
        ),
        TraceWant::of(
            "fentry:dma_free_attrs",
            "dma_free_attrs",
            "fentry",
            "void dma_free_attrs(struct device *dev, size_t size, void *cpu_addr, dma_addr_t dma_handle, unsigned long attrs)",
        ),
    ]
}

/// Frozen shared-buffers tracing hooks: eight programs over
/// seven functions (exits first, matching the attach order
/// the producer pins) plus the dmabuf iterator target. The
/// iterator attaches via the iterator loader (BTF ID), not
/// fentry; the `fentry` label is the profile grammar's
/// BTF-anchored tracing kind, and the gap verifies the
/// target's existence plus signature (the context layout the
/// raw iterator program assumes). Signatures transcribe live
/// BTF; parameter names never compare.
pub fn bf_trace() -> Vec<TraceWant> {
    vec![
        TraceWant::of(
            "fexit:dma_heap_ioctl",
            "dma_heap_ioctl",
            "fexit",
            "long dma_heap_ioctl(struct file *file, unsigned int ucmd, unsigned long arg)",
        ),
        TraceWant::of(
            "fexit:dma_buf_mmap_internal",
            "dma_buf_mmap_internal",
            "fexit",
            "int dma_buf_mmap_internal(struct file *file, struct vm_area_struct *vma)",
        ),
        TraceWant::of(
            "fexit:dma_buf_release",
            "dma_buf_release",
            "fexit",
            "void dma_buf_release(struct dentry *dentry)",
        ),
        TraceWant::of(
            "fexit:dma_buf_map_attachment",
            "dma_buf_map_attachment",
            "fexit",
            "struct sg_table *dma_buf_map_attachment(struct dma_buf_attachment *attach, enum dma_data_direction direction)",
        ),
        TraceWant::of(
            "fexit:dma_buf_unmap_attachment",
            "dma_buf_unmap_attachment",
            "fexit",
            "void dma_buf_unmap_attachment(struct dma_buf_attachment *attach, struct sg_table *sg_table, enum dma_data_direction direction)",
        ),
        TraceWant::of(
            "fexit:dma_buf_dynamic_attach",
            "dma_buf_dynamic_attach",
            "fexit",
            "struct dma_buf_attachment *dma_buf_dynamic_attach(struct dma_buf *dmabuf, struct device *dev, struct dma_buf_attach_ops *importer_ops, void *importer_priv)",
        ),
        TraceWant::of(
            "fentry:dma_heap_ioctl",
            "dma_heap_ioctl",
            "fentry",
            "long dma_heap_ioctl(struct file *file, unsigned int ucmd, unsigned long arg)",
        ),
        TraceWant::of(
            "fentry:dma_buf_detach",
            "dma_buf_detach",
            "fentry",
            "void dma_buf_detach(struct dma_buf *dmabuf, struct dma_buf_attachment *attach)",
        ),
        TraceWant::of(
            "fentry:bpf_iter_dmabuf",
            "bpf_iter_dmabuf",
            "fentry",
            "int bpf_iter_dmabuf(struct bpf_iter_meta *meta, struct dma_buf *dmabuf)",
        ),
    ]
}

/// First reason the doc's tracing bindings fail, else "".
///
/// Every hook named by a requested extra capability must
/// be a tracing hook whose (function, attach) pair is a
/// frozen member of that capability with matching frozen
/// parameter types, and every frozen member must be
/// named: no vacuous, partial, or substituted bindings.
/// Parameter names never compare. Live signature
/// identity rides the whole-BTF binding checked later;
/// this gate pins the document side. Record admission
/// and doctor availability share this one predicate so
/// the two verbs cannot disagree about a document's
/// tracing bindings.
pub fn tracing_gap(doc: &Profile, caps: &[String]) -> String {
    for cap in caps {
        if cap == CAP_ATTEMPT_TRACE {
            continue;
        }
        // Hookless exposure wants no tracing bindings: an
        // empty want list passes only an empty hook list,
        // and any named hook refuses as binding nothing
        // frozen.
        let wants = if cap == CAP_MAPPING_LIFECYCLE {
            lc_trace()
        } else if cap == CAP_CENSUS || cap == CAP_MAPPING_INVENTORY || cap == CAP_EXPOSURE_CONTEXT {
            Vec::new()
        } else if cap == CAP_OBJECT_LIFETIMES {
            lt_trace()
        } else if cap == CAP_DMA_PATHS {
            let scope = crate::capture::dma::DmaScope::for_profile(&doc.profile_id);
            dm_trace()
                .into_iter()
                .filter(|target| scope.includes_target(&target.function))
                .collect()
        } else if cap == CAP_SHARED_BUFFERS {
            let mut wants = bf_trace();
            if doc.profile_id == BUFFERS_EVENTS_ONLY_PROFILE {
                // Only this standalone scope drops the iterator declaration.
                // All tracing event hooks still verify against the frozen set.
                wants.retain(|want| want.function != "bpf_iter_dmabuf");
            }
            wants
        } else {
            cp_trace()
        };
        let mut named: &[String] = &[];
        for c in &doc.caps {
            if &c.id == cap {
                named = &c.hooks;
                break;
            }
        }
        let mut seen = vec![false; wants.len()];
        for name in named {
            let mut hook: Option<&ProfileHook> = None;
            for h in &doc.hooks {
                if &h.name == name {
                    hook = Some(h);
                    break;
                }
            }
            let Some(hook) = hook else {
                return format!("capability {cap} names unknown hook {name}");
            };
            if hook.kind != "tracing" {
                return format!("capability {cap} hook {name} is not a tracing hook");
            }
            let mut member: Option<usize> = None;
            for (k, w) in wants.iter().enumerate() {
                if w.function == hook.function && w.attach == hook.attach {
                    member = Some(k);
                    break;
                }
            }
            let Some(member) = member else {
                return format!("capability {cap} hook {name} is not a function that {cap} traces");
            };
            let have = frozen_sig_types(&hook.signature, &hook.function);
            let want = frozen_sig_types(&wants[member].signature, &wants[member].function);
            if !have.has || !want.has || !frozen_types_equal(&have, &want) {
                return format!(
                    "capability {cap} hook {name}: the profile declares other arguments \
                     or another return type than the program reads"
                );
            }
            seen[member] = true;
        }
        for (j, w) in wants.iter().enumerate() {
            if !seen[j] {
                return format!(
                    "capability {cap}: the profile does not name the hook {}",
                    w.name
                );
            }
        }
    }
    String::new()
}

/// Attempt-hook selection: ok plus hook, else refusal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookSelection {
    /// True when a hook was selected.
    pub ok: bool,
    /// Refusal detail; empty on success.
    pub refusal: String,
    /// The selected hook (empty unless ok).
    pub hook: ProfileHook,
}

/// Select the attempt-trace hook of one profile.
///
/// The hook named by the attempt-trace capability wins;
/// otherwise the first tracepoint hook. Anything else
/// refuses: capture needs exactly one tracepoint site.
/// Shared by record admission and binding-aware selection
/// so both judge the same hook.
pub fn select_attempt_hook(profile: &Profile) -> HookSelection {
    let mut out = HookSelection::default();
    let mut want = "";
    for c in &profile.caps {
        if c.id == CAP_ATTEMPT_TRACE {
            if !c.hooks.is_empty() {
                want = &c.hooks[0];
            }
            break;
        }
    }
    if !want.is_empty() {
        for h in &profile.hooks {
            if h.name == want {
                if h.kind != "tracepoint" {
                    out.refusal = "attempt-trace hook is not a tracepoint".to_string();
                    return out;
                }
                out.ok = true;
                out.hook = h.clone();
                return out;
            }
        }
        out.refusal = "attempt-trace hook missing".to_string();
        return out;
    }
    for h in &profile.hooks {
        if h.kind == "tracepoint" {
            out.ok = true;
            out.hook = h.clone();
            return out;
        }
    }
    out.refusal = "no tracepoint hook".to_string();
    out
}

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
fn sig_types_equal(sig: &BtfFuncSig, fs: &FrozenSig) -> bool {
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

/// True when two frozen spellings name the same types.
fn frozen_types_equal(left: &FrozenSig, right: &FrozenSig) -> bool {
    if left.ret != right.ret {
        return false;
    }
    if left.params.len() != right.params.len() {
        return false;
    }
    for (i, p) in left.params.iter().enumerate() {
        if *p != right.params[i] {
            return false;
        }
    }
    true
}

/// First address-typedef width refusal, else "".
///
/// Every phys_addr_t, size_t, and dma_addr_t parameter
/// must resolve to 64 bits on the supported shape.
fn sig_width_refusal(hook: &str, sig: &BtfFuncSig) -> String {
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
const CANNOT_RUN: &str = "so this source cannot run here";

/// A live refusal under a profile that the user named: another profile may
/// still fit this kernel.
pub fn under_named_profile(words: &str) -> String {
    words.replacen(CANNOT_RUN, &format!("{CANNOT_RUN} with this profile"), 1)
}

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
fn live_refuse(reason: String) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: false,
        code: String::new(),
        evidence: Vec::new(),
    }
}

/// One unknown verdict: unreadable evidence, with the reason.
fn live_unknown(reason: String) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: true,
        code: String::new(),
        evidence: Vec::new(),
    }
}

/// One coded refusal verdict: not ok, known, with the code.
fn live_refuse_code(reason: String, code: &str) -> LiveVerdict {
    LiveVerdict {
        ok: false,
        reason,
        unknown: false,
        code: code.to_string(),
        evidence: Vec::new(),
    }
}

/// One coded unknown verdict: unreadable evidence, with the code.
fn live_unknown_code(reason: String, code: &str) -> LiveVerdict {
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
            "BTF absent (kernel built without BTF)".to_string(),
            "btf-absent-unknown",
        );
    }
    if st == EVIDENCE_DENIED {
        return live_unknown_code("BTF denied (privilege)".to_string(), "btf-denied");
    }
    match read_host_file(
        &join_root(&reader.root, "/sys/kernel/btf/vmlinux"),
        "btf",
        MAX_NARROW_BTF_BYTES,
    ) {
        Ok(bytes) => *btf = bytes,
        Err(e) => {
            if e.code == E_TOO_BIG {
                return live_unknown_code(
                    format!("BTF too large (over {} bytes)", MAX_NARROW_BTF_BYTES),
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
/// virtio function the listing also shows whether the
/// kernel image holds virtio at all.
fn live_kallsyms_split(reader: &EvidenceReader, hook: &str, function: &str) -> LiveVerdict {
    let is_virtio = |name: &str| name.starts_with("virtqueue_") || name.starts_with("vring_");
    let outside = |plain: String| {
        if is_virtio(function) {
            format!(
                "{hook}: virtio is a module or not present on this kernel (no {function} \
                 in the kernel's own BTF), so virtio DMA paths are not measured"
            )
        } else {
            plain
        }
    };
    let base = format!("{hook}: function {function} not found");
    if file_state(reader, "/proc/kallsyms") != EVIDENCE_OK {
        return live_refuse_code(base, "btf-hook-missing");
    }
    let text = match read_evidence(reader, "/proc/kallsyms", MAX_KALLSYMS_BYTES) {
        Ok(raw) => bytes_to_text(&raw),
        Err(_) => return live_refuse_code(base, "btf-hook-missing"),
    };
    let present = |symbol: &str, field: &str| {
        let plain = format!("{hook}: function {function} present but not in BTF ({symbol})");
        // A module's symbols end with its name in brackets.
        let reason = if field.contains("\t[") {
            outside(plain)
        } else {
            plain
        };
        live_refuse_code(reason, "btf-hook-not-in-btf")
    };
    let mut clone: Option<(String, &str)> = None;
    let mut virtio_built_in = false;
    for line in text.split('\n') {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 3 {
            continue;
        }
        let sym = kallsyms_symbol(fields[2]);
        virtio_built_in |= is_virtio(&sym) && !fields[2].contains("\t[");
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
    let absent = format!("{hook}: function {function} absent from this kernel");
    live_refuse_code(
        if virtio_built_in {
            absent
        } else {
            outside(absent)
        },
        "btf-hook-absent",
    )
}

/// One item's display name: S.F, or S for a type target.
fn layout_display(item: &ProfileLayout) -> String {
    if item.target == "type" {
        return item.struct_name.clone();
    }
    format!("{}.{}", item.struct_name, item.field_name)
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

/// Check one capability's layouts against raw BTF.
///
/// Every item naming `cap_id` resolves through the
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
    layouts: &[ProfileLayout],
    cap_id: &str,
    evidence: &mut Vec<String>,
) -> LiveVerdict {
    for item in layouts {
        if item.capability != cap_id {
            continue;
        }
        let disp = layout_display(item);
        if item.target == "type" {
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
                let r = resolve_btf_type(btf, &item.struct_name, want);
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
                    format!("type {}: {nfound} definitions disagree", item.struct_name),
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
            let skip = item.type_kind == "struct" || item.type_kind == "union";
            let v = core_apply_resolved(
                disp,
                &agreed,
                &item.type_kind,
                item.bit_size,
                item.optional,
                evidence,
                false,
                skip,
            );
            if !v.ok {
                return v;
            }
        } else {
            let r = if item.target == "enumerator" {
                resolve_btf_enumerator(btf, &item.struct_name, &item.field_name)
            } else {
                resolve_btf_member(btf, &item.struct_name, &item.field_name)
            };
            let v = core_apply_resolved(
                disp,
                &r,
                &item.type_kind,
                item.bit_size,
                item.optional,
                evidence,
                item.target != "enumerator",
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

/// Verify one capability's live interfaces under reader.
///
/// Reads host BTF only when a tracing hook or a copy
/// layout needs it, then checks the capability's
/// declared hooks against the live kernel: the first
/// tracepoint-kind hook's format must read and its
/// layout must probe (offsets are probed live, never
/// pinned against recorded text; the id file is
/// best-effort, mirroring record, which never reads it),
/// every tracing hook's
/// frozen signature (or any recorded alternate) must
/// spell exactly the live BTF prototype, every layout item
/// naming this capability must match in kind and size (except
/// a struct or union type size, which CO-RE relocates), a present
/// kernel.ftrace_enabled
/// must read 1 (absent draws no conclusion),
/// and every traced function must match exactly one
/// available_filter_functions first token (read under
/// the probed tracefs root; none or several refuse). A
/// capability naming no tracepoint hook falls back to
/// the doc's first tracepoint site only for
/// attempt-trace, one with no tracing hooks skips the
/// filter list, so tracing-only caps never depend on
/// tracefs layout and tracepoint-only caps never depend
/// on ftrace. Never fails: unreadable evidence reports
/// unknown, everything else reports its own refusal.
pub fn verify_live_cap(reader: &EvidenceReader, profile: &Profile, cap_id: &str) -> LiveVerdict {
    let mut cap: Option<&ProfileCapability> = None;
    for c in &profile.caps {
        if c.id == cap_id {
            cap = Some(c);
            break;
        }
    }
    let Some(cap) = cap else {
        return live_refuse(format!("{cap_id}: capability not declared"));
    };
    let mut btf: Vec<u8> = Vec::new();
    let mut site: Option<&ProfileHook> = None;
    for name in &cap.hooks {
        for h in &profile.hooks {
            if &h.name == name {
                if h.kind == "tracepoint" {
                    site = Some(h);
                }
                break;
            }
        }
        if site.is_some() {
            break;
        }
    }
    if site.is_none() && cap_id == "attempt-trace" {
        // Mirror select_attempt_hook: attempt-trace naming
        // no tracepoint hook still proves the doc's first
        // tracepoint site when the doc carries one.
        // Tracing-only capabilities never fall back: they
        // must not depend on tracefs layout.
        for h in &profile.hooks {
            if h.kind == "tracepoint" {
                site = Some(h);
                break;
            }
        }
    }
    if let Some(site) = site {
        if site.kind == "tracepoint" && !hook_site_paths_agree(site) {
            return live_refuse(format!("hook {} paths disagree with its site", site.name));
        }
        let tprobe = probe_tracefs(reader);
        let id_probe = tracefs_translate(&tprobe, &site.id_path);
        let fmt_probe = tracefs_translate(&tprobe, &site.format_path);
        let istate = file_state(reader, &id_probe);
        if istate == EVIDENCE_ABSENT {
            return live_refuse(format!("tracepoint {} id absent", site.name));
        }
        if istate == EVIDENCE_DENIED {
            return live_unknown(format!("tracepoint {} id denied (privilege)", site.name));
        }
        if read_host_file(
            &join_root(&reader.root, &id_probe),
            "id",
            MAX_NARROW_FORMAT_BYTES,
        )
        .is_err()
        {
            return live_refuse(format!("tracepoint {} id unreadable", site.name));
        }
        let fstate = file_state(reader, &fmt_probe);
        if fstate == EVIDENCE_ABSENT {
            return live_refuse(format!("tracepoint {} absent", site.name));
        }
        if fstate == EVIDENCE_DENIED {
            return live_unknown(format!("tracepoint {} denied (privilege)", site.name));
        }
        let form = match read_host_file(
            &join_root(&reader.root, &fmt_probe),
            "format",
            MAX_NARROW_FORMAT_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(e) => {
                return live_unknown(format!("tracepoint {} unreadable: {e}", site.name));
            }
        };
        let probe = probe_trace_offsets(&form);
        if !probe.ok {
            return live_refuse(format!("layout: {}", probe.message));
        }
    }
    let mut needs_btf = false;
    for name in &cap.hooks {
        for h in &profile.hooks {
            if &h.name == name {
                if h.kind == "tracing" {
                    needs_btf = true;
                }
                break;
            }
        }
        if needs_btf {
            break;
        }
    }
    for l in &profile.layouts {
        if l.capability == cap_id {
            needs_btf = true;
            break;
        }
    }
    if needs_btf {
        let bread = read_live_btf(reader, &mut btf);
        if !bread.ok {
            return bread;
        }
    }
    let mut want_names: Vec<&str> = Vec::new();
    let mut want_fns: Vec<&str> = Vec::new();
    for name in &cap.hooks {
        let mut hook: Option<&ProfileHook> = None;
        for h in &profile.hooks {
            if &h.name == name {
                hook = Some(h);
                break;
            }
        }
        let Some(hook) = hook else {
            return live_refuse(format!("{}: hook {name} missing", cap.id));
        };
        if hook.kind != "tracing" {
            continue;
        }
        let fsig = frozen_sig_types(&hook.signature, &hook.function);
        if !fsig.has {
            return live_refuse(format!(
                "{}: the profile's signature for this function cannot be read",
                hook.name
            ));
        }
        let mut alts: Vec<FrozenSig> = Vec::new();
        for a in &hook.signature_alt {
            let an = frozen_sig_types(a, &hook.function);
            if !an.has {
                return live_refuse(format!(
                    "{}: the profile's other signature for this function cannot be read",
                    hook.name
                ));
            }
            alts.push(an);
        }
        let sig = read_btf_func_sig(&btf, &hook.function);
        if !sig.ok {
            let scode = classify_btf_message(&sig.message);
            if !scode.is_empty() {
                return live_unknown_code(format!("{}: {}", hook.name, sig.message), &scode);
            }
            let missing = format!("function {} not found", hook.function);
            if sig.message == missing {
                return live_kallsyms_split(reader, &hook.name, &hook.function);
            }
            return live_refuse(format!("{}: {}", hook.name, sig.message));
        }
        let wref = sig_width_refusal(&hook.name, &sig);
        if !wref.is_empty() {
            return live_refuse_code(wref, "signature-width");
        }
        let mut hit = sig_types_equal(&sig, &fsig);
        for a in &alts {
            if sig_types_equal(&sig, a) {
                hit = true;
                break;
            }
        }
        if !hit {
            let mut suffix = String::new();
            let plive = read_btf_func_proto(&btf, &hook.function);
            if plive.ok {
                suffix = format!(" (live: {})", plive.canonical);
            }
            return live_refuse_code(
                format!(
                    "{}: this kernel's function takes other arguments or returns another \
                     type, {CANNOT_RUN}{suffix}",
                    hook.name
                ),
                "signature-mismatch",
            );
        }
        // The dmabuf iterator target resolves by BTF ID at
        // load; it is never an ftrace site, so BTF
        // presence plus the signature verified above is
        // the whole leg — it must not join the
        // available_filter_functions want list.
        if hook.function != "bpf_iter_dmabuf" {
            want_names.push(&hook.name);
            want_fns.push(&hook.function);
        }
    }
    let mut layout_lines: Vec<String> = Vec::new();
    let mut core = verify_core_layouts(&btf, &profile.layouts, cap_id, &mut layout_lines);
    if !core.ok {
        core.evidence = layout_lines;
        return core;
    }
    if !want_fns.is_empty() {
        let fstate = read_ftrace_enabled(reader);
        if fstate.value == "0" {
            return live_refuse_code(
                "kernel.ftrace_enabled is 0 (function tracing disabled)".to_string(),
                "ftrace-disabled",
            );
        }
        if fstate.value == "denied" {
            return live_unknown_code("kernel.ftrace_enabled denied".to_string(), "ftrace-unknown");
        }
        if fstate.value == "malformed" {
            return live_unknown_code(
                format!(
                    "kernel.ftrace_enabled unreadable: {}",
                    read_ftrace_text(reader)
                ),
                "ftrace-unknown",
            );
        }
        let tprobe = probe_tracefs(reader);
        let fpath = tracefs_translate(&tprobe, "/sys/kernel/tracing/available_filter_functions");
        let lstate = file_state(reader, &fpath);
        if lstate == EVIDENCE_ABSENT {
            return live_refuse(
                "available_filter_functions absent (kernel built without ftrace)".to_string(),
            );
        }
        if lstate == EVIDENCE_DENIED {
            return live_unknown("available_filter_functions denied (privilege)".to_string());
        }
        let listed = match read_host_file(
            &join_root(&reader.root, &fpath),
            "filter functions",
            MAX_FILTER_FUNCS_BYTES,
        ) {
            Ok(bytes) => bytes,
            Err(e) => {
                return live_unknown(format!("available_filter_functions unreadable: {e}"));
            }
        };
        let text = bytes_to_text(&listed);
        let lines: Vec<&str> = text.split('\n').collect();
        for (i, want_fn) in want_fns.iter().enumerate() {
            let mut count = 0;
            for line in &lines {
                if filter_line_counts(line, want_fn) {
                    count += 1;
                }
            }
            if count == 0 {
                return live_refuse(format!(
                    "{}: function {want_fn} not listed in available_filter_functions",
                    want_names[i]
                ));
            }
            if count >= 2 {
                return live_refuse_code(
                    format!(
                        "{}: hook {want_fn} ambiguous ({count} available_filter_functions lines)",
                        want_names[i]
                    ),
                    "hook-ambiguous",
                );
            }
        }
    }
    LiveVerdict {
        ok: true,
        reason: String::new(),
        unknown: false,
        code: String::new(),
        evidence: layout_lines,
    }
}

/// Verify every named capability's live interfaces under a reader.
///
/// Checks each capability in order; the first refusal or
/// unknown wins. All verified yields ok with an empty
/// reason. Either way the returned verdict carries every
/// checked layout line so far.
pub fn verify_live_interfaces_with_reader(
    reader: &EvidenceReader,
    profile: &Profile,
    caps: &[String],
) -> LiveVerdict {
    let mut lines: Vec<String> = Vec::new();
    for cap in caps {
        let mut v = verify_live_cap(reader, profile, cap);
        for e in v.evidence.drain(..) {
            lines.push(e);
        }
        if !v.ok {
            v.evidence = lines;
            return v;
        }
    }
    LiveVerdict {
        ok: true,
        reason: String::new(),
        unknown: false,
        code: String::new(),
        evidence: lines,
    }
}

/// Verify every named capability's live interfaces from a root path.
///
/// Opens the evidence reader (live host for "", else
/// the fixture's meta, denied list included) and
/// delegates. An unopenable root reports unknown.
pub fn verify_live_interfaces(root: &str, profile: &Profile, caps: &[String]) -> LiveVerdict {
    match open_evidence_reader(root) {
        Ok(reader) => verify_live_interfaces_with_reader(&reader, profile, caps),
        Err(e) => live_unknown(format!("evidence root unusable: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER_SHAPE: &str = "this kernel's function takes other arguments or returns \
                               another type, so this source cannot run here";
    use crate::platform::evidence::detect_environment;
    use crate::platform::reader::{open_evidence_reader, read_host_file};
    use crate::platform::test_support::{capabilities_fixture, gate_fixture, repo_root};

    fn fx(name: &str) -> String {
        capabilities_fixture(name)
    }

    fn profiles_dir() -> String {
        repo_root()
            .join("profiles")
            .to_str()
            .expect("repo path must be UTF-8")
            .to_string()
    }

    fn fixture(path: &str) -> String {
        repo_root()
            .join(path)
            .to_str()
            .expect("repo path must be UTF-8")
            .to_string()
    }

    fn minimal_doc() -> String {
        "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
         \"status\":\"reference-unvalidated\",\"identity\":{\"arch\":\"x86_64\",\
         \"min_kernel\":\"7.0\",\"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
         \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\"id_path\":\"/i\",\
         \"format_path\":\"/f\"}],\"capabilities\":[{\"id\":\"attempt-trace\",\
         \"status\":\"candidate\",\"hooks\":[\"h\"],\"reason\":\"r\"}]}"
            .to_string()
    }

    fn expect_reject(doc: &str) {
        let err = parse_profile_bytes(doc.as_bytes()).expect_err("document parses");
        assert!(!err.to_string().is_empty());
    }

    fn tracing_doc() -> String {
        "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
         \"status\":\"reference-unvalidated\",\"identity\":{\"arch\":\"x86_64\",\
         \"min_kernel\":\"7.0\",\"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
         \"hooks\":[{\"name\":\"fexit:swiotlb_tbl_map_single\",\
         \"kind\":\"tracing\",\"function\":\"swiotlb_tbl_map_single\",\
         \"attach\":\"fexit\",\"signature\":\"phys_addr_t swiotlb_tbl_map_single\
         (struct device *dev)\"}],\
         \"capabilities\":[{\"id\":\"mapping-lifecycle\",\
         \"status\":\"candidate\",\"hooks\":[\"fexit:swiotlb_tbl_map_single\"],\
         \"reason\":\"r\"}]}"
            .to_string()
    }

    #[test]
    fn parse_conversion_capability() {
        let doc =
            minimal_doc().replace("\"id\":\"attempt-trace\"", "\"id\":\"conversion-observe\"");
        let p = parse_profile_bytes(doc.as_bytes()).expect("parses");
        assert_eq!(p.caps.len(), 1);
        assert_eq!(p.caps[0].id, "conversion-observe");
    }

    fn note_doc(n: usize) -> String {
        let pad = "x".repeat(n);
        minimal_doc().replace(
            "\"revision\":\"r\"",
            &format!("\"revision\":\"r\",\"note\":\"{pad}\""),
        )
    }

    #[test]
    fn parse_source_note_700_ok() {
        // Twelve-field narrow notes need ~700 chars; the
        // 1024 cap admits them.
        let p = parse_profile_bytes(note_doc(700).as_bytes()).expect("parses");
        assert_eq!(p.identity.source.note.len(), 700);
    }

    #[test]
    fn parse_source_note_1025_rejects() {
        expect_reject(&note_doc(1025));
    }

    fn binding_doc(technology: &str, topology: &str) -> String {
        let mut doc = minimal_doc();
        doc.pop();
        doc.push_str(&format!(
            ",\"runtime_binding\":{{\"technology\":\"{technology}\",\"topology\":\"{topology}\"}}}}"
        ));
        doc
    }

    #[test]
    fn parse_runtime_binding_accepts_closed_pairs() {
        // The optional declaration parses with its exact
        // pair; absence parses empty and every shipped
        // document keeps parsing byte-identically.
        for (technology, topology) in [
            ("snp", ""),
            ("tdx", ""),
            ("snp", "hyperv-paravisor"),
            ("snp", "hyperv-host"),
            ("tdx", "hyperv-paravisor"),
            ("tdx", "hyperv-host"),
        ] {
            let p = parse_profile_bytes(binding_doc(technology, topology).as_bytes())
                .expect("declaration parses");
            assert_eq!(p.runtime_technology, technology);
            assert_eq!(p.runtime_topology, topology);
        }
        let p = parse_profile_bytes(minimal_doc().as_bytes()).expect("bare parses");
        assert!(p.runtime_technology.is_empty());
        assert!(p.runtime_topology.is_empty());
    }

    #[test]
    fn parse_runtime_binding_rejects_bad_shapes() {
        // Bad enums, duplicates, missing and extra members
        // all refuse like the status bad-enum.
        expect_reject(&binding_doc("bogus", ""));
        expect_reject(&binding_doc("snp", "bogus"));
        let mut doc = minimal_doc();
        doc.pop();
        doc.push_str(",\"runtime_binding\":{\"technology\":\"snp\"}}");
        expect_reject(&doc);
        let mut doc = minimal_doc();
        doc.pop();
        doc.push_str(
            ",\"runtime_binding\":{\"technology\":\"snp\",\"topology\":\"\",\"extra\":\"x\"}}",
        );
        expect_reject(&doc);
        let mut doc = minimal_doc();
        doc.pop();
        doc.push_str(
            ",\"runtime_binding\":{\"technology\":\"snp\",\"topology\":\"\"},\
             \"runtime_binding\":{\"technology\":\"snp\",\"topology\":\"\"}}",
        );
        expect_reject(&doc);
    }

    #[test]
    fn admitted_profiles_lack_conversion() {
        // Guard: no shipped profile declares conversion hooks
        // until kernel-source evidence admits them.
        let ps = load_profiles(&profiles_dir()).expect("loads");
        for p in &ps {
            for c in &p.caps {
                assert_ne!(c.id, "conversion-observe");
            }
        }
    }

    #[test]
    fn parse_minimal_ok() {
        let p = parse_profile_bytes(minimal_doc().as_bytes()).expect("parses");
        assert_eq!(p.profile_id, "t");
        assert_eq!(p.status, "reference-unvalidated");
        assert_eq!(p.identity.arch, "x86_64");
        assert_eq!(p.identity.min_major, 7);
        assert_eq!(p.identity.min_minor, 0);
        assert_eq!(p.identity.min_patch, 0);
        assert_eq!(p.hooks.len(), 1);
        assert!(!p.hooks[0].format_has);
        assert_eq!(p.caps.len(), 1);
        assert_eq!(p.notes.len(), 0);
    }

    #[test]
    fn parse_reference_file() {
        let ps = load_profiles(&profiles_dir()).expect("loads");
        // The manifest lists packaged documents last,
        // after the reference documents: the SNP
        // document holds its slot, then dma ordinary,
        // then buffers ordinary, then the TDX and
        // Hyper-V lifetimes documents in frozen order.
        assert_eq!(ps.len(), 10);
        assert_eq!(ps[2].profile_id, "linux-7.0.14-x86-lifetimes-snp");
        assert_eq!(ps[3].profile_id, "linux-7.0.14-x86-dma-ordinary");
        assert_eq!(ps[4].profile_id, "linux-7.0.14-x86-buffers-ordinary");
        assert_eq!(ps[5].profile_id, "linux-7.0.14-x86-lifetimes-tdx");
        assert_eq!(
            ps[6].profile_id,
            "linux-7.0.14-x86-lifetimes-hyperv-snp-paravisor"
        );
        assert_eq!(
            ps[7].profile_id,
            "linux-7.0.14-x86-lifetimes-hyperv-snp-host"
        );
        assert_eq!(
            ps[8].profile_id,
            "linux-7.0.14-x86-lifetimes-hyperv-tdx-paravisor"
        );
        assert_eq!(
            ps[9].profile_id,
            "linux-7.0.14-x86-lifetimes-hyperv-tdx-host"
        );
        assert_eq!(ps[2].status, "reference-unvalidated");
        assert_eq!(ps[0].profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(ps[0].status, "reference-unvalidated");
        assert_eq!(ps[0].hooks.len(), 9);
        assert_eq!(ps[0].caps.len(), 6);
        assert_eq!(ps[0].caps[3].id, "census");
        assert_eq!(ps[0].caps[3].status, "candidate");
        assert!(ps[0].caps[3].hooks.is_empty());
        assert_eq!(ps[0].caps[4].id, "mapping-inventory");
        assert_eq!(ps[0].caps[4].status, "candidate");
        assert!(ps[0].caps[4].hooks.is_empty());
        assert_eq!(ps[0].caps[5].id, "exposure-context");
        assert_eq!(ps[0].caps[5].status, "candidate");
        assert!(ps[0].caps[5].hooks.is_empty());
        assert_eq!(ps[0].notes.len(), 3);
        assert_eq!(ps[0].layouts.len(), 17);
        assert_eq!(ps[0].hooks[0].kind, "tracepoint");
        assert_eq!(ps[0].hooks[1].name, "fexit:swiotlb_tbl_map_single");
        assert_eq!(ps[0].hooks[1].signature_alt.len(), 1);
        // The 6plus reference reuses the same pins with a 6.0 floor.
        assert_eq!(ps[1].profile_id, "linux-x86_64-6plus-reference");
        assert_eq!(ps[1].status, "reference-unvalidated");
        assert_eq!(ps[1].identity.min_kernel, "6.0");
        assert_eq!(ps[1].hooks.len(), 9);
        assert_eq!(ps[1].layouts.len(), 17);
        assert_eq!(ps[1].hooks[1].signature_alt.len(), 1);
    }

    #[test]
    fn parse_narrow_test_file() {
        // The tool-minted narrow test doc carries the gate
        // shape (frozen tracing set, recorded format, CO-RE
        // layouts) with validated status, so the validated
        // selection path stays covered without a shipped
        // narrow profile.
        let ps = load_profiles(&fx("profiles-narrow-test")).expect("loads");
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(ps[1].profile_id, "test-narrow-validated");
        assert_eq!(ps[1].status, "validated");
        assert_eq!(ps[1].hooks.len(), 9);
        assert!(ps[1].hooks[0].format_has);
        assert_eq!(ps[1].caps.len(), 3);
        assert_eq!(ps[1].layouts.len(), 17);
    }

    #[test]
    fn gate_doc_tracing_caps_supported() {
        // The admission flip: the gate doc carries the frozen
        // tracing set with both extra caps supported. Names and
        // membership are pinned through the tool-minted test
        // doc; the freeze moves only by re-qualification of
        // every lane together.
        let ps = load_profiles(&fx("profiles-narrow-test")).expect("loads");
        assert_eq!(ps[1].profile_id, "test-narrow-validated");
        let want = [
            "fexit:swiotlb_tbl_map_single",
            "fentry:swiotlb_map",
            "fexit:swiotlb_map",
            "fentry:__swiotlb_tbl_unmap_single",
            "fentry:swiotlb_release_slots",
            "fentry:__swiotlb_sync_single_for_device",
            "fentry:__swiotlb_sync_single_for_cpu",
            "fentry:swiotlb_bounce",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(ps[1].hooks[i + 1].name, *w);
            assert_eq!(ps[1].hooks[i + 1].kind, "tracing");
            assert!(!ps[1].hooks[i + 1].signature.is_empty());
        }
        for c in &ps[1].caps {
            if c.id == "attempt-trace" {
                assert_eq!(c.status, "supported");
                assert_eq!(c.hooks.len(), 1);
            } else if c.id == "mapping-lifecycle" {
                assert_eq!(c.status, "supported");
                assert_eq!(c.hooks.len(), 5);
                assert_eq!(c.hooks[0], want[0]);
                assert_eq!(c.hooks[1], want[1]);
                assert_eq!(c.hooks[2], want[2]);
                assert_eq!(c.hooks[3], want[3]);
                assert_eq!(c.hooks[4], want[4]);
            } else if c.id == "copy-actual" {
                assert_eq!(c.status, "supported");
                assert_eq!(c.hooks.len(), 3);
                assert_eq!(c.hooks[0], want[5]);
                assert_eq!(c.hooks[1], want[6]);
                assert_eq!(c.hooks[2], want[7]);
            } else {
                panic!("unexpected capability {}", c.id);
            }
        }
    }

    #[test]
    fn parse_validated_file() {
        let ps = load_profiles(&fx("profiles-test")).expect("loads");
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].status, "validated");
        assert!(ps[0].hooks[0].format_has);
        assert_eq!(ps[0].hooks[0].format_text.len(), 144);
    }

    #[test]
    fn parse_bad_status() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\"status\":\"draft\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_bad_version() {
        expect_reject(
            "{\"schema_version\":\"0.2.0\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_unknown_key() {
        let doc0 = minimal_doc();
        let parts: Vec<&str> = doc0.split("}]}").collect();
        assert_eq!(parts.len(), 2);
        expect_reject(&format!("{},\"zzz\":1}}]}}", parts[0]));
    }

    #[test]
    fn parse_dup_key() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\"profile_id\":\"u\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_bad_profile_id() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"-lead\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_bad_min_kernel() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.x\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_short_min_kernel() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_bad_kind() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"kprobe\",\"id_path\":\"/i\",\
             \"format_path\":\"/f\"}],\"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_tracing_hook_ok() {
        let p = parse_profile_bytes(tracing_doc().as_bytes()).expect("parses");
        assert_eq!(p.hooks.len(), 1);
        assert_eq!(p.hooks[0].kind, "tracing");
        assert_eq!(p.hooks[0].function, "swiotlb_tbl_map_single");
        assert_eq!(p.hooks[0].attach, "fexit");
        assert!(!p.hooks[0].signature.is_empty());
        assert!(!p.hooks[0].format_has);
    }

    #[test]
    fn page_coherent_dma_profile_keeps_exactly_the_page_and_alloc_hooks() {
        let path = include_bytes!("../../profiles/linux-7.0.14-x86-dma-ordinary.json");
        let mut profile = parse_profile_bytes(path).expect("frozen profile parses");
        let caps = vec!["dma-paths".to_string()];
        let full_targets = [
            "fentry:dma_map_page_attrs",
            "fexit:dma_map_page_attrs",
            "fentry:dma_unmap_page_attrs",
            "fentry:dma_alloc_attrs",
            "fexit:dma_alloc_attrs",
            "fentry:dma_free_attrs",
        ];
        let cap = profile.caps.iter_mut().find(|c| c.id == caps[0]).unwrap();
        cap.hooks
            .retain(|name| full_targets.contains(&name.as_str()));
        assert_eq!(cap.hooks.len(), 6);
        assert!(tracing_gap(&profile, &caps).contains("does not name the hook"));

        profile.profile_id = crate::capture::dma::DMA_PAGE_PROFILE.into();
        assert_eq!(tracing_gap(&profile, &caps), "");
        let bundled = parse_profile_bytes(include_bytes!(
            "../../profiles/explicit/linux-x86-64-dma-page-coherent.json"
        ))
        .expect("bundled reference parses");
        assert_eq!(bundled.profile_id, profile.profile_id);
        assert_eq!(tracing_gap(&bundled, &caps), "");
        assert!(!include_str!("../../profiles/manifest.txt").contains(&bundled.profile_id));
        let cap = profile.caps.iter_mut().find(|c| c.id == caps[0]).unwrap();
        cap.hooks.retain(|name| name != "fexit:dma_map_page_attrs");
        assert!(tracing_gap(&profile, &caps).contains("fexit:dma_map_page_attrs"));

        let cap = profile.caps.iter_mut().find(|c| c.id == caps[0]).unwrap();
        cap.hooks.push("fexit:dma_map_page_attrs".into());
        cap.hooks.push("fentry:dma_map_sg_attrs".into());
        assert!(tracing_gap(&profile, &caps).contains("is not a function that"));
    }

    #[test]
    fn parse_tracing_missing_signature_rejects() {
        let doc = tracing_doc().replace(
            ",\"signature\":\"phys_addr_t swiotlb_tbl_map_single(struct device *dev)\"",
            "",
        );
        expect_reject(&doc);
    }

    #[test]
    fn parse_tracing_bad_attach_rejects() {
        let doc = tracing_doc().replace("\"attach\":\"fexit\"", "\"attach\":\"kprobe\"");
        expect_reject(&doc);
    }

    #[test]
    fn parse_tracing_with_format_path_rejects() {
        let doc = tracing_doc().replace(
            "\"attach\":\"fexit\"",
            "\"attach\":\"fexit\",\"format_path\":\"/f\"",
        );
        expect_reject(&doc);
    }

    #[test]
    fn parse_tracepoint_with_function_rejects() {
        let doc = minimal_doc().replace(
            "\"format_path\":\"/f\"",
            "\"format_path\":\"/f\",\"function\":\"swiotlb_bounce\"",
        );
        expect_reject(&doc);
    }

    #[test]
    fn parse_dup_hook() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\"id_path\":\"/i\",\
             \"format_path\":\"/f\"},{\"name\":\"h\",\"kind\":\"tracepoint\",\
             \"id_path\":\"/i2\",\"format_path\":\"/f2\"}],\"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_dangling_ref() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[{\"id\":\"attempt-trace\",\"status\":\"candidate\",\
             \"hooks\":[\"nope\"],\"reason\":\"r\"}]}",
        );
    }

    #[test]
    fn parse_dup_cap() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[{\"id\":\"attempt-trace\",\"status\":\"candidate\",\
             \"hooks\":[],\"reason\":\"r\"},{\"id\":\"attempt-trace\",\
             \"status\":\"unsupported\",\"hooks\":[],\"reason\":\"s\"}]}",
        );
    }

    #[test]
    fn parse_bad_cap_id() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[{\"id\":\"trace-all\",\"status\":\"candidate\",\
             \"hooks\":[],\"reason\":\"r\"}]}",
        );
    }

    #[test]
    fn parse_bad_cap_status() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[{\"id\":\"attempt-trace\",\"status\":\"maybe\",\
             \"hooks\":[],\"reason\":\"r\"}]}",
        );
    }

    #[test]
    fn parse_missing_field() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[],\
             \"capabilities\":[{\"id\":\"attempt-trace\",\"status\":\"candidate\",\
             \"hooks\":[]}]}",
        );
    }

    #[test]
    fn parse_trailing_data() {
        expect_reject(&(minimal_doc() + "x"));
    }

    #[test]
    fn parse_format_type() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\"id_path\":\"/i\",\
             \"format_path\":\"/f\",\"format_text\":123}],\"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_overlong_name() {
        let name = "n".repeat(129);
        expect_reject(&format!(
            "{{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
                 \"status\":\"reference-unvalidated\",\
                 \"identity\":{{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
                 \"source\":{{\"origin\":\"o\",\"revision\":\"r\"}}}},\
                 \"hooks\":[{{\"name\":\"{name}\",\"kind\":\"tracepoint\",\
                 \"id_path\":\"/i\",\"format_path\":\"/f\"}}],\
                 \"capabilities\":[]}}"
        ));
    }

    #[test]
    fn parse_hook_path_traversal() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\
             \"id_path\":\"/../outside/id\",\"format_path\":\"/f\"}],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_hook_path_dot() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\"id_path\":\"/i\",\
             \"format_path\":\"/a/./b\"}],\"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_hook_path_relative() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\
             \"id_path\":\"relative/id\",\"format_path\":\"/f\"}],\
             \"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_hook_path_nul() {
        expect_reject(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\
             \"hooks\":[{\"name\":\"h\",\"kind\":\"tracepoint\",\"id_path\":\"/i\",\
             \"format_path\":\"/f\\u0000ignored\"}],\"capabilities\":[]}",
        );
    }

    #[test]
    fn parse_empty_note_ok() {
        let doc0 = minimal_doc();
        let parts: Vec<&str> = doc0.split("}]}").collect();
        assert_eq!(parts.len(), 2);
        let p = parse_profile_bytes(format!("{}}}],\"notes\":[\"\"]}}", parts[0]).as_bytes())
            .expect("parses");
        assert_eq!(p.notes.len(), 1);
        assert_eq!(p.notes[0], "");
    }

    #[test]
    fn parse_too_many_hooks() {
        let mut doc = String::from(
            "{\"schema_version\":\"0.1.3\",\"profile_id\":\"t\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{\"origin\":\"o\",\"revision\":\"r\"}},\"hooks\":[",
        );
        for i in 0..33 {
            if i != 0 {
                doc += ",";
            }
            doc += &format!(
                "{{\"name\":\"h{i}\",\"kind\":\"tracepoint\",\
                 \"id_path\":\"/i\",\"format_path\":\"/f\"}}"
            );
        }
        doc += "],\"capabilities\":[]}";
        expect_reject(&doc);
    }

    #[test]
    fn parse_signature_alt_ok() {
        let doc = tracing_doc().replace(
            "\"attach\":\"fexit\"",
            "\"attach\":\"fexit\",\"signature_alt\":[\"x\",\"y\"]",
        );
        let p = parse_profile_bytes(doc.as_bytes()).expect("parses");
        assert_eq!(p.hooks[0].signature_alt.len(), 2);
        assert_eq!(p.hooks[0].signature_alt[0], "x");
        assert_eq!(p.hooks[0].signature_alt[1], "y");
    }

    #[test]
    fn parse_signature_alt_empty_rejects() {
        let doc = tracing_doc().replace(
            "\"attach\":\"fexit\"",
            "\"attach\":\"fexit\",\"signature_alt\":[\"\"]",
        );
        expect_reject(&doc);
    }

    #[test]
    fn parse_signature_alt_too_many_rejects() {
        let doc = tracing_doc().replace(
            "\"attach\":\"fexit\"",
            "\"attach\":\"fexit\",\"signature_alt\":[\"a\",\"b\",\"c\",\"d\",\"e\"]",
        );
        expect_reject(&doc);
    }

    #[test]
    fn parse_signature_alt_on_tracepoint_rejects() {
        let doc = minimal_doc().replace(
            "\"format_path\":\"/f\"",
            "\"format_path\":\"/f\",\"signature_alt\":[\"x\"]",
        );
        expect_reject(&doc);
    }

    fn live_doc_with_layouts(layouts_json: &str) -> String {
        let doc0 = live_ref_doc();
        let parts: Vec<&str> = doc0.split("}]}").collect();
        format!("{}}}],\"layouts\":[{layouts_json}]}}", parts[0])
    }

    #[test]
    fn parse_other_versions_reject() {
        parse_profile_bytes(minimal_doc().as_bytes()).expect("parses");
        for bad in ["0.1.0", "0.1.1", "0.1.2", "0.1.4", "0.2.0", ""] {
            expect_reject(&minimal_doc().replace(PROFILE_SCHEMA_VERSION, bad));
        }
    }

    #[test]
    fn another_format_is_named_with_what_to_do() {
        let refusal = |version: &str| {
            parse_profile_bytes(
                minimal_doc()
                    .replace(PROFILE_SCHEMA_VERSION, version)
                    .as_bytes(),
            )
            .expect_err("refused")
        };
        for version in ["0.1.1", "0.1.2"] {
            let err = refusal(version);
            assert_eq!(err.what, "schema_version");
            assert_eq!(
                err.message,
                format!(
                    "profile format {version} is not read, only 0.1.3; \
                     write the profile again from a shipped one"
                )
            );
        }
        for version in ["", "0.1.1 x", "11111111111111111"] {
            let err = refusal(version);
            assert!(
                err.message
                    .starts_with("profile format unknown is not read"),
                "{}",
                err.message
            );
        }
    }

    #[test]
    fn parse_layouts_ok() {
        let doc = live_doc_with_layouts(
            "{\"capability\":\"copy-actual\",\"target\":\"field\",\
             \"struct\":\"io_tlb_pool\",\"field\":\"start\",\
             \"type_kind\":\"int\",\"bit_size\":64,\"optional\":false},\
             {\"capability\":\"mapping-lifecycle\",\"target\":\"type\",\
             \"struct\":\"mvt_dev\",\
             \"type_kind\":\"struct\",\"bit_size\":6144,\"optional\":true},\
             {\"capability\":\"attempt-trace\",\"target\":\"enumerator\",\
             \"struct\":\"mvt_e64\",\"field\":\"MVT_BIG\",\
             \"type_kind\":\"enum\",\"bit_size\":64,\"optional\":false}",
        );
        let p = parse_profile_bytes(doc.as_bytes()).expect("parses");
        assert_eq!(p.layouts.len(), 3);
        assert_eq!(p.schema_version, PROFILE_SCHEMA_VERSION);
        assert_eq!(p.layouts[0].capability, "copy-actual");
        assert_eq!(p.layouts[0].target, "field");
        assert_eq!(p.layouts[0].type_kind, "int");
        assert_eq!(p.layouts[0].bit_size, 64);
        assert!(!p.layouts[0].optional);
        assert_eq!(p.layouts[1].target, "type");
        assert_eq!(p.layouts[1].field_name, "");
        assert!(p.layouts[1].optional);
        assert_eq!(p.layouts[2].target, "enumerator");
        assert_eq!(p.layouts[2].field_name, "MVT_BIG");
    }

    #[test]
    fn parse_layouts_rejects() {
        // bit_offset is not a layout key.
        expect_reject(&live_doc_with_layouts(
            "{\"capability\":\"copy-actual\",\"target\":\"field\",\
                 \"struct\":\"s\",\"field\":\"f\",\"type_kind\":\"int\",\
                 \"bit_size\":8,\"bit_offset\":0,\"optional\":false}",
        ));
        // type_kind is required.
        expect_reject(&live_doc_with_layouts(
            "{\"capability\":\"copy-actual\",\"target\":\"field\",\
                 \"struct\":\"s\",\"field\":\"f\",\
                 \"bit_size\":8,\"optional\":false}",
        ));
        // At most 64 items.
        let mut items = String::new();
        for i in 0..65 {
            if i > 0 {
                items += ",";
            }
            items += &format!(
                "{{\"capability\":\"copy-actual\",\"target\":\"field\",\
                 \"struct\":\"s\",\"field\":\"f{i}\",\
                 \"type_kind\":\"int\",\"bit_size\":8,\"optional\":false}}"
            );
        }
        expect_reject(&live_doc_with_layouts(&items));
        // An item names its capability and target.
        expect_reject(&live_doc_with_layouts(
            "{\"struct\":\"s\",\"field\":\"f\",\
                 \"bit_offset\":0,\"bit_size\":64}",
        ));
        // A type target omits field.
        expect_reject(&live_doc_with_layouts(
            "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"s\",\"field\":\"f\",\"type_kind\":\"struct\",\
                 \"bit_size\":64,\"optional\":false}",
        ));
        // bit_size starts at 1.
        expect_reject(&live_doc_with_layouts(
            "{\"capability\":\"copy-actual\",\"target\":\"field\",\
                 \"struct\":\"s\",\"field\":\"f\",\"type_kind\":\"int\",\
                 \"bit_size\":0,\"optional\":false}",
        ));
        // Duplicates name layouts and duplicate.
        let err = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"field\",\
                 \"struct\":\"s\",\"field\":\"f\",\"type_kind\":\"int\",\
                 \"bit_size\":8,\"optional\":false},\
                 {\"capability\":\"copy-actual\",\"target\":\"field\",\
                 \"struct\":\"s\",\"field\":\"f\",\"type_kind\":\"int\",\
                 \"bit_size\":8,\"optional\":true}",
            )
            .as_bytes(),
        )
        .expect_err("duplicate layouts parse");
        assert!(err.to_string().contains("layouts"));
        assert!(err.to_string().contains("duplicate"));
    }

    fn expect_manifest_reject(name: &str, needle: &str) {
        let err = load_profiles(&fx(name)).expect_err("manifest loads");
        assert!(
            err.to_string().contains(needle),
            "error {err} names {needle}"
        );
    }

    #[test]
    fn manifest_empty() {
        let ps = load_profiles(&fx("profiles-empty")).expect("loads");
        assert_eq!(ps.len(), 0);
    }

    #[test]
    fn manifest_blank() {
        expect_manifest_reject("profiles-bad-manifest-blank", "manifest");
    }

    #[test]
    fn manifest_dup() {
        expect_manifest_reject("profiles-bad-manifest-dup", "manifest");
    }

    #[test]
    fn manifest_escape() {
        expect_manifest_reject("profiles-bad-manifest-escape", "manifest");
    }

    #[test]
    fn manifest_bad_doc() {
        expect_manifest_reject("profiles-bad-doc", "bad.json");
    }

    #[test]
    fn manifest_missing() {
        expect_manifest_reject("ordinary-7.0", "manifest.txt");
    }

    /// Every shipped file as (path under `profiles/`, bytes), sorted.
    fn shipped_files(dir: &std::path::Path, prefix: &str, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).expect("shipped dir") {
            let entry = entry.expect("entry");
            let name = format!("{prefix}{}", entry.file_name().to_str().expect("utf-8"));
            if !entry.file_type().expect("type").is_dir() {
                out.push((name, std::fs::read(entry.path()).expect("shipped file")));
            } else {
                shipped_files(&entry.path(), &format!("{name}/"), out);
            }
        }
        out.sort();
    }

    #[test]
    fn built_in_profiles_equal_the_shipped_files() {
        let mut shipped = Vec::new();
        shipped_files(std::path::Path::new(&profiles_dir()), "", &mut shipped);
        let mut built_in: Vec<(String, Vec<u8>)> = crate::platform::built_in_profiles::FILES
            .iter()
            .map(|(name, data)| (name.to_string(), data.to_vec()))
            .collect();
        built_in.sort();
        let names = |files: &[(String, Vec<u8>)]| -> Vec<String> {
            files.iter().map(|(name, _)| name.clone()).collect()
        };
        assert_eq!(names(&built_in), names(&shipped));
        for (ours, theirs) in built_in.iter().zip(&shipped) {
            assert!(ours == theirs, "{} differs", ours.0);
        }
    }

    #[test]
    fn explicit_profile_finds_ids_the_manifest_leaves_out() {
        let id = "linux-x86-64-dma-page-coherent";
        let built_in = crate::platform::built_in_profiles::DIR;
        for dir in [built_in, &profiles_dir()] {
            let docs = load_profiles(dir).expect("loads");
            let want = format!("{dir}/explicit/{id}.json");
            assert_eq!(super::explicit_profile(dir, &docs, id), want);
            // Manifest ids, files and unknown or unsafe words stay as given.
            for value in [
                "linux-x86_64-7.0-reference",
                "Cargo.toml",
                "no-such-profile",
                "../explicit/linux-x86-64-dma-page-coherent",
                "",
            ] {
                assert_eq!(super::explicit_profile(dir, &docs, value), value);
            }
            // A manifest entry with the same id wins.
            let mut named = docs[0].clone();
            named.profile_id = id.to_string();
            assert_eq!(super::explicit_profile(dir, &[named], id), id);
        }
    }

    #[test]
    fn built_in_digest_equals_packaged_digest() {
        let built_in =
            load_profiles(crate::platform::built_in_profiles::DIR).expect("built-in loads");
        let packaged = load_profiles(&profiles_dir()).expect("packaged loads");
        assert_eq!(built_in.len(), packaged.len());
        for (ours, theirs) in built_in.iter().zip(&packaged) {
            let name = format!("{}.json", ours.profile_id);
            let raw = std::fs::read(format!("{}/{name}", profiles_dir())).expect("file");
            assert_eq!(
                ours.sha256,
                crate::platform::hash::sha256_hex(&raw),
                "{name}"
            );
            assert_eq!(ours.sha256, theirs.sha256, "{name}");
            assert_eq!(ours.origin, "built-in");
            assert_eq!(theirs.origin, "directory");
        }
    }

    #[test]
    fn profiles_present_probes_presence() {
        assert!(profiles_present(&profiles_dir()));
        // Without a manifest it is broken, not absent.
        assert!(profiles_present(&fx("ordinary-7.0")));
        assert!(!profiles_present(&fx("no-such-dir")));
    }

    #[test]
    fn load_profiles_keeps_the_manifest_order() {
        // Packaged documents append last: the lifetimes
        // SNP document holds its slot, then dma ordinary,
        // then buffers ordinary, then the TDX and Hyper-V
        // lifetimes documents in frozen order.
        let profiles = load_profiles(&profiles_dir()).expect("loads");
        let ids: Vec<&str> = profiles.iter().map(|p| p.profile_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "linux-x86_64-7.0-reference",
                "linux-x86_64-6plus-reference",
                "linux-7.0.14-x86-lifetimes-snp",
                "linux-7.0.14-x86-dma-ordinary",
                "linux-7.0.14-x86-buffers-ordinary",
                "linux-7.0.14-x86-lifetimes-tdx",
                "linux-7.0.14-x86-lifetimes-hyperv-snp-paravisor",
                "linux-7.0.14-x86-lifetimes-hyperv-snp-host",
                "linux-7.0.14-x86-lifetimes-hyperv-tdx-paravisor",
                "linux-7.0.14-x86-lifetimes-hyperv-tdx-host"
            ]
        );
    }

    #[test]
    fn dma_doc_transcribes_dm_trace_byte_equal() {
        // The packaged dma document's dma-paths hooks
        // transcribe the frozen TraceWant rows byte for
        // byte: names, functions, attaches, signatures.
        let profiles = load_profiles(&profiles_dir()).expect("loads");
        let doc = profiles
            .iter()
            .find(|doc| doc.profile_id == "linux-7.0.14-x86-dma-ordinary")
            .expect("dma doc packaged");
        assert_eq!(doc.status, "reference-unvalidated");
        let cap = doc
            .caps
            .iter()
            .find(|cap| cap.id == "dma-paths")
            .expect("dma-paths declared");
        let wants = dm_trace();
        assert_eq!(cap.hooks.len(), wants.len());
        for (i, want) in wants.iter().enumerate() {
            assert_eq!(cap.hooks[i], want.name, "hook order pins");
            let hook = doc
                .hooks
                .iter()
                .find(|hook| hook.name == want.name)
                .expect("hook packaged");
            assert_eq!(hook.kind, "tracing");
            assert_eq!(hook.function, want.function);
            assert_eq!(hook.attach, want.attach);
            assert_eq!(hook.signature, want.signature, "hook {}", want.name);
        }
        assert_eq!(tracing_gap(doc, &caps_of(&["dma-paths"])), "");
    }

    #[test]
    fn bf_trace_freeze() {
        // Nine rows over eight functions plus the iterator
        // target; exits ride first inside the attach order
        // the producer pins, and the iterator rides last.
        let wants = bf_trace();
        assert_eq!(wants.len(), 9);
        let names: Vec<&str> = wants.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "fexit:dma_heap_ioctl",
                "fexit:dma_buf_mmap_internal",
                "fexit:dma_buf_release",
                "fexit:dma_buf_map_attachment",
                "fexit:dma_buf_unmap_attachment",
                "fexit:dma_buf_dynamic_attach",
                "fentry:dma_heap_ioctl",
                "fentry:dma_buf_detach",
                "fentry:bpf_iter_dmabuf",
            ]
        );
    }

    #[test]
    fn buffers_doc_transcribes_bf_trace_byte_equal() {
        // The packaged buffers document's shared-buffers
        // hooks transcribe the frozen TraceWant rows byte
        // for byte: names, functions, attaches, signatures.
        // The five tracepoint hooks ride documentary (live
        // tracefs presence gates them, not the gap).
        let profiles = load_profiles(&profiles_dir()).expect("loads");
        let doc = profiles
            .iter()
            .find(|doc| doc.profile_id == "linux-7.0.14-x86-buffers-ordinary")
            .expect("buffers doc packaged");
        assert_eq!(doc.status, "reference-unvalidated");
        let cap = doc
            .caps
            .iter()
            .find(|cap| cap.id == "shared-buffers")
            .expect("shared-buffers declared");
        let wants = bf_trace();
        assert_eq!(cap.hooks.len(), wants.len());
        for (i, want) in wants.iter().enumerate() {
            assert_eq!(cap.hooks[i], want.name, "hook order pins");
            let hook = doc
                .hooks
                .iter()
                .find(|hook| hook.name == want.name)
                .expect("hook packaged");
            assert_eq!(hook.kind, "tracing");
            assert_eq!(hook.function, want.function);
            assert_eq!(hook.attach, want.attach);
            assert_eq!(hook.signature, want.signature, "hook {}", want.name);
        }
        assert_eq!(tracing_gap(doc, &caps_of(&["shared-buffers"])), "");
        // Thirteen sites, fourteen programs: eight tracing
        // programs plus five tracepoints plus the iterator.
        assert_eq!(doc.hooks.len(), 9 + 5 + 9);
        let tracepoints = doc
            .hooks
            .iter()
            .filter(|hook| hook.kind == "tracepoint" && hook.name.starts_with("dma_buf:"))
            .count();
        assert_eq!(tracepoints, 5);
    }

    #[test]
    fn event_only_buffers_profile_keeps_the_frozen_event_contract() {
        let doc = parse_profile_bytes(include_bytes!(
            "../../profiles/explicit/linux-7.0.14-x86-buffers-events-only.json"
        ))
        .expect("explicit profile parses");
        let caps = caps_of(&["shared-buffers"]);
        assert_eq!(doc.profile_id, BUFFERS_EVENTS_ONLY_PROFILE);
        assert_eq!(doc.status, "reference-unvalidated");
        assert_eq!(doc.caps.len(), 1);
        assert_eq!(doc.caps[0].hooks.len(), bf_trace().len() - 1);
        assert_eq!(tracing_gap(&doc, &caps), "");
        assert!(
            !load_profiles(&profiles_dir())
                .unwrap()
                .iter()
                .any(|p| p.profile_id == doc.profile_id)
        );
        let mut normal = doc.clone();
        normal.profile_id = "linux-7.0.14-x86-buffers-ordinary".to_string();
        assert!(
            tracing_gap(&normal, &caps).contains("does not name the hook fentry:bpf_iter_dmabuf")
        );
        let mut missing_event = doc;
        missing_event.caps[0]
            .hooks
            .retain(|hook| hook != "fexit:dma_buf_release");
        assert!(
            tracing_gap(&missing_event, &caps)
                .contains("does not name the hook fexit:dma_buf_release")
        );
    }

    #[test]
    fn select_reference_cover() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        let ps = load_profiles(&profiles_dir()).expect("loads");
        let d = select_profile(&env.kernel, &ps);
        assert!(!d.matched);
        assert!(d.has_profile);
        assert_eq!(d.profile.profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(
            d.reason,
            "profile linux-x86_64-7.0-reference covers this identity \
             but is reference-unvalidated",
        );
    }

    #[test]
    fn select_validated_match() {
        let r = open_evidence_reader(&fx("ready-validated")).expect("fixture opens");
        let env = detect_environment(&r);
        let ps = load_profiles(&fx("profiles-test")).expect("loads");
        let d = select_profile(&env.kernel, &ps);
        assert!(d.matched);
        assert!(d.has_profile);
        assert_eq!(d.profile.profile_id, "test-validated");
        assert_eq!(d.reason, "profile test-validated matched (validated)");
    }

    #[test]
    fn select_arch_mismatch() {
        let r = open_evidence_reader(&fx("arch-mismatch")).expect("fixture opens");
        let env = detect_environment(&r);
        let ps = load_profiles(&profiles_dir()).expect("loads");
        let d = select_profile(&env.kernel, &ps);
        assert!(!d.matched);
        assert!(!d.has_profile);
        assert!(d.reason.contains("no profile covers"));
    }

    #[test]
    fn select_68_covers_by_arch_not_version() {
        // The release is no gate: the first profile of the arch
        // covers a 6.8 kernel (still reference-unvalidated), and
        // the live checks decide what it can record.
        let r = open_evidence_reader(&fx("kernel-6.8")).expect("fixture opens");
        let env = detect_environment(&r);
        let ps = load_profiles(&profiles_dir()).expect("loads");
        let d = select_profile(&env.kernel, &ps);
        assert!(!d.matched);
        assert!(d.has_profile);
        assert_eq!(d.profile.profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(
            d.reason,
            "profile linux-x86_64-7.0-reference covers this identity \
             but is reference-unvalidated",
        );
    }

    #[test]
    fn select_empty() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        let ps = load_profiles(&fx("profiles-empty")).expect("loads");
        let d = select_profile(&env.kernel, &ps);
        assert!(!d.has_profile);
        assert_eq!(d.reason, "no profiles admitted");
    }

    #[test]
    fn select_unparseable_release_still_covers_by_arch() {
        let r = open_evidence_reader(&fx("malformed-release")).expect("fixture opens");
        let env = detect_environment(&r);
        let ps = load_profiles(&profiles_dir()).expect("loads");
        let d = select_profile(&env.kernel, &ps);
        assert!(d.has_profile);
        assert!(!d.reason.contains("unparseable"), "{}", d.reason);
    }

    fn frozen_hooks_json(wants: &[TraceWant]) -> String {
        // Hook array JSON rendered from frozen wants, in order.
        let mut out = String::new();
        for (i, w) in wants.iter().enumerate() {
            if i > 0 {
                out += ",";
            }
            out += &format!(
                "{{\"name\":\"{}\",\"kind\":\"tracing\",\"function\":\"{}\",\
                 \"attach\":\"{}\",\"signature\":\"{}\"}}",
                w.name, w.function, w.attach, w.signature
            );
        }
        out
    }

    fn frozen_hook_names_json(wants: &[TraceWant]) -> String {
        // Quoted hook-name list JSON from frozen wants, in order.
        let mut out = String::new();
        for (i, w) in wants.iter().enumerate() {
            if i > 0 {
                out += ",";
            }
            out += &format!("\"{}\"", w.name);
        }
        out
    }

    fn live_ref_doc() -> String {
        // One unbound reference doc with all five frozen hooks.
        //
        // No narrow note, so exact binding can never apply; the
        // live path verifies the tracing signatures plus
        // attachability instead. Lifecycle and copy declare
        // candidate, attempt declares supported with no hooks.
        format!(
            "{{\"schema_version\":\"0.1.3\",\"profile_id\":\"t-live\",\
             \"status\":\"reference-unvalidated\",\
             \"identity\":{{\"arch\":\"x86_64\",\"min_kernel\":\"7.0\",\
             \"source\":{{\"origin\":\"o\",\"revision\":\"r\"}}}},\
             \"hooks\":[\
             {{\"name\":\"swiotlb:swiotlb_bounced\",\"kind\":\"tracepoint\",\
             \"id_path\":\"/sys/kernel/tracing/events/swiotlb/\
             swiotlb_bounced/id\",\"format_path\":\"/sys/kernel/\
             tracing/events/swiotlb/swiotlb_bounced/format\"}},\
             {},{}\
             ],\"capabilities\":[{{\"id\":\"attempt-trace\",\
             \"status\":\"supported\",\"hooks\":[],\"reason\":\"r\"}},\
             {{\"id\":\"mapping-lifecycle\",\"status\":\"candidate\",\
             \"hooks\":[{}],\"reason\":\"r\"}},\
             {{\"id\":\"copy-actual\",\"status\":\"candidate\",\
             \"hooks\":[{}],\"reason\":\"r\"}}]}}",
            frozen_hooks_json(&lc_trace()),
            frozen_hooks_json(&cp_trace()),
            frozen_hook_names_json(&lc_trace()),
            frozen_hook_names_json(&cp_trace()),
        )
    }

    fn frozen_map_73() -> String {
        // Frozen 7.3 map signature: attrs arrives as a pointer.
        "phys_addr_t swiotlb_tbl_map_single(struct device *dev, \
         phys_addr_t orig_addr, size_t mapping_size, \
         unsigned int alloc_align_mask, \
         enum dma_data_direction dir, unsigned long *attrs)"
            .to_string()
    }

    fn live_doc_with_map_alt(alt: &str) -> String {
        // live_ref_doc plus one map signature_alt entry.
        let frozen70 = "phys_addr_t swiotlb_tbl_map_single(struct device *dev, \
         phys_addr_t orig_addr, size_t mapping_size, \
         unsigned int alloc_align_mask, \
         enum dma_data_direction dir, unsigned long attrs)";
        live_ref_doc().replace(
            &format!("\"signature\":\"{frozen70}\""),
            &format!("\"signature\":\"{frozen70}\",\"signature_alt\":[\"{alt}\"]"),
        )
    }

    fn seven_layouts_json() -> String {
        // The seven verified swiotlb member layouts as JSON.
        [
            ("io_tlb_pool", "start", "int", 64),
            ("io_tlb_pool", "nslabs", "int", 64),
            ("io_tlb_pool", "slots", "ptr", 64),
            ("io_tlb_slot", "orig_addr", "int", 64),
            ("io_tlb_slot", "alloc_size", "int", 64),
            ("device_dma_parameters", "min_align_mask", "int", 32),
            ("device", "dma_parms", "ptr", 64),
        ]
        .map(|(sname, fname, kind, size)| {
            layout_field("copy-actual", sname, fname, kind, size, false)
        })
        .join(",")
    }

    fn caps_of(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn verify_live_ok() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(
            &fx("kernel-38"),
            &doc,
            &caps_of(&["attempt-trace", "mapping-lifecycle"]),
        );
        assert!(v.ok);
        assert_eq!(v.reason, "");
    }

    #[test]
    fn hook_site_paths_agree_matrix() {
        fn hook(name: &str, id: &str, fmt: &str) -> ProfileHook {
            ProfileHook {
                name: name.to_string(),
                kind: "tracepoint".to_string(),
                id_path: id.to_string(),
                format_path: fmt.to_string(),
                ..Default::default()
            }
        }
        let good = hook(
            "swiotlb:swiotlb_bounced",
            "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/id",
            "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format",
        );
        assert!(hook_site_paths_agree(&good));
        // Swapped site: genuine swiotlb paths under another name.
        let swapped = hook(
            "sched:sched_switch",
            "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/id",
            "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format",
        );
        assert!(!hook_site_paths_agree(&swapped));
        // Swapped paths: swiotlb name over another site's files.
        let swapped_paths = hook(
            "swiotlb:swiotlb_bounced",
            "/sys/kernel/tracing/events/sched/sched_switch/id",
            "/sys/kernel/tracing/events/sched/sched_switch/format",
        );
        assert!(!hook_site_paths_agree(&swapped_paths));
        // Malformed names and escaping segments never agree.
        for bad in ["swiotlb", ":evt", "sys:", "a:b:c", "a/b:c", "a:b/c", ""] {
            let hook = hook(
                bad,
                "/sys/kernel/tracing/events/a/b/id",
                "/sys/kernel/tracing/events/a/b/format",
            );
            assert!(!hook_site_paths_agree(&hook), "{bad}");
        }
        // Tracing hooks carry no paths.
        let tracing = ProfileHook {
            kind: "tracing".to_string(),
            ..Default::default()
        };
        assert!(hook_site_paths_agree(&tracing));
    }

    #[test]
    fn verify_live_refuses_mismatched_site() {
        // Genuine swiotlb paths under another tracepoint's
        // name must refuse: one site's layout must never
        // qualify another site's attach.
        let doc = parse_profile_bytes(
            live_ref_doc()
                .replace("swiotlb:swiotlb_bounced", "sched:sched_switch")
                .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(
            &fx("kernel-38"),
            &doc,
            &caps_of(&["attempt-trace", "mapping-lifecycle"]),
        );
        assert!(!v.ok);
        assert!(v.reason.contains("disagree"), "{}", v.reason);
    }

    #[test]
    fn verify_live_reader_form_agrees() {
        // The reader overload judges the same verdict as the root form.
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let reader = open_evidence_reader(&fx("kernel-38")).expect("fixture opens");
        let v = verify_live_interfaces_with_reader(
            &reader,
            &doc,
            &caps_of(&["attempt-trace", "mapping-lifecycle"]),
        );
        assert!(v.ok);
        assert_eq!(v.reason, "");
    }

    #[test]
    fn verify_live_reader_form_agrees_on_refusal() {
        // Refusal paths agree too: the same signature-mismatch
        // fixture yields equal ok, reason, and code in both forms.
        let doc = parse_profile_bytes(
            live_ref_doc()
                .replace("unsigned long attrs)", "unsigned long long attrs)")
                .as_bytes(),
        )
        .expect("parses");
        let caps = caps_of(&["mapping-lifecycle"]);
        let root = verify_live_interfaces(&fx("kernel-38"), &doc, &caps);
        let reader = open_evidence_reader(&fx("kernel-38")).expect("fixture opens");
        let via_reader = verify_live_interfaces_with_reader(&reader, &doc, &caps);
        assert!(!root.ok);
        assert!(!via_reader.ok);
        assert_eq!(via_reader.reason, root.reason);
        assert_eq!(via_reader.code, root.code);
        assert!(root.reason.contains(OTHER_SHAPE), "{}", root.reason);
    }

    #[test]
    fn verify_live_sig_mismatch() {
        let doc = parse_profile_bytes(
            live_ref_doc()
                .replace("unsigned long attrs)", "unsigned long long attrs)")
                .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert_eq!(
            v.reason,
            "fexit:swiotlb_tbl_map_single: this kernel's function takes other arguments \
             or returns another type, so this source cannot run here \
             (live: phys_addr_t (struct device *dev, \
             phys_addr_t orig_addr, size_t mapping_size, \
             unsigned int alloc_align_mask, \
             enum dma_data_direction dir, unsigned long attrs))",
        );
    }

    fn live_with_map_signature(signature: &str) -> super::LiveVerdict {
        // live_ref_doc with another frozen text for the map hook.
        let doc = live_ref_doc();
        let start = doc
            .find("phys_addr_t swiotlb_tbl_map_single(")
            .expect("map signature");
        let end = start + doc[start..].find('"').expect("closing quote");
        let text = format!("{}{signature}{}", &doc[..start], &doc[end..]);
        let doc = parse_profile_bytes(text.as_bytes()).expect("parses");
        verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["mapping-lifecycle"]))
    }

    #[test]
    fn verify_live_sig_param_count() {
        // The kernel's types in order, then one more parameter.
        let v = live_with_map_signature(
            "phys_addr_t swiotlb_tbl_map_single(struct device *dev, \
             phys_addr_t orig_addr, size_t mapping_size, \
             unsigned int alloc_align_mask, \
             enum dma_data_direction dir, unsigned long attrs, int extra)",
        );
        assert!(!v.ok);
        assert_eq!(v.code, "signature-mismatch");
        assert!(v.reason.contains(OTHER_SHAPE), "{}", v.reason);
    }

    #[test]
    fn verify_live_sig_return_type() {
        // The kernel's parameters, another return type.
        let v = live_with_map_signature(
            "int swiotlb_tbl_map_single(struct device *dev, \
             phys_addr_t orig_addr, size_t mapping_size, \
             unsigned int alloc_align_mask, \
             enum dma_data_direction dir, unsigned long attrs)",
        );
        assert_eq!(v.code, "signature-mismatch");
        assert!(v.reason.contains(OTHER_SHAPE), "{}", v.reason);
    }

    #[test]
    fn verify_live_sig_malformed_frozen() {
        let v = live_with_map_signature("phys_addr_t swiotlb_tbl_map_single");
        assert!(!v.ok);
        assert_eq!(
            v.reason,
            "fexit:swiotlb_tbl_map_single: the profile's signature for this function cannot be read"
        );
    }

    #[test]
    fn verify_live_unattachable() {
        // swiotlb_map_shadow is present in the fixture BTF (with
        // the bounce prototype, so the signature matches) but
        // absent from the fixture filter-function list.
        let doc = parse_profile_bytes(
            live_ref_doc()
                .replace("swiotlb_bounce\"", "swiotlb_map_shadow\"")
                .replace("swiotlb_bounce(", "swiotlb_map_shadow(")
                .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["copy-actual"]));
        assert!(!v.ok);
        assert_eq!(
            v.reason,
            "fentry:swiotlb_map_shadow: function swiotlb_map_shadow not listed in \
             available_filter_functions",
        );
    }

    #[test]
    fn verify_live_btf_absent() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(&fx("missing-btf"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert!(!v.unknown);
        assert!(v.reason.starts_with("BTF absent"));
    }

    #[test]
    fn verify_live_btf_corrupt() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(&fx("kernel-6.8"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert_eq!(v.reason, "bad BTF header");
    }

    #[test]
    fn verify_live_btf_corrupt_unknown() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(&fx("kernel-6.8"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert!(v.unknown);
        assert_eq!(v.code, "btf-malformed");
        assert_eq!(v.reason, "bad BTF header");
    }

    #[test]
    fn verify_live_btf_split_unknown() {
        // Split BTF needs its base blob: unknown, never admitted.
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(
            &gate_fixture("btf-split"),
            &doc,
            &caps_of(&["mapping-lifecycle"]),
        );
        assert!(!v.ok);
        assert!(v.unknown);
        assert_eq!(v.code, "btf-split");
    }

    #[test]
    fn verify_live_signame_accepted() {
        // Parameter names never compare on the live path.
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(
            &gate_fixture("sig-rename"),
            &doc,
            &caps_of(&["mapping-lifecycle"]),
        );
        assert!(v.ok);
    }

    #[test]
    fn verify_live_sigswap_mismatch() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(
            &gate_fixture("sig-swap"),
            &doc,
            &caps_of(&["mapping-lifecycle"]),
        );
        assert!(!v.ok);
        assert!(!v.unknown);
        assert_eq!(v.code, "signature-mismatch");
        assert!(
            v.reason
                .starts_with(&format!("fexit:swiotlb_tbl_map_single: {OTHER_SHAPE}"))
        );
    }

    #[test]
    fn verify_live_sigwidth_refused() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(
            &gate_fixture("sig-width"),
            &doc,
            &caps_of(&["mapping-lifecycle"]),
        );
        assert!(!v.ok);
        assert!(!v.unknown);
        assert_eq!(v.code, "signature-width");
        assert_eq!(
            v.reason,
            "fexit:swiotlb_tbl_map_single: this kernel's function takes other arguments \
             (size_t has 32 bits, not 64), so this source cannot run here",
        );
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
    fn verify_live_73_sig_mismatch() {
        // The 7.3 map shape passes attrs as a pointer; without
        // an alt the frozen 7.0 spelling mismatches loudly.
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38-73"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert_eq!(
            v.reason,
            "fexit:swiotlb_tbl_map_single: this kernel's function takes other arguments \
             or returns another type, so this source cannot run here \
             (live: phys_addr_t (struct device *dev, \
             phys_addr_t orig_addr, size_t mapping_size, \
             unsigned int alloc_align_mask, \
             enum dma_data_direction dir, unsigned long *attrs))",
        );
    }

    #[test]
    fn verify_live_73_alt_ok() {
        let doc = parse_profile_bytes(live_doc_with_map_alt(&frozen_map_73()).as_bytes())
            .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38-73"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(v.ok);
        assert_eq!(v.reason, "");
        // The primary spelling still admits the 7.0 shape.
        let doc70 = parse_profile_bytes(live_doc_with_map_alt(&frozen_map_73()).as_bytes())
            .expect("parses");
        let v70 =
            verify_live_interfaces(&fx("kernel-38"), &doc70, &caps_of(&["mapping-lifecycle"]));
        assert!(v70.ok);
    }

    #[test]
    fn verify_live_alt_malformed() {
        let doc = parse_profile_bytes(live_doc_with_map_alt("not a signature").as_bytes())
            .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert_eq!(
            v.reason,
            "fexit:swiotlb_tbl_map_single: the profile's other signature for this function \
             cannot be read",
        );
    }

    #[test]
    fn verify_live_layout_ok() {
        let doc = parse_profile_bytes(live_doc_with_layouts(&seven_layouts_json()).as_bytes())
            .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["copy-actual"]));
        assert!(v.ok);
        assert_eq!(v.reason, "");
    }

    #[test]
    fn verify_live_layout_mismatch() {
        // A drifted member size refuses with the live size quoted.
        let layouts = layout_field("copy-actual", "io_tlb_pool", "start", "int", 32, false);
        let doc = parse_profile_bytes(live_doc_with_layouts(&layouts).as_bytes()).expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["copy-actual"]));
        assert!(!v.ok);
        assert_eq!(
            v.reason,
            "layout: io_tlb_pool.start size 64 bits differs from object size 32 bits",
        );
    }

    #[test]
    fn verify_live_layout_skipped_for_lifecycle() {
        // A layout binds the capability it names; a drifted
        // copy layout never refuses the lifecycle cap.
        let layouts = layout_field("copy-actual", "io_tlb_pool", "start", "int", 32, false);
        let doc = parse_profile_bytes(live_doc_with_layouts(&layouts).as_bytes()).expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(v.ok);
        assert_eq!(v.reason, "");
    }

    #[test]
    fn verify_live_routing_copy_reaches_enum_check() {
        // The fixture BTF declares
        // the dma_data_direction enum with no enumerators, so
        // this profile must refuse at the enum check with a
        // layout code, never at the struct-only search.
        let doc = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"enumerator\",\
                 \"struct\":\"dma_data_direction\",\"field\":\
                 \"DMA_BIDIRECTIONAL\",\"type_kind\":\"enum\",\
                 \"bit_size\":32,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["copy-actual"]));
        assert!(!v.ok);
        assert_eq!(v.code, "layout-missing");
        assert!(
            v.reason.contains("dma_data_direction.DMA_BIDIRECTIONAL"),
            "{}",
            v.reason
        );
        assert!(!v.reason.contains("not found"), "{}", v.reason);
    }

    #[test]
    fn verify_live_routing_lifecycle_layouts_checked() {
        // An absent lifecycle member refuses instead of passing
        // silently.
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "mapping-lifecycle",
                "io_tlb_pool",
                "cc_shared",
                "int",
                8,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(!v.ok);
        assert_eq!(v.code, "layout-missing");
    }

    #[test]
    fn verify_live_routing_copy_core_via_routing() {
        // Layouts are checked end to end, not just when the
        // checker is called directly.
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&format!(
                "{},{}",
                layout_field("copy-actual", "io_tlb_pool", "start", "int", 64, false),
                layout_field(
                    "copy-actual",
                    "device_dma_parameters",
                    "min_align_mask",
                    "int",
                    32,
                    false
                ),
            ))
            .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["copy-actual"]));
        assert!(v.ok);
        assert_eq!(v.reason, "");
    }

    #[test]
    fn core_layout_missing_enum_refuses() {
        // Synthetic BTF without the enum: a genuine
        // missing-enum negative, retained after the family
        // routing fix.
        let raw = members_btf();
        let doc = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"enumerator\",\
                 \"struct\":\"mvt_none\",\"field\":\"MVT_MISSING\",\
                 \"type_kind\":\"enum\",\"bit_size\":32,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines = Vec::new();
        let v = verify_core_layouts(&raw, &doc.layouts, "copy-actual", &mut lines);
        assert!(!v.ok);
        assert_eq!(v.code, "layout-missing");
        assert!(v.reason.contains("mvt_none.MVT_MISSING"), "{}", v.reason);
    }

    #[test]
    fn verify_live_routing_lifecycle_core_via_routing() {
        // Same end-to-end routing for the lifecycle cap.
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "mapping-lifecycle",
                "io_tlb_pool",
                "start",
                "int",
                64,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["mapping-lifecycle"]));
        assert!(v.ok);
        assert_eq!(v.reason, "");
    }

    fn layout_field(
        cap: &str,
        sname: &str,
        fname: &str,
        kind: &str,
        size: i64,
        optional: bool,
    ) -> String {
        // One field-target layout item as JSON.
        format!(
            "{{\"capability\":\"{cap}\",\"target\":\"field\",\"struct\":\"{sname}\",\
             \"field\":\"{fname}\",\"type_kind\":\"{kind}\",\
             \"bit_size\":{size},\"optional\":{optional}}}"
        )
    }

    fn kernel_btf() -> Vec<u8> {
        // kernel-38 vmlinux BTF bytes.
        read_host_file(
            &format!("{}/sys/kernel/btf/vmlinux", fx("kernel-38")),
            "fixture",
            67_108_864,
        )
        .expect("btf reads")
    }

    fn members_btf() -> Vec<u8> {
        read_host_file(
            &fixture("tests/fixtures/btf/members.bin"),
            "fixture",
            67_108_864,
        )
        .expect("btf reads")
    }

    #[test]
    fn core_layout_live_ok() {
        let raw = kernel_btf();
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&format!(
                "{},{},{}",
                layout_field("copy-actual", "io_tlb_pool", "start", "int", 64, false),
                layout_field("copy-actual", "io_tlb_pool", "slots", "ptr", 64, false),
                layout_field(
                    "copy-actual",
                    "device_dma_parameters",
                    "min_align_mask",
                    "int",
                    32,
                    false
                ),
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines = Vec::new();
        let v = verify_core_layouts(&raw, &doc.layouts, "copy-actual", &mut lines);
        assert!(v.ok);
        assert_eq!(v.reason, "");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "io_tlb_pool.start: offset 0 bits, size 64 bits");
    }

    #[test]
    fn core_layout_live_refusals() {
        let raw = kernel_btf();
        // An absent member refuses with its layout code.
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "io_tlb_pool",
                "cc_shared",
                "int",
                8,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines = Vec::new();
        let v = verify_core_layouts(&raw, &doc.layouts, "copy-actual", &mut lines);
        assert!(!v.ok);
        assert!(!v.unknown);
        assert_eq!(v.code, "layout-missing");
        assert_eq!(
            v.reason,
            "layout: io_tlb_pool.cc_shared absent from kernel BTF",
        );
        // The same member, optional, passes with an absent note.
        let doc_opt = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "io_tlb_pool",
                "cc_shared",
                "int",
                8,
                true,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_opt = Vec::new();
        let v_opt = verify_core_layouts(&raw, &doc_opt.layouts, "copy-actual", &mut lines_opt);
        assert!(v_opt.ok);
        assert_eq!(lines_opt.len(), 1);
        assert_eq!(lines_opt[0], "io_tlb_pool.cc_shared: absent (optional)");
        // A drifted size refuses with both widths quoted.
        let doc_size = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "io_tlb_pool",
                "start",
                "int",
                32,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_size = Vec::new();
        let v_size = verify_core_layouts(&raw, &doc_size.layouts, "copy-actual", &mut lines_size);
        assert!(!v_size.ok);
        assert_eq!(v_size.code, "layout-size");
        assert_eq!(
            v_size.reason,
            "layout: io_tlb_pool.start size 64 bits \
             differs from object size 32 bits",
        );
        // A drifted kind refuses with both kinds quoted.
        let doc_kind = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "io_tlb_pool",
                "start",
                "ptr",
                64,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_kind = Vec::new();
        let v_kind = verify_core_layouts(&raw, &doc_kind.layouts, "copy-actual", &mut lines_kind);
        assert!(!v_kind.ok);
        assert_eq!(v_kind.code, "layout-kind");
        assert_eq!(
            v_kind.reason,
            "layout: io_tlb_pool.start kind int differs from object kind ptr",
        );
        // A lifecycle item refuses the lifecycle cap, not copy-actual.
        let doc_lc = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "mapping-lifecycle",
                "io_tlb_pool",
                "cc_shared",
                "int",
                8,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_lc = Vec::new();
        let v_lc = verify_core_layouts(&raw, &doc_lc.layouts, "mapping-lifecycle", &mut lines_lc);
        assert!(!v_lc.ok);
        assert_eq!(v_lc.code, "layout-missing");
        let mut lines_cp = Vec::new();
        let v_cp = verify_core_layouts(&raw, &doc_lc.layouts, "copy-actual", &mut lines_cp);
        assert!(v_cp.ok);
        assert_eq!(lines_cp.len(), 0);
    }

    #[test]
    fn core_layout_live_type_enum() {
        let raw = members_btf();
        // A recorded struct matches kind and size; no offset prints.
        let doc = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_dev\",\"type_kind\":\"struct\",\
                 \"bit_size\":6144,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines = Vec::new();
        let v = verify_core_layouts(&raw, &doc.layouts, "copy-actual", &mut lines);
        assert!(v.ok);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0], "mvt_dev: size 6144 bits");
        // A typedef resolves through to its terminal kind.
        let doc_td = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_phys_t\",\"type_kind\":\"int\",\
                 \"bit_size\":64,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_td = Vec::new();
        let v_td = verify_core_layouts(&raw, &doc_td.layouts, "copy-actual", &mut lines_td);
        assert!(v_td.ok);
        assert_eq!(lines_td.len(), 1);
        assert_eq!(lines_td[0], "mvt_phys_t: size 64 bits");
        // A recorded enumerator matches the enum width.
        let doc_enum = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"enumerator\",\
                 \"struct\":\"mvt_e64\",\"field\":\"MVT_BIG\",\
                 \"type_kind\":\"enum\",\"bit_size\":64,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_enum = Vec::new();
        let v_enum = verify_core_layouts(&raw, &doc_enum.layouts, "copy-actual", &mut lines_enum);
        assert!(v_enum.ok);
        assert_eq!(lines_enum.len(), 1);
        assert_eq!(lines_enum[0], "mvt_e64.MVT_BIG: size 64 bits");
        // A missing type refuses without a member suffix.
        let doc_absent = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_none\",\"type_kind\":\"struct\",\
                 \"bit_size\":8,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_absent = Vec::new();
        let v_absent =
            verify_core_layouts(&raw, &doc_absent.layouts, "copy-actual", &mut lines_absent);
        assert!(!v_absent.ok);
        assert_eq!(v_absent.code, "layout-missing");
        assert_eq!(v_absent.reason, "layout: mvt_none absent from kernel BTF",);
        // A drifted type kind refuses with both kinds quoted.
        let doc_kind = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_dev\",\"type_kind\":\"union\",\
                 \"bit_size\":6144,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_kind = Vec::new();
        let v_kind = verify_core_layouts(&raw, &doc_kind.layouts, "copy-actual", &mut lines_kind);
        assert!(!v_kind.ok);
        assert_eq!(v_kind.code, "layout-kind");
        assert_eq!(
            v_kind.reason,
            "layout: mvt_dev kind struct differs from object kind union",
        );
    }

    #[test]
    fn core_layout_struct_union_size_relocated() {
        let raw = members_btf();
        // A struct type item smaller than live passes with
        // the live size as evidence; CO-RE relocates it.
        let doc_small = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_dev\",\"type_kind\":\"struct\",\
                 \"bit_size\":128,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_small = Vec::new();
        let v_small =
            verify_core_layouts(&raw, &doc_small.layouts, "copy-actual", &mut lines_small);
        assert!(v_small.ok);
        assert_eq!(lines_small.len(), 1);
        assert_eq!(lines_small[0], "mvt_dev: size 6144 bits");
        // A larger recorded struct size passes too: struct
        // sizes never compare.
        let doc_big = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_dev\",\"type_kind\":\"struct\",\
                 \"bit_size\":8192,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_big = Vec::new();
        let v_big = verify_core_layouts(&raw, &doc_big.layouts, "copy-actual", &mut lines_big);
        assert!(v_big.ok);
        assert_eq!(lines_big.len(), 1);
        assert_eq!(lines_big[0], "mvt_dev: size 6144 bits");
        // A union type item smaller than live passes likewise.
        let doc_union = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_choice\",\"type_kind\":\"union\",\
                 \"bit_size\":32,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_union = Vec::new();
        let v_union =
            verify_core_layouts(&raw, &doc_union.layouts, "copy-actual", &mut lines_union);
        assert!(v_union.ok);
        assert_eq!(lines_union.len(), 1);
        assert_eq!(lines_union[0], "mvt_choice: size 64 bits");
        // A scalar type item with a drifted size refuses.
        let doc_scalar = parse_profile_bytes(
            live_doc_with_layouts(
                "{\"capability\":\"copy-actual\",\"target\":\"type\",\
                 \"struct\":\"mvt_phys_t\",\"type_kind\":\"int\",\
                 \"bit_size\":32,\"optional\":false}",
            )
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_scalar = Vec::new();
        let v_scalar =
            verify_core_layouts(&raw, &doc_scalar.layouts, "copy-actual", &mut lines_scalar);
        assert!(!v_scalar.ok);
        assert_eq!(v_scalar.code, "layout-size");
        assert_eq!(
            v_scalar.reason,
            "layout: mvt_phys_t size 64 bits differs from object size 32 bits",
        );
        // A field width mismatch refuses.
        let doc_field = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "mvt_tag",
                "q",
                "int",
                32,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_field = Vec::new();
        let v_field =
            verify_core_layouts(&raw, &doc_field.layouts, "copy-actual", &mut lines_field);
        assert!(!v_field.ok);
        assert_eq!(v_field.code, "layout-size");
        assert_eq!(
            v_field.reason,
            "layout: mvt_tag.q size 64 bits differs from object size 32 bits",
        );
    }

    #[test]
    fn core_layout_bitfield_ambiguous() {
        let raw = members_btf();
        // A bitfield member refuses even with a matching width.
        let doc_bf = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "mvt_dev",
                "offline_disabled",
                "int",
                1,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_bf = Vec::new();
        let v_bf = verify_core_layouts(&raw, &doc_bf.layouts, "copy-actual", &mut lines_bf);
        assert!(!v_bf.ok);
        assert!(!v_bf.unknown);
        assert_eq!(v_bf.code, "layout-bitfield");
        assert_eq!(
            v_bf.reason,
            "layout: mvt_dev.offline_disabled is a bitfield (unsupported)",
        );
        // Disagreeing definitions refuse with the resolver message.
        let doc_amb = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "mvt_dup",
                "flags",
                "int",
                32,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let mut lines_amb = Vec::new();
        let v_amb = verify_core_layouts(&raw, &doc_amb.layouts, "copy-actual", &mut lines_amb);
        assert!(!v_amb.ok);
        assert_eq!(v_amb.code, "layout-ambiguous");
        assert_eq!(
            v_amb.reason,
            "struct mvt_dup: 2 definitions disagree on flags",
        );
    }

    #[test]
    fn core_layout_reader_failure() {
        // A truncated blob is unknown with the health code, never refused.
        let raw = [0u8, 1u8];
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&layout_field("copy-actual", "s", "f", "int", 8, false))
                .as_bytes(),
        )
        .expect("parses");
        let mut lines = Vec::new();
        let v = verify_core_layouts(&raw, &doc.layouts, "copy-actual", &mut lines);
        assert!(!v.ok);
        assert!(v.unknown);
        assert_eq!(v.code, "btf-truncated");
    }

    #[test]
    fn verify_live_layout_evidence() {
        let doc = parse_profile_bytes(
            live_doc_with_layouts(&layout_field(
                "copy-actual",
                "io_tlb_pool",
                "start",
                "int",
                64,
                false,
            ))
            .as_bytes(),
        )
        .expect("parses");
        let v = verify_live_interfaces(&fx("kernel-38"), &doc, &caps_of(&["copy-actual"]));
        assert!(v.ok);
        assert_eq!(v.reason, "");
        assert_eq!(v.evidence.len(), 1);
        assert_eq!(
            v.evidence[0],
            "io_tlb_pool.start: offset 0 bits, size 64 bits",
        );
    }

    #[test]
    fn census_capability_parses() {
        let with_census = minimal_doc().replace(
            "\"capabilities\":[{\"id\":\"attempt-trace\",",
            "\"capabilities\":[{\"id\":\"census\",\"status\":\"candidate\",\"hooks\":[],\"reason\":\"r\"},{\"id\":\"attempt-trace\",",
        );
        let doc = parse_profile_bytes(with_census.as_bytes()).expect("parses");
        assert!(doc.caps.iter().any(|cap| cap.id == "census"));
    }

    #[test]
    fn context_capability_parses() {
        let with_context = minimal_doc().replace(
            "\"capabilities\":[{\"id\":\"attempt-trace\",",
            "\"capabilities\":[{\"id\":\"exposure-context\",\"status\":\"candidate\",\"hooks\":[],\"reason\":\"r\"},{\"id\":\"attempt-trace\",",
        );
        let doc = parse_profile_bytes(with_context.as_bytes()).expect("parses");
        assert!(doc.caps.iter().any(|cap| cap.id == "exposure-context"));
    }

    #[test]
    fn tracing_gap_pins() {
        // attempt-trace never binds: it is skipped outright.
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        assert_eq!(tracing_gap(&doc, &caps_of(&["attempt-trace"])), "");
        // The live ref doc carries the full frozen set.
        assert_eq!(
            tracing_gap(&doc, &caps_of(&["mapping-lifecycle", "copy-actual"])),
            ""
        );
        // A doc whose named hook drifts from the frozen
        // spelling names the mismatch.
        let thin = parse_profile_bytes(tracing_doc().as_bytes()).expect("parses");
        let gap = tracing_gap(&thin, &caps_of(&["mapping-lifecycle"]));
        assert!(
            gap.contains("declares other arguments or another return type"),
            "names the mismatch: {gap}"
        );
        // A tracepoint hook bound to an extra cap refuses.
        let tp = parse_profile_bytes(minimal_doc().as_bytes()).expect("parses");
        let gap_tp = tracing_gap(&tp, &caps_of(&["mapping-lifecycle"]));
        assert!(!gap_tp.is_empty());
        // Hookless census wants no bindings: empty hooks
        // pass, any named hook refuses as binding nothing.
        let mut census_doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        census_doc.caps.push(ProfileCapability {
            id: "census".to_string(),
            status: "candidate".to_string(),
            hooks: Vec::new(),
            reason: "hookless snapshot sweep".to_string(),
        });
        assert_eq!(tracing_gap(&census_doc, &caps_of(&["census"])), "");
        census_doc.caps.last_mut().expect("census cap").hooks =
            vec!["fexit:swiotlb_tbl_map_single".to_string()];
        let gap_census = tracing_gap(&census_doc, &caps_of(&["census"]));
        assert!(
            gap_census.contains("is not a function that census traces"),
            "names the bind failure: {gap_census}"
        );
        // Hookless exposure-context wants no bindings
        // either: empty hooks pass, any named hook
        // refuses as binding nothing.
        let mut context_doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        context_doc.caps.push(ProfileCapability {
            id: "exposure-context".to_string(),
            status: "candidate".to_string(),
            hooks: Vec::new(),
            reason: "hookless egress resample".to_string(),
        });
        assert_eq!(
            tracing_gap(&context_doc, &caps_of(&["exposure-context"])),
            ""
        );
        context_doc.caps.last_mut().expect("context cap").hooks =
            vec!["fexit:swiotlb_tbl_map_single".to_string()];
        let gap_context = tracing_gap(&context_doc, &caps_of(&["exposure-context"]));
        assert!(
            gap_context.contains("is not a function that exposure-context traces"),
            "names the bind failure: {gap_context}"
        );
    }

    #[test]
    fn dm_trace_freeze() {
        // Sixteen rows over twelve functions; exits ride
        // first inside the attach order the producer pins.
        let wants = dm_trace();
        assert_eq!(wants.len(), 16);
        let names: Vec<&str> = wants.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "fentry:vring_create_virtqueue",
                "fexit:vring_create_virtqueue",
                "fentry:vring_del_virtqueue",
                "fentry:virtqueue_add_sgs",
                "fexit:virtqueue_get_buf",
                "fentry:virtqueue_kick",
                "fentry:virtqueue_notify",
                "fentry:dma_map_page_attrs",
                "fexit:dma_map_page_attrs",
                "fentry:dma_unmap_page_attrs",
                "fentry:dma_map_sg_attrs",
                "fexit:dma_map_sg_attrs",
                "fentry:dma_unmap_sg_attrs",
                "fentry:dma_alloc_attrs",
                "fexit:dma_alloc_attrs",
                "fentry:dma_free_attrs",
            ]
        );
        // Every frozen signature normalizes: byte-equality
        // against the checker's canonical rendering starts
        // here, with pointer returns accepted.
        for w in &wants {
            let sig = frozen_sig_types(&w.signature, &w.function);
            assert!(sig.has, "hook {} normalizes", w.name);
        }
    }

    #[test]
    fn dm_trace_signature_types() {
        // The create row splits into the exact canonical
        // types: pointer return, bool legs, two elided
        // callback pointers, and the trailing name.
        let wants = dm_trace();
        let create = &wants[0];
        let sig = frozen_sig_types(&create.signature, &create.function);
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
        let add = &wants[3];
        let sig = frozen_sig_types(&add.signature, &add.function);
        assert!(sig.has);
        assert_eq!(sig.params[1], "struct scatterlist * *");
        // The alloc handle keeps the BTF `dma_addr_t`
        // typedef verbatim: the canonical renderer
        // preserves typedef spellings (Step-4 live
        // falsified the resolving assumption on 7.2.13).
        let alloc = &wants[13];
        let sig = frozen_sig_types(&alloc.signature, &alloc.function);
        assert!(sig.has);
        assert_eq!(sig.ret, "void *");
        assert_eq!(sig.params[2], "dma_addr_t *");
        // Directions spell the enum; attrs spells the
        // normalized unsigned long.
        let map = &wants[7];
        let sig = frozen_sig_types(&map.signature, &map.function);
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

    fn dma_gap_doc() -> Profile {
        // A parsed doc binding exactly the frozen dma set.
        let mut doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        for w in dm_trace() {
            doc.hooks.push(ProfileHook {
                name: w.name.clone(),
                kind: "tracing".to_string(),
                id_path: String::new(),
                format_path: String::new(),
                format_has: false,
                format_text: String::new(),
                function: w.function.clone(),
                attach: w.attach.clone(),
                signature: w.signature.clone(),
                signature_alt: Vec::new(),
                has_note: false,
                note: String::new(),
            });
        }
        doc.caps.push(ProfileCapability {
            id: "dma-paths".to_string(),
            status: "candidate".to_string(),
            hooks: dm_trace().iter().map(|w| w.name.clone()).collect(),
            reason: "dma leg".to_string(),
        });
        doc
    }

    #[test]
    fn tracing_gap_dma() {
        // The exact frozen set binds with no gap.
        let doc = dma_gap_doc();
        assert_eq!(tracing_gap(&doc, &caps_of(&["dma-paths"])), "");
        // A missing frozen hook names itself.
        let mut thin = dma_gap_doc();
        thin.caps
            .last_mut()
            .expect("dma cap")
            .hooks
            .retain(|name| name != "fexit:virtqueue_get_buf");
        let gap = tracing_gap(&thin, &caps_of(&["dma-paths"]));
        assert!(
            gap.contains("does not name the hook fexit:virtqueue_get_buf"),
            "names the missing hook: {gap}"
        );
        // A drifted signature names the mismatch.
        let mut drift = dma_gap_doc();
        for hook in drift.hooks.iter_mut() {
            if hook.name == "fentry:virtqueue_kick" {
                hook.signature = hook
                    .signature
                    .replace("struct virtqueue *vq", "struct virtqueue *qq");
            }
        }
        // A renamed parameter still binds: names never compare.
        assert_eq!(tracing_gap(&drift, &caps_of(&["dma-paths"])), "");
        for hook in drift.hooks.iter_mut() {
            if hook.name == "fentry:virtqueue_kick" {
                hook.signature = hook
                    .signature
                    .replace("struct virtqueue *qq", "unsigned long qq");
            }
        }
        let gap_drift = tracing_gap(&drift, &caps_of(&["dma-paths"]));
        assert!(
            gap_drift.contains("declares other arguments or another return type"),
            "names the mismatch: {gap_drift}"
        );
    }

    #[test]
    fn attempt_hook_selection() {
        let doc = parse_profile_bytes(live_ref_doc().as_bytes()).expect("parses");
        // attempt-trace names no hooks: the first tracepoint wins.
        let sel = select_attempt_hook(&doc);
        assert!(sel.ok);
        assert_eq!(sel.hook.name, "swiotlb:swiotlb_bounced");
        // A tracing-named attempt hook refuses.
        let tracing = parse_profile_bytes(tracing_doc().as_bytes()).expect("parses");
        let mut bad = tracing.clone();
        bad.caps[0].id = "attempt-trace".to_string();
        let sel_bad = select_attempt_hook(&bad);
        assert!(!sel_bad.ok);
        assert_eq!(sel_bad.refusal, "attempt-trace hook is not a tracepoint");
        // No tracepoint hook at all refuses.
        let sel_none = select_attempt_hook(&tracing);
        assert!(!sel_none.ok);
        assert_eq!(sel_none.refusal, "no tracepoint hook");
    }

    #[test]
    fn a_missing_virtio_function_says_that_virtio_is_not_in_the_kernel() {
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
        let words = |function: &str| {
            format!(
                "fentry:x: virtio is a module or not present on this kernel (no {function} \
                 in the kernel's own BTF), so virtio DMA paths are not measured"
            )
        };
        let module = "0 t virtqueue_add_sgs\t[virtio_ring]\n";
        for (symbols, code) in [
            (Some(module), "btf-hook-not-in-btf"),
            (Some("0 T other\n"), "btf-hook-absent"),
        ] {
            let got = split(symbols, "virtqueue_add_sgs");
            assert_eq!(got.code, code);
            assert_eq!(got.reason, words("virtqueue_add_sgs"));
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
