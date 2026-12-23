// SPDX-License-Identifier: GPL-3.0-or-later
//! memveil doctor: passive environment and capability report.
//!
//! `run_doctor` implements the `doctor` verb against the live host and
//! `profiles/`. `run_doctor_with` is the same flow against an explicit
//! evidence root and profiles directory, so tests drive fixtures through
//! the identical code path.
//!
//! Exit codes: 0 when attempt-trace is available (ready), 3 when the
//! requested collection is unavailable or unknown, 2 on usage or internal
//! errors (bad fixture header, unreadable profiles). The rendered report
//! goes to stdout and nothing else does; every diagnostic goes to stderr.
//! Only a broken standard error escapes as a failure.
//!
//! Text and `--json` render the same DoctorReport2; the JSON matches the
//! doctor-v0.1.1 schema exactly. Observed preflight facts ride the
//! existing notes channel as `preflight ...` lines. Every
//! interpolated evidence fragment is sanitized for its sink.

use crate::bpf::session::declares_copy_table;
use crate::bpf::{SessionError, resolve_copy_offsets, verify_lifecycle_dirs};
use crate::capture::host::{
    HostDispatch, HostRefusal, admit_host, fix_for_host_discovery, gather_host_evidence,
    select_host_binding,
};
use crate::capture::journal_admission::{
    JournalDispatch, JournalRefusal, admit_journal, fix_for_discovery, gather_journal_evidence,
    select_journal_binding,
};

use crate::capture::buffers::{BUFFERS_PROFILE_NOT_ADMITTED, BuffersScope, buffers_gate};
use crate::capture::dma::{DMA_PROFILE_NOT_ADMITTED, DmaScope, dma_preflight};
use crate::capture::lifetimes::{
    LIFETIMES_PROFILE_NOT_ADMITTED, lifetimes_preflight, lifetimes_required_binding,
};
use crate::capture::loadcheck::{LoadResult, LoadTarget, load_check, load_code_for};
use crate::capture::run::{
    CapsOut, HOOKLESS_CAPS, ScanDecision, attempt_program_names, collection_selection,
    copy_program_names, decide_record, lifecycle_program_names, lifetimes_pre_decision,
    lifetimes_runtime_decision, parse_requested_caps, resolve_channel_object, resolve_host_object,
    resolve_journal_object, resolve_object,
};
use crate::cli::report::{
    EXIT_INTERNAL, EXIT_INVALID, EXIT_OK, EXIT_REFUSAL, expand_flag_eq, expand_flag_eq_os,
    invalid_capability_message, no_profiles_lines, profiles_manifest_missing, sanitize_diagnostic,
    unreadable_profiles_fix, write_stderr, write_stderr_trusted,
};
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_CENSUS, CAP_CONVERSION_JOURNAL, CAP_CONVERSION_OBSERVE, CAP_COPY_ACTUAL,
    CAP_DMA_PATHS, CAP_EXPOSURE_CONTEXT, CAP_HOST_INTERFACES, CAP_MAPPING_INVENTORY,
    CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES, CAP_SHARED_BUFFERS, UNVERIFIED_CELL,
    is_adapter_shipped, is_planned_capability,
};
use crate::model::host::{HOST_PROFILE_NOT_ADMITTED, HostSelection};
use crate::model::journal::{JOURNAL_PROFILE_NOT_ADMITTED, JournalSelection};
use crate::platform::btf::read_object_map_bytes;
use crate::platform::built_in_profiles;
use crate::platform::evidence::{
    EnvironmentEvidence, GuestInfo, HypervInfo, KernelInfo, PreflightFacts, detect_environment,
    guest_source_unread, platform_cell_for_capability, stated_isolation, undefined_isolation,
    unknown_cell_reason, unknown_cell_remedy,
};
use crate::platform::host_profile::discover_host_binding;
use crate::platform::journal_profile::discover_journal_binding;
use crate::platform::kernelgate::{BtfFacts, LockdownState, kernel_gate, remedy_for};
use crate::platform::narrow::{NarrowVerdict, check_identity_bindings};
use crate::platform::prechecks::{PreCheck, check_memcg, check_privilege, check_unprivileged_bpf};
use crate::platform::preflight::collect_preflight;
use crate::platform::profiles::{
    Profile, ProfileDecision, explicit_profile, load_profiles, named_profile, profiles_present,
    select_attempt_hook, select_profile,
};
use crate::platform::reader::{
    EVIDENCE_ABSENT, EVIDENCE_OK, EvidenceError, EvidenceReader, bytes_to_text, file_state,
    open_evidence_reader, read_evidence, read_host_file, readlink_self,
};
use crate::platform::stdout::write_stdout;
use crate::render::json::escape_json;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Unavailable collection: the requested set is not ready.
pub const EXIT_UNAVAILABLE: i64 = EXIT_REFUSAL;
/// Value-taking doctor flags: the `--flag=value` set.
const DOCTOR_VALUE_FLAGS: &[&str] = &[
    "--profiles-dir",
    "--capability",
    "--object",
    "--lc-object",
    "--cp-object",
    "--bridge",
    "--profile",
    "--journal-object",
    "--host-object",
    "--host-profile",
];
/// Byte-wise [`DOCTOR_VALUE_FLAGS`] for the raw parser.
const DOCTOR_VALUE_FLAGS_OS: &[&[u8]] = &[
    b"--profiles-dir",
    b"--capability",
    b"--object",
    b"--lc-object",
    b"--cp-object",
    b"--bridge",
    b"--profile",
    b"--journal-object",
    b"--host-object",
    b"--host-profile",
];
const OBJECT_BYTES_CAP: usize = 67108864;
const CMDLINE_CAP: usize = 65536;
const NSLABS_CAP: usize = 64;

/// Usage text for the doctor verb.
pub fn doctor_usage() -> String {
    concat!(
        "usage: memveil doctor [--json] [--profiles-dir DIR]\n",
        "       [--capability LIST] [--object PATH]\n",
        "       [--lc-object PATH] [--cp-object PATH]\n",
        "       [--bridge PATH] [--profile ID|PATH]\n",
        "       [--journal-object PATH] [--journal-callers]\n",
        "       [--host-object PATH] [--host-profile ID|PATH]\n",
        "       [--load-check]\n",
        "\n",
        "Ask whether this machine can be measured: the common case is\n",
        "memveil doctor (passive, no root needed), which judges every\n",
        "requested capability through record admission and prints one\n",
        "environment and capability report on stdout.\n",
        "Diagnostics go to stderr. Exit 0 when the requested\n",
        "capabilities are available, 3 when requested collection\n",
        "is unavailable or unknown, 2 on usage or internal errors.\n",
        "Profiles come from the package this program is in, else from\n",
        "inside the program, never from the caller's working directory.\n",
        "Passive by default: no BPF load, no bridge access;\n",
        "--load-check checks attempt, lifecycle and copy objects without attaching.\n",
        "DMA, buffers, object-lifetimes, journal and host objects stay load-unchecked.\n",
        "A ready census does not prove its optional direct-map traversal.\n",
        "conversion-journal selects only global wrapper requests/results.\n",
        "--profile selects the journal document and, like record,\n",
        "the ordinary explicit profile in the rows and\n",
        "the whole-set verdict.\n",
        "--journal-object and --journal-callers judge the journal\n",
        "row only, with record's selection/admission semantics.\n",
        "--host-profile (defaulting to --profile) and --host-object\n",
        "judge the host row only, with record's selection and\n",
        "admission semantics. Host selections stay load-unchecked.\n",
        "\n",
        "  --json            print the doctor-v0.1.1 JSON report.\n",
        "  --profiles-dir DIR\n",
        "                    profiles directory (default: the\n",
        "                    installed one, else built-in).\n",
        "  --capability LIST\n",
        "                    comma-separated capability ids, or all\n",
        "                    (default all).\n",
        "  --load-check      try the attempt, lifecycle and copy\n",
        "                    loads without attaching. Other requested\n",
        "                    probe objects remain load-unchecked.\n",
        "\n",
        "artifact overrides (rarely needed):\n",
        "  --object PATH     attempt channel object (default:\n",
        "                    embedded).\n",
        "  --lc-object PATH  lifecycle channel object (default:\n",
        "                    embedded).\n",
        "  --cp-object PATH  copy channel object (default:\n",
        "                    embedded).\n",
        "  --bridge PATH     accepted without effect: the loader is\n",
        "                    linked in.\n",
        "  --profile ID|PATH shipped profile id, else a file (name\n",
        "                    a file with a path: ./my-host.json).\n",
        "  --journal-object PATH\n",
        "                    journal channel object (default:\n",
        "                    embedded).\n",
        "  --journal-callers judge the journal row with bounded\n",
        "                    caller processing (default: off).\n",
        "\n",
        "Example:\n",
        "  memveil doctor\n",
        "  memveil doctor --load-check\n",
    )
    .to_string()
}

/// The packaged profiles dir for a program path.
///
/// Layout contract: the executable lives one directory below the tree
/// root (`<root>/bin/memveil`), with profiles at `<root>/profiles`. An
/// executable installed at `/usr/bin` instead reads the FHS profiles
/// dir. [`resolve_profiles_dir`] decides whether that place counts.
///
/// This is the canonical copy: record, top and doctor
/// all resolve through it.
pub fn default_profiles_dir(prog: &str) -> String {
    let parts: Vec<&str> = prog.split('/').collect();
    if parts.len() < 2 {
        return "profiles".to_string();
    }
    let mut out = String::new();
    for (i, part) in parts[..parts.len() - 1].iter().enumerate() {
        if i != 0 {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        out = "/".to_string();
    }
    if out == "/" {
        return "/../profiles".to_string();
    }
    if out == "/usr/bin" {
        return "/usr/share/memveil/profiles".to_string();
    }
    out + "/../profiles"
}

/// Locate the profiles from the kernel-resolved binary path.
///
/// The packaged directory when this is a packaged layout and something
/// is there, else a cargo checkout's, else the set inside the program.
///
/// There is deliberately no argv[0] fallback: when /proc/self/exe cannot
/// be resolved, guessing from argv[0] or the working directory could load
/// a planted tree's profiles, so resolution failure is an explicit error
/// instead.
///
/// Says on stderr when a directory was passed over.
pub fn resolve_profiles_dir(verb: &str) -> Result<String, EvidenceError> {
    let (dir, note) = resolve_profiles()?;
    if !note.is_empty() {
        let _ = write_stderr(&format!("memveil {verb}: {note}\n"));
    }
    Ok(dir)
}

/// [`resolve_profiles_dir`], with the note to show.
fn resolve_profiles() -> Result<(String, String), EvidenceError> {
    note_profiles_discovery();
    Ok(profiles_dir_for(&readlink_self()?))
}

/// The profiles dir for one resolved program path, and why a directory
/// that is there was not used ("" when none was).
///
/// Only a program in a `bin` directory has a packaged one, and only if
/// [`distrust`] has nothing against it: beside `/tmp/bin/memveil` it
/// would be `/tmp/profiles`, which anyone can create.
fn profiles_dir_for(exe: &str) -> (String, String) {
    let mut places = cargo_checkout_places(exe);
    if exe.rsplit('/').nth(1) == Some("bin") {
        places.insert(0, default_profiles_dir(exe));
    }
    let mut note = String::new();
    for dir in places {
        if !profiles_present(&dir) {
            continue;
        }
        let Some(reason) = distrust(exe, &dir) else {
            return (dir, note);
        };
        note = format!("packaged profiles directory not used: {reason}");
    }
    (built_in_profiles::DIR.to_string(), note)
}

/// Why `dir` is not the program's own: it must belong to the program's
/// owner or to root, and others must not write to it. A link counts with
/// its own owner too.
///
/// A place that cannot be examined is not passed over: it is chosen, and
/// then refuses.
fn distrust(exe: &str, dir: &str) -> Option<&'static str> {
    let program = std::fs::metadata(exe).ok().map(|meta| meta.uid());
    let ours = |uid: u32| uid == 0 || Some(uid) == program;
    let entry = std::fs::symlink_metadata(dir).ok()?;
    if !ours(entry.uid()) {
        return Some("another user owns it");
    }
    let target = std::fs::metadata(dir).ok()?;
    if !ours(target.uid()) {
        return Some("another user owns it");
    }
    (target.mode() & 0o002 != 0).then_some("others can write to it")
}

/// Profiles places for a cargo-built executable inside a checkout.
///
/// Cargo builds land at `<project>/target/{debug,release}/memveil`.
/// When the executable path matches that shape, the places are
/// `<project>/profiles` then `<project>/../profiles`. Both
/// anchor at the kernel-resolved executable path, never at argv[0] or
/// the working directory, so a planted cwd tree cannot hijack discovery.
/// Empty for non-cargo layouts.
fn cargo_checkout_places(exe: &str) -> Vec<String> {
    let parts: Vec<&str> = exe.split('/').collect();
    if parts.len() < 4 {
        return Vec::new();
    }
    let tail = &parts[parts.len() - 3..];
    if tail[0] != "target" || (tail[1] != "debug" && tail[1] != "release") {
        return Vec::new();
    }
    let project = parts[..parts.len() - 3].join("/");
    if project.is_empty() {
        return Vec::new();
    }
    vec![
        format!("{project}/profiles"),
        format!("{project}/../profiles"),
    ]
}

/// The document `--profile` names, as the report shows it.
struct NamedDocument {
    id: String,
    status: String,
    source: String,
    sha256: String,
}

/// Read what `--profile` names: an ordinary, journal or host profile.
/// `None` when it is none of them.
fn named_document(dir: &str, profiles: &[Profile], value: &str) -> Option<NamedDocument> {
    let ordinary = named_profile(profiles, value).ok().flatten().or_else(|| {
        // The manifest is not loaded when only the journal or the host is asked.
        let skipped = profiles.is_empty() && !value.contains('/');
        let docs = if skipped {
            load_profiles(dir).ok()?
        } else {
            return None;
        };
        docs.into_iter().find(|doc| doc.profile_id == value)
    });
    if let Some(doc) = ordinary {
        return Some(NamedDocument {
            id: doc.profile_id,
            status: doc.status,
            source: doc.origin,
            sha256: doc.sha256,
        });
    }
    let (id, status, from) = match discover_journal_binding(dir, value) {
        Ok(doc) => (doc.profile_id, doc.status, doc.document_source),
        Err(_) => {
            let doc = discover_host_binding(dir, value, true).ok()?;
            (doc.profile_id, doc.status, doc.document_source)
        }
    };
    let (source, sha256) = from.split_once(" sha256:")?;
    Some(NamedDocument {
        id,
        status,
        source: source.to_string(),
        sha256: sha256.to_string(),
    })
}

/// Report one doctor failure on stderr; return EXIT_INVALID.
fn doctor_failed(detail: &str) -> i64 {
    match write_stderr(&format!(
        "memveil doctor: {}\n",
        sanitize_diagnostic(detail)
    )) {
        Ok(()) => EXIT_INVALID,
        Err(_) => EXIT_INTERNAL,
    }
}

/// Report a missing profiles tree on stderr; return EXIT_UNAVAILABLE.
///
/// The missing-manifest shape: the searched directory by basename
/// plus the fixed leaf and the fix, written
/// trusted so the basename and fix survive intact.
fn doctor_unavailable_profiles(dir: &str) -> i64 {
    for line in no_profiles_lines("doctor", dir) {
        if write_stderr_trusted(&line).is_err() {
            return EXIT_INTERNAL;
        }
    }
    EXIT_UNAVAILABLE
}

/// One judged capability: status, reason, code, evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCap {
    /// Capability id.
    pub id: String,
    /// `available`, `available-load-unchecked`, `unavailable`, `unknown`,
    /// or `unsupported`.
    pub status: String,
    /// Human reason.
    pub reason: String,
    /// Fixed remedy; empty when none applies.
    pub remedy: String,
    /// Machine reason code.
    pub reason_code: String,
    /// Evidence lines.
    pub evidence: Vec<String>,
}

impl Default for DoctorCap {
    fn default() -> Self {
        Self {
            id: String::new(),
            status: "unknown".to_string(),
            reason: String::new(),
            remedy: String::new(),
            reason_code: String::new(),
            evidence: Vec::new(),
        }
    }
}

/// Doctor inputs: roots, requested set, objects, load flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    /// Evidence root ("" for the live host).
    pub root: String,
    /// Profiles directory holding `manifest.txt`.
    pub profiles_dir: String,
    /// Why a packaged profiles directory was not used, else "".
    pub profiles_note: String,
    /// Render JSON instead of text.
    pub as_json: bool,
    /// Requested capability list.
    pub capabilities: String,
    /// Attempt channel object override.
    pub object: String,
    /// Lifecycle channel object override.
    pub lc_object: String,
    /// Copy channel object override.
    pub cp_object: String,
    /// Bridge library override.
    pub bridge: String,
    /// True when --bridge was passed.
    pub has_bridge: bool,
    /// Explicit profile id or path: the journal document for
    /// the journal row, and the ordinary explicit profile for
    /// the ordinary rows and the whole-set verdict, like record.
    pub profile: String,
    /// True when --profile was passed.
    pub has_profile: bool,
    /// Explicit journal object path (journal row only).
    pub journal_object: String,
    /// Explicit host object path (host row only).
    pub host_object: String,
    /// Explicit host-leg profile id or path (host row only).
    pub host_profile: String,
    /// True when --host-profile was passed.
    pub has_host_profile: bool,
    /// True when bounded journal caller processing is judged.
    pub journal_callers: bool,
    /// Load every requested object without attaching.
    pub load_check: bool,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            root: String::new(),
            profiles_dir: String::new(),
            profiles_note: String::new(),
            as_json: false,
            capabilities: "all".to_string(),
            object: String::new(),
            lc_object: String::new(),
            cp_object: String::new(),
            bridge: String::new(),
            has_bridge: false,
            profile: String::new(),
            has_profile: false,
            journal_object: String::new(),
            journal_callers: false,
            host_object: String::new(),
            host_profile: String::new(),
            has_host_profile: false,
            load_check: false,
        }
    }
}

/// One admission-judged doctor report, ready to render.
///
/// The 0.1.0 fields keep their meaning; `mode` names the run kind,
/// `btf`/`lockdown` carry the kernel gate facts,
/// `requested`/`prechecks`/`load`/`notes` record the judgment inputs,
/// and every capability gains a machine `reason_code` plus evidence
/// lines. `preflight` carries the bounded confidential-preflight
/// facts; when empty the report renders its pre-preflight shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport2 {
    /// `live` or `fixture`.
    pub origin: String,
    /// Kernel identity.
    pub kernel: KernelInfo,
    /// Guest-technology verdict.
    pub guest: GuestInfo,
    /// True on a validated match.
    pub matched: bool,
    /// True when a profile covers the identity.
    pub has_profile: bool,
    /// Covering profile id.
    pub profile_id: String,
    /// Covering profile status.
    pub profile_status: String,
    /// Covering reason.
    pub profile_reason: String,
    /// Where the covering document came from: `built-in`, `directory` or `file`.
    pub profile_source: String,
    /// SHA-256 of the covering document.
    pub profile_sha256: String,
    /// Path of the worked example in the package; "" when there is none.
    pub example: String,
    /// How a shell starts this program, when its name alone does not; else "".
    pub program: String,
    /// One judged capability per requested id.
    pub caps: Vec<DoctorCap>,
    /// Effective uid.
    pub euid: i64,
    /// Privilege-denied evidence paths.
    pub denied: Vec<String>,
    /// `ready`, `ready-load-unchecked`, or `unavailable`.
    pub verdict: String,
    /// Human verdict line.
    pub summary: String,
    /// True when the clock of this process refuses recording.
    pub clock_refused: bool,
    /// True when the named profile does not support a requested capability.
    pub profile_lacks: bool,
    /// `passive` or `load-check`.
    pub mode: String,
    /// Kernel gate BTF facts.
    pub btf: BtfFacts,
    /// Kernel gate lockdown state.
    pub lockdown: LockdownState,
    /// Requested capability ids in order.
    pub requested: Vec<String>,
    /// Passive pre-check outcomes.
    pub prechecks: Vec<PreCheck>,
    /// One load entry per capability under --load-check.
    pub load: Vec<LoadResult>,
    /// Advisory notes.
    pub notes: Vec<String>,
    /// Bounded confidential-preflight facts.
    pub preflight: PreflightFacts,
}

impl Default for DoctorReport2 {
    fn default() -> Self {
        Self {
            origin: "fixture".to_string(),
            kernel: KernelInfo {
                release: String::new(),
                arch: String::new(),
            },
            guest: GuestInfo {
                tech: "unknown".to_string(),
                signals: Vec::new(),
                asserted: false,
                conflict: String::new(),
            },
            matched: false,
            has_profile: false,
            profile_id: String::new(),
            profile_status: String::new(),
            profile_reason: String::new(),
            profile_source: String::new(),
            profile_sha256: String::new(),
            example: String::new(),
            program: String::new(),
            caps: Vec::new(),
            euid: 0,
            denied: Vec::new(),
            verdict: "unavailable".to_string(),
            summary: String::new(),
            clock_refused: false,
            profile_lacks: false,
            mode: "passive".to_string(),
            btf: BtfFacts {
                state: String::new(),
                bytes: 0,
                has_bytes: false,
                config_btf: String::new(),
                config_src: String::new(),
            },
            lockdown: LockdownState {
                mode: String::new(),
                src: String::new(),
                detail: String::new(),
            },
            requested: Vec::new(),
            prechecks: Vec::new(),
            load: Vec::new(),
            notes: Vec::new(),
            preflight: PreflightFacts::default(),
        }
    }
}

/// Clip text to cap bytes at a UTF-8 edge, else verbatim.
fn clip_n(text: &str, cap: usize) -> String {
    if text.len() <= cap {
        return text.to_string();
    }
    let n = cap.min(text.len());
    text[..text.floor_char_boundary(n)].to_string()
}

/// True when one blank-separated token matches exactly.
fn has_token(cmdline: &str, token: &str) -> bool {
    cmdline
        .split([' ', '\t', '\n', '\r', '\0'])
        .any(|part| part == token)
}

/// True when raw is blank-padded ASCII digits of value 0.
fn ascii_is_zero(raw: &[u8]) -> bool {
    let mut started = false;
    let mut nonzero = false;
    let mut trailing = false;
    for &c in raw {
        if c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d {
            if started {
                trailing = true;
            }
            continue;
        }
        if trailing {
            return false;
        }
        if !c.is_ascii_digit() {
            return false;
        }
        started = true;
        if c != 0x30 {
            nonzero = true;
        }
    }
    started && !nonzero
}

/// True when debugfs shows a swiotlb dir with no slabs.
///
/// The kernel always creates the swiotlb directory and skips its files
/// when the slab count is zero, so an absent directory proves nothing
/// about the pool.
fn swiotlb_pool_inactive(reader: &EvidenceReader) -> bool {
    if file_state(reader, "/sys/kernel/debug/swiotlb") != EVIDENCE_OK {
        return false;
    }
    let npath = "/sys/kernel/debug/swiotlb/io_tlb_nslabs";
    let st = file_state(reader, npath);
    if st == EVIDENCE_ABSENT {
        return true;
    }
    if st != EVIDENCE_OK {
        return false;
    }
    match read_evidence(reader, npath, NSLABS_CAP) {
        Ok(raw) => ascii_is_zero(&raw),
        Err(_) => false,
    }
}

/// True when record refused over a channel object.
fn is_object_refusal(refusal: &str) -> bool {
    if refusal.starts_with("no object:") {
        return true;
    }
    if refusal == "object unreadable" {
        return true;
    }
    if refusal.starts_with("object refused") {
        return true;
    }
    if refusal.starts_with("object ring too large") {
        return true;
    }
    if refusal.contains(" object unreadable") {
        return true;
    }
    if refusal.contains(" object refused") {
        return true;
    }
    refusal.contains(" object ring too large")
}

/// True for 'capability <cap> unsupported by <doc>', and for
/// 'capability <cap> unsupported: <why>' when no doc declares it.
fn is_unsupported_declaration(refusal: &str, cap: &str) -> bool {
    refusal
        .strip_prefix(&format!("capability {cap} unsupported"))
        .is_some_and(|rest| rest.starts_with(" by ") || rest.starts_with(": "))
}

/// One machine code for a record refusal.
///
/// Gate codes pass through; selection refusals decode to the object
/// or profile code from their text.
fn reason_code_for(refusal: &str, code: &str) -> String {
    if code != "profile" {
        return code.to_string();
    }
    if is_object_refusal(refusal) {
        return "object-missing".to_string();
    }
    "profile".to_string()
}

/// One evidence line for a non-pass pre-check.
fn precheck_line(pc: &PreCheck) -> String {
    format!("{}: {}: {}", pc.id, pc.state, pc.reason)
}

/// Channel kind for one capability, else `""`.
fn load_kind(cap_id: &str) -> &str {
    match cap_id {
        CAP_ATTEMPT_TRACE => "attempt",
        CAP_MAPPING_LIFECYCLE => "lifecycle",
        CAP_COPY_ACTUAL => "copy",
        _ => "",
    }
}

/// What a census without root goes on without.
const NO_PAGE_TABLES: &str = "census without root: what this user cannot read, like the page tables, is unavailable in the recording";

/// True when a failed pre-check demotes an admitted row.
///
/// Passive only: under `--load-check` the load itself decides, so the
/// row stays admitted into the load phase.
pub fn precheck_demotes(fail_code: &str, loading: bool) -> bool {
    !fail_code.is_empty() && !loading
}

/// One load entry: attempted result, race synthetic, or skipped.
fn result_for_cap(
    ti: i64,
    results: &[LoadResult],
    synth_caps: &[usize],
    synth_res: &[LoadResult],
    ci: usize,
    cap_id: &str,
) -> LoadResult {
    if ti >= 0 {
        return results[ti as usize].clone();
    }
    for (s, cap) in synth_caps.iter().enumerate() {
        if *cap == ci {
            return synth_res[s].clone();
        }
    }
    let kind = load_kind(cap_id);
    let object = if kind.is_empty() {
        cap_id.to_string()
    } else {
        kind.to_string()
    };
    LoadResult {
        object,
        detail: "passive checks did not pass".to_string(),
        ..LoadResult::default()
    }
}

/// Fold the lifecycle DMA-direction verify into one load result.
///
/// Record verifies live kernel BTF carries the frozen
/// `dma_data_direction` encodings between load and attach and
/// refuses OP_LOAD on drift; doctor judges the same bytes, so a
/// verify failure rewrites the loaded lifecycle result into a
/// no-errno failure carrying the refusal text. Every other row
/// passes through untouched.
fn apply_lifecycle_dma_verify(
    cap_id: &str,
    mut res: LoadResult,
    verdict: &Result<(), SessionError>,
) -> LoadResult {
    if cap_id != CAP_MAPPING_LIFECYCLE || res.state != "loaded" {
        return res;
    }
    if let Err(e) = verdict {
        res.state = "failed".to_string();
        res.detail = e.to_string();
    }
    res
}

/// Live copy-offset verdict for one load target: the same resolver
/// record's install runs, so doctor withholds available where record
/// refuses on a pointee mismatch. Table-less (C-family) targets pass:
/// record skips the install for them too, and their offsets come
/// from CO-RE.
fn copy_preflight_for(ti: i64, targets: &[LoadTarget]) -> Result<(), SessionError> {
    if ti < 0 {
        return Ok(());
    }
    if !declares_copy_table(&targets[ti as usize].elf) {
        return Ok(());
    }
    // Every refusal is the same with and without the private marker.
    resolve_copy_offsets(false).map(|_| ())
}

/// Fold the copy-offset preflight into one load result.
///
/// Record resolves the host field table between load and attach and
/// refuses OP_LOAD when the slots pointee mismatches; doctor judges
/// the same bytes, so a preflight failure rewrites the loaded copy
/// result into a no-errno failure carrying the refusal text. Every
/// other row passes through untouched.
fn apply_copy_preflight(
    cap_id: &str,
    mut res: LoadResult,
    verdict: &Result<(), SessionError>,
) -> LoadResult {
    if cap_id != CAP_COPY_ACTUAL || res.state != "loaded" {
        return res;
    }
    if let Err(e) = verdict {
        res.state = "failed".to_string();
        res.detail = e.to_string();
    }
    res
}

// Test-only count of passive journal evaluations on this
// thread. Thread-local, so parallel unit tests never share
// it: the skip-probing pin resets it, drives one
// ordinary-only report, and requires zero evaluations.
#[cfg(test)]
thread_local! {
    static JOURNAL_DISPATCH_EVALS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of this thread's evaluation count.
#[cfg(test)]
fn journal_dispatch_evals() -> u64 {
    JOURNAL_DISPATCH_EVALS.with(|evals| evals.get())
}

/// Test-only reset of this thread's evaluation count.
#[cfg(test)]
fn reset_journal_dispatch_evals() {
    JOURNAL_DISPATCH_EVALS.with(|evals| evals.set(0));
}

/// Note one passive journal evaluation (test builds only).
#[cfg(test)]
fn note_journal_dispatch_eval() {
    JOURNAL_DISPATCH_EVALS.with(|evals| evals.set(evals.get() + 1));
}

/// Note one passive journal evaluation (no-op off test builds).
#[cfg(not(test))]
fn note_journal_dispatch_eval() {}

#[cfg(test)]
thread_local! {
    static HOST_DISPATCH_EVALS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of this thread's evaluation count.
#[cfg(test)]
fn host_dispatch_evals() -> u64 {
    HOST_DISPATCH_EVALS.with(|evals| evals.get())
}

/// Test-only reset of this thread's evaluation count.
#[cfg(test)]
fn reset_host_dispatch_evals() {
    HOST_DISPATCH_EVALS.with(|evals| evals.set(0));
}

/// Note one passive host evaluation (test builds only).
#[cfg(test)]
fn note_host_dispatch_eval() {
    HOST_DISPATCH_EVALS.with(|evals| evals.set(evals.get() + 1));
}

/// Note one passive host evaluation (no-op off test builds).
#[cfg(not(test))]
fn note_host_dispatch_eval() {}

// Test-only count of ordinary manifest loads on this
// thread. Thread-local, so parallel unit tests never share
// it: the journal-refusal and selection-refusal pins reset
// it, drive one refused report, and require zero loads,
// proving the ordinary manifest was never accessed.
#[cfg(test)]
thread_local! {
    static ORDINARY_MANIFEST_LOADS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of this thread's manifest load count.
#[cfg(test)]
fn ordinary_manifest_loads() -> u64 {
    ORDINARY_MANIFEST_LOADS.with(|loads| loads.get())
}

/// Test-only reset of this thread's manifest load count.
#[cfg(test)]
fn reset_ordinary_manifest_loads() {
    ORDINARY_MANIFEST_LOADS.with(|loads| loads.set(0));
}

/// Note one ordinary manifest load (test builds only).
#[cfg(test)]
fn note_ordinary_manifest_load() {
    ORDINARY_MANIFEST_LOADS.with(|loads| loads.set(loads.get() + 1));
}

/// Note one ordinary manifest load (no-op off test builds).
#[cfg(not(test))]
fn note_ordinary_manifest_load() {}

// Test-only count of default-profiles discoveries on this
// thread. Thread-local, so parallel unit tests never share
// it: the selection-refusal pins reset it, drive one refused
// CLI parse, and require zero probes, proving default
// discovery never touched the manifest.
#[cfg(test)]
thread_local! {
    static PROFILES_DISCOVERIES: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of this thread's manifest probe count.
#[cfg(test)]
fn profiles_discoveries() -> u64 {
    PROFILES_DISCOVERIES.with(|reads| reads.get())
}

/// Test-only reset of this thread's manifest probe count.
#[cfg(test)]
fn reset_profiles_discoveries() {
    PROFILES_DISCOVERIES.with(|reads| reads.set(0))
}

/// Note one default-profiles discovery (test builds only).
#[cfg(test)]
fn note_profiles_discovery() {
    PROFILES_DISCOVERIES.with(|reads| reads.set(reads.get() + 1))
}

/// Note one default-profiles discovery (no-op off test builds).
#[cfg(not(test))]
fn note_profiles_discovery() {}

/// Load the ordinary profiles, counting the access for tests.
///
/// Production behavior is exactly `load_profiles`; test builds
/// additionally note one manifest load, so refusal pins can
/// prove the ordinary manifest was never accessed.
fn load_profiles_counted(
    dir: &str,
) -> Result<Vec<Profile>, crate::model::validate::ValidationError> {
    note_ordinary_manifest_load();
    load_profiles(dir)
}

/// Passive journal admission: discovery plus rebound evidence
/// plus the admission gates, exactly like record's pre-native
/// path, but with no load, no attach, and no output creation.
/// Discovery failures answer the binding code with the
/// discovery fix, mirroring record's discovery arm.
/// `journal_dispatch_for` calls this once per journal report
/// and shares the decision between the row and the
/// whole-set verdict, so the two consumers can never
/// disagree. Journal-less reports never call it.
fn assess_journal_dispatch(
    root: &str,
    profiles_dir: &str,
    profile: &str,
    has_profile: bool,
    journal_object: &str,
    journal_callers: bool,
) -> JournalDispatch {
    note_journal_dispatch_eval();
    let binding = match select_journal_binding(profiles_dir, profile, has_profile) {
        Ok(binding) => binding,
        Err(failure) => {
            return JournalDispatch::Refused(JournalRefusal {
                exit_code: EXIT_REFUSAL,
                reason: JOURNAL_PROFILE_NOT_ADMITTED.to_string(),
                fix: fix_for_discovery(failure),
            });
        }
    };
    let elf = resolve_journal_object(journal_object);
    let evidence = gather_journal_evidence(root, elf.as_deref(), &binding);
    let selection = JournalSelection {
        attempts: false,
        journal: true,
        callers: journal_callers,
    };
    admit_journal(selection, false, &binding, &evidence)
}

/// One passive journal decision for journal selections, else none.
///
/// Reports without the journal skip journal probing entirely:
/// no discovery, no object read, and no binding measurement
/// for a channel the user did not request. Reports selecting
/// the journal compute exactly one decision, shared by the
/// row and the whole-set verdict, so the two consumers can
/// never disagree.
fn journal_dispatch_for(opts: &DoctorOptions, journal_selected: bool) -> Option<JournalDispatch> {
    if !journal_selected {
        return None;
    }
    Some(assess_journal_dispatch(
        &opts.root,
        &opts.profiles_dir,
        &opts.profile,
        opts.has_profile,
        &opts.journal_object,
        opts.journal_callers,
    ))
}

/// Reason code for one journal dispatch: a refusal reads `profile`
/// (the schema's selection-refusal code), readiness `available`.
fn journal_reason_code(dispatch: &JournalDispatch) -> String {
    match dispatch {
        JournalDispatch::Ready(_) => "available".to_string(),
        JournalDispatch::Refused(_) => "profile".to_string(),
    }
}

// `host_dispatch_for` calls this once per host report
// (zero when host-interfaces is unselected or a
// selection refusal skipped dispatch).
fn assess_host_dispatch(
    root: &str,
    profiles_dir: &str,
    host_profile: &str,
    has_host_profile: bool,
    profile: &str,
    has_profile: bool,
    host_object: &str,
) -> HostDispatch {
    note_host_dispatch_eval();
    let (selector, has_selector) = if has_host_profile {
        (host_profile, true)
    } else {
        (profile, has_profile)
    };
    let binding = match select_host_binding(profiles_dir, selector, has_selector) {
        Ok(binding) => binding,
        Err(failure) => {
            return HostDispatch::Refused(HostRefusal {
                exit_code: EXIT_REFUSAL,
                reason: HOST_PROFILE_NOT_ADMITTED.to_string(),
                fix: fix_for_host_discovery(failure),
            });
        }
    };
    let elf = resolve_host_object(host_object, &binding.host_bin);
    let evidence = gather_host_evidence(root, elf.as_deref(), &binding);
    let selection = HostSelection { host: true };
    admit_host(selection, &binding, &evidence)
}

/// One passive host decision for host selections, else none.
///
/// Reports without host-interfaces skip host probing
/// entirely: no discovery, no object read, and no binding
/// measurement for a channel the user did not request.
/// Reports selecting host-interfaces compute exactly one
/// decision, shared by the row and the whole-set verdict,
/// so the two consumers can never disagree.
fn host_dispatch_for(opts: &DoctorOptions, host_selected: bool) -> Option<HostDispatch> {
    if !host_selected {
        return None;
    }
    Some(assess_host_dispatch(
        &opts.root,
        &opts.profiles_dir,
        &opts.host_profile,
        opts.has_host_profile,
        &opts.profile,
        opts.has_profile,
        &opts.host_object,
    ))
}

/// Reason code for one host dispatch: a refusal reads `profile`
/// (the schema's selection-refusal code), readiness `available`.
fn host_reason_code(dispatch: &HostDispatch) -> String {
    match dispatch {
        HostDispatch::Ready(_) => "available".to_string(),
        HostDispatch::Refused(_) => "profile".to_string(),
    }
}

/// Whole-report verdict name from the judged outcomes.
///
/// A refused whole set, or any row below its bar, reads
/// unavailable. An admitted set reads ready only when every
/// mandatory channel has a load witness or is hookless. An admitted
/// capability outside that roster stays explicitly load-unchecked; so do
/// passive runs. An optional census traversal is not a mandatory object.
fn doctor_verdict_name(
    whole_ok: bool,
    all_ok: bool,
    loading: bool,
    selected: &[String],
) -> &'static str {
    // Do not award load proof just because a capability is outside the
    // loader roster. Only the ordinary hookless core can succeed without
    // loading anything; its optional direct-map traversal is separate.
    let checked = !selected.is_empty()
        && selected.iter().all(|id| {
            !load_kind(id).is_empty()
                || matches!(
                    id.as_str(),
                    CAP_CENSUS | CAP_MAPPING_INVENTORY | CAP_EXPOSURE_CONTEXT
                )
        });
    if !whole_ok || !all_ok {
        "unavailable"
    } else if loading && checked {
        "ready"
    } else {
        "ready-load-unchecked"
    }
}

/// Selection refusal for one parsed request, if any.
///
/// Mirrors record's pre-journal prechecks exactly: unwired
/// channels refuse `no-record-channel` first, then host
/// mixes refuse `mixed-envelope-unsupported`, then
/// journal-plus-exposure mixes refuse the same code. All
/// refuse before journal dispatch, manifest access, or
/// ordinary admission, so refused sets never probe
/// journal or host inputs. Returns the whole-set refusal;
/// `None` means the set passes selection.
fn doctor_selection_refusal(ask: &CapsOut) -> Option<ScanDecision> {
    if !ask.unwired.is_empty() {
        return Some(ScanDecision {
            ok: false,
            refusal: format!(
                "capability {} has no record channel",
                ask.unwired.join(", ")
            ),
            refusal_code: "no-record-channel".to_string(),
            ..Default::default()
        });
    }
    if ask.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES) && ask.caps.len() > 1 {
        return Some(ScanDecision {
            ok: false,
            refusal:
                "host interfaces cannot record with other selections: mixed envelope unsupported"
                    .to_string(),
            refusal_code: "mixed-envelope-unsupported".to_string(),
            ..Default::default()
        });
    }
    if ask.caps.iter().any(|cap| cap == CAP_CONVERSION_JOURNAL)
        && ask.caps.iter().any(|cap| {
            cap == CAP_CENSUS
                || cap == CAP_MAPPING_INVENTORY
                || cap == CAP_EXPOSURE_CONTEXT
                || cap == CAP_DMA_PATHS
                || cap == CAP_SHARED_BUFFERS
        })
    {
        return Some(ScanDecision {
            ok: false,
            refusal:
                "journal and exposure selections cannot record together: mixed envelope unsupported"
                    .to_string(),
            refusal_code: "mixed-envelope-unsupported".to_string(),
            ..Default::default()
        });
    }
    None
}

/// Whole-set decision with journal admission parity.
///
/// Mirrors record's pre-native structure: sets without the
/// journal, and sets where an unwired channel refuses first,
/// judge through `decide_record` with record's explicit
/// profile selector. Journal-plus-exposure mixes refuse as
/// mixed-envelope-unsupported before admission; otherwise the
/// journal judges through the one shared passive decision
/// (a refused journal fails the whole set with the journal
/// code), and an admitted journal strips its cap so the
/// remaining ordinary caps judge through `decide_record`
/// with the same forwarded selector. Journal-only admitted
/// sets read ok. Ordinary rows judge with the same forwarded
/// selector (see `assess_doctor_inner`), so rows and verdict
/// agree under an explicit profile. `journal` is `None` when
/// the request selects no journal channel, or when a
/// selection refusal skipped dispatch (unwired and mixed
/// sets return before touching it); any other journal
/// selection without a decision refuses closed (unreachable:
/// the helper always decides non-refused journal
/// selections).
/// Judge the lifetimes runtime leg after a successful
/// whole-set decision, mirroring record: unbound SNP
/// evidence demotes the verdict with case (ii). The document
/// judged is the one the decision bound. Selections
/// without lifetimes, and decisions that already refused,
/// pass through untouched.
fn apply_lifetimes_runtime(
    decision: ScanDecision,
    caps: &[String],
    guest: &GuestInfo,
    hyperv: &HypervInfo,
) -> ScanDecision {
    if !decision.ok {
        return decision;
    }
    if !caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        return decision;
    }
    let (technology, topology) = lifetimes_required_binding(&decision.profile);
    match lifetimes_runtime_decision(guest, hyperv, &technology, &topology) {
        Some(legs) => ScanDecision {
            ok: false,
            refusal: legs.diagnostic,
            refusal_code: legs.code,
            fix: legs.fix,
            ..Default::default()
        },
        None => decision,
    }
}

/// Judge the lifetimes layout/object preflight after a
/// successful whole-set decision, mirroring record: the
/// passive checks run after live binding clears and
/// before the runtime leg. Selections without lifetimes,
/// and decisions that already refused, pass through
/// untouched.
fn apply_lifetimes_preflight(decision: ScanDecision, root: &str, caps: &[String]) -> ScanDecision {
    if !decision.ok {
        return decision;
    }
    if !caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        return decision;
    }
    let preflight = lifetimes_preflight(root);
    if preflight.ok {
        return decision;
    }
    ScanDecision {
        ok: false,
        refusal: preflight.reason,
        refusal_code: LIFETIMES_PROFILE_NOT_ADMITTED.to_string(),
        refusal_unknown: preflight.unknown,
        ..Default::default()
    }
}

/// First failing buffers leg under one evidence root, in
/// record's leg order: the object/BTF preflight, then heap
/// presence, then the iterator target, then tracepoint
/// presence. `None` when every leg clears. Both doctor
/// sites (the whole-set decision and the assess row) judge
/// through this helper, so doctor refuses exactly where
/// record refuses.
fn buffers_leg_failure(root: &str, profile_id: &str) -> Option<(String, bool)> {
    buffers_gate(root, BuffersScope::for_profile(profile_id))
        .err()
        .map(|failure| (failure.reason, failure.unknown))
}

/// Judge the buffers legs after a successful whole-set
/// decision, mirroring record leg for leg. Selections
/// without buffers, and decisions that already refused,
/// pass through untouched.
fn apply_buffers_preflight(decision: ScanDecision, root: &str, caps: &[String]) -> ScanDecision {
    if !decision.ok {
        return decision;
    }
    if !caps.iter().any(|cap| cap == CAP_SHARED_BUFFERS) {
        return decision;
    }
    match buffers_leg_failure(root, &decision.profile.profile_id) {
        None => decision,
        Some((reason, unknown)) => ScanDecision {
            ok: false,
            refusal: reason,
            refusal_code: BUFFERS_PROFILE_NOT_ADMITTED.to_string(),
            refusal_unknown: unknown,
            ..Default::default()
        },
    }
}

/// the lifetimes preflight, and before any loader call.
/// Selections without dma, and decisions that already
/// refused, pass through untouched.
fn apply_dma_preflight(decision: ScanDecision, root: &str, caps: &[String]) -> ScanDecision {
    if !decision.ok {
        return decision;
    }
    if !caps.iter().any(|cap| cap == CAP_DMA_PATHS) {
        return decision;
    }
    let preflight = dma_preflight(root, DmaScope::for_profile(&decision.profile.profile_id));
    if preflight.ok {
        return decision;
    }
    ScanDecision {
        ok: false,
        refusal: preflight.reason,
        refusal_code: DMA_PROFILE_NOT_ADMITTED.to_string(),
        refusal_unknown: preflight.unknown,
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn decide_doctor_whole(
    root: &str,
    kernel: &KernelInfo,
    guest: &GuestInfo,
    hyperv: &HypervInfo,
    profiles: &[Profile],
    object_path: &str,
    lc_path: &str,
    cp_path: &str,
    want: &str,
    profile: &str,
    has_profile: bool,
    journal: Option<&JournalDispatch>,
    host: Option<&HostDispatch>,
) -> ScanDecision {
    let ask = parse_requested_caps(want);
    // Lifetimes static legs first, then the full decision,
    // then the runtime leg: the whole-set verdict matches
    // record's leg order exactly.
    if ask.caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES)
        && let Some(legs) =
            lifetimes_pre_decision(&ask.caps, kernel, profiles, profile, has_profile)
    {
        return ScanDecision {
            ok: false,
            refusal: legs.diagnostic.clone(),
            refusal_code: legs.code.clone(),
            fix: legs.fix.clone(),
            ..Default::default()
        };
    }
    if ask.ok && ask.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES) && ask.caps.len() > 1 {
        return ScanDecision {
            ok: false,
            refusal:
                "host interfaces cannot record with other selections: mixed envelope unsupported"
                    .to_string(),
            refusal_code: "mixed-envelope-unsupported".to_string(),
            ..Default::default()
        };
    }
    if ask.ok && ask.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES) {
        return match host {
            Some(HostDispatch::Refused(refusal)) => ScanDecision {
                ok: false,
                refusal: refusal.reason.clone(),
                refusal_code: "profile".to_string(),
                fix: refusal.fix.clone(),
                ..Default::default()
            },
            Some(HostDispatch::Ready(_)) => ScanDecision {
                ok: true,
                reason: "host admits this host".to_string(),
                ..Default::default()
            },
            None => ScanDecision {
                ok: false,
                refusal: "host decision unavailable".to_string(),
                refusal_code: "profile".to_string(),
                ..Default::default()
            },
        };
    }
    if !ask.ok
        || !ask.caps.iter().any(|cap| cap == CAP_CONVERSION_JOURNAL)
        || !ask.unwired.is_empty()
    {
        return apply_lifetimes_runtime(
            apply_buffers_preflight(
                apply_dma_preflight(
                    apply_lifetimes_preflight(
                        decide_record(
                            root,
                            kernel,
                            profiles,
                            profile,
                            has_profile,
                            object_path,
                            lc_path,
                            cp_path,
                            want,
                        ),
                        root,
                        &ask.caps,
                    ),
                    root,
                    &ask.caps,
                ),
                root,
                &ask.caps,
            ),
            &ask.caps,
            guest,
            hyperv,
        );
    }
    if ask.caps.iter().any(|cap| {
        cap == CAP_CENSUS
            || cap == CAP_MAPPING_INVENTORY
            || cap == CAP_EXPOSURE_CONTEXT
            || cap == CAP_DMA_PATHS
            || cap == CAP_SHARED_BUFFERS
    }) {
        return ScanDecision {
            ok: false,
            refusal:
                "journal and exposure selections cannot record together: mixed envelope unsupported"
                    .to_string(),
            refusal_code: "mixed-envelope-unsupported".to_string(),
            ..Default::default()
        };
    }
    match journal {
        Some(JournalDispatch::Refused(refusal)) => ScanDecision {
            ok: false,
            refusal: refusal.reason.clone(),
            refusal_code: "profile".to_string(),
            fix: refusal.fix.clone(),
            ..Default::default()
        },
        Some(JournalDispatch::Ready(_)) => {
            let stripped: Vec<String> = ask
                .caps
                .iter()
                .filter(|cap| *cap != CAP_CONVERSION_JOURNAL)
                .cloned()
                .collect();
            if stripped.is_empty() {
                return ScanDecision {
                    ok: true,
                    reason: "journal admits this host".to_string(),
                    ..Default::default()
                };
            }
            apply_lifetimes_runtime(
                apply_buffers_preflight(
                    apply_dma_preflight(
                        apply_lifetimes_preflight(
                            decide_record(
                                root,
                                kernel,
                                profiles,
                                profile,
                                has_profile,
                                object_path,
                                lc_path,
                                cp_path,
                                &stripped.join(","),
                            ),
                            root,
                            &stripped,
                        ),
                        root,
                        &stripped,
                    ),
                    root,
                    &stripped,
                ),
                &stripped,
                guest,
                hyperv,
            )
        }
        // Unreachable: the helper always decides journal
        // selections, so a journal mix without a decision
        // refuses closed instead of judging half a set.
        None => ScanDecision {
            ok: false,
            refusal: "journal decision unavailable".to_string(),
            refusal_code: "profile".to_string(),
            ..Default::default()
        },
    }
}

/// Judge every requested capability through record admission.
///
/// Passive: no BPF load, no attach, no bridge access. Each of the three
/// record capabilities runs `decide_record` over its own set for its
/// display row, and the verdict judges the requested set through one
/// more call; conversion-observe has no record channel and the
/// conversion-journal row judges its selection through journal
/// admission (readiness or the frozen refusal codes, never a
/// blanket unsupported). A failed passive pre-check demotes an
/// admitted capability to unavailable with that
/// check's code. Bad roots, profiles, or capability lists yield an
/// unavailable report naming the failure; the exit-code mapping lives in
/// `run_doctor_opts`. On the live host, `--load-check` tries the three
/// supported load checks without attaching. Successfully loaded objects
/// read `available` and the verdict is `ready` only when every mandatory
/// channel is covered. Hookless core rows need no load; other selected
/// channels without a load check keep the verdict explicitly load-unchecked.
/// Preflight facts collect alongside the gate facts
/// from the same reader; error reports keep them empty. Observed
/// facts append `preflight ...` notes after the existing ones, so
/// the JSON keeps its schema and empty facts render nothing.
///
/// The loader links statically, so the bridge override has no effect.
/// Census traversal readiness lines (passive): input
/// resolvability plus the lockdown hard block. Display only:
/// unreadiness degrades the traversal row at capture time,
/// never the census row itself.
fn traversal_readiness_lines(reader: &EvidenceReader, lockdown_mode: &str) -> Vec<String> {
    if lockdown_mode == "confidentiality" {
        return vec![
            "traversal refused under lockdown=confidentiality: BPF is blocked".to_string(),
        ];
    }
    match crate::capture::direct_map::resolve_inputs(reader) {
        Ok(inputs) => vec![format!(
            "traversal ready: iomem span, {}-level paging, and page-table symbols resolvable",
            inputs.levels
        )],
        Err(refusal) => {
            let specific = refusal
                .detail
                .strip_prefix("direct-map-census: ")
                .unwrap_or(&refusal.detail);
            vec![format!("traversal {}: {specific}", refusal.reason)]
        }
    }
}

/// The recorded identity of `profile` against `root`.
fn identity_verdict(root: &str, release: &str, profile: &Profile) -> NarrowVerdict {
    let source = &profile.identity.source;
    let stop = |state: &str, key: &str| NarrowVerdict {
        state: state.to_string(),
        key: key.to_string(),
    };
    if release != source.revision {
        return stop("mismatch", "revision");
    }
    let hook = select_attempt_hook(profile);
    if !hook.ok {
        return stop("uncheckable", "hook");
    }
    check_identity_bindings(root, release, &source.note, &hook.hook.format_path)
}

/// The profile to name without `--profile`: a validated one whose identity
/// holds, else the first for this architecture. A validated status alone is
/// no match, so the reason names what did not hold.
fn default_profile(root: &str, kernel: &KernelInfo, profiles: &[Profile]) -> ProfileDecision {
    let mut near = String::new();
    for profile in profiles {
        if profile.status != "validated" || profile.identity.arch != kernel.arch {
            continue;
        }
        let verdict = identity_verdict(root, &kernel.release, profile);
        if verdict.state == "bound" {
            return select_profile(kernel, std::slice::from_ref(profile));
        }
        if near.is_empty() {
            near = format!(
                "{} identity {}: {}",
                profile.profile_id, verdict.state, verdict.key
            );
        }
    }
    let mut out = select_profile(kernel, profiles);
    if out.matched {
        out.matched = false;
        let id = &out.profile.profile_id;
        let why = near.strip_prefix(id.as_str()).unwrap_or(&near);
        out.reason = format!("profile {id} covers this identity but{why}");
    } else if !near.is_empty() {
        out.reason += &format!("; {near}");
    }
    out
}

pub fn assess_doctor(opts: &DoctorOptions) -> DoctorReport2 {
    // Selection refusals precede journal dispatch, like
    // record: every refused set — unwired requests without
    // the journal included — never probes journal inputs
    // (zero evaluations).
    let ask = parse_requested_caps(&opts.capabilities);
    let journal_selected = ask.ok && ask.caps.iter().any(|cap| cap == CAP_CONVERSION_JOURNAL);
    let host_selected = ask.ok && ask.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES);
    let skip_for_selection = doctor_selection_refusal(&ask).is_some();
    let dispatch = if skip_for_selection {
        None
    } else {
        journal_dispatch_for(opts, journal_selected)
    };
    let host_dispatch = if skip_for_selection {
        None
    } else {
        host_dispatch_for(opts, host_selected)
    };
    assess_doctor_inner(opts, dispatch, host_dispatch)
}

/// Judge one report over a precomputed journal decision.
///
/// `journal_dispatch` is the report's one passive journal
/// decision (`None` when the request selects no journal
/// channel, or when a selection refusal skipped dispatch):
/// the row and the whole-set verdict share it, so one report
/// never holds two admission decisions. Record parity:
/// selection refusals precede journal dispatch and manifest
/// access; journal admission precedes the ordinary manifest,
/// so a refused journal skips ordinary manifest access and
/// ordinary admission entirely, and ordinary rows stay
/// unjudged then.
fn assess_doctor_inner(
    opts: &DoctorOptions,
    journal_dispatch: Option<JournalDispatch>,
    host_dispatch: Option<HostDispatch>,
) -> DoctorReport2 {
    let mut out = DoctorReport2::default();
    let reader = match open_evidence_reader(&opts.root) {
        Ok(reader) => reader,
        Err(e) => {
            out.summary = format!("unavailable: cannot open evidence: {e}");
            return out;
        }
    };
    if reader.root.is_empty() {
        out.origin = "live".to_string();
    }
    let env: EnvironmentEvidence = detect_environment(&reader);
    out.kernel = env.kernel.clone();
    out.guest = env.guest.clone();
    out.euid = reader.euid;
    out.denied.clone_from(&env.denied);
    let ask = parse_requested_caps(&opts.capabilities);
    if !ask.ok {
        out.summary = format!("unavailable: {}", invalid_capability_message(&ask.err));
        return out;
    }
    // Record parity: selection refusals precede journal
    // dispatch and manifest access, so every refused set —
    // unwired requests without the journal included — skips
    // both. Journal-only record never loads the ordinary
    // manifest, so journal-only doctor skips it too (no
    // matched ordinary profile is reported). A refused
    // journal skips ordinary manifest access and ordinary
    // admission entirely, like record's early return —
    // ordinary rows stay unjudged then, even with a valid
    // manifest. Any other request still requires the
    // manifest, like record.
    let selection_refusal = doctor_selection_refusal(&ask);
    let skip_for_selection = selection_refusal.is_some();
    let journal_only = ask.caps.len() == 1 && ask.caps[0] == CAP_CONVERSION_JOURNAL;
    let journal_refused = matches!(journal_dispatch, Some(JournalDispatch::Refused(_)));
    let host_only = ask.caps.len() == 1 && ask.caps[0] == CAP_HOST_INTERFACES;
    let host_refused = matches!(host_dispatch, Some(HostDispatch::Refused(_)));
    let mut manifest_skipped = false;
    let profiles: Vec<Profile> =
        if skip_for_selection || journal_only || journal_refused || host_only || host_refused {
            if !journal_only && !host_only {
                manifest_skipped = true;
            }
            Vec::new()
        } else {
            match load_profiles_counted(&opts.profiles_dir) {
                Ok(profiles) => profiles,
                Err(e) => {
                    out.summary = format!("unavailable: cannot load profiles: {e}");
                    return out;
                }
            }
        };
    let explicit = if opts.has_profile {
        explicit_profile(&opts.profiles_dir, &profiles, &opts.profile)
    } else {
        String::new()
    };
    out.example = find_example(&opts.profiles_dir);
    out.program = typed_program();
    if opts.has_profile {
        // Every row judges the named document, so the report names it too.
        if let Some(named) = named_document(&opts.profiles_dir, &profiles, &explicit) {
            out.has_profile = true;
            out.profile_reason = format!("profile {} named by --profile", named.id);
            out.profile_id = named.id;
            out.profile_status = named.status;
            out.profile_source = named.source;
            out.profile_sha256 = named.sha256;
        } else {
            out.profile_reason = "no readable profile for --profile".to_string();
        }
    } else {
        // Only here: judging identities reads and hashes files.
        let decision = default_profile(&opts.root, &env.kernel, &profiles);
        out.matched = decision.matched;
        out.has_profile = decision.has_profile;
        if decision.has_profile {
            out.profile_id = decision.profile.profile_id.clone();
            out.profile_status = decision.profile.status.clone();
            out.profile_source = decision.profile.origin.clone();
            out.profile_sha256 = decision.profile.sha256.clone();
        }
        out.profile_reason = decision.reason.clone();
    }
    out.requested.clone_from(&ask.caps);
    let gated = kernel_gate(&reader, &env.kernel.release, &ask.caps);
    out.btf = gated.btf.clone();
    out.lockdown = gated.lockdown.clone();
    out.preflight = collect_preflight(&reader, &env.kernel.release, &out.lockdown);
    let object_path = resolve_object(&opts.object);
    let lc_path = resolve_object(&opts.lc_object);
    let cp_path = resolve_object(&opts.cp_object);
    let mut need: i64 = 0;
    let mut identity_objects = 0;
    for cap in &ask.caps {
        let mut p = object_path.clone();
        if cap == CAP_MAPPING_LIFECYCLE {
            p = lc_path.clone();
        } else if cap == CAP_COPY_ACTUAL {
            p = cp_path.clone();
        } else if cap != CAP_ATTEMPT_TRACE {
            continue;
        }
        if p.is_empty() {
            continue;
        }
        let elf = match read_host_file(&p, "object", OBJECT_BYTES_CAP) {
            Ok(elf) => elf,
            Err(_) => continue,
        };
        let mb = read_object_map_bytes(&elf);
        if !mb.ok || mb.bytes <= 0 {
            continue;
        }
        if (cap == CAP_MAPPING_LIFECYCLE || cap == CAP_COPY_ACTUAL)
            && crate::bpf::session::declared_map_specs(&elf)
                .is_some_and(|maps| crate::bpf::maps::has_identity_maps(&maps))
        {
            identity_objects += 1;
        }
        if need <= i64::MAX - mb.bytes {
            need += mb.bytes;
        } else {
            need = i64::MAX;
        }
    }
    // Lifecycle and copy share one instance of the identity maps.
    if identity_objects == 2 {
        need = need.saturating_sub(crate::bpf::maps::shared_identity_bytes());
    }
    let privc = check_privilege(&reader);
    let mem = check_memcg(&reader, need);
    let unp = check_unprivileged_bpf(&reader);
    out.prechecks.push(privc.clone());
    out.prechecks.push(mem.clone());
    out.prechecks.push(unp.clone());
    let mut fail_code = String::new();
    let mut fail_reason = String::new();
    if privc.state == "fail" {
        fail_code = privc.code.clone();
        fail_reason = privc.reason.clone();
    } else if mem.state == "fail" {
        fail_code = mem.code.clone();
        fail_reason = mem.reason.clone();
    }
    let loading = opts.load_check && opts.root.is_empty();
    let mut plines: Vec<String> = Vec::new();
    if privc.state != "pass" && plines.len() < 64 {
        plines.push(clip_n(&precheck_line(&privc), 512));
    }
    if mem.state != "pass" && plines.len() < 64 {
        plines.push(clip_n(&precheck_line(&mem), 512));
    }
    if unp.state != "pass" && plines.len() < 64 {
        plines.push(clip_n(&precheck_line(&unp), 512));
    }
    // The verdict judges the requested set as one record admission;
    // per-capability rows are display only.
    let whole_want = ask.caps.join(",");
    let whole = decide_doctor_whole(
        &opts.root,
        &env.kernel,
        &env.guest,
        &env.hyperv,
        &profiles,
        &object_path,
        &lc_path,
        &cp_path,
        &whole_want,
        &explicit,
        opts.has_profile,
        journal_dispatch.as_ref(),
        host_dispatch.as_ref(),
    );
    for cap in &ask.caps {
        let mut entry = DoctorCap {
            id: cap.clone(),
            ..DoctorCap::default()
        };
        if cap == CAP_CONVERSION_OBSERVE {
            entry.status = "unsupported".to_string();
            entry.reason = format!("capability {cap} has no record channel");
            entry.reason_code = "unsupported".to_string();
            out.caps.push(entry);
            continue;
        }
        if cap == CAP_CONVERSION_JOURNAL {
            // Passive journal admission: the report's one
            // shared dispatch (discovery plus rebound
            // evidence plus gates, like record's pre-native
            // path, with record's selection flags:
            // --profile, --journal-object, --journal-callers
            // judge this row only). Readiness reads
            // available-load-unchecked (the row loads
            // nothing, like the hookless rows); refusals read
            // unavailable with the frozen code and the failed
            // gate as remedy. Selection-refused sets carry
            // no dispatch: the row reports the selection
            // refusal without probing journal inputs.
            let dispatch = match &journal_dispatch {
                Some(dispatch) => dispatch,
                None => {
                    if let Some(refusal) = &selection_refusal {
                        entry.status = "unavailable".to_string();
                        // The schema has no channel-less or
                        // mixed-envelope code: report the shared
                        // unsupported code (like the channel-less
                        // rows) and retain the specific refusal in
                        // the diagnostic text.
                        entry.reason = clip_n(
                            &format!("{} [{}]", refusal.refusal, refusal.refusal_code),
                            512,
                        );
                        entry.reason_code = "unsupported".to_string();
                        entry.remedy = clip_n(&refusal.fix, 512);
                        out.caps.push(entry);
                        continue;
                    }
                    // Unreachable: journal selections always
                    // carry a decision unless a selection
                    // refusal skipped dispatch. Fails closed
                    // instead of judging half a row.
                    entry.status = "unavailable".to_string();
                    entry.reason = "journal decision unavailable".to_string();
                    entry.reason_code = "profile".to_string();
                    out.caps.push(entry);
                    continue;
                }
            };
            entry.reason_code = journal_reason_code(dispatch);
            match dispatch {
                JournalDispatch::Refused(refusal) => {
                    entry.status = "unavailable".to_string();
                    entry.reason = clip_n(&refusal.reason, 512);
                    entry.remedy = clip_n(&refusal.fix, 512);
                }
                JournalDispatch::Ready(ready) => {
                    if precheck_demotes(&fail_code, loading) {
                        entry.status = "unavailable".to_string();
                        entry.reason = clip_n(&fail_reason, 512);
                        entry.reason_code = fail_code.clone();
                        entry.remedy = clip_n(&remedy_for(&fail_code), 512);
                    } else {
                        entry.status = "available-load-unchecked".to_string();
                        entry.reason = clip_n(
                            &format!("journal profile {} admits this host", ready.profile_id),
                            512,
                        );
                        entry.remedy = String::new();
                    }
                    for line in &plines {
                        if entry.evidence.len() < 64 {
                            entry.evidence.push(line.clone());
                        }
                    }
                }
            }
            out.caps.push(entry);
            continue;
        }
        if cap == CAP_HOST_INTERFACES {
            // Passive host admission: the report's one
            // shared dispatch (discovery plus rebound
            // evidence plus gates, like record's pre-native
            // path, with record's selection flags:
            // --host-profile (else --profile) and
            // --host-object judge this row only). Readiness
            // reads available-load-unchecked (the row loads
            // nothing, like the hookless rows); refusals read
            // unavailable with the frozen code and the failed
            // gate as remedy. Selection-refused sets carry
            // no dispatch: the row reports the selection
            // refusal without probing host inputs.
            let dispatch = match &host_dispatch {
                Some(dispatch) => dispatch,
                None => {
                    if let Some(refusal) = &selection_refusal {
                        entry.status = "unavailable".to_string();
                        entry.reason = clip_n(
                            &format!("{} [{}]", refusal.refusal, refusal.refusal_code),
                            512,
                        );
                        entry.reason_code = "unsupported".to_string();
                        entry.remedy = clip_n(&refusal.fix, 512);
                        out.caps.push(entry);
                        continue;
                    }
                    entry.status = "unavailable".to_string();
                    entry.reason = "host decision unavailable".to_string();
                    entry.reason_code = "profile".to_string();
                    out.caps.push(entry);
                    continue;
                }
            };
            entry.reason_code = host_reason_code(dispatch);
            match dispatch {
                HostDispatch::Refused(refusal) => {
                    entry.status = "unavailable".to_string();
                    entry.reason = clip_n(&refusal.reason, 512);
                    entry.remedy = clip_n(&refusal.fix, 512);
                }
                HostDispatch::Ready(ready) => {
                    if precheck_demotes(&fail_code, loading) {
                        entry.status = "unavailable".to_string();
                        entry.reason = clip_n(&fail_reason, 512);
                        entry.reason_code = fail_code.clone();
                        entry.remedy = clip_n(&remedy_for(&fail_code), 512);
                    } else {
                        entry.status = "available-load-unchecked".to_string();
                        entry.reason = clip_n(
                            &format!("host profile {} admits this host", ready.profile_id),
                            512,
                        );
                        entry.remedy = String::new();
                    }
                    for line in &plines {
                        if entry.evidence.len() < 64 {
                            entry.evidence.push(line.clone());
                        }
                    }
                }
            }
            out.caps.push(entry);
            continue;
        }
        // Channel-less rows need no manifest: they render
        // even when a selection refusal skipped it, exactly
        // as standalone. Wired rows below stay unjudged then.
        if is_planned_capability(cap) && !is_adapter_shipped(cap) {
            entry.status = "unsupported".to_string();
            entry.reason = format!("capability {cap} has no record channel");
            // Same code as conversion-observe: the doctor
            // schema has no channel-less code, and the row
            // means the same thing (unsupported channel).
            entry.reason_code = "unsupported".to_string();
            out.caps.push(entry);
            continue;
        }
        // A refused journal or a selection refusal skips
        // ordinary admission: wired ordinary rows stay
        // unjudged (no manifest was read to judge them with)
        // while the verdict carries the refusal.
        if manifest_skipped {
            continue;
        }
        // Shipped rows need an exact platform cell, like
        // the record path: unmapped verdicts refuse the row
        // instead of claiming a cell. The two-axis mapping
        // judges every planned capability, so a Hyper-V
        // verdict maps while an unknown one still refuses.
        let cell = platform_cell_for_capability(cap, &env.guest, &env.hyperv);
        if is_planned_capability(cap) && cell.is_none() {
            entry.status = "unavailable".to_string();
            entry.reason = unknown_cell_reason(cap, &env.guest, &env.hyperv);
            entry.reason_code = "profile".to_string();
            entry.remedy = unknown_cell_remedy(&env.guest, &env.hyperv);
            out.caps.push(entry);
            continue;
        }
        if is_planned_capability(cap) && cell == Some(UNVERIFIED_CELL) {
            let mut said = "guest type unverified; usable without it".to_string();
            let remedy = unknown_cell_remedy(&env.guest, &env.hyperv);
            if !remedy.is_empty() {
                said += &format!(". To identify it, {remedy}");
            }
            entry.evidence.push(said);
        }
        // Hookless caps check alone: pairing census,
        // mapping, or context with the attempt channel
        // would demand tracepoint interfaces the channel
        // never uses.
        let want = if cap == CAP_ATTEMPT_TRACE {
            CAP_ATTEMPT_TRACE.to_string()
        } else if cap == CAP_CENSUS {
            CAP_CENSUS.to_string()
        } else if cap == CAP_MAPPING_INVENTORY {
            CAP_MAPPING_INVENTORY.to_string()
        } else if cap == CAP_EXPOSURE_CONTEXT {
            CAP_EXPOSURE_CONTEXT.to_string()
        } else if cap == CAP_OBJECT_LIFETIMES {
            CAP_OBJECT_LIFETIMES.to_string()
        } else if cap == CAP_DMA_PATHS {
            CAP_DMA_PATHS.to_string()
        } else if cap == CAP_SHARED_BUFFERS {
            CAP_SHARED_BUFFERS.to_string()
        } else {
            format!("attempt-trace,{cap}")
        };
        // Rows judge with the effective explicit selector,
        // like the whole-set verdict and record: a passing
        // explicit profile must not be vetoed by a refusing
        // default. Load-check targets derive from these rows,
        // so they follow the same selector.
        if cap == CAP_OBJECT_LIFETIMES {
            let single = vec![CAP_OBJECT_LIFETIMES.to_string()];
            if let Some(legs) =
                lifetimes_pre_decision(&single, &env.kernel, &profiles, &explicit, opts.has_profile)
            {
                // The same static legs record reaches:
                // binding (i) with its frozen code. The
                // runtime leg judges after the row decision
                // below, exactly like record.
                entry.status = "unavailable".to_string();
                entry.reason = clip_n(&legs.diagnostic, 512);
                entry.reason_code = legs.code.clone();
                entry.remedy = clip_n(&legs.fix, 512);
                out.caps.push(entry);
                continue;
            }
        }
        // A hookless row of an admitted request is that request's
        // decision: judged alone it could refuse what record admits.
        let whole_admits = whole.ok && !whole.profile.profile_id.is_empty();
        let pick = if whole_admits && HOOKLESS_CAPS.contains(&cap.as_str()) {
            whole.clone()
        } else {
            decide_record(
                &opts.root,
                &env.kernel,
                &profiles,
                &explicit,
                opts.has_profile,
                &object_path,
                &lc_path,
                &cp_path,
                &want,
            )
        };
        if !pick.ok {
            if is_unsupported_declaration(&pick.refusal, cap) {
                entry.status = "unsupported".to_string();
                entry.reason_code = "unsupported".to_string();
            } else if pick.refusal_unknown {
                entry.status = "unknown".to_string();
                entry.reason_code = reason_code_for(&pick.refusal, &pick.refusal_code);
            } else {
                entry.status = "unavailable".to_string();
                entry.reason_code = reason_code_for(&pick.refusal, &pick.refusal_code);
            }
            entry.reason = clip_n(&pick.refusal, 512);
            if !pick.fix.is_empty() {
                entry.remedy = clip_n(&pick.fix, 512);
            } else {
                entry.remedy = clip_n(&remedy_for(&entry.reason_code), 512);
            }
            out.caps.push(entry);
            continue;
        }
        if cap == CAP_OBJECT_LIFETIMES {
            // The layout/object preflight judges after
            // live binding clears and before the runtime
            // leg, exactly like record: any failure
            // demotes the row with case (i).
            let preflight = lifetimes_preflight(&opts.root);
            if !preflight.ok {
                if preflight.unknown {
                    entry.status = "unknown".to_string();
                } else {
                    entry.status = "unavailable".to_string();
                }
                entry.reason = clip_n(&preflight.reason, 512);
                entry.reason_code = LIFETIMES_PROFILE_NOT_ADMITTED.to_string();
                entry.remedy = clip_n(&remedy_for(LIFETIMES_PROFILE_NOT_ADMITTED), 512);
                out.caps.push(entry);
                continue;
            }
        }
        if cap == CAP_DMA_PATHS {
            // The geometry/offset preflight judges after
            // live binding clears, exactly like record:
            // any failure demotes the row under the dma
            // code.
            let scope = DmaScope::for_profile(&pick.profile.profile_id);
            let preflight = dma_preflight(&opts.root, scope);
            if !preflight.ok {
                if preflight.unknown {
                    entry.status = "unknown".to_string();
                } else {
                    entry.status = "unavailable".to_string();
                }
                entry.reason = clip_n(&preflight.reason, 512);
                entry.reason_code = DMA_PROFILE_NOT_ADMITTED.to_string();
                entry.remedy = clip_n(&remedy_for(DMA_PROFILE_NOT_ADMITTED), 512);
                out.caps.push(entry);
                continue;
            }
        }
        if cap == CAP_DMA_PATHS {
            let scope = DmaScope::for_profile(&pick.profile.profile_id);
            let gaps = dma_preflight(&opts.root, scope).unrecorded;
            if !gaps.is_empty() {
                entry.evidence.push(clip_n(
                    &format!("kernel DMA paths not recorded: {}", gaps.join(", ")),
                    512,
                ));
            }
        }
        if cap == CAP_DMA_PATHS
            && DmaScope::for_profile(&pick.profile.profile_id) == DmaScope::PageCoherent
        {
            entry.evidence.push(
                "page mapping and coherent allocation only; scatter-gather and virtio queues not selected"
                    .to_string(),
            );
        }
        if cap == CAP_SHARED_BUFFERS {
            // The object/BTF/heap/iterator/tracepoint legs
            // judge after live binding clears, exactly
            // like record: any failure demotes the row
            // under the buffers code.
            if !BuffersScope::for_profile(&pick.profile.profile_id).scans() {
                entry
                    .evidence
                    .push("events-only scope: no iterator or baseline enumeration".to_string());
            }
            if let Some((reason, unknown)) =
                buffers_leg_failure(&opts.root, &pick.profile.profile_id)
            {
                if unknown {
                    entry.status = "unknown".to_string();
                } else {
                    entry.status = "unavailable".to_string();
                }
                entry.reason = clip_n(&reason, 512);
                entry.reason_code = BUFFERS_PROFILE_NOT_ADMITTED.to_string();
                entry.remedy = clip_n(&remedy_for(BUFFERS_PROFILE_NOT_ADMITTED), 512);
                out.caps.push(entry);
                continue;
            }
        }
        if cap == CAP_OBJECT_LIFETIMES {
            let (technology, topology) = lifetimes_required_binding(&pick.profile);
            if let Some(legs) =
                lifetimes_runtime_decision(&env.guest, &env.hyperv, &technology, &topology)
            {
                // The runtime leg judges after live binding
                // clears, exactly like record: unbound SNP
                // evidence demotes the row with case (ii).
                entry.status = "unavailable".to_string();
                entry.reason = clip_n(&legs.diagnostic, 512);
                entry.reason_code = legs.code.clone();
                entry.remedy = clip_n(&legs.fix, 512);
                out.caps.push(entry);
                continue;
            }
        }
        // The row names the profile record would write for the whole
        // request, or the one that admits the row alone when the
        // request as a whole refuses.
        let named = if whole_admits { &whole } else { &pick };
        // These record guest files. Keep the BPF prechecks visible, but
        // apply them only to rows that cannot do without BPF: census
        // then records without the page tables.
        let records_without_bpf = matches!(
            cap.as_str(),
            CAP_CENSUS | CAP_MAPPING_INVENTORY | CAP_EXPOSURE_CONTEXT
        );
        if !records_without_bpf && precheck_demotes(&fail_code, loading) {
            entry.status = "unavailable".to_string();
            entry.reason = clip_n(&fail_reason, 512);
            entry.reason_code = fail_code.clone();
            entry.remedy = clip_n(&remedy_for(&fail_code), 512);
        } else {
            entry.status = "available-load-unchecked".to_string();
            entry.reason = clip_n(&named.reason, 512);
            entry.reason_code = "available".to_string();
            entry.remedy = String::new();
        }
        for line in &plines {
            if entry.evidence.len() < 64 {
                entry.evidence.push(line.clone());
            }
        }
        if entry.id == CAP_CENSUS && entry.evidence.len() < 64 {
            // Per-row profile attribution, never just the
            // summary's first covering profile.
            entry.evidence.push(format!(
                "admitted under profile {} ({})",
                named.profile.profile_id, named.kind
            ));
            let traversal = if privc.state == "fail" {
                out.notes.push(NO_PAGE_TABLES.to_string());
                Vec::new()
            } else {
                traversal_readiness_lines(&reader, &out.lockdown.mode)
            };
            for line in traversal {
                if entry.evidence.len() < 64 {
                    entry.evidence.push(line);
                }
            }
        }
        out.caps.push(entry);
    }
    // The displayed profile follows the effective ordinary
    // admission decision, like the rows and the verdict: a
    // ready report names the profile that admitted the
    // request (explicit or default), never a separate default
    // match or none. Unavailable reports keep the document
    // named by --profile, else the default
    // match for diagnosis; journal-only admissions carry no
    // ordinary profile.
    if whole.ok && !whole.profile.profile_id.is_empty() {
        out.matched = whole.kind == "validated";
        out.has_profile = true;
        out.profile_id = whole.profile.profile_id.clone();
        out.profile_status = whole.profile.status.clone();
        out.profile_source = whole.profile.origin.clone();
        out.profile_sha256 = whole.profile.sha256.clone();
        out.profile_reason = whole.reason.clone();
    }
    if loading {
        out.mode = "load-check".to_string();
        let mut targets: Vec<LoadTarget> = Vec::new();
        let mut target_for_cap: Vec<i64> = vec![-1; out.caps.len()];
        let mut synth_caps: Vec<usize> = Vec::new();
        let mut synth_res: Vec<LoadResult> = Vec::new();
        for (i, cap) in out.caps.iter().enumerate() {
            let kind = load_kind(&cap.id);
            if kind.is_empty() {
                continue;
            }
            if cap.status != "available-load-unchecked" {
                continue;
            }
            let mut path = object_path.clone();
            if kind == "lifecycle" {
                path = lc_path.clone();
            } else if kind == "copy" {
                path = cp_path.clone();
            }
            // Load targets resolve like admission (explicit path
            // wins, else the embedded object), so passive and
            // load-check judge the same bytes under zero-config.
            let elf = match resolve_channel_object(&path, kind) {
                Ok(elf) => elf,
                Err(_) => {
                    synth_caps.push(i);
                    synth_res.push(LoadResult {
                        object: kind.to_string(),
                        state: "failed".to_string(),
                        detail: "object unreadable at load".to_string(),
                        ..LoadResult::default()
                    });
                    continue;
                }
            };
            let programs = if kind == "attempt" {
                attempt_program_names()
            } else if kind == "lifecycle" {
                lifecycle_program_names()
            } else {
                copy_program_names()
            };
            let target = LoadTarget {
                kind: kind.to_string(),
                elf,
                programs,
            };
            target_for_cap[i] = targets.len() as i64;
            targets.push(target);
        }
        // The loader links statically, so loads never depend on a
        // bridge file.
        let results: Vec<LoadResult> = if targets.is_empty() {
            Vec::new()
        } else {
            load_check(&targets)
        };
        for i in 0..out.caps.len() {
            let cap_id = out.caps[i].id.clone();
            // No load target, no ledger entry: hookless
            // rows load nothing, so synthesizing a
            // "passive checks did not pass" result for
            // them would misreport healthy rows.
            if load_kind(&cap_id).is_empty() {
                continue;
            }
            let res = result_for_cap(
                target_for_cap[i],
                &results,
                &synth_caps,
                &synth_res,
                i,
                &cap_id,
            );
            // Record refuses OP_LOAD on DMA-direction drift, so a
            // loaded lifecycle row is not available until the same
            // verify passes here.
            let res = if cap_id == CAP_MAPPING_LIFECYCLE && res.state == "loaded" {
                apply_lifecycle_dma_verify(&cap_id, res, &verify_lifecycle_dirs())
            } else {
                res
            };
            // Record refuses OP_LOAD when the copy slots pointee
            // mismatches, so a loaded copy row is not available
            // until the same preflight passes here.
            let res = if cap_id == CAP_COPY_ACTUAL && res.state == "loaded" {
                apply_copy_preflight(
                    &cap_id,
                    res,
                    &copy_preflight_for(target_for_cap[i], &targets),
                )
            } else {
                res
            };
            if res.state == "loaded" {
                out.caps[i].status = "available".to_string();
            } else if res.state == "failed" {
                out.caps[i].status = "unavailable".to_string();
                if res.errno.is_empty() {
                    out.caps[i].reason = clip_n(&res.detail, 512);
                } else {
                    out.caps[i].reason =
                        clip_n(&format!("load {}: {}", res.errno, res.detail), 512);
                }
                out.caps[i].reason_code = load_code_for(&res.errno);
                let rcode = out.caps[i].reason_code.clone();
                out.caps[i].remedy = clip_n(&remedy_for(&rcode), 512);
                for line in &res.lines {
                    if out.caps[i].evidence.len() < 64 {
                        out.caps[i].evidence.push(line.clone());
                    }
                }
            }
            out.load.push(res);
        }
    }
    let mut all_ok = true;
    let mut first_refusal = String::new();
    for cap in &out.caps {
        // Rows with nothing to load (hookless exposure)
        // satisfy --load-check at load-unchecked: no
        // load can prove more, and demanding
        // "available" would fail healthy rows.
        let mut want = "available-load-unchecked";
        if loading && !load_kind(&cap.id).is_empty() {
            want = "available";
        }
        if cap.status != want {
            all_ok = false;
            if first_refusal.is_empty() {
                first_refusal = cap.reason.clone();
            }
        }
    }
    out.profile_lacks = opts.has_profile && out.caps.iter().any(|c| c.status == "unsupported");
    let names = out.requested.join(", ");
    let journal_selected = ask.caps.iter().any(|cap| cap == CAP_CONVERSION_JOURNAL);
    out.verdict = doctor_verdict_name(whole.ok, all_ok, loading, &ask.caps).to_string();
    if !whole.ok {
        out.summary = clip_n(&format!("unavailable: {}", whole.refusal), 1024);
    } else if out.verdict == "ready" {
        out.summary = format!("ready: {names} available");
        if out.has_profile {
            out.summary += &format!(" under {}", out.profile_id);
        }
    } else if all_ok && loading && journal_selected {
        out.summary = format!("ready (journal load not checked): {names} available");
        if out.has_profile {
            out.summary += &format!(" under {}", out.profile_id);
        }
    } else if all_ok {
        out.summary = format!("ready (load not checked): {names} available");
        if out.has_profile {
            out.summary += &format!(" under {}", out.profile_id);
        }
    } else {
        out.summary = clip_n(&format!("unavailable: {first_refusal}"), 1024);
    }
    let mut cmdline = String::new();
    let mut cmd_ok = false;
    if let Ok(raw) = read_evidence(&reader, "/proc/cmdline", CMDLINE_CAP) {
        cmdline = bytes_to_text(&raw);
        cmd_ok = true;
    }
    if (cmd_ok && has_token(&cmdline, "swiotlb=noforce")) || swiotlb_pool_inactive(&reader) {
        out.notes
            .push("no swiotlb pool active: attempts will be 0".to_string());
    }
    if unp.state == "pass" {
        out.notes.push(unp.reason.clone());
    }
    if !opts.profiles_note.is_empty() {
        out.notes.push(opts.profiles_note.clone());
    }
    // At most 4 existing notes precede 7 fact notes, 6 branch
    // notes, and 1 truncation note: 18, two over the schema cap of 16.
    if !out.preflight.is_empty() {
        let room = 16 - out.notes.len();
        out.notes
            .extend(fit_preflight_notes(preflight_notes(&out.preflight), room));
    }
    // Record always checks this passive, host-local clock invariant before
    // starting collection.  Keep fixture assessments independent of the
    // machine running them, and preserve a more specific existing refusal.
    if out.origin == "live" && (out.verdict == "ready" || out.verdict == "ready-load-unchecked") {
        let timens = crate::platform::clock::check_timens();
        if timens.ok && !timens.message.is_empty() && out.notes.len() < 16 {
            out.notes.push(timens.message.clone());
        }
        apply_record_clock_preflight(&mut out, &timens);
    }
    out
}

fn apply_record_clock_preflight(
    out: &mut DoctorReport2,
    timens: &crate::platform::clock::TimensOut,
) {
    if out.origin != "live" || (out.verdict != "ready" && out.verdict != "ready-load-unchecked") {
        return;
    }
    let reason = if !timens.ok {
        format!(
            "time namespace unverifiable: {}; run memveil where all of /proc/self can be read",
            timens.message
        )
    } else if timens.offset {
        "time namespace offset present: event times would be wrong; run memveil outside \
         the time namespace"
            .to_string()
    } else {
        return;
    };
    out.verdict = "unavailable".to_string();
    out.summary = format!("unavailable: {reason}");
    out.clock_refused = true;
}

/// Most swap-branch notes per report; more collapse into one truncation note.
///
/// The notes channel caps at 16 entries: at most 3 existing
/// notes, 7 preflight fact notes, 6 branch notes, and 1
/// truncation note; [`fit_preflight_notes`] cuts the one too many.
const MAX_PREFLIGHT_BRANCH_NOTES: usize = 6;

/// The note that stands for the branch notes left out.
const BRANCHES_TRUNCATED: &str = "preflight branches truncated";

/// Render observed preflight facts as `preflight ...` note lines.
///
/// The caller gates on non-empty: seven fact notes in fixed
/// order, then one note per swap branch in file order (past
/// the branch cap, one truncation note instead of the rest).
/// Typed words and sanitized labels only; the renderers
/// sanitize again for their sink.
fn preflight_notes(pre: &PreflightFacts) -> Vec<String> {
    let mut notes = Vec::new();
    let mut lockdown = format!("preflight lockdown: {}", pre.lockdown.mode);
    if pre.lockdown.src != "none" {
        lockdown += &format!(" ({})", pre.lockdown.src);
    }
    notes.push(lockdown);
    let mut sig = format!("preflight module-signature: {}", pre.module_signature.state);
    if !pre.module_signature.reason.is_empty() {
        sig += &format!(" ({})", pre.module_signature.reason);
    }
    notes.push(sig);
    for (name, sys) in [
        ("modules-disabled", &pre.modules_disabled),
        ("kexec", &pre.kexec),
    ] {
        let mut line = format!("preflight {name}: {}", sys.state);
        if !sys.level.is_empty() {
            line += &format!(" level {}", sys.level);
        }
        if sys.src != "none" {
            line += &format!(" ({})", sys.src);
        }
        notes.push(line);
    }
    notes.push(format!(
        "preflight hibernation: runtime {}, method {}, resume {}, compiled {}",
        pre.hibernation.runtime,
        pre.hibernation.method,
        pre.hibernation.resume,
        pre.hibernation.compiled
    ));
    let mut kdump = format!("preflight kdump: image {}", pre.kdump.image);
    if !pre.kdump.reservation.is_empty() {
        kdump += &format!(" reservation {}B", pre.kdump.reservation);
    }
    notes.push(kdump);
    let mut swap = format!(
        "preflight swap: {}, zswap {}",
        pre.swap.swap_presence, pre.swap.zswap
    );
    if pre.swap.backing_protection.is_empty() {
        swap += &format!(" backing null ({})", pre.swap.backing_reason);
    } else {
        swap += &format!(" backing {}", pre.swap.backing_protection);
        if !pre.swap.backing_reason.is_empty() {
            swap += &format!(" ({})", pre.swap.backing_reason);
        }
    }
    notes.push(swap);
    for (shown, branch) in pre.swap.branches.iter().enumerate() {
        if shown >= MAX_PREFLIGHT_BRANCH_NOTES {
            notes.push(BRANCHES_TRUNCATED.to_string());
            break;
        }
        let mut line = format!("preflight branch {}", branch.source);
        if !branch.device.is_empty() {
            line += &format!(" [{}]", branch.device);
        }
        line += &format!(": {}", branch.verdict);
        if !branch.reason.is_empty() {
            line += &format!(" ({})", branch.reason);
        }
        notes.push(line);
    }
    notes
}

/// Cut the branch notes at the end to `room`, and say so.
fn fit_preflight_notes(mut notes: Vec<String>, room: usize) -> Vec<String> {
    if notes.len() > room {
        notes.truncate(room - 1);
        notes.push(BRANCHES_TRUNCATED.to_string());
    }
    notes
}

/// Render one DoctorReport2 as doctor-v0.1.1 JSON.
pub fn render_doctor_json2(rep: &DoctorReport2) -> String {
    let mut out = String::from("{\n");
    out += "  \"schema_version\": \"0.1.1\",\n";
    out += &format!("  \"mode\": {},\n", escape_json(&rep.mode));
    out += &format!(
        "  \"provenance\": {{\"origin\": {}}},\n",
        escape_json(&rep.origin)
    );
    out += "  \"kernel\": {\n";
    out += &format!("    \"release\": {},\n", escape_json(&rep.kernel.release));
    out += &format!("    \"arch\": {},\n", escape_json(&rep.kernel.arch));
    out += &format!("    \"btf\": {{\"state\": {}", escape_json(&rep.btf.state));
    out += ", \"bytes\": ";
    if rep.btf.has_bytes {
        out += &escape_json(&rep.btf.bytes.to_string());
    } else {
        out += "null";
    }
    out += &format!(", \"config_btf\": {}", escape_json(&rep.btf.config_btf));
    out += &format!(
        ", \"config_src\": {}}},\n",
        escape_json(&rep.btf.config_src)
    );
    out += &format!(
        "    \"lockdown\": {{\"mode\": {}, \"src\": {}}}\n",
        escape_json(&rep.lockdown.mode),
        escape_json(&rep.lockdown.src)
    );
    out += "  },\n";
    out += "  \"guest\": {\n";
    out += &format!("    \"tech\": {},\n", escape_json(&rep.guest.tech));
    out += "    \"signals\": [";
    for (i, signal) in rep.guest.signals.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &escape_json(signal);
    }
    out += "],\n";
    if rep.guest.asserted {
        out += "    \"asserted\": true,\n";
    } else {
        out += "    \"asserted\": false,\n";
    }
    out += &format!("    \"conflict\": {}\n", escape_json(&rep.guest.conflict));
    out += "  },\n";
    out += "  \"profile\": {\n";
    if rep.matched {
        out += "    \"matched\": true,\n";
    } else {
        out += "    \"matched\": false,\n";
    }
    if rep.has_profile {
        out += &format!("    \"profile_id\": {},\n", escape_json(&rep.profile_id));
        out += &format!("    \"status\": {},\n", escape_json(&rep.profile_status));
        out += &format!("    \"source\": {},\n", escape_json(&rep.profile_source));
        out += &format!(
            "    \"profile_sha256\": {},\n",
            escape_json(&rep.profile_sha256)
        );
    } else {
        out += "    \"profile_id\": null,\n";
        out += "    \"status\": null,\n";
        out += "    \"source\": null,\n";
        out += "    \"profile_sha256\": null,\n";
    }
    out += &format!("    \"reason\": {}\n", escape_json(&rep.profile_reason));
    out += "  },\n";
    out += "  \"capabilities\": [";
    for (i, cap) in rep.caps.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &format!("{{\"id\": {}", escape_json(&cap.id));
        out += &format!(", \"status\": {}", escape_json(&cap.status));
        out += &format!(", \"reason\": {}", escape_json(&cap.reason));
        out += &format!(", \"remedy\": {}", escape_json(&cap.remedy));
        out += &format!(", \"reason_code\": {}", escape_json(&cap.reason_code));
        out += ", \"evidence\": [";
        for (j, line) in cap.evidence.iter().enumerate() {
            if j != 0 {
                out += ", ";
            }
            out += &escape_json(line);
        }
        out += "]}";
    }
    out += "],\n";
    out += "  \"privilege\": {\n";
    out += &format!("    \"euid\": {},\n", rep.euid);
    out += "    \"denied_paths\": [";
    for (i, denied) in rep.denied.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &escape_json(denied);
    }
    out += "]\n";
    out += "  },\n";
    out += "  \"requested\": [";
    for (i, req) in rep.requested.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &escape_json(req);
    }
    out += "],\n";
    out += "  \"prechecks\": [";
    for (i, pc) in rep.prechecks.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &format!("{{\"id\": {}", escape_json(&pc.id));
        out += &format!(", \"state\": {}", escape_json(&pc.state));
        out += &format!(", \"reason\": {}}}", escape_json(&pc.reason));
    }
    out += "],\n";
    out += "  \"load\": [";
    for (i, entry) in rep.load.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &format!("{{\"object\": {}", escape_json(&entry.object));
        out += &format!(", \"state\": {}", escape_json(&entry.state));
        out += ", \"errno\": ";
        if entry.errno.is_empty() {
            out += "null";
        } else {
            out += &escape_json(&entry.errno);
        }
        out += &format!(", \"detail\": {}}}", escape_json(&entry.detail));
    }
    out += "],\n";
    out += "  \"notes\": [";
    for (i, note) in rep.notes.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &escape_json(note);
    }
    out += "],\n";
    out += &format!("  \"verdict\": {},\n", escape_json(&rep.verdict));
    out += &format!("  \"summary\": {}\n", escape_json(&rep.summary));
    out += "}\n";
    out
}

/// Text spelling of one capability status.
fn doctor2_status_text(status: &str) -> String {
    if status == "available-load-unchecked" {
        return "available (load not checked)".to_string();
    }
    status.to_string()
}

/// Human words for one guest signal code, text mode only.
///
/// Returns `None` for unknown codes, which render raw. Dynamic tails
/// (`cpu-flags:ok:…`, `asserted:…`, `info:…` values) keep their values
/// inside the translation; the renderer sanitizes both fragments.
fn translate_signal(code: &str) -> Option<String> {
    let fixed: &[(&str, &str)] = &[
        ("sev-node:present", "SEV-SNP guest device present"),
        ("sev-node:absent", "SEV-SNP guest device absent"),
        ("sev-node:denied", "SEV-SNP guest device unreadable"),
        ("tdx-node:present", "TDX guest device present"),
        ("tdx-node:absent", "TDX guest device absent"),
        ("tdx-node:denied", "TDX guest device unreadable"),
        ("tsm:present", "TSM report interface present"),
        ("sev-vmpl:denied", "SEV VMPL level unreadable"),
        ("sev-vmpl:malformed", "SEV VMPL level malformed"),
        ("sev-device:present", "SEV-SNP platform device present"),
        ("sev-device:denied", "SEV-SNP platform device unreadable"),
        ("cpu-flags:denied", "CPU flags unreadable"),
        ("cpu-flags:absent", "CPU info absent"),
        ("cpu-flags:read-error", "CPU info read failed"),
        ("cpu-flags:ok:none", "no confidential-computing CPU flags"),
        (
            "cc-flags:without-node:sev_snp",
            "SEV-SNP CPU flag without guest node",
        ),
        (
            "cc-flags:without-node:tdx_guest",
            "TDX CPU flag without guest node",
        ),
        (
            "cc-flags:without-node:sev",
            "SEV CPU flag without guest node",
        ),
        (
            "ordinary:absent-nodes-inference",
            "ordinary guest inferred (no attestation devices)",
        ),
        (
            "ordinary:sev-not-excluded",
            "a guest with SEV or SEV-ES but no SNP can look the same",
        ),
        ("vmbus-bus:present", "VMBus device present"),
        ("vmbus-bus:absent", "VMBus device absent"),
        ("vmbus-bus:denied", "VMBus device unreadable"),
        ("hypervisor-flag:present", "hypervisor CPU flag present"),
        ("hypervisor-flag:absent", "hypervisor CPU flag absent"),
        (
            "hypervisor-flag:unavailable",
            "hypervisor CPU flag unavailable",
        ),
        (
            "hyperv:ordinary-hyperv-guest",
            "ordinary Hyper-V guest (no isolation)",
        ),
        ("info:btf:read-error", "kernel BTF read failed"),
        ("info:btf:denied", "kernel BTF unreadable"),
        ("info:btf:absent", "kernel BTF absent"),
        ("info:config-gz:present", "kernel config present"),
        ("info:config-gz:denied", "kernel config unreadable"),
        ("info:config-gz:absent", "kernel config absent"),
        ("info:os:read-error", "OS release read failed"),
        ("info:os:denied", "OS release unreadable"),
        ("info:os:absent", "OS release absent"),
        ("info:boot-config:present", "boot config present"),
        ("info:boot-config:denied", "boot config unreadable"),
        ("info:boot-config:absent", "boot config absent"),
        (
            "info:boot-config:skipped-unsafe-release",
            "boot config check skipped",
        ),
    ];
    for (known, human) in fixed {
        if *known == code {
            return Some(human.to_string());
        }
    }
    if let Some(rest) = code.strip_prefix("sev-vmpl:")
        && rest.len() == 1
        && rest.as_bytes()[0].is_ascii_digit()
    {
        return Some(format!("SEV VMPL level {rest}"));
    }
    if let Some(rest) = code.strip_prefix("cpu-flags:ok:") {
        return Some(format!("CPU flags: {}", rest.replace('+', ", ")));
    }
    if let Some(rest) = code.strip_prefix("asserted:") {
        return Some(format!("caller-asserted technology: {rest}"));
    }
    if let Some(rest) = code.strip_prefix("hyperv-isolation:") {
        let what = match rest.strip_prefix("unknown:") {
            Some(kind) => undefined_isolation(kind),
            None if rest == "none" => "no isolation".to_string(),
            None => format!("{rest} isolation"),
        };
        return Some(format!("hypervisor states {what}, not attested"));
    }
    if let Some(rest) = code.strip_prefix("hyperv-paravisor:") {
        return Some(format!("hypervisor states paravisor {rest}, not attested"));
    }
    if let Some(rest) = code.strip_prefix("asserted-hyperv:") {
        return Some(format!("caller-asserted Hyper-V topology: {rest}"));
    }
    if let Some(rest) = code.strip_prefix("info:btf:present:") {
        return Some(format!("kernel BTF present ({rest})"));
    }
    if let Some(rest) = code.strip_prefix("info:os:") {
        return Some(format!("OS {}", rest.replace(':', " ")));
    }
    None
}

/// The worked example beside the profiles: in the archive, else as the
/// packages install it. "" when there is none, or when its path could not
/// be pasted into a shell.
fn find_example(profiles_dir: &str) -> String {
    ["examples", "docs/examples"]
        .iter()
        .filter_map(|dir| {
            std::fs::canonicalize(format!("{profiles_dir}/../{dir}/real-capture")).ok()
        })
        .filter_map(|path| path.into_os_string().into_string().ok())
        .find(|path| pasteable(path))
        .unwrap_or_default()
}

/// [`typed_name`] of the running program.
fn typed_program() -> String {
    let (exe, here) = (std::env::current_exe(), std::env::current_dir());
    let path = std::env::var_os("PATH").unwrap_or_default();
    exe.map_or_else(
        |_| String::new(),
        |exe| typed_name(&exe, &path, here.ok().as_deref()),
    )
}

/// How a shell starts `exe`: "" when `memveil` alone does, or when the path
/// could not be pasted into a shell.
fn typed_name(exe: &Path, path: &OsStr, here: Option<&Path>) -> String {
    let file = |at: &Path| {
        let found = std::fs::metadata(at).ok()?;
        (found.is_file() && found.mode() & 0o111 != 0).then(|| (found.dev(), found.ino()))
    };
    let first = std::env::split_paths(path).find_map(|dir| file(&dir.join("memveil")));
    if first.is_some() && first == file(exe) {
        return String::new();
    }
    let typed = match exe.file_name() {
        Some(name) if here.is_some() && exe.parent() == here => Path::new(".").join(name),
        _ => exe.to_path_buf(),
    };
    let typed = typed.into_os_string().into_string().unwrap_or_default();
    if pasteable(&typed) {
        typed
    } else {
        String::new()
    }
}

/// Whether a shell takes the path as one word, as it is.
fn pasteable(path: &str) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-+~".contains(&b))
}

/// The next command for an unavailable doctor report, if any.
///
/// It is `shared`, by the name that starts this program. Recording is
/// impossible when no profile covers the host, or when a capability
/// admission fails hard (tracefs, BTF, lockdown, memory): then the offline
/// replay takes its place. An unknown row with root-collected evidence
/// blocks the same way: elevation cannot reveal what root could not
/// observe. A privilege-only failure, or an unknown row from unprivileged
/// evidence, does not: sudo overcomes it. Ready reports carry no next step.
/// The example is named only where it exists: a program downloaded alone
/// has none. A refused clock has no next step: `shared` would refuse for
/// it too.
fn doctor_next_line(rep: &DoctorReport2) -> Option<String> {
    if rep.verdict != "unavailable" || rep.clock_refused {
        return None;
    }
    let replay = if rep.example.is_empty() {
        "next: memveil report DIR, with a capture from a system that can record\n".to_string()
    } else {
        format!("next: memveil report {}\n", rep.example)
    };
    if !rep.has_profile {
        return Some(replay);
    }
    // Admission failures surface per capability with their own
    // codes; only the privilege demotion and the unprivileged
    // unknown are failures the suggested sudo command can get
    // past.
    let blocked = rep.caps.iter().any(|cap| {
        if cap.status == "unavailable" {
            return cap.reason_code != "no-bpf-privilege";
        }
        cap.status == "unknown" && rep.euid == 0
    });
    if blocked {
        return Some(replay);
    }
    // `shared` records its own selection: it does not follow from a request
    // that the named profile cannot serve.
    if rep.profile_lacks {
        return None;
    }
    let program = if rep.program.is_empty() {
        "memveil"
    } else {
        &rep.program
    };
    Some(format!("next: sudo {program} shared\n"))
}

/// Render one DoctorReport2 as human-readable text.
///
/// Same shape as the 0.1.0 text, plus one `note:` line per note;
/// load-unchecked statuses print in words. Every interpolated evidence
/// fragment passes through the single-line diagnostic sanitizer.
/// Remedies group by reason code (one block per code, in first-seen
/// order); signal codes translate to words; an unavailable report
/// ends with one `next:` command.
pub fn render_doctor_text2(rep: &DoctorReport2) -> String {
    let mut out = format!("memveil doctor ({}, {} evidence)\n", rep.mode, rep.origin);
    out += &format!(
        "kernel: {} {}\n",
        sanitize_diagnostic(&rep.kernel.release),
        sanitize_diagnostic(&rep.kernel.arch)
    );
    out += &format!("guest: {}", sanitize_diagnostic(&rep.guest.tech));
    if rep.guest.asserted {
        out += " (user-asserted)";
    }
    out += "\n";
    if rep.guest.tech != "ordinary" && rep.guest.tech != "unknown" {
        out += "note: kernel-reported guest signal; not attested, not a platform qualification.\n";
    }
    if rep.guest.tech == "unknown"
        && rep.guest.conflict.is_empty()
        && let Some(stated) = stated_isolation(&rep.guest)
    {
        out += &format!(
            "note: hypervisor-stated isolation {}; not attested",
            sanitize_diagnostic(&stated)
        );
        if !guest_source_unread(&rep.guest) {
            out += ", and not shown by this guest's kernel";
        }
        out += ".";
        if stated.starts_with("vbs ") {
            out += " VBS is not memory encryption.";
        }
        out += "\n";
    }
    for signal in &rep.guest.signals {
        match translate_signal(signal) {
            Some(human) => {
                out += &format!(
                    "  signal: {} ({})\n",
                    sanitize_diagnostic(signal),
                    sanitize_diagnostic(&human)
                );
            }
            None => {
                out += &format!("  signal: {}\n", sanitize_diagnostic(signal));
            }
        }
    }
    if !rep.guest.conflict.is_empty() {
        out += &format!("  conflict: {}\n", sanitize_diagnostic(&rep.guest.conflict));
    }
    if rep.has_profile {
        out += &format!(
            "profile: {} ({})\n",
            sanitize_diagnostic(&rep.profile_id),
            sanitize_diagnostic(&rep.profile_status)
        );
        out += &format!("profile-source: {}\n", rep.profile_source);
        out += &format!("profile-sha256: {}\n", rep.profile_sha256);
    } else {
        out += "profile: none\n";
    }
    out += &format!(
        "profile-detail: {}\n",
        sanitize_diagnostic(&rep.profile_reason)
    );
    out += "capabilities:\n";
    for cap in &rep.caps {
        out += &format!(
            "  {}: {} - {}\n",
            sanitize_diagnostic(&cap.id),
            sanitize_diagnostic(&doctor2_status_text(&cap.status)),
            sanitize_diagnostic(&cap.reason)
        );
    }
    // One remedy block per (reason code, remedy) pair: identical
    // remedies print once with their capability list.
    let mut blocks: Vec<(String, String, Vec<String>)> = Vec::new();
    for cap in &rep.caps {
        if cap.remedy.is_empty() {
            continue;
        }
        let mut placed = false;
        for block in blocks.iter_mut() {
            if block.0 == cap.reason_code && block.1 == cap.remedy {
                block.2.push(cap.id.clone());
                placed = true;
                break;
            }
        }
        if !placed {
            blocks.push((
                cap.reason_code.clone(),
                cap.remedy.clone(),
                vec![cap.id.clone()],
            ));
        }
    }
    for (code, remedy, ids) in &blocks {
        let mut names = String::new();
        for (i, id) in ids.iter().enumerate() {
            if i != 0 {
                names += ", ";
            }
            names += &sanitize_diagnostic(id);
        }
        if code.is_empty() {
            out += &format!("    fix ({names}): {}\n", sanitize_diagnostic(remedy));
        } else {
            out += &format!(
                "    fix [{}] ({names}): {}\n",
                sanitize_diagnostic(code),
                sanitize_diagnostic(remedy)
            );
        }
    }
    for note in &rep.notes {
        out += &format!("note: {}\n", sanitize_diagnostic(note));
    }
    out += &format!("privilege: euid {}", rep.euid);
    if !rep.denied.is_empty() {
        out += ", denied:";
        for denied in &rep.denied {
            out += &format!(" {}", sanitize_diagnostic(denied));
        }
    }
    out += "\n";
    out += &format!("verdict: {}\n", sanitize_diagnostic(&rep.verdict));
    out += &format!("summary: {}\n", sanitize_diagnostic(&rep.summary));
    if let Some(next) = doctor_next_line(rep) {
        out += &next;
    }
    out
}

/// Run the doctor flow against explicit roots; return exit code.
///
/// `root` is the evidence root ("" for the live host) and
/// `profiles_dir` holds `manifest.txt`. Wrapper over the
/// admission-judging pipeline with discovery for every object and
/// capabilities `all`. Doctor is bridge-independent: it never
/// discovers, opens, or hashes the bridge or any
/// environment-selected stream. The report goes to stdout;
/// failures go to stderr with exit 2.
pub fn run_doctor_with(root: &str, profiles_dir: &str, as_json: bool) -> i64 {
    run_doctor_opts(&DoctorOptions {
        root: root.to_string(),
        profiles_dir: profiles_dir.to_string(),
        as_json,
        ..DoctorOptions::default()
    })
}

/// Run the admission-judging doctor flow; return exit code.
///
/// Argv validates before the world is probed: a malformed
/// capability list fails with exit 2 even when the evidence root
/// or the profiles tree is also bad, exactly like the text entry.
/// A load check against a fixture root and a bad root fail with
/// exit 2 next. A missing profiles tree (no manifest at the
/// searched path) reports the missing-manifest shape with exit 3,
/// matching record; a present but malformed tree keeps the
/// loader diagnostic with exit 2. Otherwise the report goes to
/// stdout with exit 0 when the requested set is ready and 3 when
/// it is unavailable. No run touches the bridge.
pub fn run_doctor_opts(opts: &DoctorOptions) -> i64 {
    let ask = parse_requested_caps(&opts.capabilities);
    if !ask.ok {
        return doctor_failed(&invalid_capability_message(&ask.err));
    }
    // Record parity: journal selection flags without the
    // journal refuse (exit 2), never silently ignored.
    if collection_selection(
        &opts.capabilities,
        opts.journal_callers,
        false,
        !opts.journal_object.is_empty(),
        opts.has_host_profile || !opts.host_object.is_empty(),
    )
    .is_err()
    {
        return doctor_failed("invalid capability/journal selector");
    }
    if opts.load_check && !opts.root.is_empty() {
        return doctor_failed("--load-check needs the live host");
    }
    if let Err(e) = open_evidence_reader(&opts.root) {
        return doctor_failed(&format!("cannot open evidence: {e}"));
    }
    // Record parity: selection refusals precede journal
    // dispatch and manifest access, like record's
    // pre-journal prechecks. The report's one passive
    // journal decision is computed here, before the ordinary
    // manifest, and shared with the report, so journal
    // admission precedes the manifest exactly like record.
    // Journal-only requests bypass the ordinary manifest
    // (record never loads it there); anything else still
    // requires it unless the journal already refused or a
    // selection refusal skipped both.
    let journal_only = ask.caps.len() == 1 && ask.caps[0] == CAP_CONVERSION_JOURNAL;
    let journal_selected = ask.caps.iter().any(|cap| cap == CAP_CONVERSION_JOURNAL);
    let host_only = ask.caps.len() == 1 && ask.caps[0] == CAP_HOST_INTERFACES;
    let host_selected = ask.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES);
    let skip_for_selection = doctor_selection_refusal(&ask).is_some();
    let journal_dispatch = if skip_for_selection {
        None
    } else {
        journal_dispatch_for(opts, journal_selected)
    };
    let host_dispatch = if skip_for_selection {
        None
    } else {
        host_dispatch_for(opts, host_selected)
    };
    let journal_refused = matches!(journal_dispatch, Some(JournalDispatch::Refused(_)));
    let host_refused = matches!(host_dispatch, Some(HostDispatch::Refused(_)));
    if !journal_only
        && !journal_refused
        && !host_only
        && !host_refused
        && !skip_for_selection
        && let Err(e) = load_profiles_counted(&opts.profiles_dir)
    {
        if profiles_manifest_missing(&opts.profiles_dir) {
            return doctor_unavailable_profiles(&opts.profiles_dir);
        }
        let failed = doctor_failed(&format!("cannot load profiles: {e}"));
        let fix = unreadable_profiles_fix("doctor", &opts.profiles_dir);
        return write_stderr_trusted(&fix).map_or(EXIT_INTERNAL, |()| failed);
    }
    let drep = assess_doctor_inner(opts, journal_dispatch, host_dispatch);
    let ready = drep.verdict == "ready" || drep.verdict == "ready-load-unchecked";
    let text = if opts.as_json {
        render_doctor_json2(&drep)
    } else {
        render_doctor_text2(&drep)
    };
    if write_stdout(&text).is_err() {
        let _ = write_stderr("memveil doctor: cannot write stdout\n");
        return EXIT_INTERNAL;
    }
    if ready { EXIT_OK } else { EXIT_UNAVAILABLE }
}

/// Run the doctor verb; return the process exit code.
///
/// `args` excludes the program name and the doctor word. Only the
/// usage flags are accepted; anything else is a usage error. Without
/// the flag, profiles resolve from the kernel-resolved binary path,
/// never from argv[0] or the working directory.
pub fn run_doctor(args: &[String]) -> i64 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        match write_stdout(&doctor_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil doctor: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    let expanded = expand_flag_eq(args, DOCTOR_VALUE_FLAGS);
    let args = &expanded;
    let mut as_json = false;
    let mut profiles_dir = String::new();
    let mut profiles_note = String::new();
    let mut has_profiles_dir = false;
    let mut capabilities = "all".to_string();
    let mut seen_capability = false;
    let mut object = String::new();
    let mut lc_object = String::new();
    let mut cp_object = String::new();
    let mut bridge = String::new();
    let mut has_bridge = false;
    let mut profile = String::new();
    let mut has_profile = false;
    let mut journal_object = String::new();
    let mut journal_callers = false;
    let mut host_object = String::new();
    let mut host_profile = String::new();
    let mut has_host_profile = false;
    let mut load_check = false;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--json" {
            as_json = true;
            i += 1;
        } else if tok == "--load-check" {
            load_check = true;
            i += 1;
        } else if tok == "--profiles-dir" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--profiles-dir needs a value");
            }
            profiles_dir = args[i + 1].clone();
            has_profiles_dir = true;
            i += 2;
        } else if tok == "--capability" {
            // A repeated flag refuses instead of silently
            // keeping the last list (see record).
            if seen_capability {
                return doctor_failed("duplicate --capability flag");
            }
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--capability needs a value");
            }
            capabilities = args[i + 1].clone();
            seen_capability = true;
            i += 2;
        } else if tok == "--object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--object needs a value");
            }
            object = args[i + 1].clone();
            i += 2;
        } else if tok == "--lc-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--lc-object needs a value");
            }
            lc_object = args[i + 1].clone();
            i += 2;
        } else if tok == "--cp-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--cp-object needs a value");
            }
            cp_object = args[i + 1].clone();
            i += 2;
        } else if tok == "--bridge" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--bridge needs a value");
            }
            bridge = args[i + 1].clone();
            has_bridge = true;
            i += 2;
        } else if tok == "--profile" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--profile needs a value");
            }
            profile = args[i + 1].clone();
            has_profile = true;
            i += 2;
        } else if tok == "--journal-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--journal-object needs a value");
            }
            journal_object = args[i + 1].clone();
            i += 2;
        } else if tok == "--journal-callers" {
            journal_callers = true;
            i += 1;
        } else if tok == "--host-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--host-object needs a value");
            }
            host_object = args[i + 1].clone();
            i += 2;
        } else if tok == "--host-profile" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return doctor_failed("--host-profile needs a value");
            }
            host_profile = args[i + 1].clone();
            has_host_profile = true;
            i += 2;
        } else {
            return doctor_failed(&format!("unknown option: {tok}"));
        }
    }
    // Argv validates before the world is probed: a malformed list
    // fails here (exit 2) even when profiles are also missing.
    // Record parity: selection refusals precede default-profile
    // discovery, so refused selections probe nothing.
    let ask = parse_requested_caps(&capabilities);
    if !ask.ok {
        return doctor_failed(&invalid_capability_message(&ask.err));
    }
    let selection_refused = doctor_selection_refusal(&ask).is_some();
    if !has_profiles_dir && !selection_refused {
        match resolve_profiles() {
            Ok(found) => (profiles_dir, profiles_note) = found,
            Err(e) => {
                return doctor_failed(&format!("cannot resolve profiles location: {}", e.message));
            }
        }
    }
    run_doctor_opts(&DoctorOptions {
        root: String::new(),
        profiles_dir,
        profiles_note,
        as_json,
        capabilities,
        object,
        lc_object,
        cp_object,
        bridge,
        has_bridge,
        profile,
        has_profile,
        journal_object,
        journal_callers,
        host_object,
        host_profile,
        has_host_profile,
        load_check,
    })
}

/// Stand-in for a non-UTF-8 path option.
///
/// Mojo opens the raw bytes and fails when they are unopenable;
/// a NUL-containing path can never open, so routing one through
/// the normal String flow renders the exact unreadable
/// diagnostics without lossy-decoding a misleading path. A
/// non-UTF-8 path that does exist is refused the same closed
/// way: the String-based readers cannot consume it.
const UNREADABLE_PATH: &str = "\0";

/// Raw doctor parse failure: a printable usage error, or silence.
///
/// `Silent` mirrors Mojo's escape-time raise on the echoed
/// token: exit 1 with no output.
#[derive(Debug)]
enum OsDoctorFail {
    /// Emit through `doctor_failed` (exit 2).
    Message(String),
    /// Exit 1 with no output.
    Silent,
}

/// Byte-wise doctor parse over raw argv words.
///
/// Flags compare as bytes; path values that cannot decode route
/// as [`UNREADABLE_PATH`], and a capabilities value that cannot
/// decode routes as `,`, whose empty segments refuse with the
/// ID-list diagnostic — mirroring Mojo's split, which maps
/// undecodable segments to empty. The list validates before the
/// profiles location resolves, exactly like the UTF-8 path. An
/// undecodable word in flag position silences the run: the
/// unknown-option refusal would echo it.
fn parse_doctor_args_os(args: &[OsString]) -> Result<DoctorOptions, OsDoctorFail> {
    let expanded = expand_flag_eq_os(args, DOCTOR_VALUE_FLAGS_OS);
    let args = &expanded;
    let mut as_json = false;
    let mut profiles_dir = String::new();
    let mut profiles_note = String::new();
    let mut has_profiles_dir = false;
    let mut capabilities = "all".to_string();
    let mut seen_capability = false;
    let mut object = String::new();
    let mut lc_object = String::new();
    let mut cp_object = String::new();
    let mut bridge = String::new();
    let mut has_bridge = false;
    let mut profile = String::new();
    let mut has_profile = false;
    let mut journal_object = String::new();
    let mut journal_callers = false;
    let mut host_object = String::new();
    let mut host_profile = String::new();
    let mut has_host_profile = false;
    let mut load_check = false;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_bytes();
        if tok == b"--json" {
            as_json = true;
            i += 1;
        } else if tok == b"--load-check" {
            load_check = true;
            i += 1;
        } else if tok == b"--profiles-dir" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--profiles-dir needs a value".to_string(),
                ));
            }
            profiles_dir = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            has_profiles_dir = true;
            i += 2;
        } else if tok == b"--capability" {
            // A repeated flag refuses instead of silently
            // keeping the last list (see record).
            if seen_capability {
                return Err(OsDoctorFail::Message(
                    "duplicate --capability flag".to_string(),
                ));
            }
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--capability needs a value".to_string(),
                ));
            }
            capabilities = args[i + 1].to_str().unwrap_or(",").to_string();
            seen_capability = true;
            i += 2;
        } else if tok == b"--object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message("--object needs a value".to_string()));
            }
            object = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            i += 2;
        } else if tok == b"--lc-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--lc-object needs a value".to_string(),
                ));
            }
            lc_object = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            i += 2;
        } else if tok == b"--cp-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--cp-object needs a value".to_string(),
                ));
            }
            cp_object = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            i += 2;
        } else if tok == b"--bridge" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message("--bridge needs a value".to_string()));
            }
            bridge = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            has_bridge = true;
            i += 2;
        } else if tok == b"--profile" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message("--profile needs a value".to_string()));
            }
            profile = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            has_profile = true;
            i += 2;
        } else if tok == b"--journal-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--journal-object needs a value".to_string(),
                ));
            }
            journal_object = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            i += 2;
        } else if tok == b"--journal-callers" {
            journal_callers = true;
            i += 1;
        } else if tok == b"--host-object" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--host-object needs a value".to_string(),
                ));
            }
            host_object = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            i += 2;
        } else if tok == b"--host-profile" {
            if i + 1 >= args.len() || args[i + 1].is_empty() {
                return Err(OsDoctorFail::Message(
                    "--host-profile needs a value".to_string(),
                ));
            }
            host_profile = args[i + 1].to_str().unwrap_or(UNREADABLE_PATH).to_string();
            has_host_profile = true;
            i += 2;
        } else {
            match args[i].to_str() {
                Some(text) => {
                    return Err(OsDoctorFail::Message(format!("unknown option: {text}")));
                }
                None => return Err(OsDoctorFail::Silent),
            }
        }
    }
    // Argv validates before the world is probed: a malformed list
    // fails here (exit 2) even when the executable path is also
    // bad, mirroring the UTF-8 path above. Record parity:
    // selection refusals precede default-profile discovery, so
    // refused selections probe nothing.
    let ask = parse_requested_caps(&capabilities);
    if !ask.ok {
        return Err(OsDoctorFail::Message(invalid_capability_message(&ask.err)));
    }
    let selection_refused = doctor_selection_refusal(&ask).is_some();
    if !has_profiles_dir && !selection_refused {
        match resolve_profiles() {
            Ok(found) => (profiles_dir, profiles_note) = found,
            Err(e) => {
                return Err(OsDoctorFail::Message(format!(
                    "cannot resolve profiles location: {}",
                    e.message
                )));
            }
        }
    }
    Ok(DoctorOptions {
        root: String::new(),
        profiles_dir,
        profiles_note,
        as_json,
        capabilities,
        object,
        lc_object,
        cp_object,
        bridge,
        has_bridge,
        profile,
        has_profile,
        journal_object,
        journal_callers,
        host_object,
        host_profile,
        has_host_profile,
        load_check,
    })
}

/// Run the doctor verb over raw argv words; return the exit code.
///
/// Byte-identical to [`run_doctor`] on UTF-8 input (which it
/// delegates to); non-UTF-8 words follow Mojo's byte-wise
/// argv handling instead of failing as usage.
pub fn run_doctor_os(args: &[OsString]) -> i64 {
    if args
        .iter()
        .any(|a| a.as_bytes() == b"--help" || a.as_bytes() == b"-h")
    {
        match write_stdout(&doctor_usage()) {
            Ok(()) => return EXIT_OK,
            Err(_) => {
                let _ = write_stderr("memveil doctor: cannot write stdout\n");
                return EXIT_INTERNAL;
            }
        }
    }
    let words: Option<Vec<String>> = args
        .iter()
        .map(|a| a.to_str().map(str::to_string))
        .collect();
    if let Some(words) = words {
        return run_doctor(&words);
    }
    match parse_doctor_args_os(args) {
        Ok(opts) => run_doctor_opts(&opts),
        Err(OsDoctorFail::Message(detail)) => doctor_failed(&detail),
        Err(OsDoctorFail::Silent) => EXIT_INTERNAL,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DoctorCap, DoctorOptions, DoctorReport2, EXIT_UNAVAILABLE, apply_copy_preflight,
        apply_lifecycle_dma_verify, assess_doctor, built_in_profiles, cargo_checkout_places,
        copy_preflight_for, default_profiles_dir, doctor_usage, host_dispatch_evals,
        journal_dispatch_evals, ordinary_manifest_loads, parse_doctor_args_os, precheck_demotes,
        profiles_dir_for, profiles_discoveries, render_doctor_json2, render_doctor_text2,
        reset_host_dispatch_evals, reset_journal_dispatch_evals, reset_ordinary_manifest_loads,
        reset_profiles_discoveries, resolve_profiles_dir, run_doctor, run_doctor_opts,
        run_doctor_with,
    };
    use crate::capture::run::decide_record;
    use crate::platform::evidence::detect_environment;
    use crate::platform::hash::sha256_hex;
    use crate::platform::journal_profile::JOURNAL_SNP_ID;
    use crate::platform::kernelgate::remedy_for;
    use crate::platform::profiles::load_profiles;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::{TestDir, capabilities_fixture, gate_fixture, repo_root};
    use std::ffi::OsString;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn repo(path: &str) -> String {
        repo_root().join(path).to_str().expect("utf-8").to_string()
    }

    fn fx(name: &str) -> String {
        capabilities_fixture(name)
    }

    fn profiles_dir() -> String {
        repo("profiles")
    }

    fn elf(name: &str) -> String {
        repo(&format!("tests/fixtures/elf/{name}"))
    }

    fn doctor2_opts(
        root: String,
        profiles_dir: String,
        capabilities: &str,
        obj: &str,
        lc: &str,
        cp: &str,
    ) -> DoctorOptions {
        DoctorOptions {
            root,
            profiles_dir,
            profiles_note: String::new(),
            as_json: false,
            capabilities: capabilities.to_string(),
            object: obj.to_string(),
            lc_object: lc.to_string(),
            cp_object: cp.to_string(),
            bridge: String::new(),
            has_bridge: false,
            profile: String::new(),
            has_profile: false,
            journal_object: String::new(),
            journal_callers: false,
            host_object: String::new(),
            host_profile: String::new(),
            has_host_profile: false,
            load_check: false,
        }
    }

    fn drep2_for(fxname: &str, profdir: &str) -> super::DoctorReport2 {
        assess_doctor(&doctor2_opts(
            fx(fxname),
            profdir.to_string(),
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        ))
    }

    fn live38_opts() -> DoctorOptions {
        doctor2_opts(
            gate_fixture("base"),
            repo("tests/fixtures/scan/profiles-live"),
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        )
    }

    #[test]
    fn doctor2_build_ordinary() {
        let drep = drep2_for("ordinary-7.0", &profiles_dir());
        assert_eq!(drep.origin, "fixture");
        assert_eq!(drep.verdict, "unavailable");
        assert_eq!(
            drep.summary,
            "unavailable: layout: missing field common_type"
        );
        assert_eq!(drep.euid, 1001);
        assert!(drep.denied.is_empty());
        assert_eq!(drep.caps.len(), 3);
        assert!(!drep.matched);
        assert!(drep.has_profile);
        assert_eq!(drep.profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(drep.profile_status, "reference-unvalidated");
    }

    #[test]
    fn doctor2_build_ready() {
        let drep = drep2_for("ready-validated", &fx("profiles-test"));
        assert_eq!(drep.origin, "fixture");
        assert_eq!(drep.verdict, "unavailable");
        assert_eq!(
            drep.summary,
            "unavailable: capability mapping-lifecycle unsupported by test-validated"
        );
        assert!(drep.matched);
        assert!(drep.has_profile);
        assert_eq!(drep.profile_id, "test-validated");
        assert_eq!(drep.profile_status, "validated");
    }

    /// Doctor for ready-validated with the shipped reference, then the
    /// validated test profile after `edit`, or that profile alone.
    fn drep2_validated(alone: bool, edit: impl Fn(String) -> String) -> super::DoctorReport2 {
        let tmp = TestDir::create("memveil-doctor-valid").expect("scratch");
        let read = |path: String| std::fs::read_to_string(path).expect("profile reads");
        let name = "linux-x86_64-7.0-reference.json";
        let text = read(format!("{}/{name}", profiles_dir()));
        std::fs::write(tmp.path().join(name), text).expect("write");
        let text = edit(read(fx("profiles-test/test-validated.json")));
        std::fs::write(tmp.path().join("v.json"), text).expect("write");
        let list = if alone {
            "v.json\n".to_string()
        } else {
            format!("{name}\nv.json\n")
        };
        std::fs::write(tmp.path().join("manifest.txt"), list).expect("write");
        drep2_for("ready-validated", tmp.as_str())
    }

    #[test]
    fn doctor2_validated_status_alone_is_no_match() {
        // The fixture has no kernel config, so nothing was compared.
        let drep = drep2_for("ordinary-7.0", &fx("profiles-test"));
        assert_eq!(drep.profile_id, "test-validated");
        assert_eq!(drep.profile_status, "validated");
        assert!(!drep.matched);
        let want = "profile test-validated covers this identity but identity uncheckable: config";
        assert_eq!(drep.profile_reason, want);
        assert!(render_doctor_json2(&drep).contains(want));
        assert!(render_doctor_text2(&drep).contains(want));
    }

    #[test]
    fn doctor2_validated_mismatch_names_the_key() {
        for (from, to, key) in [
            ("7.0.0-34-generic", "7.0.0-35-generic", "revision"),
            (
                "note\": \"config=sha256:a5",
                "note\": \"config=sha256:b5",
                "config",
            ),
        ] {
            let drep = drep2_validated(true, |text| {
                assert!(text.contains(from), "{from}");
                text.replace(from, to)
            });
            assert!(!drep.matched, "{key}");
            assert_eq!(
                drep.profile_reason,
                format!("profile test-validated covers this identity but identity mismatch: {key}")
            );
        }
    }

    #[test]
    fn doctor2_prefers_a_validated_profile_that_binds() {
        // The reference is listed first.
        let drep = drep2_validated(false, |text| text);
        assert!(drep.matched);
        assert_eq!(drep.profile_id, "test-validated");
        assert_eq!(
            drep.profile_reason,
            "profile test-validated matched (validated)"
        );
    }

    #[test]
    fn doctor2_validated_binds_the_attempt_hook() {
        // A tracepoint before the attempt hook does not stand in for it.
        let decoy = r#""hooks": [
    {
      "name": "sched:sched_switch",
      "kind": "tracepoint",
      "id_path": "/sys/kernel/tracing/events/sched/sched_switch/id",
      "format_path": "/sys/kernel/tracing/events/sched/sched_switch/format"
    },"#;
        let drep = drep2_validated(false, |text| text.replacen("\"hooks\": [", decoy, 1));
        assert!(drep.matched, "{}", drep.profile_reason);
        assert_eq!(drep.profile_id, "test-validated");
    }

    #[test]
    fn doctor2_reference_names_the_validated_near_miss() {
        let drep = drep2_validated(false, |text| {
            text.replace("7.0.0-34-generic", "7.0.0-35-generic")
        });
        assert!(!drep.matched);
        assert_eq!(drep.profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(
            drep.profile_reason,
            "profile linux-x86_64-7.0-reference covers this identity but is \
             reference-unvalidated; test-validated identity mismatch: revision"
        );
    }

    #[test]
    fn doctor2_names_the_first_of_two_validated_near_misses() {
        let tmp = TestDir::create("memveil-doctor-two").expect("scratch");
        let read = |path: String| std::fs::read_to_string(path).expect("profile reads");
        let name = "linux-x86_64-7.0-reference.json";
        let reference = read(format!("{}/{name}", profiles_dir()));
        std::fs::write(tmp.path().join(name), reference).expect("write");
        let valid = read(fx("profiles-test/test-validated.json"));
        // The first differs in the release, the second in its format hash.
        let first = valid.replace("7.0.0-34-generic", "7.0.0-35-generic");
        let second = valid
            .replace("test-validated", "test-second")
            .replace("format=sha256:17eb", "format=sha256:0000");
        std::fs::write(tmp.path().join("v.json"), first).expect("write");
        std::fs::write(tmp.path().join("w.json"), second).expect("write");
        let report = |list: &str| {
            std::fs::write(tmp.path().join("manifest.txt"), list).expect("write");
            drep2_for("ready-validated", tmp.as_str())
        };
        let alone = report("v.json\nw.json\n");
        assert!(!alone.matched);
        assert_eq!(alone.profile_id, "test-validated");
        assert_eq!(
            alone.profile_reason,
            "profile test-validated covers this identity but identity mismatch: revision"
        );
        let behind = report(&format!("{name}\nv.json\nw.json\n"));
        assert_eq!(behind.profile_id, "linux-x86_64-7.0-reference");
        assert_eq!(
            behind.profile_reason,
            "profile linux-x86_64-7.0-reference covers this identity but is \
             reference-unvalidated; test-validated identity mismatch: revision"
        );
        // The second is really a near miss of its own.
        let swapped = report("w.json\nv.json\n");
        assert_eq!(
            swapped.profile_reason,
            "profile test-second covers this identity but identity mismatch: format"
        );
    }

    #[test]
    fn doctor2_does_not_blame_the_kernel_for_the_request() {
        use super::{BUFFERS_PROFILE_NOT_ADMITTED, DMA_PROFILE_NOT_ADMITTED};
        // A profile of the user's that declares a path without all of its hooks.
        let tmp = TestDir::create("memveil-doctor-wrong").expect("scratch");
        let renamed = |id: &str| {
            let text = std::fs::read_to_string(format!("{}/explicit/{id}.json", profiles_dir()))
                .expect("profile reads");
            let path = tmp.path().join(format!("mine-{id}.json"));
            std::fs::write(&path, text.replace(id, "mine")).expect("write");
            path.to_str().expect("utf-8").to_string()
        };
        let page = "linux-x86-64-dma-page-coherent";
        let events = "linux-7.0.14-x86-buffers-events-only";
        let (wrong_dma, wrong_buffers) = (renamed(page), renamed(events));
        // Mixed requests with a limited profile, then wrong profiles: the
        // kernel is not at fault in any of them.
        for (caps, profile, id, code) in [
            (
                "dma-paths,mapping-lifecycle",
                page,
                "mapping-lifecycle",
                DMA_PROFILE_NOT_ADMITTED,
            ),
            (
                "shared-buffers,mapping-lifecycle",
                events,
                "mapping-lifecycle",
                BUFFERS_PROFILE_NOT_ADMITTED,
            ),
            (
                "dma-paths",
                wrong_dma.as_str(),
                "dma-paths",
                DMA_PROFILE_NOT_ADMITTED,
            ),
            (
                "shared-buffers",
                wrong_buffers.as_str(),
                "shared-buffers",
                BUFFERS_PROFILE_NOT_ADMITTED,
            ),
        ] {
            let mut opts = doctor2_opts(
                fx("ready-validated"),
                profiles_dir(),
                caps,
                &elf("ok.o"),
                &elf("lc-ok.o"),
                &elf("cp-ok.o"),
            );
            opts.profile = profile.to_string();
            opts.has_profile = true;
            let rep = assess_doctor(&opts);
            let row = rep.caps.iter().find(|c| c.id == id).expect("row");
            assert_eq!(row.reason_code, code, "{}", row.reason);
            assert!(
                row.remedy.contains(
                    "the reason says why. Without --profile, memveil picks a profile itself"
                ),
                "{caps} {profile}: {} / {}",
                row.reason,
                row.remedy
            );
        }
    }

    #[test]
    fn doctor2_suggests_no_other_command_for_a_profile_that_lacks_the_capability() {
        let mut opts = doctor2_opts(
            fx("ready-validated"),
            profiles_dir(),
            "dma-paths",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        opts.profile = "linux-x86_64-7.0-reference".to_string();
        opts.has_profile = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert_eq!(rep.caps[0].status, "unsupported", "{}", rep.caps[0].reason);
        let text = render_doctor_text2(&rep);
        assert!(!text.contains("next: "), "{text}");
    }

    #[test]
    fn doctor2_denied_merge() {
        let drep = drep2_for("denied-tracepoint", &profiles_dir());
        assert_eq!(drep.verdict, "unavailable");
        assert!(drep.denied.is_empty());
        let want = "/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format";
        for cap in &drep.caps {
            assert!(cap.reason.contains("denied"), "{}", cap.reason);
            assert!(cap.reason.contains(want), "{}", cap.reason);
        }
    }

    #[test]
    fn doctor2_env_denied() {
        let drep = drep2_for("denied-guest-node", &profiles_dir());
        assert_eq!(drep.denied, vec!["/dev/sev-guest".to_string()]);
    }

    #[test]
    fn doctor2_json_ordinary_exact() {
        let drep = drep2_for("ordinary-7.0", &profiles_dir());
        let js = render_doctor_json2(&drep);
        let want = concat!(
            "{\n",
            "  \"schema_version\": \"0.1.1\",\n",
            "  \"mode\": \"passive\",\n",
            "  \"provenance\": {\"origin\": \"fixture\"},\n",
            "  \"kernel\": {\n",
            "    \"release\": \"7.0.0-34-generic\",\n",
            "    \"arch\": \"x86_64\",\n",
            "    \"btf\": {\"state\": \"malformed\", \"bytes\": \"24\",",
            " \"config_btf\": \"unknown\", \"config_src\": \"none\"},\n",
            "    \"lockdown\": {\"mode\": \"unknown\", \"src\": \"none\"}\n",
            "  },\n",
            "  \"guest\": {\n",
            "    \"tech\": \"ordinary\",\n",
            "    \"signals\": [\"sev-node:absent\", \"tdx-node:absent\",",
            " \"cpu-flags:ok:none\", \"ordinary:absent-nodes-inference\",",
            " \"vmbus-bus:absent\", \"hypervisor-flag:present\",",
            " \"info:btf:present:24B\", \"info:config-gz:absent\",",
            " \"info:os:ubuntu:24.04\", \"info:boot-config:absent\"],\n",
            "    \"asserted\": false,\n",
            "    \"conflict\": \"\"\n",
            "  },\n",
            "  \"profile\": {\n",
            "    \"matched\": false,\n",
            "    \"profile_id\": \"linux-x86_64-7.0-reference\",\n",
            "    \"status\": \"reference-unvalidated\",\n",
            "    \"source\": \"directory\",\n",
            "    \"profile_sha256\": \"512f1400856c7c04e33e23cf5628c28605889b8c994f09423d6d20a27e07d385\",\n",
            "    \"reason\": \"profile linux-x86_64-7.0-reference covers",
            " this identity but is reference-unvalidated\"\n",
            "  },\n",
            "  \"capabilities\": [{\"id\": \"attempt-trace\",",
            " \"status\": \"unavailable\",",
            " \"reason\": \"layout: missing field common_type\",",
            " \"remedy\": \"\", \"reason_code\": \"profile\", \"evidence\": []},",
            " {\"id\": \"mapping-lifecycle\", \"status\": \"unavailable\",",
            " \"reason\": \"layout: missing field common_type\",",
            " \"remedy\": \"\", \"reason_code\": \"profile\", \"evidence\": []},",
            " {\"id\": \"copy-actual\", \"status\": \"unavailable\",",
            " \"reason\": \"layout: missing field common_type\",",
            " \"remedy\": \"\", \"reason_code\": \"profile\", \"evidence\": []}],\n",
            "  \"privilege\": {\n",
            "    \"euid\": 1001,\n",
            "    \"denied_paths\": []\n",
            "  },\n",
            "  \"requested\": [\"attempt-trace\", \"mapping-lifecycle\",",
            " \"copy-actual\"],\n",
            "  \"prechecks\": [{\"id\": \"privilege\", \"state\": \"unknown\",",
            " \"reason\": \"CapEff unreadable: absent\"},",
            " {\"id\": \"memcg\", \"state\": \"unknown\",",
            " \"reason\": \"cgroup unreadable: absent\"},",
            " {\"id\": \"unprivileged-bpf\", \"state\": \"unknown\",",
            " \"reason\": \"unprivileged_bpf_disabled unreadable: absent\"}],\n",
            "  \"load\": [],\n",
            "  \"notes\": [],\n",
            "  \"verdict\": \"unavailable\",\n",
            "  \"summary\": \"unavailable: layout: missing field common_type\"\n",
            "}\n",
        );
        assert_eq!(js, want);
    }

    #[test]
    fn doctor2_json_narrow_test_near_miss() {
        let drep = drep2_for("ordinary-7.0", &fx("profiles-narrow-test"));
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"schema_version\": \"0.1.1\""));
        assert!(js.contains(
            "profile linux-x86_64-7.0-reference covers this identity but is reference-unvalidated;\
             \u{20}test-narrow-validated identity uncheckable: config"
        ));
        assert!(js.contains("\"verdict\": \"unavailable\""));
    }

    #[test]
    fn doctor2_text_fix_lines() {
        // Identical remedies group into one block naming every
        // capability; the long why prints once.
        let drep = drep2_for("meta-release-hostile", &profiles_dir());
        let text = render_doctor_text2(&drep);
        assert!(text.contains("tracefs not found"), "{text}");
        let remedy = remedy_for("tracefs-not-mounted");
        let blocks = text.lines().filter(|l| l.starts_with("    fix ")).count();
        assert_eq!(blocks, 1, "{text}");
        assert!(
            text.contains(&format!(
                "    fix [tracefs-not-mounted] (attempt-trace, mapping-lifecycle, copy-actual): {remedy}\n"
            )),
            "{text}"
        );
    }

    #[test]
    fn doctor2_text_remedy_grouping_edges() {
        // Mixed codes split into first-seen blocks; empty remedies
        // print nothing; an empty code drops the brackets.
        let mut rep = DoctorReport2 {
            verdict: "ready".to_string(),
            caps: vec![
                DoctorCap {
                    id: "attempt-trace".to_string(),
                    status: "unavailable".to_string(),
                    reason: "r1".to_string(),
                    remedy: "same why".to_string(),
                    reason_code: "code-a".to_string(),
                    evidence: Vec::new(),
                },
                DoctorCap {
                    id: "mapping-lifecycle".to_string(),
                    status: "unavailable".to_string(),
                    reason: "r2".to_string(),
                    remedy: "same why".to_string(),
                    reason_code: "code-a".to_string(),
                    evidence: Vec::new(),
                },
                DoctorCap {
                    id: "copy-actual".to_string(),
                    status: "unavailable".to_string(),
                    reason: "r3".to_string(),
                    remedy: "other why".to_string(),
                    reason_code: "code-b".to_string(),
                    evidence: Vec::new(),
                },
                DoctorCap {
                    id: "conversion-observe".to_string(),
                    status: "unsupported".to_string(),
                    reason: "no channel".to_string(),
                    ..DoctorCap::default()
                },
            ],
            ..Default::default()
        };
        let text = render_doctor_text2(&rep);
        assert!(
            text.contains("    fix [code-a] (attempt-trace, mapping-lifecycle): same why\n"),
            "{text}"
        );
        assert!(
            text.contains("    fix [code-b] (copy-actual): other why\n"),
            "{text}"
        );
        fn blocks(rep: &DoctorReport2) -> usize {
            render_doctor_text2(rep)
                .lines()
                .filter(|l| l.starts_with("    fix "))
                .count()
        }
        assert_eq!(blocks(&rep), 2, "{text}");
        assert!(!text.contains("conversion-observe):"), "{text}");
        // Same code but different remedies must not merge.
        rep.caps[1].remedy = "split why".to_string();
        let text = render_doctor_text2(&rep);
        assert_eq!(blocks(&rep), 3, "{text}");
        // Empty code, nonempty remedy: bare capability list.
        rep.caps[1].remedy = "same why".to_string();
        rep.caps[1].reason_code = String::new();
        rep.caps[2].remedy = String::new();
        let text = render_doctor_text2(&rep);
        assert!(
            text.contains("    fix (mapping-lifecycle): same why\n"),
            "{text}"
        );
    }

    #[test]
    fn next_line_starts_the_program_that_runs() {
        use super::typed_name;
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = TestDir::create("memveil-typed").expect("mkdtemp");
        let root = std::fs::canonicalize(tmp.path()).expect("root");
        let program = |dir: &str, name: &str, mode: u32| {
            let at = root.join(dir);
            std::fs::create_dir_all(&at).expect("mkdir");
            std::fs::write(at.join(name), dir).expect("write");
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(at.join(name), mode).expect("chmod");
            at.join(name)
        };
        let lone = program("lone", "memveil", 0o755);
        let installed = program("bin", "memveil", 0o755);
        program("plain", "memveil", 0o644);
        std::fs::create_dir(root.join("links")).expect("mkdir");
        symlink(&lone, root.join("links/memveil")).expect("link");
        let path = |dirs: &[&str]| {
            std::env::join_paths(dirs.iter().map(|dir| root.join(dir))).expect("path")
        };
        let full = lone.to_str().expect("utf-8");
        let (bin, none) = (path(&["bin"]), path(&["nowhere"]));
        // PATH finds it, also through a link and after a file nobody can run.
        assert_eq!(typed_name(&installed, &bin, None), "");
        assert_eq!(
            typed_name(&lone, &path(&["plain", "links", "bin"]), None),
            ""
        );
        // PATH finds nothing, or another one.
        assert_eq!(typed_name(&lone, &none, None), full);
        assert_eq!(typed_name(&lone, &bin, Some(&root)), full);
        assert_eq!(typed_name(&lone, &bin, lone.parent()), "./memveil");
        let renamed = program("bin", "memveil-0.6.0", 0o755);
        assert_eq!(
            typed_name(&renamed, &bin, renamed.parent()),
            "./memveil-0.6.0"
        );
        // A shell would split or expand these.
        for dir in ["a b", "a$b", "a;b", "a*b", "a\nb", "\u{e9}"] {
            let odd = program(dir, "memveil", 0o755);
            assert_eq!(typed_name(&odd, &none, None), "", "{dir:?}");
            assert_eq!(typed_name(&odd, &none, odd.parent()), "./memveil");
        }

        let mut rep = DoctorReport2 {
            verdict: "unavailable".to_string(),
            has_profile: true,
            program: "./memveil".to_string(),
            ..Default::default()
        };
        assert!(render_doctor_text2(&rep).ends_with("next: sudo ./memveil shared\n"));
        rep.program.clear();
        assert!(render_doctor_text2(&rep).ends_with("next: sudo memveil shared\n"));
    }

    #[test]
    fn doctor2_text_next_line() {
        // Unavailable reports end with exactly one next: line: the
        // command that records when that is possible, else the
        // offline replay. Ready reports carry none.
        let mut rep = DoctorReport2 {
            verdict: "unavailable".to_string(),
            example: "/opt/memveil/examples/real-capture".to_string(),
            ..Default::default()
        };
        rep.has_profile = true;
        let text = render_doctor_text2(&rep);
        assert_eq!(text.matches("next: ").count(), 1, "{text}");
        assert!(text.ends_with("next: sudo memveil shared\n"), "{text}");
        rep.has_profile = false;
        let text = render_doctor_text2(&rep);
        assert!(
            text.ends_with("next: memveil report /opt/memveil/examples/real-capture\n"),
            "{text}"
        );
        rep.verdict = "ready".to_string();
        rep.has_profile = true;
        let text = render_doctor_text2(&rep);
        assert!(!text.contains("next: "), "{text}");
        rep.verdict = "ready-load-unchecked".to_string();
        let text = render_doctor_text2(&rep);
        assert!(!text.contains("next: "), "{text}");
    }

    #[test]
    fn doctor2_text_next_considers_admission() {
        // A hard admission failure replaces the record command
        // with the offline replay even when a profile covers: recording is impossible until
        // the environment is fixed.
        let mut rep = DoctorReport2 {
            verdict: "unavailable".to_string(),
            example: "/opt/memveil/examples/real-capture".to_string(),
            ..Default::default()
        };
        rep.has_profile = true;
        rep.caps.push(DoctorCap {
            id: "attempt-trace".to_string(),
            status: "unavailable".to_string(),
            reason_code: "tracefs-not-mounted".to_string(),
            ..DoctorCap::default()
        });
        let text = render_doctor_text2(&rep);
        assert!(
            text.ends_with("next: memveil report /opt/memveil/examples/real-capture\n"),
            "{text}"
        );
        // A privilege-only failure keeps the record command:
        // sudo overcomes it.
        rep.caps[0].reason_code = "no-bpf-privilege".to_string();
        let text = render_doctor_text2(&rep);
        assert!(text.ends_with("next: sudo memveil shared\n"), "{text}");
    }

    /// The worked example beside the checkout's own profiles.
    fn checkout_example() -> String {
        let path = std::fs::canonicalize("examples/real-capture").expect("example");
        path.to_str().expect("utf-8").to_string()
    }

    #[test]
    fn doctor2_tracefs_hidden_next_is_replay() {
        // End to end over the shipped fixture: a profile covers, but the attempt-trace row is
        // unknown with root-collected evidence, so the next step
        // is the offline replay, not sudo record: elevation
        // cannot reveal what root could not observe.
        let opts = doctor2_opts(
            gate_fixture("tracefs-hidden"),
            profiles_dir(),
            "attempt-trace",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(rep.has_profile);
        assert_eq!(rep.euid, 0);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].status, "unknown");
        assert_eq!(rep.caps[0].reason_code, "tracefs-hidden");
        let text = render_doctor_text2(&rep);
        assert_eq!(text.matches("next: ").count(), 1, "{text}");
        assert!(
            text.ends_with(&format!("next: memveil report {}\n", checkout_example())),
            "{text}"
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_unprivileged_unknown_next_stays_record() {
        // Genuinely-unknown rows (unprivileged evidence that could
        // not observe) keep the record command: sudo may reveal
        // them. Root-collected unknowns block instead.
        let mut rep = DoctorReport2 {
            verdict: "unavailable".to_string(),
            example: "/opt/memveil/examples/real-capture".to_string(),
            ..Default::default()
        };
        rep.has_profile = true;
        rep.caps.push(DoctorCap {
            id: "attempt-trace".to_string(),
            status: "unknown".to_string(),
            reason_code: "tracefs-hidden".to_string(),
            ..DoctorCap::default()
        });
        rep.euid = 1000;
        let text = render_doctor_text2(&rep);
        assert!(text.ends_with("next: sudo memveil shared\n"), "{text}");
        rep.euid = 0;
        let text = render_doctor_text2(&rep);
        assert!(
            text.ends_with("next: memveil report /opt/memveil/examples/real-capture\n"),
            "{text}"
        );
    }

    #[test]
    fn doctor2_tracefs_unmounted_next_is_replay() {
        // End to end over the shipped fixture: a profile covers, but tracefs refuses admission,
        // so the next step is the offline replay, not record.
        let opts = doctor2_opts(
            gate_fixture("tracefs-unmounted"),
            profiles_dir(),
            "attempt-trace",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(rep.has_profile);
        let text = render_doctor_text2(&rep);
        assert_eq!(text.matches("next: ").count(), 1, "{text}");
        assert!(
            text.ends_with(&format!("next: memveil report {}\n", checkout_example())),
            "{text}"
        );
    }

    #[test]
    fn doctor2_text_guest_note() {
        // A non-ordinary, non-unknown guest verdict carries the
        // not-attested line verbatim, right after the guest line.
        let drep = drep2_for("user-asserted-snp", &profiles_dir());
        let text = render_doctor_text2(&drep);
        assert!(
            text.contains(
                "guest: snp (user-asserted)\n\
                 note: kernel-reported guest signal; not attested, not a platform qualification.\n"
            ),
            "{text}"
        );
        let drep = drep2_for("ordinary-7.0", &profiles_dir());
        let text = render_doctor_text2(&drep);
        assert!(
            !text.contains("not attested, not a platform qualification"),
            "{text}"
        );
    }

    #[test]
    fn doctor2_text_hyperv_signals_end_to_end() {
        // Frozen Hyper-V spellings render end to end: the
        // none-row signal with its gloss on the ordinary
        // root, the asserted prefix on the asserted root,
        // and unavailable flags where cpuinfo is missing.
        let drep = drep2_for("hyperv-ordinary-7.0", &profiles_dir());
        let text = render_doctor_text2(&drep);
        assert!(
            text.contains(
                "signal: hyperv:ordinary-hyperv-guest (ordinary Hyper-V guest (no isolation))"
            ),
            "{text}"
        );
        let drep = drep2_for("hyperv-snp-7.0", &profiles_dir());
        let text = render_doctor_text2(&drep);
        assert!(
            text.contains(
                "signal: asserted-hyperv:hyperv-snp-paravisor \
                 (caller-asserted Hyper-V topology: hyperv-snp-paravisor)"
            ),
            "{text}"
        );
        assert!(!text.contains("hyperv-asserted:"), "{text}");
        let drep = drep2_for("user-asserted-snp", &profiles_dir());
        let text = render_doctor_text2(&drep);
        assert!(
            text.contains("signal: hypervisor-flag:unavailable (hypervisor CPU flag unavailable)"),
            "{text}"
        );
        assert!(!text.contains("hypervisor-flag:unknown"), "{text}");
        assert!(!text.contains("vmbus-bus:unknown"), "{text}");
    }

    #[test]
    fn doctor2_text_isolated_hyperv_says_who_states_it() {
        for (root, isolation, vbs) in [
            ("hyperv-isolated-snp", "snp", false),
            ("hyperv-isolated-tdx", "tdx", false),
            ("hyperv-isolated-vbs", "vbs", true),
        ] {
            let text = render_doctor_text2(&drep2_for(root, &profiles_dir()));
            let note = format!(
                "guest: unknown\n\
                 note: hypervisor-stated isolation {isolation} paravisor=present; not attested, \
                 and not shown by this guest's kernel."
            );
            assert!(text.contains(&note), "{text}");
            assert_eq!(text.contains("VBS is not memory encryption"), vbs, "{text}");
            assert!(!text.contains("ordinary"), "{text}");
        }
        let text = render_doctor_text2(&drep2_for("hyperv-ordinary-7.0", &profiles_dir()));
        assert!(!text.contains("hypervisor-stated"), "{text}");
        // An unread guest source is not a source that shows nothing.
        let mut unread = drep2_for("hyperv-isolated-snp", &profiles_dir());
        unread.guest.signals[0] = "sev-node:denied".to_string();
        let text = render_doctor_text2(&unread);
        assert!(
            text.contains("paravisor=present; not attested.\n"),
            "{text}"
        );
    }

    #[test]
    fn doctor2_text_signal_translation() {
        // Known codes render as code plus words; unknown codes
        // render raw; JSON keeps every code raw.
        let cases: &[(&str, &str)] = &[
            ("sev-node:absent", "SEV-SNP guest device absent"),
            ("tdx-node:present", "TDX guest device present"),
            ("tsm:present", "TSM report interface present"),
            ("sev-vmpl:2", "SEV VMPL level 2"),
            ("sev-device:present", "SEV-SNP platform device present"),
            ("sev-device:denied", "SEV-SNP platform device unreadable"),
            ("cpu-flags:ok:none", "no confidential-computing CPU flags"),
            ("cpu-flags:ok:sev+sev_snp", "CPU flags: sev, sev_snp"),
            (
                "cc-flags:without-node:tdx_guest",
                "TDX CPU flag without guest node",
            ),
            (
                "cc-flags:without-node:sev",
                "SEV CPU flag without guest node",
            ),
            (
                "ordinary:absent-nodes-inference",
                "ordinary guest inferred (no attestation devices)",
            ),
            (
                "ordinary:sev-not-excluded",
                "a guest with SEV or SEV-ES but no SNP can look the same",
            ),
            ("asserted:snp", "caller-asserted technology: snp"),
            ("vmbus-bus:present", "VMBus device present"),
            ("vmbus-bus:absent", "VMBus device absent"),
            ("vmbus-bus:denied", "VMBus device unreadable"),
            ("hypervisor-flag:present", "hypervisor CPU flag present"),
            ("hypervisor-flag:absent", "hypervisor CPU flag absent"),
            (
                "hypervisor-flag:unavailable",
                "hypervisor CPU flag unavailable",
            ),
            (
                "hyperv:ordinary-hyperv-guest",
                "ordinary Hyper-V guest (no isolation)",
            ),
            (
                "asserted-hyperv:hyperv-snp-paravisor",
                "caller-asserted Hyper-V topology: hyperv-snp-paravisor",
            ),
            (
                "hyperv-isolation:none",
                "hypervisor states no isolation, not attested",
            ),
            (
                "hyperv-isolation:snp",
                "hypervisor states snp isolation, not attested",
            ),
            (
                "hyperv-isolation:unknown:9",
                "hypervisor states an unknown isolation type (9), not attested",
            ),
            (
                "hyperv-isolation:unknown:unread",
                "hypervisor states isolation but not its type, not attested",
            ),
            (
                "hyperv-isolation:unknown:0",
                "hypervisor states a paravisor but no isolation type, not attested",
            ),
            (
                "hyperv-paravisor:absent",
                "hypervisor states paravisor absent, not attested",
            ),
            ("info:btf:present:24B", "kernel BTF present (24B)"),
            ("info:os:ubuntu:24.04", "OS ubuntu 24.04"),
            ("info:boot-config:absent", "boot config absent"),
        ];
        for (code, human) in cases {
            assert_eq!(
                super::translate_signal(code).as_deref(),
                Some(*human),
                "{code}"
            );
        }
        assert_eq!(super::translate_signal("future:code"), None);
        let mut rep = DoctorReport2 {
            verdict: "ready".to_string(),
            ..Default::default()
        };
        rep.guest.signals = vec!["sev-node:absent".to_string(), "future:code".to_string()];
        let text = render_doctor_text2(&rep);
        assert!(
            text.contains("  signal: sev-node:absent (SEV-SNP guest device absent)\n"),
            "{text}"
        );
        assert!(text.contains("  signal: future:code\n"), "{text}");
        let js = render_doctor_json2(&rep);
        assert!(
            js.contains("\"signals\": [\"sev-node:absent\", \"future:code\"]"),
            "{js}"
        );
        assert!(!js.contains("SEV-SNP guest device absent"), "{js}");
    }

    #[test]
    fn doctor2_json_matched() {
        let drep = drep2_for("ready-validated", &fx("profiles-test"));
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"verdict\": \"unavailable\""));
        assert!(js.contains("\"matched\": true"));
    }

    #[test]
    fn doctor2_json_null_profile() {
        let drep = drep2_for("arch-mismatch", &profiles_dir());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"profile_id\": null"));
        assert!(js.contains("\"status\": null"));
        assert!(js.contains("\"matched\": false"));
    }

    #[test]
    fn doctor2_json_escapes_hostile() {
        let drep = drep2_for("meta-release-hostile", &profiles_dir());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\\u001b"));
        assert!(!js.contains('\u{1b}'));
    }

    #[test]
    fn doctor2_live_origin() {
        let opts = DoctorOptions {
            profiles_dir: profiles_dir(),
            ..DoctorOptions::default()
        };
        let drep = assess_doctor(&opts);
        assert_eq!(drep.origin, "live");
    }

    #[test]
    fn doctor2_text_key_lines() {
        let drep = drep2_for("ordinary-7.0", &profiles_dir());
        let tx = render_doctor_text2(&drep);
        assert!(tx.contains("memveil doctor (passive, fixture evidence)"));
        assert!(tx.contains("guest: ordinary"));
        assert!(tx.contains("profile: linux-x86_64-7.0-reference (reference-unvalidated)"));
        assert!(tx.contains("privilege: euid 1001"));
        assert!(tx.contains("verdict: unavailable"));
    }

    #[test]
    fn doctor2_text_conflict_line() {
        let drep = drep2_for("conflicting-evidence", &profiles_dir());
        let tx = render_doctor_text2(&drep);
        assert!(tx.contains("conflict: sev-guest and tdx-guest nodes both present"));
    }

    #[test]
    fn doctor2_text_asserted_mark() {
        let drep = drep2_for("user-asserted-snp", &profiles_dir());
        let tx = render_doctor_text2(&drep);
        assert!(tx.contains("guest: snp (user-asserted)"));
    }

    #[test]
    fn doctor2_text_denied_lists() {
        let drep = drep2_for("denied-guest-node", &profiles_dir());
        let tx = render_doctor_text2(&drep);
        assert!(tx.contains("denied: /dev/sev-guest"));
    }

    #[test]
    fn doctor2_text_sanitizes_hostile() {
        let drep = drep2_for("meta-release-hostile", &profiles_dir());
        let tx = render_doctor_text2(&drep);
        assert!(!tx.contains('\u{1b}'));
        assert!(tx.contains("7.0/evil"));
    }

    #[test]
    fn exit_ready() {
        let code = run_doctor_with(&fx("ready-validated"), &fx("profiles-test"), true);
        assert_eq!(code, EXIT_UNAVAILABLE);
    }

    #[test]
    fn exit_unavailable() {
        let code = run_doctor_with(&fx("ordinary-7.0"), &profiles_dir(), false);
        assert_eq!(code, EXIT_UNAVAILABLE);
    }

    #[test]
    fn exit_bad_root() {
        let code = run_doctor_with("no-such-dir", &profiles_dir(), false);
        assert_eq!(code, 2);
    }

    #[test]
    fn exit_bad_profiles() {
        // A missing profiles tree is unavailable (3), matching
        // record; only a present-but-malformed tree stays a usage
        // error (2) with the loader diagnostic.
        let code = run_doctor_with(&fx("ordinary-7.0"), "no-such-profiles", false);
        assert_eq!(code, EXIT_UNAVAILABLE);
        let tmp = TestDir::create("memveil-doctor-badman").expect("mkdtemp");
        std::fs::write(tmp.path().join("manifest.txt"), "p.json\n\n").expect("manifest");
        let bad = tmp.as_str().to_string();
        let code = run_doctor_with(&fx("ordinary-7.0"), &bad, false);
        assert_eq!(code, 2);
    }

    #[test]
    fn exit_journal_admission_protocol() {
        // Channel-less names answer via exit 3 (unsupported:
        // no record channel for observe; every planned id
        // ships, so no unwired name remains); unknown ids
        // stay a usage error (exit 2). The live-campaign
        // probe maps 3 to SKIP-with-reason and any other
        // failure to fail. The journal and the host have
        // their own admission-wired rows (see below), not
        // this arm.
        {
            let (cap, reason, code) = (
                "conversion-observe",
                "capability conversion-observe has no record channel",
                "unsupported",
            );
            let opts = doctor2_opts(
                fx("ordinary-7.0"),
                profiles_dir(),
                cap,
                &elf("ok.o"),
                &elf("lc-ok.o"),
                &elf("cp-ok.o"),
            );
            let rep = assess_doctor(&opts);
            assert_eq!(rep.caps.len(), 1, "{cap}");
            assert_eq!(rep.caps[0].status, "unsupported", "{cap}");
            assert_eq!(rep.caps[0].reason, reason, "{cap}");
            assert_eq!(rep.caps[0].reason_code, code, "{cap}");
            assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE, "{cap}");
        }
        let bad = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "attempt-trace,nope",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        assert_eq!(run_doctor_opts(&bad), 2);
    }

    #[test]
    fn doctor2_journal_default_refuses_through_admission() {
        // Without a named profile the running kernel is checked. The
        // fixture's BTF is garbage, so the row names the first hook it
        // cannot read and refuses with exit 3.
        let tmp = TestDir::create("memveil-doctor-jdef").expect("scratch");
        let (root, profiles, _) = journal_scratch(&tmp, "7.2.13-test", "", true);
        let opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "conversion-journal");
        assert_eq!(rep.caps[0].status, "unavailable");
        assert_eq!(rep.caps[0].reason, "journal_hooks_not_usable");
        assert_eq!(rep.caps[0].reason_code, "profile");
        assert!(
            rep.caps[0].remedy.contains("set_memory_decrypted"),
            "journal remedy names the hook: {}",
            rep.caps[0].remedy
        );
        assert_eq!(rep.verdict, "unavailable");
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    /// Scratch journal fixture: an evidence root with fixed
    /// release/config/BTF bytes (plus an optional meta.txt
    /// guest-tech note, fixture-only) and a profiles dir
    /// whose manifest lists one carried scan profile and
    /// whose journal-candidates lane holds one SNP
    /// production document bound exactly to the fixture
    /// plus a garbage object. Without labels the caller
    /// map is empty. Returns (root, profiles_dir,
    /// journal_object). Nothing here reads the live host
    /// beyond machine architecture and page size.
    fn journal_scratch(
        tmp: &TestDir,
        release: &str,
        asserted: &str,
        with_labels: bool,
    ) -> (String, String, String) {
        let root = tmp.path().join("jroot");
        std::fs::create_dir_all(root.join("proc/sys/kernel")).expect("proc");
        std::fs::create_dir_all(root.join("sys/kernel/btf")).expect("btf");
        std::fs::create_dir_all(root.join("boot")).expect("boot");
        // Corroborating evidence for the asserted verdict:
        // SNP fixtures stage the attestation node with SNP
        // cpu flags, while unasserted fixtures stage plain
        // hypervisor flags. Either way the flags read, so
        // the absent VMBus proves a Hyper-V-absent peer.
        if asserted == "snp" {
            std::fs::create_dir_all(root.join("dev")).expect("dev");
            write_tmp_bytes(&root.join("dev/sev-guest"), b"");
            write_tmp_bytes(
                &root.join("proc/cpuinfo"),
                b"processor\t: 0\nflags\t\t: fpu sev sev_snp hypervisor\n",
            );
        } else {
            write_tmp_bytes(
                &root.join("proc/cpuinfo"),
                b"processor\t: 0\nflags\t\t: fpu hypervisor\n",
            );
        }
        let arch = std::env::consts::ARCH.to_string();
        let mut meta = format!("arch={arch}\nrelease={release}\neuid=1001\n");
        if !asserted.is_empty() {
            meta.push_str(&format!("asserted_guest_tech={asserted}\n"));
        }
        write_tmp_bytes(&root.join("meta.txt"), meta.as_bytes());
        write_tmp_bytes(
            &root.join("proc/sys/kernel/osrelease"),
            format!("{release}\n").as_bytes(),
        );
        let config_bytes = b"CONFIG_X86_64=y\nCONFIG_BPF=y\n";
        write_tmp_bytes(&root.join(format!("boot/config-{release}")), config_bytes);
        let btf_bytes = vec![0x42u8; 256];
        write_tmp_bytes(&root.join("sys/kernel/btf/vmlinux"), &btf_bytes);
        write_tmp_bytes(&root.join("proc/kallsyms"), b"");
        let object_bytes = vec![0xAAu8; 100];
        let object_path = tmp.path().join("garbage.bpf.o");
        write_tmp_bytes(&object_path, &object_bytes);
        // SAFETY: sysconf with a valid name; -1 means unknown.
        let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(pages > 0, "page size must be measurable");
        let carried = std::fs::read(repo(
            "profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json",
        ))
        .expect("carried candidate reads");
        let mut body = String::from_utf8(carried).expect("candidate is UTF-8");
        if !with_labels {
            body = strip_caller_labels(&body);
        }
        let body = body
            .replacen("linux-7.0.14-x86-journal-provisional", JOURNAL_SNP_ID, 1)
            .replacen("\"status\": \"unadmitted\"", "\"status\": \"admitted\"", 1)
            .replacen(
                "\"evidence_class\": \"source_reviewed_provisional\"",
                "\"evidence_class\": \"admitted\"",
                1,
            )
            .replacen(
                "\"architecture\": \"x86_64\"",
                &format!("\"architecture\": \"{arch}\""),
                1,
            )
            .replacen(
                "\"page_size\": \"4096\"",
                &format!("\"page_size\": \"{pages}\""),
                1,
            )
            .replacen(
                "\"config_sha256\": null",
                &format!("\"config_sha256\": \"{}\"", sha256_hex(config_bytes)),
                1,
            )
            .replacen(
                "\"btf_sha256\": null",
                &format!("\"btf_sha256\": \"{}\"", sha256_hex(&btf_bytes)),
                1,
            )
            .replacen(
                "\"object_sha256\": null",
                &format!("\"object_sha256\": \"{}\"", sha256_hex(&object_bytes)),
                1,
            );
        let trimmed = body.trim_end();
        assert!(trimmed.ends_with('}'), "candidate shape keeps one document");
        let inner = &trimmed[..trimmed.len() - 1];
        let snp = format!("{inner},\n  \"runtime_technology\": \"snp\"\n}}\n");
        let lane = tmp.path().join("jprof/journal-candidates");
        std::fs::create_dir_all(&lane).expect("candidates dir");
        write_tmp_bytes(&lane.join(format!("{JOURNAL_SNP_ID}.json")), snp.as_bytes());
        // The carried provisional default beside it, so
        // default (unselected) judgments exercise the
        // provisional gate rather than discovery failure.
        let provisional = std::fs::read(repo(
            "profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json",
        ))
        .expect("carried provisional reads");
        write_tmp_bytes(
            &lane.join("linux-7.0.14-x86-journal-provisional.json"),
            &provisional,
        );
        let scan = std::fs::read(repo("tests/fixtures/scan/profiles/valid.json"))
            .expect("scan profile reads");
        write_tmp_bytes(&tmp.path().join("jprof/valid.json"), &scan);
        write_tmp_bytes(&tmp.path().join("jprof/manifest.txt"), b"valid.json\n");
        (
            root.to_str().expect("utf-8").to_string(),
            tmp.path()
                .join("jprof")
                .to_str()
                .expect("utf-8")
                .to_string(),
            object_path.to_str().expect("utf-8").to_string(),
        )
    }

    /// Empty the caller-labels map of one profile document:
    /// the key stays, the object becomes `{}`.
    fn strip_caller_labels(body: &str) -> String {
        let key = "\"caller_labels\"";
        let start = body.find(key).expect("labels key present");
        let open = start + body[start..].find('{').expect("labels object opens");
        let mut depth = 0i32;
        let mut close = open;
        for (i, byte) in body[open..].bytes().enumerate() {
            if byte == b'{' {
                depth += 1;
            }
            if byte == b'}' {
                depth -= 1;
                if depth == 0 {
                    close = open + i;
                    break;
                }
            }
        }
        assert!(depth == 0, "labels object closes");
        [&body[..open], "{}", &body[close + 1..]].concat()
    }

    #[test]
    fn doctor2_journal_snp_refuses_runtime_on_ordinary() {
        // Explicit production selection over controlled
        // ordinary fixture evidence refuses at the runtime
        // leg with its own code: the row carries the code
        // plus the failed gate as remedy, and the verdict
        // refuses with it. Exit 3.
        let tmp = TestDir::create("memveil-doctor-jsnp").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "", true);
        let mut opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "conversion-journal");
        assert_eq!(rep.caps[0].status, "unavailable");
        assert_eq!(rep.caps[0].reason, "journal_runtime_technology_not_bound");
        assert_eq!(rep.caps[0].reason_code, "profile");
        assert!(
            rep.caps[0].remedy.contains("runtime"),
            "journal remedy names the gate: {}",
            rep.caps[0].remedy
        );
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("journal_runtime_technology_not_bound"),
            "verdict carries the journal code: {}",
            rep.summary
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_journal_snp_ready_on_asserted_verdict() {
        // Explicit production selection over controlled
        // fixture evidence with a fixture-asserted SNP
        // verdict (meta.txt note, never live) reads
        // available-load-unchecked — the row loads nothing
        // — and the verdict is ready-load-unchecked. Exit 0.
        let tmp = TestDir::create("memveil-doctor-jready").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        let mut opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "conversion-journal");
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
        assert_eq!(rep.caps[0].reason_code, "available");
        assert!(
            rep.caps[0].reason.contains("admits this host"),
            "ready reason names admission: {}",
            rep.caps[0].reason
        );
        assert_eq!(rep.verdict, "ready-load-unchecked");
        assert_eq!(run_doctor_opts(&opts), 0);
    }

    #[test]
    fn doctor2_journal_callers_flag_judged() {
        // --journal-callers is honored, not ignored: over an
        // asserted SNP fixture with a labelless production
        // document, the default judgment admits (no caller
        // processing requested) while the callers judgment
        // refuses at the callers gate with its own code.
        let tmp = TestDir::create("memveil-doctor-jcall").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", false);
        let mut opts = doctor2_opts(
            root.clone(),
            profiles.clone(),
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object.clone();
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
        opts.journal_callers = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps[0].status, "unavailable");
        assert_eq!(rep.caps[0].reason, "journal_callers_not_admitted");
        assert_eq!(rep.verdict, "unavailable");
    }

    #[test]
    fn doctor2_journal_mixed_envelope_refuses_whole() {
        // Journal-plus-exposure refuses as one whole before
        // admission, like record: the verdict carries the
        // mixed-envelope refusal. Exit 3.
        let opts = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "conversion-journal,exposure-context",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("mixed envelope"),
            "verdict names the envelope: {}",
            rep.summary
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_journal_mixed_attempts_refuses_journal_first() {
        // Journal-plus-attempts judges the journal first: a
        // refused default journal fails the whole set with
        // the journal code and skips ordinary admission
        // entirely — ordinary rows stay unjudged. Exit 3.
        let tmp = TestDir::create("memveil-doctor-jmix").expect("scratch");
        let (root, profiles, _) = journal_scratch(&tmp, "7.2.13-test", "", true);
        let opts = doctor2_opts(
            root,
            profiles,
            "attempt-trace,conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "conversion-journal");
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("journal_hooks_not_usable"),
            "verdict carries the journal code: {}",
            rep.summary
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_journal_mixed_forwards_profile_to_ordinary() {
        // Record parity: in an admitted journal/attempt mix,
        // --profile feeds the ordinary decision exactly like
        // record (which refuses an unknown explicit id before
        // hooks or objects); the whole-set verdict must carry
        // record's refusal, never drop the selector.
        let tmp = TestDir::create("memveil-doctor-jmixprof").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        let mut opts = doctor2_opts(
            root.clone(),
            profiles.clone(),
            "attempt-trace,conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        // Record's own ordinary decision over the stripped
        // caps with the forwarded selector: the parity oracle.
        let reader = open_evidence_reader(&root).expect("root opens");
        let env = detect_environment(&reader);
        let ps = load_profiles(&profiles).expect("profiles load");
        let record = decide_record(
            &root,
            &env.kernel,
            &ps,
            &opts.profile,
            opts.has_profile,
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
            "attempt-trace",
        );
        assert!(!record.ok, "record refuses the unknown explicit id");
        assert!(
            record.refusal.starts_with("unknown --profile"),
            "record names the selector: {}",
            record.refusal
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains(&record.refusal),
            "doctor matches record: {} vs {}",
            rep.summary,
            record.refusal
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_ordinary_whole_forwards_profile() {
        // Same parity without the journal: record's ordinary
        // decision always honors --profile, so the doctor
        // whole-set verdict must refuse with it too.
        let tmp = TestDir::create("memveil-doctor-oprof").expect("scratch");
        let (root, profiles, _) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        let mut opts = doctor2_opts(
            root.clone(),
            profiles.clone(),
            "attempt-trace",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        let reader = open_evidence_reader(&root).expect("root opens");
        let env = detect_environment(&reader);
        let ps = load_profiles(&profiles).expect("profiles load");
        let record = decide_record(
            &root,
            &env.kernel,
            &ps,
            &opts.profile,
            opts.has_profile,
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
            "attempt-trace",
        );
        assert!(!record.ok, "record refuses the unknown explicit id");
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains(&record.refusal),
            "doctor matches record: {} vs {}",
            rep.summary,
            record.refusal
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_journal_only_bypasses_ordinary_manifest() {
        // Record parity: journal-only record never loads the
        // ordinary manifest, so journal-only doctor judges
        // its row with the manifest missing — never answers
        // "cannot load profiles".
        let tmp = TestDir::create("memveil-doctor-jnoman").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        std::fs::remove_file(format!("{profiles}/manifest.txt")).expect("drop manifest");
        std::fs::remove_file(format!("{profiles}/valid.json")).expect("drop ordinary profile");
        let mut opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "conversion-journal");
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
        assert_eq!(rep.verdict, "ready-load-unchecked");
        assert_eq!(run_doctor_opts(&opts), 0);
    }

    #[test]
    fn doctor2_mixed_still_requires_ordinary_manifest() {
        // The bypass is journal-only: a mixed request still
        // needs the ordinary manifest, like record.
        let tmp = TestDir::create("memveil-doctor-jmixman").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        std::fs::remove_file(format!("{profiles}/manifest.txt")).expect("drop manifest");
        std::fs::remove_file(format!("{profiles}/valid.json")).expect("drop ordinary profile");
        let mut opts = doctor2_opts(
            root,
            profiles,
            "attempt-trace,conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("cannot load profiles"),
            "mixed still needs the manifest: {}",
            rep.summary
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_mixed_refused_journal_wins_over_missing_manifest() {
        // Record parity: journal admission precedes the ordinary
        // manifest, so a mixed request whose journal refuses
        // reports the journal refusal even when the ordinary
        // manifest is missing, never "cannot load profiles".
        let tmp = TestDir::create("memveil-doctor-jmixboth").expect("scratch");
        let (root, profiles, _) = journal_scratch(&tmp, "7.2.13-test", "", true);
        std::fs::remove_file(format!("{profiles}/manifest.txt")).expect("drop manifest");
        std::fs::remove_file(format!("{profiles}/valid.json")).expect("drop ordinary profile");
        let opts = doctor2_opts(
            root,
            profiles,
            "attempt-trace,conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        // Default (unselected) journal over ordinary evidence:
        // the hook check refuses.
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("journal_hooks_not_usable"),
            "journal refusal wins: {}",
            rep.summary
        );
        assert!(
            !rep.summary.contains("cannot load profiles"),
            "manifest must not mask the journal refusal: {}",
            rep.summary
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_mixed_refused_journal_skips_ordinary_manifest_and_admission() {
        // Record parity: `record` returns on the journal refusal
        // without touching the ordinary manifest or judging
        // ordinary rows. A mixed request whose journal refuses
        // must skip ordinary manifest access and ordinary
        // admission even when the manifest is valid — the
        // visible refusal alone does not prove the skip.
        let tmp = TestDir::create("memveil-doctor-jmixskip").expect("scratch");
        let (root, profiles, _) = journal_scratch(&tmp, "7.2.13-test", "", true);
        // Valid manifest kept: the skip must hold regardless.
        let opts = doctor2_opts(
            root,
            profiles,
            "attempt-trace,conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        // Default (unselected) journal over ordinary evidence:
        // the hook check refuses.
        reset_ordinary_manifest_loads();
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("journal_hooks_not_usable"),
            "journal refusal wins: {}",
            rep.summary
        );
        assert_eq!(
            rep.caps.len(),
            1,
            "ordinary rows stay unjudged after journal refusal: {:?}",
            rep.caps.iter().map(|cap| &cap.id).collect::<Vec<_>>()
        );
        assert_eq!(rep.caps[0].id, "conversion-journal");
        assert_eq!(
            ordinary_manifest_loads(),
            0,
            "refused journal must skip ordinary manifest access"
        );
        reset_ordinary_manifest_loads();
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
        assert_eq!(
            ordinary_manifest_loads(),
            0,
            "refused journal run must skip ordinary manifest access"
        );
    }

    #[test]
    fn doctor2_selection_refusals_skip_journal_and_manifest() {
        // Record parity: `record` rejects unwired channels and
        // journal-plus-exposure mixes before reading journal
        // inputs or the ordinary manifest. Doctor must apply
        // those selection refusals first as well: the verdict
        // carries the selection code with zero journal
        // evaluations and zero manifest loads, and the mixed
        // refusal wins over a missing manifest.
        let tmp = TestDir::create("memveil-doctor-jselref").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        // Admitting journal: without the early refusal the
        // dispatch would evaluate and admit.
        let admitting = |caps: &str| {
            let mut opts = doctor2_opts(
                root.clone(),
                profiles.clone(),
                caps,
                &repo("tests/fixtures/elf/ok.o"),
                &repo("tests/fixtures/elf/lc-ok.o"),
                &repo("tests/fixtures/elf/cp-ok.o"),
            );
            opts.profile = JOURNAL_SNP_ID.to_string();
            opts.has_profile = true;
            opts.journal_object = object.clone();
            opts
        };
        // Mixed journal-plus-exposure refuses before dispatch.
        reset_journal_dispatch_evals();
        reset_ordinary_manifest_loads();
        let mixed = admitting("conversion-journal,exposure-context");
        let rep = assess_doctor(&mixed);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("mixed envelope"),
            "verdict names the envelope: {}",
            rep.summary
        );
        assert_eq!(
            journal_dispatch_evals(),
            0,
            "mixed refusal must not probe journal inputs"
        );
        assert_eq!(
            ordinary_manifest_loads(),
            0,
            "mixed refusal must skip ordinary manifest access"
        );
        reset_journal_dispatch_evals();
        reset_ordinary_manifest_loads();
        assert_eq!(run_doctor_opts(&mixed), EXIT_UNAVAILABLE);
        assert_eq!(journal_dispatch_evals(), 0);
        assert_eq!(ordinary_manifest_loads(), 0);
        // Mixed journal-plus-host refuses before dispatch.
        reset_journal_dispatch_evals();
        reset_host_dispatch_evals();
        reset_ordinary_manifest_loads();
        let mixed_host = admitting("conversion-journal,host-interfaces");
        let rep = assess_doctor(&mixed_host);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("mixed envelope"),
            "verdict names the envelope: {}",
            rep.summary
        );
        assert_eq!(
            journal_dispatch_evals(),
            0,
            "mixed refusal must not probe journal inputs"
        );
        assert_eq!(
            host_dispatch_evals(),
            0,
            "mixed refusal must not probe host inputs"
        );
        assert_eq!(
            ordinary_manifest_loads(),
            0,
            "mixed refusal must skip ordinary manifest access"
        );
        // Mixed refusal wins over a missing manifest.
        let tmp = TestDir::create("memveil-doctor-jselmiss").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        std::fs::remove_file(format!("{profiles}/manifest.txt")).expect("drop manifest");
        std::fs::remove_file(format!("{profiles}/valid.json")).expect("drop ordinary profile");
        let mut missing = doctor2_opts(
            root,
            profiles,
            "conversion-journal,exposure-context",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        missing.profile = JOURNAL_SNP_ID.to_string();
        missing.has_profile = true;
        missing.journal_object = object;
        reset_journal_dispatch_evals();
        reset_ordinary_manifest_loads();
        let rep = assess_doctor(&missing);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("mixed envelope"),
            "mixed refusal wins over missing manifest: {}",
            rep.summary
        );
        assert!(
            !rep.summary.contains("cannot load profiles"),
            "manifest must not mask the mixed refusal: {}",
            rep.summary
        );
        assert_eq!(journal_dispatch_evals(), 0);
        assert_eq!(ordinary_manifest_loads(), 0);
    }

    #[test]
    fn doctor2_ordinary_only_skips_journal_probing() {
        // Reports without the journal skip journal probing
        // entirely: no discovery, no object read, no binding
        // measurement for a channel the user did not request.
        // A journal selection still evaluates exactly once.
        reset_journal_dispatch_evals();
        let opts = doctor2_opts(
            gate_fixture("base"),
            repo("tests/fixtures/scan/profiles-live"),
            "attempt-trace",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(
            journal_dispatch_evals(),
            0,
            "ordinary-only report probed the journal"
        );
        assert_eq!(run_doctor_opts(&opts), 0);
        assert_eq!(
            journal_dispatch_evals(),
            0,
            "ordinary-only run probed the journal"
        );
        let tmp = TestDir::create("memveil-doctor-jprobe").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        let mut jopts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        jopts.profile = JOURNAL_SNP_ID.to_string();
        jopts.has_profile = true;
        jopts.journal_object = object;
        reset_journal_dispatch_evals();
        let jrep = assess_doctor(&jopts);
        assert_eq!(jrep.verdict, "ready-load-unchecked");
        assert_eq!(journal_dispatch_evals(), 1);
    }

    #[test]
    fn doctor2_explicit_profile_passing_with_refusing_default() {
        // The ordinary rows judge with the effective explicit
        // selector, like the whole-set verdict and record: an
        // explicit profile that passes must not be vetoed by a
        // refusing default.
        let tmp = TestDir::create("memveil-doctor-expass").expect("scratch");
        // Profiles dir whose only listed profile cannot cover
        // the fixture kernel (another architecture), so the
        // default decision refuses...
        let raw =
            std::fs::read(repo("tests/fixtures/scan/profiles/valid.json")).expect("valid reads");
        let mut text = String::from_utf8(raw).expect("utf-8");
        text = text.replacen(
            "\"profile_id\": \"scan-valid\"",
            "\"profile_id\": \"scan-future\"",
            1,
        );
        text = text.replacen("\"arch\": \"x86_64\"", "\"arch\": \"aarch64\"", 1);
        assert!(text.contains("scan-future") && text.contains("\"aarch64\""));
        write_tmp_bytes(&tmp.path().join("future.json"), text.as_bytes());
        write_tmp_bytes(&tmp.path().join("manifest.txt"), b"future.json\n");
        let pdir = tmp.as_str().to_string();
        let root = repo("tests/fixtures/scan/ok");
        let explicit = repo("tests/fixtures/scan/profiles/valid.json");
        // Record oracle: the explicit path admits attempt-trace
        // while the default refuses (nothing covers).
        let reader = open_evidence_reader(&root).expect("root opens");
        let env = detect_environment(&reader);
        let ps = load_profiles(&pdir).expect("profiles load");
        let admitted = decide_record(
            &root,
            &env.kernel,
            &ps,
            &explicit,
            true,
            &elf("ok.o"),
            "",
            "",
            "attempt-trace",
        );
        assert!(
            admitted.ok,
            "explicit path must admit: {}",
            admitted.refusal
        );
        let refused = decide_record(
            &root,
            &env.kernel,
            &ps,
            "",
            false,
            &elf("ok.o"),
            "",
            "",
            "attempt-trace",
        );
        assert!(!refused.ok, "default must refuse");
        // ...and doctor agrees on the row, the verdict, and
        // the displayed profile: the ready report names the
        // explicit profile that admitted the request, never
        // the refusing default or none.
        let mut opts = doctor2_opts(root, pdir, "attempt-trace", &elf("ok.o"), "", "");
        opts.profile = explicit;
        opts.has_profile = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(
            rep.caps[0].status, "available-load-unchecked",
            "row uses the explicit selector: {}",
            rep.caps[0].reason
        );
        assert_eq!(
            rep.verdict, "ready-load-unchecked",
            "default must not veto: {}",
            rep.summary
        );
        assert!(
            rep.has_profile,
            "ready explicit report must carry a profile: {}",
            rep.summary
        );
        assert_eq!(
            rep.profile_id, "scan-valid",
            "ready report names the admitting explicit profile"
        );
        assert!(
            rep.summary.contains("under scan-valid"),
            "summary names the admitting profile: {}",
            rep.summary
        );
        let js = render_doctor_json2(&rep);
        assert!(
            js.contains("\"profile_id\": \"scan-valid\""),
            "JSON names the admitting profile: {js}"
        );
        let text = render_doctor_text2(&rep);
        assert!(
            text.contains("profile: scan-valid (validated)"),
            "text names the admitting profile: {text}"
        );
        assert_eq!(run_doctor_opts(&opts), 0);
    }

    #[test]
    fn doctor2_journal_row_and_whole_agree_matrix() {
        // The journal row and the whole-set verdict share one
        // passive dispatch: across admitted, refused, and
        // old-release fixtures they never disagree (the row is
        // available exactly when the verdict admits; refusals
        // carry the same frozen code).
        let tmp = TestDir::create("memveil-doctor-jagree").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        let mut opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
        assert_eq!(rep.verdict, "ready-load-unchecked");
        let tmp = TestDir::create("memveil-doctor-jagree2").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "", true);
        let mut opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        opts.profile = JOURNAL_SNP_ID.to_string();
        opts.has_profile = true;
        opts.journal_object = object;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps[0].status, "unavailable");
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains(&rep.caps[0].reason),
            "verdict carries the row code: {} vs {}",
            rep.summary,
            rep.caps[0].reason
        );
        let tmp = TestDir::create("memveil-doctor-jagree3").expect("scratch");
        let (root, profiles, _) = journal_scratch(&tmp, "6.8-test", "", true);
        let opts = doctor2_opts(
            root,
            profiles,
            "conversion-journal",
            &repo("tests/fixtures/elf/ok.o"),
            &repo("tests/fixtures/elf/lc-ok.o"),
            &repo("tests/fixtures/elf/cp-ok.o"),
        );
        let rep = assess_doctor(&opts);
        assert_eq!(rep.caps[0].status, "unavailable");
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains(&rep.caps[0].reason),
            "verdict carries the row code: {} vs {}",
            rep.summary,
            rep.caps[0].reason
        );
    }

    #[test]
    fn doctor_help_marks_journal_load_unchecked() {
        // --load-check promises per-object loads but never
        // loads the journal object: help must say journal
        // selections stay load-unchecked.
        let help = doctor_usage();
        assert!(!help.contains("load every requested object"));
        assert!(
            help.contains("journal and host objects stay load-unchecked."),
            "{help}"
        );
    }

    #[test]
    fn doctor_verdict_matrix() {
        // The whole-report verdict name across the judged
        // outcomes (unit-pinned: the load-check branch needs
        // the live host, unreachable from fixtures). Any
        // refusal reads unavailable; an admitted set reads
        // ready only after every requested load proved;
        // journal selections stay explicitly load-unchecked
        // under --load-check, as do passive runs.
        use super::doctor_verdict_name;
        for (whole, all, loading, names, expected) in [
            (false, true, true, "dma-paths", "unavailable"),
            (true, false, true, "attempt-trace", "unavailable"),
            (
                true,
                true,
                true,
                "attempt-trace,mapping-lifecycle,copy-actual",
                "ready",
            ),
            (
                true,
                true,
                true,
                "mapping-inventory,exposure-context",
                "ready",
            ),
            (true, true, true, "census,mapping-inventory", "ready"),
            (
                true,
                true,
                true,
                "conversion-journal",
                "ready-load-unchecked",
            ),
            (true, true, true, "host-interfaces", "ready-load-unchecked"),
            (true, true, true, "shared-buffers", "ready-load-unchecked"),
            (
                true,
                true,
                true,
                "attempt-trace,dma-paths",
                "ready-load-unchecked",
            ),
            (true, true, true, "object-lifetimes", "ready-load-unchecked"),
            (
                true,
                true,
                true,
                "unknown-future-channel",
                "ready-load-unchecked",
            ),
            (true, true, false, "attempt-trace", "ready-load-unchecked"),
            (
                true,
                true,
                false,
                "conversion-journal",
                "ready-load-unchecked",
            ),
            (true, true, false, "host-interfaces", "ready-load-unchecked"),
            (false, false, false, "shared-buffers", "unavailable"),
        ] {
            let ids = names.split(',').map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(
                doctor_verdict_name(whole, all, loading, &ids),
                expected,
                "whole={whole} all={all} loading={loading} names={names}"
            );
        }
    }

    #[test]
    fn exit_journal_selection_flags_parse() {
        // The journal selection flags parse (missing values
        // refuse with exit 2); --journal-callers is a switch.
        // The live-host journal row refuses admission (exit
        // 3), proving the flags routed past parsing.
        assert_eq!(run_doctor(&args(&["--profile"])), 2);
        assert_eq!(run_doctor(&args(&["--journal-object"])), 2);
        assert_eq!(
            run_doctor(&args(&[
                "--capability",
                "conversion-journal",
                "--journal-callers"
            ])),
            EXIT_UNAVAILABLE
        );
        assert_eq!(
            run_doctor(&args(&[
                "--capability",
                "conversion-journal",
                "--profile",
                "no-such-id"
            ])),
            EXIT_UNAVAILABLE
        );
        // Record parity: journal flags without the journal
        // refuse (exit 2), never silently ignored.
        assert_eq!(
            run_doctor(&args(&[
                "--capability",
                "attempt-trace",
                "--journal-callers"
            ])),
            2
        );
        assert_eq!(
            run_doctor(&args(&[
                "--capability",
                "attempt-trace",
                "--journal-object",
                "some.o"
            ])),
            2
        );
    }

    #[test]
    fn exit_unknown_option() {
        assert_eq!(run_doctor(&args(&["--bogus"])), 2);
    }

    #[test]
    fn exit_profiles_dir_missing_value() {
        assert_eq!(run_doctor(&args(&["--profiles-dir"])), 2);
    }

    #[test]
    fn exit_profiles_dir_bad_path() {
        // A --profiles-dir without a manifest is unavailable (3),
        // matching record.
        assert_eq!(
            run_doctor(&args(&[
                "--profiles-dir",
                "tests/fixtures/capabilities/nonexistent-xyz"
            ])),
            EXIT_UNAVAILABLE
        );
    }

    #[test]
    fn exit_profiles_dir_flag_like_value() {
        // A value-position word never splits, even when it
        // spells another known flag inline: the whole word is
        // the directory, so a manifest-less word is
        // unavailable (3), not a usage error (2).
        assert_eq!(
            run_doctor(&args(&["--profiles-dir", "--object=r100-canary"])),
            EXIT_UNAVAILABLE
        );
    }

    #[test]
    fn exit_profiles_dir_valid_dir() {
        let code = run_doctor(&args(&["--profiles-dir", &fx("profiles-test")]));
        assert_ne!(code, 2);
    }

    #[test]
    fn resolve_shape() {
        // The test binary has no profiles beside it.
        let got = resolve_profiles_dir("doctor").expect("self exe resolves");
        assert_eq!(got, built_in_profiles::DIR);
    }

    #[test]
    fn profiles_dir_order() {
        let tmp = TestDir::create("memveil-prof-order").expect("mkdtemp");
        let root = tmp.as_str();
        write_manifest(tmp.path());
        for exe in ["bin/memveil", "co/target/release/memveil"] {
            let exe = tmp.path().join(exe);
            std::fs::create_dir_all(exe.parent().expect("dir")).expect("mkdir");
            std::fs::write(exe, "").expect("write exe");
        }
        // Packaged first; a lone file never looks above its directory.
        assert_eq!(
            profiles_dir_for(&format!("{root}/bin/memveil")).0,
            format!("{root}/bin/../profiles")
        );
        for lone in [
            "any/memveil",
            "memveil",
            "none/bin/memveil",
            "bin/x/memveil",
        ] {
            let got = profiles_dir_for(&format!("{root}/{lone}")).0;
            assert_eq!(got, built_in_profiles::DIR, "{lone}");
        }
        // Broken in its packaged place is chosen, and then refuses.
        std::fs::remove_file(tmp.path().join("profiles/manifest.txt")).expect("remove");
        assert_eq!(
            profiles_dir_for(&format!("{root}/bin/memveil")).0,
            format!("{root}/bin/../profiles")
        );
        // A checkout with a broken directory does not try the next place.
        std::fs::create_dir_all(tmp.path().join("co/profiles")).expect("mkdir");
        assert_eq!(
            profiles_dir_for(&format!("{root}/co/target/release/memveil")).0,
            format!("{root}/co/profiles")
        );
    }

    #[test]
    fn example_is_found_in_the_archive_and_in_a_package() {
        let tmp = TestDir::create("memveil-example").expect("mkdtemp");
        let root = std::fs::canonicalize(tmp.path()).expect("root");
        for tree in ["archive/examples", "usr/share/memveil/docs/examples"] {
            let example = root.join(tree).join("real-capture");
            std::fs::create_dir_all(&example).expect("mkdir");
            let base = root.join(tree.strip_suffix("examples").expect("tree"));
            let base = base.to_str().expect("utf-8").trim_end_matches("docs/");
            std::fs::create_dir_all(format!("{base}/profiles")).expect("mkdir");
            assert_eq!(
                super::find_example(&format!("{base}/profiles")),
                example.to_str().expect("utf-8")
            );
        }
        assert_eq!(super::find_example(built_in_profiles::DIR), "");
        assert_eq!(super::find_example(&format!("{}/none", tmp.as_str())), "");
    }

    #[test]
    fn packaged_profiles_come_from_the_same_hands() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = TestDir::create("memveil-hands").expect("mkdtemp");
        let exe = tmp.path().join("memveil");
        std::fs::write(&exe, "").expect("write");
        let dir = tmp.path().join("profiles");
        std::fs::create_dir(&dir).expect("mkdir");
        let text = |path: &std::path::Path| path.to_str().expect("utf-8").to_string();
        let others = Some("others can write to it");
        let another = Some("another user owns it");
        for (mode, want) in [
            (0o755, None),
            (0o775, None),
            (0o777, others),
            (0o1777, others),
        ] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(super::distrust(&text(&exe), &text(&dir)), want, "{mode:o}");
        }
        let link = tmp.path().join("link");
        symlink(&dir, &link).expect("link");
        assert_eq!(super::distrust(&text(&exe), &text(&link)), others);
        // Root may own it, another user may not.
        assert_eq!(super::distrust(&text(&exe), "/usr"), None);
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(super::distrust("/usr/bin/env", &text(tmp.path())), another);
        }
    }

    #[test]
    fn a_place_that_cannot_be_examined_is_chosen() {
        let tmp = TestDir::create("memveil-unexamined").expect("mkdtemp");
        let root = tmp.as_str();
        // The parent is a file, so looking inside fails, but not with "not found".
        std::fs::write(tmp.path().join("bin"), "").expect("write");
        assert_eq!(
            profiles_dir_for(&format!("{root}/bin/memveil")),
            (format!("{root}/bin/../profiles"), String::new())
        );
        assert!(
            crate::platform::profiles::load_profiles(&format!("{root}/bin/../profiles")).is_err()
        );
    }

    #[test]
    fn a_checkout_directory_others_can_write_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TestDir::create("memveil-checkout-note").expect("mkdtemp");
        write_manifest(tmp.path());
        let exe = tmp.path().join("target/release/memveil");
        std::fs::create_dir_all(exe.parent().expect("dir")).expect("mkdir");
        std::fs::write(&exe, "").expect("write exe");
        let dir = tmp.path().join("profiles");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert_eq!(
            profiles_dir_for(exe.to_str().expect("utf-8")),
            (
                built_in_profiles::DIR.to_string(),
                "packaged profiles directory not used: others can write to it".to_string()
            )
        );
    }

    #[test]
    fn next_line_names_the_example_only_where_it_exists() {
        let rep = DoctorReport2::default();
        let text = render_doctor_text2(&rep);
        assert!(
            text.ends_with(
                "next: memveil report DIR, with a capture from a system that can record\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn profiles_dir_vectors() {
        assert_eq!(default_profiles_dir("build/memveil"), "build/../profiles");
        assert_eq!(
            default_profiles_dir("/opt/mv/bin/memveil"),
            "/opt/mv/bin/../profiles"
        );
        assert_eq!(
            default_profiles_dir("/usr/bin/memveil"),
            "/usr/share/memveil/profiles"
        );
        assert_eq!(default_profiles_dir("memveil"), "profiles");
        assert_eq!(default_profiles_dir("/memveil"), "/../profiles");
    }

    /// The first checkout place where something is.
    fn cargo_checkout_profiles(exe: &str) -> Option<String> {
        let mut places = cargo_checkout_places(exe).into_iter();
        places.find(|dir| crate::platform::profiles::profiles_present(dir))
    }

    fn write_manifest(dir: &std::path::Path) {
        let profiles = dir.join("profiles");
        std::fs::create_dir_all(&profiles).expect("mkdir profiles");
        std::fs::write(profiles.join("manifest.txt"), "p.json\n").expect("write manifest");
    }

    #[test]
    fn cargo_checkout_finds_project_profiles() {
        let tmp = TestDir::create("memveil-cargo-prof").expect("mkdtemp");
        let project = tmp.path().join("proj");
        let exe = project.join("target/release/memveil");
        std::fs::create_dir_all(exe.parent().expect("exe dir")).expect("mkdir exe dir");
        std::fs::write(&exe, "").expect("write exe");
        write_manifest(&project);
        let got = cargo_checkout_profiles(exe.to_str().expect("utf-8")).expect("found");
        assert_eq!(got, format!("{}/proj/profiles", tmp.as_str()));
    }

    #[test]
    fn cargo_checkout_finds_parent_profiles() {
        let tmp = TestDir::create("memveil-cargo-prof").expect("mkdtemp");
        let project = tmp.path().join("root/nested");
        let exe = project.join("target/debug/memveil");
        std::fs::create_dir_all(exe.parent().expect("exe dir")).expect("mkdir exe dir");
        std::fs::write(&exe, "").expect("write exe");
        write_manifest(tmp.path().join("root").as_path());
        let got = cargo_checkout_profiles(exe.to_str().expect("utf-8")).expect("found");
        assert_eq!(got, format!("{}/root/nested/../profiles", tmp.as_str()));
    }

    #[test]
    fn cargo_checkout_prefers_project_over_parent() {
        let tmp = TestDir::create("memveil-cargo-prof").expect("mkdtemp");
        let project = tmp.path().join("root/nested");
        let exe = project.join("target/release/memveil");
        std::fs::create_dir_all(exe.parent().expect("exe dir")).expect("mkdir exe dir");
        std::fs::write(&exe, "").expect("write exe");
        write_manifest(&project);
        write_manifest(tmp.path().join("root").as_path());
        let got = cargo_checkout_profiles(exe.to_str().expect("utf-8")).expect("found");
        assert_eq!(got, format!("{}/root/nested/profiles", tmp.as_str()));
    }

    #[test]
    fn cargo_checkout_rejects_non_cargo_layouts() {
        assert_eq!(cargo_checkout_profiles("build/memveil"), None);
        assert_eq!(cargo_checkout_profiles("/opt/mv/bin/memveil"), None);
        assert_eq!(cargo_checkout_profiles("/usr/bin/memveil"), None);
        assert_eq!(cargo_checkout_profiles("memveil"), None);
        assert_eq!(
            cargo_checkout_profiles("/root/target/deps/memveil-abc123"),
            None
        );
    }

    #[test]
    fn cargo_checkout_rejects_empty_project() {
        // A cargo-shaped path with no project prefix (/target/...)
        // is not a checkout: refuse rather than probing /profiles.
        assert_eq!(cargo_checkout_profiles("/target/release/memveil"), None);
        assert_eq!(cargo_checkout_profiles("/target/debug/memveil"), None);
    }

    #[test]
    fn cargo_checkout_miss_without_manifest() {
        let tmp = TestDir::create("memveil-cargo-prof").expect("mkdtemp");
        let project = tmp.path().join("proj");
        let exe = project.join("target/release/memveil");
        std::fs::create_dir_all(exe.parent().expect("exe dir")).expect("mkdir exe dir");
        assert_eq!(cargo_checkout_profiles(exe.to_str().expect("utf-8")), None);
    }

    #[test]
    fn usage_shape() {
        assert!(doctor_usage().contains("doctor [--json]"));
        assert!(doctor_usage().contains("--load-check"));
    }

    #[test]
    fn doctor2_validated_attempt() {
        let opts = doctor2_opts(
            repo("tests/fixtures/scan/ok"),
            repo("tests/fixtures/scan/profiles"),
            "attempt-trace",
            &elf("ok.o"),
            "",
            "",
        );
        let drep = assess_doctor(&opts);
        assert_eq!(drep.verdict, "ready-load-unchecked");
        assert_eq!(drep.caps.len(), 1);
        assert_eq!(drep.caps[0].id, "attempt-trace");
        assert_eq!(drep.caps[0].status, "available-load-unchecked");
        assert_eq!(run_doctor_opts(&opts), 0);
    }

    #[test]
    fn doctor2_all_on_live38() {
        let opts = live38_opts();
        let drep = assess_doctor(&opts);
        assert_eq!(drep.caps.len(), 3);
        for cap in &drep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
        }
        assert_eq!(
            drep.requested,
            vec!["attempt-trace", "mapping-lifecycle", "copy-actual"]
        );
        assert!(drep.load.is_empty());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"mode\": \"passive\""));
        assert!(js.contains("\"lockdown\": {\"mode\": \"none\", \"src\": \"securityfs\"}"));
        assert!(js.contains(
            "\"btf\": {\"state\": \"present\", \"bytes\": \"1245\", \
             \"config_btf\": \"unknown\", \"config_src\": \"proc\"}"
        ));
    }

    #[test]
    fn doctor2_agrees_with_record() {
        let variants = [
            "base",
            "btf-absent-config",
            "btf-absent-unknown",
            "btf-denied",
            "btf-not-visible",
            "container-view",
            "denied-all",
            "events-denied",
            "hook-absent",
            "hook-clone",
            "hook-nokallsyms",
            "hook-not-in-btf",
            "lockdown-conf",
            "notracing-bpfevents",
            "notracing-config",
            "tracefs-gone",
            "tracefs-hidden",
            "tracefs-noevents",
            "tracefs-unmounted",
        ];
        let profiles_dir = repo("tests/fixtures/scan/profiles-live");
        let ok_o = elf("ok.o");
        let lc_o = elf("lc-ok.o");
        let cp_o = elf("cp-ok.o");
        for name in variants {
            let root = gate_fixture(name);
            let reader = open_evidence_reader(&root).expect("gate root opens");
            let env = detect_environment(&reader);
            let ps = load_profiles(&profiles_dir).expect("profiles load");
            let decision = decide_record(
                &root,
                &env.kernel,
                &ps,
                "",
                false,
                &ok_o,
                &lc_o,
                &cp_o,
                "all",
            );
            let opts = doctor2_opts(root, profiles_dir.clone(), "all", &ok_o, &lc_o, &cp_o);
            let drep = assess_doctor(&opts);
            assert_eq!(
                drep.verdict == "unavailable",
                !decision.ok,
                "variant {name}"
            );
            if !decision.ok {
                assert_eq!(
                    drep.summary,
                    format!("unavailable: {}", decision.refusal),
                    "variant {name}"
                );
            }
        }
    }

    fn live_cap(fxname: &str, cap_id: &str) -> super::DoctorCap {
        let opts = doctor2_opts(
            gate_fixture(fxname),
            repo("tests/fixtures/scan/profiles-live"),
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let drep = assess_doctor(&opts);
        drep.caps
            .into_iter()
            .find(|c| c.id == cap_id)
            .unwrap_or_default()
    }

    #[test]
    fn doctor2_live_btf_truncated_unknown() {
        let lc = live_cap("btf-truncated", "mapping-lifecycle");
        assert_eq!(lc.status, "unknown");
        assert_eq!(lc.reason_code, "btf-truncated");
        assert_eq!(lc.remedy, remedy_for("btf-truncated"));
        let at = live_cap("btf-truncated", "attempt-trace");
        assert_eq!(at.status, "available-load-unchecked");
    }

    #[test]
    fn doctor2_live_ftrace_disabled_fix() {
        let lc = live_cap("ftrace-off", "mapping-lifecycle");
        assert_eq!(lc.status, "unavailable");
        assert_eq!(lc.reason_code, "ftrace-disabled");
        assert_eq!(lc.remedy, remedy_for("ftrace-disabled"));
    }

    #[test]
    fn doctor2_live_hook_ambiguous_code() {
        let lc = live_cap("aff-dup", "mapping-lifecycle");
        assert_eq!(lc.status, "unavailable");
        assert_eq!(lc.reason_code, "hook-ambiguous");
        assert_eq!(lc.remedy, remedy_for("hook-ambiguous"));
    }

    #[test]
    fn doctor2_live_hook_absent_code() {
        let lc = live_cap("hook-absent", "mapping-lifecycle");
        assert_eq!(lc.status, "unavailable");
        assert_eq!(lc.reason_code, "btf-hook-absent");
        assert_eq!(lc.remedy, remedy_for("btf-hook-absent"));
    }

    fn write_tmp_bytes(path: &std::path::Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("tmp parent");
        }
        std::fs::write(path, data).expect("tmp write");
    }

    #[test]
    fn doctor2_two_profile_verdict() {
        let tmp = TestDir::create("memveil-doctor-c3").expect("scratch");
        let raw = std::fs::read(repo("tests/fixtures/scan/profiles-live/live-ref.json"))
            .expect("live ref");
        let text = String::from_utf8(raw).expect("utf-8");
        let base = text.replace(
            "\"profile_id\": \"scan-live-ref\"",
            "\"profile_id\": \"rv-a\"",
        );
        let rva = base.replace(
            "\"id\": \"copy-actual\",\n      \"status\": \"candidate\"",
            "\"id\": \"copy-actual\",\n      \"status\": \"unsupported\"",
        );
        let base_b = text.replace(
            "\"profile_id\": \"scan-live-ref\"",
            "\"profile_id\": \"rv-b\"",
        );
        let rvb = base_b.replace(
            "\"id\": \"mapping-lifecycle\",\n      \"status\": \"candidate\"",
            "\"id\": \"mapping-lifecycle\",\n      \"status\": \"unsupported\"",
        );
        assert!(rva.contains("\"status\": \"unsupported\""));
        assert!(rvb.contains("\"status\": \"unsupported\""));
        write_tmp_bytes(&tmp.path().join("rv-a.json"), rva.as_bytes());
        write_tmp_bytes(&tmp.path().join("rv-b.json"), rvb.as_bytes());
        write_tmp_bytes(&tmp.path().join("manifest.txt"), b"rv-a.json\nrv-b.json\n");
        let pdir = tmp.as_str().to_string();
        let root = gate_fixture("base");
        let opts = doctor2_opts(
            root.clone(),
            pdir.clone(),
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let drep = assess_doctor(&opts);
        assert_eq!(drep.verdict, "unavailable");
        assert_eq!(
            drep.summary,
            "unavailable: capability mapping-lifecycle unsupported by rv-b"
        );
        for cap in &drep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
        }
        let reader = open_evidence_reader(&root).expect("root opens");
        let env = detect_environment(&reader);
        let whole = decide_record(
            &root,
            &env.kernel,
            &load_profiles(&pdir).expect("tmp profiles"),
            "",
            false,
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
            "attempt-trace,mapping-lifecycle,copy-actual",
        );
        assert!(!whole.ok);
        assert_eq!(drep.summary, format!("unavailable: {}", whole.refusal));
    }

    #[test]
    fn doctor2_missing_objects_refuse() {
        // Explicit-but-absent objects refuse each row with the
        // object-missing code, like the Mojo undiscoverable case.
        let missing = repo("tests/fixtures/elf/no-such-object-xyz.o");
        let opts = doctor2_opts(
            gate_fixture("base"),
            repo("tests/fixtures/scan/profiles-live"),
            "all",
            &missing,
            &missing,
            &missing,
        );
        let drep = assess_doctor(&opts);
        assert_eq!(drep.caps.len(), 3);
        assert_eq!(drep.caps[0].id, "attempt-trace");
        assert_eq!(drep.caps[0].status, "unavailable");
        assert_eq!(drep.caps[0].reason_code, "object-missing");
        assert_eq!(
            drep.caps[0].remedy,
            "install the memveil BPF objects or pass --object, --lc-object, --cp-object"
        );
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
    }

    #[test]
    fn doctor2_rootless_file_readers_need_no_bpf_privilege() {
        let dir = TestDir::create("memveil-rootless").unwrap();
        let base = fx("ordinary-7.0-notracing");
        let root = dir.as_str();
        std::fs::create_dir_all(format!("{root}/proc/self")).unwrap();
        std::fs::create_dir_all(format!("{root}/etc")).unwrap();
        for path in ["meta.txt", "proc/cpuinfo", "etc/os-release"] {
            std::fs::copy(format!("{base}/{path}"), format!("{root}/{path}")).unwrap();
        }
        std::fs::write(
            format!("{root}/proc/self/status"),
            "CapEff: 0000000000000000\n",
        )
        .unwrap();
        let mut opts = doctor2_opts(
            root.to_string(),
            profiles_dir(),
            "census,mapping-inventory,exposure-context",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let report = assess_doctor(&opts);
        assert!(
            report
                .prechecks
                .iter()
                .any(|p| p.code == "no-bpf-privilege")
        );
        assert_eq!(report.caps.len(), 3);
        for cap in &report.caps {
            assert_eq!(cap.status, "available-load-unchecked", "{}", cap.reason);
        }
        // Record goes on without the page tables, so the report says that.
        let census = &report.caps[0].evidence;
        assert!(
            report
                .notes
                .iter()
                .any(|note| note == super::NO_PAGE_TABLES)
        );
        assert!(!census.iter().any(|line| line.starts_with("traversal ")));
        // A capability that loads BPF still needs the privilege.
        opts.capabilities = "census,attempt-trace".to_string();
        let report = assess_doctor(&opts);
        assert_eq!(report.verdict, "unavailable");
    }

    #[test]
    fn doctor2_precheck_fail() {
        let profiles_dir = repo("tests/fixtures/scan/profiles-live");
        let opts = doctor2_opts(
            gate_fixture("caps-none"),
            profiles_dir.clone(),
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let drep = assess_doctor(&opts);
        assert_eq!(drep.caps.len(), 3);
        for cap in &drep.caps {
            assert_eq!(cap.status, "unavailable");
            assert_eq!(cap.reason_code, "no-bpf-privilege");
        }
        let mopts = doctor2_opts(
            gate_fixture("memcg-v1"),
            profiles_dir.clone(),
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let mdrep = assess_doctor(&mopts);
        assert_eq!(mdrep.caps.len(), 3);
        for cap in &mdrep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
            assert!(cap.evidence.iter().any(|e| e.starts_with("memcg: unknown")));
        }
        let sopts = doctor2_opts(
            gate_fixture("memcg-small"),
            profiles_dir,
            "all",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let sdrep = assess_doctor(&sopts);
        assert_eq!(sdrep.caps.len(), 3);
        for cap in &sdrep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
            assert!(cap.evidence.iter().any(|e| e.starts_with("memcg: unknown")));
        }
    }

    #[test]
    fn precheck_demotes_passive_only() {
        assert!(precheck_demotes("no-bpf-privilege", false));
        assert!(!precheck_demotes("no-bpf-privilege", true));
        assert!(!precheck_demotes("", false));
        assert!(!precheck_demotes("", true));
    }

    #[test]
    fn doctor2_notes() {
        let profiles_dir = repo("tests/fixtures/scan/profiles-live");
        let want = "no swiotlb pool active: attempts will be 0";
        for name in ["swiotlb-noforce", "swiotlb-inactive", "swiotlb-noslabs"] {
            let opts = doctor2_opts(
                gate_fixture(name),
                profiles_dir.clone(),
                "all",
                &elf("ok.o"),
                &elf("lc-ok.o"),
                &elf("cp-ok.o"),
            );
            let drep = assess_doctor(&opts);
            assert!(drep.notes.iter().any(|n| n == want), "fixture {name}");
        }
        for name in ["base", "swiotlb-debugonly", "swiotlb-active"] {
            let opts = doctor2_opts(
                gate_fixture(name),
                profiles_dir.clone(),
                "all",
                &elf("ok.o"),
                &elf("lc-ok.o"),
                &elf("cp-ok.o"),
            );
            let drep = assess_doctor(&opts);
            assert!(!drep.notes.iter().any(|n| n == want), "fixture {name}");
        }
    }

    #[test]
    fn doctor2_census_cell_rows() {
        // A contradicted guest verdict refuses the census
        // row with the cell gap instead of claiming a cell.
        let conflicted = doctor2_opts(
            fx("conflicting-evidence"),
            profiles_dir(),
            "census",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&conflicted);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "census");
        assert_eq!(rep.caps[0].status, "unavailable");
        assert!(
            rep.caps[0]
                .reason
                .contains("platform cell unknown for census"),
            "{}",
            rep.caps[0].reason
        );
        assert_eq!(rep.caps[0].reason_code, "profile");
        assert_eq!(rep.verdict, "unavailable");
        // An ordinary verdict lets census reach admission.
        let ordinary = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "census",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&ordinary);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "census");
        assert_ne!(rep.caps[0].status, "unsupported");
        assert_ne!(rep.caps[0].reason_code, "unsupported");
    }

    #[test]
    fn doctor2_census_skips_tracing_check() {
        // The census row checks census alone: on a host
        // with no tracefs and no BTF the row stays
        // usable instead of inheriting the attempt
        // channel's interfaces.
        let bare = doctor2_opts(
            fx("ordinary-7.0-notracing"),
            profiles_dir(),
            "census",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&bare);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "census");
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
    }

    #[test]
    fn doctor2_census_row_attributes_profile_and_traversal() {
        // Per-row attribution: the census row names the
        // profile that admitted it plus the traversal
        // readiness. The fixture lacks traversal inputs, so
        // readiness degrades honestly while the row stays
        // usable (per-source degradation is display-only).
        let ordinary = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "census",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&ordinary);
        assert_eq!(rep.caps.len(), 1);
        let row = &rep.caps[0];
        assert_ne!(row.status, "unsupported");
        assert!(
            row.evidence
                .iter()
                .any(|line| line.starts_with("admitted under profile ")
                    && line.contains("linux-x86_64-7.0-reference")),
            "profile attribution missing: {row:?}"
        );
        assert!(
            row.evidence
                .iter()
                .any(|line| line.starts_with("traversal ")),
            "traversal readiness missing: {row:?}"
        );
        assert!(
            row.evidence
                .iter()
                .any(|line| line.contains("iomem absent")),
            "absent iomem must read absent, never denied: {row:?}"
        );
    }

    #[test]
    fn doctor2_census_traversal_ready_on_full_inputs() {
        // With iomem, 4-level paging, and resolvable symbols
        // the census row reports traversal readiness.
        use crate::platform::test_support::TestDir;
        let tmp = TestDir::create("memveil-doctor-traversal").expect("scratch");
        let root = tmp.as_str();
        std::fs::create_dir_all(format!("{root}/proc")).expect("proc dir");
        std::fs::write(
            format!("{root}/meta.txt"),
            "arch=x86_64\nrelease=7.2.13\neuid=0\n",
        )
        .expect("meta");
        std::fs::write(
            format!("{root}/proc/iomem"),
            "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n",
        )
        .expect("iomem");
        std::fs::write(
            format!("{root}/proc/cpuinfo"),
            "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
        )
        .expect("cpuinfo");
        std::fs::write(
            format!("{root}/proc/kallsyms"),
            "ffffffff9a01b000 t init_top_pgt\n\
            ffffffff9c234000 d page_offset_base\n\
            ffffffff9d345000 d sme_me_mask\n",
        )
        .expect("kallsyms");
        let full = doctor2_opts(
            root.to_string(),
            profiles_dir(),
            "census",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&full);
        assert_eq!(rep.caps.len(), 1);
        assert!(
            rep.caps[0]
                .evidence
                .iter()
                .any(|line| line == "traversal ready: iomem span, 4-level paging, and page-table symbols resolvable"),
            "ready line missing: {:?}",
            rep.caps[0]
        );
    }

    #[test]
    fn doctor_record_clock_preflight_matches_record_without_changing_capability_evidence() {
        use crate::platform::clock::TimensOut;
        let opts = doctor2_opts(
            fx("ordinary-7.0-notracing"),
            profiles_dir(),
            "mapping-inventory",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let mut ready = assess_doctor(&opts);
        assert_eq!(ready.verdict, "ready-load-unchecked");
        ready.origin = "live".to_string();
        let clean = TimensOut {
            ok: true,
            offset: false,
            message: String::new(),
        };
        let absent = TimensOut {
            ok: false,
            offset: false,
            message: "not available".to_string(),
        };
        let offset = TimensOut {
            ok: true,
            offset: true,
            message: String::new(),
        };
        let mut result = ready.clone();
        super::apply_record_clock_preflight(&mut result, &clean);
        assert_eq!(result, ready);
        for (clock, reason) in [
            (
                &absent,
                "time namespace unverifiable: not available; run memveil where all of \
                 /proc/self can be read",
            ),
            (
                &offset,
                "time namespace offset present: event times would be wrong; run memveil \
                 outside the time namespace",
            ),
        ] {
            let mut result = ready.clone();
            super::apply_record_clock_preflight(&mut result, clock);
            assert_eq!(result.verdict, "unavailable");
            assert_eq!(result.summary, format!("unavailable: {reason}"));
            assert_eq!(result.caps, ready.caps);
            assert!(render_doctor_json2(&result).contains(reason));
            let text = render_doctor_text2(&result);
            assert!(text.contains(reason));
            // The suggested command would refuse for the same clock.
            assert!(!text.contains("next: "), "{text}");
        }
        let mut fixture = ready.clone();
        fixture.origin = "fixture".to_string();
        let before = fixture.clone();
        super::apply_record_clock_preflight(&mut fixture, &absent);
        assert_eq!(fixture, before);
        let mut refused = ready;
        refused.verdict = "unavailable".to_string();
        refused.summary = "unavailable: unrelated refusal".to_string();
        let before = refused.clone();
        super::apply_record_clock_preflight(&mut refused, &absent);
        assert_eq!(refused, before);
    }

    #[test]
    fn doctor2_mapping_cell_rows() {
        // A contradicted guest verdict refuses the
        // mapping row with the cell gap instead of
        // claiming a cell.
        let conflicted = doctor2_opts(
            fx("conflicting-evidence"),
            profiles_dir(),
            "mapping-inventory",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&conflicted);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "mapping-inventory");
        assert_eq!(rep.caps[0].status, "unavailable");
        assert!(
            rep.caps[0]
                .reason
                .contains("platform cell unknown for mapping-inventory"),
            "{}",
            rep.caps[0].reason
        );
        assert_eq!(rep.caps[0].reason_code, "profile");
        assert_eq!(rep.verdict, "unavailable");
        // An ordinary verdict lets mapping reach admission.
        let ordinary = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "mapping-inventory",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&ordinary);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "mapping-inventory");
        assert_ne!(rep.caps[0].status, "unsupported");
        assert_ne!(rep.caps[0].reason_code, "unsupported");
    }

    #[test]
    fn doctor2_conflict_rows_match_record() {
        for root in ["snp-device-no-node", "snp-device-vmpl-no-node"] {
            for cap in [
                "census",
                "mapping-inventory",
                "exposure-context",
                "dma-paths",
                "shared-buffers",
            ] {
                let rep = assess_doctor(&doctor2_opts(
                    fx(root),
                    profiles_dir(),
                    cap,
                    &elf("ok.o"),
                    &elf("lc-ok.o"),
                    &elf("cp-ok.o"),
                ));
                assert_eq!(rep.caps.len(), 1, "{root}/{cap}");
                assert_eq!(rep.caps[0].status, "unavailable", "{root}/{cap}");
                assert!(
                    rep.caps[0].reason.contains("load the sev-guest module"),
                    "{root}/{cap}: {}",
                    rep.caps[0].reason
                );
            }
        }
    }

    #[test]
    fn doctor2_sev_flag_rows_match_record() {
        let judged = |cap| {
            let mut rep = assess_doctor(&doctor2_opts(
                gate_fixture("cc-sev-nonode"),
                profiles_dir(),
                cap,
                &elf("ok.o"),
                &elf("lc-ok.o"),
                &elf("cp-ok.o"),
            ));
            assert_eq!((&*rep.guest.tech, &*rep.guest.conflict), ("unknown", ""));
            rep.caps.swap_remove(0)
        };
        for cap in ["mapping-inventory", "exposure-context"] {
            let row = judged(cap);
            assert_eq!(row.status, "available-load-unchecked", "{}", row.reason);
            let said = "guest type unverified; usable without it".to_string();
            assert!(row.evidence.contains(&said), "{:?}", row.evidence);
        }
        assert!(!judged("census").reason.contains("platform cell"));
        assert!(judged("dma-paths").reason.contains("platform cell unknown"));
    }

    #[test]
    fn doctor2_denied_node_rows_match_record() {
        // Hookless rows stay usable without the guest type and
        // say so; a source that needs it names the remedy.
        for cap in ["mapping-inventory", "exposure-context"] {
            let rep = assess_doctor(&doctor2_opts(
                fx("denied-guest-node"),
                profiles_dir(),
                cap,
                &elf("ok.o"),
                &elf("lc-ok.o"),
                &elf("cp-ok.o"),
            ));
            assert_eq!(rep.guest.tech, "unknown");
            assert_eq!(rep.caps.len(), 1);
            assert_eq!(
                rep.caps[0].status, "available-load-unchecked",
                "{cap}: {}",
                rep.caps[0].reason
            );
            assert!(
                rep.caps[0]
                    .evidence
                    .iter()
                    .any(|line| line.contains("guest type unverified") && line.contains("sudo")),
                "{cap}: {:?}",
                rep.caps[0].evidence
            );
        }
        let rep = assess_doctor(&doctor2_opts(
            fx("denied-guest-node"),
            profiles_dir(),
            "census",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        ));
        assert_eq!(rep.caps[0].status, "unavailable");
        assert!(
            rep.caps[0].remedy.contains("sudo"),
            "{}",
            rep.caps[0].remedy
        );
    }

    #[test]
    fn doctor2_mapping_skips_tracing_check() {
        // The mapping row checks mapping alone: on a
        // host with no tracefs and no BTF the row stays
        // usable instead of inheriting the attempt
        // channel's interfaces.
        let bare = doctor2_opts(
            fx("ordinary-7.0-notracing"),
            profiles_dir(),
            "mapping-inventory",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&bare);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "mapping-inventory");
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
    }

    #[test]
    fn doctor2_context_cell_rows() {
        // A contradicted guest verdict refuses the
        // context row with the cell gap instead of
        // claiming a cell.
        let conflicted = doctor2_opts(
            fx("conflicting-evidence"),
            profiles_dir(),
            "exposure-context",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&conflicted);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "exposure-context");
        assert_eq!(rep.caps[0].status, "unavailable");
        assert!(
            rep.caps[0]
                .reason
                .contains("platform cell unknown for exposure-context"),
            "{}",
            rep.caps[0].reason
        );
        assert_eq!(rep.caps[0].reason_code, "profile");
        assert_eq!(rep.verdict, "unavailable");
        // An ordinary verdict lets context reach admission.
        let ordinary = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "exposure-context",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&ordinary);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "exposure-context");
        assert_ne!(rep.caps[0].status, "unsupported");
        assert_ne!(rep.caps[0].reason_code, "unsupported");
    }

    #[test]
    fn doctor2_context_skips_tracing_check() {
        // The context row checks context alone: on a
        // host with no tracefs and no BTF the row stays
        // usable instead of inheriting the attempt
        // channel's interfaces.
        let bare = doctor2_opts(
            fx("ordinary-7.0-notracing"),
            profiles_dir(),
            "exposure-context",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        let rep = assess_doctor(&bare);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "exposure-context");
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
    }

    #[test]
    fn doctor2_flags() {
        assert_eq!(
            run_doctor(&args(&["--capability", "attempt-trace,nope"])),
            2
        );
        assert_eq!(run_doctor(&args(&["--capability"])), 2);
        // A repeated flag refuses instead of silently
        // keeping the last list.
        assert_eq!(
            run_doctor(&args(&[
                "--capability",
                "census",
                "--capability",
                "attempt-trace"
            ])),
            2
        );
        let pdir = profiles_dir();
        let live = run_doctor(&[
            "--load-check".to_string(),
            "--profiles-dir".to_string(),
            pdir,
        ]);
        assert_ne!(live, 2);
    }

    #[test]
    fn load_check_hookless_rows_satisfy_verdict_live() {
        // Hookless rows have nothing to load: under
        // --load-check on the live host they satisfy
        // the verdict at load-unchecked instead of
        // failing it. Unprivileged is fine (no tracefs,
        // no BPF); needs an ordinary host whose guest
        // verdict maps to a cell.
        let mut opts = doctor2_opts(
            String::new(),
            profiles_dir(),
            "census,mapping-inventory",
            "",
            "",
            "",
        );
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        for id in ["census", "mapping-inventory"] {
            let cap = rep.caps.iter().find(|c| c.id == id).expect("row");
            if cap.status != "available-load-unchecked" {
                eprintln!(
                    "SKIP load_check_hookless_rows_satisfy_verdict_live: {id} not admitted here ({})",
                    cap.reason
                );
                return;
            }
        }
        assert!(
            rep.load.is_empty(),
            "hookless loads nothing: {:?}",
            rep.load.iter().map(|l| &l.object).collect::<Vec<_>>()
        );
        assert_eq!(rep.verdict, "ready", "{}", rep.summary);
    }

    #[test]
    fn doctor_load_check_needs_live() {
        let opts = DoctorOptions {
            root: gate_fixture("base"),
            profiles_dir: repo("tests/fixtures/scan/profiles-live"),
            load_check: true,
            ..DoctorOptions::default()
        };
        assert_eq!(run_doctor_opts(&opts), 2);
    }

    #[test]
    fn load_check_falls_back_to_embedded() {
        // Zero-config load-check on the live host judges the
        // embedded bytes like admission instead of synthesizing
        // "object unreadable at load". Needs root: unprivileged
        // the tracefs gate refuses before the load phase runs.
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP load_check_falls_back_to_embedded: requires root");
            return;
        }
        let mut opts = doctor2_opts(String::new(), profiles_dir(), "attempt-trace", "", "", "");
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        let entry = rep
            .load
            .iter()
            .find(|l| l.object == "attempt")
            .expect("attempt load entry");
        if entry.detail == "passive checks did not pass" {
            eprintln!("SKIP load_check_falls_back_to_embedded: attempt-trace not admitted here");
            return;
        }
        assert_ne!(
            entry.detail, "object unreadable at load",
            "load-check must resolve the embedded object"
        );
    }

    #[test]
    fn lifecycle_dma_verify_demotes_loaded_row() {
        use crate::bpf::SessionError;
        use crate::capture::loadcheck::LoadResult;
        let loaded = || LoadResult {
            object: "lifecycle".to_string(),
            state: "loaded".to_string(),
            ..LoadResult::default()
        };
        let drift = Err(SessionError::Offsets(
            "BTF refused: dma_data_direction drift (DMA_TO_DEVICE is 2, want 1)".to_string(),
        ));
        // A verify failure rewrites the loaded lifecycle row into
        // a no-errno failure carrying the refusal text.
        let demoted = apply_lifecycle_dma_verify("mapping-lifecycle", loaded(), &drift);
        assert_eq!(demoted.state, "failed");
        assert!(demoted.errno.is_empty());
        assert!(
            demoted.detail.contains("dma_data_direction drift"),
            "{}",
            demoted.detail
        );
        // A passing verify keeps the loaded row.
        let kept = apply_lifecycle_dma_verify("mapping-lifecycle", loaded(), &Ok(()));
        assert_eq!(kept.state, "loaded");
        // Other capabilities and non-loaded rows pass through even
        // when the verify fails.
        let attempt = LoadResult {
            object: "attempt".to_string(),
            state: "loaded".to_string(),
            ..LoadResult::default()
        };
        let untouched = apply_lifecycle_dma_verify("attempt-trace", attempt, &drift);
        assert_eq!(untouched.state, "loaded");
        let failed = LoadResult {
            object: "lifecycle".to_string(),
            state: "failed".to_string(),
            detail: "load failed".to_string(),
            ..LoadResult::default()
        };
        let kept_fail = apply_lifecycle_dma_verify("mapping-lifecycle", failed, &drift);
        assert_eq!(kept_fail.state, "failed");
        assert_eq!(kept_fail.detail, "load failed");
    }

    #[test]
    fn copy_preflight_demotes_loaded_row() {
        use crate::bpf::SessionError;
        use crate::capture::loadcheck::LoadResult;
        let loaded = || LoadResult {
            object: "copy".to_string(),
            state: "loaded".to_string(),
            ..LoadResult::default()
        };
        // The resolver's real pointee-mismatch shape (see the
        // offsets fixture test): doctor withholds available with it.
        let mismatch = Err(SessionError::Offsets(
            "BTF refused: io_tlb_pool.slots points at wrong_slot, want io_tlb_slot".to_string(),
        ));
        // A preflight failure rewrites the loaded copy row into a
        // no-errno failure carrying the refusal text.
        let demoted = apply_copy_preflight("copy-actual", loaded(), &mismatch);
        assert_eq!(demoted.state, "failed");
        assert!(demoted.errno.is_empty());
        assert!(
            demoted.detail.contains("io_tlb_pool.slots points at"),
            "{}",
            demoted.detail
        );
        // A passing preflight keeps the loaded row.
        let kept = apply_copy_preflight("copy-actual", loaded(), &Ok(()));
        assert_eq!(kept.state, "loaded");
        // Other capabilities and non-loaded rows pass through even
        // when the preflight fails.
        let attempt = LoadResult {
            object: "attempt".to_string(),
            state: "loaded".to_string(),
            ..LoadResult::default()
        };
        let untouched = apply_copy_preflight("attempt-trace", attempt, &mismatch);
        assert_eq!(untouched.state, "loaded");
        let failed = LoadResult {
            object: "copy".to_string(),
            state: "failed".to_string(),
            detail: "load failed".to_string(),
            ..LoadResult::default()
        };
        let kept_fail = apply_copy_preflight("copy-actual", failed, &mismatch);
        assert_eq!(kept_fail.state, "failed");
        assert_eq!(kept_fail.detail, "load failed");
    }

    #[test]
    fn copy_preflight_skips_table_less_targets() {
        use crate::capture::loadcheck::LoadTarget;
        // A C-family copy target (offsets via CO-RE, no table map)
        // passes without touching live BTF: record skips the
        // install for it too.
        let elf =
            std::fs::read(repo_root().join("tests/fixtures/elf/cp-ok.o")).expect("read cp-ok.o");
        let targets = vec![LoadTarget {
            kind: "copy".to_string(),
            elf,
            programs: Vec::new(),
        }];
        assert!(copy_preflight_for(0, &targets).is_ok());
        assert!(copy_preflight_for(-1, &targets).is_ok());
    }

    #[test]
    fn copy_preflight_agrees_with_record_resolver() {
        use crate::bpf::resolve_copy_offsets;
        use crate::capture::loadcheck::LoadTarget;
        // The embedded Aya copy object carries the table map, so the
        // doctor verdict is record's resolver itself: both read the
        // same live BTF and must agree on every kernel.
        let elf = std::fs::read(env!("DEP_MEMVEIL_EBPF_COPY_PATH")).expect("read copy ELF");
        let targets = vec![LoadTarget {
            kind: "copy".to_string(),
            elf,
            programs: Vec::new(),
        }];
        let doctor = copy_preflight_for(0, &targets);
        let record = resolve_copy_offsets(true).map(|_| ());
        assert_eq!(doctor, record, "doctor and record must agree on live BTF");
    }

    #[test]
    fn load_check_lifecycle_dma_verify_passes_live() {
        // End to end through assess_doctor: on a kernel carrying the
        // frozen 0/1/2 encodings the threaded verify passes and a
        // loaded lifecycle row reads available. Needs root: only
        // privilege reaches the load phase.
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP load_check_lifecycle_dma_verify_passes_live: requires root");
            return;
        }
        let mut opts = doctor2_opts(
            String::new(),
            profiles_dir(),
            "attempt-trace,mapping-lifecycle",
            "",
            "",
            "",
        );
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        let entry = rep
            .load
            .iter()
            .find(|l| l.object == "lifecycle")
            .expect("lifecycle load entry");
        if entry.state != "loaded" {
            eprintln!(
                "SKIP load_check_lifecycle_dma_verify_passes_live: lifecycle not loaded here ({})",
                entry.detail
            );
            return;
        }
        let cap = rep
            .caps
            .iter()
            .find(|c| c.id == "mapping-lifecycle")
            .expect("lifecycle cap row");
        assert_eq!(cap.status, "available");
    }

    #[test]
    fn load_check_copy_preflight_passes_live() {
        // End to end through assess_doctor: on a kernel whose BTF
        // resolves the copy table the threaded preflight passes and
        // a loaded copy row reads available — the same verdict
        // record's install reaches. Needs root: only privilege
        // reaches the load phase.
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SKIP load_check_copy_preflight_passes_live: requires root");
            return;
        }
        let mut opts = doctor2_opts(
            String::new(),
            profiles_dir(),
            "attempt-trace,copy-actual",
            "",
            "",
            "",
        );
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        let entry = rep
            .load
            .iter()
            .find(|l| l.object == "copy")
            .expect("copy load entry");
        if entry.state != "loaded" {
            eprintln!(
                "SKIP load_check_copy_preflight_passes_live: copy not loaded here ({})",
                entry.detail
            );
            return;
        }
        let cap = rep
            .caps
            .iter()
            .find(|c| c.id == "copy-actual")
            .expect("copy cap row");
        assert_eq!(cap.status, "available");
    }

    #[test]
    fn doctor2_json_schema_marker() {
        let drep = assess_doctor(&live38_opts());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"schema_version\": \"0.1.1\""));
    }

    fn os(words: &[&[u8]]) -> Vec<std::ffi::OsString> {
        use std::os::unix::ffi::OsStringExt;
        words
            .iter()
            .map(|w| std::ffi::OsString::from_vec(w.to_vec()))
            .collect()
    }

    #[test]
    fn doctor_os_flag_eq_forms() {
        // Inline values match the spaced spelling, including the
        // non-UTF-8 routing: paths route as the stand-in and
        // capabilities validate before the profiles location
        // resolves, so a malformed raw list refuses with the
        // ID-list diagnostic even when no profiles dir is given.
        let opts = super::parse_doctor_args_os(&os(&[
            b"--profiles-dir=qd".as_slice(),
            b"--capability=attempt-trace".as_slice(),
            b"--object=o.o".as_slice(),
            b"--lc-object=lc.o".as_slice(),
            b"--cp-object=cp.o".as_slice(),
            b"--bridge=br.so".as_slice(),
        ]))
        .expect("eq forms parse");
        assert_eq!(opts.profiles_dir, "qd");
        assert_eq!(opts.capabilities, "attempt-trace");
        assert_eq!(opts.object, "o.o");
        assert_eq!(opts.lc_object, "lc.o");
        assert_eq!(opts.cp_object, "cp.o");
        assert_eq!(opts.bridge, "br.so");
        assert!(opts.has_bridge);
        let opts = super::parse_doctor_args_os(&os(&[
            b"--capability=conversion-journal".as_slice(),
            b"--profile=PROF".as_slice(),
            b"--journal-object=j.o".as_slice(),
            b"--journal-callers".as_slice(),
        ]))
        .expect("journal eq forms parse");
        assert_eq!(opts.profile, "PROF");
        assert!(opts.has_profile);
        assert_eq!(opts.journal_object, "j.o");
        assert!(opts.journal_callers);
        let opts = super::parse_doctor_args_os(&os(&[b"--object=\xff".as_slice()]))
            .expect("raw path parses");
        assert_eq!(opts.object, super::UNREADABLE_PATH);
        for raw in [
            b"--capability=\xff".as_slice(),
            b"--capability=bogus".as_slice(),
        ] {
            match super::parse_doctor_args_os(&os(&[raw])) {
                Err(super::OsDoctorFail::Message(detail)) => {
                    assert!(
                        detail.contains("valid capabilities:"),
                        "raw list must refuse with IDs, got {detail:?}"
                    );
                }
                other => panic!("raw list must refuse loudly, got {other:?}"),
            }
        }
        match super::parse_doctor_args_os(&os(&[b"--json=x".as_slice()])) {
            Err(super::OsDoctorFail::Message(detail)) => {
                assert_eq!(detail, "unknown option: --json=x");
            }
            other => panic!("bool eq must fail loudly, got {other:?}"),
        }
    }

    #[test]
    fn doctor_flag_eq_and_capability_list() {
        // The text path accepts --flag=value and validates the
        // capability list at parse (exit 2), before probing profiles.
        let code = run_doctor(&args(&[
            &format!("--profiles-dir={}", fx("profiles-test")),
            "--capability=attempt-trace",
        ]));
        assert_ne!(code, 2);
        let code = run_doctor(&args(&["--capability=bogus"]));
        assert_eq!(code, 2);
        // Argv validates before the world: a bad list wins over a
        // missing profiles tree.
        let code = run_doctor(&args(&[
            "--profiles-dir=no-such-profiles",
            "--capability=bogus",
        ]));
        assert_eq!(code, 2);
    }

    #[test]
    fn doctor_opts_capability_first() {
        // The library entry validates argv before the world too: a
        // bad list wins over a missing profiles tree and a bad
        // root (exit 2, never the exit-3 manifest shape).
        let bad = doctor2_opts(
            "no-such-root".to_string(),
            "no-such-profiles".to_string(),
            "bogus",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        assert_eq!(run_doctor_opts(&bad), 2);
    }

    #[test]
    fn doctor_os_bad_list_wins_over_missing_profiles() {
        // The raw entry routes a non-UTF-8 list to the
        // empty-segment refusal, which precedes the profiles gate.
        let code = super::run_doctor_os(&os(&[
            b"--profiles-dir".as_slice(),
            b"r100-no-such-profiles".as_slice(),
            b"--capability=\xff".as_slice(),
        ]));
        assert_eq!(code, 2);
    }

    #[test]
    fn doctor_os_unknown_option_silences_non_utf8() {
        // Mojo raises echoing the token and exits 1 with no output;
        // the ASCII twin keeps its exact message.
        assert!(matches!(
            super::parse_doctor_args_os(&os(&[b"\xff".as_slice()])),
            Err(super::OsDoctorFail::Silent)
        ));
        assert!(matches!(
            super::parse_doctor_args_os(&os(&[b"--\xff".as_slice()])),
            Err(super::OsDoctorFail::Silent)
        ));
        match super::parse_doctor_args_os(&os(&[b"--bogus".as_slice()])) {
            Err(super::OsDoctorFail::Message(detail)) => {
                assert_eq!(detail, "unknown option: --bogus");
            }
            other => panic!("--bogus must fail loudly, got {other:?}"),
        }
        match super::parse_doctor_args_os(&os(&[
            b"--capability".as_slice(),
            b"census".as_slice(),
            b"--capability".as_slice(),
            b"attempt-trace".as_slice(),
        ])) {
            Err(super::OsDoctorFail::Message(detail)) => {
                assert_eq!(detail, "duplicate --capability flag");
            }
            other => panic!("repeated flag must fail loudly, got {other:?}"),
        }
    }

    #[test]
    fn doctor_os_routes_non_utf8_values() {
        // Paths route as the never-openable stand-in; a non-UTF-8
        // capability value refuses with the ID-list diagnostic
        // before the profiles location resolves. UTF-8 values
        // pass verbatim.
        let opts = super::parse_doctor_args_os(&os(&[
            b"--object".as_slice(),
            b"\xff".as_slice(),
            b"--profiles-dir".as_slice(),
            profiles_dir().as_bytes(),
        ]))
        .expect("object routes");
        assert_eq!(opts.object, "\0");
        let opts = super::parse_doctor_args_os(&os(&[
            b"--lc-object".as_slice(),
            b"a\xffb".as_slice(),
            b"--profiles-dir".as_slice(),
            profiles_dir().as_bytes(),
        ]))
        .expect("lc routes");
        assert_eq!(opts.lc_object, "\0");
        let opts = super::parse_doctor_args_os(&os(&[
            b"--cp-object".as_slice(),
            b"\xff".as_slice(),
            b"--profiles-dir".as_slice(),
            profiles_dir().as_bytes(),
        ]))
        .expect("cp routes");
        assert_eq!(opts.cp_object, "\0");
        let opts = super::parse_doctor_args_os(&os(&[
            b"--bridge".as_slice(),
            b"\xff".as_slice(),
            b"--profiles-dir".as_slice(),
            profiles_dir().as_bytes(),
        ]))
        .expect("bridge routes");
        assert_eq!(opts.bridge, "\0");
        assert!(opts.has_bridge);
        let opts =
            super::parse_doctor_args_os(&os(&[b"--profiles-dir".as_slice(), b"\xff".as_slice()]))
                .expect("profiles dir routes");
        assert_eq!(opts.profiles_dir, "\0");
        match super::parse_doctor_args_os(&os(&[
            b"--capability".as_slice(),
            b"\xff".as_slice(),
            b"--profiles-dir".as_slice(),
            profiles_dir().as_bytes(),
        ])) {
            Err(super::OsDoctorFail::Message(detail)) => {
                assert!(
                    detail.contains("valid capabilities:"),
                    "raw capability must refuse with IDs, got {detail:?}"
                );
            }
            other => panic!("raw capability must refuse loudly, got {other:?}"),
        }
        let opts = super::parse_doctor_args_os(&os(&[
            b"--capability".as_slice(),
            b"attempt-trace".as_slice(),
            b"--object".as_slice(),
            b"obj.o".as_slice(),
            b"--profiles-dir".as_slice(),
            profiles_dir().as_bytes(),
        ]))
        .expect("utf-8 values pass");
        assert_eq!(opts.capabilities, "attempt-trace");
        assert_eq!(opts.object, "obj.o");
        // Needs-a-value rules are unchanged.
        for flag in [b"--object".as_slice(), b"--capability".as_slice()] {
            let flag_text = String::from_utf8_lossy(flag).into_owned();
            match super::parse_doctor_args_os(&os(&[flag])) {
                Err(super::OsDoctorFail::Message(detail)) => {
                    assert_eq!(detail, format!("{flag_text} needs a value"));
                }
                other => panic!("{flag_text} must need a value, got {other:?}"),
            }
        }
    }

    #[test]
    fn doctor_os_unreadable_routing_matches_missing() {
        // The stand-ins render exactly like a missing path: the
        // routing leaks no NUL or comma into any diagnostic.
        let missing = "/nonexistent-memveil-doctor-os-xyz";
        let oto = |object: &str| {
            doctor2_opts(
                fx("ordinary-7.0"),
                profiles_dir(),
                "attempt-trace",
                object,
                "",
                "",
            )
        };
        let routed = assess_doctor(&oto("\0"));
        let absent = assess_doctor(&oto(missing));
        assert_eq!(routed, absent);
        assert!(
            routed.summary.contains("unreadable"),
            "object flow must be reached, got: {}",
            routed.summary
        );
        // Profiles and capability stand-ins refuse identically.
        let a = load_profiles("\0").expect_err("nul profiles must refuse");
        let b = load_profiles(missing).expect_err("missing profiles must refuse");
        assert_eq!(a.to_string(), b.to_string());
        let caps = crate::capture::run::parse_requested_caps(",");
        assert!(!caps.ok);
        assert_eq!(caps.err, "bad capability list");
    }

    #[test]
    fn doctor2_preflight_swap_none() {
        let drep = drep2_for("preflight-swap-none", &profiles_dir());
        assert_eq!(drep.preflight.swap.swap_presence, "none");
        assert_eq!(drep.preflight.swap.backing_protection, "");
        assert_eq!(drep.preflight.swap.backing_reason, "not_applicable");
        assert!(drep.preflight.swap.branches.is_empty());
    }

    /// Preflight notes of one report, in order.
    fn preflight_notes_of(drep: &super::DoctorReport2) -> Vec<String> {
        drep.notes
            .iter()
            .filter(|n| n.starts_with("preflight"))
            .cloned()
            .collect()
    }

    #[test]
    fn doctor2_preflight_absent_renders_legacy() {
        let drep = drep2_for("preflight-absent", &profiles_dir());
        assert!(drep.preflight.is_empty());
        assert!(preflight_notes_of(&drep).is_empty());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"schema_version\": \"0.1.1\""));
        assert!(!js.contains("preflight"));
        let text = render_doctor_text2(&drep);
        assert!(!text.contains("preflight"));
    }

    #[test]
    fn doctor2_preflight_existing_fixtures_stay_empty() {
        for fxname in [
            "ordinary-7.0",
            "snp-7.0",
            "user-asserted-snp",
            "kernel-6.0",
            "kernel-6.11",
            "kernel-6.8",
            "kernel-7.3",
            "ready-validated",
            "denied-tracepoint",
            "denied-guest-node",
            "conflicting-evidence",
            "meta-release-hostile",
        ] {
            let drep = drep2_for(fxname, &profiles_dir());
            assert!(drep.preflight.is_empty(), "{fxname}");
        }
        // The SNP classifier verdicts are untouched by the wiring.
        let snp = drep2_for("snp-7.0", &profiles_dir());
        assert_eq!(snp.guest.tech, "snp");
        let asserted = drep2_for("user-asserted-snp", &profiles_dir());
        assert_eq!(asserted.guest.tech, "snp");
        assert!(asserted.guest.asserted);
    }

    #[test]
    fn doctor2_preflight_lockdown_modes() {
        let none = drep2_for("preflight-lockdown-none", &profiles_dir());
        assert_eq!(none.preflight.lockdown.mode, "none");
        assert_eq!(none.preflight.lockdown.src, "securityfs");
        let integrity = drep2_for("preflight-lockdown-integrity", &profiles_dir());
        assert_eq!(integrity.preflight.lockdown.mode, "integrity");
        assert_eq!(integrity.preflight.lockdown.src, "securityfs");
        let cmdline = drep2_for("preflight-lockdown-cmdline", &profiles_dir());
        assert_eq!(cmdline.preflight.lockdown.mode, "integrity");
        assert_eq!(cmdline.preflight.lockdown.src, "cmdline");
        // Confidentiality is a typed inability, never a bypass:
        // the mode surfaces while allowlisted reads still serve.
        let conf = drep2_for("preflight-lockdown-confidentiality", &profiles_dir());
        assert_eq!(conf.preflight.lockdown.mode, "confidentiality");
        assert_eq!(conf.preflight.lockdown.src, "securityfs");
        assert_eq!(conf.preflight.swap.swap_presence, "present");
        assert_eq!(
            conf.preflight.swap.backing_protection,
            "kernel_reports_encrypted"
        );
    }

    #[test]
    fn doctor2_preflight_signature_votes() {
        let on = drep2_for("preflight-sigenforce-on", &profiles_dir());
        assert_eq!(on.preflight.module_signature.state, "enforced");
        assert_eq!(on.preflight.module_signature.reason, "sysfs");
        let off = drep2_for("preflight-sigenforce-off", &profiles_dir());
        assert_eq!(off.preflight.module_signature.state, "not_enforced");
        assert_eq!(off.preflight.module_signature.reason, "sysfs+config");
        // A static on-vote without the runtime parameter
        // never asserts enforcement.
        let force = drep2_for("preflight-sigenforce-force", &profiles_dir());
        assert_eq!(force.preflight.module_signature.state, "unknown");
        assert_eq!(
            force.preflight.module_signature.reason,
            "runtime_unobserved"
        );
        let cmd = drep2_for("preflight-sigenforce-cmdline", &profiles_dir());
        assert_eq!(cmd.preflight.module_signature.state, "unknown");
        assert_eq!(cmd.preflight.module_signature.reason, "runtime_unobserved");
        let clash = drep2_for("preflight-sigenforce-conflict", &profiles_dir());
        assert_eq!(clash.preflight.module_signature.state, "unknown");
        assert_eq!(clash.preflight.module_signature.reason, "conflicting");
    }

    #[test]
    fn doctor2_preflight_sysctls() {
        let drep = drep2_for("preflight-sysctl", &profiles_dir());
        assert_eq!(drep.preflight.modules_disabled.state, "disabled");
        assert_eq!(drep.preflight.modules_disabled.level, "1");
        assert_eq!(drep.preflight.modules_disabled.src, "proc");
        assert_eq!(drep.preflight.kexec.state, "allowed");
        assert_eq!(drep.preflight.kexec.level, "0");
        assert_eq!(drep.preflight.kexec.src, "proc");
        let bad = drep2_for("preflight-sysctl-malformed", &profiles_dir());
        assert_eq!(bad.preflight.modules_disabled.state, "unknown");
        assert_eq!(bad.preflight.kexec.state, "unknown");
        assert!(bad.preflight.is_empty());
    }

    #[test]
    fn doctor2_preflight_hibernation() {
        let on = drep2_for("preflight-hibernate-on", &profiles_dir());
        assert_eq!(on.preflight.hibernation.runtime, "available");
        assert_eq!(on.preflight.hibernation.method, "platform");
        assert_eq!(on.preflight.hibernation.resume, "yes");
        assert_eq!(on.preflight.hibernation.compiled, "yes");
        // The resume target value never reaches any rendering.
        let js = render_doctor_json2(&on);
        assert!(!js.contains("46d5a3c2b-1e04-4f3a-8d7c-6b5a4e3f2a19"));
        let text = render_doctor_text2(&on);
        assert!(!text.contains("46d5a3c2b-1e04-4f3a-8d7c-6b5a4e3f2a19"));
        assert!(text.contains("note: preflight hibernation: runtime available"));
        let off = drep2_for("preflight-hibernate-off", &profiles_dir());
        assert_eq!(off.preflight.hibernation.runtime, "unavailable");
        assert_eq!(off.preflight.hibernation.method, "unknown");
        assert_eq!(off.preflight.hibernation.resume, "no");
        assert_eq!(off.preflight.hibernation.compiled, "no");
    }

    #[test]
    fn doctor2_preflight_kdump() {
        let loaded = drep2_for("preflight-kdump-loaded", &profiles_dir());
        assert_eq!(loaded.preflight.kdump.image, "loaded");
        assert_eq!(loaded.preflight.kdump.reservation, "268435456");
        let text = render_doctor_text2(&loaded);
        assert!(text.contains("note: preflight kdump: image loaded reservation 268435456B"));
        // The ceiling kernel parses the same stable kdump interface.
        let ceiling = drep2_for("preflight-kdump-73", &profiles_dir());
        assert_eq!(ceiling.preflight.kdump.image, "not_loaded");
        assert_eq!(ceiling.preflight.kdump.reservation, "0");
    }

    #[test]
    fn doctor2_preflight_swap_positive() {
        let drep = drep2_for("preflight-swap-encrypted", &profiles_dir());
        assert_eq!(drep.guest.tech, "ordinary");
        assert_eq!(drep.preflight.swap.swap_presence, "present");
        assert_eq!(
            drep.preflight.swap.backing_protection,
            "kernel_reports_encrypted"
        );
        assert_eq!(drep.preflight.swap.backing_reason, "");
        assert_eq!(drep.preflight.swap.branches.len(), 1);
        let branch = &drep.preflight.swap.branches[0];
        assert_eq!(branch.source, "dev:dm-0");
        assert_eq!(branch.device, "dev:dm-0");
        assert_eq!(branch.verdict, "encrypted");
        assert_eq!(branch.reason, "");
        // The dm uuid never reaches any rendering.
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"schema_version\": \"0.1.1\""));
        assert!(!js.contains("CRYPT-"));
        assert!(!js.contains("46d5a3c2b1e04f3a8d7c6b5a4e3f2a19"));
        assert!(js.contains("preflight branch dev:dm-0 [dev:dm-0]: encrypted"));
        let text = render_doctor_text2(&drep);
        assert!(!text.contains("CRYPT-"));
        assert!(text.contains("note: preflight branch dev:dm-0 [dev:dm-0]: encrypted"));
    }

    #[test]
    fn doctor2_preflight_swap_null_cipher() {
        let drep = drep2_for("preflight-swap-null-cipher", &profiles_dir());
        let swap = &drep.preflight.swap;
        assert_eq!(swap.backing_protection, "no_guest_encryption_observed");
        let text = render_doctor_text2(&drep);
        assert!(text.contains(
            "note: preflight branch dev:dm-0 [dev:dm-0]: no_encryption_observed (null_cipher)"
        ));
        assert!(!text.contains("kernel_reports_encrypted"));
    }

    #[test]
    fn doctor2_preflight_swap_cipher_unread() {
        let drep = drep2_for("preflight-swap-cipher-unread", &profiles_dir());
        let swap = &drep.preflight.swap;
        assert_eq!(swap.backing_protection, "unknown");
        assert_eq!(swap.backing_reason, "cipher_not_read");
        assert_eq!(swap.branches[0].verdict, "unknown");
    }

    #[test]
    fn doctor2_preflight_swap_resolved_negative() {
        let drep = drep2_for("preflight-swap-plain", &profiles_dir());
        assert_eq!(drep.preflight.swap.swap_presence, "present");
        assert_eq!(
            drep.preflight.swap.backing_protection,
            "no_guest_encryption_observed"
        );
        assert_eq!(drep.preflight.swap.branches.len(), 1);
        let branch = &drep.preflight.swap.branches[0];
        assert_eq!(branch.source, "dev:sda3");
        assert_eq!(branch.device, "dev:sda/sda3");
        assert_eq!(branch.verdict, "no_encryption_observed");
    }

    #[test]
    fn doctor2_preflight_swap_mixed_retains_branches() {
        let drep = drep2_for("preflight-swap-mixed", &profiles_dir());
        assert_eq!(drep.preflight.swap.swap_presence, "present");
        assert_eq!(
            drep.preflight.swap.backing_protection,
            "no_guest_encryption_observed"
        );
        assert_eq!(drep.preflight.swap.backing_reason, "");
        assert_eq!(drep.preflight.swap.branches.len(), 2);
        assert_eq!(drep.preflight.swap.branches[0].verdict, "encrypted");
        assert_eq!(drep.preflight.swap.branches[0].device, "dev:dm-0");
        assert_eq!(
            drep.preflight.swap.branches[1].verdict,
            "no_encryption_observed"
        );
        assert_eq!(drep.preflight.swap.branches[1].device, "dev:sda");
    }

    #[test]
    fn doctor2_preflight_presence_backing_separate() {
        // Presence and backing are independent fields on every
        // swap shape; unknown or denied evidence never asserts
        // either direction.
        for (fxname, presence, backing, reason, tech) in [
            (
                "preflight-swap-none",
                "none",
                "",
                "not_applicable",
                "ordinary",
            ),
            (
                "preflight-swap-encrypted",
                "present",
                "kernel_reports_encrypted",
                "",
                "ordinary",
            ),
            (
                "preflight-swap-plain",
                "present",
                "no_guest_encryption_observed",
                "",
                "ordinary",
            ),
            (
                "preflight-swap-mixed",
                "present",
                "no_guest_encryption_observed",
                "",
                "ordinary",
            ),
            (
                "preflight-swap-noswaps",
                "unknown",
                "unknown",
                "presence_unknown",
                "ordinary",
            ),
            (
                "preflight-swap-denied",
                "unknown",
                "unknown",
                "presence_denied",
                "ordinary",
            ),
            (
                "preflight-swap-uuid-denied",
                "present",
                "unknown",
                "denied",
                "ordinary",
            ),
            (
                "preflight-swap-zram",
                "present",
                "",
                "memory_only_no_writeback",
                "ordinary",
            ),
            (
                "preflight-swap-zram-writeback",
                "present",
                "unknown",
                "unproved_writeback",
                "ordinary",
            ),
            (
                "preflight-swap-zswap",
                "present",
                "no_guest_encryption_observed",
                "",
                "ordinary",
            ),
            (
                "preflight-swap-file",
                "present",
                "unknown",
                "unsupported_swap_file",
                "ordinary",
            ),
            (
                "preflight-swap-alias",
                "present",
                "kernel_reports_encrypted",
                "",
                "ordinary",
            ),
            (
                "preflight-swap-cycle",
                "present",
                "unknown",
                "cycle",
                "ordinary",
            ),
            (
                "preflight-swap-cap",
                "present",
                "unknown",
                "truncated",
                "ordinary",
            ),
            (
                "preflight-swap-race-symlink",
                "present",
                "unknown",
                "denied",
                "ordinary",
            ),
            (
                "preflight-swap-deleted",
                "present",
                "unknown",
                "deleted",
                "ordinary",
            ),
            (
                "preflight-hostile",
                "present",
                "unknown",
                "unresolved",
                "ordinary",
            ),
        ] {
            let drep = drep2_for(fxname, &profiles_dir());
            assert_eq!(drep.guest.tech, tech, "{fxname} tech");
            assert_eq!(
                drep.preflight.swap.swap_presence, presence,
                "{fxname} presence"
            );
            assert_eq!(
                drep.preflight.swap.backing_protection, backing,
                "{fxname} backing"
            );
            assert_eq!(
                drep.preflight.swap.backing_reason, reason,
                "{fxname} backing reason"
            );
            // No unknown or denied input asserts a direction.
            if backing.is_empty() || backing == "unknown" {
                assert_ne!(
                    drep.preflight.swap.backing_protection, "kernel_reports_encrypted",
                    "{fxname}"
                );
                assert_ne!(
                    drep.preflight.swap.backing_protection, "no_guest_encryption_observed",
                    "{fxname}"
                );
            }
        }
    }

    #[test]
    fn doctor2_preflight_swap_alias_same_device() {
        let drep = drep2_for("preflight-swap-alias", &profiles_dir());
        assert_eq!(drep.preflight.swap.branches.len(), 2);
        let first = &drep.preflight.swap.branches[0];
        let second = &drep.preflight.swap.branches[1];
        assert_eq!(first.source, "dev:dm-0");
        assert_eq!(second.source, "mapper");
        assert_eq!(first.device, "dev:dm-0");
        assert_eq!(second.device, "dev:dm-0");
        assert_eq!(first.verdict, "encrypted");
        assert_eq!(second.verdict, "encrypted");
    }

    #[test]
    fn doctor2_preflight_swap_zram_shapes() {
        let ram = drep2_for("preflight-swap-zram", &profiles_dir());
        assert_eq!(ram.preflight.swap.branches.len(), 1);
        assert_eq!(ram.preflight.swap.branches[0].verdict, "memory_only");
        assert_eq!(ram.preflight.swap.branches[0].device, "dev:zram0");
        let js = render_doctor_json2(&ram);
        assert!(js.contains(
            "preflight swap: present, zswap unknown backing null (memory_only_no_writeback)"
        ));
        let wb = drep2_for("preflight-swap-zram-writeback", &profiles_dir());
        assert_eq!(wb.preflight.swap.branches[0].verdict, "unknown");
        assert_eq!(wb.preflight.swap.branches[0].reason, "unproved_writeback");
        assert!(wb.preflight.swap.branches[0].device.is_empty());
        // zswap is a cache: the persistent backing still decides.
        let zs = drep2_for("preflight-swap-zswap", &profiles_dir());
        assert_eq!(zs.preflight.swap.zswap, "enabled");
        assert_eq!(
            zs.preflight.swap.backing_protection,
            "no_guest_encryption_observed"
        );
    }

    #[test]
    fn doctor2_preflight_swap_race_symlink_denied() {
        // The probe said OK (the link target reads); the
        // contained read refused the link. The read wins:
        // denied, never a verdict.
        let drep = drep2_for("preflight-swap-race-symlink", &profiles_dir());
        assert_eq!(drep.preflight.swap.branches.len(), 1);
        assert_eq!(drep.preflight.swap.branches[0].verdict, "unknown");
        assert_eq!(drep.preflight.swap.branches[0].reason, "denied");
    }

    #[test]
    fn doctor2_preflight_hostile_stays_unresolved() {
        let drep = drep2_for("preflight-hostile", &profiles_dir());
        assert_eq!(drep.preflight.swap.branches.len(), 3);
        let first = &drep.preflight.swap.branches[0];
        // A crypt layer was seen, but the slave never
        // resolved: no verdict, and no device identity.
        assert_eq!(first.verdict, "unknown");
        assert_eq!(first.reason, "unresolved");
        assert!(first.device.is_empty());
        assert_eq!(drep.preflight.swap.branches[1].source, "invalid");
        assert_eq!(drep.preflight.swap.branches[1].reason, "invalid_source");
        assert_eq!(drep.preflight.swap.branches[2].reason, "deleted");
        let js = render_doctor_json2(&drep);
        assert!(!js.contains("CRYPT-"));
        assert!(!js.contains(".."));
        assert!(!js.contains("evil"));
        if let Ok(hostname) = std::fs::read_to_string("/etc/hostname") {
            let name = hostname.trim();
            if !name.is_empty() {
                assert!(!js.contains(name), "link target leaked");
            }
        }
        let text = render_doctor_text2(&drep);
        assert!(!text.contains("CRYPT-"));
        assert!(!text.contains(".."));
    }

    #[test]
    fn doctor2_preflight_denied_stays_unknown() {
        let drep = drep2_for("preflight-denied", &profiles_dir());
        assert_eq!(drep.preflight.module_signature.state, "unknown");
        assert_eq!(drep.preflight.module_signature.reason, "denied");
        assert_eq!(drep.preflight.modules_disabled.state, "unknown");
        assert_eq!(drep.preflight.kexec.state, "unknown");
        assert_eq!(drep.preflight.hibernation.runtime, "unknown");
        assert_eq!(drep.preflight.kdump.image, "unknown");
        assert_eq!(drep.preflight.swap.swap_presence, "unknown");
        assert_eq!(drep.preflight.swap.backing_protection, "unknown");
        assert_eq!(drep.preflight.swap.backing_reason, "presence_denied");
        assert!(drep.preflight.swap.branches.is_empty());
        assert!(!drep.preflight.is_empty());
    }

    #[test]
    fn doctor2_preflight_notes_exact() {
        let drep = drep2_for("preflight-swap-none", &profiles_dir());
        assert_eq!(
            preflight_notes_of(&drep),
            vec![
                "preflight lockdown: unknown".to_string(),
                "preflight module-signature: unknown".to_string(),
                "preflight modules-disabled: unknown".to_string(),
                "preflight kexec: unknown".to_string(),
                "preflight hibernation: runtime unknown, method unknown, resume unknown, compiled unknown"
                    .to_string(),
                "preflight kdump: image unknown".to_string(),
                "preflight swap: none, zswap unknown backing null (not_applicable)".to_string(),
            ]
        );
        let text = render_doctor_text2(&drep);
        assert!(
            text.contains(
                "note: preflight swap: none, zswap unknown backing null (not_applicable)\n"
            )
        );
        let drep = drep2_for("preflight-swap-encrypted", &profiles_dir());
        let notes = preflight_notes_of(&drep);
        assert_eq!(notes.len(), 8);
        assert_eq!(
            notes[6],
            "preflight swap: present, zswap unknown backing kernel_reports_encrypted"
        );
        assert_eq!(notes[7], "preflight branch dev:dm-0 [dev:dm-0]: encrypted");
        // The JSON keeps its schema: facts ride the notes array.
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"schema_version\": \"0.1.1\""));
        assert!(!js.contains("\"preflight\""));
        assert!(
            js.contains("preflight swap: present, zswap unknown backing kernel_reports_encrypted")
        );
    }

    #[test]
    fn doctor2_preflight_notes_cap() {
        use crate::platform::evidence::{PreflightFacts, PreflightSwapBranch};
        let mut facts = PreflightFacts::default();
        facts.swap.swap_presence = "present".to_string();
        for n in 0..8 {
            facts.swap.branches.push(PreflightSwapBranch {
                source: format!("dev:s{n}"),
                device: format!("dev:s{n}"),
                verdict: "no_encryption_observed".to_string(),
                reason: String::new(),
            });
        }
        let notes = super::preflight_notes(&facts);
        assert_eq!(notes.len(), 7 + 6 + 1);
        assert_eq!(notes[7 + 6], "preflight branches truncated");
        for note in &notes {
            assert!(note.len() <= 512, "{note}");
        }
        // Worst case still fits the channel: 2 existing notes
        // plus the longest preflight tail never exceed 16.
        assert!(2 + notes.len() <= 16);
        // A third existing note takes the place of one branch.
        let cut = super::fit_preflight_notes(notes.clone(), 13);
        assert_eq!(cut.len(), 13);
        assert_eq!(cut[..12], notes[..12]);
        assert_eq!(cut[12], "preflight branches truncated");
        assert_eq!(super::fit_preflight_notes(notes.clone(), 14), notes);
    }

    #[test]
    fn doctor2_standalone_host_dispatches_before_manifest() {
        // Record parity: a standalone host request dispatches
        // host admission (passive: discovery plus rebound
        // evidence plus gates, no load, no attach) before
        // default-profile discovery or manifest loading — a
        // manifest error must never mask the admission
        // refusal. The row and the whole-set verdict share
        // the one dispatch (exactly one evaluation), while
        // journal inputs and the ordinary manifest stay
        // untouched. A host mix refuses at selection with
        // zero host evaluations instead.
        let tmp = TestDir::create("memveil-doctor-hstand").expect("scratch");
        let (root, _, _) = journal_scratch(&tmp, "7.0.14-test", "", true);
        let opts = doctor2_opts(
            root,
            profiles_dir(),
            "host-interfaces",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        reset_journal_dispatch_evals();
        reset_host_dispatch_evals();
        reset_ordinary_manifest_loads();
        let rep = assess_doctor(&opts);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("host_hooks_not_usable"),
            "verdict names the admission refusal: {}",
            rep.summary
        );
        assert!(
            !rep.summary.contains("cannot load profiles"),
            "manifest must not mask the admission refusal: {}",
            rep.summary
        );
        assert_eq!(
            journal_dispatch_evals(),
            0,
            "host dispatch must not probe journal inputs"
        );
        assert_eq!(
            host_dispatch_evals(),
            1,
            "row and verdict share one host dispatch"
        );
        assert_eq!(
            ordinary_manifest_loads(),
            0,
            "host dispatch must skip manifest access"
        );
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "host-interfaces");
        assert_eq!(rep.caps[0].status, "unavailable");
        // No profile named: the built-in binding's live checks refuse.
        assert_eq!(rep.caps[0].reason, "host_hooks_not_usable");
        assert_eq!(rep.caps[0].reason_code, "profile");
        assert!(
            rep.caps[0].remedy.starts_with("sev_es_ghcb_hv_call: "),
            "{}",
            rep.caps[0].remedy
        );
        reset_journal_dispatch_evals();
        reset_host_dispatch_evals();
        reset_ordinary_manifest_loads();
        assert_eq!(run_doctor_opts(&opts), EXIT_UNAVAILABLE);
        assert_eq!(journal_dispatch_evals(), 0);
        assert_eq!(host_dispatch_evals(), 1);
        assert_eq!(ordinary_manifest_loads(), 0);
        // The mixed half refuses at selection instead.
        let mixed = doctor2_opts(
            fx("ordinary-7.0"),
            profiles_dir(),
            "attempt-trace,host-interfaces",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        reset_journal_dispatch_evals();
        reset_host_dispatch_evals();
        reset_ordinary_manifest_loads();
        let rep = assess_doctor(&mixed);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("mixed envelope"),
            "verdict names the envelope: {}",
            rep.summary
        );
        assert_eq!(journal_dispatch_evals(), 0);
        assert_eq!(
            host_dispatch_evals(),
            0,
            "selection refusal must not probe host inputs"
        );
        assert_eq!(ordinary_manifest_loads(), 0);
        // The admission refusal wins over a missing manifest.
        let missing = doctor2_opts(
            fx("ordinary-7.0"),
            "no-such-profiles-dir".to_string(),
            "host-interfaces",
            &elf("ok.o"),
            &elf("lc-ok.o"),
            &elf("cp-ok.o"),
        );
        reset_journal_dispatch_evals();
        reset_host_dispatch_evals();
        reset_ordinary_manifest_loads();
        let rep = assess_doctor(&missing);
        assert_eq!(rep.verdict, "unavailable");
        assert!(
            rep.summary.contains("host_hooks_not_usable"),
            "admission refusal wins over missing manifest: {}",
            rep.summary
        );
        assert!(
            !rep.summary.contains("cannot load profiles"),
            "manifest must not mask the admission refusal: {}",
            rep.summary
        );
        // No profile named, so no profile file is read: the live checks refuse.
        assert_eq!(
            rep.caps[0].remedy,
            "the kernel symbol table is not readable (/proc/kallsyms)"
        );
        assert_eq!(journal_dispatch_evals(), 0);
        assert_eq!(host_dispatch_evals(), 1);
        assert_eq!(ordinary_manifest_loads(), 0);
    }

    #[test]
    fn doctor2_cli_selection_refusals_skip_discovery_and_manifest() {
        // Both CLI argument paths apply the selection refusal
        // before default-profile discovery or manifest loading:
        // a refused selection performs zero manifest probes,
        // zero manifest loads, and zero journal evaluations.
        // The verdict is environment-independent (exit 3 with
        // the selection diagnostic) on any host.
        {
            let caps = "conversion-journal,exposure-context";
            reset_journal_dispatch_evals();
            reset_host_dispatch_evals();
            reset_ordinary_manifest_loads();
            reset_profiles_discoveries();
            assert_eq!(
                run_doctor(&args(&["--capability", caps])),
                EXIT_UNAVAILABLE,
                "{caps}"
            );
            assert_eq!(
                journal_dispatch_evals(),
                0,
                "CLI refusal must not probe journal inputs: {caps}"
            );
            assert_eq!(
                host_dispatch_evals(),
                0,
                "CLI refusal must not probe host inputs: {caps}"
            );
            assert_eq!(
                ordinary_manifest_loads(),
                0,
                "CLI refusal must skip manifest access: {caps}"
            );
            assert_eq!(
                profiles_discoveries(),
                0,
                "CLI refusal must skip default discovery: {caps}"
            );
        }
        // Raw-argv path: refused selections skip discovery, so
        // no profiles dir is resolved either.
        {
            let caps = "conversion-journal,exposure-context";
            let argv = vec![OsString::from("--capability"), OsString::from(caps)];
            reset_profiles_discoveries();
            let opts = parse_doctor_args_os(&argv).expect("refused selection parses");
            assert_eq!(profiles_discoveries(), 0, "{caps}");
            assert!(
                opts.profiles_dir.is_empty(),
                "refused selection resolves no profiles dir: {caps}"
            );
        }
        // Positive control: an admittable selection still runs
        // default discovery.
        reset_profiles_discoveries();
        let argv = vec![
            OsString::from("--capability"),
            OsString::from("attempt-trace"),
        ];
        let opts = parse_doctor_args_os(&argv).expect("ordinary selection parses");
        assert!(!opts.profiles_dir.is_empty());
        assert!(
            profiles_discoveries() >= 1,
            "ordinary selection must probe default discovery"
        );
    }

    #[test]
    fn doctor2_selection_refusal_rows_use_schema_codes() {
        // The doctor schema has no channel-less or mixed-envelope
        // code: selection-refused journal rows report the shared
        // `unsupported` code and retain the specific refusal in
        // the diagnostic text, so the JSON validates.
        let tmp = TestDir::create("memveil-doctor-jschemaref").expect("scratch");
        let (root, profiles, object) = journal_scratch(&tmp, "7.2.13-test", "snp", true);
        for (caps, code) in [
            (
                "conversion-journal,exposure-context",
                "mixed-envelope-unsupported",
            ),
            ("conversion-journal,dma-paths", "mixed-envelope-unsupported"),
        ] {
            let mut opts = doctor2_opts(
                root.clone(),
                profiles.clone(),
                caps,
                &repo("tests/fixtures/elf/ok.o"),
                &repo("tests/fixtures/elf/lc-ok.o"),
                &repo("tests/fixtures/elf/cp-ok.o"),
            );
            opts.profile = JOURNAL_SNP_ID.to_string();
            opts.has_profile = true;
            opts.journal_object = object.clone();
            let rep = assess_doctor(&opts);
            assert_eq!(rep.verdict, "unavailable", "{caps}");
            let row = rep
                .caps
                .iter()
                .find(|cap| cap.id == "conversion-journal")
                .expect("journal row reports the selection refusal");
            assert_eq!(row.status, "unavailable", "{caps}");
            assert_eq!(row.reason_code, "unsupported", "{caps}");
            assert!(
                row.reason.contains(code),
                "row retains the specific refusal: {}",
                row.reason
            );
        }
    }
}
