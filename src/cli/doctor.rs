// SPDX-License-Identifier: GPL-3.0-or-later
//! memveil doctor: what works on this machine, and why the rest does not.
//!
//! Without `--capability` the question is whether `shared` works; with it, whether
//! each named source can record. Both ask the admission of the recorder itself.
//! `run_doctor_opts` takes another evidence root, so tests drive fixtures
//! through the same code.
//!
//! Exit codes: 0 when what was asked for works, also in part; 3 when it cannot;
//! 2 on usage or internal errors. The page goes to stdout and every diagnostic
//! to stderr. `doctor_page` has the words of the page.

use crate::analysis::shared_total::{counts_shared, machine, one_answer};
use crate::bpf::{SessionError, resolve_copy_offsets, verify_lifecycle_dirs};
use crate::capture::budget::memory_needed;
use crate::capture::collector::{detection_for, env_mode_for};
use crate::capture::direct_map::{self, SYMBOLS_MISSING, TraversalInputs, TraversalRefusal};
use crate::capture::judge::{Admitted, Evidence, with_base};
use crate::capture::loadcheck::{LoadResult, LoadTarget, load_check};
use crate::capture::pools::mapping_room;
use crate::capture::run::{
    CapsOut, SHARED_CAPS, admit, decision_text, parse_requested_caps, stated_isolation_item,
};
use crate::cli::doctor_page::{render_doctor_text2, say_fix, say_why};
use crate::cli::options::{
    self, HOOKS_HELP, HOOKS_MORE, Misuse, Verb, Words, flag, misuse, path, text,
};
use crate::cli::report::{
    CliError, EXIT_INVALID, EXIT_OK, EXIT_REFUSAL, invalid_capability_message, stdout_failed,
};
use crate::cli::shared::{selections, without_encryption};
use crate::model::common::utc_text;
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_CENSUS, CAP_COPY_ACTUAL, CAP_DMA_PATHS,
    CAP_EXPOSURE_CONTEXT, CAP_GROUP_IO, CAP_MAPPING_INVENTORY, CAP_MAPPING_LIFECYCLE,
    CAP_OBJECT_LIFETIMES, CoverageSource, ORDINARY_CAPABILITIES, UNKNOWN_CELL,
    is_planned_capability,
};
use crate::model::guest::GuestType;
use crate::model::session::{LEFT_OUT, Session};
use crate::model::validate::FORMAT_VERSION;
use crate::platform::clock::{TimensOut, check_timens, utc_seconds};
use crate::platform::evidence::{
    EnvironmentEvidence, GuestInfo, KernelInfo, PreflightFacts, detect_environment,
    platform_cell_for_capability, unknown_cell_remedy, unknown_guest_words,
};
use crate::platform::hook_names::HookNames;
use crate::platform::hooks::source_names;
use crate::platform::kernelgate::{BtfFacts, LockdownState, remedy_for};
use crate::platform::prechecks::{PreCheck, check_memcg, check_privilege, check_unprivileged_bpf};
use crate::platform::preflight::collect_preflight;
use crate::platform::reader::{
    EVIDENCE_ABSENT, EVIDENCE_OK, EvidenceReader, bytes_to_text, file_state, open_evidence_reader,
    read_evidence,
};
use crate::platform::runtime::object;
use crate::platform::stdout::write_stdout;
use crate::render::json::escape_json;
use crate::render::shared::{guest_line, root_helps, words};
use crate::say::{Refusal, refuse};
use std::ffi::{OsStr, OsString};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Unavailable collection: the requested set is not ready.
pub const EXIT_UNAVAILABLE: i64 = EXIT_REFUSAL;
/// The answer to `--json`, the option of 0.6.
const JSON_FLAG_GONE: &str = "--json is now --format json";
const CMDLINE_CAP: usize = 65536;
const NSLABS_CAP: usize = 64;

/// The options of the doctor verb.
pub(crate) const VERB: Verb = Verb {
    name: "doctor",
    usage: concat!(
        "usage: memveil doctor [--capability LIST] [--load-check]\n",
        "       [--hooks FILE] [--format text|json]\n",
    ),
    about: "Say whether memveil shared works on this machine, what memveil record can take, \
        and what cannot be recorded, with the reason and what helps. Without --load-check \
        it loads nothing into the kernel. Root sees more.",
    examples: &[
        ("sudo memveil doctor", "does it work here?"),
        (
            "sudo memveil doctor --capability io --load-check",
            "try these sources",
        ),
    ],
    options: &[
        text(
            "--capability",
            "LIST",
            "judge only these sources, separated by commas",
        ),
        flag("--load-check", "load the programs without starting them"),
        path("--hooks", "FILE", HOOKS_HELP),
        text("--format", "text|json", "text is the default"),
    ],
    sources: false,
    more: &[
        "memveil help record lists the sources. --load-check tries the programs of \
         attempt-trace, mapping-lifecycle and copy-actual. It does not try those of \
         bounce-callers, object-lifetimes, dma-paths and writeback-delay.",
        HOOKS_MORE,
    ],
    exits: &[
        (
            0,
            "memveil shared works here, also in part; with --capability: memveil record runs \
             with this list",
        ),
        (1, "an error: standard output cannot be written"),
        (2, "wrong options"),
        (
            3,
            "memveil shared cannot work here; with --capability: memveil record refuses this \
             list, or nobody can tell",
        ),
    ],
    support: false,
    page: "troubleshooting.md",
    words: Words::None,
};

/// One judged capability: status, reason, code, evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCap {
    /// Capability id.
    pub id: String,
    /// `available`, `available-load-unchecked`, `unavailable`
    /// or `unknown`.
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

impl DoctorCap {
    /// Whether this source can record, as far as was checked.
    pub(crate) fn runs(&self) -> bool {
        self.status.starts_with("available")
    }
}

/// Doctor inputs: roots, requested set, objects, load flag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorOptions {
    /// Evidence root ("" for the live host).
    pub root: String,
    /// Render JSON instead of text.
    pub as_json: bool,
    /// The sources asked for; empty asks whether `shared` works.
    pub capabilities: String,
    /// Load every requested object without attaching.
    pub load_check: bool,
    /// A file with other names of the hooked functions.
    pub hooks_file: Option<OsString>,
    /// What that file says.
    pub hooks: HookNames,
}

/// What a command can do here.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// `works`, `works-in-part` or `does-not-work`.
    pub status: &'static str,
    /// What it shows or records here.
    pub parts: Vec<String>,
    /// What it cannot, for the reasons that follow.
    pub missing: Vec<String>,
    /// Codes; one entry in each of the three lists for each reason.
    pub reason: Vec<String>,
    pub why: Vec<String>,
    pub fix: Vec<String>,
    /// `shared`: the sentence that answers for all memory, where one does.
    pub answer: &'static str,
    /// `record`: what `--capability io` takes besides.
    pub with_io: Vec<String>,
}

impl Answer {
    fn lacks(&mut self, parts: &[&str], no: &Refusal) {
        self.lacks_for(parts, no.code, &no.reason, &no.fix);
    }

    fn lacks_for(&mut self, parts: &[&str], mut code: &str, reason: &str, fix: &str) {
        self.missing
            .extend(parts.iter().map(|part| part.to_string()));
        let why = say_why(code, reason);
        let fix = say_fix(code, reason, fix);
        if code.is_empty() {
            code = "not-available";
        }
        let known = self.reason.iter().zip(&self.why);
        if !known
            .into_iter()
            .any(|known| known == (&code.to_string(), &why))
        {
            self.reason.push(code.to_string());
            self.why.push(why);
            self.fix.push(fix);
        }
    }

    fn settle(mut self) -> Self {
        self.status = if self.parts.is_empty() {
            NOT
        } else if self.missing.is_empty() {
            WORKS
        } else {
            IN_PART
        };
        self
    }
}

pub(crate) const WORKS: &str = "works";
pub(crate) const IN_PART: &str = "works-in-part";
pub(crate) const NOT: &str = "does-not-work";
/// The parts of the screen of `shared`.
pub(crate) const ANSWER: &str = "answer";
pub(crate) const TOTAL: &str = "total";
pub(crate) const CALLERS: &str = "callers";
pub(crate) const DISKS: &str = "disks";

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
    /// When, as `YYYY-MM-DDTHH:MM:SSZ`.
    pub checked_at: String,
    /// The type of the guest in the words of `shared`.
    pub platform: String,
    /// What `shared` and `record` do here; `None` when sources were named.
    pub shared: Option<Answer>,
    pub record: Option<Answer>,
    /// Kernel identity.
    pub kernel: KernelInfo,
    /// Guest-technology verdict.
    pub guest: GuestInfo,
    /// Path of the worked example in the package; "" when there is none.
    pub example: String,
    /// How a shell starts this program.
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
    /// Whether the page tables can be read, in words; empty when not looked at.
    pub page_tables: String,
    /// The next command; empty when none works here.
    pub next: String,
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
            checked_at: String::new(),
            platform: String::new(),
            shared: None,
            record: None,
            kernel: KernelInfo {
                release: String::new(),
                arch: String::new(),
            },
            guest: GuestInfo {
                tech: GuestType::Unknown,
                signals: Vec::new(),
                asserted: false,
                conflict: String::new(),
            },
            example: String::new(),
            program: String::new(),
            caps: Vec::new(),
            euid: 0,
            denied: Vec::new(),
            verdict: "unavailable".to_string(),
            summary: String::new(),
            page_tables: String::new(),
            next: String::new(),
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

/// These read files of the guest and load nothing; a census then records
/// without the page tables.
fn only_reads(cap: &str) -> bool {
    matches!(
        cap,
        CAP_CENSUS | CAP_MAPPING_INVENTORY | CAP_EXPOSURE_CONTEXT
    )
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
/// Under `--load-check` the load itself decides, for a source that has an
/// object to load.
pub fn precheck_demotes(fail_code: &str, cap: &str, loading: bool) -> bool {
    let tried = loading && !load_kind(cap).is_empty();
    !fail_code.is_empty() && !only_reads(cap) && !tried
}

/// One load entry: attempted result, or skipped.
fn result_for_cap(ti: i64, results: &[LoadResult], cap_id: &str) -> LoadResult {
    if ti >= 0 {
        return results[ti as usize].clone();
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
/// refuses on a pointee mismatch.
fn copy_preflight_for(ti: i64) -> Result<(), SessionError> {
    if ti < 0 {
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
        && selected
            .iter()
            .all(|id| !load_kind(id).is_empty() || only_reads(id));
    if !whole_ok || !all_ok {
        "unavailable"
    } else if loading && checked {
        "ready"
    } else {
        "ready-load-unchecked"
    }
}

/// Whether the page tables can be read. Without them the census still records.
fn traversal_line(found: &Result<TraversalInputs, TraversalRefusal>) -> String {
    match found {
        Ok(inputs) => {
            let start = if inputs.at.kcore {
                "the start of the page tables in /proc/kcore"
            } else {
                "page-table symbols"
            };
            let levels = inputs.levels;
            format!("traversal ready: iomem span, {levels}-level paging, and {start} resolvable")
        }
        Err(refusal) => {
            let detail = refusal.detail.as_str();
            let specific = detail.strip_prefix("census.direct-map: ").unwrap_or(detail);
            let fix = if specific.starts_with(SYMBOLS_MISSING) {
                "; a kernel built with CONFIG_KALLSYMS_ALL=y lists them"
            } else {
                ""
            };
            format!("traversal {}: {specific}{fix}", refusal.reason)
        }
    }
}

/// The guest as a recording would name it.
fn guest_seen(reader: &EvidenceReader, env: &EnvironmentEvidence) -> Session {
    let mut seen = Session {
        env_mode: env_mode_for(&env.guest),
        env_detection: detection_for(&env.guest),
        evidence: stated_isolation_item(&env.guest).into_iter().collect(),
        ..Session::default()
    };
    seen.exposure.guest_facts = Some(crate::capture::guest_facts::read(reader, &env.guest));
    let cell = platform_cell_for_capability(CAP_MAPPING_INVENTORY, &env.guest, &env.hyperv);
    seen.exposure.sources.push(CoverageSource {
        platform_cell: cell.unwrap_or_default().to_string(),
        ..CoverageSource::example()
    });
    seen
}

/// Everything that the answers and the rows are judged by.
struct Judge<'a> {
    evidence: &'a Evidence<'a>,
    seen: &'a Session,
    /// Why this process cannot load anything, if so.
    no_bpf: Option<Refusal>,
    /// Whether the page tables can be read; `None` when nobody can load what
    /// reads them.
    tables: Option<Result<TraversalInputs, TraversalRefusal>>,
}

impl Judge<'_> {
    /// The admission of the recorder, and the right to load that it finds
    /// missing only when it loads.
    fn admit(&self, asked: &CapsOut) -> Result<Admitted, Refusal> {
        let request = admit(asked, self.evidence)?;
        match &self.no_bpf {
            Some(no) if !request.caps.iter().all(|cap| only_reads(cap)) => Err(no.clone()),
            _ => Ok(request),
        }
    }

    /// Why there is no total on a machine with a selection that has a census.
    fn no_total(&self) -> Option<Refusal> {
        if let Some(no) = &self.no_bpf {
            return Some(no.clone());
        }
        match self.tables.as_ref()? {
            Ok(inputs) => {
                let evidence = self.evidence;
                let code = direct_map::no_total_here(evidence.reader, evidence.symbols(), inputs)?;
                Some(Refusal::new(
                    words(code, self.seen),
                    code,
                    "update the kernel",
                ))
            }
            Err(no) => {
                let why = no.detail.trim_start_matches("census.direct-map: ");
                let fix = if self.evidence.gate().lockdown.mode == "confidentiality" {
                    remedy_for("lockdown-confidentiality")
                } else if why.starts_with(SYMBOLS_MISSING) {
                    "use a kernel built with CONFIG_KALLSYMS_ALL=y"
                } else {
                    ""
                };
                let why = format!("the page tables cannot be read: {why}");
                Some(Refusal::new(why, "page-tables-not-readable", fix))
            }
        }
    }

    /// What `shared` shows here: its own selections, asked in its own order.
    fn shared(&self) -> (Answer, Option<Admitted>) {
        let env = self.evidence.env;
        let root = self.evidence.reader.euid == 0;
        let plain = without_encryption(env);
        let mut out = Answer::default();
        let mut refusals = Vec::new();
        let mut admitted = None;
        for selection in selections(root, plain) {
            match self.admit(&parse_requested_caps(selection)) {
                Ok(request) => {
                    admitted = Some(request);
                    break;
                }
                Err(no) => refusals.push(no),
            }
        }
        let Some(request) = &admitted else {
            // The narrowest one names what stops every recording.
            if let Some(no) = refusals.last() {
                out.lacks(&[], no);
            }
            return (out.settle(), None);
        };
        let has = |cap: &str| request.caps.iter().any(|known| known == cap);
        let why = "only root can read this";
        let needs_root = Refusal::new(why, "needs-root", "run it as root");
        let known = one_answer(machine(self.seen));
        if plain && let Some(answer) = known {
            out.answer = answer;
            out.parts.push(ANSWER.to_string());
        } else if plain {
            // The marks in the page tables tell it.
            match (root, self.no_total()) {
                (false, _) => out.lacks(&[ANSWER], &needs_root),
                (true, Some(no)) => out.lacks(&[ANSWER], &no),
                (true, None) => out.parts.push(ANSWER.to_string()),
            }
        } else if !root && (root_helps(self.seen) || counts_shared(self.seen)) {
            out.lacks(&[TOTAL, CALLERS], &needs_root);
        } else {
            let unknown = || {
                let (why, fix) = unknown_guest_words(&env.guest, &env.hyperv);
                let what = "the type of this guest is not known";
                let why = if why.is_empty() {
                    what.to_string()
                } else {
                    format!("{what}: {why}")
                };
                Refusal::new(why, "guest-unknown", fix)
            };
            if !counts_shared(self.seen) {
                out.lacks(&[TOTAL], &unknown());
            } else if !has(CAP_CENSUS) {
                let first = refusals.first().cloned();
                out.lacks(&[TOTAL], &first.unwrap_or_else(unknown));
            } else if let Some(no) = self.no_total() {
                out.lacks(&[TOTAL], &no);
            } else {
                out.parts.push(TOTAL.to_string());
            }
            if has(CAP_OBJECT_LIFETIMES) {
                out.parts.push(CALLERS.to_string());
            } else {
                let first = refusals.first().cloned();
                out.lacks(&[CALLERS], &first.unwrap_or_else(unknown));
            }
        }
        out.parts.push(DISKS.to_string());
        (out.settle(), admitted)
    }

    /// What `record` takes here, by the rows and as one request.
    fn record(&self, rows: &[DoctorCap]) -> Answer {
        let mut out = Answer::default();
        if let Err(no) = self.admit(&parse_requested_caps("")) {
            out.lacks(&[CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS], &no);
            return out.settle();
        }
        let attempts = rows.iter().find(|row| row.id == CAP_ATTEMPT_TRACE);
        if let Some(row) = attempts.filter(|row| !row.runs()) {
            // It did not load: `record` leaves out only the callers.
            let parts = [CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS];
            out.lacks_for(&parts, &row.reason_code, &row.reason, &row.remedy);
            return out.settle();
        }
        let io = self.admit(&parse_requested_caps(CAP_GROUP_IO)).is_ok();
        for row in rows {
            let usual = [CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS].contains(&&*row.id);
            if row.runs() && usual {
                out.parts.push(row.id.clone());
            } else if usual {
                out.lacks_for(&[&row.id], &row.reason_code, &row.reason, &row.remedy);
            } else if io && row.runs() && ORDINARY_CAPABILITIES.contains(&&*row.id) {
                out.with_io.push(row.id.clone());
            }
        }
        out.settle()
    }
}

/// Judge this machine and return the report.
///
/// Passive: nothing is loaded. On the live host `--load-check` tries the three
/// supported objects without attaching them, and a row that loaded reads
/// `available`.
pub fn assess_doctor(opts: &DoctorOptions) -> DoctorReport2 {
    let mut out = DoctorReport2 {
        checked_at: utc_text(utc_seconds()),
        ..DoctorReport2::default()
    };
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
    // Without a list the rows are all sources, and `shared` decides.
    let about_shared = opts.capabilities.is_empty();
    let ask = if about_shared {
        CapsOut {
            ok: true,
            caps: source_names().map(str::to_string).collect(),
            ..CapsOut::default()
        }
    } else {
        parse_requested_caps(&opts.capabilities)
    };
    if !ask.ok {
        out.summary = format!("unavailable: {}", invalid_capability_message(&ask.err));
        return out;
    }
    out.example = std::env::current_exe().map_or_else(|_| String::new(), |exe| find_example(&exe));
    out.program = typed_program();
    if !about_shared {
        out.requested.clone_from(&ask.caps);
    }
    // The clock belongs to this process: a fixture is judged without it.
    let live = out.origin == "live";
    let timens = if live {
        check_timens()
    } else {
        TimensOut {
            ok: true,
            offset: false,
            message: String::new(),
        }
    };
    let evidence = Evidence::new(&reader, &env, &timens).with_names(&opts.hooks);
    out.btf = evidence.gate().btf.clone();
    out.lockdown = evidence.gate().lockdown.clone();
    out.preflight = collect_preflight(&reader, &env.kernel.release, &out.lockdown);
    let seen = guest_seen(&reader, &env);
    out.platform = guest_line(&seen);
    let privc = check_privilege(&reader);
    let for_shared = || SHARED_CAPS.split(',').map(str::to_string).collect();
    let room = if about_shared {
        for_shared()
    } else {
        ask.caps.clone()
    };
    let mem = check_memcg(&reader, memory_needed(&room, mapping_room(&reader)));
    let unp = check_unprivileged_bpf(&reader);
    out.prechecks = vec![privc.clone(), mem.clone(), unp.clone()];
    let loading = opts.load_check && live;
    let mut plines: Vec<String> = Vec::new();
    for check in [&privc, &mem, &unp] {
        if check.state != "pass" {
            plines.push(clip_n(&precheck_line(check), 512));
        }
    }
    let wants_tables = about_shared || ask.caps.iter().any(|cap| cap == CAP_CENSUS);
    let no_bpf = (!privc.code.is_empty())
        .then(|| Refusal::new(privc.reason.clone(), privc.code, remedy_for(privc.code)));
    let blocked = out.lockdown.mode == "confidentiality";
    let tables = (wants_tables && no_bpf.is_none()).then(|| {
        if blocked {
            return Err(TraversalRefusal {
                reason: "refused under lockdown=confidentiality",
                detail: "BPF is blocked".to_string(),
            });
        }
        direct_map::resolve_inputs_here(&reader, evidence.symbols())
    });
    out.page_tables = match &tables {
        Some(Ok(_)) => "can be read".to_string(),
        Some(Err(no)) => {
            let why = no.detail.trim_start_matches("census.direct-map: ");
            format!("cannot be read: {why}")
        }
        None => String::new(),
    };
    let judge = Judge {
        evidence: &evidence,
        seen: &seen,
        no_bpf,
        tables,
    };
    let mut admitted: Vec<Admitted> = Vec::new();
    for cap in &ask.caps {
        let mut entry = DoctorCap {
            id: cap.clone(),
            ..DoctorCap::default()
        };
        let cell = platform_cell_for_capability(cap, &env.guest, &env.hyperv);
        if is_planned_capability(cap) && cell == Some(UNKNOWN_CELL) {
            let mut said = "guest type unverified; usable without it".to_string();
            let remedy = unknown_cell_remedy(&env.guest, &env.hyperv);
            if !remedy.is_empty() {
                said += &format!(". To identify it, {remedy}");
            }
            entry.evidence.push(said);
        }
        // Judged alone: the rest of the request says nothing about it.
        let alone = CapsOut {
            ok: true,
            caps: with_base(cap),
            ..CapsOut::default()
        };
        let request = match admit(&alone, &evidence) {
            Ok(request) => request,
            Err(no) => {
                let status = if no.unknown { "unknown" } else { "unavailable" };
                entry.status = status.to_string();
                entry.reason = clip_n(&no.reason, 512);
                entry.reason_code = no.code.to_string();
                entry.remedy = clip_n(&no.fix, 512);
                out.caps.push(entry);
                continue;
            }
        };
        if let Some((_, ready)) = request
            .sources
            .iter()
            .find(|(source, _)| source.capability == CAP_DMA_PATHS)
            && !ready.unrecorded.is_empty()
        {
            entry.evidence.push(clip_n(
                &format!(
                    "kernel DMA paths not recorded: {}",
                    ready.unrecorded.join(", ")
                ),
                512,
            ));
        }
        match &judge.no_bpf {
            Some(no) if precheck_demotes(no.code, cap, loading) => {
                entry.status = "unavailable".to_string();
                entry.reason = clip_n(&no.reason, 512);
                entry.reason_code = no.code.to_string();
                entry.remedy = clip_n(&no.fix, 512);
            }
            _ => {
                entry.status = "available-load-unchecked".to_string();
                entry.reason = decision_text(&request).to_string();
                entry.reason_code = "available".to_string();
            }
        }
        entry.evidence.extend(plines.iter().cloned());
        if entry.id == CAP_CENSUS {
            match &judge.tables {
                Some(found) => entry.evidence.push(traversal_line(found)),
                None => out.notes.push(NO_PAGE_TABLES.to_string()),
            }
        }
        admitted.push(request);
        out.caps.push(entry);
    }
    if loading {
        out.mode = "load-check".to_string();
        let mut targets: Vec<LoadTarget> = Vec::new();
        let mut target_for_cap: Vec<i64> = vec![-1; out.caps.len()];
        for (i, cap) in out.caps.iter().enumerate() {
            let kind = load_kind(&cap.id);
            if kind.is_empty() {
                continue;
            }
            if cap.status != "available-load-unchecked" {
                continue;
            }
            let elf = match kind {
                "attempt" => object::ATTEMPT,
                "lifecycle" => object::LIFECYCLE,
                _ => object::COPY,
            }
            .to_vec();
            let sources = admitted.iter().flat_map(|request| &request.sources);
            let mut own = sources.filter(|(source, _)| source.capability == cap.id);
            let target = LoadTarget {
                kind: kind.to_string(),
                elf,
                sites: own
                    .next()
                    .map_or(Vec::new(), |(_, ready)| ready.hooks.clone()),
            };
            target_for_cap[i] = targets.len() as i64;
            targets.push(target);
        }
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
            let res = result_for_cap(target_for_cap[i], &results, &cap_id);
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
                apply_copy_preflight(&cap_id, res, &copy_preflight_for(target_for_cap[i]))
            } else {
                res
            };
            if res.state == "loaded" {
                out.caps[i].status = "available".to_string();
            } else if res.state == "failed" {
                out.caps[i].status = "unavailable".to_string();
                out.caps[i].reason = clip_n(&res.detail, 512);
                out.caps[i].reason_code = res.code.to_string();
                let rcode = out.caps[i].reason_code.clone();
                out.caps[i].remedy = clip_n(remedy_for(&rcode), 512);
                for line in &res.lines {
                    if out.caps[i].evidence.len() < 64 {
                        out.caps[i].evidence.push(line.clone());
                    }
                }
            }
            out.load.push(res);
        }
    }
    let runs = |cap: &DoctorCap| cap.runs();
    let shared_works;
    if about_shared {
        let (shared, request) = judge.shared();
        shared_works = shared.status != NOT;
        out.verdict = doctor_verdict_name(shared_works, true, false, &ask.caps).to_string();
        out.summary = shared.status.to_string();
        out.record = Some(judge.record(&out.caps));
        out.shared = Some(shared);
        admitted.extend(request);
    } else {
        // The rows know which source needs the right to load, or has loaded.
        let whole = if loading {
            admit(&ask, &evidence)
        } else {
            judge.admit(&ask)
        };
        // Under --load-check a row that has an object must have loaded it.
        let as_wanted = |cap: &DoctorCap| {
            let loads = loading && !load_kind(&cap.id).is_empty();
            cap.runs() && (!loads || cap.status == "available")
        };
        // `io` is each of the four that can run, as `record` takes it.
        let left_out = |cap: &DoctorCap| {
            let on = whole.as_ref().ok().map(|request| &request.caps);
            ask.every && on.is_some_and(|on| !on.contains(&cap.id))
        };
        let mut wanted = out.caps.iter().filter(|cap| !left_out(cap));
        let failed = wanted.find(|cap| !as_wanted(cap));
        let ok = whole.is_ok();
        out.verdict = doctor_verdict_name(ok, failed.is_none(), loading, &ask.caps).to_string();
        out.summary = match (&whole, failed) {
            (_, Some(cap)) => clip_n(&format!("unavailable: {}", cap.reason), 1024),
            (Err(no), None) if !ok => clip_n(&format!("unavailable: {}", no.reason), 1024),
            _ => {
                let on = out.caps.iter().filter(|cap| !left_out(cap));
                let on: Vec<&str> = on.map(|cap| &*cap.id).collect();
                format!("{} available", on.join(", "))
            }
        };
        if let (Err(no), None, false) = (&whole, failed, ok) {
            // Each alone could: only the memory for all of them is missing.
            for cap in &mut out.caps {
                cap.status = "unavailable".to_string();
                cap.reason = clip_n(&no.reason, 512);
                cap.reason_code = no.code.to_string();
                cap.remedy = clip_n(&no.fix, 512);
            }
        }
        // Only when none of them runs does the page end with `shared`.
        shared_works = !out.caps.iter().any(runs) && judge.shared().0.status != NOT;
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
    let mut gaps: Vec<String> = Vec::new();
    for request in &admitted {
        // The rows of the ones left out say why.
        let items = request.gaps().into_iter();
        for item in items.filter(|item| item.source != LEFT_OUT) {
            let gap = clip_n(&item.interpretation, 512);
            if !gaps.contains(&gap) {
                gaps.push(gap);
            }
        }
    }
    gaps.truncate(6);
    out.notes.extend(gaps);
    let all = Admitted {
        sources: admitted.into_iter().flat_map(|r| r.sources).collect(),
        ..Admitted::default()
    };
    let names = all.hook_names(&opts.hooks);
    out.notes
        .extend(names.map(|item| clip_n(&item.interpretation, 512)));
    // What precedes, 7 fact notes, 6 branch notes and 1 truncation note
    // are more than the schema cap of 16.
    if !out.preflight.is_empty() {
        let room = 16 - out.notes.len();
        out.notes
            .extend(fit_preflight_notes(preflight_notes(&out.preflight), room));
    }
    if live && timens.ok && !timens.message.is_empty() && out.notes.len() < 16 {
        out.notes.push(timens.message.clone());
    }
    let asked = if ask.every {
        CAP_GROUP_IO.to_string()
    } else {
        ask.asked.join(",")
    };
    let on: Vec<&str> = out
        .caps
        .iter()
        .filter(|c| runs(c))
        .map(|c| &*c.id)
        .collect();
    let on = on.join(",");
    let records = if about_shared || on.is_empty() {
        String::new()
    } else if ask.every && out.verdict != "unavailable" {
        asked.clone()
    } else if judge.admit(&parse_requested_caps(&on)).is_ok() {
        on
    } else {
        // Each alone could.
        String::new()
    };
    let hooks = opts.hooks_file.as_deref();
    out.next = next_command(&out, &asked, &records, shared_works, hooks);
    out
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

fn list_json(list: &[String]) -> String {
    let items: Vec<String> = list.iter().map(|item| escape_json(item)).collect();
    format!("[{}]", items.join(", "))
}

fn answer_json(answer: &Answer) -> String {
    let said = |list: &[String]| {
        let words: Vec<&str> = list.iter().map(String::as_str).collect();
        escape_json(
            &words
                .into_iter()
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
                .join("; "),
        )
    };
    let mut out = format!(
        "{{\"status\": {}, \"reason\": {}, \"why\": {}, \"fix\": {}, \"parts\": {}, \"missing\": {}",
        escape_json(answer.status),
        list_json(&answer.reason),
        said(&answer.why),
        said(&answer.fix),
        list_json(&answer.parts),
        list_json(&answer.missing)
    );
    if !answer.answer.is_empty() {
        out += &format!(", \"answer\": {}", escape_json(answer.answer));
    }
    if !answer.with_io.is_empty() {
        out += &format!(", \"with_io\": {}", list_json(&answer.with_io));
    }
    out + "}"
}

/// Render one DoctorReport2 as doctor-v0.7 JSON.
pub fn render_doctor_json2(rep: &DoctorReport2) -> String {
    let mut out = String::from("{\n");
    out += "  \"format\": \"memveil-doctor\",\n";
    out += &format!("  \"format_version\": {},\n", escape_json(FORMAT_VERSION));
    out += &format!(
        "  \"program_version\": {},\n",
        escape_json(crate::PRODUCT_VERSION)
    );
    let checked_at = escape_json(&rep.checked_at);
    out += &format!("  \"checked_at\": {checked_at},\n");
    out += &format!("  \"mode\": {},\n", escape_json(&rep.mode));
    for (name, answer) in [("shared", &rep.shared), ("record", &rep.record)] {
        if let Some(answer) = answer {
            out += &format!("  \"{name}\": {},\n", answer_json(answer));
        }
    }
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
    out += &format!("    \"tech\": {},\n", escape_json(rep.guest.tech.word()));
    out += &format!("    \"platform\": {},\n", escape_json(&rep.platform));
    out += "    \"signals\": [";
    for (i, signal) in rep.guest.signals.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &escape_json(signal);
    }
    out += "],\n";
    out += &format!("    \"conflict\": {}\n", escape_json(&rep.guest.conflict));
    out += "  },\n";
    out += "  \"capabilities\": [";
    for (i, cap) in rep.caps.iter().enumerate() {
        if i != 0 {
            out += ", ";
        }
        out += &format!("{{\"name\": {}", escape_json(&cap.id));
        out += &format!(", \"status\": {}", escape_json(&cap.status));
        out += &format!(", \"reason\": {}", escape_json(&cap.reason_code));
        out += &format!(", \"why\": {}", escape_json(&cap.reason));
        out += &format!(", \"fix\": {}", escape_json(&cap.remedy));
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
    out += &format!("    \"euid\": \"{}\",\n", rep.euid);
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
    out += &format!("  \"verdict\": {}\n", escape_json(&rep.verdict));
    out += "}\n";
    out
}

/// What `doctor --format json` prints here, for `pack`.
pub(crate) fn json_of_this_machine() -> Result<String, Refusal> {
    open_evidence_reader("").map_err(|e| Refusal::from(format!("cannot open evidence: {e}")))?;
    let opts = DoctorOptions {
        as_json: true,
        ..DoctorOptions::default()
    };
    Ok(render_doctor_json2(&assess_doctor(&opts)))
}

/// The worked example of the archive or package this program is in. "" when
/// there is none, or when its path could not be pasted into a shell.
fn find_example(exe: &Path) -> String {
    ["examples", "share/memveil/examples"]
        .iter()
        .filter_map(|dir| {
            let root = exe.parent()?.parent()?;
            std::fs::canonicalize(root.join(dir).join("real-capture")).ok()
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

/// The next command: one that works here, or nothing.
///
/// A command for root begins with `sudo`, except for a root that has none, as
/// in a container. `asked` is the list of the user, and `records` what of it
/// `record` takes: `io` has a rule that its four names have not. A file with
/// names of hooks goes along: what was found here was found with it.
fn next_command(
    rep: &DoctorReport2,
    asked: &str,
    records: &str,
    shared: bool,
    hooks: Option<&OsStr>,
) -> String {
    let program = if rep.program.is_empty() {
        "memveil"
    } else {
        &rep.program
    };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let sudo = std::env::split_paths(&path).any(|dir| dir.join("sudo").is_file());
    let sudo = if rep.euid != 0 || sudo { "sudo " } else { "" };
    let hooks = hooks.map_or_else(String::new, |file| {
        let file = file.to_str().filter(|file| pasteable(file));
        format!(" --hooks {}", file.unwrap_or("FILE"))
    });
    if !records.is_empty() {
        return format!("{sudo}{program} record --output DIR{hooks} --capability {records}");
    }
    let hidden = |cap: &DoctorCap| {
        let by_right = ["no-bpf-privilege", "tracefs-denied", "btf-denied"];
        cap.status == "unknown" || by_right.contains(&&*cap.reason_code)
    };
    if rep.shared.is_none() && rep.euid != 0 && rep.caps.iter().any(hidden) {
        return format!("sudo {program} doctor{hooks} --capability {asked}");
    }
    if shared {
        return format!("{sudo}{program} shared{hooks}");
    }
    if rep.example.is_empty() {
        return String::new();
    }
    format!("{program} report {}", rep.example)
}

/// Judge and print; return the exit code.
///
/// The words of the command are judged before the machine: a wrong list fails
/// with exit 2 also where the evidence root is bad.
pub fn run_doctor_opts(opts: &DoctorOptions) -> i64 {
    let ask = parse_requested_caps(&opts.capabilities);
    if !ask.ok {
        return refuse("doctor", invalid_capability_message(&ask.err), EXIT_INVALID);
    }
    if opts.load_check && !opts.root.is_empty() {
        return refuse("doctor", "--load-check needs the live host", EXIT_INVALID);
    }
    if let Err(e) = open_evidence_reader(&opts.root) {
        return refuse("doctor", format!("cannot open evidence: {e}"), EXIT_INVALID);
    }
    let mut opts = opts.clone();
    if let Some(file) = &opts.hooks_file {
        match HookNames::read(file) {
            Ok(names) => opts.hooks = names,
            Err(no) => return refuse("doctor", no, EXIT_INVALID),
        }
    }
    let drep = assess_doctor(&opts);
    let ready = drep.verdict == "ready" || drep.verdict == "ready-load-unchecked";
    let text = if opts.as_json {
        render_doctor_json2(&drep)
    } else {
        render_doctor_text2(&drep)
    };
    if write_stdout(&text).is_err() {
        return stdout_failed("doctor");
    }
    if ready { EXIT_OK } else { EXIT_UNAVAILABLE }
}

/// Parse doctor arguments without the leading verb.
fn parse_doctor_args(args: &[OsString]) -> Result<DoctorOptions, Misuse> {
    let refuse = |message: String| Misuse::from(CliError { message });
    let found = options::parse(&VERB, args).map_err(|e| match e.message.as_str() {
        "unknown option: --json" => misuse(JSON_FLAG_GONE),
        _ => e,
    })?;
    let as_json = found.text("--format")? == Some("json");
    let capabilities = match found.text("--capability")? {
        Some("") => return Err(misuse("--capability needs one or more sources")),
        found => found.unwrap_or_default(),
    };
    // Argv validates before the world is probed.
    let ask = parse_requested_caps(capabilities);
    if !ask.ok {
        return Err(refuse(invalid_capability_message(&ask.err)));
    }
    Ok(DoctorOptions {
        root: String::new(),
        as_json,
        capabilities: capabilities.to_string(),
        load_check: found.has("--load-check"),
        hooks_file: found.path("--hooks").map(OsStr::to_owned),
        hooks: HookNames::default(),
    })
}

/// Run the doctor verb; return the process exit code.
///
/// `args` excludes the program name and the doctor word.
pub(crate) fn run_doctor(args: &[OsString]) -> i64 {
    match options::read(&VERB, args, parse_doctor_args) {
        Ok(opts) => run_doctor_opts(&opts),
        Err(code) => code,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DoctorOptions, EXIT_UNAVAILABLE, VERB, apply_copy_preflight, apply_lifecycle_dma_verify,
        assess_doctor, copy_preflight_for, precheck_demotes, render_doctor_json2,
        render_doctor_text2, run_doctor, run_doctor_opts,
    };
    use crate::capture::judge::tests::kernel_like;

    use crate::platform::hook_names::HookNames;
    use crate::platform::kernelgate::remedy_for;

    use crate::platform::test_support::{TestDir, capabilities_fixture, gate_fixture};

    fn args(words: &[&str]) -> Vec<std::ffi::OsString> {
        words.iter().map(std::ffi::OsString::from).collect()
    }

    fn fx(name: &str) -> String {
        capabilities_fixture(name)
    }

    fn doctor2_opts(root: String, capabilities: &str) -> DoctorOptions {
        DoctorOptions {
            root,
            as_json: false,
            capabilities: capabilities.to_string(),
            load_check: false,
            ..DoctorOptions::default()
        }
    }

    fn drep2_for(fxname: &str) -> super::DoctorReport2 {
        assess_doctor(&doctor2_opts(fx(fxname), "io"))
    }

    fn live38_opts() -> DoctorOptions {
        doctor2_opts(gate_fixture("base"), "io")
    }

    #[test]
    fn doctor2_build_ordinary() {
        let drep = drep2_for("ordinary-7.0");
        assert_eq!(drep.origin, "fixture");
        assert_eq!(drep.verdict, "unavailable");
        assert_eq!(
            drep.summary,
            "unavailable: layout: missing field common_type"
        );
        assert_eq!(drep.euid, 1001);
        assert!(drep.denied.is_empty());
        assert_eq!(drep.caps.len(), 4);
    }

    #[test]
    fn doctor2_denied_merge() {
        let drep = drep2_for("denied-tracepoint");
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
        let drep = drep2_for("denied-guest-node");
        assert_eq!(drep.denied, vec!["/dev/sev-guest".to_string()]);
    }

    #[test]
    fn doctor2_json_ordinary_exact() {
        let mut drep = drep2_for("ordinary-7.0");
        drep.checked_at = "2027-01-05T10:00:00Z".to_string();
        let js = render_doctor_json2(&drep);
        let want = concat!(
            "{\n",
            "  \"format\": \"memveil-doctor\",\n",
            "  \"format_version\": \"0.7\",\n",
            concat!(
                "  \"program_version\": \"",
                env!("CARGO_PKG_VERSION"),
                "\",\n"
            ),
            "  \"checked_at\": \"2027-01-05T10:00:00Z\",\n",
            "  \"mode\": \"passive\",\n",
            "  \"kernel\": {\n",
            "    \"release\": \"7.0.0-34-generic\",\n",
            "    \"arch\": \"x86_64\",\n",
            "    \"btf\": {\"state\": \"malformed\", \"bytes\": \"24\",",
            " \"config_btf\": \"unknown\", \"config_src\": \"none\"},\n",
            "    \"lockdown\": {\"mode\": \"unknown\", \"src\": \"none\"}\n",
            "  },\n",
            "  \"guest\": {\n",
            "    \"tech\": \"none\",\n",
            "    \"platform\": \"ordinary machine, no memory encryption\",\n",
            "    \"signals\": [\"sev-node:absent\", \"tdx-node:absent\",",
            " \"cpu-flags:ok:none\", \"guest-none:absent-nodes-inference\",",
            " \"vmbus-bus:absent\", \"hypervisor-flag:present\",",
            " \"info:btf:present:24B\", \"info:config-gz:absent\",",
            " \"info:os:ubuntu:24.04\", \"info:boot-config:absent\"],\n",
            "    \"conflict\": \"\"\n",
            "  },\n",
            "  \"capabilities\": [{\"name\": \"attempt-trace\",",
            " \"status\": \"unavailable\",",
            " \"reason\": \"layout-missing\",",
            " \"why\": \"layout: missing field common_type\",",
            " \"fix\": \"a structure or tracepoint of this kernel has another form than the probe reads, so this source cannot run here\", \"evidence\": []},",
            " {\"name\": \"mapping-lifecycle\", \"status\": \"unavailable\",",
            " \"reason\": \"layout-missing\",",
            " \"why\": \"layout: missing field common_type\",",
            " \"fix\": \"a structure or tracepoint of this kernel has another form than the probe reads, so this source cannot run here\", \"evidence\": []},",
            " {\"name\": \"copy-actual\", \"status\": \"unavailable\",",
            " \"reason\": \"layout-missing\",",
            " \"why\": \"layout: missing field common_type\",",
            " \"fix\": \"a structure or tracepoint of this kernel has another form than the probe reads, so this source cannot run here\", \"evidence\": []},",
            " {\"name\": \"bounce-callers\", \"status\": \"unavailable\",",
            " \"reason\": \"layout-missing\",",
            " \"why\": \"layout: missing field common_type\",",
            " \"fix\": \"a structure or tracepoint of this kernel has another form than the probe reads, so this source cannot run here\", \"evidence\": []}],\n",
            "  \"privilege\": {\n",
            "    \"euid\": \"1001\",\n",
            "    \"denied_paths\": []\n",
            "  },\n",
            "  \"requested\": [\"attempt-trace\", \"mapping-lifecycle\",",
            " \"copy-actual\", \"bounce-callers\"],\n",
            "  \"load\": [],\n",
            "  \"notes\": [],\n",
            "  \"verdict\": \"unavailable\"\n",
            "}\n",
        );
        assert_eq!(js, want);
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
    }

    #[test]
    fn the_old_json_flag_names_the_new_one() {
        let gone = super::parse_doctor_args(&args(&["--json"])).expect_err("refused");
        assert_eq!(gone.message, "--json is now --format json");
        let json = super::parse_doctor_args(&args(&["--format=json"]));
        assert!(json.expect("parses").as_json);
    }

    #[test]
    fn doctor2_json_escapes_hostile() {
        let drep = drep2_for("meta-release-hostile");
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\\u001b"));
        assert!(!js.contains('\u{1b}'));
    }

    #[test]
    fn doctor2_live_origin() {
        let opts = DoctorOptions {
            ..DoctorOptions::default()
        };
        let drep = assess_doctor(&opts);
        assert_eq!(drep.origin, "live");
    }

    fn run_doctor_with(root: &str, as_json: bool) -> i64 {
        run_doctor_opts(&DoctorOptions {
            root: root.to_string(),
            as_json,
            ..DoctorOptions::default()
        })
    }

    #[test]
    fn exit_unavailable() {
        let code = run_doctor_opts(&doctor2_opts(fx("ordinary-7.0"), "io"));
        assert_eq!(code, EXIT_UNAVAILABLE);
        // Without a list the question is `shared`.
        assert_eq!(run_doctor_with(&fx("ordinary-7.0"), false), 0);
    }

    #[test]
    fn exit_bad_root() {
        let code = run_doctor_with("no-such-dir", false);
        assert_eq!(code, 2);
    }

    #[test]
    fn exit_unknown_capability_is_a_usage_error() {
        // Unknown ids are a usage error (exit 2).
        let bad = doctor2_opts(fx("ordinary-7.0"), "attempt-trace,nope");
        assert_eq!(run_doctor_opts(&bad), 2);
    }

    #[test]
    fn doctor_help_marks_what_stays_load_unchecked() {
        // --load-check never loads these objects: help must say so.
        let help = VERB.help().replace('\n', " ");
        for (tried, says) in [
            (true, "tries the programs of "),
            (false, "not try those of "),
        ] {
            let list = help.split_once(says).expect("the sentence").1;
            let list = list.split_once('.').expect("its end").0;
            for source in crate::platform::hooks::SOURCES {
                let named = list.contains(source.capability);
                let loads = !super::load_kind(source.capability).is_empty();
                assert_eq!(named, loads == tried, "{} {says}", source.capability);
            }
        }
    }

    #[test]
    fn doctor_verdict_matrix() {
        // The whole-report verdict name across the judged
        // outcomes (unit-pinned: the load-check branch needs
        // the live host, unreachable from fixtures). Any
        // refusal reads unavailable; an admitted set reads
        // ready only after every requested load proved;
        // lifetimes and DMA stay explicitly load-unchecked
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
            (true, true, false, "dma-paths", "ready-load-unchecked"),
            (false, false, false, "dma-paths", "unavailable"),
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
    fn exit_unknown_option() {
        assert_eq!(run_doctor(&args(&["--bogus"])), 2);
    }

    #[test]
    fn example_is_found_in_the_archive_and_in_a_package() {
        let tmp = TestDir::create("memveil-example").expect("mkdtemp");
        let root = std::fs::canonicalize(tmp.path()).expect("root");
        for (top, tree) in [("archive", "examples"), ("usr", "share/memveil/examples")] {
            let example = root.join(top).join(tree).join("real-capture");
            std::fs::create_dir_all(&example).expect("mkdir");
            assert_eq!(
                super::find_example(&root.join(top).join("bin/memveil")),
                example.to_str().expect("utf-8")
            );
        }
        assert_eq!(super::find_example(&root.join("memveil")), "");
    }

    #[test]
    fn usage_shape() {
        assert!(VERB.help().contains("doctor [--capability LIST]"));
        assert!(VERB.help().contains("--load-check"));
    }

    #[test]
    fn doctor2_attempts_alone_are_ready() {
        let kernel = kernel_like("base");
        let opts = doctor2_opts(kernel.as_str().to_string(), "attempt-trace");
        let drep = assess_doctor(&opts);
        assert_eq!(drep.verdict, "ready-load-unchecked");
        assert_eq!(drep.caps.len(), 1);
        assert_eq!(drep.caps[0].id, "attempt-trace");
        assert_eq!(drep.caps[0].status, "available-load-unchecked");
        assert_eq!(run_doctor_opts(&opts), 0);
    }

    #[test]
    fn doctor2_all_on_live38() {
        let kernel = kernel_like("base");
        let opts = doctor2_opts(kernel.as_str().to_string(), "io");
        let drep = assess_doctor(&opts);
        assert_eq!(drep.caps.len(), 4);
        for cap in &drep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
        }
        assert_eq!(
            drep.requested,
            vec![
                "attempt-trace",
                "mapping-lifecycle",
                "copy-actual",
                "bounce-callers"
            ]
        );
        assert!(drep.load.is_empty());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"mode\": \"passive\""));
        assert!(js.contains("\"lockdown\": {\"mode\": \"none\", \"src\": \"securityfs\"}"));
        assert!(js.contains("\"btf\": {\"state\": \"present\", "));
    }

    fn live_cap(root: &str, cap_id: &str) -> super::DoctorCap {
        let opts = doctor2_opts(root.to_string(), "io");
        let drep = assess_doctor(&opts);
        drep.caps
            .into_iter()
            .find(|c| c.id == cap_id)
            .unwrap_or_default()
    }

    #[test]
    fn doctor2_live_btf_truncated_unknown() {
        let lc = live_cap(&gate_fixture("btf-truncated"), "mapping-lifecycle");
        assert_eq!(lc.status, "unknown");
        assert_eq!(lc.reason_code, "btf-truncated");
        assert_eq!(lc.remedy, remedy_for("btf-truncated"));
        let at = live_cap(&gate_fixture("btf-truncated"), "attempt-trace");
        assert_eq!(at.status, "available-load-unchecked");
    }

    #[test]
    fn doctor2_live_ftrace_disabled_fix() {
        let lc = live_cap(kernel_like("ftrace-off").as_str(), "mapping-lifecycle");
        assert_eq!(lc.status, "unavailable");
        assert_eq!(lc.reason_code, "ftrace-disabled");
        assert_eq!(lc.remedy, remedy_for("ftrace-disabled"));
    }

    #[test]
    fn doctor2_live_hook_ambiguous_code() {
        let kernel = kernel_like("base");
        let list = "sys/kernel/tracing/available_filter_functions";
        let list = kernel.path().join(list);
        let once = std::fs::read_to_string(&list).expect("list");
        std::fs::write(&list, once.repeat(2)).expect("twice");
        let lc = live_cap(kernel.as_str(), "mapping-lifecycle");
        assert_eq!(lc.status, "unavailable");
        assert_eq!(lc.reason_code, "hook-ambiguous");
        assert_eq!(lc.remedy, remedy_for("hook-ambiguous"));
    }

    #[test]
    fn doctor2_live_hook_absent_code() {
        let lc = live_cap(&gate_fixture("hook-absent"), "mapping-lifecycle");
        assert_eq!(lc.status, "unavailable");
        assert_eq!(lc.reason_code, "btf-hook-absent");
        assert_eq!(lc.remedy, remedy_for("btf-hook-absent"));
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
            "census,mapping-inventory,exposure-context",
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
    fn precheck_demotes_passive_only() {
        let no = "no-bpf-privilege";
        for loading in [false, true] {
            // Nothing is loaded for them, or nothing that `--load-check` tries.
            assert!(!precheck_demotes(no, "census", loading));
            assert!(precheck_demotes(no, "bounce-callers", loading));
            assert!(precheck_demotes(no, "dma-paths", loading));
            assert!(!precheck_demotes("", "attempt-trace", loading));
        }
        assert!(precheck_demotes(no, "attempt-trace", false));
        assert!(!precheck_demotes(no, "attempt-trace", true));
    }

    #[test]
    fn doctor_says_what_record_would_do() {
        use crate::capture::run::{RecordOptions, run_collector_with};
        let whole = kernel_like("base");
        let no_id = kernel_like("base");
        let id = "sys/kernel/tracing/events/swiotlb/swiotlb_bounced/id";
        std::fs::remove_file(no_id.path().join(id)).expect("removed");
        for (root, caps, why) in [
            (no_id.as_str(), "io", "id absent"),
            (whole.as_str(), "object-lifetimes", "needs an AMD SEV or"),
            (&fx("ordinary-7.0"), "dma-paths", "bad BTF header"),
            (&gate_fixture("base"), "mapping-lifecycle", "layout: "),
        ] {
            let drep = assess_doctor(&doctor2_opts(root.to_string(), caps));
            let opts = RecordOptions {
                output: "unused".to_string(),
                capabilities: caps.to_string(),
                ..Default::default()
            };
            let mut writer = crate::capture::live::LiveWriter::new();
            let out = run_collector_with(root, opts, &mut writer);
            assert_eq!(out.exit_code, crate::cli::report::EXIT_REFUSAL);
            assert!(out.diagnostic.contains(why), "{caps}: {}", out.diagnostic);
            assert_eq!(drep.summary, format!("unavailable: {}", out.diagnostic));
            let row = drep.caps.last().expect("row");
            assert_eq!((&row.reason, &row.remedy), (&out.diagnostic, &out.fix));
        }
    }

    /// Where one source cannot run, the page ends with the command that works.
    #[test]
    fn doctor_follows_the_rule_of_record_when_one_source_cannot_run() {
        use crate::capture::run::{RecordOptions, run_collector_with};
        let kernel = kernel_like("base");
        let list = "sys/kernel/tracing/available_filter_functions";
        let list = kernel.path().join(list);
        let text = std::fs::read_to_string(&list).expect("list");
        std::fs::write(&list, text.replace("swiotlb_bounce\n", "\n")).expect("cut");
        let judged = |caps: &str| assess_doctor(&doctor2_opts(kernel.as_str().to_string(), caps));

        // `record --capability io` goes on without it.
        let all = judged("io");
        assert_eq!(all.verdict, "ready-load-unchecked");
        let on = "attempt-trace, mapping-lifecycle, bounce-callers available";
        assert_eq!(all.summary, on);
        assert_eq!(all.caps[2].status, "unavailable");
        assert!(all.caps[2].reason.contains("swiotlb_bounce"));
        let works = "record --output DIR --capability io";
        assert!(all.next.ends_with(works), "{}", all.next);

        let named = "attempt-trace,mapping-lifecycle,copy-actual";
        let drep = judged(named);
        assert_eq!(drep.verdict, "unavailable");
        let works = "record --output DIR --capability attempt-trace,mapping-lifecycle";
        assert!(drep.next.ends_with(works), "{}", drep.next);
        let opts = RecordOptions {
            output: "unused".to_string(),
            capabilities: named.to_string(),
            ..Default::default()
        };
        let mut writer = crate::capture::live::LiveWriter::new();
        let out = run_collector_with(kernel.as_str(), opts, &mut writer);
        assert_eq!(out.exit_code, crate::cli::report::EXIT_REFUSAL);
        assert_eq!(
            out.works,
            "without copy-actual: --capability attempt-trace,mapping-lifecycle"
        );
    }

    #[test]
    fn a_name_from_a_file_is_a_note() {
        let kernel = kernel_like("base");
        for file in [
            "sys/kernel/tracing/available_filter_functions",
            "proc/kallsyms",
        ] {
            let file = kernel.path().join(file);
            let text = std::fs::read_to_string(&file).expect("list");
            std::fs::write(&file, text.replace("dma_free_attrs", "dma_free_other")).expect("cut");
        }
        let mut opts = doctor2_opts(kernel.as_str().to_string(), "attempt-trace,dma-paths");
        let file = r#"{"dma_free_attrs": ["dma_free_other"]}"#;
        opts.hooks = HookNames::parse(file.as_bytes()).expect("a file");
        // The type data has the usual name only, so that one is taken.
        let notes = assess_doctor(&opts).notes;
        let want = "names from a file: none is used here; not used: dma_free_attrs";
        assert_eq!(
            notes.iter().filter(|note| *note == want).count(),
            1,
            "{notes:?}"
        );
        opts.hooks = HookNames::default();
        let notes = assess_doctor(&opts).notes;
        assert!(
            !notes.iter().any(|note| note.contains("from a file")),
            "{notes:?}"
        );
        let page = super::super::doctor_page::say_why(
            "object-lifetimes-not-available",
            "fexit:f: function f absent from this kernel, nor any name of --hooks",
        );
        assert_eq!(page, "this kernel has no f, nor any name of --hooks");
    }

    #[test]
    fn a_missing_part_and_a_copied_function_are_notes() {
        let kernel = kernel_like("base");
        let list = "sys/kernel/tracing/available_filter_functions";
        let list = kernel.path().join(list);
        let text = std::fs::read_to_string(&list).expect("list");
        std::fs::write(&list, text.replace("virtqueue_kick\n", "\n")).expect("cut");
        let symbols = kernel.path().join("proc/kallsyms");
        let text = std::fs::read_to_string(&symbols).expect("symbols");
        std::fs::write(&symbols, text + "0 t dma_free_attrs.isra.0\n").expect("copy");
        let ordinary = fx("ordinary-7.0-notracing");
        std::fs::create_dir_all(kernel.path().join("etc")).expect("etc");
        for path in ["meta.txt", "proc/cpuinfo", "etc/os-release"] {
            std::fs::copy(format!("{ordinary}/{path}"), kernel.path().join(path)).expect(path);
        }
        let drep = assess_doctor(&doctor2_opts(kernel.as_str().to_string(), "dma-paths"));
        for want in [
            "dma-paths: virtio queues are not counted: fexit:virtqueue_kick: function \
             virtqueue_kick not listed in available_filter_functions",
            "dma-paths: the compiler made a copy of dma_free_attrs (dma_free_attrs.isra.0) that \
             no probe sees: its numbers are \"at least\"",
        ] {
            assert!(
                drep.notes.iter().any(|note| note == want),
                "{:?}",
                drep.notes
            );
        }
        assert_eq!(drep.verdict, "ready-load-unchecked");
    }

    #[test]
    fn doctor2_precheck_fail() {
        let like = |name: &str| {
            let kernel = kernel_like(name);
            let opts = doctor2_opts(kernel.as_str().to_string(), "io");
            assess_doctor(&opts)
        };
        let drep = like("caps-none");
        assert_eq!(drep.caps.len(), 4);
        for cap in &drep.caps {
            assert_eq!(cap.status, "unavailable");
            assert_eq!(cap.reason_code, "no-bpf-privilege");
        }
        let mdrep = like("memcg-v1");
        assert_eq!(mdrep.caps.len(), 4);
        for cap in &mdrep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
            assert!(cap.evidence.iter().any(|e| e.starts_with("memcg: unknown")));
        }
        let sdrep = like("memcg-small");
        assert_eq!(sdrep.caps.len(), 4);
        for cap in &sdrep.caps {
            assert_eq!(cap.status, "available-load-unchecked");
            assert!(cap.evidence.iter().any(|e| e.starts_with("memcg: unknown")));
        }
    }

    #[test]
    fn doctor2_notes() {
        let want = "no swiotlb pool active: attempts will be 0";
        for name in ["swiotlb-noforce", "swiotlb-inactive", "swiotlb-noslabs"] {
            let opts = doctor2_opts(gate_fixture(name), "io");
            let drep = assess_doctor(&opts);
            assert!(drep.notes.iter().any(|n| n == want), "fixture {name}");
        }
        for name in ["base", "swiotlb-debugonly", "swiotlb-active"] {
            let opts = doctor2_opts(gate_fixture(name), "io");
            let drep = assess_doctor(&opts);
            assert!(!drep.notes.iter().any(|n| n == want), "fixture {name}");
        }
    }

    #[test]
    fn doctor2_census_cell_rows() {
        // A contradicted guest verdict refuses the census
        // row with the cell gap instead of claiming a cell.
        let conflicted = doctor2_opts(fx("conflicting-evidence"), "census");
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
        assert_eq!(rep.caps[0].reason_code, "guest-unknown");
        assert_eq!(rep.verdict, "unavailable");
        // An ordinary verdict lets census reach admission.
        let ordinary = doctor2_opts(fx("ordinary-7.0"), "census");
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
        let bare = doctor2_opts(fx("ordinary-7.0-notracing"), "census");
        let rep = assess_doctor(&bare);
        assert_eq!(rep.caps.len(), 1);
        assert_eq!(rep.caps[0].id, "census");
        assert_eq!(rep.caps[0].status, "available-load-unchecked");
    }

    #[test]
    fn the_walk_is_ready_through_kcore_too_and_a_missing_symbol_names_the_option() {
        use super::{TraversalRefusal, traversal_line};
        use crate::capture::direct_map::{resolve_inputs, tests::guest_without};
        use crate::platform::reader::open_evidence_reader;
        let line = |name: &str| {
            let guest = guest_without(name);
            traversal_line(&resolve_inputs(
                &open_evidence_reader(guest.as_str()).unwrap(),
            ))
        };
        assert!(line("").ends_with(" and page-table symbols resolvable"));
        assert_eq!(
            line("sme_me_mask"),
            "traversal no-safe-source: page-table symbols missing: sme_me_mask; \
             a kernel built with CONFIG_KALLSYMS_ALL=y lists them"
        );
        let guest = guest_without("");
        let mut inputs =
            resolve_inputs(&open_evidence_reader(guest.as_str()).unwrap()).expect("resolves");
        inputs.at.kcore = true;
        assert!(traversal_line(&Ok(inputs)).contains(" in /proc/kcore resolvable"));
        let hidden = TraversalRefusal {
            reason: "access-denied",
            detail: "census.direct-map: iomem ranges hidden".to_string(),
        };
        assert_eq!(
            traversal_line(&Err(hidden)),
            "traversal access-denied: iomem ranges hidden"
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
        let full = doctor2_opts(root.to_string(), "census");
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
    fn doctor2_mapping_cell_rows() {
        // A contradicted guest verdict refuses the
        // mapping row with the cell gap instead of
        // claiming a cell.
        let conflicted = doctor2_opts(fx("conflicting-evidence"), "mapping-inventory");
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
        assert_eq!(rep.caps[0].reason_code, "guest-unknown");
        assert_eq!(rep.verdict, "unavailable");
        // An ordinary verdict lets mapping reach admission.
        let ordinary = doctor2_opts(fx("ordinary-7.0"), "mapping-inventory");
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
            ] {
                let rep = assess_doctor(&doctor2_opts(fx(root), cap));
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
            let mut rep = assess_doctor(&doctor2_opts(gate_fixture("cc-sev-nonode"), cap));
            assert_eq!(
                (rep.guest.tech.word(), &*rep.guest.conflict),
                ("unknown", "")
            );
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
            let rep = assess_doctor(&doctor2_opts(fx("denied-guest-node"), cap));
            assert_eq!(rep.guest.tech.word(), "unknown");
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
        let rep = assess_doctor(&doctor2_opts(fx("denied-guest-node"), "census"));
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
        let bare = doctor2_opts(fx("ordinary-7.0-notracing"), "mapping-inventory");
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
        let conflicted = doctor2_opts(fx("conflicting-evidence"), "exposure-context");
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
        assert_eq!(rep.caps[0].reason_code, "guest-unknown");
        assert_eq!(rep.verdict, "unavailable");
        // An ordinary verdict lets context reach admission.
        let ordinary = doctor2_opts(fx("ordinary-7.0"), "exposure-context");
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
        let bare = doctor2_opts(fx("ordinary-7.0-notracing"), "exposure-context");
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
        let live = run_doctor(&args(&["--load-check"]));
        assert_ne!(live, 2);
    }

    #[test]
    #[ignore = "needs root: tools/vm-root-tests runs it"]
    fn load_check_hookless_rows_satisfy_verdict_live() {
        // Hookless rows have nothing to load: under
        // --load-check on the live host they satisfy
        // the verdict at load-unchecked instead of
        // failing it. No tracefs, no BPF.
        let mut opts = doctor2_opts(String::new(), "census,mapping-inventory");
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        for id in ["census", "mapping-inventory"] {
            let cap = rep.caps.iter().find(|c| c.id == id).expect("row");
            assert_eq!(
                cap.status, "available-load-unchecked",
                "{id}: {}",
                cap.reason
            );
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
            load_check: true,
            ..DoctorOptions::default()
        };
        assert_eq!(run_doctor_opts(&opts), 2);
    }

    #[test]
    #[ignore = "needs root: tools/vm-root-tests runs it"]
    fn load_check_loads_the_built_in_object() {
        // Load-check on the live host loads the built-in
        // object. Needs root: unprivileged
        // the tracefs gate refuses before the load phase runs.
        let mut opts = doctor2_opts(String::new(), "attempt-trace");
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        let entry = rep
            .load
            .iter()
            .find(|l| l.object == "attempt")
            .expect("attempt load entry");
        assert_eq!(entry.state, "loaded", "{}", entry.detail);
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
    fn copy_preflight_agrees_with_record_resolver() {
        use crate::bpf::resolve_copy_offsets;
        // The doctor verdict is record's resolver itself: both read the
        // same live BTF and must agree on every kernel.
        assert!(copy_preflight_for(-1).is_ok());
        let doctor = copy_preflight_for(0);
        let record = resolve_copy_offsets(true).map(|_| ());
        assert_eq!(doctor, record, "doctor and record must agree on live BTF");
    }

    #[test]
    #[ignore = "needs root: tools/vm-root-tests runs it"]
    fn load_check_lifecycle_dma_verify_passes_live() {
        // End to end through assess_doctor: on a kernel carrying the
        // frozen 0/1/2 encodings the threaded verify passes and a
        // loaded lifecycle row reads available. Needs root: only
        // privilege reaches the load phase.
        let mut opts = doctor2_opts(String::new(), "attempt-trace,mapping-lifecycle");
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        let entry = rep
            .load
            .iter()
            .find(|l| l.object == "lifecycle")
            .expect("lifecycle load entry");
        assert_eq!(entry.state, "loaded", "{}", entry.detail);
        let cap = rep
            .caps
            .iter()
            .find(|c| c.id == "mapping-lifecycle")
            .expect("lifecycle cap row");
        assert_eq!(cap.status, "available");
    }

    #[test]
    #[ignore = "needs root: tools/vm-root-tests runs it"]
    fn load_check_copy_preflight_passes_live() {
        // End to end through assess_doctor: on a kernel whose BTF
        // resolves the copy table the threaded preflight passes and
        // a loaded copy row reads available — the same verdict
        // record's install reaches. Needs root: only privilege
        // reaches the load phase.
        let mut opts = doctor2_opts(String::new(), "attempt-trace,copy-actual");
        opts.load_check = true;
        let rep = assess_doctor(&opts);
        assert_eq!(rep.mode, "load-check");
        let entry = rep
            .load
            .iter()
            .find(|l| l.object == "copy")
            .expect("copy load entry");
        assert_eq!(entry.state, "loaded", "{}", entry.detail);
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
        assert!(js.contains("\"format\": \"memveil-doctor\""));
    }

    #[test]
    fn doctor_flag_eq_and_capability_list() {
        // The text path accepts --flag=value and validates the
        // capability list at parse (exit 2).
        let code = run_doctor(&args(&["--capability=attempt-trace"]));
        assert_ne!(code, 2);
        let code = run_doctor(&args(&["--capability=bogus"]));
        assert_eq!(code, 2);
    }

    #[test]
    fn doctor_opts_capability_first() {
        // The library entry validates argv before the world too: a
        // bad list wins over a bad root (exit 2).
        let bad = doctor2_opts("no-such-root".to_string(), "bogus");
        assert_eq!(run_doctor_opts(&bad), 2);
    }

    #[test]
    fn doctor2_preflight_swap_none() {
        let drep = drep2_for("preflight-swap-none");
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
        let drep = drep2_for("preflight-absent");
        assert!(drep.preflight.is_empty());
        assert!(preflight_notes_of(&drep).is_empty());
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"format\": \"memveil-doctor\""));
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
            "denied-tracepoint",
            "denied-guest-node",
            "conflicting-evidence",
            "meta-release-hostile",
        ] {
            let drep = drep2_for(fxname);
            assert!(drep.preflight.is_empty(), "{fxname}");
        }
        // The SNP classifier verdicts are untouched by the wiring.
        let snp = drep2_for("snp-7.0");
        assert_eq!(snp.guest.tech.word(), "sev-snp");
        let asserted = drep2_for("user-asserted-snp");
        assert_eq!(asserted.guest.tech.word(), "sev-snp");
        assert!(asserted.guest.asserted);
    }

    #[test]
    fn doctor2_preflight_lockdown_modes() {
        let none = drep2_for("preflight-lockdown-none");
        assert_eq!(none.preflight.lockdown.mode, "none");
        assert_eq!(none.preflight.lockdown.src, "securityfs");
        let integrity = drep2_for("preflight-lockdown-integrity");
        assert_eq!(integrity.preflight.lockdown.mode, "integrity");
        assert_eq!(integrity.preflight.lockdown.src, "securityfs");
        let cmdline = drep2_for("preflight-lockdown-cmdline");
        assert_eq!(cmdline.preflight.lockdown.mode, "integrity");
        assert_eq!(cmdline.preflight.lockdown.src, "cmdline");
        // Confidentiality is a typed inability, never a bypass:
        // the mode surfaces while allowlisted reads still serve.
        let conf = drep2_for("preflight-lockdown-confidentiality");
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
        let on = drep2_for("preflight-sigenforce-on");
        assert_eq!(on.preflight.module_signature.state, "enforced");
        assert_eq!(on.preflight.module_signature.reason, "sysfs");
        let off = drep2_for("preflight-sigenforce-off");
        assert_eq!(off.preflight.module_signature.state, "not_enforced");
        assert_eq!(off.preflight.module_signature.reason, "sysfs+config");
        // A static on-vote without the runtime parameter
        // never asserts enforcement.
        let force = drep2_for("preflight-sigenforce-force");
        assert_eq!(force.preflight.module_signature.state, "unknown");
        assert_eq!(
            force.preflight.module_signature.reason,
            "runtime_unobserved"
        );
        let cmd = drep2_for("preflight-sigenforce-cmdline");
        assert_eq!(cmd.preflight.module_signature.state, "unknown");
        assert_eq!(cmd.preflight.module_signature.reason, "runtime_unobserved");
        let clash = drep2_for("preflight-sigenforce-conflict");
        assert_eq!(clash.preflight.module_signature.state, "unknown");
        assert_eq!(clash.preflight.module_signature.reason, "conflicting");
    }

    #[test]
    fn doctor2_preflight_sysctls() {
        let drep = drep2_for("preflight-sysctl");
        assert_eq!(drep.preflight.modules_disabled.state, "disabled");
        assert_eq!(drep.preflight.modules_disabled.level, "1");
        assert_eq!(drep.preflight.modules_disabled.src, "proc");
        assert_eq!(drep.preflight.kexec.state, "allowed");
        assert_eq!(drep.preflight.kexec.level, "0");
        assert_eq!(drep.preflight.kexec.src, "proc");
        let bad = drep2_for("preflight-sysctl-malformed");
        assert_eq!(bad.preflight.modules_disabled.state, "unknown");
        assert_eq!(bad.preflight.kexec.state, "unknown");
        assert!(bad.preflight.is_empty());
    }

    #[test]
    fn doctor2_preflight_hibernation() {
        let on = drep2_for("preflight-hibernate-on");
        assert_eq!(on.preflight.hibernation.runtime, "available");
        assert_eq!(on.preflight.hibernation.method, "platform");
        assert_eq!(on.preflight.hibernation.resume, "yes");
        assert_eq!(on.preflight.hibernation.compiled, "yes");
        // The resume target value never reaches any rendering.
        let js = render_doctor_json2(&on);
        assert!(!js.contains("46d5a3c2b-1e04-4f3a-8d7c-6b5a4e3f2a19"));
        let text = render_doctor_text2(&on);
        assert!(!text.contains("46d5a3c2b-1e04-4f3a-8d7c-6b5a4e3f2a19"));
        assert!(text.contains("  Hibernation: possible\n"), "{text}");
        let off = drep2_for("preflight-hibernate-off");
        assert_eq!(off.preflight.hibernation.runtime, "unavailable");
        assert_eq!(off.preflight.hibernation.method, "unknown");
        assert_eq!(off.preflight.hibernation.resume, "no");
        assert_eq!(off.preflight.hibernation.compiled, "no");
    }

    #[test]
    fn doctor2_preflight_kdump() {
        let loaded = drep2_for("preflight-kdump-loaded");
        assert_eq!(loaded.preflight.kdump.image, "loaded");
        assert_eq!(loaded.preflight.kdump.reservation, "268435456");
        let text = render_doctor_text2(&loaded);
        assert!(text.contains("  Kernel for a crash dump: loaded, 256 MiB reserved\n"));
        // The ceiling kernel parses the same stable kdump interface.
        let ceiling = drep2_for("preflight-kdump-73");
        assert_eq!(ceiling.preflight.kdump.image, "not_loaded");
        assert_eq!(ceiling.preflight.kdump.reservation, "0");
    }

    #[test]
    fn doctor2_preflight_swap_positive() {
        let drep = drep2_for("preflight-swap-encrypted");
        assert_eq!(drep.guest.tech.word(), "none");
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
        assert!(js.contains("\"format\": \"memveil-doctor\""));
        assert!(!js.contains("CRYPT-"));
        assert!(!js.contains("46d5a3c2b1e04f3a8d7c6b5a4e3f2a19"));
        assert!(js.contains("preflight branch dev:dm-0 [dev:dm-0]: encrypted"));
        let text = render_doctor_text2(&drep);
        assert!(!text.contains("CRYPT-"));
        assert!(text.contains("  Swap on dm-0: encrypted by the guest\n"));
    }

    #[test]
    fn doctor2_preflight_swap_null_cipher() {
        let drep = drep2_for("preflight-swap-null-cipher");
        let swap = &drep.preflight.swap;
        assert_eq!(swap.backing_protection, "no_guest_encryption_observed");
        let text = render_doctor_text2(&drep);
        assert!(text.contains("  Swap on dm-0: no encryption by the guest found\n"));
        assert!(!text.contains("kernel_reports_encrypted"));
    }

    #[test]
    fn doctor2_preflight_swap_cipher_unread() {
        let drep = drep2_for("preflight-swap-cipher-unread");
        let swap = &drep.preflight.swap;
        assert_eq!(swap.backing_protection, "unknown");
        assert_eq!(swap.backing_reason, "cipher_not_read");
        assert_eq!(swap.branches[0].verdict, "unknown");
    }

    #[test]
    fn doctor2_preflight_swap_resolved_negative() {
        let drep = drep2_for("preflight-swap-plain");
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
        let drep = drep2_for("preflight-swap-mixed");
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
            ("preflight-swap-none", "none", "", "not_applicable", "none"),
            (
                "preflight-swap-encrypted",
                "present",
                "kernel_reports_encrypted",
                "",
                "none",
            ),
            (
                "preflight-swap-plain",
                "present",
                "no_guest_encryption_observed",
                "",
                "none",
            ),
            (
                "preflight-swap-mixed",
                "present",
                "no_guest_encryption_observed",
                "",
                "none",
            ),
            (
                "preflight-swap-noswaps",
                "unknown",
                "unknown",
                "presence_unknown",
                "none",
            ),
            (
                "preflight-swap-denied",
                "unknown",
                "unknown",
                "presence_denied",
                "none",
            ),
            (
                "preflight-swap-uuid-denied",
                "present",
                "unknown",
                "denied",
                "none",
            ),
            (
                "preflight-swap-zram",
                "present",
                "",
                "memory_only_no_writeback",
                "none",
            ),
            (
                "preflight-swap-zram-writeback",
                "present",
                "unknown",
                "unproved_writeback",
                "none",
            ),
            (
                "preflight-swap-zswap",
                "present",
                "no_guest_encryption_observed",
                "",
                "none",
            ),
            (
                "preflight-swap-file",
                "present",
                "unknown",
                "unsupported_swap_file",
                "none",
            ),
            (
                "preflight-swap-alias",
                "present",
                "kernel_reports_encrypted",
                "",
                "none",
            ),
            (
                "preflight-swap-cycle",
                "present",
                "unknown",
                "cycle",
                "none",
            ),
            (
                "preflight-swap-cap",
                "present",
                "unknown",
                "truncated",
                "none",
            ),
            (
                "preflight-swap-race-symlink",
                "present",
                "unknown",
                "denied",
                "none",
            ),
            (
                "preflight-swap-deleted",
                "present",
                "unknown",
                "deleted",
                "none",
            ),
            (
                "preflight-hostile",
                "present",
                "unknown",
                "unresolved",
                "none",
            ),
        ] {
            let drep = drep2_for(fxname);
            assert_eq!(drep.guest.tech.word(), tech, "{fxname} tech");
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
        let drep = drep2_for("preflight-swap-alias");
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
        let ram = drep2_for("preflight-swap-zram");
        assert_eq!(ram.preflight.swap.branches.len(), 1);
        assert_eq!(ram.preflight.swap.branches[0].verdict, "memory_only");
        assert_eq!(ram.preflight.swap.branches[0].device, "dev:zram0");
        let js = render_doctor_json2(&ram);
        assert!(js.contains(
            "preflight swap: present, zswap unknown backing null (memory_only_no_writeback)"
        ));
        let wb = drep2_for("preflight-swap-zram-writeback");
        assert_eq!(wb.preflight.swap.branches[0].verdict, "unknown");
        assert_eq!(wb.preflight.swap.branches[0].reason, "unproved_writeback");
        assert!(wb.preflight.swap.branches[0].device.is_empty());
        // zswap is a cache: the persistent backing still decides.
        let zs = drep2_for("preflight-swap-zswap");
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
        let drep = drep2_for("preflight-swap-race-symlink");
        assert_eq!(drep.preflight.swap.branches.len(), 1);
        assert_eq!(drep.preflight.swap.branches[0].verdict, "unknown");
        assert_eq!(drep.preflight.swap.branches[0].reason, "denied");
    }

    #[test]
    fn doctor2_preflight_hostile_stays_unresolved() {
        let drep = drep2_for("preflight-hostile");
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
        let drep = drep2_for("preflight-denied");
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
        let drep = drep2_for("preflight-swap-none");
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
        assert!(text.ends_with("  Swap: none\n"), "{text}");
        let drep = drep2_for("preflight-swap-encrypted");
        let notes = preflight_notes_of(&drep);
        assert_eq!(notes.len(), 8);
        assert_eq!(
            notes[6],
            "preflight swap: present, zswap unknown backing kernel_reports_encrypted"
        );
        assert_eq!(notes[7], "preflight branch dev:dm-0 [dev:dm-0]: encrypted");
        // The JSON keeps its schema: facts ride the notes array.
        let js = render_doctor_json2(&drep);
        assert!(js.contains("\"format\": \"memveil-doctor\""));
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
}

#[cfg(test)]
#[path = "doctor_tests.rs"]
mod page_tests;
