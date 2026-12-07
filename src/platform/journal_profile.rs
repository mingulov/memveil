// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit discovery of journal profiles, separate from live admission.
//!
//! [`discover_journal_binding`] reads one profile document into
//! closed bindings; admission itself lives in
//! `crate::capture::journal_admission`, which binds these
//! declarations against freshly rebound runtime evidence. A
//! profile edit alone is not admission: discovery never admits.
//!
//! Two profiles exist. The provisional candidate is the
//! default (no explicit selection): unadmitted, null-bound,
//! and forever refusing. The SNP production profile is
//! explicit-only (by id or by path) and carries exact
//! bindings plus a declared runtime technology. Discovery
//! resolves either; admission decides.
//!
//! The user-facing refusal keeps one documented form everywhere:
//! the bare frozen diagnostic plus a fix line naming the
//! failed gate. Discovery detail below is machine-readable
//! ([`JournalDiscoveryFailure`]); no suffixed refusal string
//! exists anymore.

use crate::model::journal_event::{fields, text, uint};
use crate::model::scan::{Scanner, object_is_empty};
use crate::platform::reader::read_host_file;

/// The provisional journal candidate id (the default).
pub const JOURNAL_CANDIDATE_ID: &str = "linux-7.0.14-x86-journal-provisional";

/// The SNP production journal profile id (explicit only, never the default).
pub const JOURNAL_SNP_ID: &str = "linux-7.0.14-x86-journal-snp";

/// Closed provisional-profile shape: every name must appear exactly once.
const PROFILE_FIELDS: &[&str] = &[
    "contract",
    "profile_id",
    "status",
    "evidence_class",
    "linux_commit",
    "architecture",
    "page_size",
    "transient_key",
    "source_files",
    "config_sha256",
    "btf_sha256",
    "object_sha256",
    "required_config",
    "required_btf",
    "hooks",
    "native_result",
    "effect",
    "caller_labels",
    "admission_required",
];

/// Closed SNP production-profile shape: the provisional shape
/// plus the declared runtime technology.
const SNP_PROFILE_FIELDS: &[&str] = &[
    "contract",
    "profile_id",
    "status",
    "evidence_class",
    "linux_commit",
    "architecture",
    "page_size",
    "transient_key",
    "source_files",
    "config_sha256",
    "btf_sha256",
    "object_sha256",
    "required_config",
    "required_btf",
    "hooks",
    "native_result",
    "effect",
    "caller_labels",
    "admission_required",
    "runtime_technology",
];

/// Declared runtime technology the SNP profile binds.
const SNP_RUNTIME_TECHNOLOGY: &str = "snp";

/// Closed profile bindings: the declared half of admission.
///
/// Empty hashes mean unbound (null in the document); admission
/// refuses unbound legs, so null is never a wildcard.
/// Binding status and evidence class are separate axes with
/// separate owners: admission requires the `admitted` status
/// word, while the evidence class grades the capture the
/// profile produces. An empty required technology means the
/// profile declares no runtime leg (provisional documents).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalProfileBinding {
    /// Declared profile id (always a known id when parsed).
    pub profile_id: String,
    /// Declared status word; admission requires `admitted`.
    pub status: String,
    /// Declared evidence class; grades captures, never admits.
    pub evidence_class: String,
    /// Declared runtime technology the host must show, or "".
    pub required_technology: String,
    /// Declared host architecture the bindings cover.
    pub architecture: String,
    /// Declared host page size the bindings cover.
    pub page_size: u64,
    /// True when the document carries caller labels.
    pub callers_admitted: bool,
    /// Bound config hash, or "" when null.
    pub config_sha256: String,
    /// Bound BTF hash, or "" when null.
    pub btf_sha256: String,
    /// Bound object hash, or "" when null.
    pub object_sha256: String,
}

/// Discovery failure: unreadable vs ill-formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalDiscoveryFailure {
    /// No readable document at the resolved path.
    Unavailable,
    /// A document that fails the closed candidate contract.
    Invalid,
}

/// Discover the profile bindings under `profiles_dir`.
///
/// No explicit selection resolves the provisional default; an
/// explicit known id resolves its own candidate file. Any
/// other explicit value resolves verbatim as a path, and
/// anything unreadable reads as unavailable. Default and
/// symbolic (by-id) selections check the document's id
/// against the resolved name, so a misplaced valid document
/// fails closed instead of changing the default or resolving
/// a named selection to the other profile; explicit paths
/// keep content-based identification. The returned bindings
/// are declarations only, never admission.
pub fn discover_journal_binding(
    profiles_dir: &str,
    explicit: &str,
    has_explicit: bool,
) -> Result<JournalProfileBinding, JournalDiscoveryFailure> {
    let mut path = format!("{profiles_dir}/journal-candidates/{JOURNAL_CANDIDATE_ID}.json");
    let mut expected: Option<&str> = Some(JOURNAL_CANDIDATE_ID);
    if has_explicit {
        if explicit == JOURNAL_CANDIDATE_ID || explicit == JOURNAL_SNP_ID {
            path = format!("{profiles_dir}/journal-candidates/{explicit}.json");
            expected = Some(explicit);
        } else {
            path = explicit.to_string();
            expected = None;
        }
    }
    let data = match read_host_file(&path, "journal candidate profile", 1048576) {
        Ok(data) => data,
        Err(_) => return Err(JournalDiscoveryFailure::Unavailable),
    };
    let binding = parse_journal_binding(&data)?;
    if let Some(want) = expected
        && binding.profile_id != want
    {
        return Err(JournalDiscoveryFailure::Invalid);
    }
    Ok(binding)
}

/// Parse one profile document into bindings.
///
/// The SNP 20-field shape parses first, then the provisional
/// 19-field shape; the two are mutually exclusive (the
/// runtime-technology field is present in exactly one), so
/// every document takes at most one arm and anything else is
/// invalid. Each arm requires no trailing bytes, the exact
/// contract/id/class/effect tuple, a non-empty architecture, a
/// present page size, and an object-shaped caller-labels map.
/// The status word and the nullable hashes pass through
/// verbatim for admission to judge against rebound evidence.
pub fn parse_journal_binding(
    data: &[u8],
) -> Result<JournalProfileBinding, JournalDiscoveryFailure> {
    if let Ok(binding) = parse_shaped_binding(data, SNP_PROFILE_FIELDS) {
        return Ok(binding);
    }
    parse_shaped_binding(data, PROFILE_FIELDS)
}

/// Parse one document against one closed shape.
fn parse_shaped_binding(
    data: &[u8],
    shape: &[&str],
) -> Result<JournalProfileBinding, JournalDiscoveryFailure> {
    let mut scan = Scanner::new(data);
    scan.skip_ws();
    let found = match fields(&mut scan, shape) {
        Ok(found) => found,
        Err(_) => return Err(JournalDiscoveryFailure::Invalid),
    };
    scan.skip_ws();
    if !scan.at_end() {
        return Err(JournalDiscoveryFailure::Invalid);
    }
    let contract = text(found["contract"], false);
    let profile_id = text(found["profile_id"], false);
    let status = text(found["status"], false);
    let evidence_class = text(found["evidence_class"], false);
    let architecture = text(found["architecture"], false);
    let effect = text(found["effect"], false);
    let (contract, profile_id, status, evidence_class, architecture, effect) = match (
        contract,
        profile_id,
        status,
        evidence_class,
        architecture,
        effect,
    ) {
        (
            Ok(contract),
            Ok(profile_id),
            Ok(status),
            Ok(evidence_class),
            Ok(architecture),
            Ok(effect),
        ) => (
            contract,
            profile_id,
            status,
            evidence_class,
            architecture,
            effect,
        ),
        _ => return Err(JournalDiscoveryFailure::Invalid),
    };
    if contract != "memveil-journal-profile/1" || effect != "request_only" {
        return Err(JournalDiscoveryFailure::Invalid);
    }
    // The id selects the shape: the SNP document carries the
    // admitted class and the declared runtime technology,
    // while the provisional document keeps its reviewed
    // class and declares no runtime leg. Shape exclusivity
    // comes from the closed field lists above (a cross-shaped
    // document matches neither arm), so this branch only
    // checks the per-id class tuple.
    let required_technology = if profile_id == JOURNAL_SNP_ID {
        if evidence_class != "admitted" {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        let technology = match found.get("runtime_technology") {
            Some(span) => match text(span, false) {
                Ok(technology) => technology,
                Err(_) => return Err(JournalDiscoveryFailure::Invalid),
            },
            None => return Err(JournalDiscoveryFailure::Invalid),
        };
        if technology != SNP_RUNTIME_TECHNOLOGY {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        technology
    } else if profile_id == JOURNAL_CANDIDATE_ID {
        if evidence_class != "source_reviewed_provisional"
            || found.contains_key("runtime_technology")
        {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        String::new()
    } else {
        return Err(JournalDiscoveryFailure::Invalid);
    };
    if architecture.is_empty() {
        return Err(JournalDiscoveryFailure::Invalid);
    }
    let page_size = match uint(found["page_size"]) {
        Ok(size) if size.has => size.value,
        _ => return Err(JournalDiscoveryFailure::Invalid),
    };
    let config_sha256 = match text(found["config_sha256"], true) {
        Ok(value) => value,
        Err(_) => return Err(JournalDiscoveryFailure::Invalid),
    };
    let btf_sha256 = match text(found["btf_sha256"], true) {
        Ok(value) => value,
        Err(_) => return Err(JournalDiscoveryFailure::Invalid),
    };
    let object_sha256 = match text(found["object_sha256"], true) {
        Ok(value) => value,
        Err(_) => return Err(JournalDiscoveryFailure::Invalid),
    };
    let mut labels = Scanner::new(found["caller_labels"]);
    labels.skip_ws();
    if labels.begin_object("journal").is_err() {
        return Err(JournalDiscoveryFailure::Invalid);
    }
    let callers_admitted = match object_is_empty(&mut labels, "journal") {
        Ok(empty) => !empty,
        Err(_) => return Err(JournalDiscoveryFailure::Invalid),
    };
    Ok(JournalProfileBinding {
        profile_id: profile_id.clone(),
        status,
        evidence_class,
        required_technology,
        architecture,
        page_size,
        callers_admitted,
        config_sha256,
        btf_sha256,
        object_sha256,
    })
}
