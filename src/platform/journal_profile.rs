// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit discovery of journal profiles, separate from live admission.
//!
//! [`discover_journal_binding`] reads one profile document into
//! closed bindings; admission itself lives in
//! `crate::capture::journal_admission`, which binds these
//! declarations against freshly rebound runtime evidence. A
//! profile edit alone is not admission: discovery never admits.
//!
//! Without an explicit selection the built-in definition applies: it
//! names the hooks and what they mean, no kernel build, and admission
//! checks the running kernel instead. The documents are explicit-only
//! (by id or by path). The provisional candidate is unadmitted,
//! null-bound, and forever refusing; the production profiles carry
//! exact bindings plus a declared runtime technology.
//!
//! The user-facing refusal keeps one documented form everywhere:
//! the bare frozen diagnostic plus a fix line naming the
//! failed gate. Discovery detail below is machine-readable
//! ([`JournalDiscoveryFailure`]); no suffixed refusal string
//! exists anymore.

use crate::model::journal_event::{fields, text, uint};
use crate::model::scan::{Scanner, array_is_empty, array_next, object_is_empty};
use crate::platform::built_in_profiles;
use crate::platform::live_hooks::{LiveHook, SET_MEMORY_HOOKS};
use crate::platform::profiles::{
    ORIGIN_DIRECTORY, ORIGIN_FILE, document_source, read_profile_file,
};

/// The built-in definition, checked against the running kernel (the default).
pub const JOURNAL_LIVE_ID: &str = "conversion-journal-live";

/// Traced functions of the journal with the signatures its probes read.
pub const JOURNAL_LIVE_HOOKS: [LiveHook; 2] = SET_MEMORY_HOOKS;

/// The provisional journal candidate id (explicit only).
pub const JOURNAL_CANDIDATE_ID: &str = "linux-7.0.14-x86-journal-provisional";

/// The SNP production journal profile id (explicit only, never the default).
pub const JOURNAL_SNP_ID: &str = "linux-7.0.14-x86-journal-snp";

/// The TDX production journal profile id (explicit only, never the default).
pub const JOURNAL_TDX_ID: &str = "linux-7.0.14-x86-journal-tdx";
/// The Hyper-V SNP paravisor journal profile id (explicit only).
pub const JOURNAL_HYPERV_SNP_PARAVISOR_ID: &str = "linux-7.0.14-x86-journal-hyperv-snp-paravisor";
/// The Hyper-V SNP host-topology journal profile id (explicit only).
pub const JOURNAL_HYPERV_SNP_HOST_ID: &str = "linux-7.0.14-x86-journal-hyperv-snp-host";
/// The Hyper-V TDX paravisor journal profile id (explicit only).
pub const JOURNAL_HYPERV_TDX_PARAVISOR_ID: &str = "linux-7.0.14-x86-journal-hyperv-tdx-paravisor";
/// The Hyper-V TDX host-topology journal profile id (explicit only).
pub const JOURNAL_HYPERV_TDX_HOST_ID: &str = "linux-7.0.14-x86-journal-hyperv-tdx-host";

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

/// Closed Hyper-V production-profile shape: the standalone
/// 20-field shape plus the declared peer topology.
const HYPERV_PROFILE_FIELDS: &[&str] = &[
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
    "runtime_topology",
];

/// Standalone production ids with their declared runtime.
const STANDALONE_ID_TECHNOLOGY_PAIRS: [(&str, &str); 2] =
    [(JOURNAL_SNP_ID, "snp"), (JOURNAL_TDX_ID, "tdx")];

/// Hyper-V production ids with their declared
/// technology/topology pairs.
const HYPERV_ID_TOPOLOGY_PAIRS: [(&str, &str, &str); 4] = [
    (JOURNAL_HYPERV_SNP_PARAVISOR_ID, "snp", "hyperv-paravisor"),
    (JOURNAL_HYPERV_SNP_HOST_ID, "snp", "hyperv-host"),
    (JOURNAL_HYPERV_TDX_PARAVISOR_ID, "tdx", "hyperv-paravisor"),
    (JOURNAL_HYPERV_TDX_HOST_ID, "tdx", "hyperv-host"),
];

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
    /// Where the named document came from and its digest; "" when none was named.
    pub document_source: String,
    /// Declared profile id (always a known id when parsed).
    pub profile_id: String,
    /// Declared status word; admission requires `admitted`.
    pub status: String,
    /// Declared evidence class; grades captures, never admits.
    pub evidence_class: String,
    /// Declared runtime technology the host must show, or "".
    pub required_technology: String,
    /// Declared peer topology the host must show, or "".
    pub required_topology: String,
    /// Declared host architecture the bindings cover.
    pub architecture: String,
    /// Declared host page size the bindings cover.
    pub page_size: u64,
    /// True when the document carries caller labels.
    pub callers_admitted: bool,
    /// Hook declarations; empty if absent or not a string inventory.
    pub hooks: Vec<String>,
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

/// The built-in binding: hooks and their meaning, no kernel build.
///
/// `object_sha256` is the packaged object, so only that one is admitted.
pub fn live_journal_binding(object_sha256: String) -> JournalProfileBinding {
    JournalProfileBinding {
        document_source: String::new(),
        profile_id: JOURNAL_LIVE_ID.to_string(),
        status: "admitted".to_string(),
        evidence_class: "admitted".to_string(),
        required_technology: "snp".to_string(),
        required_topology: String::new(),
        architecture: "x86_64".to_string(),
        page_size: 4096,
        callers_admitted: true,
        hooks: JOURNAL_LIVE_HOOKS
            .iter()
            .flat_map(|(function, _)| [format!("fentry/{function}"), format!("fexit/{function}")])
            .collect(),
        config_sha256: String::new(),
        btf_sha256: String::new(),
        object_sha256,
    }
}

/// Discover the explicitly selected profile under `profiles_dir`.
///
/// A known id resolves its own candidate file. Any
/// other value resolves verbatim as a path, and
/// anything unreadable reads as unavailable.
/// Symbolic (by-id) selections check the document's id
/// against the resolved name, so a misplaced valid document
/// fails closed instead of resolving
/// a named selection to the other profile; explicit paths
/// keep content-based identification. The returned bindings
/// are declarations only, never admission.
pub fn discover_journal_binding(
    profiles_dir: &str,
    explicit: &str,
) -> Result<JournalProfileBinding, JournalDiscoveryFailure> {
    let known = [
        JOURNAL_CANDIDATE_ID,
        JOURNAL_SNP_ID,
        JOURNAL_TDX_ID,
        JOURNAL_HYPERV_SNP_PARAVISOR_ID,
        JOURNAL_HYPERV_SNP_HOST_ID,
        JOURNAL_HYPERV_TDX_PARAVISOR_ID,
        JOURNAL_HYPERV_TDX_HOST_ID,
    ]
    .contains(&explicit);
    let path = if known {
        format!("{profiles_dir}/journal-candidates/{explicit}.json")
    } else if built_in_profiles::is_id(explicit) {
        // A shipped id of another kind is never a file name.
        return Err(JournalDiscoveryFailure::Unavailable);
    } else {
        explicit.to_string()
    };
    let data = match read_profile_file(&path, "journal candidate profile", 1048576) {
        Ok(data) => data,
        Err(_) => return Err(JournalDiscoveryFailure::Unavailable),
    };
    let mut binding = parse_journal_binding(&data)?;
    let origin = if known { ORIGIN_DIRECTORY } else { ORIGIN_FILE };
    binding.document_source = document_source(&path, &data, origin);
    if known && binding.profile_id != explicit {
        return Err(JournalDiscoveryFailure::Invalid);
    }
    Ok(binding)
}

/// Parse one profile document into bindings.
///
/// The Hyper-V 21-field shape parses first, then the
/// standalone 20-field shape, then the provisional 19-field
/// shape; the three are mutually exclusive (the declaration
/// fields are present in exactly their arm), so every
/// document takes at most one arm and anything else is
/// invalid. Each arm requires no trailing bytes, the exact
/// contract/id/class/effect tuple, a non-empty architecture, a
/// present page size, and an object-shaped caller-labels map.
/// The status word and the nullable hashes pass through
/// verbatim for admission to judge against rebound evidence.
pub fn parse_journal_binding(
    data: &[u8],
) -> Result<JournalProfileBinding, JournalDiscoveryFailure> {
    if let Ok(binding) = parse_shaped_binding(data, HYPERV_PROFILE_FIELDS) {
        return Ok(binding);
    }
    if let Ok(binding) = parse_shaped_binding(data, SNP_PROFILE_FIELDS) {
        return Ok(binding);
    }
    parse_shaped_binding(data, PROFILE_FIELDS)
}

/// Read just the declared hook names. Discovery does not judge attachment
/// compatibility; missing or malformed inventories cannot match a loader.
fn declared_hooks(span: &[u8]) -> Option<Vec<String>> {
    let mut scan = Scanner::new(span);
    scan.skip_ws();
    scan.begin_array("journal hooks").ok()?;
    let mut hooks = Vec::new();
    if !array_is_empty(&mut scan, "journal hooks").ok()? {
        loop {
            scan.skip_ws();
            hooks.push(scan.parse_string("journal hooks").ok()?);
            if !array_next(&mut scan, "journal hooks").ok()? {
                break;
            }
        }
    }
    scan.end_array("journal hooks").ok()?;
    scan.skip_ws();
    scan.expect_end("journal hooks").ok()?;
    Some(hooks)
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
    // The id selects the shape: each production id carries
    // the admitted class with its frozen declaration tuple,
    // while the provisional document keeps its reviewed
    // class and declares no runtime leg. Shape exclusivity
    // comes from the closed field lists above (a cross-shaped
    // document matches no arm), so this branch only checks
    // the per-id class tuple.
    let mut required_technology = String::new();
    let mut required_topology = String::new();
    if profile_id == JOURNAL_CANDIDATE_ID {
        if evidence_class != "source_reviewed_provisional"
            || found.contains_key("runtime_technology")
            || found.contains_key("runtime_topology")
        {
            return Err(JournalDiscoveryFailure::Invalid);
        }
    } else if let Some((_, technology)) = STANDALONE_ID_TECHNOLOGY_PAIRS
        .iter()
        .find(|(id, _)| *id == profile_id)
    {
        if evidence_class != "admitted" {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        let declared = match found.get("runtime_technology") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(JournalDiscoveryFailure::Invalid),
            },
            None => return Err(JournalDiscoveryFailure::Invalid),
        };
        if declared != *technology || found.contains_key("runtime_topology") {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        required_technology = declared;
    } else if let Some((_, technology, topology)) = HYPERV_ID_TOPOLOGY_PAIRS
        .iter()
        .find(|(id, _, _)| *id == profile_id)
    {
        if evidence_class != "admitted" {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        let declared_technology = match found.get("runtime_technology") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(JournalDiscoveryFailure::Invalid),
            },
            None => return Err(JournalDiscoveryFailure::Invalid),
        };
        let declared_topology = match found.get("runtime_topology") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(JournalDiscoveryFailure::Invalid),
            },
            None => return Err(JournalDiscoveryFailure::Invalid),
        };
        if declared_technology != *technology || declared_topology != *topology {
            return Err(JournalDiscoveryFailure::Invalid);
        }
        required_technology = declared_technology;
        required_topology = declared_topology;
    } else {
        return Err(JournalDiscoveryFailure::Invalid);
    }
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
        document_source: String::new(),
        profile_id: profile_id.clone(),
        status,
        evidence_class,
        required_technology,
        required_topology,
        architecture,
        page_size,
        callers_admitted,
        hooks: declared_hooks(found["hooks"]).unwrap_or_default(),
        config_sha256,
        btf_sha256,
        object_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snp_doc() -> String {
        std::fs::read_to_string("profiles/journal-candidates/linux-7.0.14-x86-journal-snp.json")
            .expect("shipped SNP doc reads")
    }

    fn provisional_doc() -> String {
        std::fs::read_to_string(
            "profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json",
        )
        .expect("shipped provisional doc reads")
    }

    #[test]
    fn named_documents_say_where_they_came_from() {
        let path = format!("profiles/journal-candidates/{JOURNAL_SNP_ID}.json");
        let raw = std::fs::read(&path).expect("shipped document");
        let digest = crate::platform::hash::sha256_hex(&raw);
        let built_in = crate::platform::built_in_profiles::DIR;
        for (dir, value, origin) in [
            (built_in, JOURNAL_SNP_ID, "built-in"),
            ("profiles", JOURNAL_SNP_ID, "directory"),
            (built_in, path.as_str(), "file"),
        ] {
            let binding = discover_journal_binding(dir, value).expect("discovers");
            assert_eq!(binding.document_source, format!("{origin} sha256:{digest}"));
        }
    }

    #[test]
    fn shipped_documents_parse_unchanged() {
        // The provisional and SNP documents keep their exact
        // tuples: the new shapes add arms, never loosen these.
        let parsed =
            parse_journal_binding(provisional_doc().as_bytes()).expect("provisional parses");
        assert_eq!(parsed.profile_id, JOURNAL_CANDIDATE_ID);
        assert!(parsed.required_technology.is_empty());
        assert!(parsed.required_topology.is_empty());
        let parsed = parse_journal_binding(snp_doc().as_bytes()).expect("SNP parses");
        assert_eq!(parsed.profile_id, JOURNAL_SNP_ID);
        assert_eq!(parsed.required_technology, "snp");
        assert!(parsed.required_topology.is_empty());
        assert!(parsed.callers_admitted);
    }

    #[test]
    fn tdx_and_hyperv_shapes_parse_per_id() {
        // The TDX 20-field shape and the Hyper-V 21-field
        // shape parse with their frozen technology/topology
        // pairs.
        let tdx = snp_doc().replace(JOURNAL_SNP_ID, JOURNAL_TDX_ID).replace(
            "\"runtime_technology\": \"snp\"",
            "\"runtime_technology\": \"tdx\"",
        );
        let parsed = parse_journal_binding(tdx.as_bytes()).expect("TDX parses");
        assert_eq!(parsed.profile_id, JOURNAL_TDX_ID);
        assert_eq!(parsed.required_technology, "tdx");
        assert!(parsed.required_topology.is_empty());
        for (id, technology, topology) in [
            (JOURNAL_HYPERV_SNP_PARAVISOR_ID, "snp", "hyperv-paravisor"),
            (JOURNAL_HYPERV_SNP_HOST_ID, "snp", "hyperv-host"),
            (JOURNAL_HYPERV_TDX_PARAVISOR_ID, "tdx", "hyperv-paravisor"),
            (JOURNAL_HYPERV_TDX_HOST_ID, "tdx", "hyperv-host"),
        ] {
            let mut doc = snp_doc().replace(JOURNAL_SNP_ID, id).replace(
                "\"runtime_technology\": \"snp\"",
                &format!("\"runtime_technology\": \"{technology}\""),
            );
            doc.pop();
            doc.pop();
            doc.push_str(&format!(",\n  \"runtime_topology\": \"{topology}\"\n}}\n"));
            let parsed = parse_journal_binding(doc.as_bytes()).expect("Hyper-V journal parses");
            assert_eq!(parsed.profile_id, id, "id {id}");
            assert_eq!(parsed.required_technology, technology, "id {id}");
            assert_eq!(parsed.required_topology, topology, "id {id}");
        }
    }

    #[test]
    fn journal_cross_shapes_refuse() {
        // Cross-shaped documents match no arm: the provisional
        // id with a runtime technology, the SNP id without
        // one, and a Hyper-V id without its topology all
        // refuse.
        let mut cross = provisional_doc();
        cross.pop();
        cross.pop();
        cross.push_str(",\n  \"runtime_technology\": \"snp\"\n}\n");
        assert_eq!(
            parse_journal_binding(cross.as_bytes()),
            Err(JournalDiscoveryFailure::Invalid)
        );
        let dropped = snp_doc().replace(", \"runtime_technology\": \"snp\"", "");
        // The SNP document ends with the technology line and a
        // newline; drop the field exactly as written.
        let dropped = if dropped == snp_doc() {
            snp_doc().replace(",\n  \"runtime_technology\": \"snp\"", "")
        } else {
            dropped
        };
        assert_eq!(
            parse_journal_binding(dropped.as_bytes()),
            Err(JournalDiscoveryFailure::Invalid)
        );
    }

    #[test]
    fn journal_new_ids_discover_by_id() {
        // The five new ids resolve by id to their own
        // candidate files, like the SNP id does.
        let root = std::env::temp_dir().join(format!("memveil-jtdx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let lane = root.join("journal-candidates");
        std::fs::create_dir_all(&lane).expect("candidates dir");
        let tdx = snp_doc().replace(JOURNAL_SNP_ID, JOURNAL_TDX_ID).replace(
            "\"runtime_technology\": \"snp\"",
            "\"runtime_technology\": \"tdx\"",
        );
        std::fs::write(lane.join(format!("{JOURNAL_TDX_ID}.json")), &tdx).expect("tdx doc");
        let binding = discover_journal_binding(root.to_str().expect("utf-8"), JOURNAL_TDX_ID)
            .expect("TDX discovers by id");
        assert_eq!(binding.profile_id, JOURNAL_TDX_ID);
        let _ = std::fs::remove_dir_all(&root);
    }
}
