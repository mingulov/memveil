// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit discovery of host-interface profiles, separate from live admission.
//!
//! [`discover_host_binding`] reads one profile document into
//! closed bindings; admission itself lives in
//! `crate::capture::host`, which binds these declarations
//! against freshly rebound runtime evidence. A profile edit
//! alone is not admission: discovery never admits.
//!
//! Seven candidates exist. The provisional candidate is the
//! default (no explicit selection): unadmitted, null-bound,
//! and forever refusing. The six production profiles are
//! explicit-only (by id or by path) and carry exact bindings
//! plus a declared runtime technology, a declared peer
//! topology, one eBPF bin, and the admitted source set.
//! Discovery resolves any of them; admission decides.
//!
//! The user-facing refusal keeps one documented form everywhere:
//! the bare frozen diagnostic plus a fix line naming the
//! failed gate. Discovery detail below is machine-readable
//! ([`HostDiscoveryFailure`]).

use crate::model::journal_event::{fields, text, uint};
use crate::model::scan::{Scanner, array_next};
use crate::model::validate::ValidationError;
use crate::platform::built_in_profiles;
use crate::platform::profiles::{
    ORIGIN_DIRECTORY, ORIGIN_FILE, document_source, read_profile_file,
};

/// The built-in SNP binding used when no profile is named.
pub const HOST_LIVE_ID: &str = "host-interfaces-live";
/// The provisional host candidate id.
pub const HOST_CANDIDATE_ID: &str = "linux-7.0.14-x86-host-provisional";
/// The standalone SNP host profile id (explicit only, never the default).
pub const HOST_SNP_ID: &str = "linux-7.0.14-x86-host-snp";
/// The standalone TDX host profile id (explicit only, never the default).
pub const HOST_TDX_ID: &str = "linux-7.0.14-x86-host-tdx";
/// The Hyper-V SNP paravisor host profile id (explicit only).
pub const HOST_HYPERV_SNP_PARAVISOR_ID: &str = "linux-7.0.14-x86-host-hyperv-snp-paravisor";
/// The Hyper-V SNP host-topology profile id (explicit only).
pub const HOST_HYPERV_SNP_HOST_ID: &str = "linux-7.0.14-x86-host-hyperv-snp-host";
/// The Hyper-V TDX paravisor host profile id (explicit only).
pub const HOST_HYPERV_TDX_PARAVISOR_ID: &str = "linux-7.0.14-x86-host-hyperv-tdx-paravisor";
/// The Hyper-V TDX host-topology profile id (explicit only).
pub const HOST_HYPERV_TDX_HOST_ID: &str = "linux-7.0.14-x86-host-hyperv-tdx-host";

/// Closed profile bindings: the declared half of admission.
///
/// Empty hashes mean unbound (null in the document); admission
/// refuses unbound legs, so null is never a wildcard.
/// Binding status and evidence class are separate axes with
/// separate owners: admission requires the `admitted` status
/// word, while the evidence class grades the capture the
/// profile produces. An empty required technology or topology
/// means the profile declares no such leg (provisional and
/// standalone documents).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostProfileBinding {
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
    /// Bound config hash, or "" when null.
    pub config_sha256: String,
    /// Bound BTF hash, or "" when null.
    pub btf_sha256: String,
    /// Bound object hash, or "" when null.
    pub object_sha256: String,
    /// The one eBPF bin this profile admits, or "".
    pub host_bin: String,
    /// Admitted source ids in catalog order.
    pub host_sources: Vec<String>,
}

/// Discovery failure: unreadable vs ill-formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDiscoveryFailure {
    /// No readable document at the resolved path.
    Unavailable,
    /// A document that fails the closed candidate contract.
    Invalid,
}

/// True for the seven known host candidate ids.
fn known_host_id(explicit: &str) -> bool {
    explicit == HOST_CANDIDATE_ID
        || explicit == HOST_SNP_ID
        || explicit == HOST_TDX_ID
        || explicit == HOST_HYPERV_SNP_PARAVISOR_ID
        || explicit == HOST_HYPERV_SNP_HOST_ID
        || explicit == HOST_HYPERV_TDX_PARAVISOR_ID
        || explicit == HOST_HYPERV_TDX_HOST_ID
}

/// The built-in SNP binding: live checks stand in for the config and BTF hashes.
pub fn live_host_binding(object_sha256: String) -> HostProfileBinding {
    HostProfileBinding {
        document_source: String::new(),
        profile_id: HOST_LIVE_ID.to_string(),
        status: "admitted".to_string(),
        evidence_class: "admitted".to_string(),
        required_technology: "snp".to_string(),
        required_topology: String::new(),
        architecture: "x86_64".to_string(),
        page_size: 4096,
        config_sha256: String::new(),
        btf_sha256: String::new(),
        object_sha256,
        host_bin: "host-ghcb".to_string(),
        host_sources: vec!["ghcb-exceptions".to_string()],
    }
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
/// a named selection to another profile; explicit paths
/// keep content-based identification. The returned bindings
/// are declarations only, never admission.
pub fn discover_host_binding(
    profiles_dir: &str,
    explicit: &str,
    has_explicit: bool,
) -> Result<HostProfileBinding, HostDiscoveryFailure> {
    let mut path = format!("{profiles_dir}/host-candidates/{HOST_CANDIDATE_ID}.json");
    let mut expected: Option<&str> = Some(HOST_CANDIDATE_ID);
    if has_explicit {
        if known_host_id(explicit) {
            path = format!("{profiles_dir}/host-candidates/{explicit}.json");
            expected = Some(explicit);
        } else if built_in_profiles::is_id(explicit) {
            // A shipped id of another kind is never a file name.
            return Err(HostDiscoveryFailure::Unavailable);
        } else {
            path = explicit.to_string();
            expected = None;
        }
    }
    let data = match read_profile_file(&path, "host candidate profile", 1048576) {
        Ok(data) => data,
        Err(_) => return Err(HostDiscoveryFailure::Unavailable),
    };
    let mut binding = parse_host_binding(&data)?;
    let origin = if expected.is_some() {
        ORIGIN_DIRECTORY
    } else {
        ORIGIN_FILE
    };
    binding.document_source = document_source(&path, &data, origin);
    if let Some(want) = expected
        && binding.profile_id != want
    {
        return Err(HostDiscoveryFailure::Invalid);
    }
    Ok(binding)
}

/// The provisional 18-field shape: no runtime declaration.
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
    "admission_required",
];

/// The standalone 21-field shape: the provisional 18 plus
/// the technology, bin, and source declarations.
const STANDALONE_PROFILE_FIELDS: &[&str] = &[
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
    "admission_required",
    "runtime_technology",
    "host_bin",
    "host_sources",
];

/// The Hyper-V 22-field shape: the standalone 21 plus the
/// declared peer topology.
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
    "admission_required",
    "runtime_technology",
    "runtime_topology",
    "host_bin",
    "host_sources",
];

/// Frozen hook strings of the SNP bin.
const SNP_HOOKS: [&str; 2] = ["fentry/sev_es_ghcb_hv_call", "fexit/sev_es_ghcb_hv_call"];

/// Frozen hook strings of the TDX bin.
const TDX_HOOKS: [&str; 5] = [
    "fentry/tdx_enc_status_change_prepare",
    "fexit/tdx_enc_status_change_prepare",
    "fentry/tdx_enc_status_change_finish",
    "fexit/tdx_enc_status_change_finish",
    "fexit/tdx_handle_virt_exception",
];

/// Frozen hook strings of the VMBus bin, in aux order.
const VMBUS_HOOKS: [&str; 17] = [
    "hyperv:vmbus_onoffer",
    "hyperv:vmbus_onoffer_rescind",
    "hyperv:vmbus_open",
    "hyperv:vmbus_onopen_result",
    "hyperv:vmbus_close_internal",
    "hyperv:vmbus_release_relid",
    "hyperv:vmbus_establish_gpadl_header",
    "hyperv:vmbus_establish_gpadl_body",
    "hyperv:vmbus_ongpadl_created",
    "hyperv:vmbus_teardown_gpadl",
    "hyperv:vmbus_ongpadl_torndown",
    "hyperv:vmbus_negotiate_version",
    "hyperv:vmbus_onversion_response",
    "hyperv:vmbus_request_offers",
    "hyperv:vmbus_send_modifychannel",
    "hyperv:vmbus_onmodifychannel_response",
    "hyperv:vmbus_send_tl_connect_request",
];

/// One standalone production id with its frozen
/// technology/bin/sources/hooks tuple.
type StandaloneTuple = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

/// Standalone production ids with their frozen tuples.
const STANDALONE_ID_TUPLES: [StandaloneTuple; 2] = [
    (
        HOST_SNP_ID,
        "snp",
        "host-ghcb",
        &["ghcb-exceptions"],
        &SNP_HOOKS,
    ),
    (
        HOST_TDX_ID,
        "tdx",
        "host-tdx",
        &["tdx-conversions", "tdx-ve-metadata"],
        &TDX_HOOKS,
    ),
];

/// Hyper-V production ids with their frozen
/// technology/topology/bin/sources tuples. All four share
/// the VMBus bin, source, and hook list.
const HYPERV_ID_TUPLES: [(&str, &str, &str); 4] = [
    (HOST_HYPERV_SNP_PARAVISOR_ID, "snp", "hyperv-paravisor"),
    (HOST_HYPERV_SNP_HOST_ID, "snp", "hyperv-host"),
    (HOST_HYPERV_TDX_PARAVISOR_ID, "tdx", "hyperv-paravisor"),
    (HOST_HYPERV_TDX_HOST_ID, "tdx", "hyperv-host"),
];

/// Parse one JSON string array into its items.
fn string_array(span: &[u8]) -> Result<Vec<String>, ValidationError> {
    let mut scan = Scanner::new(span);
    scan.skip_ws();
    scan.begin_array("host")?;
    let mut out = Vec::new();
    scan.skip_ws();
    if scan.peek("host")? == b']' {
        scan.end_array("host")?;
        scan.skip_ws();
        scan.expect_end("host")?;
        return Ok(out);
    }
    loop {
        scan.skip_ws();
        out.push(scan.parse_string("host")?);
        if !array_next(&mut scan, "host")? {
            break;
        }
    }
    scan.end_array("host")?;
    scan.skip_ws();
    scan.expect_end("host")?;
    Ok(out)
}

/// Parse one profile document into bindings.
///
/// The Hyper-V 22-field shape parses first, then the
/// standalone 21-field shape, then the provisional 18-field
/// shape; the three are mutually exclusive, so every
/// document takes at most one arm and anything else is
/// invalid. Each arm requires no trailing bytes, the exact
/// contract/id/class/effect tuple, a non-empty
/// architecture, a present page size, and the id's frozen
/// hook list. The status word and the nullable hashes pass
/// through verbatim for admission to judge.
pub fn parse_host_binding(data: &[u8]) -> Result<HostProfileBinding, HostDiscoveryFailure> {
    if let Ok(binding) = parse_shaped_binding(data, HYPERV_PROFILE_FIELDS) {
        return Ok(binding);
    }
    if let Ok(binding) = parse_shaped_binding(data, STANDALONE_PROFILE_FIELDS) {
        return Ok(binding);
    }
    parse_shaped_binding(data, PROFILE_FIELDS)
}

/// Parse one document against one closed shape.
fn parse_shaped_binding(
    data: &[u8],
    shape: &[&str],
) -> Result<HostProfileBinding, HostDiscoveryFailure> {
    let mut scan = Scanner::new(data);
    scan.skip_ws();
    let found = match fields(&mut scan, shape) {
        Ok(found) => found,
        Err(_) => return Err(HostDiscoveryFailure::Invalid),
    };
    scan.skip_ws();
    if !scan.at_end() {
        return Err(HostDiscoveryFailure::Invalid);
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
        _ => return Err(HostDiscoveryFailure::Invalid),
    };
    if contract != "memveil-host-profile/1" || effect != "request_only" {
        return Err(HostDiscoveryFailure::Invalid);
    }
    // The id selects the shape: each production id carries
    // the admitted class with its frozen tuple, while the
    // provisional document keeps its reviewed class, an
    // empty hook list, and no declarations. Shape
    // exclusivity comes from the closed field lists above,
    // so this branch only checks the per-id tuples.
    let mut required_technology = String::new();
    let mut required_topology = String::new();
    let mut host_bin = String::new();
    let mut host_sources: Vec<String> = Vec::new();
    if profile_id == HOST_CANDIDATE_ID {
        if evidence_class != "source_reviewed_provisional"
            || found.contains_key("runtime_technology")
            || found.contains_key("runtime_topology")
            || found.contains_key("host_bin")
            || found.contains_key("host_sources")
        {
            return Err(HostDiscoveryFailure::Invalid);
        }
    } else if let Some((_, technology, bin, sources, hooks)) = STANDALONE_ID_TUPLES
        .iter()
        .find(|(id, _, _, _, _)| *id == profile_id)
    {
        if evidence_class != "admitted" {
            return Err(HostDiscoveryFailure::Invalid);
        }
        let declared = match found.get("runtime_technology") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        let declared_bin = match found.get("host_bin") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        let declared_sources = match found.get("host_sources") {
            Some(span) => match string_array(span) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        if declared != *technology
            || declared_bin != *bin
            || declared_sources.as_slice()
                != sources
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .as_slice()
            || found.contains_key("runtime_topology")
        {
            return Err(HostDiscoveryFailure::Invalid);
        }
        required_technology = declared;
        host_bin = declared_bin;
        host_sources = declared_sources;
        check_hooks(&found, hooks)?;
    } else if let Some((_, technology, topology)) =
        HYPERV_ID_TUPLES.iter().find(|(id, _, _)| *id == profile_id)
    {
        if evidence_class != "admitted" {
            return Err(HostDiscoveryFailure::Invalid);
        }
        let declared = match found.get("runtime_technology") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        let declared_topology = match found.get("runtime_topology") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        let declared_bin = match found.get("host_bin") {
            Some(span) => match text(span, false) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        let declared_sources = match found.get("host_sources") {
            Some(span) => match string_array(span) {
                Ok(declared) => declared,
                Err(_) => return Err(HostDiscoveryFailure::Invalid),
            },
            None => return Err(HostDiscoveryFailure::Invalid),
        };
        if declared != *technology
            || declared_topology != *topology
            || declared_bin != "host-vmbus"
            || declared_sources != ["vmbus-channels".to_string()]
        {
            return Err(HostDiscoveryFailure::Invalid);
        }
        required_technology = declared;
        required_topology = declared_topology;
        host_bin = declared_bin;
        host_sources = declared_sources;
        check_hooks(&found, &VMBUS_HOOKS)?;
    } else {
        return Err(HostDiscoveryFailure::Invalid);
    }
    if architecture.is_empty() {
        return Err(HostDiscoveryFailure::Invalid);
    }
    let page_size = match uint(found["page_size"]) {
        Ok(size) if size.has => size.value,
        _ => return Err(HostDiscoveryFailure::Invalid),
    };
    let config_sha256 = match text(found["config_sha256"], true) {
        Ok(value) => value,
        Err(_) => return Err(HostDiscoveryFailure::Invalid),
    };
    let btf_sha256 = match text(found["btf_sha256"], true) {
        Ok(value) => value,
        Err(_) => return Err(HostDiscoveryFailure::Invalid),
    };
    let object_sha256 = match text(found["object_sha256"], true) {
        Ok(value) => value,
        Err(_) => return Err(HostDiscoveryFailure::Invalid),
    };
    let hooks = match string_array(found["hooks"]) {
        Ok(hooks) => hooks,
        Err(_) => return Err(HostDiscoveryFailure::Invalid),
    };
    if profile_id == HOST_CANDIDATE_ID && !hooks.is_empty() {
        return Err(HostDiscoveryFailure::Invalid);
    }
    Ok(HostProfileBinding {
        document_source: String::new(),
        profile_id,
        status,
        evidence_class,
        required_technology,
        required_topology,
        architecture,
        page_size,
        config_sha256,
        btf_sha256,
        object_sha256,
        host_bin,
        host_sources,
    })
}

/// Check the hooks array against the id's frozen list.
fn check_hooks(
    found: &std::collections::HashMap<String, &[u8]>,
    frozen: &[&str],
) -> Result<(), HostDiscoveryFailure> {
    let hooks = match string_array(found["hooks"]) {
        Ok(hooks) => hooks,
        Err(_) => return Err(HostDiscoveryFailure::Invalid),
    };
    let frozen: Vec<String> = frozen.iter().map(|s| s.to_string()).collect();
    if hooks != frozen {
        return Err(HostDiscoveryFailure::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "458c6079fc1d41d564c37679c8ace02cd83ee817";

    fn common(id: &str, status: &str, class: &str, hooks: &str) -> String {
        format!(
            "\"contract\": \"memveil-host-profile/1\", \
             \"profile_id\": \"{id}\", \
             \"status\": \"{status}\", \
             \"evidence_class\": \"{class}\", \
             \"linux_commit\": \"{COMMIT}\", \
             \"architecture\": \"x86_64\", \
             \"page_size\": \"4096\", \
             \"transient_key\": {{ \
               \"fields\": [\"current_task_pointer\", \"start_boottime\", \"window_epoch\", \"nesting_depth\"], \
               \"helper\": \"bpf_get_current_task_btf\", \
               \"btf_field\": \"task_struct.start_boottime:u64\", \
               \"read\": \"bounded CO-RE u64 read; error refuses pairing\", \
               \"persistence\": \"none; bounded BPF memory only\", \
               \"loss_rule\": \"matching tokens do not prove correlation when callback detection is unproved\" \
             }}, \
             \"source_files\": [{{\"path\": \"arch/x86/coco/sev/vc-shared.c\", \"sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}], \
             \"config_sha256\": null, \
             \"btf_sha256\": null, \
             \"object_sha256\": null, \
             \"required_config\": [\"CONFIG_X86_64=y\"], \
             \"required_btf\": \"frozen prototype prose\", \
             \"hooks\": [{hooks}], \
             \"native_result\": \"native result prose\", \
             \"effect\": \"request_only\", \
             \"admission_required\": [\"exact_config_btf_object\"]"
        )
    }

    fn provisional_doc() -> String {
        format!(
            "{{{}}}",
            common(
                HOST_CANDIDATE_ID,
                "unadmitted",
                "source_reviewed_provisional",
                ""
            )
        )
    }

    fn snp_doc() -> String {
        format!(
            "{{{}, \
              \"runtime_technology\": \"snp\", \
              \"host_bin\": \"host-ghcb\", \
              \"host_sources\": [\"ghcb-exceptions\"]}}",
            common(
                HOST_SNP_ID,
                "admitted",
                "admitted",
                "\"fentry/sev_es_ghcb_hv_call\", \"fexit/sev_es_ghcb_hv_call\""
            )
        )
    }

    fn tdx_doc() -> String {
        format!(
            "{{{}, \
              \"runtime_technology\": \"tdx\", \
              \"host_bin\": \"host-tdx\", \
              \"host_sources\": [\"tdx-conversions\", \"tdx-ve-metadata\"]}}",
            common(
                HOST_TDX_ID,
                "admitted",
                "admitted",
                "\"fentry/tdx_enc_status_change_prepare\", \
                 \"fexit/tdx_enc_status_change_prepare\", \
                 \"fentry/tdx_enc_status_change_finish\", \
                 \"fexit/tdx_enc_status_change_finish\", \
                 \"fexit/tdx_handle_virt_exception\""
            )
        )
    }

    fn hyperv_doc(id: &str, technology: &str, topology: &str) -> String {
        let hooks = [
            "vmbus_onoffer",
            "vmbus_onoffer_rescind",
            "vmbus_open",
            "vmbus_onopen_result",
            "vmbus_close_internal",
            "vmbus_release_relid",
            "vmbus_establish_gpadl_header",
            "vmbus_establish_gpadl_body",
            "vmbus_ongpadl_created",
            "vmbus_teardown_gpadl",
            "vmbus_ongpadl_torndown",
            "vmbus_negotiate_version",
            "vmbus_onversion_response",
            "vmbus_request_offers",
            "vmbus_send_modifychannel",
            "vmbus_onmodifychannel_response",
            "vmbus_send_tl_connect_request",
        ]
        .iter()
        .map(|event| format!("\"hyperv:{event}\""))
        .collect::<Vec<_>>()
        .join(", ");
        format!(
            "{{{}, \
              \"runtime_technology\": \"{technology}\", \
              \"runtime_topology\": \"{topology}\", \
              \"host_bin\": \"host-vmbus\", \
              \"host_sources\": [\"vmbus-channels\"]}}",
            common(id, "admitted", "admitted", &hooks)
        )
    }

    #[test]
    fn named_documents_say_where_they_came_from() {
        let path = format!("profiles/host-candidates/{HOST_SNP_ID}.json");
        let raw = std::fs::read(&path).expect("shipped document");
        let digest = crate::platform::hash::sha256_hex(&raw);
        let built_in = crate::platform::built_in_profiles::DIR;
        for (dir, value, origin) in [
            (built_in, HOST_SNP_ID, "built-in"),
            ("profiles", HOST_SNP_ID, "directory"),
            (built_in, path.as_str(), "file"),
        ] {
            let binding = discover_host_binding(dir, value, true).expect("discovers");
            assert_eq!(binding.document_source, format!("{origin} sha256:{digest}"));
        }
    }

    #[test]
    fn host_shapes_parse_per_id() {
        // One closed shape per id: the 18-field provisional,
        // the 21-field standalone pair, and the 22-field
        // Hyper-V quartet, each with its frozen tuple.
        let parsed = parse_host_binding(provisional_doc().as_bytes()).expect("provisional parses");
        assert_eq!(parsed.profile_id, HOST_CANDIDATE_ID);
        assert!(parsed.required_technology.is_empty());
        assert!(parsed.required_topology.is_empty());
        assert!(parsed.host_bin.is_empty());
        assert!(parsed.host_sources.is_empty());
        let parsed = parse_host_binding(snp_doc().as_bytes()).expect("snp parses");
        assert_eq!(parsed.required_technology, "snp");
        assert_eq!(parsed.host_bin, "host-ghcb");
        assert_eq!(parsed.host_sources, vec!["ghcb-exceptions".to_string()]);
        let parsed = parse_host_binding(tdx_doc().as_bytes()).expect("tdx parses");
        assert_eq!(parsed.required_technology, "tdx");
        assert_eq!(parsed.host_bin, "host-tdx");
        assert_eq!(parsed.host_sources.len(), 2);
        for (id, technology, topology) in [
            (HOST_HYPERV_SNP_PARAVISOR_ID, "snp", "hyperv-paravisor"),
            (HOST_HYPERV_SNP_HOST_ID, "snp", "hyperv-host"),
            (HOST_HYPERV_TDX_PARAVISOR_ID, "tdx", "hyperv-paravisor"),
            (HOST_HYPERV_TDX_HOST_ID, "tdx", "hyperv-host"),
        ] {
            let parsed = parse_host_binding(hyperv_doc(id, technology, topology).as_bytes())
                .expect("hyperv parses");
            assert_eq!(parsed.required_technology, technology, "id {id}");
            assert_eq!(parsed.required_topology, topology, "id {id}");
            assert_eq!(parsed.host_bin, "host-vmbus", "id {id}");
            assert_eq!(
                parsed.host_sources,
                vec!["vmbus-channels".to_string()],
                "id {id}"
            );
        }
    }

    #[test]
    fn host_cross_shapes_and_tuple_deviations_refuse() {
        // A cross-shaped document matches no arm: the
        // provisional id with production fields, and a
        // production id with a dropped production field, both
        // refuse. Any tuple deviation (wrong technology, bin,
        // sources, hooks, or topology) refuses too.
        let mut cross = provisional_doc();
        cross.pop();
        cross.push_str(", \"runtime_technology\": \"snp\"}");
        assert_eq!(
            parse_host_binding(cross.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
        let dropped = snp_doc().replace(", \"host_bin\": \"host-ghcb\"", "");
        assert_eq!(
            parse_host_binding(dropped.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
        let wrong_tech = snp_doc().replace(
            "\"runtime_technology\": \"snp\"",
            "\"runtime_technology\": \"tdx\"",
        );
        assert_eq!(
            parse_host_binding(wrong_tech.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
        let wrong_bin =
            snp_doc().replace("\"host_bin\": \"host-ghcb\"", "\"host_bin\": \"host-tdx\"");
        assert_eq!(
            parse_host_binding(wrong_bin.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
        let wrong_sources = snp_doc().replace("[\"ghcb-exceptions\"]", "[\"tdx-conversions\"]");
        assert_eq!(
            parse_host_binding(wrong_sources.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
        let wrong_topology = hyperv_doc(HOST_HYPERV_SNP_HOST_ID, "snp", "hyperv-host").replace(
            "\"runtime_topology\": \"hyperv-host\"",
            "\"runtime_topology\": \"hyperv-paravisor\"",
        );
        assert_eq!(
            parse_host_binding(wrong_topology.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
        let unknown_id = snp_doc().replace(HOST_SNP_ID, "linux-7.0.14-x86-host-bogus");
        assert_eq!(
            parse_host_binding(unknown_id.as_bytes()),
            Err(HostDiscoveryFailure::Invalid)
        );
    }

    #[test]
    fn host_shipped_documents_parse_with_frozen_tuples() {
        // All seven shipped candidates parse with their
        // frozen tuples: the provisional default declares
        // nothing, the standalone pair binds its bin and
        // sources, and the Hyper-V quartet adds its
        // topology. Bindings stay null until measured.
        let dir = "profiles";
        let default = discover_host_binding(dir, "", false).expect("default discovers");
        assert_eq!(default.profile_id, HOST_CANDIDATE_ID);
        assert!(default.required_technology.is_empty());
        for (id, technology, topology, bin, sources) in [
            (HOST_SNP_ID, "snp", "", "host-ghcb", vec!["ghcb-exceptions"]),
            (
                HOST_TDX_ID,
                "tdx",
                "",
                "host-tdx",
                vec!["tdx-conversions", "tdx-ve-metadata"],
            ),
            (
                HOST_HYPERV_SNP_PARAVISOR_ID,
                "snp",
                "hyperv-paravisor",
                "host-vmbus",
                vec!["vmbus-channels"],
            ),
            (
                HOST_HYPERV_SNP_HOST_ID,
                "snp",
                "hyperv-host",
                "host-vmbus",
                vec!["vmbus-channels"],
            ),
            (
                HOST_HYPERV_TDX_PARAVISOR_ID,
                "tdx",
                "hyperv-paravisor",
                "host-vmbus",
                vec!["vmbus-channels"],
            ),
            (
                HOST_HYPERV_TDX_HOST_ID,
                "tdx",
                "hyperv-host",
                "host-vmbus",
                vec!["vmbus-channels"],
            ),
        ] {
            let binding = discover_host_binding(dir, id, true).expect("production discovers by id");
            assert_eq!(binding.required_technology, technology, "id {id}");
            assert_eq!(binding.required_topology, topology, "id {id}");
            assert_eq!(binding.host_bin, bin, "id {id}");
            assert_eq!(
                binding.host_sources,
                sources.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                "id {id}"
            );
            assert!(binding.config_sha256.is_empty(), "id {id}");
            assert!(binding.btf_sha256.is_empty(), "id {id}");
            assert!(binding.object_sha256.is_empty(), "id {id}");
        }
    }

    #[test]
    fn host_discovery_missing_file_unavailable() {
        // Nothing readable at the resolved path reads
        // unavailable, for the default and for by-id alike.
        assert_eq!(
            discover_host_binding("/no-such-memveil-profiles-dir", "", false),
            Err(HostDiscoveryFailure::Unavailable)
        );
        assert_eq!(
            discover_host_binding("/no-such-memveil-profiles-dir", HOST_SNP_ID, true),
            Err(HostDiscoveryFailure::Unavailable)
        );
    }
}
