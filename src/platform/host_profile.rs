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

use crate::platform::reader::read_host_file;

/// The provisional host candidate id (the default).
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
        } else {
            path = explicit.to_string();
            expected = None;
        }
    }
    let data = match read_host_file(&path, "host candidate profile", 1048576) {
        Ok(data) => data,
        Err(_) => return Err(HostDiscoveryFailure::Unavailable),
    };
    let binding = parse_host_binding(&data)?;
    if let Some(want) = expected
        && binding.profile_id != want
    {
        return Err(HostDiscoveryFailure::Invalid);
    }
    Ok(binding)
}

/// Parse one profile document into bindings.
///
/// Scaffold: every document reads invalid until the closed
/// 18/21/22-field shapes land.
pub fn parse_host_binding(_data: &[u8]) -> Result<HostProfileBinding, HostDiscoveryFailure> {
    Err(HostDiscoveryFailure::Invalid)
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
